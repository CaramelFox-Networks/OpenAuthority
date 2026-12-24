/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { Env, CertificateAuthority, CertificateDetails } from "../types";
import { RATE_LIMIT_WINDOW_SECONDS, PROBATIONARY_PERIOD_DAYS, PROBATIONARY_CHECK_HOURS, ACTIVE_CHECK_HOURS } from "../config";
import { checkRateLimit, normalizeHeaders, pagination, paginationFromURL } from "../utils";
import { certificateProfile } from "../certificate";
import { appendAuditEntries, evidenceStatement, dnsEvidence, rdapEvidence, withEvidence } from "../services";
import { ensureSchema } from "../db/schema";

class AlreadyInTrustStore extends Error {}
import { MerkleProof, getInclusionProofForEntry } from "../merkle";
import { verifyCertificateEligibility, REENROLLED_FROM, lineage, probationStartEntry } from '../trust';
import { handleReenroll, reenrollInto, adoptionRefusal } from './reenroll';
import { readCertificate, readForm, verifyCertificateConstraints, sameKeyCAs } from './certificate-intake';
import { handlePrecheck } from './precheck';
import { reverifyRefusal, reverifyRevoked } from './reverify';

export async function handleUpload(request: Request, env: Env, corsHeaders: Record<string, string>): Promise<Response> {
  const responseHeaders = { ...corsHeaders, "Content-Type": "application/json" };

  const clientIP = request.headers.get('CF-Connecting-IP') || 'unknown';
  const rateLimit = await checkRateLimit(env, clientIP);

  if (!rateLimit.allowed) {
    return new Response(
      JSON.stringify({ error: "Rate limit exceeded. Please try again later." }),
      { 
        status: 429, 
        headers: { 
          ...responseHeaders, 
          "Retry-After": String(RATE_LIMIT_WINDOW_SECONDS),
          "X-RateLimit-Remaining": "0"
        } 
      }
    );
  }

  const formData = await readForm(request, responseHeaders);
  if (formData instanceof Response) return formData;
  const read = await readCertificate(formData, responseHeaders);
  if (read instanceof Response) return read;
  const parsed = read;

  await ensureSchema(env);   // superseded_by
  const existing = await env.DB.prepare(
    "SELECT * FROM certificate_authorities WHERE fingerprint_sha512 = ?"
  ).bind(parsed.fingerprint_sha512).first<CertificateAuthority>();
  // Active or probationary CAs, not yet re-enrolled, with this certificate's key
  const sameKey = (await sameKeyCAs(env, parsed.pemData)).filter(c => c.id !== existing?.id);

  if (existing) {
    // A CA revoked for failed checks: uploading its certificate again runs a
    // new round of verification, and reinstates it on probation if it passes.
    if (existing.status === 'revoked') {
      const check = await reverifyRefusal(env, existing);
      if ("revocation" in check) return reverifyRevoked(env, existing, parsed, responseHeaders, rateLimit.remaining);
      return new Response(
        JSON.stringify({ error: `Certificate already exists in the trust store as CA ${existing.id}, which is revoked and can't be re-verified: ${check.refusal}` }),
        { status: 409, headers: responseHeaders }
      );
    }
    // A reissued certificate that was enrolled as a CA of its own, before
    // uploads recognized reissues: uploading it again re-enrolls the CA it
    // duplicates into it, if it is still a fresh enrollment.
    const older = sameKey.filter(c => c.id < existing.id);
    if (older.length === 1 && !(await adoptionRefusal(env, existing))) {
      return reenrollInto(env, older[0], parsed, existing, responseHeaders, rateLimit.remaining);
    }
    return new Response(
      JSON.stringify({ error: "Certificate already exists in the trust store" }),
      { status: 409, headers: responseHeaders }
    );
  }

  // A reissued certificate of a CA in the store (same key) replaces that CA's
  // certificate and keeps its standing, rather than enrolling a second CA.
  if (sameKey.length > 1) {
    return new Response(
      JSON.stringify({
        error: `CAs ${sameKey.map(c => c.id).join(", ")} all use this key, so it isn't clear which one this certificate ` +
               "replaces. Re-enroll one of them: POST /api/reenroll with certificate and ca_id."
      }),
      { status: 409, headers: responseHeaders }
    );
  }
  if (sameKey.length === 1) {
    return reenrollInto(env, sameKey[0], parsed, null, responseHeaders, rateLimit.remaining);
  }

  const verified = await verifyCertificateConstraints(env, parsed, responseHeaders, true);
  if (verified instanceof Response) return verified;
  const { dnsVerifications, dnsResults, ipVerifications, ipResults } = verified;

  // The CA row, its evidence and its first log entries are written in one
  // atomic batch, so a CA can never exist without the log history that
  // records how it was added. The CA id is chosen up front because the log
  // entries commit to it; it is never one that has appeared in the log or
  // evidence before, even for a deleted CA.
  const dnsDocs = dnsResults.map(r => dnsEvidence(r, parsed.fingerprint_sha512));
  const ipDocs = ipResults.map(r => rdapEvidence(r.result, r.range, parsed.fingerprint_sha512));
  await ensureSchema(env);

  try {
    await appendAuditEntries(env, async () => {
      const dup = await env.DB.prepare("SELECT id FROM certificate_authorities WHERE fingerprint_sha512 = ?")
        .bind(parsed.fingerprint_sha512).first();
      if (dup) throw new AlreadyInTrustStore();

      const row = await env.DB.prepare(`SELECT MAX(m) AS m FROM (
        SELECT MAX(id) AS m FROM certificate_authorities
        UNION ALL SELECT MAX(ca_id) FROM verification_log
        UNION ALL SELECT MAX(ca_id) FROM verification_evidence)`).first<{ m: number | null }>();
      const caId = (row?.m ?? 0) + 1;
      const now = new Date().toISOString();

      const dnsEv = await Promise.all(dnsDocs.map(d => evidenceStatement(env, caId, d)));
      const ipEv = await Promise.all(ipDocs.map(d => evidenceStatement(env, caId, d)));

      return {
        statements: [
          env.DB.prepare(`
            INSERT INTO certificate_authorities (
              id, fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
              not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip,
              verified_at, last_check_at, created_at, status, consecutive_failures, successful_verification_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'probationary', 0, 0)
          `).bind(
            caId,
            parsed.fingerprint_sha512,
            parsed.fingerprint_sha256,
            parsed.subject,
            parsed.issuer,
            parsed.serialNumber,
            parsed.notBefore.toISOString(),
            parsed.notAfter.toISOString(),
            parsed.pemData,
            JSON.stringify(parsed.nameConstraints.permittedDNS),
            JSON.stringify(parsed.nameConstraints.permittedIP),
            now,
            now,
            now
          ),
          ...dnsEv.map(e => e.statement),
          ...ipEv.map(e => e.statement)
        ],
        entries: [
          {
            caId, checkType: 'certificate_added', target: parsed.subject, success: true,
            details: `Certificate added to trust store. Subject: ${parsed.subject}, Fingerprint: ${parsed.fingerprint_sha256}`
          },
          ...dnsVerifications.map((v, i) => ({
            caId, checkType: 'dns' as const, target: v.domain, success: v.success,
            details: withEvidence(v.error || 'Initial verification passed', dnsEv[i].hash)
          })),
          ...ipVerifications.map((v, i) => ({
            caId, checkType: 'whois' as const, target: v.ip, success: v.success,
            details: withEvidence(v.error || 'Initial verification passed', ipEv[i].hash)
          }))
        ]
      };
    });
  } catch (e) {
    if (e instanceof AlreadyInTrustStore) {
      return new Response(
        JSON.stringify({ error: "Certificate already exists in the trust store" }),
        { status: 409, headers: responseHeaders }
      );
    }
    throw e;
  }

  return new Response(
    JSON.stringify({ 
      success: true, 
      message: `Certificate verified and added to trust store (probationary for ${PROBATIONARY_PERIOD_DAYS} days)`,
      fingerprint: parsed.fingerprint_sha512,
      subject: parsed.subject,
      verifications: { dns: dnsVerifications, ip: ipVerifications }
    }),
    { 
      status: 201, 
      headers: { 
        ...responseHeaders,
        "X-RateLimit-Remaining": String(rateLimit.remaining)
      } 
    }
  );
}

export async function handleListCertificates(
  env: Env, 
  corsHeaders: Record<string, string>,
  page: number,
  limit: number,
  search: string
): Promise<Response> {
  const session = env.DB.withSession();
  const { offset, limit: safeLimit, page: safePage } = pagination(page, limit);
  page = safePage;

  await ensureSchema(env);   // superseded_by
  let whereClause = "WHERE status IN ('active', 'probationary') AND superseded_by IS NULL";
  const params: any[] = [];

  if (search) {
    whereClause += ` AND (
      subject LIKE ? OR 
      fingerprint_sha256 LIKE ? OR 
      fingerprint_sha512 LIKE ? OR
      name_constraints_dns LIKE ?
    )`;
    const searchPattern = `%${search}%`;
    params.push(searchPattern, searchPattern, searchPattern, searchPattern);
  }

  const countResult = await session.prepare(
    `SELECT COUNT(*) as total FROM certificate_authorities ${whereClause}`
  ).bind(...params).first<{ total: number }>();

  const total = countResult?.total || 0;

  const results = await session.prepare(`
    SELECT id, fingerprint_sha512, fingerprint_sha256, subject, issuer, 
           serial_number, not_before, not_after, name_constraints_dns, 
           name_constraints_ip, verified_at, last_check_at, status, created_at,
           successful_verification_count, consecutive_failures, pem_data,
           (${LAST_SUCCESS_SQL}) AS last_success_at
    FROM certificate_authorities
    ${whereClause}
    ORDER BY created_at DESC
    LIMIT ? OFFSET ?
  `).bind(...params, safeLimit, offset).all<CertificateAuthority & { last_success_at: string | null }>();

  const certificates = results.results.map(({ pem_data, ...cert }) => {
    const profile = certificateProfile(pem_data);
    return {
      ...cert,
      name_constraints_dns: JSON.parse(cert.name_constraints_dns),
      name_constraints_ip: JSON.parse(cert.name_constraints_ip),
      name_constraints_email: profile.emailConstraints,
      ip_scope: profile.ipScope,
      key: profile.key
    };
  });

  return new Response(
    JSON.stringify({ 
      certificates,
      pagination: {
        page,
        limit: safeLimit,
        total,
        totalPages: Math.ceil(total / safeLimit)
      }
    }),
    { headers: { ...corsHeaders, "Content-Type": "application/json" } }
  );
}

/** The CA this one was re-enrolled from, if its log says so. */
function reenrolledFrom(log: Array<{ check_type: string; details: string }>): number | null {
  const e = log.find(l => l.check_type === 'certificate_reenrolled');
  const m = e ? REENROLLED_FROM.exec(e.details) : null;
  return m ? Number(m[1]) : null;
}

/**
 * The time of a CA's latest successful DNS or RDAP check, as a correlated
 * subquery on certificate_authorities (indexed: idx_log_ca_success).
 * verified_at is only set at enrollment and last_check_at includes failures.
 */
const LAST_SUCCESS_SQL = `SELECT MAX(v.checked_at) FROM verification_log v
  WHERE v.ca_id = certificate_authorities.id AND v.success = 1 AND v.check_type IN ('dns', 'whois')`;

export async function handleGetCertificateDetails(
  env: Env, 
  id: string, 
  corsHeaders: Record<string, string>
): Promise<Response> {
  const session = env.DB.withSession();

  if (!id || !/^\d+$/.test(id)) {
    return new Response(
      JSON.stringify({ error: "Invalid certificate ID. Must be a positive integer." }),
      { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  await ensureSchema(env);   // superseded_by
  const cert = await session.prepare(`
    SELECT *, (${LAST_SUCCESS_SQL}) AS last_success_at FROM certificate_authorities WHERE id = ?
  `).bind(id).first<CertificateAuthority & { last_success_at: string | null }>();

  if (!cert) {
    return new Response(
      JSON.stringify({ error: "Certificate not found" }),
      { status: 404, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  // A re-enrolled CA's history includes the CAs it was re-enrolled from
  const historyIds = await lineage(session, Number(id));
  const auditResults = await session.prepare(`
    SELECT * FROM verification_log
    WHERE ca_id IN (SELECT value FROM json_each(?))
    ORDER BY tree_position DESC
  `).bind(JSON.stringify(historyIds)).all<any>();

  const successfulVerifications = auditResults.results.filter(
    (log: any) => ['dns', 'whois'].includes(log.check_type) && log.success === 1
  ).length;

  const failedVerifications = auditResults.results.filter(
    (log: any) => ['dns', 'whois'].includes(log.check_type) && log.success === 0
  ).length;

  // The oldest enrollment in the history (not an adopted duplicate's own)
  const firstSeenEntry = [...auditResults.results].reverse().find(
    (log: any) => log.check_type === 'certificate_added'
  ) || auditResults.results[auditResults.results.length - 1];

  // When probation started, as the log eligibility rules measure it: the
  // first enrollment in the history, or the latest restart (a reissue while
  // probationary, or a reinstatement after failed checks)
  const probationStartedAt = probationStartEntry([...auditResults.results].reverse())?.checked_at || cert.created_at;

  const lastVerifiedEntry = auditResults.results.find(
    (log: any) => ['dns', 'whois'].includes(log.check_type) && log.success === 1
  );

  const lastCheckAt = new Date(cert.last_check_at);
  const checkIntervalHours = cert.status === 'probationary' ? PROBATIONARY_CHECK_HOURS : ACTIVE_CHECK_HOURS;
  const nextVerification = new Date(lastCheckAt.getTime() + checkIntervalHours * 60 * 60 * 1000);

  const eligibility = await verifyCertificateEligibility(env, cert);

  // The entry that names this certificate: its enrollment, or its re-enrollment
  const addedEntry = auditResults.results.find((log: any) => log.ca_id === cert.id &&
    (log.check_type === 'certificate_added' || log.check_type === 'certificate_reenrolled'));
  let inclusionProof: MerkleProof | null = null;
  if (addedEntry) {
    inclusionProof = await getInclusionProofForEntry(env, addedEntry.id);
  }

  const response: CertificateDetails & { inclusion_proof?: MerkleProof | null } = {
    ...cert,
    name_constraints_dns: JSON.parse(cert.name_constraints_dns) as any,
    name_constraints_ip: JSON.parse(cert.name_constraints_ip) as any,
    // A re-enrolled certificate: replaced by superseded_by, or replacing reenrolled_from
    status: cert.superseded_by ? 'superseded' as any : cert.status,
    superseded_by: cert.superseded_by ?? null,
    reenrolled_from: reenrolledFrom(auditResults.results.filter((log: any) => log.ca_id === cert.id)),
    // The CAs whose entries make up audit_log and the totals: this one and those it was re-enrolled from
    history_ca_ids: historyIds,
    // Email constraints, IP scope and key are read from the certificate itself (one parse)
    ...(({ emailConstraints, ipScope, key }) => ({ name_constraints_email: emailConstraints, ip_scope: ipScope, key }))(
      certificateProfile(cert.pem_data)),
    audit_log: auditResults.results.map((log: any) => ({
      id: log.id,
      ca_id: log.ca_id,
      check_type: log.check_type,
      target: log.target,
      success: log.success === 1,
      details: log.details,
      checked_at: log.checked_at,
      nonce: log.nonce,
      leaf_hash: log.leaf_hash,
      tree_position: log.tree_position
    })),
    first_seen: firstSeenEntry?.checked_at || cert.created_at,
    probation_started_at: probationStartedAt,
    last_verified: lastVerifiedEntry?.checked_at || null,
    next_verification: nextVerification.toISOString(),
    total_successful_verifications: successfulVerifications,
    total_failed_verifications: failedVerifications,
    eligibility_status: {
      eligible_for_export: eligibility.eligible,
      reason: eligibility.reason
    },
    inclusion_proof: inclusionProof
  };

  return new Response(
    JSON.stringify(response, null, 2),
    { headers: { ...corsHeaders, "Content-Type": "application/json" } }
  );
}

// ============================================
// ROUTE DISPATCHER
// ============================================

export async function handleCertificateRoutes(
  request: Request,
  env: Env,
  corsHeaders: HeadersInit
): Promise<Response | null> {
  const url = new URL(request.url);
  const headers = normalizeHeaders(corsHeaders);

  if (
    request.method === 'POST' &&
    url.pathname === '/api/upload'
  ) {
    return handleUpload(
      request,
      env,
      headers
    );
  }

  if (request.method === 'POST' && url.pathname === '/api/precheck') {
    return handlePrecheck(request, env, headers);
  }

  if (request.method === 'POST' && url.pathname === '/api/reenroll') {
    return handleReenroll(request, env, headers);
  }

  if (
    request.method === 'GET' &&
    url.pathname === '/api/certificates'
  ) {
    const { page, limit } = paginationFromURL(url);

    const search =
      url.searchParams.get('search') ?? '';

    return handleListCertificates(
      env,
      headers,
      page,
      limit,
      search
    );
  }

  if (
    request.method === 'GET' &&
    /^\/api\/certificate\/\d+$/.test(url.pathname)
  ) {
    const id = url.pathname.split('/')[3];

    return handleGetCertificateDetails(
      env,
      id,
      headers
    );
  }

  return null;
}