/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { Env, CertificateAuthority } from "../types";
import { RATE_LIMIT_WINDOW_SECONDS } from "../config";
import { checkRateLimit } from "../utils";
import { parseCertificate, constraintBroadenings, publicKeyHex } from "../certificate";
import { appendAuditEntries, evidenceStatement, dnsEvidence, rdapEvidence, withEvidence } from "../services";
import { ensureSchema } from "../db/schema";
import { readCertificate, verifyCertificateConstraints } from "./certificates";

// ============================================================
// CERTIFICATE RE-ENROLLMENT
// ============================================================
//
// POST /api/reenroll (multipart: certificate, ca_id)
//
// A CA replaces its certificate with a reissued one and keeps its standing
// (status, probation progress, check history), instead of enrolling again
// from scratch. For example, a CA that left IP addresses unconstrained can
// reissue its root excluding them, to qualify for strict exports.
//
// The new certificate must
//   - use the same key as the one it replaces (proving it is the same CA),
//   - grant no more than it: narrowing only (constraintBroadenings), and
//   - pass the same DNS / DNSSEC / RDAP verification as an enrollment, with
//     TXT records for the NEW fingerprint.
//
// One atomic append logs "certificate_superseded" for the old CA and
// "certificate_reenrolled" for the new one (naming the old CA and its
// fingerprint), plus the new certificate's checks. The old CA leaves the next
// release; the new one's eligibility replays the old one's history first.
// The monitor re-checks the key and the narrowing from both certificates.

class Conflict extends Error {}

const json = (body: unknown, status: number, headers: Record<string, string>) =>
  new Response(JSON.stringify(body), { status, headers });

export async function handleReenroll(request: Request, env: Env, corsHeaders: Record<string, string>): Promise<Response> {
  const headers = { ...corsHeaders, "Content-Type": "application/json" };

  const rateLimit = await checkRateLimit(env, request.headers.get('CF-Connecting-IP') || 'unknown');
  if (!rateLimit.allowed) {
    return json({ error: "Rate limit exceeded. Please try again later." }, 429,
      { ...headers, "Retry-After": String(RATE_LIMIT_WINDOW_SECONDS), "X-RateLimit-Remaining": "0" });
  }

  const formData = await request.formData();
  const caIdText = String(formData.get("ca_id") ?? "");
  if (!/^\d+$/.test(caIdText)) {
    return json({ error: "ca_id (the id of the CA being re-enrolled) is required" }, 400, headers);
  }
  await ensureSchema(env);   // superseded_by
  const old = await env.DB.prepare("SELECT * FROM certificate_authorities WHERE id = ?")
    .bind(Number(caIdText)).first<CertificateAuthority>();
  if (!old) return json({ error: `No CA ${caIdText}` }, 404, headers);
  if (old.superseded_by) {
    return json({ error: `CA ${old.id} was already re-enrolled as CA ${old.superseded_by}; re-enroll that one` }, 409, headers);
  }
  if (old.status !== "active" && old.status !== "probationary") {
    return json({ error: `Only an active or probationary CA can re-enroll (CA ${old.id} is ${old.status})` }, 409, headers);
  }

  const read = await readCertificate(formData, headers);
  if (read instanceof Response) return read;
  const next = read;

  if (next.fingerprint_sha512 === old.fingerprint_sha512) {
    return json({ error: "This is the certificate the CA already has" }, 409, headers);
  }
  if (publicKeyHex(next.pemData) !== publicKeyHex(old.pem_data)) {
    return json({ error: "The new certificate must use the same key as the one it replaces" }, 400, headers);
  }
  const prev = await parseCertificate(old.pem_data);
  const broadenings = constraintBroadenings(prev.nameConstraints, next.nameConstraints);
  if (broadenings.length > 0) {
    return json({
      error: "Re-enrollment can only narrow a CA's name constraints. Enroll the certificate as a new CA instead.",
      broadenings
    }, 400, headers);
  }

  const verified = await verifyCertificateConstraints(env, next, headers, false);
  if (verified instanceof Response) return verified;
  const { dnsVerifications, dnsResults, ipVerifications, ipResults } = verified;
  const dnsDocs = dnsResults.map(r => dnsEvidence(r, next.fingerprint_sha512));
  const ipDocs = ipResults.map(r => rdapEvidence(r.result, r.range, next.fingerprint_sha512));

  let newId = 0;
  try {
    await appendAuditEntries(env, async () => {
      // Re-read inside the append: another re-enrollment may have won
      const current = await env.DB.prepare("SELECT superseded_by, status FROM certificate_authorities WHERE id = ?")
        .bind(old.id).first<{ superseded_by: number | null; status: string }>();
      if (current?.superseded_by || (current?.status !== "active" && current?.status !== "probationary")) {
        throw new Conflict(`CA ${old.id} changed while re-enrolling; try again`);
      }
      if (await env.DB.prepare("SELECT id FROM certificate_authorities WHERE fingerprint_sha512 = ?")
        .bind(next.fingerprint_sha512).first()) {
        throw new Conflict("Certificate already exists in the trust store");
      }
      const row = await env.DB.prepare(`SELECT MAX(m) AS m FROM (
        SELECT MAX(id) AS m FROM certificate_authorities
        UNION ALL SELECT MAX(ca_id) FROM verification_log
        UNION ALL SELECT MAX(ca_id) FROM verification_evidence)`).first<{ m: number | null }>();
      newId = Number(row!.m) + 1;   // never empty: the old CA is there
      const now = new Date().toISOString();
      const dnsEv = await Promise.all(dnsDocs.map(d => evidenceStatement(env, newId, d)));
      const ipEv = await Promise.all(ipDocs.map(d => evidenceStatement(env, newId, d)));

      return {
        statements: [
          env.DB.prepare(`
            INSERT INTO certificate_authorities (
              id, fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
              not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip,
              verified_at, last_check_at, created_at, status, consecutive_failures, successful_verification_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
          `).bind(
            newId, next.fingerprint_sha512, next.fingerprint_sha256, next.subject, next.issuer, next.serialNumber,
            next.notBefore.toISOString(), next.notAfter.toISOString(), next.pemData,
            JSON.stringify(next.nameConstraints.permittedDNS), JSON.stringify(next.nameConstraints.permittedIP),
            now, now, now, old.status, old.successful_verification_count ?? 0
          ),
          env.DB.prepare("UPDATE certificate_authorities SET superseded_by = ? WHERE id = ? AND superseded_by IS NULL")
            .bind(newId, old.id),
          ...dnsEv.map(e => e.statement),
          ...ipEv.map(e => e.statement)
        ],
        entries: [
          {
            caId: old.id, checkType: 'certificate_superseded', target: old.subject, success: true,
            details: `Superseded by CA ${newId} (Fingerprint: ${next.fingerprint_sha256}), re-enrolled with the same key and narrower constraints`
          },
          {
            caId: newId, checkType: 'certificate_reenrolled', target: next.subject, success: true,
            details: `Re-enrolled from CA ${old.id} (fingerprint sha256 ${old.fingerprint_sha256}). ` +
                     `Subject: ${next.subject}, Fingerprint: ${next.fingerprint_sha256}`
          },
          ...dnsVerifications.map((v, i) => ({
            caId: newId, checkType: 'dns' as const, target: v.domain, success: v.success,
            details: withEvidence(v.error || 'Re-enrollment verification passed', dnsEv[i].hash)
          })),
          ...ipVerifications.map((v, i) => ({
            caId: newId, checkType: 'whois' as const, target: v.ip, success: v.success,
            details: withEvidence(v.error || 'Re-enrollment verification passed', ipEv[i].hash)
          }))
        ]
      };
    });
  } catch (e) {
    if (e instanceof Conflict) return json({ error: e.message }, 409, headers);
    throw e;
  }

  return json({
    success: true,
    message: `CA ${old.id} re-enrolled as CA ${newId}, keeping its status (${old.status}) and history`,
    ca_id: newId,
    replaces: old.id,
    fingerprint: next.fingerprint_sha512,
    subject: next.subject,
    verifications: { dns: dnsVerifications, ip: ipVerifications }
  }, 201, { ...headers, "X-RateLimit-Remaining": String(rateLimit.remaining) });
}
