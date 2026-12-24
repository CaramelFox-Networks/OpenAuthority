/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { Env, CertificateAuthority, ParsedCertificate } from "../types";
import { RATE_LIMIT_WINDOW_SECONDS, PROBATIONARY_PERIOD_DAYS, MIN_SUCCESSFUL_VERIFICATIONS, MAX_REENROLLMENTS } from "../config";
import { checkRateLimit, errorMessage } from "../utils";
import { parseCertificate, constraintBroadenings, publicKeyHex } from "../certificate";
import { appendAuditEntries, evidenceStatement, dnsEvidence, rdapEvidence, withEvidence } from "../services";
import { ensureSchema } from "../db/schema";
import { lineage } from "../trust/release";
import { readCertificate, readForm, verifyCertificateConstraints } from "./certificate-intake";

// ============================================================
// CERTIFICATE RE-ENROLLMENT
// ============================================================
//
// POST /api/reenroll (multipart: certificate, ca_id), or simply POST /api/upload:
// an upload with the key of a CA in the store is recognized as a reissue and
// re-enrolls that CA (see handleUpload).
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
//
// Adoption: if the new certificate was already enrolled as a CA of its own
// (uploaded before /api/upload recognized reissues), that CA is re-enrolled into instead of a
// new row: it takes the old CA's status and history the same way. Only a CA
// that is still a fresh enrollment can be adopted: probationary, not part of a
// re-enrollment, and with no status event but its certificate_added.

class Conflict extends Error {}

const STATUS_EVENT_SQL = `check_type IN ('certificate_added', 'certificate_promoted', 'constraints_reevaluated',
  'certificate_revoked', 'certificate_expired', 'certificate_reinstated', 'certificate_superseded', 'certificate_reenrolled')`;

/** Why an existing CA with the new certificate can't be adopted, or null if it can. */
export async function adoptionRefusal(env: Env, ca: CertificateAuthority): Promise<string | null> {
  if (ca.superseded_by) return `it was itself re-enrolled as CA ${ca.superseded_by}`;
  if (ca.status !== "probationary") return `it is ${ca.status}, and only a probationary CA can be adopted`;
  const events = await env.DB.prepare(`SELECT check_type FROM verification_log WHERE ca_id = ? AND ${STATUS_EVENT_SQL}`)
    .bind(ca.id).all<{ check_type: string }>();
  const types = events.results.map(e => e.check_type);
  if (types.length !== 1 || types[0] !== "certificate_added") {
    return "its log history isn't a single enrollment";
  }
  return null;
}

/** A stored certificate that the present policy refuses: what a new one may be narrower than is not known. */
export const unreadableCertificate = (id: number, e: unknown) =>
  `The certificate of CA ${id} no longer meets the trust store's policy, so it can't be replaced: ${errorMessage(e)} ` +
  "The next policy re-evaluation revokes it. A new CA needs a new key.";

const json = (body: unknown, status: number, headers: Record<string, string>) =>
  new Response(JSON.stringify(body), { status, headers });

export async function handleReenroll(request: Request, env: Env, corsHeaders: Record<string, string>): Promise<Response> {
  const headers = { ...corsHeaders, "Content-Type": "application/json" };

  const rateLimit = await checkRateLimit(env, request.headers.get('CF-Connecting-IP') || 'unknown');
  if (!rateLimit.allowed) {
    return json({ error: "Rate limit exceeded. Please try again later." }, 429,
      { ...headers, "Retry-After": String(RATE_LIMIT_WINDOW_SECONDS), "X-RateLimit-Remaining": "0" });
  }

  const formData = await readForm(request, headers);
  if (formData instanceof Response) return formData;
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
  const existing = await env.DB.prepare("SELECT * FROM certificate_authorities WHERE fingerprint_sha512 = ?")
    .bind(next.fingerprint_sha512).first<CertificateAuthority>();
  if (existing) {
    const why = await adoptionRefusal(env, existing);
    if (why) {
      return json({ error: `Certificate already exists in the trust store as CA ${existing.id}, which can't be adopted: ${why}` }, 409, headers);
    }
  }
  if (publicKeyHex(next.pemData) !== publicKeyHex(old.pem_data)) {
    return json({ error: "The new certificate must use the same key as the one it replaces" }, 400, headers);
  }
  return reenrollInto(env, old, next, existing, headers, rateLimit.remaining);
}

/**
 * Re-enroll `old` (active or probationary, not superseded) with `next`, a
 * certificate with the same key: into `existing` if that is a CA already
 * holding `next` that can be adopted (checked by the caller), otherwise as a
 * new CA. Used by /api/reenroll and by /api/upload when it recognizes a
 * reissued certificate.
 */
export async function reenrollInto(
  env: Env, old: CertificateAuthority, next: ParsedCertificate, existing: CertificateAuthority | null,
  headers: Record<string, string>, rateLimitRemaining: number
): Promise<Response> {
  if ((await lineage(env.DB, old.id)).length > MAX_REENROLLMENTS) {
    return json({ error: `CA ${old.id} has been re-enrolled ${MAX_REENROLLMENTS} times, the most a CA can be. A new CA needs a new key.` }, 409, headers);
  }
  let prev: ParsedCertificate;
  try {
    prev = await parseCertificate(old.pem_data);
  } catch (e) {
    return json({ error: unreadableCertificate(old.id, e) }, 409, headers);
  }
  const broadenings = constraintBroadenings(prev.nameConstraints, next.nameConstraints);
  if (broadenings.length > 0) {
    return json({
      error: `This certificate has the key of CA ${old.id}, so it can only replace that CA's certificate, and a ` +
             "replacement can only narrow the name constraints. A certificate that grants more needs a new key.",
      broadenings
    }, 400, headers);
  }

  const verified = await verifyCertificateConstraints(env, next, headers, false);
  if (verified instanceof Response) return verified;
  const { dnsVerifications, dnsResults, ipVerifications, ipResults } = verified;
  const dnsDocs = dnsResults.map(r => dnsEvidence(r, next.fingerprint_sha512));
  const ipDocs = ipResults.map(r => rdapEvidence(r.result, r.range, next.fingerprint_sha512));

  let newId = 0;
  // The status carried over, as the re-read inside the append found it. A CA
  // still on probation starts it over: the log rules restart it at the
  // certificate_reenrolled entry, and the check count starts again from 0.
  let carried = "active" as "active" | "probationary";
  try {
    await appendAuditEntries(env, async () => {
      // Re-read inside the append: another re-enrollment may have won
      const current = await env.DB.prepare("SELECT superseded_by, status FROM certificate_authorities WHERE id = ?")
        .bind(old.id).first<{ superseded_by: number | null; status: string }>();
      if (current?.superseded_by || (current?.status !== "active" && current?.status !== "probationary")) {
        throw new Conflict(`CA ${old.id} changed while re-enrolling; try again`);
      }
      carried = current.status as "active" | "probationary";
      const carriedCount = carried === "probationary" ? 0 : (old.successful_verification_count ?? 0);
      const now = new Date().toISOString();
      const present = await env.DB.prepare("SELECT * FROM certificate_authorities WHERE fingerprint_sha512 = ?")
        .bind(next.fingerprint_sha512).first<CertificateAuthority>();
      let successor;
      if (existing) {
        // Adopting: it must still be the fresh enrollment it was
        if (!present || present.id !== existing.id || await adoptionRefusal(env, present)) {
          throw new Conflict(`CA ${existing.id} changed while re-enrolling; try again`);
        }
        newId = existing.id;
        successor = env.DB.prepare(`UPDATE certificate_authorities
            SET status = ?, successful_verification_count = ?, last_check_at = ?
            WHERE id = ? AND status = 'probationary' AND superseded_by IS NULL`)
          .bind(carried, carried === "probationary" ? 0 : carriedCount + (present.successful_verification_count ?? 0), now, newId);
      } else {
        if (present) throw new Conflict("Certificate already exists in the trust store");
        const row = await env.DB.prepare(`SELECT MAX(m) AS m FROM (
          SELECT MAX(id) AS m FROM certificate_authorities
          UNION ALL SELECT MAX(ca_id) FROM verification_log
          UNION ALL SELECT MAX(ca_id) FROM verification_evidence)`).first<{ m: number | null }>();
        newId = Number(row!.m) + 1;   // never empty: the old CA is there
        successor = env.DB.prepare(`
            INSERT INTO certificate_authorities (
              id, fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
              not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip,
              verified_at, last_check_at, created_at, status, consecutive_failures, successful_verification_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
          `).bind(
            newId, next.fingerprint_sha512, next.fingerprint_sha256, next.subject, next.issuer, next.serialNumber,
            next.notBefore.toISOString(), next.notAfter.toISOString(), next.pemData,
            JSON.stringify(next.nameConstraints.permittedDNS), JSON.stringify(next.nameConstraints.permittedIP),
            now, now, now, carried, carriedCount
          );
      }
      const dnsEv = await Promise.all(dnsDocs.map(d => evidenceStatement(env, newId, d)));
      const ipEv = await Promise.all(ipDocs.map(d => evidenceStatement(env, newId, d)));

      return {
        statements: [
          successor,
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
                     `Subject: ${next.subject}, Fingerprint: ${next.fingerprint_sha256}` +
                     (carried === "probationary" ? ". It was still probationary, so probation starts over" : "")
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
    message: (existing
      ? `CA ${old.id} re-enrolled into CA ${newId} (already enrolled with this certificate), keeping its status (${carried}) and history`
      : `CA ${old.id} re-enrolled as CA ${newId}, keeping its status (${carried}) and history`) +
      (carried === "probationary" ? `; it was still probationary, so probation starts over (${PROBATIONARY_PERIOD_DAYS} days and ${MIN_SUCCESSFUL_VERIFICATIONS} checks)` : ""),
    ca_id: newId,
    replaces: old.id,
    reenrolled: true,
    adopted: Boolean(existing),
    fingerprint: next.fingerprint_sha512,
    subject: next.subject,
    verifications: { dns: dnsVerifications, ip: ipVerifications }
  }, existing ? 200 : 201, { ...headers, "X-RateLimit-Remaining": String(rateLimitRemaining) });
}
