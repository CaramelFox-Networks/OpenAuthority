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

import { Env, CertificateAuthority, ParsedCertificate } from "../types";
import { PROBATIONARY_PERIOD_DAYS } from "../config";
import { appendAuditEntries, evidenceStatement, dnsEvidence, rdapEvidence, withEvidence } from "../services";
import { REEVALUATION_REVOCATION_PREFIX } from "../jobs/reevaluate-constraints";
import { verifyCertificateConstraints } from "./certificate-intake";

// ============================================================
// RE-VERIFYING A CA REVOKED FOR FAILED CHECKS
// ============================================================
//
// A CA is revoked after MAX_CONSECUTIVE_FAILURES failed checks in a row. The
// cause can be on the operator's side (records removed) or not (a DNS or RDAP
// outage). Uploading the same certificate again starts a new round of
// verification instead of making the operator reissue it: the checks run as
// for a new CA, and if they all pass the CA is reinstated on probation, which
// starts over. One atomic append logs "certificate_reinstated" (with
// "Restored status: probationary") and the new checks.
//
// Only a revocation for failed checks qualifies. A CA revoked by the policy
// re-evaluation is reinstated by that job if the policy allows it, and an
// expired certificate can't be uploaded.

/** Details of the validator's revocation after consecutive failed checks. */
export const FAILURE_REVOCATION = /^Certificate revoked after \d+ consecutive verification failures/;
/** Prefix of the reinstatement entry; the promotion job restarts probation from it. */
export const REVERIFIED_PREFIX = "Certificate reinstated after a new round of verification";

class Conflict extends Error {}

/** The CA's latest revocation entry, if it can be re-verified by uploading its certificate again; otherwise why not. */
export async function reverifyRefusal(env: Env, ca: CertificateAuthority): Promise<{ revocation: number } | { refusal: string }> {
  if (ca.status !== "revoked") return { refusal: `it is ${ca.status}` };
  const last = await env.DB.prepare(`
    SELECT id, check_type, details FROM verification_log
    WHERE ca_id = ? AND check_type IN ('certificate_revoked', 'certificate_expired', 'certificate_reinstated')
    ORDER BY id DESC LIMIT 1
  `).bind(ca.id).first<{ id: number; check_type: string; details: string | null }>();
  const details = last?.details ?? "";
  if (last?.check_type === "certificate_revoked" && FAILURE_REVOCATION.test(details)) {
    return { revocation: last.id };
  }
  if (last?.check_type === "certificate_revoked" && details.startsWith(REEVALUATION_REVOCATION_PREFIX)) {
    return { refusal: "it was revoked by the key or name constraint policy, not for failed checks; " +
                      "it is reinstated automatically if the policy allows it" };
  }
  return { refusal: "it wasn't revoked for failed checks" };
}

/**
 * Run a new round of verification for `ca`, revoked for failed checks
 * (reverifyRefusal gave its revocation entry), with `parsed`, its own
 * certificate. Reinstates it on probation if every check passes.
 */
export async function reverifyRevoked(
  env: Env, ca: CertificateAuthority, parsed: ParsedCertificate,
  headers: Record<string, string>, rateLimitRemaining: number
): Promise<Response> {
  const verified = await verifyCertificateConstraints(env, parsed, headers, true);
  if (verified instanceof Response) return verified;
  const { dnsVerifications, dnsResults, ipVerifications, ipResults } = verified;
  const dnsDocs = dnsResults.map(r => dnsEvidence(r, parsed.fingerprint_sha512));
  const ipDocs = ipResults.map(r => rdapEvidence(r.result, r.range, parsed.fingerprint_sha512));

  try {
    await appendAuditEntries(env, async () => {
      // Re-read: another upload, or the policy job, may have changed it meanwhile
      const row = await env.DB.prepare("SELECT * FROM certificate_authorities WHERE id = ?")
        .bind(ca.id).first<CertificateAuthority>();
      const check = row ? await reverifyRefusal(env, row) : { refusal: "it no longer exists" };
      if ("refusal" in check) throw new Conflict(check.refusal);
      const now = new Date().toISOString();
      const dnsEv = await Promise.all(dnsDocs.map(d => evidenceStatement(env, ca.id, d)));
      const ipEv = await Promise.all(ipDocs.map(d => evidenceStatement(env, ca.id, d)));
      return {
        statements: [
          env.DB.prepare(`
            UPDATE certificate_authorities
            SET status = 'probationary', consecutive_failures = 0, successful_verification_count = 0,
                last_check_at = ?
            WHERE id = ? AND status = 'revoked'
          `).bind(now, ca.id),
          ...dnsEv.map(e => e.statement),
          ...ipEv.map(e => e.statement)
        ],
        entries: [
          {
            caId: ca.id, checkType: "certificate_reinstated" as const, target: ca.subject, success: true,
            details: `${REVERIFIED_PREFIX}: it was revoked for failed checks (audit entry ${check.revocation}) ` +
                     `and passed every check again when its certificate was uploaded. Restored status: probationary ` +
                     `(probation starts over). Fingerprint: ${parsed.fingerprint_sha256}`
          },
          ...dnsVerifications.map((v, i) => ({
            caId: ca.id, checkType: "dns" as const, target: v.domain, success: v.success,
            details: withEvidence(v.error || "Verification passed on re-upload", dnsEv[i].hash)
          })),
          ...ipVerifications.map((v, i) => ({
            caId: ca.id, checkType: "whois" as const, target: v.ip, success: v.success,
            details: withEvidence(v.error || "Verification passed on re-upload", ipEv[i].hash)
          }))
        ]
      };
    });
  } catch (e) {
    if (e instanceof Conflict) {
      return new Response(JSON.stringify({ error: `CA ${ca.id} can't be re-verified: ${e.message}` }),
        { status: 409, headers });
    }
    throw e;
  }

  return new Response(JSON.stringify({
    success: true,
    message: `CA ${ca.id} passed every check again and is reinstated on probation for ${PROBATIONARY_PERIOD_DAYS} days`,
    reinstated: ca.id,
    fingerprint: parsed.fingerprint_sha512,
    subject: parsed.subject,
    verifications: { dns: dnsVerifications, ip: ipVerifications }
  }), { status: 200, headers: { ...headers, "X-RateLimit-Remaining": String(rateLimitRemaining) } });
}
