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

import { Env, CertificateAuthority } from "../types";
import { PROBATIONARY_CHECK_HOURS, VERIFICATION_MARGIN_MINUTES, ACTIVE_CHECK_HOURS, MAX_CONSECUTIVE_FAILURES } from "../config";
import { appendAuditEntries, AuditEntryFields, recordEvidence, dnsEvidence, rdapEvidence, withEvidence } from "../services";
import { safeDNSLookup } from "../utils";
import { verifyDNSTXT, extractBaseDomain, verifyWHOIS } from "../verification"
import { ensureSchema } from "../db/schema";
import { forEachCA } from "./each-ca";
import { IMMEDIATE_RECHECK } from "./reevaluate-constraints";

/** SQL: a CA is due for its next check (bind: probationary hours, margin, active hours, margin). */
const DUE = `superseded_by IS NULL AND (
      (status = 'probationary' AND datetime(last_check_at, ? || ' hours', ? || ' minutes') <= datetime('now'))
      OR
      (status = 'active' AND datetime(last_check_at, ? || ' hours', ? || ' minutes') <= datetime('now'))
    )`;
const dueParams = () => [
  `${PROBATIONARY_CHECK_HOURS}`, `-${VERIFICATION_MARGIN_MINUTES}`,
  `${ACTIVE_CHECK_HOURS}`, `-${VERIFICATION_MARGIN_MINUTES}`
];

/** CAs checked inline per cron run, without a queue (Workers' subrequest limit). */
export const INLINE_BATCH = 20;
/** CAs queued per cron run when VERIFY_QUEUE is bound; each is checked in its own invocation. */
export const QUEUE_BATCH = 500;

/** A queued check: the CA to verify. */
export interface VerifyMessage { caId: number }

/**
 * Find the CAs due for a check. With the VERIFY_QUEUE binding, each is sent
 * to the queue and checked by its own consumer invocation (queueVerification),
 * so the number of CAs is not bounded by one invocation's subrequest limit.
 * Without it, up to INLINE_BATCH are checked here.
 */
export async function runValidator(env: Env): Promise<void> {
  console.log("Starting periodic verification...");
  const certificates = await env.DB.prepare(`
    SELECT * FROM certificate_authorities
    WHERE ${DUE}
    ORDER BY last_check_at ASC
    LIMIT ?
  `).bind(...dueParams(), env.VERIFY_QUEUE ? QUEUE_BATCH : INLINE_BATCH).all<CertificateAuthority>();

  if (certificates.results.length === 0) {
    console.log("No certificates due for verification");
    return;
  }

  if (env.VERIFY_QUEUE) {
    const messages = certificates.results.map(c => ({ body: { caId: c.id } as VerifyMessage }));
    for (let i = 0; i < messages.length; i += 100) await env.VERIFY_QUEUE.sendBatch(messages.slice(i, i + 100));
    console.log(`Queued ${messages.length} certificate(s) for verification`);
    return;
  }

  console.log(`Verifying ${certificates.results.length} certificate(s)...`);
  await forEachCA("Verification", certificates.results, cert => verifyCertificate(env, cert));
  console.log("Periodic verification complete");
}

/**
 * Check one queued CA. It is re-read and skipped unless still due, so a
 * duplicate message (queued again by a later cron run, or redelivered) does
 * not check it twice.
 */
export async function queueVerification(env: Env, message: VerifyMessage): Promise<void> {
  await ensureSchema(env);   // superseded_by
  const cert = await dueCA(env, message.caId);
  if (!cert) {
    console.log(`CA ${message.caId}: no longer due, skipped`);
    return;
  }
  await verifyCertificate(env, cert);
}

/** The CA, if it is due for a check. */
function dueCA(env: Env, id: number): Promise<CertificateAuthority | null> {
  return env.DB.prepare(`SELECT * FROM certificate_authorities WHERE id = ? AND ${DUE}`)
    .bind(id, ...dueParams()).first<CertificateAuthority>();
}

/**
 * The CA as it is now, if a check begun on `cert` still counts: it is still
 * active or probationary under the same constraints, and nothing else has
 * checked it or scheduled a recheck meanwhile. (Not "is it still due": a
 * promotion during the check lengthens the interval, and would lose the result.)
 */
function stillAsChecked(env: Env, cert: CertificateAuthority): Promise<CertificateAuthority | null> {
  return env.DB.prepare(`
    SELECT * FROM certificate_authorities
    WHERE id = ? AND status IN ('active', 'probationary') AND superseded_by IS NULL
      AND last_check_at = ? AND name_constraints_dns = ? AND name_constraints_ip = ?
  `).bind(cert.id, cert.last_check_at, cert.name_constraints_dns, cert.name_constraints_ip).first<CertificateAuthority>();
}

/** How long past its due time a CA may go unchecked before checkOverdueChecks fails. */
export const OVERDUE_GRACE_HOURS = 2;

/**
 * Fails when a CA is more than OVERDUE_GRACE_HOURS past due. A queued check
 * that keeps throwing is dropped after its retries, and the step that queued
 * it has long succeeded, so without this the CA would leave the trust store
 * after VERIFICATION_STALENESS_HOURS and nothing would say why.
 */
export async function checkOverdueChecks(env: Env): Promise<void> {
  // A CA scheduled for an immediate recheck has been due since the log entry that scheduled it
  const { results } = await env.DB.prepare(`
    SELECT id, status, last_check_at, CASE WHEN last_check_at = ? THEN (
      SELECT MAX(checked_at) FROM verification_log
      WHERE ca_id = certificate_authorities.id AND check_type IN ('constraints_reevaluated', 'certificate_reinstated')
    ) END AS recheck_from
    FROM certificate_authorities WHERE ${DUE} ORDER BY id
  `).bind(IMMEDIATE_RECHECK, ...dueParams())
    .all<{ id: number; status: string; last_check_at: string; recheck_from: string | null }>();

  const late = results.map(ca => {
    const interval = ca.status === 'active' ? ACTIVE_CHECK_HOURS : PROBATIONARY_CHECK_HOURS;
    const due = ca.recheck_from ? Date.parse(ca.recheck_from) : Date.parse(ca.last_check_at) + interval * 3600_000;
    return { id: ca.id, hours: (Date.now() - due) / 3600_000 };
  }).filter(ca => ca.hours > OVERDUE_GRACE_HOURS);
  if (late.length === 0) return;
  const shown = late.slice(0, 5).map(ca => `CA ${ca.id} (${ca.hours.toFixed(1)} hours late)`).join(", ");
  throw new Error(`${late.length} CA(s) not checked on time: ${shown}${late.length > 5 ? ", ..." : ""}`);
}

/**
 * Verify one CA's DNS and RDAP constraints, then log the results and update
 * its row in one batch: a check that fails part-way leaves nothing behind and
 * is simply done again, and a CA is never revoked or expired without its log
 * entry. (Only the evidence is stored as it is collected; a storage failure
 * there must not lose the check.)
 */
async function verifyCertificate(env: Env, cert: CertificateAuthority): Promise<void> {
  const now = new Date().toISOString();
  const name = `Certificate ${cert.fingerprint_sha256.substring(0, 16)}...`;

  if (new Date(cert.not_after) < new Date()) {
    const expired = await appendAuditEntries(env, async () => {
      if (!await stillAsChecked(env, cert)) return null;
      return {
        statements: [
          env.DB.prepare("UPDATE certificate_authorities SET status = 'expired', last_check_at = ? WHERE id = ?").bind(now, cert.id)
        ],
        entries: [{
          caId: cert.id, checkType: 'certificate_expired', target: cert.subject, success: false,
          details: `Certificate expired. Not After: ${cert.not_after}`
        }]
      };
    });
    if (expired.length > 0) console.log(`${name} EXPIRED`);
    return;
  }

  let verificationError: string | null = null;
  const checks: AuditEntryFields[] = [];
  const dnsConstraints = JSON.parse(cert.name_constraints_dns) as string[];
  const ipConstraints = JSON.parse(cert.name_constraints_ip) as string[];

  const uniqueDNS = [...new Set(dnsConstraints.map(dns => extractBaseDomain(dns)))];

  for (const baseDomain of uniqueDNS) {
    // Use safeDNSLookup wrapper for all DNS operations
    const result = await safeDNSLookup(baseDomain, cert.fingerprint_sha512, verifyDNSTXT);

    // A stored constraint that is no longer a valid domain can't be
    // verified, so it counts as a failure (it used to be skipped, leaving
    // the CA trusted for a name nobody checked).
    const target = result.normalizedDomain ?? baseDomain;
    const evidence = result.normalizedDomain
      ? await recordEvidence(env, cert.id, dnsEvidence(result, cert.fingerprint_sha512))
      : null;
    checks.push({ caId: cert.id, checkType: 'dns', target, success: result.success,
      details: withEvidence(result.error || 'Verified', evidence) });

    if (!result.success) verificationError = result.error || "DNS verification failed";
  }

  for (const ipRange of ipConstraints) {
    const result = await verifyWHOIS(ipRange, cert.fingerprint_sha512);
    const evidence = await recordEvidence(env, cert.id, rdapEvidence(result, ipRange, cert.fingerprint_sha512));
    checks.push({ caId: cert.id, checkType: 'whois', target: result.ip ?? ipRange, success: result.success,
      details: withEvidence(result.error || 'Verified', evidence) });

    if (!result.success) verificationError = result.error || "WHOIS verification failed";
  }

  let outcome = "";
  const logged = await appendAuditEntries(env, async () => {
    // Re-read: another run may have checked the CA meanwhile, or the CA may have
    // been revoked, re-enrolled, or given other constraints than those checked
    // here. It then stays due if it still needs a check.
    const row = await stillAsChecked(env, cert);
    if (!row) return null;

    if (verificationError === null) {
      outcome = "verified";
      return {
        statements: [env.DB.prepare(`
          UPDATE certificate_authorities
          SET last_check_at = ?,
              consecutive_failures = 0,
              successful_verification_count = ?
          WHERE id = ?
        `).bind(now, (row.successful_verification_count || 0) + 1, cert.id)],
        entries: checks
      };
    }

    const failures = (row.consecutive_failures || 0) + 1;
    if (failures < MAX_CONSECUTIVE_FAILURES) {
      outcome = `verification failed (${failures}/${MAX_CONSECUTIVE_FAILURES}): ${verificationError}`;
      return {
        statements: [env.DB.prepare(`
          UPDATE certificate_authorities
          SET last_check_at = ?, consecutive_failures = ?
          WHERE id = ?
        `).bind(now, failures, cert.id)],
        entries: checks
      };
    }

    outcome = `REVOKED after ${failures} consecutive failures`;
    return {
      statements: [env.DB.prepare(`
        UPDATE certificate_authorities
        SET status = 'revoked', last_check_at = ?, consecutive_failures = ?
        WHERE id = ?
      `).bind(now, failures, cert.id)],
      entries: [...checks, {
        caId: cert.id, checkType: 'certificate_revoked', target: cert.subject, success: false,
        details: `Certificate revoked after ${failures} consecutive verification failures. Last error: ${verificationError}`
      }]
    };
  });
  console.log(`${name} ${logged.length > 0 ? outcome : "changed while it was being checked; nothing logged"}`);
}
