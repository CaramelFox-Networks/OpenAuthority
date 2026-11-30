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
import { createAuditLogEntry, recordEvidence, dnsEvidence, rdapEvidence, withEvidence } from "../services";
import { safeDNSLookup } from "../utils";
import { verifyDNSTXT, extractBaseDomain, verifyWHOIS } from "../verification"
import { ensureSchema } from "../db/schema";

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
  for (const cert of certificates.results) await verifyCertificate(env, cert);
  console.log("Periodic verification complete");
}

/**
 * Check one queued CA. It is re-read and skipped unless still due, so a
 * duplicate message (queued again by a later cron run, or redelivered) does
 * not check it twice.
 */
export async function queueVerification(env: Env, message: VerifyMessage): Promise<void> {
  await ensureSchema(env);   // superseded_by
  const cert = await env.DB.prepare(`SELECT * FROM certificate_authorities WHERE id = ? AND ${DUE}`)
    .bind(message.caId, ...dueParams()).first<CertificateAuthority>();
  if (!cert) {
    console.log(`CA ${message.caId}: no longer due, skipped`);
    return;
  }
  await verifyCertificate(env, cert);
}

/** Verify one CA's DNS and RDAP constraints, log the results, and update its status. */
async function verifyCertificate(env: Env, cert: CertificateAuthority): Promise<void> {
  const now = new Date().toISOString();

  if (new Date(cert.not_after) < new Date()) {
    await env.DB.prepare(`
      UPDATE certificate_authorities 
      SET status = 'expired', last_check_at = ?
      WHERE id = ? AND status != 'expired'
    `).bind(now, cert.id).run();

    await createAuditLogEntry(
      env, 
      cert.id, 
      'certificate_expired', 
      cert.subject, 
      false, 
      `Certificate expired. Not After: ${cert.not_after}`
    );

    console.log(`Certificate ${cert.fingerprint_sha256.substring(0, 16)}... EXPIRED`);
    return;
  }

  let allValid = true;
  let verificationError = "";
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
    await createAuditLogEntry(env, cert.id, 'dns', target, result.success,
      withEvidence(result.error || 'Verified', evidence));

    if (!result.success) {
      allValid = false;
      verificationError = result.error || "DNS verification failed";
    }
  }

  for (const ipRange of ipConstraints) {
    const result = await verifyWHOIS(ipRange, cert.fingerprint_sha512);
    const evidence = await recordEvidence(env, cert.id, rdapEvidence(result, ipRange, cert.fingerprint_sha512));
    await createAuditLogEntry(env, cert.id, 'whois', result.ip ?? ipRange, result.success,
      withEvidence(result.error || 'Verified', evidence));

    if (!result.success) {
      allValid = false;
      verificationError = result.error || "WHOIS verification failed";
    }
  }

  if (!allValid) {
    const currentFailures = (cert.consecutive_failures || 0) + 1;

    if (currentFailures >= MAX_CONSECUTIVE_FAILURES) {
      await env.DB.prepare(`
        UPDATE certificate_authorities 
        SET status = 'revoked', last_check_at = ?, consecutive_failures = ?
        WHERE id = ?
      `).bind(now, currentFailures, cert.id).run();

      await createAuditLogEntry(
        env, 
        cert.id, 
        'certificate_revoked', 
        cert.subject, 
        false, 
        `Certificate revoked after ${currentFailures} consecutive verification failures. Last error: ${verificationError}`
      );

      console.log(`Certificate ${cert.fingerprint_sha256.substring(0, 16)}... REVOKED after ${currentFailures} consecutive failures`);
    } else {
      await env.DB.prepare(`
        UPDATE certificate_authorities 
        SET last_check_at = ?, consecutive_failures = ?
        WHERE id = ?
      `).bind(now, currentFailures, cert.id).run();
      console.log(`Certificate ${cert.fingerprint_sha256.substring(0, 16)}... verification failed (${currentFailures}/${MAX_CONSECUTIVE_FAILURES}): ${verificationError}`);
    }
  } else {
      const newVerificationCount = (cert.successful_verification_count || 0) + 1;

      // Update Verification Count
      await env.DB.prepare(`
        UPDATE certificate_authorities
        SET last_check_at = ?,
            consecutive_failures = 0,
            successful_verification_count = ?
        WHERE id = ?
        `).bind(now, newVerificationCount, cert.id).run();
      }
}
