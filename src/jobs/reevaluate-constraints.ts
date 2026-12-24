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

import { Env } from "../types";
import { parseCertificate } from "../certificate";
import { appendAuditEntries } from "../services";
import { errorMessage } from "../utils/errors";

// ============================================================
// NAME CONSTRAINT RE-EVALUATION
// ============================================================
//
// The stored name_constraints_dns / name_constraints_ip columns are what the
// validator verifies, but they are derived data: the certificate (pem_data)
// is what relying parties actually enforce. This job re-derives constraints
// from the PEM with the current parser and policy, and fails closed when the
// stored state no longer matches.
//
// It exists because earlier versions of the parser:
//   - never parsed iPAddress constraints (permittedIP was always []), so the
//     IP ranges of DNS+IP CAs were never verified; and
//   - accepted CAs that left a whole name type unconstrained (e.g. DNS-only
//     CAs that did not exclude IP addresses).
//
// It runs hourly, before promotion, so it also catches future drift between the
// stored columns and the certificate (e.g. direct database edits).
//
// Outcomes per non-revoked CA:
//   - PEM fails to parse, fails policy, or its fingerprint does not match
//     the stored fingerprint  -> REVOKED (audit: certificate_revoked)
//   - stored constraints differ from the certificate's
//                              -> columns corrected, CA returned to
//                                 probation with its verification count
//                                 reset and scheduled for immediate
//                                 re-verification (audit:
//                                 constraints_reevaluated)
//   - otherwise                -> unchanged
//
// Revoked CAs are also reconsidered, but ONLY when their most recent
// status change was a revocation made by this job (policy revocations, not
// verification failures or expiry) and the certificate is unexpired. If such
// a CA now satisfies the current policy (e.g. after a policy relaxation), it
// is REINSTATED to the status it held before that revocation and scheduled
// for immediate re-verification (audit: certificate_reinstated). If its
// stored constraints are also wrong, it is reinstated to probation instead.
//
// Each change and its log entry are written in one batch, so a CA's status
// never changes without the log saying so. The CA's status is re-read for the
// batch (and, for a correction, its constraints), so two overlapping cron runs
// don't log the same change twice.
//
// Set CONSTRAINT_REEVALUATION_MODE = "report" to log what would change
// without modifying anything.

export interface ConstraintReevaluationResult {
  mode: 'enforce' | 'report';
  checked: number;
  unchanged: number;
  revoked: Array<{ id: number; reason: string }>;
  reprobated: Array<{
    id: number;
    before: { dns: string[]; ip: string[] };
    after: { dns: string[]; ip: string[] };
  }>;
  reinstated: Array<{ id: number; status: 'active' | 'probationary'; revocationEntryId: number }>;
}

/** Prefix of audit details for revocations made by this job; reinstatement keys off it. */
export const REEVALUATION_REVOCATION_PREFIX = 'Certificate revoked on name constraint re-evaluation: ';

/** Forces the validator to pick the CA up on its next run. */
export const IMMEDIATE_RECHECK = '1970-01-01T00:00:00.000Z';

function sameSet(a: string[], b: string[]): boolean {
  const sa = new Set(a);
  const sb = new Set(b);
  return sa.size === sb.size && [...sa].every(x => sb.has(x));
}

function parseStoredList(value: string | null | undefined): string[] | null {
  try {
    const parsed = JSON.parse(value ?? '');
    return Array.isArray(parsed) && parsed.every(x => typeof x === 'string') ? parsed : null;
  } catch {
    return null;
  }
}

/** The CA's status now, or null if it is no longer one of `expected` (or was superseded). */
async function currentStatus(env: Env, id: number, expected: string[]): Promise<string | null> {
  const row = await env.DB.prepare("SELECT status FROM certificate_authorities WHERE id = ? AND superseded_by IS NULL")
    .bind(id).first<{ status: string }>();
  return row && expected.includes(row.status) ? row.status : null;
}

export async function reevaluateStoredConstraints(env: Env): Promise<ConstraintReevaluationResult> {
  const mode = env.CONSTRAINT_REEVALUATION_MODE === 'report' ? 'report' : 'enforce';
  const result: ConstraintReevaluationResult = {
    mode,
    checked: 0,
    unchanged: 0,
    revoked: [],
    reprobated: [],
    reinstated: []
  };

  const cas = await env.DB.prepare(`
    SELECT id, subject, status, pem_data, fingerprint_sha512,
           name_constraints_dns, name_constraints_ip
    FROM certificate_authorities
    WHERE status IN ('active', 'probationary') AND superseded_by IS NULL
    ORDER BY id ASC
  `).all<{
    id: number;
    subject: string;
    status: string;
    pem_data: string;
    fingerprint_sha512: string;
    name_constraints_dns: string;
    name_constraints_ip: string;
  }>();

  for (const ca of cas.results) {
    result.checked++;
    const now = new Date().toISOString();

    // ---- 1. Re-parse the certificate under the current policy ----
    let parsed;
    let failure: string | null = null;
    try {
      parsed = await parseCertificate(ca.pem_data);
      if (parsed.fingerprint_sha512 !== ca.fingerprint_sha512) {
        failure = 'stored certificate does not match its stored SHA-512 fingerprint';
      }
    } catch (e) {
      failure = errorMessage(e);
    }

    if (failure !== null || !parsed) {
      const reason = failure ?? 'certificate could not be parsed';
      result.revoked.push({ id: ca.id, reason });

      if (mode === 'report') {
        console.warn(`[Reevaluate] (report) would revoke CA ${ca.id}: ${reason}`);
        continue;
      }

      await appendAuditEntries(env, async () => {
        const status = await currentStatus(env, ca.id, ['active', 'probationary']);
        if (!status) return null;
        return {
          statements: [env.DB.prepare(`
            UPDATE certificate_authorities
            SET status = 'revoked', last_check_at = ?
            WHERE id = ?
          `).bind(now, ca.id)],
          entries: [{
            caId: ca.id, checkType: 'certificate_revoked', target: ca.subject, success: false,
            details: `${REEVALUATION_REVOCATION_PREFIX}${reason} Previous status: ${status}.`
          }]
        };
      });
      console.warn(`[Reevaluate] revoked CA ${ca.id}: ${reason}`);
      continue;
    }

    // ---- 2. Compare stored constraints with the certificate's ----
    const storedDNS = parseStoredList(ca.name_constraints_dns);
    const storedIP = parseStoredList(ca.name_constraints_ip);
    const actualDNS = parsed.nameConstraints.permittedDNS;
    const actualIP = parsed.nameConstraints.permittedIP;

    if (
      storedDNS !== null && storedIP !== null &&
      sameSet(storedDNS, actualDNS) && sameSet(storedIP, actualIP)
    ) {
      result.unchanged++;
      continue;
    }

    const before = { dns: storedDNS ?? [], ip: storedIP ?? [] };
    const after = { dns: actualDNS, ip: actualIP };
    result.reprobated.push({ id: ca.id, before, after });

    if (mode === 'report') {
      console.warn(
        `[Reevaluate] (report) would correct constraints of CA ${ca.id} and return it to probation: ` +
        `${JSON.stringify(before)} -> ${JSON.stringify(after)}`
      );
      continue;
    }

    // The CA is permitted names that were never verified. Remove it from
    // export (probation), make it re-earn the full verification count for
    // the complete constraint set, and have the validator check it now.
    await appendAuditEntries(env, async () => {
      const status = await currentStatus(env, ca.id, ['active', 'probationary']);
      // Probationary is also what a correction leaves behind: check that it is still to be made
      const uncorrected = status && await env.DB.prepare(
        "SELECT id FROM certificate_authorities WHERE id = ? AND name_constraints_dns = ? AND name_constraints_ip = ?"
      ).bind(ca.id, ca.name_constraints_dns, ca.name_constraints_ip).first();
      if (!uncorrected) return null;
      return {
        statements: [env.DB.prepare(`
          UPDATE certificate_authorities
          SET name_constraints_dns = ?,
              name_constraints_ip = ?,
              status = 'probationary',
              successful_verification_count = 0,
              consecutive_failures = 0,
              last_check_at = ?
          WHERE id = ?
        `).bind(JSON.stringify(actualDNS), JSON.stringify(actualIP), IMMEDIATE_RECHECK, ca.id)],
        entries: [{
          caId: ca.id, checkType: 'constraints_reevaluated', target: ca.subject, success: true,
          details: `Stored name constraints did not match the certificate and were corrected. ` +
            `Previous: ${JSON.stringify(before)}. Certificate: ${JSON.stringify(after)}. ` +
            `Previous status: ${status}. Returned to probation pending verification of all constraints.`
        }]
      };
    });
    console.warn(`[Reevaluate] CA ${ca.id} constraints corrected; returned to probation`);
  }

  await reconsiderPolicyRevocations(env, mode, result);

  if (result.revoked.length || result.reprobated.length || result.reinstated.length) {
    console.log(
      `[Reevaluate] mode=${mode} checked=${result.checked} ` +
      `revoked=${result.revoked.length} reprobated=${result.reprobated.length} ` +
      `reinstated=${result.reinstated.length}`
    );
  }

  return result;
}

/**
 * Reinstate CAs that this job revoked for policy reasons, if they satisfy
 * the current policy. Never touches CAs revoked for verification failures,
 * expired CAs, or CAs whose latest status change was something else.
 */
async function reconsiderPolicyRevocations(
  env: Env,
  mode: 'enforce' | 'report',
  result: ConstraintReevaluationResult
): Promise<void> {
  const revoked = await env.DB.prepare(`
    SELECT id, subject, pem_data, fingerprint_sha512, not_after,
           name_constraints_dns, name_constraints_ip
    FROM certificate_authorities
    WHERE status = 'revoked'
    ORDER BY id ASC
  `).all<{
    id: number;
    subject: string;
    pem_data: string;
    fingerprint_sha512: string;
    not_after: string;
    name_constraints_dns: string;
    name_constraints_ip: string;
  }>();

  for (const ca of revoked.results) {
    // The most recent status-changing event must be a policy revocation by this job.
    const last = await env.DB.prepare(`
      SELECT id, check_type, details
      FROM verification_log
      WHERE ca_id = ?
        AND check_type IN ('certificate_revoked', 'certificate_expired', 'certificate_reinstated')
      ORDER BY id DESC
      LIMIT 1
    `).bind(ca.id).first<{ id: number; check_type: string; details: string | null }>();

    if (
      !last ||
      last.check_type !== 'certificate_revoked' ||
      !(last.details ?? '').startsWith(REEVALUATION_REVOCATION_PREFIX)
    ) {
      continue;
    }

    if (!(new Date(ca.not_after).getTime() > Date.now())) {
      continue;
    }

    let parsed;
    try {
      parsed = await parseCertificate(ca.pem_data);
    } catch {
      continue; // still fails the current policy
    }
    if (parsed.fingerprint_sha512 !== ca.fingerprint_sha512) {
      continue;
    }

    const storedDNS = parseStoredList(ca.name_constraints_dns);
    const storedIP = parseStoredList(ca.name_constraints_ip);
    const constraintsMatch =
      storedDNS !== null && storedIP !== null &&
      sameSet(storedDNS, parsed.nameConstraints.permittedDNS) &&
      sameSet(storedIP, parsed.nameConstraints.permittedIP);

    // Status before the revocation: active iff the latest promotion-relevant
    // event before it was a promotion (a constraints_reevaluated event
    // returns a CA to probation).
    const priorEvent = await env.DB.prepare(`
      SELECT check_type
      FROM verification_log
      WHERE ca_id = ? AND id < ?
        AND check_type IN ('certificate_promoted', 'constraints_reevaluated')
      ORDER BY id DESC
      LIMIT 1
    `).bind(ca.id, last.id).first<{ check_type: string }>();

    const status: 'active' | 'probationary' =
      constraintsMatch && priorEvent?.check_type === 'certificate_promoted'
        ? 'active'
        : 'probationary';

    result.reinstated.push({ id: ca.id, status, revocationEntryId: last.id });

    if (mode === 'report') {
      console.warn(`[Reevaluate] (report) would reinstate CA ${ca.id} as ${status}`);
      continue;
    }

    await appendAuditEntries(env, async () => {
      if (!await currentStatus(env, ca.id, ['revoked'])) return null;
      const update = constraintsMatch
        ? env.DB.prepare(`
            UPDATE certificate_authorities
            SET status = ?, consecutive_failures = 0, last_check_at = ?
            WHERE id = ?
          `).bind(status, IMMEDIATE_RECHECK, ca.id)
        : env.DB.prepare(`
            UPDATE certificate_authorities
            SET status = 'probationary',
                name_constraints_dns = ?,
                name_constraints_ip = ?,
                successful_verification_count = 0,
                consecutive_failures = 0,
                last_check_at = ?
            WHERE id = ?
          `).bind(
            JSON.stringify(parsed.nameConstraints.permittedDNS),
            JSON.stringify(parsed.nameConstraints.permittedIP),
            IMMEDIATE_RECHECK,
            ca.id
          );
      return {
        statements: [update],
        entries: [{
          caId: ca.id, checkType: 'certificate_reinstated', target: ca.subject, success: true,
          details: `Certificate reinstated: it was revoked on name constraint re-evaluation ` +
            `(audit entry ${last.id}) and now satisfies the current name constraint policy. ` +
            `Restored status: ${status}` +
            (constraintsMatch ? '.' : ' (stored constraints corrected; verification count reset).') +
            ` Scheduled for immediate re-verification.`
        }]
      };
    });
    console.warn(`[Reevaluate] reinstated CA ${ca.id} as ${status}`);
  }
}
