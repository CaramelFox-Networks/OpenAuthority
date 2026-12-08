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

import { MIN_SUCCESSFUL_VERIFICATIONS, PROBATIONARY_PERIOD_DAYS, VERIFICATION_STALENESS_HOURS } from "../config";
import { computeLeafHash } from "../merkle/tree";
import { canonicalizeJSON } from "../utils/json";

// ============================================================
// ELIGIBILITY, DERIVED FROM THE LOG ALONE
// ============================================================
//
// Whether a CA belongs in the trust store is decided only from its log
// entries that are covered by a signed checkpoint, evaluated at that
// checkpoint's time. The database's status column is not consulted here.
// Given the same log prefix, anyone gets the same answer, which is what lets
// a monitor recompute and check every trust store release.
//
// The rules (also documented in docs/TRUST_STORE_RELEASES.md):
//   1. every entry for the CA has a leaf hash and nonce, and the leaf hash
//      recomputes from the entry
//   2. a certificate_added entry names this certificate's SHA-256 fingerprint
//   3. replaying status events gives "active"
//   4. at least MIN_SUCCESSFUL_VERIFICATIONS successful dns/whois checks over
//      the CA's whole history (re-enrollment carries them on; the probation
//      period, rule 6, is what actually requires a sustained record)
//   5. every target (domain or IP range) that has passed a check since the
//      certificate was added or last re-enrolled has passed one within
//      VERIFICATION_STALENESS_HOURS: one domain that stopped verifying makes
//      the CA stale, however recently its other domains passed
//   6. PROBATIONARY_PERIOD_DAYS have passed since certificate_added
//   7. the certificate has not expired

export interface LogEntryRow {
  id?: number;
  ca_id: number;
  check_type: string;
  target: string;
  success: boolean | number;
  details: string;
  checked_at: string;
  nonce: string | null;
  leaf_hash: string | null;
  tree_position: number;
}

export interface EligibilityRules {
  minSuccessfulVerifications: number;
  probationaryPeriodDays: number;
  verificationStalenessHours: number;
}

export const DEFAULT_RULES: EligibilityRules = {
  minSuccessfulVerifications: MIN_SUCCESSFUL_VERIFICATIONS,
  probationaryPeriodDays: PROBATIONARY_PERIOD_DAYS,
  verificationStalenessHours: VERIFICATION_STALENESS_HOURS
};

export type LogStatus = 'none' | 'probationary' | 'active' | 'revoked' | 'expired' | 'superseded';

export const STATUS_EVENTS = [
  'certificate_added', 'certificate_promoted', 'constraints_reevaluated',
  'certificate_revoked', 'certificate_expired', 'certificate_reinstated',
  'certificate_superseded', 'certificate_reenrolled'
] as const;

/**
 * A re-enrollment entry names the CA it replaces:
 *   "Re-enrolled from CA 12 (fingerprint sha256 <hex>). Subject: ..., Fingerprint: <hex>"
 * A CA's history is its predecessors' entries followed by its own.
 */
export const REENROLLED_FROM = /^Re-enrolled from CA (\d+) \(fingerprint sha256 ([0-9a-f]{64})\)/;

/**
 * Start of a reinstatement entry for a CA revoked for failed checks that
 * passed them all again when its certificate was uploaded. It restarts
 * probation (see probationRestart).
 */
export const REVERIFIED_PREFIX = "Certificate reinstated after a new round of verification";

/**
 * The entry probation runs from (entries in log order, over the CA's whole
 * history): the latest restart (probationRestart), or else the first
 * certificate_added.
 */
export function probationStartEntry(entries: LogEntryRow[]): LogEntryRow | undefined {
  return probationRestart(entries) ?? entries.find(e => e.check_type === 'certificate_added');
}

/**
 * The latest entry that restarted probation, if any (entries in log order):
 *   - a re-verification reinstatement (REVERIFIED_PREFIX), or
 *   - a certificate_reenrolled entry for a CA that was still probationary:
 *     a reissue of a CA that hasn't finished probation starts it over. (An
 *     active CA that re-enrolls stays active.)
 * Probation's 7 days and its successful checks both count from it.
 */
export function probationRestart(entries: LogEntryRow[]): LogEntryRow | undefined {
  return replay(entries).restart;
}

export interface EligibilityResult {
  eligible: boolean;
  reason?: string;
  status: LogStatus;
  successfulVerifications: number;
  /**
   * Entries a client needs to re-check the decision: every status event, and the
   * latest successful check of each target (so each domain's DNSSEC status can
   * be checked against its evidence).
   */
  evidence: LogEntryRow[];
}

/** The canonical JSON an entry's leaf hash commits to. */
export function canonicalEntry(e: LogEntryRow): string {
  return canonicalizeJSON({
    ca_id: e.ca_id,
    check_type: e.check_type,
    target: e.target,
    success: e.success === true || e.success === 1,
    details: e.details,
    checked_at: e.checked_at,
    nonce: e.nonce,
    tree_position: e.tree_position
  });
}

const isSuccess = (e: LogEntryRow) => e.success === true || e.success === 1;

/** True if a certificate_added entry names this fingerprint (full, or the 16-hex prefix older entries used). */
export function addedEntryNamesFingerprint(e: LogEntryRow, fingerprintSha256: string): boolean {
  const fp = fingerprintSha256.toLowerCase();
  const d = (e.details || "").toLowerCase();
  return d.includes(`fingerprint: ${fp}`) || d.includes(`fingerprint: ${fp.substring(0, 16)}...`);
}

/**
 * Replay status events in log order. Over a re-enrolled CA's whole history,
 * the predecessor's "superseded" is followed by the successor's "reenrolled",
 * which carries the status on.
 *
 * A successor can be a CA that was first enrolled on its own (the same
 * certificate uploaded as a new CA by mistake) and then adopted by a
 * re-enrollment. Its status events from before its "reenrolled" entry (its
 * own certificate_added) are replaced by the history it adopted, so they are
 * skipped.
 */
export function replayStatus(entries: LogEntryRow[]): LogStatus {
  return replay(entries).status;
}

/** replayStatus, and the latest entry that restarted probation (probationRestart). */
function replay(entries: LogEntryRow[]): { status: LogStatus; restart?: LogEntryRow } {
  let restart: LogEntryRow | undefined;
  let status: LogStatus = 'none';
  let beforeSuperseded: LogStatus = 'none';
  const reenrolledAt = new Map<number, number>();
  for (const e of entries) {
    if (e.check_type === 'certificate_reenrolled' && e.ca_id != null) reenrolledAt.set(e.ca_id, e.tree_position);
  }
  for (const e of entries) {
    if (e.ca_id != null && e.tree_position < (reenrolledAt.get(e.ca_id) ?? -Infinity)) continue;
    switch (e.check_type) {
      case 'certificate_superseded':
        if (status === 'active' || status === 'probationary') { beforeSuperseded = status; status = 'superseded'; }
        break;
      case 'certificate_reenrolled':
        if (status === 'superseded') {
          status = beforeSuperseded as LogStatus;
          if (status === 'probationary') restart = e;
        }
        break;
      case 'certificate_added': status = 'probationary'; break;
      case 'certificate_promoted': if (status !== 'revoked' && status !== 'expired') status = 'active'; break;
      case 'constraints_reevaluated': if (status !== 'revoked' && status !== 'expired') status = 'probationary'; break;
      case 'certificate_revoked': status = 'revoked'; break;
      case 'certificate_expired': status = 'expired'; break;
      case 'certificate_reinstated': {
        const m = /Restored status: (active|probationary)/.exec(e.details || "");
        if (status === 'revoked' && m) status = m[1] as LogStatus;
        if ((e.details ?? "").startsWith(REVERIFIED_PREFIX)) restart = e;
        break;
      }
    }
  }
  return { status, restart };
}

export async function evaluateEligibility(
  entries: LogEntryRow[],
  cert: { fingerprint_sha256: string; not_after: string },
  asOf: Date,
  rules: EligibilityRules = DEFAULT_RULES
): Promise<EligibilityResult> {
  const sorted = [...entries].sort((a, b) => a.tree_position - b.tree_position);
  const statusEvents = sorted.filter(e => (STATUS_EVENTS as readonly string[]).includes(e.check_type));
  const checks = sorted.filter(e => e.check_type === 'dns' || e.check_type === 'whois');
  const successes = checks.filter(isSuccess);
  const latestPerTarget = new Map<string, LogEntryRow>();
  for (const e of successes) latestPerTarget.set(`${e.check_type} ${e.target}`, e);
  const evidence = [...statusEvents, ...latestPerTarget.values()].sort((a, b) => a.tree_position - b.tree_position);
  const result = (eligible: boolean, status: LogStatus, reason?: string): EligibilityResult =>
    ({ eligible, reason, status, successfulVerifications: successes.length, evidence });

  // 1. Integrity of every entry, not just the important ones
  for (const e of sorted) {
    if (!e.leaf_hash || !e.nonce) {
      return result(false, 'none', `Log entry at position ${e.tree_position} has no leaf hash or nonce`);
    }
    if (await computeLeafHash(canonicalEntry(e)) !== e.leaf_hash) {
      return result(false, 'none', `Log entry at position ${e.tree_position} does not match its leaf hash`);
    }
  }

  // 2. The log says this certificate was added, or re-enrolled into
  const added = sorted.find(e => e.check_type === 'certificate_added');
  if (!added) return result(false, 'none', 'No certificate_added entry in the log');
  const identity = [...sorted].reverse().find(e => e.check_type === 'certificate_added' || e.check_type === 'certificate_reenrolled')!;
  if (!addedEntryNamesFingerprint(identity, cert.fingerprint_sha256)) {
    return result(false, 'none', `${identity.check_type} entry does not name this certificate`);
  }

  // 3. Status
  const status = replayStatus(sorted);
  if (status !== 'active') return result(false, status, `Log status is ${status}`);

  // 6. Probation, measured from the log: from certificate_added, or from the
  //    latest restart (probationRestart)
  const restart = probationRestart(sorted);
  const probationStart = restart ?? added;
  const probationEnds = new Date(probationStart.checked_at).getTime() + rules.probationaryPeriodDays * 86400_000;
  if (asOf.getTime() < probationEnds) {
    return result(false, status, restart
      ? 'Probationary period since its restart has not ended' : 'Probationary period has not ended');
  }

  // 4. Enough successful verifications (since the restart, if any)
  const counted = restart ? successes.filter(e => e.tree_position > restart.tree_position) : successes;
  if (counted.length < rules.minSuccessfulVerifications) {
    return result(false, status, restart
      ? `Insufficient verifications since probation restarted: ${counted.length}/${rules.minSuccessfulVerifications}`
      : `Insufficient verifications: ${counted.length}/${rules.minSuccessfulVerifications}`);
  }

  // 5. Every current target recently verified: the latest success of each
  //    target checked since this certificate's identity entry
  const current = new Map<string, LogEntryRow>();
  for (const e of successes) {
    if (e.tree_position > identity.tree_position) current.set(`${e.check_type} ${e.target}`, e);
  }
  if (current.size === 0) {
    return result(false, status, `No successful verification since the ${identity.check_type} entry`);
  }
  const stalest = [...current.values()].reduce((a, b) =>
    new Date(b.checked_at).getTime() < new Date(a.checked_at).getTime() ? b : a);
  const age = asOf.getTime() - new Date(stalest.checked_at).getTime();
  if (age > rules.verificationStalenessHours * 3600_000) {
    return result(false, status,
      `Last successful verification too old: ${stalest.checked_at} (${stalest.check_type} ${stalest.target})`);
  }

  // 7. Not expired
  if (!(new Date(cert.not_after).getTime() > asOf.getTime())) {
    return result(false, status, 'Certificate has expired');
  }

  return result(true, status);
}
