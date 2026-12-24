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
//   2. a certificate_added entry names this certificate's SHA-256 fingerprint,
//      no CA id was added twice, and each re-enrollment was from the
//      certificate its predecessor had, which it alone replaced, and the only
//      one of its CA
//   3. replaying status events gives "active"
//   4. at least MIN_SUCCESSFUL_VERIFICATIONS successful dns/whois checks over
//      the CA's whole history (re-enrollment carries them on; the probation
//      period, rule 6, is what actually requires a sustained record)
//   5. every target (domain or IP range) that has passed a check since the
//      certificate was added or last re-enrolled, under the id of the CA it
//      was added as, has passed one within
//      VERIFICATION_STALENESS_HOURS: one domain that stopped verifying makes
//      the CA stale, however recently its other domains passed
//   6. PROBATIONARY_PERIOD_DAYS have passed since certificate_added
//   7. the certificate has not expired
//   8. every DNS name and IP range the certificate permits has passed a check
//      since the entry that named it (checked against the certificate itself,
//      in coverage.ts)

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

/**
 * The parameters of every release. The client, the monitor and verifyRelease
 * insist on exactly these, whatever a release states, so changing one needs a
 * new release format and new verifiers first (docs/PROTOCOL.md §9.2).
 */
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

/** Start of the entry of a revocation by the policy re-evaluation, the only kind that a plain reinstatement undoes (replay). */
export const REEVALUATION_REVOCATION_PREFIX = "Certificate revoked on name constraint re-evaluation: ";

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

const TIME_FORM = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$/;

/**
 * A time as the log writes it, in milliseconds, or NaN. `new Date` also reads
 * other forms, which verifiers would read differently or refuse, and moves a
 * date that doesn't exist (30 February) to one that does.
 */
export function parseTime(text: unknown): number {
  if (typeof text !== "string" || !TIME_FORM.test(text)) return NaN;
  const time = Date.parse(text);
  return !Number.isNaN(time) && new Date(time).toISOString().slice(0, 19) === text.slice(0, 19) ? time : NaN;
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

/** Whether a check passed: true, or the 1 that SQLite stores, and nothing else that is truthy. */
export const isSuccess = (e: Pick<LogEntryRow, "success">) => e.success === true || e.success === 1;

/**
 * The entry that names the CA's present certificate: the last
 * certificate_added or certificate_reenrolled, by position in the log.
 */
export function identityEntry<E extends Pick<LogEntryRow, "check_type" | "tree_position">>(entries: readonly E[]): E | undefined {
  return entries.reduce<E | undefined>((last, e) =>
    (e.check_type === "certificate_added" || e.check_type === "certificate_reenrolled") &&
    e.tree_position > (last?.tree_position ?? -1) ? e : last, undefined);
}

/**
 * Whether a check is one of the CA's present certificate: logged after its
 * identity entry, under the same CA id. (A check under the id of a CA it
 * replaced looked for the replaced certificate.)
 */
export function checksPresentCertificate(
  e: Pick<LogEntryRow, "ca_id" | "tree_position">, identity: Pick<LogEntryRow, "ca_id" | "tree_position">
): boolean {
  return e.tree_position > identity.tree_position && e.ca_id === identity.ca_id;
}

// The certificate an identity entry names stands at the end of its details. The
// CA chose the subject before it, which could name another certificate.
const NAMED = /Fingerprint: (?:([0-9a-f]{64})|([0-9a-f]{16})\.\.\.)(?:\. It was still probationary, so probation starts over)?$/;
/** Entries from before this time can name only the first 16 hex digits of the fingerprint. */
const FULL_FINGERPRINTS_SINCE = Date.parse("2026-12-01T00:00:00Z");

/** Whether an identity entry names this certificate, by its SHA-256 fingerprint. */
export function addedEntryNamesFingerprint(e: Pick<LogEntryRow, "details" | "checked_at">, fingerprintSha256: string): boolean {
  const [, full, start] = NAMED.exec(e.details || "") ?? [];
  const fp = fingerprintSha256.toLowerCase();
  return full !== undefined ? full === fp
    : start !== undefined && start === fp.substring(0, 16) && parseTime(e.checked_at) < FULL_FINGERPRINTS_SINCE;
}

/**
 * Why a re-enrollment can't hand on the history of the CA it says it replaced,
 * or null: the certificate it names has to be the one that CA had by the log
 * (its last certificate_added or certificate_reenrolled before it), and that
 * CA has to be replaced once, by this one. A second successor would inherit the
 * history without what happened to the first, such as its revocation.
 */
function unlinkedReenrollment(entries: LogEntryRow[]): string | null {
  for (const e of entries) {
    if (e.check_type !== "certificate_reenrolled") continue;
    const from = REENROLLED_FROM.exec(e.details || "");
    if (!from) return "A re-enrollment that doesn't name the CA it replaced";
    const before = entries.filter(x => x.ca_id === Number(from[1]) && x.tree_position < e.tree_position);
    const had = identityEntry(before);
    if (!had || !addedEntryNamesFingerprint(had, from[2])) return `Re-enrolled from another certificate than CA ${from[1]} had`;
    const superseded = entries.filter(x => x.ca_id === Number(from[1]) && x.check_type === "certificate_superseded");
    if (superseded.length !== 1 || superseded[0].tree_position > e.tree_position ||
        !(superseded[0].details || "").startsWith(`Superseded by CA ${e.ca_id} `)) {
      return `The log doesn't show CA ${from[1]} replaced once, by CA ${e.ca_id}`;
    }
  }
  return null;
}

/**
 * Why a re-enrolled CA has a history that a re-enrollment can't take over, or
 * null: it was re-enrolled once, and all that befell it before is that it was
 * added (adopted). The replay skips what came before, so a second
 * "reenrolled" entry, or one of a revoked CA, would undo it. And a
 * certificate_added after it would start the CA's status over.
 */
function repeatedEnrollment(entries: LogEntryRow[]): string | null {
  for (const e of entries.filter(e => e.check_type === "certificate_reenrolled")) {
    const own = entries.filter(x => x.ca_id === e.ca_id && x !== e && (STATUS_EVENTS as readonly string[]).includes(x.check_type));
    const before = own.filter(x => x.tree_position < e.tree_position).map(x => x.check_type);
    if (before.length > 1 || (before.length === 1 && before[0] !== "certificate_added") ||
        own.some(x => x.check_type === "certificate_reenrolled" ||
                      (x.check_type === "certificate_added" && x.tree_position > e.tree_position))) {
      return `CA ${e.ca_id} was enrolled more than once, or re-enrolled with a history of its own`;
    }
  }
  return null;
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
 *
 * Nothing but a successor's "reenrolled" entry leaves "superseded". What a
 * revocation took away comes back in one of two ways: a re-verification, which
 * restarts probation, or, if it was the policy re-evaluation that revoked the
 * CA, a reinstatement to at most the status it had.
 */
export function replayStatus(entries: LogEntryRow[]): LogStatus {
  return replay(entries).status;
}

/** replayStatus, and the latest entry that restarted probation (probationRestart). */
function replay(entries: LogEntryRow[]): { status: LogStatus; restart?: LogEntryRow } {
  let restart: LogEntryRow | undefined;
  let status: LogStatus = 'none';
  let beforeSuperseded: LogStatus = 'none';
  let beforeRevoked = 'none' as LogStatus;
  let byPolicy = false;                     // whether nothing but the policy re-evaluation revoked it since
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
      case 'certificate_added': if (status !== 'superseded') status = 'probationary'; break;
      case 'certificate_promoted': if (status === 'probationary') status = 'active'; break;
      case 'constraints_reevaluated': if (status === 'active') status = 'probationary'; break;
      case 'certificate_revoked':
      case 'certificate_expired': {
        const policy = (e.details ?? "").startsWith(REEVALUATION_REVOCATION_PREFIX);
        const ended = e.check_type === 'certificate_revoked' ? 'revoked' : 'expired';
        if (status === 'superseded') { beforeSuperseded = ended; byPolicy = false; break; }
        if (status === 'active' || status === 'probationary') { beforeRevoked = status; byPolicy = true; }
        byPolicy = byPolicy && policy;
        status = ended;
        break;
      }
      case 'certificate_reinstated': {
        const m = /Restored status: (active|probationary)/.exec(e.details || "");
        const reverified = (e.details ?? "").startsWith(REVERIFIED_PREFIX);
        if (status !== 'revoked' || !m || !(reverified || byPolicy)) break;
        status = m[1] === 'active' && beforeRevoked === 'active' && !reverified ? 'active' : 'probationary';
        if (reverified) restart = e;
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
  const identity = identityEntry(sorted);
  const latestPerTarget = new Map<string, LogEntryRow>();
  for (const e of successes) {
    // (one that says nothing of the present certificate must not take the place of one that does)
    if (identity && e.tree_position > identity.tree_position && e.ca_id !== identity.ca_id) continue;
    latestPerTarget.set(`${e.check_type} ${e.target}`, e);
  }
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
    if (Number.isNaN(parseTime(e.checked_at))) {
      return result(false, 'none', `Log entry at position ${e.tree_position} has no readable time`);
    }
  }

  // 2. The log says this certificate was added, or re-enrolled into
  const added = sorted.find(e => e.check_type === 'certificate_added');
  if (!added || !identity) return result(false, 'none', 'No certificate_added entry in the log');
  // A second enrollment under the same id would inherit the first one's probation and checks
  const enrolled = sorted.filter(e => e.check_type === 'certificate_added').map(e => e.ca_id);
  if (new Set(enrolled).size !== enrolled.length) return result(false, 'none', 'A CA id was added twice');
  if (!addedEntryNamesFingerprint(identity, cert.fingerprint_sha256)) {
    return result(false, 'none', `${identity.check_type} entry does not name this certificate`);
  }
  // Each re-enrollment was from the certificate its predecessor had, and the only
  // one: otherwise it would hand that CA's history to a certificate it isn't of
  const unlinked = unlinkedReenrollment(sorted) ?? repeatedEnrollment(sorted);
  if (unlinked !== null) return result(false, 'none', unlinked);

  // 3. Status
  const status = replayStatus(sorted);
  if (status !== 'active') return result(false, status, `Log status is ${status}`);

  // 6. Probation, measured from the log: from certificate_added, or from the
  //    latest restart (probationRestart)
  const restart = probationRestart(sorted);
  const probationStart = restart ?? added;
  const probationEnds = parseTime(probationStart.checked_at) + rules.probationaryPeriodDays * 86400_000;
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
    if (checksPresentCertificate(e, identity)) current.set(`${e.check_type} ${e.target}`, e);
  }
  if (current.size === 0) {
    return result(false, status, `No successful verification since the ${identity.check_type} entry`);
  }
  const stalest = [...current.values()].reduce((a, b) =>
    parseTime(b.checked_at) < parseTime(a.checked_at) ? b : a);
  const age = asOf.getTime() - parseTime(stalest.checked_at);
  if (age > rules.verificationStalenessHours * 3600_000) {
    return result(false, status,
      `Last successful verification too old: ${stalest.checked_at} (${stalest.check_type} ${stalest.target})`);
  }

  // 7. Not expired
  if (!(parseTime(cert.not_after) > asOf.getTime())) {
    return result(false, status, 'Certificate has expired');
  }

  return result(true, status);
}
