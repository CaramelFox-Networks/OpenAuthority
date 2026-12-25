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

import { Env, AuditEventType } from "../types";
import { MAX_AUDIT_LOG_ENTRY_SIZE } from "../config"
import { computeLeafHash, createMerkleStore, appendLeavesStatements } from "../merkle";
import { canonicalizeJSON, generateNonce, errorMessage } from "../utils";
import { sendDiscordNotifications } from "../notifications"

// ============================================================
// AUDIT LOG APPEND
// ============================================================
//
// An entry's leaf hash commits to its tree position, so the position must be
// chosen before hashing. Appends are optimistic: read the current size, build
// the entry for that position, and write the log row, the leaf and every
// subtree it completes in ONE D1 batch (a transaction). If another writer
// took the position first, the batch fails on the UNIQUE tree_position index
// or the merkle_nodes primary key, rolls back entirely, and is retried.
//
// Checkpoints are created by the cron job, not on the request path.

const MAX_APPEND_ATTEMPTS = 6;

export interface AppendedEntry {
  treePosition: number;
  leafHash: string;
  checkedAt: string;
}

/** Truncate to at most `maxBytes` of UTF-8 without splitting a character. */
export function truncateUtf8(text: string, maxBytes: number): string {
  const encoder = new TextEncoder();
  if (encoder.encode(text).length <= maxBytes) return text;
  let bytes = 0;
  let out = "";
  for (const ch of text) {
    const n = encoder.encode(ch).length;
    if (bytes + n > maxBytes) break;
    bytes += n;
    out += ch;
  }
  return out;
}

/** The canonical entry, with details trimmed so the whole entry fits the leaf size limit. */
export function buildEntry(fields: {
  caId: number; checkType: AuditEventType; target: string; success: boolean; details: string;
  checkedAt: string; nonce: string; treePosition: number;
}): { obj: Record<string, unknown>; canonical: string; details: string } {
  const make = (details: string) => ({
    ca_id: fields.caId,
    check_type: fields.checkType,
    target: fields.target,
    success: fields.success,
    details,
    checked_at: fields.checkedAt,
    nonce: fields.nonce,
    tree_position: fields.treePosition
  });
  const encoder = new TextEncoder();
  let details = fields.details;
  let canonical = canonicalizeJSON(make(details));
  if (encoder.encode(canonical).length > MAX_AUDIT_LOG_ENTRY_SIZE) {
    // Keep the longest prefix that fits. Escaping can grow text up to 6x
    // (\u00XX), so search on the prefix length rather than estimating it.
    const fits = (b: number) => {
      const d = truncateUtf8(fields.details, b) + "...";
      const c = canonicalizeJSON(make(d));
      return encoder.encode(c).length <= MAX_AUDIT_LOG_ENTRY_SIZE ? { d, c } : null;
    };
    let best = fits(0);
    if (!best) {
      throw new Error("Audit log entry cannot be made to fit the leaf size limit");
    }
    let lo = 0, hi = MAX_AUDIT_LOG_ENTRY_SIZE;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      const r = fits(mid);
      if (r) { best = r; lo = mid; } else { hi = mid - 1; }
    }
    details = best.d;
    canonical = best.c;
  }
  return { obj: make(details), canonical, details };
}

function isPositionConflict(e: unknown): boolean {
  const msg = errorMessage(e);
  return /UNIQUE constraint failed|PRIMARY KEY|constraint failed/i.test(msg);
}

export interface AuditEntryFields {
  caId: number;
  checkType: AuditEventType;
  target: string;
  success: boolean;
  details: string;
}

/**
 * What one append attempt writes besides the log entries: statements run
 * first in the same batch (e.g. the row the entries are about), and the
 * entries themselves. Called again on every retry, so it can re-read state,
 * and returns null when there is nothing (left) to write.
 *
 * The tree size is read before the plan runs, so a plan that re-reads a CA's
 * row can rely on what it sees: every status change is written in the same
 * batch as its log entry, so one made after the re-read has also taken this
 * append's position, which then fails and plans again.
 */
export type AppendPlan = () => Promise<{ statements: D1PreparedStatement[]; entries: AuditEntryFields[] } | null>;

/**
 * Append entries at consecutive tree positions, together with the plan's own
 * statements, in one D1 batch: either all of it is written or none of it.
 * Returns the entries appended: none if the plan was null.
 */
export async function appendAuditEntries(env: Env, plan: AppendPlan): Promise<AppendedEntry[]> {
  const store = createMerkleStore(env);
  let lastError: unknown;

  for (let attempt = 0; attempt < MAX_APPEND_ATTEMPTS; attempt++) {
    const start = await store.size();
    const planned = await plan();
    if (!planned) return [];
    const { statements: own, entries: fields } = planned;
    const checkedAt = new Date().toISOString();

    const built = await Promise.all(fields.map(async (f, i) => {
      const nonce = generateNonce();
      const entry = buildEntry({ ...f, checkedAt, nonce, treePosition: start + i });
      return { f, nonce, entry, leafHash: await computeLeafHash(entry.canonical), treePosition: start + i };
    }));

    const statements = [
      ...own,
      ...built.map(b => env.DB.prepare(`
        INSERT INTO verification_log (
          ca_id, check_type, target, success, details, checked_at,
          nonce, leaf_hash, tree_position
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(b.f.caId, b.f.checkType, b.f.target, b.f.success ? 1 : 0, b.entry.details, checkedAt,
              b.nonce, b.leafHash, b.treePosition)),
      ...await appendLeavesStatements(env, start, built.map(b => b.leafHash), checkedAt)
    ];

    try {
      await env.DB.batch(statements);
    } catch (e) {
      lastError = e;
      if (isPositionConflict(e)) {
        // Another writer appended first; back off briefly and retry at the new size.
        await new Promise(r => setTimeout(r, 10 * (attempt + 1) + Math.random() * 20));
        continue;
      }
      throw e;
    }

    await sendDiscordNotifications(env, built.map(b => ({
      caId: b.f.caId, checkType: b.f.checkType, target: b.f.target, success: b.f.success,
      details: b.entry.details, treePosition: b.treePosition
    })));
    return built.map(b => ({ treePosition: b.treePosition, leafHash: b.leafHash, checkedAt }));
  }

  throw new Error(`Audit log append failed after ${MAX_APPEND_ATTEMPTS} attempts: ${lastError}`);
}

export async function createAuditLogEntry(
  env: Env,
  caId: number,
  checkType: AuditEventType,
  target: string,
  success: boolean,
  details: string
): Promise<AppendedEntry> {
  const [appended] = await appendAuditEntries(env, async () => ({
    statements: [],
    entries: [{ caId, checkType, target, success, details }]
  }));
  return appended;
}

export function buildVerificationSummary(
  localValid: boolean,
  checkpointValid: boolean,
  entriesVerified: number,
  totalEntries: number,
  externalVerifications: Array<{ type: string; valid: boolean; error?: string }>,
  checkpointError?: string
): string {
  const rekorResults = externalVerifications.filter(v => v.type === 'rekor');
  const rekorValid = rekorResults.filter(v => v.valid).length;
  const rekorTotal = rekorResults.length;

  if (!localValid) {
    return "FAILED: Local audit log integrity check failed. Entries may have been tampered with.";
  }
  if (!checkpointValid) {
    return `FAILED: ${checkpointError || "Merkle tree root does not match latest checkpoint."}`;
  }
  if (rekorTotal > 0 && rekorValid === 0) {
    return `WARNING: ${entriesVerified} local entries verified, but Rekor anchors could not be validated.`;
  }
  if (rekorTotal === 0) {
    return `VERIFIED: ${entriesVerified}/${totalEntries} entries validated. Merkle root matches checkpoint. No external anchors to verify.`;
  }

  return `VERIFIED: ${entriesVerified}/${totalEntries} entries validated. Merkle root matches checkpoint. ${rekorValid}/${rekorTotal} Rekor anchors confirmed.`;
}
