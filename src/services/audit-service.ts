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
import { computeLeafHash, createMerkleStore, appendLeafStatements } from "../merkle";
import { canonicalizeJSON, generateNonce } from "../utils";
import { sendDiscordNotification } from "../notifications"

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
    const overhead = encoder.encode(canonicalizeJSON(make(""))).length;
    // Escaping can grow a string up to 6x (\u00XX); trim until it fits.
    let budget = MAX_AUDIT_LOG_ENTRY_SIZE - overhead - 3;
    do {
      details = truncateUtf8(fields.details, Math.max(budget, 0)) + "...";
      canonical = canonicalizeJSON(make(details));
      budget -= Math.max(16, encoder.encode(canonical).length - MAX_AUDIT_LOG_ENTRY_SIZE);
    } while (encoder.encode(canonical).length > MAX_AUDIT_LOG_ENTRY_SIZE && budget > 0);
    if (encoder.encode(canonical).length > MAX_AUDIT_LOG_ENTRY_SIZE) {
      throw new Error("Audit log entry cannot be made to fit the leaf size limit");
    }
  }
  return { obj: make(details), canonical, details };
}

function isPositionConflict(e: unknown): boolean {
  const msg = e instanceof Error ? e.message : String(e);
  return /UNIQUE constraint failed|PRIMARY KEY|constraint failed/i.test(msg);
}

export async function createAuditLogEntry(
  env: Env,
  caId: number,
  checkType: AuditEventType,
  target: string,
  success: boolean,
  details: string
): Promise<AppendedEntry> {
  const store = createMerkleStore(env);
  let lastError: unknown;

  for (let attempt = 0; attempt < MAX_APPEND_ATTEMPTS; attempt++) {
    const treePosition = await store.size();
    const checkedAt = new Date().toISOString();
    const nonce = generateNonce();
    const entry = buildEntry({ caId, checkType, target, success, details, checkedAt, nonce, treePosition });
    const leafHash = await computeLeafHash(entry.canonical);

    const statements = [
      env.DB.prepare(`
        INSERT INTO verification_log (
          ca_id, check_type, target, success, details, checked_at,
          nonce, leaf_hash, tree_position
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(caId, checkType, target, success ? 1 : 0, entry.details, checkedAt, nonce, leafHash, treePosition),
      ...await appendLeafStatements(env, treePosition, leafHash, checkedAt)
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

    await sendDiscordNotification(env, checkType, target, success, entry.details);
    return { treePosition, leafHash, checkedAt };
  }

  throw new Error(`Audit log append failed after ${MAX_APPEND_ATTEMPTS} attempts: ${lastError}`);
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
