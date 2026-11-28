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
import { generateConsistencyProof } from "../merkle";
import { CONSISTENCY_PROOF_VERSION } from "../config";

export interface BackfillResult {
  checked: number;
  written: number;
  /** Checkpoints whose stored roots are not reproducible from the log. */
  rootMismatches: Array<{ id: number; error: string }>;
}

function isCurrentProof(stored: string | null): boolean {
  if (!stored) return false;
  try {
    return JSON.parse(stored)?.proof_version === CONSISTENCY_PROOF_VERSION;
  } catch {
    return false;
  }
}

/**
 * Fill in missing consistency proofs between consecutive checkpoints, and
 * regenerate proofs written by older, non-RFC 6962 compliant generators
 * (anything without the current proof_version).
 *
 * The consistency_proof column is not covered by checkpoint_hash, the STH
 * signature, or the Rekor anchor, so rewriting it does not invalidate any
 * signed or anchored data.
 *
 * A proof is only stored if the roots it was generated from match the roots
 * recorded in BOTH checkpoints. If they don't, the log as currently stored
 * cannot reproduce a previously published tree head — that is an integrity
 * failure, so it is reported and no proof claiming consistency is written.
 */
export async function backfillConsistencyProofs(
  env: Env
): Promise<BackfillResult> {
  const result: BackfillResult = { checked: 0, written: 0, rootMismatches: [] };

  const checkpoints = await env.DB.prepare(`
    SELECT id, tree_size, root_hash, consistency_proof
    FROM transparency_checkpoints
    ORDER BY id ASC
  `).all<{
    id: number;
    tree_size: number;
    root_hash: string;
    consistency_proof: string | null;
  }>();

  const rows = checkpoints.results;
  if (rows.length < 2) {
    return result;
  }

  const pending: number[] = [];
  for (let i = 1; i < rows.length; i++) {
    if (!isCurrentProof(rows[i].consistency_proof)) pending.push(i);
  }

  // Common case: nothing to do. Avoid loading the whole log.
  if (pending.length === 0) {
    return result;
  }

  const entries = await env.DB.prepare(`
    SELECT leaf_hash
    FROM verification_log
    WHERE leaf_hash IS NOT NULL
    ORDER BY tree_position ASC
  `).all<{ leaf_hash: string }>();

  const leafHashes = entries.results.map(e => e.leaf_hash);
  const updates = [];

  for (const i of pending) {
    const current = rows[i];
    const previous = rows[i - 1];
    result.checked++;

    const reportMismatch = (error: string) => {
      result.rootMismatches.push({ id: current.id, error });
      console.error(`[Backfill] checkpoint ${current.id}: ${error}`);
    };

    if (previous.tree_size < 1 || previous.tree_size > current.tree_size) {
      reportMismatch(
        `tree size went from ${previous.tree_size} to ${current.tree_size}; the log is not append-only`
      );
      continue;
    }

    if (current.tree_size > leafHashes.length) {
      reportMismatch(
        `checkpoint tree size ${current.tree_size} exceeds the ${leafHashes.length} leaves in the log`
      );
      continue;
    }

    const proof = await generateConsistencyProof(
      leafHashes,
      previous.tree_size,
      current.tree_size
    );

    if (proof.oldRoot !== previous.root_hash || proof.newRoot !== current.root_hash) {
      reportMismatch(
        `roots recomputed from the log do not match the stored checkpoints ` +
        `(${previous.tree_size}: ${proof.oldRoot.substring(0, 16)}… vs ${String(previous.root_hash).substring(0, 16)}…, ` +
        `${current.tree_size}: ${proof.newRoot.substring(0, 16)}… vs ${String(current.root_hash).substring(0, 16)}…)`
      );
      continue;
    }

    updates.push(
      env.DB.prepare(`
        UPDATE transparency_checkpoints
        SET consistency_proof = ?
        WHERE id = ?
      `).bind(
        JSON.stringify({
          proof_version: CONSISTENCY_PROOF_VERSION,
          from_tree_size: previous.tree_size,
          to_tree_size: current.tree_size,
          proof
        }),
        current.id
      )
    );
  }

  if (updates.length > 0) {
    await env.DB.batch(updates);
    result.written = updates.length;
    console.log(`[Backfill] wrote ${updates.length} consistency proof(s)`);
  }

  return result;
}
