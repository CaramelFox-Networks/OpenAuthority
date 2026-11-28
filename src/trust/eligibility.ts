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
import { TransparencyCheckpoint } from "../merkle/types";
import { createMerkleStore } from "../merkle/store";
import { evaluateEligibility } from "./log-eligibility";
import { checkpointedEntries } from "./release";

// ============================================================
// CERTIFICATE ELIGIBILITY
// ============================================================
//
// Fail closed. A CA is eligible only if the database AND the log agree:
//   - the database row is active, and
//   - its log entries covered by the latest signed checkpoint, evaluated at
//     that checkpoint's time, satisfy evaluateEligibility() (log-eligibility.ts),
//     and the entries the decision rests on are the leaves of the signed tree.
//
// Entries newer than the latest checkpoint don't count yet; the cron job
// checkpoints within one run.

export async function verifyCertificateEligibility(
  env: Env,
  cert: {
    id: number;
    status: string;
    fingerprint_sha256: string;
    not_after?: string;
    created_at?: string;
    successful_verification_count?: number;
  },
  checkpoint?: TransparencyCheckpoint | null
): Promise<{ eligible: boolean; reason?: string }> {
  if (cert.status !== 'active') {
    return { eligible: false, reason: 'Status is not active' };
  }

  const cp = checkpoint ?? await env.DB.prepare(
    "SELECT * FROM transparency_checkpoints ORDER BY id DESC LIMIT 1"
  ).first<TransparencyCheckpoint>();
  if (!cp) return { eligible: false, reason: 'No signed checkpoint yet' };

  let notAfter = cert.not_after;
  if (!notAfter) {
    const row = await env.DB.prepare("SELECT not_after FROM certificate_authorities WHERE id = ?")
      .bind(cert.id).first<{ not_after: string }>();
    notAfter = row?.not_after;
  }
  if (!notAfter) return { eligible: false, reason: 'Certificate not found' };

  const entries = await checkpointedEntries(env, cert.id, cp.tree_size);
  const decision = await evaluateEligibility(
    entries, { fingerprint_sha256: cert.fingerprint_sha256, not_after: notAfter }, new Date(cp.timestamp)
  );
  if (!decision.eligible) return { eligible: false, reason: decision.reason };

  // The rows the decision rests on must be the leaves of the signed tree.
  const store = createMerkleStore(env);
  const ranges = decision.evidence.map(e => ({ start: e.tree_position, size: 1 }));
  const [root, ...leaves] = await store.hashRanges([{ start: 0, size: cp.tree_size }, ...ranges], cp.tree_size);
  if (root !== cp.root_hash) {
    return { eligible: false, reason: 'Stored tree does not reproduce the latest checkpoint' };
  }
  const mismatch = decision.evidence.find((e, i) => leaves[i] !== e.leaf_hash);
  if (mismatch) {
    return { eligible: false, reason: `Log entry at position ${mismatch.tree_position} is not the leaf in the signed tree` };
  }

  return { eligible: true };
}
