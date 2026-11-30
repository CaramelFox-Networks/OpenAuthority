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

// ============================================================
// RUNTIME SCHEMA SELF-HEAL
// ============================================================
//
// The tables added by migrations 0002 to 0006 are pure additions that the
// Worker can create itself, so a deploy never depends on someone having run
// the migrations first (on 2026-11-28 a migration that didn't apply cleanly
// took exports down for two hours). Every statement is idempotent and
// deliberately free of SQL comments. The statements must match
// migrations/0002 to 0006; a test enforces that.
//
// The UNIQUE(tree_position) index (migration 0001) is not created here: it
// fails if the log already has duplicate positions, which needs a human.
// Appends stay safe without it (the merkle_nodes primary key also guards).

export const RUNTIME_SCHEMA: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS trust_store_releases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  checkpoint_id INTEGER NOT NULL UNIQUE REFERENCES transparency_checkpoints(id),
  manifest TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  signature TEXT,
  certificate_count INTEGER NOT NULL,
  excluded TEXT,
  created_at TEXT NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS trust_store_release_certificates (
  release_id INTEGER NOT NULL REFERENCES trust_store_releases(id),
  fingerprint_sha256 TEXT NOT NULL,
  evidence TEXT NOT NULL,
  PRIMARY KEY (release_id, fingerprint_sha256)
)`,
  `CREATE TABLE IF NOT EXISTS verification_evidence (
  sha256 TEXT PRIMARY KEY,
  ca_id INTEGER NOT NULL REFERENCES certificate_authorities(id),
  kind TEXT NOT NULL,
  target TEXT NOT NULL,
  captured_at TEXT NOT NULL,
  content TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_evidence_ca ON verification_evidence(ca_id, captured_at)`,
  `CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS cron_status (
  step TEXT PRIMARY KEY,
  last_run_at TEXT NOT NULL,
  last_success_at TEXT,
  last_error TEXT,
  consecutive_failures INTEGER NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_log_ca_success ON verification_log(ca_id, success, check_type, checked_at)`
];

const ensured = new WeakSet<object>();

/** Create any missing runtime tables. Cheap after the first call per database binding. */
export async function ensureSchema(env: Env): Promise<void> {
  if (ensured.has(env.DB)) return;
  await env.DB.batch(RUNTIME_SCHEMA.map(sql => env.DB.prepare(sql)));
  ensured.add(env.DB);
}
