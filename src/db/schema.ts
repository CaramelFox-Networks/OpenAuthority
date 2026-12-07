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
// Nor is the UNIQUE(previous_checkpoint_hash) index (migration 0007), for the
// same reason; createCheckpoint inserts only if no checkpoint chains from the
// same previous one, so the chain can't fork without it either.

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

/**
 * Columns added to existing tables. SQLite has no "ADD COLUMN IF NOT EXISTS",
 * so each is added only when reading it fails, and there is no migration
 * file for them: a migration would fail on a database the Worker had already
 * updated. schema.sql has them for new installs.
 */
export const RUNTIME_COLUMNS: ReadonlyArray<{ table: string; column: string; definition: string }> = [
  // certificate re-enrollment (src/routes/reenroll.ts): the CA that replaced this one
  { table: "certificate_authorities", column: "superseded_by", definition: "INTEGER REFERENCES certificate_authorities(id)" },
  // the checkpoint as a C2SP signed note, for the tlog mirror (src/merkle/note.ts)
  { table: "transparency_checkpoints", column: "note", definition: "TEXT" },
  // hybrid signatures (src/crypto/log-keys.ts): JSON {"ed25519": base64, "ml-dsa-65": base64}
  { table: "transparency_checkpoints", column: "signatures", definition: "TEXT" },
  { table: "trust_store_releases", column: "signatures", definition: "TEXT" }
];

async function ensureColumns(env: Env): Promise<void> {
  for (const c of RUNTIME_COLUMNS) {
    try {
      await env.DB.prepare(`SELECT ${c.column} FROM ${c.table} LIMIT 0`).all();
    } catch (e) {
      if (!/no such column/i.test(String(e))) throw e;
      try {
        await env.DB.prepare(`ALTER TABLE ${c.table} ADD COLUMN ${c.column} ${c.definition}`).run();
      } catch (e2) {
        if (!/duplicate column/i.test(String(e2))) throw e2;   // added concurrently
      }
    }
  }
}

/** Create any missing runtime tables and columns. Cheap after the first call per database binding. */
export async function ensureSchema(env: Env): Promise<void> {
  if (ensured.has(env.DB)) return;
  await env.DB.batch(RUNTIME_SCHEMA.map(sql => env.DB.prepare(sql)));
  await ensureColumns(env);
  ensured.add(env.DB);
}
