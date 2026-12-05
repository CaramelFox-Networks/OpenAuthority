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
import { sha256 } from "../utils";

// ============================================================
// DAILY EXPORT TO R2 (docs/BACKUPS.md)
// ============================================================
//
// Once a day, every table is written to BACKUP_BUCKET as gzipped NDJSON
// (backups/<date>/<table>.ndjson.gz, one JSON object per row), and then a
// manifest (backups/<date>/manifest.json) with each table's schema, row
// count and SHA-256, and the indexes. The manifest is written last, so a day with a manifest
// is complete. A run that runs out of time leaves the tables it finished and
// the next cron run carries on with the rest.
//
// This is the off-platform, long-term copy. D1 Time Travel (30 days, point
// in time) is the first thing to restore from; see docs/BACKUPS.md.

export const BACKUP_PREFIX = "backups/";
const PAGE_ROWS = 200;
/** Stop starting new tables after this long, leaving the rest for the next cron run. */
export const BACKUP_TIME_BUDGET_MS = 20_000;

export interface BackupTable { name: string; sql: string; rows: number; bytes: number; sha256: string; key: string }
export interface BackupManifest {
  format: 1;
  date: string;
  completedAt: string;
  /** The log's size and latest checkpoint when the manifest was written (tables are exported one after another, not as one snapshot) */
  treeSize: number;
  latestCheckpointId: number | null;
  tables: BackupTable[];
  /** CREATE INDEX statements, applied after the rows are restored */
  indexes: string[];
}

const dayOf = (now: Date) => now.toISOString().slice(0, 10);

/** The tables to back up, with the SQL that creates them. Cloudflare's and SQLite's own tables are left out. */
export async function backupTables(env: Env): Promise<Array<{ name: string; sql: string }>> {
  const { results } = await env.DB.prepare(`
    SELECT name, sql FROM sqlite_master
    WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name NOT LIKE 'd1_%'
    ORDER BY name
  `).all<{ name: string; sql: string }>();
  return results;
}

/** The SQL that creates the database's indexes, kept in the manifest's schema file. */
async function indexSQL(env: Env): Promise<string[]> {
  const { results } = await env.DB.prepare(`
    SELECT sql FROM sqlite_master
    WHERE type = 'index' AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND tbl_name NOT LIKE '_cf_%'
    ORDER BY name
  `).all<{ sql: string }>();
  return results.map(r => r.sql);
}

const quoteIdent = (name: string) => `"${name.replace(/"/g, '""')}"`;

/** One table as gzipped NDJSON, read a page at a time. */
async function exportTable(env: Env, name: string): Promise<{ rows: number; gz: Uint8Array }> {
  const gzip = new CompressionStream("gzip");
  const writer = gzip.writable.getWriter();
  // Read the compressed output while rows are written, so the stream never backs up.
  const compressed = new Response(gzip.readable).arrayBuffer();
  const encoder = new TextEncoder();
  let rows = 0;
  let after = Number.MIN_SAFE_INTEGER;
  for (;;) {
    const page = await env.DB.prepare(
      `SELECT rowid AS "__rowid", * FROM ${quoteIdent(name)} WHERE rowid > ? ORDER BY rowid LIMIT ${PAGE_ROWS}`
    ).bind(after).all<Record<string, unknown>>();
    for (const row of page.results) {
      after = row.__rowid as number;
      delete row.__rowid;
      await writer.write(encoder.encode(JSON.stringify(row) + "\n"));
      rows++;
    }
    if (page.results.length < PAGE_ROWS) break;
  }
  await writer.close();
  return { rows, gz: new Uint8Array(await compressed) };
}

const hex = (buf: ArrayBuffer) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");

export interface BackupRun { date: string; exported: string[]; complete: boolean; skipped?: "no bucket" | "done today" }

/**
 * Export today's backup, or the rest of it. Does nothing without BACKUP_BUCKET,
 * or once today's manifest exists.
 */
export async function runBackup(env: Env, now = new Date(), budgetMs = BACKUP_TIME_BUDGET_MS): Promise<BackupRun> {
  const date = dayOf(now);
  const bucket = env.BACKUP_BUCKET;
  if (!bucket) return { date, exported: [], complete: false, skipped: "no bucket" };
  const dir = `${BACKUP_PREFIX}${date}/`;
  if (await bucket.head(`${dir}manifest.json`)) return { date, exported: [], complete: true, skipped: "done today" };

  const started = Date.now();
  const exported: string[] = [];
  const tables: BackupTable[] = [];
  for (const t of await backupTables(env)) {
    const key = `${dir}${t.name}.ndjson.gz`;
    const done = await bucket.head(key);
    if (done?.customMetadata?.rows !== undefined) {
      const m = done.customMetadata;
      tables.push({ name: t.name, sql: t.sql, key, rows: Number(m.rows), bytes: done.size, sha256: m.sha256 });
      continue;
    }
    if (Date.now() - started > budgetMs) {
      console.log(`Backup ${date}: out of time, ${exported.length} table(s) exported; the next run continues`);
      return { date, exported, complete: false };
    }
    const { rows, gz } = await exportTable(env, t.name);
    const digest = hex(await crypto.subtle.digest("SHA-256", gz));
    // A put is atomic, and the counts ride along as metadata, so a resumed run can trust a table that is there.
    await bucket.put(key, gz, {
      httpMetadata: { contentType: "application/gzip" },
      customMetadata: { rows: String(rows), sha256: digest }
    });
    tables.push({ name: t.name, sql: t.sql, key, rows, bytes: gz.length, sha256: digest });
    exported.push(t.name);
  }

  const size = await env.DB.prepare("SELECT MAX(idx) AS m FROM merkle_nodes WHERE level = 0").first<{ m: number | null }>();
  const cp = await env.DB.prepare("SELECT id FROM transparency_checkpoints ORDER BY id DESC LIMIT 1").first<{ id: number }>();
  const manifest: BackupManifest = {
    format: 1, date, completedAt: new Date().toISOString(),
    treeSize: size?.m == null ? 0 : size.m + 1, latestCheckpointId: cp?.id ?? null, tables, indexes: await indexSQL(env)
  };
  await bucket.put(`${dir}manifest.json`, JSON.stringify(manifest, null, 2), {
    httpMetadata: { contentType: "application/json" },
    customMetadata: { sha256: await sha256(JSON.stringify(manifest.tables)) }
  });
  console.log(`Backup ${date} complete: ${tables.length} tables, ${tables.reduce((n, t) => n + t.rows, 0)} rows`);
  return { date, exported, complete: true };
}
