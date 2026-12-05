#!/usr/bin/env node
// OpenAuthority — SPDX-License-Identifier: AGPL-3.0-or-later
//
// Turn one day of the R2 backup (src/jobs/backup.ts) into a SQL file for
// `wrangler d1 execute`. See docs/BACKUPS.md.
//
//   node scripts/backup-to-sql.mjs <directory with manifest.json and *.ndjson.gz> > restore.sql
//
// Every table file is checked against the SHA-256 and row count in the
// manifest first; nothing is written if any of them differs.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { pathToFileURL } from "node:url";

const ident = name => `"${String(name).replace(/"/g, '""')}"`;

export function sqlValue(v) {
  if (v === null || v === undefined) return "NULL";
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error(`can't restore the number ${v}`);
    return String(v);
  }
  if (typeof v === "boolean") return v ? "1" : "0";
  if (typeof v === "string") return `'${v.replace(/'/g, "''")}'`;
  throw new Error(`can't restore a value of type ${typeof v}`);
}

/** The SQL that recreates the backed-up tables and their rows, from the manifest and each table's file contents. */
export function backupToSQL(manifest, readFile, rowsPerInsert = 50) {
  if (manifest?.format !== 1 || !Array.isArray(manifest.tables)) throw new Error("not a backup manifest (format 1)");
  const out = [`-- OpenAuthority backup ${manifest.date}: ${manifest.tables.length} tables, tree size ${manifest.treeSize}`];
  for (const t of manifest.tables) {
    const gz = readFile(t.key.split("/").pop());
    const digest = createHash("sha256").update(gz).digest("hex");
    if (digest !== t.sha256) throw new Error(`${t.name}: SHA-256 ${digest} doesn't match the manifest's ${t.sha256}`);
    const rows = gunzipSync(gz).toString("utf8").split("\n").filter(Boolean).map(line => JSON.parse(line));
    if (rows.length !== t.rows) throw new Error(`${t.name}: ${rows.length} rows, the manifest says ${t.rows}`);

    out.push("", `${t.sql.replace(/^CREATE TABLE (?!IF NOT EXISTS)/i, "CREATE TABLE IF NOT EXISTS ")};`);
    for (let i = 0; i < rows.length; i += rowsPerInsert) {
      const chunk = rows.slice(i, i + rowsPerInsert);
      const columns = Object.keys(chunk[0]);
      out.push(`INSERT INTO ${ident(t.name)} (${columns.map(ident).join(", ")}) VALUES\n` +
        chunk.map(r => `  (${columns.map(c => sqlValue(r[c])).join(", ")})`).join(",\n") + ";");
    }
  }
  out.push("", ...(manifest.indexes ?? []).map(sql => `${sql};`));
  return out.join("\n") + "\n";
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const dir = process.argv[2];
  if (!dir) {
    console.error("usage: node scripts/backup-to-sql.mjs <backup directory> > restore.sql");
    process.exit(2);
  }
  const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
  process.stdout.write(backupToSQL(manifest, name => readFileSync(join(dir, name))));
}
