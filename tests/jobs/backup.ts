import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { createTestD1 } from "../helpers/d1";
import { insertCA, appendAt } from "../helpers/log";
import { runBackup, backupTables, BackupManifest } from "../../src/jobs/backup";
import { runCron } from "../../src/jobs/cron";
// @ts-expect-error: a plain JavaScript script
import { backupToSQL, sqlValue } from "../../scripts/backup-to-sql.mjs";

/** An in-memory R2 bucket with the calls the backup makes. */
function fakeBucket() {
  const objects = new Map<string, { body: Uint8Array; customMetadata?: Record<string, string>; httpMetadata?: unknown }>();
  return {
    objects,
    async head(key: string) {
      const o = objects.get(key);
      return o ? { key, size: o.body.length, customMetadata: o.customMetadata ?? {} } : null;
    },
    async put(key: string, value: Uint8Array | string, opts: any = {}) {
      const body = typeof value === "string" ? new TextEncoder().encode(value) : new Uint8Array(value);
      objects.set(key, { body, customMetadata: opts.customMetadata, httpMetadata: opts.httpMetadata });
      return { key };
    },
    text(key: string) { return new TextDecoder().decode(objects.get(key)!.body); }
  };
}

let db: ReturnType<typeof createTestD1>;
let bucket: ReturnType<typeof fakeBucket>;
let env: any;
const NOW = new Date("2026-12-05T03:10:00Z");

beforeEach(async () => {
  db = createTestD1();
  bucket = fakeBucket();
  env = { DB: db, BACKUP_BUCKET: bucket };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const ca = await insertCA(db);
  // Enough entries to need several pages, with quotes and newlines to escape
  for (let i = 0; i < 450; i++) {
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "example.com", details: `check ${i}: it's "ok"\nline 2`,
                          checkedAt: new Date(NOW.getTime() - (450 - i) * 60_000) });
  }
  db.raw.prepare(`INSERT INTO transparency_checkpoints (tree_size, root_hash, timestamp, previous_checkpoint_hash, checkpoint_hash)
                  VALUES (450, 'r', ?, 'GENESIS', 'h')`).run(NOW.toISOString());
});
afterEach(() => vi.restoreAllMocks());

const manifestOf = (date = "2026-12-05") => JSON.parse(bucket.text(`backups/${date}/manifest.json`)) as BackupManifest;
const files = (name: string) => bucket.objects.get(`backups/2026-12-05/${name}`)!.body;

describe("daily backup", () => {
  it("does nothing without a bucket", async () => {
    expect(await runBackup({ DB: db } as any, NOW)).toEqual({ date: "2026-12-05", exported: [], complete: false, skipped: "no bucket" });
  });

  it("exports every table, then the manifest, and only once a day", async () => {
    const run = await runBackup(env, NOW);
    expect(run.complete).toBe(true);
    const tables = (await backupTables(env)).map(t => t.name);
    expect(run.exported).toEqual(tables);
    expect(tables).toContain("verification_log");
    expect(tables).not.toContain("sqlite_sequence");

    const m = manifestOf();
    expect(m).toMatchObject({ format: 1, date: "2026-12-05", treeSize: 450, latestCheckpointId: 1 });
    expect(m.tables.find(t => t.name === "verification_log")!.rows).toBe(450);
    expect(m.tables.find(t => t.name === "merkle_nodes")!.rows).toBeGreaterThan(450);
    expect(m.indexes.some(s => /idx_log_tree_position_unique/.test(s))).toBe(true);
    const log = bucket.objects.get("backups/2026-12-05/verification_log.ndjson.gz")!;
    expect(log.customMetadata).toEqual({ rows: "450", sha256: m.tables.find(t => t.name === "verification_log")!.sha256 });

    expect(await runBackup(env, new Date("2026-12-05T23:59:00Z"))).toMatchObject({ complete: true, skipped: "done today" });
    expect((await runBackup(env, new Date("2026-12-06T00:10:00Z"))).complete).toBe(true);
    expect(manifestOf("2026-12-06").date).toBe("2026-12-06");
  });

  it("carries on where a run that ran out of time stopped", async () => {
    const first = await runBackup(env, NOW, -1);   // out of time before the first table
    expect(first).toEqual({ date: "2026-12-05", exported: [], complete: false });
    expect(bucket.objects.size).toBe(0);

    // A finished table is kept and not exported again
    const tables = (await backupTables(env)).map(t => t.name);
    await runBackup(env, NOW, Infinity);
    const before = bucket.objects.get(`backups/2026-12-05/${tables[0]}.ndjson.gz`);
    bucket.objects.delete("backups/2026-12-05/manifest.json");
    bucket.objects.delete(`backups/2026-12-05/${tables[1]}.ndjson.gz`);
    const resumed = await runBackup(env, NOW);
    expect(resumed.exported).toEqual([tables[1]]);
    expect(bucket.objects.get(`backups/2026-12-05/${tables[0]}.ndjson.gz`)).toBe(before);
    expect(manifestOf().tables.map(t => t.name)).toEqual(tables);
  });

  it("restores to the same rows with scripts/backup-to-sql.mjs", async () => {
    await runBackup(env, NOW);
    const sql = backupToSQL(manifestOf(), files);
    const restored = new DatabaseSync(":memory:");
    restored.exec(sql);
    for (const t of await backupTables(env)) {
      const q = `SELECT * FROM "${t.name}" ORDER BY rowid`;
      expect(restored.prepare(q).all()).toEqual(db.raw.prepare(q).all());
    }
    const indexes = (d: DatabaseSync) => d.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name").all();
    expect(indexes(restored)).toEqual(indexes(db.raw));
  });

  it("refuses a backup whose files don't match the manifest", async () => {
    await runBackup(env, NOW);
    const m = manifestOf();
    const log = m.tables.find(t => t.name === "verification_log")!;
    expect(() => backupToSQL({ ...m, tables: [{ ...log, sha256: "0".repeat(64) }] }, files)).toThrow(/doesn't match the manifest/);
    expect(() => backupToSQL({ ...m, tables: [{ ...log, rows: 1 }] }, files)).toThrow(/450 rows, the manifest says 1/);
    expect(() => backupToSQL({ format: 2 }, files)).toThrow(/not a backup manifest/);
  });

  it("writes SQL literals safely", () => {
    expect([null, undefined, 3, 1.5, true, false, "it's"].map(sqlValue)).toEqual(["NULL", "NULL", "3", "1.5", "1", "0", "'it''s'"]);
    expect(() => sqlValue(Infinity)).toThrow(/number/);
    expect(() => sqlValue({})).toThrow(/type object/);
  });

  it("runs as a cron step", async () => {
    await runCron(env);
    expect(bucket.objects.has("backups/" + new Date().toISOString().slice(0, 10) + "/manifest.json")).toBe(true);
    expect(db.raw.prepare("SELECT consecutive_failures FROM cron_status WHERE step = 'backup'").get()).toEqual({ consecutive_failures: 0 });
  });
});
