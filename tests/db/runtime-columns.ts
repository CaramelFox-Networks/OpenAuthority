import { describe, it, expect } from "vitest";
import { ensureSchema } from "../../src/db/schema";

// Columns the Worker adds itself (ALTER TABLE ... ADD COLUMN), since SQLite has no IF NOT EXISTS for them.

/** A database whose SELECTs of `column` (any column, if not given) fail with `select`. */
function fakeDB(opts: { select?: string; alter?: string; column?: string } = {}) {
  const run: string[] = [];
  const DB = {
    batch: async () => [],
    prepare: (sql: string) => ({
      all: async () => {
        if (opts.select && (!opts.column || sql.includes(` ${opts.column} `))) throw new Error(opts.select);
        return { results: [] };
      },
      run: async () => { run.push(sql); if (opts.alter) throw new Error(opts.alter); return {}; }
    })
  };
  return { env: { DB } as any, run };
}

describe("runtime columns", () => {
  it("are left alone when present", async () => {
    const { env, run } = fakeDB();
    await ensureSchema(env);
    expect(run).toEqual([]);
  });

  it("are added when missing, and a concurrent add is fine", async () => {
    let f = fakeDB({ select: "D1_ERROR: no such column: superseded_by", column: "superseded_by" });
    await ensureSchema(f.env);
    expect(f.run).toEqual(["ALTER TABLE certificate_authorities ADD COLUMN superseded_by INTEGER REFERENCES certificate_authorities(id)"]);
    f = fakeDB({ select: "D1_ERROR: no such column: note", column: "note" });
    await ensureSchema(f.env);
    expect(f.run).toEqual(["ALTER TABLE transparency_checkpoints ADD COLUMN note TEXT"]);
    f = fakeDB({ select: "no such column: superseded_by", alter: "duplicate column name: superseded_by" });
    await expect(ensureSchema(f.env)).resolves.toBeUndefined();
  });

  it("pass on other errors", async () => {
    await expect(ensureSchema(fakeDB({ select: "database is locked" }).env)).rejects.toThrow("database is locked");
    await expect(ensureSchema(fakeDB({ select: "no such column: x", alter: "disk full" }).env)).rejects.toThrow("disk full");
  });
});
