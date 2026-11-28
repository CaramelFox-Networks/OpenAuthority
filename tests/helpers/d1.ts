/**
 * Minimal Cloudflare D1 stand-in backed by node:sqlite, initialised from the
 * real schema.sql, so jobs can be tested against actual SQL semantics.
 */
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

class Statement {
  constructor(
    private db: DatabaseSync,
    readonly sql: string,
    private params: unknown[] = []
  ) {}

  bind(...params: unknown[]): Statement {
    return new Statement(this.db, this.sql, params);
  }

  private stmt() {
    return this.db.prepare(this.sql);
  }

  async first<T = Record<string, unknown>>(column?: string): Promise<T | null> {
    const row = this.stmt().get(...(this.params as any[])) as any;
    if (!row) return null;
    return (column ? row[column] : { ...row }) as T;
  }

  async all<T = Record<string, unknown>>() {
    const rows = this.stmt().all(...(this.params as any[])).map(r => ({ ...r })) as T[];
    return { results: rows, success: true, meta: {} };
  }

  runSync() {
    const r = this.stmt().run(...(this.params as any[]));
    return {
      success: true,
      results: [],
      meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) }
    };
  }

  async run() {
    return this.runSync();
  }
}

export function createTestD1() {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(resolve(__dirname, "../../schema.sql"), "utf8"));

  const d1 = {
    raw: db,
    prepare: (sql: string) => new Statement(db, sql),
    async batch(statements: Statement[]) {
      db.exec("BEGIN");
      try {
        const out = statements.map(s => s.runSync());
        db.exec("COMMIT");
        return out;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
    withSession() {
      return d1;
    }
  };
  return d1;
}
