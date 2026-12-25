import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "./helpers/d1";
import { makeCA } from "./helpers/certs";
import { appendLeavesStatements, appendLeafStatements, buildMerkleTree, createMerkleStore } from "../src/merkle";
import { checkRateLimit, pruneRateLimits } from "../src/utils/rate-limit";
import { RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_SECONDS } from "../src/config/constants";
import { handleUpload } from "../src/routes/certificates";

// DNS and RDAP are mocked: the upload path's own writes are under test.
vi.mock("../src/verification", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/verification")>();
  return {
    ...real,
    verifyDNSTXT: vi.fn(async (domain: string) => ({
      success: true, domain,
      resolverResults: [
        { resolver: "a", query: domain, success: true, response: "ok" },
        { resolver: "b", query: domain, success: true, response: "ok" }
      ]
    })),
    verifyWHOIS: vi.fn(async (range: string) => ({ success: true, ip: range }))
  };
});

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

const count = (table: string) => (db.raw.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as any).n;
const hex = (i: number) => i.toString(16).padStart(64, "0");

describe("appending several leaves in one batch", () => {
  it("writes exactly the nodes that one-at-a-time appends write", async () => {
    // Every split of 0..40 leaves into a prefix and a batch of up to 20
    for (const before of [0, 1, 3, 7, 8, 13, 16, 31]) {
      for (const batch of [1, 2, 5, 8, 9, 17]) {
        const one = createTestD1(), many = createTestD1();
        for (let i = 0; i < before + batch; i++) {
          await one.batch(await appendLeafStatements({ DB: one } as any, i, hex(i), "t") as any);
        }
        for (let i = 0; i < before; i++) {
          await many.batch(await appendLeafStatements({ DB: many } as any, i, hex(i), "t") as any);
        }
        const leaves = Array.from({ length: batch }, (_, k) => hex(before + k));
        await many.batch(await appendLeavesStatements({ DB: many } as any, before, leaves, "t") as any);

        const nodes = (d: typeof db) => d.raw.prepare("SELECT level, idx, hash FROM merkle_nodes ORDER BY level, idx").all();
        expect(nodes(many), `${before}+${batch}`).toEqual(nodes(one));
        const expected = (await buildMerkleTree(Array.from({ length: before + batch }, (_, i) => hex(i)))).root;
        expect(await createMerkleStore({ DB: many } as any).rootAt(before + batch)).toBe(expected);
      }
    }
  });
});

describe("upload rate limit", () => {
  it("allows the limit and refuses the rest, even when requests arrive together", async () => {
    const results = await Promise.all(Array.from({ length: 20 }, () => checkRateLimit(env, "198.51.100.7")));
    expect(results.filter(r => r.allowed)).toHaveLength(RATE_LIMIT_MAX_REQUESTS);
    expect(results.filter(r => r.allowed).map(r => r.remaining).sort())
      .toEqual(Array.from({ length: RATE_LIMIT_MAX_REQUESTS }, (_, i) => i));
    // Another client is unaffected
    expect((await checkRateLimit(env, "198.51.100.8")).allowed).toBe(true);
  });

  it("counts an IPv6 client by its /64, however the address is written", async () => {
    for (let i = 0; i < RATE_LIMIT_MAX_REQUESTS; i++) await checkRateLimit(env, `2001:db8:1:2::${i.toString(16)}`);
    expect((await checkRateLimit(env, "2001:db8:1:2:ffff:1:2:3")).allowed).toBe(false);
    expect((await checkRateLimit(env, "2001:DB8:1:2::9")).allowed).toBe(false);
    expect((await checkRateLimit(env, "2001:db8:1:3::1")).allowed).toBe(true);
    // Forms the parser doesn't read are counted as they are, not lumped together
    for (let i = 0; i < RATE_LIMIT_MAX_REQUESTS; i++) await checkRateLimit(env, "::ffff:192.0.2.1");
    expect((await checkRateLimit(env, "::ffff:192.0.2.1")).allowed).toBe(false);
    expect((await checkRateLimit(env, "::ffff:192.0.2.2")).allowed).toBe(true);
  });

  it("starts a new window once the old one has ended", async () => {
    const t0 = Date.parse("2026-11-28T00:00:00Z");
    for (let i = 0; i < RATE_LIMIT_MAX_REQUESTS; i++) await checkRateLimit(env, "x", t0);
    expect((await checkRateLimit(env, "x", t0 + (RATE_LIMIT_WINDOW_SECONDS - 1) * 1000)).allowed).toBe(false);
    const next = await checkRateLimit(env, "x", t0 + RATE_LIMIT_WINDOW_SECONDS * 1000);
    expect(next).toEqual({ allowed: true, remaining: RATE_LIMIT_MAX_REQUESTS - 1 });
  });

  it("stores no client addresses and prunes ended windows", async () => {
    const t0 = Date.parse("2026-11-28T00:00:00Z");
    await checkRateLimit(env, "203.0.113.9", t0);
    await checkRateLimit(env, "203.0.113.10", t0 + 1800_000);
    const keys = db.raw.prepare("SELECT key FROM rate_limits").all().map((r: any) => r.key);
    expect(keys.join()).not.toContain("203.0.113");
    await pruneRateLimits(env, t0 + RATE_LIMIT_WINDOW_SECONDS * 1000);
    expect(count("rate_limits")).toBe(1);
  });

  it("creates its table if the migration wasn't applied", async () => {
    db.raw.exec("DROP TABLE rate_limits");
    expect((await checkRateLimit({ DB: db } as any, "x")).allowed).toBe(true);
  });
});

describe("certificate upload", () => {
  async function upload(pem: string, ip = "192.0.2.1") {
    const form = new FormData();
    form.append("certificate", new File([pem], "ca.pem"));
    const req = new Request("https://x/api/upload", { method: "POST", body: form, headers: { "CF-Connecting-IP": ip } });
    return handleUpload(req, env, {});
  }

  it("writes the CA, its evidence and its log entries together", async () => {
    const res = await upload(await makeCA([{ dns: "example.com" }, { dns: "example.org" }], []));
    expect(res.status).toBe(201);
    const log = db.raw.prepare("SELECT ca_id, check_type, target, tree_position, details FROM verification_log ORDER BY tree_position").all() as any[];
    expect(log.map(l => [l.ca_id, l.check_type, l.tree_position])).toEqual([
      [1, "certificate_added", 0], [1, "dns", 1], [1, "dns", 2]
    ]);
    expect(count("verification_evidence")).toBe(2);
    for (const l of log.slice(1)) expect(l.details).toMatch(/\[evidence sha256:[0-9a-f]{64}\]/);

    const leaves = log.map(l => (db.raw.prepare("SELECT leaf_hash FROM verification_log WHERE tree_position = ?").get(l.tree_position) as any).leaf_hash);
    expect(await createMerkleStore(env).rootAt(3)).toBe((await buildMerkleTree(leaves)).root);
  });

  it("writes nothing at all if any part fails", async () => {
    db.raw.exec(`CREATE TRIGGER reject BEFORE INSERT ON verification_evidence
      BEGIN SELECT RAISE(ABORT, 'evidence rejected'); END;`);
    await expect(upload(await makeCA([{ dns: "example.com" }], []))).rejects.toThrow(/evidence rejected/);
    for (const t of ["certificate_authorities", "verification_log", "verification_evidence", "merkle_nodes"]) {
      expect(count(t), t).toBe(0);
    }
  });

  it("never reuses the id of a CA that has log history", async () => {
    // A CA (id 7) that was deleted but is still in the log
    db.raw.exec("PRAGMA foreign_keys = OFF");
    db.raw.prepare(`INSERT INTO verification_log (ca_id, check_type, target, success, details, checked_at, nonce, leaf_hash, tree_position)
      VALUES (7, 'dns', 'old.example', 1, 'x', 't', 'n', ?, 0)`).run(hex(0));
    db.raw.exec("PRAGMA foreign_keys = ON");
    await db.batch(await appendLeafStatements(env, 0, hex(0), "t") as any);
    await upload(await makeCA([{ dns: "example.com" }], []));
    const ids = db.raw.prepare("SELECT DISTINCT ca_id FROM verification_log WHERE tree_position > 0").all().map((r: any) => r.ca_id);
    expect(ids).toEqual([8]);
    expect((db.raw.prepare("SELECT id FROM certificate_authorities").get() as any).id).toBe(8);
  });

  it("accepts one of two simultaneous uploads of the same certificate", async () => {
    const pem = await makeCA([{ dns: "example.com" }], []);
    const statuses = (await Promise.all([upload(pem, "192.0.2.1"), upload(pem, "192.0.2.2")])).map(r => r.status).sort();
    expect(statuses).toEqual([201, 409]);
    expect(count("certificate_authorities")).toBe(1);
    expect(count("verification_log")).toBe(2);
  });

  it("answers 429 once the client is over the limit", async () => {
    const pem = await makeCA([{ dns: "example.com" }], []);
    for (let i = 0; i < RATE_LIMIT_MAX_REQUESTS; i++) await upload(pem);
    expect((await upload(pem)).status).toBe(429);
  });
});
