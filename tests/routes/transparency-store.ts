import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { buildMerkleTree } from "../../src/merkle/tree";
import { generateConsistencyProof } from "../../src/merkle/consistency";
import { handleTransparencyRoutes, handleTransparencyVerify } from "../../src/routes/transparency";
import { handleAuditRoutes } from "../../src/routes/audit";

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const ca = await insertCA(db);
  await eligibleHistory(env, ca);
  await createCheckpoint(env);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const get = async (path: string) => (await handleTransparencyRoutes(new Request(`https://x${path}`), env, {}))!;
const leaves = () => (db.raw.prepare("SELECT leaf_hash FROM verification_log ORDER BY tree_position").all() as any[]).map(r => r.leaf_hash);

describe("GET /api/transparency/consistency (from the store)", () => {
  it("returns the RFC 6962 proof without loading the log", async () => {
    const l = leaves();
    const spy = vi.spyOn(db, "prepare");
    const res = await get(`/api/transparency/consistency?oldSize=8&newSize=${l.length}`);
    expect(res.status).toBe(200);
    expect(spy.mock.calls.some(([sql]) => /verification_log/.test(sql))).toBe(false);
    const body = await res.json();
    expect(body.proof).toEqual(await generateConsistencyProof(l, 8, l.length));
    expect(res.headers.get("Cache-Control")).toMatch(/immutable/);
  });

  it("handles equal sizes and rejects bad ones", async () => {
    const n = leaves().length;
    const eq = await (await get(`/api/transparency/consistency?oldSize=${n}&newSize=${n}`)).json();
    expect(eq.proof.proof).toEqual([]);
    for (const q of ["oldSize=0&newSize=3", "oldSize=5&newSize=3", "oldSize=abc&newSize=3", `oldSize=1&newSize=${n + 1}`]) {
      expect((await get(`/api/transparency/consistency?${q}`)).status).toBe(400);
    }
  });
});

describe("self-check (/api/audit/verify)", () => {
  it("passes on a consistent log", async () => {
    const body = await (await handleTransparencyVerify(env, {})).json();
    expect(body.valid).toBe(true);
    expect(body.merkleTree.computedRoot).toBe((await buildMerkleTree(leaves())).root);
  });

  it("catches log rows that no longer match the tree (it used to miss this)", async () => {
    // Rewrite a row AND its leaf hash consistently; the tree still has the original leaf.
    const row = db.raw.prepare("SELECT * FROM verification_log WHERE tree_position = 2").get() as any;
    const { canonicalEntry } = await import("../../src/trust/log-eligibility");
    const { computeLeafHash } = await import("../../src/merkle/tree");
    const forged = { ...row, details: "forged" };
    db.raw.prepare("UPDATE verification_log SET details = ?, leaf_hash = ? WHERE tree_position = 2")
      .run(forged.details, await computeLeafHash(canonicalEntry(forged)));
    const body = await (await handleTransparencyVerify(env, {})).json();
    expect(body.localIntegrity.valid).toBe(true);
    expect(body.merkleTree.valid).toBe(false);
    expect(body.merkleTree.error).toMatch(/rows do not reproduce/);
  });

  it("checks the latest checkpoint's signature", async () => {
    db.raw.prepare("UPDATE transparency_checkpoints SET signature = ?").run(btoa("x".repeat(64)));
    const body = await (await handleTransparencyVerify(env, {})).json();
    expect(body.merkleTree.error).toMatch(/signature/);
  });
});

describe("audit export", () => {
  it("serves the full log with the store's root", async () => {
    const res = await handleAuditRoutes(new Request("https://x/api/audit/export?format=json"), env, {});
    const body = await res!.json();
    expect(body.merkle_tree).toEqual({ root: (await buildMerkleTree(leaves())).root, size: leaves().length });
  });
});
