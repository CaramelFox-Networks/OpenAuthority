import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, appendAt } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { handleTransparencyVerify, handleListCheckpoints, handleGetCheckpoint } from "../../src/routes/transparency";

// Every way the operator's self-check (/api/audit/verify) can fail, each
// produced by the tampering it is meant to catch.

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const ca = await insertCA(db);
  await eligibleHistory(env, ca, new Date(), { checks: 6 });
  await createCheckpoint(env);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const check = async () => (await handleTransparencyVerify(env, {})).json() as Promise<any>;
const sql = (s: string, ...p: any[]) => db.raw.prepare(s).run(...p);
const size = () => (db.raw.prepare("SELECT COUNT(*) AS n FROM verification_log").get() as any).n as number;

describe("self-check", () => {
  it("passes on an untouched log", async () => {
    const r = await check();
    expect(r.valid).toBe(true);
    expect(r.merkleTree).toMatchObject({ valid: true, currentTreeSize: size(), checkpointTreeSize: size(), error: null });
    expect(r.localIntegrity.error).toBeNull();
  });

  it("reports an empty log as valid with nothing to check", async () => {
    env = { DB: createTestD1() };
    const r = await check();
    expect(r.valid).toBe(true);
    expect(r.merkleTree).toMatchObject({ computedRoot: null, expectedRoot: null, checkpointTreeSize: 0 });
  });

  it("catches a gap in tree positions", async () => {
    sql("UPDATE verification_log SET tree_position = 1000 WHERE tree_position = 3");
    const r = await check();
    expect(r.valid).toBe(false);
    expect(r.localIntegrity.error).toMatch(/has position 4 \(expected 3\)/);
    expect(r.localIntegrity.entriesVerified).toBe(3);
  });

  it("catches an entry with no nonce", async () => {
    sql("UPDATE verification_log SET nonce = '' WHERE tree_position = 0");
    expect((await check()).localIntegrity.error).toMatch(/no leaf hash\/nonce/);
  });

  it("catches an edited entry", async () => {
    sql("UPDATE verification_log SET details = 'edited' WHERE tree_position = 2");
    const r = await check();
    expect(r.localIntegrity.error).toMatch(/^Leaf hash mismatch at entry/);
    expect(r.merkleTree.computedRoot).toBeNull();
  });

  it("catches a deleted entry (rows and tree differ in size)", async () => {
    sql("DELETE FROM verification_log WHERE tree_position = ?", size() - 1);
    expect((await check()).localIntegrity.error).toMatch(/rows but the tree has/);
  });

  it("catches a checkpoint whose root the rows don't reproduce", async () => {
    sql("UPDATE transparency_checkpoints SET root_hash = ?", "ab".repeat(32));
    expect((await check()).merkleTree.error).toMatch(/^Log rows do not reproduce checkpoint 1/);
  });

  it("catches a stored tree that differs from the rows", async () => {
    // Every stored node that covers leaf 0
    sql("UPDATE merkle_nodes SET hash = ? WHERE idx = 0", "cd".repeat(32));
    expect((await check()).merkleTree.error).toMatch(/^Stored tree does not reproduce/);
  });

  it("catches rows and tree diverging after the latest checkpoint", async () => {
    const m = size();
    await appendAt(env, { caId: 1, checkType: "dns", target: "example.com", checkedAt: new Date(), details: "Verified" });
    // Every stored node that covers the new leaf (none of them is used for the checkpoint's size)
    sql("UPDATE merkle_nodes SET hash = ? WHERE ((idx + 1) << level) > ?", "ef".repeat(32), m);
    expect((await check()).merkleTree.error).toBe("Log rows and stored tree disagree after the latest checkpoint");
  });

  it("catches a checkpoint hash that doesn't match its contents", async () => {
    sql("UPDATE transparency_checkpoints SET checkpoint_hash = ?", "00".repeat(32));
    expect((await check()).merkleTree.error).toBe("Checkpoint hash does not match its contents");
  });

  it("catches a missing, foreign or unreadable signature", async () => {
    const other = await signingKeys();
    env.SIGNING_PUBLIC_KEY = other.SIGNING_PUBLIC_KEY;
    expect((await check()).merkleTree.error).toMatch(/signature does not verify/);
    env.SIGNING_PUBLIC_KEY = "not base64 !!";
    expect((await check()).merkleTree.error).toMatch(/signature does not verify/);
    sql("UPDATE transparency_checkpoints SET signature = NULL");
    env.SIGNING_PUBLIC_KEY = (await signingKeys()).SIGNING_PUBLIC_KEY;
    expect((await check()).merkleTree.error).toMatch(/signature does not verify/);
  });

  it("skips the signature check when no public key is configured", async () => {
    delete env.SIGNING_PUBLIC_KEY;
    expect((await check()).valid).toBe(true);
  });

  it("checks recent Rekor anchors and reports ones it can't confirm", async () => {
    sql("UPDATE transparency_checkpoints SET rekor_entry_uuid = 'deadbeef'");
    const r = await check();
    expect(r.externalAnchors.rekor).toMatchObject({ verified: 0, total: 1 });
    expect(r.externalAnchors.rekor.results[0]).toMatchObject({
      uuid: "deadbeef", valid: false, searchUrl: "https://search.sigstore.dev/?uuid=deadbeef"
    });
    expect(r.externalAnchors.rekor.results[0].error).toBeTruthy();
  });
});

describe("checkpoint listing", () => {
  it("parses stored proofs and anchors, tolerating missing ones", async () => {
    await appendAt(env, { caId: 1, checkType: "dns", target: "example.com", checkedAt: new Date(), details: "Verified" });
    await createCheckpoint(env);
    sql("UPDATE transparency_checkpoints SET external_anchors = NULL WHERE id = 1");
    const list = await (await handleListCheckpoints(env, {}, 1, 10)).json() as any;
    expect(list.checkpoints[0].consistency_proof.proof_version).toBeDefined();
    expect(list.checkpoints[1].consistency_proof).toBeNull();
    expect(list.checkpoints[1].external_anchors).toEqual([]);
    expect((await (await handleGetCheckpoint(env, "1", {})).json() as any).external_anchors).toEqual([]);
  });

  it("pages an empty list", async () => {
    const list = await (await handleListCheckpoints({ DB: createTestD1() } as any, {}, 1, 10)).json() as any;
    expect(list.pagination).toMatchObject({ total: 0, totalPages: 0 });
  });
});
