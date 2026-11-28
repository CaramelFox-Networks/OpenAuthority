import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { appendAt, insertCA, signingKeys, HOUR } from "../helpers/log";
import {
  createCheckpoint, createSignedTreeHead, getLatestTreeHead, checkpointAsTreeHead, shouldCreateCheckpoint
} from "../../src/merkle/checkpoints";
import { runCheckpointMaintenance } from "../../src/jobs/checkpoints";
import { createIncrementalMerkleTree } from "../../src/merkle/incremental";
import { getInclusionProofForEntry, verifyInclusionProof, generateInclusionProof } from "../../src/merkle/inclusion";
import { buildMerkleTree } from "../../src/merkle/tree";
import { CHECKPOINT_INTERVAL_ENTRIES, MAX_PROOF_SIBLINGS } from "../../src/config/constants";
import { submitToRekor, createRFC3161Timestamp } from "../../src/rekor";

vi.mock("../../src/rekor", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/rekor")>();
  return { ...real, submitToRekor: vi.fn(async () => null), createRFC3161Timestamp: vi.fn(async () => null) };
});

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  vi.mocked(submitToRekor).mockReset().mockResolvedValue(null);
  vi.mocked(createRFC3161Timestamp).mockReset().mockResolvedValue(null);
  await insertCA(db);
});
afterEach(() => vi.restoreAllMocks());

const entries = async (n: number, at = new Date()) => {
  for (let i = 0; i < n; i++) await appendAt(env, { caId: 1, checkType: "dns", target: "example.com", checkedAt: at, details: "Verified" });
};
const checkpoints = () => db.raw.prepare("SELECT * FROM transparency_checkpoints ORDER BY id").all() as any[];

describe("signed tree heads", () => {
  it("are unsigned (with a warning) when no key is configured", async () => {
    const sth = await createSignedTreeHead({ DB: db } as any, 3, "ab".repeat(32));
    expect(sth.signature).toBeUndefined();
    expect(sth.previousSTH).toBe("GENESIS");
    expect(console.warn).toHaveBeenCalled();
  });

  it("are signed with the log key when one is configured", async () => {
    const sth = await createSignedTreeHead(env, 3, "ab".repeat(32), "prev", "2026-01-01T00:00:00.000Z");
    expect(sth).toMatchObject({ previousSTH: "prev", timestamp: "2026-01-01T00:00:00.000Z", signatureAlgorithm: "ECDSA-P256-SHA256" });
    expect(sth.signature).toMatch(/^[A-Za-z0-9+/]+=*$/);
  });

  it("are published only as checkpoints", async () => {
    expect(await getLatestTreeHead(env)).toBeNull();
    await entries(2);
    await createCheckpoint(env);
    expect(await getLatestTreeHead(env)).toMatchObject({ treeSize: 2, checkpointId: 1, signatureAlgorithm: "ECDSA-P256-SHA256" });
    const unsigned = checkpointAsTreeHead({ ...checkpoints()[0], signature: null });
    expect(unsigned.signature).toBeUndefined();
    expect(unsigned.signatureAlgorithm).toBeUndefined();
  });
});

describe("createCheckpoint", () => {
  it("does nothing for an empty log or when nothing is new", async () => {
    expect(await createCheckpoint(env)).toBeNull();
    await entries(1);
    expect(await createCheckpoint(env)).not.toBeNull();
    expect(await createCheckpoint(env)).toBeNull();
    expect(checkpoints()).toHaveLength(1);
  });

  it("chains checkpoints and records the root", async () => {
    await entries(3);
    const first = (await createCheckpoint(env))!;
    expect(first.previous_checkpoint_hash).toBe("GENESIS");
    expect(first.consistency_proof).toBeNull();
    await entries(2);
    const second = (await createCheckpoint(env))!;
    expect(second.previous_checkpoint_hash).toBe(first.checkpoint_hash);
    const leaves = (db.raw.prepare("SELECT leaf_hash FROM verification_log ORDER BY tree_position").all() as any[]).map(r => r.leaf_hash);
    expect(second.root_hash).toBe((await buildMerkleTree(leaves)).root);
  });

  it("records Rekor and RFC 3161 anchors when they succeed", async () => {
    vi.mocked(submitToRekor).mockResolvedValue({
      uuid: "u1", logIndex: 42, integratedTime: 1_800_000_000, inclusionProof: { hashes: [] }, submittedBody: "body"
    } as any);
    vi.mocked(createRFC3161Timestamp).mockResolvedValue({ type: "rfc3161", timestamp: "t", proof: "p" } as any);
    await entries(1);
    const cp = (await createCheckpoint(env))!;
    expect(cp.rekor_entry_uuid).toBe("u1");
    expect(cp.rekor_log_index).toBe(42);
    const anchors = JSON.parse(cp.external_anchors!);
    expect(anchors.map((a: any) => a.type)).toEqual(["rekor", "rfc3161"]);
    expect(anchors[0]).toMatchObject({ timestamp: new Date(1_800_000_000_000).toISOString(), submitted_body: "body" });
    expect(JSON.parse(anchors[0].proof)).toMatchObject({ uuid: "u1", logIndex: 42 });
  });
});

describe("when to checkpoint", () => {
  it("checkpoints a non-empty log that has none", async () => {
    expect(await shouldCreateCheckpoint(env)).toBe(false);
    await entries(1);
    expect(await shouldCreateCheckpoint(env)).toBe(true);
  });

  it(`checkpoints after ${CHECKPOINT_INTERVAL_ENTRIES} new entries, or after an hour with any`, async () => {
    await entries(1);
    await createCheckpoint(env);
    expect(await shouldCreateCheckpoint(env)).toBe(false);          // nothing new
    await entries(1);
    expect(await shouldCreateCheckpoint(env)).toBe(false);          // new, but recent
    db.raw.prepare("UPDATE transparency_checkpoints SET timestamp = ?").run(new Date(Date.now() - 2 * HOUR).toISOString());
    expect(await shouldCreateCheckpoint(env)).toBe(true);           // new and an hour old
    db.raw.prepare("UPDATE transparency_checkpoints SET timestamp = ?").run(new Date().toISOString());
    await entries(CHECKPOINT_INTERVAL_ENTRIES);
    expect(await shouldCreateCheckpoint(env)).toBe(true);           // many new
  });

  it("the cron step creates one only when due", async () => {
    await runCheckpointMaintenance(env);
    expect(checkpoints()).toHaveLength(0);
    await entries(1);
    await runCheckpointMaintenance(env);
    await runCheckpointMaintenance(env);
    expect(checkpoints()).toHaveLength(1);
  });
});

describe("inclusion proofs from the store", () => {
  it("proves an entry by id and rejects unknown ones", async () => {
    await entries(5);
    const id = (db.raw.prepare("SELECT id FROM verification_log WHERE tree_position = 3").get() as any).id;
    const proof = (await getInclusionProofForEntry(env, id))!;
    expect(proof.leafIndex).toBe(3);
    expect(await verifyInclusionProof(proof)).toBe(true);
    expect(await getInclusionProofForEntry(env, 9999)).toBeNull();
  });

  it("refuses proofs with too many siblings", async () => {
    await expect(verifyInclusionProof({
      leafHash: "a", leafIndex: 0, root: "b", treeSize: 1,
      siblings: Array.from({ length: MAX_PROOF_SIBLINGS + 1 }, () => ({ hash: "c", position: "left" as const }))
    })).rejects.toThrow(/too many siblings/);
  });

  it("refuses to build a proof over an oversized tree", async () => {
    const huge = new Proxy([] as string[], { get: (t, p) => (p === "length" ? 1e12 : (t as any)[p]) });
    await expect(generateInclusionProof(huge, 0)).rejects.toThrow(/exceeds maximum/);
  });
});

describe("compatibility wrapper", () => {
  it("appends bare leaves and serves nodes, root and proofs", async () => {
    const tree = createIncrementalMerkleTree(env);
    const leaves = ["01", "02", "03"].map(b => b.repeat(32));
    for (const l of leaves) await tree.appendLeaf(l);
    expect(await tree.getTreeSize()).toBe(3);
    expect(await tree.getRoot()).toBe((await buildMerkleTree(leaves)).root);
    expect(await tree.getNode(0, 1)).toBe(leaves[1]);
    expect(await tree.getNode(5, 0)).toBeNull();
    expect(await tree.getInclusionProof(3)).toBeNull();
    expect(await tree.getInclusionProof(-1)).toBeNull();
    expect((await tree.getInclusionProof(1, 2))!.treeSize).toBe(2);
  });
});
