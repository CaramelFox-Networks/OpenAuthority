import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { appendAt, insertCA, signingKeys, hybridSeeds } from "../helpers/log";
import {
  createCheckpoint, getLatestTreeHead, keyTransition, checkpointSignatureProblem, treeHeadMessage
} from "../../src/merkle/checkpoints";
import { verifyCheckpointNote, ed25519NoteVerifierKey } from "../../src/merkle/note";
import { loadLogKeys, verifyHybrid, keyId, parseHybridSignatures, hybridKeysConfigured } from "../../src/crypto/log-keys";
import { MERKLE_TREE_VERSION } from "../../src/config";
import worker from "../../src/index";

vi.mock("../../src/rekor", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/rekor")>();
  return { ...real, submitToRekor: vi.fn(async () => null), createRFC3161Timestamp: vi.fn(async () => null) };
});

// The move from the ECDSA P-256 log key to hybrid Ed25519 + ML-DSA-65 keys (docs/LOG_KEYS.md)

let db: ReturnType<typeof createTestD1>;
let p256: Awaited<ReturnType<typeof signingKeys>>;
let legacy: any;      // the P-256 key only
let both: any;        // the P-256 key and the hybrid keys
let hybridOnly: any;  // the hybrid keys only

beforeEach(async () => {
  db = createTestD1();
  p256 = await signingKeys();
  legacy = { DB: db, TLOG_ORIGIN: "tlog.example", ...p256 };
  both = { ...legacy, ...hybridSeeds() };
  hybridOnly = { DB: db, TLOG_ORIGIN: "tlog.example", ...hybridSeeds() };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  await insertCA(db);
});
afterEach(() => vi.restoreAllMocks());

const entry = () => appendAt(legacy, { caId: 1, checkType: "dns", target: "example.com", checkedAt: new Date(), details: "Verified" });
const rows = () => db.raw.prepare("SELECT * FROM transparency_checkpoints ORDER BY id").all() as any[];
const msg = (cp: any) => treeHeadMessage({ version: MERKLE_TREE_VERSION, treeSize: cp.tree_size, rootHash: cp.root_hash,
  timestamp: cp.timestamp, previousSTH: cp.previous_checkpoint_hash });

describe("key transition", () => {
  it("signs with P-256 until the hybrid keys are configured, with both once, then with the hybrid keys only", async () => {
    await entry(); const before = (await createCheckpoint(legacy))!;
    expect(before.signature).toBeTruthy();
    expect(before.signatures).toBeNull();
    expect(await keyTransition(legacy)).toBeNull();

    await entry(); const transition = (await createCheckpoint(both))!;
    expect(await keyTransition(both)).toEqual({ id: transition.id, checkpoint_hash: transition.checkpoint_hash });
    expect(transition.signature).toBeTruthy();   // the P-256 key vouches for the new keys
    const keys = (await loadLogKeys(both))!;
    expect(await verifyHybrid(keys.publicKeys, transition.signatures, msg(transition))).toBeNull();
    // The note carries both: the P-256 line and the Ed25519 line
    expect(await verifyCheckpointNote(transition.note!, "tlog.example", p256.SIGNING_PUBLIC_KEY)).toEqual({ treeSize: 2, rootHash: transition.root_hash });
    expect(await verifyCheckpointNote(transition.note!, "tlog.example", { ed25519: keys.publicKeys.ed25519 }))
      .toEqual({ treeSize: 2, rootHash: transition.root_hash });

    await entry(); const after = (await createCheckpoint(both))!;
    expect(after.signature).toBeNull();          // P-256 signs no checkpoint after the transition
    expect(await verifyHybrid(keys.publicKeys, after.signatures, msg(after))).toBeNull();
    await expect(verifyCheckpointNote(after.note!, "tlog.example", p256.SIGNING_PUBLIC_KEY)).rejects.toThrow(/no signature by this log's key/);
    expect((await verifyCheckpointNote(after.note!, "tlog.example", { ed25519: keys.publicKeys.ed25519 })).treeSize).toBe(3);
    expect(after.note!.match(/^— /gm)).toHaveLength(1);

    for (const cp of rows()) expect(await checkpointSignatureProblem(both, cp), `checkpoint ${cp.id}`).toBeNull();

    // The published head carries the hybrid signatures
    const head = (await getLatestTreeHead(both))!;
    expect(head.signatures).toEqual(JSON.parse(after.signatures!));
    expect(head.signature).toBeUndefined();
  });

  it("refuses to fall back to P-256 alone after the transition", async () => {
    await entry(); await createCheckpoint(legacy);
    await entry(); await createCheckpoint(both);
    await entry();
    await expect(createCheckpoint(legacy)).rejects.toThrow(/log keys changed at checkpoint 2: LOG_ED25519_SEED and LOG_MLDSA65_SEED are required/);
    expect(rows()).toHaveLength(2);
  });

  it("requires the P-256 key to sign the transition checkpoint of an existing log", async () => {
    await entry(); await createCheckpoint(legacy);
    await entry();
    await expect(createCheckpoint(hybridOnly)).rejects.toThrow(/must also be signed with the P-256 key/);
    expect(rows()).toHaveLength(1);
  });

  it("lets a new log start with the hybrid keys alone", async () => {
    await entry();
    const cp = (await createCheckpoint(hybridOnly))!;
    expect(cp.signature).toBeNull();
    expect(await checkpointSignatureProblem(hybridOnly, cp)).toBeNull();
    await entry();
    expect((await createCheckpoint(hybridOnly))!.signature).toBeNull();
  });

  it("checks stored checkpoints against the rules", async () => {
    await entry(); await createCheckpoint(legacy);
    await entry(); await createCheckpoint(both);
    await entry(); await createCheckpoint(both);
    const [first, transition, after] = rows();

    // Hybrid signatures need the hybrid keys to check
    expect(await checkpointSignatureProblem(legacy, transition)).toMatch(/LOG_ED25519_SEED and LOG_MLDSA65_SEED are not configured/);
    // A different pair of keys
    expect(await checkpointSignatureProblem({ ...legacy, ...hybridSeeds(9) }, after)).toMatch(/Ed25519 signature does not verify/);
    // After the transition: hybrid signatures are required, and a P-256 signature doesn't count
    expect(await checkpointSignatureProblem(both, { ...after, signatures: null })).toMatch(/after the key transition \(checkpoint 2\) but has no hybrid signatures/);
    const p256sig = first.signature;
    expect(await checkpointSignatureProblem(both, { ...after, signature: p256sig })).toMatch(/signed with the P-256 key after the key transition/);
    // Before it: the P-256 signature must verify
    expect(await checkpointSignatureProblem(both, { ...first, signature: transition.signature })).toMatch(/does not verify with this log's key/);
    expect(await checkpointSignatureProblem(both, { ...first, signature: null })).toMatch(/does not verify with this log's key/);
    // ...and the transition's own P-256 signature too
    expect(await checkpointSignatureProblem(both, { ...transition, signature: p256sig })).toMatch(/does not verify with this log's key/);
    // Without any key configured there is nothing to check against
    expect(await checkpointSignatureProblem({ DB: db }, first)).toBeNull();
  });

  it("serves the keys and the transition", async () => {
    const get = async (env: any) => (await worker.fetch(new Request("https://openauthority.dev/api/transparency/public-key"), env)).json() as Promise<any>;
    await entry(); await createCheckpoint(legacy);
    expect(await get(legacy)).toMatchObject({ publicKey: p256.SIGNING_PUBLIC_KEY, logKeys: null, keyTransition: null });
    const keys = (await loadLogKeys(both))!;
    const edNote = await ed25519NoteVerifierKey("tlog.example", keys.publicKeys.ed25519);
    const pending = await get(both);
    expect(pending.logKeys).toEqual({
      algorithm: "Ed25519+ML-DSA-65",
      usage: expect.stringMatching(/requires both/),
      ed25519: { publicKey: keys.publicKeys.ed25519, format: "raw, base64 (RFC 8032)", keyId: await keyId(keys.publicKeys.ed25519) },
      "ml-dsa-65": { publicKey: keys.publicKeys["ml-dsa-65"], format: "raw, base64 (FIPS 204)", keyId: await keyId(keys.publicKeys["ml-dsa-65"]) },
      noteVerifierKey: edNote
    });
    expect(pending.noteVerifierKey).not.toBe(edNote);   // notes are still P-256 until the transition
    await entry(); const cp = (await createCheckpoint(both))!;
    const done = await get(both);
    expect(done.keyTransition).toEqual({ checkpointId: cp.id, checkpointHash: cp.checkpoint_hash });
    expect(done.noteVerifierKey).toBe(edNote);
    expect(done.usage).toMatch(/up to and including checkpoint 2/);

    const listed = await (await worker.fetch(new Request("https://openauthority.dev/api/transparency/checkpoints"), both)).json() as any;
    expect(listed.checkpoints[0].signatures).toEqual(JSON.parse(cp.signatures!));
    expect(listed.checkpoints[1].signatures).toBeNull();
    const one = await (await worker.fetch(new Request(`https://openauthority.dev/api/transparency/checkpoint/${cp.id}`), both)).json() as any;
    expect(one.signatures).toEqual(JSON.parse(cp.signatures!));
  });
});

describe("hybrid log keys", () => {
  it("derive the same public keys from the same seeds", async () => {
    const a = (await loadLogKeys(hybridSeeds() as any))!;
    const b = (await loadLogKeys({ ...hybridSeeds() } as any))!;
    expect(a.publicKeys).toEqual(b.publicKeys);
    expect(Buffer.from(a.publicKeys.ed25519, "base64")).toHaveLength(32);
    expect(Buffer.from(a.publicKeys["ml-dsa-65"], "base64")).toHaveLength(1952);
    const s = await a.sign("m");
    expect(Buffer.from(s["ml-dsa-65"], "base64")).toHaveLength(3309);
    // Ed25519 is deterministic; ML-DSA-65 is hedged (randomized, the FIPS 204 default)
    const again = await a.sign("m");
    expect(again.ed25519).toBe(s.ed25519);
    expect(again["ml-dsa-65"]).not.toBe(s["ml-dsa-65"]);
    expect(await verifyHybrid(a.publicKeys, again, "m")).toBeNull();
    expect(await loadLogKeys({} as any)).toBeNull();
    expect(hybridKeysConfigured({} as any)).toBe(false);
  });

  it("refuse half a pair or a malformed seed", async () => {
    const { LOG_ED25519_SEED, LOG_MLDSA65_SEED } = hybridSeeds();
    await expect(loadLogKeys({ LOG_ED25519_SEED } as any)).rejects.toThrow(/must be configured together/);
    await expect(loadLogKeys({ LOG_MLDSA65_SEED } as any)).rejects.toThrow(/must be configured together/);
    await expect(loadLogKeys({ LOG_ED25519_SEED: "AAAA", LOG_MLDSA65_SEED } as any)).rejects.toThrow(/LOG_ED25519_SEED must be 32 bytes \(base64\), not 3/);
    await expect(loadLogKeys({ LOG_ED25519_SEED, LOG_MLDSA65_SEED: "not base64!" } as any)).rejects.toThrow(/LOG_MLDSA65_SEED is not base64/);
    // A failed load isn't cached
    await expect(loadLogKeys({ LOG_ED25519_SEED: "AAAA", LOG_MLDSA65_SEED } as any)).rejects.toThrow(/32 bytes/);
  });

  it("verify only both signatures together", async () => {
    const keys = (await loadLogKeys(hybridSeeds() as any))!;
    const other = (await loadLogKeys(hybridSeeds(5) as any))!;
    const s = await keys.sign("message");
    expect(await verifyHybrid(keys.publicKeys, s, "message")).toBeNull();
    expect(await verifyHybrid(keys.publicKeys, JSON.stringify(s), "message")).toBeNull();
    expect(await verifyHybrid(keys.publicKeys, s, "other")).toBe("the Ed25519 signature does not verify");
    const otherSig = await other.sign("message");
    expect(await verifyHybrid(keys.publicKeys, { ...s, "ml-dsa-65": otherSig["ml-dsa-65"] }, "message")).toBe("the ML-DSA-65 signature does not verify");
    expect(await verifyHybrid(keys.publicKeys, { ...s, ed25519: otherSig.ed25519 }, "message")).toBe("the Ed25519 signature does not verify");
    expect(await verifyHybrid(keys.publicKeys, { ...s, ed25519: "!!" }, "message")).toBe("the Ed25519 signature does not verify");
    expect(await verifyHybrid(keys.publicKeys, { ...s, "ml-dsa-65": "AAAA" }, "message")).toBe("the ML-DSA-65 signature does not verify");
    expect(await verifyHybrid(keys.publicKeys, { ...s, "ml-dsa-65": "!!" }, "message")).toBe("the ML-DSA-65 signature does not verify");
    expect(await verifyHybrid(keys.publicKeys, { ed25519: s.ed25519 }, "message")).toBe("no Ed25519 and ML-DSA-65 signatures");
    expect(await verifyHybrid(keys.publicKeys, null, "message")).toBe("no Ed25519 and ML-DSA-65 signatures");
    expect(await verifyHybrid(keys.publicKeys, "{not json", "message")).toBe("no Ed25519 and ML-DSA-65 signatures");
    expect(parseHybridSignatures({ ed25519: 1, "ml-dsa-65": "x" })).toBeNull();
  });
});
