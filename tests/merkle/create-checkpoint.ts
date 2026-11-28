import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { computeLeafHash } from "../../src/merkle/tree";
import { generateConsistencyProof } from "../../src/merkle/consistency";
import { createIncrementalMerkleTree } from "../../src/merkle/incremental";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { CONSISTENCY_PROOF_VERSION } from "../../src/config";

let db: ReturnType<typeof createTestD1>;
let env: any;
const leaves: string[] = [];

async function append(n: number) {
  const tree = createIncrementalMerkleTree(env);
  for (let i = 0; i < n; i++) {
    const pos = leaves.length;
    const leaf = await computeLeafHash(`entry-${pos}`);
    leaves.push(leaf);
    db.raw.prepare(`
      INSERT INTO verification_log (ca_id, check_type, target, success, checked_at, leaf_hash, tree_position)
      VALUES (1, 'dns', 'example.com', 1, '2026-01-01', ?, ?)
    `).run(leaf, pos);
    await tree.appendLeaf(leaf);
  }
}

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  leaves.length = 0;
  db.raw.prepare(`
    INSERT INTO certificate_authorities (
      id, fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
      not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip,
      verified_at, last_check_at
    ) VALUES (1, 'fp512', 'fp256', 'CN=T', 'CN=T', '01', 'x', 'x', 'x', '[]', '[]', 'x', 'x')
  `).run();
  // No Rekor / RFC 3161 in tests
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("createCheckpoint consistency proofs", () => {
  it("stores an RFC 6962 proof with the current version", async () => {
    await append(4);
    await createCheckpoint(env);
    await append(4);
    const cp = await createCheckpoint(env);

    const stored = JSON.parse(cp!.consistency_proof!);
    expect(stored.proof_version).toBe(CONSISTENCY_PROOF_VERSION);
    expect(stored.proof).toEqual(await generateConsistencyProof(leaves, 4, 8));
    expect(stored.proof.proof).toHaveLength(1);
  });

  it("stores no proof if the log no longer reproduces the previous root", async () => {
    await append(5);
    await createCheckpoint(env);
    // Rewrite history in the tree itself (the source checkpoints are built from)
    // (the root of 5 leaves is H(subtree[0:4], leaf 4); rewrite the complete subtree)
    db.raw.prepare("UPDATE merkle_nodes SET hash = ? WHERE level = 2 AND idx = 0")
      .run(await computeLeafHash("rewritten"));
    await append(3);

    const cp = await createCheckpoint(env);
    expect(cp!.consistency_proof).toBeNull();
  });
});
