import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { computeLeafHash, buildMerkleTree } from "../../src/merkle/tree";
import { generateConsistencyProof } from "../../src/merkle/consistency";
import { backfillConsistencyProofs } from "../../src/jobs/backfill-consistency-proofs";
import { CONSISTENCY_PROOF_VERSION } from "../../src/config";
import { appendLeafStatements } from "../../src/merkle/store";

let db: ReturnType<typeof createTestD1>;
let env: any;
let leaves: string[];

async function rootAt(size: number) {
  return (await buildMerkleTree(leaves.slice(0, size))).root;
}

function insertCheckpoint(id: number, treeSize: number, root: string, proof: string | null) {
  db.raw.prepare(`
    INSERT INTO transparency_checkpoints
      (id, tree_size, root_hash, timestamp, previous_checkpoint_hash, checkpoint_hash, consistency_proof)
    VALUES (?, ?, ?, '2026-01-01T00:00:00.000Z', ?, ?, ?)
  `).run(id, treeSize, root, id === 1 ? "GENESIS" : `cp-${id - 1}`, `cp-${id}`, proof);
}

function storedProof(id: number) {
  const row = db.raw.prepare(
    "SELECT consistency_proof FROM transparency_checkpoints WHERE id = ?"
  ).get(id) as any;
  return row.consistency_proof ? JSON.parse(row.consistency_proof) : null;
}

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db };
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});

  db.raw.prepare(`
    INSERT INTO certificate_authorities (
      id, fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
      not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip,
      verified_at, last_check_at
    ) VALUES (1, 'fp512', 'fp256', 'CN=T', 'CN=T', '01', 'x', 'x', 'x', '[]', '[]', 'x', 'x')
  `).run();

  leaves = [];
  for (let i = 0; i < 12; i++) {
    const leaf = await computeLeafHash(`entry-${i}`);
    leaves.push(leaf);
    db.raw.prepare(`
      INSERT INTO verification_log (ca_id, check_type, target, success, checked_at, leaf_hash, tree_position)
      VALUES (1, 'dns', 'example.com', 1, '2026-01-01', ?, ?)
    `).run(leaf, i);
    await db.batch(await appendLeafStatements(env, i, leaf, "t") as any);
  }
});

afterEach(() => vi.restoreAllMocks());

describe("backfillConsistencyProofs", () => {
  it("regenerates proofs written by the old generator", async () => {
    // Pre-fix format: no proof_version, extra leading hash for size 4
    const legacy = JSON.stringify({
      from_tree_size: 4,
      to_tree_size: 8,
      proof: { proof: [await rootAt(4), "deadbeef"] }
    });
    insertCheckpoint(1, 4, await rootAt(4), null);
    insertCheckpoint(2, 8, await rootAt(8), legacy);

    const result = await backfillConsistencyProofs(env);

    expect(result).toEqual({ checked: 1, written: 1, rootMismatches: [] });
    const stored = storedProof(2);
    expect(stored.proof_version).toBe(CONSISTENCY_PROOF_VERSION);
    expect(stored.from_tree_size).toBe(4);
    expect(stored.to_tree_size).toBe(8);
    expect(stored.proof).toEqual(await generateConsistencyProof(leaves, 4, 8));
    // RFC 6962: a power-of-two old tree needs only the right subtree hash
    expect(stored.proof.proof).toHaveLength(1);
  });

  it("fills in missing proofs across a chain of checkpoints", async () => {
    insertCheckpoint(1, 3, await rootAt(3), null);
    insertCheckpoint(2, 7, await rootAt(7), null);
    insertCheckpoint(3, 12, await rootAt(12), null);

    const result = await backfillConsistencyProofs(env);

    expect(result.written).toBe(2);
    expect(storedProof(1)).toBeNull(); // first checkpoint has no predecessor
    expect(storedProof(2).proof).toEqual(await generateConsistencyProof(leaves, 3, 7));
    expect(storedProof(3).proof).toEqual(await generateConsistencyProof(leaves, 7, 12));
  });

  it("does nothing (and does not load the log) when proofs are current", async () => {
    insertCheckpoint(1, 4, await rootAt(4), null);
    insertCheckpoint(2, 8, await rootAt(8), JSON.stringify({
      proof_version: CONSISTENCY_PROOF_VERSION,
      from_tree_size: 4,
      to_tree_size: 8,
      proof: await generateConsistencyProof(leaves, 4, 8)
    }));

    const prepare = vi.spyOn(db, "prepare");
    const result = await backfillConsistencyProofs(env);

    expect(result).toEqual({ checked: 0, written: 0, rootMismatches: [] });
    expect(prepare.mock.calls.some(([sql]) => /merkle_nodes|verification_log/.test(sql))).toBe(false);
  });

  it("refuses to write a proof when the log does not reproduce a stored root", async () => {
    insertCheckpoint(1, 4, await rootAt(4), null);
    insertCheckpoint(2, 8, await rootAt(8), null);
    // Tamper with a historical entry after both checkpoints were published
    db.raw.prepare("UPDATE merkle_nodes SET hash = ? WHERE level = 2 AND idx = 0")
      .run(await computeLeafHash("rewritten history"));

    const result = await backfillConsistencyProofs(env);

    expect(result.written).toBe(0);
    expect(result.rootMismatches).toEqual([
      { id: 2, error: expect.stringMatching(/do not match the stored checkpoints/) }
    ]);
    expect(storedProof(2)).toBeNull();
  });

  it("reports checkpoints larger than the log or shrinking trees", async () => {
    insertCheckpoint(1, 8, await rootAt(8), null);
    insertCheckpoint(2, 4, await rootAt(4), null);   // shrank
    insertCheckpoint(3, 50, "ff".repeat(32), null);  // beyond the log

    const result = await backfillConsistencyProofs(env);

    expect(result.written).toBe(0);
    expect(result.rootMismatches.map(m => m.id)).toEqual([2, 3]);
  });
});
