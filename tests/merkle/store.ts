import { describe, it, expect, beforeEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { computeLeafHash, buildMerkleTree } from "../../src/merkle/tree";
import { generateConsistencyProof } from "../../src/merkle/consistency";
import { generateInclusionProof } from "../../src/merkle/inclusion";
import { createMerkleStore, appendLeafStatements, blocksForRange } from "../../src/merkle/store";
import { createIncrementalMerkleTree } from "../../src/merkle/incremental";
import { createAuditLogEntry, buildEntry, truncateUtf8 } from "../../src/services/audit-service";
import { canonicalizeJSON } from "../../src/utils";
import { MAX_AUDIT_LOG_ENTRY_SIZE } from "../../src/config";

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  db.raw.prepare(`
    INSERT INTO certificate_authorities (
      id, fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
      not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip,
      verified_at, last_check_at
    ) VALUES (1, 'fp512', 'fp256', 'CN=T', 'CN=T', '01', 'x', 'x', 'x', '[]', '[]', 'x', 'x')
  `).run();
});

async function appendLeaves(n: number): Promise<string[]> {
  const leaves: string[] = [];
  const store = createMerkleStore(env);
  for (let i = 0; i < n; i++) {
    const leaf = await computeLeafHash(`leaf-${i}`);
    leaves.push(leaf);
    await db.batch(await appendLeafStatements(env, await store.size(), leaf, "t") as any);
  }
  return leaves;
}

describe("D1 Merkle store", () => {
  it("matches the RFC 6962 reference for every root, path and consistency proof up to 40 leaves", async () => {
    const leaves = await appendLeaves(40);
    const store = createMerkleStore(env);
    expect(await store.size()).toBe(40);

    for (let n = 1; n <= 40; n++) {
      const ref = await buildMerkleTree(leaves.slice(0, n));
      expect(await store.rootAt(n)).toBe(ref.root);

      for (let m = 0; m < n; m++) {
        const got = await store.inclusionProof(m, n);
        const want = await generateInclusionProof(leaves.slice(0, n), m);
        expect(got.root).toBe(want.root);
        expect(got.leafHash).toBe(leaves[m]);
        expect(got.siblings).toEqual(want.siblings);
      }
      for (let m = 1; m < n; m++) {
        const got = await store.consistencyProof(m, n);
        const want = await generateConsistencyProof(leaves, m, n);
        expect(got.proof).toEqual(want.proof);
        expect(got.oldRoot).toBe(want.oldRoot);
        expect(got.newRoot).toBe(want.newRoot);
      }
    }
  }, 60000);

  it("only stores complete subtrees, and never reads stale partial rows", async () => {
    const leaves = await appendLeaves(13);
    // Rows the previous implementation left for incomplete right-edge subtrees
    db.raw.prepare("INSERT OR REPLACE INTO merkle_nodes (level, idx, hash, updated_at) VALUES (2, 3, 'stale', 't')").run();
    db.raw.prepare("INSERT OR REPLACE INTO merkle_nodes (level, idx, hash, updated_at) VALUES (4, 0, 'stale', 't')").run();
    const store = createMerkleStore(env);
    expect(await store.rootAt(13)).toBe((await buildMerkleTree(leaves)).root);
    // ...and are overwritten once the subtree fills
    const more = await appendLeaves(3); // 16 leaves: completes (2,3) and (4,0)
    const all = [...leaves, ...more];
    const node = db.raw.prepare("SELECT hash FROM merkle_nodes WHERE level = 4 AND idx = 0").get() as any;
    expect(node.hash).toBe((await buildMerkleTree(all.slice(0, 16))).root);
  });

  it("decomposes ranges into complete aligned subtrees", () => {
    expect([...blocksForRange({ start: 0, size: 13 }).keys()]).toEqual(["3:0", "2:2", "0:12"]);
    expect([...blocksForRange({ start: 8, size: 8 }).keys()]).toEqual(["3:1"]);
  });

  it("rejects ranges outside the tree", async () => {
    await appendLeaves(5);
    await expect(createMerkleStore(env).rootAt(6)).rejects.toThrow(/missing complete subtree|outside/);
  });

  it("refuses to append twice at the same index", async () => {
    await appendLeaves(3);
    const leaf = await computeLeafHash("dup");
    await expect(db.batch(await appendLeafStatements(env, 2, leaf, "t") as any)).rejects.toThrow(/UNIQUE|PRIMARY/);
  });

  it("keeps the compatibility wrapper working", async () => {
    const tree = createIncrementalMerkleTree(env);
    const leaves = [];
    for (let i = 0; i < 6; i++) {
      leaves.push(await computeLeafHash(`w${i}`));
      await tree.appendLeaf(leaves[i]);
    }
    expect(await tree.getTreeSize()).toBe(6);
    expect(await tree.getRoot()).toBe((await buildMerkleTree(leaves)).root);
    expect((await tree.getInclusionProof(4))!.root).toBe((await buildMerkleTree(leaves)).root);
    expect(await tree.getInclusionProof(6)).toBeNull();
  });
});

describe("atomic audit log appends", () => {
  beforeEach(() => {
    vi.spyOn(console, "log").mockImplementation(() => {});
  });

  it("concurrent appends get unique, contiguous positions and a consistent tree", async () => {
    const results = await Promise.all(
      Array.from({ length: 25 }, (_, i) =>
        createAuditLogEntry(env, 1, "dns", "example.com", true, `entry ${i}`))
    );
    const positions = results.map(r => r.treePosition).sort((a, b) => a - b);
    expect(positions).toEqual(Array.from({ length: 25 }, (_, i) => i));

    const rows = db.raw.prepare(
      "SELECT * FROM verification_log ORDER BY tree_position"
    ).all() as any[];
    expect(rows).toHaveLength(25);
    for (const r of rows) {
      const { canonical } = buildEntry({
        caId: r.ca_id, checkType: r.check_type, target: r.target, success: r.success === 1,
        details: r.details, checkedAt: r.checked_at, nonce: r.nonce, treePosition: r.tree_position
      });
      expect(await computeLeafHash(canonical)).toBe(r.leaf_hash);
    }
    const store = createMerkleStore(env);
    expect(await store.size()).toBe(25);
    expect(await store.rootAt(25)).toBe((await buildMerkleTree(rows.map(r => r.leaf_hash))).root);
  });

  it("never leaves a log row without its tree node", async () => {
    await createAuditLogEntry(env, 1, "dns", "example.com", true, "first");
    // Simulate a corrupt tree: remove the leaf's level-0 node's left sibling
    db.raw.prepare("DELETE FROM merkle_nodes WHERE level = 0 AND idx = 0").run();
    await expect(createAuditLogEntry(env, 1, "dns", "example.com", true, "second")).rejects.toThrow();
    const n = db.raw.prepare("SELECT COUNT(*) AS n FROM verification_log").get() as any;
    expect(n.n).toBe(1);
  });

  it("fits oversized details into the leaf size limit by bytes", async () => {
    const huge = "é".repeat(MAX_AUDIT_LOG_ENTRY_SIZE) + "\u0001".repeat(500);
    const r = await createAuditLogEntry(env, 1, "dns", "example.com", false, huge);
    const row = db.raw.prepare("SELECT * FROM verification_log WHERE tree_position = ?").get(r.treePosition) as any;
    const canonical = canonicalizeJSON({
      ca_id: 1, check_type: "dns", target: "example.com", success: false, details: row.details,
      checked_at: row.checked_at, nonce: row.nonce, tree_position: row.tree_position
    });
    expect(new TextEncoder().encode(canonical).length).toBeLessThanOrEqual(MAX_AUDIT_LOG_ENTRY_SIZE);
    expect(row.details.endsWith("...")).toBe(true);
    expect(await computeLeafHash(canonical)).toBe(row.leaf_hash);
  });

  it("truncates UTF-8 without splitting characters", () => {
    expect(truncateUtf8("aé😀b", 3)).toBe("aé");
    expect(truncateUtf8("aé😀b", 6)).toBe("aé");
    expect(truncateUtf8("aé😀b", 7)).toBe("aé😀");
  });
});
