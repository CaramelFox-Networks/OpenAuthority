import { describe, it, expect } from 'vitest';
import { createHash } from 'crypto';
import { buildMerkleTree, computeLeafHash, computeNodeHash } from '../src/merkle/tree';
import { generateConsistencyProof, hashFullSubtree } from '../src/merkle/consistency';

const sha256Hex = (...parts: Buffer[]) => createHash('sha256').update(Buffer.concat(parts)).digest('hex');

describe('RFC 6962 hashing sanity checks', () => {
  it('hashes leaves as SHA-256(0x00 || data)', async () => {
    expect(await computeLeafHash('A')).toBe(sha256Hex(Buffer.from([0x00]), Buffer.from('A')));
  });

  it('hashes nodes as SHA-256(0x01 || left || right)', async () => {
    const [hA, hB] = await Promise.all(['A', 'B'].map(computeLeafHash));
    expect(await computeNodeHash(hA, hB))
      .toBe(sha256Hex(Buffer.from([0x01]), Buffer.from(hA, 'hex'), Buffer.from(hB, 'hex')));
  });

  it('builds consistency proofs between the roots of both tree sizes', async () => {
    const leafHashes = await Promise.all(['A', 'B', 'C', 'D'].map(computeLeafHash));
    for (const [oldSize, newSize] of [[1, 2], [2, 3], [3, 4], [2, 4]]) {
      const proof = await generateConsistencyProof(leafHashes, oldSize, newSize);
      expect(proof.oldRoot).toBe((await buildMerkleTree(leafHashes.slice(0, oldSize))).root);
      expect(proof.newRoot).toBe((await buildMerkleTree(leafHashes.slice(0, newSize))).root);
    }
    // MTH of the complete subtree {C, D}
    expect(await hashFullSubtree(leafHashes, 2, 2)).toBe(await computeNodeHash(leafHashes[2], leafHashes[3]));
  });
});
