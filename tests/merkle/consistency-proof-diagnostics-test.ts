import { describe, it, expect } from 'vitest';
import crypto from 'crypto';
import { generateConsistencyProof } from '../../src/merkle/consistency';
import { buildMerkleTree } from '../../src/merkle/tree';
import { consistencyRanges } from '../../src/merkle/store';

describe('Consistency proofs for small trees', () => {
  it('have the RFC 6962 length and commit to both roots', async () => {
    const leaves = Array.from({ length: 10 }, () => crypto.randomBytes(32).toString('hex'));
    const cases = [[1, 2], [1, 3], [1, 4], [2, 3], [2, 4], [3, 4], [4, 5], [4, 8]];

    for (const [oldSize, newSize] of cases) {
      const proof = await generateConsistencyProof(leaves, oldSize, newSize);
      // PROOF(m, D[n]) has exactly one hash per range RFC 6962 §2.1.2 names
      expect(proof.proof, `${oldSize} -> ${newSize}`).toHaveLength(consistencyRanges(oldSize, newSize).length);
      expect(proof.oldRoot).toBe((await buildMerkleTree(leaves.slice(0, oldSize))).root);
      expect(proof.newRoot).toBe((await buildMerkleTree(leaves.slice(0, newSize))).root);
    }
  });
});
