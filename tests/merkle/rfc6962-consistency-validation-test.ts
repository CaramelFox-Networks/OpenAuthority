import { describe, it, expect } from 'vitest';

import {
  computeLeafHash,
  computeNodeHash,
  buildMerkleTree
} from '../../src/merkle/tree';

import {
  generateConsistencyProof,
  hashFullSubtree
} from '../../src/merkle/consistency';

/**
 * RFC 9162 §2.1.4.2 consistency proof verifier.
 *
 * Written directly from the RFC algorithm and intentionally independent
 * from the generator: it only sees the two roots, the two sizes and the
 * proof, exactly as an external log monitor would.
 */
async function verifyConsistencyRFC9162(
  firstSize: number,
  secondSize: number,
  firstRoot: string,
  secondRoot: string,
  consistencyPath: string[]
): Promise<boolean> {
  if (firstSize < 1 || firstSize > secondSize) return false;

  if (firstSize === secondSize) {
    return consistencyPath.length === 0 && firstRoot === secondRoot;
  }

  let path = [...consistencyPath];
  if (path.length === 0) return false;

  // Step 1: if first is an exact power of 2, prepend first_hash.
  if ((firstSize & (firstSize - 1)) === 0) {
    path = [firstRoot, ...path];
  }

  // Step 2-3
  let fn = firstSize - 1;
  let sn = secondSize - 1;

  // Step 4
  while (fn & 1) {
    fn >>= 1;
    sn >>= 1;
  }

  // Step 5
  let fr = path[0];
  let sr = path[0];

  // Step 6
  for (const c of path.slice(1)) {
    if (sn === 0) return false;

    if ((fn & 1) || fn === sn) {
      fr = await computeNodeHash(c, fr);
      sr = await computeNodeHash(c, sr);
      while (!(fn & 1) && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      sr = await computeNodeHash(sr, c);
    }

    fn >>= 1;
    sn >>= 1;
  }

  // Step 7
  return sn === 0 && fr === firstRoot && sr === secondRoot;
}

async function makeLeaves(count: number): Promise<string[]> {
  const leaves: string[] = [];
  for (let i = 0; i < count; i++) {
    leaves.push(await computeLeafHash(`entry-${i}`));
  }
  return leaves;
}

describe('RFC 9162 independent consistency verification', () => {
  it('every generated proof for sizes 1..33 verifies', async () => {
    const MAX = 33;
    const leaves = await makeLeaves(MAX);

    const roots: string[] = [''];
    for (let size = 1; size <= MAX; size++) {
      roots.push((await buildMerkleTree(leaves.slice(0, size))).root);
    }

    const failures: string[] = [];

    for (let newSize = 2; newSize <= MAX; newSize++) {
      for (let oldSize = 1; oldSize < newSize; oldSize++) {
        const proof = await generateConsistencyProof(leaves, oldSize, newSize);

        expect(proof.oldRoot).toBe(roots[oldSize]);
        expect(proof.newRoot).toBe(roots[newSize]);

        const ok = await verifyConsistencyRFC9162(
          oldSize,
          newSize,
          roots[oldSize],
          roots[newSize],
          proof.proof
        );

        if (!ok) failures.push(`${oldSize}->${newSize}`);
      }
    }

    expect(failures).toEqual([]);
  }, 60000);

  it('power-of-two old sizes omit the old root from the proof', async () => {
    const leaves = await makeLeaves(8);

    expect((await generateConsistencyProof(leaves, 1, 2)).proof).toHaveLength(1);
    expect((await generateConsistencyProof(leaves, 2, 4)).proof).toHaveLength(1);
    expect((await generateConsistencyProof(leaves, 4, 8)).proof).toHaveLength(1);

    // RFC 6962 §2.1.3 worked examples for a 7-leaf tree:
    //   PROOF(3, D[7]) = [c, d, g, l]
    //   PROOF(4, D[7]) = [l]
    //   PROOF(6, D[7]) = [i, j, k]
    expect((await generateConsistencyProof(leaves, 3, 7)).proof).toHaveLength(4);
    expect((await generateConsistencyProof(leaves, 4, 7)).proof).toEqual([
      await hashFullSubtree(leaves, 4, 3) // l = MTH(D[4:7])
    ]);
    expect((await generateConsistencyProof(leaves, 6, 7)).proof).toHaveLength(3);
  });

  it('equal sizes produce an empty proof', async () => {
    const leaves = await makeLeaves(5);
    expect((await generateConsistencyProof(leaves, 5, 5)).proof).toEqual([]);
  });

  it('rejects tampered proofs', async () => {
    const leaves = await makeLeaves(12);
    const oldRoot = (await buildMerkleTree(leaves.slice(0, 5))).root;
    const newRoot = (await buildMerkleTree(leaves.slice(0, 12))).root;

    const { proof } = await generateConsistencyProof(leaves, 5, 12);
    expect(await verifyConsistencyRFC9162(5, 12, oldRoot, newRoot, proof)).toBe(true);

    for (let i = 0; i < proof.length; i++) {
      const tampered = [...proof];
      tampered[i] = await computeLeafHash('evil');
      expect(
        await verifyConsistencyRFC9162(5, 12, oldRoot, newRoot, tampered)
      ).toBe(false);
    }

    // A forked tree (different leaf at index 3) must not verify against the old root.
    const forked = [...leaves];
    forked[3] = await computeLeafHash('forked');
    const forkedRoot = (await buildMerkleTree(forked)).root;
    const forkedProof = (await generateConsistencyProof(forked, 5, 12)).proof;
    expect(
      await verifyConsistencyRFC9162(5, 12, oldRoot, forkedRoot, forkedProof)
    ).toBe(false);
  });
});
