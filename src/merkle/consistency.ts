/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { MAX_MERKLE_TREE_SIZE } from "../config";
import { buildMerkleTree, computeNodeHash } from "./tree";
import { ConsistencyProof } from "./types";

export async function generateConsistencyProof(
  leafHashes: string[],
  oldSize: number,
  newSize: number
): Promise<ConsistencyProof> {

  if (oldSize <= 0) {
    throw new Error('oldSize must be > 0');
  }

  if (oldSize > newSize) {
    throw new Error('oldSize cannot exceed newSize');
  }

  if (newSize > leafHashes.length) {
    throw new Error('newSize exceeds available leaves');
  }

  if (newSize > MAX_MERKLE_TREE_SIZE) {
    throw new Error(
      `Tree size ${newSize} exceeds maximum`
    );
  }

  const oldLeaves = leafHashes.slice(0, oldSize);
  const newLeaves = leafHashes.slice(0, newSize);

  const { root: oldRoot } = await buildMerkleTree(oldLeaves);
  const { root: newRoot } = await buildMerkleTree(newLeaves);

  const proof = await buildConsistencyProofRecursive(
    leafHashes,
    oldSize,
    newSize,
    0,
    true
  );

  return {
    oldSize,
    newSize,
    oldRoot,
    newRoot,
    proof
  };
}

/**
 * RFC 6962 §2.1.2 SUBPROOF(m, D[start:start+n], b).
 *
 * `b` is true only while the subtree being examined is exactly the
 * original old tree's root path (i.e. we have only ever descended left).
 * In that case the verifier already knows MTH(D[0:m]) — it is the old
 * root — so it must NOT be included in the proof.
 */
async function buildConsistencyProofRecursive(
  leaves: string[],
  m: number,
  n: number,
  start: number,
  b: boolean
): Promise<string[]> {

  if (m <= 0 || m > n) {
    throw new Error("invalid consistency proof parameters");
  }

  //
  // RFC6962 base case
  //
  if (m === n) {
    if (b) {
      return [];
    }

    const subtreeHash = await hashFullSubtree(
      leaves,
      start,
      n
    );

    return [subtreeHash];
  }

  const k = largestPowerOfTwoLessThan(n);

  //
  // Old tree entirely within left subtree
  //
  if (m <= k) {

    const proof = await buildConsistencyProofRecursive(
      leaves,
      m,
      k,
      start,
      b
    );

    const rightHash = await hashFullSubtree(
      leaves,
      start + k,
      n - k
    );

    return [
      ...proof,
      rightHash
    ];
  }

  //
  // Old tree spans both subtrees
  //
  const proof = await buildConsistencyProofRecursive(
    leaves,
    m - k,
    n - k,
    start + k,
    false
  );

  const leftHash = await hashFullSubtree(
    leaves,
    start,
    k
  );

  return [
    ...proof,
    leftHash
  ];
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;

  while ((k << 1) < n) {
    k <<= 1;
  }

  return k;
}

export async function hashFullSubtree(
  leaves: string[],
  start: number,
  size: number
): Promise<string> {
  if (size === 1) {
    return leaves[start];
  }

  const k = largestPowerOfTwoLessThan(size);

  const left = await hashFullSubtree(leaves, start, k);

  const right = await hashFullSubtree(
    leaves,
    start + k,
    size - k
  );

  return computeNodeHash(left, right);
}