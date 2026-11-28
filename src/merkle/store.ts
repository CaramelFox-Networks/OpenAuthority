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

import type { D1PreparedStatement } from "@cloudflare/workers-types/experimental";
import { Env } from "../types";
import { computeNodeHash } from "./tree";
import { MerkleProof } from "./types";

// ============================================================
// D1-BACKED RFC 6962 MERKLE STORE
// ============================================================
//
// merkle_nodes holds, at (level L, idx i), the hash of the COMPLETE subtree
// covering leaves [i * 2^L, (i + 1) * 2^L). Once a subtree is complete it never
// changes, so these nodes are valid for every tree size that contains them.
//
// Every RFC 6962 quantity — MTH(D[a:b]) for the root at any size, PATH(m, D[n])
// and PROOF(m, D[n]) — decomposes into such complete, aligned subtrees, so all
// of them can be computed with O(log^2 n) node reads instead of loading every
// leaf.
//
// (Rows written by the previous implementation for incomplete right-edge
// subtrees may still exist; they are never read, and are overwritten with the
// complete value when the subtree fills.)

/** A contiguous leaf range [start, start + size). */
export interface Range { start: number; size: number }

/** D1 allows at most 100 bound parameters per query. */
const NODE_KEYS_PER_QUERY = 45;

function largestPowerOfTwoBelow(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function isPowerOfTwo(n: number): boolean {
  return n > 0 && (n & (n - 1)) === 0;
}

function log2(n: number): number {
  return Math.round(Math.log2(n));
}

/** The complete aligned subtrees whose hashes are needed to compute MTH of a range. */
export function blocksForRange(r: Range, out: Map<string, [number, number]> = new Map()): Map<string, [number, number]> {
  if (r.size < 1) throw new Error(`empty range at ${r.start}`);
  if (isPowerOfTwo(r.size) && r.start % r.size === 0) {
    const level = log2(r.size);
    const idx = r.start / r.size;
    out.set(`${level}:${idx}`, [level, idx]);
    return out;
  }
  const k = largestPowerOfTwoBelow(r.size);
  blocksForRange({ start: r.start, size: k }, out);
  blocksForRange({ start: r.start + k, size: r.size - k }, out);
  return out;
}

/** RFC 6962 §2.1.1 PATH(m, D[n]) as ranges, with the side each sibling is on. */
export function pathRanges(m: number, n: number, start = 0): Array<Range & { side: 'left' | 'right' }> {
  if (m < 0 || m >= n) throw new Error(`leaf index ${m} outside tree of size ${n}`);
  if (n === 1) return [];
  const k = largestPowerOfTwoBelow(n);
  if (m < k) {
    return [...pathRanges(m, k, start), { start: start + k, size: n - k, side: 'right' }];
  }
  return [...pathRanges(m - k, n - k, start + k), { start, size: k, side: 'left' }];
}

/** RFC 6962 §2.1.2 PROOF(m, D[n]) as ranges. */
export function consistencyRanges(m: number, n: number): Range[] {
  if (m < 1 || m > n) throw new Error(`invalid consistency sizes ${m} -> ${n}`);
  const sub = (mm: number, nn: number, start: number, b: boolean): Range[] => {
    if (mm === nn) return b ? [] : [{ start, size: nn }];
    const k = largestPowerOfTwoBelow(nn);
    if (mm <= k) return [...sub(mm, k, start, b), { start: start + k, size: nn - k }];
    return [...sub(mm - k, nn - k, start + k, false), { start, size: k }];
  };
  return sub(m, n, 0, true);
}

export interface MerkleStore {
  /** Number of leaves currently stored. */
  size(): Promise<number>;
  /** MTH(D[0:size]) */
  rootAt(size: number): Promise<string>;
  /** Hashes of several ranges, fetching every needed node in as few queries as possible. */
  hashRanges(ranges: Range[], size: number): Promise<string[]>;
  inclusionProof(leafIndex: number, size: number): Promise<MerkleProof>;
  consistencyProof(oldSize: number, newSize: number): Promise<{ proof: string[]; oldRoot: string; newRoot: string }>;
}

export function createMerkleStore(env: Env): MerkleStore {
  async function size(): Promise<number> {
    const row = await env.DB.prepare(
      "SELECT MAX(idx) AS m FROM merkle_nodes WHERE level = 0"
    ).first<{ m: number | null }>();
    return row?.m == null ? 0 : row.m + 1;
  }

  async function fetchBlocks(blocks: Map<string, [number, number]>): Promise<Map<string, string>> {
    const keys = [...blocks.values()];
    const out = new Map<string, string>();
    for (let i = 0; i < keys.length; i += NODE_KEYS_PER_QUERY) {
      const chunk = keys.slice(i, i + NODE_KEYS_PER_QUERY);
      const where = chunk.map(() => "(level = ? AND idx = ?)").join(" OR ");
      const rows = await env.DB.prepare(
        `SELECT level, idx, hash FROM merkle_nodes WHERE ${where}`
      ).bind(...chunk.flat()).all<{ level: number; idx: number; hash: string }>();
      for (const r of rows.results) out.set(`${r.level}:${r.idx}`, r.hash);
    }
    for (const k of blocks.keys()) {
      if (!out.has(k)) throw new Error(`Merkle store is missing complete subtree ${k}`);
    }
    return out;
  }

  async function hashRanges(ranges: Range[], treeSize: number): Promise<string[]> {
    const needed = new Map<string, [number, number]>();
    for (const r of ranges) {
      if (r.start < 0 || r.start + r.size > treeSize) {
        throw new Error(`range [${r.start}, ${r.start + r.size}) outside tree of size ${treeSize}`);
      }
      blocksForRange(r, needed);
    }
    const nodes = await fetchBlocks(needed);
    const memo = new Map<string, string>();
    const hashOf = async (r: Range): Promise<string> => {
      const key = `${r.start}+${r.size}`;
      const hit = memo.get(key);
      if (hit) return hit;
      let h: string;
      if (isPowerOfTwo(r.size) && r.start % r.size === 0) {
        h = nodes.get(`${log2(r.size)}:${r.start / r.size}`)!;
      } else {
        const k = largestPowerOfTwoBelow(r.size);
        h = await computeNodeHash(
          await hashOf({ start: r.start, size: k }),
          await hashOf({ start: r.start + k, size: r.size - k })
        );
      }
      memo.set(key, h);
      return h;
    };
    const out: string[] = [];
    for (const r of ranges) out.push(await hashOf(r));
    return out;
  }

  async function rootAt(treeSize: number): Promise<string> {
    if (treeSize === 0) return '';
    return (await hashRanges([{ start: 0, size: treeSize }], treeSize))[0];
  }

  async function inclusionProof(leafIndex: number, treeSize: number): Promise<MerkleProof> {
    const path = pathRanges(leafIndex, treeSize);
    const [leaf, root, ...siblings] = await hashRanges(
      [{ start: leafIndex, size: 1 }, { start: 0, size: treeSize }, ...path],
      treeSize
    );
    return {
      leafHash: leaf,
      leafIndex,
      treeSize,
      root,
      siblings: siblings.map((hash, i) => ({ hash, position: path[i].side }))
    };
  }

  async function consistencyProof(oldSize: number, newSize: number) {
    const ranges = consistencyRanges(oldSize, newSize);
    const [oldRoot, newRoot, ...proof] = await hashRanges(
      [{ start: 0, size: oldSize }, { start: 0, size: newSize }, ...ranges],
      newSize
    );
    return { proof, oldRoot, newRoot };
  }

  return { size, rootAt, hashRanges, inclusionProof, consistencyProof };
}

/**
 * Statements that append one leaf at index `leafIndex` (= current size):
 * the leaf itself plus every subtree that this leaf completes.
 *
 * The leaf row uses a plain INSERT, so if another writer already took this
 * index the statement fails and the caller's batch rolls back.
 */
export async function appendLeafStatements(
  env: Env,
  leafIndex: number,
  leafHash: string,
  now: string
): Promise<D1PreparedStatement[]> {
  return appendLeavesStatements(env, leafIndex, [leafHash], now);
}

/**
 * Statements that append consecutive leaves starting at `startIndex`, plus
 * every subtree they complete, for one atomic batch. Subtrees completed
 * inside the batch are computed here; older left siblings are read from the
 * store.
 */
export async function appendLeavesStatements(
  env: Env,
  startIndex: number,
  leafHashes: string[],
  now: string
): Promise<D1PreparedStatement[]> {
  // Levels completed by leaf i: L such that (i + 1) is a multiple of 2^L.
  const completed: Array<{ level: number; idx: number; leftSibling: [number, number] }> = [];
  for (let i = startIndex; i < startIndex + leafHashes.length; i++) {
    for (let level = 1; (i + 1) % 2 ** level === 0; level++) {
      const idx = (i + 1) / 2 ** level - 1;
      completed.push({ level, idx, leftSibling: [level - 1, idx * 2] });
    }
  }
  // A left sibling covers leaves from idx * 2^level; it is in the store
  // unless it starts inside this batch.
  const stored = completed.filter(c => c.idx * 2 ** c.level < startIndex);

  const nodes = new Map<string, string>();
  for (let i = 0; i < stored.length; i += NODE_KEYS_PER_QUERY) {
    const chunk = stored.slice(i, i + NODE_KEYS_PER_QUERY);
    const where = chunk.map(() => "(level = ? AND idx = ?)").join(" OR ");
    const rows = await env.DB.prepare(`SELECT level, idx, hash FROM merkle_nodes WHERE ${where}`)
      .bind(...chunk.flatMap(c => c.leftSibling))
      .all<{ level: number; idx: number; hash: string }>();
    for (const r of rows.results) nodes.set(`${r.level}:${r.idx}`, r.hash);
  }

  const statements: D1PreparedStatement[] = [];
  for (const [k, leafHash] of leafHashes.entries()) {
    const leafIndex = startIndex + k;
    nodes.set(`0:${leafIndex}`, leafHash);
    statements.push(env.DB.prepare("INSERT INTO merkle_nodes (level, idx, hash, updated_at) VALUES (0, ?, ?, ?)")
      .bind(leafIndex, leafHash, now));

    let current = leafHash;
    for (let level = 1; (leafIndex + 1) % 2 ** level === 0; level++) {
      const idx = (leafIndex + 1) / 2 ** level - 1;
      const left = nodes.get(`${level - 1}:${idx * 2}`);
      if (!left) {
        throw new Error(`Merkle store is missing subtree ${level - 1}:${idx * 2}`);
      }
      current = await computeNodeHash(left, current);
      nodes.set(`${level}:${idx}`, current);
      statements.push(
        env.DB.prepare("INSERT OR REPLACE INTO merkle_nodes (level, idx, hash, updated_at) VALUES (?, ?, ?, ?)")
          .bind(level, idx, current, now)
      );
    }
  }
  return statements;
}
