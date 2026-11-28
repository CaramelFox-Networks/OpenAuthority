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

import { Env } from "../types";
import { IncrementalMerkleTree, MerkleProof } from "./types";
import { createMerkleStore, appendLeafStatements } from "./store";

/**
 * Compatibility wrapper over the D1 Merkle store (see store.ts).
 *
 * New code should use createMerkleStore() directly, and append log entries
 * through createAuditLogEntry(), which writes the log row and the tree nodes
 * atomically.
 */
export function createIncrementalMerkleTree(env: Env): IncrementalMerkleTree {
  const store = createMerkleStore(env);

  async function getNode(level: number, idx: number): Promise<string | null> {
    const result = await env.DB.prepare(
      "SELECT hash FROM merkle_nodes WHERE level = ? AND idx = ?"
    ).bind(level, idx).first<{ hash: string }>();
    return result?.hash || null;
  }

  async function getRoot(): Promise<string> {
    return store.rootAt(await store.size());
  }

  /** Append a bare leaf (no log row). Used by tests and tooling only. */
  async function appendLeaf(leafHash: string): Promise<{ root: string; leafIndex: number }> {
    const leafIndex = await store.size();
    await env.DB.batch(await appendLeafStatements(env, leafIndex, leafHash, new Date().toISOString()));
    return { root: await store.rootAt(leafIndex + 1), leafIndex };
  }

  async function getInclusionProof(leafIndex: number, treeSize?: number): Promise<MerkleProof | null> {
    const size = treeSize ?? await store.size();
    if (leafIndex < 0 || leafIndex >= size) return null;
    return store.inclusionProof(leafIndex, size);
  }

  return { getRoot, getTreeSize: store.size, appendLeaf, getInclusionProof, getNode };
}
