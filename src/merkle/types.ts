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

import { ExternalAnchor, AuditEventType } from "../types";
import type { HybridSignatures } from "../crypto/log-keys";

export interface IncrementalMerkleTree {
  getRoot(): Promise<string>;
  getTreeSize(): Promise<number>;
  appendLeaf(leafHash: string): Promise<{ root: string; leafIndex: number }>;
  getInclusionProof(leafIndex: number, treeSize?: number): Promise<MerkleProof | null>;
  getNode(level: number, idx: number): Promise<string | null>;
}

export interface MerkleProof {
  leafHash: string;
  leafIndex: number;
  siblings: Array<{
    hash: string;
    position: 'left' | 'right';
  }>;
  root: string;
  treeSize: number;
}

export interface ConsistencyProof {
  oldSize: number;
  newSize: number;
  oldRoot: string;
  newRoot: string;
  proof: string[];
}

export interface SignedTreeHead {
  version: string;
  treeSize: number;
  rootHash: string;
  timestamp: string;
  /** ECDSA P-256 (IEEE P1363, base64): checkpoints up to and including the key transition */
  signature?: string;
  signatureAlgorithm?: string;
  /** Ed25519 + ML-DSA-65 over the same message: checkpoints from the key transition on (docs/LOG_KEYS.md) */
  signatures?: HybridSignatures;
  canonicalization?: string;
  previousSTH?: string;
  externalAnchors?: ExternalAnchor[];
}

export interface TransparencyCheckpoint {
  id: number;
  tree_size: number;
  root_hash: string;
  timestamp: string;
  signature: string | null;
  previous_checkpoint_hash: string;
  checkpoint_hash: string;
  external_anchors: string | null;
  rekor_entry_uuid?: string;
  rekor_log_index?: number;
  consistency_proof?: string;
  /** The checkpoint as a C2SP signed note (src/merkle/note.ts); null for checkpoints from before notes */
  note?: string | null;
  /** JSON HybridSignatures (src/crypto/log-keys.ts); null for checkpoints from before the key transition */
  signatures?: string | null;
}

export interface VerifiableLogEntry {
  id: number;
  ca_id: number;
  check_type: AuditEventType;
  target: string;
  success: boolean;
  details: string;
  checked_at: string;
  nonce: string;
  leaf_hash: string;
  tree_position: number;
  inclusion_proof?: MerkleProof;
}

export interface RekorEntry {
  uuid: string;
  logIndex: number;
  integratedTime: number;
  body: string;
  submittedBody?: string;
  inclusionProof: {
    logIndex: number;
    rootHash: string;
    treeSize: number;
    hashes: string[];
  };
}

export interface ValidatedDomain {
  original: string;
  normalized: string;
  labels: string[];
  isValid: boolean;
  error?: string;
}