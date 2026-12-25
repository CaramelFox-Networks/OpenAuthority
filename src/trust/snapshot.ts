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
import { TransparencyCheckpoint } from "../merkle/types";
import { checkpointAsTreeHead, PublishedTreeHead } from "../merkle/checkpoints";
import { getOrPublishLatestRelease, verifyRelease, Release, EvidenceDocument, ReleaseManifest, ReleaseSignatureAlgorithm, ReleaseVerificationKeys } from "./release";
import type { HybridSignatures } from "../crypto/log-keys";

// ============================================================
// TRUST STORE SNAPSHOT
// ============================================================
//
// A snapshot is the latest trust store release in one self-contained
// document: the signed manifest, every evidence document, and the checkpoint
// it rests on with that checkpoint's external anchors. It can be verified
// offline with verifyTrustStoreSnapshot() / POST /api/transparency/verify-snapshot.
//
// (Earlier versions embedded the entire audit log and a tree head signed at
// request time. The full log is available from /api/audit/export; tree heads
// are no longer signed on demand.)

export interface TrustStoreSnapshot {
  type: "openauthority-trust-store-snapshot";
  releaseId: number;
  manifest: ReleaseManifest;
  signature: string | null;
  /** Release format 5: Ed25519 + ML-DSA-65 over the canonical manifest */
  signatures?: HybridSignatures | null;
  signatureAlgorithm: ReleaseSignatureAlgorithm;
  manifestSha256: string;
  evidence: EvidenceDocument[];
  treeHead: PublishedTreeHead;
  externalAnchors: unknown[];
  canonicalization: "RFC8785-JCS";
}

export async function generateTrustStoreSnapshot(env: Env): Promise<TrustStoreSnapshot | null> {
  const release = await getOrPublishLatestRelease(env);
  if (!release) return null;
  const cp = await env.DB.prepare("SELECT * FROM transparency_checkpoints WHERE id = ?")
    .bind(release.manifest.checkpoint.id).first<TransparencyCheckpoint>();
  if (!cp) throw new Error(`Release ${release.id} refers to missing checkpoint ${release.manifest.checkpoint.id}`);
  let anchors: unknown[] = [];
  try { anchors = cp.external_anchors ? JSON.parse(cp.external_anchors) : []; } catch { /* keep empty */ }
  return {
    type: "openauthority-trust-store-snapshot",
    releaseId: release.id!,
    manifest: release.manifest,
    signature: release.signature,
    signatures: release.signatures ?? null,
    signatureAlgorithm: release.signatureAlgorithm,
    manifestSha256: release.manifestSha256,
    evidence: release.evidence,
    treeHead: checkpointAsTreeHead(cp),
    externalAnchors: anchors,
    canonicalization: "RFC8785-JCS"
  };
}

export async function verifyTrustStoreSnapshot(
  snapshot: Pick<Release, "manifest" | "manifestSha256" | "signature" | "evidence" | "signatures">,
  keys?: string | ReleaseVerificationKeys
): Promise<{ valid: boolean; errors: string[]; certificateCount: number }> {
  if (!snapshot?.manifest || !Array.isArray(snapshot.manifest.certificates) || !Array.isArray(snapshot.evidence)) {
    return { valid: false, errors: ["Not a trust store snapshot (missing manifest, certificates or evidence)"], certificateCount: 0 };
  }
  const r = await verifyRelease(snapshot, keys);
  return { ...r, certificateCount: snapshot.manifest.certificates.length };
}
