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

import { Env } from '../types';
import { MAX_MERKLE_TREE_SIZE, MERKLE_TREE_VERSION } from '../config';
import { verifyRekorEntry } from '../rekor'
import { getInclusionProofForEntry, computeLeafHash, TransparencyCheckpoint, createMerkleStore, buildMerkleTree } from '../merkle';
import { canonicalizeJSON, sha256, normalizeHeaders, pagination, paginationFromURL, cachedResponse } from '../utils';
import { canonicalEntry } from '../trust/log-eligibility';
import { buildVerificationSummary } from '../services';
import { handleGetTreeHead } from './public';

export async function handleGetInclusionProof(
  env: Env, 
  entryId: string, 
  corsHeaders: Record<string, string>
): Promise<Response> {
  if (!/^\d+$/.test(entryId)) {
    return new Response(
      JSON.stringify({ error: "Invalid entry ID" }),
      { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  const proof = await getInclusionProofForEntry(env, parseInt(entryId));

  if (!proof) {
    return new Response(
      JSON.stringify({ error: "Entry not found or has no leaf hash" }),
      { status: 404, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  return new Response(JSON.stringify({
    entryId: parseInt(entryId),
    proof,
    verificationInstructions: {
      description: "To verify this proof, compute the leaf hash from entry data using RFC 8785 canonical JSON, then walk up the tree using siblings",
      algorithm: "RFC 6962 Merkle Tree with domain separation (0x00 for leaves, 0x01 for nodes)",
      canonicalization: "RFC 8785 JSON Canonicalization Scheme (JCS)"
    }
  }, null, 2), {
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

export async function handleGetConsistencyProof(
  env: Env,
  oldSize: number,
  newSize: number,
  corsHeaders: Record<string, string>
): Promise<Response> {
  const json = { ...corsHeaders, "Content-Type": "application/json" };
  if (!Number.isSafeInteger(oldSize) || !Number.isSafeInteger(newSize) || oldSize < 1 || newSize < oldSize) {
    return new Response(
      JSON.stringify({ error: "Invalid tree sizes: need 1 <= oldSize <= newSize" }),
      { status: 400, headers: json }
    );
  }
  if (newSize > MAX_MERKLE_TREE_SIZE) {
    return new Response(
      JSON.stringify({ error: `newSize exceeds maximum of ${MAX_MERKLE_TREE_SIZE}` }),
      { status: 400, headers: json }
    );
  }

  const store = createMerkleStore(env);
  const size = await store.size();
  if (newSize > size) {
    return new Response(
      JSON.stringify({ error: `newSize ${newSize} exceeds current tree size ${size}` }),
      { status: 400, headers: json }
    );
  }

  // A proof between two sizes that both exist never changes.
  return cachedResponse(`consistency:${oldSize}:${newSize}`, 86400 * 365, async () => {
    const p = oldSize === newSize
      ? { proof: [], oldRoot: await store.rootAt(oldSize), newRoot: await store.rootAt(newSize) }
      : await store.consistencyProof(oldSize, newSize);
    return new Response(JSON.stringify({
      proof: { oldSize, newSize, oldRoot: p.oldRoot, newRoot: p.newRoot, proof: p.proof },
      verificationInstructions: {
        description: "RFC 6962 PROOF(oldSize, D[newSize]); verify with RFC 9162 section 2.1.4.2 against both roots",
        algorithm: "RFC 6962 consistency proof"
      }
    }, null, 2), { headers: { ...json, "Cache-Control": "public, max-age=31536000, immutable" } });
  });
}

/**
 * Server-side self-check. Recomputes every entry's leaf hash from its row,
 * rebuilds the root from the ROWS' leaf hashes and requires it to equal both
 * the stored tree and the latest signed checkpoint (so rows and tree can't
 * silently diverge), verifies that checkpoint's signature, and checks the
 * most recent Rekor anchors are signed with this log's key.
 *
 * This is the operator checking itself; independent verification is the
 * monitor's job (monitor/README.md). Results are cached per tree size.
 */
export async function handleTransparencyVerify(
  env: Env,
  corsHeaders: Record<string, string>
): Promise<Response> {
  const store = createMerkleStore(env);
  const size = await store.size();
  const latest = await env.DB.prepare(
    "SELECT * FROM transparency_checkpoints ORDER BY id DESC LIMIT 1"
  ).first<TransparencyCheckpoint>();
  return cachedResponse(`verify:${size}:${latest?.id ?? 0}`, 600, () => runSelfCheck(env, size, latest, corsHeaders));
}

async function runSelfCheck(
  env: Env,
  treeSize: number,
  latestCheckpoint: TransparencyCheckpoint | null,
  corsHeaders: Record<string, string>
): Promise<Response> {
  const store = createMerkleStore(env);
  const entries = await env.DB.prepare(`
    SELECT * FROM verification_log ORDER BY tree_position ASC
  `).all<any>();

  let localValid = true;
  let localErrorMessage = "";
  let entriesVerified = 0;

  for (const [i, entry] of entries.results.entries()) {
    if (entry.tree_position !== i || !entry.leaf_hash || !entry.nonce) {
      localValid = false;
      localErrorMessage = `Entry ${entry.id} has position ${entry.tree_position} (expected ${i}) or no leaf hash/nonce`;
      break;
    }
    const computedHash = await computeLeafHash(canonicalEntry(entry));
    if (computedHash !== entry.leaf_hash) {
      localValid = false;
      localErrorMessage = `Leaf hash mismatch at entry ${entry.id}: computed ${computedHash.substring(0, 16)}..., stored ${entry.leaf_hash.substring(0, 16)}...`;
      break;
    }
    entriesVerified++;
  }
  if (localValid && entries.results.length !== treeSize) {
    localValid = false;
    localErrorMessage = `Log has ${entries.results.length} rows but the tree has ${treeSize} leaves`;
  }

  const leafHashes = entries.results.map((e: any) => e.leaf_hash as string);
  const computedRoot = localValid && treeSize ? (await buildMerkleTree(leafHashes)).root : "";

  let checkpointValid = true;
  let checkpointError = "";
  if (localValid && latestCheckpoint) {
    const m = latestCheckpoint.tree_size;
    const fromRows = m <= leafHashes.length ? (await buildMerkleTree(leafHashes.slice(0, m))).root : "";
    const fromTree = m <= treeSize ? await store.rootAt(m) : "";
    if (fromRows !== latestCheckpoint.root_hash) {
      checkpointValid = false;
      checkpointError = `Log rows do not reproduce checkpoint ${latestCheckpoint.id}'s root`;
    } else if (fromTree !== latestCheckpoint.root_hash) {
      checkpointValid = false;
      checkpointError = `Stored tree does not reproduce checkpoint ${latestCheckpoint.id}'s root`;
    } else if (computedRoot !== await store.rootAt(treeSize)) {
      checkpointValid = false;
      checkpointError = "Log rows and stored tree disagree after the latest checkpoint";
    } else {
      const cpHash = await sha256(canonicalizeJSON({
        tree_size: latestCheckpoint.tree_size, root_hash: latestCheckpoint.root_hash,
        timestamp: latestCheckpoint.timestamp, previous_checkpoint_hash: latestCheckpoint.previous_checkpoint_hash
      }));
      if (cpHash !== latestCheckpoint.checkpoint_hash) {
        checkpointValid = false;
        checkpointError = "Checkpoint hash does not match its contents";
      } else if (env.SIGNING_PUBLIC_KEY && !await verifyCheckpointSignature(env.SIGNING_PUBLIC_KEY, latestCheckpoint)) {
        checkpointValid = false;
        checkpointError = "Checkpoint signature does not verify with this log's key";
      }
    }
  }

  const externalVerifications: Array<{ type: string; valid: boolean; error?: string; uuid?: string }> = [];
  const checkpointsWithRekor = await env.DB.prepare(`
    SELECT rekor_entry_uuid, checkpoint_hash FROM transparency_checkpoints
    WHERE rekor_entry_uuid IS NOT NULL
    ORDER BY id DESC LIMIT 5
  `).all<{ rekor_entry_uuid: string; checkpoint_hash: string }>();
  for (const cp of checkpointsWithRekor.results) {
    const rekorResult = await verifyRekorEntry(cp.rekor_entry_uuid, cp.checkpoint_hash, env.SIGNING_PUBLIC_KEY);
    externalVerifications.push({ type: 'rekor', valid: rekorResult.valid, error: rekorResult.error, uuid: cp.rekor_entry_uuid });
  }

  const overallValid = localValid && checkpointValid;
  const summary = buildVerificationSummary(localValid, checkpointValid, entriesVerified, entries.results.length,
    externalVerifications, checkpointError);
  const rekor = externalVerifications.filter(v => v.type === 'rekor');

  return new Response(JSON.stringify({
    valid: overallValid,
    summary,
    localIntegrity: {
      valid: localValid,
      entriesVerified,
      totalEntries: entries.results.length,
      error: localErrorMessage || null
    },
    merkleTree: {
      valid: checkpointValid,
      computedRoot: computedRoot || null,
      expectedRoot: latestCheckpoint?.root_hash ?? null,
      currentTreeSize: treeSize,
      checkpointTreeSize: latestCheckpoint?.tree_size || 0,
      error: checkpointError || null
    },
    externalAnchors: {
      rekor: {
        verified: rekor.filter(v => v.valid).length,
        total: rekor.length,
        results: rekor.map(v => ({
          uuid: v.uuid, valid: v.valid, error: v.error || null,
          searchUrl: v.uuid ? `https://search.sigstore.dev/?uuid=${v.uuid}` : null
        }))
      }
    },
    verifiedAt: new Date().toISOString(),
    canonicalization: "RFC8785-JCS",
    verificationInstructions: {
      description: "This is the operator's own check. For independent verification run monitor/oa_monitor.py.",
      steps: [
        "1. Fetch all entries from /api/audit/export",
        "2. For each entry, canonicalize using RFC 8785 JCS and compute SHA256(0x00 || canonical_json)",
        "3. Compare computed leaf hashes against stored leaf_hash values",
        "4. Build the RFC 6962 Merkle tree (node_hash = SHA256(0x01 || left || right)) and compare to every checkpoint's root_hash",
        "5. Verify checkpoint signatures with /api/transparency/public-key and their Rekor anchors"
      ],
      publicKeyUrl: "/api/transparency/public-key"
    }
  }, null, 2), {
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

async function verifyCheckpointSignature(publicKeyB64: string, cp: TransparencyCheckpoint): Promise<boolean> {
  if (!cp.signature) return false;
  try {
    const key = await crypto.subtle.importKey("spki", Uint8Array.from(atob(publicKeyB64), c => c.charCodeAt(0)),
      { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const msg = canonicalizeJSON({ version: MERKLE_TREE_VERSION, treeSize: cp.tree_size, rootHash: cp.root_hash,
      timestamp: cp.timestamp, previousSTH: cp.previous_checkpoint_hash });
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key,
      Uint8Array.from(atob(cp.signature), c => c.charCodeAt(0)), new TextEncoder().encode(msg));
  } catch {
    return false;
  }
}

export async function handleVerifyRekor(
  uuid: string | null,
  hash: string | null,
  corsHeaders: Record<string, string>
): Promise<Response> {
  if (!uuid || !hash) {
    return new Response(
      JSON.stringify({ error: "Missing uuid or hash parameter" }),
      { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  const result = await verifyRekorEntry(uuid, hash);

  return new Response(JSON.stringify({
    uuid,
    expectedHash: hash,
    ...result,
    verifiedAt: new Date().toISOString(),
    rekorUrl: `https://search.sigstore.dev/?uuid=${uuid}`
  }, null, 2), {
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

export async function handleListCheckpoints(
  env: Env, 
  corsHeaders: Record<string, string>,
  page: number,
  limit: number
): Promise<Response> {
  const { offset, limit: safeLimit, page: safePage } = pagination(page, limit);
  page = safePage;

  const countResult = await env.DB.prepare(
    "SELECT COUNT(*) as total FROM transparency_checkpoints"
  ).first<{ total: number }>();

  const total = countResult?.total || 0;

  const results = await env.DB.prepare(`
    SELECT * FROM transparency_checkpoints
    ORDER BY id DESC
    LIMIT ? OFFSET ?
  `).bind(safeLimit, offset).all<TransparencyCheckpoint>();

  const checkpoints = results.results.map(cp => ({
    ...cp,
    consistency_proof: cp.consistency_proof ? JSON.parse(cp.consistency_proof) : null,
    external_anchors: cp.external_anchors ? JSON.parse(cp.external_anchors) : []
  }));

  return new Response(JSON.stringify({
    checkpoints,
    pagination: {
      page,
      limit: safeLimit,
      total,
      totalPages: Math.ceil(total / safeLimit)
    }
  }, null, 2), {
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

export async function handleGetCheckpoint(
  env: Env, 
  id: string, 
  corsHeaders: Record<string, string>
): Promise<Response> {
  if (!/^\d+$/.test(id)) {
    return new Response(
      JSON.stringify({ error: "Invalid checkpoint ID" }),
      { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  const checkpoint = await env.DB.prepare(`
    SELECT * FROM transparency_checkpoints WHERE id = ?
  `).bind(id).first<TransparencyCheckpoint>();

  if (!checkpoint) {
    return new Response(
      JSON.stringify({ error: "Checkpoint not found" }),
      { status: 404, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  return new Response(JSON.stringify({
    ...checkpoint,
    external_anchors: checkpoint.external_anchors ? JSON.parse(checkpoint.external_anchors) : []
  }, null, 2), {
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

// ============================================
// ROUTE DISPATCHER
// ============================================

export async function handleTransparencyRoutes(
  request: Request,
  env: Env,
  corsHeaders: HeadersInit
): Promise<Response | null> {
  const url = new URL(request.url);
  const headers = normalizeHeaders(corsHeaders);

  if (
    request.method === 'GET' &&
    url.pathname === '/api/transparency/tree-head'
  ) {
    return handleGetTreeHead(
      env,
      headers
    );
  }

  if (
    request.method === 'GET' &&
    url.pathname.startsWith('/api/transparency/proof/')
  ) {
    const entryId = url.pathname.split('/').pop()!;

    return handleGetInclusionProof(
      env,
      entryId,
      headers
    );
  }

  if (
    request.method === 'GET' &&
    url.pathname === '/api/transparency/consistency'
  ) {
    const int = (v: string | null) => (v !== null && /^\d{1,12}$/.test(v) ? Number(v) : NaN);
    const oldSize = int(url.searchParams.get('oldSize'));
    const newSize = int(url.searchParams.get('newSize'));

    return handleGetConsistencyProof(
      env,
      oldSize,
      newSize,
      headers
    );
  }

  if (
    request.method === 'GET' &&
    url.pathname === '/api/transparency/checkpoints'
  ) {
    const { page, limit } = paginationFromURL(url);

    return handleListCheckpoints(
      env,
      headers,
      page,
      limit
    );
  }

  if (
    request.method === 'GET' &&
    url.pathname.startsWith('/api/transparency/checkpoint/')
  ) {
    const id = url.pathname.split('/').pop()!;

    return handleGetCheckpoint(
      env,
      id,
      headers
    );
  }

  if (
    request.method === 'POST' &&
    url.pathname === '/api/transparency/verify'
  ) {
    return handleTransparencyVerify(
      env,
      headers
    );
  }

  if (
    request.method === 'POST' &&
    url.pathname === '/api/transparency/verify-rekor'
  ) {
    const body = await request.json() as {
      uuid?: string;
      hash?: string;
    };

    return handleVerifyRekor(
      body.uuid ?? null,
      body.hash ?? null,
      headers
    );
  }

  return null;
}