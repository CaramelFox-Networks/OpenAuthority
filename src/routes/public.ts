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
import { createMerkleStore, getLatestTreeHead } from "../merkle";
import { normalizeHeaders, validateDomainStrict } from "../utils";
import { noteVerifierKey, ed25519NoteVerifierKey, tlogOrigin } from "../merkle/note";
import { keyTransition } from "../merkle/checkpoints";
import { HYBRID_ALGORITHM, keyId, loadLogKeys } from "../crypto/log-keys";

/**
 * The log's keys (docs/LOG_KEYS.md): the ECDSA P-256 key, which signed
 * checkpoints and releases up to the key transition and still signs Rekor
 * anchors, and the hybrid Ed25519 + ML-DSA-65 keys that sign from the
 * transition on. `noteVerifierKey` is the key that signs new checkpoint notes.
 */
export async function handleGetPublicKey(env: Env, corsHeaders: Record<string, string>): Promise<Response> {
  const origin = tlogOrigin(env);
  const hybrid = await loadLogKeys(env);
  const transition = await keyTransition(env);
  const p256Note = env.SIGNING_PUBLIC_KEY ? await noteVerifierKey(origin, env.SIGNING_PUBLIC_KEY) : null;
  const edNote = hybrid ? await ed25519NoteVerifierKey(origin, hybrid.publicKeys.ed25519) : null;
  return new Response(JSON.stringify({
    algorithm: "ECDSA-P256",
    format: "SPKI-Base64",
    publicKey: env.SIGNING_PUBLIC_KEY || null,
    canonicalization: "RFC8785-JCS",
    signatureAlgorithm: "ECDSA-P256-SHA256",
    usage: transition
      ? `Checkpoints and releases up to and including checkpoint ${transition.id} (the key transition), and Rekor anchors`
      : "Verify signatures on tree heads, checkpoints, manifests, and snapshots, and Rekor anchors",
    tlogOrigin: origin,
    noteVerifierKey: transition && edNote ? edNote : p256Note,
    logKeys: hybrid ? {
      algorithm: HYBRID_ALGORITHM,
      usage: "Both sign every checkpoint and release from the key transition on; a verifier requires both signatures",
      ed25519: { publicKey: hybrid.publicKeys.ed25519, format: "raw, base64 (RFC 8032)", keyId: await keyId(hybrid.publicKeys.ed25519) },
      "ml-dsa-65": { publicKey: hybrid.publicKeys["ml-dsa-65"], format: "raw, base64 (FIPS 204)", keyId: await keyId(hybrid.publicKeys["ml-dsa-65"]) },
      noteVerifierKey: edNote
    } : null,
    keyTransition: transition ? { checkpointId: transition.id, checkpointHash: transition.checkpoint_hash } : null
  }, null, 2), {
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

/**
 * The latest signed tree head: the most recent checkpoint, which is stored and
 * anchored in Rekor. Tree heads are never signed on demand, so every signature
 * over a tree head is on the public record.
 *
 * The log may have grown since; `currentTreeSize` reports the unsigned size,
 * and the next checkpoint will cover it.
 */
export async function handleGetTreeHead(env: Env, corsHeaders: Record<string, string>): Promise<Response> {
  const head = await getLatestTreeHead(env);
  if (!head) {
    return new Response(JSON.stringify({ error: "No checkpoint has been published yet" }), {
      status: 404, headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  }
  const currentTreeSize = await createMerkleStore(env).size();
  return new Response(JSON.stringify({ ...head, currentTreeSize }, null, 2), {
    headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "public, max-age=60" }
  });
}

// ============================================
// ROUTE DISPATCHER
// ============================================

export async function handlePublicRoutes(
  request: Request,
  env: Env,
  corsHeaders: HeadersInit
): Promise<Response | null> {
  const url = new URL(request.url);
  const responseHeaders = normalizeHeaders(corsHeaders)

  // Public key
  if (
    request.method === 'GET' &&
    (
      url.pathname === '/api/public-key' ||
      url.pathname === '/api/transparency/public-key'
    ) 
  ){
    return handleGetPublicKey(env, responseHeaders);
  }

// ============================================
// DOMAIN VALIDATION
// ============================================

  if (
    url.pathname === '/api/validate-domain' &&
    request.method === 'GET'
  ) {
    const domain = url.searchParams.get('domain') || '';
    const result = validateDomainStrict(domain);

    return new Response(
      JSON.stringify(result),
      {
        headers: {
          ...corsHeaders,
          'Content-Type': 'application/json',
        },
      }
    );
  }
  return null;
}
