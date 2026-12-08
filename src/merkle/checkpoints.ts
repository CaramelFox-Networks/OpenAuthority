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

import { Env, ExternalAnchor } from "../types";
import { SignedTreeHead, TransparencyCheckpoint, RekorEntry } from "./types";
import { MERKLE_TREE_VERSION, CHECKPOINT_INTERVAL_ENTRIES, CHECKPOINT_INTERVAL_HOURS, CONSISTENCY_PROOF_VERSION } from "../config/";
import { createMerkleStore } from "./store";
import { canonicalizeJSON, sha256 } from "../utils";
import { submitToRekor, createRFC3161Timestamp } from "../rekor";
import { signCheckpointNote } from "./note";
import { ensureSchema } from "../db/schema";
import { LogKeys, loadLogKeys, parseHybridSignatures, verifyHybrid } from "../crypto/log-keys";

// ============================================================
// SIGNED TREE HEADS
// ============================================================
//
// A tree head is signed only when a checkpoint is created, and every signed
// head is stored as that checkpoint and anchored in Rekor. The API serves the
// latest checkpoint rather than signing a fresh head per request, so every
// signature the log key has ever made over a tree head is on the public
// record, and two different views of the log cannot both be backed by
// unpublished signatures.
//
// Up to the key transition (docs/LOG_KEYS.md) tree heads are signed with the
// ECDSA P-256 key; from it on, with the hybrid Ed25519 + ML-DSA-65 keys. The
// transition checkpoint is signed with both, so the P-256 key vouches for the
// hybrid keys taking over the chain, and its root commits to every entry
// signed before. After it, P-256 signs no checkpoint.

async function importSigningKey(env: Env): Promise<CryptoKey | null> {
  if (!env.SIGNING_PRIVATE_KEY) return null;
  const keyData = Uint8Array.from(atob(env.SIGNING_PRIVATE_KEY), c => c.charCodeAt(0));
  return crypto.subtle.importKey("pkcs8", keyData, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}

/** The text every signature over a tree head covers, P-256 and hybrid alike. */
export function treeHeadMessage(sth: Pick<SignedTreeHead, "version" | "treeSize" | "rootHash" | "timestamp" | "previousSTH">): string {
  return canonicalizeJSON({
    version: sth.version,
    treeSize: sth.treeSize,
    rootHash: sth.rootHash,
    timestamp: sth.timestamp,
    previousSTH: sth.previousSTH
  });
}

/**
 * Sign tree head fields: with the P-256 key when `ecdsa` (and it is
 * configured), and with the hybrid keys when given. Throws if a key is
 * configured but signing fails.
 */
export async function createSignedTreeHead(
  env: Env,
  treeSize: number,
  rootHash: string,
  previousSTHHash?: string,
  timestamp: string = new Date().toISOString(),
  keys: { ecdsa?: boolean; hybrid?: LogKeys | null } = { ecdsa: true }
): Promise<SignedTreeHead> {
  const sth: SignedTreeHead = {
    version: MERKLE_TREE_VERSION,
    treeSize,
    rootHash,
    timestamp,
    previousSTH: previousSTHHash || 'GENESIS',
    canonicalization: 'RFC8785-JCS'
  };

  const sthData = treeHeadMessage(sth);
  const key = keys.ecdsa ? await importSigningKey(env) : null;
  if (key) {
    const signature = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(sthData)
    );
    sth.signature = btoa(String.fromCharCode(...new Uint8Array(signature)));
    sth.signatureAlgorithm = "ECDSA-P256-SHA256";
  }
  if (keys.hybrid) sth.signatures = await keys.hybrid.sign(sthData);
  if (!sth.signature && !sth.signatures) console.warn("No signing key configured: tree head is unsigned");
  return sth;
}

export interface PublishedTreeHead extends SignedTreeHead {
  checkpointId: number;
  checkpointHash: string;
  /** The same checkpoint as a C2SP signed note (src/merkle/note.ts), if it has one */
  note?: string;
}

/** The latest checkpoint, as a signed tree head. */
export async function getLatestTreeHead(env: Env): Promise<PublishedTreeHead | null> {
  const cp = await env.DB.prepare(`
    SELECT * FROM transparency_checkpoints ORDER BY id DESC LIMIT 1
  `).first<TransparencyCheckpoint>();
  return cp ? checkpointAsTreeHead(cp) : null;
}

export function checkpointAsTreeHead(cp: TransparencyCheckpoint): PublishedTreeHead {
  return {
    version: MERKLE_TREE_VERSION,
    treeSize: cp.tree_size,
    rootHash: cp.root_hash,
    timestamp: cp.timestamp,
    previousSTH: cp.previous_checkpoint_hash,
    signature: cp.signature ?? undefined,
    signatureAlgorithm: cp.signature ? "ECDSA-P256-SHA256" : undefined,
    signatures: parseHybridSignatures(cp.signatures) ?? undefined,
    canonicalization: 'RFC8785-JCS',
    checkpointId: cp.id,
    checkpointHash: cp.checkpoint_hash,
    ...(cp.note ? { note: cp.note } : {})
  };
}

// ============================================================
// CHECKPOINT MANAGEMENT
// ============================================================

/**
 * A checkpoint the log can't reconcile with the previous one: the tree shrank,
 * or the log no longer reproduces the previous root. Nothing is signed,
 * anchored or released; the cron step fails (alert, /health) until a human
 * has looked.
 */
export class CheckpointConsistencyError extends Error {}

/**
 * Sign, store and anchor a checkpoint of the current tree, chained to the
 * previous one. In this order, so nothing inconsistent or duplicated is ever
 * signed or anchored:
 *
 *  1. The log must still reproduce the previous checkpoint's root and extend
 *     it (a consistency proof that checks out), or this throws before anything
 *     is signed.
 *  2. The row is inserted only if no checkpoint chains from the same previous
 *     one yet (one atomic statement; the unique index from migration 0007
 *     enforces it as well). A concurrent run that lost the race returns null,
 *     having anchored nothing, so the chain can't fork.
 *  3. Only then is it anchored in Rekor and timestamped, and the anchors added.
 */
export async function createCheckpoint(env: Env): Promise<TransparencyCheckpoint | null> {
  const store = createMerkleStore(env);
  const treeSize = await store.size();

  if (treeSize === 0) return null;

  const root = await store.rootAt(treeSize);

  const prevCheckpoint = await env.DB.prepare(`
    SELECT checkpoint_hash, tree_size, root_hash
    FROM transparency_checkpoints
    ORDER BY id DESC LIMIT 1
  `).first<{ checkpoint_hash: string; tree_size: number; root_hash: string; }>();

  if (prevCheckpoint && prevCheckpoint.tree_size === treeSize) {
    return null; // nothing new to checkpoint
  }

  let consistencyProof: string | null = null;
  if (prevCheckpoint) {
    if (treeSize < prevCheckpoint.tree_size) {
      throw new CheckpointConsistencyError(
        `Refusing to checkpoint: the log has ${treeSize} entries, fewer than the ` +
        `${prevCheckpoint.tree_size} of the previous checkpoint`
      );
    }
    const proof = await store.consistencyProof(prevCheckpoint.tree_size, treeSize);
    if (proof.oldRoot !== prevCheckpoint.root_hash || proof.newRoot !== root) {
      throw new CheckpointConsistencyError(
        `Refusing to checkpoint at size ${treeSize}: the log does not reproduce the ` +
        `previous checkpoint's root at size ${prevCheckpoint.tree_size}`
      );
    }
    consistencyProof = JSON.stringify({
      proof_version: CONSISTENCY_PROOF_VERSION,
      from_tree_size: prevCheckpoint.tree_size,
      to_tree_size: treeSize,
      proof: {
        oldSize: prevCheckpoint.tree_size,
        newSize: treeSize,
        oldRoot: proof.oldRoot,
        newRoot: proof.newRoot,
        proof: proof.proof
      }
    });
  }

  const previousCheckpointHash = prevCheckpoint?.checkpoint_hash || 'GENESIS';

  // Which keys sign: P-256 up to and including the key transition, the hybrid keys from it on
  await ensureSchema(env);   // note, signatures
  const hybrid = await loadLogKeys(env);
  const transition = await keyTransition(env);
  if (transition && !hybrid) {
    throw new Error(
      `The log keys changed at checkpoint ${transition.id}: LOG_ED25519_SEED and LOG_MLDSA65_SEED are required, ` +
      `and the P-256 key alone no longer signs checkpoints`
    );
  }
  if (hybrid && !transition && prevCheckpoint && !env.SIGNING_PRIVATE_KEY) {
    throw new Error(
      "The first checkpoint signed with the hybrid keys must also be signed with the P-256 key " +
      "(SIGNING_PRIVATE_KEY), which vouches for the new keys taking over the chain"
    );
  }
  const ecdsa = !transition;

  const sth = await createSignedTreeHead(env, treeSize, root, previousCheckpointHash, undefined, { ecdsa, hybrid });

  const checkpointDataObj = {
    tree_size: treeSize,
    root_hash: root,
    timestamp: sth.timestamp,
    previous_checkpoint_hash: previousCheckpointHash
  };
  const checkpointData = canonicalizeJSON(checkpointDataObj);
  const checkpointHash = await sha256(checkpointData);
  const note = await signCheckpointNote(env, treeSize, root, { ecdsa, ed25519: hybrid });

  let inserted: number;
  try {
    const result = await env.DB.prepare(`
      INSERT INTO transparency_checkpoints (
        tree_size, root_hash, timestamp, signature,
        previous_checkpoint_hash, checkpoint_hash, external_anchors,
        consistency_proof, rekor_entry_uuid, rekor_log_index, note, signatures
      )
      SELECT ?, ?, ?, ?, ?, ?, '[]', ?, NULL, NULL, ?, ?
      WHERE NOT EXISTS (SELECT 1 FROM transparency_checkpoints WHERE previous_checkpoint_hash = ?)
    `).bind(
      treeSize, root, sth.timestamp, sth.signature ?? null,
      previousCheckpointHash, checkpointHash, consistencyProof, note,
      sth.signatures ? JSON.stringify(sth.signatures) : null, previousCheckpointHash
    ).run();
    inserted = result.meta?.changes ?? 1;
  } catch (e) {
    if (!/UNIQUE constraint/i.test(String(e))) throw e;
    inserted = 0;
  }
  if (inserted === 0) {
    console.warn(`Checkpoint at size ${treeSize} not created: another run already extended checkpoint ${previousCheckpointHash.substring(0, 16)}...`);
    return null;
  }

  const { anchors: externalAnchors, rekorEntry } = await anchor(env, checkpointHash, checkpointData, true, true);
  await env.DB.prepare(`
    UPDATE transparency_checkpoints
    SET external_anchors = ?, rekor_entry_uuid = ?, rekor_log_index = ?
    WHERE checkpoint_hash = ?
  `).bind(
    JSON.stringify(externalAnchors), rekorEntry?.uuid ?? null, rekorEntry?.logIndex ?? null, checkpointHash
  ).run();

  console.log(`Checkpoint created: tree_size=${treeSize}, root=${root.substring(0, 16)}...`);

  return await env.DB.prepare(`
    SELECT * FROM transparency_checkpoints WHERE checkpoint_hash = ?
  `).bind(checkpointHash).first<TransparencyCheckpoint>();
}

/**
 * The key transition: the first checkpoint signed with the hybrid keys, or
 * null if there is none yet. From it on, every checkpoint and release must be
 * hybrid-signed.
 */
export async function keyTransition(env: Env): Promise<{ id: number; checkpoint_hash: string } | null> {
  await ensureSchema(env);   // signatures
  return env.DB.prepare(`
    SELECT id, checkpoint_hash FROM transparency_checkpoints WHERE signatures IS NOT NULL ORDER BY id ASC LIMIT 1
  `).first<{ id: number; checkpoint_hash: string }>();
}

async function verifyP256(publicKeyB64: string, sigB64: string, message: string): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey("spki", Uint8Array.from(atob(publicKeyB64), c => c.charCodeAt(0)),
      { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key,
      Uint8Array.from(atob(sigB64), c => c.charCodeAt(0)), new TextEncoder().encode(message));
  } catch {
    return false;
  }
}

/**
 * Check a stored checkpoint's signatures with this log's configured keys.
 * Returns null if they verify, otherwise why not. A checkpoint after the key
 * transition must carry hybrid signatures; a P-256 signature counts only up
 * to and including the transition.
 */
export async function checkpointSignatureProblem(env: Env, cp: TransparencyCheckpoint): Promise<string | null> {
  const msg = treeHeadMessage({ version: MERKLE_TREE_VERSION, treeSize: cp.tree_size, rootHash: cp.root_hash,
    timestamp: cp.timestamp, previousSTH: cp.previous_checkpoint_hash });
  const transition = await keyTransition(env);
  if (cp.signatures) {
    const keys = await loadLogKeys(env);
    if (!keys) return "Checkpoint is signed with hybrid keys, but LOG_ED25519_SEED and LOG_MLDSA65_SEED are not configured";
    const problem = await verifyHybrid(keys.publicKeys, cp.signatures, msg);
    if (problem) return `Checkpoint signature does not verify with this log's keys: ${problem}`;
  } else if (transition && cp.id > transition.id) {
    return `Checkpoint ${cp.id} is after the key transition (checkpoint ${transition.id}) but has no hybrid signatures`;
  }
  if (cp.signature && env.SIGNING_PUBLIC_KEY) {
    if (transition && cp.id > transition.id) return `Checkpoint ${cp.id} is signed with the P-256 key after the key transition`;
    if (!await verifyP256(env.SIGNING_PUBLIC_KEY, cp.signature, msg)) return "Checkpoint signature does not verify with this log's key";
  } else if (!cp.signatures && env.SIGNING_PUBLIC_KEY) {
    return "Checkpoint signature does not verify with this log's key";
  }
  return null;
}

/**
 * Anchor a checkpoint externally: a Rekor entry (needs the signing key) and an
 * RFC 3161 timestamp. Either can fail (the service is down); the checkpoint is
 * saved without it and retryMissingAnchors() tries again on later cron runs.
 */
async function anchor(
  env: Env, checkpointHash: string, checkpointData: string, rekor: boolean, rfc3161: boolean
): Promise<{ anchors: ExternalAnchor[]; rekorEntry: RekorEntry | null }> {
  const anchors: ExternalAnchor[] = [];
  const rekorEntry = rekor ? await submitToRekor(env, checkpointHash, checkpointData) : null;
  if (rekorEntry) {
    anchors.push({
      type: 'rekor',
      timestamp: new Date(rekorEntry.integratedTime * 1000).toISOString(),
      proof: JSON.stringify({
        uuid: rekorEntry.uuid,
        logIndex: rekorEntry.logIndex,
        inclusionProof: rekorEntry.inclusionProof
      }),
      submitted_body: rekorEntry.submittedBody,
      serviceUrl: 'https://rekor.sigstore.dev'
    });
  }
  const token = rfc3161 ? await createRFC3161Timestamp(env, checkpointHash) : null;
  if (token) anchors.push(token);
  return { anchors, rekorEntry };
}

/** Checkpoints younger than this are re-anchored when an anchor is missing. */
export const ANCHOR_RETRY_WINDOW_HOURS = 7 * 24;

/**
 * Retry the anchors a recent checkpoint is missing because Rekor or the
 * timestamp service was unavailable when it was created. A late anchor proves
 * the checkpoint existed from the anchor's time, not from its own timestamp;
 * the monitor reports the delay. Returns how many anchors were added.
 */
export async function retryMissingAnchors(env: Env, limit = 3): Promise<number> {
  const since = new Date(Date.now() - ANCHOR_RETRY_WINDOW_HOURS * 3600 * 1000).toISOString();
  const { results } = await env.DB.prepare(`
    SELECT * FROM transparency_checkpoints
    WHERE timestamp >= ?
      AND (rekor_entry_uuid IS NULL OR external_anchors IS NULL OR external_anchors NOT LIKE '%"rfc3161"%')
    ORDER BY id DESC LIMIT ?
  `).bind(since, limit).all<TransparencyCheckpoint>();

  let added = 0;
  for (const cp of results) {
    let existing: ExternalAnchor[] = [];
    try { existing = cp.external_anchors ? JSON.parse(cp.external_anchors) : []; } catch { /* rebuilt below */ }
    if (!Array.isArray(existing)) existing = [];
    const checkpointData = canonicalizeJSON({
      tree_size: cp.tree_size,
      root_hash: cp.root_hash,
      timestamp: cp.timestamp,
      previous_checkpoint_hash: cp.previous_checkpoint_hash
    });
    const { anchors, rekorEntry } = await anchor(
      env, cp.checkpoint_hash, checkpointData,
      !cp.rekor_entry_uuid, !existing.some(a => a?.type === 'rfc3161')
    );
    if (anchors.length === 0) continue;
    // COALESCE: never replace an entry that is already recorded.
    await env.DB.prepare(`
      UPDATE transparency_checkpoints
      SET external_anchors = ?,
          rekor_entry_uuid = COALESCE(rekor_entry_uuid, ?),
          rekor_log_index = COALESCE(rekor_log_index, ?)
      WHERE id = ?
    `).bind(
      JSON.stringify([...existing, ...anchors]), rekorEntry?.uuid ?? null, rekorEntry?.logIndex ?? null, cp.id
    ).run();
    added += anchors.length;
    console.log(`Checkpoint ${cp.id}: added late anchor(s): ${anchors.map(a => a.type).join(", ")}`);
  }
  return added;
}

export async function shouldCreateCheckpoint(env: Env): Promise<boolean> {
  const lastCheckpoint = await env.DB.prepare(`
    SELECT tree_size, timestamp FROM transparency_checkpoints
    ORDER BY id DESC LIMIT 1
  `).first<{ tree_size: number; timestamp: string }>();

  const entryCount = await createMerkleStore(env).size();

  if (!lastCheckpoint) return entryCount > 0;

  const entriesSinceCheckpoint = entryCount - lastCheckpoint.tree_size;
  if (entriesSinceCheckpoint >= CHECKPOINT_INTERVAL_ENTRIES) return true;

  const lastCheckpointTime = new Date(lastCheckpoint.timestamp);
  const hoursSinceCheckpoint = (Date.now() - lastCheckpointTime.getTime()) / (1000 * 60 * 60);
  if (hoursSinceCheckpoint >= CHECKPOINT_INTERVAL_HOURS && entriesSinceCheckpoint > 0) return true;

  return false;
}
