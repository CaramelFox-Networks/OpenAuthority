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

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { Env } from "../types";

// ============================================================
// HYBRID LOG KEYS: Ed25519 + ML-DSA-65
// ============================================================
//
// From the key transition on (docs/LOG_KEYS.md), every checkpoint and every
// trust store release is signed twice over the same message: with Ed25519
// (RFC 8032) and with ML-DSA-65 (FIPS 204, the post-quantum standard). A
// verifier requires BOTH, so a forgery needs a break of both algorithms.
//
// Each key is configured as a 32-byte seed, base64, in a Worker secret:
//   LOG_ED25519_SEED    the Ed25519 private key (RFC 8032 seed)
//   LOG_MLDSA65_SEED    the ML-DSA-65 key generation seed (FIPS 204 ξ)
// The public keys are derived from the seeds. scripts/generate-log-keys.py
// makes both seeds and prints the public keys to pin.
//
// Ed25519 is WebCrypto's; ML-DSA-65 is @noble/post-quantum (WebCrypto has no
// ML-DSA yet). Ed25519 signatures are deterministic; ML-DSA-65 signatures are
// hedged (randomized, FIPS 204's default), so signing twice gives two
// different, equally valid signatures.

export const HYBRID_ALGORITHM = "Ed25519+ML-DSA-65";
export const ED25519 = "ed25519";
export const ML_DSA_65 = "ml-dsa-65";

/** Base64 signatures over one message, one per algorithm. */
export interface HybridSignatures {
  ed25519: string;
  "ml-dsa-65": string;
}

/** Base64 raw public keys: 32 bytes (Ed25519), 1952 bytes (ML-DSA-65). */
export interface HybridPublicKeys {
  ed25519: string;
  "ml-dsa-65": string;
}

export interface LogKeys {
  publicKeys: HybridPublicKeys;
  sign(message: string): Promise<HybridSignatures>;
  /** Ed25519 alone, for the C2SP signed note (which has no ML-DSA signature type) */
  signEd25519(message: string): Promise<Uint8Array>;
}

const ED25519_PKCS8_PREFIX = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

const b64 = (bytes: Uint8Array) => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));

function seed(name: string, value: string): Uint8Array {
  let bytes: Uint8Array;
  try { bytes = unb64(value.trim()); } catch { throw new Error(`${name} is not base64`); }
  if (bytes.length !== 32) throw new Error(`${name} must be 32 bytes (base64), not ${bytes.length}`);
  return bytes;
}

const cache = new Map<string, Promise<LogKeys>>();

async function deriveKeys(edSeedB64: string, pqSeedB64: string): Promise<LogKeys> {
  const edSeed = seed("LOG_ED25519_SEED", edSeedB64);
  const pqSeed = seed("LOG_MLDSA65_SEED", pqSeedB64);
  const edKey = await crypto.subtle.importKey(
    "pkcs8", new Uint8Array([...ED25519_PKCS8_PREFIX, ...edSeed]), { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", edKey) as JsonWebKey;
  const edPublic = unb64(jwk.x!.replace(/-/g, "+").replace(/_/g, "/").padEnd(44, "="));
  const pq = ml_dsa65.keygen(pqSeed);
  return {
    publicKeys: { ed25519: b64(edPublic), "ml-dsa-65": b64(pq.publicKey) },
    async sign(message: string): Promise<HybridSignatures> {
      const msg = new TextEncoder().encode(message);
      const ed = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edKey, msg));
      return { ed25519: b64(ed), "ml-dsa-65": b64(ml_dsa65.sign(msg, pq.secretKey)) };
    },
    async signEd25519(message: string): Promise<Uint8Array> {
      return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edKey, new TextEncoder().encode(message)));
    }
  };
}

/** True if either hybrid seed is set (a half-configured pair is an error in loadLogKeys). */
export function hybridKeysConfigured(env: Env): boolean {
  return Boolean(env.LOG_ED25519_SEED || env.LOG_MLDSA65_SEED);
}

/**
 * The hybrid log keys, or null if neither seed is configured. Throws if only
 * one is, or a seed is malformed: signing with half a pair would quietly
 * drop the protection the pair exists for.
 */
export async function loadLogKeys(env: Env): Promise<LogKeys | null> {
  if (!hybridKeysConfigured(env)) return null;
  if (!env.LOG_ED25519_SEED || !env.LOG_MLDSA65_SEED) {
    throw new Error("LOG_ED25519_SEED and LOG_MLDSA65_SEED must be configured together");
  }
  const id = `${env.LOG_ED25519_SEED}\n${env.LOG_MLDSA65_SEED}`;
  let keys = cache.get(id);
  if (!keys) {
    keys = deriveKeys(env.LOG_ED25519_SEED, env.LOG_MLDSA65_SEED);
    cache.set(id, keys);
    keys.catch(() => cache.delete(id));
  }
  return keys;
}

/** SHA-256 of a base64 raw public key, hex: how keys are named in docs and the monitor's pins. */
export async function keyId(publicKeyB64: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", unb64(publicKeyB64)));
  return [...d].map(b => b.toString(16).padStart(2, "0")).join("");
}

/** Parse stored signatures (a JSON string or an object); null unless both are base64 strings. */
export function parseHybridSignatures(v: unknown): HybridSignatures | null {
  let o: unknown = v;
  if (typeof v === "string") {
    try { o = JSON.parse(v); } catch { return null; }
  }
  if (!o || typeof o !== "object") return null;
  const s = o as Record<string, unknown>;
  return typeof s[ED25519] === "string" && typeof s[ML_DSA_65] === "string"
    ? { ed25519: s[ED25519] as string, "ml-dsa-65": s[ML_DSA_65] as string }
    : null;
}

/**
 * Verify both signatures over `message`. Returns null if both verify,
 * otherwise why not. Never throws.
 */
export async function verifyHybrid(
  publicKeys: HybridPublicKeys, signatures: unknown, message: string
): Promise<string | null> {
  const sigs = parseHybridSignatures(signatures);
  if (!sigs) return "no Ed25519 and ML-DSA-65 signatures";
  const msg = new TextEncoder().encode(message);
  try {
    const key = await crypto.subtle.importKey("raw", unb64(publicKeys.ed25519), { name: "Ed25519" }, false, ["verify"]);
    if (!await crypto.subtle.verify({ name: "Ed25519" }, key, unb64(sigs.ed25519), msg)) return "the Ed25519 signature does not verify";
  } catch {
    return "the Ed25519 signature does not verify";
  }
  try {
    if (!ml_dsa65.verify(unb64(sigs["ml-dsa-65"]), msg, unb64(publicKeys["ml-dsa-65"]))) {
      return "the ML-DSA-65 signature does not verify";
    }
  } catch {
    return "the ML-DSA-65 signature does not verify";
  }
  return null;
}
