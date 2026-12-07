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

// ============================================================
// C2SP CHECKPOINTS (signed notes)
// ============================================================
//
// The tlog mirror (src/jobs/tlog-mirror.ts) publishes each checkpoint in the
// C2SP format that tlog-tiles clients read (c2sp.org/tlog-checkpoint,
// c2sp.org/signed-note):
//
//   <origin>\n<tree size>\n<base64 root hash>\n\n— <origin> <base64(key ID || signature)>\n
//
// Up to the key transition (docs/LOG_KEYS.md) it is signed with the log's
// ECDSA P-256 key, signature type 0x02: an ASN.1 DER ECDSA signature over
// SHA-256 of the note text (the three body lines, including the final
// newline), and key ID = the first four bytes of SHA-256 of the key's DER
// SPKI. From the transition on it is signed with the hybrid log keys' Ed25519
// key, the standard signature type 0x01: key ID = SHA-256(origin || "\n" ||
// 0x01 || public key)[:4], signature = Ed25519 over the note text. The
// transition checkpoint's note carries both. (Signed notes define no ML-DSA
// type, so the ML-DSA-65 signature is only on the checkpoint's JSON.)
//
// The note commits to the same size and root as the checkpoint's JSON
// signature; it is stored with the checkpoint and served by the API, so it is
// on the public record like every other signature over a tree head.

import { Env } from "../types";
import type { LogKeys } from "../crypto/log-keys";

export const NOTE_SIGNATURE_TYPE_ED25519 = 0x01;
export const NOTE_SIGNATURE_TYPE_ECDSA = 0x02;
export const DEFAULT_TLOG_ORIGIN = "tlog.openauthority.dev";

const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const unb64 = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const unhex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], x => parseInt(x, 16));

/** The log's checkpoint origin: TLOG_ORIGIN, or tlog.openauthority.dev. A key name: no spaces or "+". */
export function tlogOrigin(env: Env): string {
  const origin = (env.TLOG_ORIGIN ?? DEFAULT_TLOG_ORIGIN).trim();
  if (!origin || /[\s+]/u.test(origin)) throw new Error(`TLOG_ORIGIN must be non-empty, without spaces or "+": ${JSON.stringify(origin)}`);
  return origin;
}

/** The note body (text) of a checkpoint: origin, size, base64 root, each followed by a newline. */
export function checkpointBody(origin: string, treeSize: number, rootHashHex: string): string {
  if (!/^[0-9a-f]{64}$/.test(rootHashHex)) throw new Error(`not a SHA-256 root hash: ${rootHashHex}`);
  return `${origin}\n${treeSize}\n${b64(unhex(rootHashHex))}\n`;
}

/** Key ID of an ECDSA note key: SHA-256(DER SPKI)[:4], as a big-endian uint32's bytes. */
export async function noteKeyId(spki: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", spki)).slice(0, 4);
}

/** The verifier key string: <name>+<hex key ID>+base64(0x02 || DER SPKI). */
export async function noteVerifierKey(origin: string, spkiB64: string): Promise<string> {
  const spki = unb64(spkiB64);
  const id = [...await noteKeyId(spki)].map(b => b.toString(16).padStart(2, "0")).join("");
  return `${origin}+${id}+${b64(new Uint8Array([NOTE_SIGNATURE_TYPE_ECDSA, ...spki]))}`;
}

/** Key ID of an Ed25519 note key (c2sp.org/signed-note): SHA-256(name || "\n" || 0x01 || key)[:4]. */
export async function ed25519NoteKeyId(origin: string, publicKey: Uint8Array): Promise<Uint8Array> {
  const data = new Uint8Array([...new TextEncoder().encode(`${origin}\n`), NOTE_SIGNATURE_TYPE_ED25519, ...publicKey]);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data)).slice(0, 4);
}

/** The Ed25519 verifier key string: <name>+<hex key ID>+base64(0x01 || public key). */
export async function ed25519NoteVerifierKey(origin: string, publicKeyB64: string): Promise<string> {
  const pub = unb64(publicKeyB64);
  const id = [...await ed25519NoteKeyId(origin, pub)].map(b => b.toString(16).padStart(2, "0")).join("");
  return `${origin}+${id}+${b64(new Uint8Array([NOTE_SIGNATURE_TYPE_ED25519, ...pub]))}`;
}

/** An ASN.1 DER INTEGER from a big-endian unsigned value. */
function derInteger(bytes: Uint8Array): Uint8Array {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  const v = bytes.slice(i);
  const body = v[0] & 0x80 ? new Uint8Array([0, ...v]) : v;
  return new Uint8Array([0x02, body.length, ...body]);
}

/** IEEE P1363 (r || s, as WebCrypto signs) to ASN.1 DER Ecdsa-Sig-Value. */
export function p1363ToDer(sig: Uint8Array): Uint8Array {
  if (sig.length !== 64) throw new Error(`expected a 64-byte P-256 signature, got ${sig.length} bytes`);
  const r = derInteger(sig.slice(0, 32));
  const s = derInteger(sig.slice(32));
  return new Uint8Array([0x30, r.length + s.length, ...r, ...s]);
}

/** ASN.1 DER Ecdsa-Sig-Value to IEEE P1363 (r || s), for WebCrypto verification. */
export function derToP1363(der: Uint8Array): Uint8Array {
  const fail = () => { throw new Error("malformed DER ECDSA signature"); };
  if (der[0] !== 0x30 || der[1] !== der.length - 2) fail();
  const out = new Uint8Array(64);
  let at = 2;
  for (const half of [0, 32]) {
    if (der[at] !== 0x02) fail();
    const len = der[at + 1];
    let v = der.slice(at + 2, at + 2 + len);
    if (len === 0 || v.length !== len) fail();
    if (v.length > 1 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) fail();
    out.set(v, half + 32 - v.length);
    at += 2 + len;
  }
  if (at !== der.length) fail();
  return out;
}

/** The signature line's base64 value: key ID || DER signature over the note text. */
export async function signNoteBody(body: string, privateKeyB64: string, publicKeyB64: string): Promise<string> {
  const key = await crypto.subtle.importKey("pkcs8", unb64(privateKeyB64), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(body)));
  return b64(new Uint8Array([...await noteKeyId(unb64(publicKeyB64)), ...p1363ToDer(sig)]));
}

/**
 * A complete signed note, or null if no signature could be made. Signed with
 * the P-256 key when `ecdsa` (and it is configured), and with the Ed25519 log
 * key when `ed25519` is given, in that order.
 */
export async function signCheckpointNote(
  env: Env, treeSize: number, rootHashHex: string,
  keys: { ecdsa?: boolean; ed25519?: LogKeys | null } = { ecdsa: true }
): Promise<string | null> {
  const origin = tlogOrigin(env);
  const body = checkpointBody(origin, treeSize, rootHashHex);
  const lines: string[] = [];
  if (keys.ecdsa && env.SIGNING_PRIVATE_KEY && env.SIGNING_PUBLIC_KEY) {
    lines.push(`— ${origin} ${await signNoteBody(body, env.SIGNING_PRIVATE_KEY, env.SIGNING_PUBLIC_KEY)}\n`);
  }
  if (keys.ed25519) {
    const id = await ed25519NoteKeyId(origin, unb64(keys.ed25519.publicKeys.ed25519));
    lines.push(`— ${origin} ${b64(new Uint8Array([...id, ...await keys.ed25519.signEd25519(body)]))}\n`);
  }
  return lines.length ? `${body}\n${lines.join("")}` : null;
}

/**
 * Verify a checkpoint note's signature by this key, and return its size and
 * root (hex). The key is the P-256 key (base64 SPKI) or { ed25519: base64 raw key }.
 */
export async function verifyCheckpointNote(
  note: string, origin: string, publicKey: string | { ed25519: string }
): Promise<{ treeSize: number; rootHash: string }> {
  if (typeof publicKey !== "string") return verifyEd25519Note(note, origin, publicKey.ed25519);
  const { body, lines, sigLines } = noteParts(note, origin);
  const spki = unb64(publicKey);
  const keyId = await noteKeyId(spki);
  const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  for (const line of sigLines) {
    const m = /^— (\S+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (!m || m[1] !== origin) continue;
    const raw = unb64(m[2]);
    if (raw.length < 5 || raw.slice(0, 4).some((b, i) => b !== keyId[i])) continue;
    let sig: Uint8Array;
    try { sig = derToP1363(raw.slice(4)); } catch { throw new Error("checkpoint signature is malformed"); }
    if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, new TextEncoder().encode(body))) {
      throw new Error("checkpoint signature does not verify");
    }
    return noteResult(lines);
  }
  throw new Error("checkpoint has no signature by this log's key");
}

function noteParts(note: string, origin: string): { body: string; lines: string[]; sigLines: string[] } {
  const sep = note.lastIndexOf("\n\n");
  if (sep < 0 || !note.endsWith("\n")) throw new Error("not a signed note");
  const body = note.slice(0, sep + 1);
  const lines = body.slice(0, -1).split("\n");
  if (lines.length < 3 || lines[0] !== origin || !/^(0|[1-9]\d*)$/.test(lines[1])) throw new Error("not a checkpoint for this log");
  return { body, lines, sigLines: note.slice(sep + 2, -1).split("\n") };
}

function noteResult(lines: string[]): { treeSize: number; rootHash: string } {
  const root = unb64(lines[2]);
  if (root.length !== 32) throw new Error("checkpoint root is not a SHA-256 hash");
  return { treeSize: Number(lines[1]), rootHash: [...root].map(b => b.toString(16).padStart(2, "0")).join("") };
}

async function verifyEd25519Note(note: string, origin: string, publicKeyB64: string): Promise<{ treeSize: number; rootHash: string }> {
  const { body, lines, sigLines } = noteParts(note, origin);
  const pub = unb64(publicKeyB64);
  const keyId = await ed25519NoteKeyId(origin, pub);
  const key = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
  for (const line of sigLines) {
    const m = /^— (\S+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (!m || m[1] !== origin) continue;
    const raw = unb64(m[2]);
    if (raw.length < 5 || raw.slice(0, 4).some((b, i) => b !== keyId[i])) continue;
    if (raw.length !== 68 || !await crypto.subtle.verify({ name: "Ed25519" }, key, raw.slice(4), new TextEncoder().encode(body))) {
      throw new Error("checkpoint signature does not verify");
    }
    return noteResult(lines);
  }
  throw new Error("checkpoint has no signature by this log's key");
}
