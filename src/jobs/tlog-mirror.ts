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
import { checkpointAsTreeHead } from "../merkle/checkpoints";
import { computeLeafHash } from "../merkle/tree";
import { signCheckpointNote, tlogOrigin, noteVerifierKey, ed25519NoteVerifierKey } from "../merkle/note";
import { loadLogKeys } from "../crypto/log-keys";
import { canonicalEntry, LogEntryRow } from "../trust/log-eligibility";
import { ensureSchema } from "../db/schema";

// ============================================================
// STATIC TLOG MIRROR (C2SP tlog-tiles) — docs/TLOG_MIRROR.md
// ============================================================
//
// After each checkpoint, the log is written to TLOG_BUCKET as static files
// that any tlog-tiles client can read without the API:
//
//   checkpoint                  the latest checkpoint, a signed note (src/merkle/note.ts)
//   tile/<L>/<N>[.p/<W>]        hash tiles: 256 hashes of level-8L subtrees
//   tile/entries/<N>[.p/<W>]    entry bundles: each entry's canonical JSON, uint16 length-prefixed
//   checkpoint.json             the same checkpoint as the API's signed tree head (JSON)
//   public-key.txt              the verifier key of the key that signs the checkpoint note, then
//                               that key (Ed25519 raw, base64, after the key transition; P-256 SPKI before)
//
// Full tiles never change. A partial tile is written for every checkpoint
// size and kept, so every published checkpoint stays verifiable. The tiles
// for a size are all written before the checkpoint that names it. The
// mirror's progress is the size in its own checkpoint (plus
// mirror-progress.json while a large growth takes several runs), so a failed
// run is simply redone.

export const TILE_HEIGHT = 8;
export const TILE_WIDTH = 256;
/** Objects written per cron run at most (R2 writes count toward the invocation's subrequest limit). */
export const MAX_OBJECTS_PER_RUN = 300;
const PROGRESS = "mirror-progress.json";
const IMMUTABLE = "public, max-age=31536000, immutable";

/** Tile index N as path elements: 1234067 -> "x001/x234/067". */
export function tileIndexPath(n: number): string {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`bad tile index ${n}`);
  const groups: string[] = [];
  do {
    groups.unshift(String(n % 1000).padStart(3, "0"));
    n = Math.floor(n / 1000);
  } while (n > 0);
  return groups.map((g, i) => (i < groups.length - 1 ? `x${g}` : g)).join("/");
}

/** "tile/<L>/<N>[.p/<W>]", or "tile/entries/<N>[.p/<W>]" for level "entries". */
export function tilePath(level: number | "entries", n: number, width = TILE_WIDTH): string {
  if (width < 1 || width > TILE_WIDTH) throw new Error(`bad tile width ${width}`);
  return `tile/${level}/${tileIndexPath(n)}${width < TILE_WIDTH ? `.p/${width}` : ""}`;
}

export interface TileRef { level: number | "entries"; n: number; width: number }

/**
 * The tiles (and entry bundles) that appear or grow when the tree grows from
 * `from` to `to` leaves: those whose width at `to` differs from their width
 * at `from`. Without `partials`, only full tiles.
 */
export function tilesBetween(from: number, to: number, partials = true): TileRef[] {
  const out: TileRef[] = [];
  for (let level = 0; ; level++) {
    const unit = TILE_WIDTH ** level;          // leaves per level-8L hash
    const before = Math.floor(from / unit);    // complete level-8L hashes at `from`
    const after = Math.floor(to / unit);
    if (after === 0) break;
    for (let n = Math.floor(before / TILE_WIDTH); n * TILE_WIDTH < after; n++) {
      const width = Math.min(TILE_WIDTH, after - n * TILE_WIDTH);
      const was = Math.max(0, Math.min(TILE_WIDTH, before - n * TILE_WIDTH));
      if (width === was || (width < TILE_WIDTH && !partials)) continue;
      out.push({ level, n, width });
      if (level === 0) out.push({ level: "entries", n, width });
    }
    if (after < TILE_WIDTH) break;
  }
  return out;
}

const unhex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], x => parseInt(x, 16));

/** A hash tile: the level-8L node hashes n*256 .. n*256+width-1, concatenated. */
async function hashTile(env: Env, level: number, n: number, width: number): Promise<Uint8Array> {
  const first = n * TILE_WIDTH;
  const { results } = await env.DB.prepare(
    "SELECT idx, hash FROM merkle_nodes WHERE level = ? AND idx >= ? AND idx < ? ORDER BY idx"
  ).bind(level * TILE_HEIGHT, first, first + width).all<{ idx: number; hash: string }>();
  if (results.length !== width || results.some((r, i) => r.idx !== first + i)) {
    throw new Error(`Merkle store is missing level ${level * TILE_HEIGHT} nodes ${first}..${first + width - 1}`);
  }
  const out = new Uint8Array(32 * width);
  results.forEach((r, i) => out.set(unhex(r.hash), 32 * i));
  return out;
}

/** An entry bundle: each entry's canonical JSON, checked against its stored leaf hash, with a uint16 length. */
async function entryBundle(env: Env, n: number, width: number): Promise<Uint8Array> {
  const first = n * TILE_WIDTH;
  const { results } = await env.DB.prepare(
    "SELECT * FROM verification_log WHERE tree_position >= ? AND tree_position < ? ORDER BY tree_position"
  ).bind(first, first + width).all<LogEntryRow & { tree_position: number; leaf_hash: string }>();
  if (results.length !== width || results.some((r, i) => r.tree_position !== first + i)) {
    throw new Error(`log is missing entries at positions ${first}..${first + width - 1}`);
  }
  const chunks: Uint8Array[] = [];
  for (const row of results) {
    const canonical = canonicalEntry(row);
    if (await computeLeafHash(canonical) !== row.leaf_hash) {
      throw new Error(`entry at position ${row.tree_position} doesn't hash to its stored leaf hash`);
    }
    const bytes = new TextEncoder().encode(canonical);
    chunks.push(new Uint8Array([bytes.length >> 8, bytes.length & 0xff]), bytes);
  }
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}

/** The size in the mirror's current checkpoint, or 0. */
async function mirroredSize(env: Env): Promise<number> {
  const obj = await env.TLOG_BUCKET!.get("checkpoint");
  if (!obj) return 0;
  const size = (await obj.text()).split("\n")[1];
  if (!/^(0|[1-9]\d*)$/.test(size ?? "")) throw new Error("the mirror's checkpoint has no tree size");
  return Number(size);
}

/** The latest checkpoint, with a signed note (signed now and stored, for a checkpoint from before notes). */
async function latestNotedCheckpoint(env: Env): Promise<TransparencyCheckpoint | null> {
  await ensureSchema(env);   // note
  const cp = await env.DB.prepare("SELECT * FROM transparency_checkpoints ORDER BY id DESC LIMIT 1").first<TransparencyCheckpoint>();
  if (!cp || cp.note) return cp;
  // Signed as the checkpoint itself was: P-256 before the key transition, Ed25519 (and P-256 at the transition) from it on
  const note = await signCheckpointNote(env, cp.tree_size, cp.root_hash,
    { ecdsa: !cp.signatures || Boolean(cp.signature), ed25519: cp.signatures ? await loadLogKeys(env) : null });
  if (!note) return null;
  await env.DB.prepare("UPDATE transparency_checkpoints SET note = ? WHERE id = ? AND note IS NULL").bind(note, cp.id).run();
  return { ...cp, note };
}

export interface MirrorRun {
  skipped?: "no bucket" | "no checkpoint" | "up to date";
  /** The size the mirror's checkpoint now has */
  size: number;
  written: number;
  /** False when the run stopped part-way and the next continues */
  complete: boolean;
}

/** Bring the mirror up to the latest checkpoint, or as far as one run allows. */
export async function runTlogMirror(env: Env, maxObjects = MAX_OBJECTS_PER_RUN): Promise<MirrorRun> {
  const bucket = env.TLOG_BUCKET;
  if (!bucket) return { skipped: "no bucket", size: 0, written: 0, complete: false };
  const cp = await latestNotedCheckpoint(env);
  if (!cp) return { skipped: "no checkpoint", size: 0, written: 0, complete: false };
  const from = await mirroredSize(env);
  if (from > cp.tree_size) throw new Error(`the mirror is at size ${from}, beyond the latest checkpoint (${cp.tree_size})`);
  if (from === cp.tree_size) return { skipped: "up to date", size: from, written: 0, complete: true };

  // A large growth is written over several runs; mirror-progress.json says how far this one got.
  const tiles = tilesBetween(from, cp.tree_size);
  const progressObj = await bucket.get(PROGRESS);
  const progress = progressObj ? await progressObj.json<{ from: number; to: number; done: number }>() : null;
  const start = progress?.from === from && progress.to === cp.tree_size ? progress.done : 0;
  const batch = tiles.slice(start, start + maxObjects);

  for (const t of batch) {
    const body = t.level === "entries" ? await entryBundle(env, t.n, t.width) : await hashTile(env, t.level, t.n, t.width);
    await bucket.put(tilePath(t.level, t.n, t.width), body, {
      httpMetadata: { contentType: "application/octet-stream", cacheControl: IMMUTABLE }
    });
  }
  const done = start + batch.length;
  if (done < tiles.length) {
    await bucket.put(PROGRESS, JSON.stringify({ from, to: cp.tree_size, done }), { httpMetadata: { contentType: "application/json" } });
    console.log(`tlog mirror: ${done} of ${tiles.length} tiles toward size ${cp.tree_size}; the next run continues`);
    return { size: from, written: batch.length, complete: false };
  }

  const head = checkpointAsTreeHead(cp);
  await bucket.put("checkpoint.json", JSON.stringify(head, null, 2), {
    httpMetadata: { contentType: "application/json", cacheControl: "public, max-age=10" }
  });
  const hybrid = cp.signatures ? await loadLogKeys(env) : null;
  const keyFile = hybrid
    ? `${await ed25519NoteVerifierKey(tlogOrigin(env), hybrid.publicKeys.ed25519)}\n${hybrid.publicKeys.ed25519}\n`
    : env.SIGNING_PUBLIC_KEY
      ? `${await noteVerifierKey(tlogOrigin(env), env.SIGNING_PUBLIC_KEY)}\n${env.SIGNING_PUBLIC_KEY}\n`
      : null;
  if (keyFile) {
    await bucket.put("public-key.txt", keyFile,
      { httpMetadata: { contentType: "text/plain; charset=utf-8", cacheControl: "public, max-age=3600" } });
  }
  // Last: the checkpoint makes the new tiles reachable.
  await bucket.put("checkpoint", cp.note!, {
    httpMetadata: { contentType: "text/plain; charset=utf-8", cacheControl: "public, max-age=10" }
  });
  if (progressObj) await bucket.delete(PROGRESS);
  console.log(`tlog mirror: at size ${cp.tree_size} (${batch.length} tiles written)`);
  return { size: cp.tree_size, written: batch.length, complete: true };
}
