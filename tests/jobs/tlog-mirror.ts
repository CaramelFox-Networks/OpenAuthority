import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createHash, createPublicKey, verify as nodeVerify } from "node:crypto";
import { createTestD1 } from "../helpers/d1";
import { insertCA, appendAt, signingKeys, hybridSeeds } from "../helpers/log";
import { loadLogKeys } from "../../src/crypto/log-keys";
import { verifyCheckpointNote, ed25519NoteVerifierKey } from "../../src/merkle/note";
import { runTlogMirror, tilesBetween, tileIndexPath, tilePath } from "../../src/jobs/tlog-mirror";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { runCron } from "../../src/jobs/cron";

vi.mock("../../src/rekor", () => ({
  submitToRekor: vi.fn(async () => null),
  createRFC3161Timestamp: vi.fn(async () => null),
  verifyRekorEntry: vi.fn(async () => ({ valid: true }))
}));

/** An in-memory R2 bucket, served the way a tlog-tiles client fetches it. */
function fakeBucket() {
  const objects = new Map<string, { body: Uint8Array; httpMetadata?: any }>();
  const wrap = (body: Uint8Array) => ({
    async text() { return new TextDecoder().decode(body); },
    async json() { return JSON.parse(new TextDecoder().decode(body)); }
  });
  return {
    objects,
    puts: [] as string[],
    async get(key: string) { const o = objects.get(key); return o ? wrap(o.body) : null; },
    async head(key: string) { return objects.has(key) ? { key } : null; },
    async put(key: string, value: Uint8Array | string, opts: any = {}) {
      this.puts.push(key);
      objects.set(key, { body: typeof value === "string" ? new TextEncoder().encode(value) : new Uint8Array(value), httpMetadata: opts.httpMetadata });
    },
    async delete(key: string) { objects.delete(key); },
    fetch(key: string): Buffer {
      const o = objects.get(key);
      if (!o) throw new Error(`404 ${key}`);
      return Buffer.from(o.body);
    }
  };
}

const sha256 = (...parts: Buffer[]) => createHash("sha256").update(Buffer.concat(parts)).digest();
/** RFC 6962 MTH over leaf hashes. */
function mth(leaves: Buffer[]): Buffer {
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Buffer.from([1]), mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

/**
 * An independent tlog-tiles client: verify the checkpoint note with Node's
 * crypto, read every entry bundle and hash tile, and check them against each
 * other and the root. Returns the entries.
 */
function verifyMirror(bucket: ReturnType<typeof fakeBucket>, origin: string, spkiB64: string): { size: number; entries: string[] } {
  const note = bucket.fetch("checkpoint").toString("utf8");
  const sep = note.lastIndexOf("\n\n");
  const body = note.slice(0, sep + 1);
  const [o, sizeLine, rootB64] = body.trimEnd().split("\n");
  expect(o).toBe(origin);
  const sigLine = note.slice(sep + 2).trimEnd();
  const [dash, name, sigB64] = sigLine.split(" ");
  expect([dash, name]).toEqual(["—", origin]);
  const sig = Buffer.from(sigB64, "base64");
  const spki = Buffer.from(spkiB64, "base64");
  expect(sig.subarray(0, 4)).toEqual(sha256(spki).subarray(0, 4));
  expect(nodeVerify("sha256", Buffer.from(body), { key: createPublicKey({ key: spki, format: "der", type: "spki" }), dsaEncoding: "der" },
                    sig.subarray(4))).toBe(true);

  const size = Number(sizeLine);
  const entries: string[] = [];
  const leaves: Buffer[] = [];
  for (let n = 0; n * 256 < size; n++) {
    const width = Math.min(256, size - n * 256);
    const bundle = bucket.fetch(tilePath("entries", n, width));
    for (let at = 0; at < bundle.length;) {
      const len = bundle.readUInt16BE(at);
      const entry = bundle.subarray(at + 2, at + 2 + len);
      entries.push(entry.toString("utf8"));
      leaves.push(sha256(Buffer.from([0]), entry));
      at += 2 + len;
    }
    const tile = bucket.fetch(tilePath(0, n, width));
    expect(tile.length).toBe(32 * width);
    for (let i = 0; i < width; i++) expect(tile.subarray(32 * i, 32 * i + 32)).toEqual(leaves[n * 256 + i]);
  }
  expect(leaves.length).toBe(size);
  // Level-1 tiles: each hash is the MTH of a full level-0 tile
  const fullL0 = Math.floor(size / 256);
  if (fullL0 > 0) {
    const tile = bucket.fetch(tilePath(1, 0, fullL0));
    for (let i = 0; i < fullL0; i++) expect(tile.subarray(32 * i, 32 * i + 32)).toEqual(mth(leaves.slice(i * 256, i * 256 + 256)));
  }
  expect(mth(leaves).toString("base64")).toBe(rootB64);
  return { size, entries };
}

let db: ReturnType<typeof createTestD1>;
let bucket: ReturnType<typeof fakeBucket>;
let env: any;
let caId: number;
const append = async (n: number) => {
  for (let i = 0; i < n; i++) {
    await appendAt(env, { caId, checkType: "dns", target: "example.com", details: `check ${i}`, checkedAt: new Date(Date.now() - 1000) });
  }
};

beforeEach(async () => {
  db = createTestD1();
  bucket = fakeBucket();
  env = { DB: db, TLOG_BUCKET: bucket, TLOG_ORIGIN: "tlog.example", ...await signingKeys() };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  caId = (await insertCA(db)).id;
});
afterEach(() => vi.restoreAllMocks());

describe("tile paths", () => {
  it("encodes tile indexes in 3-digit groups", () => {
    expect([0, 7, 999, 1000, 1234067].map(tileIndexPath)).toEqual(["000", "007", "999", "x001/000", "x001/x234/067"]);
    expect(tilePath(0, 1234067)).toBe("tile/0/x001/x234/067");
    expect(tilePath("entries", 3, 17)).toBe("tile/entries/003.p/17");
    expect(() => tileIndexPath(-1)).toThrow(/bad tile index/);
    expect(() => tilePath(0, 0, 0)).toThrow(/bad tile width/);
    expect(() => tilePath(0, 0, 257)).toThrow(/bad tile width/);
  });

  it("lists the tiles for a tree size, as in the tlog-tiles example (70,000 leaves)", () => {
    const tiles = tilesBetween(0, 70_000);
    const level = (l: number | "entries") => tiles.filter(t => t.level === l);
    expect(level(0).length).toBe(274);
    expect(level(0).filter(t => t.width === 256).length).toBe(273);
    expect(level(0).at(-1)).toEqual({ level: 0, n: 273, width: 112 });
    expect(level("entries").length).toBe(274);
    expect(level(1)).toEqual([{ level: 1, n: 0, width: 256 }, { level: 1, n: 1, width: 17 }]);
    expect(level(2)).toEqual([{ level: 2, n: 0, width: 1 }]);
  });

  it("lists only the tiles that change as the tree grows", () => {
    expect(tilesBetween(5, 5)).toEqual([]);
    expect(tilesBetween(5, 9)).toEqual([{ level: 0, n: 0, width: 9 }, { level: "entries", n: 0, width: 9 }]);
    expect(tilesBetween(250, 260)).toEqual([
      { level: 0, n: 0, width: 256 }, { level: "entries", n: 0, width: 256 },
      { level: 0, n: 1, width: 4 }, { level: "entries", n: 1, width: 4 },
      { level: 1, n: 0, width: 1 }
    ]);
    expect(tilesBetween(256, 300)).toEqual([{ level: 0, n: 1, width: 44 }, { level: "entries", n: 1, width: 44 }]);
    expect(tilesBetween(250, 260, false)).toEqual([{ level: 0, n: 0, width: 256 }, { level: "entries", n: 0, width: 256 }]);
  });
});

describe("tlog mirror", () => {
  it("does nothing without a bucket or a checkpoint", async () => {
    expect(await runTlogMirror({ DB: db } as any)).toMatchObject({ skipped: "no bucket" });
    expect(await runTlogMirror(env)).toMatchObject({ skipped: "no checkpoint" });
  });

  it("publishes a log that an independent tlog-tiles client verifies, and follows it as it grows", async () => {
    await append(300);
    const cp = (await createCheckpoint(env))!;
    expect(cp.note).toMatch(/^tlog\.example\n300\n/);
    expect(await runTlogMirror(env)).toEqual({ size: 300, written: 5, complete: true });
    let seen = verifyMirror(bucket, "tlog.example", env.SIGNING_PUBLIC_KEY);
    const rows = db.raw.prepare("SELECT leaf_hash FROM verification_log ORDER BY tree_position").all() as any[];
    expect(seen.entries.map(e => sha256(Buffer.from([0]), Buffer.from(e)).toString("hex"))).toEqual(rows.map(r => r.leaf_hash));
    expect(JSON.parse(seen.entries[0])).toMatchObject({ ca_id: caId, check_type: "dns" });

    expect(bucket.objects.get("checkpoint")!.httpMetadata).toEqual({ contentType: "text/plain; charset=utf-8", cacheControl: "public, max-age=10" });
    expect(bucket.objects.get("tile/0/000")!.httpMetadata.cacheControl).toMatch(/immutable/);
    expect(JSON.parse(bucket.fetch("checkpoint.json").toString())).toMatchObject({ treeSize: 300, rootHash: cp.root_hash, checkpointId: cp.id });
    expect(bucket.fetch("public-key.txt").toString()).toMatch(/^tlog\.example\+[0-9a-f]{8}\+/);
    expect(await runTlogMirror(env)).toMatchObject({ skipped: "up to date", size: 300 });

    // Growth: only the changed tiles; the old partial tile stays for the old checkpoint
    await append(10);
    await createCheckpoint(env);
    bucket.puts = [];
    expect(await runTlogMirror(env)).toEqual({ size: 310, written: 2, complete: true });
    expect(bucket.puts).toEqual(["tile/0/001.p/54", "tile/entries/001.p/54", "checkpoint.json", "public-key.txt", "checkpoint"]);
    expect(bucket.objects.has("tile/0/001.p/44")).toBe(true);
    seen = verifyMirror(bucket, "tlog.example", env.SIGNING_PUBLIC_KEY);
    expect(seen.size).toBe(310);
  });

  it("publishes the Ed25519 note key after the key transition", async () => {
    await append(3);
    await createCheckpoint(env);
    await runTlogMirror(env);
    const hybridEnv = { ...env, ...hybridSeeds() };
    const keys = (await loadLogKeys(hybridEnv))!;
    await append(2);
    await createCheckpoint(hybridEnv);                   // the transition: P-256 and Ed25519
    await append(2);
    await createCheckpoint(hybridEnv);                   // Ed25519 only
    expect(await runTlogMirror(hybridEnv)).toMatchObject({ size: 7, complete: true });
    const note = bucket.fetch("checkpoint").toString();
    expect(await verifyCheckpointNote(note, "tlog.example", { ed25519: keys.publicKeys.ed25519 })).toMatchObject({ treeSize: 7 });
    expect(bucket.fetch("public-key.txt").toString())
      .toBe(`${await ed25519NoteVerifierKey("tlog.example", keys.publicKeys.ed25519)}\n${keys.publicKeys.ed25519}\n`);

    // A hybrid checkpoint without a note gets an Ed25519 note, not a P-256 one
    db.raw.prepare("UPDATE transparency_checkpoints SET note = NULL WHERE id = 3").run();
    await runTlogMirror(hybridEnv);
    const { note: renoted } = db.raw.prepare("SELECT note FROM transparency_checkpoints WHERE id = 3").get() as any;
    expect(renoted.match(/^— /gm)).toHaveLength(1);
    expect(await verifyCheckpointNote(renoted, "tlog.example", { ed25519: keys.publicKeys.ed25519 })).toMatchObject({ treeSize: 7 });
  });

  it("signs and stores a note for a checkpoint from before notes", async () => {
    await append(3);
    await createCheckpoint({ ...env, SIGNING_PRIVATE_KEY: undefined });
    expect(db.raw.prepare("SELECT note FROM transparency_checkpoints").get()).toEqual({ note: null });
    await runTlogMirror(env);
    const { note } = db.raw.prepare("SELECT note FROM transparency_checkpoints").get() as any;
    expect(note).toBe(bucket.fetch("checkpoint").toString());
    verifyMirror(bucket, "tlog.example", env.SIGNING_PUBLIC_KEY);
    // Without a key it can't, and waits
    db.raw.prepare("UPDATE transparency_checkpoints SET note = NULL").run();
    expect(await runTlogMirror({ ...env, SIGNING_PRIVATE_KEY: undefined })).toMatchObject({ skipped: "no checkpoint" });
  });

  it("spreads a large growth over several runs, publishing the checkpoint last", async () => {
    await append(600);
    await createCheckpoint(env);
    const total = tilesBetween(0, 600).length;   // 3 L0 + 3 bundles + 1 L1
    expect(total).toBe(7);
    expect(await runTlogMirror(env, 3)).toEqual({ size: 0, written: 3, complete: false });
    expect(bucket.objects.has("checkpoint")).toBe(false);
    expect(JSON.parse(bucket.fetch("mirror-progress.json").toString())).toEqual({ from: 0, to: 600, done: 3 });
    expect(await runTlogMirror(env, 3)).toMatchObject({ written: 3, complete: false });
    expect(await runTlogMirror(env, 3)).toEqual({ size: 600, written: 1, complete: true });
    expect(bucket.objects.has("mirror-progress.json")).toBe(false);
    verifyMirror(bucket, "tlog.example", env.SIGNING_PUBLIC_KEY);
  });

  it("starts over when a newer checkpoint arrives mid-way", async () => {
    await append(300);
    await createCheckpoint(env);
    await runTlogMirror(env, 2);
    await append(5);
    // A new checkpoint needs the interval or enough entries; force one
    db.raw.prepare("UPDATE transparency_checkpoints SET timestamp = '2000-01-01T00:00:00.000Z'").run();
    await createCheckpoint(env);
    expect(await runTlogMirror(env)).toEqual({ size: 305, written: 5, complete: true });
    verifyMirror(bucket, "tlog.example", env.SIGNING_PUBLIC_KEY);
  });

  it("refuses to publish entries that don't match their leaf hashes, or a store with gaps", async () => {
    await append(3);
    await createCheckpoint(env);
    db.raw.prepare("UPDATE verification_log SET details = 'tampered' WHERE tree_position = 1").run();
    await expect(runTlogMirror(env)).rejects.toThrow(/position 1 doesn't hash to its stored leaf hash/);
    expect(bucket.objects.has("checkpoint")).toBe(false);

    db.raw.prepare("DELETE FROM verification_log WHERE tree_position = 2").run();
    await expect(runTlogMirror(env)).rejects.toThrow(/log is missing entries at positions 0..2/);
    db.raw.prepare("DELETE FROM merkle_nodes WHERE level = 0 AND idx = 2").run();
    await expect(runTlogMirror(env)).rejects.toThrow(/missing level 0 nodes 0..2/);
  });

  it("refuses a mirror that is ahead of the log, or a checkpoint it can't read", async () => {
    await append(3);
    await createCheckpoint(env);
    await bucket.put("checkpoint", "tlog.example\n9\nAAAA\n");
    await expect(runTlogMirror(env)).rejects.toThrow(/beyond the latest checkpoint/);
    await bucket.put("checkpoint", "garbage");
    await expect(runTlogMirror(env)).rejects.toThrow(/no tree size/);
  });

  it("writes no public-key file without a public key", async () => {
    await append(1);
    await createCheckpoint(env);
    await runTlogMirror({ ...env, SIGNING_PUBLIC_KEY: undefined });
    expect(bucket.objects.has("public-key.txt")).toBe(false);
    expect(bucket.objects.has("checkpoint")).toBe(true);
  });

  it("runs as a cron step after the checkpoint", async () => {
    await append(2);
    await runCron(env);
    expect(bucket.fetch("checkpoint").toString()).toMatch(/^tlog\.example\n2\n/);
  });
});
