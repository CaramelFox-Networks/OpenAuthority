import { describe, it, expect } from "vitest";
import { createPublicKey, generateKeyPairSync, verify as nodeVerify, sign as nodeSign, createHash } from "node:crypto";
import {
  checkpointBody, noteVerifierKey, p1363ToDer, derToP1363, signCheckpointNote, verifyCheckpointNote,
  tlogOrigin, noteKeyId, DEFAULT_TLOG_ORIGIN, ed25519NoteVerifierKey, ed25519NoteKeyId
} from "../../src/merkle/note";
import { signingKeys, hybridSeeds } from "../helpers/log";
import { loadLogKeys } from "../../src/crypto/log-keys";

const ROOT = "a".repeat(64);
const unb64 = (s: string) => Buffer.from(s, "base64");

describe("Ed25519 checkpoint notes (after the key transition)", () => {
  it("signs a note that an independent Ed25519 verifier accepts (type 0x01, C2SP key ID)", async () => {
    const env = { ...hybridSeeds(), TLOG_ORIGIN: "tlog.example" } as any;
    const keys = (await loadLogKeys(env))!;
    const note = (await signCheckpointNote(env, 42, ROOT, { ed25519: keys }))!;
    const sep = note.lastIndexOf("\n\n");
    const body = note.slice(0, sep + 1);
    const [dash, name, sigB64] = note.slice(sep + 2).trimEnd().split(" ");
    expect([dash, name]).toEqual(["—", "tlog.example"]);
    const pub = unb64(keys.publicKeys.ed25519);
    const id = createHash("sha256").update(Buffer.concat([Buffer.from("tlog.example\n"), Buffer.from([0x01]), pub])).digest().subarray(0, 4);
    const sig = unb64(sigB64);
    expect(sig.subarray(0, 4)).toEqual(id);
    expect(Buffer.from(await ed25519NoteKeyId("tlog.example", pub))).toEqual(id);
    const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), pub]);
    expect(nodeVerify(null, Buffer.from(body), createPublicKey({ key: spki, format: "der", type: "spki" }), sig.subarray(4))).toBe(true);
    expect(await ed25519NoteVerifierKey("tlog.example", keys.publicKeys.ed25519))
      .toBe(`tlog.example+${id.toString("hex")}+${Buffer.concat([Buffer.from([1]), pub]).toString("base64")}`);
    expect(await verifyCheckpointNote(note, "tlog.example", { ed25519: keys.publicKeys.ed25519 })).toEqual({ treeSize: 42, rootHash: ROOT });
  });

  it("skips other keys' lines and refuses a bad signature", async () => {
    const env = { ...hybridSeeds(), TLOG_ORIGIN: "tlog.example" } as any;
    const keys = (await loadLogKeys(env))!;
    const other = (await loadLogKeys({ ...hybridSeeds(3) } as any))!;
    const ed = { ed25519: keys.publicKeys.ed25519 };
    const note = (await signCheckpointNote(env, 7, ROOT, { ed25519: keys }))!;
    const foreign = (await signCheckpointNote({ ...env }, 7, ROOT, { ed25519: other }))!;
    const [body, mine] = note.split("\n\n");
    const theirs = foreign.split("\n\n")[1];
    // Lines by another origin or another key are skipped
    const both = `${body}\n\n— other.example ${mine.split(" ")[2]}${theirs}${mine}`;
    expect((await verifyCheckpointNote(both, "tlog.example", ed)).treeSize).toBe(7);
    await expect(verifyCheckpointNote(`${body}\n\n${theirs}`, "tlog.example", ed)).rejects.toThrow(/no signature by this log's key/);
    // Our key ID with a wrong or truncated signature
    const raw = unb64(mine.split(" ")[2].trim());
    const flipped = Buffer.from(raw); flipped[10] ^= 1;
    await expect(verifyCheckpointNote(`${body}\n\n— tlog.example ${flipped.toString("base64")}\n`, "tlog.example", ed)).rejects.toThrow(/does not verify/);
    await expect(verifyCheckpointNote(`${body}\n\n— tlog.example ${raw.subarray(0, 40).toString("base64")}\n`, "tlog.example", ed)).rejects.toThrow(/does not verify/);
    // Neither key: nothing is signed
    expect(await signCheckpointNote({ TLOG_ORIGIN: "tlog.example" } as any, 7, ROOT, { ecdsa: true })).toBeNull();
  });
});

describe("C2SP checkpoint notes", () => {
  it("formats the body as origin, size and base64 root", () => {
    expect(checkpointBody("example.com/log", 20852163, "0ac5186a91863e8e1d90c808014aa89bf5da8e3ee1d9f07630f0378f68f1ab62"))
      .toBe("example.com/log\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n");
    expect(checkpointBody("o", 0, ROOT).split("\n")[1]).toBe("0");
    expect(() => checkpointBody("o", 1, "abc")).toThrow(/root hash/);
  });

  it("uses TLOG_ORIGIN, which must be a valid key name", () => {
    expect(tlogOrigin({} as any)).toBe(DEFAULT_TLOG_ORIGIN);
    expect(tlogOrigin({ TLOG_ORIGIN: " log.example/x " } as any)).toBe("log.example/x");
    expect(() => tlogOrigin({ TLOG_ORIGIN: "a b" } as any)).toThrow(/without spaces/);
    expect(() => tlogOrigin({ TLOG_ORIGIN: "a+b" } as any)).toThrow(/"\+"/);
    expect(() => tlogOrigin({ TLOG_ORIGIN: " " } as any)).toThrow(/non-empty/);
  });

  it("signs a note that an independent ECDSA verifier accepts (type 0x02, DER, key ID of the SPKI)", async () => {
    const keys = await signingKeys();
    const env = { ...keys, TLOG_ORIGIN: "tlog.example" } as any;
    const note = (await signCheckpointNote(env, 42, ROOT))!;
    const [body, sigLine] = [note.slice(0, note.lastIndexOf("\n\n") + 1), note.slice(note.lastIndexOf("\n\n") + 2)];
    expect(body).toBe(checkpointBody("tlog.example", 42, ROOT));
    expect(sigLine).toMatch(/^— tlog\.example [A-Za-z0-9+/]+=*\n$/);

    const raw = unb64(sigLine.trim().split(" ")[2]);
    const spki = unb64(keys.SIGNING_PUBLIC_KEY);
    expect(raw.subarray(0, 4)).toEqual(createHash("sha256").update(spki).digest().subarray(0, 4));
    const pub = createPublicKey({ key: spki, format: "der", type: "spki" });
    expect(nodeVerify("sha256", Buffer.from(body), { key: pub, dsaEncoding: "der" }, raw.subarray(4))).toBe(true);

    expect(await verifyCheckpointNote(note, "tlog.example", keys.SIGNING_PUBLIC_KEY)).toEqual({ treeSize: 42, rootHash: ROOT });
  });

  it("writes the verifier key as name+id+base64(0x02 || SPKI)", async () => {
    const { SIGNING_PUBLIC_KEY } = await signingKeys();
    const vkey = await noteVerifierKey("tlog.example", SIGNING_PUBLIC_KEY);
    const [, name, id, key] = /^([^+]+)\+([^+]+)\+(.+)$/.exec(vkey)!;   // base64 can contain "+"
    expect(name).toBe("tlog.example");
    expect(id).toBe(Buffer.from(await noteKeyId(unb64(SIGNING_PUBLIC_KEY))).toString("hex"));
    expect(id).toMatch(/^[0-9a-f]{8}$/);
    expect(unb64(key)).toEqual(Buffer.concat([Buffer.from([2]), unb64(SIGNING_PUBLIC_KEY)]));
  });

  it("is not signed without both keys", async () => {
    const { SIGNING_PRIVATE_KEY } = await signingKeys();
    expect(await signCheckpointNote({ SIGNING_PRIVATE_KEY } as any, 1, ROOT)).toBeNull();
  });

  it("converts between P1363 and DER, including short and high-bit integers", () => {
    for (const [r, s] of [[1, 2], [0x80, 0x7f], [0, 0xff]]) {
      const sig = new Uint8Array(64);
      sig.fill(r, 0, 32); sig.fill(s, 32);
      if (r === 0) sig.fill(0, 0, 31);   // r = 0x00..00 00: shortest encoding
      const der = p1363ToDer(sig);
      expect(derToP1363(der)).toEqual(sig);
    }
    const highBit = new Uint8Array(64).fill(0x80);
    expect(p1363ToDer(highBit)[3]).toBe(33);   // 0x00 prefix
    expect(() => p1363ToDer(new Uint8Array(63))).toThrow(/64-byte/);
    // Node's DER signatures decode to what WebCrypto verifies
    const { privateKey: priv } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const der = nodeSign("sha256", Buffer.from("x"), { key: priv, dsaEncoding: "der" });
    expect(p1363ToDer(derToP1363(der))).toEqual(new Uint8Array(der));
  });

  it("rejects malformed DER", () => {
    const good = p1363ToDer(new Uint8Array(64).fill(1));
    const bad = (f: (d: Uint8Array) => void) => { const d = new Uint8Array(good); f(d); return d; };
    for (const d of [
      bad(d => { d[0] = 0x31; }), bad(d => { d[1]++; }), bad(d => { d[2] = 0x03; }),
      new Uint8Array([0x30, 4, 2, 0, 2, 0]),
      new Uint8Array([0x30, 6, 2, 1, 1, 2, 2, 1]),
      new Uint8Array([0x30, 37, 2, 33, 1, ...new Array(32).fill(1), 2, 1, 1].slice(0, 39)),
      new Uint8Array([0x30, 7, 2, 1, 1, 2, 1, 1, 0])
    ]) expect(() => derToP1363(d)).toThrow(/malformed DER/);
  });

  it("verifies notes strictly", async () => {
    const keys = await signingKeys();
    const other = await signingKeys();
    const env = { ...keys, TLOG_ORIGIN: "tlog.example" } as any;
    const note = (await signCheckpointNote(env, 7, ROOT))!;
    const v = (n: string, origin = "tlog.example", key = keys.SIGNING_PUBLIC_KEY) => verifyCheckpointNote(n, origin, key);

    await expect(v("no separator\n")).rejects.toThrow(/not a signed note/);
    await expect(v(note.slice(0, -1))).rejects.toThrow(/not a signed note/);
    await expect(v(note, "other.example")).rejects.toThrow(/not a checkpoint for this log/);
    await expect(v(note.replace("\n7\n", "\n07\n"))).rejects.toThrow(/not a checkpoint/);
    await expect(v(note, "tlog.example", other.SIGNING_PUBLIC_KEY)).rejects.toThrow(/no signature by this log's key/);
    await expect(v(note.replace("\n7\n", "\n8\n"))).rejects.toThrow(/does not verify/);

    // Unknown names, unknown key IDs and junk lines are ignored; a good signature among them still counts
    const sig = note.slice(note.lastIndexOf("—"));
    const head = note.slice(0, note.lastIndexOf("—"));
    const foreign = (await signCheckpointNote({ ...other, TLOG_ORIGIN: "tlog.example" } as any, 7, ROOT))!;
    const foreignSig = foreign.slice(foreign.lastIndexOf("—"));
    expect(await v(head + "— someone.else AAAAAAAA\njunk\n" + foreignSig + sig)).toEqual({ treeSize: 7, rootHash: ROOT });
    await expect(v(head + "— tlog.example AAA=\n")).rejects.toThrow(/no signature/);

    const raw = unb64(sig.trim().split(" ")[2]);
    const broken = Buffer.concat([raw.subarray(0, 4), Buffer.from([0x31])]).toString("base64");
    await expect(v(head + `— tlog.example ${broken}\n`)).rejects.toThrow(/malformed/);

    const shortRoot = (await signCheckpointNote(env, 7, ROOT))!.replace(/\n[A-Za-z0-9+/=]{44}\n/, "\nAAAA\n");
    // re-sign the altered body so only the root length is wrong
    const body = shortRoot.slice(0, shortRoot.lastIndexOf("\n\n") + 1);
    const { signNoteBody } = await import("../../src/merkle/note");
    const resigned = `${body}\n— tlog.example ${await signNoteBody(body, keys.SIGNING_PRIVATE_KEY, keys.SIGNING_PUBLIC_KEY)}\n`;
    await expect(v(resigned)).rejects.toThrow(/not a SHA-256 hash/);
  });
});
