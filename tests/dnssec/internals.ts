import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import {
  DnssecValidator, DnssecError, dnsRecords, keyTag, dsDigest, verifyDnssecSignature, compareBytes, nameWire, show, T_TXT,
  dnskeyWeakness, isOwnZone
} from "../../src/dnssec";

const vectors = JSON.parse(readFileSync(new URL("../../conformance/dnssec.json", import.meta.url), "utf8"));
const b = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));
const signed = vectors.find((v: any) => v.name === "algorithm 13, root 8, DS digest 1");

describe("DNS message parsing", () => {
  const msg = b(signed.messages[0]);

  it("rejects short, truncated and malformed messages", () => {
    expect(() => dnsRecords(msg.slice(0, 11))).toThrow("short DNS message");
    const header = Uint8Array.from([0, 0, 0x81, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    expect(() => dnsRecords(Uint8Array.from([...header, 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 5, 1, 2]))).toThrow("truncated RDATA");
    expect(() => dnsRecords(header)).toThrow("malformed name");                                    // record name missing
    expect(() => dnsRecords(Uint8Array.from([...header, 0, 0, 16, 0]))).toThrow("truncated record");
    expect(() => dnsRecords(Uint8Array.from([...header, 64, 97]))).toThrow("malformed name");       // label too long
    expect(() => dnsRecords(Uint8Array.from([...header, 0xc0]))).toThrow("malformed name");         // pointer cut short
    expect(() => dnsRecords(Uint8Array.from([...header, 0xc0, 12]))).toThrow("malformed name");     // pointer loop
  });

  it("reads compressed names and skips OPT", () => {
    const names = dnsRecords(msg).map(r => r.name);
    expect(names).toContain("_openauthority.ca.test");
    expect(nameWire("A.b")).toEqual(Uint8Array.of(1, 97, 1, 98, 0));
    expect(nameWire("")).toEqual(Uint8Array.of(0));
  });

  it("names the root as a dot and orders bytes canonically", () => {
    expect([show(""), show("x")]).toEqual([".", "x"]);
    expect(compareBytes(Uint8Array.of(1, 2), Uint8Array.of(1, 3))).toBeLessThan(0);
    expect(compareBytes(Uint8Array.of(1, 2), Uint8Array.of(1))).toBeGreaterThan(0);
    expect(compareBytes(Uint8Array.of(1), Uint8Array.of(1))).toBe(0);
  });
});

describe("keys and signatures", () => {
  it("computes key tags and refuses unknown digest types and algorithms", async () => {
    expect(keyTag(Uint8Array.of(1, 1, 3, 8, 3, 1, 0, 1))).toBe(((0x0101 + 0x0308 + 0x0301 + 0x0001) & 0xffff));
    expect(await dsDigest("x", Uint8Array.of(1), 3)).toBeNull();
    expect(await verifyDnssecSignature(3, Uint8Array.of(1), Uint8Array.of(1), Uint8Array.of(1))).toBe(false);
    expect(await verifyDnssecSignature(16, Uint8Array.of(1), Uint8Array.of(1), Uint8Array.of(1))).toBe(false);
  });

  it("checks RSA keys in both exponent forms, and rejects malformed ones", async () => {
    const pair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" }, true, ["sign", "verify"]);
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const n = Uint8Array.from(Buffer.from(jwk.n!, "base64url"));
    const data = Uint8Array.of(1, 2, 3);
    const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, data));
    const short = Uint8Array.from([3, 1, 0, 1, ...n]);
    const long = Uint8Array.from([0, 0, 3, 1, 0, 1, ...n]);
    expect(await verifyDnssecSignature(8, short, sig, data)).toBe(true);
    expect(await verifyDnssecSignature(8, long, sig, data)).toBe(true);
    expect(await verifyDnssecSignature(8, long, sig, Uint8Array.of(9))).toBe(false);
    expect(await verifyDnssecSignature(8, Uint8Array.of(0, 0, 0, 1), sig, data)).toBe(false);        // zero-length exponent
    expect(await verifyDnssecSignature(8, Uint8Array.of(3, 1, 0, 1), sig, data)).toBe(false);        // no modulus
    expect(await verifyDnssecSignature(8, Uint8Array.of(1, 0, 9, 9), sig, data)).toBe(false);        // rejected by WebCrypto
  });

  it("rejects ECDSA keys and signatures of the wrong size, and keys that aren't points", async () => {
    expect(await verifyDnssecSignature(13, new Uint8Array(64), new Uint8Array(64), Uint8Array.of(1))).toBe(false);
    expect(await verifyDnssecSignature(13, new Uint8Array(63), new Uint8Array(64), Uint8Array.of(1))).toBe(false);
    expect(await verifyDnssecSignature(14, new Uint8Array(96), new Uint8Array(95), Uint8Array.of(1))).toBe(false);
  });
});

describe("validator rules", () => {
  const validator = () => new DnssecValidator(signed.messages.map(b), signed.at, signed.anchors);

  it("reports a missing RRset, a missing root key, and bounds the chain depth", async () => {
    const v = validator();
    await expect(v.validate("nothing.ca.test", T_TXT)).rejects.toThrow("no 16 records for nothing.ca.test");
    await expect(new DnssecValidator([], 0).zoneKeys("")).rejects.toThrow("no DNSKEY for . in the chain");
    await expect(v.zoneKeys("x", 31)).rejects.toThrow(DnssecError);
  });

  it("ignores another zone's signature over a zone's own keys", async () => {
    // An extra RRSIG over ca.test's DNSKEY set, by its parent: only ca.test's own KSK may sign it
    const name = nameWire("ca.test"), signer = nameWire("test");
    const rdata = [0, 48, 13, 2, 0, 0, 1, 44, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 1, ...signer, ...new Uint8Array(64)];
    const extra = Uint8Array.from([0, 0, 0x81, 0, 0, 0, 0, 1, 0, 0, 0, 0, ...name, 0, 46, 0, 1, 0, 0, 1, 44,
      rdata.length >> 8, rdata.length & 0xff, ...rdata]);
    const v = new DnssecValidator([extra, ...signed.messages.map(b)], signed.at, signed.anchors);   // checked first
    expect(await v.validate("_openauthority.ca.test", T_TXT)).toBe("ca.test");
  });

  it("caches a zone's keys once validated", async () => {
    const v = validator();
    const keys = await v.zoneKeys("ca.test");
    expect(await v.zoneKeys("ca.test")).toBe(keys);
    expect(await v.signedZoneOf("_openauthority.ca.test")).toBe("ca.test");
    expect(await new DnssecValidator([], 0).signedZoneOf("_openauthority.ca.test")).toBeNull();
  });
});

describe("weak DNSSEC keys", () => {
  const key = (alg: number, pub: number[]) => Uint8Array.from([1, 1, 3, alg, ...pub]);
  const rsa = (bits: number, longExponent = false) => {
    const modulus = new Array(bits / 8).fill(0); modulus[0] = 0x80; modulus[modulus.length - 1] = 1;
    return [...(longExponent ? [0, 0, 3] : [3]), 1, 0, 1, ...modulus];
  };
  it("names the weak algorithms and short RSA keys, as the monitor does", () => {
    const cases: Array<[Uint8Array, string | null]> = [
      [key(1, [0]), "RSA/MD5 (alg 1)"], [key(3, [0]), "DSA (alg 3)"], [key(6, [0]), "DSA (alg 6)"],
      [key(5, [0]), "RSA/SHA-1 (alg 5)"], [key(7, [0]), "RSA/SHA-1 (alg 7)"], [key(12, [0]), "GOST (alg 12)"],
      [key(13, [0]), "ECDSA P-256 (alg 13)"], [key(8, rsa(1024)), "RSA key of 1024 bits (alg 8)"],
      [key(10, rsa(1280, true)), "RSA key of 1280 bits (alg 10)"], [key(8, [3, 1, 0, 1, 0, 0]), "RSA key of 0 bits (alg 8)"],
      [key(8, rsa(2048)), null], [key(10, rsa(4096, true)), null],
      [key(14, [0]), null], [key(15, [0]), null], [key(16, [0]), null]
    ];
    for (const [rdata, want] of cases) expect(dnskeyWeakness(rdata), String(rdata[3])).toBe(want);
    expect([".", "net", "caramelfox.net", "a.b.c"].map(isOwnZone)).toEqual([false, false, true, true]);
  });
});
