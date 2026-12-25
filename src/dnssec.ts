/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// ============================================================
// DNSSEC VALIDATION (RFC 4033-4035, RFC 6840, RFC 8624)
// ============================================================
//
// Validates an RRset from raw DNS responses (the answer plus the DNSKEY and DS
// answers for every name up to the root) against the IANA root trust anchor,
// as of a given time. No resolver is trusted: everything is checked from the
// root down. The monitor (monitor/oa_monitor.py) has its own implementation of
// the same rules and checks the same evidence again later.
//
// Signature algorithms: RSA/SHA-1 (5, 7), RSA/SHA-256 (8), RSA/SHA-512 (10),
// ECDSA P-256 (13) and P-384 (14), Ed25519 (15). Ed448 (16) is not available
// in WebCrypto; an answer signed only with it is reported as unsupported.
//
// Weak links: a chain that validates can still rest on algorithms this
// project no longer trusts (weakLinks): RSA/SHA-1 (5, 7), ECDSA P-256 (13),
// RSA keys under 2048 bits, and DS records whose only matching digest is
// SHA-1. docs/VERIFICATION_EVIDENCE.md says how they affect a check's status.

/** IANA root zone KSKs as DS data: KSK-2017 and KSK-2024 (data.iana.org/root-anchors). */
export const ROOT_TRUST_ANCHORS: readonly TrustAnchor[] = [
  { keyTag: 20326, algorithm: 8, digestType: 2, digest: "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d" },
  { keyTag: 38696, algorithm: 8, digestType: 2, digest: "683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16" }
];

export interface TrustAnchor { keyTag: number; algorithm: number; digestType: number; digest: string }

export const T_TXT = 16, T_DS = 43, T_RRSIG = 46, T_DNSKEY = 48;
const T_NS = 2, T_SOA = 6, T_DNAME = 39, T_OPT = 41, T_NSEC = 47, T_NSEC3 = 50;
const DNSKEY_ZONE = 0x0100, DNSKEY_REVOKE = 0x0080;
const SUPPORTED_ALGORITHMS = new Set([5, 7, 8, 10, 13, 14, 15]);
const DS_DIGESTS = new Set([1, 2, 4]);
/** NSEC3 records with more hash iterations than this prove nothing here (RFC 9276 §3.2 has them at 0). */
const NSEC3_MAX_ITERATIONS = 100;
/** The label a CA's record stands at, below the domain that the check is for. */
const RECORD_LABEL = "_openauthority";

export class DnssecError extends Error {}

/** A zone of a validated chain that relies on an algorithm this project considers weak. */
export interface WeakLink { zone: string; problem: string }

/** Whether a zone is below the TLD: one the domain's owner (or a registrar for them) runs. */
export const isOwnZone = (zone: string) => zone !== "." && zone.includes(".");

export const MIN_DNSSEC_RSA_BITS = 2048;

/** Why a DNSKEY is weak, or null. */
export function dnskeyWeakness(rdata: Uint8Array): string | null {
  const alg = rdata[3];
  switch (alg) {
    case 1: return "RSA/MD5 (alg 1)";
    case 3: case 6: return `DSA (alg ${alg})`;
    case 5: case 7: return `RSA/SHA-1 (alg ${alg})`;
    case 12: return "GOST (alg 12)";
    case 13: return "ECDSA P-256 (alg 13)";
    case 8: case 10: {
      // RFC 3110: exponent length (1 byte, or 0 then 2 bytes), exponent, modulus
      const key = rdata.subarray(4);
      const [elen, off] = key[0] === 0 ? [u16(key, 1), 3] : [key[0], 1];
      const bits = bitLength(stripZeros(key.subarray(off + elen)));
      return bits < MIN_DNSSEC_RSA_BITS ? `RSA key of ${bits} bits (alg ${alg})` : null;
    }
    default: return null;
  }
}

interface RR {
  name: string;         // lower case, no trailing dot; "" is the root
  type: number;
  class: number;
  rdata: Uint8Array;
  msg: Uint8Array;      // the whole message, for names inside RDATA
  rdataOff: number;
}

interface RRSIG {
  covered: number;
  algorithm: number;
  labels: number;
  originalTtl: number;
  expiration: number;
  inception: number;
  keyTag: number;
  signer: string;
  signature: Uint8Array;
  /** RDATA up to the signature, with the signer name in canonical form */
  signedPrefix: Uint8Array;
}

const u16 = (b: Uint8Array, o: number) => (b[o] << 8) | b[o + 1];
const u32 = (b: Uint8Array, o: number) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const hex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/** Read a (possibly compressed) name; returns it lower case without the trailing dot, and the offset after it. */
function readName(msg: Uint8Array, offset: number): [string, number] {
  const labels: string[] = [];
  let off = offset, end = -1, jumps = 0;
  for (;;) {
    if (off >= msg.length) throw new DnssecError("malformed name");
    const len = msg[off];
    if (len === 0) { off++; break; }
    if ((len & 0xc0) === 0xc0) {
      if (off + 1 >= msg.length || ++jumps > 20) throw new DnssecError("malformed name");
      if (end < 0) end = off + 2;
      off = ((len & 0x3f) << 8) | msg[off + 1];
      continue;
    }
    if (len > 63 || off + 1 + len > msg.length) throw new DnssecError("malformed name");
    labels.push(String.fromCharCode(...msg.subarray(off + 1, off + 1 + len)).toLowerCase());
    off += 1 + len;
  }
  return [labels.join("."), end < 0 ? off : end];
}

/** Every record in a response (answer, authority, additional), except OPT. */
export function dnsRecords(msg: Uint8Array): RR[] {
  if (msg.length < 12) throw new DnssecError("short DNS message");
  let off = 12;
  for (let i = 0; i < u16(msg, 4); i++) off = readName(msg, off)[1] + 4;
  const count = u16(msg, 6) + u16(msg, 8) + u16(msg, 10);
  const out: RR[] = [];
  for (let i = 0; i < count; i++) {
    const [name, next] = readName(msg, off);
    off = next;
    if (off + 10 > msg.length) throw new DnssecError("truncated record");
    const type = u16(msg, off), cls = u16(msg, off + 2), rdlen = u16(msg, off + 8);
    if (off + 10 + rdlen > msg.length) throw new DnssecError("truncated RDATA");
    if (type !== T_OPT) out.push({ name, type, class: cls, rdata: msg.subarray(off + 10, off + 10 + rdlen), msg, rdataOff: off + 10 });
    off += 10 + rdlen;
  }
  return out;
}

/** Canonical (RFC 4034 §6.2) wire form: lower case, uncompressed. */
export function nameWire(name: string): Uint8Array {
  const parts: number[] = [];
  for (const label of name.toLowerCase().split(".").filter(l => l)) {
    parts.push(label.length, ...Array.from(label, c => c.charCodeAt(0)));
  }
  parts.push(0);
  return Uint8Array.from(parts);
}

const labelsOf = (name: string) => name.split(".").filter(l => l);
/** A name for messages: the root is "." */
export const show = (name: string) => name || ".";

/** Byte-wise order, shorter first on a tie (canonical RDATA order, RFC 4034 §6.3). */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}
const inZone = (name: string, zone: string) => zone === "" || name === zone || name.endsWith("." + zone);

function parseRRSIG(rr: RR): RRSIG {
  const d = rr.rdata;
  if (d.length < 19) throw new DnssecError("short RRSIG");
  const [signer, end] = readName(rr.msg, rr.rdataOff + 18);
  return {
    covered: u16(d, 0), algorithm: d[2], labels: d[3], originalTtl: u32(d, 4), expiration: u32(d, 8),
    inception: u32(d, 12), keyTag: u16(d, 16), signer,
    signature: rr.msg.slice(end, rr.rdataOff + d.length),
    signedPrefix: concat([d.subarray(0, 18), nameWire(signer)])
  };
}

/** RFC 4034 Appendix B. */
export function keyTag(rdata: Uint8Array): number {
  let acc = 0;
  for (let i = 0; i < rdata.length; i++) acc += i % 2 === 0 ? rdata[i] << 8 : rdata[i];
  return (acc + (acc >>> 16)) & 0xffff;
}

export async function dsDigest(owner: string, rdata: Uint8Array, digestType: number): Promise<string | null> {
  const algo = ({ 1: "SHA-1", 2: "SHA-256", 4: "SHA-384" } as Record<number, string>)[digestType];
  if (!algo) return null;
  return hex(new Uint8Array(await crypto.subtle.digest(algo, concat([nameWire(owner), rdata]))));
}

/** a <= b in RFC 1982 serial arithmetic (32 bit), as RRSIG times are. */
const serialLE = (a: number, b: number) => ((b - a) >>> 0) < 0x80000000;

/** A big-endian number without the zeros in front, and how many bits it then has. */
const stripZeros = (b: Uint8Array) => b.subarray(b.findIndex(x => x !== 0) < 0 ? b.length : b.findIndex(x => x !== 0));
const bitLength = (b: Uint8Array) => b.length ? b.length * 8 - Math.clz32(b[0]) + 24 : 0;

/** The DER of a DigestInfo up to the digest itself (RFC 8017 §9.2), by hash. */
const DIGEST_INFO: Record<string, string> = {
  "SHA-1": "3021300906052b0e03021a05000414",
  "SHA-256": "3031300d060960864801650304020105000420",
  "SHA-512": "3051300d060960864801650304020305000440"
};

/**
 * An RSASSA-PKCS1-v1_5 signature (RFC 8017 §8.2.2). Not with WebCrypto: in Cloudflare's runtime it only takes keys
 * with the exponents 3, 17, 37 and 65537 (Node's takes others), and to call a signature bad that the client and the
 * monitor can verify would let a signed zone pass for an unsigned one. All three take these keys and no others.
 */
async function verifyRSA(algorithm: number, e: Uint8Array, n: Uint8Array, sig: Uint8Array, data: Uint8Array): Promise<boolean> {
  const bits = bitLength(n);
  if (bits < 512 || bits > 4096 || bitLength(e) > 31 || bitLength(e) < 2 || !(e[e.length - 1] & n[n.length - 1] & 1)) return false;
  const hash = algorithm === 8 ? "SHA-256" : algorithm === 10 ? "SHA-512" : "SHA-1";
  const info = DIGEST_INFO[hash] + hex(new Uint8Array(await crypto.subtle.digest(hash, data)));
  const padding = n.length - info.length / 2 - 3;
  const [modulus, s] = [BigInt(`0x${hex(n)}`), sig.length === n.length ? BigInt(`0x${hex(sig)}`) : -1n];
  if (padding < 8 || s < 0n || s >= modulus) return false;
  let power = 1n;
  for (let i = bitLength(e) - 1, exponent = Number(`0x${hex(e)}`); i >= 0; i--) {
    power = power * power % modulus;
    if ((exponent >>> i) & 1) power = power * s % modulus;
  }
  return power === BigInt(`0x0001${"ff".repeat(padding)}00${info}`);
}

/** RFC 8624 algorithms. Returns false for a bad signature or key, never throws. */
export async function verifyDnssecSignature(algorithm: number, key: Uint8Array, sig: Uint8Array, data: Uint8Array): Promise<boolean> {
  try {
    if (algorithm === 5 || algorithm === 7 || algorithm === 8 || algorithm === 10) {
      const [elen, rest] = key[0] === 0 ? [u16(key, 1), key.subarray(3)] : [key[0], key.subarray(1)];
      return await verifyRSA(algorithm, stripZeros(rest.subarray(0, elen)), stripZeros(rest.subarray(elen)), sig, data);
    }
    if (algorithm === 13 || algorithm === 14) {
      const size = algorithm === 13 ? 32 : 48;
      if (sig.length !== 2 * size || key.length !== 2 * size) return false;
      const pub = await crypto.subtle.importKey("raw", concat([Uint8Array.of(4), key]),
        { name: "ECDSA", namedCurve: algorithm === 13 ? "P-256" : "P-384" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "ECDSA", hash: algorithm === 13 ? "SHA-256" : "SHA-384" }, pub, sig, data);
    }
    if (algorithm === 15) {
      const pub = await crypto.subtle.importKey("raw", key, { name: "Ed25519" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "Ed25519" }, pub, sig, data);
    }
  } catch {
    return false;
  }
  return false;
}

/** RFC 4034 §3.1.8.1 / §6: what an RRSIG signs (the RDATA of these types holds no names). */
function signedData(sig: RRSIG, owner: string, type: number, cls: number, rdatas: Uint8Array[]): Uint8Array {
  const labels = labelsOf(owner);
  if (sig.labels < labels.length) owner = ["*", ...labels.slice(labels.length - sig.labels)].join(".");   // wildcard
  const head = concat([nameWire(owner), Uint8Array.of(type >> 8, type & 0xff, cls >> 8, cls & 0xff,
    sig.originalTtl >>> 24, (sig.originalTtl >>> 16) & 0xff, (sig.originalTtl >>> 8) & 0xff, sig.originalTtl & 0xff)]);
  const unique = [...new Map(rdatas.map(r => [hex(r), r])).values()].sort(compareBytes);
  return concat([sig.signedPrefix, ...unique.flatMap(rd => [head, Uint8Array.of(rd.length >> 8, rd.length & 0xff), rd])]);
}

// ---- Denial of existence: what shows that a delegation is unsigned (RFC 4035 §5.2, RFC 5155 §8.9)

/** The record types in an NSEC or NSEC3 type bitmap (RFC 4034 §4.1.2). */
function bitmapTypes(data: Uint8Array): Set<number> {
  const types = new Set<number>();
  for (let i = 0, last = -1; i < data.length; i += 2 + data[i + 1]) {
    const length = data[i + 1];      // (undefined at the end, which no comparison accepts)
    if (data[i] <= last || !(length >= 1 && length <= 32) || i + 2 + length > data.length) throw new DnssecError("bad type bitmap");
    last = data[i];
    for (let bit = 0; bit < length * 8; bit++) {
      if (data[i + 2 + (bit >> 3)] & (0x80 >> (bit & 7))) types.add(last * 256 + bit);
    }
  }
  return types;
}

/** The types at an NSEC record's owner; the next owner's name, before them, is never compressed. */
function nsecTypes(rdata: Uint8Array): Set<number> {
  let i = 0;
  while (i < rdata.length && rdata[i] > 0 && rdata[i] < 64) i += 1 + rdata[i];
  if (rdata[i] !== 0) throw new DnssecError("bad NSEC");
  return bitmapTypes(rdata.subarray(i + 1));
}

interface NSEC3 {
  owner: string;          // its hash, as the first label has it
  next: string;           // the next hash, in the same form
  optOut: boolean;
  iterations: number;
  salt: Uint8Array;
  types: Set<number>;
  set: RRset;
}

/** An NSEC3 record that a validator has to know: SHA-1, and no flag but opt-out (RFC 5155 §8.1, §8.2). */
function parseNSEC3(owner: string, set: RRset): NSEC3 {
  const d = set.rdatas[0], end = 5 + d[4];
  if (d.length < 5 || d[0] !== 1 || d[1] > 1) throw new DnssecError("unknown NSEC3");
  if (d.length < end + 21 || d[end] !== 20 || !/^[0-9a-v]{32}$/.test(owner)) throw new DnssecError("bad NSEC3");
  return {
    owner, next: base32hex(d.subarray(end + 1, end + 21)), optOut: d[1] === 1, iterations: u16(d, 2),
    salt: d.subarray(5, end), types: bitmapTypes(d.subarray(end + 21)), set
  };
}

/** Base 32 with the extended hex alphabet, in lower case: it sorts as the octets do. */
function base32hex(digest: Uint8Array): string {
  let out = "", bits = 0, value = 0;
  for (const octet of digest) {
    value = (value << 8) | octet;
    for (bits += 8; bits >= 5; bits -= 5) out += "0123456789abcdefghijklmnopqrstuv"[(value >>> (bits - 5)) & 31];
    value &= 0xff;
  }
  return out;
}

/** RFC 5155 §5. */
async function nsec3Hash(name: string, salt: Uint8Array, iterations: number): Promise<string> {
  let digest = nameWire(name);
  for (let i = 0; i <= iterations; i++) digest = new Uint8Array(await crypto.subtle.digest("SHA-1", concat([digest, salt])));
  return base32hex(digest);
}

/** Whether a hash lies between a record's own and the next, which for the last record is the first one's. */
const covers = (r: NSEC3, h: string) => r.owner < r.next ? r.owner < h && h < r.next : h > r.owner || h < r.next;

interface RRset { class: number; rdatas: Uint8Array[]; sigs: RRSIG[] }

/** The RRset of a name and type in `pool`, made if it isn't there. */
function setOf(pool: Map<string, RRset>, name: string, type: number, cls: number): RRset {
  const k = `${name}/${type}`;
  let s = pool.get(k);
  if (!s) pool.set(k, s = { class: cls, rdatas: [], sigs: [] });
  return s;
}

/** Validates RRsets from a set of DNS responses against the root trust anchor, as of time `at` (Unix seconds). */
export class DnssecValidator {
  private pool = new Map<string, RRset>();
  private keys = new Map<string, Uint8Array[]>();
  /** Per validated zone: the DS digest types that matched one of its keys, and its parent */
  private dsTypes = new Map<string, Set<number>>();
  private parentOf = new Map<string, string>();
  /** NSEC and NSEC3 records, message by message: a zone can have changed its chain of them between two answers */
  private denials: { name: string; type: number; set: RRset }[] = [];

  constructor(messages: Uint8Array[], private at: number, private anchors: readonly TrustAnchor[] = ROOT_TRUST_ANCHORS) {
    for (const m of messages) {
      const denials = new Map<string, RRset>();
      for (const rr of dnsRecords(m)) {
        const sig = rr.type === T_RRSIG ? parseRRSIG(rr) : null;
        const type = sig ? sig.covered : rr.type;
        const sets = [setOf(this.pool, rr.name, type, rr.class)];
        if ((type === T_NSEC || type === T_NSEC3) && rr.class === 1) sets.push(setOf(denials, rr.name, type, 1));
        for (const s of sets) {
          if (sig) s.sigs.push(sig);
          else if (!s.rdatas.some(r => hex(r) === hex(rr.rdata))) s.rdatas.push(rr.rdata);
        }
      }
      for (const [key, set] of denials) {
        const at = key.lastIndexOf("/");
        if (set.rdatas.length === 1) this.denials.push({ name: key.slice(0, at), type: Number(key.slice(at + 1)), set });
      }
    }
  }

  rrset(name: string, type: number): RRset {
    return this.pool.get(`${name}/${type}`) ?? { class: 1, rdatas: [], sigs: [] };
  }

  /** Whether any signature over the RRset uses an algorithm this implementation can check. */
  hasSupportedSignature(name: string, type: number): boolean {
    return this.rrset(name, type).sigs.some(s => SUPPORTED_ALGORITHMS.has(s.algorithm));
  }

  /** Check the RRset with one of `keys` (or the signer zone's keys); returns the signer, or throws why not. */
  private async verify(
    name: string, type: number, keys: Uint8Array[] | null, signerZone: string | null, rs = this.rrset(name, type)
  ): Promise<string> {
    if (rs.rdatas.length === 0) throw new DnssecError(`no ${type} records for ${show(name)}`);
    const reasons = new Set<string>();
    for (const sig of rs.sigs) {
      if (signerZone !== null && sig.signer !== signerZone) continue;
      if (!inZone(name, sig.signer) || sig.labels > labelsOf(name).length) { reasons.add("signer does not cover the name"); continue; }
      if (!(serialLE(sig.inception, this.at) && serialLE(this.at, sig.expiration))) {
        reasons.add("signature not valid at the check time"); continue;
      }
      const data = signedData(sig, name, type, rs.class, rs.rdatas);
      for (const k of keys ?? await this.zoneKeys(sig.signer)) {
        if (k[3] === sig.algorithm && keyTag(k) === sig.keyTag &&
            await verifyDnssecSignature(sig.algorithm, k.subarray(4), sig.signature, data)) {
          return sig.signer;
        }
      }
      reasons.add(`no key of ${show(sig.signer)} verifies the signature (alg ${sig.algorithm})`);
    }
    throw new DnssecError(`${show(name)} type ${type}: ${reasons.size ? [...reasons].sort().join("; ") : "unsigned"}`);
  }

  /** Validate an RRset; returns the signing zone. */
  validate(name: string, type: number): Promise<string> {
    return this.verify(name, type, null, null);
  }

  /** The zone's validated DNSKEYs that may sign its data. */
  async zoneKeys(zone: string, depth = 0): Promise<Uint8Array[]> {
    const cached = this.keys.get(zone);
    if (cached) return cached;
    if (depth > 30) throw new DnssecError("chain too deep");
    const dnskeys = this.rrset(zone, T_DNSKEY).rdatas.filter(k => k.length > 4 && k[2] === 3);
    if (dnskeys.length === 0) throw new DnssecError(`no DNSKEY for ${show(zone)} in the chain`);
    const trusted: Uint8Array[] = [];
    const digests = new Set<number>();
    let parent: string | null = null;
    if (zone === "") {
      for (const k of dnskeys) {
        for (const a of this.anchors) {
          if (keyTag(k) === a.keyTag && k[3] === a.algorithm && await dsDigest("", k, a.digestType) === a.digest) trusted.push(k);
        }
      }
      if (trusted.length === 0) throw new DnssecError("no root DNSKEY matches the trust anchor");
    } else {
      const ds = this.rrset(zone, T_DS);
      if (ds.rdatas.length === 0) throw new DnssecError(`no DS for ${zone} in the chain`);
      parent = await this.verifyDS(zone, depth);
      for (const d of ds.rdatas) {
        for (const k of dnskeys) {
          if (keyTag(k) === u16(d, 0) && k[3] === d[2] && await dsDigest(zone, k, d[3]) === hex(d.subarray(4))) {
            trusted.push(k);
            digests.add(d[3]);
          }
        }
      }
      if (trusted.length === 0) throw new DnssecError(`no DNSKEY of ${zone} matches its DS in ${show(parent)}`);
    }
    await this.verify(zone, T_DNSKEY, trusted, zone);
    const flags = (k: Uint8Array) => u16(k, 0);
    const keys = dnskeys.filter(k => (flags(k) & DNSKEY_ZONE) && !(flags(k) & DNSKEY_REVOKE));
    this.keys.set(zone, keys);
    this.dsTypes.set(zone, digests);
    if (parent !== null) this.parentOf.set(zone, parent);
    return keys;
  }

  /**
   * The weak links of the chain that validated `signer` (as validate()
   * returned it), from the signer up to the root: each zone's keys that use a
   * weak algorithm, and a DS whose only matching digest is SHA-1. Every key
   * in a zone's DNSKEY set counts, since a validator accepts a signature by
   * any of them.
   */
  weakLinks(signer: string): WeakLink[] {
    const out: WeakLink[] = [];
    for (let zone: string | undefined = signer; zone !== undefined; zone = this.parentOf.get(zone)) {
      const problems = new Set<string>();
      for (const k of this.keys.get(zone) ?? []) {
        const p = dnskeyWeakness(k);
        if (p) problems.add(p);
      }
      if (zone !== "" && ![...this.dsTypes.get(zone) ?? []].some(t => t !== 1)) problems.add("DS digest SHA-1 only");
      for (const problem of [...problems].sort()) out.push({ zone: show(zone), problem });
    }
    return out;
  }

  /** A DS RRset is signed by an ancestor zone (the parent side of the cut). */
  private async verifyDS(zone: string, depth: number): Promise<string> {
    // The closest ancestor that signed it
    const signers = new Set(this.rrset(zone, T_DS).sigs.map(s => s.signer));
    let parent = zone;
    do {
      parent = parent.includes(".") ? parent.slice(parent.indexOf(".") + 1) : "";
    } while (parent !== "" && !signers.has(parent));
    if (!signers.has(parent)) throw new DnssecError(`DS for ${zone} is not signed by a parent zone`);
    return this.verify(zone, T_DS, await this.zoneKeys(parent, depth + 1), parent);
  }

  /**
   * The deepest zone below the TLD that is proven signed and is `name` or above it, or null. It holds the name
   * unless it proves that it delegates it without DNSSEC (`delegated`), as co.uk does for most domains below it.
   */
  async closestSignedZone(name: string): Promise<{ zone: string; delegated: boolean } | null> {
    const labels = labelsOf(name);
    for (let i = 0; i < labels.length - 1; i++) {
      const zone = labels.slice(i).join(".");
      let keys: Uint8Array[];
      try {
        keys = await this.zoneKeys(zone);
      } catch {
        continue;       // not a signed zone cut (or not provable): try the parent
      }
      return { zone, delegated: await this.delegatesUnsigned(zone, keys, labels.slice(0, i)) };
    }
    return null;
  }

  /** The zone below the TLD that holds `name` and is proven signed, or null. */
  async signedZoneOf(name: string): Promise<string | null> {
    const closest = await this.closestSignedZone(name);
    return closest && !closest.delegated ? closest.zone : null;
  }

  /**
   * Whether a zone that is proven signed proves that the name `below` it is not in it, nor in a signed zone that
   * it delegates: a name on the way down is delegated without a DS record, or with none that can be used.
   * `below` are the name's labels that the zone's own name lacks.
   */
  private async delegatesUnsigned(zone: string, keys: Uint8Array[], below: string[]): Promise<boolean> {
    const signed = async (name: string, type: number, set: RRset) => {
      // Under its own name, not as the expansion of a wildcard
      const exact = { ...set, sigs: set.sigs.filter(s => s.labels === labelsOf(name).length) };
      try {
        await this.verify(name, type, keys, zone, exact);
        return true;
      } catch {
        return false;
      }
    };
    const nsec3 = this.nsec3Records(zone);
    const hash = (name: string) => nsec3Hash(name, nsec3[0].salt, nsec3[0].iterations);
    /** The types that a name has by each verified NSEC or NSEC3 record of the zone that is about it. */
    const typesAt = async (name: string): Promise<Set<number>[]> => {
      const out: Set<number>[] = [];
      for (const d of this.denials) {
        if (d.type !== T_NSEC || d.name !== name || !await signed(name, T_NSEC, d.set)) continue;
        try {
          out.push(nsecTypes(d.set.rdatas[0]));
        } catch {
          // it says nothing
        }
      }
      const h = nsec3.length ? await hash(name) : "";
      for (const r of nsec3) if (r.owner === h && await signed(`${h}.${zone}`, T_NSEC3, r.set)) out.push(r.types);
      return out;
    };

    let above = zone;
    for (let i = below.length - 1; i >= 0; i--) {
      const name = [...below.slice(i), zone].join(".");
      const ds = this.rrset(name, T_DS);
      if (ds.rdatas.length && await signed(name, T_DS, ds)) {
        return !ds.rdatas.some(d => d.length > 4 && SUPPORTED_ALGORITHMS.has(d[2]) && DS_DIGESTS.has(d[3]));
      }
      if ((await typesAt(name)).some(t => t.has(T_NS) && !t.has(T_DS) && !t.has(T_SOA))) return true;
      // Opt-out: the zone leaves unsigned delegations out of its NSEC3 records, so one can be where they have
      // nothing. That is no proof for the record's own label: whoever can forge an answer could always claim it.
      if (nsec3.length && below[i] !== RECORD_LABEL &&
          (await typesAt(above)).some(t => (!t.has(T_NS) || t.has(T_SOA)) && !t.has(T_DNAME))) {
        const h = await hash(name);
        for (const r of nsec3) {
          if (r.optOut && covers(r, h) && await signed(`${r.owner}.${zone}`, T_NSEC3, r.set)) return true;
        }
      }
      above = name;
    }
    return false;
  }

  /** The zone's NSEC3 records, not yet verified. They must share their salt and iterations, or none count. */
  private nsec3Records(zone: string): NSEC3[] {
    const out: NSEC3[] = [];
    for (const { name, type, set } of this.denials) {
      const dot = name.indexOf(".");
      if (type !== T_NSEC3 || name.slice(dot + 1) !== zone) continue;
      try {
        out.push(parseNSEC3(name.slice(0, dot), set));
      } catch {
        // not one that counts
      }
    }
    const one = out.every(r => r.iterations === out[0].iterations && hex(r.salt) === hex(out[0].salt));
    return one && out.length && out[0].iterations <= NSEC3_MAX_ITERATIONS ? out : [];
  }
}
