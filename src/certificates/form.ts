/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// ============================================================
// THE FORM OF A CA CERTIFICATE
// ============================================================
//
// The Worker reads certificates with asn1js, which also takes BER and much
// that RFC 5280 rules out. Those who verify the store read them with stricter
// parsers (the client with Go's crypto/x509, the monitor with Python's
// cryptography). The client leaves out one that it can't read, and the monitor
// fails on the release. So a certificate must have a form that all of them read, and read
// the same way: strict DER, version 3, and well-formed names, times and
// standard extensions.
//
// This is deliberately no wider than either parser. Where Go is more lenient
// than RFC 5280 (unique identifiers, for one), it is narrower.

/** An element's tag, where it starts, where its content starts, and where that ends. */
interface Element { tag: number; start: number; body: number; end: number }

class Malformed extends Error {}
const refuse = (why: string): never => { throw new Malformed(why); };

const BOOLEAN = 0x01, INTEGER = 0x02, BIT_STRING = 0x03, OCTET_STRING = 0x04, OID = 0x06, SEQUENCE = 0x30, SET = 0x31;
const UTC_TIME = 0x17, GENERALIZED_TIME = 0x18;
const MAX_DEPTH = 32;

/** DER as far as tags and lengths go: tags of one byte, and definite lengths in their shortest form. */
function readElement(b: Uint8Array, start: number, limit: number): Element {
  if (start + 2 > limit) refuse("an element is cut short");
  const tag = b[start];
  if ((tag & 0x1f) === 0x1f) refuse("a tag takes more than one byte");
  let length = b[start + 1];
  let body = start + 2;
  if (length === 0x80) refuse("a length is indefinite (BER, not DER)");
  if (length > 0x80) {
    const size = length - 0x80;
    if (size > 3 || body + size > limit) refuse("an element is cut short");
    length = 0;
    for (let i = 0; i < size; i++) length = length * 256 + b[body + i];
    if (length < 0x80 || b[body] === 0) refuse("a length is not in its shortest form (BER, not DER)");
    body += size;
  }
  if (body + length > limit) refuse("an element is longer than what holds it");
  return { tag, start, body, end: body + length };
}

/** The elements of a DER structure, taken in order. */
class Reader {
  private at: number;
  constructor(private readonly b: Uint8Array, private readonly what: string, start = 0, private readonly end = b.length) {
    this.at = start;
  }
  get done(): boolean { return this.at === this.end; }
  /** The next element as it is encoded, in hex (which sorts as its octets do). */
  nextEncoding(): string { return hex(this.b.subarray(this.at, readElement(this.b, this.at, this.end).end)); }
  peek(tag: number): boolean { return !this.done && this.b[this.at] === tag; }
  any(): Element {
    const el = readElement(this.b, this.at, this.end);
    this.at = el.end;
    return el;
  }
  take(tag: number): Element {
    return this.peek(tag) ? this.any() : refuse(`${this.what} is malformed`);
  }
  /** What the next element, which has this tag, holds. */
  enter(tag: number, what = this.what): Reader { return this.within(this.take(tag), what); }
  within(el: Element, what: string): Reader { return new Reader(this.b, what, el.body, el.end); }
  content(el: Element): Uint8Array { return this.b.subarray(el.body, el.end); }
  bytes(tag: number): Uint8Array { return this.content(this.take(tag)); }
  /** BOOLEAN TRUE: DER writes it as ff, and leaves out FALSE, the default of both fields read with this. */
  true(): void {
    if (hex(this.bytes(BOOLEAN)) !== "ff") refuse(`${this.what} has a BOOLEAN that isn't DER`);
  }
  /** The rest, checked as DER at every depth. */
  nested(): void {
    checkNested(this.b, this.at, this.end);
    this.at = this.end;
  }
  finish(): void {
    if (!this.done) refuse(`${this.what} is malformed`);
  }
  /** An INTEGER (or one with a tag of its own) of at most `max` octets that isn't negative. */
  natural(max: number, tag = INTEGER, what = this.what): Uint8Array {
    const v = this.bytes(tag);
    if (v.length === 0 || v[0] >= 0x80 || (v.length > 1 && v[0] === 0 && v[1] < 0x80) || v.length > max) {
      refuse(`${what} is negative, too long, or not in its shortest form`);
    }
    return v;
  }
  /** An OBJECT IDENTIFIER, in hex. Go reads none with a larger arc, except in Certificate Policies. */
  oid(maxArc = 2 ** 31): string {
    const v = this.bytes(OID);
    let arc = 0, first = true;
    if (v.length === 0 || v.length > 63 || v[v.length - 1] >= 0x80) refuse("an object identifier is malformed");
    for (const byte of v) {
      if ((first && byte === 0x80) || arc >= maxArc / 128) refuse("an object identifier is malformed");
      arc = arc * 128 + (byte & 0x7f);
      first = byte < 0x80;
      if (first) arc = 0;
    }
    return hex(v);
  }
  /** A BIT STRING's bits, whole octets only. */
  octets(): Uint8Array {
    const v = this.bytes(BIT_STRING);
    if (v.length < 2 || v[0] !== 0) refuse(`${this.what} is malformed`);
    return v.subarray(1);
  }
}

const hex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const latin1 = (b: Uint8Array) => Array.from(b, x => String.fromCharCode(x)).join("");

/** Every element within a constructed one, at any depth. */
function checkNested(b: Uint8Array, start: number, end: number, depth = 0): void {
  if (depth > MAX_DEPTH) refuse("it is nested too deeply");
  for (let at = start; at < end;) {
    const el = readElement(b, at, end);
    if (el.tag & 0x20) checkNested(b, el.body, el.end, depth + 1);
    at = el.end;
  }
}

// The string types of a name's attributes, and what each may hold
const PRINTABLE = /^[A-Za-z0-9 '()+,\-./:=?]*$/, IA5 = /^[\0-\x7f]*$/;
const matching = (form: RegExp) => (v: Uint8Array) => form.test(latin1(v)) ? latin1(v) : null;
const STRINGS: Record<number, (v: Uint8Array) => string | null> = {
  0x0c: v => { try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(v); } catch { return null; } },
  0x12: matching(/^[0-9 ]*$/),
  0x13: matching(PRINTABLE),
  0x14: latin1,                                         // T61String: any octets
  0x16: matching(IA5),
  0x1e: v => {
    let text = "";
    for (let i = 0; i < v.length; i += 2) {
      const c = v[i] * 256 + v[i + 1];                  // (NaN after an odd number of octets)
      if (!(c < 0xfffe) || (c >= 0xd800 && c <= 0xdfff) || (c >= 0xfdd0 && c <= 0xfdef)) return null;
      text += String.fromCharCode(c);
    }
    return text;
  }
};

/* oxlint-disable no-control-regex */
/**
 * Characters that a name must not have: control characters, and Unicode's line
 * and paragraph separators. The subject stands on a line of its own above each
 * certificate in a PEM bundle, so a line break in it could start another one.
 */
export const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
/* oxlint-enable no-control-regex */

/** Long enough for any real name, and short enough that a log entry holds its text twice. */
export const MAX_NAME_OCTETS = 1024;

// The attribute types written by name in a subject's text; others by their OID
const ATTRIBUTE_NAMES: Record<string, string> = {
  "550403": "CN", "550407": "L", "550408": "ST", "55040a": "O", "55040b": "OU", "550406": "C", "550404": "SN",
  "55042a": "G", "55042b": "I", "55040c": "T", "0992268993f22c640119": "DC", "2a864886f70d010901": "E"
};

function dottedOid(encoded: string): string {
  const arcs: number[] = [];
  let arc = 0;
  for (const byte of encoded.match(/../g)!.map(x => parseInt(x, 16))) {
    arc = arc * 128 + (byte & 0x7f);
    if (byte < 0x80) { arcs.push(arc); arc = 0; }
  }
  const root = Math.min(Math.floor(arcs[0] / 40), 2);
  return [root, arcs[0] - 40 * root, ...arcs.slice(1)].join(".");
}

const escaped = (value: string) => value.replace(/[,+"\\<>;]|^[ #]| $/g, "\\$&");

/** Check a Name, and write it as text (docs/PROTOCOL.md §10.2). */
function readName(name: Reader): string {
  const rdns: string[] = [];
  while (!name.done) {
    const rdn = name.enter(SET);
    const attributes: string[] = [];
    let previous = "";
    if (rdn.done) refuse("a name is malformed");
    while (!rdn.done) {
      const encoded = rdn.nextEncoding();
      const attribute = rdn.enter(SEQUENCE);
      const type = attribute.oid();
      const value = attribute.any();
      const text = STRINGS[value.tag]?.(attribute.content(value)) ?? refuse("a name has an attribute that isn't a well-formed string");
      attribute.finish();
      if (CONTROL_CHARACTERS.test(text)) refuse("a name has a control character, such as a line break");
      if (encoded <= previous) refuse("a name's attributes are not in DER's order");
      previous = encoded;
      attributes.push(`${ATTRIBUTE_NAMES[type] ?? dottedOid(type)}=${escaped(text)}`);
    }
    rdns.push(attributes.join("+"));
  }
  return rdns.join(", ");
}

function checkName(tbs: Reader): string {
  const el = tbs.take(SEQUENCE);
  if (el.end - el.body > MAX_NAME_OCTETS) refuse(`a name is longer than ${MAX_NAME_OCTETS} octets`);
  return readName(tbs.within(el, "a name"));
}

function checkTime(validity: Reader): void {
  const utc = validity.peek(UTC_TIME);
  const text = latin1(validity.bytes(utc ? UTC_TIME : GENERALIZED_TIME));
  const [, y, rest] = (utc ? /^(\d\d)(\d{10})Z$/ : /^(\d{4})(\d{10})Z$/).exec(text) ?? refuse("a validity date is malformed");
  const year = utc ? Number(y) + (Number(y) < 50 ? 2000 : 1900) : Number(y);
  const [month, day, h, m, s] = rest.match(/../g)!.map(Number);
  const date = new Date(Date.UTC(year, month - 1, day, h, m, s));
  if (year < 1950 || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day || h > 23 || m > 59 || s > 59) {
    refuse("a validity date is malformed");
  }
}

const SAN_URI = (() => {
  const safe = "(?:[A-Za-z0-9._~/:@=&?+,#;!()*'$-]|%[0-9A-Fa-f]{2})*";
  const host = String.raw`[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*(?::[0-9]{1,5})?`;
  return new RegExp(`^[A-Za-z][A-Za-z0-9+.-]*:(?://(?:${host})?(?:[/?#]${safe})?|[A-Za-z0-9]${safe})$`);
})();

function checkAlternativeName(tag: number, v: Uint8Array): boolean {
  if (tag === 0x81 || tag === 0x82) return IA5.test(latin1(v));
  if (tag === 0x86) return SAN_URI.test(latin1(v));
  if (tag === 0x87) return v.length === 4 || (v.length === 16 && !/^0{20}f{4}/.test(hex(v)));
  return (tag & 0xc0) === 0x80;
}

/** The extensions of RFC 5280 that X.509 parsers read, by OID in DER: whether each may be critical, and its form. */
const EXTENSIONS: Record<string, { name: string; neverCritical?: boolean; check: (r: Reader) => void }> = {
  "551d0e": { name: "Subject Key Identifier", neverCritical: true, check: r => { r.bytes(OCTET_STRING); } },
  "551d0f": {
    name: "Key Usage", check: r => {
      const v = r.bytes(BIT_STRING);
      const [unused, last] = [v[0], v[v.length - 1]];
      // Nine bits have a meaning. (The Worker reads them as one number, which a long string would round)
      if (v.length < 2 || v.length > 3 || unused > 7 || (last & ((1 << unused) - 1)) !== 0) refuse("the Key Usage extension is malformed");
    }
  },
  "551d11": {
    name: "Subject Alternative Name", check: r => {
      const names = r.enter(SEQUENCE);
      while (!names.done) {
        const el = names.any();
        if (!checkAlternativeName(el.tag, names.content(el))) refuse("the Subject Alternative Name extension is malformed");
      }
    }
  },
  "551d13": {
    name: "Basic Constraints", check: r => {
      const bc = r.enter(SEQUENCE);
      if (bc.peek(BOOLEAN)) bc.true();
      if (bc.peek(INTEGER)) bc.natural(4);
      bc.finish();
    }
  },
  "551d1e": { name: "Name Constraints", check: r => { r.enter(SEQUENCE).nested(); } },   // (parseNameConstraints does the rest)
  "551d1f": {
    name: "CRL Distribution Points", check: r => {
      const points = r.enter(SEQUENCE);
      while (!points.done) {
        const point = points.enter(SEQUENCE);
        if (!point.peek(0xa0)) continue;
        const names = point.enter(0xa0).enter(0xa0);
        while (!names.done) names.any();
      }
    }
  },
  "551d20": {
    name: "Certificate Policies", check: r => {
      const policies = r.enter(SEQUENCE);
      const seen = new Set<string>();
      while (!policies.done) {
        const oid = policies.enter(SEQUENCE).oid(Infinity);
        if (seen.has(oid)) refuse("the Certificate Policies extension names a policy twice");
        seen.add(oid);
      }
    }
  },
  "551d21": {
    name: "Policy Mappings", check: r => {
      const mappings = r.enter(SEQUENCE);
      while (!mappings.done) {
        const m = mappings.enter(SEQUENCE);
        m.oid(); m.oid(); m.finish();
      }
    }
  },
  "551d23": {
    name: "Authority Key Identifier", neverCritical: true, check: r => {
      const aki = r.enter(SEQUENCE);
      while (!aki.done) aki.any();
    }
  },
  "551d24": {
    name: "Policy Constraints", check: r => {
      const pc = r.enter(SEQUENCE);
      if (pc.peek(0x80)) pc.natural(4, 0x80);
      if (pc.peek(0x81)) pc.natural(4, 0x81);
      pc.finish();
    }
  },
  "551d25": {
    name: "Extended Key Usage", check: r => {
      const usages = r.enter(SEQUENCE);
      while (!usages.done) usages.oid();
    }
  },
  "551d36": { name: "Inhibit anyPolicy", check: r => { r.natural(4); } },
  "2b06010505070101": {
    name: "Authority Information Access", neverCritical: true, check: r => {
      const descriptions = r.enter(SEQUENCE);
      while (!descriptions.done) {
        const d = descriptions.enter(SEQUENCE);
        d.oid(); d.any(); d.finish();
      }
    }
  }
};

function checkExtensions(list: Reader): void {
  const seen = new Set<string>();
  while (!list.done) {
    const ext = list.enter(SEQUENCE, "an extension");
    const oid = ext.oid();
    const critical = ext.peek(BOOLEAN);
    if (critical) ext.true();
    const value = ext.bytes(OCTET_STRING);
    ext.finish();
    const known = Object.hasOwn(EXTENSIONS, oid) ? EXTENSIONS[oid] : null;
    if (seen.has(oid)) refuse(`it has ${known ? `the ${known.name} extension` : "an extension"} twice`);
    seen.add(oid);
    if (!known) continue;
    if (critical && known.neverCritical) refuse(`the ${known.name} extension must not be critical`);
    const content = new Reader(value, `the ${known.name} extension`);
    known.check(content);
    content.finish();
  }
}

/**
 * Why a CA certificate (DER) doesn't have a form that every X.509 parser reads
 * alike, or null if it does. The key and signature algorithms themselves are
 * caKeyPolicyProblem's to judge.
 */
export function certificateFormProblem(der: ArrayBuffer | Uint8Array): string | null {
  const r = readCertificateForm(der);
  return "problem" in r ? r.problem : null;
}

/** A certificate's names as text, or why it doesn't have the form of certificateFormProblem. */
export function readCertificateForm(der: ArrayBuffer | Uint8Array): { subject: string; issuer: string } | { problem: string } {
  const b = der instanceof Uint8Array ? der : new Uint8Array(der);
  try {
    checkNested(b, 0, b.length);
    const outer = new Reader(b, "the certificate");
    const cert = outer.enter(SEQUENCE);
    outer.finish();
    const tbs = cert.enter(SEQUENCE);
    cert.take(SEQUENCE);                                 // signatureAlgorithm
    const signature = cert.octets();
    cert.finish();

    if (!tbs.peek(0xa0) || hex(tbs.bytes(0xa0)) !== "020102") refuse("it is not an X.509 version 3 certificate");
    tbs.natural(20, INTEGER, "its serial number");
    tbs.take(SEQUENCE);                                  // signature
    const issuer = checkName(tbs);
    const validity = tbs.enter(SEQUENCE, "its validity");
    checkTime(validity); checkTime(validity);
    validity.finish();
    const subject = checkName(tbs);
    const spki = tbs.enter(SEQUENCE, "its public key");
    spki.take(SEQUENCE);
    const key = spki.octets();
    spki.finish();
    if (!tbs.done) {
      const block = tbs.enter(0xa3);                     // (and none of the unique identifiers of version 2)
      checkExtensions(block.enter(SEQUENCE));
      block.finish();
    }
    tbs.finish();

    // An RSA key and an ECDSA signature are themselves DER: two positive INTEGERs
    if (key[0] === SEQUENCE) checkIntegerPair(key, "its RSA public key");
    else checkIntegerPair(signature, "its ECDSA signature");
    return { subject, issuer };
  } catch (e) {
    if (e instanceof Malformed) return { problem: e.message };
    throw e;
  }
}

function checkIntegerPair(der: Uint8Array, what: string): void {
  const outer = new Reader(der, what);
  const pair = outer.enter(SEQUENCE);
  outer.finish();
  for (let i = 0; i < 2; i++) {
    if (pair.natural(Infinity).every(x => x === 0)) refuse(`${what} is malformed`);
  }
  pair.finish();
}
