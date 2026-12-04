/**
 * Property-based tests (fast-check) for the Worker's parsers and proofs.
 *
 * DNS answers come from public resolvers and certificates from anyone who uploads one, so the parsers must turn
 * malformed input into their own error (DNSParseError, DnssecError, a 400 for an upload), never another exception.
 * The monitor's equivalents are in monitor/test_fuzz.py.
 *
 * CI runs 200 cases per property; FUZZ_RUNS=20000 npx vitest run tests/fuzz.ts for a longer run.
 */
import "reflect-metadata";
import { describe, it, expect } from "vitest";
import * as fc from "fast-check";
import * as x509 from "@peculiar/x509";
import { parseDNSTXTResponse, DNSParseError } from "../src/verification/dns-wire";
import { dnsRecords, DnssecError, DnssecValidator, T_TXT } from "../src/dnssec";
import { canonicalizeJSON } from "../src/utils";
import { buildMerkleTree, generateInclusionProof, generateConsistencyProof, verifyInclusionProof } from "../src/merkle";
import { certificateProfile, constraintBroadenings, dnsConstraintCovers, parseNameConstraints } from "../src/certificate";
import { readCertificate } from "../src/routes/certificate-intake";
import { makeCA, type Name } from "./helpers/certs";

const numRuns = Number(process.env.FUZZ_RUNS ?? 200);
const opts = { numRuns };
const TIMEOUT = Math.max(30_000, numRuns * 100);

// ---------------------------------------------------------------- DNS

const label = fc.stringMatching(/^[a-z0-9-]{1,20}$/);
const domain = fc.array(label, { minLength: 1, maxLength: 5 }).map(l => l.join("."));
const bytes = (max: number) => fc.uint8Array({ maxLength: max });

const u16 = (n: number) => [n >> 8, n & 0xff];
const wireName = (name: string) => [...name.split(".").flatMap(l => [l.length, ...new TextEncoder().encode(l)]), 0];

/** A response to a TXT query for `qname`, each record a list of character-strings, names compressed. */
function txtResponse(id: number, qname: string, records: Uint8Array[][], ad: boolean): Uint8Array {
  const out = [...u16(id), 0x81, ad ? 0xa0 : 0x80, ...u16(1), ...u16(records.length), 0, 0, 0, 0,
               ...wireName(qname), ...u16(16), ...u16(1)];
  for (const strings of records) {
    const rdata = strings.flatMap(s => [s.length, ...s]);
    out.push(0xc0, 0x0c, ...u16(16), ...u16(1), 0, 0, 1, 0x2c, ...u16(rdata.length), ...rdata);
  }
  return new Uint8Array(out);
}

const txtRecords = fc.array(fc.array(fc.uint8Array({ maxLength: 255 }), { minLength: 1, maxLength: 4 }), { maxLength: 5 });

const edit = fc.tuple(fc.integer({ min: 0, max: 2 }), fc.nat(), fc.integer({ min: 0, max: 255 }));
function mutate(data: Uint8Array, edits: [number, number, number][]): Uint8Array {
  const out = [...data];
  for (const [kind, pos, val] of edits) {
    if (!out.length) break;
    const i = pos % out.length;
    if (kind === 0) out[i] = val;
    else if (kind === 1) out.length = i;
    else out.splice(i, 0, val);
  }
  return new Uint8Array(out);
}
const edits = fc.array(edit, { minLength: 1, maxLength: 8 });

/** Whether `f` returns, or throws only `errorClass`. */
function onlyThrows(errorClass: new (...a: any[]) => Error, f: () => unknown): boolean {
  try { f(); return true; } catch (e) { return e instanceof errorClass; }
}

describe("fuzz: DNS wire parsing", () => {
  it("arbitrary bytes raise only DNSParseError / DnssecError", () => {
    fc.assert(fc.property(bytes(600), data => {
      expect(onlyThrows(DNSParseError, () => parseDNSTXTResponse(data))).toBe(true);
      expect(onlyThrows(DnssecError, () => dnsRecords(data))).toBe(true);
    }), opts);
  }, TIMEOUT);

  it("TXT answers are read back exactly", () => {
    fc.assert(fc.property(fc.integer({ min: 0, max: 0xffff }), domain, txtRecords, fc.boolean(), (id, qname, records, ad) => {
      const msg = parseDNSTXTResponse(txtResponse(id, qname, records, ad), id);
      // the strings are joined, then decoded (a character may be split across two)
      const text = (strings: Uint8Array[]) => new TextDecoder().decode(new Uint8Array(strings.flatMap(s => [...s])));
      // an empty TXT record carries no claim, and is skipped
      expect([...msg.records].sort()).toEqual(records.map(text).filter(Boolean).sort());
      expect(msg.authenticated).toBe(ad);
      const rrs = dnsRecords(txtResponse(id, qname, records, ad));
      expect(rrs.map(r => [r.name, r.type])).toEqual(records.map(() => [qname, T_TXT]));
    }), opts);
  }, TIMEOUT);

  it("mutated answers raise only DNSParseError / DnssecError", () => {
    fc.assert(fc.property(domain, txtRecords, edits, (qname, records, ed) => {
      const data = mutate(txtResponse(7, qname, records, false), ed);
      expect(onlyThrows(DNSParseError, () => parseDNSTXTResponse(data))).toBe(true);
      expect(onlyThrows(DnssecError, () => dnsRecords(data))).toBe(true);
    }), opts);
  }, TIMEOUT);

  it("the DNSSEC validator never accepts garbage", async () => {
    await fc.assert(fc.asyncProperty(fc.uint8Array({ minLength: 12, maxLength: 400 }), edits, async (data, ed) => {
      let validated = false;
      try {
        await new DnssecValidator([data, mutate(data, ed)], 1_800_000_000).validate("example.com", T_TXT);
        validated = true;
      } catch (e) {
        if (!(e instanceof DnssecError)) throw e;
      }
      expect(validated).toBe(false);
    }), opts);
  }, TIMEOUT);
});

// ---------------------------------------------------------------- JCS and Merkle trees

describe("fuzz: JCS", () => {
  it("canonical text is a fixed point and parses back to the same value", () => {
    fc.assert(fc.property(fc.jsonValue({ noUnicodeString: false }), value => {
      const text = canonicalizeJSON(value);
      expect(canonicalizeJSON(JSON.parse(text))).toBe(text);
      expect(JSON.parse(text)).toEqual(JSON.parse(JSON.stringify(value)));
    }), opts);
  }, TIMEOUT);

  it("object keys are in UTF-16 code unit order", () => {
    fc.assert(fc.property(fc.dictionary(fc.string({ unit: "binary" }), fc.integer(), { minKeys: 2, maxKeys: 8 }), d => {
      const keys = Object.keys(JSON.parse(canonicalizeJSON(d)));
      // JSON.parse puts integer-like keys first, so compare the order they appear in the text instead
      const text = canonicalizeJSON(d);
      const positions = Object.keys(d).map(k => [k, text.indexOf(JSON.stringify(k) + ":")] as const);
      const inTextOrder = positions.sort((a, b) => a[1] - b[1]).map(([k]) => k);
      expect(inTextOrder).toEqual([...keys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
    }), opts);
  }, TIMEOUT);
});

const hash = fc.uint8Array({ minLength: 32, maxLength: 32 }).map(b => Array.from(b, x => x.toString(16).padStart(2, "0")).join(""));
const leaves = fc.array(hash, { minLength: 1, maxLength: 40 });

describe("fuzz: Merkle trees", () => {
  it("inclusion proofs verify, and fail when a sibling or the leaf changes", async () => {
    await fc.assert(fc.asyncProperty(leaves, fc.nat(), fc.nat(), async (hs, a, b) => {
      const i = a % hs.length;
      const proof = await generateInclusionProof(hs, i);
      expect(proof.root).toBe((await buildMerkleTree(hs)).root);
      expect(await verifyInclusionProof(proof)).toBe(true);
      if (proof.siblings.length) {
        const j = b % proof.siblings.length;
        const siblings = proof.siblings.map((s, k) => k === j ? { ...s, hash: "00".repeat(32) } : s);
        fc.pre(proof.siblings[j].hash !== "00".repeat(32));
        expect(await verifyInclusionProof({ ...proof, siblings })).toBe(false);
      }
      fc.pre(hs[i] !== "11".repeat(32));
      expect(await verifyInclusionProof({ ...proof, leafHash: "11".repeat(32) })).toBe(false);
    }), opts);
  }, TIMEOUT);

  it("consistency proofs carry both roots", async () => {
    await fc.assert(fc.asyncProperty(fc.array(hash, { minLength: 2, maxLength: 40 }), fc.nat(), async (hs, a) => {
      const m = 1 + (a % (hs.length - 1));
      const proof = await generateConsistencyProof(hs, m, hs.length);
      expect(proof.oldRoot).toBe((await buildMerkleTree(hs.slice(0, m))).root);
      expect(proof.newRoot).toBe((await buildMerkleTree(hs)).root);
      expect(proof.proof.length).toBeLessThanOrEqual(2 * Math.ceil(Math.log2(hs.length)) + 1);
    }), opts);
  }, TIMEOUT);
});

// ---------------------------------------------------------------- certificates and name constraints

const ipName = fc.constantFrom<Name>(
  { ip: [0, 0, 0, 0, 0, 0, 0, 0] }, { ip: new Array(32).fill(0) }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] });
const subtree = fc.oneof(domain.map<Name>(dns => ({ dns })), domain.map<Name>(email => ({ email })), ipName);
const subtrees = fc.uniqueArray(subtree, { maxLength: 4, selector: n => JSON.stringify(n) });
// Certificates are slow to make; fewer cases, the same properties
const certOpts = { numRuns: Math.max(20, Math.floor(numRuns / 5)) };

function upload(data: Uint8Array): FormData {
  const form = new FormData();
  form.set("certificate", new File([data as BlobPart], "ca.der"));
  return form;
}

describe("fuzz: certificates", () => {
  it("a certificate never broadens itself", async () => {
    await fc.assert(fc.asyncProperty(subtrees, subtrees, async (permitted, excluded) => {
      const pem = await makeCA(permitted, excluded);
      const nc = parseNameConstraints(new x509.X509Certificate(pem));
      expect(constraintBroadenings(nc, nc)).toEqual([]);
      expect(["permitted", "excluded", "unconstrained"]).toContain(certificateProfile(pem).ipScope);
    }), certOpts);
  }, TIMEOUT);

  it("a subdomain narrows and a new domain broadens", async () => {
    await fc.assert(fc.asyncProperty(fc.uniqueArray(domain, { minLength: 1, maxLength: 3 }), label, async (names, sub) => {
      const nc = async (ds: string[]) => parseNameConstraints(new x509.X509Certificate(await makeCA(ds.map(dns => ({ dns })), [])));
      const before = await nc(names);
      expect(constraintBroadenings(before, await nc(names.map(d => `${sub}.${d}`)))).toEqual([]);
      fc.pre(!names.some(d => dnsConstraintCovers(d, `${sub}.invalid`)));
      expect(constraintBroadenings(before, await nc([...names, `${sub}.invalid`]))).not.toEqual([]);
    }), certOpts);
  }, TIMEOUT);

  it("DNS coverage", () => {
    fc.assert(fc.property(domain, label, (d, sub) => {
      expect(dnsConstraintCovers(d, d)).toBe(true);
      expect(dnsConstraintCovers(d, `${sub}.${d}`)).toBe(true);
      expect(dnsConstraintCovers(`${sub}.${d}`, d)).toBe(false);
      expect(dnsConstraintCovers(d, `${sub}${d}`)).toBe(false);
    }), opts);
  }, TIMEOUT);

  it("a mutated upload is a 400 or a certificate, never an exception", async () => {
    const der = new Uint8Array(new x509.X509Certificate(await makeCA([{ dns: "example.com" }], [{ ip: [0, 0, 0, 0, 0, 0, 0, 0] }, { ip: new Array(32).fill(0) }])).rawData);
    await fc.assert(fc.asyncProperty(edits, async ed => {
      const result = await readCertificate(upload(mutate(der, ed)), {});
      if (result instanceof Response) expect(result.status).toBe(400);
      else expect(result.isCA).toBe(true);
    }), { numRuns: numRuns * 2 });
  }, TIMEOUT);

  it("arbitrary bytes upload as a 400", async () => {
    await fc.assert(fc.asyncProperty(bytes(2000), async data => {
      const result = await readCertificate(upload(data), {});
      expect(result instanceof Response && result.status).toBe(400);
    }), opts);
  }, TIMEOUT);
});
