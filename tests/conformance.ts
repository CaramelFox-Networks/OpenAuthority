import "reflect-metadata";
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import * as x509 from "@peculiar/x509";
import { canonicalizeJSON, sha256 } from "../src/utils";
import { computeLeafHash, buildMerkleTree, generateInclusionProof, generateConsistencyProof, verifyInclusionProof } from "../src/merkle";
import { canonicalEntry, evaluateEligibility, replayStatus } from "../src/trust/log-eligibility";
import { coverageProblem } from "../src/trust/coverage";
import { buildPemBundle, trustPurposes } from "../src/trust/release";
import { certificateProfile, constraintBroadenings, parseNameConstraints } from "../src/certificate";
import { verifyCheckpointNote } from "../src/merkle/note";
import { caKeyPolicyProblem } from "../src/certificates/key-policy";
import { readCertificateForm } from "../src/certificates/form";
import { recordMatches, TXT_RECORD_PREFIX } from "../src/verification/dns-txt";
import { parseDNSTXTResponse } from "../src/verification/dns-wire";
import { appendLeavesStatements } from "../src/merkle/store";
import { runTlogMirror } from "../src/jobs/tlog-mirror";
import { createTestD1 } from "./helpers/d1";

// The shared conformance vectors (conformance/*.json, written by conformance/generate.py). The monitor
// checks itself against the same files (monitor/test_conformance.py); the DNSSEC vectors are in
// tests/dnssec/vectors.ts.

const load = (name: string) => JSON.parse(readFileSync(new URL(`../conformance/${name}`, import.meta.url), "utf8"));

describe("conformance: JCS (RFC 8785)", () => {
  for (const v of load("jcs.json")) {
    it(v.name, () => { expect(canonicalizeJSON(JSON.parse(v.input))).toBe(v.canonical); });
  }
});

describe("conformance: log entries", () => {
  for (const v of load("log-entries.json")) {
    it(`entry at ${v.entry.tree_position}`, async () => {
      expect(canonicalEntry(v.entry)).toBe(v.canonical);
      expect(await computeLeafHash(v.canonical)).toBe(v.leaf_hash);
    });
  }
});

describe("conformance: Merkle trees (RFC 6962 / 9162)", () => {
  const v = load("merkle.json");
  const leaves: string[] = v.leaf_hashes;

  it("roots", async () => {
    for (const [n, root] of Object.entries(v.roots)) {
      expect((await buildMerkleTree(leaves.slice(0, Number(n)))).root).toBe(root);
    }
  });

  it("inclusion proofs", async () => {
    for (const p of v.inclusion) {
      const proof = await generateInclusionProof(leaves.slice(0, p.size), p.index);
      expect(proof.siblings.map(s => s.hash)).toEqual(p.path);
      expect(proof.root).toBe(v.roots[p.size]);
      expect(await verifyInclusionProof(proof)).toBe(true);
    }
  });

  it("consistency proofs", async () => {
    for (const p of v.consistency) {
      if (p.first === p.second) continue;       // the Worker never proves a tree consistent with itself
      const proof = await generateConsistencyProof(leaves.slice(0, p.second), p.first, p.second);
      expect(proof).toMatchObject({ oldRoot: v.roots[p.first], newRoot: v.roots[p.second], proof: p.proof });
    }
  });
});

describe("conformance: eligibility", () => {
  const v = load("eligibility.json");
  for (const c of v.cases) {
    it(c.name, async () => {
      const result = await evaluateEligibility(c.entries, { fingerprint_sha256: c.fingerprint_sha256, not_after: c.not_after },
                                               new Date(v.as_of), v.rules);
      expect(result.eligible).toBe(c.expected.eligible);
      expect(replayStatus(c.entries)).toBe(c.expected.status);
    });
  }
});

describe("conformance: certificates", () => {
  const v = load("certificates.json");
  const pem: Record<string, string> = Object.fromEntries(v.certificates.map((c: any) => [c.name, c.pem]));
  const constraints = (name: string) => parseNameConstraints(new x509.X509Certificate(pem[name]));

  for (const p of v.profiles) {
    it(`IP scope and trust purposes: ${p.name}`, () => {
      const profile = certificateProfile(pem[p.name]);
      expect([profile.ipScope, trustPurposes(profile)]).toEqual([p.ip_scope, p.trust_purposes]);
    });
  }

  for (const n of v.narrowing) {
    it(`narrowing: ${n.from} -> ${n.to}`, () => {
      expect(constraintBroadenings(constraints(n.from), constraints(n.to)).length === 0).toBe(n.narrows);
    });
  }

  for (const c of v.subjects) {
    it(`subject: ${c.name}`, () => {
      const form = readCertificateForm(Buffer.from(c.pem.split("\n").filter((l: string) => !l.startsWith("-----")).join(""), "base64"));
      expect("problem" in form ? null : form.subject).toBe(c.subject);
    });
  }

  for (const c of v.key_policy) {
    it(`key policy: ${c.name}`, () => {
      expect(caKeyPolicyProblem(new x509.X509Certificate(c.pem).rawData)).toBe(c.problem);
    });
  }

  it("every profile certificate meets the key policy", () => {
    for (const c of v.certificates) expect(caKeyPolicyProblem(new x509.X509Certificate(c.pem).rawData), c.name).toBeNull();
  });

  it("the PEM bundle a release's contentHash covers", async () => {
    expect(await sha256(buildPemBundle(v.pem_bundle.certificates))).toBe(v.pem_bundle.content_hash);
  });
});

describe("conformance: the names a certificate may issue for", () => {
  const v = load("coverage.json");
  const pem: Record<string, string> = Object.fromEntries(v.certificates.map((c: any) => [c.name, c.pem]));
  for (const c of v.cases) {
    it(c.name, () => {
      const problem = coverageProblem(pem[c.certificate], c.entries);
      expect(problem === null, String(problem)).toBe(c.covered);
    });
  }
});

describe("conformance: TXT records", () => {
  const v = load("txt-records.json");
  const fingerprint = v.expected_record.slice(TXT_RECORD_PREFIX.length);
  for (const c of v.cases) {
    it(c.name, () => {
      // The record as the only answer to a question for the root's TXT records
      const rdata = Buffer.from(c.rdata, "hex");
      const head = Buffer.from("000081800001000100000000000010000100001000010000003c", "hex");
      const size = Buffer.from([rdata.length >> 8, rdata.length & 0xff]);
      const { records } = parseDNSTXTResponse(new Uint8Array(Buffer.concat([head, size, rdata])));
      expect(records.some(r => recordMatches(r, fingerprint))).toBe(c.matches);
    });
  }
});

describe("conformance: tlog-tiles mirror", () => {
  const v = load("tlog-tiles.json");

  it("verifies the reference checkpoint notes", async () => {
    for (const cp of v.checkpoints) {
      expect(await verifyCheckpointNote(cp.note, v.origin, v.public_key)).toEqual({ treeSize: cp.tree_size, rootHash: cp.root_hash });
    }
  });

  it("writes exactly the reference tiles and entry bundles for each checkpoint", async () => {
    const db = createTestD1();
    db.raw.exec("PRAGMA foreign_keys = OFF");   // entries for CAs 1-3, which aren't needed here
    const env: any = { DB: db, TLOG_ORIGIN: v.origin, SIGNING_PUBLIC_KEY: v.public_key };
    const files = new Map<string, Uint8Array>();
    env.TLOG_BUCKET = {
      async get(k: string) { const b = files.get(k); return b ? { text: async () => new TextDecoder().decode(b), json: async () => JSON.parse(new TextDecoder().decode(b)) } : null; },
      async put(k: string, body: Uint8Array | string) { files.set(k, typeof body === "string" ? new TextEncoder().encode(body) : new Uint8Array(body)); },
      async delete(k: string) { files.delete(k); }
    };
    let size = 0;
    for (const cp of v.checkpoints) {
      const rows = v.entries.slice(size, cp.tree_size);
      const hashes = await Promise.all(rows.map((e: any) => computeLeafHash(canonicalEntry(e))));
      await db.batch([
        ...rows.map((e: any, i: number) => db.prepare(`INSERT INTO verification_log
            (ca_id, check_type, target, success, details, checked_at, nonce, leaf_hash, tree_position) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
          .bind(e.ca_id, e.check_type, e.target, e.success ? 1 : 0, e.details, e.checked_at, e.nonce, hashes[i], e.tree_position)),
        ...await appendLeavesStatements(env, size, hashes, "2026-12-01T00:00:00.000Z") as any[]
      ]);
      db.raw.prepare(`INSERT INTO transparency_checkpoints (tree_size, root_hash, timestamp, previous_checkpoint_hash, checkpoint_hash, note)
                      VALUES (?, ?, '2026-12-01T00:00:00.000Z', ?, ?, ?)`).run(cp.tree_size, cp.root_hash, `prev-${cp.root_hash}`, cp.root_hash, cp.note);
      expect(await runTlogMirror(env)).toMatchObject({ size: cp.tree_size, complete: true });
      size = cp.tree_size;
    }
    const tiles = [...files.keys()].filter(k => k === "checkpoint" || k.startsWith("tile/")).sort();
    expect(tiles).toEqual(Object.keys(v.files).sort());
    for (const [k, b64] of Object.entries(v.files)) expect(Buffer.from(files.get(k)!).toString("base64"), k).toBe(b64);
  });
});
