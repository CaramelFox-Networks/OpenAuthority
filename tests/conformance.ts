import "reflect-metadata";
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import * as x509 from "@peculiar/x509";
import { canonicalizeJSON, sha256 } from "../src/utils";
import { computeLeafHash, buildMerkleTree, generateInclusionProof, generateConsistencyProof, verifyInclusionProof } from "../src/merkle";
import { canonicalEntry, evaluateEligibility, replayStatus } from "../src/trust/log-eligibility";
import { buildPemBundle, trustPurposes } from "../src/trust/release";
import { certificateProfile, constraintBroadenings, parseNameConstraints } from "../src/certificate";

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

  it("the PEM bundle a release's contentHash covers", async () => {
    expect(await sha256(buildPemBundle(v.pem_bundle.certificates))).toBe(v.pem_bundle.content_hash);
  });
});
