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

import type { WeakLink } from "../dnssec";
import { caKeyPolicyProblem } from "../certificates/key-policy";
import { Env } from "../types";
import { MAX_EXPORT_CERTIFICATES, MAX_MERKLE_TREE_SIZE, MAX_PROOF_SIBLINGS, MERKLE_TREE_VERSION } from "../config";
import { TransparencyCheckpoint } from "../merkle/types";
import { createMerkleStore } from "../merkle/store";
import { computeLeafHash, computeNodeHash } from "../merkle/tree";
import { canonicalizeJSON } from "../utils/json";
import { errorMessage } from "../utils/errors";
import { commentLine, pemToDer, toPem } from "../certificates/parsing";
import {
  DEFAULT_RULES, EligibilityRules, LogEntryRow, canonicalEntry, evaluateEligibility, parseTime, REENROLLED_FROM, identityEntry
} from "./log-eligibility";
import { coverageProblem } from "./coverage";
import { ensureSchema } from "../db/schema";
import { getEvidence } from "../services/evidence";
import { certificateProfile, CertificateProfile, parseCertificate } from "../certificate";
import { IpScope, ParsedCertificate } from "../types";
import { HybridPublicKeys, HybridSignatures, HYBRID_ALGORITHM, loadLogKeys, parseHybridSignatures, verifyHybrid } from "../crypto/log-keys";
import { treeHeadMessage } from "../merkle/checkpoints";

// ============================================================
// TRUST STORE RELEASES
// ============================================================
//
// A release is the trust store as of one signed checkpoint. It is computed
// by the cron job right after each checkpoint, stored, and served by every
// export format. It is deterministic: the same log prefix and certificates
// produce byte-identical manifests, because the release time IS the
// checkpoint's timestamp.
//
// The signed manifest pins the checkpoint, the rules, and for each
// certificate a hash of its evidence document. An evidence document holds
// the certificate PEM and the log entries behind the decision (every status
// event and the latest successful check of each target), each with an RFC 6962 inclusion
// proof against the checkpoint root. So anyone can check, offline, that every
// CA in a release is there because of entries in the signed, anchored log —
// and a monitor holding the whole log can recompute the release exactly.

// Release format 5 is format 4 signed with the hybrid log keys (docs/LOG_KEYS.md):
// a release for a checkpoint from the key transition on. Its manifest carries
// the checkpoint's hybrid signatures, and the manifest itself is signed with
// both Ed25519 and ML-DSA-65 (Release.signatures) instead of P-256.
export const RELEASE_FORMAT = 5;
export const LEGACY_RELEASE_FORMAT = 4;

/** How far the service's clocks may disagree on whether an entry came before the checkpoint that covers it. */
const CLOCK_SKEW_MS = 5 * 60_000;

export interface ReleaseCheckpoint {
  id: number;
  tree_size: number;
  root_hash: string;
  timestamp: string;
  previous_checkpoint_hash: string;
  checkpoint_hash: string;
  /** The checkpoint's P-256 signature: up to and including the key transition */
  signature: string | null;
  /** Since release format 5: the checkpoint's hybrid signatures */
  signatures?: HybridSignatures;
}

export interface ReleaseManifest {
  type: "openauthority-trust-store-release";
  release_format: number;
  version: string;
  generatedAt: string;
  checkpoint: ReleaseCheckpoint;
  rules: EligibilityRules;
  certificateCount: number;
  certificates: Array<{
    ca_id: number;
    fingerprint_sha256: string;
    fingerprint_sha512: string;
    subject: string;
    not_after: string;
    evidence_sha256: string;
    /** Since release format 3: what DNSSEC proves about this CA's domains (dnssecSummary) */
    dnssec: DnssecSummary;
    /** Since release format 4: whether IP addresses are verified, all excluded, or left open */
    ip_scope?: IpScope;
    /** Since release format 4: what the CA may be trusted for (trustPurposes) */
    trust_purposes?: TrustPurpose[];
  }>;
  /** SHA-256 of the PEM bundle of every certificate (buildPemBundle; /api/export?format=pem&ip_scope=any) */
  contentHash: string;
  canonicalization: "RFC8785-JCS";
}

/**
 * The DNSSEC status of each domain's latest successful check, as its evidence
 * records it (see docs/VERIFICATION_EVIDENCE.md): "proven" means that check's
 * answer validated to the IANA root; "weak" that it did, but through a weak
 * algorithm in the domain's own zones, so it doesn't count as proven. Overall:
 * "proven" if every domain is,
 * "partial" if some are, "none" otherwise (including a CA with no domains).
 * The check entries are in the release's evidence, so anyone can fetch each
 * one's evidence and validate it again.
 */
export interface DnssecSummary {
  status: "proven" | "partial" | "none";
  /** weak_links: from evidence that records them, the chain's weak links when there are any (src/dnssec.ts) */
  domains: Array<{ domain: string; status: string; weak_links?: WeakLink[] }>;
}

const EVIDENCE_REF = /\[evidence sha256:([0-9a-f]{64})\]$/;

async function dnssecSummary(env: Env, entries: LogEntryRow[]): Promise<DnssecSummary> {
  const latest = new Map<string, LogEntryRow>();
  for (const e of entries) {
    if (e.check_type === "dns" && e.success) latest.set(e.target, e);
  }
  const domains: DnssecSummary["domains"] = [];
  for (const [domain, e] of [...latest].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const ref = EVIDENCE_REF.exec(e.details)?.[1];
    let status = "not recorded";
    let weak: WeakLink[] = [];
    if (ref) {
      try {
        const doc = JSON.parse((await getEvidence(env, ref)) ?? "null") as { dnssec?: { status?: unknown; weak_links?: unknown } } | null;
        if (typeof doc?.dnssec?.status === "string") status = doc.dnssec.status;
        if (Array.isArray(doc?.dnssec?.weak_links)) weak = doc.dnssec.weak_links as WeakLink[];
      } catch {
        // unreadable evidence proves nothing
      }
    }
    domains.push({ domain, status, ...(weak.length ? { weak_links: weak } : {}) });
  }
  const proven = domains.filter(d => d.status === "proven").length;
  return { status: proven > 0 && proven === domains.length ? "proven" : proven > 0 ? "partial" : "none", domains };
}

export interface EvidenceEntry extends LogEntryRow {
  success: boolean;
  inclusion_proof: { leaf_index: number; tree_size: number; path: string[] };
}

export interface EvidenceDocument {
  fingerprint_sha256: string;
  pem: string;
  entries: EvidenceEntry[];
}

export type ReleaseSignatureAlgorithm = "ECDSA-P256-SHA256" | typeof HYBRID_ALGORITHM;

export interface Release {
  id?: number;
  manifest: ReleaseManifest;
  /** P-256 over the canonical manifest: release formats up to 4 */
  signature: string | null;
  /** Ed25519 + ML-DSA-65 over the canonical manifest: release format 5 */
  signatures?: HybridSignatures | null;
  signatureAlgorithm: ReleaseSignatureAlgorithm;
  manifestSha256: string;
  evidence: EvidenceDocument[];
  excluded: Array<{ ca_id: number; fingerprint_sha256: string; reason: string }>;
}

async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const buf = await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>);
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function sha512Hex(data: Uint8Array): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-512", data as Uint8Array<ArrayBuffer>);
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

/** The PEM bundle format served by /api/export?format=pem (sorted by fingerprint). */
export function buildPemBundle(
  certs: Array<{ subject: string; fingerprint_sha256: string; pem: string; trust_purposes?: TrustPurpose[] }>
): string {
  return [...certs]
    .sort((a, b) => a.fingerprint_sha256.localeCompare(b.fingerprint_sha256))
    .map(c => `# Subject: ${commentLine(c.subject)}\n# Fingerprint: ${c.fingerprint_sha256}\n` +
              (c.trust_purposes ? `# Trust: ${c.trust_purposes.join(", ")} (never code signing)\n` : "") + c.pem)
    .join("\n\n");
}

/**
 * What a CA may be trusted for. Always TLS server and client authentication;
 * S/MIME (emailProtection) only when the CA has permitted email (rfc822Name)
 * constraints, which must each fall under a verified domain, so it can't sign
 * for anyone else's mailbox. Never code signing or anything else.
 */
export type TrustPurpose = "serverAuth" | "clientAuth" | "emailProtection";

export function trustPurposes(profile: CertificateProfile): TrustPurpose[] {
  return profile.emailConstraints.length > 0
    ? ["serverAuth", "clientAuth", "emailProtection"]
    : ["serverAuth", "clientAuth"];
}

/** Sign a format 5 manifest with the hybrid keys, which a hybrid checkpoint implies are configured. */
async function signHybrid(env: Env, canonical: string): Promise<HybridSignatures> {
  const keys = await loadLogKeys(env);
  if (!keys) throw new Error("The checkpoint is signed with the hybrid log keys, but LOG_ED25519_SEED and LOG_MLDSA65_SEED are not configured");
  return keys.sign(canonical);
}

async function signCanonical(env: Env, canonical: string): Promise<string | null> {
  if (!env.SIGNING_PRIVATE_KEY) {
    console.warn("SIGNING_PRIVATE_KEY not configured: trust store release is unsigned");
    return null;
  }
  const keyData = Uint8Array.from(atob(env.SIGNING_PRIVATE_KEY), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", keyData, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(canonical));
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

export function releaseCheckpoint(cp: TransparencyCheckpoint): ReleaseCheckpoint {
  const signatures = parseHybridSignatures(cp.signatures);
  return {
    id: cp.id,
    tree_size: cp.tree_size,
    root_hash: cp.root_hash,
    timestamp: cp.timestamp,
    previous_checkpoint_hash: cp.previous_checkpoint_hash,
    checkpoint_hash: cp.checkpoint_hash,
    signature: cp.signature ?? null,
    ...(signatures ? { signatures } : {})
  };
}

/** Log entries for one CA that are covered by a checkpoint of `treeSize`. */
export async function checkpointedEntries(env: Env, caId: number, treeSize: number): Promise<LogEntryRow[]> {
  const own = async (id: number) => (await env.DB.prepare(`
    SELECT id, ca_id, check_type, target, success, details, checked_at, nonce, leaf_hash, tree_position
    FROM verification_log
    WHERE ca_id = ? AND tree_position < ?
    ORDER BY tree_position ASC
  `).bind(id, treeSize).all<LogEntryRow>()).results;

  // A re-enrolled CA's history starts with its predecessors' (see REENROLLED_FROM)
  const entries = await own(caId);
  const seen = new Set([caId]);
  for (let current = entries; ;) {
    const from = current.find(e => e.check_type === 'certificate_reenrolled');
    const prev = from ? Number(REENROLLED_FROM.exec(from.details)?.[1]) : NaN;
    if (!Number.isInteger(prev) || seen.has(prev)) break;
    seen.add(prev);
    current = await own(prev);
    entries.push(...current);
  }
  return entries.sort((a, b) => a.tree_position - b.tree_position);
}

/**
 * A CA's id followed by those of the CAs it was re-enrolled from, newest
 * first, following each one's certificate_reenrolled entry. Its history in the
 * log is the entries of all of them.
 */
export async function lineage(db: Pick<D1Database, 'prepare'>, caId: number): Promise<number[]> {
  const ids = [caId];
  for (let id = caId; ;) {
    const row = await db.prepare(`SELECT details FROM verification_log
      WHERE ca_id = ? AND check_type = 'certificate_reenrolled' ORDER BY tree_position DESC LIMIT 1`)
      .bind(id).first<{ details: string }>();
    const prev = row ? Number(REENROLLED_FROM.exec(row.details)?.[1]) : NaN;
    if (!Number.isInteger(prev) || ids.includes(prev)) return ids;
    ids.push(prev);
    id = prev;
  }
}

/** The CA ids whose entries make up a release certificate's history: its own and its predecessors'. */
function historyCaIds(caId: number, entries: LogEntryRow[]): Set<number> {
  const ids = new Set([caId]);
  for (const e of entries) {
    const m = e.check_type === 'certificate_reenrolled' ? REENROLLED_FROM.exec(e.details) : null;
    if (m && ids.has(e.ca_id)) ids.add(Number(m[1]));
  }
  return ids;
}

/**
 * Build (but don't store) the release for a checkpoint.
 * Throws if the stored tree does not reproduce the checkpoint root.
 */
export async function buildRelease(
  env: Env,
  cp: TransparencyCheckpoint,
  rules: EligibilityRules = DEFAULT_RULES
): Promise<Release> {
  await ensureSchema(env);   // superseded_by
  const store = createMerkleStore(env);
  if (await store.rootAt(cp.tree_size) !== cp.root_hash) {
    throw new Error(`Stored tree does not reproduce checkpoint ${cp.id}'s root; refusing to build a release`);
  }
  const asOf = new Date(cp.timestamp);

  // Only CAs the database also considers active are candidates (fail closed
  // if the database and the log disagree).
  const candidates = await env.DB.prepare(`
    SELECT id, fingerprint_sha256, fingerprint_sha512, pem_data
    FROM certificate_authorities
    WHERE status = 'active' AND superseded_by IS NULL
    ORDER BY fingerprint_sha256 ASC
    LIMIT ?
  `).bind(MAX_EXPORT_CERTIFICATES).all<{
    id: number; fingerprint_sha256: string; fingerprint_sha512: string; pem_data: string;
  }>();

  const included: ReleaseManifest["certificates"] = [];
  const evidence: EvidenceDocument[] = [];
  const excluded: Release["excluded"] = [];

  for (const ca of candidates.results) {
    const exclude = (reason: string) => excluded.push({ ca_id: ca.id, fingerprint_sha256: ca.fingerprint_sha256, reason });

    // The PEM must be the certificate the fingerprints name
    const der = pemToDer(ca.pem_data);
    if (await sha256Hex(der) !== ca.fingerprint_sha256 || await sha512Hex(der) !== ca.fingerprint_sha512) {
      exclude("Stored certificate does not match its fingerprints");
      continue;
    }

    // The key and signature algorithm must meet the current policy (a CA that
    // doesn't is revoked by the next constraint re-evaluation; until then it
    // is left out here)
    const keyProblem = caKeyPolicyProblem(der);
    if (keyProblem) {
      exclude(`Key or signature algorithm not accepted: ${keyProblem}`);
      continue;
    }

    // What the release says of the certificate comes from the certificate, not
    // from the columns beside it: verifiers compare the two
    let cert: ParsedCertificate;
    try {
      cert = await parseCertificate(ca.pem_data);
    } catch (e) {
      exclude(`Certificate not accepted: ${errorMessage(e)}`);
      continue;
    }
    const notAfter = cert.notAfter.toISOString();

    const entries = await checkpointedEntries(env, ca.id, cp.tree_size);
    const decision = await evaluateEligibility(entries, { fingerprint_sha256: ca.fingerprint_sha256, not_after: notAfter }, asOf, rules);
    if (!decision.eligible || identityEntry(entries)?.ca_id !== ca.id) {
      exclude(decision.reason ?? "The log entry that names its certificate is for another CA");
      continue;
    }

    // The names it may issue for must be the names that were checked
    const uncovered = coverageProblem(cert.pemData, entries);
    if (uncovered) {
      exclude(`Not limited to names that passed their checks: ${uncovered}`);
      continue;
    }

    // Bind the evidence rows to the signed tree
    const proved: EvidenceEntry[] = [];
    let bound = true;
    for (const e of decision.evidence) {
      const proof = await store.inclusionProof(e.tree_position, cp.tree_size);
      if (proof.leafHash !== e.leaf_hash || proof.root !== cp.root_hash) {
        bound = false;
        break;
      }
      proved.push({
        id: e.id, ca_id: e.ca_id, check_type: e.check_type, target: e.target,
        success: e.success === true || e.success === 1, details: e.details,
        checked_at: e.checked_at, nonce: e.nonce, leaf_hash: e.leaf_hash, tree_position: e.tree_position,
        inclusion_proof: { leaf_index: e.tree_position, tree_size: cp.tree_size, path: proof.siblings.map(s => s.hash) }
      });
    }
    if (!bound) {
      exclude("Log rows do not match the leaves of the signed tree");
      continue;
    }

    const doc: EvidenceDocument = { fingerprint_sha256: ca.fingerprint_sha256, pem: cert.pemData, entries: proved };
    const profile = certificateProfile(cert.pemData);
    evidence.push(doc);
    included.push({
      ca_id: ca.id,
      fingerprint_sha256: ca.fingerprint_sha256,
      fingerprint_sha512: ca.fingerprint_sha512,
      subject: cert.subject,
      not_after: notAfter,
      evidence_sha256: await sha256Hex(canonicalizeJSON(doc)),
      dnssec: await dnssecSummary(env, proved),
      ip_scope: profile.ipScope,
      trust_purposes: trustPurposes(profile)
    });
  }

  const bundle = buildPemBundle(evidence.map((d, i) => ({
    subject: included[i].subject, fingerprint_sha256: d.fingerprint_sha256, pem: d.pem, trust_purposes: included[i].trust_purposes
  })));

  const checkpoint = releaseCheckpoint(cp);
  const hybrid = Boolean(checkpoint.signatures);
  const manifest: ReleaseManifest = {
    type: "openauthority-trust-store-release",
    release_format: hybrid ? RELEASE_FORMAT : LEGACY_RELEASE_FORMAT,
    version: MERKLE_TREE_VERSION,
    generatedAt: cp.timestamp,
    checkpoint,
    rules,
    certificateCount: included.length,
    certificates: included,
    contentHash: await sha256Hex(bundle),
    canonicalization: "RFC8785-JCS"
  };
  const canonical = canonicalizeJSON(manifest);

  return {
    manifest,
    signature: hybrid ? null : await signCanonical(env, canonical),
    signatures: hybrid ? await signHybrid(env, canonical) : null,
    signatureAlgorithm: hybrid ? HYBRID_ALGORITHM : "ECDSA-P256-SHA256",
    manifestSha256: await sha256Hex(canonical),
    evidence,
    excluded
  };
}

/**
 * Statements that save a release and all its evidence. They run as ONE D1
 * batch (a transaction): either the release and every evidence document are
 * stored, or nothing is. (Saving them separately once left a release with no
 * evidence in production when the evidence table was missing.)
 */
function releaseStatements(env: Env, cp: TransparencyCheckpoint, release: Release, now: string) {
  return [
    env.DB.prepare(`
      INSERT INTO trust_store_releases (checkpoint_id, manifest, manifest_sha256, signature, signatures, certificate_count, excluded, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(cp.id, canonicalizeJSON(release.manifest), release.manifestSha256, release.signature,
            release.signatures ? JSON.stringify(release.signatures) : null,
            release.manifest.certificateCount, JSON.stringify(release.excluded), now),
    ...release.evidence.map(doc =>
      env.DB.prepare(`
        INSERT INTO trust_store_release_certificates (release_id, fingerprint_sha256, evidence)
        VALUES ((SELECT id FROM trust_store_releases WHERE checkpoint_id = ?), ?, ?)
      `).bind(cp.id, doc.fingerprint_sha256, canonicalizeJSON(doc))
    )
  ];
}

/** Publish the release for the latest checkpoint, if it doesn't exist yet. */
export async function publishLatestRelease(env: Env): Promise<Release | null> {
  await ensureSchema(env);
  const cp = await env.DB.prepare(
    "SELECT * FROM transparency_checkpoints ORDER BY id DESC LIMIT 1"
  ).first<TransparencyCheckpoint>();
  if (!cp) return null;

  const existing = await readRelease(env, cp.id);
  if (existing.kind === "complete") return null;
  if (existing.kind === "incomplete") {
    // A half-saved release (from before saves were atomic): drop it and rebuild.
    console.error(`Release ${existing.id} for checkpoint ${cp.id} is incomplete (${existing.reason}); rebuilding it`);
    await deleteRelease(env, existing.id);
  }

  const release = await buildRelease(env, cp);
  await env.DB.batch(releaseStatements(env, cp, release, new Date().toISOString()));
  const saved = await readRelease(env, cp.id);
  if (saved.kind !== "complete") {
    throw new Error(`Release for checkpoint ${cp.id} did not read back complete after saving`);
  }
  console.log(`Published trust store release ${saved.release.id} for checkpoint ${cp.id}: ${release.manifest.certificateCount} CA(s)`);
  return saved.release;
}

async function deleteRelease(env: Env, id: number): Promise<void> {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM trust_store_release_certificates WHERE release_id = ?").bind(id),
    env.DB.prepare("DELETE FROM trust_store_releases WHERE id = ?").bind(id)
  ]);
}

type ReleaseRead =
  | { kind: "none" }
  | { kind: "complete"; release: Release }
  | { kind: "incomplete"; id: number; reason: string };

/**
 * Read a release (the latest one, or the one for `checkpointId`) and check
 * that it is whole: exactly one evidence document per listed certificate.
 */
async function readRelease(env: Env, checkpointId?: number): Promise<ReleaseRead> {
  await ensureSchema(env);   // signatures
  const row = await env.DB.prepare(`
    SELECT id, manifest, manifest_sha256, signature, signatures, excluded
    FROM trust_store_releases
    ${checkpointId === undefined ? "" : "WHERE checkpoint_id = ?"}
    ORDER BY checkpoint_id DESC LIMIT 1
  `).bind(...(checkpointId === undefined ? [] : [checkpointId]))
    .first<{ id: number; manifest: string; manifest_sha256: string; signature: string | null; signatures: string | null; excluded: string | null }>();
  if (!row) return { kind: "none" };

  const docs = await env.DB.prepare(`
    SELECT fingerprint_sha256, evidence FROM trust_store_release_certificates
    WHERE release_id = ? ORDER BY fingerprint_sha256 ASC
  `).bind(row.id).all<{ fingerprint_sha256: string; evidence: string }>();

  const manifest: ReleaseManifest = JSON.parse(row.manifest);
  const listed = manifest.certificates.map(c => c.fingerprint_sha256).sort();
  const stored = docs.results.map(d => d.fingerprint_sha256).sort();
  if (listed.length !== stored.length || listed.some((fp, i) => fp !== stored[i])) {
    return { kind: "incomplete", id: row.id,
      reason: `${stored.length} evidence document(s) for ${listed.length} certificate(s)` };
  }
  return {
    kind: "complete",
    release: {
      id: row.id,
      manifest,
      signature: row.signature,
      signatures: parseHybridSignatures(row.signatures),
      signatureAlgorithm: row.signatures ? HYBRID_ALGORITHM : "ECDSA-P256-SHA256",
      manifestSha256: row.manifest_sha256,
      evidence: docs.results.map(d => JSON.parse(d.evidence)),
      excluded: row.excluded ? JSON.parse(row.excluded) : []
    }
  };
}

/** Thrown when no complete release can be served; routes answer 503. */
export class ReleaseUnavailableError extends Error {}

/**
 * The latest release, publishing (or repairing) the one for the latest
 * checkpoint first if needed, e.g. right after the deploy that introduced
 * releases. Returns null only when there is no checkpoint yet. Never returns
 * an incomplete release; throws ReleaseUnavailableError if none can be made.
 * Concurrent callers are safe: checkpoint_id is UNIQUE.
 */
export async function getOrPublishLatestRelease(env: Env): Promise<Release | null> {
  try {
    await ensureSchema(env);
    const latest = await readRelease(env);
    const cp = await env.DB.prepare("SELECT id FROM transparency_checkpoints ORDER BY id DESC LIMIT 1")
      .first<{ id: number }>();
    const current = latest.kind === "complete" && (!cp || latest.release.manifest.checkpoint.id === cp.id);
    if (current) return (latest as { release: Release }).release;
    if (!cp) return null;
    try {
      await publishLatestRelease(env);
    } catch (e) {
      if (!/UNIQUE constraint failed/i.test(String(e))) {
        // Keep serving the previous complete release rather than nothing.
        if (latest.kind === "complete") {
          console.error(`Publishing the release for checkpoint ${cp.id} failed; serving release ${latest.release.id}:`, e);
          return latest.release;
        }
        throw e;
      }
      // someone else published it first
    }
    const after = await readRelease(env);
    if (after.kind === "complete") return after.release;
    throw new Error(after.kind === "incomplete" ? `latest release is incomplete: ${after.reason}` : "no release after publishing");
  } catch (e) {
    console.error("Trust store release unavailable:", e);
    throw new ReleaseUnavailableError(errorMessage(e));
  }
}

/** The latest complete release, or null. Never publishes. */
export async function getLatestRelease(env: Env): Promise<Release | null> {
  try {
    const r = await readRelease(env);
    return r.kind === "complete" ? r.release : null;
  } catch (e) {
    if (/no such table/i.test(String(e))) {
      console.error("Release tables are missing; they are created on the next publish");
      return null;
    }
    throw e;
  }
}

// ============================================================
// OFFLINE VERIFICATION
// ============================================================

async function verifyAuditPath(index: number, size: number, leaf: string, path: string[], root: string): Promise<boolean> {
  // RFC 9162 §2.1.3.2. Bounded first: the shifts below are 32-bit, so on a larger
  // size `sn` would never reach 0 and the whole path would be hashed, however long.
  if (!(index < size && size <= MAX_MERKLE_TREE_SIZE) || path.length > MAX_PROOF_SIBLINGS) return false;
  let fn = index, sn = size - 1, r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      r = await computeNodeHash(p, r);
      if (!(fn & 1)) {
        while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; }
      }
    } else {
      r = await computeNodeHash(r, p);
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && r === root;
}

async function verifyP1363(publicKeyB64: string, sigB64: string, message: string): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "spki", Uint8Array.from(atob(publicKeyB64), c => c.charCodeAt(0)),
      { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]
    );
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key,
      Uint8Array.from(atob(sigB64), c => c.charCodeAt(0)), new TextEncoder().encode(message)
    );
  } catch {
    return false;
  }
}

/**
 * The keys to check a release's signatures with: the P-256 key (base64 SPKI)
 * for release formats up to 4, the hybrid log keys for format 5, and the key
 * transition's checkpoint id, if known: a release for that checkpoint or a
 * later one signed only with P-256 is refused, so a P-256 forgery can't pass
 * for a new release.
 */
export interface ReleaseVerificationKeys {
  p256?: string;
  logKeys?: HybridPublicKeys;
  transitionCheckpointId?: number;
}

/**
 * Check a release offline: signatures, evidence hashes, certificate
 * fingerprints, entry hashes and inclusion proofs against the checkpoint, and
 * each certificate and the rules as far as the evidence shows them.
 *
 * It can't see what the evidence leaves out: the number of checks (only the
 * latest successful one of each target is there), or a status event such as a
 * revocation that the operator didn't include. Monitors with the full log
 * recompute both. Nor does it judge the release's age.
 */
export async function verifyRelease(
  release: Pick<Release, "manifest" | "signature" | "evidence"> & { signatures?: HybridSignatures | null; manifestSha256: string },
  keys?: string | ReleaseVerificationKeys
): Promise<{ valid: boolean; errors: string[] }> {
  const errors: string[] = [];
  const m = release.manifest;
  const k: ReleaseVerificationKeys = typeof keys === "string" ? { p256: keys } : keys ?? {};
  const cp = m.checkpoint;
  const cpMsg = treeHeadMessage({
    version: MERKLE_TREE_VERSION, treeSize: cp.tree_size, rootHash: cp.root_hash,
    timestamp: cp.timestamp, previousSTH: cp.previous_checkpoint_hash
  });

  if (release.manifestSha256 !== await sha256Hex(canonicalizeJSON(m))) {
    errors.push("manifestSha256 is not the SHA-256 of the manifest");
  }
  // (the first releases that were signed had format 2)
  if (!Number.isInteger(m.release_format) || m.release_format < 2 || m.release_format > RELEASE_FORMAT) {
    errors.push(`Release format ${m.release_format} is not known`);
  }
  if (m.release_format >= RELEASE_FORMAT) {
    // Its checkpoint's place relative to the key transition (docs/PROTOCOL.md §6.2)
    const transition = k.transitionCheckpointId;
    if (transition !== undefined && cp.id < transition) {
      errors.push(`Signed with the hybrid keys, but checkpoint ${cp.id} is before the key transition (checkpoint ${transition})`);
    }
    if (transition !== undefined && cp.id > transition && cp.signature) {
      errors.push("Checkpoint signed with the P-256 key after the key transition");
    }
    if (cp.id === transition && k.p256 && !(cp.signature && await verifyP1363(k.p256, cp.signature, cpMsg))) {
      errors.push("The key transition's P-256 signature does not verify");
    }
    if (k.logKeys) {
      const manifestProblem = await verifyHybrid(k.logKeys, release.signatures, canonicalizeJSON(m));
      if (manifestProblem) errors.push(`Manifest signature does not verify: ${manifestProblem}`);
      const cpProblem = await verifyHybrid(k.logKeys, cp.signatures, cpMsg);
      if (cpProblem) errors.push(`Checkpoint signature does not verify: ${cpProblem}`);
    } else if (k.p256) {
      errors.push(`Release format ${m.release_format} is signed with the hybrid log keys (Ed25519 + ML-DSA-65), not P-256; their public keys are needed to verify it`);
    }
  } else {
    if (k.transitionCheckpointId !== undefined && cp.id >= k.transitionCheckpointId) {
      errors.push(`Signed only with the P-256 key, but checkpoint ${cp.id} is not before the key transition (checkpoint ${k.transitionCheckpointId})`);
    }
    if (k.p256) {
      if (!release.signature || !await verifyP1363(k.p256, release.signature, canonicalizeJSON(m))) {
        errors.push("Manifest signature does not verify");
      }
      if (!cp.signature || !await verifyP1363(k.p256, cp.signature, cpMsg)) {
        errors.push("Checkpoint signature does not verify");
      }
    }
  }
  const cpHash = await sha256Hex(canonicalizeJSON({
    tree_size: m.checkpoint.tree_size, root_hash: m.checkpoint.root_hash,
    timestamp: m.checkpoint.timestamp, previous_checkpoint_hash: m.checkpoint.previous_checkpoint_hash
  }));
  if (cpHash !== m.checkpoint.checkpoint_hash) errors.push("Checkpoint hash does not match its contents");
  if (m.type !== "openauthority-trust-store-release") errors.push("Not a trust store release");
  if (m.generatedAt !== m.checkpoint.timestamp) errors.push("Release time is not the checkpoint time");
  if (m.certificateCount !== m.certificates.length) errors.push("certificateCount does not match");

  // Exactly one evidence document per listed certificate. If not, stop here: the
  // release is invalid whatever the documents say, and a document listed many
  // times over would be checked as many times.
  const docs = new Map(release.evidence.map(d => [d.fingerprint_sha256, d]));
  // The published rules, not the ones the release states: weaker ones would let in a CA they keep out
  if (!(Object.keys(DEFAULT_RULES) as Array<keyof EligibilityRules>).every(k => m.rules?.[k] === DEFAULT_RULES[k])) {
    errors.push(`The release's rules are not the published ones (${DEFAULT_RULES.minSuccessfulVerifications} checks, ` +
      `${DEFAULT_RULES.probationaryPeriodDays} days, ${DEFAULT_RULES.verificationStalenessHours} hours)`);
  }
  // The evidence holds each target's latest success, not every check
  const rules: EligibilityRules = { ...DEFAULT_RULES, minSuccessfulVerifications: 0 };
  const listed = new Set(m.certificates.map(c => c.fingerprint_sha256));
  const missing = [...listed].filter(fp => !docs.has(fp));
  if (missing.length > 0 || listed.size !== m.certificates.length || release.evidence.length !== listed.size) {
    errors.push("Evidence documents do not match the certificate list");
    for (const fp of missing) errors.push(`${fp.substring(0, 16)}: no evidence document`);
    return { valid: false, errors };
  }

  if (m.certificates.some((c, i) => i > 0 && !(m.certificates[i - 1].fingerprint_sha256 < c.fingerprint_sha256))) {
    errors.push("Certificates are not sorted by fingerprint");
  }
  if (new Set(m.certificates.map(c => c.ca_id)).size !== m.certificates.length) errors.push("Two certificates have the same CA id");

  const asOf = new Date(parseTime(m.checkpoint.timestamp));
  if (Number.isNaN(asOf.getTime())) errors.push("The checkpoint's time can't be read");
  for (const c of m.certificates) {
    const doc = docs.get(c.fingerprint_sha256)!;
    const label = c.fingerprint_sha256.substring(0, 16);
    if (await sha256Hex(canonicalizeJSON(doc)) !== c.evidence_sha256) errors.push(`${label}: evidence hash mismatch`);
    let der: Uint8Array;
    try {
      der = pemToDer(doc.pem);
    } catch {
      errors.push(`${label}: its certificate can't be read`);
      continue;
    }
    // One certificate in one PEM block, and nothing beside it: PEM readers differ on what else they take
    if (doc.pem.replace(/\n$/, "") !== toPem("CERTIFICATE", der)) errors.push(`${label}: its certificate is not one plain PEM block`);
    if (await sha256Hex(der) !== c.fingerprint_sha256) errors.push(`${label}: PEM does not match SHA-256 fingerprint`);
    if (await sha512Hex(der) !== c.fingerprint_sha512) errors.push(`${label}: PEM does not match SHA-512 fingerprint`);
    const keyProblem = caKeyPolicyProblem(der);
    if (keyProblem) errors.push(`${label}: key or signature algorithm not accepted: ${keyProblem}`);
    let notAfter = c.not_after;
    try {
      const cert = await parseCertificate(doc.pem);
      if (c.subject !== cert.subject) errors.push(`${label}: subject is not the certificate's`);
      if (Math.floor(parseTime(c.not_after) / 1000) * 1000 !== cert.notAfter.getTime()) errors.push(`${label}: not_after is not the certificate's`);
      notAfter = cert.notAfter.toISOString();
    } catch (e) {
      if (!keyProblem) errors.push(`${label}: certificate not accepted: ${errorMessage(e)}`);
    }
    if (m.release_format >= 4) {
      // The IP scope and trust purposes must be what the certificate itself says
      const profile = certificateProfile(doc.pem);
      if (c.ip_scope !== profile.ipScope) errors.push(`${label}: ip_scope ${c.ip_scope} is not the certificate's (${profile.ipScope})`);
      if (JSON.stringify(c.trust_purposes) !== JSON.stringify(trustPurposes(profile))) {
        errors.push(`${label}: trust_purposes are not what the certificate's constraints allow`);
      }
    }
    const historyIds = historyCaIds(c.ca_id, [...doc.entries].reverse());
    for (const e of doc.entries) {
      if (!historyIds.has(e.ca_id)) errors.push(`${label}: evidence entry ${e.tree_position} is for another CA`);
      if (await computeLeafHash(canonicalEntry(e)) !== e.leaf_hash) {
        errors.push(`${label}: entry ${e.tree_position} does not match its leaf hash`);
      }
      const p = e.inclusion_proof;
      if (p.leaf_index !== e.tree_position || p.tree_size !== m.checkpoint.tree_size ||
          !await verifyAuditPath(p.leaf_index, p.tree_size, e.leaf_hash!, p.path, m.checkpoint.root_hash)) {
        errors.push(`${label}: entry ${e.tree_position} is not proven in the checkpoint`);
      }
      // It would count as a fresh check until the time it gives
      if (!(parseTime(e.checked_at) <= asOf.getTime() + CLOCK_SKEW_MS)) {
        errors.push(`${label}: entry ${e.tree_position} is dated after the checkpoint that covers it`);
      }
    }
    // Re-check everything the evidence can show (status, fingerprint, freshness)
    const decision = await evaluateEligibility(doc.entries, { fingerprint_sha256: c.fingerprint_sha256, not_after: notAfter },
      asOf, rules);
    if (!decision.eligible) errors.push(`${label}: evidence does not support inclusion (${decision.reason})`);
    if (identityEntry(doc.entries)?.ca_id !== c.ca_id) errors.push(`${label}: the entry that names its certificate is for another CA`);
    const uncovered = coverageProblem(doc.pem, doc.entries);
    if (uncovered) errors.push(`${label}: not limited to names that passed their checks: ${uncovered}`);
  }

  const bundle = buildPemBundle(m.certificates.map(c => ({
    subject: c.subject, fingerprint_sha256: c.fingerprint_sha256, pem: docs.get(c.fingerprint_sha256)!.pem,
    trust_purposes: c.trust_purposes
  })));
  if (await sha256Hex(bundle) !== m.contentHash) errors.push("contentHash does not match the PEM bundle");

  return { valid: errors.length === 0, errors };
}
