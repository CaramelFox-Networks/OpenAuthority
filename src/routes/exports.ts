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

import { Env, THREAT_MODEL_VERSION, OPERATOR_TRUST_VERSION } from '../types';
import { VALID_EXPORT_FORMATS, MERKLE_TREE_VERSION, VERIFY_MAX_REQUESTS, RATE_LIMIT_WINDOW_SECONDS } from '../config'
import { canonicalizeJSON, checkRateLimit, generateZip, hasRepeatedKey, normalizeHeaders } from '../utils';
import { extractCN, generateMobileConfig } from '../certificates';
import { profileSigningConfigured, signProfile } from '../certificates/profile-signing';
import { loadLogKeys } from '../crypto/log-keys';
import { keyTransition } from '../merkle/checkpoints';
import type { DnssecSummary, ReleaseVerificationKeys } from '../trust/release';
import { generateTrustStoreSnapshot, verifyTrustStoreSnapshot, getOrPublishLatestRelease, buildPemBundle, Release, ReleaseUnavailableError, ReleaseManifest, trustPurposes } from '../trust';
import { buildOpenSSLTrusted, buildP11Kit } from '../trust/trust-formats';
import { certificateProfile } from '../certificate';


const JSON_HEADERS = { "Content-Type": "application/json" };

function noRelease(corsHeaders: Record<string, string>): Response {
  return new Response(
    JSON.stringify({ error: "No trust store release has been published yet. Releases are built after each checkpoint." }),
    { status: 503, headers: { ...corsHeaders, ...JSON_HEADERS, "Retry-After": "1800" } }
  );
}

function releaseUnavailable(corsHeaders: Record<string, string>): Response {
  return new Response(
    JSON.stringify({ error: "The trust store release is temporarily unavailable. Please retry shortly." }),
    { status: 503, headers: { ...corsHeaders, ...JSON_HEADERS, "Retry-After": "300" } }
  );
}

function releaseHeaders(release: Release): Record<string, string> {
  const m = release.manifest;
  return {
    "X-Release-Id": String(release.id),
    "X-Manifest-SHA256": release.manifestSha256,
    "X-Content-Hash": m.contentHash,
    // A hybrid signature is too large for a header (ML-DSA-65 is 3309 bytes): it is in the JSON export
    "X-Manifest-Signature": release.signature || (release.signatures ? "hybrid" : "unsigned"),
    "X-Manifest-Signature-Algorithm": release.signature || release.signatures ? release.signatureAlgorithm : "none",
    "X-Checkpoint-Id": String(m.checkpoint.id),
    "X-Tree-Size": String(m.checkpoint.tree_size),
    "X-Tree-Root": m.checkpoint.root_hash,
    "X-Canonicalization": "RFC8785-JCS",
    // A release never changes; a newer one may supersede it.
    "Cache-Control": "public, max-age=300",
    "ETag": `"${release.manifestSha256}"`
  };
}

const VERIFICATION_PROCEDURE = [
  "1. Verify the manifest signatures over the RFC 8785 canonical JSON of `manifest`, with the keys from /api/transparency/public-key. Release format 5: BOTH `signatures.ed25519` (Ed25519) and `signatures[\"ml-dsa-65\"]` (ML-DSA-65) must verify with `logKeys`. Formats up to 4: `signature`, ECDSA-P256-SHA256 (IEEE P1363, base64) with `publicKey`, and only for a checkpoint before `keyTransition`.",
  "2. Verify the checkpoint's signatures (the same rule: format 5 `checkpoint.signatures`, earlier formats `checkpoint.signature`) over {version, treeSize, rootHash, timestamp, previousSTH} and that SHA-256(JCS{tree_size, root_hash, timestamp, previous_checkpoint_hash}) equals checkpoint_hash. Find it in Rekor.",
  "3. For each certificate: SHA-256(JCS(evidence)) equals evidence_sha256; the PEM's DER hashes to fingerprint_sha256 / fingerprint_sha512.",
  "4. For each evidence entry: SHA-256(0x00 || JCS(entry fields)) equals leaf_hash, and its inclusion proof verifies (RFC 9162) against the checkpoint root.",
  "5. Re-check the decision from the evidence: certificate_added names the fingerprint, replayed status is active, probation is over and the latest successful check is fresh at the checkpoint time.",
  "6. A monitor holding the whole log can recompute the release exactly; see monitor/README.md."
];

// ============================================
// EXPORT FILTERS
// ============================================
//
// A release holds every CA the log makes eligible. An export can be stricter:
//   ip_scope=bounded (default)  only CAs whose IP scope is "permitted" or
//                               "excluded": no IP address they can sign for
//                               goes unverified
//   ip_scope=any                every CA, whatever its IP scope
//   dnssec=proven               only CAs whose every domain is DNSSEC-proven
//   dnssec=any (default)
//   purpose=email               only CAs trusted for S/MIME
//   purpose=any (default)
// The signed release (and its contentHash) always covers every CA; the
// exported certificates are a subset of it, each still verifiable.

export interface ExportFilter {
  ip_scope: "bounded" | "any";
  dnssec: "proven" | "any";
  purpose: "email" | "any";
}

export const DEFAULT_EXPORT_FILTER: ExportFilter = { ip_scope: "bounded", dnssec: "any", purpose: "any" };

const FILTER_VALUES: { [K in keyof ExportFilter]: readonly ExportFilter[K][] } = {
  ip_scope: ["bounded", "any"], dnssec: ["proven", "any"], purpose: ["email", "any"]
};

/** The filter a request asks for, or an error message for a value that isn't allowed. */
export function parseExportFilter(params: URLSearchParams): ExportFilter | string {
  const filter = { ...DEFAULT_EXPORT_FILTER };
  for (const key of Object.keys(FILTER_VALUES) as Array<keyof ExportFilter>) {
    const value = params.get(key);
    if (value === null) continue;
    if (!(FILTER_VALUES[key] as readonly string[]).includes(value)) {
      return `Invalid ${key} '${value}'. Allowed: ${FILTER_VALUES[key].join(", ")}`;
    }
    (filter as Record<string, string>)[key] = value;
  }
  return filter;
}

const filterLabel = (f: ExportFilter) => `ip_scope=${f.ip_scope}; dnssec=${f.dnssec}; purpose=${f.purpose}`;

/** A release certificate with its scope and purposes (computed for releases before format 4). */
function describe(c: ReleaseManifest["certificates"][number], pem: string) {
  const profile = c.ip_scope && c.trust_purposes ? null : certificateProfile(pem);
  return {
    ...c,
    pem,
    ip_scope: c.ip_scope ?? profile!.ipScope,
    trust_purposes: c.trust_purposes ?? trustPurposes(profile!)
  };
}

function selected(c: ReturnType<typeof describe>, f: ExportFilter): boolean {
  if (f.ip_scope === "bounded" && c.ip_scope === "unconstrained") return false;
  if (f.dnssec === "proven" && c.dnssec?.status !== "proven") return false;
  if (f.purpose === "email" && !c.trust_purposes.includes("emailProtection")) return false;
  return true;
}

// ============================================
// RELEASE SUMMARY
// ============================================
//
// GET /api/v2/release/summary: the current release without PEMs, evidence or
// signature, for pages that only show what is in the trust store. It reads the
// same stored release as /api/export?format=json (getOrPublishLatestRelease),
// so the two always name the same release id and contentHash. It is a
// convenience view: the signed release stays the authoritative document. It
// takes no filter: it lists every CA in the release, and every active CA the
// release left out, with the reason.

export interface ReleaseSummary {
  release: {
    id: number;
    release_format: number;
    generatedAt: string;
    contentHash: string;
    checkpoint: { id: number; treeSize: number };
  };
  certificates: Array<{
    ca_id: number;
    fingerprint_sha256: string;
    subject: string;
    ip_scope: string;
    trust_purposes: string[];
    /** domains: each one's status and, when there are any, its chain's weak links (warnings at the TLD or root) */
    dnssec: { status: string; domains: DnssecSummary["domains"] };
  }>;
  excluded: Array<{ ca_id: number; reason: string }>;
}

export function releaseSummary(release: Release): ReleaseSummary {
  const m = release.manifest;
  const docs = new Map(release.evidence.map(d => [d.fingerprint_sha256, d]));
  return {
    release: {
      id: release.id!,
      release_format: m.release_format,
      generatedAt: m.generatedAt,
      contentHash: m.contentHash,
      checkpoint: { id: m.checkpoint.id, treeSize: m.checkpoint.tree_size }
    },
    certificates: m.certificates.map(c => {
      const d = describe(c, docs.get(c.fingerprint_sha256)!.pem);
      return {
        ca_id: d.ca_id,
        fingerprint_sha256: d.fingerprint_sha256,
        subject: d.subject,
        ip_scope: d.ip_scope,
        trust_purposes: d.trust_purposes,
        dnssec: { status: d.dnssec?.status ?? "none", domains: d.dnssec?.domains ?? [] }
      };
    }),
    excluded: release.excluded.map(e => ({ ca_id: e.ca_id, reason: e.reason }))
  };
}

/** Whether an If-None-Match header names this entity tag (or is "*"). Weak comparison, as RFC 9110 §13.1.2. */
export function etagMatches(ifNoneMatch: string | null, etag: string): boolean {
  if (!ifNoneMatch) return false;
  const strip = (t: string) => t.trim().replace(/^W\//, "");
  return ifNoneMatch.split(",").some(t => t.trim() === "*" || strip(t) === strip(etag));
}

export async function handleReleaseSummary(
  env: Env, request: Request, corsHeaders: Record<string, string>
): Promise<Response> {
  let release: Release | null;
  try {
    release = await getOrPublishLatestRelease(env);
  } catch (e) {
    if (e instanceof ReleaseUnavailableError) return releaseUnavailable(corsHeaders);
    throw e;
  }
  if (!release) return noRelease(corsHeaders);

  const etag = `"release-${release.id}-${release.manifest.contentHash}"`;
  const headers = {
    ...corsHeaders,
    "ETag": etag,
    "Cache-Control": "public, max-age=60",
    "X-Release-Id": String(release.id),
    "X-Content-Hash": release.manifest.contentHash
  };
  if (etagMatches(request.headers.get("If-None-Match"), etag)) {
    return new Response(null, { status: 304, headers });
  }
  return new Response(JSON.stringify(releaseSummary(release), null, 2), { headers: { ...headers, ...JSON_HEADERS } });
}

export async function handleExport(
  env: Env, format: string, corsHeaders: Record<string, string>, filter: ExportFilter = DEFAULT_EXPORT_FILTER
): Promise<Response> {
  if (!VALID_EXPORT_FORMATS.includes(format as any)) {
    return new Response(
      JSON.stringify({
        error: `Invalid format '${format}'. Supported formats: ${VALID_EXPORT_FORMATS.join(", ")}`
      }),
      { status: 400, headers: { ...corsHeaders, ...JSON_HEADERS } }
    );
  }

  let release: Release | null;
  try {
    release = await getOrPublishLatestRelease(env);
  } catch (e) {
    if (e instanceof ReleaseUnavailableError) return releaseUnavailable(corsHeaders);
    throw e;
  }
  if (!release) return noRelease(corsHeaders);

  const m = release.manifest;
  const docs = new Map(release.evidence.map(d => [d.fingerprint_sha256, d]));
  const all = m.certificates.map(c => describe(c, docs.get(c.fingerprint_sha256)!.pem));
  const chosen = all.filter(c => selected(c, filter));
  const certs = chosen.map(c => ({
    subject: c.subject,
    fingerprint_sha256: c.fingerprint_sha256,
    pem_data: c.pem,
    ip_scope: c.ip_scope,
    trust_purposes: c.trust_purposes,
    dnssec: c.dnssec
  }));
  const headers: Record<string, string> = {
    ...corsHeaders,
    ...releaseHeaders(release),
    "X-Export-Filter": filterLabel(filter),
    "X-Export-Certificates": `${chosen.length} of ${all.length}`,
    "ETag": `"${release.manifestSha256}-${format}-${filter.ip_scope}-${filter.dnssec}-${filter.purpose}"`
  };
  const purposeCerts = chosen.map(c => ({ subject: c.subject, pem: c.pem, trust_purposes: c.trust_purposes }));

  if (format === "openssl") {
    return new Response(buildOpenSSLTrusted(purposeCerts), {
      headers: {
        ...headers,
        "Content-Type": "application/x-pem-file",
        "Content-Disposition": "attachment; filename=openauthority-trusted.pem"
      }
    });
  }

  if (format === "p11-kit") {
    return new Response(buildP11Kit(purposeCerts), {
      headers: {
        ...headers,
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": "attachment; filename=openauthority.p11-kit"
      }
    });
  }

  if (format === "pem" || format === "bundle") {
    const bundle = buildPemBundle(chosen.map(c => ({
      subject: c.subject, fingerprint_sha256: c.fingerprint_sha256, pem: c.pem, trust_purposes: c.trust_purposes
    })));
    return new Response(bundle, {
      headers: {
        ...headers,
        "Content-Type": "application/x-pem-file",
        "Content-Disposition": "attachment; filename=openauthority-trust-store.pem"
      }
    });
  }

  if (format === "zip") {
    const encoder = new TextEncoder();
    const files: Array<{ name: string; data: Uint8Array }> = [];
    const readme = `OpenAuthority Trust Store
========================

Release ${release.id}: ${chosen.length} of its ${m.certificateCount} CA certificate(s) (${filterLabel(filter)}),
as of checkpoint ${m.checkpoint.id} (tree size ${m.checkpoint.tree_size}, ${m.checkpoint.timestamp}).

Each CA may be trusted for TLS server and client authentication only, and for
S/MIME only if it has permitted email constraints; never for code signing.
openauthority-trusted.pem (OpenSSL) and openauthority.p11-kit (Fedora, RHEL
and other p11-kit systems) enforce that. The .crt files and the Windows,
macOS and Android steps below trust them for everything.

Manifest SHA-256:  ${release.manifestSha256}
PEM bundle SHA-256: ${m.contentHash}
Tree root:          ${m.checkpoint.root_hash}

Every certificate here is in the trust store because of entries in the
signed, Rekor-anchored transparency log. evidence/ holds those entries with
inclusion proofs against the checkpoint above.

Verification (see manifest.json "verification"):
${VERIFICATION_PROCEDURE.map(l => "  " + l).join("\n")}

Installation:
- Windows: Double-click each .crt -> Install Certificate -> Local Machine -> Trusted Root CAs
- macOS: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <file>.crt
- Linux (p11-kit: Fedora, RHEL, Arch): copy openauthority.p11-kit to /etc/pki/ca-trust/source/ and run update-ca-trust
- Linux (Debian, Ubuntu): copy the .crt files to /usr/local/share/ca-certificates/ and run update-ca-certificates
- Android: Settings -> Security -> Install certificates -> CA certificate

For more information: https://openauthority.dev
`;
    files.push({ name: 'README.txt', data: encoder.encode(readme) });
    const signed = { manifest: m, signature: release.signature, ...(release.signatures ? { signatures: release.signatures } : {}),
      signatureAlgorithm: release.signatureAlgorithm, manifestSha256: release.manifestSha256 };
    files.push({ name: 'manifest.json', data: encoder.encode(JSON.stringify({ ...signed, verification: VERIFICATION_PROCEDURE }, null, 2)) });
    files.push({ name: 'manifest.canonical.json', data: encoder.encode(canonicalizeJSON(m)) });
    files.push({ name: 'openauthority-trusted.pem', data: encoder.encode(buildOpenSSLTrusted(purposeCerts)) });
    files.push({ name: 'openauthority.p11-kit', data: encoder.encode(buildP11Kit(purposeCerts)) });
    for (const c of certs) {
      const safeName = extractCN(c.subject).replace(/[^a-zA-Z0-9.-]/g, '_').substring(0, 50);
      const base = `${safeName}-${c.fingerprint_sha256.substring(0, 8)}`;
      files.push({ name: `${base}.crt`, data: encoder.encode(c.pem_data) });
      files.push({ name: `evidence/${base}.json`, data: encoder.encode(canonicalizeJSON(docs.get(c.fingerprint_sha256)!)) });
    }
    return new Response(generateZip(files), {
      headers: {
        ...headers,
        "Content-Type": "application/zip",
        "Content-Disposition": "attachment; filename=openauthority-trust-store.zip"
      }
    });
  }

  if (format === "mobileconfig") {
    // Apple root payloads trust a CA for every purpose; they can't express "TLS only".
    headers["X-Trust-Purposes-Enforced"] = "false";
    const profile = generateMobileConfig(certs);
    if (profileSigningConfigured(env)) {
      return new Response(await signProfile(env, new TextEncoder().encode(profile)), {
        headers: {
          ...headers,
          "Content-Type": "application/x-apple-aspen-config",
          "Content-Disposition": "attachment; filename=openauthority-trust-store.mobileconfig"
        }
      });
    }
    return new Response(profile, {
      headers: {
        ...headers,
        "Content-Type": "application/x-apple-aspen-config",
        "Content-Disposition": "attachment; filename=openauthority-trust-store.mobileconfig"
      }
    });
  }

  // format === "json"
  return new Response(
    JSON.stringify({
      manifest: {
        ...m,
        signature: release.signature ?? undefined,
        signatures: release.signatures ?? undefined,
        signatureAlgorithm: release.signature || release.signatures ? release.signatureAlgorithm : undefined
      },
      release: {
        id: release.id,
        manifest: m,
        signature: release.signature,
        signatures: release.signatures ?? null,
        signatureAlgorithm: release.signatureAlgorithm,
        manifestSha256: release.manifestSha256,
        evidence: release.evidence
      },
      certificates: certs,
      selection: {
        filter,
        certificateCount: chosen.length,
        releaseCertificateCount: all.length,
        note: "The signed release covers every CA; certificates lists those this filter selects."
      },
      transparency: {
        checkpointId: m.checkpoint.id,
        treeRoot: m.checkpoint.root_hash,
        treeSize: m.checkpoint.tree_size,
        snapshotUrl: "/api/transparency/snapshot",
        publicKeyUrl: "/api/transparency/public-key"
      },
      _meta: {
        passed_eligibility_check: m.certificateCount,
        excluded: release.excluded.length ? release.excluded : undefined,
        threatModelVersion: THREAT_MODEL_VERSION,
        operatorTrustVersion: OPERATOR_TRUST_VERSION,
        merkleTreeVersion: MERKLE_TREE_VERSION,
        releaseFormat: m.release_format,
        canonicalization: "RFC8785-JCS",
        reproducible: true
      },
      _verification: {
        signatureAlgorithm: release.signatureAlgorithm,
        canonicalization: "RFC8785-JCS",
        signedObject: "release.manifest (the manifest without signature fields)",
        procedure: VERIFICATION_PROCEDURE,
        publicKeyUrl: "/api/transparency/public-key"
      }
    }, null, 2),
    { headers: { ...headers, ...JSON_HEADERS } }
  );
}

export async function handleGetSnapshot(
  env: Env,
  corsHeaders: Record<string, string>
): Promise<Response> {
  let snapshot;
  try {
    snapshot = await generateTrustStoreSnapshot(env);
  } catch (e) {
    if (e instanceof ReleaseUnavailableError) return releaseUnavailable(corsHeaders);
    throw e;
  }
  if (!snapshot) return noRelease(corsHeaders);
  return new Response(JSON.stringify(snapshot, null, 2), {
    headers: {
      ...corsHeaders,
      ...JSON_HEADERS,
      "Content-Disposition": "attachment; filename=openauthority-snapshot.json",
      "X-Release-Id": String(snapshot.releaseId),
      "X-Manifest-SHA256": snapshot.manifestSha256,
      "X-Tree-Size": String(snapshot.manifest.checkpoint.tree_size),
      "X-Root-Hash": snapshot.manifest.checkpoint.root_hash,
      "X-Canonicalization": "RFC8785-JCS",
      "Cache-Control": "public, max-age=300"
    }
  });
}

export const MAX_VERIFY_BODY_BYTES = 8 * 1024 * 1024;

/** The request body as text, or null if it is over `maxBytes`, whatever its Content-Length says (or doesn't). */
async function readBody(request: Request, maxBytes: number): Promise<string | null> {
  if (Number(request.headers.get("Content-Length") || "0") > maxBytes) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let text = "";
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      return null;
    }
    text += decoder.decode(value, { stream: true });
  }
}

export async function handleVerifySnapshot(
  request: Request,
  env: Env,
  corsHeaders: Record<string, string>
): Promise<Response> {
  // Verifying is CPU work on whatever the caller sends
  const limit = await checkRateLimit(env, request.headers.get("CF-Connecting-IP") || "unknown", Date.now(),
    "verify", VERIFY_MAX_REQUESTS);
  if (!limit.allowed) {
    return new Response(JSON.stringify({ error: "Rate limit exceeded. Please try again later." }), {
      status: 429,
      headers: { ...corsHeaders, ...JSON_HEADERS, "Retry-After": String(RATE_LIMIT_WINDOW_SECONDS), "X-RateLimit-Remaining": "0" }
    });
  }
  const text = await readBody(request, MAX_VERIFY_BODY_BYTES);
  if (text === null) {
    return new Response(JSON.stringify({ error: "Request body too large" }),
      { status: 413, headers: { ...corsHeaders, ...JSON_HEADERS } });
  }
  let body: { snapshot?: any; publicKey?: string; logKeys?: { ed25519?: string; "ml-dsa-65"?: string } };
  try {
    body = JSON.parse(text);
  } catch {
    return new Response(JSON.stringify({ error: "Request body must be JSON" }),
      { status: 400, headers: { ...corsHeaders, ...JSON_HEADERS } });
  }
  if (hasRepeatedKey(text)) {
    return new Response(JSON.stringify({ error: "An object in the request body has the same key twice" }),
      { status: 400, headers: { ...corsHeaders, ...JSON_HEADERS } });
  }
  if (!body?.snapshot) {
    return new Response(JSON.stringify({ error: "Missing snapshot in request body" }),
      { status: 400, headers: { ...corsHeaders, ...JSON_HEADERS } });
  }
  // Verify against the caller's keys if given, else this log's published keys.
  const callerHybrid = body.logKeys?.ed25519 && body.logKeys["ml-dsa-65"]
    ? { ed25519: body.logKeys.ed25519, "ml-dsa-65": body.logKeys["ml-dsa-65"] } : undefined;
  const keys: ReleaseVerificationKeys = body.publicKey || callerHybrid
    ? { p256: body.publicKey, logKeys: callerHybrid }
    : { p256: env.SIGNING_PUBLIC_KEY, logKeys: (await loadLogKeys(env))?.publicKeys };
  const transition = await keyTransition(env);
  if (transition) keys.transitionCheckpointId = transition.id;
  const result = await verifyTrustStoreSnapshot(body.snapshot, keys);
  return new Response(JSON.stringify({
    ...result,
    verifiedAt: new Date().toISOString(),
    canonicalization: "RFC8785-JCS"
  }, null, 2), { headers: { ...corsHeaders, ...JSON_HEADERS } });
}

// ============================================
// ROUTE DISPATCHER
// ============================================

export async function handleExportRoutes(
  request: Request,
  env: Env,
  corsHeaders: HeadersInit
): Promise<Response | null> {
  const url = new URL(request.url);
  const headers = normalizeHeaders(corsHeaders);

  if (request.method === 'GET' && url.pathname === '/api/release/summary') {
    return handleReleaseSummary(env, request, headers);
  }

  if (
    request.method === 'GET' &&
    url.pathname === '/api/export'
  ) {
    const format =
      url.searchParams.get('format') ?? 'json';
    const filter = parseExportFilter(url.searchParams);
    if (typeof filter === "string") {
      return new Response(JSON.stringify({ error: filter }), { status: 400, headers: { ...headers, ...JSON_HEADERS } });
    }

    return handleExport(
      env,
      format,
      headers,
      filter
    );
  }

  if (
    request.method === 'GET' &&
    (
      url.pathname === '/api/snapshot' ||
      url.pathname === '/api/transparency/snapshot'
    )
  ){
    return handleGetSnapshot(
      env,
      headers
    );
  }

  if (
    request.method === 'POST' &&
    (
      url.pathname === '/api/verify-snapshot' ||
      url.pathname === '/api/transparency/verify-snapshot'
    )
  ){
    return handleVerifySnapshot(
      request,
      env,
      headers
    );
  }

  return null;
}