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
import { VALID_EXPORT_FORMATS, MERKLE_TREE_VERSION } from '../config'
import { canonicalizeJSON, generateZip, normalizeHeaders } from '../utils';
import { extractCN, generateMobileConfig } from '../certificates';
import { profileSigningConfigured, signProfile } from '../certificates/profile-signing';
import { generateTrustStoreSnapshot, verifyTrustStoreSnapshot, getOrPublishLatestRelease, buildPemBundle, Release, ReleaseUnavailableError } from '../trust';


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
    "X-Manifest-Signature": release.signature || "unsigned",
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
  "1. Verify the manifest signature: ECDSA-P256-SHA256 over the RFC 8785 canonical JSON of `manifest`, with the key from /api/transparency/public-key (IEEE P1363 signature, base64).",
  "2. Verify the checkpoint signature over {version, treeSize, rootHash, timestamp, previousSTH} and that SHA-256(JCS{tree_size, root_hash, timestamp, previous_checkpoint_hash}) equals checkpoint_hash. Find it in Rekor.",
  "3. For each certificate: SHA-256(JCS(evidence)) equals evidence_sha256; the PEM's DER hashes to fingerprint_sha256 / fingerprint_sha512.",
  "4. For each evidence entry: SHA-256(0x00 || JCS(entry fields)) equals leaf_hash, and its inclusion proof verifies (RFC 9162) against the checkpoint root.",
  "5. Re-check the decision from the evidence: certificate_added names the fingerprint, replayed status is active, probation is over and the latest successful check is fresh at the checkpoint time.",
  "6. A monitor holding the whole log can recompute the release exactly; see monitor/README.md."
];

export async function handleExport(env: Env, format: string, corsHeaders: Record<string, string>): Promise<Response> {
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
  const certs = m.certificates.map(c => ({
    subject: c.subject,
    fingerprint_sha256: c.fingerprint_sha256,
    pem_data: docs.get(c.fingerprint_sha256)!.pem
  }));
  const headers = { ...corsHeaders, ...releaseHeaders(release) };

  if (format === "pem" || format === "bundle") {
    const bundle = buildPemBundle(certs.map(c => ({ subject: c.subject, fingerprint_sha256: c.fingerprint_sha256, pem: c.pem_data })));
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

Release ${release.id}: ${m.certificateCount} CA certificate(s), as of checkpoint ${m.checkpoint.id}
(tree size ${m.checkpoint.tree_size}, ${m.checkpoint.timestamp}).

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
- Linux: Copy to /usr/local/share/ca-certificates/ and run update-ca-certificates
- Android: Settings -> Security -> Install certificates -> CA certificate

For more information: https://openauthority.dev
`;
    files.push({ name: 'README.txt', data: encoder.encode(readme) });
    const signed = { manifest: m, signature: release.signature, signatureAlgorithm: release.signatureAlgorithm, manifestSha256: release.manifestSha256 };
    files.push({ name: 'manifest.json', data: encoder.encode(JSON.stringify({ ...signed, verification: VERIFICATION_PROCEDURE }, null, 2)) });
    files.push({ name: 'manifest.canonical.json', data: encoder.encode(canonicalizeJSON(m)) });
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
        signatureAlgorithm: release.signature ? release.signatureAlgorithm : undefined
      },
      release: {
        id: release.id,
        manifest: m,
        signature: release.signature,
        signatureAlgorithm: release.signatureAlgorithm,
        manifestSha256: release.manifestSha256,
        evidence: release.evidence
      },
      certificates: certs,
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
        signatureAlgorithm: "ECDSA-P256-SHA256",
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

const MAX_VERIFY_BODY_BYTES = 8 * 1024 * 1024;

export async function handleVerifySnapshot(
  request: Request,
  env: Env,
  corsHeaders: Record<string, string>
): Promise<Response> {
  const length = Number(request.headers.get("Content-Length") || "0");
  if (length > MAX_VERIFY_BODY_BYTES) {
    return new Response(JSON.stringify({ error: "Request body too large" }),
      { status: 413, headers: { ...corsHeaders, ...JSON_HEADERS } });
  }
  let body: { snapshot?: any; publicKey?: string };
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ error: "Request body must be JSON" }),
      { status: 400, headers: { ...corsHeaders, ...JSON_HEADERS } });
  }
  if (!body?.snapshot) {
    return new Response(JSON.stringify({ error: "Missing snapshot in request body" }),
      { status: 400, headers: { ...corsHeaders, ...JSON_HEADERS } });
  }
  // Verify against the caller's key if given, else this log's published key.
  const result = await verifyTrustStoreSnapshot(body.snapshot, body.publicKey || env.SIGNING_PUBLIC_KEY);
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

  if (
    request.method === 'GET' &&
    url.pathname === '/api/export'
  ) {
    const format =
      url.searchParams.get('format') ?? 'json';

    return handleExport(
      env,
      format,
      headers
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