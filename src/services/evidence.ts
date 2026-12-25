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

import { Env, VerificationResult, RDAPProof, DnssecChainEntry, DnssecStatus } from "../types";
import { canonicalizeJSON } from "../utils/json";
import { ensureSchema } from "../db/schema";

// ============================================================
// VERIFICATION EVIDENCE
// ============================================================
//
// Each DNS / RDAP check stores what the outside world actually returned: for
// DNS, every resolver's raw DoH response (wire format, queried with the
// DNSSEC OK bit); for RDAP, the registry's JSON response. The log entry for
// the check records the evidence document's SHA-256, so the entry commits to
// it, and anyone can fetch it from /api/evidence/<sha256>.
//
// What this does and doesn't prove: DoH responses are not signed by the
// resolvers, so for an unsigned zone the evidence is still the operator's
// account, but a specific one that can be checked for consistency (the right
// name, the right record, from at least two resolvers). For DNSSEC-signed
// zones the responses carry RRSIGs, which third parties can check
// independently of the operator.

export interface DNSEvidence {
  type: "openauthority-dns-evidence";
  version: 1;
  domain: string;
  expected_record: string;
  captured_at: string;
  success: boolean;
  error?: string;
  responses: Array<{
    resolver: string;
    query: string;
    url?: string;
    ok: boolean;
    response?: string;
    authenticated?: boolean;
    signatures?: number;
    /** Recorded only; does not count toward the two-resolver agreement */
    witness?: boolean;
    /** Queries sent, when retries were needed */
    attempts?: number;
    error?: string;
  }>;
  /** DNSKEY / DS answers up to the root, when the answer is signed, or a zone below the TLD at or above the name is */
  dnssec_chain?: DnssecChainEntry[];
  /** The service's own DNSSEC validation at check time; the monitor validates again independently */
  dnssec?: DnssecStatus;
}

export interface RDAPEvidence {
  type: "openauthority-rdap-evidence";
  version: 1;
  range: string;
  expected_hash: string;
  captured_at: string;
  success: boolean;
  error?: string;
  rdap_server?: string;
  network?: { handle?: string; start?: string; end?: string };
  response?: unknown;
}

export function dnsEvidence(
  result: Partial<VerificationResult> & { success: boolean; error?: string; normalizedDomain?: string },
  expectedHash: string
): DNSEvidence {
  return {
    type: "openauthority-dns-evidence",
    version: 1,
    domain: result.normalizedDomain ?? result.domain ?? "",
    expected_record: `openauthority-ca-sha512=${expectedHash.toLowerCase()}`,
    captured_at: new Date().toISOString(),
    success: result.success,
    ...(result.error ? { error: result.error } : {}),
    responses: (result.resolverResults ?? []).map(r => ({
      resolver: r.resolver,
      query: r.query ?? "",
      ...(r.url ? { url: r.url } : {}),
      ok: r.success,
      ...(r.response ? { response: r.response } : {}),
      ...(r.authenticated !== undefined ? { authenticated: r.authenticated } : {}),
      ...(r.signatures !== undefined ? { signatures: r.signatures } : {}),
      ...(r.witness ? { witness: true } : {}),
      ...(r.attempts ? { attempts: r.attempts } : {}),
      ...(r.error ? { error: r.error } : {})
    })),
    ...(result.dnssecChain ? { dnssec_chain: result.dnssecChain } : {}),
    ...(result.dnssec ? { dnssec: result.dnssec } : {})
  };
}

export function rdapEvidence(result: VerificationResult & { rdapProof?: RDAPProof }, range: string, expectedHash: string): RDAPEvidence {
  const p = result.rdapProof;
  return {
    type: "openauthority-rdap-evidence",
    version: 1,
    range: result.ip ?? range,
    expected_hash: expectedHash.toLowerCase(),
    captured_at: new Date().toISOString(),
    success: result.success,
    ...(result.error ? { error: result.error } : {}),
    ...(p ? {
      rdap_server: p.rdapServer,
      network: { handle: p.networkHandle, start: p.networkStartAddress, end: p.networkEndAddress },
      response: p.fullResponse ?? null
    } : {})
  };
}

async function sha256Hex(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

/** The statement that stores an evidence document, and the document's SHA-256 (of its RFC 8785 canonical JSON). */
export async function evidenceStatement(
  env: Env,
  caId: number,
  doc: DNSEvidence | RDAPEvidence
): Promise<{ hash: string; statement: D1PreparedStatement }> {
  const canonical = canonicalizeJSON(doc);
  const hash = await sha256Hex(canonical);
  const statement = env.DB.prepare(`
    INSERT OR IGNORE INTO verification_evidence (sha256, ca_id, kind, target, captured_at, content)
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(hash, caId, doc.type === "openauthority-dns-evidence" ? "dns" : "whois",
          doc.type === "openauthority-dns-evidence" ? doc.domain : doc.range, doc.captured_at, canonical);
  return { hash, statement };
}

/** Store an evidence document; returns its SHA-256 (of the RFC 8785 canonical JSON). */
export async function storeEvidence(
  env: Env,
  caId: number,
  doc: DNSEvidence | RDAPEvidence
): Promise<string> {
  await ensureSchema(env);
  const { hash, statement } = await evidenceStatement(env, caId, doc);
  await statement.run();
  return hash;
}

/** Append a reference to the evidence to an audit entry's details. */
export function withEvidence(details: string, hash: string | null): string {
  return hash ? `${details} [evidence sha256:${hash}]` : details;
}

/** At the end only: an error message before it can hold text from the server that was asked. */
export const EVIDENCE_REF = /\[evidence sha256:([0-9a-f]{64})\]$/;

export async function getEvidence(env: Env, hash: string): Promise<string | null> {
  await ensureSchema(env);
  const row = await env.DB.prepare("SELECT content FROM verification_evidence WHERE sha256 = ?")
    .bind(hash).first<{ content: string }>();
  return row?.content ?? null;
}

/**
 * Store evidence, never letting a storage failure stop the check itself
 * from being logged (the entry then simply carries no reference).
 */
export async function recordEvidence(env: Env, caId: number, doc: DNSEvidence | RDAPEvidence): Promise<string | null> {
  try {
    return await storeEvidence(env, caId, doc);
  } catch (e) {
    console.error(/no such table/i.test(String(e))
      ? "verification_evidence is missing: apply migrations/0003_verification_evidence.sql"
      : "Failed to store verification evidence:", e);
    return null;
  }
}
