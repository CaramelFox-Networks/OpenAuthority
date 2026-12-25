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

// Shared by enrollment (/api/upload) and re-enrollment (/api/reenroll):
// reading an uploaded certificate, and verifying its permitted names and
// IP ranges.

import { CertificateAuthority, Env, ParsedCertificate, VerificationResult } from "../types";
import { MAX_CERT_SIZE } from "../config";
import { safeDNSLookup, validateDomainStrict, errorMessage } from "../utils";
import { parseCertificate, publicKeyHex } from "../certificate";
import { extractBaseDomain, verifyDNSTXT, verifyWHOIS } from "../verification";
import { dnsEvidence, rdapEvidence } from "../services";

/** Why an uploaded certificate couldn't be read: which check failed, and the message for the client. */
export interface CertificateReadFailure { check: "file" | "parse" | "validity"; error: string }

/** Read and parse the "certificate" form field (PEM or DER) and check it is currently valid. */
export async function loadCertificate(formData: FormData, now = new Date()): Promise<ParsedCertificate | CertificateReadFailure> {
  const certFile = formData.get("certificate");
  if (!certFile || !(certFile instanceof File)) {
    return { check: "file", error: "No certificate file provided" };
  }
  if (certFile.size > MAX_CERT_SIZE) {
    return { check: "file", error: `Certificate file too large. Maximum size is ${MAX_CERT_SIZE / 1024}KB.` };
  }

  const uint8Array = new Uint8Array(await certFile.arrayBuffer());
  const isPEM = uint8Array[0] === 45 && uint8Array[1] === 45 && uint8Array[2] === 45;
  const certData: string | Uint8Array<ArrayBuffer> = isPEM ? new TextDecoder().decode(uint8Array) : uint8Array;

  let parsed: ParsedCertificate;
  try {
    parsed = await parseCertificate(certData);
  } catch (e: unknown) {
    return { check: "parse", error: `Certificate parsing failed: ${errorMessage(e)}` };
  }

  if (parsed.notAfter <= now || parsed.notBefore > now) {
    return {
      check: "validity",
      error: `Certificate is not currently valid (valid ${parsed.notBefore.toISOString()} to ${parsed.notAfter.toISOString()})`
    };
  }
  return parsed;
}

/** loadCertificate, with a failure as a 400 response. */
export async function readCertificate(
  formData: FormData, responseHeaders: Record<string, string>
): Promise<ParsedCertificate | Response> {
  const loaded = await loadCertificate(formData);
  if ("check" in loaded) {
    return new Response(JSON.stringify({ error: loaded.error }), { status: 400, headers: responseHeaders });
  }
  return loaded;
}

export interface ConstraintVerifications {
  dnsVerifications: Array<{ domain: string; success: boolean; error?: string; dnssec?: string }>;
  dnsResults: Array<Parameters<typeof dnsEvidence>[0]>;
  ipVerifications: Array<{ ip: string; success: boolean; error?: string }>;
  ipResults: Array<{ range: string; result: Parameters<typeof rdapEvidence>[0] }>;
}

/**
 * Verify every permitted domain (DNS TXT, two independent resolvers, DNSSEC)
 * and IP range (RDAP) of a certificate. Returns the results, or the error
 * response for the first that fails. `newCA` applies the
 * REQUIRE_DNSSEC_FOR_NEW_CAS policy.
 */
export async function verifyCertificateConstraints(
  env: Env, parsed: ParsedCertificate, responseHeaders: Record<string, string>, newCA: boolean
): Promise<ConstraintVerifications | Response> {
  const uniqueDomains = [...new Set(
    parsed.nameConstraints.permittedDNS.map(dns => extractBaseDomain(dns))
  )];

  // Validate all domains using strict RFC 1035 validation
  for (const domain of uniqueDomains) {
    const validation = validateDomainStrict(domain);
    if (!validation.isValid) {
      return new Response(
        JSON.stringify({ error: `Invalid domain in certificate: ${validation.error}` }),
        { status: 400, headers: responseHeaders }
      );
    }
  }

  const dnsVerifications: Array<{ domain: string; success: boolean; error?: string; dnssec?: string }> = [];
  const dnsResults: Array<Parameters<typeof dnsEvidence>[0]> = [];
  for (const baseDomain of uniqueDomains) {
    // Use safeDNSLookup wrapper for all DNS operations
    const result = await safeDNSLookup(baseDomain, parsed.fingerprint_sha512, verifyDNSTXT);
    dnsResults.push(result as Parameters<typeof dnsEvidence>[0]);
    const dnssec = (result as VerificationResult).dnssec?.status;
    const domain = result.normalizedDomain || baseDomain;
    dnsVerifications.push({
      domain,
      success: result.success,
      error: result.error,
      ...(dnssec ? { dnssec } : {})
    });

    if (!result.success) {
      return new Response(
        JSON.stringify({ 
          error: `DNS verification failed for ${domain}: ${result.error}`,
          verifications: dnsVerifications
        }),
        { status: 400, headers: responseHeaders }
      );
    }

    // Optional policy: new CAs only from DNSSEC-signed zones, so every check is provable.
    if (newCA && env.REQUIRE_DNSSEC_FOR_NEW_CAS === "true" && dnssec !== "proven") {
      return new Response(
        JSON.stringify({
          error: `DNSSEC required: ${domain} is not DNSSEC-proven (${dnssec ?? "not checked"}). ` +
                 `Sign the zone with DNSSEC and publish its DS record, then upload again.`,
          verifications: dnsVerifications
        }),
        { status: 400, headers: responseHeaders }
      );
    }
  }

  const ipVerifications: Array<{ ip: string; success: boolean; error?: string }> = [];
  const ipResults: Array<{ range: string; result: Parameters<typeof rdapEvidence>[0] }> = [];
  for (const ipRange of parsed.nameConstraints.permittedIP) {
    // Verify the full CIDR range, not just its network address: the RDAP
    // registration must cover every address the CA is permitted to use.
    const result = await verifyWHOIS(ipRange, parsed.fingerprint_sha512);
    ipResults.push({ range: ipRange, result });
    const ip = result.ip ?? ipRange;
    ipVerifications.push({
      ip,
      success: result.success,
      error: result.error
    });

    if (!result.success) {
      return new Response(
        JSON.stringify({ 
          error: `WHOIS verification failed for ${ip}: ${result.error}`,
          verifications: { dns: dnsVerifications, ip: ipVerifications }
        }),
        { status: 400, headers: responseHeaders }
      );
    }
  }

  return { dnsVerifications, dnsResults, ipVerifications, ipResults };
}

/** The request's form, or a 400 response if the body isn't one. */
export async function readForm(request: Request, headers: Record<string, string>): Promise<FormData | Response> {
  try {
    return await request.formData();
  } catch {
    return new Response(JSON.stringify({ error: "Send a multipart/form-data body with the field \"certificate\"" }), { status: 400, headers });
  }
}

/** The active or probationary CAs, not yet re-enrolled, whose certificates have this certificate's key. */
export async function sameKeyCAs(env: Env, pem: string): Promise<CertificateAuthority[]> {
  const key = publicKeyHex(pem);
  const rows = await env.DB.prepare(`SELECT * FROM certificate_authorities
    WHERE status IN ('active', 'probationary') AND superseded_by IS NULL ORDER BY id`).all<CertificateAuthority>();
  return rows.results.filter(r => publicKeyHex(r.pem_data) === key);
}
