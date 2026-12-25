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

// POST /api/precheck: run the checks an upload would run, and report every
// one of them, without storing or logging anything. An upload stops at the
// first failure; the pre-check carries on, so one request shows everything
// that needs fixing, with the DNS records to publish.

import { CertificateAuthority, Env, ParsedCertificate, VerificationResult } from "../types";
import { RATE_LIMIT_WINDOW_SECONDS } from "../config";
import { checkRateLimit, safeDNSLookup, validateDomainStrict } from "../utils";
import { constraintBroadenings, parseCertificate } from "../certificate";
import { extractBaseDomain, verifyDNSTXT, verifyWHOIS, TXT_RECORD_PREFIX } from "../verification";
import { ensureSchema } from "../db/schema";
import { loadCertificate, readForm, sameKeyCAs } from "./certificate-intake";
import { adoptionRefusal, unreadableCertificate } from "./reenroll";
import { reverifyRefusal } from "./reverify";
import { isOwnZone } from "../dnssec";
import { weakText } from "../verification/dnssec-check";

/** Pre-checks per client address per hour. Each one can make several DNS and RDAP lookups. */
export const PRECHECK_MAX_REQUESTS = 30;

/** How to move a zone off weak DNSSEC algorithms. */
const STRONG_DNSSEC_FIX = "Re-sign the zone with ECDSA P-384 (algorithm 14), Ed25519 (15) or RSA/SHA-256 with a key of at " +
  "least 2048 bits (8), and publish a SHA-256 DS record for the new key at the parent.";

export type CheckStatus = "pass" | "fail" | "warn";

export interface PrecheckResult {
  /** A check of what kind: the file, the certificate, the trust store, one DNS name or one IP range */
  check: "file" | "parse" | "validity" | "trust-store" | "domain" | "dns" | "dnssec" | "rdap";
  /** The DNS name or IP range checked, for per-name checks */
  target?: string;
  status: CheckStatus;
  message: string;
  /** What to change, for a check that didn't pass */
  fix?: string;
}

export interface PrecheckReport {
  /** Whether uploading this certificate now would succeed */
  ok: boolean;
  /** What an upload would do: enroll a new CA, re-enroll an existing one, or be refused */
  outcome: "new" | "reenrollment" | "reinstatement" | "rejected";
  /** The CA an upload would re-enroll, for outcome "reenrollment" */
  reenrolls?: number;
  /** The revoked CA an upload would re-verify and reinstate, for outcome "reinstatement" */
  reinstates?: number;
  certificate?: {
    subject: string;
    fingerprintSha256: string;
    fingerprintSha512: string;
    notBefore: string;
    notAfter: string;
    permittedDNS: string[];
    permittedIP: string[];
  };
  /** The TXT records each permitted name needs (either location works) */
  dnsRecords: Array<{ domain: string; names: string[]; type: "TXT"; value: string }>;
  checks: PrecheckResult[];
}

const ok = (checks: PrecheckResult[]) => checks.every(c => c.status !== "fail");

/** Which CA (if any) an upload of this certificate would re-enroll or reinstate, as upload would decide it. */
async function trustStoreCheck(env: Env, parsed: ParsedCertificate): Promise<{
  result: PrecheckResult; reenrolls?: CertificateAuthority; reinstates?: CertificateAuthority
}> {
  await ensureSchema(env);   // superseded_by
  const existing = await env.DB.prepare("SELECT * FROM certificate_authorities WHERE fingerprint_sha512 = ?")
    .bind(parsed.fingerprint_sha512).first<CertificateAuthority>();
  const sameKey = (await sameKeyCAs(env, parsed.pemData)).filter(c => c.id !== existing?.id);

  if (existing) {
    if (existing.status === "revoked") {
      const check = await reverifyRefusal(env, existing);
      if ("revocation" in check) {
        return {
          result: { check: "trust-store", status: "pass",
                    message: `This certificate is CA ${existing.id}, revoked after failed checks. Uploading it again runs ` +
                             "the checks again and, if they all pass, reinstates it on probation (which starts over)." },
          reinstates: existing
        };
      }
      return { result: { check: "trust-store", status: "fail",
                         message: `This certificate is CA ${existing.id}, which is revoked and can't be re-verified: ${check.refusal}.`,
                         fix: "Wait for the policy re-evaluation, or issue a new certificate that meets the policy." } };
    }
    const older = sameKey.filter(c => c.id < existing.id);
    if (older.length === 1 && !(await adoptionRefusal(env, existing))) {
      return {
        result: { check: "trust-store", status: "pass",
                  message: `This certificate is CA ${existing.id}, enrolled separately; uploading it again re-enrolls it into CA ${older[0].id}, which has the same key.` },
        reenrolls: older[0]
      };
    }
    return { result: { check: "trust-store", status: "fail",
                       message: `This certificate is already in the trust store as CA ${existing.id} (${existing.status}).`,
                       fix: "Nothing to do. To replace it, upload a reissued certificate with the same key." } };
  }
  if (sameKey.length > 1) {
    return { result: { check: "trust-store", status: "fail",
                       message: `CAs ${sameKey.map(c => c.id).join(", ")} all use this key, so it isn't clear which one this certificate replaces.`,
                       fix: "Re-enroll one of them: POST /api/reenroll with certificate and ca_id." } };
  }
  if (sameKey.length === 1) {
    const old = sameKey[0];
    let prev: ParsedCertificate;
    try {
      prev = await parseCertificate(old.pem_data);
    } catch (e) {
      return { result: { check: "trust-store", status: "fail", message: unreadableCertificate(old.id, e),
                         fix: "Issue a CA certificate with a new key that meets the policy, and upload that." } };
    }
    const broadenings = constraintBroadenings(prev.nameConstraints, parsed.nameConstraints);
    if (broadenings.length > 0) {
      return { result: { check: "trust-store", status: "fail",
                         message: `This certificate has the key of CA ${old.id}, so it would replace that CA's certificate, ` +
                                  `but it permits more than CA ${old.id} does: ${broadenings.join("; ")}.`,
                         fix: "A replacement can only narrow the name constraints. A certificate that grants more needs a new key." } };
    }
    return { result: { check: "trust-store", status: "pass",
                       message: old.status === "probationary"
                         ? `This certificate has the key of CA ${old.id}: uploading it re-enrolls that CA. It is still probationary, so its probation starts over.`
                         : `This certificate has the key of CA ${old.id}: uploading it re-enrolls that CA, which keeps its standing.` },
             reenrolls: old };
  }
  return { result: { check: "trust-store", status: "pass", message: "A new CA: uploading it starts probation." } };
}

/** DNS checks for each permitted name: valid, TXT record found, DNSSEC policy. */
async function domainChecks(env: Env, parsed: ParsedCertificate, newCA: boolean): Promise<PrecheckResult[]> {
  const fp = parsed.fingerprint_sha512;
  const out: PrecheckResult[] = [];
  for (const domain of new Set(parsed.nameConstraints.permittedDNS.map(extractBaseDomain))) {
    const validation = validateDomainStrict(domain);
    if (!validation.isValid) {
      out.push({ check: "domain", target: domain, status: "fail", message: `Not a valid domain: ${validation.error}`,
                 fix: "Permitted names must be valid DNS names (RFC 1035): issue a certificate with corrected name constraints." });
      continue;
    }
    const result = await safeDNSLookup(domain, fp, verifyDNSTXT) as VerificationResult & { normalizedDomain?: string };
    const name = result.normalizedDomain ?? domain;
    if (!result.success) {
      out.push({ check: "dns", target: name, status: "fail", message: result.error ?? "DNS verification failed",
                 fix: `Publish a TXT record "${TXT_RECORD_PREFIX}${fp}" at _openauthority.${name} (or at ${name}), ` +
                      "and wait until public resolvers return it. Each lookup needs answers from at least two independent resolvers." });
      continue;
    }
    out.push({ check: "dns", target: name, status: "pass", message: "TXT record found and agreed by independent resolvers." });
    const above = (result.dnssec?.weak_links ?? []).filter(w => !isOwnZone(w.zone));
    if (above.length) {
      out.push({ check: "dnssec", target: name, status: "warn",
                 message: `DNSSEC above this domain relies on weak algorithms: ${weakText(above)}. Only the operators of ` +
                          "those zones can change that; this domain's status doesn't depend on it." });
    }

    const dnssec = result.dnssec?.status;
    if (newCA && env.REQUIRE_DNSSEC_FOR_NEW_CAS === "true" && dnssec !== "proven") {
      out.push({ check: "dnssec", target: name, status: "fail",
                 message: `This log requires new CAs' names to be DNSSEC-proven; ${name} is ${dnssec ?? "not checked"}.`,
                 fix: "Sign the zone with DNSSEC and publish its DS record at the parent, then check again." });
    } else if (dnssec === "proven") {
      out.push({ check: "dnssec", target: name, status: "pass", message: "The TXT answer validates with DNSSEC to the root." });
    } else if (dnssec === "weak") {
      out.push({ check: "dnssec", target: name, status: "warn",
                 message: `The TXT answer validates with DNSSEC, but this domain's own zones use weak algorithms: ` +
                          `${weakText((result.dnssec!.weak_links ?? []).filter(w => isOwnZone(w.zone)))}. It counts as weak, not proven.`,
                 fix: STRONG_DNSSEC_FIX });
    } else if (dnssec) {
      out.push({ check: "dnssec", target: name, status: "warn",
                 message: `DNSSEC: ${dnssec}${result.dnssec?.detail ? ` (${result.dnssec.detail})` : ""}. Checks of this name can't be proven offline.`,
                 fix: "Optional: sign the zone with DNSSEC, so every check of this name carries a verifiable proof." });
    }
  }
  return out;
}

async function ipChecks(parsed: ParsedCertificate): Promise<PrecheckResult[]> {
  const out: PrecheckResult[] = [];
  for (const range of parsed.nameConstraints.permittedIP) {
    const result = await verifyWHOIS(range, parsed.fingerprint_sha512);
    const target = result.ip ?? range;
    out.push(result.success
      ? { check: "rdap", target, status: "pass", message: "The hash is in the remarks of an RDAP registration covering the whole range." }
      : { check: "rdap", target, status: "fail", message: result.error ?? "RDAP verification failed",
          fix: `Add "${TXT_RECORD_PREFIX}${parsed.fingerprint_sha512}" to the remarks of the RDAP (WHOIS) network ` +
               `registration covering all of ${target}, through your regional internet registry or the range's holder.` });
  }
  return out;
}

export async function precheckCertificate(env: Env, formData: FormData): Promise<PrecheckReport> {
  const loaded = await loadCertificate(formData);
  if ("check" in loaded) {
    const fix = {
      file: "Send the certificate as the multipart form field \"certificate\" (PEM or DER).",
      parse: "Upload the CA certificate itself (not a leaf or a chain). It needs Basic Constraints CA:TRUE and Name Constraints that bound every name type.",
      validity: "Upload a certificate that is valid now."
    }[loaded.check];
    return { ok: false, outcome: "rejected", dnsRecords: [],
             checks: [{ check: loaded.check, status: "fail", message: loaded.error, fix }] };
  }
  const parsed = loaded;
  const nc = parsed.nameConstraints;
  const checks: PrecheckResult[] = [
    { check: "parse", status: "pass", message: "A CA certificate with Name Constraints that bound every name type." },
    { check: "validity", status: "pass", message: `Valid until ${parsed.notAfter.toISOString()}.` }
  ];

  const store = await trustStoreCheck(env, parsed);
  checks.push(store.result);
  checks.push(...await domainChecks(env, parsed, !store.reenrolls));
  checks.push(...await ipChecks(parsed));

  const passed = ok(checks);
  return {
    ok: passed,
    outcome: !passed ? "rejected" : store.reenrolls ? "reenrollment" : store.reinstates ? "reinstatement" : "new",
    ...(store.reenrolls ? { reenrolls: store.reenrolls.id } : {}),
    ...(store.reinstates ? { reinstates: store.reinstates.id } : {}),
    certificate: {
      subject: parsed.subject,
      fingerprintSha256: parsed.fingerprint_sha256,
      fingerprintSha512: parsed.fingerprint_sha512,
      notBefore: parsed.notBefore.toISOString(),
      notAfter: parsed.notAfter.toISOString(),
      permittedDNS: nc.permittedDNS,
      permittedIP: nc.permittedIP
    },
    dnsRecords: [...new Set(nc.permittedDNS.map(extractBaseDomain))].map(domain => ({
      domain, names: [`_openauthority.${domain}`, domain], type: "TXT" as const,
      value: `${TXT_RECORD_PREFIX}${parsed.fingerprint_sha512}`
    })),
    checks
  };
}

export async function handlePrecheck(request: Request, env: Env, corsHeaders: Record<string, string>): Promise<Response> {
  const headers = { ...corsHeaders, "Content-Type": "application/json" };
  const clientIP = request.headers.get("CF-Connecting-IP") || "unknown";
  const limit = await checkRateLimit(env, clientIP, Date.now(), "precheck", PRECHECK_MAX_REQUESTS);
  if (!limit.allowed) {
    return new Response(JSON.stringify({ error: "Rate limit exceeded. Please try again later." }), {
      status: 429, headers: { ...headers, "Retry-After": String(RATE_LIMIT_WINDOW_SECONDS), "X-RateLimit-Remaining": "0" }
    });
  }
  const formData = await readForm(request, headers);
  if (formData instanceof Response) return formData;
  const report = await precheckCertificate(env, formData);
  return new Response(JSON.stringify(report, null, 2), {
    headers: { ...headers, "X-RateLimit-Remaining": String(limit.remaining), "Cache-Control": "no-store" }
  });
}
