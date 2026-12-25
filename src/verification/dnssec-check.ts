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

// DNSSEC at check time: capture the DNSKEY/DS chain for a signed answer, and
// validate the answer from the IANA root down (src/dnssec.ts).

import { VerificationResult, ResolverResult, DnssecChainEntry, DnssecStatus } from "../types";
import { errorMessage } from "../utils/errors";
import { DnssecValidator, dnsRecords, isOwnZone, show, T_RRSIG, T_TXT, WeakLink } from "../dnssec";
import { DNS_RESOLVERS, querySingleResolver } from "./doh";

// ============================================================================
// DNSSEC CHAIN CAPTURE
// ============================================================================
//
// When a matching TXT answer carries RRSIGs, or a zone below the TLD at or
// above the name is signed, record the DNSKEY and DS answers for every name
// from the queried one up to the root, as they were at check time. They are
// signed data, so any resolver will do and none is trusted: a monitor validates the whole chain offline against the root trust anchor
// (monitor/oa_monitor.py). Names that are not zone cuts simply return no
// DNSKEY / DS.

const DNS_TYPE_DS = 43;
const DNS_TYPE_DNSKEY = 48;

/** "_openauthority.example.com" -> ["_openauthority.example.com", "example.com", "com", "."] */
export function dnssecChainNames(qname: string): string[] {
  const labels = qname.replace(/\.$/, '').split('.').filter(l => l.length > 0);
  return [...labels.map((_, i) => labels.slice(i).join('.')), '.'];
}

async function queryChainEntry(name: string, type: "DNSKEY" | "DS"): Promise<DnssecChainEntry> {
  let lastError = "";
  for (const resolver of DNS_RESOLVERS.slice(0, 2)) {
    try {
      const r = await querySingleResolver(resolver.url, name, type === "DNSKEY" ? DNS_TYPE_DNSKEY : DNS_TYPE_DS);
      return { name, type, resolver: resolver.name, response: r.response };
    } catch (e) {
      lastError = `${resolver.name}: ${errorMessage(e)}`;
    }
  }
  return { name, type, error: lastError };
}

export async function captureDnssecChain(qname: string): Promise<DnssecChainEntry[]> {
  const queries: Array<Promise<DnssecChainEntry>> = [];
  for (const name of dnssecChainNames(qname)) {
    queries.push(queryChainEntry(name, "DNSKEY"));
    if (name !== '.') queries.push(queryChainEntry(name, "DS"));
  }
  return Promise.all(queries);
}

// ============================================================================
// DNSSEC VALIDATION AT CHECK TIME
// ============================================================================
//
// The record was found by two independent resolvers. For a DNSSEC-signed zone
// that isn't enough: a signed answer must also validate from the IANA root
// down (src/dnssec.ts), which a resolver or a network path can't fake. The
// rules:
//   * an independent resolver's answer carries signatures: one such answer
//     must validate, or the check fails;
//   * no answer is signed, but a zone holding the name is proven signed by
//     the chain: the signatures were stripped, and the check fails. A signed
//     zone doesn't hold a name that it proves it delegates without DNSSEC
//     (example.co.uk, by the signed records of co.uk);
//   * otherwise the zone is unsigned, and resolver agreement is all there is.
// A validated answer is "proven", or "weak" if a zone below the TLD relies on
// an algorithm this project considers weak (src/dnssec.ts). Weak links at the
// TLD or root, which the domain's owner can't change, are recorded
// (weak_links) and shown as warnings, but leave the answer proven.
// Signatures only in algorithms WebCrypto lacks (Ed448) aren't checked
// (RFC 4035 §5.2 treats them as unsigned). The chain is recorded in the
// evidence whenever a zone below the TLD is signed, so the monitor can check again.

export async function assessDnssec(
  qname: string, results: ResolverResult[], matches: (record: string) => boolean
): Promise<{ dnssec: DnssecStatus; dnssecChain?: DnssecChainEntry[] }> {
  const chain = await captureDnssecChain(qname);
  const chainMessages = chain.filter(e => e.response).map(e => base64Bytes(e.response!));
  const at = Math.floor(Date.now() / 1000);
  const name = qname.toLowerCase().replace(/\.$/, "");

  // Independent resolvers' answers that hold the record and carry RRSIGs for it
  const signed: Uint8Array[] = [];
  for (const r of results) {
    // (a successful result always has records)
    if (!r.success || r.witness || !r.response || !r.records!.some(matches)) continue;
    try {
      const raw = base64Bytes(r.response);
      if (dnsRecords(raw).some(rr => rr.type === T_RRSIG && rr.name === name)) signed.push(raw);
    } catch {
      // unparseable: not usable as a signed answer
    }
  }

  // The deepest zone holding the name whose keys validate from the root: then
  // its answers must validate too, whatever signatures they carry.
  let closest: { zone: string; delegated: boolean } | null = null;
  try {
    closest = await new DnssecValidator(chainMessages, at).closestSignedZone(name);
  } catch {
    // an unparseable chain proves nothing either way
  }
  const zone = closest && !closest.delegated ? closest.zone : null;

  if (signed.length > 0) {
    const reasons: string[] = [];
    let checkable = false;
    for (const answer of signed) {
      try {
        const v = new DnssecValidator([answer, ...chainMessages], at);
        if (!v.hasSupportedSignature(name, T_TXT)) continue;
        const signer = await v.validate(name, T_TXT);
        const weak_links = v.weakLinks(signer);
        const own = weak_links.filter(w => isOwnZone(w.zone));
        return {
          dnssec: own.length
            ? { status: "weak", detail: `${name} signed by ${show(signer)}, with weak algorithms in its own zones: ${weakText(own)}`, weak_links }
            : { status: "proven", detail: `${name} signed by ${show(signer)}`, weak_links },
          dnssecChain: chain
        };
      } catch (e) {
        checkable = true;      // a signature that fails, or is malformed, never counts as "unsupported"
        reasons.push(errorMessage(e));
      }
    }
    if (checkable || zone !== null) {
      return { dnssec: { status: "invalid", detail: reasons[0] ?? `${zone} is signed with keys that can't be used for its answer` }, dnssecChain: chain };
    }
    return { dnssec: { status: "unsupported", detail: "signed only with algorithms that can't be checked here" }, dnssecChain: chain };
  }

  if (zone !== null) {
    return {
      dnssec: { status: "invalid", detail: `${zone} is DNSSEC-signed, but no resolver's answer carried signatures` },
      dnssecChain: chain
    };
  }
  if (closest) {
    // The chain shows why unsigned answers are right here
    return { dnssec: { status: "unsigned", detail: `${closest.zone} is signed, and delegates ${name} without DNSSEC` }, dnssecChain: chain };
  }
  return { dnssec: { status: "unsigned" } };
}

/** Weak links as text: "zone: problem; ...". */
export const weakText = (links: WeakLink[]) => links.map(w => `${w.zone}: ${w.problem}`).join("; ");

/** A matching record only passes if DNSSEC doesn't contradict it. */
export function withDnssec(
  result: VerificationResult, d: { dnssec: DnssecStatus; dnssecChain?: DnssecChainEntry[] }
): VerificationResult {
  const out: VerificationResult = { ...result, dnssec: d.dnssec, ...(d.dnssecChain ? { dnssecChain: d.dnssecChain } : {}) };
  if (d.dnssec.status === "invalid") {
    out.success = false;
    out.error = `DNSSEC validation failed: ${d.dnssec.detail}`;
    delete out.foundHash;
  }
  return out;
}

function base64Bytes(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
}
