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

// The IP check: RDAP (RFC 9083) from the registry responsible for a range,
// found through the IANA bootstrap registry (RFC 9224).

import { VerificationResult, RDAPProof } from "../types";
import { IPRange, parseCIDR, parseIP, formatIP, rangeCovers } from "../utils/ip";
import { errorMessage } from "../utils/errors";

async function computeHash(text: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

const RDAP_FETCH_TIMEOUT_MS = 10000;

/** Used when the IANA bootstrap registry can't be fetched or doesn't cover a range. */
const FALLBACK_RDAP_SERVERS = [
  "https://rdap.arin.net/registry/",
  "https://rdap.db.ripe.net/",
  "https://rdap.apnic.net/",
  "https://rdap.lacnic.net/rdap/",
  "https://rdap.afrinic.net/rdap/"
];

const RIR_NAMES: Record<string, string> = {
  "rdap.arin.net": "ARIN", "rdap.db.ripe.net": "RIPE", "rdap.apnic.net": "APNIC",
  "rdap.lacnic.net": "LACNIC", "rdap.afrinic.net": "AFRINIC"
};

const IANA_RDAP_BOOTSTRAP = { 4: "https://data.iana.org/rdap/ipv4.json", 6: "https://data.iana.org/rdap/ipv6.json" };
const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;

interface BootstrapEntry { range: IPRange; servers: string[] }
const bootstrapCache = new Map<4 | 6, { fetchedAt: number; entries: BootstrapEntry[] }>();

/** For tests: forget the cached bootstrap registries. */
export function clearRdapBootstrapCache(): void {
  bootstrapCache.clear();
}

async function fetchJSON(url: string, accept: string): Promise<unknown> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), RDAP_FETCH_TIMEOUT_MS);
  try {
    const response = await fetch(url, { headers: { "Accept": accept }, signal: controller.signal });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return await response.json();
  } finally {
    clearTimeout(timeoutId);
  }
}

/** The IANA RDAP bootstrap registry for one IP version (RFC 9224), cached for a day. */
async function bootstrapFor(version: 4 | 6): Promise<BootstrapEntry[]> {
  const cached = bootstrapCache.get(version);
  if (cached && Date.now() - cached.fetchedAt < BOOTSTRAP_TTL_MS) return cached.entries;
  const data = await fetchJSON(IANA_RDAP_BOOTSTRAP[version], "application/json") as { services?: unknown };
  if (!Array.isArray(data?.services)) throw new Error("bootstrap registry has no services");
  const entries: BootstrapEntry[] = [];
  for (const service of data.services) {
    if (!Array.isArray(service) || !Array.isArray(service[0]) || !Array.isArray(service[1])) continue;
    const servers = service[1].filter((u: unknown): u is string => typeof u === "string" && u.startsWith("https://"));
    if (servers.length === 0) continue;
    for (const cidr of service[0]) {
      try {
        entries.push({ range: parseCIDR(String(cidr)), servers });
      } catch {
        // skip an entry we can't parse
      }
    }
  }
  bootstrapCache.set(version, { fetchedAt: Date.now(), entries });
  return entries;
}

/**
 * The RDAP servers to ask about a range: the registry IANA's bootstrap names
 * for it (the most specific entry covering the whole range), or, if the
 * bootstrap is unavailable or doesn't cover it, each RIR in turn.
 */
async function rdapServersFor(range: IPRange): Promise<string[]> {
  try {
    const covering = (await bootstrapFor(range.version))
      .filter(e => rangeCovers(e.range, range))
      .sort((a, b) => b.range.prefixLength - a.range.prefixLength);
    if (covering.length > 0) return covering[0].servers;
  } catch {
    // fall through to the fixed list
  }
  return FALLBACK_RDAP_SERVERS;
}

async function queryRDAPWithProof(range: IPRange): Promise<RDAPProof> {
  // RFC 9082 §3.1.1: query by CIDR so the registry returns the most specific
  // network that contains the ENTIRE constrained range, not just its first
  // address.
  for (const base of await rdapServersFor(range)) {
    const url = `${base.endsWith("/") ? base : base + "/"}ip/${range.cidr}`;
    try {
      const queryTimestamp = new Date().toISOString();
      const rdapData = await fetchJSON(url, "application/rdap+json");
      const host = new URL(url).host;
      return {
        ip: range.cidr,
        rdapServer: RIR_NAMES[host] ?? host,
        queryTimestamp,
        responseHash: await computeHash(JSON.stringify(rdapData)),
        matchLocation: 'not_found',
        fullResponse: rdapData
      };
    } catch {
      continue;
    }
  }

  throw new Error("Could not query RDAP for IP range from any RIR");
}

/**
 * Verify control of an IP range via its RDAP registration.
 *
 * Passes only if:
 *   1. the RDAP response is an "ip network" object of the same IP version,
 *   2. that network's [startAddress, endAddress] covers the WHOLE
 *      constrained range (a /24 holder must not be able to vouch for a /8), and
 *   3. the expected hash appears in that network object's OWN remarks.
 *
 * Server-wide `notices` and nested entities are deliberately not searched:
 * notices are registry boilerplate, and entity remarks/vCards can belong to
 * contacts shared across many networks.
 */
export async function verifyWHOIS(
  ipRange: string,
  expectedHash: string
): Promise<VerificationResult & { rdapProof?: RDAPProof }> {
  let range: IPRange;
  try {
    // A bare address (legacy callers) is treated as a single-host range.
    range = parseCIDR(ipRange.includes('/') ? ipRange : `${ipRange}/${ipRange.includes(':') ? 128 : 32}`);
  } catch (e) {
    return {
      success: false,
      ip: ipRange,
      expectedHash,
      error: `Invalid IP range: ${errorMessage(e)}`
    };
  }

  try {
    const proof = await queryRDAPWithProof(range);
    const rdapData = proof.fullResponse;
    const hashLower = expectedHash.toLowerCase();
    const fail = (error: string) => ({
      success: false,
      ip: range.cidr,
      expectedHash,
      error,
      rdapProof: proof
    });

    if (!rdapData || typeof rdapData !== 'object' || rdapData.objectClassName !== 'ip network') {
      return fail(`RDAP response from ${proof.rdapServer} is not an "ip network" object`);
    }

    let network: { version: 4 | 6; start: bigint; end: bigint };
    try {
      const start = parseIP(String(rdapData.startAddress));
      const end = parseIP(String(rdapData.endAddress));
      if (start.version !== end.version || start.value > end.value) {
        throw new Error('inconsistent startAddress/endAddress');
      }
      network = { version: start.version, start: start.value, end: end.value };
    } catch (e) {
      return fail(`RDAP network from ${proof.rdapServer} has no valid address range: ${errorMessage(e)}`);
    }

    proof.networkStartAddress = formatIP(network.version, network.start);
    proof.networkEndAddress = formatIP(network.version, network.end);
    proof.networkHandle = typeof rdapData.handle === 'string' ? rdapData.handle : undefined;

    if (!rangeCovers(network, range)) {
      return fail(
        `RDAP network ${proof.networkHandle ?? ''} (${proof.networkStartAddress} - ${proof.networkEndAddress}) ` +
        `does not cover the entire constrained range ${range.cidr}. ` +
        `The hash must be published on a registration covering the whole range.`
      );
    }

    if (Array.isArray(rdapData.remarks)) {
      for (const remark of rdapData.remarks) {
        if (!Array.isArray(remark?.description)) continue;
        for (const desc of remark.description) {
          if (typeof desc !== 'string') continue;
          if (desc.toLowerCase().includes(hashLower)) {
            proof.matchLocation = 'remarks';
            proof.matchedText = desc;
            return {
              success: true,
              ip: range.cidr,
              expectedHash,
              foundHash: expectedHash,
              rdapProof: proof
            };
          }
        }
      }
    }

    return fail(
      `CA hash not found in the remarks of RDAP network ${proof.networkHandle ?? range.cidr}. ` +
      `RDAP server: ${proof.rdapServer}`
    );
  } catch (e) {
    return {
      success: false,
      ip: range.cidr,
      expectedHash,
      error: `RDAP query failed: ${errorMessage(e)}`
    };
  }
}
