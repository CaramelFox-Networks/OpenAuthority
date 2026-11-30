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

import { VerificationResult, ResolverResult, RDAPProof, DnssecChainEntry, DnssecStatus } from "./types";
import { IPRange, parseCIDR, parseIP, formatIP, rangeCovers } from "./utils/ip";
import { errorMessage } from "./utils/errors";
import { DnssecValidator, dnsRecords, show, T_RRSIG, T_TXT } from "./dnssec";

// Multi-resolver DNS validators.
//
// Only independent public resolvers count toward MIN_RESOLVER_AGREEMENT. The
// operator's own resolver is a witness: it is queried and its answer kept in
// the evidence, but it never decides a check, so the operator can't tip one.
// The monitor enforces the same rule (monitor/oa_monitor.py,
// INDEPENDENT_DOH_HOSTS).
interface DnsResolver { name: string; url: string; witness?: boolean }
export const DNS_RESOLVERS: readonly DnsResolver[] = [
  { name: "Cloudflare", url: "https://cloudflare-dns.com/dns-query" },
  { name: "Google", url: "https://dns.google/dns-query" },
  // Port 443: requests to :5053 timed out from Workers on every check.
  { name: "Quad9", url: "https://dns.quad9.net/dns-query" },
  { name: "CaramelFox", url: "https://root.dns.caramelfox.net/dns-query", witness: true },
];

const MIN_RESOLVER_AGREEMENT = 2;
const TXT_RECORD_PREFIX = "openauthority-ca-sha512=";
const DNS_FETCH_TIMEOUT_MS = 5000;

// ============================================================================
// DNS PARSER HARDENING: Constants & Limits
// ============================================================================

const DNS_LIMITS = {
  MAX_PACKET_SIZE: 4096,
  MAX_QUESTIONS: 4,
  MAX_ANSWERS: 64,
  MAX_LABEL_LENGTH: 63,
  MAX_NAME_LENGTH: 255,
  DNS_HEADER_SIZE: 12,
} as const;

// ============================================================================
// DNS PARSER HARDENING: Error Type
// ============================================================================

class DNSParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DNSParseError';
  }
}

// ============================================================================
// DNS PARSER HARDENING: Bounds Validation Helper
// ============================================================================

// Offsets and counts are always non-negative here: they are built from
// unsigned packet bytes, starting at the end of the fixed header.
function requireBytes(
  offset: number,
  needed: number,
  length: number,
  context: string
): void {
  if (offset + needed > length) {
    throw new DNSParseError(
      `Truncated DNS packet: need ${needed} bytes at offset ${offset}, ` +
      `but only ${length - offset} available (${context})`
    );
  }
}

// ============================================================================
// DNS QUERY BUILDING
// ============================================================================

export function buildDNSQuery(domain: string, recordType: number): { query: Uint8Array; id: number } {
  const parts: number[] = [];

  const bytes = new Uint16Array(1);
  crypto.getRandomValues(bytes);
  const id = bytes[0];
  parts.push((id >> 8) & 0xff, id & 0xff);
  // Flags: RD, plus AD (RFC 6840 §5.7: ask the resolver to report validation)
  parts.push(0x01, 0x20);
  parts.push(0x00, 0x01); // QDCOUNT
  parts.push(0x00, 0x00); // ANCOUNT
  parts.push(0x00, 0x00); // NSCOUNT
  parts.push(0x00, 0x01); // ARCOUNT: the EDNS0 OPT record below

  // The root is the empty name; a trailing dot is allowed.
  const labels = domain.replace(/\.$/, '').split('.').filter(l => l.length > 0);
  for (const label of labels) {
    parts.push(label.length);
    for (const char of label) {
      parts.push(char.charCodeAt(0));
    }
  }
  parts.push(0x00);

  parts.push((recordType >> 8) & 0xff, recordType & 0xff);
  parts.push(0x00, 0x01);

  // EDNS0 OPT (RFC 6891) with the DO bit (RFC 3225), so signed zones return
  // RRSIGs that are kept in the evidence.
  parts.push(0x00);             // root name
  parts.push(0x00, 0x29);       // TYPE OPT
  parts.push(0x10, 0x00);       // UDP payload size 4096
  parts.push(0x00, 0x00, 0x80, 0x00); // ext RCODE 0, version 0, DO=1
  parts.push(0x00, 0x00);       // RDLENGTH 0

  return { query: new Uint8Array(parts), id };
}

// ============================================================================
// DNS PARSER HARDENING: Safe Name Skipping
// ============================================================================

function skipDNSName(data: Uint8Array, offset: number): number {
  let totalLength = 0;

  while (offset < data.length) {
    const len = data[offset];

    if (len === 0) {
      return offset + 1;
    }

    if ((len & 0xc0) === 0xc0) {
      requireBytes(offset, 2, data.length, 'compression pointer');
      return offset + 2;
    }

    if (len > DNS_LIMITS.MAX_LABEL_LENGTH) {
      throw new DNSParseError(
        `Invalid label length ${len} exceeds maximum of ${DNS_LIMITS.MAX_LABEL_LENGTH}`
      );
    }

    requireBytes(offset, len + 1, data.length, 'name label data');

    totalLength += len + 1;
    if (totalLength > DNS_LIMITS.MAX_NAME_LENGTH) {
      throw new DNSParseError(
        `Name length ${totalLength} exceeds maximum of ${DNS_LIMITS.MAX_NAME_LENGTH}`
      );
    }

    // The name-length limit above also bounds this loop.
    offset += len + 1;
  }

  return offset;
}

// ============================================================================
// DNS PARSER HARDENING: Safe TXT Response Parsing
// ============================================================================

interface ParsedTXTResponse { records: string[]; authenticated: boolean; signatures: number }

function parseDNSTXTResponse(data: Uint8Array, expectedId?: number): ParsedTXTResponse {
  const results: string[] = [];
  let signatures = 0;

  if (data.length > DNS_LIMITS.MAX_PACKET_SIZE) {
    throw new DNSParseError(
      `DNS packet size ${data.length} exceeds maximum of ${DNS_LIMITS.MAX_PACKET_SIZE}`
    );
  }

  if (data.length < DNS_LIMITS.DNS_HEADER_SIZE) {
    throw new DNSParseError(
      `Invalid DNS response: too short (${data.length} bytes, minimum ${DNS_LIMITS.DNS_HEADER_SIZE})`
    );
  }

  // Validate transaction ID
  const responseId = (data[0] << 8) | data[1];
  if (expectedId !== undefined && responseId !== expectedId) {
    throw new DNSParseError(
      `DNS transaction ID mismatch: expected ${expectedId}, got ${responseId}`
    );
  }

  const flags = (data[2] << 8) | data[3];

  // Validate QR bit (bit 15) - must be 1 for response
  const isResponse = (flags & 0x8000) !== 0;
  if (!isResponse) {
    throw new DNSParseError('Expected DNS response (QR=1), got query (QR=0)');
  }

  // Validate opcode (bits 11-14) - must be 0 for standard query
  const opcode = (flags >> 11) & 0x0f;
  if (opcode !== 0) {
    throw new DNSParseError(`Unexpected DNS opcode: ${opcode}, expected 0 (QUERY)`);
  }

  // Check TC (truncation) flag (bit 9)
  const isTruncated = (flags & 0x0200) !== 0;
  if (isTruncated) {
    console.warn('DNS response has TC (truncation) flag set');
  }

  const rcode = flags & 0x000f;
  if (rcode !== 0 && rcode !== 3) {
    throw new DNSParseError(`DNS server returned error RCODE: ${rcode}`);
  }

  const qdcount = (data[4] << 8) | data[5];
  const ancount = (data[6] << 8) | data[7];

  if (qdcount > DNS_LIMITS.MAX_QUESTIONS) {
    throw new DNSParseError(
      `Suspicious DNS packet: ${qdcount} questions exceeds limit of ${DNS_LIMITS.MAX_QUESTIONS}`
    );
  }

  if (ancount > DNS_LIMITS.MAX_ANSWERS) {
    throw new DNSParseError(
      `Suspicious DNS packet: ${ancount} answers exceeds limit of ${DNS_LIMITS.MAX_ANSWERS}`
    );
  }

  let offset: number = DNS_LIMITS.DNS_HEADER_SIZE;

  for (let i = 0; i < qdcount; i++) {
    offset = skipDNSName(data, offset);
    requireBytes(offset, 4, data.length, 'question QTYPE/QCLASS');
    offset += 4;
  }

  for (let i = 0; i < ancount; i++) {
    offset = skipDNSName(data, offset);
    requireBytes(offset, 10, data.length, 'resource record header');

    const type = (data[offset] << 8) | data[offset + 1];
    const rdlength = (data[offset + 8] << 8) | data[offset + 9];

    offset += 10;
    requireBytes(offset, rdlength, data.length, 'resource record RDATA');

    if (type === 46) signatures++; // RRSIG
    if (type === 16) {
      const txtValue = parseTXTRdata(data, offset, rdlength);
      if (txtValue) {
        results.push(txtValue);
      }
    }

    offset += rdlength;
  }

  return { records: results, authenticated: (flags & 0x0020) !== 0, signatures };
}

// ============================================================================
// TXT RDATA PARSING
// ============================================================================

function parseTXTRdata(
  data: Uint8Array,
  rdataOffset: number,
  rdlength: number
): string {
  const rdataEnd = rdataOffset + rdlength;
  let txtOffset = rdataOffset;
  const chunks: Uint8Array[] = [];

  requireBytes(rdataOffset, rdlength, data.length, 'TXT RDATA region');

  // Each <character-string> is one length byte (so at most 255) and that
  // many bytes, and must end within the RDATA; the RDATA region itself was
  // bounds-checked above, so the loop ends exactly at rdataEnd.
  while (txtOffset < rdataEnd) {
    const txtLen = data[txtOffset++];

    if (txtOffset + txtLen > rdataEnd) {
      throw new DNSParseError(
        `TXT string length ${txtLen} exceeds remaining RDATA (${rdataEnd - txtOffset} bytes)`
      );
    }

    chunks.push(data.slice(txtOffset, txtOffset + txtLen));
    txtOffset += txtLen;
  }

  // Single decode operation for all chunks
  const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.length;
  }

  return new TextDecoder("utf-8", { fatal: false, ignoreBOM: false }).decode(combined);
}

// ============================================================================
// DNS RESOLVER QUERYING
// ============================================================================

async function querySingleResolver(
  resolverUrl: string,
  domain: string,
  recordType: number = 16
): Promise<{ records: string[]; responseTime: number; response: string; url: string; authenticated: boolean; signatures: number }> {
  const { query, id } = buildDNSQuery(domain, recordType);

  const queryBase64 = btoa(String.fromCharCode(...query))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

  const url = `${resolverUrl}?dns=${queryBase64}`;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), DNS_FETCH_TIMEOUT_MS);

  const startTime = Date.now();
  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: { 'Accept': 'application/dns-message' },
      signal: controller.signal
    });
    const responseTime = Date.now() - startTime;

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const buffer = await response.arrayBuffer();
    const data = new Uint8Array(buffer);

    const parsed = parseDNSTXTResponse(data, id);

    return {
      records: parsed.records,
      responseTime,
      response: btoa(String.fromCharCode(...data)),
      url,
      authenticated: parsed.authenticated,
      signatures: parsed.signatures
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

async function queryDNSTXTMultiResolver(domain: string): Promise<{
  records: string[];
  resolverResults: ResolverResult[];
}> {
  const resolverResults: ResolverResult[] = [];
  const allRecords: Map<string, number> = new Map();

  const queries = DNS_RESOLVERS.map(async (resolver) => {
    try {
      const result = await querySingleResolver(resolver.url, domain);

      resolverResults.push({
        resolver: resolver.name,
        success: true,
        records: result.records,
        responseTime: result.responseTime,
        query: domain,
        url: result.url,
        response: result.response,
        authenticated: result.authenticated,
        signatures: result.signatures,
        ...(resolver.witness ? { witness: true } : {})
      });

      // Witnesses don't vote. Each other resolver gets at most one vote per
      // distinct record; without this, a single resolver returning the same
      // TXT record twice would satisfy MIN_RESOLVER_AGREEMENT on its own.
      if (!resolver.witness) {
        for (const record of new Set(result.records)) {
          allRecords.set(record, (allRecords.get(record) || 0) + 1);
        }
      }
    } catch (e) {
      resolverResults.push({
        resolver: resolver.name,
        success: false,
        query: domain,
        error: errorMessage(e),
        ...(resolver.witness ? { witness: true } : {})
      });
    }
  });

  await Promise.all(queries);

  const agreedRecords = Array.from(allRecords.entries())
    .filter(([_, count]) => count >= MIN_RESOLVER_AGREEMENT)
    .map(([record, _]) => record);

  return { records: agreedRecords, resolverResults };
}

function recordMatches(record: string, expectedHash: string): boolean {
  if (!record.startsWith(TXT_RECORD_PREFIX)) return false;
  const found = record.substring(TXT_RECORD_PREFIX.length).replace(/\s+/g, '').toLowerCase();
  return found === expectedHash.toLowerCase();
}

/**
 * Look for `openauthority-ca-sha512=<hash>` at `_openauthority.<domain>`, then
 * at the apex. A record counts only if MIN_RESOLVER_AGREEMENT independent
 * resolvers return it (witnesses are recorded but don't count).
 * Every resolver's raw response is returned in resolverResults, so callers can
 * keep it as evidence.
 */
export async function verifyDNSTXT(
  domain: string,
  expectedHash: string
): Promise<VerificationResult> {
  const all: ResolverResult[] = [];
  try {
    const txtRecordDomain = `_openauthority.${domain}`;
    console.log(`[Verify] Checking domain: ${txtRecordDomain} with multi-resolver validation`);

    const label = await queryDNSTXTMultiResolver(txtRecordDomain);
    all.push(...label.resolverResults);

    const successfulResolvers = label.resolverResults.filter(r => r.success && !r.witness).length;
    console.log(`[Verify] Found ${label.records.length} agreed TXT records from ${successfulResolvers} resolvers`);
    if (successfulResolvers < MIN_RESOLVER_AGREEMENT) {
      return {
        success: false, domain, expectedHash,
        error: `Insufficient independent resolver responses: ${successfulResolvers}/${MIN_RESOLVER_AGREEMENT} required`,
        resolverResults: all
      };
    }
    if (label.records.some(r => recordMatches(r, expectedHash))) {
      return withDnssec({ success: true, domain, expectedHash, foundHash: expectedHash.toLowerCase(), resolverResults: all },
                        await assessDnssec(txtRecordDomain, label.resolverResults, expectedHash));
    }

    const apex = await queryDNSTXTMultiResolver(domain);
    all.push(...apex.resolverResults);
    if (apex.records.some(r => recordMatches(r, expectedHash))) {
      return withDnssec({ success: true, domain, expectedHash, foundHash: expectedHash.toLowerCase(), resolverResults: all },
                        await assessDnssec(domain, apex.resolverResults, expectedHash));
    }

    return {
      success: false, domain, expectedHash,
      error: `No matching TXT record found across ${successfulResolvers} independent resolvers. Expected: ${TXT_RECORD_PREFIX}${expectedHash}`,
      resolverResults: all
    };
  } catch (e) {
    return {
      success: false, domain, expectedHash,
      error: `DNS query failed: ${errorMessage(e)}`,
      resolverResults: all
    };
  }
}

// ============================================================================
// DNSSEC CHAIN CAPTURE
// ============================================================================
//
// When a matching TXT answer carries RRSIGs, record the DNSKEY and DS answers
// for every name from the queried one up to the root, as they were at check
// time. They are signed data, so any resolver will do and none is trusted:
// a monitor validates the whole chain offline against the root trust anchor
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
//     the chain: the signatures were stripped, and the check fails;
//   * otherwise the zone is unsigned, and resolver agreement is all there is.
// Signatures only in algorithms WebCrypto lacks (Ed448) aren't checked
// (RFC 4035 §5.2 treats them as unsigned). The chain is recorded in the
// evidence whenever the zone is signed, so the monitor can check again.

async function assessDnssec(
  qname: string, results: ResolverResult[], expectedHash: string
): Promise<{ dnssec: DnssecStatus; dnssecChain?: DnssecChainEntry[] }> {
  const chain = await captureDnssecChain(qname);
  const chainMessages = chain.filter(e => e.response).map(e => base64Bytes(e.response!));
  const at = Math.floor(Date.now() / 1000);
  const name = qname.toLowerCase().replace(/\.$/, "");

  // Independent resolvers' answers that hold the record and carry RRSIGs for it
  const signed: Uint8Array[] = [];
  for (const r of results) {
    // (a successful result always has records)
    if (!r.success || r.witness || !r.response || !r.records!.some(x => recordMatches(x, expectedHash))) continue;
    try {
      const raw = base64Bytes(r.response);
      if (dnsRecords(raw).some(rr => rr.type === T_RRSIG && rr.name === name)) signed.push(raw);
    } catch {
      // unparseable: not usable as a signed answer
    }
  }

  // The deepest zone holding the name whose keys validate from the root: then
  // its answers must validate too, whatever signatures they carry.
  let zone: string | null = null;
  try {
    zone = await new DnssecValidator(chainMessages, at).signedZoneOf(name);
  } catch {
    // an unparseable chain proves nothing either way
  }

  if (signed.length > 0) {
    const reasons: string[] = [];
    let checkable = false;
    for (const answer of signed) {
      try {
        const v = new DnssecValidator([answer, ...chainMessages], at);
        if (!v.hasSupportedSignature(name, T_TXT)) continue;
        checkable = true;
        const signer = await v.validate(name, T_TXT);
        return { dnssec: { status: "proven", detail: `${name} signed by ${show(signer)}` }, dnssecChain: chain };
      } catch (e) {
        checkable = true;      // malformed signatures count as failing ones, never as "unsupported"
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
  return { dnssec: { status: "unsigned" } };
}

/** A matching record only passes if DNSSEC doesn't contradict it. */
function withDnssec(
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

export function extractBaseDomain(dnsName: string): string {
  return dnsName.replace(/^\*?\.?/, '');
}

