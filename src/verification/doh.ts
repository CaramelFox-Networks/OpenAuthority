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

// DNS-over-HTTPS (RFC 8484) queries to several public resolvers.

import { ResolverResult } from "../types";
import { errorMessage } from "../utils/errors";
import { buildDNSQuery, DNSRcodeError, parseDNSTXTResponse, RCODE_SERVFAIL } from "./dns-wire";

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

export const MIN_RESOLVER_AGREEMENT = 2;
const DNS_FETCH_TIMEOUT_MS = 5000;

// Retries. A resolver that answers SERVFAIL, times out, can't be reached or
// answers HTTP 429 or 5xx is asked again, after 250 ms and then 1 s; a third
// failure is the result. A wrong record, NXDOMAIN, an unparseable response or
// any other RCODE is an answer and isn't retried. Worst case per resolver:
// three 5 s timeouts plus 1.25 s of waiting.
export const DNS_RETRY = {
  maxAttempts: 3,
  delaysMs: [250, 1000] as readonly number[],
  sleep: (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms)),
};

/** An HTTP status from a DoH endpoint. */
class DoHHttpError extends Error {
  constructor(readonly status: number) {
    super(`HTTP ${status}`);
    this.name = "DoHHttpError";
  }
}

/** Whether a failed query is worth asking again: a transient failure rather than an answer. */
export function isRetryableDNSError(e: unknown): boolean {
  if (e instanceof DNSRcodeError) return e.rcode === RCODE_SERVFAIL;
  if (e instanceof DoHHttpError) return e.status === 429 || e.status >= 500;
  // Timeouts (AbortError) and network failures (TypeError from fetch)
  return e instanceof Error && (e.name === "AbortError" || e.name === "TypeError");
}

export interface DoHAnswer {
  records: string[];
  responseTime: number;
  response: string;
  url: string;
  authenticated: boolean;
  signatures: number;
  /** Queries sent, retries included */
  attempts: number;
}

/** Thrown after the last attempt; `attempts` says how many were made. */
export class DoHQueryError extends Error {
  constructor(readonly cause: unknown, readonly attempts: number) {
    super(attempts > 1 ? `${errorMessage(cause)} (after ${attempts} attempts)` : errorMessage(cause));
    this.name = "DoHQueryError";
  }
}

// ============================================================================
// DNS RESOLVER QUERYING
// ============================================================================

/**
 * One DoH query, retried with backoff on transient failures (DNS_RETRY).
 * Throws a DoHQueryError naming the last failure and the number of attempts.
 */
export async function querySingleResolver(
  resolverUrl: string,
  domain: string,
  recordType: number = 16
): Promise<DoHAnswer> {
  for (let attempt = 1; ; attempt++) {
    try {
      return { ...await queryOnce(resolverUrl, domain, recordType), attempts: attempt };
    } catch (e) {
      if (attempt >= DNS_RETRY.maxAttempts || !isRetryableDNSError(e)) throw new DoHQueryError(e, attempt);
      await DNS_RETRY.sleep(DNS_RETRY.delaysMs[Math.min(attempt - 1, DNS_RETRY.delaysMs.length - 1)]);
    }
  }
}

async function queryOnce(
  resolverUrl: string,
  domain: string,
  recordType: number
): Promise<Omit<DoHAnswer, "attempts">> {
  // A fresh ID each attempt, so a late answer to an earlier one can't be taken for this one
  const { query, id, question } = buildDNSQuery(domain, recordType);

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
      throw new DoHHttpError(response.status);
    }

    const buffer = await response.arrayBuffer();
    const data = new Uint8Array(buffer);

    const parsed = parseDNSTXTResponse(data, id, question);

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

export async function queryDNSTXTMultiResolver(domain: string): Promise<{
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
        ...(result.attempts > 1 ? { attempts: result.attempts } : {}),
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
        ...(e instanceof DoHQueryError && e.attempts > 1 ? { attempts: e.attempts } : {}),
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
