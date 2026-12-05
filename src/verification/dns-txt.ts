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

// The DNS check: a CA's TXT record, agreed by independent resolvers and, for a
// signed zone, proven by DNSSEC.

import { VerificationResult, ResolverResult } from "../types";
import { errorMessage } from "../utils/errors";
import { MIN_RESOLVER_AGREEMENT, queryDNSTXTMultiResolver } from "./doh";
import { assessDnssec, withDnssec } from "./dnssec-check";

export const TXT_RECORD_PREFIX = "openauthority-ca-sha512=";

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
                        await assessDnssec(txtRecordDomain, label.resolverResults, r => recordMatches(r, expectedHash)));
    }

    const apex = await queryDNSTXTMultiResolver(domain);
    all.push(...apex.resolverResults);
    if (apex.records.some(r => recordMatches(r, expectedHash))) {
      return withDnssec({ success: true, domain, expectedHash, foundHash: expectedHash.toLowerCase(), resolverResults: all },
                        await assessDnssec(domain, apex.resolverResults, r => recordMatches(r, expectedHash)));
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

export function extractBaseDomain(dnsName: string): string {
  return dnsName.replace(/^\*?\.?/, '');
}
