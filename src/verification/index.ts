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

// Domain and IP verification, split by concern:
//   dns-wire.ts      DNS wire format (queries, a bounds-checked TXT parser)
//   doh.ts           DNS-over-HTTPS queries to several resolvers
//   dnssec-check.ts  DNSSEC chain capture and validation at check time
//   dns-txt.ts       the DNS check (verifyDNSTXT)
//   rdap.ts          the IP check (verifyWHOIS), via the IANA RDAP bootstrap

export { buildDNSQuery } from "./dns-wire";
export { DNS_RESOLVERS } from "./doh";
export { dnssecChainNames, captureDnssecChain } from "./dnssec-check";
export { verifyDNSTXT, extractBaseDomain, TXT_RECORD_PREFIX } from "./dns-txt";
export { verifyWHOIS, clearRdapBootstrapCache } from "./rdap";
