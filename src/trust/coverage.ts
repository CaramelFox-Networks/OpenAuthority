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

import { certificateProfile } from "../certificate";
import { parseCIDR } from "../utils/ip";
import { validateDomainStrict } from "../utils/domain";
import { extractBaseDomain } from "../verification/dns-txt";
import { checksPresentCertificate, identityEntry, isSuccess, type LogEntryRow } from "./log-eligibility";

/**
 * Rule 8 (docs/PROTOCOL.md §9.2): why the certificate may issue for a DNS name
 * or IP range that has not passed a check since the log entry that named the
 * certificate (its last certificate_added or certificate_reenrolled), or null.
 *
 * `entries` is the CA's history, or a release's evidence. The service checks
 * every permitted name before it logs a certificate, so this should always
 * hold; it is checked again here because the client and the monitor refuse a
 * release in which it doesn't. That each check is recent enough is rule 5.
 */
export function coverageProblem(
  pem: string,
  entries: ReadonlyArray<Pick<LogEntryRow, "ca_id" | "check_type" | "target" | "success" | "tree_position">>
): string | null {
  const { constraints, constraintProblem } = certificateProfile(pem);
  if (!constraints) return constraintProblem;

  const identity = identityEntry(entries);
  const domains = new Set<string>();
  const ranges = new Set<string>();
  for (const e of entries) {
    if (!isSuccess(e) || (identity && !checksPresentCertificate(e, identity))) continue;
    if (e.check_type === "dns") domains.add(e.target);
    if (e.check_type === "whois") ranges.add(canonicalRange(e.target));
  }
  for (const name of constraints.permittedDNS) {
    const checked = validateDomainStrict(extractBaseDomain(name));
    if (!checked.isValid || !domains.has(checked.normalized)) return `permitted DNS name ${name} has not passed a check`;
  }
  for (const range of constraints.permittedIP) {
    if (!ranges.has(range)) return `permitted IP range ${range} has not passed a check`;
  }
  return null;
}

/** A logged range in the form parseNameConstraints gives, or as it stands if it isn't one. */
function canonicalRange(target: string): string {
  try {
    return parseCIDR(target).cidr;
  } catch {
    return target;
  }
}
