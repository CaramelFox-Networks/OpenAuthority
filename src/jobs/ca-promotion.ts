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

import { Env, CertificateAuthority } from "../types";
import { PROBATIONARY_PERIOD_DAYS, MIN_SUCCESSFUL_VERIFICATIONS, PROBATIONARY_CHECK_HOURS } from "../config";
import { appendAuditEntries } from "../services";
import { LogEntryRow, STATUS_EVENTS, probationStartEntry } from "../trust/log-eligibility";
import { lineage } from "../trust/release";
import { forEachCA } from "./each-ca";

export async function promoteEligibleCertificates(env: Env): Promise<void> {
  const now = new Date();

  const candidates = await env.DB.prepare(`
    SELECT *
    FROM certificate_authorities
    WHERE status = 'probationary' AND superseded_by IS NULL
      AND successful_verification_count >= ?
      AND COALESCE(consecutive_failures, 0) = 0
  `)
  .bind(MIN_SUCCESSFUL_VERIFICATIONS)
  .all<CertificateAuthority>();

  await forEachCA("Promotion", candidates.results, async cert => {
    // Probation runs as the log eligibility rules measure it, over the CA's
    // whole history: from its first enrollment, or from the latest restart
    // (a reissue while still probationary, or a reinstatement after a
    // revocation for failed checks)
    const ids = await lineage(env.DB, cert.id);
    const events = await env.DB.prepare(`
      SELECT ca_id, check_type, details, checked_at, tree_position FROM verification_log
      WHERE ca_id IN (SELECT value FROM json_each(?))
        AND check_type IN (${STATUS_EVENTS.map(() => '?').join(', ')})
      ORDER BY tree_position ASC
    `).bind(JSON.stringify(ids), ...STATUS_EVENTS).all<LogEntryRow>();
    const probationStart = new Date(probationStartEntry(events.results)?.checked_at ?? cert.created_at).getTime();
    const probationEndDate = new Date(probationStart + PROBATIONARY_PERIOD_DAYS * 24 * 60 * 60 * 1000);

    // Only promote a CA whose latest check succeeded recently: no outstanding
    // failures (filtered above) and checked within two probationary intervals.
    const lastCheck = new Date(cert.last_check_at).getTime();
    const recentlyChecked = now.getTime() - lastCheck <= 2 * PROBATIONARY_CHECK_HOURS * 3600_000;

    if (now >= probationEndDate && recentlyChecked) {
      // The new status and its log entry in one batch, unless the CA changed since it was read
      await appendAuditEntries(env, async () => {
        const still = await env.DB.prepare(`
          SELECT id FROM certificate_authorities
          WHERE id = ? AND status = 'probationary' AND superseded_by IS NULL
            AND successful_verification_count >= ? AND COALESCE(consecutive_failures, 0) = 0
        `).bind(cert.id, MIN_SUCCESSFUL_VERIFICATIONS).first();
        if (!still) return null;
        return {
          statements: [env.DB.prepare("UPDATE certificate_authorities SET status = 'active' WHERE id = ?").bind(cert.id)],
          entries: [{
            caId: cert.id, checkType: 'certificate_promoted', target: cert.subject, success: true,
            details: `Certificate promoted from probationary to active after ${cert.successful_verification_count} successful verifications over ${PROBATIONARY_PERIOD_DAYS} days`
          }]
        };
      });
    }
  });
}
