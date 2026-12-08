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
import { createAuditLogEntry } from "../services";
import { LogEntryRow, STATUS_EVENTS, probationStartEntry } from "../trust/log-eligibility";
import { lineage } from "../trust/release";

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

  for (const cert of candidates.results) {
    // Probation runs as the log eligibility rules measure it, over the CA's
    // whole history: from its first enrollment, or from the latest restart
    // (a reissue while still probationary, or a reinstatement after a
    // revocation for failed checks)
    const ids = await lineage(env.DB, cert.id);
    const events = await env.DB.prepare(`
      SELECT ca_id, check_type, details, checked_at, tree_position FROM verification_log
      WHERE ca_id IN (${ids.map(() => '?').join(', ')})
        AND check_type IN (${STATUS_EVENTS.map(() => '?').join(', ')})
      ORDER BY tree_position ASC
    `).bind(...ids, ...STATUS_EVENTS).all<LogEntryRow>();
    const probationStart = new Date(probationStartEntry(events.results)?.checked_at ?? cert.created_at).getTime();
    const probationEndDate = new Date(probationStart + PROBATIONARY_PERIOD_DAYS * 24 * 60 * 60 * 1000);

    // Only promote a CA whose latest check succeeded recently: no outstanding
    // failures (filtered above) and checked within two probationary intervals.
    const lastCheck = new Date(cert.last_check_at).getTime();
    const recentlyChecked = now.getTime() - lastCheck <= 2 * PROBATIONARY_CHECK_HOURS * 3600_000;

    if (now >= probationEndDate && recentlyChecked) {
      await env.DB.prepare(`
        UPDATE certificate_authorities
        SET status = 'active'
        WHERE id = ?
      `)
      .bind(cert.id)
      .run();

      await createAuditLogEntry(
        env,
        cert.id,
        'certificate_promoted',
        cert.subject,
        true,
        `Certificate promoted from probationary to active after ${cert.successful_verification_count} successful verifications over ${PROBATIONARY_PERIOD_DAYS} days`
      );
    }
  }
}