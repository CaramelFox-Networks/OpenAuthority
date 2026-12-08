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
import { REVERIFIED_PREFIX } from "../trust/log-eligibility";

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
    // Probation runs from enrollment, or starts over when a CA revoked for
    // failed checks is reinstated by passing them again on re-upload.
    const reverified = await env.DB.prepare(`
      SELECT MAX(checked_at) AS at FROM verification_log
      WHERE ca_id = ? AND check_type = 'certificate_reinstated' AND details LIKE ?
    `).bind(cert.id, `${REVERIFIED_PREFIX}%`).first<{ at: string | null }>();
    const probationStart = Math.max(
      new Date(cert.created_at).getTime(),
      reverified?.at ? new Date(reverified.at).getTime() : 0
    );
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