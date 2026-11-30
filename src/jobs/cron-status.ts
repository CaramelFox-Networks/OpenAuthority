/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { Env } from "../types";
import { ensureSchema } from "../db/schema";
import { errorMessage } from "../utils/errors";
import { sendCronAlert } from "../notifications";
import { CHECKPOINT_INTERVAL_HOURS } from "../config/constants";

// ============================================================
// CRON STEP STATUS
// ============================================================
//
// Each cron step's outcome is kept in cron_status, shown (without the error
// text) at /api/health, and posted to Discord when a step starts failing or
// recovers, so a broken step doesn't go unnoticed in the logs.

export interface CronStepStatus {
  step: string;
  last_run_at: string;
  last_success_at: string | null;
  last_error: string | null;
  consecutive_failures: number;
}

/** Record one step's outcome and alert on a change. Never throws. */
export async function recordStep(env: Env, step: string, error?: unknown): Promise<void> {
  try {
    await ensureSchema(env);
    const now = new Date().toISOString();
    const previous = await env.DB.prepare("SELECT consecutive_failures FROM cron_status WHERE step = ?")
      .bind(step).first<{ consecutive_failures: number }>();
    const before = previous?.consecutive_failures ?? 0;
    const failed = error !== undefined;
    const message = failed ? errorMessage(error).slice(0, 500) : null;
    await env.DB.prepare(`
      INSERT INTO cron_status (step, last_run_at, last_success_at, last_error, consecutive_failures)
      VALUES (?1, ?2, ?3, ?4, ?5)
      ON CONFLICT(step) DO UPDATE SET
        last_run_at = excluded.last_run_at,
        last_success_at = COALESCE(excluded.last_success_at, cron_status.last_success_at),
        last_error = COALESCE(excluded.last_error, cron_status.last_error),
        consecutive_failures = excluded.consecutive_failures
    `).bind(step, now, failed ? null : now, message, failed ? before + 1 : 0).run();

    if (failed && before === 0) await sendCronAlert(env, step, "failed", message!);
    if (!failed && before > 0) await sendCronAlert(env, step, "recovered", `after ${before} failed run(s)`);
  } catch (e) {
    console.error(`Could not record the status of cron step "${step}":`, e);
  }
}

/** Every step's latest status, for /api/health. */
export async function cronStatus(env: Env): Promise<CronStepStatus[]> {
  await ensureSchema(env);
  const { results } = await env.DB.prepare("SELECT * FROM cron_status ORDER BY step").all<CronStepStatus>();
  return results;
}

/** Entries older than this that no checkpoint covers mean checkpointing is stuck. */
export const CHECKPOINT_STALE_HOURS = CHECKPOINT_INTERVAL_HOURS + 1;

/**
 * Fails when log entries have waited longer than CHECKPOINT_STALE_HOURS for a
 * checkpoint: they are in no signed, anchored checkpoint and no release.
 */
export async function checkCheckpointFreshness(env: Env, now = new Date()): Promise<void> {
  const row = await env.DB.prepare(`
    SELECT MIN(checked_at) AS oldest FROM verification_log
    WHERE leaf_hash IS NOT NULL
      AND tree_position >= COALESCE((SELECT tree_size FROM transparency_checkpoints ORDER BY id DESC LIMIT 1), 0)
  `).first<{ oldest: string | null }>();
  if (!row?.oldest) return;
  const hours = (now.getTime() - Date.parse(row.oldest)) / 3600_000;
  if (hours > CHECKPOINT_STALE_HOURS) {
    throw new Error(`log entries have waited ${hours.toFixed(1)} hours for a checkpoint`);
  }
}
