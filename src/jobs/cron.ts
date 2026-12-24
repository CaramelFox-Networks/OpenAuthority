/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { Env } from "../types";
import { backfillConsistencyProofs } from "./backfill-consistency-proofs";
import { promoteEligibleCertificates } from "./ca-promotion";
import { runCheckpointMaintenance, runAnchorRetry } from "./checkpoints";
import { runValidator, checkOverdueChecks } from "./validator";
import { reevaluateStoredConstraints } from "./reevaluate-constraints";
import { publishLatestRelease } from "../trust/release";
import { pruneRateLimits } from "../utils/rate-limit";
import { ensureSchema } from "../db/schema";
import { runBackup } from "./backup";
import { runTlogMirror } from "./tlog-mirror";
import { recordStep, checkCheckpointFreshness } from "./cron-status";

// ============================================================
// SCHEDULES
// ============================================================
//
// The steps run on three schedules (wrangler.toml [triggers]), set apart so
// they never fire together:
//
//   - every 30 minutes, the log: check the CAs that are due, checkpoint new
//     entries, anchor, release and mirror them. Each is a no-op when there is
//     nothing to do, and new entries reach a checkpoint and a release within
//     CHECKPOINT_INTERVAL_HOURS.
//   - hourly at :15, housekeeping: re-derive stored constraints, then promote
//     (in that order, so nothing is promoted on stale constraints), prune
//     rate-limit counters, and the daily backup (which carries on where an
//     earlier run stopped, and is one bucket lookup once the day is done).
//   - every 6 hours at :45: backfill consistency proofs. createCheckpoint
//     stores each checkpoint's proof, so this only has work after a format
//     change, but it reads every checkpoint.
//
// A run whose cron isn't one of these (a manual trigger, an old config) runs
// every step, as a single schedule did before.

export type Schedule = "log" | "hourly" | "six-hourly";

/** wrangler.toml's crons, and what each runs. A test keeps the two in step. */
export const SCHEDULES: Record<string, Schedule> = {
  "*/30 * * * *": "log",
  "15 * * * *": "hourly",
  "45 */6 * * *": "six-hourly"
};

/**
 * Run the steps for the cron that fired (event.cron), or every step when it is
 * not one of SCHEDULES or not given.
 */
export async function runCron(env: Env, cron?: string): Promise<void> {
  const schedule = cron !== undefined ? SCHEDULES[cron] : undefined;
  const runs = (s: Schedule) => schedule === undefined || schedule === s;
  console.log(`Executing cron tasks (${schedule ?? "all steps"})...`);
  try {
    await ensureSchema(env);   // tables and columns the steps below read
  } catch (e) {
    console.error("Could not update the schema:", e);
  }

  /**
   * Run one step. A failure is logged and does not stop the remaining steps;
   * each outcome is recorded, and a step that starts failing or recovers is
   * posted to Discord.
   */
  async function step(name: string, fn: () => Promise<unknown>): Promise<boolean> {
    try {
      await fn();
      await recordStep(env, name);
      return true;
    } catch (e) {
      console.error(`Cron step "${name}" failed:`, e);
      await recordStep(env, name, e);
      return false;
    }
  }

  if (runs("hourly")) {
    // Re-derive name constraints from each stored certificate and fail closed
    // on any mismatch, before anything can be promoted on stale constraints.
    await step("reevaluate constraints", () => reevaluateStoredConstraints(env));

    // Promote CAs that completed probation (released by the next log run).
    await step("promote", () => promoteEligibleCertificates(env));
  }

  if (runs("log")) {
    // Re-verify DNS / RDAP for CAs that are due.
    await step("validate", () => runValidator(env));

    // Alert if a CA's check is long overdue: earlier runs queued it and it never completed.
    await step("overdue checks", () => checkOverdueChecks(env));

    // Checkpoint everything logged above (sign, anchor in Rekor, timestamp).
    await step("checkpoint", () => runCheckpointMaintenance(env));

    // Retry anchors that failed earlier (Rekor or the timestamp service was down).
    await step("retry anchors", () => runAnchorRetry(env));

    // Publish the trust store release for the latest checkpoint.
    await step("publish release", () => publishLatestRelease(env));

    // Publish the log to the static tlog mirror, up to the latest checkpoint (if TLOG_BUCKET is bound).
    await step("tlog mirror", () => runTlogMirror(env));

    // Alert if log entries have waited too long for a checkpoint.
    await step("checkpoint freshness", () => checkCheckpointFreshness(env));
  }

  if (runs("six-hourly")) {
    // Fill in / regenerate consistency proofs between checkpoints.
    await step("backfill consistency proofs", () => backfillConsistencyProofs(env));
  }

  if (runs("hourly")) {
    // Drop upload rate-limit counters from windows that have ended.
    await step("prune rate limits", () => pruneRateLimits(env));

    // Export every table to the private backup bucket, once a day (if BACKUP_BUCKET is bound).
    await step("backup", () => runBackup(env));
  }

  console.log("Cron tasks finished...");
}
