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
import { runValidator } from "./validator";
import { reevaluateStoredConstraints } from "./reevaluate-constraints";
import { publishLatestRelease } from "../trust/release";
import { pruneRateLimits } from "../utils/rate-limit";
import { ensureSchema } from "../db/schema";
import { runBackup } from "./backup";
import { runTlogMirror } from "./tlog-mirror";
import { recordStep, checkCheckpointFreshness } from "./cron-status";

export async function runCron(env: Env): Promise<void> {
  console.log("Executing cron tasks...");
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

  // 1. Re-derive name constraints from each stored certificate and fail closed
  //    on any mismatch, before anything can be promoted on stale constraints.
  await step("reevaluate constraints", () => reevaluateStoredConstraints(env));

  // 2. Promote CAs that completed probation.
  await step("promote", () => promoteEligibleCertificates(env));

  // 3. Re-verify DNS / RDAP for CAs that are due.
  await step("validate", () => runValidator(env));

  // 4. Checkpoint everything logged above (sign, anchor in Rekor, timestamp).
  await step("checkpoint", () => runCheckpointMaintenance(env));

  // 4b. Retry anchors that failed earlier (Rekor or the timestamp service was down).
  await step("retry anchors", () => runAnchorRetry(env));

  // 5. Publish the trust store release for the latest checkpoint.
  await step("publish release", () => publishLatestRelease(env));

  // 5b. Publish the log to the static tlog mirror, up to the latest checkpoint (if TLOG_BUCKET is bound).
  await step("tlog mirror", () => runTlogMirror(env));

  // 6. Fill in / regenerate consistency proofs between checkpoints.
  await step("backfill consistency proofs", () => backfillConsistencyProofs(env));

  // 7. Drop upload rate-limit counters from windows that have ended.
  await step("prune rate limits", () => pruneRateLimits(env));

  // 8. Alert if log entries have waited too long for a checkpoint.
  await step("checkpoint freshness", () => checkCheckpointFreshness(env));

  // 9. Export every table to the private backup bucket, once a day (if BACKUP_BUCKET is bound).
  await step("backup", () => runBackup(env));

  console.log("Cron tasks finished...");
}
