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

/** Run one step; a failure is logged and does not stop the remaining steps. */
async function step(name: string, fn: () => Promise<unknown>): Promise<boolean> {
  try {
    await fn();
    return true;
  } catch (e) {
    console.error(`Cron step "${name}" failed:`, e);
    return false;
  }
}

export async function runCron(env: Env): Promise<void> {
  console.log("Executing cron tasks...");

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

  // 6. Fill in / regenerate consistency proofs between checkpoints.
  await step("backfill consistency proofs", () => backfillConsistencyProofs(env));

  // 7. Drop upload rate-limit counters from windows that have ended.
  await step("prune rate limits", () => pruneRateLimits(env));

  console.log("Cron tasks finished...");
}
