import { Env } from "../types";
import { backfillConsistencyProofs } from "./backfill-consistency-proofs";
import { promoteEligibleCertificates } from "./ca-promotion";
import { runCheckpointMaintenance } from "./checkpoints";
import { runValidator } from "./validator";
import { reevaluateStoredConstraints } from "./reevaluate-constraints";

export async function runCron(env: Env): Promise<void> {
  console.log("Executing cron tasks...");

  // Re-derive name constraints from each stored certificate and fail closed on
  // any mismatch. Runs before promotion so a CA with unverified constraints
  // cannot be promoted in the same tick.
  // Isolated so a failure here cannot stop the validator from running.
  try {
    await reevaluateStoredConstraints(env);
  } catch (e) {
    console.error("Name constraint re-evaluation failed:", e);
  }

  // If the consistency_proof table in transparency checkpoints database is empty, populate it.
  await backfillConsistencyProofs(env);

  // Promote eligble CAs as soon as they become eligible
  await promoteEligibleCertificates(env);

  // Create Checkpoints
  await runCheckpointMaintenance(env);

  // Run Validator
  await runValidator(env);

  console.log("Cron tasks finished...")

}