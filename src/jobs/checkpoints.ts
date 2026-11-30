import { Env } from "../types";
import { shouldCreateCheckpoint, createCheckpoint, retryMissingAnchors } from "../merkle";

export async function runCheckpointMaintenance(
  env: Env
): Promise<void> {

  if (await shouldCreateCheckpoint(env)) {
    console.log("Creating scheduled checkpoint...");
    await createCheckpoint(env);
  }

}

/** Re-anchor recent checkpoints that are missing a Rekor entry or an RFC 3161 token. */
export async function runAnchorRetry(env: Env): Promise<void> {
  await retryMissingAnchors(env);
}
