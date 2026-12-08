# Key compromise

Use this when a signing key or seed, or something that holds them (the Cloudflare account, a machine that had the
seeds), may be in someone else's hands. Treat "may be" as "is" until shown otherwise. This is always a SEV1: open the
incident ([Incident response](INCIDENT_RESPONSE.md)) and freeze ([README](README.md#freeze)) first.

## What each secret can do

| Secret | Signs | If someone else has it |
|---|---|---|
| `LOG_ED25519_SEED` **and** `LOG_MLDSA65_SEED` | checkpoints, releases and signed notes since the key transition (checkpoint 427) | They can sign checkpoints and releases that verify. This is the worst case. |
| only one of the two seeds | nothing on its own: a hybrid signature needs **both** | No forgery is possible yet. This is why the keys are hybrid. Rotate in a planned way (below). |
| `SIGNING_PRIVATE_KEY` (P-256) | Rekor anchors; before the transition, checkpoints and format 4 releases | They can add Rekor entries under the log key and sign format 4 releases. Verifiers reject a P-256-only checkpoint after the transition, and a format 4 release for a checkpoint at or after it, whether or not the signature verifies. A verifier that accepts *old* releases could be shown a forged pre-transition one. |
| `MOBILECONFIG_SIGNING_KEY` | the Apple configuration profile | They can sign a profile that installs other CAs on Apple devices. |
| `DISCORD_WEBHOOK_URL` | Discord alerts | They can post fake alerts. |
| The Cloudflare account, or an API token for it | all of the above, plus the database, the code and the routes | Everything. |
| The GitHub repository | `known-epochs.json` (the pinned keys and transition, in `monitor/` and built into the client), and the release workflow | They can pin other keys, so monitors that pin from the repository, and client binaries built from it, trust a forged log. |

## Everyone

1. **Establish the window.** Find the earliest time the secret could have leaked, and the time it was revoked. Every
   signature made in that window is suspect, whoever made it.
2. **Find what was signed in the window.** List the checkpoints and releases with a timestamp in it:

   ```bash
   curl -s "https://openauthority.dev/api/transparency/checkpoints?limit=100" | jq '.checkpoints[] | {id, timestamp, checkpoint_hash}'
   ```

   Look for Rekor entries under the log key that are not checkpoints. The monitor reports them ("Every Rekor entry
   under the log key is a checkpoint or a declared retired entry").
3. **Compare with independent copies.** The tlog mirror, each monitor's `--state` file and the
   `openauthority-log-archive` repository each hold checkpoints that the operator can't change afterwards.
   Checkpoints anchored in Rekor before the window are trustworthy. A checkpoint in the window that no independent
   copy saw, or that differs from one, is a forgery.
4. **Announce it.** Post the window, the secret, what was signed in it, and what relying parties should do.

## Both hybrid seeds

The attacker can sign anything a verifier accepts. Assume they will show a forged log to someone.

1. Freeze, and remove the seeds from the Worker so the log signs nothing more:

   ```bash
   npx wrangler secret delete LOG_ED25519_SEED
   npx wrangler secret delete LOG_MLDSA65_SEED
   ```

   With the transition in place, the Worker refuses to checkpoint without them rather than falling back to P-256.
   That is what you want here.
2. Tell relying parties to stop accepting releases signed after the start of the window, and to keep the last release
   from before it. That release stays valid: its checkpoint is anchored in Rekor before the window.
3. In-epoch rotation of the hybrid keys (the old keys vouching for new ones, as P-256 did at the transition) is not
   implemented yet. It is roadmap #9. Once the old keys are compromised, their vouching is worth nothing anyway. So
   the log continues as a **new epoch** under new keys: follow [Log reset](LOG_RESET.md). Generate the new keys with
   `scripts/generate-log-keys.py` on a clean machine, and pin them in `known-epochs.json` **before** the new genesis.
   Give the reason as "key compromise" and the window.

## One hybrid seed

No forgery is possible while the other seed is safe, so this is a SEV2 and the log can keep running.

1. Find out how the seed leaked, and make sure the other seed didn't leak the same way. If it might have, treat it as
   both.
2. Rotate as soon as rotation exists (roadmap #9). Until then, the remaining seed is the only protection, so guard it
   accordingly.

## The P-256 key

After the transition, the P-256 key signs only Rekor anchors.

1. Delete `SIGNING_PRIVATE_KEY` from the Worker (`npx wrangler secret delete SIGNING_PRIVATE_KEY`). Keep
   `SIGNING_PUBLIC_KEY`: it is still served, and it verifies the old checkpoints. Without the private key, new
   checkpoints are not anchored in Rekor. The RFC 3161 timestamps continue. The monitor will report the missing Rekor
   anchors; say in the incident that this is expected.
2. Announce the window. Tell relying parties to accept only format 5 releases from now on, and to pin the transition.
   Old format 4 releases can't be told apart from forgeries made with the stolen key, except by finding their
   checkpoint's hash in Rekor before the window.
3. Anchoring with a new key needs the monitor to accept a second anchoring key, which it doesn't yet. Add that, pin
   the new key in `known-epochs.json`, then set the new `SIGNING_PRIVATE_KEY` / `SIGNING_PUBLIC_KEY` /
   `SIGNING_PUBLIC_KEY_PEM`. `retry anchors` then anchors the checkpoints that were skipped.

## The Apple profile key

1. Revoke the certificate at its issuer. Delete `MOBILECONFIG_SIGNING_KEY` and `MOBILECONFIG_SIGNING_CERT`; the profile
   is then served unsigned.
2. Announce it: anyone who installed a profile in the window should check that the installed CAs are the ones the
   release lists, and remove the profile if not.
3. Issue a new signing certificate and set both secrets.

## The Cloudflare account

Assume every secret, the code and the data were exposed or changed.

1. Secure the account first: reset the password, remove unknown members, revoke every API token, check 2FA and the
   audit log (Manage Account → Audit Log). Do this before anything else, or the attacker sees the response.
2. Rotate everything in the table above, following each section.
3. Check the code: compare the deployed Worker with a commit (`npx wrangler deployments list`), and redeploy from a
   clean checkout.
4. Check the data: run the monitor with its saved state against the API, and compare the log with the tlog mirror and
   `openauthority-log-archive`. Rows changed in the window show up as inconsistencies. Restore them from the
   independent copies with their original positions, nonces and leaf hashes ([BACKUPS.md](../BACKUPS.md)).

## The GitHub repository

1. Secure the organization: remove unknown members and deploy keys, revoke tokens, review the audit log.
2. Check the history of `monitor/known-epochs.json` and `client/internal/epochs/known-epochs.json`. Every change to
   them should match a documented key event in `LOG_KEYS.md` or `LOG_EPOCHS.md`. Revert anything else, and check
   every client release built since the first change you didn't make: withdraw any built with keys that aren't
   the log's.
3. Tell everyone who runs a monitor to compare their pinned keys with the ones published in `LOG_KEYS.md` and on the
   website. People who pin from the repository should keep their own copy of `known-epochs.json`.

## Afterwards

Record the event in `LOG_KEYS.md` (a key change) or `LOG_EPOCHS.md` (a new epoch): the window, the key IDs retired and
added, and links to the incident. Auditors use these to account for every signature the log's keys have made.
