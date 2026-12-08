# Log keys

The log signs checkpoints, tree heads, signed notes and trust store releases. From the start it signed them with one
ECDSA P-256 key (`SIGNING_PRIVATE_KEY`). P-256 is no longer something the log's history should depend on alone, and
it offers no protection against a future quantum computer. So the log moves to **hybrid keys**: every signature is
made twice, with Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204), and a verifier accepts it only if **both** verify.
Forging a hybrid signature takes breaking Ed25519 *and* ML-DSA-65. A flaw found in either one alone is not enough.

| | Before the transition | The transition checkpoint | After it |
|---|---|---|---|
| Checkpoint `signature` (P-256) | yes | yes | no (`null`) |
| Checkpoint `signatures` (Ed25519 + ML-DSA-65) | no | yes | yes |
| Signed note lines | ECDSA (type `0x02`) | ECDSA and Ed25519 (type `0x01`) | Ed25519 |
| Trust store release | format 4, P-256 `signature` | format 5, hybrid `signatures` | format 5 |
| Rekor anchor | P-256 | P-256 | P-256 (see [Open items](#open-items)) |

## What is signed

The same message as before: the RFC 8785 canonical JSON of
`{version, treeSize, rootHash, timestamp, previousSTH}` for a checkpoint, and of the manifest for a release. Both
hybrid signatures are over these exact bytes, with no prehash and an empty ML-DSA context.

`signatures` is `{"ed25519": "<base64, 64 bytes>", "ml-dsa-65": "<base64, 3309 bytes>"}`. Ed25519 signatures are
deterministic. ML-DSA-65 signatures are hedged (randomized, the FIPS 204 default), so signing the same message twice
gives two different, equally valid signatures.

`/api/public-key` serves the keys:

```jsonc
{
  "publicKey": "<SPKI, base64: the P-256 key>",
  "logKeys": {
    "algorithm": "Ed25519+ML-DSA-65",
    "ed25519":   { "publicKey": "<raw, base64, 32 bytes>",   "format": "raw, base64 (RFC 8032)", "keyId": "<SHA-256 hex>" },
    "ml-dsa-65": { "publicKey": "<raw, base64, 1952 bytes>", "format": "raw, base64 (FIPS 204)", "keyId": "<SHA-256 hex>" },
    "noteVerifierKey": "tlog.openauthority.dev+<key ID>+<base64(0x01 || Ed25519 key)>"
  },
  "keyTransition": { "checkpointId": 1234, "checkpointHash": "<hex>" },   // null before the transition
  "noteVerifierKey": "<the Ed25519 verifier key from the transition on, else the P-256 one>"
}
```

## The transition

The transition is the first checkpoint that carries hybrid signatures. It is signed with **both** the old P-256 key
and the new hybrid keys. The P-256 signature is the old key vouching for the new ones. Because each checkpoint
commits to the previous one (`previousSTH`) and its root covers every earlier entry, the hybrid signatures on the
transition also cover the whole history before it. From the next checkpoint on, P-256 signs nothing in the log.

The rules, which the Worker enforces when signing and the monitor and `verifyRelease()` enforce when checking:

- A checkpoint before the transition is P-256 only.
- The transition carries both signatures. The genesis checkpoint of a new log may carry only the hybrid ones.
- Every checkpoint after the transition carries hybrid signatures and no P-256 signature. A P-256-only checkpoint
  after the transition is a forgery, whether or not its signature verifies.
- A format 4 release (P-256) is valid only for a checkpoint before the transition.

Once the transition exists, the Worker refuses to create a checkpoint without the hybrid keys. It doesn't fall back
to P-256.

## Doing it

1. **Generate the keys** on a machine you trust:

   ```bash
   python3 scripts/generate-log-keys.py
   ```

   It prints two 32-byte seeds and the public keys. Nothing is written to disk. Keep the seeds offline: anyone who
   has them can sign as the log.

2. **Pin the public keys first.** Add the printed `log_keys` entry to
   [`monitor/known-epochs.json`](../monitor/known-epochs.json), copy it to `client/internal/epochs/` (the client builds
   it in, and a test fails while the copies differ), commit it and push it. A monitor that has the keys pinned before
   the log uses them can tell the real transition from a forged one. Publish a client release too: clients built
   with the old file refuse the new releases until they are updated, or given the new file with `--epochs`.

3. **Set the secrets.** Keep `SIGNING_PRIVATE_KEY` and `SIGNING_PUBLIC_KEY`: the transition checkpoint and the
   Rekor anchors still need them.

   ```bash
   npx wrangler secret put LOG_ED25519_SEED
   npx wrangler secret put LOG_MLDSA65_SEED
   ```

   The next cron run creates the transition checkpoint and a format 5 release. Check `/api/public-key`:
   `keyTransition` is now set.

4. **Pin the transition.** Add its id and hash to `known-epochs.json` (both copies):

   ```json
   "key_transition": { "checkpoint_id": 1234, "checkpoint_hash": "<hex>" }
   ```

   Until this is done, the monitor warns. Once it is, the monitor fails if the log ever reports a different
   transition, for example a history rewritten to start the hybrid keys later or never.

   openauthority.dev made its transition at checkpoint 427 (2026-12-08), and it is pinned.

## Verifying

- `oa_monitor.py` checks the served hybrid keys against the pinned ones, every hybrid signature, the transition
  rules above, and the pinned transition.
- `oa_tiles.py` checks the mirror's checkpoint note with the pinned Ed25519 key after the transition.
- `POST /api/transparency/verify-snapshot` takes `logKeys` (`{"ed25519", "ml-dsa-65"}`, raw base64) next to
  `publicKey`. `verifyRelease(release, {p256, logKeys, transitionCheckpointId})` in `src/trust/release.ts` does the
  same in code. Given only the P-256 key, a format 5 release is reported as not verifiable rather than as valid.

To check a signature yourself, any FIPS 204 implementation works, for example Python `cryptography` (50.0.2 is tested)
(`mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(sig, msg)`) or `@noble/post-quantum` (`ml_dsa65.verify`).

## Signed notes

The C2SP signed note format has an Ed25519 signature type (`0x01`). Its key ID is the first four bytes of
`SHA-256(origin || "\n" || 0x01 || public key)`. It has no ML-DSA type yet, so notes carry the Ed25519 line only.
The checkpoint's JSON form, with both hybrid signatures, is the authoritative one. The note is for tlog-tiles
clients.

## Open items

- **Rekor anchors are still P-256.** Rekor's `hashedrekord` entries need an Ed25519ph (prehashed) signature, which
  Workers' WebCrypto doesn't provide. Rekor accepts no ML-DSA keys either. An anchor proves *when* a checkpoint hash
  existed, not who wrote the checkpoint. The hybrid signatures are what authenticate it. A forger holding the P-256
  key could still add Rekor entries under the log key, but the monitor already fails on any Rekor entry under that key
  that isn't a published checkpoint.
- **The P-256 key stays configured** for the Rekor anchors. After the transition it signs nothing that counts as a
  checkpoint or release signature.
