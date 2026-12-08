# Log reset

A reset retires the current log and starts a new **epoch** with a new genesis checkpoint. It has happened once
([`LOG_EPOCHS.md`](../LOG_EPOCHS.md), epoch 0). It is the last resort: everything the log recorded stops counting, and
every CA has to prove itself again. Use it only when the current log can't be continued in a way anyone can verify:

- the stored log no longer reproduces a published checkpoint, and the missing or changed rows can't be recovered from
  the tlog mirror, the monitors or the archive;
- the hybrid signing keys are compromised ([Key compromise](KEY_COMPROMISE.md)) and rotation within the epoch isn't
  available;
- a hashing or format bug makes published roots or proofs unverifiable by standard verifiers (epoch 0's reason).

Not a reason: an outage, a bad release, a CA that shouldn't be there (revoke it in the log instead), lost rows that
the independent copies still hold.

## The rule

**Announce a reset before the new genesis exists.** A monitor that finds a new genesis, or Rekor entries under the log
key that are neither a current checkpoint nor listed as retired, treats it as an undeclared fork, which is a correct
judgment. The declaration is the commit to `monitor/known-epochs.json` and `LOG_EPOCHS.md`.

## Steps

### 1. Freeze and preserve

1. Freeze ([README](README.md#freeze)), including uploads.
2. Make sure a complete copy of the old log exists outside the database:
   - the latest daily backup in R2 ([BACKUPS.md](../BACKUPS.md)), plus a fresh one: run the export by hand, or wait
     for the next day's;
   - the tlog mirror (stays published; its tiles never change);
   - `openauthority-log-archive`: run its workflow once more so it holds the final checkpoint.
3. Record the final state: the last checkpoint's id, tree size, root and hash, and the times of the first and last
   entries.

### 2. List what is retired

Every Rekor entry under the log's P-256 key that belongs to the old epoch must be listed, or the monitor will report
it as unexplained forever. Each checkpoint records its own (`rekor_entry_uuid`, `rekor_log_index`); collect them all
before anything is deleted:

```bash
for p in $(seq 1 $(curl -s "https://openauthority.dev/api/transparency/checkpoints?limit=100" | jq .pagination.totalPages)); do
  curl -s "https://openauthority.dev/api/transparency/checkpoints?limit=100&page=$p" |
    jq -c '.checkpoints[] | select(.rekor_entry_uuid) | {uuid: .rekor_entry_uuid, logIndex: .rekor_log_index, checkpoint_hash}'
done > retired-rekor-entries.jsonl
```

Then run the monitor with `--full`. Any Rekor entry under the key that it reports as unexplained (a submission whose
checkpoint wasn't stored, for example) belongs in the list too.

Add a retired epoch to `known-epochs.json` in the shape epoch 0 has: `epoch`, `status: "retired"`, `first_entry`,
`last_entry`, `reason`, `fix_commits`, `rekor_entry_count` and `rekor_entries` (`uuid`, `logIndex`,
`integratedTime`, `checkpoint_hash`).

### 3. Declare it

1. Update `LOG_EPOCHS.md`: a section for the retired epoch (period, number of checkpoints, why, what fixed it), and
   "If the log is ever reset again" kept as is.
2. If the keys change, pin the new ones in `known-epochs.json` (`log_keys`) in the same commit, in both copies
   (`monitor/` and `client/internal/epochs/`), and publish a client release: the client builds the keys in.
3. Merge it, and announce it: the pinned incident issue, Discord, the website. Say which CAs are affected (all of them)
   and what their operators have to do (nothing but keep their records published; see step 5).
4. Give relying parties a date: the last release of the old epoch stays the one to use until the new epoch's
   first release that includes their CAs.

### 4. Start the new epoch

1. Fix the cause, with a test, and deploy it.
2. Empty the log tables (keep the CAs):

   ```sql
   DELETE FROM verification_log;
   DELETE FROM merkle_nodes;
   DELETE FROM transparency_checkpoints;
   DELETE FROM trust_store_releases;
   DELETE FROM trust_store_release_certificates;
   DELETE FROM verification_evidence;
   ```

   Run it with `npx wrangler d1 execute openauthority-db --remote --file reset.sql`, after noting the Time Travel
   bookmark. Check the table list against `schema.sql` first: every table that refers to a log position or a
   checkpoint must be emptied.
3. Clear the tlog mirror's `tile/` and `checkpoint` objects in R2 **only after** copying them to an archive bucket:
   tiles of the old epoch must stay available somewhere.

### 5. Re-enroll the CAs

The old history no longer counts, so every CA starts over. Set each to probationary and log a fresh
`certificate_added` for it, so its probation and checks start from the new genesis. Mark each one as part of the
reset in the details, for example "Certificate added to trust store (log reset to epoch 2). Subject: …, Fingerprint:
…". Then unfreeze. The scheduled checks rebuild each CA's record, and after 7 days and 28 checks they are eligible
again.

### 6. Check

1. The first checkpoint has `previous_checkpoint_hash: "GENESIS"`, and is anchored in Rekor.
2. Record the new genesis in `known-epochs.json` and `LOG_EPOCHS.md` (id, size, time, checkpoint hash, Rekor UUID).
3. The monitor passes against the new log, with no unexplained Rekor entries.
4. `openauthority-log-archive` and other monitors are told to start a new copy.

## Afterwards

The review (see [Incident response](INCIDENT_RESPONSE.md#afterwards)) has to explain why the old log couldn't be
continued. Others will ask, and the answer belongs in `LOG_EPOCHS.md`.
