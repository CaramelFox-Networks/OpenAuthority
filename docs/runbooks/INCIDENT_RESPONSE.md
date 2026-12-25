# Incident response

Start here for anything broken or suspicious. The other runbooks are for specific cases this one sends you to.

## Severity

| Level | Examples | Respond |
|---|---|---|
| **SEV1**: trust is at risk | A CA in a release that the log doesn't make eligible. A checkpoint or release that doesn't verify. A fork, or a Rekor entry under the log key that nothing explains. A key or the Cloudflare account possibly compromised. | Now. Freeze first. |
| **SEV2**: the service is wrong or down | Exports or the snapshot failing (5xx). Checkpoints stopped. Checks failing for every CA (a resolver or RDAP outage). The monitor failing for a reason that isn't a SEV1. | Within hours. |
| **SEV3**: degraded | One cron step failing intermittently. Anchors missing but retrying. The mirror lagging. Monitor warnings. | Next working day. |

When in doubt, pick the higher level. It can always be lowered.

Signals that open an incident:

- a monitor run fails (GitHub Actions, the `monitor` workflow, and its Discord alert);
- a cron step alert on Discord, or a step failing at `/api/health`;
- `POST /api/transparency/verify` reporting a mismatch;
- a report through `SECURITY.md`, an issue, or someone else's monitor.

## The first 15 minutes

1. **Open the incident.** A pinned GitHub issue, `Incident <YYYY-MM-DD>: <symptom>`. Write the time (UTC) and what was
   seen. Keep a timeline in it from now on. Security-sensitive details go in a private note until fixed.
2. **Save what you see before changing anything.** Save these, plus the monitor's output and state file:

   ```bash
   mkdir incident-$(date -u +%Y%m%dT%H%MZ) && cd $_
   curl -s https://openauthority.dev/api/health > health.json
   curl -s https://openauthority.dev/api/transparency/tree-head > tree-head.json
   curl -s "https://openauthority.dev/api/transparency/checkpoints?limit=100" > checkpoints.json
   curl -s https://openauthority.dev/api/export?format=json > release.json
   curl -s -X POST https://openauthority.dev/api/transparency/verify > verify.json
   npx wrangler d1 time-travel info openauthority-db > time-travel.txt   # the bookmark for "now"
   ```

3. **Decide whether to freeze** ([README](README.md#freeze)). Freeze for every SEV1, and for a SEV2 where more
   writes would make it worse (a bad deploy writing wrong entries, a schema problem). Don't freeze for an outside
   outage the code already handles.
4. **Find which runbook applies.** If a key may be exposed, go to [Key compromise](KEY_COMPROMISE.md). If the log can't
   be reconciled, go to [Log reset](LOG_RESET.md), but only after this runbook's recovery steps have failed. If DNSSEC
   validation suddenly fails for every signed zone, see [Root KSK rollover](ROOT_KSK_ROLLOVER.md).

## Recovery by symptom

### Exports or the snapshot return 5xx

This is what happened on 2026-11-28 (see below). Since then a release is saved atomically and only a complete one is
served. A 503 with `Retry-After` means no complete release exists.

1. `wrangler tail`, then request `/api/export?format=json` and read the error.
2. A missing table: the Worker creates the tables from migrations 0002–0006 itself. If it can't, apply the migrations
   (`npm run db:migrate -- --remote`), then retry.
3. A bad deploy: [roll back](README.md#roll-back-a-deploy).
4. Check that the next cron run publishes a release (the `publish release` step at `/api/health`), and that the
   monitor passes.

### Checkpoints stopped

The `checkpoint` step fails at `/api/health`, or the `checkpoint freshness` step does (entries have waited more than
2 hours for a checkpoint).

- `CheckpointConsistencyError` ("the log does not reproduce the previous checkpoint's root", "fewer than the previous
  checkpoint"): the log's rows no longer match what was signed. **This is a SEV1. Freeze.** Do not restore or edit
  anything yet. Compare the rows against the tlog mirror (`tile/entries/…`) and the monitors' copies to find what
  changed. Then restore those rows exactly: original positions, nonces and leaf hashes. If they can't be recovered,
  go to [Log reset](LOG_RESET.md).
- "LOG_ED25519_SEED and LOG_MLDSA65_SEED are required": the hybrid secrets are missing. Set them again from the
  offline copy (`npx wrangler secret put …`). Never create new ones here; that is a key change
  ([Key compromise](KEY_COMPROMISE.md)).
- Anything else: read the error, fix, deploy. The next run checkpoints everything pending.

### Anchors missing

Rekor or the timestamp authority was down. The `retry anchors` cron step tries again on every run. Act only if it lasts more than a day: check `REKOR_URL` and
`TIMESTAMP_SERVICE_URL`, and the services' own status pages.

### Checks overdue

The `overdue checks` step fails at `/api/health`: a CA is more than 2 hours past its due check. Its queued check keeps
throwing (a check that merely fails is logged and counted instead). The CA drops out of releases 48 hours after its last
successful check, so act the same day.

1. Read the error in Workers Logs (`Queued verification of CA … failed`).
2. No such error? The queue may be paused, which `wrangler queues info` doesn't show. Look in the dashboard, or run
   `npx wrangler queues resume-delivery openauthority-verify`, unless it is paused on purpose (a freeze).
3. Fix and deploy. The CA is queued again every 30 minutes, and a check that failed part-way has logged nothing.

Discord hears only when the step starts failing and when it recovers. While it fails, another CA can become overdue
without a new alert: the full list is in the Worker's logs at every run (`not checked on time`).

After cron or the queue was paused for longer than that, the step fails once and recovers on the next run.

### Every check failing

Usually a resolver or RDAP outage. DNS queries are retried (three attempts per resolver), and a check needs two of the
three independent resolvers. A CA revoked during an outage can be re-verified by uploading its certificate again
(`README.md`, "After a revocation for failed checks"); tell the affected CA operators so.

If the outage is long, freeze the check queue so it doesn't revoke CAs for a failure that isn't theirs, and resume
it when the outage ends.

### The monitor fails

Read which check failed: its name says what it compares. A failure in the log's own consistency (roots, chain,
signatures, Rekor entries) is a SEV1. A failure in evidence for one CA, or in the mirror, is usually a SEV2. If the
monitor itself is wrong, fix it with a test, and say so in the incident.

## Communication

| When | What |
|---|---|
| Within 1 hour of a SEV1, 4 hours of a SEV2 | The incident issue: what is affected, what users should do, the next update time. A post on the project's Discord linking it. |
| Every change in understanding, or at the promised time | An update in the issue. |
| Resolved | What happened, what was affected and for how long, what was done. |
| Within a week | The review (below), linked from the issue. |

For a SEV1, also tell relying parties directly where you know them: people who ship the trust store, and anyone
running their own monitor.

## Afterwards

1. Unfreeze ([README](README.md#freeze)), and watch the next two cron runs and a monitor run pass.
2. Write the review in the incident issue: timeline, cause, what detected it and how fast, what made it worse, and
   the changes that keep it from happening again. No blame.
3. Make those changes, each with a test that would have caught it. Add an e2e scenario if it was a deploy or upgrade
   problem.
4. If the log or its history was affected, add it to `LOG_EPOCHS.md` (or `LOG_KEYS.md`) so later auditors can account
   for it.

## Example: the migration outage of 2026-11-28

The model for the steps above, from [PR #19](https://github.com/CaramelFox-Networks/OpenAuthority/pull/19).

**What happened.** After a deploy, `/api/export` (every format) and `/api/transparency/snapshot` returned 500 from about
20:11 to 22:14 UTC. The log, the proofs and the self-check kept working.

1. Migration 0002 didn't apply cleanly: an inline SQL comment lost its `--`, so the comment became SQL, and creating
   a table failed.
2. The first export published a release. Its row was saved, but its evidence rows failed. The two writes weren't
   atomic.
3. Every later request read the half-saved release and crashed. Once the table was created by hand, the snapshot
   served the release with empty evidence.

**Recovery.** The missing tables were created by hand, the broken release deleted, and the next request rebuilt it.
The monitor then verified the live release.

**What changed.**
- A release and its evidence are saved in one transaction.
- Only complete releases are served, and an incomplete one is rebuilt.
- The Worker creates missing tables itself.
- Exports answer 503 instead of 500.
- Migrations may not contain comments, and a test enforces it.
- Later: an e2e test runs every migration against a recorded copy of production in CI.

**Lessons, now in this runbook.**
- Save the state before fixing it. The half-saved release was the clue.
- A fix by hand needs a code change behind it, or it happens again.
- A partial failure is worse than a full one. Make writes atomic.
