# Backups and restores

Two layers protect the database:

| | D1 Time Travel | Daily export to R2 |
|---|---|---|
| What | Cloudflare's point-in-time recovery, built into D1 | Every table as gzipped NDJSON, written by the cron job (`src/jobs/backup.ts`) |
| Reach | Any minute of the last 30 days (paid plan; 7 days on the free plan) | As long as you keep the objects |
| Consistency | One instant, all tables | Each table as it was when exported; tables are exported one after another |
| Lives | Inside the same D1 database | In a separate, private R2 bucket |
| Use it for | Undoing a bad deploy, migration or write | Losing the database or the account, restoring further back, offline copies |

Try Time Travel first. The R2 export is the copy that survives when Time Travel can't help.

The log itself also has outside witnesses: checkpoints are anchored in Rekor and timestamped, the public tlog mirror
(if enabled) holds every entry and hash, and monitors keep their own copies. Whatever is restored, the monitor must
still verify it (`monitor/oa_monitor.py`): a restore that loses log entries after a published checkpoint shows up as
an inconsistency, so never restore to a point before the latest checkpoint without saying so publicly.

## Restoring with Time Travel

```bash
# Where is the database now? Note the bookmark: it lets you undo the restore.
npx wrangler d1 time-travel info openauthority-db

# The bookmark for a moment before the problem (UTC; RFC 3339 or Unix time)
npx wrangler d1 time-travel info openauthority-db --timestamp=2026-12-05T03:00:00Z

# Restore in place. This overwrites the database; in-flight queries are cancelled.
npx wrangler d1 time-travel restore openauthority-db --timestamp=2026-12-05T03:00:00Z
# or: --bookmark=<bookmark from info>
```

To undo a restore, restore again to the bookmark `info` printed before it. Pause the cron triggers first (remove
`[triggers]` and deploy, or disable them in the dashboard) so nothing writes during the restore, and turn them back on
afterwards.

Afterwards:

1. `GET /api/health`: every cron step recovers on its next run.
2. `POST /api/transparency/verify`: the rows, the Merkle tree and the latest checkpoint agree.
3. Run the monitor against the API. It compares the log with the checkpoints it saw before, so it catches a restore
   that went back too far.

## The daily export

With `BACKUP_BUCKET` bound (`wrangler.toml`), the first hourly housekeeping run of each UTC day (at :15) writes:

```
backups/<YYYY-MM-DD>/<table>.ndjson.gz   one JSON object per row; R2 metadata: rows, sha256
backups/<YYYY-MM-DD>/manifest.json       written last: each table's CREATE statement, row count, size and
                                         SHA-256, the indexes, and the log's tree size and latest checkpoint
```

A day without `manifest.json` is incomplete. Each run stops starting new tables after 20 seconds, and the next run
(an hour later) carries on with the tables still missing. A failed export shows as the `backup` step at
`/api/health` and is posted to Discord like any other step.

Each table is compressed in the Worker's memory before it is written, so a single table can be at most a few tens of
megabytes compressed. That is far beyond today's size; if the log ever gets there, split the large tables by
rowid.

### Setting it up

```bash
npx wrangler r2 bucket create openauthority-backups
# Keep 90 days of exports (adjust to taste)
npx wrangler r2 bucket lifecycle add openauthority-backups expire-backups backups/ --expire-days 90
```

Keep the bucket **private**: no public access, no custom domain. It holds every table, including the raw DNS and
RDAP evidence and rate-limit counters (hashed addresses). For a copy outside Cloudflare, sync the bucket elsewhere
with any S3 client (R2 speaks the S3 API), using a read-only R2 API token.

## Restoring from the export

To a new database (or, after a disaster, a recreated `openauthority-db`):

```bash
# 1. Download one day's export
mkdir restore && cd restore
DAY=2026-12-05
npx wrangler r2 object get "openauthority-backups/backups/$DAY/manifest.json" --remote --file manifest.json
for t in $(node -e 'for (const t of require("./manifest.json").tables) console.log(t.key.split("/").pop())'); do
  npx wrangler r2 object get "openauthority-backups/backups/$DAY/$t" --remote --file "$t"
done
cd ..

# 2. Check every file against the manifest and write the SQL (refuses on any mismatch)
node scripts/backup-to-sql.mjs restore > restore.sql

# 3. Load it into an empty database
npx wrangler d1 create openauthority-restore
npx wrangler d1 execute openauthority-restore --remote --file restore.sql
```

Then point `database_id` in `wrangler.toml` at the restored database (or restore into the original once it is
empty), deploy, and run the same three checks as after a Time Travel restore. Log entries written after the export
are gone from the restored database. If a checkpoint already covers them, the monitor will report it: they are still
in the tlog mirror (`tile/entries/…`) and with every monitor that fetched them, and can be re-inserted from there
with their original positions, nonces and leaf hashes.
