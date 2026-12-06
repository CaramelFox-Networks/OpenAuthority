# Database migrations

Apply with `npm run db:migrate -- --remote` (`wrangler d1 migrations apply openauthority-db --remote`). Every
migration is idempotent. The SQL files deliberately contain **no comments**: on 2026-11-28 an inline `--` comment was
lost while a migration was applied, which turned the comment text into SQL and broke the statement. Explanations live
here instead, and a test keeps the files comment-free.

| File | What it does |
|---|---|
| `0001_unique_tree_position.sql` | One log entry per position. A concurrent writer that took the same position now fails and is retried (`src/services/audit-service.ts`). Building the index **fails if duplicates already exist**, so it can't paper over a corrupted log; check with `SELECT tree_position, COUNT(*) FROM verification_log GROUP BY tree_position HAVING COUNT(*) > 1;` |
| `0002_trust_store_releases.sql` | Trust store releases (`src/trust/release.ts`, `docs/TRUST_STORE_RELEASES.md`). `manifest` is the RFC 8785 canonical JSON that `signature` (ECDSA P-256, IEEE P1363, base64) covers; `excluded` lists active CAs left out and why; each `evidence` row is a canonical JSON evidence document whose SHA-256 is in the manifest. |
| `0003_verification_evidence.sql` | Raw DNS / RDAP evidence behind each check (`src/services/evidence.ts`, `docs/VERIFICATION_EVIDENCE.md`). `sha256` is the SHA-256 of `content`, and the check's log entry records it. |
| `0004_rate_limits.sql` | Upload rate limiting (`src/utils/rate-limit.ts`): one row per hashed client address and fixed window, counted with a single atomic upsert. Rows from past windows are deleted by the cron job. |
| `0005_cron_status.sql` | One row per cron step (`src/jobs/cron.ts`): when it last ran and last succeeded, the last error, and how many runs in a row failed. Shown without the error text at `/api/health`; a step that starts failing or recovers is posted to Discord. |
| `0006_log_ca_success_index.sql` | An index for each CA's latest successful check (`last_success_at` in the certificate API), so listing CAs doesn't scan the log. |
| `0007_unique_checkpoint_chain.sql` | At most one checkpoint chains from each previous checkpoint, so two overlapping cron runs can't fork the checkpoint chain (`createCheckpoint` in `src/merkle/checkpoints.ts` also inserts only if none does yet, in one statement, and anchors only after its insert succeeded). Like 0001, building the index **fails if the chain has already forked**; check with `SELECT previous_checkpoint_hash, COUNT(*) FROM transparency_checkpoints GROUP BY previous_checkpoint_hash HAVING COUNT(*) > 1;` |

`certificate_authorities.superseded_by` (re-enrollment) has no migration: SQLite can't add a column only if it is
missing, so the Worker adds it itself (`RUNTIME_COLUMNS` in `src/db/schema.ts`), and `schema.sql` has it for new
installs.

The Worker also creates the tables and index from 0002 to 0006 itself if they are missing (`src/db/schema.ts`), so a deploy
does not depend on these having been applied first. 0001 and 0007 are not created at runtime, because they need a human if the
log or the checkpoint chain already has duplicates.
