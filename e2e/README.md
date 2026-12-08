# End-to-end runs

These run the **exact bundle `wrangler deploy` would upload** in Miniflare, with a local D1 database, so the whole
Worker (HTTP routes and the cron job) is exercised against real SQL. They run in CI (the `e2e` job in
`.github/workflows/test.yml`) and need no network:

- DNS-over-HTTPS goes to a **fake resolver** in the harness (`harness.mjs`), which answers TXT queries from a table
  of records and every other query (the DNSKEY and DS lookups of the DNSSEC chain) with an empty answer. Every zone
  is therefore unsigned, as far as the Worker can tell.
- Rekor and the RFC 3161 timestamp service are configured as `.invalid` hosts, and every outbound request other than
  DNS-over-HTTPS is refused and recorded, so a run never writes to a public log. Each run uses throwaway log keys
  (P-256 and the hybrid Ed25519 + ML-DSA-65 seeds).

Each script prints a list of expectations and exits 1 if any is not met. Details are written to `e2e/.state/`.

```bash
npm run e2e                                      # build the bundle, then both scenarios (as CI runs them)

npm run e2e:build                                # bundle the Worker into e2e/.build
node e2e/production-upgrade.mjs [--serve]
node e2e/fresh-install.mjs [--monitor] [--serve]
```

`--monitor` needs the monitor's dependencies (`pip install -r monitor/requirements.txt`; set `PYTHON` to use another
interpreter).

With `--live`, a script uses the real network instead: production's live API and the real DNS-over-HTTPS resolvers
(through `HTTPS_PROXY`; set `NODE_USE_ENV_PROXY=1` for the scripts' own requests behind a proxy).

## production-upgrade.mjs

Loads a copy of production (log, checkpoints, CAs, and `merkle_nodes` rebuilt the way the old code stored them) into
the schema production ran before `migrations/` existed (`fixtures/schema-before-migrations.sql`, `schema.sql` at
`7b6df9c`) plus the columns the Worker has since added at runtime, applies every migration (twice, to check they
are idempotent), then checks the first export request and the first cron run on the new code. Every current CA is
made due for a check, and the fake resolver publishes each CA's record, so the first cron run always checks, logs,
checkpoints and releases, however old the copy is. Results are in `e2e/.state/upgrade-result.json`.

The copy is `fixtures/production.json.gz`, recorded from the live API. Refresh it after a release that changes what
production stores:

```bash
NODE_USE_ENV_PROXY=1 node e2e/production-upgrade.mjs --record
```

It keeps only what the script loads. The checkpoints' anchors keep their type, time and service but not their
proofs (the Rekor entries and RFC 3161 tokens are most of the data, and nothing here checks them; the monitor checks
the real ones).

With `--serve`, run the monitor against it with production's pinned keys:

```bash
python3 monitor/oa_monitor.py --api http://127.0.0.1:8788/api --no-rekor --no-dns --full
```

Expect failures for what this run signed (its checkpoint and release): its throwaway keys aren't production's.

## fresh-install.mjs

Creates a database from `schema.sql`, uploads two CA certificates concurrently, and runs cron twice. Offline, it makes
the two CAs itself with `openssl` (ECDSA P-384 roots for `e2e-one.example` and `e2e-two.example`, excluding every IP
address) and the fake resolver publishes their records. With `--live`, it uploads the given PEM files, or by default
the live trust store's active CAs, which pass DNS verification for real.

The first checkpoint is the key transition (signed with the hybrid keys and cross-signed with P-256), as on a new
production deploy. The script writes the run's keys and genesis to `e2e/.state/fresh-epochs.json`, and `--monitor`
then runs the monitor against the instance with every check that needs neither Rekor nor DNS; any failure there
fails the run. Results are in `e2e/.state/fresh-result.json`.
