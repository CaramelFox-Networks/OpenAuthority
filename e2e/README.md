# End-to-end runs

These run the **exact bundle `wrangler deploy` would upload** in Miniflare, with a local D1 database, so the whole
Worker (HTTP routes and the cron job) is exercised against real SQL and, where allowed, the real network. They need
network access, so they are not part of CI.

Outbound requests from the Worker are routed through Node (so they honour `HTTPS_PROXY`). Only the DNS-over-HTTPS
resolvers in `ALLOWED_OUTBOUND` (`harness.mjs`) are let through; everything else — including Rekor and the RFC 3161
timestamp service — is refused and recorded, so a test run never writes to public logs. Each run uses a throwaway
signing key.

```bash
npm run e2e:build                       # bundle the Worker into e2e/.build
NODE_USE_ENV_PROXY=1 node e2e/production-upgrade.mjs [--serve]
NODE_USE_ENV_PROXY=1 node e2e/fresh-install.mjs [a.pem b.pem] [--serve]
```

(`NODE_USE_ENV_PROXY=1` is only needed behind a proxy, for the scripts' own requests to the public API.)

## production-upgrade.mjs

Copies production from its public API (log, checkpoints, CAs, and `merkle_nodes` rebuilt the way the old code stored
them), loads it into the schema production ran before `migrations/` existed, applies every migration (twice, to check
they are idempotent), then checks the first export request and the first cron run on the new code. Results are in
`e2e/.state/upgrade-result.json`.

With `--serve`, run the monitor against it with production's pinned key:

```bash
python3 monitor/oa_monitor.py --api http://127.0.0.1:8788/api --full
```

Expect exactly one failure: the release manifest is signed with the run's throwaway key, not the production key.

## fresh-install.mjs

Creates a database from `schema.sql`, uploads the given CA certificates concurrently (default: the live trust
store's CAs, which pass DNS verification for real), and runs cron twice. Results are in
`e2e/.state/fresh-result.json`; with `--serve`, it prints the monitor command for the instance.
