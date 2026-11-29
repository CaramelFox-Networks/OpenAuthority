# Changelog

## Unreleased

### DNSSEC
- When a check's matching TXT answer is DNSSEC-signed, the Worker records the DNSKEY and DS answers up to the root in
  the evidence (`dnssec_chain`).
- The monitor validates that evidence to the IANA root trust anchor as of the check time (RFC 4034/4035, 6840, 8624;
  RSA, ECDSA, EdDSA), failing on signatures that don't validate, and warns when unsigned evidence is for a zone that is
  signed today (`--no-dns` to skip its own lookups).
- Fix: the monitor's own DNS queries now set the EDNS0 DNSSEC OK flag correctly.

### Resolver independence
- The operator's own resolver (CaramelFox) is now a witness: queried and recorded in the evidence (`"witness": true`),
  but never counted toward the two agreeing resolvers. Only Cloudflare, Google and Quad9 can decide a check. The
  monitor enforces the same rule by the host each response names (`INDEPENDENT_DOH_HOSTS`).

### Fixes
- Quad9 is queried at its standard DoH endpoint (`https://dns.quad9.net/dns-query`); requests to port 5053 timed out
  from Workers on every check, leaving only two resolvers answering.

## 2.0.0 — 2026-11-29

A major release. The transparency log, the trust store and verification were reworked so that every trust
decision follows from the public log and can be checked by anyone. **API consumers: see "Breaking changes".**

### Breaking changes
- **Tree head.** `/api/transparency/tree-head` now serves the latest signed checkpoint (with `checkpointId`,
  `checkpointHash` and `currentTreeSize`) instead of signing a fresh head on every request. Every signature the log
  key has made over a tree head is now a published, Rekor-anchored checkpoint.
- **Trust store exports are releases.** `/api/export` (every format) and `/api/snapshot` serve a signed release
  bound to one checkpoint (release format 2), with per-CA evidence and inclusion proofs. The JSON and snapshot
  layouts changed; `/api/verify-snapshot` verifies the new format. See `docs/TRUST_STORE_RELEASES.md`.
- **Exports answer 503** (with `Retry-After`) when no complete release can be served, instead of 500.
- **Rate limiting** moved from Workers KV to D1; the `RATE_LIMIT_KV` binding is no longer used.

### Transparency log
- Consistency proofs are now RFC 6962 / RFC 9162 compliant for every pair of sizes; stored proofs carry
  `proof_version` 2 and older ones are regenerated.
- Log appends are atomic (entry, leaf and completed subtrees in one batch, with a UNIQUE tree position), and proofs
  are built from stored subtrees in O(log² n).
- Checkpoints are signed, chained, anchored in Sigstore Rekor and RFC 3161, and checked by `/api/audit/verify`
  against the log rows, the stored tree, the checkpoint signature and recent Rekor anchors.
- The earlier history reset is declared in `monitor/known-epochs.json` and `docs/LOG_EPOCHS.md`.

### Trust decisions
- Export eligibility is derived from the log at the latest checkpoint (status replay, probation, verification count
  and freshness), not only from database state, and fails closed when the two disagree.
- Name constraint policy: dNSName must be permitted (or excluded entirely); iPAddress ranges are optional and verified
  by RDAP when listed; rfc822Name constraints must fall under a permitted dNSName; the extension must be critical.
  Constraints are parsed from the raw DER and stored constraints are re-evaluated on every cron run, with CAs revoked
  or reinstated as the policy requires.
- DNS verification asks each resolver once per record (no double counting), requests DNSSEC (EDNS0 DO, AD flag) and
  keeps every raw response as evidence; RDAP requires the registration to cover the whole constrained range.
- Uploads write the CA, its evidence and its first log entries atomically; upload rate limiting is a single atomic
  upsert.

### Independent monitoring
- New `monitor/oa_monitor.py`: re-derives every leaf, root, checkpoint and proof from the public API, verifies Rekor
  and RFC 3161 anchors, recomputes each release from the log, checks the stored evidence, and detects rewritten
  history between runs. Runs on a schedule in this repository.

### Fixes
- Characters outside the Unicode BMP (e.g. emoji) are canonicalized correctly instead of being rejected.
- Oversized log entries made mostly of control characters are trimmed to fit instead of failing.
- Pagination can no longer produce NaN; CSV exports neutralise spreadsheet formulas; internal errors are not leaked.
- Missing tables are created at runtime, and a release is never served half-saved.

### Project
- Tests: 508 Worker tests (≥ 99% statement, 98% branch, 100% function coverage enforced in CI) and a monitor suite
  at 100% line and branch coverage, plus end-to-end runs of the deploy bundle (`e2e/`).
- TypeScript checks unused code; Code Quality findings resolved.
- Dependencies updated (Wrangler 4, Miniflare 5, Vitest 5, workers-types 5); `compatibility_date` 2026-11-01.
- Database migrations `0001`–`0004` (see `migrations/README.md`); the Worker creates `0002`–`0004` itself if missing.

## 1.1.1 — 2026-05-31
- Semicolon-insertion and code quality fixes; initial test suite.

## 1.1.0 — 2026-05-30
- Refactor for maintainability.

## 1.0.0 — 2026-05-24
- Initial release and source code publication.
