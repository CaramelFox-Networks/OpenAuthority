# OpenAuthority

[![Transparency monitor](https://github.com/CaramelFox-Networks/OpenAuthority/actions/workflows/monitor.yml/badge.svg?event=schedule)](https://github.com/CaramelFox-Networks/OpenAuthority/actions/workflows/monitor.yml)
[![Tests](https://github.com/CaramelFox-Networks/OpenAuthority/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/CaramelFox-Networks/OpenAuthority/actions/workflows/test.yml)
[![Release](https://img.shields.io/github/v/release/CaramelFox-Networks/OpenAuthority)](https://github.com/CaramelFox-Networks/OpenAuthority/releases/latest)
[![License: AGPL-3.0](https://img.shields.io/github/license/CaramelFox-Networks/OpenAuthority)](LICENSE)
[![Log entries](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fopenauthority.dev%2Fapi%2Ftransparency%2Ftree-head&query=%24.treeSize&label=log%20entries&color=blue)](https://openauthority.dev/api/transparency/tree-head)
[![Checkpoint](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fopenauthority.dev%2Fapi%2Ftransparency%2Ftree-head&query=%24.checkpointId&label=checkpoint&color=blue)](https://openauthority.dev/api/transparency/tree-head)

Experimental constrained-root trust infrastructure with continuous DNS verification, transparency logging, and reproducible trust store exports.

OpenAuthority explores an alternative trust distribution model where certificate authorities are:
- constrained to explicitly verified namespaces,
- continuously re-validated,
- transparently audited,
- and cryptographically logged.

This project is intentionally experimental and research-oriented.

---

## Features

- Constrained certificate authority trust model (mandatory, critical X.509 Name Constraints)
- Continuous DNS TXT ownership verification across multiple resolvers; for DNSSEC-signed zones the answer and its
  chain to the root are recorded, and the monitor validates them
- RDAP verification of permitted IP ranges
- Append-only RFC 6962 transparency log with inclusion and consistency proofs
- Signed checkpoints anchored in Sigstore Rekor and RFC 3161
- Trust store releases derived from the log: signed, reproducible, with per-CA evidence and inclusion proofs
- Raw DNS / RDAP evidence for every check
- An independent monitor
- Cloudflare Workers + D1 deployment model

---

## Design Goals

OpenAuthority is designed around several core principles:

- Minimize implicit trust
- Make trust decisions observable and auditable
- Reduce authority scope using constraints
- Continuously verify ownership instead of relying on static issuance
- Support reproducible and independently verifiable exports

---

## Non-Goals

OpenAuthority is not:
- a replacement for the WebPKI,
- a browser-integrated CA ecosystem,
- or production-ready Internet trust infrastructure.

This project exists to explore constrained trust distribution and transparency mechanisms.

---

## Architecture Overview

Certificate authorities are verified using DNS TXT proofs (and RDAP for IP ranges) and periodically re-validated.
Every verification and status change is recorded in an append-only RFC 6962 audit log protected by:
- signed, chained checkpoints anchored in Rekor and RFC 3161,
- Merkle tree inclusion and consistency proofs.

Which CAs are trusted is derived from that log, so trust store exports are deterministic and independently
verifiable.

To be accepted, a CA must:
- mark its Name Constraints extension critical;
- permit at least one dNSName (or exclude all DNS names with a zero-length dNSName and permit IP ranges);
- publish `openauthority-ca-sha512=<SHA-512 fingerprint>` as a TXT record at `_openauthority.<domain>` (or at
  `<domain>`) for each permitted domain;
- for each permitted IP range, carry the same fingerprint in the remarks of an RDAP registration covering the range;
- keep any rfc822Name (email) constraints within its permitted DNS names.

A new CA is probationary for 7 days (checked every 6 hours) and needs 28 successful checks before it is exported;
active CAs are checked every 24 hours. A CA drops out of exports if its last successful check is more than 48 hours
old, and is revoked after 3 consecutive failed checks.

---

## Security Notes

This project includes:
- explicit threat model documentation,
- defensive ASN.1 parsing,
- hardened DNS packet parsing,
- resource exhaustion protections,
- and audit log integrity verification.

That said:

> This software is experimental and has not undergone formal security review or external audit.

Do not rely on it for production-critical trust decisions without independent evaluation.

---

## Independent Monitoring

The transparency log can be checked by anyone. [`monitor/`](monitor/README.md) contains a standalone verifier that
re-derives every leaf, root, checkpoint and proof from the public API, verifies every Rekor and RFC 3161 anchor, and
detects rewritten history between runs. It runs on a schedule in this repository, but its value comes from people
other than the operator running it.

The log was reset once, before the current history began; see [`docs/LOG_EPOCHS.md`](docs/LOG_EPOCHS.md).

Every trust store export is a **release** tied to one signed checkpoint, carrying the log entries and inclusion
proofs behind each CA ([`docs/TRUST_STORE_RELEASES.md`](docs/TRUST_STORE_RELEASES.md)); each DNS and RDAP check keeps
the raw responses it saw ([`docs/VERIFICATION_EVIDENCE.md`](docs/VERIFICATION_EVIDENCE.md)).

---

## Deployment

OpenAuthority currently targets:

- Cloudflare Workers
- Cloudflare D1

### Basic Setup

Install dependencies:

```bash
npm install
```

Edit `wrangler.toml` for your account: the D1 `database_id`, the route, and `TIMESTAMP_SERVICE_URL`. Set the
signing keys as secrets (`SIGNING_PRIVATE_KEY`, PKCS#8 base64; `SIGNING_PUBLIC_KEY`, SPKI base64):

```bash
wrangler secret put SIGNING_PRIVATE_KEY
wrangler secret put SIGNING_PUBLIC_KEY
```

Optional: `DISCORD_WEBHOOK_URL` (notifications), `SIGNING_PUBLIC_KEY_PEM`, `REKOR_URL`, and
`CONSTRAINT_REEVALUATION_MODE = "report"` to only log what the constraint re-evaluation would change. With a webhook,
`DISCORD_NOTIFY = "changes"` posts only failed checks and status changes (the default, `"all"`, also posts each
successful check), and `PUBLIC_API_URL` sets the base of the links in each message (default
`https://openauthority.dev/api`). The transparency monitor posts its own alerts; see `monitor/README.md`.

Create the database schema (new installs):

```bash
wrangler d1 execute <DATABASE_NAME> --file=schema.sql
```

Upgrading an existing database: apply `migrations/` **before** deploying new code (they are safe to apply under the
previous release, and idempotent):

```bash
npm run db:migrate -- --remote        # wrangler d1 migrations apply openauthority-db --remote
```

`migrations/0001_unique_tree_position.sql` refuses to apply if two log entries share a position (see
`migrations/README.md` for the query to find them). The Worker also creates the tables added by 0002 to 0004 itself if
they are missing, so exports keep working if a migration hasn't been applied. Migration files contain no SQL comments.

Run locally:

```bash
wrangler dev
```

Check, test and deploy:

```bash
npm run typecheck && npm run test:coverage
python3 -m unittest discover -s monitor
wrangler deploy
```

`e2e/` runs the deployable bundle end to end against a local database, including an upgrade of a copy of
production; see `e2e/README.md`.

---

## License

Licensed under the GNU Affero General Public License v3.0 or later.

See `LICENSE` for details.

---

## Trademark Notice

“OpenAuthority” and “CaramelFox” are trademarks or service marks of CaramelFox Networks LLC.

The AGPL license does not grant rights to use project branding, trademarks, or service marks.
