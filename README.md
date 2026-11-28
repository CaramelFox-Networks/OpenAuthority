# OpenAuthority

Experimental constrained-root trust infrastructure with continuous DNS verification, transparency logging, and reproducible trust store exports.

OpenAuthority explores an alternative trust distribution model where certificate authorities are:
- constrained to explicitly verified namespaces,
- continuously re-validated,
- transparently audited,
- and cryptographically logged.

This project is intentionally experimental and research-oriented.

---

## Features

- Constrained certificate authority trust model
- Continuous DNS TXT ownership verification
- Multi-resolver verification support
- Append-only transparency log with Merkle proofs
- External timestamp anchoring support (RFC3161/Rekor)
- Reproducible trust store exports
- Signed export manifests
- Signed checkpoints anchored in Sigstore Rekor and RFC 3161
- Trust store releases bound to the log, with per-CA evidence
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

Certificate authorities are verified using DNS TXT proofs and periodically re-validated. Successful verification events are recorded in an append-only audit log protected by:
- signed checkpoints anchored in Rekor and RFC 3161,
- Merkle tree inclusion proofs,
- and optional external timestamp anchoring.

Trust store exports are deterministic and independently verifiable.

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

Create a local Wrangler configuration:

```bash
cp wrangler-example.toml wrangler.toml
```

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
`migrations/README.md` for the query to find them). The Worker also creates the tables added by 0002 and 0003 itself if
they are missing, so exports keep working if a migration hasn't been applied. Migration files contain no SQL comments.

Run locally:

```bash
wrangler dev
```

Check, test and deploy:

```bash
npm run typecheck && npm test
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