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

A live instance runs at [openauthority.dev](https://openauthority.dev). The design is described in the
[whitepaper](<OpenAuthority Whitepaper.pdf>) ([LaTeX source](docs/whitepaper/openauthority.tex)), and
every format and rule in the [protocol specification](docs/PROTOCOL.md).

---

## Features

- Constrained certificate authority trust model (mandatory, critical X.509 Name Constraints)
- Continuous DNS TXT ownership verification: two independent public resolvers (of Cloudflare, Google and Quad9) must
  agree; for DNSSEC-signed zones the answer must also validate to the root at check time, and the answer and its
  chain are recorded so the monitor can validate them again
- RDAP verification of permitted IP ranges, at the registry IANA's bootstrap names for each range
- Append-only RFC 6962 transparency log with inclusion and consistency proofs
- Signed checkpoints anchored in Sigstore Rekor and RFC 3161
- Trust store releases derived from the log: signed, reproducible, with per-CA evidence and inclusion proofs, and each
  CA's DNSSEC status (proven, partial or none)
- Raw DNS / RDAP evidence for every check
- An independent monitor: re-verifies the whole log, every anchor and the evidence, including DNSSEC to the root, and
  posts failures to Discord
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
A DNS check passes only when two independent public resolvers (Cloudflare, Google, Quad9) return the record. The
operator's own resolver is queried as a witness and recorded, but never counts, so the operator cannot make a check
pass.
Every verification and status change is recorded in an append-only RFC 6962 audit log protected by:
- signed, chained checkpoints anchored in Rekor and RFC 3161,
- Merkle tree inclusion and consistency proofs.

Which CAs are trusted is derived from that log, so trust store exports are deterministic and independently
verifiable.

To be accepted, a CA must:
- use a modern key and signature algorithm: RSA of at least 3072 bits signing with SHA-256, SHA-384 or SHA-512
  (PKCS#1 v1.5 or PSS), or ECDSA P-384 signing with SHA-384. No P-256, SHA-1, Ed25519 or anything a root program
  wouldn't accept ([docs/CA_POLICY.md](docs/CA_POLICY.md)). CAs already enrolled are held to it too;
- be a self-signed root: its issuer is its subject, it is signed with its own key, and a Key Usage extension, if it has
  one, allows keyCertSign (the signature proves the uploader holds the key);
- mark its Name Constraints extension critical;
- permit at least one dNSName (or exclude all DNS names with a zero-length dNSName and permit IP ranges);
- publish `openauthority-ca-sha512=<SHA-512 fingerprint>` as a TXT record at `_openauthority.<domain>` (or at
  `<domain>`) for each permitted domain;
- for each permitted IP range, carry the same fingerprint in the remarks of an RDAP registration covering the range;
- keep any rfc822Name (email) constraints within its permitted DNS names;
- write constraint names as `example.com` or `.example.com`, without a dot at the end, spaces or empty labels, and
  otherwise be well-formed DER (some X.509 parsers refuse the whole certificate if not;
  [`docs/CA_POLICY.md`](docs/CA_POLICY.md)).

A new CA is probationary for 7 days (checked every 6 hours) and needs 28 successful checks before it is exported;
active CAs are checked every 24 hours. A CA drops out of exports if any of its domains or IP ranges last passed a check
more than 48 hours ago, and is revoked after 3 consecutive failed checks. (An active CA keeps its
standing when it re-enrolls with a reissued certificate. A CA that re-enrolls while still probationary, or is
reinstated after a revocation for failed checks, starts both the 7 days and the 28 checks over.)

---

## Using the trust store

The current release is public, and everything in it can be checked:

```bash
curl -o openauthority.pem "https://openauthority.dev/api/export?format=pem"    # the CA bundle
curl "https://openauthority.dev/api/export?format=json"                        # the signed release with its evidence
```

**What each CA is trusted for.** TLS server and client authentication only. S/MIME only for a CA with permitted
email constraints, which must each fall under a verified domain, so it can't sign for anyone else's mailbox. Never
code signing. The release records this per CA (`trust_purposes`); these formats make the trust store enforce it:

```bash
curl -o openauthority-trusted.pem "https://openauthority.dev/api/export?format=openssl"   # OpenSSL TRUSTED CERTIFICATEs
curl -o openauthority.p11-kit "https://openauthority.dev/api/export?format=p11-kit"       # Fedora, RHEL, Arch (p11-kit)
sudo cp openauthority.p11-kit /etc/pki/ca-trust/source/ && sudo update-ca-trust
```

A plain `pem` bundle, the `.crt` files in the `zip`, and the Apple `mobileconfig` (which can't express it) trust each CA
for everything; use them only where you restrict purposes yourself.

**How strict.** By default an export holds only CAs that can't sign for unverified IP addresses: their `ip_scope` is
`permitted` (IP ranges permitted, each RDAP-verified) or `excluded` (all of IPv4 and IPv6 excluded). Options:

| Parameter | Values |
|---|---|
| `ip_scope` | `bounded` (default), or `any` for every CA in the release |
| `dnssec` | `any` (default), or `proven` for only CAs whose every domain is DNSSEC-proven (a zone signed with a weak algorithm, such as ECDSA P-256, is not) |
| `purpose` | `any` (default), or `email` for only CAs trusted for S/MIME |

For example `?format=pem&ip_scope=any` is every CA. The signed release always covers every CA; an export is a subset
of it (`X-Export-Certificates: 2 of 3`, and `selection` in the JSON).

Other formats: `zip` (each certificate, both restricted formats, the signed manifest, the evidence and a README),
`mobileconfig` (Apple devices; signed when the operator configures a signing certificate), and `bundle` (the same as
`pem`). Every response carries `X-Release-Id`, `X-Checkpoint-Id`, `X-Tree-Root` and `X-Export-Filter` headers.

To verify a release before using it:

1. Check the manifest signature with the log keys, pinned in [`monitor/known-epochs.json`](monitor/known-epochs.json):
   both Ed25519 and ML-DSA-65 for release format 5 ([`docs/LOG_KEYS.md`](docs/LOG_KEYS.md)), P-256 before it.
2. Check that its checkpoint is signed, chained and anchored in Rekor.
3. Check each CA's log entries against the checkpoint root with their inclusion proofs.

[`docs/TRUST_STORE_RELEASES.md`](docs/TRUST_STORE_RELEASES.md) has the exact steps and format.
`POST /api/transparency/verify-snapshot` runs them for you, but doing it yourself, or running the
[monitor](monitor/README.md), is what makes it independent.

**Verify, then install.** The [client](client/README.md) does all of this on your machine, with the keys built into
it (or your own copy), and touches the trust store only if the release verifies. It is one static binary for Linux,
macOS and Windows (amd64 and arm64), attached to each [release](https://github.com/CaramelFox-Networks/OpenAuthority/releases)
with Sigstore build provenance. It installs into the system trust store, restricted to each CA's purposes wherever
the store can express that (p11-kit on Fedora, RHEL and Arch; admin trust settings on macOS; Enhanced Key Usage on
Windows), or writes a file in any of the formats above. It remembers what it installed, takes out CAs that leave
the store, and refuses a log that went back since its last run:

```bash
sudo openauthority install          # Windows: openauthority.exe install, from an Administrator prompt
```

---

## Submitting a CA

1. Issue a CA certificate with a **critical** Name Constraints extension listing the domains (and IP ranges) it may
   issue for. See [Architecture Overview](#architecture-overview) for the rules.
2. Compute its fingerprint, SHA-512 of the DER certificate in lowercase hex:

   ```bash
   openssl x509 -in ca.pem -outform DER | sha512sum
   ```

3. For each permitted domain, publish a TXT record `openauthority-ca-sha512=<fingerprint>` at
   `_openauthority.<domain>`. For each IP range, put the same text in the remarks of the range's RDAP registration.
4. Optionally, check it first. The pre-check runs every check an upload would, reports each one (with what to fix),
   lists the TXT records to publish, and stores nothing:

   ```bash
   curl -F certificate=@ca.pem https://openauthority.dev/api/precheck
   ```

   It answers `ok`, `outcome` (`new`, `reenrollment`, `reinstatement` or `rejected`), `dnsRecords`, and `checks`: one per check, each
   `pass`, `fail` or `warn` (e.g. a zone without DNSSEC), with a `message` and, unless it passed, a `fix`. It allows
   30 requests an hour per address (an IPv6 /64 counts as one), separately from uploads.
5. Upload the certificate (PEM or DER). Every domain and range is checked at once, and the upload is refused if any
   check fails:

   ```bash
   curl -F certificate=@ca.pem https://openauthority.dev/api/upload
   ```

6. The CA is then **probationary**: checked every 6 hours, it joins the trust store after 7 days and 28 successful
   checks. Keep the records in place. A CA whose records disappear drops out of releases, and is revoked after 3
   failed checks in a row.

### After a revocation for failed checks

A CA revoked after 3 failed checks in a row doesn't need a new certificate if the cause was temporary, such as a DNS
or RDAP outage. Put the records back if they were removed, then upload the same certificate again. Every check runs
again as for a new CA (`REQUIRE_DNSSEC_FOR_NEW_CAS` included). If they all pass, the CA keeps its id and history and is
reinstated on probation, which starts over: 7 days and 28 new successful checks before it rejoins releases. The log
records it as `certificate_reinstated` ("Restored status: probationary"), followed by the new checks. The restart is
part of the log eligibility rules ([docs/TRUST_STORE_RELEASES.md](docs/TRUST_STORE_RELEASES.md), rules 4 and 6), so
releases, `verifyRelease()` and the monitor all check it. If a check still
fails, nothing changes. The pre-check reports this as outcome `reinstatement`, with the CA's id in `reinstates`.

This applies only to a revocation for failed checks. A CA revoked by the key or name constraint policy is reinstated by
the policy re-evaluation if the policy later allows it, and an expired certificate can't be uploaded.

Progress is public at `/api/certificate/<id>` and `/api/certificate/<id>/audit`.

### Re-enrolling a CA

A CA can replace its certificate with a reissued one and keep its status and check history. An active CA stays
active: it has already passed probation. A CA that is still probationary starts probation over from the
re-enrollment (7 days and 28 new successful checks), since it hasn't yet shown a sustained record. For example, a CA that left IP addresses unconstrained (`ip_scope: "unconstrained"`, left out of strict
exports) can reissue its root excluding them. The new certificate must:

- use the **same key** as the one it replaces;
- grant **no more** than it: every permitted DNS name, IP range and email must be within the old ones, and every
  old exclusion kept (adding exclusions or narrowing names is fine; anything new needs a fresh enrollment);
- pass the same checks as an enrollment, so publish the TXT record for the **new** fingerprint first (keep the old
  one until the re-enrollment is done).

A CA can be re-enrolled 32 times; after that it needs a new key and a fresh enrollment.

Upload it the same way as a new CA (the website's upload form, or `/api/upload`). A certificate with the key of a CA
already in the store is recognized as a reissue and re-enrolls that CA (the response has `reenrolled: true` and
`replaces`). `POST /api/reenroll` does the same with an explicit CA id, for when several CAs share the key:

```bash
curl -F certificate=@reissued-ca.pem -F ca_id=<id> https://openauthority.dev/api/reenroll
```

The old certificate becomes `superseded` and leaves the next release; the new one takes its place. Both are in the
log (`certificate_superseded`, `certificate_reenrolled`), and the monitor checks the key and the narrowing from the
two certificates itself. A reissue that grants more than the old certificate is refused (400, with the
`broadenings`).

A reissued certificate enrolled as a separate CA before uploads recognized reissues can be uploaded again: while that
duplicate is still probationary with nothing in the log but its enrollment, the original CA is re-enrolled into it
(200, `adopted: true`), so it takes the original's status and history.

---

## Public API

All under `https://openauthority.dev/api`. Only upload and re-enrollment change anything.

**`/api/v2` is the stable API**: the same endpoints under `https://openauthority.dev/api/v2`, described by an
OpenAPI 3.1 document at [`/api/v2/openapi.json`](schemas/openapi.json) with JSON Schemas (2020-12) for the release,
evidence, log entry, checkpoint, tree head, CA, pre-check report and error documents at
`/api/v2/schemas/<name>.schema.json` ([`schemas/`](schemas)). Changes to v2 are additive (new fields, new paths);
anything incompatible goes to a new version. v2 only serves what the document lists, answers errors as JSON
(`{"error": …}`), returns `consistency_proof` as an object on every checkpoint route, and sends
`OpenAuthority-API-Version: 2`. The unversioned paths stay for existing clients. The tests validate real responses
against the schemas.

| Endpoint | Returns |
|---|---|
| `GET /export?format=pem\|json\|zip\|bundle\|mobileconfig` | The current trust store release |
| `GET /v2/release/summary` | A summary of the current release for display (ids, scope, purposes, DNSSEC status, left-out CAs); no PEMs, evidence or signature, so not a substitute for the signed release |
| `GET /transparency/snapshot` | The current release with its evidence and anchors |
| `GET /transparency/tree-head` | The latest signed tree head and checkpoint |
| `GET /transparency/checkpoints`, `GET /transparency/checkpoint/<id>` | Signed checkpoints and their Rekor and RFC 3161 anchors |
| `GET /transparency/proof/<entry id>` | An inclusion proof for one log entry |
| `GET /transparency/consistency?oldSize=&newSize=` | A consistency proof between two tree sizes |
| `GET /transparency/public-key` | The log's signing key, and its verifier key for the checkpoints' signed notes |
| `GET /audit-log` | The log entries, paginated (`page`, `limit`, `ca_id`) |
| `GET /certificates`, `GET /certificate/<id>`, `GET /certificate/<id>/audit` | CAs (with their DNS, IP and email constraints), one CA, one CA's log entries |
| `GET /evidence/<sha256>` | The raw DNS or RDAP evidence behind a check |
| `GET /feeds/domain/<domain>.atom\|.json` | Enrollments and status changes of the CAs whose permitted names reach a domain (Atom or JSON Feed) |
| `GET /feeds/trust-store.atom\|.json` | CAs added to and removed from the trust store, release by release |
| `GET /health` | Service status, and each cron step's last run, last success and failures in a row |
| `POST /transparency/verify-snapshot` | Verifies a submitted release (60 requests an hour per address) |
| `POST /precheck` | Runs every upload check on a certificate (multipart field `certificate`) and reports each one, storing nothing |
| `POST /upload` | Submits a CA (multipart field `certificate`); a reissue of a CA in the store re-enrolls it, and the certificate of a CA revoked for failed checks is re-verified (200) |
| `POST /reenroll` | Replaces a CA's certificate with a narrower one, same key (fields `certificate`, `ca_id`) |

### Feeds for domain owners

Subscribe to your domain in any feed reader to see when a CA claims a name under it:

```
https://openauthority.dev/api/feeds/domain/example.com.atom     (or .json, JSON Feed 1.1)
```

It lists, newest first, every enrollment, promotion, revocation, expiry, re-enrollment and constraint
re-evaluation of the CAs whose permitted DNS names reach `example.com`: a constraint on the domain itself, on a
parent (`.com`) or on a name below it (`shop.example.com`). Each item links to the CA and to the log entry's
inclusion proof. `https://openauthority.dev/api/feeds/trust-store.atom` (or `.json`) lists each release that added
or removed CAs, and which. Both come from the public log and releases; there is nothing to sign up for. Feeds are
cached for five minutes.

Each CA in `/certificates` and `/certificate/<id>` carries, besides its subject, fingerprints, status and dates:

| Field | Meaning |
|---|---|
| `name_constraints_dns`, `name_constraints_ip`, `name_constraints_email` | Permitted DNS names, IP ranges and email (rfc822Name) constraints |
| `ip_scope` | `permitted`: IP ranges are permitted, each RDAP-verified. `excluded`: no permitted ranges, and all of IPv4 and IPv6 (`0.0.0.0/0`, `::/0`) excluded, so the CA can't issue for any IP address. `unconstrained`: anything else, including partial exclusions; the CA can sign for IP addresses nothing verifies. |
| `key` | `{ type, bits?, curve?, signature_algorithm }`, e.g. `{ "type": "RSA", "bits": 4096, "signature_algorithm": "sha512WithRSAEncryption" }` or `{ "type": "EC", "curve": "P-256", "signature_algorithm": "ecdsa-with-SHA256" }`. `null` if the stored certificate doesn't parse. |
| `last_success_at` | The latest successful DNS or RDAP check, or `null` if there has been none. A CA drops out of releases 48 hours after it, or sooner if one of its other domains or IP ranges stopped passing. (`verified_at` is set only at enrollment; `last_check_at` includes failed checks.) |
| `consecutive_failures` | Failed checks in a row; the CA is revoked at 3 |
| `superseded_by`, `reenrolled_from` | (details only) the re-enrollment that replaced this CA, or that it replaced; a replaced CA's `status` is `superseded` |
| `history_ca_ids` | (details only) this CA and those it was re-enrolled from, whose entries make up `audit_log` and the totals |
| `first_seen`, `probation_started_at` | (details only) when the CA was first enrolled (across re-enrollments), and when its probation started: `first_seen`, or the latest restart (a re-enrollment while still probationary, or a reinstatement after a revocation for failed checks). The 7 days run from `probation_started_at`. |

`ip_scope`, `key` and `name_constraints_email` are read from the stored certificate itself.

---

## Security Notes

This project includes:
- explicit threat model documentation ([`THREAT_MODEL.md`](THREAT_MODEL.md)),
- defensive ASN.1 parsing,
- hardened DNS packet parsing,
- resource exhaustion protections,
- and audit log integrity verification.

That said:

> This software is experimental and has not undergone formal security review or external audit.

Do not rely on it for production-critical trust decisions without independent evaluation.

To report a vulnerability, see [`SECURITY.md`](SECURITY.md). Please don't open a public issue.

### Verifying a release

Each GitHub release carries the Worker script (`openauthority-worker-<tag>.tar.gz`, the `index.js` that
`wrangler deploy` uploads), the monitor (`openauthority-monitor-<tag>.tar.gz`), a CycloneDX SBOM for each, and
`SHA256SUMS`. All of them are built by [`release.yml`](.github/workflows/release.yml) from the tag and attested with
Sigstore: the signature is bound to that workflow's GitHub identity and recorded in Sigstore's public transparency log.

```bash
gh attestation verify openauthority-worker-<tag>.tar.gz --repo CaramelFox-Networks/OpenAuthority
gh attestation verify openauthority-worker-<tag>.tar.gz --repo CaramelFox-Networks/OpenAuthority \
  --predicate-type https://cyclonedx.org/bom          # the SBOM attestation
```

The archives are reproducible: building the tag yourself (`npm ci && npx wrangler deploy --dry-run --outdir out`)
gives the same `index.js`. Dependencies are locked (`package-lock.json`, pinned `requirements*.txt`), workflow actions
are pinned to commit SHAs, and Dependabot proposes updates only once a version has been public for two weeks.

---

## Independent Monitoring

The transparency log can be checked by anyone. [`monitor/`](monitor/README.md) contains a standalone verifier that
re-derives every leaf, root, checkpoint and proof from the public API, verifies every Rekor and RFC 3161 anchor, and
detects rewritten history between runs. It runs on a schedule in this repository, but its value comes from people
other than the operator running it.
The log is also published as static [C2SP tlog-tiles](https://c2sp.org/tlog-tiles) at `https://tlog.openauthority.dev/`,
so monitors and other tlog clients can follow it without the API
([`docs/TLOG_MIRROR.md`](docs/TLOG_MIRROR.md)); `monitor/oa_tiles.py` verifies it, and `oa_monitor.py --mirror`
compares it with the API.
[`openauthority-log-archive`](https://github.com/CaramelFox-Networks/openauthority-log-archive) keeps an independently
verified copy of the full log, every checkpoint and all evidence, and can be forked to keep your own.

The log was reset once, before the current history began; see [`docs/LOG_EPOCHS.md`](docs/LOG_EPOCHS.md).

Every trust store export is a **release** tied to one signed checkpoint, carrying the log entries and inclusion
proofs behind each CA ([`docs/TRUST_STORE_RELEASES.md`](docs/TRUST_STORE_RELEASES.md)); each DNS and RDAP check keeps
the raw responses it saw ([`docs/VERIFICATION_EVIDENCE.md`](docs/VERIFICATION_EVIDENCE.md)).

Every format and rule (log entries, the tree, checkpoints, keys, evidence, eligibility and releases) is specified,
separately from the code, in [`docs/PROTOCOL.md`](docs/PROTOCOL.md), for anyone writing their own verifier or
auditing this one.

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

The log moves to hybrid Ed25519 + ML-DSA-65 keys (`LOG_ED25519_SEED`, `LOG_MLDSA65_SEED`, generated with
`scripts/generate-log-keys.py`); the P-256 key cross-signs the transition and keeps signing Rekor anchors. See
[docs/LOG_KEYS.md](docs/LOG_KEYS.md) for the procedure.

Create the queue the per-CA checks run on (once, before the first deploy). Each cron run queues the CAs that are due,
and each is checked in its own invocation. Without the queue bindings in `wrangler.toml`, up to 20 CAs are checked
inline per cron run.

```bash
wrangler queues create openauthority-verify
```

Create the public bucket for the static tlog mirror, served at a custom domain that matches `TLOG_ORIGIN` (or remove
`TLOG_BUCKET` from `wrangler.toml`); see [docs/TLOG_MIRROR.md](docs/TLOG_MIRROR.md):

```bash
wrangler r2 bucket create openauthority-tlog
wrangler r2 bucket domain add openauthority-tlog --domain tlog.openauthority.dev --zone-id <zone id> --min-tls 1.2
```

Create the private bucket for the daily database export (or remove `BACKUP_BUCKET` from `wrangler.toml`). Restores,
from D1 Time Travel or from the export, are in [docs/BACKUPS.md](docs/BACKUPS.md).

```bash
wrangler r2 bucket create openauthority-backups
wrangler r2 bucket lifecycle add openauthority-backups expire-backups backups/ --expire-days 90
```

When something goes wrong in production (an outage, a suspected key compromise, a log that can't be continued, a root
KSK rollover), follow the runbooks in [docs/runbooks/](docs/runbooks/README.md).

Optional: `DISCORD_WEBHOOK_URL` (notifications), `SIGNING_PUBLIC_KEY_PEM`, `REKOR_URL`, and
`CONSTRAINT_REEVALUATION_MODE = "report"` to only log what the constraint re-evaluation would change. With a webhook,
`DISCORD_NOTIFY = "changes"` posts only failed checks and status changes (the default, `"all"`, also posts each
successful check), and `PUBLIC_API_URL` sets the base of the links in each message (default
`https://openauthority.dev/api`). `REQUIRE_DNSSEC_FOR_NEW_CAS = "true"` refuses new CAs unless every domain's check is
DNSSEC-proven (existing CAs are unaffected). To sign the Apple profile, set `MOBILECONFIG_SIGNING_KEY` (PKCS#8, PEM or base64)
and `MOBILECONFIG_SIGNING_CERT` (PEM: the signing certificate, then any intermediates) as secrets; RSA and ECDSA
P-256/P-384 keys are supported, and devices show the profile as verified when the chain leads to a root they trust. A
cron step that starts failing, or recovers, is also posted, and so are log
entries left without a checkpoint for over 2 hours and CAs whose check is over 2 hours late. The transparency monitor posts its own alerts; see
`monitor/README.md`.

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
`migrations/README.md` for the query to find them). The Worker also creates the tables and index added by 0002 to 0006 itself if
they are missing, so exports keep working if a migration hasn't been applied. Migration files contain no SQL comments.

Run locally:

```bash
wrangler dev
```

Check, test and deploy:

```bash
npm run typecheck && npm run lint && npm run test:coverage
ruff check . && python3 -m unittest discover -s monitor
wrangler deploy
```

`e2e/` runs the deployable bundle end to end against a local database, including an upgrade of a copy of
production; see `e2e/README.md`.

---

## Contributing

Issues and pull requests are welcome. Before opening a pull request, run the checks CI runs: `npm run typecheck`,
`npm run lint` (oxlint, `.oxlintrc.json`), `ruff check .` (`ruff.toml`), `npm run test:coverage` (it enforces
coverage thresholds), and, for `monitor/`, the monitor tests at 100% line and
branch coverage (see [`monitor/README.md`](monitor/README.md#tests)), and for `client/`, `go vet` and `go test ./...`
(see [`client/README.md`](client/README.md#building)). The monitor uses only the Python standard library plus
`cryptography`, the client only Go's standard library plus `circl` (ML-DSA, Ed448) and `x/sys` (Windows), and
neither shares code with the service or with each other; keep it that way. What they must agree on is pinned by the
shared test vectors in [`conformance/`](conformance/README.md): a change to a rule updates them and every
implementation together. The DNS, certificate, JCS and Merkle code is also fuzzed with property-based tests (`tests/fuzz.ts`
with fast-check, `monitor/test_fuzz.py` with Hypothesis; `FUZZ_RUNS=20000` / `HYPOTHESIS_PROFILE=fuzz` for a long run),
and mutation-tested weekly ([`mutation.yml`](.github/workflows/mutation.yml); `npm run test:mutation` locally, or
`mutmut run` in `monitor/`). A surviving mutant is a change no test notices: add a test for it.

---

## License

Licensed under the GNU Affero General Public License v3.0 or later.

See `LICENSE` for details.

---

## Trademark Notice

“OpenAuthority” and “CaramelFox” are trademarks or service marks of CaramelFox Networks LLC.

The AGPL license does not grant rights to use project branding, trademarks, or service marks.
