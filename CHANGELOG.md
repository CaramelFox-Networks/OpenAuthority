# Changelog

## 3.3.0 — 2026-12-25

Stricter verification in the client, the monitor and the Worker, DNS checks for unsigned domains under suffixes such as
`co.uk`, and a rewritten whitepaper. The log and the release format don't change.

**Upgrading:** update the client; 3.2.0 and earlier lack the checks below. Deploy the monitor no later than the Worker,
because older monitors call the evidence of the newly supported domains invalid. There is no migration to apply.

### Security
Comparing the whitepaper's claims with the code turned up ways in which a dishonest operator could have got more past
the client and the monitor than the documentation said. All are closed in the monitor, in the client except where only
the whole log can show it, and in `verifyRelease()` where it applies. The whole live log and its current release pass.
**Client 3.2.0 and earlier don't make these checks.**

- **The names a certificate permits must be the names that were checked** (new rule 8, `docs/PROTOCOL.md` §9.2). A CA
  whose certificate also permitted a name with no passed check would have been accepted. The Worker now leaves such a
  CA out of a release, with the reason.
- **The rules can't be loosened in the release they judge.** 28 checks, 7 days and 48 hours are fixed; a release that
  states other values is refused, where its own values used to be applied.
- **A check's evidence must be for that check**: its own domain, certificate and time (`docs/PROTOCOL.md` §8.1). The
  signatures on a DNSSEC answer were validated, but not that the answer was about the name being checked, or was
  recorded when the log says. A correctly signed answer about another name, or an expired one, could have passed.
- **An entry can't be dated away from the checkpoints around it** (5 minutes allowed). A check dated ahead would have
  counted as fresh until then.
- **The client reads only what was hashed.** Go's JSON decoder also accepts a key in another case (`Success`), so a
  release could show the client a passed check where the log has a failed one. Keys now have to match exactly, and a
  key that appears twice is refused, in the monitor too.
- **The monitor judges each certificate in a release by itself.** It looked them up by CA id, partly in the unsigned CA
  list, so a certificate that was never logged could be listed under a genuine CA's id. A release may now list an id
  only once.
- **After a re-enrollment, only checks of the new certificate count** for rules 5 and 8. Checks logged under the old
  CA's id used to count as well. A CA id can be added only once.
- **The subject and expiry date a release gives must be the certificate's.** The service copied both from its database,
  and no verifier compared them. The subject also stands in a comment line above each certificate in the PEM and OpenSSL
  exports, so a CA whose subject has a line break could have added another certificate to them. Certificates with a
  control character in a name are now refused and left out of releases, exports replace such characters, and each
  certificate must be one plain PEM block. No CA in the log has such a name.
- **A log entry names one certificate, at its end.** The fingerprint was looked for anywhere in the entry, and the CA's
  own subject stands before it. A CA with a subject like `CN=Fingerprint: <another certificate's>` would have had two
  certificates by the log, of which only one was ever shown or checked. The short form of a fingerprint, which old
  entries have, no longer counts in new ones.
- **A re-enrollment must name the certificate that the CA it replaces had by the log, and be the only one.** It could
  otherwise have handed that CA's history to a certificate the log never tied to it, or to a second successor that has
  the history without the first one's revocation. Nor can a re-enrollment be repeated, which would have undone the
  new CA's own revocation.
- **A replaced CA stays replaced, and a reinstatement can't undo any revocation.** By the rules as they were, a
  promotion brought back a superseded CA, and a reinstatement could make any revoked CA active at once. Without new
  checks, only a revocation by the CA policy can now be undone, to at most the status it took away.
- **Unsigned answers for a zone that the evidence itself proves signed are refused** by the client and the monitor too,
  not only by the service.
- **Only the independent resolvers' answers decide a check's DNSSEC status**, for the name at which they agreed. One
  signed answer from the operator's resolver could have made a genuine check fail in the monitor for good.
- **Copies of published signatures in Rekor can't stop the monitor.** Anyone can add them, and each run fetched all of
  them. Now it remembers those it has seen, and looks at up to 1,000 new ones a run.
- **A DNS lookup that a resolver couldn't answer no longer counts as an unsigned zone** in the monitor's live lookups.
- **A certificate in a release must say that it is a CA** (Basic Constraints), as the service already required.
- **The monitor compares a release's evidence with the log**, so a revocation left out of it is reported directly, and
  it fails on a release older than the last one it saw and on a checkpoint dated ahead. The client refuses a release
  dated ahead too; one would have stayed fresh until then.
- **Times are read strictly, the same way in all three implementations.** Hour 24 or a leap second was read by some and
  refused by others. White space in a TXT record now means ASCII white space everywhere, for the same reason.
- **A re-enrollment is refused after the 32nd of a CA.** Each one lengthens the history that every verifier has to
  replay.
- **Every check since December 2026 must name its evidence**, evidence without `weak_links` is accepted only from
  before they existed, and an RDAP response must be for a network that holds the range.
- **A CA certificate must have a form that every X.509 parser reads** (`docs/CA_POLICY.md`). The Worker accepted
  certificates that Go refuses, for example with a dot at the end of a constraint name, an extension twice, or lengths
  that aren't DER. The client refused the whole release then, so one CA could have blocked every client's updates. All
  four CAs in the log pass.
- **A certificate that the client can't read no longer blocks the others.** The client leaves it out, with a warning,
  and goes on if everything else about the release holds, including that certificate's hashes and log entries. A
  certificate that it can read and that breaks a rule still makes it refuse the release.
- **A Key Usage extension longer than the nine bits it has is refused.** The Worker read it as a floating-point number,
  so a long one could seem to allow signing certificates when it didn't. The client would have refused every release
  with such a CA in it. No CA in the log has one.
- **A CA that the client couldn't take out of the macOS or Windows trust store is tried again.** After one failure, such
  as a declined dialog, the client forgot about it, and it stayed trusted, even if it was revoked. The client now
  records what may be in the store before it changes anything, so an installation stopped halfway can be undone too, and
  one CA that the system can't take doesn't hold up the others.
- **The Worker checks RSA signatures of DNSSEC itself.** Cloudflare's runtime only takes RSA keys with the exponents 3,
  17, 37 and 65537. A zone signed with another one looked unsigned to the Worker, so an answer without its signatures
  passed, and the monitor would have failed on it for good. The shared vectors now also run in that runtime. CA
  certificates must have the exponent 65537 for the same reason; every CA in the log does.
- **Which answers count as signed is the same in all three** (`docs/PROTOCOL.md` §8.2): a record outside the answer
  section of one resolver's reply could have made a passed check fail in the monitor. The Worker now also refuses a
  reply that doesn't repeat the question, as the monitor always did.
- **The three DNSSEC validators agree on more odd input**: small RSA keys, exponents with zeros in front, a DS record
  without a digest (which the client took as matching any key with the same tag), a signature cut short, and names with
  letters that only Unicode lowers. A proven answer could have been invalid to the client or the monitor.
- **The client prints no control characters from a release or a server**, which could have hidden a failure in a
  terminal.
- **The client changes nothing for a system that this isn't** (`--system fedora` on Debian). It used to write the
  file, fail, and then fail on every later run.
- **An answer signed only with algorithms that the service lacks** (`unsupported`) is accepted by the client and the
  monitor as the service accepts it, as no better than unsigned, and only if no zone of its name is proven signed
  (`docs/PROTOCOL.md` §8.2). They called it invalid.
- **A certificate or an API answer that the monitor can't handle fails its check**, and the other checks go on. What
  can't be fetched from Rekor, the mirror or live DNS is reported as not checked (exit status 2), without losing the
  results of the other checks: that Rekor or the mirror was down used to count as a failed check, and that no live DNS
  lookup worked as a passed one. An exception used to end the run without a report, and a CA owner could cause one. The
  Discord alert now says that the monitor failed instead of that it had an error.
- `POST /transparency/verify-snapshot` refuses a `manifestSha256` that isn't the manifest's, a release format it doesn't
  know, a key that appears twice, and a hybrid release whose place relative to the key transition is wrong.
- Re-enrolling (or pre-checking a reissue of) a CA whose stored certificate no longer meets the policy answers with the
  reason instead of HTTP 500.

### Changed
- **The whitepaper is rewritten from scratch** (version 2.0) for the system as it runs now, and its LaTeX source is in
  `docs/whitepaper/`. It states the security properties with their assumptions, reports on seven months of the live
  log, and says which gaps in the client and the monitor writing it turned up (closed; see Security).
- **The client's README no longer sends Java users to the exported roots.** Java ignores name constraints in a root
  that is in its trust store, so such a CA could issue for any name there.
- `docs/PROTOCOL.md` said that every status event has `success: true` (revocations and expiries have `false`) and that
  every CA left out of a release is listed as `excluded` (only those the database has as active are).
- **The cron job runs on three schedules** instead of every step every 30 minutes, set apart so they never fire
  together (`wrangler.toml`, `SCHEDULES` in `src/jobs/cron.ts`):
  - every 30 minutes, at :00 and :30, the log: the CAs that are due are checked, then new entries are
    checkpointed, anchored, released and mirrored;
  - hourly at :15, housekeeping: stored constraints are re-derived before anything is promoted, rate-limit
    counters are pruned, and the daily backup carries on;
  - every 6 hours at :45, the consistency proof backfill, which reads every checkpoint and only has work after a
    format change.

  How soon a change reaches a release is unchanged. A run from a cron that isn't one of these (a manual trigger) runs
  every step. A failing step's Discord alert now says it is retried on its next scheduled run.
- **A CA's check is logged in one batch**, together with the CA's new state: every domain and IP range, and the
  revocation if there is one. It used to be one write per domain. The entries of a check now share one `checked_at`,
  as an upload's always have.
- **`POST /transparency/verify-snapshot` allows 60 requests an hour per address**, and refuses a release that doesn't
  have exactly one evidence document per listed certificate without checking the documents. Inclusion proofs longer
  than any real one are refused unhashed, and of the release's `rules` only the known fields are read. The 8 MB body
  limit now also holds for a request that doesn't declare its length.
- **Rate limits count an IPv6 client by its /64**, not by single address.
- **The monitor's tests run in their own workflow** (`monitor-tests.yml`). Every scheduled run used to repeat them
  first, and a failure there would have skipped the monitor without a Discord alert.
- The client is built with Go 1.27.5, which fixes four vulnerabilities in Go's standard library (GO-2026-7038,
  GO-2026-7049, GO-2026-7051, GO-2026-7052).

### Added
- **Conformance vectors** for rule 8 (`conformance/coverage.json`), for which check an evidence document belongs to
  (`conformance/evidence-binding.json`), for each way a status can and can't change, for the text of a subject
  (`subjects` in `conformance/certificates.json`) and for which TXT records match (`conformance/txt-records.json`).
- **An `overdue checks` cron step** fails, and so alerts, when a CA becomes more than 2 hours past its due check. A
  queued check that kept throwing was dropped after its retries with nothing but a console message, and the CA would
  have left the trust store after 48 hours without anyone being told.
- **Workers Logs are turned on** (`[observability]` in `wrangler.toml`): the Worker's console output is kept for 7
  days. Request details, which include client addresses, are not stored.

### Fixed
- **Unsigned domains directly below a signed suffix such as `co.uk` or `com.au` can be verified.** Their DNS checks
  always failed: the suffix is a signed zone, so the missing signatures looked stripped. The Worker, the monitor and the
  client now read the suffix's own signed proof (NSEC or NSEC3) that it delegates the domain without DNSSEC
  (`docs/PROTOCOL.md` §8.2). The evidence of such a check includes that proof.
- **A failed lookup at `_openauthority.` no longer fails a check** when the record at the domain itself is found.
- **White space and upper case in the name of a TXT record** (`OpenAuthority-CA-SHA512=`) are passed over in the check,
  as the client and the monitor do.
- **A CA revoked by the policy while it was back on probation returns to probation** when the policy allows it again. It
  returned as active if it had ever been promoted.
- The monitor reads the static mirror before the log, so a checkpoint made in between isn't reported as a mirror ahead
  of the log. It waits for a first release (HTTP 503) as intended, no longer drops non-ASCII labels in a DNS answer, and
  removes an earlier run's report before it starts.
- **A CA's status never changes without its log entry.** Revoking, expiring, promoting and reinstating a CA, and
  correcting its constraints, updated the CA first and appended the log entry in a second write. Had that one failed,
  the change would never have been logged: releases would still have left the CA out, but the public log would not
  have said why. Both are now one batch. A check that throws part-way also leaves nothing behind, where its retry
  would have logged the finished domains again, and a result is dropped if the CA was revoked, re-enrolled or given
  other constraints while it was being checked.
- **Tests no longer reach the network.** The re-enrollment and forged-key tests created checkpoints without
  stubbing `fetch`, so every run of the suite (including each CI run) submitted about 30 entries to the public
  Rekor log, which is permanent, and waited on Rekor and the timestamp service. Whenever either was slow, those tests
  timed out. A test setup file (`tests/helpers/no-network.ts`) now makes any request a test hasn't stubbed fail at
  once; `tests/no-network.ts` checks that.

## 3.2.0 — 2026-12-09

A native verify-and-install client for Linux, macOS and Windows, a written protocol specification, runbooks, and DNS
queries retried with backoff. Evidence entries can now record `attempts`; nothing else changes in the API, the log or
its rules.

### Added
- **DNS queries are retried with backoff** (roadmap #4). A resolver that answers SERVFAIL, times out, can't be reached
  or answers HTTP 429 or 5xx is asked again after 250 ms and then 1 s, three attempts in all, before its result counts
  as a failure. Answers (a wrong or missing record, NXDOMAIN, REFUSED, a malformed response) are not retried. A
  response that needed more than one query records `attempts` in the evidence, and a failure after retries says
  "(after 3 attempts)". The same applies to the DNSKEY and DS queries for the DNSSEC chain. A resolver's brief
  outage is much less likely to fail a check, and with it count toward a CA's consecutive failures.
- **A verify-and-install client for Linux, macOS and Windows** (roadmap #15): [`client/`](client/README.md), one
  static Go binary per operating system and architecture, attached to each release with Sigstore build provenance.
  It fetches the latest release and verifies it with the keys pinned in it (manifest and checkpoint signatures, the
  key transition, each CA's certificate, policy, IP scope and purposes, every evidence entry's leaf hash and
  inclusion proof, the eligibility rules the evidence covers, `contentHash` and freshness), and only then installs
  it: into the system trust store, limited to each CA's purposes where the store can express that (p11-kit on
  Fedora, RHEL and Arch; admin trust settings for SSL and S/MIME on macOS; an Enhanced Key Usage property in the
  Windows root store), or into a file (`pem`, `openssl`, `p11-kit`, byte for byte the API's exports). It remembers
  the checkpoint and what it installed: it refuses a log that went back or doesn't extend the one it saw last
  (consistency proof), takes out CAs that leave the store, and `uninstall` takes everything out. With
  `--dnssec proven` it validates each CA's DNSSEC chain from its evidence, down from the IANA root. A third
  implementation of the rules, after the Worker and the monitor: it shares no code with either and is tested against
  the same conformance vectors. On macOS it never removes an admin trust setting directly, which can make macOS
  ask an administrator to confirm; a change that waits on a confirmation no one gives stops after five minutes,
  and the client says how to install unattended.
- **A written protocol specification** (roadmap #18): [`docs/PROTOCOL.md`](docs/PROTOCOL.md) specifies, separately
  from the code, every format and rule an independent verifier or an auditor needs: log entries and their leaf hashes,
  the tree and proofs, checkpoints and their signatures, signed notes and anchors, the log keys and the key
  transition, domain and IP range checks, evidence, the eligibility rules and status replay, and releases.
- **Runbooks** (roadmap #26): [`docs/runbooks/`](docs/runbooks/README.md) covers incident response (modelled on the
  2026-11-28 migration outage), key compromise for each secret, a log reset to a new epoch, and the root KSK rollover,
  plus the common steps: freezing the log, rolling back, restoring and communicating.

## 3.1.1 — 2026-12-08

Less Worker CPU time, end-to-end tests in CI and monitor improvements. No changes to the API, the log or its rules.

### Changed
- `compatibility_date` 2026-12-01 (was 2026-11-24).
- **Parsed certificates are cached per isolate.** Parsing a stored CA certificate (ASN.1 decoding, the self-signature
  check, name constraints, key policy) was the largest CPU cost after ML-DSA signing, and the same handful of
  certificates were parsed again on every request and in every cron step. `parseCertificate`, `certificateProfile`
  and the CA key policy check now keep up to 256 results per isolate, keyed by the exact PEM/DER, and hand out copies.
  The results don't depend on the time, so a cached result is the same as a fresh one. In a warm isolate, a cron run
  with nothing due goes from ~45 ms to ~4 ms of CPU, re-evaluating stored constraints from ~39 ms to ~8 ms, and
  `GET /api/certificates` from ~25 ms to under 1 ms (4 CAs).
- **The monitor workflow runs hourly** instead of every 6 hours. GitHub ran the 6-hourly schedule about 1.5 times a
  day, with gaps of up to 29 hours. `monitor/README.md` documents this and GitHub's rule that disables scheduled
  workflows after 60 days without repository activity.
- **`SECURITY.md` describes the disclosure process**: what to report and how, what happens next, scope, and
  guidelines for testing against openauthority.dev (whose log is permanent). The website publishes the contact as
  `/.well-known/security.txt`.

### Added
- **End-to-end tests run in CI** (the `e2e` job), with no network. `e2e/production-upgrade.mjs` loads a recorded copy
  of production (`e2e/fixtures/production.json.gz`) into the schema production started from, applies every migration
  twice and runs the new code's first export and cron; `e2e/fresh-install.mjs` makes two CAs, uploads them
  concurrently, runs cron twice and, with `--monitor`, runs the monitor against the result. DNS comes from a fake
  resolver in the harness, Rekor and the timestamp authority are unreachable, and each script fails on any unmet
  expectation. `--live` keeps the old behaviour (live API, real DNS); `--record` refreshes the recorded copy.
  The upgrade scenario had stopped working against today's production data (re-enrolled CAs, hybrid-signed
  checkpoints); it handles both now.
- **The monitor warns when it hasn't run for a while**: with `--state`, a run that finds the last passing run more than
  12 hours ago (`--max-gap-hours`) warns "The last passing run was within 12h".

### Security
- **The key transition is pinned** in `monitor/known-epochs.json` (checkpoint 427). The monitor now fails, instead of
  warning, if the log ever reports a different transition, such as a history rewritten to start the hybrid keys later
  or never.

## 3.1.0 — 2026-12-08

Probation now restarts in two cases, and the log rules, the Worker and the monitor agree on both: a CA revoked for
failed checks can be re-verified by uploading its certificate again (so a DNS or RDAP outage no longer means
reissuing it), and a CA that reissues while still on probation starts it over. An active CA that reissues keeps its
standing. Both restarts are part of the public eligibility rules, so anyone can check them from the log.

### Added
- **A CA revoked for failed checks can be re-verified** by uploading the same certificate again, so a temporary cause
  such as a DNS or RDAP outage no longer means reissuing it. Every check runs again as for a new CA, and if they all
  pass the CA keeps its id and history and is reinstated on probation, which starts over (7 days and 28 new successful
  checks before it rejoins releases). One atomic log append records `certificate_reinstated` ("Restored status:
  probationary") and the new checks with their evidence. If a check fails, nothing changes. A CA revoked by the
  policy re-evaluation is still refused (that job reinstates it if the policy allows). The pre-check reports outcome
  `reinstatement` with the CA in `reinstates`.
- **The probation restart is part of the log eligibility rules** (rules 4 and 6 in
  [docs/TRUST_STORE_RELEASES.md](docs/TRUST_STORE_RELEASES.md)): after a re-verification reinstatement, the 7 days run
  from that entry and only the checks after it count toward the 28. The Worker's releases, `verifyRelease()` and the
  monitor apply it, so anyone can check from the log that a reinstated CA served a new probation. Four new
  eligibility conformance vectors cover it.
- **`probation_started_at`** in `/api/certificate/<id>`: when the CA's probation started, as the log rules measure it
  (`first_seen`, or the latest restart of probation). The website's promotion progress
  counted days from the row's creation, so a reinstated CA showed its old probation days instead of starting over.

### Fixed
- **A reissue of a CA still on probation starts probation over**, in the log rules as well as the Worker. Before, the
  promotion job counted the 7 days from the new row's creation but carried the checks over, while the log rules
  measured from the first enrollment and counted every check, so the two disagreed and neither restarted the checks.
  Now a `certificate_reenrolled` entry that carries on a probationary status restarts probation (rules 4 and 6): the
  7 days run from it and only checks after it count, the re-enrolled CA's check count starts at 0, and the promotion
  job measures probation from the log over the CA's whole history. An active CA that re-enrolls stays active, as
  before. The re-enrollment response, its log entry and the pre-check say when probation starts over;
  `probation_started_at` follows the same rule. Three new eligibility conformance vectors.

## 3.0.0 — 2026-12-08

A major release: the log moves to hybrid Ed25519 + ML-DSA-65 keys (release format 5), CAs must use modern keys and
signature algorithms, and weak DNSSEC algorithms are flagged. **API consumers and CA operators: see "Breaking
changes".**

### Breaking changes
- **Releases from the key transition on are format 5**, signed with the hybrid keys instead of P-256. Verifiers need
  the hybrid public keys (`logKeys` from `/api/public-key`, or pinned): `verifyRelease()` and
  `POST /api/transparency/verify-snapshot` take them, and refuse a format 4 release for a checkpoint at or after the
  transition. Checkpoints and tree heads after the transition carry `signatures` and no P-256 signature.
- **CAs with ECDSA P-256 or P-521 keys, RSA under 3072 bits, or SHA-1 and other legacy signature algorithms are
  refused** on upload, pre-check and re-enrollment, and enrolled ones are revoked by the constraint re-evaluation (see
  "Security"). Both live CAs pass.
- **DNSSEC status can be `weak`**: a domain whose own zone uses a weak algorithm no longer counts as `proven`.

### Added
- **Hybrid log keys: Ed25519 + ML-DSA-65.** The log can sign with two keys at once, Ed25519 (RFC 8032) and
  ML-DSA-65 (FIPS 204, post-quantum), set as `LOG_ED25519_SEED` and `LOG_MLDSA65_SEED` (32-byte seeds, generated with
  `scripts/generate-log-keys.py`). A signature counts only if both verify. The first checkpoint signed with them is the
  key transition. It is cross-signed with the P-256 key, and from then on checkpoints, tree heads and releases carry
  hybrid `signatures` and no P-256 signature. Signed notes carry an Ed25519 line (type `0x01`).
  `/api/public-key` gains `logKeys` and `keyTransition`. Checkpoints gain `signatures` (migration-free: the column is
  added at runtime). See [docs/LOG_KEYS.md](docs/LOG_KEYS.md).
- **Release format 5**: signed with the hybrid keys (`signatures`, `signatureAlgorithm: "Ed25519+ML-DSA-65"`), with
  the checkpoint's hybrid signatures in the manifest. `verifyRelease()` and `POST /api/transparency/verify-snapshot`
  take the hybrid public keys (`logKeys`). A format 4 (P-256) release is refused for a checkpoint at or after the
  transition.
- **The monitor checks the transition**: hybrid signatures against the keys pinned in `known-epochs.json`
  (`log_keys`), that nothing after the transition is P-256-signed, and that the transition is the one pinned there
  (`key_transition`). `oa_tiles.py` verifies Ed25519 note signatures. The hybrid public keys are pinned now; until
  the log signs with them the monitor only warns ("The pinned hybrid keys are in use").
- **Release summary**: `GET /api/v2/release/summary` (also `/api/release/summary`) is a lightweight view of the
  current release for the website: its id, format, time, contentHash and checkpoint; each CA's id, SHA-256
  fingerprint, subject, IP scope, trust purposes and DNSSEC status; and every active CA the release left out, with the
  reason. It reads the same stored release as `/api/export?format=json`, so the two always agree, but carries no PEMs,
  evidence or signature: the signed release stays the authoritative document. It ignores export filters. Responses
  carry `Cache-Control: public, max-age=60` and an `ETag` of the release id and contentHash, and `If-None-Match` is
  answered with 304. Its JSON Schema is `/api/v2/schemas/release-summary.schema.json`; every schema is now also
  served without `.schema` in its name (`/api/v2/schemas/release-summary.json`).

### Security
- **CA key and signature algorithm policy** ([docs/CA_POLICY.md](docs/CA_POLICY.md)): a CA must use RSA of at least
  3072 bits (a multiple of 8, exponent in 2^16+1..2^256-1) signing with SHA-256/384/512 as PKCS#1 v1.5 or PSS, or
  ECDSA P-384 signing with SHA-384, with exactly the standard algorithm encodings. ECDSA P-256 and P-521, SHA-1, MD5,
  SHA-224, DSA, Ed25519 and Ed448 are refused. This meets or exceeds the browser and OS root programs. It is enforced
  on upload, pre-check and re-enrollment, and the constraint re-evaluation holds CAs already enrolled to it: one that
  fails is revoked with the reason logged. Releases leave such a CA out, and `verifyRelease()` and the monitor fail a
  release that includes one. Both live CAs (RSA-4096) pass.
- **Weak DNSSEC algorithms are flagged**: ECDSA P-256 (13), RSA/SHA-1 (5, 7), RSA keys under 2048 bits, DSA, GOST
  and SHA-1-only DS records. A weak zone below the TLD makes a check `weak` rather than `proven`: it still passes, but
  doesn't count as proven in releases, for `dnssec=proven` or for `REQUIRE_DNSSEC_FOR_NEW_CAS`. A weak TLD or root is
  recorded (`weak_links` in the evidence, the release and the release summary) and shown as a warning by the pre-check
  and the monitor. With today's zones, winterfox.tech (algorithm 13) becomes weak, and caramelfox.net (Ed25519) stays
  proven with a warning for `.net`.
- **A checkpoint the log can't reconcile is refused, not published.** If the stored tree no longer reproduces the
  previous checkpoint's root, or has shrunk, `createCheckpoint` now throws before signing anything: no signature, no
  Rekor entry, no new release. Previously it signed, anchored and stored the checkpoint and only left its consistency
  proof empty, so a corrupted or rewritten tree could still get a signed head on the public record. The checkpoint cron
  step fails (alert and `/api/health`) until a human has looked.
- **Overlapping cron runs can't fork the checkpoint chain.** A checkpoint is inserted only if no checkpoint chains from
  the same previous one yet (one atomic statement, plus a unique index in migration 0007), and is anchored in Rekor
  and timestamped only after its insert succeeded. A run that loses the race does nothing. Before, two runs could both
  sign and anchor a checkpoint over the same previous one. If anchoring fails after the insert, the checkpoint stays
  and the existing anchor retry fills it in.
- **Freshness is per domain.** A CA is in a release only if *every* domain and IP range that has passed a check since
  it was added (or last re-enrolled) passed one within 48 hours. Previously one fresh domain kept a CA in releases
  even while another of its domains had stopped verifying, until the 3-failure revocation. The monitor, the offline
  release verifier and the conformance vectors apply the same rule. Both CAs on openauthority.dev pass.

### Upgrading
- Generate the hybrid seeds (`scripts/generate-log-keys.py`) and set `LOG_ED25519_SEED` and `LOG_MLDSA65_SEED`
  as Worker secrets. Keep `SIGNING_PRIVATE_KEY`: it cross-signs the transition checkpoint. After the first hybrid
  checkpoint, pin it as `key_transition` in `monitor/known-epochs.json`. See [docs/LOG_KEYS.md](docs/LOG_KEYS.md).
- Apply migration 0007 (`npm run db:migrate -- --remote`). It fails if the checkpoint chain has already forked; see
  `migrations/README.md` for the query to check first. Without it the atomic insert still prevents forks.

## 2.2.0 — 2026-12-05

A security fix, so upgrading is recommended: every CA must now prove it holds its key. Also an upload pre-check,
feeds for domain owners, a static C2SP tlog-tiles mirror of the log, a documented `/api/v2`, and daily backups.

### Behaviour changes
- **Only self-signed roots are accepted.** Uploads, re-enrollments and pre-checks refuse a certificate whose issuer
  isn't its subject, whose signature doesn't verify with its own key, or whose Key Usage leaves out keyCertSign. The
  constraint re-evaluation job applies the same policy to stored CAs, so a stored CA that fails it is revoked (as a
  policy revocation, which is reinstated if the policy later allows it). All CAs on openauthority.dev pass.

### Security
- **CAs must prove they hold their key.** A certificate was accepted without checking its signature, and
  re-enrollment identifies a CA by its public key, which is public. Someone with DNS control of any name inside a
  CA's namespace could upload a narrower certificate carrying that CA's key, signed with another key, and replace the
  CA (taking its standing); anyone with a domain could enroll a certificate with a CA's key first, so the real CA's
  upload was refused. Every CA must now be a self-signed root: issuer equal to subject, a signature that verifies with
  its own key, and keyCertSign if it has a Key Usage extension. Enforced on upload, re-enrollment and pre-check, and
  by the constraint re-evaluation job for stored CAs; the monitor checks every CA in a release and every
  re-enrollment. All CAs in the live store pass.
- **Dependencies** (development only, nothing in the deployed Worker): minimatch and qs, pulled in by Stryker at
  versions it pins, are overridden to fixed versions (Dependabot alerts 54, 57, 58, 59); ws is updated to 8.23.1
  (wrangler 4.171) for a memory-exhaustion advisory. `npm audit` reports no vulnerabilities.

### Added
- **Upload pre-check** (roadmap #17): `POST /api/precheck` runs every check an upload would run (parsing, validity,
  the trust store's view of the certificate including re-enrollment and narrowing, each domain's TXT record and
  DNSSEC status, each IP range's RDAP registration) and reports all of them, each with a fix, plus the TXT records to
  publish. Nothing is stored or logged. It has its own rate limit (30 an hour per address).
- **Daily backups** (roadmap #27): with `BACKUP_BUCKET` bound, the first cron run each UTC day exports every table to
  a private R2 bucket as gzipped NDJSON, with a manifest of row counts and SHA-256s written last. A run that runs out
  of time leaves the rest to the next. `scripts/backup-to-sql.mjs` checks a day's files against the manifest and turns
  them into SQL for `wrangler d1 execute`. `docs/BACKUPS.md` covers restoring with D1 Time Travel and from the export.

- **Feeds for domain owners** (roadmap #10): `/api/feeds/domain/<domain>.atom` (and `.json`, JSON Feed 1.1) lists
  the enrollments and status changes of every CA whose permitted names reach the domain, from the log;
  `/api/feeds/trust-store.atom` (and `.json`) lists the CAs each release added and removed.
- **Static tlog mirror** (roadmap #8): with `TLOG_BUCKET` bound, the log is published after each checkpoint as C2SP
  tlog-tiles (hash tiles, entry bundles and a signed-note `checkpoint`) to a public R2 bucket at
  `tlog.openauthority.dev`, so monitors and other tlog clients can follow it without the API. Checkpoints are now also
  signed as C2SP notes (ECDSA P-256, signed-note type `0x02`, the same key), stored with the checkpoint and returned as
  `note`; `/api/public-key` gives the verifier key. `docs/TLOG_MIRROR.md` describes it.
- **Stable API** (roadmap #14): `/api/v2` serves the documented endpoints, listed in an OpenAPI 3.1 document
  (`/api/v2/openapi.json`, `schemas/openapi.json`), with JSON Schemas for the release, evidence, log entry, checkpoint,
  tree head, CA, pre-check report and error documents (`/api/v2/schemas/*.schema.json`). v2 serves only what the
  document lists, answers errors as JSON, always returns `consistency_proof` parsed, and sends
  `OpenAuthority-API-Version: 2`; its changes are additive. The unversioned `/api` paths are unchanged. Tests validate
  real responses against the schemas.
- **Monitor**: `oa_tiles.py` verifies the mirror on its own (signature, every tile and entry bundle, the root);
  `oa_monitor.py --mirror URL` also compares it with the API. A new conformance vector, `tlog-tiles.json`, holds the
  Worker and the monitor to the same bytes.

### Changed
- The scheduled monitor workflow also checks the static tlog mirror (`--mirror https://tlog.openauthority.dev`).

### Upgrading
- `wrangler.toml` binds a public R2 bucket for the tlog mirror, served at `tlog.openauthority.dev`: create it and
  connect the domain before deploying (see `docs/TLOG_MIRROR.md`), or remove the binding. `TLOG_ORIGIN` must match the
  domain. `transparency_checkpoints.note` is added by the Worker itself (and is in `schema.sql`).
- `wrangler.toml` binds an R2 bucket for backups: create it before deploying
  (`wrangler r2 bucket create openauthority-backups`), or remove the binding.

## 2.1.0 — 2026-12-04

DNSSEC validation in the Worker, CA re-enrollment, exports that enforce trust purposes, queue-based verification, and
engineering work: shared conformance vectors, fuzzing and mutation testing, linting, and attested release artifacts.

### Behaviour changes
- **Exports are strict by default**: they leave out CAs whose IP scope is `unconstrained` (`ip_scope=any` includes
  them), and CAs are trusted for TLS only, plus S/MIME where email constraints allow, never code signing. See
  "Exports" below. The signed release itself still covers every eligible CA.

### Upgrading
- Apply migrations 0005 and 0006 (`npm run db:migrate`); the Worker also creates both at runtime if they are missing.
- `wrangler.toml` binds a Cloudflare Queue for per-CA checks (`VERIFY_QUEUE`): create it before deploying
  (`wrangler queues create openauthority-verify`), or remove the binding to keep checking inline as before.
- Optional settings: `REQUIRE_DNSSEC_FOR_NEW_CAS`, `MOBILECONFIG_SIGNING_KEY` / `MOBILECONFIG_SIGNING_CERT`,
  `DISCORD_NOTIFY`, `PUBLIC_API_URL`.

### Engineering
- **Module split** (roadmap #24): `src/verification.ts` is now `src/verification/` (`dns-wire`, `doh`,
  `dnssec-check`, `dns-txt`, `rdap`, with the same public API from `index.ts`). The monitor's Merkle, DNS/DNSSEC,
  rules and HTTP code moved from `oa_monitor.py` into `oa_merkle.py`, `oa_dns.py`, `oa_rules.py` and `oa_http.py`.
- **Linting in CI** (roadmap #22): oxlint for TypeScript and JavaScript (`.oxlintrc.json`, `npm run lint`) and ruff
  for Python (`ruff.toml`), in a new `lint` job. ESLint's TypeScript parser doesn't support TypeScript 7, so oxlint
  runs the same ESLint and typescript-eslint rules natively. The first run found and fixed import cycles (barrel
  imports in `merkle`, `utils` and `rekor`; the upload and re-enrollment routes now share `certificate-intake.ts`),
  two tests with no assertions, and unchecked `subprocess.run` calls in the monitor.
- **Shared conformance vectors** (roadmap #19): `conformance/` holds test vectors for JCS, log-entry leaf hashes,
  Merkle roots and proofs, release eligibility and status replay, IP scope and trust purposes, re-enrollment
  narrowing, the release PEM bundle, and DNSSEC (moved from `tests/dnssec/vectors.json`). The Worker and the monitor
  both test against them; CI checks they are current. They found a monitor bug: its JCS wrote numbers with
  Python's `repr` (`1e-07`, `1e+20`) instead of ECMAScript's (`1e-7`, `100000000000000000000`), so an entry with
  such a number in its details would have been reported as altered (none in the live log is: every entry verified).
- **Fuzzing and mutation testing** (roadmap #20): property-based tests for the DNS wire and DNSSEC parsers, certificate
  and name-constraint parsing, JCS and Merkle proofs, in both implementations (`tests/fuzz.ts` with fast-check,
  `monitor/test_fuzz.py` with Hypothesis and dnspython as the reference DNS parser). Each parser may only fail with its
  own error type. A weekly workflow mutation-tests the same code (Stryker for the Worker, mutmut for the monitor) and
  uploads the surviving mutants. What they found, now fixed: the monitor's DNS parser raised `IndexError` on truncated
  messages and accepted reserved label types, and it stopped with a traceback, instead of failing the check, on a
  re-enrolled certificate with an invalid X.509 version; the Worker's JCS tests missed several unpaired-surrogate and
  depth-limit cases.
- **Supply chain** (roadmap #21): every workflow action is pinned to a commit SHA; Dependabot (npm, pip, actions)
  proposes versions only after a 14-day cooldown; a release workflow builds the Worker script and the monitor
  reproducibly, writes CycloneDX SBOMs, attests both with Sigstore (`gh attestation verify`) and attaches them to the
  GitHub release.
- Development tools: ruff 0.17.6, Hypothesis 6.170.17, cyclonedx-bom 9.0.0 (from Dependabot, #41).

### DNSSEC
- When a check's matching TXT answer is DNSSEC-signed, the Worker records the DNSKEY and DS answers up to the root in
  the evidence (`dnssec_chain`).
- The monitor validates that evidence to the IANA root trust anchor as of the check time (RFC 4034/4035, 6840, 8624;
  RSA, ECDSA, EdDSA), failing on signatures that don't validate, and warns when unsigned evidence is for a zone that is
  signed today (`--no-dns` to skip its own lookups).
- Fix: the monitor's own DNS queries now set the EDNS0 DNSSEC OK flag correctly.
- **The Worker validates DNSSEC at check time** (`src/dnssec.ts`; RSA, ECDSA, Ed25519). For a signed zone, a check
  passes only if a signed answer validates to the root; a forged answer, or one with its signatures stripped, fails
  the check at once. The outcome is recorded in the evidence (`dnssec.status`). Tested against zones signed by
  dnspython with the outcomes the monitor's own validator gives (`conformance/dnssec.json`), and against the live
  zones.

- **Releases show each CA's DNSSEC status** (release format 3): per domain, what its latest successful check's
  evidence records, and overall `proven`, `partial` or `none`. The release evidence now holds the latest successful
  check of each domain, and the monitor validates every domain claimed proven itself. Optional
  `REQUIRE_DNSSEC_FOR_NEW_CAS = "true"` refuses new CAs unless every domain is DNSSEC-proven; upload responses show
  each domain's DNSSEC status.

### Reliability
- Anchoring is retried: a checkpoint from the last 7 days missing its Rekor entry or RFC 3161 token (the service was
  down) is anchored on a later cron run. The monitor treats a missing anchor as a warning for its first 24 hours, and
  an anchor made later than 120 s after its checkpoint as a lasting warning (the checkpoint is proven only from then)
  instead of a failure.
- Each cron step's outcome is recorded (`cron_status`, migration 0005, also created at runtime); a step that starts
  failing or recovers is posted to Discord, as are log entries left over 2 hours without a checkpoint. `/api/health`
  lists each step and reports `degraded` while one fails.
- Per-CA checks run on a Cloudflare Queue (`VERIFY_QUEUE`), each in its own invocation, so the number of CAs isn't
  bounded by one invocation's subrequest limit. **Create the queue before deploying:**
  `wrangler queues create openauthority-verify`. Without the binding, 20 CAs are checked inline per run, as before.
- RDAP checks ask the registry IANA's bootstrap registry (RFC 9224) names for the range, instead of five RIRs in turn.
- Compatibility date 2026-11-24.

### Re-enrollment
- **`POST /api/reenroll`**: a CA replaces its certificate with a reissued one that uses the same key and only narrows
  its name constraints (for example, excluding IP addresses to qualify for strict exports), after the same checks as
  an enrollment. It keeps its status, probation progress and check history; the old certificate is `superseded` and
  leaves the next release. Logged as `certificate_superseded` and `certificate_reenrolled` in one append.
- Eligibility, release evidence and the monitor follow a CA's history across re-enrollments. The monitor checks each
  re-enrollment's key and narrowing from both certificates.
- New column `certificate_authorities.superseded_by`, added by the Worker itself (no migration).
- A re-enrolled CA's page shows its whole history: `/api/certificate/<id>`, `/api/certificate/<id>/audit` and
  `/api/audit?ca_id=` include the entries of the CAs it was re-enrolled from (`history_ca_ids`), so `first_seen` and
  the verification totals count from the original enrollment. Its `inclusion_proof` is for the entry naming its own
  certificate (its re-enrollment).
- **`/api/upload` recognizes reissues**: a certificate with the key of an active or probationary CA re-enrolls that
  CA (`reenrolled: true`, `replaces`), so the website's upload form handles reissues with no separate step. A reissue
  that grants more is refused with its `broadenings`; if several CAs share the key, `/api/reenroll` with `ca_id` says
  which.
- A reissued certificate already enrolled as a CA of its own can be adopted, by uploading it again or re-enrolling the
  original CA with it: the duplicate (still probationary, nothing in the log but its enrollment) takes the original's
  status and history. Status replay, in the Worker and the monitor, skips an adopted CA's own status events from
  before its `certificate_reenrolled` entry.

### Exports: trust purposes and strictness
- **CAs are trusted for TLS only**, plus S/MIME for a CA with permitted email constraints (which must fall under
  a verified domain); never code signing. Release format 4 records each CA's `trust_purposes` and `ip_scope`;
  `verifyRelease()` and the monitor check both against the certificate.
- New formats that make trust stores enforce the purposes: `format=openssl` (TRUSTED CERTIFICATEs with trusted and
  rejected uses) and `format=p11-kit` (an extended key usage stapled to each CA, for `update-ca-trust`). Both are also
  in the `zip`. The PEM bundle lists each CA's purposes. Apple profiles can't restrict purposes and say so
  (`X-Trust-Purposes-Enforced: false`).
- **Exports are strict by default**: only CAs whose IP scope is `permitted` or `excluded`. `ip_scope=any` includes
  every CA; `dnssec=proven` and `purpose=email` narrow further. The signed release still covers every CA.

### Certificate API
- `/api/certificates` and `/api/certificate/<id>` now include `name_constraints_email`: the permitted email
  (rfc822Name) constraints, read from the certificate. They were checked at upload but not shown.
- Both also include, for at-a-glance badges (all additive):
  - `ip_scope` (`permitted`, `excluded` or `unconstrained`). An empty `name_constraints_ip` couldn't tell a CA that
    excludes every IP address from one that leaves them open.
  - `key`: type, size or curve, and signature algorithm.
  - `last_success_at`: the latest successful DNS or RDAP check, indexed by migration 0006 (also created at runtime).
  - `consecutive_failures`, now on the list too.

### Apple profile
- The `mobileconfig` export is CMS-signed when `MOBILECONFIG_SIGNING_KEY` and `MOBILECONFIG_SIGNING_CERT` are set
  (RSA or ECDSA P-256/P-384), so devices can show it as verified.
- Fix: CA names were inserted into the profile's XML unescaped.

### Resolver independence
- The operator's own resolver (CaramelFox) is now a witness: queried and recorded in the evidence (`"witness": true`),
  but never counted toward the two agreeing resolvers. Only Cloudflare, Google and Quad9 can decide a check. The
  monitor enforces the same rule by the host each response names (`INDEPENDENT_DOH_HOSTS`).

### Discord
- The transparency monitor posts to Discord when the `DISCORD_WEBHOOK_URL` repository secret is set
  (`monitor/notify_discord.py`): every failing run with its failed checks, fetch errors and new warnings once,
  recovery, and a daily summary.
- Worker notifications are one message per log append (up to 10 embeds) instead of one request per event, which hit
  Discord's rate limit during cron runs. They cover every status change (reinstated, constraints re-evaluated and
  expired were missing), name what was checked, and link the certificate and the stored evidence. Text from
  certificates is escaped and mentions are disabled. A rate limit is retried once and a slow webhook times out after
  5 seconds; a failure is logged and never affects logging.
- `DISCORD_NOTIFY = "changes"` leaves out successful routine checks; `PUBLIC_API_URL` sets the link base.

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
