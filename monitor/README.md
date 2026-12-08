# OpenAuthority transparency monitor

`oa_monitor.py` checks that a running OpenAuthority log is what it claims to be. It only uses the public API,
[Rekor](https://rekor.sigstore.dev) and Sigstore's TUF repository, and it shares no code with the service: everything
is reimplemented from the specifications (RFC 6962 / RFC 9162, RFC 8785, Rekor `hashedrekord`, RFC 3161).

**The monitor is only as independent as whoever runs it.** The scheduled workflow in this repository is a useful
baseline, but it runs under the operator's own GitHub account. Domain owners, relying parties and anyone else who
depends on the trust store should run their own copy and keep their own state file.

## Installing the trust store: `oa_client.py`

The monitor checks the whole log. A machine that only wants to **use** the trust store needs less: the latest release,
verified before it is installed. `oa_client.py` does that with the monitor's code, offline, from the release alone
([`docs/PROTOCOL.md`](../docs/PROTOCOL.md) §11.1):

- the manifest's signatures (Ed25519 + ML-DSA-65 for release format 5) with the keys pinned in `known-epochs.json`,
  and the pinned key transition;
- the checkpoint's signatures and hash;
- for each CA: its certificate matches its fingerprints, is a root that signed itself and meets the CA policy, its
  IP scope and trust purposes, every evidence entry recomputes to its leaf hash and is proven in the checkpoint, and
  the eligibility rules hold over its evidence (all but the total number of checks, which needs the whole log: the
  monitor checks that);
- `contentHash`, and that the release is fresh (`--max-age-hours`, default 48);
- with `--state`, that the log only grew since the last run, and online, a consistency proof from the checkpoint
  installed last time to this one;
- with `--dnssec proven`, each CA's DNSSEC claim, by fetching its checks' evidence and validating the chain to the
  IANA root.

If anything fails, nothing is written and it exits with status 1.

```bash
pip install -r monitor/requirements.txt
cp monitor/known-epochs.json /etc/openauthority-epochs.json      # pin your own copy of the keys

# Fedora / RHEL (Arch: --system arch): purposes are enforced through p11-kit
sudo python3 monitor/oa_client.py install --system fedora --epochs /etc/openauthority-epochs.json \
     --state /var/lib/openauthority-client.json

# Or write a file in any format: pem, openssl (TRUSTED CERTIFICATEs), p11-kit
python3 monitor/oa_client.py install --format openssl --output openauthority-trusted.pem

# Only verify (and keep a copy)
python3 monitor/oa_client.py verify --save-release release.json
```

| Option | |
|---|---|
| `--system fedora\|arch\|debian` | Install into the system trust store and run its update (`update-ca-trust extract`, `trust extract-compat`, `update-ca-certificates --fresh`). `--root DIR` installs under another root; `--no-update` skips the update. Debian's store can't restrict purposes, so each CA is trusted for everything there. |
| `--output FILE`, `--format` | Write the trust store to a file instead. The `pem` output for `--ip-scope any` is byte for byte the bundle the release's `contentHash` covers. |
| `--ip-scope`, `--dnssec`, `--purpose` | The same filters as the API's exports (README, "How strict"); bounded IP scope by default. |
| `--state FILE` | Remember the checkpoint; refuse a log that went back or forked. |
| `--release FILE` | Verify a saved release instead of fetching one (offline: no consistency proof). |
| `--epochs FILE` | The pinned keys. Keep your own copy, and update it only when `docs/LOG_KEYS.md` announces a change. |

Run it from cron or a systemd timer, as often as the monitor. CAs that leave the store (revoked, expired) are
removed on the next run. The outputs are byte for byte what the API serves for the same release, so either can be
checked against the other.

## Running it

```bash
pip install -r monitor/requirements.txt          # cryptography; openssl must be on PATH for RFC 3161
python3 monitor/oa_monitor.py --state monitor-state.json
```

| Option | |
|---|---|
| `--state FILE` | Remember what this run saw. Later runs then fail if the log was rewritten, shrank, or a checkpoint changed or disappeared. |
| `--full` | Check every inclusion proof and re-verify every anchor. Without it, each run checks every entry and anchor added since the last run plus a random sample of older inclusion proofs. |
| `--report FILE` | Write a JSON report. |
| `--no-rekor` | Skip the Rekor, RFC 3161 and epoch checks (log checks only). |
| `--no-dns` | Skip the monitor's own DNS lookups (whether zones with unsigned evidence are signed today). |
| `--api URL` | Monitor another instance (default `https://openauthority.dev/api`). |
| `--epochs FILE` | Use a different `known-epochs.json`. |
| `--max-gap-hours N` | With `--state`, warn if the last passing run is older than this (default 12). |
| `--mirror URL` | Also verify the static tlog mirror (e.g. `https://tlog.openauthority.dev`) and compare it with the API. `--mirror-origin` sets its checkpoint origin (default `tlog.openauthority.dev`). |

The mirror can also be checked on its own, without the API: `python3 monitor/oa_tiles.py --mirror URL`
([`docs/TLOG_MIRROR.md`](../docs/TLOG_MIRROR.md)).

Exit status: `0` every check passed, `1` a check failed, `2` the data could not be fetched.

A first run takes about two minutes, mostly fetching one Rekor entry per checkpoint; later runs only fetch what is new.

### Running it on a schedule

Run it often, with `--state`: each run is a moment someone was watching. With a state file, a run that finds the
last passing run more than 12 hours ago (`--max-gap-hours`) warns "The last passing run was within 12h", because
nothing was checked in between. The time of the last passing run is the state file's `last_run`.

The workflow in this repository (`.github/workflows/monitor.yml`) runs hourly. GitHub runs scheduled workflows on a
best-effort basis: runs start late, or are skipped when GitHub is busy (when it was scheduled every 6 hours, it ran
about 1.5 times a day), which is why it runs more often than it strictly needs to. GitHub also **disables scheduled
workflows in a repository that has had no activity for 60 days**. If that happens, re-enable the workflow from the
repository's Actions tab. A monitor that must not stop should run somewhere with a dependable scheduler as well.

## Discord alerts

`notify_discord.py` posts a run's result to a Discord webhook, read from the `DISCORD_WEBHOOK_URL` environment
variable (never a command-line argument, so it stays out of logs):

```bash
python3 monitor/oa_monitor.py --state monitor-state.json --report monitor-report.json; code=$?
DISCORD_WEBHOOK_URL=... python3 monitor/notify_discord.py --report monitor-report.json --exit-code $code \
  --memory monitor-notify.json --daily-summary
```

It posts every run with a failed check (listing the failures), a fetch error (exit `2`) once until it clears, new
warnings (a persisting warning isn't repeated), recovery after a failure or fetch error, and with `--daily-summary` one
summary a day, which doubles as a sign that the monitor is still running. `--memory` remembers what was posted.
Report text is escaped and mentions are disabled. A delivery problem is printed as a warning and never changes the
exit status; what wasn't delivered is tried again next run. The scheduled workflow in this repository posts when the
`DISCORD_WEBHOOK_URL` repository secret is set.

## What a failure means

| Section | Failure means |
|---|---|
| Log key | The service's signing key differs from the key pinned in `known-epochs.json`. |
| Log entries / Tree head | An entry was altered, or the published tree head doesn't match the entries. |
| Checkpoints | A signed checkpoint doesn't match the log, the chain is broken, or a signature is wrong; or the key transition rules are broken (a checkpoint after it without both hybrid signatures, or signed with P-256), or the transition isn't the pinned one. |
| Stored / live consistency proofs, inclusion proofs | The service is serving proofs that don't verify or aren't the canonical RFC 6962 proofs. |
| History since last run | **The log was rewritten**: a previously verified root no longer matches, or a checkpoint changed or vanished. |
| Rekor anchors / RFC 3161 | A checkpoint isn't anchored as claimed, or its anchor predates it. A missing anchor is a *warning* for the first 24 hours while the service retries it (Rekor or the timestamp service was down), then a failure. An anchor made more than 120 s after its checkpoint is a *warning* that stays: that checkpoint is only proven to exist from the anchor's time. |
| Epochs | **A history exists that the log doesn't account for**: an entry signed with the log key that is in no checkpoint and no declared retired epoch, or a different genesis. |
| Trust store release | The published trust store isn't what the log supports: a bad signature or proof, a CA the log doesn't make eligible (fail), an eligible CA left out (warning), or a CA whose key or signature algorithm [`docs/CA_POLICY.md`](../docs/CA_POLICY.md) doesn't accept (fail), a CA's DNSSEC status or weak links that its evidence doesn't back (fail: each domain claimed proven or weak is validated here, and its chain's weak algorithms worked out again), a proven domain whose TLD or root uses a weak algorithm (warning), or a CA's IP scope or trust purposes that its certificate doesn't support (fail). |
| Re-enrollments | A CA re-enrolled with a different key, or with a certificate that grants more than the one it replaced; or the log doesn't name both certificates, or they can't be fetched. A re-enrolled CA's eligibility is judged over its predecessors' history and its own. |
| Verification evidence | A check's stored evidence is missing, altered, for another name or certificate, or doesn't show two independent public resolvers returning the record (the operator's own resolver never counts); or its DNSSEC signatures don't validate to the root trust anchor. A *warning* that unsigned evidence is for a zone signed today means the zone was signed later, or signatures were left out. |

The one expected warning is that Rekor's search index omits a few entries (it is best-effort); those entries are
fetched and verified by UUID regardless.

## Epochs

`known-epochs.json` pins the log key and, once set, the hybrid log keys (`log_keys`) and the key transition
checkpoint (`key_transition`; see [`docs/LOG_KEYS.md`](../docs/LOG_KEYS.md)). It also lists every Rekor entry from retired history, and records the genesis
checkpoint of the current log. It is explained in [`docs/LOG_EPOCHS.md`](../docs/LOG_EPOCHS.md). The tests check that
the two files agree.

## Limits

- The monitor proves the log is consistent and anchored, and that each check's stored evidence supports it. For
  DNSSEC-signed zones it validates each check's answer through the recorded DNSKEY/DS chain to the IANA root trust
  anchor (pinned in `oa_dns.py` as `ROOT_TRUST_ANCHORS`), so the check is proven. For zones without DNSSEC, the
  evidence is still the operator's account of what the resolvers said
  ([`docs/VERIFICATION_EVIDENCE.md`](../docs/VERIFICATION_EVIDENCE.md)). Domain owners should watch for CAs that
  cover their names.
- Each monitor sees only the view served to it. Comparing tree heads between independent monitors is what detects a
  log showing different histories to different people.
- Sigstore's TUF metadata signatures are not verified; the Rekor key is accepted if it appears in the
  hash-pinned `trusted_root.json` and matches the key Rekor serves.

## DNSSEC validation

Implemented from RFC 4034/4035, RFC 6840 and RFC 8624 with only `cryptography`: RSA/SHA-1, RSA/SHA-256, RSA/SHA-512,
ECDSA P-256/P-384, Ed25519 and Ed448; DS digests SHA-1, SHA-256 and SHA-384. Signatures are checked at the time the
evidence was captured. Keys with the REVOKE flag or without the ZONE flag never sign data; a DS must be signed by an
ancestor zone. Wildcard answers are validated by their RRSIG label count, without an NSEC proof that no closer name
exists. When the root KSK rolls, add the new KSK's DS record to `ROOT_TRUST_ANCHORS`.

## Layout

`oa_monitor.py` is the entry point: the checks, the report and the command line. It imports:

| Module | Holds |
|---|---|
| `oa_merkle.py` | RFC 8785 JCS, RFC 6962 / 9162 Merkle trees, inclusion and consistency proofs |
| `oa_dns.py` | DNS wire parsing, the DNSSEC validator and its root trust anchors, live DoH lookups |
| `oa_rules.py` | the service's rules: status replay, release eligibility, re-enrollment history, IP scope and trust purposes, name-constraint coverage |
| `oa_tiles.py` | the static tlog mirror: signed-note checkpoints, tiles and entry bundles (C2SP tlog-tiles); also runs on its own |
| `oa_http.py` | the HTTP transport (urllib with retries) |
| `oa_client.py` | the verify-and-install client (above); uses the modules here and `oa_monitor.py`'s checks |

Run it from a checkout of the `monitor/` directory, not as a single copied file.

## Tests

```bash
python3 -m unittest discover -s monitor -v

# with coverage, as CI runs it (every line and branch must be covered)
pip install -r monitor/requirements-dev.txt
python3 -m coverage run --branch --include=monitor/oa_*.py,monitor/notify_discord.py -m unittest discover -s monitor
python3 -m coverage report -m --fail-under=100

# property-based tests at length (CI runs 300 examples per property)
HYPOTHESIS_PROFILE=fuzz python3 -m unittest monitor/test_fuzz.py

# mutation testing (setup.cfg sets the scope; about an hour)
cd monitor && mutmut run && mutmut results
```

The end-to-end tests build a synthetic OpenAuthority + Rekor + TUF deployment in memory, with real signatures, and
check that the monitor passes it and catches edited entries, rewritten history, removed checkpoints, re-dated
checkpoints, late anchors, forked Rekor entries, key swaps, a changed genesis and an untrusted Rekor key.
`test_fuzz.py` feeds the DNS, DNSSEC and certificate parsers random and mutated input (they may only raise
`ValueError` or `DnssecError`, which the checks report), checks TXT parsing against dnspython, and checks JCS and the
Merkle proofs by their properties. `test_conformance.py` checks the monitor against the vectors in [`conformance/`](../conformance/README.md), which the
Worker's tests also use. `test_oa_monitor_paths.py` makes every other check fail by the change it exists to catch, and covers the HTTP
transport and the command line. `test_oa_monitor_dnssec.py` builds signed zones with dnspython (an independent
implementation, test-only) for every algorithm and failure, and validates real captured answers for the live zones. RFC 3161 verification is tested against a real DigiCert token from the live log.
