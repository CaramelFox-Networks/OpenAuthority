# OpenAuthority client

`openauthority` installs the OpenAuthority trust store on a machine, and only after it has verified it. It is one
static binary for Linux, macOS and Windows, on amd64 and arm64, with nothing else to install.

Nothing the server says is taken on trust: the release's own signatures, checkpoint, inclusion proofs and evidence
decide ([`docs/PROTOCOL.md`](../docs/PROTOCOL.md) §11.1). The client is a third implementation of the rules, after the
Worker and the [monitor](../monitor/README.md). It shares no code with either, and all three are tested against the
same [conformance vectors](../conformance/README.md).

## Install

Each [release](https://github.com/CaramelFox-Networks/OpenAuthority/releases) has a binary for every system, with
`SHA256SUMS` and Sigstore build provenance: a signature from the release workflow's own identity, recorded in the
public transparency log. Check it before you run it:

```bash
TAG=vX.Y.Z                                # the release you want
FILE=openauthority-$TAG-linux-amd64       # or darwin-arm64, windows-amd64.exe, ...
curl -LO https://github.com/CaramelFox-Networks/OpenAuthority/releases/download/$TAG/$FILE
gh attestation verify $FILE --repo CaramelFox-Networks/OpenAuthority
sudo install -m 755 $FILE /usr/local/bin/openauthority
```

The binaries are reproducible: building the same tag with the same Go toolchain (`toolchain` in `go.mod`) gives the
same bytes ([below](#building)).

macOS doesn't know the binaries' signer. Downloaded with `curl` they run as they are. Downloaded with a browser,
remove the quarantine flag first: `xattr -d com.apple.quarantine openauthority-*`.

## Use

```bash
sudo openauthority install        # verify the current release, then install it in this system's trust store
openauthority verify              # only verify it
sudo openauthority uninstall      # take out everything install put in
```

On Windows, run `openauthority.exe install` from an Administrator command prompt or PowerShell.

`install` runs every check below, and changes nothing unless they all pass. Then it puts the selected CAs in the
system's trust store, takes out the ones it installed before that are no longer selected (revoked, expired, or no
longer matching your filters), and records what it installed in its state file. Run it on a schedule
([below](#keeping-it-current)) and the trust store follows the log.

| Exit status | |
|---|---|
| 0 | The release verified, and was installed |
| 1 | The release does not verify. The output lists every reason. Nothing was changed. |
| 2 | Anything else: a usage error, the API or a file can't be read, the trust store can't be changed |

### What it checks

From the release alone, with the keys built into the client:

- the manifest's signatures: Ed25519 and ML-DSA-65 for release format 5, P-256 before the key transition;
- the checkpoint's signatures and hash, as its place relative to the pinned key transition (checkpoint 427)
  requires;
- for each CA: its certificate matches its fingerprints, is a root that signed itself, and meets the CA key policy;
  the subject and expiry date the release gives are the certificate's;
  its IP scope and trust purposes are what its name constraints say; every log entry in its evidence recomputes to its
  leaf hash, is proven in the checkpoint by its inclusion proof and isn't dated after it; the eligibility rules hold
  over that evidence; and every DNS name and IP range its certificate permits has passed a check;
- that the rules the release states are the published ones (28 checks, 7 days, 48 hours);
- `contentHash`, the certificate count and order, and that the release is fresh (`--max-age-hours`, 48 by default).

A certificate that the client can't read, although the service could, is left out with a warning; the others are
installed. Any other problem with a certificate makes the client refuse the release.

Two things can't be seen from a release alone: how many checks a CA has passed, and whether the operator left an entry
out of its evidence, such as a revocation. The [monitor](../monitor/README.md) checks both against the whole log.

Then, from the API:

- that the log only grew since the last run: the checkpoint is not older than the one in the state file, and a
  consistency proof shows the new tree extends the old one;
- with `--dnssec proven`, each CA's DNSSEC claim: the client fetches the evidence of its DNS checks, checks it
  against its hash in the log entry, that it is for that entry's domain, certificate and time, and validates the DNSSEC
  chain it recorded, from the IANA root trust anchor down, as of the time of the check.

### Options

| Option | |
|---|---|
| `--system auto\|fedora\|arch\|debian\|macos\|windows` | The trust store to install into. `auto`, the default, picks this system's. |
| `--output FILE --format pem\|openssl\|p11-kit` | Write the trust store to a file instead. The files are byte for byte the API's exports for the same release and filters. |
| `--ip-scope bounded\|any` | `bounded` (the default): only CAs whose name constraints limit the IP addresses they can issue for. |
| `--dnssec any\|proven` | `proven`: only CAs whose every domain is DNSSEC-proven, each validated here from its evidence. |
| `--purpose any\|email` | `email`: only CAs trusted for S/MIME. |
| `--state FILE` | The state file. For the system trust store it is always kept, by default in `/var/lib/openauthority/state.json` (Linux), `/Library/Application Support/OpenAuthority/state.json` (macOS) or `%ProgramData%\OpenAuthority\state.json` (Windows). |
| `--release FILE` | Verify a saved release (`/api/export?format=json`) instead of fetching one. Offline, there is no consistency proof. |
| `--save-release FILE` | Keep a copy of the verified release. |
| `--epochs FILE` | Use these pinned keys instead of the ones built in (`known-epochs.json`). |
| `--max-age-hours N` | Refuse a release whose checkpoint is older (48). |
| `--api URL` | The log's API (`https://openauthority.dev/api`). |
| `--root DIR`, `--no-update` | Linux: install under another filesystem root, or don't run the system's update command. |

## Where it installs, and what each system enforces

Each CA is trusted for TLS (server and client) and, only if its name constraints permit email addresses, S/MIME.
It is never trusted for code signing. How much of that the system enforces depends on its trust store:

| System | Where | Purposes |
|---|---|---|
| Fedora, RHEL, CentOS (`fedora`) | `/etc/pki/ca-trust/source/openauthority.p11-kit`, then `update-ca-trust extract` | Enforced: each CA carries an Extended Key Usage extension that p11-kit applies |
| Arch (`arch`) | `/etc/ca-certificates/trust-source/openauthority.p11-kit`, then `trust extract-compat` | Enforced, as above |
| Debian, Ubuntu (`debian`) | `/usr/local/share/ca-certificates/openauthority/<fingerprint>.crt`, then `update-ca-certificates --fresh` | **Not enforced**: this store trusts every CA for everything. The client says so when it installs. To restrict them, also write `--format openssl` or `p11-kit` for the programs that read those. |
| macOS (`macos`) | The System keychain, with admin trust settings, through `security add-trusted-cert` | Enforced: trusted as a root only for the SSL policy and, where allowed, S/MIME |
| Windows (`windows`) | The local machine's Trusted Root Certification Authorities store | Enforced: each CA carries an Enhanced Key Usage property with its purposes, and its friendly name starts with "OpenAuthority:" |

The name constraints themselves are in each certificate, and OpenSSL, NSS, Go, macOS and Windows apply them.

**Java does not.** It ignores name constraints in a root that is in its trust store, so a CA limited to `example.com`
could issue for any name (tested with OpenJDK 21). Don't add these CAs to a Java trust store. Before pointing any other
program at them, check that it applies name constraints in the root certificate itself: RFC 5280 doesn't require it.

Programs that bring their own trust store don't read the system's: Firefox (unless set to use the system's
certificates) and Node.js without `--use-system-ca`, for example. Point those at a file written with
`--output`. Java brings its own as well, but see the warning above.

`uninstall`, and an `install` that selects fewer CAs, take out only the certificates the state file says this client
installed. On macOS each one's admin trust setting is first changed to "unspecified" (neither trusted nor distrusted) and
then goes with the certificate, because macOS asks an administrator to confirm removing the last admin trust
setting directly, but not changing one. If you delete the state file, take them out yourself: the files above on Linux, the certificates named in
the trust settings on macOS, and the certificates whose friendly name starts with "OpenAuthority:" on Windows.

## Keeping it current

Run `install` as often as the log publishes, every few hours. A CA that is revoked or expires leaves the trust store on
the next run, and a release older than `--max-age-hours` is refused, so a stalled log can't hold an old one in place.

Linux, with a systemd timer:

```ini
# /etc/systemd/system/openauthority.service
[Unit]
Description=Install the verified OpenAuthority trust store
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/openauthority install

# /etc/systemd/system/openauthority.timer
[Timer]
OnCalendar=*-*-* 00/6:17
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo systemctl enable --now openauthority.timer
```

Windows, as a scheduled task that runs as SYSTEM:

```powershell
schtasks /Create /TN OpenAuthority /SC HOURLY /MO 6 /RU SYSTEM /TR "C:\Program Files\OpenAuthority\openauthority.exe install"
```

macOS: a launchd daemon in `/Library/LaunchDaemons` running `/usr/local/bin/openauthority install` with a
`StartInterval` of 21600.

Run as root, the client adds and changes the system's admin trust settings without a dialog, so the launchd daemon
works unattended. It never removes one directly, which can make macOS ask an administrator to confirm (see
`uninstall` above). If your Mac asks anyway (another macOS version, or a stricter policy), `install` and `uninstall`
wait for the dialog: run by hand in a logged-in session, confirm it. Unattended, with no one to confirm, the client
stops after five minutes, changes nothing more, and says so. Then use one of these:

- **A configuration profile.** On a Mac managed by MDM, deploy the CAs in a profile, from a file written with
  `--output --format pem`, and run the client with `--output` on a schedule to keep that file current. This is the
  way Apple supports.
- **Allowing trust setting changes without confirmation**, once, from an administrator's logged-in session:

  ```bash
  sudo security authorizationdb write com.apple.trust-settings.admin allow
  ```

  That lets any administrator process change the system's trust settings without asking, not only this client, so
  weigh it as you would any change to the authorization database; `security authorizationdb write
  com.apple.trust-settings.admin admin` puts the confirmation back. Recent macOS versions may refuse it
  (`NO (-60005)`), as GitHub's macOS 15 and later runners do even as root. If yours does, use a profile.

## The pinned keys

The client builds in [`internal/epochs/known-epochs.json`](internal/epochs/known-epochs.json), a copy of
[`monitor/known-epochs.json`](../monitor/known-epochs.json); a test fails if the two differ. When the log's keys
change ([`docs/LOG_KEYS.md`](../docs/LOG_KEYS.md)), a new client release ships the new keys. Until you update,
the client refuses releases signed with keys it doesn't know. That is the point: a log that changes its keys without
announcing it first is not one to install from. If you would rather pin the keys yourself, keep your own copy and
pass it with `--epochs`.

## Building

```bash
cd client
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X main.version=$TAG" -o openauthority ./cmd/openauthority
```

That is how the release workflow builds each binary, so the same tag gives the same SHA-256 as `SHA256SUMS`.
Cross-compile with `GOOS` and `GOARCH`.

The tests that change a real trust store only run with `OA_STORE_INTEGRATION=1`, as root or Administrator. CI runs
them on throwaway Linux, macOS and Windows runners, along with an install and uninstall of a saved production release
with the built binary.

| Package | |
|---|---|
| `cmd/openauthority` | the command line |
| `internal/release` | release verification: signatures, the key transition, certificates, CA key policy, evidence, eligibility rules and status replay, the names a certificate permits, the log's history, DNSSEC claims |
| `internal/jcs` | RFC 8785 JSON canonicalization |
| `internal/merkle` | RFC 6962 / RFC 9162 tree hashes, inclusion and consistency proofs |
| `internal/dnssec` | DNS messages and DNSSEC chain validation (RFC 4033–4035, RFC 6840, RFC 8624) |
| `internal/trustfmt` | the PEM, OpenSSL and p11-kit trust store formats |
| `internal/store` | the system trust stores: Linux (p11-kit, update-ca-certificates), macOS (`security`), Windows (CryptoAPI) |
| `internal/epochs` | the pinned keys, built in |
