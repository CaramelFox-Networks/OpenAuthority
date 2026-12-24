# Conformance vectors

The Worker (TypeScript), the transparency monitor (Python) and the client (Go) are separate implementations of the
same rules, and they share no code. These files are what keeps them in agreement: every test suite checks itself
against them, so a change that makes any of them give a different answer fails CI.

| File | Covers | Worker test | Monitor test | Client test |
|---|---|---|---|---|
| `jcs.json` | RFC 8785 JSON canonicalization: key order by UTF-16 code units, string escapes, ECMAScript number formatting | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/jcs` |
| `log-entries.json` | the canonical text of a log entry and its RFC 6962 leaf hash | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/release` |
| `merkle.json` | tree roots for sizes 1–8 (the RFC 6962 reference tree), inclusion paths and consistency proofs | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/merkle` |
| `eligibility.json` | release eligibility and status replay: probation, too few or stale checks (freshness per domain / IP range), revocation and reinstatement, expiry, re-enrollment and adoption, which certificate an entry names, which one a re-enrollment names, whether it is the only one or is repeated, and times that can't be read. It states its own, smaller `rules` | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/release` |
| `certificates.json` | IP scope and trust purposes from name constraints, the text of a certificate's subject and which subjects have none, the key policy, whether a re-enrollment only narrows, and the PEM bundle a release's `contentHash` covers | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/release` (not narrowing: the client doesn't need it) |
| `coverage.json` | whether a certificate can issue only for names that were checked: DNS names, IP ranges and email constraints against the log's checks, and name constraints that are missing, open or malformed | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/release` |
| `evidence-binding.json` | whether an evidence document is the evidence of a given log entry: its type, domain, certificate and time | — (the Worker writes evidence; it doesn't judge it) | `monitor/test_conformance.py` | `client/internal/release` |
| `txt-records.json` | whether a TXT record is the one a check expects: white space, case, split strings and encodings | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/dnssec` |
| `tlog-tiles.json` | a reference tlog-tiles mirror (two checkpoints, 259 entries): the signed-note checkpoints, every tile and entry bundle, byte for byte | `tests/conformance.ts` | `monitor/test_conformance.py` | — (the client reads releases, not the mirror) |
| `dnssec-evidence.json` | whole evidence documents: whose answers count, for which name, with which algorithms, and what proves that a name is delegated without DNSSEC | `tests/dnssec/check.ts` | `monitor/test_conformance.py` | `client/internal/dnssec` |
| `dnssec.json` | DNSSEC chain validation for every supported algorithm and each failure | `tests/dnssec/vectors.ts` | `monitor/test_conformance.py` | `client/internal/dnssec` |

## Regenerating

```bash
pip install -r monitor/requirements-dev.txt
python3 conformance/generate.py      # everything except dnssec.json and dnssec-evidence.json; deterministic
python3 conformance/make-dnssec.py   # those two; new keys each run, so only when a case changes
```

`generate.py` builds the inputs and takes the expected answers from the monitor, checked against the RFC 6962
reference roots and fixed expectations for each eligibility case. CI runs it and fails if the committed files differ,
so a change to a rule has to update the vectors, and the other implementation, in the same commit.
