# Conformance vectors

The Worker (TypeScript), the transparency monitor (Python) and the client (Go) are separate implementations of the
same rules, and they share no code. These files are what keeps them in agreement: every test suite checks itself
against them, so a change that makes any of them give a different answer fails CI.

| File | Covers | Worker test | Monitor test | Client test |
|---|---|---|---|---|
| `jcs.json` | RFC 8785 JSON canonicalization: key order by UTF-16 code units, string escapes, ECMAScript number formatting | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/jcs` |
| `log-entries.json` | the canonical text of a log entry and its RFC 6962 leaf hash | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/release` |
| `merkle.json` | tree roots for sizes 1–8 (the RFC 6962 reference tree), inclusion paths and consistency proofs | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/merkle` |
| `eligibility.json` | release eligibility and status replay: probation, too few or stale checks (freshness per domain / IP range), revocation and reinstatement, expiry, re-enrollment and adoption | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/release` |
| `certificates.json` | IP scope and trust purposes from name constraints, whether a re-enrollment only narrows, and the PEM bundle a release's `contentHash` covers | `tests/conformance.ts` | `monitor/test_conformance.py` | `client/internal/release` (not narrowing: the client doesn't need it) |
| `tlog-tiles.json` | a reference tlog-tiles mirror (two checkpoints, 259 entries): the signed-note checkpoints, every tile and entry bundle, byte for byte | `tests/conformance.ts` | `monitor/test_conformance.py` | — (the client reads releases, not the mirror) |
| `dnssec.json` | DNSSEC chain validation for every supported algorithm and each failure | `tests/dnssec/vectors.ts` | `monitor/test_conformance.py` | `client/internal/dnssec` |

## Regenerating

```bash
pip install -r monitor/requirements-dev.txt
python3 conformance/generate.py      # everything except dnssec.json; deterministic
python3 conformance/make-dnssec.py   # dnssec.json; new keys each run, so only when a case changes
```

`generate.py` builds the inputs and takes the expected answers from the monitor, checked against the RFC 6962
reference roots and fixed expectations for each eligibility case. CI runs it and fails if the committed files differ,
so a change to a rule has to update the vectors, and the other implementation, in the same commit.
