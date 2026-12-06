# Conformance vectors

The Worker (TypeScript) and the transparency monitor (Python) are separate implementations of the same rules, and
they share no code. These files are what keeps them in agreement: both test suites check themselves against them,
so a change that makes either side give a different answer fails CI.

| File | Covers | Worker test | Monitor test |
|---|---|---|---|
| `jcs.json` | RFC 8785 JSON canonicalization: key order by UTF-16 code units, string escapes, ECMAScript number formatting | `tests/conformance.ts` | `monitor/test_conformance.py` |
| `log-entries.json` | the canonical text of a log entry and its RFC 6962 leaf hash | `tests/conformance.ts` | `monitor/test_conformance.py` |
| `merkle.json` | tree roots for sizes 1–8 (the RFC 6962 reference tree), inclusion paths and consistency proofs | `tests/conformance.ts` | `monitor/test_conformance.py` |
| `eligibility.json` | release eligibility and status replay: probation, too few or stale checks (freshness per domain / IP range), revocation and reinstatement, expiry, re-enrollment and adoption | `tests/conformance.ts` | `monitor/test_conformance.py` |
| `certificates.json` | IP scope and trust purposes from name constraints, whether a re-enrollment only narrows, and the PEM bundle a release's `contentHash` covers | `tests/conformance.ts` | `monitor/test_conformance.py` |
| `tlog-tiles.json` | a reference tlog-tiles mirror (two checkpoints, 259 entries): the signed-note checkpoints, every tile and entry bundle, byte for byte | `tests/conformance.ts` | `monitor/test_conformance.py` |
| `dnssec.json` | DNSSEC chain validation for every supported algorithm and each failure | `tests/dnssec/vectors.ts` | `monitor/test_conformance.py` |

## Regenerating

```bash
pip install -r monitor/requirements-dev.txt
python3 conformance/generate.py      # everything except dnssec.json; deterministic
python3 conformance/make-dnssec.py   # dnssec.json; new keys each run, so only when a case changes
```

`generate.py` builds the inputs and takes the expected answers from the monitor, checked against the RFC 6962
reference roots and fixed expectations for each eligibility case. CI runs it and fails if the committed files differ,
so a change to a rule has to update the vectors, and the other implementation, in the same commit.
