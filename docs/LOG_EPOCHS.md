# Transparency log epochs

The OpenAuthority transparency log has been reset once. This page records why, what was discarded, and where the
current log begins, so anyone auditing the log or its Rekor anchors can account for every entry signed with the log
key.

The machine-readable version of this page is [`monitor/known-epochs.json`](../monitor/known-epochs.json). The
[monitor](../monitor/README.md) accepts Rekor entries under the log key only if they belong to a checkpoint of the
current log or are listed there as retired. Anything else is reported as unexplained.

## Log key

The same P-256 key signs both epochs. The log is moving to hybrid Ed25519 + ML-DSA-65 keys within epoch 1; that is a
key transition, not a new epoch, and is described in [`LOG_KEYS.md`](LOG_KEYS.md). Keeping the key is deliberate: the retired entries can only have been produced by the
holder of the current key, so the reset is attributable to the operator rather than to someone else.

```
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErVoA3JtWyNrsWX0Nw2iOKO0xKXlb
ZBnwDj/qIXp7ApMevGCK+kAKCaHmKL5XFpP/x5VuR0QnNDBIC7yyIIW/qg==
-----END PUBLIC KEY-----
```

SHA-256 of the DER key: `1808662d88c509fc8ee97b6866c3fb94412fd5332c0c85f8e24debb0ceadfb05`

## Epoch 0: retired

| | |
|---|---|
| Period | 2026-05-23 22:17:42 UTC to 2026-06-03 17:43:29 UTC |
| Checkpoints anchored in Rekor | 71 (listed with UUIDs and checkpoint hashes in `known-epochs.json`) |
| Status | Discarded. None of its checkpoints, roots or proofs are part of the current log. |

**Why it was retired.** Merkle node hashes were computed over the hexadecimal *text* of the two child hashes rather
than their raw 32 bytes:

```
before:  SHA-256( "\x01" + leftHex + rightHex )      // 129 bytes of ASCII
RFC 6962: SHA-256( 0x01 || left || right )            // 65 bytes
```

Leaf hashes were unaffected, but every internal node, every root, every checkpoint and every proof in this epoch
differed from RFC 6962 and could not be checked by any standard verifier. Because the roots themselves were wrong,
the existing chain could not be continued in a verifiable way, so the log was wiped and restarted.

**Fix.** Commit [`5b12d85`](https://github.com/CaramelFox-Networks/OpenAuthority/commit/5b12d85415d7b11f4324081c5c9351775e94e08f)
("Implement True RFC6962 Logs", 2026-06-03 17:49:02 UTC) hashes raw bytes. It lands between the last retired entry
(17:43:29) and the first entry of the current log (17:50:42).

Commit [`261959a`](https://github.com/CaramelFox-Networks/OpenAuthority/commit/261959a2401091ef3f95d67cf899bf7aaabc9040)
(2026-06-04) later fixed proof *generation* only. Roots were already correct, so no second reset was needed; stored
consistency proofs were regenerated in place in November 2026 (see PR #11).

## Epoch 1: current

| | |
|---|---|
| Genesis checkpoint | id 1, tree size 1, 2026-06-03 17:50:43 UTC |
| Genesis checkpoint hash | `02e255cfa34ab68649f62d409e32d47d7a013151d87d73f6361ccde50f6ba5cb` |
| Genesis Rekor entry | `108e9186e8c5677a6cac3cd4725d0f0b044d0cb0cc63286ed6534bbd59236ef34988efadfe2acfbd` |

Every checkpoint since genesis is anchored in Rekor and timestamped by RFC 3161. An independent audit on
2026-11-28 verified the whole epoch: all entries, roots, checkpoints, consistency and inclusion proofs (RFC 6962 /
9162), every Rekor entry (log-key signature, SignedEntryTimestamp, inclusion in Rekor under its TUF-pinned key,
integration time) and every RFC 3161 token. No Rekor entry under the log key was left unexplained.

## If the log is ever reset again

A reset must be announced *before* the new genesis, by adding a retired epoch to `known-epochs.json` and this page.
A monitor that finds a new genesis, or Rekor entries under the log key that are in neither list, treats it as an
undeclared fork.
