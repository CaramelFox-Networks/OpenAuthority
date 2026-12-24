# OpenAuthority protocol specification

This document specifies the data formats and rules of OpenAuthority: what is logged, how the log is hashed and signed,
what a trust store release contains, and how anyone can check one. It is written so that someone can build an
independent verifier, or audit this one, without reading the code.

The other documents in `docs/` explain the reasons behind these formats, the history and the operations. Where they
and this document disagree, this document describes the intended behaviour, and the disagreement is a bug in one of
them. The [conformance vectors](../conformance/README.md) are the tie-breaker for byte-level details: both
implementations, the Worker (TypeScript) and the monitor (Python), are tested against them.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

| | |
|---|---|
| Covers | log epoch 1, release format 5 (and formats 3–4 where they differ), evidence version 1 |
| Service version | 3.1 |
| Reference implementations | `src/` (producer and verifier), `monitor/` (independent verifier), `client/` (independent release verifier and installer) |

**Contents**

1. [Conventions](#1-conventions)
2. [Overview](#2-overview)
3. [Log entries](#3-log-entries)
4. [The Merkle tree](#4-the-merkle-tree)
5. [Checkpoints](#5-checkpoints)
6. [Log keys, the key transition and epochs](#6-log-keys-the-key-transition-and-epochs)
7. [Domain and IP range checks](#7-domain-and-ip-range-checks)
8. [Verification evidence](#8-verification-evidence)
9. [CA status and eligibility](#9-ca-status-and-eligibility)
10. [Trust store releases](#10-trust-store-releases)
11. [Verifying](#11-verifying)
12. [The static mirror](#12-the-static-mirror)
13. [Conformance and versioning](#13-conformance-and-versioning)

## 1. Conventions

- **Hashes** are SHA-256 unless stated otherwise. They are written as 64 lowercase hexadecimal digits.
- **Base64** is the standard alphabet with padding (RFC 4648 §4), unless stated as base64url.
- **JCS(x)** is the RFC 8785 canonical JSON of `x`: object keys sorted by UTF-16 code units, no insignificant
  whitespace, strings escaped as RFC 8785 §3.2.2.2 requires, numbers in ECMAScript `Number.prototype.toString`
  form. The bytes hashed or signed are the UTF-8 encoding of that text. `conformance/jcs.json` has the edge cases.
- **Timestamps** are RFC 3339 UTC with milliseconds, as JavaScript's `Date.prototype.toISOString` writes them:
  `2026-12-08T16:56:49.123Z`. A verifier comparing times MUST compare instants, not strings.
- **Fingerprints** of a certificate are the SHA-256 and SHA-512 of its DER encoding, lowercase hex.
- `‖` is byte concatenation.

## 2. Overview

1. A CA submits a self-signed root certificate whose Name Constraints list the DNS names (and optionally IP ranges and
   email domains) it may issue for. Each permitted DNS name must publish a TXT record, and each permitted IP range
   an RDAP remark, naming the certificate's SHA-512 fingerprint (§7).
2. Every event about a CA (added, each check, promoted, revoked, …) is appended to an append-only **log** (§3), the
   leaves of an RFC 6962 Merkle tree (§4).
3. At least every 30 minutes, the log signs a **checkpoint** (§5): a tree head chained to the previous one,
   anchored in Sigstore Rekor and an RFC 3161 timestamp authority.
4. After each checkpoint, a **release** (§10) of the trust store is built from the checkpointed log alone, by fixed
   **eligibility rules** (§9), and signed with the log keys (§6).
5. Anyone can verify a release offline from the evidence it carries (§11.1), or completely by replaying the whole log
   (§11.2), as the monitor does.

## 3. Log entries

### 3.1 Fields

A log entry is a JSON object with exactly these members:

| Member | Type | Value |
|---|---|---|
| `ca_id` | integer | The CA the entry is about. Unique per certificate; a re-enrolled certificate gets a new id (§9.3). |
| `check_type` | string | One of the types in §3.2. |
| `target` | string | What was checked or changed: a DNS name, an IP range (CIDR), or the certificate's subject (§3.2). |
| `success` | boolean | Whether the check passed. For status events: `false` for `certificate_revoked` and `certificate_expired`, `true` for the others. |
| `details` | string | Human-readable text. Some rules parse it (§3.3). |
| `checked_at` | string | When the entry was made (§1). |
| `nonce` | string | 32 lowercase hex digits (16 random bytes), unique per entry. |
| `tree_position` | integer | The entry's 0-based leaf index in the tree. |

The **canonical entry** is `JCS` of exactly those eight members. `success` MUST be serialized as a JSON boolean; a
storage layer that holds it as 0/1 MUST convert it first. The canonical entry MUST NOT exceed 10 000 bytes of UTF-8.
A producer whose `details` would exceed this truncates `details` to the longest prefix (by whole characters) that
fits with `...` appended.

The **leaf hash** of an entry is `SHA-256(0x00 ‖ UTF-8(canonical entry))`. Because the entry includes its own
`tree_position`, its leaf hash commits to its place in the log; an entry cannot be moved without changing it.

The log also stores, per entry, an `id` (database row id) and the `leaf_hash`. These are not part of the canonical
entry.

### 3.2 Check types

| `check_type` | `target` | Meaning |
|---|---|---|
| `certificate_added` | subject DN | The certificate was accepted; probation starts. |
| `dns` | DNS name | A domain check (§7.1). `success` says whether it passed. |
| `whois` | IP range, CIDR | An IP range check (§7.2). |
| `certificate_promoted` | subject DN | Probation ended; the CA became active. |
| `constraints_reevaluated` | subject DN | The CA was put back on probation by a policy re-evaluation. |
| `certificate_revoked` | subject DN | Revoked (failed checks, or the policy no longer accepts it). |
| `certificate_expired` | subject DN | The certificate's `notAfter` passed. |
| `certificate_reinstated` | subject DN | A revoked CA was restored (§3.3). |
| `certificate_superseded` | subject DN | Replaced by a re-enrolled certificate (§9.3). |
| `certificate_reenrolled` | subject DN | This certificate replaced an earlier one (§9.3). |

The **status events** are every type above except `dns` and `whois`. A verifier MUST ignore entries of types it does
not know when replaying status, and MUST still check their leaf hashes (rule 1, §9.2).

### 3.3 Parsed details

The eligibility rules read these patterns from `details`. A producer MUST write them exactly; a verifier MUST match
them exactly (case-sensitive unless stated).

| Entry | Pattern | Used for |
|---|---|---|
| `certificate_added` | contains `Fingerprint: <sha256 hex>` (case-insensitive). Entries before November 2026 contain `Fingerprint: <first 16 hex digits>...` instead. | Rule 2: which certificate this CA is. |
| `certificate_reenrolled` | starts with `Re-enrolled from CA <id> (fingerprint sha256 <hex>)`, and contains `Fingerprint: <sha256 hex>` of the new certificate | §9.3: the predecessor; rule 2. |
| `certificate_reinstated` | contains `Restored status: active` or `Restored status: probationary` | Rule 3: the status restored. |
| `certificate_reinstated` | starts with `Certificate reinstated after a new round of verification` | Rule 6: a probation restart (re-verification). |
| `dns`, `whois` | contains `[evidence sha256:<hex>]` | §8: the evidence document for this check. |

## 4. The Merkle tree

The log is a Merkle tree as defined in RFC 6962 §2.1 (equivalently RFC 9162 §2.1) with SHA-256:

```
MTH({})        = (no root: an empty log has no checkpoint)
leaf hash      = SHA-256(0x00 ‖ entry bytes)                  (§3.1)
MTH(D[n])      = SHA-256(0x01 ‖ MTH(D[0:k]) ‖ MTH(D[k:n]))    k = the largest power of 2 smaller than n
```

Node hashes are over the raw 32-byte child hashes, not their hex text (see `LOG_EPOCHS.md` for the epoch where that
was wrong). `conformance/merkle.json` has the RFC 6962 reference tree for sizes 1 to 8.

- An **inclusion proof** for leaf `m` in a tree of size `n` is the RFC 9162 §2.1.3.1 audit path, leaf to root. It is
  verified with RFC 9162 §2.1.3.2. In JSON it is `{ "leaf_index": m, "tree_size": n, "path": ["<hex>", …] }`.
- A **consistency proof** between sizes `m < n` is the RFC 9162 §2.1.4.1 proof, verified with §2.1.4.2.

The tree has at most 10 000 000 leaves.

## 5. Checkpoints

### 5.1 Contents

A checkpoint commits to the tree at one size and to the previous checkpoint:

| Member | Value |
|---|---|
| `id` | Sequence number, from 1. |
| `tree_size` | Leaves covered: positions `0 … tree_size − 1`. |
| `root_hash` | `MTH` of those leaves (§4). |
| `timestamp` | When it was made (§1). Also the time every rule is evaluated at for its release (§9). |
| `previous_checkpoint_hash` | `checkpoint_hash` of the previous checkpoint, or the string `GENESIS` for the first. |
| `checkpoint_hash` | `SHA-256(JCS{tree_size, root_hash, timestamp, previous_checkpoint_hash})`. |
| `signature` | P-256 signature (§5.2), up to and including the key transition; otherwise `null`. |
| `signatures` | Hybrid signatures (§5.2), from the key transition on; otherwise absent. |
| `consistency_proof` | The proof from the previous checkpoint's size to this one (§4), absent for the first. |
| `note` | The same checkpoint as a C2SP signed note (§5.4). |
| `external_anchors` | Rekor and RFC 3161 anchors (§5.5). |

Checkpoints form a hash chain through `previous_checkpoint_hash`. A log MUST NOT sign two checkpoints with the same
`previous_checkpoint_hash` (a fork), MUST NOT sign a checkpoint whose tree is smaller than the previous one's, and MUST
NOT sign one whose tree does not extend the previous one's (the consistency proof must verify). Each checkpoint's
`tree_size` is greater than the previous one's: a log with no new entries signs no checkpoint.

### 5.2 Signatures

Every signature over a checkpoint covers the **tree head message**:

```
JCS({ "version": "1.0.0", "treeSize": tree_size, "rootHash": root_hash,
      "timestamp": timestamp, "previousSTH": previous_checkpoint_hash })
```

- **P-256** (`signature`): ECDSA P-256 with SHA-256 over the message, IEEE P1363 encoding (`r ‖ s`, 64 bytes),
  base64. Algorithm name `ECDSA-P256-SHA256`.
- **Hybrid** (`signatures`): `{ "ed25519": <base64>, "ml-dsa-65": <base64> }`. Ed25519 (RFC 8032, pure, 64 bytes)
  and ML-DSA-65 (FIPS 204, pure, empty context, 3309 bytes) each over the message bytes, with no prehash. Algorithm
  name `Ed25519+ML-DSA-65`. A hybrid signature is valid only if **both** verify.

Which signatures a checkpoint carries depends on its place relative to the key transition (§6.2).

The API serves a checkpoint as a **signed tree head**: the message's five members plus `signature`,
`signatureAlgorithm`, `signatures`, `canonicalization: "RFC8785-JCS"`, `checkpointId`, `checkpointHash` and `note`.

### 5.3 Frequency

A checkpoint is made after every 100 new entries or every hour, whichever comes first, checked on each 30-minute cron
run. Entries count towards a release only once a checkpoint covers them.

### 5.4 Signed note

The note is the checkpoint in the C2SP formats (`c2sp.org/tlog-checkpoint`, `c2sp.org/signed-note`), for tlog
clients and witnesses:

```
<origin>\n<tree_size>\n<base64(root hash bytes)>\n\n— <origin> <base64(key ID ‖ signature)>\n
```

The origin is `tlog.openauthority.dev`. Signatures are over the note text (the three body lines, each ending in a
newline):

| | Type | Key ID | Signature | When |
|---|---|---|---|---|
| Ed25519 | `0x01` | `SHA-256(origin ‖ "\n" ‖ 0x01 ‖ public key)[0:4]` | Ed25519 over the text | from the transition on |
| ECDSA P-256 | `0x02` | `SHA-256(DER SPKI)[0:4]` | ASN.1 DER ECDSA over SHA-256 of the text | up to and including the transition |

The verifier key strings are `<origin>+<hex key ID>+base64(type ‖ key)`, with the raw 32-byte Ed25519 key or the DER
SPKI. Signed notes have no ML-DSA type, so the ML-DSA-65 signature exists only on the JSON checkpoint (§5.2).

### 5.5 External anchors

Each checkpoint is anchored once it is stored. A failed anchor is retried on later cron runs.

- **Rekor**: a `hashedrekord` v0.0.1 entry in `rekor.sigstore.dev` whose data hash is `checkpoint_hash`. Its signature is
  ECDSA P-256 (DER) over the bytes `JCS{tree_size, root_hash, timestamp, previous_checkpoint_hash}` (so its SHA-256 is
  `checkpoint_hash`), and the public key is the log's P-256 key. Rekor has no ML-DSA, so this remains P-256 after the
  transition. The anchor records the entry's UUID, log index, integrated time and inclusion proof.
- **RFC 3161**: a timestamp token whose message imprint is SHA-256 = `checkpoint_hash`, from the configured timestamp
  authority (`timestamp.digicert.com` in production).

An anchor proves when a checkpoint hash existed. It does not authenticate the checkpoint; the signatures (§5.2) do.
Every Rekor entry under the log's P-256 key MUST correspond to a published checkpoint or a retired epoch (§6.3); any
other one is evidence of a fork or key misuse.

## 6. Log keys, the key transition and epochs

### 6.1 Keys

| Key | Public form | Key ID | Signs |
|---|---|---|---|
| ECDSA P-256 | DER SPKI, base64 | `SHA-256(DER)` | checkpoints and releases up to the transition; Rekor anchors |
| Ed25519 | raw 32 bytes, base64 | `SHA-256(raw)` | checkpoints, releases and notes from the transition |
| ML-DSA-65 | raw 1952 bytes, base64 | `SHA-256(raw)` | checkpoints and releases from the transition |

`/api/v2/public-key` serves all three (`publicKey`, `logKeys`, `keyTransition`, `noteVerifierKey`). A verifier MUST
NOT trust keys it fetched from the log on its own word: the published keys are pinned in
[`monitor/known-epochs.json`](../monitor/known-epochs.json) (`log_public_key`, `log_keys`), and a verifier SHOULD
pin them the same way.

### 6.2 The key transition

The **transition checkpoint** is the first checkpoint with `signatures`. For a checkpoint *C*:

| *C* is | MUST carry | MUST NOT carry |
|---|---|---|
| before the transition | a valid P-256 `signature` | `signatures` |
| the transition | a valid P-256 `signature` and valid hybrid `signatures` | |
| after the transition | valid hybrid `signatures` | a P-256 `signature` |

The P-256 signature on the transition checkpoint vouches for the hybrid keys taking over the chain. The transition is
pinned in `known-epochs.json` (`key_transition`: checkpoint id and hash), and a verifier MUST reject a log that
reports a different one. The same applies to signed notes: ECDSA lines up to and including the transition, an Ed25519
line from it on. Releases follow their checkpoint (§10.4).

### 6.3 Epochs

The log was reset once (`LOG_EPOCHS.md`). Epoch 0 is retired: none of its checkpoints are part of the current log, and
its Rekor entries are listed in `known-epochs.json` so a monitor can account for them. Epoch 1 starts at checkpoint 1
(tree size 1, `checkpoint_hash`
`02e255cfa34ab68649f62d409e32d47d7a013151d87d73f6361ccde50f6ba5cb`), whose `previous_checkpoint_hash` is `GENESIS`.
A future reset would add an epoch to that file; a key change within an epoch is a transition, not a new epoch.

## 7. Domain and IP range checks

A CA proves control of each name it is constrained to. The expected value is the certificate's SHA-512 fingerprint
`F` (lowercase hex, 128 digits).

### 7.1 DNS

For each permitted DNS name `D` (a leading `*.` or `.` is removed), the record is the TXT string
`openauthority-ca-sha512=F`, published at `_openauthority.D` or, failing that, at `D`. Whitespace inside the value
and case are ignored.

The check queries every resolver over DNS-over-HTTPS (RFC 8484), with EDNS0 and the DO bit set:

- the **independent** resolvers Cloudflare (`cloudflare-dns.com`), Google (`dns.google`) and Quad9 (`dns.quad9.net`);
- the operator's resolver (`root.dns.caramelfox.net`), as a **witness** that is recorded but never counted.

It passes when at least **two** independent resolvers, counted by host, return the record for the same name, **and**
the DNSSEC validation (§8.2) is not `invalid`. A resolver that answers SERVFAIL, times out after 5 s, cannot be
reached, or answers HTTP 429 or 5xx is queried again after 250 ms and then after 1 s, for at most three attempts. Any
other answer is final.

### 7.2 IP ranges (RDAP)

For each permitted IP range `R`, the check asks the RDAP server that the IANA bootstrap registry (RFC 9224) names for
`R`, falling back to each RIR in turn. It passes when the returned network's address range covers all of `R` and
a description line of one of its remarks contains `F`, ignoring case.

### 7.3 Schedule

Each target is checked every 6 hours while the CA is on probation and every 24 hours once it is active. A CA is
revoked after repeated consecutive failures (`certificate_revoked`), and becomes eligible again only through a
re-verification (§9.1).

## 8. Verification evidence

Each `dns` and `whois` entry names, in its `details`, an evidence document: the raw responses the check was decided
on. The document is served at `/api/v2/evidence/<sha256>` exactly as stored, as its JCS text, and its SHA-256 is the
hash in the entry. A verifier MUST check that hash before using the document. Schema:
[`schemas/evidence.schema.json`](../schemas/evidence.schema.json).

### 8.1 DNS evidence

```jsonc
{
  "type": "openauthority-dns-evidence", "version": 1,
  "domain": "<D>", "expected_record": "openauthority-ca-sha512=<F>",
  "captured_at": "<time>", "success": true, "error": "<if it failed>",
  "responses": [{
    "resolver": "Cloudflare", "query": "<name asked>", "url": "<DoH URL with the base64url query>",
    "ok": true, "response": "<raw DNS message, base64>", "authenticated": false, "signatures": 0,
    "witness": true,      // the operator's resolver only
    "attempts": 2,        // only when retries were needed
    "error": "<when ok is false>"
  }],
  "dnssec_chain": [{ "name": "<zone>", "type": "DNSKEY" | "DS", "resolver": "...", "response": "<base64>" }],
  "dnssec": { "status": "...", "detail": "...", "weak_links": [{ "zone": "...", "problem": "..." }] }
}
```

A verifier re-deciding a check MUST parse each `response` itself, MUST identify the resolver by the host in `url`
rather than by `resolver` or `witness`, MUST count each independent host at most once, and MUST NOT count any other
host.

### 8.2 DNSSEC status

`dnssec.status` is the result of validating the answer from the IANA root trust anchors (KSK-2017, KSK-2024) down,
using `dnssec_chain`:

| Status | Meaning | Check |
|---|---|---|
| `proven` | A signed answer validated to the root, and no zone below the TLD uses a weak algorithm. | passes |
| `weak` | Validated, but a zone below the TLD uses a weak algorithm (`CA_POLICY.md`). | passes |
| `unsigned` | No answer was signed and no zone holding the name is proven signed. | passes |
| `unsupported` | Signed only with algorithms the validator lacks. | passes |
| `invalid` | A signed answer did not validate, or a signed zone's answers lacked usable signatures. | fails |

`conformance/dnssec.json` covers every supported algorithm and each failure.

### 8.3 RDAP evidence

```jsonc
{
  "type": "openauthority-rdap-evidence", "version": 1,
  "range": "<R>", "expected_hash": "<F>", "captured_at": "<time>", "success": true,
  "rdap_server": "<URL>", "network": { "handle", "start", "end" }, "response": { /* the full RDAP response */ }
}
```

RDAP responses are not signed. This evidence records the operator's account of what the registry said; it is
checkable for consistency but is not proof.

## 9. CA status and eligibility

### 9.1 A CA's history

A CA's **history** is its own entries plus, if it re-enrolled, those of every predecessor (§9.3), in `tree_position`
order. For a release, only entries with `tree_position < tree_size` of its checkpoint count.

**Status replay.** Start with status `none` and apply each status event in order:

| Event | Effect |
|---|---|
| `certificate_added` | → `probationary` |
| `certificate_promoted` | → `active`, unless `revoked` or `expired` |
| `constraints_reevaluated` | → `probationary`, unless `revoked` or `expired` |
| `certificate_revoked` | → `revoked` |
| `certificate_expired` | → `expired` |
| `certificate_reinstated` | if `revoked`: → the status after `Restored status:` (§3.3) |
| `certificate_superseded` | if `active` or `probationary`: remember it, → `superseded` |
| `certificate_reenrolled` | if `superseded`: → the remembered status |

When a CA has a `certificate_reenrolled` entry, its **own** entries before that entry are skipped. (A certificate
first uploaded as a separate CA and then adopted by a re-enrollment takes on the adopted history.)

**Probation restart.** The *latest* of these entries, as the replay reaches them, restarts probation:

- a `certificate_reinstated` entry whose details start with `Certificate reinstated after a new round of
  verification` (a CA revoked for failed checks that passed every check again when its certificate was uploaded);
- a `certificate_reenrolled` entry that restores `probationary` (a reissue of a CA that had not finished probation).

A reinstatement by policy re-evaluation, or a re-enrollment of an active CA, does not restart probation.

### 9.2 Eligibility rules

Parameters: `minSuccessfulVerifications` = 28, `probationaryPeriodDays` = 7, `verificationStalenessHours` = 48. A
release records the parameters it used in `manifest.rules`.

A CA is eligible at checkpoint *C* (time *T* = *C*`.timestamp`) if and only if its history up to *C* satisfies all of
these, checked in this order. The first one that fails gives the reason:

1. **Integrity.** Every entry has a `leaf_hash` and a `nonce`, and its leaf hash recomputes from it (§3.1).
2. **Identity.** There is a `certificate_added` entry. The **identity entry**, the last `certificate_added` or
   `certificate_reenrolled`, names the certificate's SHA-256 fingerprint (§3.3).
3. **Status.** The status replay ends in `active`.
4. **Probation time** (rule 6). *T* is at least 7 days after the probation start: the latest restart if there is one,
   otherwise the first `certificate_added`.
5. **Enough checks** (rule 4). At least 28 successful `dns`/`whois` entries, counting only those after the restart if
   there is one.
6. **Freshness** (rule 5). Take each target (the pair check type and target) with a successful check *after* the
   identity entry. There is at least one, and the latest success of **each** is at most 48 hours before *T*.
7. **Validity** (rule 7). The certificate's `notAfter` is after *T*.

(The rule numbers in brackets are the ones `TRUST_STORE_RELEASES.md` and the monitor use.)
`conformance/eligibility.json` holds a case for each rule and each path through the replay.

In addition, the producer includes a CA only if its own database also lists it as active and not superseded, its
stored PEM hashes to its fingerprints, and its key and signature algorithm meet [`CA_POLICY.md`](CA_POLICY.md). A CA
that the database lists as active but that fails another of these, or the rules above, is listed in the release's
`excluded` with the reason. One that the database doesn't list as active is left out without being listed. So a release
can omit a CA that the log alone would make eligible, but must not include one that the log would not.

### 9.3 Re-enrollment

A CA can replace its certificate with one that has the same key and only narrower constraints. The old CA gets
`certificate_superseded` and the new CA gets `certificate_reenrolled`, whose details name the old CA's id and SHA-256
fingerprint (§3.3). A verifier follows the chain of `certificate_reenrolled` entries back, CA by CA, stopping at a CA
already visited, to build the history. A superseded CA is never eligible.

## 10. Trust store releases

### 10.1 The release

A release is the trust store as of one checkpoint. It is built once, right after its checkpoint, and is
**deterministic**: its time is the checkpoint's timestamp, so the same log prefix and certificates always give the
same manifest. Schema: [`schemas/release.schema.json`](../schemas/release.schema.json).

```jsonc
{
  "id": 12,
  "manifest": { … },                                  // §10.2
  "signature": null,                                  // format ≤ 4: P-256 over JCS(manifest), P1363, base64
  "signatures": { "ed25519": "…", "ml-dsa-65": "…" }, // format 5: both over JCS(manifest)
  "signatureAlgorithm": "Ed25519+ML-DSA-65",          // format ≤ 4: "ECDSA-P256-SHA256"
  "manifestSha256": "<SHA-256(JCS(manifest))>",
  "evidence": [ … ],                                  // §10.3, one per certificate, in manifest order
  "excluded": [{ "ca_id", "fingerprint_sha256", "reason" }]
}
```

### 10.2 The manifest

| Member | Value |
|---|---|
| `type` | `openauthority-trust-store-release` |
| `release_format` | `5` from the key transition on; `4` before it |
| `version` | `1.0.0` |
| `generatedAt` | the checkpoint's `timestamp` |
| `checkpoint` | `{ id, tree_size, root_hash, timestamp, previous_checkpoint_hash, checkpoint_hash, signature, signatures? }` |
| `rules` | the parameters of §9.2 |
| `certificateCount` | the number of certificates |
| `certificates` | one per eligible CA, sorted by `fingerprint_sha256`: below |
| `contentHash` | SHA-256 of the PEM bundle (§10.5) |
| `canonicalization` | `RFC8785-JCS` |

Each certificate: `ca_id`, `fingerprint_sha256`, `fingerprint_sha512`, `subject`, `not_after`, `evidence_sha256`
(SHA-256 of JCS of its evidence document, §10.3), `dnssec` (§10.6), and since format 4 `ip_scope` and
`trust_purposes` (§10.7).

### 10.3 Release evidence

For each certificate, a document `{ fingerprint_sha256, pem, entries }`. `entries` are every status event of its
history plus the latest successful check of each target, in log order, each with all eight members of §3.1 and its
`id`, `leaf_hash` and an inclusion proof against the checkpoint (`leaf_index` = `tree_position`, `tree_size` = the
checkpoint's). This is enough to re-check rules 1–3 and 5–7 offline. Rule 4 counts every check, so it needs the
whole log.

### 10.4 Signatures

The manifest signature covers `JCS(manifest)`:

- **Format 5**: `signatures`, hybrid (§5.2). Both MUST verify. `signature` is `null`.
- **Format 4 and earlier**: `signature`, P-256 (§5.2). It counts only if the manifest's checkpoint is before the key
  transition. A format 4 release for a checkpoint at or after the transition MUST be rejected.

A release is never signed for a checkpoint whose stored tree does not reproduce the checkpoint's root.

### 10.5 PEM bundle

The bundle is every certificate in the manifest, sorted by `fingerprint_sha256`, each as:

```
# Subject: <subject>
# Fingerprint: <fingerprint_sha256>
# Trust: <trust_purposes joined by ", "> (never code signing)
<PEM, as stored>
```

joined by a blank line (`\n\n`), with no trailing newline added. The `# Trust:` line is present from format 4.
`contentHash` is the SHA-256 of its UTF-8 bytes. It is what `/api/export?format=pem&ip_scope=any` serves.
`conformance/certificates.json` has a reference bundle.

### 10.6 DNSSEC summary

For each `dns` target among the certificate's evidence entries, take its latest successful check, read the evidence
document it references (§8), and take `dnssec.status` (or `not recorded` if there is none) and `weak_links`. Domains
are sorted by name. The CA's `status` is `proven` if every domain is `proven`, `partial` if at least one is, and
`none` otherwise (including a CA with no domains).

### 10.7 IP scope and trust purposes

From the certificate's Name Constraints:

- `ip_scope`: `permitted` if it permits any IP range; otherwise `excluded` if it excludes both `0.0.0.0/0` and
  `::/0`; otherwise `unconstrained`.
- `trust_purposes`: `["serverAuth", "clientAuth"]`, plus `"emailProtection"` if it permits any email (rfc822Name)
  constraint. Never code signing.

Exports leave out `unconstrained` CAs unless the client asks for `ip_scope=any`. The manifest and `contentHash` always
include them.

## 11. Verifying

### 11.1 A release, offline

Given a release and pinned keys (§6.1) and transition (§6.2):

1. Check `manifestSha256 = SHA-256(JCS(manifest))`, and the manifest signature (§10.4).
2. Check the checkpoint: its signatures over the tree head message, as §6.2 requires for its place, and
   `checkpoint_hash` (§5.1). Optionally, find `checkpoint_hash` in Rekor.
3. For each certificate:
   1. `evidence_sha256` matches its evidence document.
   2. The PEM's DER hashes to both fingerprints.
   3. The key and signature algorithm meet `CA_POLICY.md`.
   4. `ip_scope` and `trust_purposes` match the certificate (§10.7).
   5. Each entry's leaf hash recomputes (§3.1) and its inclusion proof verifies against the checkpoint's root.
   6. Rules 1–3 and 5–7 hold over the entries (§9.2).
4. Check `certificateCount`, that certificates are sorted, and that `contentHash` matches the bundle (§10.5).

`verifyRelease()` in `src/trust/release.ts`, `POST /api/v2/transparency/verify-snapshot` and the client
(`client/`, a separate implementation in Go) implement this. The client also validates the DNSSEC chain in each
check's evidence (§8) when asked to install only DNSSEC-proven CAs.

### 11.2 The whole log (monitoring)

The monitor (`monitor/oa_monitor.py`) does everything in §11.1 for the latest release, and in addition:

- fetches every entry and recomputes every checkpoint's root, and checks the chain, each consistency proof and each
  signature according to its place relative to the transition (§6.2);
- checks that each checkpoint is in Rekor, and that every Rekor entry under the log's P-256 key is either a published
  checkpoint or listed in a retired epoch (§5.5, §6.3);
- re-evaluates all seven rules for every CA from the whole log, including rule 4, and reports a CA the release lists
  that the log does not make eligible (an error) or the reverse (a warning, since the operator may be holding a CA back);
- re-decides each `dns` check from its evidence (§8.1) and validates DNSSEC chains itself (§8.2);
- verifies the static mirror (§12).

## 12. The static mirror

After each checkpoint, the log is also published as C2SP `tlog-tiles` (`c2sp.org/tlog-tiles`): hash tiles, entry
bundles and the signed-note `checkpoint` (§5.4). Each entry bundle holds the canonical entries (§3.1) as the
tlog-tiles length-prefixed records. `TLOG_MIRROR.md` describes the layout; `conformance/tlog-tiles.json` is a
reference mirror, byte for byte.

## 13. Conformance and versioning

- The conformance vectors (`conformance/`) are part of this specification. A conforming implementation reproduces
  each expected value.
- A change to a byte format increases its version: `release_format` for releases, `version` for evidence, a new epoch
  or a key transition for the log. Verifiers SHOULD reject versions they don't know rather than guess.
- New JSON members MAY be added to responses and documents without a version change, but never to the canonical log
  entry (§3.1), the tree head message (§5.2), or the checkpoint hash input (§5.1), which are fixed.
