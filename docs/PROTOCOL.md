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
  `2026-12-08T16:56:49.123Z`. A verifier comparing times MUST compare instants, not strings, and MUST refuse a time
  that isn't `YYYY-MM-DDTHH:MM:SS`, an optional fraction of 1 to 9 digits, and `Z`: parsers differ on what else they accept.
- **JSON** that a verifier judges MUST be read by exact member names (`Success` is not `success`), and a verifier MUST
  refuse an object that has a member twice. Otherwise it could judge other values than the ones that were hashed.
- **Fingerprints** of a certificate are the SHA-256 and SHA-512 of its DER encoding, lowercase hex.
- `‖` is byte concatenation.

## 2. Overview

1. A CA submits a self-signed root certificate whose Name Constraints list the DNS names (and optionally IP ranges and
   email domains) it may issue for. Each permitted DNS name must publish a TXT record, and each permitted IP range
   an RDAP remark, naming the certificate's SHA-512 fingerprint (§7).
2. Every event about a CA (added, each check, promoted, revoked, …) is appended to an append-only **log** (§3), the
   leaves of an RFC 6962 Merkle tree (§4).
3. After every 100 new entries, and otherwise within about an hour of a new one, the log signs a **checkpoint** (§5): a tree head chained to the previous one,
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
| `certificate_added`, `certificate_reenrolled` | ends with `Fingerprint: <sha256 hex>`. An entry whose `checked_at` is before 1 December 2026, 00:00 UTC, can end with `Fingerprint: <first 16 hex digits>...` instead. Either can be followed by `. It was still probationary, so probation starts over`, which a producer writes only for a re-enrollment. | Rule 2: which certificate this CA is. |
| `certificate_reenrolled` | starts with `Re-enrolled from CA <id> (fingerprint sha256 <hex>)` | §9.3: the predecessor; rule 2. |
| `certificate_superseded` | starts with `Superseded by CA <id> ` (the successor's id, then a space) | §9.3: the one successor; rule 2. |
| `certificate_revoked` | starts with `Certificate revoked on name constraint re-evaluation: ` | Rule 3: revoked by policy, which a reinstatement without new checks can undo. |
| `certificate_reinstated` | contains `Restored status: active` or `Restored status: probationary` | Rule 3: the status restored. |
| `certificate_reinstated` | starts with `Certificate reinstated after a new round of verification` | Rule 6: a probation restart (re-verification). |
| `dns`, `whois` | ends with `[evidence sha256:<hex>]` | §8: the evidence document for this check. |

`<id>` is a CA id in ASCII decimal digits.

Where a pattern stands matters. The subject in an entry is the CA's own text, and it comes before the fingerprint: a
subject of `CN=Fingerprint: <hex>` must not name a second certificate.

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
other one is evidence of a fork or key misuse. The exception is a copy: anyone can put a signature that the log
published, over a message that the log published with it, in Rekor once more, which shows nothing new. A verifier can
tell a copy only while it can still get that message. The monitor knows the messages of the published checkpoints, their
signed notes and the current release, so a copy of the P-256 signature of an *older* release (format 4 and earlier)
is reported as unexplained, and has to be judged by hand.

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
`openauthority-ca-sha512=F`, published at `_openauthority.D` or, failing that, at `D`. Case and ASCII white space
are ignored (§8.1).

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
hash in the entry. A verifier MUST check that hash before using the document. Every such entry since 1 December 2026
names one; a verifier of the whole log MUST report one that doesn't. (Older entries can lack it.) Schema:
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
host. It MUST ignore an answer whose `query` is neither `_openauthority.<D>` nor `<D>`, however well signed: it says
nothing about `<D>`. It MUST also ignore a `response` that isn't a response with `query` as its one question, in any case.

**A record matches** when the character strings of one TXT record, joined, read as UTF-8, without white space and in
lower case, are equal to `expected_record` treated the same way. Only the ASCII letters A–Z are lowered: U+0130 and
U+212A, which some languages lower to ASCII letters, don't match one. White space means the ASCII characters tab, line feed,
vertical tab, form feed, carriage return and space, and no others (not U+00A0 or U+FEFF, which languages disagree
on). `conformance/txt-records.json` holds the cases.

Any TXT record in the answer section counts, whatever its owner name, as a resolver that follows a CNAME returns the
target's. But DNSSEC validation (§8.2) covers only a record owned by the name asked for. So a CNAME in a signed zone
makes the check `invalid`; the record has to be published at the name itself.

**The document must be this check's.** Before it relies on an evidence document, a verifier MUST check that:

- `type` is the one for the entry's `check_type`, and `domain` (for RDAP, `range`) is the entry's `target`;
- `expected_record` (for RDAP, `expected_hash`) names the SHA-512 fingerprint of the certificate of the entry's own
  `ca_id`. In a re-enrolled CA's evidence, an entry with another `ca_id` is about a predecessor. A release doesn't show
  that one's certificate, so a verifier that has only the release can't compare it;
- `captured_at` is at most 1 hour before the entry's `checked_at`, and at most 5 minutes after it.

DNSSEC signatures are validated as of `captured_at`. Without the last check, an answer that was signed once could be
presented as a new one forever. `conformance/evidence-binding.json` holds the cases.

### 8.2 DNSSEC status

`dnssec.status` is the result of validating the answer from the IANA root trust anchors (KSK-2017, KSK-2024) down,
using `dnssec_chain`. **The answer** is what the independent hosts (§7.1, by the host in `url`) returned for the name at
which two of them agreed on the record. No other answer counts here, signed or not: not the operator's resolver's, and
not one for the other name. Otherwise a single answer outside the decision could turn a passed check into a failed one.
An answer is signed if a TXT record in its answer section matches (§8.1) and it has an RRSIG at the name asked for.

| Status | Meaning | Check |
|---|---|---|
| `proven` | A signed answer validated to the root, and no zone below the TLD uses a weak algorithm. | passes |
| `weak` | Validated, but a zone below the TLD uses a weak algorithm (`CA_POLICY.md`). | passes |
| `unsigned` | The answer wasn't signed, and no zone below the TLD that holds the name (below) is proven signed. | passes |
| `unsupported` | Signed, but only with algorithms the service lacks, and no zone below the TLD that holds the name is proven signed. No better than `unsigned` (RFC 4035 §5.2). | passes |
| `invalid` | A signed answer did not validate, or a zone below the TLD that holds the name is proven signed and the answer lacked usable signatures. | fails |

The service validates algorithms 5, 7, 8, 10, 13, 14 and 15. A verifier that has others too (16, Ed448) can find `proven`
where the service recorded `unsupported`, but MUST decide `unsupported`, and whether a zone is proven signed, with the
service's set. An RSA key verifies signatures only if its modulus has 512 to 4096 bits and its exponent is from 3 to
2^31−1, both odd; zeros before either number are ignored. (Crypto libraries differ on other keys.) A DS record of an unknown digest type
matches no key. Names are compared octet by octet, with only the ASCII letters in lower case.

**The zone that holds a name** is the deepest one at or above it that is proven signed, unless that zone proves that it
delegates the name without DNSSEC. `co.uk` is signed, for example, and does so for most domains below it, so an unsigned
answer for one of them is right. The chain's answers to the DS questions carry the proof. Taking the names from just
below the zone down to the name itself, the first of these decides:

1. A DS RRset at the name. If no record in it has an algorithm that the service validates and digest type 1, 2 or 4, the
   delegation counts as unsigned (RFC 4035 §5.2). Otherwise it is signed, and the zone holds the name.
2. An NSEC record of the name, or an NSEC3 record that matches its hash. With NS and neither DS nor SOA in its types, the
   delegation is unsigned.
3. An NSEC3 record with the opt-out flag that covers the name's hash (RFC 5155 §8.9), if another matches the name above,
   which must not be a delegation or have a DNAME. The delegation counts as unsigned. This MUST NOT be applied to the label
   `_openauthority`: with opt-out in a signed domain's own zone, anyone who can forge an answer could claim an
   unsigned delegation there.

If none decides, the zone holds the name. Each of these RRsets MUST validate with the zone's own keys, under its own name
(the RRSIG's `labels` equal to the owner's, so not from a wildcard). An NSEC or NSEC3 RRset is taken from one message and
MUST have one record. An NSEC3 record counts only if it is directly below the zone, uses hash algorithm 1, has no flag but opt-out, and has
at most 100 iterations. If a zone's NSEC3 records differ in salt or iterations, none of them counts. A record that can't be
read is ignored.

`dnssec_chain` MUST be recorded unless the status is `unsigned` and no zone below the TLD, at or above the name, is proven
signed. With a proven unsigned delegation, it shows why the unsigned answer is right.

Evidence captured before 9 December 2026 can lack `weak_links`. The weak status didn't exist yet, so such a document
may say `proven` where the table says `weak`. For any later document, a verifier MUST NOT accept that.

A document with a signed answer but no `dnssec_chain` proves nothing. From before 9 December 2026, a verifier reports it
and treats it as no better than `unsigned`. A later one fails.

`conformance/dnssec.json` covers every supported algorithm and each failure. `conformance/dnssec-evidence.json` holds
whole documents: which answers count, which algorithms, and what proves an unsigned delegation.

### 8.3 RDAP evidence

```jsonc
{
  "type": "openauthority-rdap-evidence", "version": 1,
  "range": "<R>", "expected_hash": "<F>", "captured_at": "<time>", "success": true,
  "rdap_server": "<URL>", "network": { "handle", "start", "end" }, "response": { /* the full RDAP response */ }
}
```

RDAP responses are not signed. This evidence records the operator's account of what the registry said; it is
checkable for consistency but is not proof. For a successful check, a verifier MUST check that `response` contains the
fingerprint in a remark, and that its `startAddress` to `endAddress` holds all of `<R>`.

## 9. CA status and eligibility

### 9.1 A CA's history

A CA's **history** is its own entries plus, if it re-enrolled, those of every predecessor (§9.3), in `tree_position`
order. For a release, only entries with `tree_position < tree_size` of its checkpoint count.

**Status replay.** Start with status `none` and apply each status event in order:

| Event | Effect |
|---|---|
| `certificate_added` | → `probationary`, unless `superseded` |
| `certificate_promoted` | if `probationary`: → `active` |
| `constraints_reevaluated` | if `active`: → `probationary` |
| `certificate_revoked` | → `revoked`; if `superseded`: stay so, and remember `revoked` instead |
| `certificate_expired` | → `expired`; if `superseded`: stay so, and remember `expired` instead |
| `certificate_reinstated` | if `revoked`, and the entry has a `Restored status:` (§3.3): as below |
| `certificate_superseded` | if `active` or `probationary`: remember it, → `superseded` |
| `certificate_reenrolled` | if `superseded`: → the remembered status |

A **reinstatement** after a new round of verification (§3.3) gives `probationary`. Any other undoes only a revocation by
policy: it counts if every revocation since the CA was last `active` or `probationary` was one (§3.3) and it didn't
expire. It then gives `active` if the CA was `active` before the revocation and the entry says `active`, and
`probationary` otherwise.

A `superseded` CA that was revoked in the meantime passes that on: the successor's `certificate_reenrolled` gives
`revoked`, and no reinstatement of the superseded CA changes it, before or after.

When a CA has a `certificate_reenrolled` entry, its **own** entries before that entry are skipped. (A certificate
first uploaded as a separate CA and then adopted by a re-enrollment takes on the adopted history.)

**Probation restart.** The *latest* of these entries, as the replay reaches them, restarts probation:

- a `certificate_reinstated` entry whose details start with `Certificate reinstated after a new round of
  verification` (a CA revoked for failed checks that passed every check again when its certificate was uploaded);
- a `certificate_reenrolled` entry that restores `probationary` (a reissue of a CA that had not finished probation).

A reinstatement by policy re-evaluation, or a re-enrollment of an active CA, does not restart probation.

### 9.2 Eligibility rules

Parameters: `minSuccessfulVerifications` = 28, `probationaryPeriodDays` = 7, `verificationStalenessHours` = 48. They
are fixed. A release states them in `manifest.rules`, but a verifier MUST use these values and MUST reject a release
that states any others: an operator could otherwise loosen the rules in the release they judge. Changing one needs a
new `release_format`.

A CA is eligible at checkpoint *C* (time *T* = *C*`.timestamp`) if and only if its history up to *C* satisfies all of
these, checked in this order. The first one that fails gives the reason:

1. **Integrity.** Every entry has a `leaf_hash` and a `nonce`, and its leaf hash recomputes from it (§3.1).
2. **Identity.** There is a `certificate_added` entry. The **identity entry**, the last `certificate_added` or
   `certificate_reenrolled`, names the certificate's SHA-256 fingerprint (§3.3). No `ca_id` has two
   `certificate_added` entries: the second would inherit the first one's probation and checks. Each
   `certificate_reenrolled` that names a predecessor names the certificate which that CA had by the log: the one in the
   last `certificate_added` or `certificate_reenrolled` with that `ca_id` before it. Otherwise it would hand the
   predecessor's history to a certificate that the log never tied to it. And that predecessor has exactly one
   `certificate_superseded` entry in the history, which stands before the `certificate_reenrolled` and names its
   `ca_id` as the successor. Otherwise a second successor could inherit the history without what happened to the first,
   such as its revocation. A re-enrolled CA was re-enrolled once: before its `certificate_reenrolled` its own status
   events are none or a single `certificate_added`, and no `certificate_added` follows. Otherwise a repeated entry could
   undo its revocation. A `certificate_reenrolled` that names no predecessor (§3.3) makes the CA ineligible.
3. **Status.** The status replay ends in `active`.
4. **Probation time** (rule 6). *T* is at least 7 days after the probation start: the latest restart if there is one,
   otherwise the first `certificate_added`.
5. **Enough checks** (rule 4). At least 28 successful `dns`/`whois` entries, counting only those after the restart if
   there is one.
6. **Freshness** (rule 5). Take each target (the pair check type and target) with a successful check *after* the
   identity entry and with the same `ca_id` as it. (A check logged under a predecessor's id looked for the
   predecessor's certificate.) There is at least one, and the latest success of **each** is at most 48 hours before *T*.
   A target that a correction of the constraints (`constraints_reevaluated`) removed still counts, and nothing checks it
   any more. So such a CA stays ineligible until it re-enrolls.
7. **Validity** (rule 7). The certificate's `notAfter` is after *T*.
8. **Names** (rule 8). The certificate can issue only for names that were checked (below).

(The rule numbers in brackets are the ones `TRUST_STORE_RELEASES.md` and the monitor use.)
`conformance/eligibility.json` holds a case for each of rules 1–7 and each path through the replay. To keep the cases
short, it states its own `rules`, with a lower number of checks. An implementation is tested with those, and uses the
fixed parameters for releases.

Every time in these rules has the form of §1, with a real date, an hour up to 23, and minutes and seconds up to 59. An
entry whose `checked_at` doesn't have it makes the CA ineligible; a verifier MUST NOT guess what was meant.

**Rule 8** is decided from the certificate's Name Constraints (RFC 5280 §4.2.1.10) and the history, or a release's
evidence. All of these hold:

- The certificate is X.509 version 3 and has the form [`CA_POLICY.md`](CA_POLICY.md) requires, as far as it bears on
  its extensions: DER throughout, a serial number that isn't negative, and no extension twice.
- The extension is present, marked critical, and well formed: `permittedSubtrees`, then `excludedSubtrees`, each at
  most once and not empty; `minimum` is 0 and `maximum` absent; an `iPAddress` is an address and a mask of leading
  ones, and not an IPv4-mapped IPv6 address. Address bits that the mask leaves out are ignored. A `dNSName`,
  `rfc822Name` or URI is ASCII without spaces, `@` or empty labels, and doesn't end in a dot, but can start with one. An
  `rfc822Name` can also be a mailbox: an RFC 5322 dot-atom (no quotes), `@`, and a host. A URI constraint has no `:` and
  isn't digits and dots only, so it can't be an IP address.
- At least one `dNSName` or `iPAddress` is permitted, and no other type except `rfc822Name`.
- DNS names are limited: a `dNSName` is permitted, or the zero-length `dNSName` is excluded. A zero-length `dNSName` is
  not permitted.
- Each permitted `rfc822Name` lies within a permitted `dNSName`. A `dNSName` holds itself and every name below it; one
  with a leading dot holds only the names below.
- Each permitted `dNSName` has a successful `dns` entry after the identity entry, with its `ca_id`, whose target is
  that name in lower case, without a leading `*`, and then without a leading `.`. A check of a name above or below it
  doesn't count.
- Each permitted `iPAddress` has a successful `whois` entry after the identity entry, with its `ca_id`, whose target is
  that same range.

Rule 5 already requires the latest of those checks to be recent. `conformance/coverage.json` holds the cases.

The producer accepts less than this rule allows: at most 32 constraints in all, and only permitted DNS names that are
host names it can check. In addition, it includes a CA only if its own database also lists it as active and not superseded, its
stored PEM hashes to its fingerprints, and its key and signature algorithm meet [`CA_POLICY.md`](CA_POLICY.md). A CA
that the database lists as active but that fails another of these, or the rules above, is listed in the release's
`excluded` with the reason. One that the database doesn't list as active is left out without being listed. So a release
can omit a CA that the log alone would make eligible, but must not include one that the log would not.

### 9.3 Re-enrollment

A CA can replace its certificate with one that has the same key and only narrower constraints. The old CA gets
`certificate_superseded` and the new CA gets `certificate_reenrolled`, whose details name the old CA's id and SHA-256
fingerprint (§3.3). A verifier follows the chain of `certificate_reenrolled` entries back, CA by CA, stopping at a CA
already visited, to build the history. A superseded CA is never eligible, and it has one successor (rule 2): a CA that
was replaced can't be replaced again. A CA can be re-enrolled at most 32 times; the
producer refuses more, so that a history stays short enough to verify. After that, a new CA with a new key is needed.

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
| `certificates` | one per eligible CA, sorted by `fingerprint_sha256`, no `ca_id` twice: below |
| `contentHash` | SHA-256 of the PEM bundle (§10.5) |
| `canonicalization` | `RFC8785-JCS` |

Each certificate: `ca_id`, `fingerprint_sha256`, `fingerprint_sha512`, `subject`, `not_after`, `evidence_sha256`
(SHA-256 of JCS of its evidence document, §10.3), since format 3 `dnssec` (§10.6), and since format 4 `ip_scope` and
`trust_purposes` (§10.7).

`subject` and `not_after` are the certificate's own, and a verifier MUST compare them with it. The subject stands on a
line of its own in the PEM bundle (§10.5), so a subject of the operator's or the CA's choosing could otherwise put
another certificate in the bundle.

- `not_after` is the end of its validity, to the second (fractions are ignored).
- `subject` is its subject, written as follows. The RDNs are in the order of the encoding, joined by `, `; the attributes
  of one RDN are joined by `+`. An attribute is its type, `=`, and its value. The type is `CN`, `L`, `ST`, `O`, `OU`, `C`,
  `SN` (surname), `G`, `I`, `T`, `DC` or `E` for those attributes, and the dotted object identifier for any other. The
  value is a UTF8, Numeric, Printable, T61 (read as Latin-1), IA5 or BMP string, with a backslash before each of
  `, + " \ < > ;`, before a space or `#` at its start, and before a space at its end. A value that has another type, or
  characters its type can't hold, or a control character (U+0000–U+001F, U+007F–U+009F, U+2028, U+2029) has no text: a
  release MUST NOT include such a certificate.

`subjects` in `conformance/certificates.json` holds the cases.

### 10.3 Release evidence

For each certificate, a document `{ fingerprint_sha256, pem, entries }`.

`pem` is that one certificate in one PEM block: the line `-----BEGIN CERTIFICATE-----`, its base64 in lines of 64
characters, and the line `-----END CERTIFICATE-----`, separated by `\n`, with nothing else but at most one `\n` at the end.
PEM readers differ on what else they accept, so a verifier MUST refuse any other form.

`entries` are every status event of its history plus the latest successful check of each target, leaving out checks
logged after the identity entry under another `ca_id` (rule 5 doesn't count those). They are in log order, each with
all eight members of §3.1 and its `id`, `leaf_hash` and an inclusion proof against the checkpoint (`leaf_index` =
`tree_position`, `tree_size` = the checkpoint's).

This is enough to re-check rules 5, 7 and 8 offline, and rules 1–3 and 6 **over the entries shown**. An operator can leave
out an entry, such as a revocation, and nothing in the release shows that it is missing: only someone with the whole log
can tell. Rule 4 counts every check, so it needs the whole log too.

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
   1. It has exactly one evidence document, which `evidence_sha256` matches.
   2. The PEM has the form of §10.3, and its DER hashes to both fingerprints.
   3. It signed itself and is a CA certificate, and its key and signature algorithm meet `CA_POLICY.md`.
   4. `subject` and `not_after` are the certificate's (§10.2), and so are `ip_scope` and `trust_purposes` (§10.7).
   5. Each entry is for the CA or one of its predecessors (§9.3), its leaf hash recomputes (§3.1), and its inclusion proof
      verifies against the checkpoint's root.
   6. No entry's `checked_at` is more than 5 minutes after the checkpoint's `timestamp`.
   7. Rules 1–3 and 5–8 hold over the entries (§9.2), and the identity entry's `ca_id` is the certificate's.
   A verifier whose X.509 parser can't read a certificate, or that can't read its subject or Name Constraints, can't check
   3, 4 and rule 8. It MUST NOT trust that certificate, and SHOULD say so. It MAY go on with the others if everything else here
   holds, for this certificate too. A certificate that it can read and that breaks a rule makes the release invalid.
4. Check that `rules` are the parameters of §9.2, and check `type`, `certificateCount`, that `generatedAt` is the
   checkpoint's `timestamp`, that certificates are sorted, that no two have the same `ca_id`, and that `contentHash`
   matches the bundle (§10.5).
5. Before relying on the release, check its age: a `timestamp` more than 48 hours ago, or more than 5 minutes ahead,
   says nothing about now. (`verify-snapshot` doesn't, so that old releases can be checked too.)

This doesn't show that no entry is missing (§10.3), nor how many checks there were (rule 4). A verifier that keeps the
last checkpoint it saw also learns whether the log only grew, but not that either. §11.2 does.

`verifyRelease()` in `src/trust/release.ts`, `POST /api/v2/transparency/verify-snapshot` and the client
(`client/`, a separate implementation in Go) implement this. The client also validates the DNSSEC chain in each
check's evidence (§8) when asked to install only DNSSEC-proven CAs.

### 11.2 The whole log (monitoring)

The monitor (`monitor/oa_monitor.py`) does everything in §11.1 for the latest release, and in addition:

- fetches every entry and recomputes every checkpoint's root, and checks the chain, each consistency proof and each
  signature according to its place relative to the transition (§6.2);
- checks that each checkpoint is in Rekor, and that every Rekor entry under the log's P-256 key is either a published
  checkpoint, listed in a retired epoch, or a copy (§5.5, §6.3);
- checks that each entry is dated after the checkpoint before it and before the one that covers it, within 5 minutes
  (the checkpoints' times are anchored, so an entry can't claim a time far from when it was logged), and that no
  checkpoint is dated ahead of now;
- checks that each evidence document in the release holds exactly the entries that §10.3 says, so none is left out, and
  that the release is not older than the last one it saw;
- re-evaluates all eight rules from the whole log, including rule 4, for each certificate in the release by its own
  fingerprint, relying on no unsigned API answer. A CA that the log does not make eligible is an error;
- evaluates every CA that the release leaves out, with its certificate from the API (which must be the one that the log
  names). An eligible one is a warning, since the operator may be holding it back;
- re-decides checks from their evidence (§8.1) and validates DNSSEC chains itself (§8.2): those behind each release, those
  that are new since its last run, and a random sample of the others, or all of them with `--full`;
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
