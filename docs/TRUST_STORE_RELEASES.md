# Trust store releases

Every export format (`/api/export?format=json|pem|bundle|zip|mobileconfig`) and the snapshot
(`/api/transparency/snapshot`) serve the latest **release**: the trust store as of one signed checkpoint.

A release is built by the cron job right after each checkpoint (`src/trust/release.ts`), stored, and never changed.
It is deterministic: its time is the checkpoint's timestamp, so the same log prefix and certificates always produce
the same manifest.

## Why

Before releases, exports were computed on each request from the database and signed by the operator, with nothing
tying them to the log. A trust store could contain a CA the log never recorded, and no one could tell. Now every CA
in a release is there because of entries in the signed, Rekor-anchored log, and anyone can check that:

- **offline**, from the release alone (evidence plus inclusion proofs); and
- **completely**, with the whole log: the [monitor](../monitor/README.md) recomputes which CAs belong in each release.

## Eligibility rules

A CA is in the release for checkpoint *C* if and only if **both**:

- its database row is `active` (so a status change the database has made but not yet logged keeps it out); and
- its log entries at positions below *C*'s tree size, evaluated at *C*'s timestamp, satisfy all of these:

| # | Rule |
|---|---|
| 1 | Every entry for the CA has a leaf hash and nonce, and `SHA-256(0x00 ‖ JCS(entry))` equals the leaf hash. |
| 2 | The CA's last `certificate_added` or `certificate_reenrolled` entry names the certificate's SHA-256 fingerprint at the end of its details (one from before December 2026 can name its first 16 hex digits followed by `...`), and no CA id was added twice. A `certificate_reenrolled` entry names the certificate that the CA it replaced had by the log, and that CA was replaced once, by this one. A re-enrolled CA was re-enrolled once, with at most its own `certificate_added` before that and none after. |
| 3 | Replaying status events in log order ends in `active`: `certificate_added` → probationary; `certificate_promoted` → active; `constraints_reevaluated` → probationary; `certificate_revoked` → revoked; `certificate_expired` → expired; `certificate_reinstated` (only from revoked) → probationary after a new round of verification; without one, it undoes only a revocation by the policy re-evaluation, to at most the status the CA had. Revoked and expired are not left by promotion, and superseded is left only by the successor's `certificate_reenrolled`. [`PROTOCOL.md`](PROTOCOL.md) §9.1 has the exact table. |
| 4 | At least 28 successful `dns` / `whois` checks over the CA's whole history (including the CAs it was re-enrolled from), or, if probation was restarted (rule 6), since the restart. |
| 5 | **Every** target (`dns` domain or `whois` IP range) with a successful check after the CA's identity entry (its last `certificate_added` or `certificate_reenrolled`) last passed at most 48 hours before *C*'s timestamp, and there is at least one. Checks made before the identity entry, or later under the id of the CA it replaced, don't count here, so a domain a re-enrollment dropped doesn't hold the CA back. One that a correction of the constraints removed does, until the CA re-enrolls. |
| 6 | At least 7 days between `certificate_added` and *C*'s timestamp, or, if probation was restarted, between the latest restart and *C*'s timestamp. Two entries restart it, as the status replay (rule 3) reaches them: a `certificate_reinstated` entry whose details start with "Certificate reinstated after a new round of verification" (a CA revoked for failed checks that passed them all again when its certificate was uploaded), and a `certificate_reenrolled` entry that carries on a probationary status (a reissue of a CA that hasn't finished probation). A reinstatement by the policy re-evaluation, or a re-enrollment of an active CA, doesn't restart it. |
| 7 | The certificate's `notAfter` is after *C*'s timestamp. |
| 8 | Every DNS name and IP range the certificate permits has passed a check after the CA's identity entry, logged under the same CA id, and its Name Constraints are present, critical and well formed, limit DNS names, and permit nothing but DNS names, IP ranges, and email constraints within those DNS names ([`PROTOCOL.md`](PROTOCOL.md) §9.2). |

The numbers in rules 4, 5 and 6 are fixed. A release states them (`rules`), but the client, the monitor and
`verifyRelease()` use the published values and reject a release that states others.

The release also requires that the stored PEM hashes to the CA's recorded fingerprints, and that the evidence rows are
the leaves of the signed tree. CAs the database lists as active but that fail are recorded, with the reason, in the
release's `excluded` list (shown under `_meta.excluded` in the JSON export).

Because only checkpointed entries count, a change reaches the trust store at the next checkpoint: after 100 new entries or
an hour, whichever comes first, checked every 30 minutes.

### Re-enrolled CAs

A CA that re-enrolled (`POST /api/reenroll`: same key, narrower constraints) keeps its history. Its entries are its
predecessors' followed by its own: the predecessor's `certificate_superseded` is followed by the successor's
`certificate_reenrolled`, which carries the status on, and check counts include the predecessor's. If the status it
carries on is probationary, the `certificate_reenrolled` entry restarts probation (rule 6): a reissue of a CA that hasn't
finished probation starts it over, while an active CA stays active. The
certificate must be the one the latest `certificate_added` or `certificate_reenrolled` entry names. A superseded CA is
never eligible. The evidence of a re-enrolled CA includes its predecessors' entries.

## Format

`GET /api/export?format=json` returns `release`:

```jsonc
{
  "id": 12,
  "manifest": {                       // signed; see below
    "type": "openauthority-trust-store-release",
    "release_format": 5,
    "version": "1.0.0",
    "generatedAt": "<checkpoint timestamp>",
    "checkpoint": { "id", "tree_size", "root_hash", "timestamp", "previous_checkpoint_hash", "checkpoint_hash", "signature", "signatures"? },
    "rules": { "minSuccessfulVerifications": 28, "probationaryPeriodDays": 7, "verificationStalenessHours": 48 },
    "certificateCount": 2,
    "certificates": [
      { "ca_id", "fingerprint_sha256", "fingerprint_sha512", "subject", "not_after", "evidence_sha256",
        "dnssec": { "status": "proven" | "partial" | "none", "domains": [{ "domain", "status" }] },
        "ip_scope": "permitted" | "excluded" | "unconstrained",
        "trust_purposes": ["serverAuth", "clientAuth", "emailProtection"?] }
    ],                                // sorted by fingerprint_sha256
    "contentHash": "<SHA-256 of the PEM bundle>",
    "canonicalization": "RFC8785-JCS"
  },
  "signature": null,                  // format 4 and earlier: ECDSA P-256, IEEE P1363, base64, over JCS(manifest)
  "signatures": { "ed25519": "<base64>", "ml-dsa-65": "<base64>" },   // format 5: both over JCS(manifest)
  "signatureAlgorithm": "Ed25519+ML-DSA-65",                           // format 4: "ECDSA-P256-SHA256"
  "manifestSha256": "<SHA-256 of JCS(manifest)>",
  "evidence": [
    {
      "fingerprint_sha256": "...",
      "pem": "-----BEGIN CERTIFICATE-----...",
      "entries": [                    // every status event + the latest successful check of each target
        { "id", "ca_id", "check_type", "target", "success", "details", "checked_at", "nonce", "leaf_hash",
          "tree_position", "inclusion_proof": { "leaf_index", "tree_size", "path": ["<hex>", ...] } }
      ]
    }
  ]
}
```

`evidence_sha256` is `SHA-256(JCS(evidence document))`. The PEM bundle (`format=pem`) is the certificates sorted by
fingerprint, each as `# Subject: …\n# Fingerprint: …\n# Trust: … (never code signing)\n<PEM>`, joined by a blank line
([`PROTOCOL.md`](PROTOCOL.md) §10.5). Every export response carries
`X-Release-Id`, `X-Manifest-SHA256`, `X-Checkpoint-Id`, `X-Tree-Size` and `X-Tree-Root` headers.

## Release format 5

Release format 5 is signed with the hybrid log keys ([`LOG_KEYS.md`](LOG_KEYS.md)) instead of P-256: `signature` is
`null`, `signatures` holds an Ed25519 and an ML-DSA-65 signature over `JCS(manifest)`, and the manifest's
`checkpoint` carries the checkpoint's own hybrid `signatures`. The first release for a checkpoint signed with the
hybrid keys is format 5. Releases before the key transition stay format 4, and their P-256 signature counts only for
checkpoints before it. Nothing else changed from format 4.

## DNSSEC status

Since release format 3, each certificate says what DNSSEC proves about its domains. Each domain's `status` is what the
evidence of its latest successful check records (`proven`, `weak`, `unsigned`, `unsupported`, or `not recorded` for
evidence from before December 2026); see [`VERIFICATION_EVIDENCE.md`](VERIFICATION_EVIDENCE.md). The CA's `status` is
`proven` when every domain is, `partial` when some are, and `none` otherwise (including a CA constrained to IP ranges
only). A `weak` domain validated, but through a weak algorithm in its own zones ([`CA_POLICY.md`](CA_POLICY.md)), so
it doesn't count as proven.

A domain whose evidence records weak links has them in `weak_links` (`[{ "zone", "problem" }]`): for a `proven`
domain, weak algorithms at its TLD or the root, shown as a warning. `/api/release/summary` carries each domain's
status and weak links too.

A relying party can prefer, or require, CAs whose status is `proven`: their domain checks validated from the IANA root
down, so neither the operator nor a resolver could have produced them. The check entries are in the evidence, so the
claim can be verified: fetch each one's evidence (`/api/evidence/<sha256>`) and validate its DNSSEC chain. The
monitor does this on every run.

## IP scope and trust purposes

Since release format 4, each certificate carries two things read from its Name Constraints:

- `ip_scope`: `permitted` if it permits IP ranges (each RDAP-verified), `excluded` if it permits none and excludes
  all of IPv4 and IPv6 (`0.0.0.0/0` and `::/0`), `unconstrained` otherwise. An unconstrained CA can sign for IP
  addresses nothing verifies; exports leave it out unless asked for `ip_scope=any`.
- `trust_purposes`: always `serverAuth` and `clientAuth`; `emailProtection` too only if the CA has permitted email
  (rfc822Name) constraints. Never code signing. The `openssl` and `p11-kit` exports make trust stores enforce it, and
  the PEM bundle (and so `contentHash`) lists each CA's purposes in a `# Trust:` line.

Both can be checked against the certificate in the evidence; `verifyRelease()` and the monitor do.

## Verifying a release

1. Verify the manifest signature over `JCS(manifest)` with the log keys (`/api/transparency/public-key`, pinned in
   [`monitor/known-epochs.json`](../monitor/known-epochs.json)). Format 5: both `signatures` (Ed25519 and ML-DSA-65)
   must verify. Format 4 and earlier: `signature` with the P-256 key, and only for a checkpoint before the key
   transition ([`LOG_KEYS.md`](LOG_KEYS.md)).
2. Verify the checkpoint: its signature or signatures over `JCS{version, treeSize, rootHash, timestamp, previousSTH}` and
   `checkpoint_hash = SHA-256(JCS{tree_size, root_hash, timestamp, previous_checkpoint_hash})`. Find it in Rekor.
3. For each certificate, check `evidence_sha256`, that the PEM is one plain block whose DER hashes to both fingerprints,
   that `subject`, `not_after`, `ip_scope` and `trust_purposes` are what the certificate says, that it signed itself, and
   that its key and signature algorithm meet [`CA_POLICY.md`](CA_POLICY.md).
4. For each evidence entry, recompute its leaf hash and verify its inclusion proof (RFC 9162 §2.1.3.2) against the
   checkpoint root.
5. Check that `rules` are the published ones, that no entry is dated after the checkpoint, and rules 2, 3, 5, 6, 7 and
   8 from the evidence.
6. Check the release's age before you rely on it.

[`PROTOCOL.md`](PROTOCOL.md) §11.1 has every step in full. These steps hold for the entries the release shows. An
operator could leave out a revocation, and only the monitor, which has the whole log, would see it.

`POST /api/transparency/verify-snapshot` performs steps 1–5 on a submitted snapshot, and `verifyRelease()` in
`src/trust/release.ts` does the same in code. Rule 4 needs the whole log; the monitor checks it, and also checks the
reverse direction (that no CA the log makes eligible is missing, reported as a warning since the database may be
holding back a CA whose status change is not yet logged).
