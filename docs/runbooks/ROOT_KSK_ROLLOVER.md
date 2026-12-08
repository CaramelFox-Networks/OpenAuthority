# Root KSK rollover

OpenAuthority validates DNSSEC from the IANA root zone's key-signing key (KSK) down, in two places that share no code:

| Where | The anchors | What breaks without the new KSK |
|---|---|---|
| The Worker, at check time | `ROOT_TRUST_ANCHORS` in `src/dnssec.ts` | Every signed zone's check comes out `invalid` and **fails**. Every CA with a DNSSEC-signed domain is then revoked after its consecutive failures. |
| The monitor | `ROOT_TRUST_ANCHORS` in `monitor/oa_dns.py` | The monitor fails every DNSSEC check from evidence captured after the roll. |

Both hold the root KSKs as DS data: key tag, algorithm, digest type 2 (SHA-256), digest. Today that is KSK-2017
(20326) and KSK-2024 (38696). A rollover is planned years ahead, so it should never be an incident. This runbook makes
sure it isn't.

## When

IANA publishes each new KSK in the root anchors file well before it signs the root's DNSKEY set (RFC 5011's hold-down
period, and longer):

- <https://data.iana.org/root-anchors/root-anchors.xml> is the anchors themselves;
- <https://www.iana.org/dnssec/files> and ICANN's KSK rollover pages have the schedule.

Add a new KSK as soon as it appears in `root-anchors.xml`, not when it starts signing. Watch both sources at least
once a quarter, and subscribe to ICANN's KSK rollover announcements.

## Adding a KSK

1. **Get the DS data from IANA, not from DNS.** From `root-anchors.xml`, take the new `KeyDigest`'s `KeyTag`,
   `Algorithm`, `DigestType` (2) and `Digest`. Check the file's signature (`root-anchors.p7s`) against ICANN's CA,
   following IANA's instructions, or compare it with a second independent source (a current Unbound or BIND
   distribution's root key, for example).
2. **Add it to both lists.** Keep the existing entries:

   ```ts
   // src/dnssec.ts
   { keyTag: <tag>, algorithm: <alg>, digestType: 2, digest: "<lowercase hex>" },
   ```

   ```python
   # monitor/oa_dns.py
   (<tag>, <alg>, 2, "<lowercase hex>"),
   ```

   Update the comment above each list, and the KSK names in `docs/VERIFICATION_EVIDENCE.md`,
   `docs/PROTOCOL.md` (§8.2) and `monitor/README.md`.
3. **Check that the algorithm is supported.** Root KSKs so far are RSA/SHA-256 (8). If IANA moves to another
   algorithm, both validators must support it first: the Worker's `SUPPORTED_ALGORITHMS` and WebCrypto, and the
   monitor's `oa_dns.py`. Add a case to `conformance/make-dnssec.py` and regenerate `dnssec.json`.
4. **Test.** `npx vitest run tests/dnssec`, and in `monitor/`, `python3 -m pytest`. Then deploy the Worker, and
   commit the monitor change in the same PR, so the scheduled monitor has it too.
5. **Tell other monitor operators** to update. A monitor without the new KSK will fail once the root is signed with
   it, and from the outside that looks like a fault in the log.

## Removing a KSK

**Don't remove a KSK from the monitor.** The monitor validates old evidence as of the time it was captured, and that
evidence's chain ends at the KSK that signed the root then. Removing KSK-2017 would make every check recorded before
the roll unverifiable.

The Worker validates only answers it fetches now, so it MAY drop a KSK once IANA has revoked it and removed it from
the root DNSKEY set. Nothing requires it: a revoked key (REVOKE flag) never validates anything anyway.

## If it was missed

Signs: `dnssec.status` is `invalid` for every signed domain since a given time, with a detail mentioning "no root DNSKEY matches the trust
anchor". Domain checks for signed zones fail everywhere, and the monitor fails DNSSEC checks for new
evidence.

1. Open a SEV2 ([Incident response](INCIDENT_RESPONSE.md)). Pause the check queue
   (`npx wrangler queues pause-delivery openauthority-verify`) so CAs aren't revoked for something that isn't theirs.
2. Add the KSK as above, deploy, and resume the queue.
3. CAs that were revoked in the meantime can be re-verified by uploading their certificate again. Tell their
   operators. Their probation starts over, by design. If many CAs were affected, say so in the incident, since this
   is the operator's fault and not theirs.

## Sigstore's trust root

The monitor checks Rekor entries against the Rekor public key in Sigstore's `trusted_root.json`, which it fetches
through Sigstore's TUF repository and checks against the TUF targets hash. When Sigstore rotates Rekor's key or shards
the log, the new key appears there, and the monitor picks it up without a change. If the monitor's Rekor checks start
failing after a Sigstore announcement, read their notes (<https://blog.sigstore.dev>) before treating it as
a log problem. A new Rekor URL also needs `REKOR_URL` on the Worker.
