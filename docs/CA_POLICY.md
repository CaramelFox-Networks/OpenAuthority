# CA algorithm policy

OpenAuthority keeps a modern trust store. A CA's key and signature algorithm must meet or exceed what the browser
and operating system root programs accept today (the Mozilla Root Store Policy §5.1, the Chrome Root Program, Apple's
root certificate program). So every CA in the store works on every device, and none of them uses an algorithm that is
being retired. The same goes for the DNSSEC behind a CA's domain checks: a zone signed with a weak algorithm doesn't
count as proven.

## Keys and signatures

| | Accepted | Root programs today |
|---|---|---|
| RSA key | **at least 3072 bits**, a multiple of 8 | at least 2048 bits |
| RSA public exponent | **65537** | odd, at least 3 (2^16+1 to 2^256-1 is a SHOULD) |
| RSA encoding | `rsaEncryption` with NULL parameters | the same |
| RSA signature | SHA-256, SHA-384 or SHA-512, as PKCS#1 v1.5 or RSASSA-PSS (MGF1 with the same hash, salt as long as the hash) | the same |
| ECDSA | **P-384 only**, signing with `ecdsa-with-SHA384`, uncompressed point | P-256 or P-384 |
| Anything else | refused: SHA-1, MD5, SHA-224, DSA, Ed25519, Ed448, P-521, other curves | the same (no root program accepts EdDSA or P-521) |

Like Mozilla's policy, the algorithm identifiers must be byte-for-byte the standard DER encodings, and the
signature algorithm inside the certificate must be the one outside it.

Where this goes further than the root programs, and why:

- **RSA 3072.** A root lasts 20 years or more. RSA-2048 offers only 112-bit security, and 3072 bits is the 128-bit equivalent. This is
  a floor, not a long-term answer: NIST's final transition report (IR 8547, October 2026) deprecates RSA and
  elliptic-curve signatures after 2030 and disallows them after 2035.
- **No P-256.** P-256 is no longer something this project relies on (see [LOG_KEYS.md](LOG_KEYS.md), which moves
  the log's own keys off it). P-384 has wider margins and is accepted everywhere P-256 is.
- **One exponent.** 65537 is what every root uses in practice. Cloudflare's runtime can't verify the self-signature of a
  certificate with another one in the range that the CA/Browser Forum recommends.

The rules are in [`src/certificates/key-policy.ts`](../src/certificates/key-policy.ts). The monitor implements them
independently (`ca_key_policy_problem` in [`monitor/oa_rules.py`](../monitor/oa_rules.py)). Both are tested against the
same vectors (`key_policy` in [`conformance/certificates.json`](../conformance/certificates.json)).

## The form of the certificate

The client leaves a certificate that it can't read out of the trust store, with a warning, and a system that can't read
one may refuse the whole file it is in. So a CA certificate must have a form that every X.509 parser reads, and reads the same way. What certificate software normally
produces does, and so do all the roots in the Mozilla store we tried. The certificate must be:

- strict DER, X.509 version 3, without unique identifiers, and with a serial number that isn't negative and is at most
  20 octets;
- well formed in its names, validity dates, object identifiers, key and signature. Names are Printable, UTF-8, IA5, T61,
  BMP or Numeric strings that hold what their type allows: a Printable string can't have `*`, `&`, `@` or `_`, although some
  tools write them. A name takes at most 1,024 octets, and has **no control characters** (nor U+2028 or U+2029): a line
  break in a subject could start another certificate in the PEM bundle;
- a CA certificate: its Basic Constraints say `cA` is TRUE, and its Key Usage, if it has one, allows `keyCertSign` and
  is no longer than the nine bits RFC 5280 defines;
- without an extension twice. Subject and Authority Key Identifier and Authority Information Access are not critical,
  and each standard extension has the contents RFC 5280 gives it. A URI in an alternative name is absolute, in ASCII,
  with a plain host name if it has one.

The names in its Name Constraints have to be written as [`PROTOCOL.md`](PROTOCOL.md) §9.2 says (rule 8).

This is checked in [`src/certificates/form.ts`](../src/certificates/form.ts), everywhere the service enforces the policy (below).

## Where it is enforced

- **Upload, pre-check and re-enrollment** refuse a certificate that breaks it, and say why:

  ```
  Certificate's key or signature algorithm is not accepted: ECDSA P-256 keys are not accepted (use P-384).
  Certificate's encoding is not accepted: it is not an X.509 version 3 certificate.
  ```

- **CAs already in the store** are held to it too. The constraint re-evaluation runs every hour, before
  promotion (`src/jobs/reevaluate-constraints.ts`). It re-parses each CA under the current policy, and a CA that no longer
  passes is revoked, with the reason in the log (`certificate_revoked`). If the policy is later relaxed so it passes
  again, the same job reinstates it. Uploading its certificate again doesn't: that only re-verifies a CA revoked for
  failed checks.
- **Releases** leave out any CA that breaks it (`excluded`, with the reason), as a backstop for the time between a
  policy change and the next re-evaluation. `verifyRelease()` fails a release that includes one. The monitor
  does so for the key and signature algorithm, but doesn't check the whole form
  ([its limits](../monitor/README.md#limits)).

## DNSSEC algorithms

A DNSSEC chain that validates can still rest on an algorithm that isn't strong enough. These count as **weak**:

| Weak | |
|---|---|
| ECDSA P-256 (algorithm 13) | for the same reason as above |
| RSA/SHA-1 (5, 7), RSA/MD5 (1), DSA (3, 6), GOST (12) | deprecated or broken (RFC 8624 and its updates) |
| RSA (8, 10) with a key under 2048 bits | below 112-bit security |
| a DS record whose only matching digest is SHA-1 | SHA-1 is broken for signatures |

Strong: RSA/SHA-256 and RSA/SHA-512 with 2048 bits or more (8, 10), ECDSA P-384 (14), Ed25519 (15), Ed448 (16), with
SHA-256 or SHA-384 DS digests. (DNSSEC keys are rolled within months, so 2048-bit RSA is enough here. A CA's key has
to last for decades, so it needs 3072.)

Every key in a zone's DNSKEY set counts, because a validator accepts a signature by any of them. A check's DNSSEC
status depends on where the weak link is:

- **In the domain's own zones** (below the TLD): the check is `weak`, not `proven`. It still validates, so the record
  is genuine and the check passes. But it doesn't count as proven: not in the release's DNSSEC status, not for the
  `dnssec=proven` export filter, and not for `REQUIRE_DNSSEC_FOR_NEW_CAS`. The fix is in the domain owner's hands:
  re-sign the zone with algorithm 14, 15 or 8 and publish a SHA-256 DS record.
- **At the TLD or the root**: the domain owner can't change that, so the check stays `proven`. The weak link is still
  recorded and shown as a warning, by the pre-check, in the release (`weak_links`), and by the monitor, so the problem
  is visible rather than ignored. As of December 2026, `.com`, `.net` and `.tech` are signed with algorithm 13.

Evidence records every weak link of its chain (`dnssec.weak_links`; see
[VERIFICATION_EVIDENCE.md](VERIFICATION_EVIDENCE.md)), and the monitor works them out again from the chain itself.
