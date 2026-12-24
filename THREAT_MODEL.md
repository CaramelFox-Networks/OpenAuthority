# Threat Model

## Overview

OpenAuthority is an experimental constrained-root trust infrastructure designed to explore:
- continuously verified trust anchors,
- transparency logging,
- constrained certificate authority delegation,
- and independently reproducible trust store exports.

This document outlines the project's current threat model, security assumptions, and known limitations.

OpenAuthority is research-oriented software and should not be considered production-grade Internet trust infrastructure.

---

# Security Goals

The primary goals of OpenAuthority are:

- Reduce implicit trust in certificate authorities
- Constrain authority scope to explicitly verified namespaces
- Make trust decisions observable and auditable
- Detect unauthorized or unverifiable trust relationships
- Provide independently reproducible trust store exports
- Preserve append-only audit history
- Support external timestamp anchoring and verification

---

# Threats Considered

## Malicious or Compromised Certificate Authorities

Traditional PKI systems often grant broad signing authority to trusted roots.

OpenAuthority attempts to reduce this risk by:
- constraining certificate authorities to verified namespaces,
- requiring DNS ownership validation,
- and continuously re-validating ownership claims.

A compromised CA should not be able to:
- transparently expand authority scope,
- silently modify trust state,
- or remove audit history without detection.

---

## Unauthorized Namespace Claims

An attacker may attempt to:
- claim authority over domains they do not control,
- spoof DNS responses,
- or exploit parser ambiguities.

Mitigations include:
- multi-resolver verification,
- DNS response validation,
- hardened packet parsing,
- and periodic re-verification.

## Impersonating a CA by its public key

A CA's public key is public: it is in every chain the CA serves. Re-enrollment identifies a CA by its key, so a
certificate that merely carries a CA's key must not count as that CA. Otherwise someone controlling DNS for any name
inside a CA's namespace could upload a narrower certificate with its key and replace it, and anyone with a domain of
their own could enroll a certificate with a CA's key first, so the real CA's upload would be refused.

Mitigation: every CA must be a self-signed root whose signature verifies with its own key, which only the holder of
the private key can produce. The service checks this on every upload, re-enrollment and pre-check, and the monitor
checks it for every CA in a release and every re-enrollment.

---

## Audit Log Tampering

An attacker may attempt to:
- rewrite trust history,
- delete historical events,
- or modify verification outcomes.

OpenAuthority mitigates this through:
- an append-only RFC 6962 Merkle tree over every audit entry,
- checkpoints (signed tree heads) chained to each other, each anchored in Sigstore's Rekor log and timestamped
  under RFC 3161 by an independent authority,
- RFC 6962 consistency proofs between checkpoints and inclusion proofs for every entry,
- and an independent monitor (`monitor/`) that re-derives all of the above from the public API and remembers what it
  saw, so a later rewrite fails its next run.

Tampering with historical entries is detectable by anyone who runs the monitor: a rewrite changes checkpoint hashes
that are already anchored, with their original times, in Rekor.

---

## Resource Exhaustion Attacks

Attackers may attempt to:
- exhaust Worker memory,
- trigger excessive recursion,
- generate oversized proofs,
- or force expensive parsing operations.

Mitigations include:
- explicit resource limits,
- bounded recursion depth,
- proof size limits,
- parser validation limits,
- and incremental Merkle tree construction.

The current implementation is designed around Cloudflare Worker resource constraints.

---

## Malformed Certificate and ASN.1 Structures

ASN.1 and X.509 parsing are historically high-risk areas.

OpenAuthority includes:
- defensive ASN.1 parsing,
- explicit bounds validation,
- constrained extension handling,
- and rejection of malformed structures where possible.

However:
- ASN.1 parsing remains security-sensitive,
- and the implementation has not undergone formal audit.

---

## DNS Resolver Manipulation

DNS-based ownership verification introduces dependency on DNS infrastructure.

Threats include:
- resolver compromise,
- response forgery,
- cache poisoning,
- and selective response manipulation.

Mitigations currently include:
- multi-resolver verification (two independent public resolvers must return the record; one resolver gets one vote;
  the operator's own resolver is recorded as a witness and never counts),
- hardened DNS response parsing,
- and stored evidence: every resolver's raw response is kept and committed to by the log entry, queried with the
  DNSSEC OK bit; for signed zones the DNSKEY/DS chain to the root is recorded too, and the monitor validates the answer
  against the IANA root trust anchor (`docs/VERIFICATION_EVIDENCE.md`).

OpenAuthority does not currently defend against:
- nation-state DNS interception,
- fully compromised recursive resolver ecosystems,
- or malicious authoritative DNS operators.

---

## Transparency Log Forking

An attacker controlling infrastructure may attempt to:
- present inconsistent views of the audit log,
- fork transparency state,
- or suppress entries.

Mitigations:
- tree heads are signed only when a checkpoint is created, and every checkpoint is stored and anchored in Rekor, so
  there are no unpublished signed views;
- the monitor checks that every Rekor entry under the log key is a published checkpoint or a declared retired epoch
  (`docs/LOG_EPOCHS.md`);
- trust store releases are bound to a checkpoint and can be recomputed from the log (`docs/TRUST_STORE_RELEASES.md`);
- a checkpoint is signed only after the stored tree is shown to extend the previous checkpoint (a consistency proof
  that checks out); if it doesn't, nothing is signed, anchored or released and the cron step fails loudly;
- at most one checkpoint can chain from each previous one (an atomic insert and a unique index), and a checkpoint is
  anchored only after it is stored, so overlapping cron runs can't fork the chain or anchor a checkpoint that was
  never published.

Not yet mitigated: two monitors are only protected against being shown different views if they compare what they
see. Publishing checkpoints to an independent witness network is future work.

---

## Rogue Operator

The operator holds the database, the signing key and the deployment. What a rogue operator can and cannot do without
being caught by a monitor:

| Action | Detectable? |
|---|---|
| Rewrite, delete or backdate past entries | Yes: checkpoints are anchored in Rekor with independent times. |
| Put a CA in the trust store that the log doesn't support | Yes: the monitor recomputes every release from the log. |
| Put a CA in the trust store whose certificate permits a name nobody checked | Yes: the client and the monitor compare the names each certificate permits with the checks in the log. |
| List a certificate that isn't in the log under a genuine CA's id, or keep a reissued certificate in with checks of the old one | Yes: each certificate in a release must be the one its own CA's log entry names, with checks logged for it since. |
| Show a verifier other values than the ones that were hashed (keys twice, or in another case) | Yes: the client and the monitor refuse repeated keys, and read only exact ones. |
| Leave a CA's revocation out of a release's evidence | By a monitor, which compares the evidence with the whole log. **Not by a client**, which sees only the release. |
| Give one victim another release for a genuine checkpoint | Only if it surfaces: releases are signed, but not anchored. |
| Give another subject or expiry date than the certificate's, for example a subject that adds a certificate to the PEM bundle | Yes: the client and the monitor read both from the certificate. |
| Re-enroll a CA from a certificate it never had, to take over another history, or a second time, or repeat a re-enrollment, to shed a revocation | Yes: a re-enrollment must name the certificate the log has for the CA it replaces, the log must show that CA replaced once, by this one, and the new CA must have been re-enrolled once and have no earlier history of its own. |
| Log a CA whose subject names the fingerprint of another certificate, and release that one | Yes: an entry names the one certificate at the end of its details, after the subject. |
| Bring back a revoked CA without new checks, or a replaced one | Yes: only a revocation by the CA policy can be undone without them, to at most the earlier status, and a replaced CA stays replaced. |
| Date a checkpoint ahead, so that its release stays fresh | Yes: the client and the monitor refuse one dated ahead of now. |
| Log a check without its evidence | Yes: every check since December 2026 must name it. |
| Loosen the rules a release says it was built with | Yes: the client and the monitor use the published values and refuse a release that states others. |
| Date a check ahead, so that it stays fresh, or date one back | Yes: every entry must be dated between the checkpoints around it, whose times are anchored. |
| Pass off a signed DNS answer about another name, or an old one, as a new check | Yes: the evidence must be for the entry's own name, certificate and time. A signed answer can still be presented again until its signatures expire, usually days to weeks. |
| Sign a tree head that isn't a published checkpoint | Yes, if it surfaces: only checkpoints are signed, and all are in Rekor. |
| Swap the signing key | Yes: the keys are pinned in `monitor/known-epochs.json`. |
| Use a broken P-256 key to sign new history | Yes, after the key transition: anything after it needs both hybrid signatures (Ed25519 and ML-DSA-65), and a P-256-only checkpoint is refused whether or not it verifies (`docs/LOG_KEYS.md`). |
| Admit a CA with a weak key (RSA under 3072 bits, ECDSA P-256, SHA-1) | Yes: the monitor applies the key policy (`docs/CA_POLICY.md`) to every CA in a release. |
| Claim a DNSSEC proof that rests on a weak algorithm | Yes: the monitor works out each chain's weak links again from the evidence. |
| Log a fabricated successful DNS check | For DNSSEC-signed zones, yes: the monitor validates the stored answer to the root trust anchor. For unsigned zones, only by the domain owner; the monitor warns if a zone with unsigned evidence is signed today. |
| Show different views to different monitors | Only if monitors compare notes (see above). |

---

# Explicit Non-Goals

OpenAuthority does not currently attempt to solve:

- Browser trust integration
- Certificate revocation at Internet scale
- Nation-state adversaries
- Hardware-backed root key protection
- Formal cryptographic verification
- Byzantine consensus
- Distributed transparency federation
- Secure client update distribution
- Resistance against fully compromised hosting providers

---

# Security Assumptions

The current design assumes:

- DNS ownership meaningfully represents namespace control
- At least some DNS resolvers behave honestly
- Cloudflare Workers and D1 behave correctly
- External timestamp services are independently operated
- Audit log observers independently verify exported state
- The algorithms the CA policy accepts (RSA of 3072 bits or more, ECDSA P-384, SHA-256 and up) stay unbroken for the
  life of a CA. DNSSEC proofs through a weak algorithm at a TLD or the root are only as strong as that algorithm; they
  are flagged, not refused (`docs/CA_POLICY.md`).
- Export signing keys remain uncompromised. After the key transition, this means the Ed25519 key and the ML-DSA-65
  key are not both compromised; breaking one algorithm alone forges nothing (`docs/LOG_KEYS.md`). Rekor anchors are
  still signed with P-256.

Compromise of signing infrastructure may allow:
- malicious trust exports,
- forged manifests,
- or misleading verification results.

---

# Operational Risks

Operators should be aware of several important operational risks:

- DNS ownership may change over time
- Resolver behavior may differ regionally
- Cloudflare Worker limits may impact large-scale operation
- D1 is not designed for globally distributed append-only consensus systems
- Large transparency logs may require architectural redesign
- Export reproducibility depends on deterministic serialization behavior

---

# Current Limitations

The current implementation:
- has not undergone independent security audit,
- has not received formal cryptographic review,
- and has not been evaluated under adversarial Internet-scale conditions.

The project should currently be considered:
- experimental,
- research-oriented,
- and unsuitable for production-critical trust decisions without independent evaluation.

---

# Future Areas of Research

Potential future work includes:

- Federated transparency verification
- Gossip-based consistency validation
- Signed checkpoint ecosystems
- Threshold trust models
- Formal verification of log behavior
- Improved DNS trust minimization
- Incremental trust synchronization
- Distributed witness infrastructure
- Reproducible build verification
- Hardware-backed signing infrastructure

---

# Responsible Disclosure

Security issues should be reported privately to the project maintainers before public disclosure whenever possible.

See `SECURITY.md` for reporting instructions.