# Verification evidence

Each DNS and RDAP check stores what the outside world returned, and the check's log entry commits to it:

```
dns  example.com  success  "Verified [evidence sha256:3f1c…]"
```

`GET /api/evidence/<sha256>` serves the evidence document exactly as stored; its SHA-256 is the hash in the entry.
Since the entry's leaf hash covers its details, the signed, anchored log commits to the evidence too. (Entries made
before November 2026 carry no evidence.)

## DNS evidence

```jsonc
{
  "type": "openauthority-dns-evidence", "version": 1,
  "domain": "example.com",
  "expected_record": "openauthority-ca-sha512=<certificate SHA-512 fingerprint>",
  "captured_at": "…", "success": true,
  "responses": [
    { "resolver": "Cloudflare", "query": "_openauthority.example.com", "url": "https://…?dns=…",
      "ok": true, "response": "<raw DNS message, base64>", "authenticated": false, "signatures": 0 },
    { "resolver": "Quad9", "query": "_openauthority.example.com", "ok": false, "error": "HTTP 503" }
  ],
  // the service's own DNSSEC validation at check time (since December 2026)
  "dnssec": { "status": "proven", "detail": "_openauthority.example.com signed by example.com",
              // every weak link of the chain (since December 2026); here, the TLD's
              "weak_links": [{ "zone": "com", "problem": "ECDSA P-256 (alg 13)" }] },
  // when the answer is signed, or a zone below the TLD at or above the name is
  "dnssec_chain": [
    { "name": "_openauthority.example.com", "type": "DNSKEY", "resolver": "Cloudflare", "response": "<base64>" },
    { "name": "_openauthority.example.com", "type": "DS", "resolver": "Cloudflare", "response": "<base64>" },
    { "name": "example.com", "type": "DNSKEY", "resolver": "Cloudflare", "response": "<base64>" },
    { "name": "example.com", "type": "DS", "resolver": "Cloudflare", "response": "<base64>" },
    { "name": "com", "type": "DNSKEY", "resolver": "Cloudflare", "response": "<base64>" },
    { "name": "com", "type": "DS", "resolver": "Cloudflare", "response": "<base64>" },
    { "name": ".", "type": "DNSKEY", "resolver": "Cloudflare", "response": "<base64>" }
  ]
}
```

Every resolver's raw DNS-over-HTTPS response is kept, for the `_openauthority` label and, if that had no match, the
apex. Queries carry EDNS0 with the DNSSEC OK bit and set AD, so signed zones return RRSIGs and validating resolvers
report validation. A check succeeds when at least two **independent** public resolvers (Cloudflare, Google, Quad9)
return the expected record for the same name.

The operator's own resolver (CaramelFox) is queried too, but only as a **witness**: its answer is kept in the evidence
(`"witness": true`) and never counts toward the two, so the operator can't decide a check. The monitor applies the same
rule independently, telling resolvers apart by the host each response's `url` names, so an independent resolver can't
be counted twice and the operator's resolver can't be counted at all.

**Retries.** A resolver that answers SERVFAIL, times out (5 s), can't be reached, or answers HTTP 429 or 5xx is asked
again, with a new query after 250 ms and then after 1 s. The third failure is that resolver's result. An answer is never
retried: a missing or wrong record, NXDOMAIN, another RCODE (REFUSED, for example) or a malformed response. Only the
last attempt's response is kept. A response that took more than one query says how many (`"attempts": 2`), and a
failure after retries says so in its `error` ("HTTP 503 (after 3 attempts)"). The DNSKEY and DS queries for the DNSSEC
chain are retried the same way before falling back to the second resolver.

Every check also fetches the DNSKEY and DS answers for every name from the queried one up to the root (names that are
not zone cuts just return nothing). These are signed data, so it doesn't matter which resolver returned them. They are
recorded (`dnssec_chain`) whenever the answer is signed, or a zone below the TLD, at or above the name, is; an entry that could not be fetched has an `error` instead of a
`response`.

**DNSSEC is enforced at check time.** The service validates the answer itself (`src/dnssec.ts`) from the IANA root
trust anchor down, and records the outcome as `dnssec.status`:

| Status | Meaning | Check |
|---|---|---|
| `proven` | An independent resolver's signed answer validated to the root, and no zone below the TLD uses a weak algorithm. | passes |
| `weak` | It validated to the root, but a zone below the TLD uses a weak algorithm (ECDSA P-256, RSA/SHA-1, an RSA key under 2048 bits, a SHA-1-only DS; [CA_POLICY.md](CA_POLICY.md#dnssec-algorithms)). The record is genuine, but this doesn't count as proven. | passes |
| `unsigned` | The answer wasn't signed, and no zone below the TLD that holds the name is proven signed. Resolver agreement is all there is. If a zone above it is signed, as `co.uk` is, `detail` names it, and the recorded chain has its proof that it delegates the name without DNSSEC ([PROTOCOL.md](PROTOCOL.md) §8.2). | passes |
| `unsupported` | Signed only with an algorithm WebCrypto lacks (Ed448), on a zone whose keys can't be checked either. | passes |
| `invalid` | A signed answer didn't validate, or a zone below the TLD that holds the name is proven signed but the answers carried no (usable) signatures. | **fails** |

Only the independent resolvers' answers count, for the name at which two of them agreed on the record. The operator's
resolver, or an answer for the other name, can't change the status.

So for a signed zone, a resolver or anyone on the network path can no longer get a forged or stripped answer
accepted: it fails at once, rather than being caught by the monitor afterwards.

For `proven` and `weak` answers, `weak_links` lists every zone of the chain, from the signer up to the root, that uses
a weak algorithm, with the reason (for example `{ "zone": "tech", "problem": "ECDSA P-256 (alg 13)" }`). A weak
zone below the TLD makes the answer `weak`. A weak TLD or root, which the domain's owner can't change, leaves it
`proven`, and is a warning only. Evidence from before December 2026 has no `weak_links`, and its `proven` predates
this distinction.

## RDAP evidence

The registry's full RDAP response for the constrained range, which server answered, and the network it described
(`handle`, `start`, `end`). A check succeeds when that network covers the whole range and its remarks contain the hash.

The registry asked is the one IANA's RDAP bootstrap registry (RFC 9224, `data.iana.org/rdap/`) names for the range:
the most specific entry covering all of it. Only if the bootstrap can't be fetched or doesn't cover the range is each
RIR (ARIN, RIPE, APNIC, LACNIC, AFRINIC) asked in turn.

## Which check it belongs to

A signature shows that a zone published something, not that it answers this check. So the monitor, and the client when
it requires DNSSEC proof, first check that the document is for the entry's own domain or range and for the CA's own
certificate, and that `captured_at` is at most an hour before the entry's `checked_at` and at most 5 minutes after it.
They ignore any answer that isn't for `_openauthority.<domain>` or `<domain>`. Otherwise an operator could pass off a
correctly signed answer about another name, or an old one, as a new check. For an IP range, the network in the RDAP
response has to hold the whole range. The exact rules are in [`PROTOCOL.md`](PROTOCOL.md) §8.1 and §8.3.

Every check since December 2026 names its evidence, and the monitor reports one that doesn't.

## What it proves

**DNSSEC-signed zones: proof.** The [monitor](../monitor/README.md) validates the signed TXT answer through the
recorded chain to the IANA root trust anchor (KSK-2017 and KSK-2024), as of `captured_at`. A passing check proves the
zone's owner published the record within the signatures' validity period, which includes that time; neither the operator
nor any resolver could have produced it. (Either could present it again until the signatures expire.) Evidence
whose signatures don't validate fails the monitor. (Evidence recorded before the chain was added has RRSIGs but no
chain, and is reported as such.)

**Unsigned zones: an account.** DoH responses are not signed by the resolvers, so the evidence is still the operator's
account of what the resolvers said, but a specific, checkable one: the monitor parses the raw messages itself and
confirms the right name was asked and at least two independent resolvers returned the right record for the right certificate. The
monitor also looks up, itself, whether each such zone is signed today, and warns if it is: either the zone was signed
later, or signatures were left out of the evidence.

Domain owners who want their checks to be provable rather than reported should sign their zone with DNSSEC.
