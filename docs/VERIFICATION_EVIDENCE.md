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
  ]
}
```

Every resolver's raw DNS-over-HTTPS response is kept, for the `_openauthority` label and, if that had no match, the
apex. Queries carry EDNS0 with the DNSSEC OK bit and set AD, so signed zones return RRSIGs and validating resolvers
report validation. A check succeeds when at least two resolvers return the expected record for the same name.

## RDAP evidence

The registry's full RDAP response for the constrained range, which server answered, and the network it described
(`handle`, `start`, `end`). A check succeeds when that network covers the whole range and its remarks contain the hash.

## What it proves

DoH responses are not signed by the resolvers, so for an unsigned zone the evidence is still the operator's account
of what the resolvers said, but a specific, checkable one: the [monitor](../monitor/README.md) parses the raw messages
itself and confirms the right name was asked and at least two resolvers returned the right record for the right
certificate. For DNSSEC-signed zones, the RRSIGs in the responses let anyone check the answer independently of the
operator (full chain validation needs the zone's DNSKEY/DS chain, which is not stored).
