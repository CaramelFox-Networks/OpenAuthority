# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Writes conformance/dnssec.json: signed zones built with dnspython (an
independent DNSSEC implementation), each with the outcome the monitor's
validator gives. The Worker's validator (src/dnssec.ts) is tested against
them, so the two implementations are checked against each other.

And conformance/dnssec-evidence.json: whole evidence documents, each with the
status that a verifier gives it and the one that the service gave the check.

    pip install -r monitor/requirements-dev.txt
    python3 conformance/make-dnssec.py
"""

import json
import os
import hashlib
import math
import secrets
import sys
from datetime import timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "monitor"))
import oa_monitor as M  # noqa: E402
import test_oa_monitor_dnssec as T  # noqa: E402
import dns.dnssec  # noqa: E402
import dns.rdata  # noqa: E402
import dns.rdtypes.ANY.DNSKEY  # noqa: E402
import dns.rrset  # noqa: E402
from dns.dnssecalgs.base import GenericPrivateKey  # noqa: E402


def vector(name, z, doc, anchors=None):
    anchors = anchors or z.anchors()
    with T.mock.patch.object(T.D, "ROOT_TRUST_ANCHORS", anchors):
        status, detail, weak_links = M.assess_dns_evidence(doc)
    return {
        "name": name,
        "at": int(M.parse_iso(doc["captured_at"]).timestamp()),
        "qname": doc["responses"][0]["query"],
        "anchors": [{"keyTag": t, "algorithm": a, "digestType": d, "digest": h} for t, a, d, h in anchors],
        "messages": [doc["responses"][0]["response"]] + [e["response"] for e in doc.get("dnssec_chain", [])],
        "monitor": {"status": status, "detail": detail, "weak_links": weak_links},
    }


def replace_chain(doc, name, rtype, response):
    doc["dnssec_chain"] = [e if not (e["name"] == name and e["type"] == rtype) else dict(e, response=response)
                           for e in doc["dnssec_chain"]]


out = []
for alg, root_alg, digest in [(8, 8, 2), (10, 8, 4), (13, 8, 1), (13, 8, 2), (14, 13, 2), (15, 15, 2), (15, 8, 1),
                              (7, 5, 2), (16, 8, 2)]:
    z = T.SignedZones(alg=alg, root_alg=root_alg, ds_digest=digest)
    out.append(vector(f"algorithm {alg}, root {root_alg}, DS digest {digest}", z, z.evidence()))

z = T.SignedZones()
out.append(vector("unsigned answer", z, z.evidence(signed=False, chain=False)))
out.append(vector("unsigned answer in a zone that the chain proves signed", z, z.evidence(signed=False)))
out.append(vector("expired signature", z, z.evidence(expiration=T.NOW - timedelta(seconds=1))))
out.append(vector("signature not yet valid", z, z.evidence(inception=T.NOW + timedelta(hours=1))))
out.append(vector("another trust anchor", z, z.evidence(), T.SignedZones().anchors()))

doc = z.evidence()
doc["dnssec_chain"] = [e for e in doc["dnssec_chain"] if e["name"] != "ca.test"]
out.append(vector("zone missing from the chain", z, doc))

doc = z.evidence()
doc["dnssec_chain"] = [e for e in doc["dnssec_chain"] if not (e["name"] == "test" and e["type"] == "DS")]
out.append(vector("DS missing from the chain", z, doc))

doc = z.evidence()
bogus = T.SignedZones().keys["ca.test"]["ksk"][1]
ds = z.signed("ca.test", "DS", [dns.dnssec.make_ds(z.n("ca.test"), bogus, "SHA256")], "test")
replace_chain(doc, "ca.test", "DS", T.b64(z.wire("ca.test", "DS", ds)))
out.append(vector("DS matches no key", z, doc))

doc = z.evidence()
ds = z.signed("ca.test", "DS", z.ds_rdatas("ca.test"), "ca.test")
replace_chain(doc, "ca.test", "DS", T.b64(z.wire("ca.test", "DS", ds)))
out.append(vector("DS signed by the child itself", z, doc))

doc = z.evidence()
other = T.SignedZones(zone="other.test")
answer = other.txt_answer("_openauthority.ca.test", doc["expected_record"])
doc["responses"] = [dict(doc["responses"][0], response=T.b64(other.wire("_openauthority.ca.test", "TXT", answer)))]
out.append(vector("signer is not an ancestor", z, doc))

rd = [dns.rdata.from_text("IN", "TXT", '"openauthority-ca-sha512=' + "ab" * 64 + '"')]
wild = dns.rrset.from_rdata_list(z.n("*.ca.test"), 300, rd)
priv, dnskey = z.keys["ca.test"]["zsk"]
sig = dns.dnssec.sign(wild, priv, z.n("ca.test"), dnskey, inception=z.inception, expiration=z.expiration)
q = "_openauthority.ca.test"
doc = z.evidence()
doc["responses"] = [dict(doc["responses"][0], response=T.b64(z.wire(q, "TXT", [
    dns.rrset.from_rdata_list(z.n(q), 300, rd), dns.rrset.from_rdata_list(z.n(q), 300, [sig])])))]
out.append(vector("wildcard answer", z, doc))

for flags, label in ((256 | 0x80, "revoked key"), (0, "key without the ZONE flag")):
    zz = T.SignedZones()
    priv = T.new_key(13)
    key = dns.dnssec.make_dnskey(priv.public_key(), 13, flags=flags)
    zz.keys["ca.test"]["extra"] = (priv, key)
    zz.extra_dnskeys["ca.test"] = [key]
    out.append(vector(f"signed by a {label}", zz, zz.evidence(key="extra")))

doc = z.evidence()
raw = bytearray(T.base64.b64decode(doc["responses"][0]["response"]))
i = raw.find(b"openauthority-ca-sha512=") + 30
raw[i] ^= 1
doc["responses"] = [dict(doc["responses"][0], response=T.b64(bytes(raw)))]
doc["expected_record"] = M._txt_text(next(rr.rdata for rr in M.dns_rrs(bytes(raw)) if rr.rtype == M.T_TXT))
out.append(vector("changed record", z, doc))


# ---- What the crypto libraries and parsers of the three implementations take in different ways by themselves

class RawRSA(GenericPrivateKey):
    """An RSA/SHA-256 key of any size, with `pad` zeros before its exponent. (cryptography makes none under 1024 bits)"""

    def __init__(self, bits, e=65537, pad=0):
        while True:
            p, q = prime((bits + 1) // 2), prime(bits // 2)
            if math.gcd(e, (p - 1) * (q - 1)) == 1:
                break
        self.n, self.d = p * q, pow(e, -1, (p - 1) * (q - 1))
        assert self.n.bit_length() == bits
        exponent = bytes(pad) + e.to_bytes((e.bit_length() + 7) // 8, "big")
        self.key = bytes([len(exponent)]) + exponent + self.n.to_bytes((bits + 7) // 8, "big")

    def sign(self, data, verify=False, deterministic=True):
        size = (self.n.bit_length() + 7) // 8
        info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(data).digest()
        em = b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(size, "big")

    def dnskey(self, flags):
        return dns.rdtypes.ANY.DNSKEY.DNSKEY(dns.rdataclass.IN, dns.rdatatype.DNSKEY, flags, 3, 8, self.key)

    def public_key(self):
        raise NotImplementedError

    from_pem = to_pem = public_key


def prime(bits):
    while True:
        n = secrets.randbits(bits) | 3 << bits - 2 | 1
        if all(n % x for x in range(3, 1000, 2)) and all(pow(a, n - 1, n) == 1 for a in (2, 3, 5, 7, 11, 13)):
            return n


def expect(status, v):
    assert v["monitor"]["status"] == status, (v["name"], v["monitor"])
    out.append(v)


for status, name, args in (
        ("proven", "zeros before its exponent", {"bits": 2048, "pad": 2}), ("proven", "the largest exponent", {"bits": 2048, "e": 2**31 - 1}),
        ("invalid", "an exponent of 32 bits", {"bits": 2048, "e": 2**31 + 11}), ("proven", "4096 bits", {"bits": 4096}),
        ("invalid", "4097 bits", {"bits": 4097}), ("weak", "1023 bits", {"bits": 1023}), ("weak", "512 bits", {"bits": 512}),
        ("invalid", "511 bits", {"bits": 511})):
    zz = T.SignedZones()
    zz.alg["ca.test"] = 8
    zz.keys["ca.test"] = {k: (key, key.dnskey(flags)) for k, flags in (("ksk", 257), ("zsk", 256)) for key in [RawRSA(**args)]}
    expect(status, vector(f"RSA key with {name}", zz, zz.evidence()))

zz = T.SignedZones(ds_digest=1)
good = zz.ds_rdatas("ca.test")
empty = dns.rdata.GenericRdata(dns.rdataclass.IN, dns.rdatatype.DS, good[0].to_wire()[:3] + b"\x03")
for status, name, records in (("weak", "beside a SHA-1 one", good + [empty]), ("invalid", "alone", [empty])):
    doc = zz.evidence()
    # (dnspython sorts records of one class only)
    rdatas = [dns.rdata.GenericRdata(dns.rdataclass.IN, dns.rdatatype.DS, r.to_wire()) for r in records]
    replace_chain(doc, "ca.test", "DS", T.b64(zz.wire("ca.test", "DS", zz.signed("ca.test", "DS", rdatas, "test"))))
    expect(status, vector(f"DS of an unknown digest type, without a digest, {name}", zz, doc))


def also(doc, owner, rtype, rdata):
    """The answer to the TXT question, with another record at the end."""
    m = dns.message.from_wire(T.base64.b64decode(doc["responses"][0]["response"]))
    t = dns.rdatatype.from_text(rtype)
    m.answer.append(dns.rrset.from_rdata_list(owner, 300, [dns.rdata.GenericRdata(dns.rdataclass.IN, t, rdata)]))
    doc["responses"] = [dict(doc["responses"][0], response=T.b64(m.to_wire()))]
    return doc


# (The octets after it, of the OPT record, happen to complete the name)
expect("proven", vector("a second signature whose signer runs past its record", z, also(z.evidence(), z.n(q), "RRSIG", bytes.fromhex(
    "00100f030000012c7fffffff00000000000104"))))
doc = z.evidence()
expect("proven", vector("a record at a name that only Unicode has in the same lower case", z, also(
    doc, dns.name.Name([b"_openauthor\xc4\xb0ty", b"ca", b"test", b""]), "TXT", b"\x02hi")))
doc = z.evidence()
key = dns.rrset.from_rdata_list(dns.name.Name([b"test.", b""]), 300, [T.SignedZones().keys["test"]["zsk"][1]])
replace_chain(doc, "test", "DNSKEY", T.b64(z.wire("test", "DNSKEY", z.dnskey_answer("test") + [key])))
expect("proven", vector("a key at a name that ends in a dot of its own", z, doc))

with open(os.path.join(HERE, "dnssec.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=1)
print(f"{len(out)} vectors:")
for v in out:
    print(f"  {v['name']}: {v['monitor']['status']} {v['monitor']['detail']}")


# ---------------------------------------------------------------- evidence documents

HOSTS = {"Cloudflare": "cloudflare-dns.com", "Google": "dns.google", "CaramelFox": "root.dns.caramelfox.net", "Quad9": "dns.quad9.net"}
LABEL, RECORD = "_openauthority.ca.test", "openauthority-ca-sha512=" + "ab" * 64


def document(name, z, answers, service, verifier=None, chain=True, without=(), domain="ca.test", served=None):
    """A check of `domain`: `answers` are (resolver, name, answer), in order (a whole message, if it is one). The chain
    that the resolvers serve lacks the DS records of the zones in `without`; it is in the document unless `chain` is False, as for a check that the
    service found unsigned. `service` is the status that the service gives, and `verifier` a verifier, if not the same."""
    served = served or [e if not (e["type"] == "DS" and e["name"] in without) else dict(e, response=T.b64(z.wire(e["name"], "DS", [])))
              for e in z.chain(LABEL)]
    doc = {"type": "openauthority-dns-evidence", "version": 1, "domain": domain, "expected_record": RECORD,
           "captured_at": T.NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "success": service != "invalid",
           "responses": [{"resolver": r, "query": q, "url": f"https://{HOSTS[r]}/dns-query", "ok": True,
                          "response": T.b64(a if isinstance(a, bytes) else z.wire(q, "TXT", a)), **({"witness": True} if r == "CaramelFox" else {})}
                         for r, q, a in answers], **({"dnssec_chain": served} if chain else {})}
    with T.mock.patch.object(T.D, "ROOT_TRUST_ANCHORS", z.anchors()):
        status = M.assess_dns_evidence(doc)[0]
    assert status == (verifier or service), (name, status)
    validator = T.D.DnssecValidator([T.base64.b64decode(e["response"]) for e in served], int(T.NOW.timestamp()), z.anchors(), T.D.SERVICE_ALGORITHMS)
    validator._delegates_unsigned = lambda *_: False
    # The service records the chain of a signed answer, and of a zone below the TLD that is signed
    kept = status != "unsigned" or validator.signed_zone_of(f"_openauthority.{domain}") is not None
    return {"name": name, "at": int(T.NOW.timestamp()), "service": service, "verifier": status, "chain_recorded": kept, "document": doc, "served_chain": served,
            "anchors": [{"keyTag": t, "algorithm": a, "digestType": d, "digest": h} for t, a, d, h in z.anchors()]}


z = T.SignedZones()
signed, plain = (lambda q, **kw: z.txt_answer(q, RECORD, **kw)), (lambda q: z.txt_answer(q, RECORD, signed=False))


def in_authority(answer):
    m = dns.message.make_response(dns.message.make_query(z.n(LABEL), "TXT", want_dnssec=True))
    m.authority = answer
    return m.to_wire(max_size=65535)


def without_question(answer):
    m = dns.message.make_response(dns.message.make_query(z.n(LABEL), "TXT", want_dnssec=True))
    m.question, m.answer = [], answer
    return m.to_wire(max_size=65535)


none, late = [], {"expiration": T.NOW - timedelta(seconds=1)}
docs = [
    document("signed answers", z, [("Cloudflare", LABEL, signed(LABEL)), ("Google", LABEL, signed(LABEL))], "proven"),
    document("one of two answers is signed", z, [("Cloudflare", LABEL, plain(LABEL)), ("Google", LABEL, signed(LABEL))], "proven"),
    document("signed answers at the domain itself", z, [("Cloudflare", LABEL, none), ("Google", LABEL, none),
                                                       ("Cloudflare", "ca.test", signed("ca.test")),
                                                       ("Google", "ca.test", signed("ca.test"))], "proven"),
    document("unsigned answers in a zone proven signed", z, [("Cloudflare", LABEL, plain(LABEL)), ("Google", LABEL, plain(LABEL))],
             "invalid"),
    document("unsigned answers below a TLD proven signed", z, [("Cloudflare", LABEL, plain(LABEL)), ("Google", LABEL, plain(LABEL))],
             "unsigned", without=("ca.test",)),
    # Only the independent resolvers' answers count, for the name that they agreed on
    document("only the operator's resolver has a signed answer", z, [
        ("Cloudflare", LABEL, plain(LABEL)), ("Google", LABEL, plain(LABEL)), ("CaramelFox", LABEL, signed(LABEL))],
        "unsigned", chain=False, without=("ca.test",)),
    document("one resolver has a signed answer at the first name, and two an unsigned one at the second", z, [
        ("Cloudflare", LABEL, signed(LABEL)), ("Google", LABEL, none),
        ("Cloudflare", "ca.test", plain("ca.test")), ("Google", "ca.test", plain("ca.test"))],
        "unsigned", chain=False, without=("ca.test",)),
    document("a third resolver has a signed record, but not in its answer section", z, [
        ("Cloudflare", LABEL, plain(LABEL)), ("Google", LABEL, plain(LABEL)), ("Quad9", LABEL, in_authority(signed(LABEL)))],
        "unsigned", chain=False, without=("ca.test",)),
    document("a third resolver has a signed answer to another question", z, [
        ("Cloudflare", LABEL, plain(LABEL)), ("Google", LABEL, plain(LABEL)),
        ("Quad9", LABEL, z.wire("ca.test", "TXT", signed(LABEL)))], "unsigned", chain=False, without=("ca.test",)),
    document("a third resolver has a signed answer without the question", z, [
        ("Cloudflare", LABEL, plain(LABEL)), ("Google", LABEL, plain(LABEL)), ("Quad9", LABEL, without_question(signed(LABEL)))],
        "unsigned", chain=False, without=("ca.test",)),
    document("the operator's resolver has the only answer that validates", z, [
        ("CaramelFox", LABEL, signed(LABEL)), ("Cloudflare", LABEL, signed(LABEL, **late)), ("Google", LABEL, signed(LABEL, **late))],
        "invalid"),
]
# A child zone with a weak key, which only the operator's resolver was shown
z = T.SignedZones()
z.zones.append(LABEL)
z.alg[LABEL] = 13
z.keys[LABEL] = {k: (key, dns.dnssec.make_dnskey(key.public_key(), 13, flags=f))
                 for k, f, key in (("ksk", 257, T.new_key(13)), ("zsk", 256, T.new_key(13)))}
rdata = [dns.rdata.from_text("IN", "TXT", f'"{RECORD}"')]
docs.append(document("the operator's resolver has an answer signed by a weak child zone", z, [
    ("CaramelFox", LABEL, z.signed(LABEL, "TXT", rdata, LABEL)), ("Cloudflare", LABEL, signed(LABEL)), ("Google", LABEL, signed(LABEL))],
    "proven"))
# Ed448, which the service can't check: what it signs is no better than unsigned
z = T.SignedZones(alg=16)
docs += [
    document("signed with Ed448", z, [("Cloudflare", LABEL, signed(LABEL)), ("Google", LABEL, signed(LABEL))], "unsupported", "proven"),
    document("signed with Ed448, expired", z, [
        ("Cloudflare", LABEL, signed(LABEL, **late)), ("Google", LABEL, signed(LABEL, **late))], "unsupported"),
    document("unsigned answers in a zone signed with Ed448", z, [
        ("Cloudflare", LABEL, plain(LABEL)), ("Google", LABEL, plain(LABEL))], "unsigned"),
]

# ---- A name below a zone that is signed, and that delegates it without DNSSEC: what proves that, and what doesn't
z = T.SignedZones(zone="co.test")
DOMAIN, SUB = "ca.co.test", "sub.ca.co.test"
apex = z.nsec3("co.test", "NS SOA RRSIG DNSKEY NSEC3PARAM", "co.test")
gap = z.nsec3(DOMAIN, "NS DS RRSIG", "co.test", span=(5, 5))
DELEGATED, EXISTS = "NS", "A RRSIG"


def hash_of(name):
    return int(dns.dnssec.nsec3_hash(name, None, 0, 1), 32)


def denied(name, service, *records, zone=None, domain=DOMAIN, at=DOMAIN, ds=(), verifier=None):
    """Unsigned answers for `domain`, with `records` in the answer to the question for the DS records of `at`."""
    zz = zone or z
    q = f"_openauthority.{domain}"
    chain = zz.deny_ds(zz.chain(q), at, *records, answer=ds)
    answers = [("Cloudflare", q, zz.txt_answer(q, RECORD, signed=False)), ("Google", q, zz.txt_answer(q, RECORD, signed=False))]
    docs.append(document(name, zz, answers, service, verifier, domain=domain, served=chain))


denied("a signed parent, and nothing about the delegation", "invalid")
denied("NSEC3 opt-out", "unsigned", apex, gap)
for name, (before, after) in (("after the last record", (5, 2**160 - hash_of(DOMAIN) + 3)), ("before the first record", (hash_of(DOMAIN) + 5, 5))):
    denied(f"NSEC3 opt-out, {name}", "unsigned", apex, z.nsec3(DOMAIN, "NS", "co.test", span=(before, after)))
denied("NSEC3 opt-out, by the only record of the zone", "unsigned", z.nsec3("co.test", "NS SOA", "co.test", span=None), z.nsec3(DOMAIN, "", "co.test", span=(9, 2**160 - 9)))
denied("NSEC3 without opt-out", "invalid", apex, z.nsec3(DOMAIN, "NS", "co.test", opt_out=False, span=(5, 5)))
denied("NSEC3 opt-out, with nothing for the zone itself", "invalid", gap)
denied("NSEC3 opt-out, that covers another name", "invalid", apex, z.nsec3("other.co.test", "NS", "co.test", span=(5, 5)))
denied("NSEC3 opt-out, that ends at the name", "invalid", apex, z.nsec3(DOMAIN, "NS", "co.test", span=(5, 0)))
denied("NSEC3 opt-out, expired", "invalid", apex, z.nsec3(DOMAIN, "NS", "co.test", span=(5, 5), **late))
denied("NSEC3 opt-out, not signed", "invalid", apex, gap[:1])
denied("NSEC3 opt-out, signed by the zone above", "invalid", apex, z.nsec3(DOMAIN, "NS", "test", span=(5, 5)))
denied("NSEC3 for an unsigned delegation", "unsigned", z.nsec3(DOMAIN, DELEGATED, "co.test", opt_out=False))
denied("NSEC3 for a signed delegation", "invalid", apex, z.nsec3(DOMAIN, "NS DS RRSIG", "co.test"))
denied("NSEC3 for a name that is no delegation", "invalid", apex, z.nsec3(DOMAIN, EXISTS, "co.test"))
denied("NSEC3 for the child zone's own apex", "invalid", apex, z.nsec3(DOMAIN, "NS SOA RRSIG", "co.test"))
salted = {"salt": "aabbccdd", "iterations": 100}
denied("NSEC3 opt-out, with salt and 100 iterations", "unsigned", z.nsec3("co.test", "NS SOA", "co.test", **salted),
       z.nsec3(DOMAIN, "NS", "co.test", span=(5, 5), **salted))
salted["iterations"] = 101
denied("NSEC3 opt-out, with more than 100 iterations", "invalid", z.nsec3("co.test", "NS SOA", "co.test", **salted),
       z.nsec3(DOMAIN, "NS", "co.test", span=(5, 5), **salted))
denied("NSEC3 records with two salts", "invalid", apex, gap, z.nsec3("other.co.test", "NS", "co.test", salt="aabbccdd"))
denied("NSEC for an unsigned delegation", "unsigned", z.nsec(DOMAIN, "NS RRSIG NSEC", "co.test"))
denied("NSEC for a signed delegation", "invalid", z.nsec(DOMAIN, "NS DS RRSIG NSEC", "co.test"))
denied("NSEC for a name that is no delegation", "invalid", z.nsec(DOMAIN, "A RRSIG NSEC", "co.test"))
denied("NSEC for the child zone's own apex", "invalid", z.nsec(DOMAIN, "NS SOA RRSIG NSEC", "co.test"))
denied("NSEC of another name", "invalid", z.nsec("other.co.test", "NS RRSIG NSEC", "co.test"))
denied("NSEC, expired", "invalid", z.nsec(DOMAIN, "NS RRSIG NSEC", "co.test", **late))
denied("NSEC of a wildcard, as if it were the name's", "invalid", [
    dns.rrset.from_rdata_list(z.n(DOMAIN), 300, list(r)) for r in z.nsec("*.co.test", "NS RRSIG NSEC", "co.test")])
# Records that are signed and can't be read count for nothing, and stop nothing
NEXT, NS = b"\x02zz\x02co\x04test\x00", bytes.fromhex("000120")      # a next name, and a bitmap of the type NS alone
AFTER = bytes(19) + b"\x01"


def raw(owner, rtype, *rdatas):
    t = dns.rdatatype.from_text(rtype)
    return z.signed(owner, rtype, [dns.rdata.GenericRdata(dns.rdataclass.IN, t, r) for r in rdatas], "co.test")


denied("NSEC, written by hand", "unsigned", raw(DOMAIN, "NSEC", NEXT + NS))
for name, rdata in (("whose next name doesn't end", NEXT[:-1]), ("whose next name is compressed", b"\xc0\x0c" + NS), ("that is empty", b""),
                    ("whose next name runs past the end", b"\x3fzz"), ("with a bitmap cut short", NEXT + NS[:2]),
                    ("with half a bitmap header", NEXT + b"\x00"), ("with an empty bitmap window", NEXT + b"\x00\x00" + b"\x01\x01\x20"),
                    ("with a bitmap window of 33 octets", NEXT + b"\x00\x21\x20" + bytes(32)), ("with a bitmap window twice", NEXT + NS + NS)):
    denied(f"NSEC {name}", "invalid", raw(DOMAIN, "NSEC", rdata))
here = f"{dns.dnssec.nsec3_hash(DOMAIN, None, 0, 1)}.co.test"
denied("NSEC3, written by hand", "unsigned", raw(here, "NSEC3", b"\x01\x00\x00\x00\x00\x14" + AFTER + NS))
for name, rdata in (("of an unknown hash algorithm", b"\x02\x00\x00\x00\x00\x14" + AFTER + NS), ("with an unknown flag", b"\x01\x02\x00\x00\x00\x14" + AFTER + NS),
                    ("that is too short", b"\x01\x00\x00\x00"), ("whose salt runs past the end", b"\x01\x00\x00\x00\xff\x14" + AFTER + NS),
                    ("with a next hash of 19 octets", b"\x01\x00\x00\x00\x00\x13" + AFTER + NS), ("with a bad bitmap", b"\x01\x00\x00\x00\x00\x14" + AFTER + NS[:2])):
    denied(f"NSEC3 {name}", "invalid", raw(here, "NSEC3", rdata))
denied("two NSEC3 records at one name", "invalid", raw(here, "NSEC3", *(b"\x01" + flag + b"\x00\x00\x00\x14" + AFTER + NS for flag in (b"\x00", b"\x01"))))
denied("NSEC3 whose owner is no hash, beside one that counts", "unsigned", raw("zz.co.test", "NSEC3", b"\x01\x00\x00\x09\x00\x14" + AFTER + NS),
       z.nsec3(DOMAIN, DELEGATED, "co.test"))
denied("NSEC3 two labels below the zone", "invalid", raw(f"{here.split('.')[0]}.x.co.test", "NSEC3", b"\x01\x00\x00\x00\x00\x14" + AFTER + NS))
# Further down
denied("a name below an unsigned delegation", "unsigned", apex, gap, domain=SUB)
denied("an unsigned delegation further down", "unsigned", z.nsec(SUB, "NS RRSIG NSEC", "co.test"), domain=SUB, at=SUB)
denied("NSEC3 opt-out further down", "unsigned", z.nsec3(DOMAIN, EXISTS, "co.test"), z.nsec3(SUB, "NS", "co.test", span=(5, 5)),
       domain=SUB, at=SUB)
denied("NSEC3 opt-out further down, below a name that isn't there", "invalid", apex,
       z.nsec3(DOMAIN, EXISTS, "co.test", opt_out=False, span=(5, 5)), z.nsec3(SUB, "NS", "co.test", span=(5, 5)), domain=SUB, at=SUB)
denied("NSEC3 opt-out further down, below a signed delegation", "invalid", z.nsec3(DOMAIN, "NS DS RRSIG", "co.test"),
       z.nsec3(SUB, "NS", "co.test", span=(5, 5)), domain=SUB, at=SUB)
denied("NSEC3 opt-out further down, below a DNAME", "invalid", z.nsec3(DOMAIN, "DNAME RRSIG", "co.test"),
       z.nsec3(SUB, "NS", "co.test", span=(5, 5)), domain=SUB, at=SUB)
# A signed domain, whose own zone has opt-out: anyone can say that it has an unsigned delegation at the record's label
z = T.SignedZones()
own = [z.nsec3("ca.test", "NS SOA RRSIG DNSKEY NSEC3PARAM", "ca.test"), z.nsec3(LABEL, "NS", "ca.test", span=(5, 5))]
denied("NSEC3 opt-out at the record's own label", "invalid", *own, domain="ca.test", at=LABEL)
denied("an unsigned delegation of the record's own label", "unsigned", z.nsec3(LABEL, DELEGATED, "ca.test"), domain="ca.test", at=LABEL)
# DS records that can't be used are as good as none, if the parent signed them
z = T.SignedZones(zone="co.test")
for digest, status, what in ((2, "invalid", "that can be used"), (3, "unsigned", "with an unknown digest")):
    rd = [dns.rdata.from_text("IN", "DS", f"1 15 {digest} {'ab' * 32}")]
    denied(f"a DS record {what}", status, ds=z.signed(DOMAIN, "DS", rd, "co.test"))
rd = [dns.rdata.from_text("IN", "DS", f"1 {alg} 2 {'ab' * 32}") for alg in (12, 16)]
denied("DS records of algorithms that the service can't check", "unsigned", ds=z.signed(DOMAIN, "DS", rd, "co.test"))
denied("DS records of algorithms that the service can't check, not signed", "invalid", ds=z.signed(DOMAIN, "DS", rd, "co.test")[:1])

with open(os.path.join(HERE, "dnssec-evidence.json"), "w", encoding="utf-8") as f:
    json.dump(docs, f, indent=1)
print(f"{len(docs)} documents")
