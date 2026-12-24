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
import sys
from datetime import timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "monitor"))
import oa_monitor as M  # noqa: E402
import test_oa_monitor_dnssec as T  # noqa: E402
import dns.dnssec  # noqa: E402
import dns.rdata  # noqa: E402
import dns.rrset  # noqa: E402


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

with open(os.path.join(HERE, "dnssec.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=1)
print(f"{len(out)} vectors:")
for v in out:
    print(f"  {v['name']}: {v['monitor']['status']} {v['monitor']['detail']}")


# ---------------------------------------------------------------- evidence documents

HOSTS = {"Cloudflare": "cloudflare-dns.com", "Google": "dns.google", "CaramelFox": "root.dns.caramelfox.net"}
LABEL, RECORD = "_openauthority.ca.test", "openauthority-ca-sha512=" + "ab" * 64


def document(name, z, answers, service, verifier=None, chain=True, without=()):
    """A check of ca.test: `answers` are (resolver, name, answer), in order. The chain that the resolvers serve lacks
    the DS records of the zones in `without`; it is in the document unless `chain` is False, as for a check that the
    service found unsigned. `service` is the status that the service gives, and `verifier` a verifier, if not the same."""
    served = [e if not (e["type"] == "DS" and e["name"] in without) else dict(e, response=T.b64(z.wire(e["name"], "DS", [])))
              for e in z.chain(LABEL)]
    doc = {"type": "openauthority-dns-evidence", "version": 1, "domain": "ca.test", "expected_record": RECORD,
           "captured_at": T.NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "success": service != "invalid",
           "responses": [{"resolver": r, "query": q, "url": f"https://{HOSTS[r]}/dns-query", "ok": True,
                          "response": T.b64(z.wire(q, "TXT", a)), **({"witness": True} if r == "CaramelFox" else {})}
                         for r, q, a in answers], **({"dnssec_chain": served} if chain else {})}
    with T.mock.patch.object(T.D, "ROOT_TRUST_ANCHORS", z.anchors()):
        status = M.assess_dns_evidence(doc)[0]
    assert status == (verifier or service), (name, status)
    return {"name": name, "at": int(T.NOW.timestamp()), "service": service, "verifier": status, "document": doc, "served_chain": served,
            "anchors": [{"keyTag": t, "algorithm": a, "digestType": d, "digest": h} for t, a, d, h in z.anchors()]}


z = T.SignedZones()
signed, plain = (lambda q, **kw: z.txt_answer(q, RECORD, **kw)), (lambda q: z.txt_answer(q, RECORD, signed=False))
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
with open(os.path.join(HERE, "dnssec-evidence.json"), "w", encoding="utf-8") as f:
    json.dump(docs, f, indent=1)
print(f"{len(docs)} documents")
