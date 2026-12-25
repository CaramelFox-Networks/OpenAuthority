# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
DNSSEC validation in the monitor.

Signed zones are built with dnspython (an independent DNSSEC implementation,
used only by these tests) so the validator is never only checked against
itself. testdata/dnssec-live-evidence.json holds real answers and chains for
the two live trust anchors' zones, captured with their real signatures
(Ed25519, ECDSA P-256 and the RSA/SHA-256 root).
"""

import base64
import copy
import hashlib
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_monitor as M
import oa_dns as D
import oa_http as NET
import oa_merkle as ML
import oa_rules as RU

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def new_key(alg: int):
    if alg in (5, 7, 8, 10):
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if alg == 13:
        return ec.generate_private_key(ec.SECP256R1())
    if alg == 14:
        return ec.generate_private_key(ec.SECP384R1())
    if alg == 15:
        return ed25519.Ed25519PrivateKey.generate()
    return ed448.Ed448PrivateKey.generate()


class SignedZones:
    """A root, a TLD and a zone, each with a KSK and a ZSK, signed by dnspython."""

    def __init__(self, zone="ca.test", alg=15, ds_digest=2, root_alg=8):
        self.zone = zone
        self.zones = ["", zone.split(".", 1)[1], zone]
        self.alg = {z: (root_alg if z == "" else alg) for z in self.zones}
        self.ds_digest = ds_digest
        self.keys = {}
        for z in self.zones:
            ksk, zsk = new_key(self.alg[z]), new_key(self.alg[z])
            self.keys[z] = {
                "ksk": (ksk, dns.dnssec.make_dnskey(ksk.public_key(), self.alg[z], flags=257)),
                "zsk": (zsk, dns.dnssec.make_dnskey(zsk.public_key(), self.alg[z], flags=256)),
            }
        self.inception, self.expiration = NOW - timedelta(days=7), NOW + timedelta(days=7)
        self.records: dict[tuple[str, str], list[str]] = {}
        self.extra_dnskeys: dict[str, list] = {}

    @staticmethod
    def n(name: str) -> dns.name.Name:
        return dns.name.from_text(name or ".")

    def anchors(self):
        ksk = self.keys[""]["ksk"][1]
        ds = dns.dnssec.make_ds(dns.name.root, ksk, "SHA256")
        return ((ds.key_tag, ds.algorithm, 2, ds.digest.hex()),)

    def ds_rdatas(self, child: str):
        ksk = self.keys[child]["ksk"][1]
        if self.ds_digest == 1:   # dnspython won't create SHA-1 DS records; compute it
            digest = hashlib.sha1(D.name_wire(child) + ksk.to_wire()).hexdigest()
            return [dns.rdata.from_text("IN", "DS", f"{dns.dnssec.key_id(ksk)} {ksk.algorithm} 1 {digest}")]
        return [dns.dnssec.make_ds(self.n(child), ksk, {2: "SHA256", 4: "SHA384"}[self.ds_digest])]

    def signed(self, owner: str, rdtype: str, rdatas, zone: str, key="zsk", **sign_kw):
        rrset = dns.rrset.from_rdata_list(self.n(owner), 300, rdatas)
        priv, dnskey = self.keys[zone][key]
        sig = dns.dnssec.sign(rrset, priv, self.n(zone), dnskey, inception=sign_kw.get("inception", self.inception),
                              expiration=sign_kw.get("expiration", self.expiration), deterministic=True)
        return [rrset, dns.rrset.from_rdata_list(self.n(owner), 300, [sig])]

    def wire(self, qname: str, rdtype: str, answer) -> bytes:
        q = dns.message.make_query(self.n(qname), rdtype, want_dnssec=True)
        r = dns.message.make_response(q)
        r.answer = answer
        return r.to_wire(max_size=65535)

    def dnskey_answer(self, zone: str):
        keys = [self.keys[zone]["ksk"][1], self.keys[zone]["zsk"][1]] + self.extra_dnskeys.get(zone, [])
        return self.signed(zone, "DNSKEY", keys, zone, key="ksk")

    def chain(self, qname: str):
        labels = D._labels(qname)
        names = [".".join(labels[i:]) for i in range(len(labels))] + [""]
        out = []
        for name in names:
            dk = self.dnskey_answer(name) if name in self.zones else []
            out.append({"name": name or ".", "type": "DNSKEY", "resolver": "Test", "response": b64(self.wire(name, "DNSKEY", dk))})
            if name:
                parent = next(z for z in self.zones if z != name and D._in_zone(name, z) and
                              len(z) == max(len(x) for x in self.zones if x != name and D._in_zone(name, x)))
                ds = self.signed(name, "DS", self.ds_rdatas(name), parent) if name in self.zones else []
                out.append({"name": name, "type": "DS", "resolver": "Test", "response": b64(self.wire(name, "DS", ds))})
        return out

    def nsec(self, owner: str, types: str, zone: str, next_name="zz", **kw):
        """A signed NSEC record of `zone`."""
        return self.signed(owner, "NSEC", [dns.rdata.from_text("IN", "NSEC", f"{next_name}.{zone}. {types}".strip())], zone, **kw)

    def nsec3(self, name: str, types: str, zone: str, opt_out=True, span=None, salt="-", iterations=0, **kw):
        """A signed NSEC3 record of `zone`: the one that matches `name`, or with `span` one that covers it, from
        that much before its hash to that much after."""
        digits = "0123456789ABCDEFGHIJKLMNOPQRSTUV"
        h = int(dns.dnssec.nsec3_hash(name, None if salt == "-" else salt, iterations, 1), 32)
        first, last = ((h - span[0]) % 2**160, (h + span[1]) % 2**160) if span else (h, (h + 1) % 2**160)
        first, last = ("".join(digits[x >> 5 * i & 31] for i in range(31, -1, -1)) for x in (first, last))
        rdata = dns.rdata.from_text("IN", "NSEC3", f"1 {int(opt_out)} {iterations} {salt} {last} {types}".strip())
        return self.signed(f"{first}.{zone}", "NSEC3", [rdata], zone, **kw)

    def deny_ds(self, chain, name: str, *records, answer=()):
        """The chain with this answer to the question for the DS records of `name`."""
        q = dns.message.make_response(dns.message.make_query(self.n(name), "DS", want_dnssec=True))
        q.answer, q.authority = list(answer), [rrset for r in records for rrset in r]
        return [dict(e, response=b64(q.to_wire(max_size=65535))) if (e["name"], e["type"]) == (name, "DS") else e for e in chain]

    def txt_answer(self, qname: str, text: str, signed=True, **kw):
        rd = [dns.rdata.from_text("IN", "TXT", f'"{text}"')]
        if not signed:
            return [dns.rrset.from_rdata_list(self.n(qname), 300, rd)]
        return self.signed(qname, "TXT", rd, self.zone, **kw)

    def evidence(self, text="openauthority-ca-sha512=" + "ab" * 64, signed=True, chain=True, qname=None, **kw):
        qname = qname or f"_openauthority.{self.zone}"
        resp = b64(self.wire(qname, "TXT", self.txt_answer(qname, text, signed, **kw)))
        doc = {"type": "openauthority-dns-evidence", "version": 1, "domain": self.zone, "expected_record": text,
               "captured_at": NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "success": True,
               "responses": [{"resolver": r, "url": f"https://{host}/dns-query?dns=x", "query": qname, "ok": True, "response": resp}
                             for r, host in (("A", "cloudflare-dns.com"), ("B", "dns.google"))]}
        if chain:
            doc["dnssec_chain"] = self.chain(qname)
        return doc


def validate(doc, anchors):
    with mock.patch.object(D, "ROOT_TRUST_ANCHORS", anchors):
        return M.validate_dns_evidence(doc)


class LiveZones(unittest.TestCase):
    """Real signatures from the live zones (Ed25519, ECDSA P-256, RSA/SHA-256 root)."""

    def setUp(self):
        with open(os.path.join(HERE, "testdata", "dnssec-live-evidence.json"), encoding="utf-8") as f:
            self.docs = json.load(f)

    def test_live_evidence_is_proven_to_the_iana_root(self):
        # caramelfox.net (Ed25519) is proven, with .net's ECDSA P-256 as a warning; winterfox.tech signs with
        # ECDSA P-256 itself, so it is weak
        self.assertEqual(M.assess_dns_evidence(self.docs["caramelfox.net"]), (
            "proven", "_openauthority.caramelfox.net signed by caramelfox.net",
            [{"zone": "net", "problem": "ECDSA P-256 (alg 13)"}]))
        self.assertEqual(M.assess_dns_evidence(self.docs["winterfox.tech"]), (
            "weak", "_openauthority.winterfox.tech signed by winterfox.tech, with weak algorithms in its own zones: "
                    "winterfox.tech: ECDSA P-256 (alg 13)",
            [{"zone": "winterfox.tech", "problem": "ECDSA P-256 (alg 13)"},
             {"zone": "tech", "problem": "ECDSA P-256 (alg 13)"}]))

    def test_a_changed_record_fails(self):
        doc = copy.deepcopy(self.docs["caramelfox.net"])
        raw = bytearray(base64.b64decode(doc["responses"][0]["response"]))
        i = raw.find(b"openauthority-ca-sha512=") + 30
        raw[i] ^= 1   # one hex digit of the fingerprint
        doc["responses"] = [dict(doc["responses"][0], response=b64(bytes(raw)))]
        doc["expected_record"] = M._txt_text(next(rr.rdata for rr in D.dns_rrs(bytes(raw)) if rr.rtype == D.T_TXT))
        status, detail = M.validate_dns_evidence(doc)
        self.assertEqual(status, "invalid")
        self.assertIn("no key of caramelfox.net verifies the signature", detail)

    def test_signatures_are_checked_at_the_time_of_the_check(self):
        doc = copy.deepcopy(self.docs["winterfox.tech"])
        doc["captured_at"] = "2030-01-01T00:00:00.000Z"
        self.assertEqual(M.validate_dns_evidence(doc)[0], "invalid")

    def test_another_trust_anchor_fails(self):
        other = SignedZones().anchors()
        status, detail = validate(self.docs["caramelfox.net"], other)
        self.assertEqual((status, detail), ("invalid", "no root DNSKEY matches the trust anchor"))

    def test_a_missing_link_fails(self):
        doc = copy.deepcopy(self.docs["caramelfox.net"])
        doc["dnssec_chain"] = [e for e in doc["dnssec_chain"] if not (e["name"] == "net" and e["type"] == "DS")]
        self.assertEqual(M.validate_dns_evidence(doc), ("invalid", "no DS for net in the chain"))


class Algorithms(unittest.TestCase):
    def test_every_supported_algorithm_and_digest(self):
        weak = {13: ["ca.test: DS digest SHA-1 only", "ca.test: ECDSA P-256 (alg 13)",
                     "test: DS digest SHA-1 only", "test: ECDSA P-256 (alg 13)"],
                7: ["ca.test: RSA/SHA-1 (alg 7)", "test: RSA/SHA-1 (alg 7)", ".: RSA/SHA-1 (alg 5)"]}
        for alg, root_alg, digest in [(8, 8, 2), (10, 8, 4), (13, 8, 1), (14, 13, 2), (15, 15, 2), (16, 16, 4), (7, 5, 2)]:
            z = SignedZones(alg=alg, root_alg=root_alg, ds_digest=digest)
            with mock.patch.object(D, "ROOT_TRUST_ANCHORS", z.anchors()):
                status, _, links = M.assess_dns_evidence(z.evidence())
            self.assertEqual(status, "weak" if alg in weak else "proven", (alg, root_alg, digest))
            expected = weak.get(alg, [".: ECDSA P-256 (alg 13)"] if root_alg == 13 else [])
            self.assertEqual([f"{w['zone']}: {w['problem']}" for w in links], expected, (alg, root_alg, digest))

    def test_weak_keys(self):
        key = lambda alg, pub: bytes([1, 1, 3, alg]) + pub
        rsa_pub = lambda bits, long_exponent=False: (b"\0\0\3" if long_exponent else b"\3") + b"\1\0\1" + \
            ((1 << (bits - 1)) | 1).to_bytes(bits // 8, "big")
        cases = {
            key(1, b"x"): "RSA/MD5 (alg 1)", key(3, b"x"): "DSA (alg 3)", key(6, b"x"): "DSA (alg 6)",
            key(5, b"x"): "RSA/SHA-1 (alg 5)", key(7, b"x"): "RSA/SHA-1 (alg 7)", key(12, b"x"): "GOST (alg 12)",
            key(13, b"x"): "ECDSA P-256 (alg 13)", key(8, rsa_pub(1024)): "RSA key of 1024 bits (alg 8)",
            key(10, rsa_pub(1280, True)): "RSA key of 1280 bits (alg 10)", key(8, rsa_pub(2048)): None,
            key(8, b"\3\1\0\1\0\0"): "RSA key of 0 bits (alg 8)",
            key(8, b""): "RSA key of 0 bits (alg 8)", key(10, b"\0\1"): "RSA key of 0 bits (alg 10)",
            key(10, rsa_pub(4096, True)): None, key(14, b"x"): None, key(15, b"x"): None, key(16, b"x"): None,
        }
        for rdata, want in cases.items():
            self.assertEqual(D.dnskey_weakness(rdata), want, rdata[:8].hex())
        self.assertEqual([D.is_own_zone(z) for z in (".", "net", "caramelfox.net", "a.b.c")], [False, False, True, True])

    def test_unknown_algorithms_and_digests_do_not_validate(self):
        self.assertFalse(D.verify_dnssec_signature(3, b"key", b"sig", b"data"))
        self.assertIsNone(D.ds_digest("x", b"key", 3))
        self.assertFalse(D.verify_dnssec_signature(13, b"\x01" * 63, b"\x01" * 64, b"d"))   # wrong key size

    def test_rsa_keys_with_long_exponents(self):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        n = priv.public_key().public_numbers().n.to_bytes(256, "big")
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        sig = priv.sign(b"data", padding.PKCS1v15(), hashes.SHA256())
        long_form = b"\x00\x00\x03" + (65537).to_bytes(3, "big") + n
        self.assertTrue(D.verify_dnssec_signature(8, long_form, sig, b"data"))
        self.assertFalse(D.verify_dnssec_signature(8, long_form, sig, b"other"))

    def test_key_tag_matches_dnspython(self):
        z = SignedZones(alg=8)
        for k in (z.keys[""]["ksk"][1], z.keys["ca.test"]["zsk"][1]):
            self.assertEqual(D.key_tag(k.to_wire()), dns.dnssec.key_id(k))


class ValidationRules(unittest.TestCase):
    def setUp(self):
        self.z = SignedZones()

    def check(self, doc):
        return validate(doc, self.z.anchors())

    def test_signed_chain_is_proven(self):
        self.assertEqual(self.check(self.z.evidence()), ("proven", "_openauthority.ca.test signed by ca.test"))

    def test_unsigned_answers_and_missing_chains(self):
        self.assertEqual(self.check(self.z.evidence(signed=False, chain=False)), ("unsigned", ""))
        # Without signatures in a zone that the evidence's own chain proves signed
        stripped = self.z.evidence(signed=False)
        self.assertEqual(self.check(stripped), ("invalid", "ca.test is DNSSEC-signed, but no answer carried signatures"))
        for broken in ({"captured_at": "later"}, {"dnssec_chain": [{"response": "AAAA"}]}, {"dnssec_chain": [{"error": "x"}]}):
            self.assertEqual(self.check({**stripped, **broken}), ("unsigned", ""))
        self.assertEqual(self.check({**self.z.evidence(), "captured_at": "later"})[0], "invalid")
        self.assertEqual(self.check(self.z.evidence(chain=False))[0], "no-chain")

    def test_evidence_that_names_no_resolver(self):
        for url in (None, 7, "http://[", "https://root.dns.caramelfox.net/dns-query"):
            doc = self.z.evidence()
            for r in doc["responses"]:
                r["url"] = url
            self.assertEqual((self.check(doc)[0], M.agreed_name(doc)), ("invalid", None), url)

    def test_an_algorithm_the_service_cannot_check(self):
        # Signed with Ed448 only, without a DS: no better than unsigned
        z = self.z = SignedZones(alg=16)
        without_ds = lambda doc: {**doc, "dnssec_chain": [e for e in doc["dnssec_chain"]
                                                         if not (e["name"] == "ca.test" and e["type"] == "DS")]}
        self.assertEqual(self.check(without_ds(z.evidence()))[0], "unsupported")
        self.assertEqual(self.check(z.evidence())[0], "proven")     # (this validator can check it)
        # With an algorithm it can check, or a zone of the name proven signed, it is not
        self.z = SignedZones(alg=15)
        self.assertEqual(self.check(without_ds(self.z.evidence()))[0], "invalid")
        other = SignedZones(alg=15)
        z = self.z = SignedZones(alg=16)
        for name in ("", "test", "ca.test"):
            z.keys[name], z.alg[name] = other.keys[name], other.alg[name]
        signer = new_key(16)
        z.keys["ca.test"]["extra"] = (signer, dns.dnssec.make_dnskey(signer.public_key(), 16, flags=256))
        self.assertEqual(self.check(z.evidence(key="extra"))[0], "invalid")

    def test_only_ascii_white_space_is_left_out(self):
        for gap, status in ((" \\010\\009", "proven"), ("\\239\\187\\191", "invalid"), ("\\194\\160", "invalid"),
                            ("\\028", "invalid")):
            doc = self.z.evidence()
            q = "_openauthority.ca.test"
            raw = b64(self.z.wire(q, "TXT", self.z.txt_answer(q, gap + doc["expected_record"])))
            for r in doc["responses"]:
                r["response"] = raw
            self.assertEqual(self.check(doc)[0], status, gap)

    def test_expired_and_not_yet_valid_signatures(self):
        for kw in ({"expiration": NOW - timedelta(seconds=1)}, {"inception": NOW + timedelta(hours=1)}):
            status, detail = self.check(self.z.evidence(**kw))
            self.assertEqual(status, "invalid")
            self.assertIn("signature not valid at the check time", detail)

    def test_wildcard_answers(self):
        z = self.z
        rd = [dns.rdata.from_text("IN", "TXT", '"openauthority-ca-sha512=' + "ab" * 64 + '"')]
        wild = dns.rrset.from_rdata_list(z.n("*.ca.test"), 300, rd)
        priv, dnskey = z.keys["ca.test"]["zsk"]
        sig = dns.dnssec.sign(wild, priv, z.n("ca.test"), dnskey, inception=z.inception, expiration=z.expiration)
        qname = "_openauthority.ca.test"
        answer = [dns.rrset.from_rdata_list(z.n(qname), 300, rd), dns.rrset.from_rdata_list(z.n(qname), 300, [sig])]
        doc = z.evidence()
        doc["responses"] = [dict(doc["responses"][0], response=b64(z.wire(qname, "TXT", answer)))]
        self.assertEqual(self.check(doc)[0], "proven")

    def test_a_signer_that_is_not_an_ancestor_fails(self):
        doc = self.z.evidence()
        other = SignedZones(zone="other.test")
        answer = other.txt_answer("_openauthority.ca.test", doc["expected_record"])
        doc["responses"] = [dict(doc["responses"][0], response=b64(other.wire("_openauthority.ca.test", "TXT", answer)))]
        status, detail = self.check(doc)
        self.assertEqual(status, "invalid")
        self.assertIn("signer does not cover the name", detail)

    def test_a_ds_that_matches_no_key_fails(self):
        z = self.z
        doc = z.evidence()
        bogus = SignedZones().keys["ca.test"]["ksk"][1]
        ds = z.signed("ca.test", "DS", [dns.dnssec.make_ds(z.n("ca.test"), bogus, "SHA256")], "test")
        doc["dnssec_chain"] = [e if not (e["name"] == "ca.test" and e["type"] == "DS")
                               else dict(e, response=b64(z.wire("ca.test", "DS", ds))) for e in doc["dnssec_chain"]]
        self.assertEqual(self.check(doc), ("invalid", "no DNSKEY of ca.test matches its DS in test"))

    def test_a_ds_signed_by_the_child_itself_fails(self):
        z = self.z
        doc = z.evidence()
        ds = z.signed("ca.test", "DS", z.ds_rdatas("ca.test"), "ca.test")
        doc["dnssec_chain"] = [e if not (e["name"] == "ca.test" and e["type"] == "DS")
                               else dict(e, response=b64(z.wire("ca.test", "DS", ds))) for e in doc["dnssec_chain"]]
        self.assertEqual(self.check(doc), ("invalid", "DS for ca.test is not signed by a parent zone"))

    def test_revoked_and_non_zone_keys_do_not_sign_data(self):
        z = self.z
        # Sign the TXT with a key published with REVOKE set, or without the ZONE flag
        for flags in (256 | 0x80, 0):
            priv = new_key(13)
            key = dns.dnssec.make_dnskey(priv.public_key(), 13, flags=flags)
            z.keys["ca.test"]["extra"] = (priv, key)
            z.extra_dnskeys["ca.test"] = [key]
            status, detail = self.check(z.evidence(key="extra"))
            self.assertEqual(status, "invalid", flags)
            self.assertIn("no key of ca.test verifies", detail)

    def test_a_zone_missing_from_the_chain_fails(self):
        doc = self.z.evidence()
        doc["dnssec_chain"] = [e for e in doc["dnssec_chain"] if e["name"] != "ca.test"]
        self.assertEqual(self.check(doc), ("invalid", "no DNSKEY for ca.test in the chain"))

    def test_unreadable_time_or_chain(self):
        doc = self.z.evidence()
        doc["captured_at"] = "yesterday"
        self.assertEqual(self.check(doc), ("invalid", "evidence time or chain is unreadable"))

    def test_responses_that_cannot_be_used_are_skipped(self):
        doc = self.z.evidence()
        doc["responses"] = [{"resolver": "X", "query": "q", "ok": False},
                            {"resolver": "Y", "query": "q", "ok": True, "response": "%%%"}] + doc["responses"]
        self.assertEqual(self.check(doc)[0], "proven")

    def test_malformed_messages(self):
        with self.assertRaises(ValueError):
            D.dns_rrs(b"\x00" * 11)
        wire = bytearray(self.z.wire("a.test", "TXT", self.z.txt_answer("a.test", "x", signed=False)))
        with self.assertRaises(ValueError):
            D.dns_rrs(bytes(wire[:-3]))     # RDATA cut short
        with self.assertRaises(ValueError):
            D.dns_rrs(bytes(wire[:len(wire) - 12]))   # record header cut short
        rr = D.RR("a", D.T_RRSIG, 1, 0, b"\x00" * 5, b"", 0)
        with self.assertRaises(ValueError):
            D.parse_rrsig(rr)

    def test_chain_depth_is_bounded(self):
        v = D.DnssecValidator([], 0, anchors=())
        with self.assertRaises(D.DnssecError):
            v.zone_keys("x", depth=31)

    def test_serial_arithmetic_wraps(self):
        self.assertTrue(D._serial_le(2**32 - 10, 5))
        self.assertFalse(D._serial_le(5, 2**32 - 10))


class ValidatorInternals(unittest.TestCase):
    def setUp(self):
        self.z = SignedZones()

    def validator(self, doc):
        msgs = [base64.b64decode(doc["responses"][0]["response"])] + \
            [base64.b64decode(e["response"]) for e in doc["dnssec_chain"]]
        return D.DnssecValidator(msgs, int(NOW.timestamp()), anchors=self.z.anchors())

    def test_missing_and_unsigned_rrsets(self):
        v = self.validator(self.z.evidence())
        with self.assertRaisesRegex(D.DnssecError, "no 1 records for nowhere.test"):
            v.validate("nowhere.test", 1)
        v = self.validator(self.z.evidence(signed=False))
        with self.assertRaisesRegex(D.DnssecError, "type 16: unsigned$"):
            v.validate("_openauthority.ca.test", D.T_TXT)

    def test_zone_keys_are_validated_once(self):
        v = self.validator(self.z.evidence())
        keys = v.zone_keys("ca.test")
        with mock.patch.object(v, "_verify", side_effect=AssertionError("re-validated")):
            self.assertEqual(v.zone_keys("ca.test"), keys)

    def test_ds_signatures_from_other_ancestors_are_ignored(self):
        # The DS for ca.test also carries a (valid) signature by the root zone: only the
        # parent's (test) signature is used, and the root's is skipped.
        z = self.z
        doc = z.evidence()
        ds = z.ds_rdatas("ca.test")
        by_root = z.signed("ca.test", "DS", ds, "")
        extra = D.DnssecValidator([z.wire("ca.test", "DS", by_root)], 0).rrset("ca.test", D.T_DS)["sigs"]
        v = self.validator(doc)
        v.pool[("ca.test", D.T_DS)]["sigs"][:0] = extra      # the root's signature comes first
        self.assertTrue(v.zone_keys("ca.test"))
        self.assertEqual(validate(doc, z.anchors())[0], "proven")


class LiveLookups(unittest.TestCase):
    """The monitor's own DNS-over-HTTPS lookups, against a fake transport."""

    def test_query_wire_asks_for_dnssec(self):
        msg = dns.message.from_wire(D.dns_query_wire("ca.test", D.T_DS))
        self.assertTrue(msg.ednsflags & dns.flags.DO)
        self.assertEqual((msg.edns, msg.payload), (0, 4096))
        self.assertEqual((msg.question[0].name.to_text(), msg.question[0].rdtype), ("ca.test.", 43))

    def fake_dns(self, zones: SignedZones, fail_first=False):
        calls = []

        class Http:
            def get(self, url):
                calls.append(url)
                if fail_first and len(calls) % 2 == 1:
                    raise NET.FetchError("resolver down")
                q = dns.message.from_wire(base64.urlsafe_b64decode(url.split("dns=")[1] + "=="))
                name = q.question[0].name.to_text().rstrip(".")
                rdtype = dns.rdatatype.to_text(q.question[0].rdtype)
                entry = next((e for e in zones.chain(f"_openauthority.{zones.zone}")
                              if (e["name"].rstrip(".") or "") == name and e["type"] == rdtype), None)
                return base64.b64decode(entry["response"]) if entry else zones.wire(name, rdtype, [])
        return D.LiveDns(Http(), resolvers=("https://a.test/dns-query", "https://b.test/dns-query")), calls

    def test_finds_the_signed_zone_today(self):
        z = SignedZones()
        live, calls = self.fake_dns(z, fail_first=True)
        with mock.patch.object(D, "ROOT_TRUST_ANCHORS", z.anchors()):
            self.assertEqual(D.zone_signed_now(live, "ca.test", int(NOW.timestamp())), "ca.test")
        self.assertTrue(any("b.test" in c for c in calls))   # fell back to the second resolver

    def test_names_that_are_not_ascii_and_a_short_ds(self):
        # A CA's own zone can hold anything: octets above 127 stay apart, and only ASCII letters change case
        wire = b"\x04A\xc3\x89\xe9\x04TEST\x00"
        name = D._dns_name(wire, 0)[0]
        self.assertEqual(D.name_wire(name), b"\x04a\xc3\x89\xe9\x04test\x00")
        z = SignedZones()
        doc = z.evidence()
        for e in doc["dnssec_chain"]:
            if (e["name"], e["type"]) == ("ca.test", "DS"):
                short = dns.rdata.GenericRdata(dns.rdataclass.IN, dns.rdatatype.DS, b"\x01")
                e["response"] = b64(z.wire("ca.test", "DS", z.signed("ca.test", "DS", [*z.ds_rdatas("ca.test"), short], "test")))
        self.assertEqual(validate(doc, z.anchors())[0], "proven")

    def test_unsigned_zone(self):
        z = SignedZones()
        live, _ = self.fake_dns(z)
        with mock.patch.object(D, "ROOT_TRUST_ANCHORS", z.anchors()):
            # A name whose zone isn't in the chain: no signed zone below the TLD
            self.assertIsNone(D.zone_signed_now(live, "plain.test", int(NOW.timestamp())))

    def test_a_failed_lookup_is_not_an_unsigned_zone(self):
        good = SignedZones().wire("x", "TXT", [])
        servfail = good[:3] + bytes([good[3] | 2]) + good[4:]
        for bad in (servfail, b"", good[:-3], good[:7] + b"\x01" + good[8:]):
            answers = [bad, good]
            http = mock.Mock(get=mock.Mock(side_effect=lambda url, answers=answers: answers.pop(0)))
            self.assertEqual(D.LiveDns(http).query("x", 16), good)
            with self.assertRaises(NET.FetchError):
                D.LiveDns(mock.Mock(get=mock.Mock(return_value=bad))).query("", 16)
        nxdomain = good[:3] + bytes([good[3] | 3]) + good[4:]
        self.assertEqual(D.LiveDns(mock.Mock(get=mock.Mock(return_value=nxdomain))).query("x", 16), nxdomain)

    def test_all_resolvers_down(self):
        class Down:
            def get(self, url):
                raise NET.FetchError("down")
        with self.assertRaises(NET.FetchError):
            D.LiveDns(Down()).query("x", 1)
        with self.assertRaisesRegex(NET.FetchError, "no resolvers"):
            D.LiveDns(Down(), resolvers=()).query("x", 1)


class InTheMonitor(unittest.TestCase):
    """DNSSEC results reported by a monitor run over a synthetic deployment."""

    def deployment(self, mutate=None, signed=True, chain=True):
        from test_oa_monitor import Deployment
        z = SignedZones(zone="ca.test")
        dep = Deployment()

        def make(ca, domain, at):
            doc = z.evidence(text=f"openauthority-ca-sha512={ca['fingerprint_sha512']}", signed=signed, chain=chain)
            doc["captured_at"] = at.strftime("%Y-%m-%dT%H:%M:%S.000Z")
            if mutate:
                mutate(doc)
            raw = ML.jcs(doc).encode()
            h = hashlib.sha256(raw).hexdigest()
            dep.evidence[h] = raw
            return h
        dep.make_dns_evidence = make
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        z.inception, z.expiration = now - timedelta(days=30), now + timedelta(days=30)
        dep.add_eligible_ca(now, ca_id=10, checks=3)
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        dep.release_ca_ids = [10]
        return dep, z

    def run_monitor(self, dep, z, **kw):
        from test_oa_monitor import run
        with mock.patch.object(D, "ROOT_TRUST_ANCHORS", z.anchors()):
            rep, _ = run(dep, full=True, **kw)
        return rep

    def test_proven_evidence_is_reported(self):
        rep = self.run_monitor(*self.deployment())
        self.assertTrue(rep.facts["dnssec_validation"].startswith("3 proven to the root"), rep.facts)
        self.assertNotIn("DNSSEC", " ".join(c.label for c in rep.failures()))

    def test_evidence_without_the_chain_of_a_signed_answer(self):
        label = "No check whose evidence of a signed answer leaves out its DNSSEC chain"
        rep = self.run_monitor(*self.deployment(chain=False))
        self.assertIn(label, [c.label for c in rep.failures()])
        with mock.patch.object(M, "WEAK_LINKS_SINCE", datetime.now(timezone.utc)), \
                mock.patch.object(M, "zone_signed_now", return_value="ca.test"):    # older evidence had none
            rep = self.run_monitor(*self.deployment(chain=False), live_dns=True)
        self.assertNotIn(label, [c.label for c in rep.failures()])
        self.assertTrue([c for c in rep.warnings() if c.label.startswith("Evidence without")])

    def test_evidence_that_does_not_validate_fails_the_run(self):
        def tamper(doc):
            doc["dnssec_chain"] = [e for e in doc["dnssec_chain"] if e["type"] != "DS"]
        rep = self.run_monitor(*self.deployment(mutate=tamper))
        f = [c for c in rep.failures() if "DNSSEC" in c.label]
        self.assertEqual(len(f), 1)
        self.assertIn("no DS for ca.test in the chain", f[0].detail)

    def test_unsigned_evidence_for_a_zone_signed_today_warns(self):
        dep, z = self.deployment(signed=False, chain=False)
        signed_today = mock.patch.object(M, "zone_signed_now", return_value="ca.test")
        with signed_today:
            rep = self.run_monitor(dep, z, live_dns=True)
        w = [c for c in rep.warnings() if c.label.startswith("Evidence without")]
        self.assertEqual(len(w), 1)
        self.assertIn("ca.test (signed zone ca.test", w[0].detail)

        with mock.patch.object(M, "zone_signed_now", return_value=None):
            rep = self.run_monitor(dep, z, live_dns=True)
        self.assertTrue(all(c.ok for c in rep.checks if c.label.startswith("Evidence without")))

        # The zone looked up is that of the name the record is at, which the domain can delegate without DNSSEC
        for delegated in (True, False):
            def query(_, name, rtype, delegated=delegated):
                chain = z.chain(f"_openauthority.{z.zone}")
                if delegated:
                    q = f"_openauthority.{z.zone}"
                    chain = z.deny_ds(chain, q, z.nsec(q, "NS RRSIG NSEC", z.zone))
                raw = {(e["name"], e["type"]): e["response"] for e in chain}
                return base64.b64decode(raw[name or ".", {D.T_DS: "DS", D.T_DNSKEY: "DNSKEY"}[rtype]])
            with mock.patch.object(M.LiveDns, "query", query), mock.patch("time.time", return_value=NOW.timestamp()), \
                    mock.patch.object(D, "ROOT_TRUST_ANCHORS", z.anchors()):
                rep = self.run_monitor(dep, z, live_dns=True)
            self.assertEqual([c.ok for c in rep.checks if c.label.startswith("Evidence without")], [delegated])

        # One zone that can't be looked up only warns; no lookups at all leave the run incomplete
        with mock.patch.object(M, "zone_signed_now", side_effect=NET.FetchError("offline")):
            with mock.patch.object(M.LiveDns, "query", return_value=b""):
                rep = self.run_monitor(dep, z, live_dns=True)
            self.assertEqual([c.detail for c in rep.warnings() if c.label.startswith("Evidence without")],
                             ["could not be looked up: ca.test"])
            self.assertEqual(rep.unfetched, [])
            with mock.patch.object(M.LiveDns, "query", side_effect=NET.FetchError("offline")):
                rep = self.run_monitor(dep, z, live_dns=True)
            self.assertEqual(rep.unfetched, ["the live DNS lookups: offline"])
        with mock.patch.object(M, "zone_signed_now", side_effect=ValueError("not a message")), \
                mock.patch.object(M.LiveDns, "query", return_value=b""):
            rep = self.run_monitor(dep, z, live_dns=True)
        self.assertIn("could not be looked up: ca.test", [c.detail for c in rep.warnings()])

    def test_checks_behind_the_release_are_looked_at_every_time(self):
        from test_oa_monitor import run
        for lost in (None, b"{}"):
            dep, z = self.deployment(signed=False, chain=False)
            last = [e for e in dep.entries if e["ca_id"] == 10 and e["check_type"] == "dns"][-1]
            ref = M.EVIDENCE_REF.search(last["details"]).group(1)
            dep.evidence = {**dep.evidence, ref: lost} if lost else {h: raw for h, raw in dep.evidence.items() if h != ref}
            with mock.patch.object(D, "ROOT_TRUST_ANCHORS", z.anchors()):
                rep, _ = run(dep, sample=0)
            self.assertIn("No check whose evidence is not retrievable" if lost is None else
                          "No check whose evidence does not match the hash in its entry", [c.label for c in rep.failures()])


class ReleaseClaims(InTheMonitor):
    """Release format 3: each CA's DNSSEC status in the manifest, checked against its evidence."""
    LABEL = "Every CA's DNSSEC status is backed by its evidence"

    def claimed_proven(self, doc):
        doc["dnssec"] = {"status": "proven"}      # what the Worker records after validating

    def result(self, rep):
        return next(c for c in rep.checks if c.label == self.LABEL)

    def test_a_proven_claim_is_validated_here(self):
        rep = self.run_monitor(*self.deployment(mutate=self.claimed_proven))
        self.assertTrue(self.result(rep).ok, self.result(rep).detail)
        self.assertEqual(rep.facts["release_dnssec"], "1 proven, 0 partial, 0 none")

    def test_a_proven_claim_whose_evidence_does_not_validate_fails(self):
        def lie(doc):
            self.claimed_proven(doc)
            doc["dnssec_chain"] = [e for e in doc["dnssec_chain"] if e["type"] != "DS"]
        r = self.result(self.run_monitor(*self.deployment(mutate=lie)))
        self.assertFalse(r.ok)
        self.assertIn("claimed proven, but its evidence is invalid no DS for ca.test in the chain", r.detail)

    def test_a_signed_answer_about_another_name_proves_nothing(self):
        # Correctly signed, with this CA's record, by the zone of a name the attacker does control
        other = SignedZones(zone="attacker.test")
        def swap(doc):
            self.claimed_proven(doc)
            theirs = other.evidence(text=doc["expected_record"])
            doc.update(responses=theirs["responses"], dnssec_chain=theirs["dnssec_chain"])
        dep, _ = self.deployment(mutate=swap)
        r = self.result(self.run_monitor(dep, other))
        self.assertFalse(r.ok)
        self.assertIn("claimed proven, but its evidence is unsigned", r.detail)

    def test_a_signed_answer_from_another_time_proves_nothing(self):
        def old(doc):
            self.claimed_proven(doc)
            doc["captured_at"] = (NOW - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z")   # still validly signed then
        dep, z = self.deployment(mutate=old)
        r = self.result(self.run_monitor(dep, z))
        self.assertFalse(r.ok)
        self.assertIn("claimed proven, but its evidence was not captured when the check was logged", r.detail)

    def test_claims_that_do_not_match_the_domains_fail(self):
        cases = {
            "does not list exactly the domains checked":
                lambda c: c["dnssec"]["domains"].append({"domain": "other.test", "status": "none"}),
            "says proven where its domains make it none": lambda c: c["dnssec"].__setitem__("status", "proven"),
            "claimed proven, but its evidence is unsigned":
                lambda c: (c["dnssec"].__setitem__("status", "proven"),
                           c["dnssec"]["domains"][0].__setitem__("status", "proven")),
        }
        for needle, edit in cases.items():
            dep, z = self.deployment(signed=False, chain=False)
            dep.release_mutator = lambda r, edit=edit: edit(r["manifest"]["certificates"][0])
            r = self.result(self.run_monitor(dep, z))
            self.assertFalse(r.ok, needle)
            self.assertIn(needle, r.detail)

    def test_a_proven_claim_without_retrievable_evidence_fails(self):
        dep, z = self.deployment()
        dep.evidence.clear()
        def claim(r):
            d = r["manifest"]["certificates"][0]["dnssec"]
            d["status"], d["domains"][0]["status"] = "proven", "proven"
        dep.release_mutator = claim
        r = self.result(self.run_monitor(dep, z))
        self.assertIn("claimed proven, but its evidence is not retrievable", r.detail)

    def recorded(self, status, links):
        def mutate(doc):
            doc["dnssec"] = {"status": status, "weak_links": links}
        return mutate

    WEAK_13 = [{"zone": "ca.test", "problem": "ECDSA P-256 (alg 13)"}, {"zone": "test", "problem": "ECDSA P-256 (alg 13)"}]

    def zones(self, alg=15, root_alg=8):
        orig = SignedZones.__init__
        return mock.patch.object(SignedZones, "__init__",
                                 lambda s, zone="ca.test", **kw: orig(s, zone, alg=alg, root_alg=root_alg))

    def test_a_weak_claim_is_validated_here(self):
        with self.zones(alg=13):
            dep, z = self.deployment(mutate=self.recorded("weak", self.WEAK_13))
        rep = self.run_monitor(dep, z)
        self.assertTrue(self.result(rep).ok, self.result(rep).detail)
        self.assertEqual(rep.facts["release_dnssec"], "0 proven, 0 partial, 1 none")
        self.assertIn("3 validated through a weak algorithm", rep.facts["dnssec_validation"])

    def test_a_proven_claim_for_a_weak_zone_fails(self):
        with self.zones(alg=13):
            dep, z = self.deployment(mutate=self.recorded("proven", self.WEAK_13))
        r = self.result(self.run_monitor(dep, z))
        self.assertIn("claimed proven, but its evidence is weak _openauthority.ca.test signed by ca.test, with weak "
                      "algorithms in its own zones: ca.test: ECDSA P-256 (alg 13)", r.detail)

    def test_evidence_from_before_weak_links_counts_a_weak_zone_as_proven(self):
        with self.zones(alg=13):
            dep, z = self.deployment(mutate=self.claimed_proven)
        r = self.result(self.run_monitor(dep, z))
        self.assertIn("claimed proven, but its evidence is weak", r.detail)      # newer evidence gets no such benefit
        with mock.patch.object(RU, "WEAK_LINKS_SINCE", datetime.now(timezone.utc)):
            r = self.result(self.run_monitor(dep, z))
        self.assertTrue(r.ok, r.detail)

    def test_evidence_with_a_key_twice_is_not_read(self):
        rel = {"fingerprint_sha512": "ab", "dnssec": {"status": "proven", "domains": [{"domain": "ca.test", "status": "proven"}]}}
        raw = b'{"domain":"ca.test","domain":"x.test"}'
        ref = hashlib.sha256(raw).hexdigest()
        doc = {"entries": [{"check_type": "dns", "target": "ca.test", "success": True, "tree_position": 1, "ca_id": 1,
                            "details": f"[evidence sha256:{ref}]"}]}
        self.assertIn("can't be read", M.release_dnssec_claim_problem(rel, doc, {ref: raw}))

    def test_weak_links_must_be_the_chains(self):
        with self.zones(alg=13):
            dep, z = self.deployment(mutate=self.recorded("weak", self.WEAK_13[:1]))
        r = self.result(self.run_monitor(dep, z))
        self.assertIn("its weak links are not the ones its evidence's chain shows", r.detail)

    def test_weak_links_on_a_domain_that_is_not_validated_fail(self):
        dep, z = self.deployment(signed=False)
        dep.release_mutator = lambda r: r["manifest"]["certificates"][0]["dnssec"]["domains"][0].__setitem__(
            "weak_links", self.WEAK_13)
        r = self.result(self.run_monitor(dep, z))
        self.assertIn("lists weak links for a not recorded domain", r.detail)

    def test_a_weak_tld_or_root_warns(self):
        root = [{"zone": ".", "problem": "ECDSA P-256 (alg 13)"}]
        with self.zones(alg=15, root_alg=13):
            dep, z = self.deployment(mutate=self.recorded("proven", root))
        rep = self.run_monitor(dep, z)
        self.assertTrue(self.result(rep).ok, self.result(rep).detail)
        w = next(c for c in rep.checks if c.label.startswith("No proven domain relies on a weak DNSSEC algorithm"))
        self.assertFalse(w.ok)
        self.assertTrue(w.warn_only)
        self.assertEqual(w.detail, "CA 10 ca.test: .: ECDSA P-256 (alg 13)")

    def test_older_releases_have_no_claims_to_check(self):
        dep, z = self.deployment()
        dep.release_mutator = lambda r: [c.pop("dnssec") for c in r["manifest"]["certificates"]]
        rep = self.run_monitor(dep, z)
        self.assertFalse(any(c.label == self.LABEL for c in rep.checks))
        self.assertNotIn("release_dnssec", rep.facts)


if __name__ == "__main__":
    unittest.main()
