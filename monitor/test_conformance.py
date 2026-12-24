# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The shared conformance vectors (conformance/*.json). The Worker checks itself against the same files
(tests/conformance.ts and tests/dnssec/vectors.ts), so the two implementations must give the same answers."""

import base64
import hashlib
import json
import os
import sys
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_dns as D
import oa_merkle as ML
import oa_monitor as M
import oa_rules as RU
import oa_tiles as TL

def _vectors_dir() -> str:
    # ../conformance from monitor/; mutation testing runs a copy of the tests one directory deeper
    d = os.path.dirname(os.path.abspath(__file__))
    while not os.path.isdir(os.path.join(d, "conformance")) and os.path.dirname(d) != d:
        d = os.path.dirname(d)
    return os.path.join(d, "conformance")


VECTORS = _vectors_dir()


def load(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as f:
        return json.load(f)


class Conformance(unittest.TestCase):
    def test_jcs(self):
        for v in load("jcs.json"):
            with self.subTest(v["name"]):
                self.assertEqual(ML.jcs(json.loads(v["input"])), v["canonical"])

    def test_log_entries(self):
        for v in load("log-entries.json"):
            with self.subTest(v["entry"]["tree_position"]):
                self.assertEqual(ML.canonical_entry(v["entry"]), v["canonical"])
                self.assertEqual(ML.leaf_hash(v["canonical"].encode()).hex(), v["leaf_hash"])

    def test_merkle(self):
        v = load("merkle.json")
        leaves = [ML.leaf_hash(bytes.fromhex(d)) for d in v["leaf_data"]]
        self.assertEqual([x.hex() for x in leaves], v["leaf_hashes"])
        tree = ML.Tree(leaves)
        for n, root in v["roots"].items():
            self.assertEqual(tree.root(int(n)).hex(), root)
        for p in v["inclusion"]:
            path = [bytes.fromhex(h) for h in p["path"]]
            self.assertEqual(tree.path(p["index"], p["size"]), path)
            self.assertTrue(ML.verify_inclusion(p["index"], p["size"], leaves[p["index"]], path,
                                                bytes.fromhex(v["roots"][str(p["size"])])))
        for p in v["consistency"]:
            proof = [bytes.fromhex(h) for h in p["proof"]]
            self.assertEqual(tree.proof(p["first"], p["second"]), proof)
            self.assertTrue(ML.verify_consistency(p["first"], p["second"], tree.root(p["first"]),
                                                  tree.root(p["second"]), proof))

    def test_eligibility(self):
        v = load("eligibility.json")
        as_of = RU.parse_iso(v["as_of"])
        for c in v["cases"]:
            with self.subTest(c["name"]):
                ok, reason = RU.evaluate_eligibility(c["entries"], c["fingerprint_sha256"], c["not_after"], as_of,
                                                     v["rules"])
                self.assertEqual((ok, reason), (c["expected"]["eligible"], c["expected"]["monitor_reason"]))
                self.assertEqual(RU.replay_status(c["entries"]), c["expected"]["status"])

    def test_certificates(self):
        v = load("certificates.json")
        der = {c["name"]: x509.load_pem_x509_certificate(c["pem"].encode()).public_bytes(serialization.Encoding.DER)
               for c in v["certificates"]}
        for p in v["profiles"]:
            with self.subTest(p["name"]):
                self.assertEqual(RU.certificate_scope_and_purposes(der[p["name"]]), (p["ip_scope"], p["trust_purposes"]))
        for n in v["narrowing"]:
            with self.subTest(f"{n['from']} -> {n['to']}"):
                broader = RU.constraint_broadenings(RU.name_constraints(der[n["from"]]), RU.name_constraints(der[n["to"]]))
                self.assertEqual(not broader, n["narrows"])
        for c in v["subjects"]:
            with self.subTest(c["name"]):
                try:
                    subject = RU.subject_text(M._pem_der(c["pem"]))
                except ValueError:
                    subject = None
                self.assertEqual(subject, c["subject"])
                self.assertTrue(RU.is_plain_pem(c["pem"], M._pem_der(c["pem"])))
        for c in v["key_policy"]:
            with self.subTest(c["name"]):
                self.assertEqual(RU.ca_key_policy_problem(x509.load_pem_x509_certificate(c["pem"].encode()).public_bytes(
                    serialization.Encoding.DER)), c["problem"])
        for name, d in der.items():
            self.assertIsNone(RU.ca_key_policy_problem(d), name)
        b = v["pem_bundle"]
        self.assertEqual(hashlib.sha256(RU.pem_bundle(b["certificates"]).encode()).hexdigest(), b["content_hash"])

    def test_coverage(self):
        v = load("coverage.json")
        der = {c["name"]: M._pem_der(c["pem"]) for c in v["certificates"]}
        for c in v["cases"]:
            with self.subTest(c["name"]):
                problem = RU.coverage_problem(der[c["certificate"]], c["entries"])
                self.assertEqual((problem is None, problem), (c["covered"], c["problem"]))

    def test_txt_records(self):
        v = load("txt-records.json")
        for c in v["cases"]:
            with self.subTest(c["name"]):
                self.assertEqual(M._txt_text(bytes.fromhex(c["rdata"])) == v["expected_record"], c["matches"])

    def test_evidence_binding(self):
        v = load("evidence-binding.json")
        for c in v["cases"]:
            with self.subTest(c["name"]):
                self.assertEqual(RU.evidence_binding_problem(c["document"], v["entry"], c["fingerprint_sha512"]), c["problem"])

    def test_dnssec(self):
        for v in load("dnssec.json"):
            with self.subTest(v["name"]):
                messages = [base64.b64decode(m) for m in v["messages"]]
                anchors = tuple((a["keyTag"], a["algorithm"], a["digestType"], a["digest"]) for a in v["anchors"])
                validator = D.DnssecValidator(messages, v["at"], anchors)
                status, detail = v["monitor"]["status"], v["monitor"]["detail"]
                if status == "unsigned":
                    self.assertFalse(any(rr.rtype == D.T_RRSIG for rr in D.dns_rrs(messages[0])))
                elif status in ("proven", "weak"):
                    zone = v["qname"].split(".", 1)[1]
                    self.assertEqual(validator.validate(v["qname"], D.T_TXT), zone)
                    self.assertEqual(validator.weak_links(zone), v["monitor"]["weak_links"])
                    own = [w for w in v["monitor"]["weak_links"] if D.is_own_zone(w["zone"])]
                    self.assertEqual(status, "weak" if own else "proven")
                    self.assertEqual(detail, f"{v['qname']} signed by {zone}" + (
                        f", with weak algorithms in its own zones: {D.weak_text(own)}" if own else ""))
                else:
                    with self.assertRaises(D.DnssecError) as e:
                        validator.validate(v["qname"], D.T_TXT)
                    if v["name"].startswith("unsigned answer in a zone"):
                        self.assertEqual(validator.signed_zone_of(v["qname"]), "ca.test")
                    else:
                        self.assertEqual(str(e.exception), detail)

    def test_dnssec_evidence(self):
        for v in load("dnssec-evidence.json"):
            with self.subTest(v["name"]):
                anchors = tuple((a["keyTag"], a["algorithm"], a["digestType"], a["digest"]) for a in v["anchors"])
                with mock.patch.object(D, "ROOT_TRUST_ANCHORS", anchors):
                    self.assertEqual(M.assess_dns_evidence(v["document"])[0], v["verifier"])
                self.assertIsNotNone(M.agreed_name(v["document"]))

    def test_tlog_tiles(self):
        v = load("tlog-tiles.json")
        spki = base64.b64decode(v["public_key"])
        files = {k: base64.b64decode(b) for k, b in v["files"].items()}
        view = TL.read_mirror(files.__getitem__, v["origin"], spki)
        self.assertEqual(view.size, v["checkpoints"][-1]["tree_size"])
        self.assertEqual(view.entries, [ML.canonical_entry(e).encode() for e in v["entries"]])
        for cp in v["checkpoints"]:
            self.assertEqual(TL.verify_note(cp["note"], v["origin"], spki), (cp["tree_size"], bytes.fromhex(cp["root_hash"])))


if __name__ == "__main__":
    unittest.main()
