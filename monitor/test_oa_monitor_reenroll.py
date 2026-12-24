# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Re-enrollments: the monitor follows a CA's history across them, and checks each keeps the key
and only narrows the name constraints, from both certificates."""

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
import ipaddress

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_rules as RU
from test_oa_monitor import Deployment, run, failed

LABEL = "Every re-enrollment keeps the key, proves it holds it, and only narrows the constraints"


class Reenrollment(unittest.TestCase):
    def deployment(self, **reenroll_kw):
        dep = Deployment()
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        self.old = dep.add_eligible_ca(now, ca_id=10, permitted=["ca.test"])
        kw = {"permitted": ["ca.test"], "excluded": ["0.0.0.0/0", "::/0"], **reenroll_kw}
        self.new = dep.reenroll(now - timedelta(hours=1), self.old, 11, **kw)
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        dep.release_ca_ids = [11]
        return dep

    def result(self, rep):
        return next(c for c in rep.checks if c.label == LABEL)

    def test_a_narrowing_keeps_the_history_and_passes(self):
        rep, _ = run(self.deployment(), full=True)
        self.assertEqual(failed(rep), [], rep.text())
        self.assertEqual(self.result(rep).detail, "1 re-enrollment(s)")
        eligible = next(c for c in rep.checks if c.label.startswith("Every CA in the release is eligible"))
        self.assertTrue(eligible.ok, eligible.detail)

    def test_a_different_key_fails(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        r = self.result(run(self.deployment(key=ec.generate_private_key(ec.SECP256R1())))[0])
        self.assertFalse(r.ok)
        self.assertIn("CA 11: a different key than CA 10", r.detail)
        self.assertIn("CA 11: the new certificate's key or signature algorithm is not accepted "
                      "(ECDSA P-256 keys are not accepted (use P-384))", r.detail)

    def test_a_certificate_with_the_key_but_not_signed_by_it_fails(self):
        # Someone with the old CA's public key but not its private key
        from cryptography.hazmat.primitives.asymmetric import ec
        r = self.result(run(self.deployment(signer=ec.generate_private_key(ec.SECP256R1())))[0])
        self.assertFalse(r.ok)
        self.assertIn("CA 11: the new certificate is not signed by that key "
                      "(its signature does not verify with its own key)", r.detail)

    def test_a_broadening_fails(self):
        r = self.result(run(self.deployment(permitted=["ca.test", "other.test"], excluded=[]))[0])
        self.assertFalse(r.ok)
        self.assertIn("grants more than CA 10: permitted DNS name other.test was not permitted before", r.detail)

    def test_the_log_must_name_both_certificates_and_mark_the_old_one_superseded(self):
        dep = self.deployment()
        sup = next(e for e in dep.entries if e["check_type"] == "certificate_superseded")
        sup["check_type"] = "dns"          # (the leaf no longer matches either; this check reports its own part)
        self.assertIn("CA 11: the log doesn't show CA 10 replaced once, by CA 11", self.result(run(dep)[0]).detail)

        dep = self.deployment()
        re_ = next(e for e in dep.entries if e["check_type"] == "certificate_reenrolled")
        re_["details"] = "Re-enrolled from somewhere"
        self.assertIn("CA 11: a re-enrollment that doesn't name the CA it replaced", self.result(run(dep)[0]).detail)

    def test_the_certificates_must_be_the_ones_named_and_retrievable(self):
        dep = self.deployment()
        self.old["pem"] = self.new["pem"]
        self.assertIn("CA 11: a certificate is not the one the log names", self.result(run(dep)[0]).detail)
        dep = self.deployment()
        dep.cas = [c for c in dep.cas if c["id"] != 10]
        self.assertIn("CA 11: a certificate is not retrievable", self.result(run(dep)[0]).detail)

    def test_an_unparsable_certificate_fails_the_check_without_stopping_the_run(self):
        import base64
        import hashlib
        import re
        dep = self.deployment()
        der = base64.b64decode("".join(self.new["pem"].strip().splitlines()[1:-1]))
        bad = der.replace(bytes.fromhex("a003020102"), bytes.fromhex("a003020105"), 1)   # X.509 version 6
        self.new["pem"] = ("-----BEGIN CERTIFICATE-----\n" + base64.b64encode(bad).decode()
                           + "\n-----END CERTIFICATE-----\n")
        re_ = next(e for e in dep.entries if e["check_type"] == "certificate_reenrolled")
        re_["details"] = re.sub(r"(Fingerprint: )[0-9a-f]{64}", r"\g<1>" + hashlib.sha256(bad).hexdigest(), re_["details"])
        self.assertIn("CA 11: a certificate can't be parsed", self.result(run(dep)[0]).detail)

    def test_a_chain_of_reenrollments_from_an_unconstrained_certificate(self):
        dep = Deployment()
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        first = dep.add_eligible_ca(now, ca_id=10, permitted=None)                       # no Name Constraints at all
        mid = dep.reenroll(now - timedelta(hours=1, minutes=30), first, 11, permitted=["ca.test"])
        dep.reenroll(now - timedelta(hours=1), mid, 12, permitted=["ca.test"], excluded=["0.0.0.0/0", "::/0"])
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        dep.release_ca_ids = [12]
        rep, _ = run(dep, full=True)
        self.assertEqual(failed(rep), [], rep.text())
        self.assertEqual(self.result(rep).detail, "2 re-enrollment(s)")

    def test_a_certificate_uploaded_as_a_new_ca_and_then_adopted(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        rep, _ = run(self.deployment(uploaded_at=now - timedelta(hours=1, minutes=30)), full=True)
        self.assertEqual(failed(rep), [], rep.text())
        self.assertEqual(self.result(rep).detail, "1 re-enrollment(s)")

    def test_a_log_without_reenrollments_has_nothing_to_check(self):
        rep, _ = run(Deployment())
        self.assertFalse(any(c.label == LABEL for c in rep.checks))


class Coverage(unittest.TestCase):
    """What conformance/coverage.json can't produce with a real certificate."""
    ENTRIES = [{"check_type": "dns", "target": "example.com", "success": True, "tree_position": 1}]

    @staticmethod
    def der(tag, *parts):
        body = b"".join(parts)
        return bytes([tag, len(body)]) + body

    def cert(self, *extensions):
        """The shell of a certificate: only what coverage_problem reads."""
        d = self.der
        return d(0x30, d(0x30, d(0xA0, d(0x02, b"\x02")), d(0x02, b"\x01"), d(0xA3, d(0x30, *extensions))), d(0x30), d(0x03, b"\0"))

    def extension(self, name=b"example.com"):
        d = self.der
        value = d(0x30, d(0xA0, d(0x30, d(0x82, name))))
        return d(0x30, d(0x06, bytes.fromhex("551d1e")), d(0x01, b"\xff"), d(0x04, value))

    def test_a_repeated_extension_is_refused(self):
        self.assertIsNone(RU.coverage_problem(self.cert(self.extension()), self.ENTRIES))
        self.assertEqual(RU.coverage_problem(self.cert(self.extension(), self.extension(b"example.org")), self.ENTRIES),
                         "its Name Constraints can't be read")

    def test_malformed_certificates_are_refused(self):
        good = self.cert(self.extension())
        for bad in (b"", b"\x30", good[:-1], good + b"\0", good[:3] + bytes([200]) + good[4:]):
            self.assertEqual(RU.coverage_problem(bad, self.ENTRIES), "its Name Constraints can't be read", bad.hex())
        overrun = bytearray(good)
        overrun[1] -= 1            # the certificate's own length is one short of what it holds
        self.assertEqual(RU.coverage_problem(bytes(overrun), self.ENTRIES), "its Name Constraints can't be read")

    def test_a_logged_target_that_is_not_one_is_ignored(self):
        for target in ("192.0.2.0/99", None, 5, ["192.0.2.0/24"]):
            for kind in ("dns", "whois"):
                self.assertIsNone(RU.coverage_problem(self.cert(self.extension()), [
                    *self.ENTRIES, {"check_type": kind, "target": target, "success": True, "tree_position": 2}]))

    def test_a_malformed_extension_is_refused(self):
        d = self.der
        oid, value = d(0x06, bytes.fromhex("551d13")), d(0x04, d(0x30))
        self.assertEqual(RU._extensions(self.cert(d(0x30, oid, d(0x01, b"\0"), value))), {"2.5.29.19": (False, d(0x30))})
        for bad in (d(0x30, oid, d(0x01, b"\x01"), value), d(0x30, oid, d(0x05)), d(0x30, oid, value, value)):
            with self.assertRaises(ValueError, msg=bad.hex()):
                RU._extensions(self.cert(bad))

    def test_an_empty_extension_is_refused(self):
        d = self.der
        self.assertEqual(RU.coverage_problem(self.cert(d(0x30, d(0x06, bytes.fromhex("551d1e")), d(0x04))), self.ENTRIES),
                         "its Name Constraints can't be read")

    def test_nesting_is_not_a_crash(self):
        deep = b""
        for _ in range(3000):
            deep = RU_tlv(0x30, deep)
        with self.assertRaises(ValueError):
            RU._extensions(deep)

    def test_no_public_key(self):
        with self.assertRaises(ValueError):
            RU.subject_public_key_info(self.cert())


def RU_tlv(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big") if n > 255 else bytes([0x81, n])) + body


class Rules(unittest.TestCase):
    """The same coverage rules as src/certificate.ts (tests/certificates/narrowing.ts)."""

    def test_dns_and_email_coverage(self):
        self.assertTrue(RU.dns_covers("example.com", ".example.com"))
        self.assertFalse(RU.dns_covers(".example.com", "example.com"))
        self.assertTrue(RU.dns_covers(".example.com", ".example.com"))
        self.assertTrue(RU.dns_covers("", "x.test"))
        self.assertFalse(RU.dns_covers("example.com", ""))
        self.assertFalse(RU.dns_covers("example.com", "badexample.com"))
        self.assertTrue(RU.email_covers("example.com", "a@example.com"))
        self.assertFalse(RU.email_covers("example.com", ".example.com"))
        self.assertFalse(RU.email_covers("a@example.com", "b@example.com"))
        self.assertTrue(RU.email_covers(".example.com", ".sub.example.com"))
        self.assertTrue(RU.email_covers(".example.com", ".example.com"))
        self.assertTrue(RU.email_covers(".example.com", "x@sub.example.com"))
        self.assertFalse(RU.email_covers(".example.com", "x@example.com"))

    def test_broadenings(self):
        nc = lambda **kw: {k: kw.get(k, []) for k in ("permittedDNS", "permittedIP", "permittedEmail",
                                                       "excludedDNS", "excludedIP", "excludedEmail")}
        net = ipaddress.ip_network
        prev = nc(permittedDNS=["example.com"], permittedIP=[net("10.0.0.0/8")], excludedEmail=["bad@example.com"])
        self.assertEqual(RU.constraint_broadenings(prev, nc(permittedDNS=["www.example.com"], permittedIP=[net("10.1.0.0/16")],
                                                          excludedEmail=["bad@example.com"])), [])
        self.assertEqual(RU.constraint_broadenings(prev, nc(permittedDNS=["example.com"], permittedIP=[net("::/0")])), [
            "permitted IP range ::/0 was not permitted before", "excluded email bad@example.com is no longer excluded"])
        self.assertEqual(RU.constraint_broadenings(prev, nc(permittedIP=[net("10.0.0.0/8")],
                                                          excludedEmail=["bad@example.com"])),
                         ["no DNS name is permitted any more"])

    def test_status_replay_across_a_reenrollment(self):
        ev = lambda t: {"check_type": t, "details": ""}
        self.assertEqual(RU.replay_status([ev("certificate_added"), ev("certificate_promoted"),
                                          ev("certificate_superseded")]), "superseded")
        self.assertEqual(RU.replay_status([ev("certificate_added"), ev("certificate_promoted"),
                                          ev("certificate_superseded"), ev("certificate_reenrolled")]), "active")
        self.assertEqual(RU.replay_status([ev("certificate_added"), ev("certificate_revoked"),
                                          ev("certificate_superseded"), ev("certificate_reenrolled")]), "revoked")

    def test_an_adopted_ca_skips_its_own_status_before_the_reenrollment(self):
        ev = lambda ca, pos, t: {"ca_id": ca, "tree_position": pos, "check_type": t, "details": ""}
        h = [ev(1, 0, "certificate_added"), ev(1, 3, "certificate_promoted"), ev(2, 5, "certificate_added"),
             ev(1, 7, "certificate_superseded"), ev(2, 8, "certificate_reenrolled")]
        self.assertEqual(RU.replay_status(h), "active")
        self.assertEqual(RU.replay_status(h + [ev(2, 9, "certificate_revoked")]), "revoked")

    def test_history_follows_predecessors_once(self):
        e = lambda ca, pos, t="dns", d="": {"ca_id": ca, "tree_position": pos, "check_type": t, "details": d}
        fp = "ab" * 32
        by_ca = {1: [e(1, 0)], 2: [e(2, 1, "certificate_reenrolled", f"Re-enrolled from CA 1 (fingerprint sha256 {fp})")],
                 3: [e(3, 2, "certificate_reenrolled", f"Re-enrolled from CA 3 (fingerprint sha256 {fp})")]}
        self.assertEqual([x["ca_id"] for x in RU.history(by_ca, 2)], [1, 2])
        self.assertEqual([x["ca_id"] for x in RU.history(by_ca, 3)], [3])        # a loop stops
        self.assertEqual(RU.history_ca_ids(2, by_ca[2] + by_ca[1]), {1, 2})


if __name__ == "__main__":
    unittest.main()
