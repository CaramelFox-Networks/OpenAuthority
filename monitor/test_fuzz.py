#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Property-based tests (Hypothesis) for the monitor's parsers and proofs.

Everything the monitor parses comes from the service, Rekor or a DNS resolver, so none of it is trusted. The parsers
must turn malformed input into ValueError (DnssecError for a chain that doesn't validate), which the checks report,
and never into another exception that would stop the run. dnspython, an independent implementation, is the oracle for
well-formed DNS messages.

CI runs a few hundred examples per property. For a longer run:

    HYPOTHESIS_PROFILE=fuzz python3 -m unittest monitor/test_fuzz.py
"""

import datetime as dt
import ipaddress
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

import oa_dns as D
import oa_merkle as ML
import oa_monitor as M
import oa_rules as RU

# differing_executors: mutation testing (pytest) runs the same unittest methods again in one process
_quiet = [HealthCheck.too_slow, HealthCheck.differing_executors]
settings.register_profile("ci", max_examples=300, deadline=None, suppress_health_check=_quiet)
settings.register_profile("fuzz", max_examples=20000, deadline=None, suppress_health_check=_quiet)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))


# ---------------------------------------------------------------- strategies

label = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=1, max_size=20)
domain = st.lists(label, min_size=1, max_size=5).map(".".join)
txt_strings = st.lists(st.binary(max_size=255), min_size=1, max_size=4)


@st.composite
def txt_response(draw):
    """A DNS response to a TXT query, built by dnspython, and the TXT records it carries."""
    qname = draw(domain)
    query = dns.message.make_query(qname, dns.rdatatype.TXT)
    resp = dns.message.make_response(query)
    records = draw(st.lists(txt_strings, max_size=5, unique_by=b"\0".join))
    if records:
        rrset = dns.rrset.from_text_list(qname + ".", 300, "IN", "TXT", [
            " ".join('"' + "".join(f"\\{b:03d}" for b in s) + '"' for s in strings) for strings in records])
        resp.answer.append(rrset)
    resp.flags |= draw(st.sampled_from([0, dns.flags.AD]))
    return qname, records, resp.to_wire()


def mutate(data: bytes, edits) -> bytes:
    out = bytearray(data)
    for kind, pos, val in edits:
        if not out:
            break
        i = pos % len(out)
        if kind == 0:
            out[i] = val
        elif kind == 1:
            del out[i:]
        else:
            out.insert(i, val)
    return bytes(out)


def outcome(errors, f, *args) -> str:
    """"parsed" if f(*args) returns, "rejected" if it raises one of `errors`; any other exception propagates and
    fails the test, which is the point."""
    try:
        f(*args)
    except errors:
        return "rejected"
    return "parsed"


edits = st.lists(st.tuples(st.integers(0, 2), st.integers(0, 2**16), st.integers(0, 255)), min_size=1, max_size=8)


# ---------------------------------------------------------------- DNS


class DnsWireFuzz(unittest.TestCase):
    @given(st.binary(max_size=600))
    def test_arbitrary_bytes_raise_only_value_error(self, data):
        for parse in (D.parse_dns_txt, D.dns_rrs):
            self.assertIn(outcome(ValueError, parse, data), ("parsed", "rejected"))

    @given(txt_response())
    def test_txt_answers_match_dnspython(self, case):
        qname, records, wire = case
        msg = D.parse_dns_txt(wire)
        self.assertEqual(msg["questions"], [qname])
        self.assertTrue(msg["is_response"])
        expected = sorted(b"".join(s).decode("utf-8", "replace") for s in records)
        self.assertEqual(sorted(msg["txt"]), expected)
        self.assertEqual(msg["ad"], bool(dns.message.from_wire(wire).flags & dns.flags.AD))
        rrs = D.dns_rrs(wire)
        self.assertEqual(len(rrs), len(records))
        self.assertTrue(all(rr.name == qname and rr.rtype == D.T_TXT for rr in rrs))

    @given(txt_response(), edits)
    def test_mutated_responses_raise_only_value_error(self, case, ed):
        wire = mutate(case[2], ed)
        for parse in (D.parse_dns_txt, D.dns_rrs):
            self.assertIn(outcome(ValueError, parse, wire), ("parsed", "rejected"))

    @given(st.binary(min_size=12, max_size=400), edits)
    def test_validator_rejects_garbage_with_dnssec_or_value_error(self, data, ed):
        with self.assertRaises((D.DnssecError, ValueError)):     # anything else, or validating, fails the test
            D.DnssecValidator([data, mutate(data, ed)], 1_800_000_000).validate("example.com", D.T_TXT)

    @given(st.binary(max_size=64))
    def test_txt_text_never_fails(self, rdata):
        self.assertIsInstance(M._txt_text(rdata), str)


class DnsWireRegressions(unittest.TestCase):
    """What the fuzzer found, kept as fixed cases (so coverage doesn't depend on what Hypothesis draws)."""

    HEADER = bytes.fromhex("0000 8180 0001 0001 0000 0000")      # a response, 1 question, 1 answer
    ONE_QUESTION = bytes.fromhex("0000 8180 0001 0000 0000 0000")
    QUESTION = b"\x01a\x00" + bytes.fromhex("0010 0001")

    def assertMalformed(self, data, message):
        for parse in (D.parse_dns_txt, D.dns_rrs):
            with self.assertRaisesRegex(ValueError, message):
                parse(data)

    def test_truncated_input_raises_value_error(self):
        self.assertMalformed(self.ONE_QUESTION + b"\xc0", "bad name")                      # pointer missing its 2nd byte
        self.assertMalformed(self.ONE_QUESTION + b"\x05ab", "bad name")                    # label runs past the end
        self.assertMalformed(self.ONE_QUESTION + b"\x40", "bad name")                      # reserved label type
        self.assertMalformed(self.HEADER + self.QUESTION + b"\xc0\x0c\x00\x10", "truncated record")
        answer = b"\xc0\x0c" + bytes.fromhex("0010 0001 0000012c 0005") + b"\x04ab"
        self.assertMalformed(self.HEADER + self.QUESTION + answer, "truncated RDATA")

    def test_a_txt_string_longer_than_its_rdata(self):
        answer = b"\xc0\x0c" + bytes.fromhex("0010 0001 0000012c 0003") + b"\x05ab"
        with self.assertRaisesRegex(ValueError, "truncated TXT string"):
            D.parse_dns_txt(self.HEADER + self.QUESTION + answer)


# ---------------------------------------------------------------- JCS and Merkle trees

json_values = st.recursive(
    st.none() | st.booleans() | st.integers(-(2**53) + 1, 2**53 - 1)
    | st.floats(allow_nan=False, allow_infinity=False) | st.text(),
    lambda children: st.lists(children, max_size=5) | st.dictionaries(st.text(), children, max_size=5),
    max_leaves=25)


class JcsFuzz(unittest.TestCase):
    @given(json_values)
    def test_canonical_form_is_valid_json_and_a_fixed_point(self, value):
        text = ML.jcs(value)
        # JSON has one number type: 3.4e16 is written 34000000000000000, which Python reads back as an int
        self.assertEqual(json.loads(text, parse_int=float), value)
        self.assertEqual(ML.jcs(json.loads(text)), text)

    @given(st.floats(allow_nan=False, allow_infinity=False))
    def test_numbers_round_trip(self, x):
        text = ML.jcs(x)
        self.assertEqual(float(text), x)
        self.assertNotIn("+0", text)        # ECMAScript never pads exponents
        self.assertFalse(text.endswith(".0"))

    @given(st.dictionaries(st.text(), st.integers(), min_size=2, max_size=8))
    def test_keys_sort_by_utf16_code_units(self, d):
        keys = list(json.loads(ML.jcs(d), object_pairs_hook=lambda pairs: [k for k, _ in pairs]))
        units = [k.encode("utf-16-be") for k in keys]
        self.assertEqual(units, sorted(units))


leaves = st.lists(st.binary(min_size=32, max_size=32), min_size=1, max_size=40)


class MerkleFuzz(unittest.TestCase):
    @given(leaves, st.data())
    def test_inclusion_proofs_verify_and_tampering_fails(self, hs, data):
        t, n = ML.Tree(hs), len(hs)
        i = data.draw(st.integers(0, n - 1))
        path, root = t.path(i, n), t.root(n)
        self.assertTrue(ML.verify_inclusion(i, n, hs[i], path, root))
        if path:
            j = data.draw(st.integers(0, len(path) - 1))
            bad = path[:j] + [bytes(32)] + path[j + 1:]
            assume(bad != path)
            self.assertFalse(ML.verify_inclusion(i, n, hs[i], bad, root))
        other = data.draw(st.integers(0, n - 1))
        assume(hs[other] != hs[i] and other != i)
        self.assertFalse(ML.verify_inclusion(other, n, hs[i], path, root))

    @given(leaves, st.data())
    def test_consistency_proofs_verify_and_tampering_fails(self, hs, data):
        t, n = ML.Tree(hs), len(hs)
        m = data.draw(st.integers(1, n))
        proof = t.proof(m, n)
        self.assertTrue(ML.verify_consistency(m, n, t.root(m), t.root(n), proof))
        if proof:
            j = data.draw(st.integers(0, len(proof) - 1))
            bad = proof[:j] + [ML.sha256(proof[j])] + proof[j + 1:]
            self.assertFalse(ML.verify_consistency(m, n, t.root(m), t.root(n), bad))
            self.assertFalse(ML.verify_consistency(m, n, t.root(m), t.root(n), proof[:-1]))

    @given(st.integers(0, 70), st.integers(0, 70), st.lists(st.binary(min_size=32, max_size=32), max_size=8))
    def test_arbitrary_proofs_never_raise(self, first, second, path):
        root = bytes(32)
        self.assertIsInstance(ML.verify_consistency(first, second, root, root, path), bool)
        self.assertIsInstance(ML.verify_inclusion(first, second, root, path, root), bool)


# ---------------------------------------------------------------- certificates and name constraints

KEY = ec.derive_private_key(12345, ec.SECP256R1())
dns_tree = domain.map(x509.DNSName)
ip_tree = st.sampled_from(["0.0.0.0/0", "::/0", "192.0.2.0/24", "10.0.0.0/8", "2001:db8::/32"]).map(
    lambda n: x509.IPAddress(ipaddress.ip_network(n)))
email_tree = domain.map(x509.RFC822Name)
subtrees = st.lists(st.one_of(dns_tree, ip_tree, email_tree), max_size=4, unique_by=lambda g: (type(g), g.value))


def make_ca(permitted, excluded) -> bytes:
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fuzz")]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fuzz")]))
         .public_key(KEY.public_key()).serial_number(1)
         .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
         .not_valid_after(dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
    if permitted or excluded:
        b = b.add_extension(x509.NameConstraints(permitted or None, excluded or None), critical=True)
    return b.sign(KEY, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class CertificateFuzz(unittest.TestCase):
    @given(subtrees, subtrees)
    def test_a_certificate_never_broadens_itself(self, permitted, excluded):
        der = make_ca(permitted, excluded)
        nc = RU.name_constraints(der)
        self.assertEqual(RU.constraint_broadenings(nc, nc), [])
        scope, purposes = RU.certificate_scope_and_purposes(der)
        self.assertIsInstance(scope, str)
        self.assertNotIn("code_signing", purposes)

    @given(st.lists(dns_tree, min_size=1, max_size=3, unique_by=lambda g: g.value), label)
    def test_a_subdomain_narrows_and_a_new_domain_broadens(self, permitted, sub):
        before = RU.name_constraints(make_ca(permitted, []))
        narrower = [x509.DNSName(f"{sub}.{g.value}") for g in permitted]
        self.assertEqual(RU.constraint_broadenings(before, RU.name_constraints(make_ca(narrower, []))), [])
        wider = [*permitted, x509.DNSName(f"{sub}.invalid")]
        assume(not any(RU.dns_covers(g.value, f"{sub}.invalid") for g in permitted))
        self.assertNotEqual(RU.constraint_broadenings(before, RU.name_constraints(make_ca(wider, []))), [])

    @given(domain, label)
    def test_dns_coverage(self, d, sub):
        self.assertTrue(RU.dns_covers(d, d))
        self.assertTrue(RU.dns_covers(d, f"{sub}.{d}"))
        self.assertFalse(RU.dns_covers(f"{sub}.{d}", d))
        self.assertFalse(RU.dns_covers(d, f"{sub}{d}") and not d.startswith("."))

    @given(subtrees, edits)
    def test_mutated_der_raises_only_value_error(self, permitted, ed):
        der = mutate(make_ca(permitted, []), ed)
        for parse in (RU.name_constraints, RU.certificate_scope_and_purposes):
            self.assertIn(outcome(ValueError, parse, der), ("parsed", "rejected"))


if __name__ == "__main__":
    unittest.main()

