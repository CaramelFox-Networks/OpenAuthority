#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The CA key policy's edge cases that conformance/certificates.json (key_policy) can't produce with a real
signing library, as hand-built certificate structures (as tests/certificates/key-policy.ts)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_rules as RU

RSA = "300d06092a864886f70d0101010500"
P384 = "301006072a8648ce3d020106052b81040022"
SHA256_RSA = "300d06092a864886f70d01010b0500"
SHA384_ECDSA = "300a06082a8648ce3d040303"


def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    head = bytes([n]) if n < 128 else bytes([0x80 | len(n.to_bytes(4, "big").lstrip(b"\0"))]) + n.to_bytes(4, "big").lstrip(b"\0")
    return bytes([tag]) + head + content


def integer(v: int) -> bytes:
    return tlv(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))


def rsa_key(bits: int, e: int = 65537) -> bytes:
    return tlv(0x30, integer((1 << (bits - 1)) | 1) + integer(e))


def cert(spki=RSA, key=None, sig=SHA256_RSA, tbs_sig=None, version=True) -> bytes:
    key = rsa_key(3072) if key is None else key
    tbs = (tlv(0xA0, integer(2)) if version else b"") + integer(1) + bytes.fromhex(tbs_sig or sig) + \
        tlv(0x30, b"") * 3 + tlv(0x30, bytes.fromhex(spki) + tlv(0x03, b"\0" + key))
    return tlv(0x30, tlv(0x30, tbs) + bytes.fromhex(sig) + tlv(0x03, b"\0" + bytes(8)))


class KeyPolicy(unittest.TestCase):
    def test_accepts(self):
        self.assertIsNone(RU.ca_key_policy_problem(cert()))
        self.assertIsNone(RU.ca_key_policy_problem(cert(key=rsa_key(4096), version=False)))
        self.assertIsNone(RU.ca_key_policy_problem(cert(key=rsa_key(3072, (1 << 31) - 1))))
        point = b"\4" + bytes(96)
        self.assertIsNone(RU.ca_key_policy_problem(cert(spki=P384, key=point, sig=SHA384_ECDSA)))

    def test_rsa_exponents(self):
        for e in (3, 65535, 65538, (1 << 31) + 1):
            self.assertRegex(RU.ca_key_policy_problem(cert(key=rsa_key(3072, e))), "public exponent", e)

    def test_unparseable(self):
        for der in (bytes([0x30, 0x03, 0x02]), bytes([0x30, 0x00]), bytes([0x30, 0x85, 0, 0, 0, 0, 0]),
                    bytes([0x30, 0x80])):
            self.assertEqual(RU.ca_key_policy_problem(der), "the certificate can't be parsed", der.hex())
        for key in (bytes([0x30, 0x03, 0x02, 0x01]), bytes([0x30, 0x03, 0x02, 0x01, 0x01, 0x00]),
                    bytes([0x30, 0x02, 0x05, 0x00])):
            self.assertEqual(RU.ca_key_policy_problem(cert(key=key)), "the RSA public key can't be parsed", key.hex())

    def test_rsa_encoding(self):
        want = "RSA keys must use the rsaEncryption algorithm identifier with NULL parameters"
        self.assertEqual(RU.ca_key_policy_problem(cert(spki="300b06092a864886f70d010101")), want)
        self.assertEqual(RU.ca_key_policy_problem(cert(spki="300b06092a864886f70d01010a")), want)

    def test_curves_and_points(self):
        self.assertEqual(RU.ca_key_policy_problem(cert(spki="300906072a8648ce3d0201")),
                         "ECDSA no named curve keys are not accepted (use P-384)")
        self.assertEqual(RU.ca_key_policy_problem(cert(spki="300b06072a8648ce3d02010600")),
                         "ECDSA no named curve keys are not accepted (use P-384)")
        self.assertEqual(RU.ca_key_policy_problem(cert(spki="301306072a8648ce3d020106082a8648ce3d030107")),
                         "ECDSA P-256 keys are not accepted (use P-384)")
        for point in (b"\2" + bytes(48), b"\4" + bytes(95)):
            self.assertEqual(RU.ca_key_policy_problem(cert(spki=P384, key=point, sig=SHA384_ECDSA)),
                             "ECDSA public keys must be uncompressed points")

    def test_other_keys(self):
        self.assertEqual(RU.ca_key_policy_problem(cert(spki="300906072a8648ce380401")),
                         "DSA keys are not accepted (use RSA of at least 3072 bits or ECDSA P-384)")
        self.assertEqual(RU.ca_key_policy_problem(cert(spki="30050603550401")),
                         "2.5.4.1 keys are not accepted (use RSA of at least 3072 bits or ECDSA P-384)")

    def test_signature_algorithms(self):
        p = RU.ca_key_policy_problem
        self.assertEqual(p(cert(sig="300d06092a864886f70d0101040500")), "md5WithRSAEncryption signatures are not accepted")
        self.assertEqual(p(cert(sig="300b06092a864886f70d01010b")), "RSA PKCS#1 v1.5 signature algorithms must have NULL parameters")
        self.assertRegex(p(cert(sig="300d06092a864886f70d01010a0500")), "^RSASSA-PSS must use")
        self.assertEqual(p(cert(sig=SHA384_ECDSA)),
                         "RSA keys must sign with SHA-256, SHA-384 or SHA-512 (this certificate uses ecdsa-with-SHA384)")
        self.assertEqual(p(cert(sig="30050603550401")),
                         "RSA keys must sign with SHA-256, SHA-384 or SHA-512 (this certificate uses 2.5.4.1)")
        self.assertEqual(p(cert(spki=P384, key=b"\4" + bytes(96), sig="300a06082a8648ce3d040304")),
                         "ECDSA P-384 keys must sign with ecdsa-with-SHA384 (this certificate uses ecdsa-with-SHA512)")
        self.assertEqual(p(cert(tbs_sig="300d06092a864886f70d01010c0500")),
                         "the certificate's inner and outer signature algorithms differ")


if __name__ == "__main__":
    unittest.main()
