# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Writes the shared conformance vectors (conformance/*.json, except dnssec.json, which
conformance/make-dnssec.py writes). Inputs are built here; expected outputs come from the
monitor (monitor/oa_*.py), cross-checked against the RFC 6962 reference roots. The Worker's tests
(tests/conformance.ts) and the monitor's (monitor/test_conformance.py) both check themselves
against the files, so the two implementations are held to the same answers.

    pip install -r monitor/requirements-dev.txt
    python3 conformance/generate.py
"""

import base64
import copy
import datetime as dt
import hashlib
import ipaddress
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "monitor"))
import oa_merkle as ML  # noqa: E402
import oa_rules as RU  # noqa: E402
import oa_tiles as TL  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402


def write(name, doc):
    with open(os.path.join(HERE, name), "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")


# ---------------------------------------------------------------- JCS (RFC 8785)

JCS_INPUTS = [
    ("literals", 'null'), ("true", 'true'), ("false", 'false'),
    ("integers", '[0, -0, 1, -1, 9007199254740991, -9007199254740991]'),
    ("number serialization (RFC 8785 3.2.2.3)",
     '[1e21, 1e-7, 123e-20, 0.1, 1.5, 4.5e15, 1e20, 0.000001, 333333333.3333333, -5e-324, 0.0, -0.0, 2.5e-7]'),
    ("key order is by UTF-16 code units",
     '{"\\u20ac": 1, "\\ud83d\\ude00": 2, "\\r": 3, "1": 4, "\\u0080": 5, "\\u00f6": 6, "a": 7, "A": 8}'),
    ("nested objects and arrays", '{"b": [3, {"z": null, "a": [true, false]}], "a": {}}'),
    ("string escapes", '"\\u0000\\u001f\\b\\f\\n\\r\\t\\"\\\\/\\u007f\\u2028"'),
    ("characters outside the Basic Multilingual Plane", '"\\ud83e\\udd8a \\ud840\\udc0b"'),
    ("non-ASCII kept as is", '"Kraków, Zürich, 東京, Αθήνα"'),
    ("empty containers", '[[], {}, ""]'),
]

def jcs_vectors():
    return [{"name": n, "input": text, "canonical": ML.jcs(json.loads(text))} for n, text in JCS_INPUTS]


# ---------------------------------------------------------------- log entries

ENTRIES = [
    {"ca_id": 1, "check_type": "certificate_added", "target": "CN=Example Root CA", "success": True,
     "details": "Certificate added to trust store. Subject: CN=Example Root CA, Fingerprint: " + "ab" * 32,
     "checked_at": "2026-06-03T17:50:42.392Z", "nonce": "0123456789abcdef0123456789abcdef", "tree_position": 0},
    {"ca_id": 1, "check_type": "dns", "target": "example.com", "success": False,
     "details": "No matching TXT record found [evidence sha256:" + "cd" * 32 + "]",
     "checked_at": "2026-06-03T23:50:00.000Z", "nonce": "fedcba9876543210fedcba9876543210", "tree_position": 1},
    {"ca_id": 12, "check_type": "certificate_added", "target": "CN=Füchse 🦊 \"Root\"\tCA", "success": 1,
     "details": "Subject with quotes, a tab, " + chr(0x2028) + " and characters outside the BMP: 𠀋 🦊",
     "checked_at": "2026-12-02T14:06:16.739Z", "nonce": "00000000000000000000000000000000", "tree_position": 404},
    {"ca_id": 3, "check_type": "certificate_reenrolled", "target": "CN=Example Root CA", "success": True,
     "details": "Re-enrolled from CA 1 (fingerprint sha256 " + "ab" * 32 + "). Subject: CN=Example Root CA, "
                "Fingerprint: " + "ef" * 32,
     "checked_at": "2026-12-02T14:40:51.378Z", "nonce": "1111111111111111111111111111111f", "tree_position": 407},
]

def entry_vectors():
    out = []
    for e in ENTRIES:
        canon = ML.canonical_entry(e)
        out.append({"entry": e, "canonical": canon, "leaf_hash": ML.leaf_hash(canon.encode()).hex()})
    return out


# ---------------------------------------------------------------- Merkle trees (RFC 6962 / RFC 9162)

RFC6962_LEAVES = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
                  bytes(range(0x50, 0x58)), bytes(range(0x60, 0x70))]
RFC6962_ROOTS = {  # certificate-transparency-go merkle_tree_test.go
    1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    4: "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    5: "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    6: "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}

def merkle_vectors():
    leaves = [ML.leaf_hash(d) for d in RFC6962_LEAVES]
    tree = ML.Tree(leaves)
    for n, root in RFC6962_ROOTS.items():
        assert tree.root(n).hex() == root, n
    hx = lambda xs: [x.hex() for x in xs]
    return {
        "source": "RFC 6962 reference leaves (certificate-transparency-go); roots match its published values",
        "leaf_data": [d.hex() for d in RFC6962_LEAVES],
        "leaf_hashes": hx(leaves),
        "roots": {str(n): tree.root(n).hex() for n in range(1, 9)},
        "inclusion": [{"index": i, "size": n, "path": hx(tree.path(i, n))}
                      for n in range(1, 9) for i in range(n)],
        "consistency": [{"first": m, "second": n, "proof": hx(tree.proof(m, n))}
                        for n in range(1, 9) for m in range(1, n + 1)],
    }


# ---------------------------------------------------------------- eligibility

RULES = {"minSuccessfulVerifications": 6, "probationaryPeriodDays": 7, "verificationStalenessHours": 72}
AS_OF = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)
FP_A, FP_B, FP_C = "aa" * 32, "bb" * 32, "cc" * 32

def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"

class History:
    def __init__(self):
        self.entries, self.pos = [], 0

    def add(self, ca, kind, at, details="", success=True, target="CN=Example Root CA"):
        e = {"ca_id": ca, "check_type": kind, "target": target, "success": success, "details": details,
             "checked_at": iso(at), "nonce": f"{self.pos:032x}", "tree_position": self.pos}
        e["leaf_hash"] = ML.leaf_hash(ML.canonical_entry(e).encode()).hex()
        self.entries.append(e)
        self.pos += 1
        return self

    def added(self, ca, at, fp):
        return self.add(ca, "certificate_added", at, f"Certificate added to trust store. Subject: CN=Example Root CA, "
                                                     f"Fingerprint: {fp}")

    def checks(self, ca, n, last, every_hours=6, success=True):
        for k in range(n - 1, -1, -1):
            self.add(ca, "dns", last - dt.timedelta(hours=every_hours * k), "Verified", success, "example.com")
        return self

def day(n):
    return AS_OF - dt.timedelta(days=n)

def eligible_history(ca=1, fp=FP_A, h=None, start=10):
    h = h or History()
    h.added(ca, day(start), fp)
    h.checks(ca, 3, day(start - 3.5))
    h.add(ca, "certificate_promoted", day(3), "Promoted to active")
    return h.checks(ca, 3, AS_OF - dt.timedelta(hours=2))

def reenroll(h, old, old_fp, new, new_fp, at):
    h.add(old, "certificate_superseded", at, f"Superseded by CA {new} (Fingerprint: {new_fp})")
    return h.add(new, "certificate_reenrolled", at + dt.timedelta(seconds=1),
                 f"Re-enrolled from CA {old} (fingerprint sha256 {old_fp}). Subject: CN=Example Root CA, "
                 f"Fingerprint: {new_fp}")

def eligibility_cases():
    cases = []
    def case(name, h, fp=FP_A, not_after="2036-01-01T00:00:00.000Z"):
        ok, reason = RU.evaluate_eligibility(h.entries, fp, not_after, AS_OF, RULES)
        cases.append({"name": name, "entries": h.entries, "fingerprint_sha256": fp, "not_after": not_after,
                      "expected": {"eligible": ok, "status": RU.replay_status(h.entries), "monitor_reason": reason}})

    case("active, out of probation, enough recent checks", eligible_history())
    case("the legacy 16-hex fingerprint form", eligible_history(fp=FP_A[:16] + "..."), fp=FP_A)
    case("still in probation", eligible_history(start=5))
    h = History().added(1, day(10), FP_A).checks(1, 5, AS_OF - dt.timedelta(hours=2))
    h.add(1, "certificate_promoted", day(1), "Promoted to active")
    case("too few successful checks", h)
    h = History().added(1, day(20), FP_A).checks(1, 6, day(5))
    h.add(1, "certificate_promoted", day(9), "Promoted to active")
    case("last successful check too old", h)
    case("failed checks after enough successes don't count against it",
         eligible_history().checks(1, 2, AS_OF - dt.timedelta(hours=1), success=False))
    case("revoked", eligible_history().add(1, "certificate_revoked", day(1), "Revoked after 3 failed checks"))
    case("revoked, then reinstated as active",
         eligible_history().add(1, "certificate_revoked", day(2), "Revoked").add(
             1, "certificate_reinstated", day(1), "Reinstated. Restored status: active"))
    case("reinstated without a restored status stays revoked",
         eligible_history().add(1, "certificate_revoked", day(2), "Revoked").add(1, "certificate_reinstated", day(1), "Reinstated"))
    case("constraints re-evaluated: back to probationary",
         eligible_history().add(1, "constraints_reevaluated", day(1), "Constraints changed"))
    case("expired", eligible_history(), not_after="2026-11-30T00:00:00.000Z")
    case("another certificate", eligible_history(), fp=FP_B)
    case("no certificate_added", History().checks(1, 6, AS_OF - dt.timedelta(hours=2)))
    h = eligible_history()
    h.entries[5] = {**h.entries[5], "nonce": None}
    case("an entry without a nonce", h)

    h = eligible_history(start=40)
    reenroll(h, 1, FP_A, 2, FP_B, day(2))
    h.checks(2, 3, AS_OF - dt.timedelta(hours=1))
    case("re-enrolled: the history carries over", h, fp=FP_B)
    case("re-enrolled: the old certificate is no longer it", h, fp=FP_A)
    h = eligible_history(start=40)
    h.added(3, day(1), FP_C).checks(3, 1, day(1) + dt.timedelta(minutes=1))
    reenroll(h, 1, FP_A, 3, FP_C, day(1) + dt.timedelta(hours=1))
    h.checks(3, 2, AS_OF - dt.timedelta(hours=1))
    case("adopted: a separately enrolled certificate takes over the history", h, fp=FP_C)
    revoked = copy.deepcopy(h).add(3, "certificate_revoked", AS_OF - dt.timedelta(minutes=30), "Revoked")
    case("adopted, then revoked", revoked, fp=FP_C)

    # Freshness is per target: every domain or IP range that passed since the identity entry
    h = eligible_history().add(1, "dns", day(4), "Verified", True, "second.example")
    case("one of two domains has not passed recently", copy.deepcopy(h))
    h.add(1, "dns", AS_OF - dt.timedelta(hours=3), "TXT record missing", False, "second.example")
    case("a failed check doesn't refresh a domain", copy.deepcopy(h))
    case("both domains passed recently", copy.deepcopy(h).add(1, "dns", AS_OF - dt.timedelta(hours=1), "Verified", True,
                                                              "second.example"))
    h = eligible_history(start=40).add(1, "dns", day(5), "Verified", True, "dropped.example")
    reenroll(h, 1, FP_A, 2, FP_B, day(2))
    case("re-enrolled: nothing has passed since", copy.deepcopy(h), fp=FP_B)
    h.checks(2, 1, AS_OF - dt.timedelta(hours=1))
    case("re-enrolled: a domain only the old certificate had no longer counts", h, fp=FP_B)

    # A CA revoked for failed checks and reinstated by passing them again on re-upload: probation and the
    # successful-check count start over from the reinstatement. A reinstatement by the policy job doesn't.
    def revoked_for_failures():
        h = History().added(1, day(40), FP_A).checks(1, 6, day(34))
        h.add(1, "certificate_promoted", day(33), "Promoted to active")
        return h.add(1, "certificate_revoked", day(20),
                     "Certificate revoked after 3 consecutive verification failures. Last error: SERVFAIL", False)
    def reverified(h, at):
        return h.add(1, "certificate_reinstated", at,
                     f"{RU.REVERIFIED_PREFIX}: it was revoked for failed checks (audit entry 9) and passed every check "
                     f"again when its certificate was uploaded. Restored status: probationary (probation starts over). "
                     f"Fingerprint: {FP_A}")
    h = reverified(revoked_for_failures(), day(5)).checks(1, 6, AS_OF - dt.timedelta(hours=2))
    case("re-verified: probation starts over", h.add(1, "certificate_promoted", AS_OF - dt.timedelta(hours=1),
                                                     "Promoted to active"))
    h = reverified(revoked_for_failures(), day(10)).checks(1, 3, day(9))
    h.add(1, "certificate_promoted", day(2), "Promoted to active").checks(1, 3, AS_OF - dt.timedelta(hours=2))
    case("re-verified: eligible after a new probation", h)
    h = reverified(revoked_for_failures(), day(10)).add(1, "certificate_promoted", day(2), "Promoted to active")
    case("re-verified: checks before the reinstatement don't count", h.checks(1, 3, AS_OF - dt.timedelta(hours=2)))
    h = revoked_for_failures().add(1, "certificate_reinstated", day(5),
                                   "Certificate reinstated: it was revoked on name constraint re-evaluation (audit entry 9) "
                                   "and now satisfies the current name constraint policy. Restored status: active.")
    case("reinstated by the policy job: probation doesn't start over", h.checks(1, 3, AS_OF - dt.timedelta(hours=2)))

    # A reissue of a CA that is still probationary starts probation over (days and checks) at the
    # certificate_reenrolled entry; an active CA's reissue doesn't (the "re-enrolled" cases above).
    def probationary(start):
        return History().added(1, day(start), FP_A).checks(1, 6, day(start - 7))
    h = reenroll(probationary(10), 1, FP_A, 2, FP_B, day(3)).checks(2, 6, AS_OF - dt.timedelta(hours=2))
    case("re-enrolled while probationary: probation starts over",
         h.add(2, "certificate_promoted", AS_OF - dt.timedelta(hours=1), "Promoted to active"), fp=FP_B)
    h = reenroll(probationary(20), 1, FP_A, 2, FP_B, day(12)).checks(2, 3, day(11))
    h.add(2, "certificate_promoted", day(2), "Promoted to active").checks(2, 3, AS_OF - dt.timedelta(hours=2))
    case("re-enrolled while probationary: eligible after a new probation", h, fp=FP_B)
    h = reenroll(probationary(20), 1, FP_A, 2, FP_B, day(12)).add(2, "certificate_promoted", day(2), "Promoted to active")
    case("re-enrolled while probationary: checks before the re-enrollment don't count",
         h.checks(2, 3, AS_OF - dt.timedelta(hours=2)), fp=FP_B)
    return {"as_of": iso(AS_OF), "rules": RULES, "cases": cases}


# ---------------------------------------------------------------- certificates

# A fixed key and RFC 6979 deterministic signatures, so the file only changes when its inputs do.
def _ec_key(curve, label=b"openauthority conformance"):
    return ec.derive_private_key(int.from_bytes(hashlib.sha256(label).digest(), "big"), curve)

KEY = _ec_key(ec.SECP384R1())
LOG_KEY = _ec_key(ec.SECP256R1())   # the log's P-256 key, for signed notes (type 0x02)

def make_ca(cn, permitted=(), excluded=(), serial=1):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(KEY.public_key())
         .serial_number(serial).not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
         .not_valid_after(dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
    if permitted or excluded:
        b = b.add_extension(x509.NameConstraints(list(permitted) or None, list(excluded) or None), critical=True)
    return b.sign(KEY, hashes.SHA384(), ecdsa_deterministic=True).public_bytes(serialization.Encoding.PEM).decode()

DNS, IP, EMAIL = x509.DNSName, lambda n: x509.IPAddress(ipaddress.ip_network(n)), x509.RFC822Name
ALL_IP = [IP("0.0.0.0/0"), IP("::/0")]

# ---- CA key policy (src/certificates/key-policy.ts, ca_key_policy_problem in monitor/oa_rules.py)
# RSA keys come from deterministic primes and PSS signatures from a fixed salt, so these too only
# change when their inputs do.

_SMALL_PRIMES = [p for p in range(3, 2000) if all(p % q for q in range(2, int(p ** 0.5) + 1))]

def _is_prime(n, rng):
    if any(n % p == 0 for p in _SMALL_PRIMES):
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(40):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def _prime(bits, rng, e):
    import math
    while True:
        p = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if math.gcd(p - 1, e) == 1 and _is_prime(p, rng):
            return p

def _rsa_key(bits, e=65537, label=""):
    import random
    rng = random.Random(f"openauthority conformance rsa {bits} {e} {label}")
    p, q = _prime(bits - bits // 2, rng, e), _prime(bits // 2, rng, e)
    n, d = p * q, pow(e, -1, (p - 1) * (q - 1))
    assert n.bit_length() == bits
    return rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p),
                                 rsa.RSAPublicNumbers(e, n)).private_key()

def _pss_resign(der, key, h, salt_len):
    """Replace a PSS certificate signature with one made with a fixed salt (RFC 8017 §9.1.1)."""
    nums = key.private_numbers()
    n, d = nums.public_numbers.n, nums.d
    k, em_bits = (n.bit_length() + 7) // 8, n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    cert = x509.load_der_x509_certificate(der)
    hf = getattr(hashlib, h)
    m_hash = hf(cert.tbs_certificate_bytes).digest()
    salt = hf(b"salt").digest()[:salt_len].ljust(salt_len, b"s")
    hh = hf(b"\0" * 8 + m_hash + salt).digest()
    db = b"\0" * (em_len - salt_len - len(hh) - 2) + b"\1" + salt
    mask, c = b"", 0
    while len(mask) < len(db):
        mask += hf(hh + c.to_bytes(4, "big")).digest()
        c += 1
    masked = bytearray(x ^ y for x, y in zip(db, mask[:len(db)], strict=True))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    sig = pow(int.from_bytes(bytes(masked) + hh + b"\xbc", "big"), d, n).to_bytes(k, "big")
    assert der[-k:] != sig
    return der[:-k] + sig

def policy_ca(key, alg=None, pss=None, cn="Policy CA"):
    """A self-signed root with `key`, signed with hash `alg` (None for EdDSA); pss=(hash, salt) for PSS."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(1).not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
         .not_valid_after(dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
    if pss:
        h, salt = pss
        hash_alg = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}[h]
        der = b.sign(key, hash_alg, rsa_padding=padding.PSS(padding.MGF1(hash_alg), salt)).public_bytes(
            serialization.Encoding.DER)
        der = _pss_resign(der, key, h, salt)
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        der = b.sign(key, alg, ecdsa_deterministic=True).public_bytes(serialization.Encoding.DER)
    else:
        der = b.sign(key, alg).public_bytes(serialization.Encoding.DER)
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM).decode()

def key_policy_vectors():
    r3072, r4096 = _rsa_key(3072), _rsa_key(4096)
    p384 = _ec_key(ec.SECP384R1(), b"policy p384")
    certs = {
        "rsa-3072-sha256": policy_ca(r3072, hashes.SHA256()),
        "rsa-4096-sha512": policy_ca(r4096, hashes.SHA512()),
        "rsa-4096-pss-sha256": policy_ca(r4096, pss=("sha256", 32)),
        "rsa-4096-pss-sha384": policy_ca(r4096, pss=("sha384", 48)),
        "rsa-4096-pss-sha512": policy_ca(r4096, pss=("sha512", 64)),
        "p384-sha384": policy_ca(p384, hashes.SHA384()),
        "p256-sha256": policy_ca(_ec_key(ec.SECP256R1(), b"policy p256"), hashes.SHA256()),
        "p384-sha256": policy_ca(p384, hashes.SHA256()),
        "p384-sha512": policy_ca(p384, hashes.SHA512()),
        "p521-sha512": policy_ca(_ec_key(ec.SECP521R1(), b"policy p521"), hashes.SHA512()),
        "secp256k1-sha256": policy_ca(_ec_key(ec.SECP256K1(), b"policy k1"), hashes.SHA256()),
        "ed25519": policy_ca(ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"policy ed").digest())),
        "rsa-2048-sha256": policy_ca(_rsa_key(2048), hashes.SHA256()),
        "rsa-3076-sha256": policy_ca(_rsa_key(3076), hashes.SHA256()),
        "rsa-3072-exponent-3": policy_ca(_rsa_key(3072, e=3), hashes.SHA256()),
        "rsa-3072-sha224": policy_ca(r3072, hashes.SHA224()),
        "rsa-4096-pss-sha384-salt-32": policy_ca(r4096, pss=("sha384", 32)),
    }
    # sha1WithRSAEncryption, inner and outer (cryptography won't sign a certificate with SHA-1)
    der = RU_pem_der(certs["rsa-3072-sha256"])
    sha1_rsa = bytes.fromhex("300d06092a864886f70d0101050500")
    der = der.replace(bytes.fromhex("300d06092a864886f70d01010b0500"), sha1_rsa)
    tbs = x509.load_der_x509_certificate(der).tbs_certificate_bytes
    der = der[:-384] + r3072.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    certs["rsa-3072-sha1"] = _pem(der)
    # The inner signature algorithm (in tbsCertificate) changed to sha384WithRSAEncryption
    der = RU_pem_der(certs["rsa-3072-sha256"])
    sha256_rsa, sha384_rsa = bytes.fromhex("300d06092a864886f70d01010b0500"), bytes.fromhex("300d06092a864886f70d01010c0500")
    certs["rsa-3072-inner-outer-differ"] = _pem(der.replace(sha256_rsa, sha384_rsa, 1))
    return [{"name": n, "pem": p, "problem": RU.ca_key_policy_problem(RU_pem_der(p))} for n, p in certs.items()]

def RU_pem_der(pem):
    return base64.b64decode("".join(pem.strip().splitlines()[1:-1]))

def _pem(der):
    b64 = base64.b64encode(der).decode()
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + \
        "\n-----END CERTIFICATE-----\n"

def certificate_vectors():
    certs = {
        "no-constraints": make_ca("No Constraints"),
        "dns-only": make_ca("DNS Only", [DNS("example.com")], serial=2),
        "dns-ip-excluded": make_ca("IP Excluded", [DNS("example.com")], ALL_IP, serial=3),
        "dns-ip-permitted": make_ca("IP Permitted", [DNS("example.com"), IP("192.0.2.0/24")], [IP("::/0")], serial=4),
        "dns-email": make_ca("Email", [DNS("example.com"), EMAIL("example.com")], ALL_IP, serial=5),
        "narrower-dns": make_ca("Narrower", [DNS("www.example.com")], ALL_IP, serial=6),
        "wider-dns": make_ca("Wider", [DNS("example.com"), DNS("other.test")], ALL_IP, serial=7),
        "dropped-exclusion": make_ca("Dropped", [DNS("example.com")], [IP("0.0.0.0/0")], serial=8),
        "narrower-ip": make_ca("Narrower IP", [DNS("example.com"), IP("192.0.2.128/25")], [IP("::/0")], serial=9),
        "wider-ip": make_ca("Wider IP", [DNS("example.com"), IP("192.0.0.0/16")], [IP("::/0")], serial=10),
    }
    der = lambda pem: x509.load_pem_x509_certificate(pem.encode()).public_bytes(serialization.Encoding.DER)
    profiles = []
    for name, pem in certs.items():
        scope, purposes = RU.certificate_scope_and_purposes(der(pem))
        profiles.append({"name": name, "ip_scope": scope, "trust_purposes": purposes})
    pairs = [("no-constraints", "dns-ip-excluded"), ("dns-only", "dns-ip-excluded"), ("dns-ip-excluded", "narrower-dns"),
             ("dns-ip-excluded", "wider-dns"), ("dns-ip-excluded", "dropped-exclusion"),
             ("dns-ip-permitted", "narrower-ip"), ("dns-ip-permitted", "wider-ip"), ("dns-ip-excluded", "dns-only"),
             ("dns-ip-excluded", "dns-email"), ("dns-email", "dns-ip-excluded")]
    narrowing = [{"from": a, "to": b, "narrows": not RU.constraint_broadenings(RU.name_constraints(der(certs[a])),
                                                                             RU.name_constraints(der(certs[b])))}
                 for a, b in pairs]
    fps = {n: hashlib.sha256(der(p)).hexdigest() for n, p in certs.items()}
    bundle_certs = [{"subject": f"CN={n}", "fingerprint_sha256": fps[n], "pem": certs[n],
                     **({"trust_purposes": p["trust_purposes"]} if i % 2 == 0 else {})}
                    for i, (n, p) in enumerate((p["name"], p) for p in profiles[:4])]
    bundle = RU.pem_bundle(bundle_certs)
    return {"certificates": [{"name": n, "pem": p} for n, p in certs.items()], "profiles": profiles,
            "key_policy": key_policy_vectors(),
            "narrowing": narrowing,
            "pem_bundle": {"certificates": bundle_certs, "content_hash": hashlib.sha256(bundle.encode()).hexdigest()}}


# ---------------------------------------------------------------- tlog-tiles mirror (C2SP)

TLOG_ORIGIN = "tlog.example"
TLOG_SIZES = (256, 259)   # two checkpoints: a full tile only, then a partial tile and a level-1 tile


def tlog_entries(n):
    t0 = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    return [{"ca_id": 1 + i % 3, "check_type": "dns" if i % 5 else "whois", "target": f"ex{i % 7}.example",
             "success": i % 11 != 0, "details": "ok" if i % 11 else "No matching TXT record",
             "checked_at": iso(t0 + dt.timedelta(minutes=i)), "nonce": f"{i:032x}", "tree_position": i}
            for i in range(n)]


def tlog_note(size, root):
    body = f"{TLOG_ORIGIN}\n{size}\n{base64.b64encode(root).decode()}\n"
    spki = LOG_KEY.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    sig = LOG_KEY.sign(body.encode(), ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return f"{body}\n\u2014 {TLOG_ORIGIN} {base64.b64encode(TL.note_key_id(spki) + sig).decode()}\n"


def tlog_vectors():
    entries = tlog_entries(TLOG_SIZES[-1])
    canon = [ML.canonical_entry(e).encode() for e in entries]
    tree = ML.Tree([ML.leaf_hash(c) for c in canon])
    files, checkpoints = {}, []
    for size in TLOG_SIZES:
        for n in range((size + 255) // 256):
            w = min(256, size - n * 256)
            files[TL.tile_path("entries", n, w)] = b"".join(len(c).to_bytes(2, "big") + c for c in canon[n * 256:n * 256 + w])
            files[TL.tile_path(0, n, w)] = b"".join(tree.leaves[n * 256:n * 256 + w])
        if size >= 256:
            files[TL.tile_path(1, 0, size // 256)] = b"".join(tree.mth(i * 256, 256) for i in range(size // 256))
        checkpoints.append({"tree_size": size, "root_hash": tree.root(size).hex(), "note": tlog_note(size, tree.root(size))})
    files["checkpoint"] = checkpoints[-1]["note"].encode()
    view = TL.read_mirror(files.__getitem__, TLOG_ORIGIN, LOG_KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    assert view.size == TLOG_SIZES[-1] and view.entries == canon
    pkcs8 = LOG_KEY.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return {
        "origin": TLOG_ORIGIN,
        "public_key": base64.b64encode(LOG_KEY.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode(),
        "private_key": base64.b64encode(pkcs8).decode(),
        "entries": entries,
        "checkpoints": checkpoints,
        "files": {k: base64.b64encode(v).decode() for k, v in sorted(files.items())},
    }


if __name__ == "__main__":
    write("jcs.json", jcs_vectors())
    write("log-entries.json", entry_vectors())
    write("merkle.json", merkle_vectors())
    write("eligibility.json", eligibility_cases())
    write("certificates.json", certificate_vectors())
    write("tlog-tiles.json", tlog_vectors())
    print("wrote", ", ".join(sorted(f for f in os.listdir(HERE) if f.endswith(".json"))))
