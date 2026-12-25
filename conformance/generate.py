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
import oa_monitor as M  # noqa: E402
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
    def changed(h, i, **fields):
        e = {**h.entries[i], **fields}
        h.entries[i] = {**e, "leaf_hash": ML.leaf_hash(ML.canonical_entry(e).encode()).hex()}
        return h
    case("the legacy 16-hex fingerprint form in an entry from after its time",
         changed(eligible_history(fp=FP_A[:16] + "...", start=40), 0, checked_at="2026-12-01T00:00:00Z"), fp=FP_A)
    # The entry names one certificate, at its end: the CA chose the subject before it
    for named in (FP_B, FP_B[:16] + "..."):
        def subject(end):
            return changed(eligible_history(), 0, details=f"Subject: CN=Fingerprint: {named}, Fingerprint: {FP_A}{end}")
        case(f"a subject that names a fingerprint ({len(named)} characters): the certificate", subject(""))
        case(f"a subject that names a fingerprint ({len(named)} characters): the one it names", subject(""), fp=FP_B)
    case("text after the fingerprint", subject(" and more"))
    case("the text after the fingerprint of a re-enrollment", subject(". It was still probationary, so probation starts over"))
    case("a fingerprint in upper case", eligible_history(fp=FP_A.upper()))
    def dated(at):
        return changed(eligible_history(), 5, checked_at=at)
    # The one form of time the log writes: parsers differ on what else they take
    for at in ("2026-11-25T24:00:00Z", "2026-11-25T12:00:00+00:00", "2026-11-31T12:00:00Z", "2026-11-25T12:00:60Z",
               "2026-11-25T12:00Z", "2026-11-25 12:00:00Z", "2026-11-25T12:00:00.0000000001Z"):
        case(f"an entry dated {at}", dated(at))
    case("an entry with nanoseconds in its time", dated("2026-11-25T12:00:00.123456789Z"))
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
    # Without new checks, only a revocation by the policy re-evaluation is undone, to at most the status it took away
    policy = RU.POLICY_REVOCATION_PREFIX + "Name constraint policy. Previous status: active."
    restored = "Certificate reinstated: it was revoked on name constraint re-evaluation (audit entry 9). Restored status: active."
    def ended(*events, h=None):
        h = h or eligible_history()
        for i, (kind, details) in enumerate(events):
            h.add(1, "certificate_" + kind, day(2) + dt.timedelta(hours=i), details)
        return h
    case("revoked by policy, then reinstated as active", ended(("revoked", policy), ("reinstated", restored)))
    case("revoked for another reason, then reinstated without new checks",
         ended(("revoked", "Revoked after 3 failed checks"), ("reinstated", restored)))
    case("revoked by policy and then for another reason, then reinstated without new checks",
         ended(("revoked", policy), ("revoked", "Revoked by the administrator"), ("reinstated", restored)))
    case("revoked for another reason and then by policy, then reinstated without new checks",
         ended(("revoked", "Revoked by the administrator"), ("revoked", policy), ("reinstated", restored)))
    case("reinstated without a restored status stays revoked", ended(("revoked", policy), ("reinstated", "Reinstated")))
    case("reinstated without a revocation", ended(("reinstated", restored)))
    case("expired, then reinstated", ended(("expired", "Expired"), ("reinstated", restored)))
    unpromoted = History().added(1, day(20), FP_A).checks(1, 6, AS_OF - dt.timedelta(hours=2))
    case("revoked by policy while probationary, then reinstated as active",
         ended(("revoked", policy), ("reinstated", restored), h=unpromoted))
    case("promoted while revoked", ended(("revoked", policy), ("promoted", "Promoted to active")))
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
    # A re-enrollment hands on the history of the certificate it names, if that is the one the CA had
    def replaced(first=FP_A, old=1, old_fp=FP_A, before=()):
        h = ended(*before, h=eligible_history(fp=first, start=40))
        return reenroll(h, old, old_fp, 2, FP_B, day(2)).checks(2, 3, AS_OF - dt.timedelta(hours=1))
    case("re-enrolled from another certificate than the CA had", replaced(old_fp=FP_C), fp=FP_B)
    case("re-enrolled from a CA that is not in the history", replaced(old=9), fp=FP_B)
    case("re-enrolled from a CA whose entry has the legacy fingerprint form", replaced(first=FP_A[:16] + "..."), fp=FP_B)
    h = replaced()
    reenroll(h, 2, FP_A, 4, FP_C, AS_OF - dt.timedelta(minutes=30)).checks(4, 1, AS_OF - dt.timedelta(minutes=10))
    case("re-enrolled twice, the second time from the first certificate", h, fp=FP_C)
    h = replaced()
    reenroll(h, 2, FP_B, 4, FP_C, AS_OF - dt.timedelta(minutes=30)).checks(4, 1, AS_OF - dt.timedelta(minutes=10))
    case("re-enrolled twice", h, fp=FP_C)
    # A replaced CA has one successor, which its certificate_superseded entry names
    h = replaced()
    reenroll(h, 1, FP_A, 4, FP_C, AS_OF - dt.timedelta(minutes=30)).checks(4, 1, AS_OF - dt.timedelta(minutes=10))
    case("two successors of one CA: the first", h, fp=FP_B)
    case("two successors of one CA: the second", h, fp=FP_C)
    def superseded_by(details, before=dt.timedelta(0)):
        h = eligible_history(start=40)
        if details:
            h.add(1, "certificate_superseded", day(2) + before, details)
        h.add(2, "certificate_reenrolled", day(2), f"Re-enrolled from CA 1 (fingerprint sha256 {FP_A}). Subject: CN=x, "
                                                   f"Fingerprint: {FP_B}")
        return h.checks(2, 3, AS_OF - dt.timedelta(hours=1))
    case("re-enrolled from a CA without a certificate_superseded entry", superseded_by(None), fp=FP_B)
    case("re-enrolled from a CA that another one superseded", superseded_by(f"Superseded by CA 22 (Fingerprint: {FP_B})"), fp=FP_B)
    h = superseded_by(None).add(1, "certificate_superseded", AS_OF - dt.timedelta(minutes=30), f"Superseded by CA 2 (Fingerprint: {FP_B})")
    case("superseded after the re-enrollment", h, fp=FP_B)
    # Nothing but the successor's re-enrollment leaves "superseded"; a revocation or expiry carries over to it
    def while_superseded(*events):
        h = eligible_history(start=40).add(1, "certificate_superseded", day(2), f"Superseded by CA 2 (Fingerprint: {FP_B})")
        for i, (kind, details) in enumerate(events):
            h.add(1, "certificate_" + kind, day(2) + dt.timedelta(minutes=i + 1), details)
        return h
    for name, events in (("promoted", [("promoted", "Promoted to active")]),
                         ("revoked", [("revoked", policy)]), ("expired", [("expired", "Expired")]),
                         ("revoked by policy and reinstated", [("revoked", policy), ("reinstated", restored)])):
        h = while_superseded(*events)
        case(f"superseded, then {name}", copy.deepcopy(h))
        h.add(2, "certificate_reenrolled", day(1), f"Re-enrolled from CA 1 (fingerprint sha256 {FP_A}). Subject: CN=x, "
                                                   f"Fingerprint: {FP_B}")
        case(f"superseded, then {name}, then re-enrolled", h.checks(2, 3, AS_OF - dt.timedelta(hours=1)), fp=FP_B)
    h = eligible_history(start=40)
    h.added(3, day(1), FP_C).checks(3, 1, day(1) + dt.timedelta(minutes=1))
    reenroll(h, 1, FP_A, 3, FP_C, day(1) + dt.timedelta(hours=1))
    h.checks(3, 2, AS_OF - dt.timedelta(hours=1))
    case("adopted: a separately enrolled certificate takes over the history", h, fp=FP_C)
    revoked = copy.deepcopy(h).add(3, "certificate_revoked", AS_OF - dt.timedelta(minutes=30), "Revoked")
    case("adopted, then revoked", revoked, fp=FP_C)

    # A re-enrolled CA was re-enrolled once, and nothing but certificate_added came before: the replay skips what did
    h = eligible_history(start=40)
    h.added(3, day(1), FP_C).add(3, "certificate_revoked", day(1) + dt.timedelta(minutes=5), "Revoked after 3 failed checks")
    reenroll(h, 1, FP_A, 3, FP_C, day(1) + dt.timedelta(hours=1)).checks(3, 2, AS_OF - dt.timedelta(hours=1))
    case("adopted after it was revoked", h, fp=FP_C)
    def once_more(h, *events):
        for i, (ca, kind, details) in enumerate(events):
            h.add(ca, "certificate_" + kind, AS_OF - dt.timedelta(hours=5) + dt.timedelta(minutes=i), details)
        return h.checks(2, 1, AS_OF - dt.timedelta(minutes=30))
    again = (2, "reenrolled", f"Re-enrolled from CA 1 (fingerprint sha256 {FP_A}). Subject: CN=x, Fingerprint: {FP_B}")
    failed, anew = (2, "revoked", "Revoked after 3 failed checks"), (2, "added", f"Subject: CN=x, Fingerprint: {FP_B}")
    promoted = (2, "promoted", "Promoted to active")
    case("revoked, then re-enrolled from the same CA again", once_more(replaced(), failed, again), fp=FP_B)
    case("superseded, then re-enrolled from the same CA again",
         once_more(replaced(), (2, "superseded", f"Superseded by CA 4 (Fingerprint: {FP_C})"), again), fp=FP_B)
    case("re-enrolled, revoked, then added and promoted", once_more(replaced(), failed, anew, promoted), fp=FP_B)
    case("re-enrolled from a revoked CA, then added and promoted",
         once_more(replaced(before=[("revoked", "Revoked after 3 failed checks")]), anew, promoted), fp=FP_B)
    # Reinstating undoes no revocation from before the re-enrollment
    h = while_superseded(("revoked", policy)).add(2, "certificate_reenrolled", day(1), again[2])
    case("superseded, then revoked by policy, then re-enrolled, reinstated and promoted",
         once_more(h, (2, "reinstated", restored), promoted), fp=FP_B)
    h = replaced()
    i = next(i for i, e in enumerate(h.entries) if e["check_type"] == "certificate_reenrolled")
    case("re-enrolled from a CA whose id is not in ASCII digits",
         changed(copy.deepcopy(h), i, details=h.entries[i]["details"].replace("CA 1 ", "CA \u0661 ")), fp=FP_B)
    case("a re-enrollment that names the first 16 digits, before December 2026",
         changed(copy.deepcopy(h), i, details=h.entries[i]["details"].replace(FP_B, FP_B[:16] + "...")), fp=FP_B)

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

    # A check under the replaced CA's id after the reissue looked for the replaced certificate
    h = eligible_history(start=40)
    reenroll(h, 1, FP_A, 2, FP_B, day(2)).checks(1, 3, AS_OF - dt.timedelta(hours=1))
    case("re-enrolled: only the old certificate has passed since", copy.deepcopy(h), fp=FP_B)
    # A second enrollment under the same id doesn't inherit the first one's probation and checks
    h = eligible_history(start=40).added(1, day(2), FP_B)
    h.add(1, "certificate_promoted", day(2) + dt.timedelta(minutes=1), "Promoted to active").checks(1, 3, AS_OF - dt.timedelta(hours=1))
    case("the same id added twice", h, fp=FP_B)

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
    h = reverified(eligible_history(start=40), day(5)).checks(1, 6, AS_OF - dt.timedelta(hours=2))
    case("re-verified without having been revoked", h)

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

def _der(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + size + body

def make_ca(cn, permitted=(), excluded=(), serial=1, raw=None):
    """raw: the Name Constraints value itself, for what the library won't write."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(KEY.public_key())
         .serial_number(serial).not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
         .not_valid_after(dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
    if permitted or excluded:
        b = b.add_extension(x509.NameConstraints(list(permitted) or None, list(excluded) or None), critical=True)
    if raw is not None:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.30"), raw), critical=True)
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
        "rsa-3072-exponent-65539": policy_ca(_rsa_key(3072, e=65539), hashes.SHA256()),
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

CN = bytes.fromhex("0603550403")

def subject_vectors():
    """A certificate's subject as text, as a release's manifest gives it; null if it can't be written so."""
    attribute = lambda oid, tag, value: _der(0x30, oid, _der(tag, value))
    rdn = lambda *attributes: _der(0x31, *attributes)
    utf8 = lambda s: rdn(attribute(CN, 0x0C, s.encode()))
    oid = lambda h: _der(0x06, bytes.fromhex(h))
    names = {
        "a common name": [utf8("Example Root CA")],
        "several attributes": [rdn(attribute(oid("550406"), 0x13, b"US")), rdn(attribute(oid("55040a"), 0x0C, b"Example, Inc.")),
                               utf8("Example Root CA")],
        "every type with a name": [rdn(attribute(oid(h), 0x0C, b"x")) for h in (
            "550407", "550408", "55040b", "550404", "55042a", "55042b", "55040c", "0992268993f22c640119", "2a864886f70d010901")],
        "a type without a name": [rdn(attribute(oid("550405"), 0x13, b"1234"))],
        "a type under 2.999": [rdn(attribute(oid("883703"), 0x0C, b"x"))],
        "two attributes in one RDN": [rdn(attribute(CN, 0x0C, b"a"), attribute(oid("55040a"), 0x0C, b"b+c"))],
        "characters that are escaped": [utf8('a,b+c"d\\e<f>g;h=i#j')],
        "a number sign and spaces at the ends": [utf8("#a "), utf8(" b"), utf8("  ")],
        "one space": [utf8(" ")], "an empty value": [utf8("")], "no attributes": [],
        "text that looks like another attribute": [utf8("a, O=b")],
        "accents and characters outside the BMP": [utf8("Füchse 🦊 𠀋")],
        "a T61String": [rdn(attribute(CN, 0x14, b"F\xfcchse"))], "a BMPString": [rdn(attribute(CN, 0x1E, "Füchse".encode("utf-16-be")))],
        "a NumericString": [rdn(attribute(CN, 0x12, b"12 34"))], "an IA5String": [rdn(attribute(CN, 0x16, b"a@example.com"))],
        "a line break": [utf8("a\nb")], "a second certificate in the name": [utf8("a\n-----BEGIN CERTIFICATE-----\nMII")],
        "a carriage return": [utf8("a\rb")], "a null character": [utf8("a\0b")], "a next-line character": [utf8("a\x85b")],
        "a line separator": [utf8("a\u2028b")], "a delete character": [utf8("a\x7fb")],
        "a T61String with a control character": [rdn(attribute(CN, 0x14, b"a\x85b"))],
        "UTF-8 that is malformed": [rdn(attribute(CN, 0x0C, b"a\xffb"))], "a surrogate in UTF-8": [rdn(attribute(CN, 0x0C, b"\xed\xa0\x80"))],
        "a BMPString with surrogates": [rdn(attribute(CN, 0x1E, "🦊".encode("utf-16-be")))],
        "a BMPString cut short": [rdn(attribute(CN, 0x1E, b"\0a\0"))], "a UniversalString": [rdn(attribute(CN, 0x1C, b"\0\0\0a"))],
        "a value that is no string": [rdn(attribute(CN, 0x04, b"a"))],
    }
    placeholder = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Placeholder")])
    out = []
    for i, (name, rdns) in enumerate(names.items()):
        tbs = x509.load_pem_x509_certificate(make_ca("Placeholder", [DNS("example.com")], ALL_IP, serial=100 + i).encode()).tbs_certificate_bytes
        body = tbs[RU._tlv(tbs, 0)[2]:]
        assert body.count(placeholder.public_bytes()) == 2
        tbs = _der(0x30, body.replace(placeholder.public_bytes(), _der(0x30, *rdns)))
        der = _der(0x30, tbs, bytes.fromhex("300a06082a8648ce3d040303"),
                   _der(0x03, b"\0", KEY.sign(tbs, ec.ECDSA(hashes.SHA384(), deterministic_signing=True))))
        try:
            subject = RU.subject_text(der)
        except ValueError:
            subject = None
        out.append({"name": name, "pem": _pem(der), "subject": subject})
    return out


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
        # Every IP address excluded, or a range permitted, by an address with bits its mask leaves out
        "host-bits-excluded": make_ca("Host Bits", serial=11, raw=_der(
            0x30, _der(0xA0, _der(0x30, _der(0x82, b"example.com"))),
            _der(0xA1, _der(0x30, _der(0x87, bytes([10, 0, 0, 1, 0, 0, 0, 0]))), _der(0x30, _der(0x87, b"\x20" + bytes(31)))))),
        "host-bits-permitted": make_ca("Host Bits", serial=12, raw=_der(
            0x30, _der(0xA0, _der(0x30, _der(0x82, b"example.com")), _der(0x30, _der(0x87, bytes([192, 0, 2, 5, 255, 255, 255, 0])))))),
        "wildcard-excluded": make_ca("Wildcard", serial=13, raw=_der(
            0x30, _der(0xA0, _der(0x30, _der(0x82, b"example.com"))), _der(0xA1, _der(0x30, _der(0x82, b"*.example.com"))))),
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
    bundle_certs = [{"subject": RU.subject_text(der(certs[n])), "fingerprint_sha256": fps[n], "pem": certs[n],
                     **({"trust_purposes": p["trust_purposes"]} if i % 2 == 0 else {})}
                    for i, (n, p) in enumerate((p["name"], p) for p in profiles[:4])]
    bundle = RU.pem_bundle(bundle_certs)
    return {"certificates": [{"name": n, "pem": p} for n, p in certs.items()], "profiles": profiles,
            "subjects": subject_vectors(),
            "key_policy": key_policy_vectors(),
            "narrowing": narrowing,
            "pem_bundle": {"certificates": bundle_certs, "content_hash": hashlib.sha256(bundle.encode()).hexdigest()}}


# ---------------------------------------------------------------- names a certificate may issue for (rule 8)

def coverage_vectors():
    """Whether every DNS name and IP range a certificate permits has passed a check since the entry that
    named the certificate."""
    dns = lambda s: _der(0x82, s if isinstance(s, bytes) else s.encode())
    email = lambda s: _der(0x81, s.encode())
    ip = lambda n: _der(0x87, (lambda x: x.network_address.packed + x.netmask.packed)(ipaddress.ip_network(n)))
    names = lambda *ns: b"".join(_der(0x30, n) for n in ns)
    no_ip = names(ip("0.0.0.0/0"), ip("::/0"))
    nc = lambda permitted=b"", excluded=b"": _der(0x30, *([_der(0xA0, permitted)] if permitted else []),
                                                  *([_der(0xA1, excluded)] if excluded else []))
    certs, cases = [], []

    def ca(name, value=None, critical=True, rewrite=None):
        """rewrite: a change to the finished tbsCertificate, signed again."""
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Coverage CA")])
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(KEY.public_key())
             .serial_number(len(certs) + 1).not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
             .not_valid_after(dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
        if value is not None:
            b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.30"), value), critical=critical)
        cert = b.sign(KEY, hashes.SHA384(), ecdsa_deterministic=True)
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        if rewrite is not None:
            tbs = rewrite(cert.tbs_certificate_bytes)
            assert tbs != cert.tbs_certificate_bytes
            pem = _pem(_der(0x30, tbs, bytes.fromhex("300a06082a8648ce3d040303"),
                            _der(0x03, b"\0", KEY.sign(tbs, ec.ECDSA(hashes.SHA384(), deterministic_signing=True)))))
        certs.append({"name": name, "pem": pem})

    def case(cert, name=None, checks=("dns example.com",), before=()):
        """checks: "dns <target>", "whois <range>", either with a leading "failed ", or an identity event, any of
        them with "@<CA id>" (1 otherwise). before: those logged before the certificate was added."""
        entries = []
        for i, c in enumerate([*before, "certificate_added", *checks]):
            ok = not c.startswith("failed ")
            what, _, ca_id = c.removeprefix("failed ").partition("@")
            kind, _, target = what.partition(" ")
            entries.append({"ca_id": int(ca_id or 1), "check_type": kind, "target": target or "CN=Coverage CA",
                            "success": ok, "tree_position": 5 - len(before) + i})
        pem = next(c["pem"] for c in certs if c["name"] == cert)
        problem = RU.coverage_problem(RU_pem_der(pem), entries)
        cases.append({"name": name or cert, "certificate": cert, "entries": entries, "covered": problem is None,
                      "problem": problem})

    # Names and the checks that cover them
    ca("one name", nc(names(dns("example.com")), no_ip))
    case("one name")
    case("one name", "no checks", ())
    case("one name", "a check of another name", ("dns example.org",))
    case("one name", "a check of a name below it", ("dns www.example.com",))
    case("one name", "a check of the name above it", ("dns com",))
    case("one name", "a failed check", ("failed dns example.com",))
    case("one name", "a check of another type", ("whois example.com",))
    case("one name", "a check from before the certificate was reissued", ("dns example.com", "certificate_reenrolled"))
    case("one name", "a check from after the certificate was reissued", ("certificate_reenrolled", "dns example.com"))
    case("one name", "more names checked than permitted", ("dns example.org", "dns example.com"))
    case("one name", "a check from before the certificate was added", (), before=("dns example.com",))
    case("one name", "a check of the certificate it replaced, after the reissue",
         ("dns example.com", "certificate_reenrolled@2", "dns example.com"))
    case("one name", "a check of the reissued certificate", ("dns example.com", "certificate_reenrolled@2", "dns example.com@2"))
    case("one name", "checks in upper case don't count", ("dns Example.com",))
    unordered = copy.deepcopy(cases[-1])
    unordered["name"] = "entries out of order: the last identity entry is the one with the highest position"
    unordered["entries"] = [{**unordered["entries"][0], "check_type": k, "target": t, "tree_position": p} for k, t, p in (
        ("certificate_reenrolled", "CN=Coverage CA", 9), ("certificate_added", "CN=Coverage CA", 5), ("dns", "example.com", 7))]
    unordered["problem"] = RU.coverage_problem(RU_pem_der(certs[-1]["pem"]), unordered["entries"])
    unordered["covered"] = unordered["problem"] is None
    cases.append(unordered)
    ca("two names", nc(names(dns("example.com"), dns("example.org")), no_ip))
    case("two names", "one of two names checked")
    case("two names", "both names checked", ("dns example.com", "dns example.org"))
    ca("a name below a checked one", nc(names(dns("example.com"), dns("www.example.com")), no_ip))
    case("a name below a checked one")
    ca("leading dot", nc(names(dns(".example.com")), no_ip))
    case("leading dot")
    ca("both forms of a name", nc(names(dns(".example.com"), dns("example.com")), no_ip))
    case("both forms of a name")
    ca("upper case", nc(names(dns("Example.COM")), no_ip))
    case("upper case")
    ca("a leading wildcard", nc(names(dns("*.example.com")), no_ip))
    case("a leading wildcard")
    ca("a top-level domain", nc(names(dns("com")), no_ip))
    case("a top-level domain")

    # IP ranges
    ca("an IPv4 range", nc(names(dns("example.com"), ip("192.0.2.0/24")), names(ip("::/0"))))
    case("an IPv4 range", checks=("dns example.com", "whois 192.0.2.0/24"))
    case("an IPv4 range", "a range not checked")
    case("an IPv4 range", "a narrower range checked", ("dns example.com", "whois 192.0.2.0/25"))
    case("an IPv4 range", "a wider range checked", ("dns example.com", "whois 192.0.0.0/16"))
    case("an IPv4 range", "a range that can't be read", ("dns example.com", "whois 192.0.2.0/255.255.255.0"))
    case("an IPv4 range", "a range logged as a DNS check", ("dns example.com", "dns 192.0.2.0/24"))
    case("an IPv4 range", "a logged range with host bits set", ("dns example.com", "whois 192.0.2.7/24"))
    ca("an IPv4 range with host bits set", nc(names(dns("example.com"), _der(0x87, bytes([192, 0, 2, 7, 255, 255, 255, 0]))), names(ip("::/0"))))
    case("an IPv4 range with host bits set", checks=("dns example.com", "whois 192.0.2.0/24"))
    ca("two ranges", nc(names(dns("example.com"), ip("192.0.2.0/24"), ip("198.51.100.0/24")), names(ip("::/0"))))
    case("two ranges", "the first of two ranges not checked", ("dns example.com", "whois 198.51.100.0/24"))
    case("two ranges", "the second of two ranges not checked", ("dns example.com", "whois 192.0.2.0/24"))
    case("two ranges", "both ranges checked", ("dns example.com", "whois 192.0.2.0/24", "whois 198.51.100.0/24"))
    ca("an IPv6 range", nc(names(dns("example.com"), ip("2001:db8::/32")), names(ip("0.0.0.0/0"))))
    case("an IPv6 range", checks=("dns example.com", "whois 2001:db8::/32"))
    case("an IPv6 range", "the same range written another way", ("dns example.com", "whois 2001:DB8:0:0::/32"))
    ca("IP only, every DNS name excluded", nc(names(ip("192.0.2.0/24")), names(dns(""), ip("::/0"))))
    case("IP only, every DNS name excluded", checks=("whois 192.0.2.0/24",))
    ca("IP only, DNS names left open", nc(names(ip("192.0.2.0/24")), names(ip("::/0"))))
    case("IP only, DNS names left open", checks=("whois 192.0.2.0/24",))
    ca("IP only, one DNS name excluded", nc(names(ip("192.0.2.0/24")), names(dns("example.org"), ip("::/0"))))
    case("IP only, one DNS name excluded", checks=("whois 192.0.2.0/24",))
    ca("IP only, every email address excluded", nc(names(ip("192.0.2.0/24")), names(email(""), ip("::/0"))))
    case("IP only, every email address excluded", checks=("whois 192.0.2.0/24",))
    ca("a mask with holes", nc(names(dns("example.com"), _der(0x87, bytes([10, 0, 0, 0, 255, 0, 255, 0]))), no_ip))
    case("a mask with holes", checks=("dns example.com", "whois 10.0.0.0/8"))
    ca("an address without a mask", nc(names(dns("example.com"), _der(0x87, bytes([10, 0, 0, 1]))), no_ip))
    case("an address without a mask")

    # Email domains, which the check of the DNS name above them covers
    for text in ("example.com", ".example.com", "someone@mail.example.com", "example.org", "badexample.com", "",
                 "Mail.Example.COM", "a(b@example.com", "a@b@example.com", "a@example.com@", '"a b"@example.com', '"a"@example.com'):
        ca(f"email {text!r}", nc(names(dns("example.com"), email(text)), no_ip))
        case(f"email {text!r}")
    ca("email at the base of a .name", nc(names(dns(".example.com"), email("example.com")), no_ip))
    case("email at the base of a .name")
    ca("email below a .name", nc(names(dns(".example.com"), email(".example.com")), no_ip))
    case("email below a .name")

    # Constraints that don't limit the certificate to names that can be checked
    ca("no name constraints")
    case("no name constraints")
    ca("not critical", nc(names(dns("example.com")), no_ip), critical=False)
    case("not critical")
    ca("only exclusions", nc(b"", names(dns("example.org"))))
    case("only exclusions")
    ca("every DNS name permitted", nc(names(dns(""), dns("example.com")), no_ip))
    case("every DNS name permitted")
    ca("a permitted URI", nc(names(dns("example.com"), _der(0x86, b"example.org")), no_ip))
    case("a permitted URI")
    ca("a permitted directory name", nc(names(dns("example.com"), _der(0xA4, _der(0x30))), no_ip))
    case("a permitted directory name")
    ca("an excluded URI", nc(names(dns("example.com")), names(_der(0x86, b"example.org"))))
    case("an excluded URI")

    # Constraints that can't be read, or say something these don't support
    ca("minimum given as 0", nc(_der(0x30, dns("example.com"), bytes([0x80, 1, 0])), no_ip))
    case("minimum given as 0")
    ca("minimum 1", nc(_der(0x30, dns("example.com"), bytes([0x80, 1, 1])), no_ip))
    case("minimum 1")
    ca("a maximum", nc(_der(0x30, dns("example.com"), bytes([0x81, 1, 5])), no_ip))
    case("a maximum")
    ca("a name that isn't ASCII", nc(names(dns(b"ex\xe4mple.com")), no_ip))
    case("a name that isn't ASCII")
    ca("a dot at the end of a name", nc(names(dns("example.com.")), no_ip))
    case("a dot at the end of a name")
    ca("a dot at the end of an excluded name", nc(names(dns("example.com")), names(dns("www.example.com."))))
    case("a dot at the end of an excluded name")
    ca("an empty label", nc(names(dns("example.com"), dns("a..example.com")), no_ip))
    case("an empty label")
    ca("a space in a name", nc(names(dns("example.com ")), no_ip))
    case("a space in a name")
    ca("an email address with a space", nc(names(dns("example.com"), email("a b@example.com")), no_ip))
    case("an email address with a space")
    ca("an excluded URI that is an IP address", nc(names(dns("example.com")), names(_der(0x86, b"192.0.2.1"))))
    case("an excluded URI that is an IP address")
    for text in ("::ffff:192.0.2.1", "2001:db8::192.0.2.1", "2001:db8::1", "fe80::1%eth0", "192.0.2.01", "1.2.3", "example.org.",
                 "example.org:443", "host@example.org", ".example.org", "3com.example"):
        ca(f"an excluded URI {text!r}", nc(names(dns("example.com")), names(_der(0x86, text.encode()))))
        case(f"an excluded URI {text!r}")
    for text in ("a@b@example.org", '"a b"@example.org', "example.org.", "someone@example.org"):
        ca(f"an excluded email {text!r}", nc(names(dns("example.com")), names(email(text))))
        case(f"an excluded email {text!r}")
    ca("an at sign in a DNS name", nc(names(dns("a@example.com"), dns("example.com")), no_ip))
    case("an at sign in a DNS name")
    ca("an IPv4-mapped IPv6 range", nc(names(dns("example.com")), names(_der(0x87, bytes(10) + b"\xff\xff" + bytes(4) + b"\xff" * 16))))
    case("an IPv4-mapped IPv6 range")
    ca("excluded names before the permitted ones", _der(0x30, _der(0xA1, no_ip), _der(0xA0, names(dns("example.com")))))
    case("excluded names before the permitted ones")
    ca("trailing data", nc(names(dns("example.com")), no_ip) + b"\x05\x00")
    case("trailing data")
    ca("truncated", nc(names(dns("example.com")), no_ip)[:-3])
    case("truncated")
    ca("an empty list of permitted names", _der(0x30, _der(0xA0), _der(0xA1, no_ip)))
    case("an empty list of permitted names")
    ca("a constructed DNS name", nc(names(_der(0xA2, _der(0x16, b"example.com"))), no_ip))
    case("a constructed DNS name")
    ca("a DNS name with a universal tag", nc(names(_der(0x02, b"example.com")), no_ip))
    case("a DNS name with a universal tag")

    # Encodings that are BER and not DER, which strict parsers refuse and others read
    ca("a length not in its shortest form", nc(b"\x30\x81\x0d" + dns("example.com"), no_ip))
    case("a length not in its shortest form")
    ca("an indefinite length", nc(b"\x30\x80" + dns("example.com") + b"\0\0", no_ip))
    case("an indefinite length")
    ca("a list shorter than what it holds", _der(0x30, b"\xa0\x06\x30\x0d" + dns("example.com")))
    case("a list shorter than what it holds")
    ca("a minimum of 0 in two bytes of length", nc(_der(0x30, dns("example.com"), bytes([0x80, 0x81, 1, 0])), no_ip))
    case("a minimum of 0 in two bytes of length")
    ca("a minimum of 0 with a long tag", nc(_der(0x30, dns("example.com"), bytes([0x9F, 0, 1, 0])), no_ip))
    case("a minimum of 0 with a long tag")

    # Certificates that some parsers refuse, or read as having no extensions
    good = nc(names(dns("example.com")), no_ip)
    inner = lambda tbs: tbs[len(tbs) - RU._tlv(tbs, 0)[3] + RU._tlv(tbs, 0)[2]:]
    extension = _der(0x30, _der(0x06, bytes.fromhex("551d1e")), b"\x01\x01\xff", _der(0x04, good))

    def replace(old, new):
        return lambda tbs: _der(0x30, inner(tbs).replace(old, new, 1))

    def another(ext):
        def rewrite(tbs):
            body, block = inner(tbs), RU._children(tbs, RU._tlv(tbs, 0))[-1]
            head = body[:len(body) - (block[3] - block[1])]
            exts = RU._children(tbs, block)[0]
            return _der(0x30, head, _der(0xA3, _der(0x30, tbs[exts[2]:exts[3]], ext)))
        return rewrite
    v3 = bytes.fromhex("a003020102")
    ca("version 1", good, rewrite=replace(v3, b""))
    case("version 1")
    ca("version 2", good, rewrite=replace(v3, bytes.fromhex("a003020101")))
    case("version 2")
    ca("version 4", good, rewrite=replace(v3, bytes.fromhex("a003020103")))
    case("version 4")
    ca("a negative serial number", good, rewrite=lambda tbs: _der(0x30, v3, b"\x02\x01\xff", inner(tbs)[8:]))
    case("a negative serial number")
    ca("the extension twice", good, rewrite=another(extension.replace(b"example.com", b"example.org")))
    case("the extension twice", checks=("dns example.com", "dns example.org"))
    ca("critical given as 01", good, rewrite=replace(bytes.fromhex("551d1e0101ff"), bytes.fromhex("551d1e010101")))
    case("critical given as 01")
    ca("a critical subject key identifier", good, rewrite=another(
        _der(0x30, _der(0x06, bytes.fromhex("551d0e")), b"\x01\x01\xff", _der(0x04, _der(0x04, b"key")))))
    case("a critical subject key identifier")
    ca("an unknown element", _der(0x30, _der(0xA0, names(dns("example.com"))), _der(0xA2, names(dns("example.org")))))
    case("an unknown element")
    return {"certificates": certs, "cases": cases}


# ---------------------------------------------------------------- which check an evidence document is for

def evidence_binding_vectors():
    """Whether an evidence document is the evidence of a given log entry (the client and the monitor)."""
    fp = "ab" * 64
    entry = {"check_type": "dns", "target": "example.com", "checked_at": "2026-12-01T12:00:00.250Z"}
    doc = {"type": "openauthority-dns-evidence", "domain": "example.com",
           "expected_record": f"openauthority-ca-sha512={fp}", "captured_at": "2026-12-01T12:00:00.000Z"}
    changes = [
        ("the entry's evidence", {}), ("of another type", {"type": "openauthority-rdap-evidence"}),
        ("for another domain", {"domain": "example.org"}), ("for a name below it", {"domain": "www.example.com"}),
        ("without a domain", {"domain": None}), ("for another certificate", {"expected_record": "openauthority-ca-sha512=" + "cd" * 64}),
        ("captured an hour before", {"captured_at": "2026-12-01T11:00:00.250Z"}),
        ("captured more than an hour before", {"captured_at": "2026-12-01T11:00:00.249Z"}),
        ("captured a year before", {"captured_at": "2025-12-01T12:00:00.000Z"}),
        ("captured five minutes after", {"captured_at": "2026-12-01T12:05:00.250Z"}),
        ("captured more than five minutes after", {"captured_at": "2026-12-01T12:05:00.251Z"}),
        ("with a time without a zone", {"captured_at": "2026-12-01T12:00:00.000"}),
        ("with a time in another zone", {"captured_at": "2026-12-01T13:00:00+01:00"}),
        ("with a space in its time", {"captured_at": "2026-12-01 12:00:00Z"}),
        ("with a time without seconds", {"captured_at": "2026-12-01T12:00Z"}),
        ("with a week date", {"captured_at": "2026-W49-2T12:00:00Z"}),
        ("with a time without a fraction", {"captured_at": "2026-12-01T12:00:00Z"}),
        ("without a time", {"captured_at": None}), ("with a time that can't be read", {"captured_at": "yesterday"}),
    ]
    cases = [{"name": n, "document": {k: v for k, v in {**doc, **c}.items() if v is not None},
              "fingerprint_sha512": fp} for n, c in changes]
    cases.append({"name": "for a predecessor's certificate, where that is not compared",
                  "document": {**doc, "expected_record": "openauthority-ca-sha512=" + "cd" * 64}, "fingerprint_sha512": None})
    cases.append({"name": "with the fingerprint in upper case", "document": doc, "fingerprint_sha512": fp.upper()})
    for c in cases:
        c["problem"] = RU.evidence_binding_problem(c["document"], entry, c["fingerprint_sha512"])
    return {"entry": entry, "cases": cases}


# ---------------------------------------------------------------- TXT records

def txt_vectors():
    """Whether a TXT record (its RDATA) is the one a check expects: only ASCII white space in it is passed over."""
    prefix, fp = "openauthority-ca-sha512=", "ab" * 64
    strings = lambda *ss: b"".join(bytes([len(s)]) + s for s in (x if isinstance(x, bytes) else x.encode() for x in ss))
    split = lambda gap: strings(prefix + fp[:40], gap + fp[40:])
    cases = {
        "the record": strings(prefix + fp), "in two strings": strings(prefix + fp[:40], fp[40:]),
        "in upper case": strings(prefix + fp.upper()), "its name in upper case": strings(prefix.upper() + fp),
        "white space before it and in its name": strings(" openauthority-ca-sha512 = " + fp), "every ASCII white space": split(" \t\n\v\f\r"),
        "another fingerprint": strings(prefix + "cd" * 64), "cut short": strings(prefix + fp[:-2]),
        "with more after it": strings(prefix + fp, " v2"), "another record": strings("v=spf1 -all"),
        "a null character": split("\0"), "a file separator": split("\x1c"), "a next-line character": split("\x85"),
        "a no-break space": split("\u00a0"), "an ideographic space": split("\u3000"), "a zero-width space": split("\u200b"),
        "a byte order mark": split("\ufeff"), "a byte order mark at the start": strings("\ufeff" + prefix + fp),
        "a capital I with a dot in its name": strings("openauthor\u0130ty-ca-sha512=" + fp),
        "bytes that aren't UTF-8": strings(prefix.encode() + b"\xff" + fp.encode()), "empty": strings(""),
    }
    return {"expected_record": prefix + fp, "cases": [
        {"name": n, "rdata": r.hex(), "matches": M._txt_text(r) == prefix + fp} for n, r in cases.items()]}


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
    write("coverage.json", coverage_vectors())
    write("evidence-binding.json", evidence_binding_vectors())
    write("txt-records.json", txt_vectors())
    write("tlog-tiles.json", tlog_vectors())
    print("wrote", ", ".join(sorted(f for f in os.listdir(HERE) if f.endswith(".json"))))
