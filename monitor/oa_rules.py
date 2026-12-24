#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The service's rules, re-implemented for the monitor: status replay and release eligibility,
re-enrollment history, a certificate's IP scope and trust purposes, and name-constraint coverage.

Part of the OpenAuthority monitor (oa_monitor.py); shares no code with the service."""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional


# The one form of time the log uses. Parsers differ on what else they take.
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z")


def parse_iso(ts: str) -> datetime:
    if not isinstance(ts, str) or not _TIME.fullmatch(ts):
        raise ValueError(f"{ts!r} is not a time as the log writes it")
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


# The parameters every release uses (docs/PROTOCOL.md §9.2). A release states them too, but a verifier
# must not take them from it: weaker ones would let in a CA these rules keep out.
RELEASE_RULES = {"minSuccessfulVerifications": 28, "probationaryPeriodDays": 7, "verificationStalenessHours": 48}

STATUS_EVENTS = ("certificate_added", "certificate_promoted", "constraints_reevaluated",
                 "certificate_revoked", "certificate_expired", "certificate_reinstated",
                 "certificate_superseded", "certificate_reenrolled")


def replay_status(entries: list[dict]) -> str:
    """Over a re-enrolled CA's whole history, the predecessor's "superseded" is followed by the
    successor's "reenrolled", which carries the status on. A successor that was first enrolled on its
    own and then adopted by a re-enrollment: its status events before its "reenrolled" entry are
    replaced by the history it adopted, so they are skipped.

    Nothing but a successor's "reenrolled" leaves "superseded". A revocation is undone by a re-verification,
    which restarts probation, or, if the policy re-evaluation made it, by a reinstatement to at most the
    status it took away."""
    return replay(entries)[0]


def replay(entries: list[dict]) -> tuple[str, Optional[dict]]:
    """replay_status, and the latest entry that restarted probation (probation_restart)."""
    status, before_superseded, before_revoked, by_policy, restart = "none", "none", "none", False, None
    reenrolled_at = {e["ca_id"]: e["tree_position"] for e in entries
                     if e["check_type"] == "certificate_reenrolled" and e.get("ca_id") is not None}
    for e in entries:
        if e.get("ca_id") in reenrolled_at and e["tree_position"] < reenrolled_at[e["ca_id"]]:
            continue
        t, details = e["check_type"], e.get("details") or ""
        ended = {"certificate_revoked": "revoked", "certificate_expired": "expired"}.get(t)
        if status == "superseded":
            if t == "certificate_reenrolled":
                status = before_superseded
                if status == "probationary":
                    restart = e
            elif ended:
                before_superseded, by_policy = ended, False
        elif t == "certificate_superseded":
            if status in ("active", "probationary"):
                before_superseded, status = status, "superseded"
        elif t == "certificate_added":
            status = "probationary"
        elif t == "certificate_promoted" and status == "probationary":
            status = "active"
        elif t == "constraints_reevaluated" and status == "active":
            status = "probationary"
        elif ended:
            if status in ("active", "probationary"):
                before_revoked, by_policy = status, True
            by_policy = by_policy and details.startswith(POLICY_REVOCATION_PREFIX)
            status = ended
        elif t == "certificate_reinstated" and status == "revoked":
            m = re.search(r"Restored status: (active|probationary)", details)
            if m and details.startswith(REVERIFIED_PREFIX):
                status, restart = "probationary", e
            elif m and by_policy:
                status = "active" if m.group(1) == before_revoked == "active" else "probationary"
    return status, restart


REENROLLED_FROM = re.compile(r"^Re-enrolled from CA ([0-9]+) \(fingerprint sha256 ([0-9a-f]{64})\)")
# A reinstatement of a CA revoked for failed checks that passed them all again on re-upload. It
# restarts probation, as does a re-enrollment of a CA that was still probationary (probation_restart).
REVERIFIED_PREFIX = "Certificate reinstated after a new round of verification"
# A revocation by the policy re-evaluation, the only kind that a reinstatement without new checks undoes
POLICY_REVOCATION_PREFIX = "Certificate revoked on name constraint re-evaluation: "


def probation_restart(entries: list[dict]) -> Optional[dict]:
    """The latest entry that restarted probation, if any (entries in log order): a re-verification
    reinstatement, or a certificate_reenrolled entry for a CA that was still probationary. Probation's
    days and its successful checks both count from it."""
    return replay(entries)[1]


def history(by_ca: dict[int, list], ca_id: int) -> list[dict]:
    """A CA's entries, preceded by those of the CAs it was re-enrolled from."""
    out, seen, current = list(by_ca.get(ca_id, [])), {ca_id}, by_ca.get(ca_id, [])
    while True:
        m = next((REENROLLED_FROM.match(e.get("details") or "") for e in current
                  if e["check_type"] == "certificate_reenrolled"), None)
        prev = int(m.group(1)) if m else None
        if prev is None or prev in seen:
            break
        seen.add(prev)
        current = by_ca.get(prev, [])
        out += current
    return sorted(out, key=lambda e: e["tree_position"])


def history_ca_ids(ca_id: int, entries: list[dict]) -> set[int]:
    """The CA ids whose entries may appear in a release certificate's evidence."""
    ids = {ca_id}
    for e in sorted(entries, key=lambda e: -e["tree_position"]):
        m = REENROLLED_FROM.match(e.get("details") or "") if e["check_type"] == "certificate_reenrolled" else None
        if m and e["ca_id"] in ids:
            ids.add(int(m.group(1)))
    return ids


def identity_entry(entries: list[dict]) -> Optional[dict]:
    """The entry that names the CA's present certificate: the last certificate_added or certificate_reenrolled."""
    named = [e for e in entries if e["check_type"] in ("certificate_added", "certificate_reenrolled")]
    return max(named, key=lambda e: e["tree_position"], default=None)


# The certificate an identity entry names is the one at the end of its details: the CA chose the subject before it,
# which could name another
_NAMED = re.compile(r"Fingerprint: (?:([0-9a-f]{64})|([0-9a-f]{16})\.\.\.)(?:\. It was still probationary, so probation starts over)?\Z")
# Older entries can name only the first 16 digits
FULL_FINGERPRINTS_SINCE = datetime(2026, 12, 1, tzinfo=timezone.utc)


def names_fingerprint(entry: dict, fingerprint: str) -> bool:
    """Whether an identity entry names a certificate, by its SHA-256 fingerprint."""
    m = _NAMED.search(entry.get("details") or "")
    if m and m.group(2):
        return m.group(2) == fingerprint.lower()[:16] and parse_iso(entry["checked_at"]) < FULL_FINGERPRINTS_SINCE
    return bool(m) and m.group(1) == fingerprint.lower()


def reenrollment_problem(entries: list[dict], e: dict) -> Optional[str]:
    """Why the re-enrollment `e` can't hand on the history of the CA it says it replaced, or None. The certificate it
    names must be the one that CA had by the log (`entries`), and that CA must have been replaced once, by this one: a
    second successor would inherit the history without what happened to the first. And it must be the only re-enrollment
    of its CA, to which nothing had happened but that it was added: the replay skips what did."""
    if e["check_type"] != "certificate_reenrolled":
        return None
    new = e.get("ca_id")
    own = [x for x in entries if x.get("ca_id") == new and x is not e and x["check_type"] in STATUS_EVENTS]
    before = [x["check_type"] for x in own if x["tree_position"] < e["tree_position"]]
    after = {x["check_type"] for x in own if x["tree_position"] > e["tree_position"]}
    if before not in ([], ["certificate_added"]) or after & {"certificate_added", "certificate_reenrolled"}:
        return f"CA {new} was enrolled more than once, or re-enrolled with a history of its own"
    m = REENROLLED_FROM.match(e.get("details") or "")
    if not m:
        return "a re-enrollment that doesn't name the CA it replaced"
    old = int(m.group(1))
    of_old = [x for x in entries if x.get("ca_id") == old]
    had = identity_entry([x for x in of_old if x["tree_position"] < e["tree_position"]])
    if not had or not names_fingerprint(had, m.group(2)):
        return f"re-enrolled from another certificate than CA {old} had"
    superseded = [x for x in of_old if x["check_type"] == "certificate_superseded"]
    if len(superseded) != 1 or superseded[0]["tree_position"] > e["tree_position"] or \
            not (superseded[0].get("details") or "").startswith(f"Superseded by CA {new} "):
        return f"the log doesn't show CA {old} replaced once, by CA {new}"
    return None


def release_evidence(entries: list[dict]) -> list[dict]:
    """The entries of a CA's history that a release shows for it (docs/PROTOCOL.md §10.3): every status event,
    and the latest successful check of each target, passing over those logged after the identity entry under
    the id of a CA it replaced."""
    entries = sorted(entries, key=lambda e: e["tree_position"])
    identity = identity_entry(entries)
    latest = {(e["check_type"], e["target"]): e for e in entries if e["check_type"] in ("dns", "whois") and e["success"] and not (
        identity and e["tree_position"] > identity["tree_position"] and e["ca_id"] != identity["ca_id"])}
    return sorted([*(e for e in entries if e["check_type"] in STATUS_EVENTS), *latest.values()], key=lambda e: e["tree_position"])


def evaluate_eligibility(entries: list[dict], fingerprint: Optional[str], not_after: Optional[str],
                         as_of: datetime, rules: dict) -> tuple[bool, str]:
    """Independent reimplementation of the eligibility rules (docs/TRUST_STORE_RELEASES.md)."""
    entries = sorted(entries, key=lambda e: e["tree_position"])
    for e in entries:
        if not e.get("leaf_hash") or not e.get("nonce"):
            return False, "entry without leaf hash"
        try:
            parse_iso(e["checked_at"])
        except (KeyError, ValueError):
            return False, "entry without a readable time"
    added = next((e for e in entries if e["check_type"] == "certificate_added"), None)
    if not added:
        return False, "no certificate_added"
    # A second enrollment under the same id would inherit the first one's probation and checks
    enrolled = [e.get("ca_id") for e in entries if e["check_type"] == "certificate_added"]
    if len(set(enrolled)) != len(enrolled):
        return False, "a CA id was added twice"
    # The certificate is the one it was added, or last re-enrolled, as
    identity = identity_entry(entries)
    if fingerprint is not None:
        if not names_fingerprint(identity, fingerprint):
            return False, f"{identity['check_type']} names another certificate"
    unlinked = next(filter(None, (reenrollment_problem(entries, e) for e in entries)), None)
    if unlinked:
        return False, unlinked
    status = replay_status(entries)
    if status != "active":
        return False, f"log status is {status}"
    restart = probation_restart(entries)
    if as_of < parse_iso((restart or added)["checked_at"]) + timedelta(days=rules["probationaryPeriodDays"]):
        return False, "in probation since its restart" if restart else "in probation"
    ok = [e for e in entries if e["check_type"] in ("dns", "whois") and bool(e["success"])]
    counted = [e for e in ok if e["tree_position"] > restart["tree_position"]] if restart else ok
    if len(counted) < rules["minSuccessfulVerifications"]:
        return False, f"{len(counted)} successful checks" + (" since probation restarted" if restart else "")
    # Every target that has passed since the identity entry has passed recently, not just one of them. A check
    # under the id of a CA this one replaced looked for the replaced certificate
    current = {(e["check_type"], e["target"]): e for e in ok
               if e["tree_position"] > identity["tree_position"] and e.get("ca_id") == identity.get("ca_id")}
    if not current:
        return False, f"no successful check since {identity['check_type']}"
    stalest = min(current.values(), key=lambda e: parse_iso(e["checked_at"]))
    if as_of - parse_iso(stalest["checked_at"]) > timedelta(hours=rules["verificationStalenessHours"]):
        return False, f"last check of {stalest['check_type']} {stalest['target']} too old"
    if not_after is not None and not parse_iso(not_after) > as_of:
        return False, "expired"
    return True, ""


def self_signed_problem(der: bytes) -> Optional[str]:
    """Why a CA certificate is not a root that signed itself, or None (as assertSelfSignedRoot in
    src/certificate.ts): issuer and subject are the same name, the signature verifies with the
    certificate's own key, a Key Usage extension, if present, allows keyCertSign, and Basic Constraints
    say that it is a CA. The signature proves that whoever submitted the certificate holds the key it carries."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    try:
        cert = x509.load_der_x509_certificate(der)
        extensions = _extensions(der)
        fields = _children(der, _children(der, _tlv(der, 0))[0])
        issuer, subject = (fields[i + (fields[0][0] == 0xA0)] for i in (2, 4))
    except (ValueError, x509.InvalidVersion):
        return "it can't be parsed"
    if der[issuer[1]:issuer[3]] != der[subject[1]:subject[3]]:
        return "its issuer and subject differ"
    try:
        cert.verify_directly_issued_by(cert)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return "its signature does not verify with its own key"
    # A BIT STRING: tag, length, unused bits, then keyCertSign is bit 5
    _, usage = extensions.get(_OID_KEY_USAGE, (True, b"\x03\x02\x00\x04"))
    if len(usage) <= 3 or not usage[3] & 0x04:
        return "its Key Usage does not allow keyCertSign"
    # A SEQUENCE that starts with the BOOLEAN cA
    _, basic = extensions.get(_OID_BASIC_CONSTRAINTS, (True, b""))
    return None if basic[2:5] == b"\x01\x01\xff" else "its Basic Constraints don't say that it is a CA"


# CA key and signature algorithm policy (as src/certificates/key-policy.ts; docs/CA_POLICY.md):
# RSA of at least 3072 bits (a multiple of 8, exponent odd in [2^16+1, 2^31-1]) signing with
# SHA-256/384/512 as PKCS#1 v1.5 or PSS, or ECDSA P-384 signing with SHA-384. Algorithm identifiers
# must be exactly these encodings.
_SPKI_RSA = "300d06092a864886f70d0101010500"
_SPKI_P384 = "301006072a8648ce3d020106052b81040022"


def _pss(hash_oid: str, salt: str) -> str:
    return ("304106092a864886f70d01010a3034a00f300d0609608648016503040" + hash_oid + "0500a11c301a06092a864886f70d010108"
            "300d0609608648016503040" + hash_oid + "0500a2030201" + salt)


_RSA_SIGNATURES = frozenset({"300d06092a864886f70d01010b0500", "300d06092a864886f70d01010c0500",
                             "300d06092a864886f70d01010d0500", _pss("201", "20"), _pss("202", "30"), _pss("203", "40")})
_P384_SIGNATURES = frozenset({"300a06082a8648ce3d040303"})
_KEY_NAMES = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.10045.2.1": "ECDSA",
              "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.2.840.10040.4.1": "DSA"}
_CURVE_NAMES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}
_SIGNATURE_NAMES = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption", "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption", "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption", "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "1.2.840.10040.4.3": "dsa-with-SHA1", "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256"}
_BROKEN_SIGNATURES = frozenset({"1.2.840.113549.1.1.2", "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5",
                                "1.2.840.10045.4.1", "1.2.840.10040.4.3"})
MIN_RSA_BITS = 3072


def _tlv(b: bytes, i: int) -> tuple[int, int, int, int]:
    """(tag, start, content start, end) of the element at i, as DER writes it: a tag in one byte, and the
    shortest form of length."""
    tag, n = b[i], b[i + 1]
    j = i + 2
    if tag & 0x1F == 0x1F:
        raise ValueError("a tag of more than one byte")
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4:
            raise ValueError("bad length")
        if b[j] == 0 or (k == 1 and b[j] < 0x80):
            raise ValueError("a length not in its shortest form")
        n, j = int.from_bytes(b[j:j + k], "big"), j + k
    if j + n > len(b):
        raise ValueError("truncated")
    return tag, i, j, j + n


def _children(b: bytes, el: tuple[int, int, int, int]) -> list[tuple[int, int, int, int]]:
    out, i = [], el[2]
    while i < el[3]:
        out.append(_tlv(b, i))
        i = out[-1][3]
        if i > el[3]:
            raise ValueError("overruns its parent")
    return out


def _oid(b: bytes) -> str:
    if not b:
        raise ValueError("an empty object identifier")
    first, rest, v = b[0], [], 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            rest.append(v)
            v = 0
    return ".".join(map(str, [min(first // 40, 2), first - 40 * min(first // 40, 2), *rest]))


def _rsa_key_problem(key: bytes) -> Optional[str]:
    try:
        seq = _tlv(key, 0)
        if seq[3] != len(key):
            raise ValueError("trailing data")
        n, e = _children(key, seq)[:2]
    except (ValueError, IndexError):
        return "the RSA public key can't be parsed"
    modulus = int.from_bytes(key[n[2]:n[3]], "big")
    exponent = int.from_bytes(key[e[2]:e[3]], "big")
    bits = modulus.bit_length()
    if bits < MIN_RSA_BITS:
        return f"RSA keys must be at least {MIN_RSA_BITS} bits (this one is {bits})"
    if bits % 8:
        return f"RSA key sizes must be a multiple of 8 bits (this one is {bits})"
    if exponent % 2 == 0 or not 65537 <= exponent < 2 ** 31:
        return "the RSA public exponent must be odd and between 2^16+1 and 2^31-1"
    return None


def ca_key_policy_problem(der: bytes) -> Optional[str]:
    """Why a CA certificate's key or signature algorithm is not accepted, or None if it is."""
    try:
        cert = _tlv(der, 0)
        tbs, sig_alg = _children(der, cert)[:2]
        t = _children(der, tbs)
        i = 1 if t[0][0] == 0xA0 else 0
        tbs_sig = der[t[i + 1][1]:t[i + 1][3]]
        spki_alg, spki_key = _children(der, t[i + 5])[:2]
        key_oid = _oid(der[_children(der, spki_alg)[0][2]:_children(der, spki_alg)[0][3]])
        sig_oid_el = _children(der, sig_alg)[0]
        sig_oid = _oid(der[sig_oid_el[2]:sig_oid_el[3]])
        key = der[spki_key[2] + 1:spki_key[3]]   # BIT STRING: skip the unused-bits byte
    except (ValueError, IndexError):
        return "the certificate can't be parsed"
    key_alg = der[spki_alg[1]:spki_alg[3]].hex()
    if key_alg == _SPKI_RSA:
        problem = _rsa_key_problem(key)
        if problem:
            return problem
        allowed = _RSA_SIGNATURES
    elif key_alg == _SPKI_P384:
        if len(key) != 97 or key[0] != 4:
            return "ECDSA public keys must be uncompressed points"
        allowed = _P384_SIGNATURES
    else:
        name = _KEY_NAMES.get(key_oid, key_oid)
        if name in ("RSA", "RSA-PSS"):
            return "RSA keys must use the rsaEncryption algorithm identifier with NULL parameters"
        if name == "ECDSA":
            try:
                params = _children(der, spki_alg)[1:]
                curve = _oid(der[params[0][2]:params[0][3]]) if params and params[0][0] == 0x06 else "no named curve"
            except ValueError:
                curve = "no named curve"
            return f"ECDSA {_CURVE_NAMES.get(curve, curve)} keys are not accepted (use P-384)"
        return f"{name} keys are not accepted (use RSA of at least {MIN_RSA_BITS} bits or ECDSA P-384)"
    sig = der[sig_alg[1]:sig_alg[3]].hex()
    if sig in allowed:
        return None if sig == tbs_sig.hex() else "the certificate's inner and outer signature algorithms differ"
    name = _SIGNATURE_NAMES.get(sig_oid, sig_oid)
    if sig_oid in _BROKEN_SIGNATURES:
        return f"{name} signatures are not accepted"
    if allowed is _P384_SIGNATURES:
        return f"ECDSA P-384 keys must sign with ecdsa-with-SHA384 (this certificate uses {name})"
    if sig_oid == "1.2.840.113549.1.1.10":
        return "RSASSA-PSS must use SHA-256, SHA-384 or SHA-512, MGF1 with the same hash, and a salt as long as the hash"
    if sig_oid in ("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13"):
        return "RSA PKCS#1 v1.5 signature algorithms must have NULL parameters"
    return f"RSA keys must sign with SHA-256, SHA-384 or SHA-512 (this certificate uses {name})"


def certificate_scope_and_purposes(der: bytes) -> tuple[str, list[str]]:
    """Release format 4, from the certificate itself (as src/certificate.ts and src/trust/release.ts):
    ip_scope "permitted" (permitted IP ranges), "excluded" (none permitted, 0.0.0.0/0 and ::/0
    excluded) or "unconstrained"; trusted for TLS server and client, plus S/MIME only with
    permitted email constraints."""
    import ipaddress
    try:
        nc = name_constraints(der)
    except ValueError:   # unreadable: no constraints
        nc = {"permittedIP": [], "excludedIP": [], "permittedEmail": []}
    if nc["permittedIP"]:
        scope = "permitted"
    elif {ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")} <= set(nc["excludedIP"]):
        scope = "excluded"
    else:
        scope = "unconstrained"
    return scope, ["serverAuth", "clientAuth"] + (["emailProtection"] if nc["permittedEmail"] else [])


def _dns_set(c: str) -> tuple[str, bool]:
    c = c.lower().rstrip(".")
    return (c[1:], False) if c.startswith(".") else (c, True)


def dns_covers(outer: str, inner: str) -> bool:
    """Every name the dNSName constraint `inner` permits is permitted by `outer` (RFC 5280)."""
    (ob, oself), (ib, iself) = _dns_set(outer), _dns_set(inner)
    if ob == "":
        return True
    if ib == "":
        return False
    if ib == ob:
        return oself or not iself
    return ib.endswith("." + ob)


def email_covers(outer: str, inner: str) -> bool:
    """Every mailbox the rfc822Name constraint `inner` permits is permitted by `outer`."""
    o, i = outer.lower(), inner.lower()
    if o == i:
        return True
    if "@" in o:
        return False
    host = i.rsplit("@", 1)[1] if "@" in i else i
    if not o.startswith("."):
        return "@" in i and host == o
    domain = o[1:]
    if host.startswith("."):
        h = host[1:]
        return h == domain or h.endswith("." + domain)
    return host.endswith("." + domain)


def name_constraints(der: bytes) -> dict[str, list]:
    """A certificate's name constraints by side and type; all empty without the extension, ValueError if
    they can't be read."""
    _, permitted, excluded = _raw_name_constraints(der) or (True, [], [])
    out: dict[str, list] = {}
    for side, names in (("permitted", permitted), ("excluded", excluded)):
        out[side + "DNS"] = [v.decode("ascii") for tag, v in names if tag == _DNS]
        out[side + "IP"] = [_constraint_network(v) for tag, v in names if tag == _IP]
        out[side + "Email"] = [v.decode("ascii") for tag, v in names if tag == _EMAIL]
    return out


_OID_KEY_USAGE, _OID_BASIC_CONSTRAINTS, _OID_NAME_CONSTRAINTS = "2.5.29.15", "2.5.29.19", "2.5.29.30"
# Subject and authority key identifiers and authority information access, which RFC 5280 says are never critical
_NEVER_CRITICAL = ("2.5.29.14", "2.5.29.35", "1.3.6.1.5.5.7.1.1")
_EMAIL, _DNS, _URI, _IP = 1, 2, 6, 7   # GeneralName tags
# A name in a constraint: "example.com" or ".example.com", without a dot at the end, or a mailbox without
# quotes. Some X.509 parsers refuse the whole certificate for other forms (Go's crypto/x509, which the client
# uses), and no two agree on all of them.
_LABELS = r"[!-\-/-?A-~]+(?:\.[!-\-/-?A-~]+)*"
_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_CONSTRAINT_NAME = re.compile(rf"(?:\.?{_LABELS})?")
_MAILBOX = re.compile(rf"{_ATOM}(?:\.{_ATOM})*@{_LABELS}")
_ADDRESS_LIKE = re.compile(r".*:.*|[0-9.]+")


def _check_der(b: bytes, el: tuple[int, int, int, int]) -> None:
    """ValueError unless every element within `el` is DER as far as its tags and lengths go (_tlv)."""
    if el[0] & 0x20:
        for child in _children(b, el):
            _check_der(b, child)


def _extensions(der: bytes) -> dict[str, tuple[bool, bytes]]:
    """A certificate's extensions, as OID: (critical, value), read from its own bytes. ValueError if it doesn't have
    the form that every X.509 parser reads: one that some refuse would keep a whole release from them."""
    try:
        cert = _tlv(der, 0)
        if cert[3] != len(der):
            raise ValueError("trailing data")
        _check_der(der, cert)
        tbs, _, _ = _children(der, cert)
        fields = _children(der, tbs)
        version = der[fields[0][1]:fields[0][3]] if fields[0][0] == 0xA0 else b""
        if version in (b"", b"\xa0\x03\x02\x01\x01"):
            return {}   # versions 1 and 2 have no extensions, whatever is in their place
        if version != b"\xa0\x03\x02\x01\x02":
            raise ValueError("an unknown version")
        serial = der[fields[1][2]:fields[1][3]]
        if fields[1][0] != 0x02 or serial[0] & 0x80:
            raise ValueError("a negative serial number")
        out: dict[str, tuple[bool, bytes]] = {}
        for block in (el for el in fields if el[0] == 0xA3):
            for ext in _children(der, _children(der, block)[0]):
                parts = _children(der, ext)
                oid = _oid(der[parts[0][2]:parts[0][3]])
                flag = [der[p[1]:p[3]] for p in parts[1:-1]]
                if oid in out or parts[-1][0] != 0x04 or flag not in ([], [b"\x01\x01\x00"], [b"\x01\x01\xff"]):
                    raise ValueError("a malformed or repeated extension")
                critical = flag == [b"\x01\x01\xff"]
                if critical and oid in _NEVER_CRITICAL:
                    raise ValueError("an extension that can't be critical")
                out[oid] = critical, der[parts[-1][2]:parts[-1][3]]
    except (IndexError, RecursionError) as e:
        raise ValueError("malformed") from e
    return out


def subject_public_key_info(der: bytes) -> bytes:
    """The DER of a certificate's SubjectPublicKeyInfo. ValueError if there is none."""
    try:
        fields = _children(der, _children(der, _tlv(der, 0))[0])
        spki = fields[5 + (fields[0][0] == 0xA0)]
    except IndexError as e:
        raise ValueError("malformed") from e
    return der[spki[1]:spki[3]]


# The attribute types a subject's text gives by name; others by their OID
_ATTRIBUTE_NAMES = {"2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
                    "2.5.4.4": "SN", "2.5.4.42": "G", "2.5.4.43": "I", "2.5.4.12": "T", "0.9.2342.19200300.100.1.25": "DC",
                    "1.2.840.113549.1.9.1": "E"}
_STRING_ENCODINGS = {0x0C: "utf-8", 0x12: "ascii", 0x13: "ascii", 0x14: "latin-1", 0x16: "ascii", 0x1E: "utf-16-be"}
# A line break in a subject could start another certificate in a PEM bundle, where it stands in a comment line
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _long_oid(b: bytes) -> str:
    """An object identifier, whose first arcs may take more than one byte."""
    arcs, v = [], 0
    for x in b:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            arcs.append(v)
            v = 0
    if not arcs or v:
        raise ValueError("a malformed object identifier")
    top = min(arcs[0] // 40, 2)
    return ".".join(map(str, [top, arcs[0] - 40 * top, *arcs[1:]]))


def subject_text(der: bytes) -> str:
    """A certificate's subject as a release's manifest gives it (docs/PROTOCOL.md §10.2). ValueError if it can't
    be written so, or has a control character."""
    try:
        fields = _children(der, _children(der, _tlv(der, 0))[0])
        rdns = []
        for rdn in _children(der, fields[4 + (fields[0][0] == 0xA0)]):
            attributes = []
            for attribute in _children(der, rdn):
                kind, value = _children(der, attribute)
                raw = der[value[2]:value[3]]
                text = raw.decode(_STRING_ENCODINGS[value[0]])
                if _CONTROL.search(text) or (value[0] == 0x1E and any(ord(c) > 0xFFFF for c in text)):
                    raise ValueError("a control character")
                name = _long_oid(der[kind[2]:kind[3]])
                escaped = re.sub(r'[,+"\\<>;]|^[ #]| \Z', lambda m: "\\" + m.group(), text)
                attributes.append(f"{_ATTRIBUTE_NAMES.get(name, name)}={escaped}")
            rdns.append("+".join(attributes))
    except (IndexError, KeyError) as e:
        raise ValueError("malformed") from e
    return ", ".join(rdns)


def certificate_not_after(der: bytes) -> datetime:
    """When a certificate expires. ValueError if it can't be read."""
    from cryptography import x509
    try:
        return x509.load_der_x509_certificate(der).not_valid_after_utc
    except x509.InvalidVersion as e:
        raise ValueError("an unknown version") from e


def is_plain_pem(pem: str, der: bytes) -> bool:
    """Whether a text is this one certificate in one PEM block, in lines of 64 characters, with nothing beside it
    but a line break at its end. PEM readers differ on what else they take."""
    b64 = base64.b64encode(der).decode()
    lines = ["-----BEGIN CERTIFICATE-----", *(b64[i:i + 64] for i in range(0, len(b64), 64)), "-----END CERTIFICATE-----"]
    return pem.removesuffix("\n") == "\n".join(lines)


def _raw_name_constraints(der: bytes) -> Optional[tuple[bool, list, list]]:
    """(critical, permitted, excluded) from the certificate's own bytes, each name as (GeneralName tag,
    content), or None without the extension. ValueError if any of it can't be read: a constraint that
    isn't understood must never be passed over."""
    ext = _extensions(der).get(_OID_NAME_CONSTRAINTS)
    if ext is None:
        return None
    critical, value = ext
    try:
        root = _tlv(value, 0)
        if root[0] != 0x30 or root[3] != len(value):
            raise ValueError("malformed")
        lists: dict[int, list] = {}
        for trees in _children(value, root):
            if trees[0] not in (0xA0, 0xA1) or trees[0] <= max(lists, default=0):   # in this order, once each
                raise ValueError("unexpected element")
            names = lists[trees[0]] = []
            for subtree in _children(value, trees):
                base, *rest = _children(value, subtree) if subtree[0] == 0x30 else [None]
                # RFC 5280 §4.2.1.10: minimum is 0 and maximum absent
                if base is None or not _is_general_name(base[0]) or any(value[r[1]:r[3]] != b"\x80\x01\x00" for r in rest):
                    raise ValueError("unsupported subtree")
                names.append((base[0] & 0x1F, value[base[2]:base[3]]))
                _check_constraint_value(*names[-1])
            if not names:
                raise ValueError("empty subtrees")
    except IndexError as e:
        raise ValueError("truncated") from e
    return critical, lists.get(0xA0, []), lists.get(0xA1, [])


def _is_general_name(tag: int) -> bool:
    """A GeneralName's tag: context-specific, in one byte, and primitive for the types read here."""
    return tag & 0xC0 == 0x80 and not (tag & 0x20 and tag & 0x1F in (_EMAIL, _DNS, _URI, _IP))


def _check_constraint_value(tag: int, b: bytes) -> None:
    """ValueError unless a name in a constraint, permitted or excluded, has a form every parser reads."""
    if tag == _IP:
        _constraint_network(b)
    elif tag in (_EMAIL, _DNS, _URI):
        s = b.decode("ascii")
        if not (_MAILBOX if tag == _EMAIL and "@" in s else _CONSTRAINT_NAME).fullmatch(s):
            raise ValueError("malformed name")
        if tag == _URI and _ADDRESS_LIKE.fullmatch(s):
            raise ValueError("a URI constraint on an IP address")


def _constraint_network(b: bytes):
    """The IP range of an iPAddress constraint (address and mask); ValueError if the mask has holes."""
    import ipaddress
    if len(b) not in (8, 32):
        raise ValueError("bad length")
    half, bits = len(b) // 2, len(b) * 4
    mask = int.from_bytes(b[half:], "big")
    holes = mask ^ ((1 << bits) - 1)
    if holes & (holes + 1):
        raise ValueError("bad mask")
    if half == 16 and b[:12] == bytes(10) + b"\xff\xff":
        raise ValueError("an IPv4-mapped address")
    return ipaddress.ip_network((b[:half], bits - holes.bit_length()), strict=False)


def checked_domain(constraint: str) -> str:
    """The domain whose TXT record is checked for a dNSName constraint: it speaks for everything below it."""
    return re.sub(r"^\*?\.?", "", constraint).strip().lower().removesuffix(".")


def _email_domain_covered(email: str, domains: list[str]) -> bool:
    """Every mailbox the rfc822Name constraint permits is within one of the dNSName constraints."""
    host = email.lower().removesuffix(".").rpartition("@")[2]
    below = "@" not in email and host.startswith(".")   # ".host": mailboxes at subdomains of host only
    host = host[1:] if below else host
    return bool(host) and any(host.endswith("." + base) or (host == base and (oself or below))
                              for base, oself in map(_dns_set, domains))


def coverage_problem(der: bytes, entries: list[dict]) -> Optional[str]:
    """Rule 8 (docs/PROTOCOL.md §9.2): why the certificate may issue for a DNS name or IP range that has not
    passed a check since the entry that named the certificate, or None. `entries` is the CA's history, or a
    release's evidence. That each check is recent enough is rule 5's business."""
    import ipaddress
    try:
        nc = _raw_name_constraints(der)
        if nc is None:
            return "it has no Name Constraints"
        critical, permitted, excluded = nc
        domains = [v.decode("ascii") for tag, v in permitted if tag == _DNS]
        emails = [v.decode("ascii") for tag, v in permitted if tag == _EMAIL]
        ranges = [_constraint_network(v) for tag, v in permitted if tag == _IP]
    except ValueError:
        return "its Name Constraints can't be read"
    if not critical:
        return "its Name Constraints are not critical"
    if any(tag not in (_EMAIL, _DNS, _IP) for tag, _ in permitted):
        return "it permits names of a type that can't be checked"
    if not domains and not ranges:
        return "it permits no DNS names or IP ranges"
    if "" in map(checked_domain, domains) or (not domains and (_DNS, b"") not in excluded):
        return "it permits every DNS name"
    for email in emails:
        if not _email_domain_covered(email, domains):
            return f"permitted email {email} is not within a permitted DNS name"
    identity = identity_entry(entries)
    # (a check under the id of a CA this one replaced looked for the replaced certificate)
    passed = [e for e in entries if e["success"] and isinstance(e["target"], str) and (identity is None or (
        e["tree_position"] > identity["tree_position"] and e.get("ca_id") == identity.get("ca_id")))]
    checked = {e["target"] for e in passed if e["check_type"] == "dns"}
    for name in domains:
        if checked_domain(name) not in checked:
            return f"permitted DNS name {name} has not passed a check"
    checked_ranges = set()
    for e in passed:
        if e["check_type"] == "whois" and re.fullmatch(r"[0-9a-fA-F:.]+/[0-9]+", e["target"]):
            try:
                checked_ranges.add(ipaddress.ip_network(e["target"], strict=False))
            except ValueError:
                pass
    for net in ranges:
        if net not in checked_ranges:
            return f"permitted IP range {net} has not passed a check"
    return None


# How far the service's clocks may disagree: an entry is written before the checkpoint that covers it, and
# after the one before, and says so.
CLOCK_SKEW = timedelta(minutes=5)

# How far a check's evidence may be from its log entry. A round of checks is logged together, once its last
# name is done, so evidence can be a while older than its entry; it is never newer, clocks aside.
EVIDENCE_MAX_AGE = timedelta(hours=1)


def evidence_binding_problem(doc: dict, entry: dict, fingerprint_sha512: Optional[str]) -> Optional[str]:
    """Why an evidence document is not the evidence of this log entry (docs/PROTOCOL.md §8), or None. Signatures
    in it only show that something was signed: not that it answers this check's question, or answered it then.
    Without a fingerprint, the certificate it was looked for is not compared."""
    if entry["check_type"] == "dns":
        kind, subject, expected = "openauthority-dns-evidence", doc.get("domain"), doc.get("expected_record")
        wanted = f"openauthority-ca-sha512={fingerprint_sha512}"
    else:
        kind, subject, expected = "openauthority-rdap-evidence", doc.get("range"), doc.get("expected_hash")
        wanted = f"{fingerprint_sha512}"
    if doc.get("type") != kind or subject != entry["target"]:
        return "is for a different check"
    if fingerprint_sha512 and expected != wanted.lower():
        return "expects another certificate"
    try:
        age = parse_iso(entry["checked_at"]) - parse_iso(doc["captured_at"])
    except (KeyError, ValueError):
        return "was not captured when the check was logged"
    if not -CLOCK_SKEW <= age <= EVIDENCE_MAX_AGE:
        return "was not captured when the check was logged"
    return None


# Every check names its evidence, since November 2026; an entry's own time is held to its checkpoint's.
EVIDENCE_SINCE = datetime(2026, 12, 1, tzinfo=timezone.utc)
# Every evidence document of a DNS check says which links of its chain are weak, since December 2026.
WEAK_LINKS_SINCE = datetime(2026, 12, 9, tzinfo=timezone.utc)


def legacy_evidence(doc: dict) -> bool:
    """Whether a DNS check's evidence is from before weak links were recorded, which counted a weak zone as
    proven. Newer evidence that leaves them out gets no such benefit."""
    return parse_iso(doc["captured_at"]) < WEAK_LINKS_SINCE and (doc.get("dnssec") or {}).get("weak_links") is None


def no_space(text: str) -> str:
    """Text without ASCII white space, and no other left out: the service compares records this way."""
    return re.sub(r"[ \t\n\v\f\r]+", "", text)


def read_json(raw: bytes) -> Any:
    """JSON. ValueError if it is malformed, or an object in it has a key twice (parsers differ on which one
    counts)."""
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("a key twice in one object")
        return dict(pairs)
    try:
        return json.loads(raw, object_pairs_hook=unique)
    except RecursionError as e:
        raise ValueError("nested too deeply") from e


def read_evidence(raw: bytes) -> dict:
    """An evidence document. ValueError if it isn't a JSON object, or has a key twice."""
    doc = read_json(raw)
    if not isinstance(doc, dict):
        raise ValueError("not an object")
    return doc


def rdap_covers(response: object, target: str) -> bool:
    """Whether an RDAP response is for a network that holds every address of `target`."""
    import ipaddress
    try:
        net = ipaddress.ip_network(target, strict=False)
        start, end = (ipaddress.ip_address(str(response[k])) for k in ("startAddress", "endAddress"))
        return start <= net[0] and net[-1] <= end
    except (ValueError, KeyError, TypeError):   # (comparing IPv4 with IPv6 is a TypeError)
        return False


def evidence_names(domain: str) -> tuple[str, str]:
    """The names a DNS check asks for `domain`'s record at. An answer for any other name says nothing about it."""
    return f"_openauthority.{domain}", domain


def constraint_broadenings(prev: dict, nxt: dict) -> list[str]:
    """Why `nxt` grants more than `prev` (as src/certificate.ts constraintBroadenings), or []."""
    ip_covers = lambda o, i: o.version == i.version and i.subnet_of(o)
    out = []
    for kind, key, covers in (("DNS name", "DNS", dns_covers), ("IP range", "IP", ip_covers), ("email", "Email", email_covers)):
        pp, np_ = prev["permitted" + key], nxt["permitted" + key]
        if pp:
            if not np_:
                out.append(f"no {kind} is permitted any more")
            out += [f"permitted {kind} {n} was not permitted before" for n in np_ if not any(covers(p, n) for p in pp)]
        out += [f"excluded {kind} {p} is no longer excluded" for p in prev["excluded" + key]
                if not any(covers(n, p) for n in nxt["excluded" + key])]
    return out


def pem_bundle(certs: list[dict]) -> str:
    """The PEM bundle a release's contentHash covers (as src/trust/release.ts buildPemBundle): each certificate,
    by fingerprint, after its Subject, Fingerprint and (release format 4) Trust lines."""
    parts = []
    for c in sorted(certs, key=lambda c: c["fingerprint_sha256"]):
        trust = f"# Trust: {', '.join(c['trust_purposes'])} (never code signing)\n" if "trust_purposes" in c else ""
        # (a subject with a control character is refused; if one got here, it must not start another PEM block)
        parts.append(f"# Subject: {_CONTROL.sub(' ', c['subject'])}\n# Fingerprint: {c['fingerprint_sha256']}\n{trust}{c['pem']}")
    return "\n\n".join(parts)
