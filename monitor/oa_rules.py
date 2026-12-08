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

import re
from datetime import datetime, timedelta
from typing import Optional


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


STATUS_EVENTS = ("certificate_added", "certificate_promoted", "constraints_reevaluated",
                 "certificate_revoked", "certificate_expired", "certificate_reinstated",
                 "certificate_superseded", "certificate_reenrolled")


def replay_status(entries: list[dict]) -> str:
    """Over a re-enrolled CA's whole history, the predecessor's "superseded" is followed by the
    successor's "reenrolled", which carries the status on. A successor that was first enrolled on its
    own and then adopted by a re-enrollment: its status events before its "reenrolled" entry are
    replaced by the history it adopted, so they are skipped."""
    return replay(entries)[0]


def replay(entries: list[dict]) -> tuple[str, Optional[dict]]:
    """replay_status, and the latest entry that restarted probation (probation_restart)."""
    status, before_superseded, restart = "none", "none", None
    reenrolled_at = {e["ca_id"]: e["tree_position"] for e in entries
                     if e["check_type"] == "certificate_reenrolled" and e.get("ca_id") is not None}
    for e in entries:
        if e.get("ca_id") in reenrolled_at and e["tree_position"] < reenrolled_at[e["ca_id"]]:
            continue
        t = e["check_type"]
        if t == "certificate_superseded":
            if status in ("active", "probationary"):
                before_superseded, status = status, "superseded"
        elif t == "certificate_reenrolled":
            if status == "superseded":
                status = before_superseded
                if status == "probationary":
                    restart = e
        elif t == "certificate_added":
            status = "probationary"
        elif t == "certificate_promoted" and status not in ("revoked", "expired"):
            status = "active"
        elif t == "constraints_reevaluated" and status not in ("revoked", "expired"):
            status = "probationary"
        elif t == "certificate_revoked":
            status = "revoked"
        elif t == "certificate_expired":
            status = "expired"
        elif t == "certificate_reinstated":
            m = re.search(r"Restored status: (active|probationary)", e.get("details") or "")
            if status == "revoked" and m:
                status = m.group(1)
            if (e.get("details") or "").startswith(REVERIFIED_PREFIX):
                restart = e
    return status, restart


REENROLLED_FROM = re.compile(r"^Re-enrolled from CA (\d+) \(fingerprint sha256 ([0-9a-f]{64})\)")
# A reinstatement of a CA revoked for failed checks that passed them all again on re-upload. It
# restarts probation, as does a re-enrollment of a CA that was still probationary (probation_restart).
REVERIFIED_PREFIX = "Certificate reinstated after a new round of verification"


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


def evaluate_eligibility(entries: list[dict], fingerprint: Optional[str], not_after: Optional[str],
                         as_of: datetime, rules: dict) -> tuple[bool, str]:
    """Independent reimplementation of the eligibility rules (docs/TRUST_STORE_RELEASES.md)."""
    entries = sorted(entries, key=lambda e: e["tree_position"])
    for e in entries:
        if not e.get("leaf_hash") or not e.get("nonce"):
            return False, "entry without leaf hash"
    added = next((e for e in entries if e["check_type"] == "certificate_added"), None)
    if not added:
        return False, "no certificate_added"
    # The certificate is the one it was added, or last re-enrolled, as
    identity = [e for e in entries if e["check_type"] in ("certificate_added", "certificate_reenrolled")][-1]
    if fingerprint is not None:
        d, fp = (identity.get("details") or "").lower(), fingerprint.lower()
        if f"fingerprint: {fp}" not in d and f"fingerprint: {fp[:16]}..." not in d:
            return False, f"{identity['check_type']} names another certificate"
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
    # Every target that has passed since the identity entry has passed recently, not just one of them
    current = {(e["check_type"], e["target"]): e for e in ok if e["tree_position"] > identity["tree_position"]}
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
    certificate's own key, and a Key Usage extension, if present, allows keyCertSign. The signature
    proves that whoever submitted the certificate holds the key it carries."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    try:
        cert = x509.load_der_x509_certificate(der)
    except (ValueError, x509.InvalidVersion):
        return "it can't be parsed"
    if cert.issuer.public_bytes() != cert.subject.public_bytes():
        return "its issuer and subject differ"
    try:
        cert.verify_directly_issued_by(cert)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return "its signature does not verify with its own key"
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return None
    return None if ku.key_cert_sign else "its Key Usage does not allow keyCertSign"


# CA key and signature algorithm policy (as src/certificates/key-policy.ts; docs/CA_POLICY.md):
# RSA of at least 3072 bits (a multiple of 8, exponent odd in [2^16+1, 2^256-1]) signing with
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
    """(tag, start, content start, end) of the DER element at i."""
    tag, n = b[i], b[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4:
            raise ValueError("bad length")
        n, j = int.from_bytes(b[j:j + k], "big"), j + k
    if j + n > len(b):
        raise ValueError("truncated")
    return tag, i, j, j + n


def _children(b: bytes, el: tuple[int, int, int, int]) -> list[tuple[int, int, int, int]]:
    out, i = [], el[2]
    while i < el[3]:
        out.append(_tlv(b, i))
        i = out[-1][3]
    return out


def _oid(b: bytes) -> str:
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
    if exponent % 2 == 0 or not 65537 <= exponent < 2 ** 256:
        return "the RSA public exponent must be odd and between 2^16+1 and 2^256-1"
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
            params = _children(der, spki_alg)[1:]
            curve = _oid(der[params[0][2]:params[0][3]]) if params and params[0][0] == 0x06 else "no named curve"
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
    from cryptography import x509
    try:
        nc = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.NameConstraints).value
        permitted, excluded = list(nc.permitted_subtrees or []), list(nc.excluded_subtrees or [])
    except (ValueError, x509.InvalidVersion, x509.ExtensionNotFound):   # unreadable: no constraints
        permitted, excluded = [], []
    ips = lambda names: {n.value for n in names if isinstance(n, x509.IPAddress)}
    if ips(permitted):
        scope = "permitted"
    elif {ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")} <= ips(excluded):
        scope = "excluded"
    else:
        scope = "unconstrained"
    email = any(isinstance(n, x509.RFC822Name) for n in permitted)
    return scope, ["serverAuth", "clientAuth"] + (["emailProtection"] if email else [])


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
    import ipaddress
    from cryptography import x509
    try:
        nc = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.NameConstraints).value
        lists = {"permitted": list(nc.permitted_subtrees or []), "excluded": list(nc.excluded_subtrees or [])}
    except (ValueError, x509.InvalidVersion, x509.ExtensionNotFound):   # unreadable: no constraints
        lists = {"permitted": [], "excluded": []}
    out: dict[str, list] = {}
    for side, names in lists.items():
        out[side + "DNS"] = [n.value for n in names if isinstance(n, x509.DNSName)]
        out[side + "IP"] = [ipaddress.ip_network(n.value) for n in names if isinstance(n, x509.IPAddress)]
        out[side + "Email"] = [n.value for n in names if isinstance(n, x509.RFC822Name)]
    return out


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
        parts.append(f"# Subject: {c['subject']}\n# Fingerprint: {c['fingerprint_sha256']}\n{trust}{c['pem']}")
    return "\n\n".join(parts)
