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
"""DNS wire parsing and DNSSEC validation (RFC 4033-4035, RFC 6840, RFC 8624), for the monitor.

Part of the OpenAuthority monitor (oa_monitor.py); shares no code with the service."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from oa_http import FetchError


_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def lower(name: str) -> str:
    """A DNS name in lower case: the ASCII letters only (RFC 4343). Its other octets stand as Latin-1."""
    return name.translate(_LOWER)


def _dns_name(data: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    """Read a (possibly compressed) DNS name; returns (name, offset after it)."""
    labels, end = [], None
    while True:
        if off >= len(data) or depth > 20:
            raise ValueError("bad name")
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            # A pointer always ends the name (it may follow some labels)
            if off + 1 >= len(data):
                raise ValueError("bad name")
            ptr = ((n & 0x3F) << 8) | data[off + 1]
            end = off + 2
            name, _ = _dns_name(data, ptr, depth + 1)
            labels.append(name)
            off = None
            break
        if n & 0xC0 or off + 1 + n > len(data):
            raise ValueError("bad name")
        labels.append(data[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n
    return ".".join(l for l in labels if l), (end if end is not None else off)


def parse_dns_txt(data: bytes) -> dict:
    """Minimal independent DNS response parser: question, TXT answers, AD bit, RRSIG count."""
    if len(data) < 12:
        raise ValueError("short")
    flags = (data[2] << 8) | data[3]
    qd, an = (data[4] << 8) | data[5], (data[6] << 8) | data[7]
    off, questions = 12, []
    for _ in range(qd):
        name, off = _dns_name(data, off)
        questions.append(lower(name))
        off += 4
    txt, sigs = [], 0
    for _ in range(an):
        _, off = _dns_name(data, off)
        if off + 10 > len(data):
            raise ValueError("truncated record")
        rtype = (data[off] << 8) | data[off + 1]
        rdlen = (data[off + 8] << 8) | data[off + 9]
        rd = data[off + 10: off + 10 + rdlen]
        if len(rd) != rdlen:
            raise ValueError("truncated RDATA")
        off += 10 + rdlen
        if rtype == 46:
            sigs += 1
        elif rtype == 16:
            parts, i = [], 0
            while i < len(rd):
                if i + 1 + rd[i] > len(rd):
                    raise ValueError("truncated TXT string")
                parts.append(rd[i + 1: i + 1 + rd[i]])
                i += 1 + rd[i]
            txt.append(b"".join(parts).decode("utf-8", "replace"))
    return {"is_response": bool(flags & 0x8000), "ad": bool(flags & 0x20), "questions": questions,
            "txt": txt, "rrsigs": sigs}


# ======================================================================
# DNSSEC validation (RFC 4033-4035, RFC 6840, RFC 8624)
# ======================================================================
#
# A DNS check's evidence holds each resolver's raw TXT answer and, when the
# answer was signed, the DNSKEY and DS answers for every name up to the root
# as they were at check time. Here the signed TXT answer is validated from the
# IANA root trust anchor down, as of the time the check ran, with no trust in
# any resolver or in the operator. Implemented from the RFCs; it shares no
# code with the service.

# IANA root zone KSKs, as DS records (key tag, algorithm, digest type, digest).
# KSK-2017 and KSK-2024; https://data.iana.org/root-anchors/root-anchors.xml
ROOT_TRUST_ANCHORS = (
    (20326, 8, 2, "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d"),
    (38696, 8, 2, "683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16"),
)

T_NS, T_SOA, T_TXT, T_DNAME, T_OPT, T_DS, T_RRSIG, T_NSEC, T_DNSKEY, T_NSEC3 = 2, 6, 16, 39, 41, 43, 46, 47, 48, 50
# The signature algorithms checked here, and those that the service can check: all of them but Ed448
ALGORITHMS = frozenset({5, 7, 8, 10, 13, 14, 15, 16})
SERVICE_ALGORITHMS = ALGORITHMS - {16}
DS_DIGESTS = frozenset({1, 2, 4})
DNSKEY_ZONE, DNSKEY_REVOKE = 0x0100, 0x0080
# NSEC3 records with more hash iterations than this prove nothing here (RFC 9276 §3.2 has them at 0)
NSEC3_MAX_ITERATIONS = 100
# The label a CA's record stands at, below the domain that the check is for
RECORD_LABEL = "_openauthority"


class DnssecError(Exception):
    pass


@dataclass
class RR:
    name: str        # lower case, no trailing dot; "" is the root
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes
    msg: bytes       # the whole message, for names inside RDATA
    rdata_off: int


def dns_rrs(data: bytes) -> list[RR]:
    """Every resource record in a DNS response (answer, authority, additional), except OPT."""
    if len(data) < 12:
        raise ValueError("short")
    qd, counts = (data[4] << 8) | data[5], [(data[i] << 8) | data[i + 1] for i in (6, 8, 10)]
    off = 12
    for _ in range(qd):
        _, off = _dns_name(data, off)
        off += 4
    out = []
    for _ in range(sum(counts)):
        name, off = _dns_name(data, off)
        if off + 10 > len(data):
            raise ValueError("truncated record")
        rtype, rclass = (data[off] << 8) | data[off + 1], (data[off + 2] << 8) | data[off + 3]
        ttl = int.from_bytes(data[off + 4:off + 8], "big")
        rdlen = (data[off + 8] << 8) | data[off + 9]
        if off + 10 + rdlen > len(data):
            raise ValueError("truncated RDATA")
        if rtype != T_OPT:
            out.append(RR(lower(name), rtype, rclass, ttl, data[off + 10:off + 10 + rdlen], data, off + 10))
        off += 10 + rdlen
    return out


def name_wire(name: str) -> bytes:
    """Canonical (RFC 4034 §6.2) wire form: lower case, uncompressed."""
    out = b""
    for label in [l for l in lower(name).split(".") if l]:
        out += bytes([len(label)]) + label.encode("latin-1")
    return out + b"\x00"


def _labels(name: str) -> list[str]:
    return [l for l in name.split(".") if l]


def _in_zone(name: str, zone: str) -> bool:
    return zone == "" or name == zone or name.endswith("." + zone)


@dataclass
class RRSIG:
    covered: int
    algorithm: int
    labels: int
    original_ttl: int
    expiration: int
    inception: int
    key_tag: int
    signer: str
    signature: bytes
    signed_prefix: bytes    # RDATA up to the signature, signer name in canonical form


def parse_rrsig(rr: RR) -> RRSIG:
    d = rr.rdata
    if len(d) < 19:
        raise ValueError("short RRSIG")
    signer, end = _dns_name(rr.msg, rr.rdata_off + 18)
    signer = lower(signer)
    sig = rr.msg[end:rr.rdata_off + len(d)]
    return RRSIG((d[0] << 8) | d[1], d[2], d[3], int.from_bytes(d[4:8], "big"), int.from_bytes(d[8:12], "big"),
                 int.from_bytes(d[12:16], "big"), (d[16] << 8) | d[17], signer, sig, d[:18] + name_wire(signer))


def key_tag(dnskey_rdata: bytes) -> int:
    """RFC 4034 Appendix B."""
    acc = sum(b << 8 if i % 2 == 0 else b for i, b in enumerate(dnskey_rdata))
    return (acc + (acc >> 16)) & 0xFFFF


def ds_digest(owner: str, dnskey_rdata: bytes, digest_type: int) -> Optional[str]:
    data = name_wire(owner) + dnskey_rdata
    fn = {1: hashlib.sha1, 2: hashlib.sha256, 4: hashlib.sha384}.get(digest_type)
    return fn(data).hexdigest() if fn else None


def _serial_le(a: int, b: int) -> bool:
    """a <= b in RFC 1982 serial arithmetic (32 bit), as RRSIG times are."""
    return (b - a) % 2**32 < 2**31


def verify_dnssec_signature(algorithm: int, key: bytes, sig: bytes, data: bytes) -> bool:
    """RFC 8624 algorithms: RSA (5, 7, 8, 10), ECDSA (13, 14), EdDSA (15, 16)."""
    from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, padding, rsa
    try:
        if algorithm in (5, 7, 8, 10):
            if key[0] == 0:
                elen, rest = int.from_bytes(key[1:3], "big"), key[3:]
            else:
                elen, rest = key[0], key[1:]
            e, n = int.from_bytes(rest[:elen], "big"), int.from_bytes(rest[elen:], "big")
            # What the service and the client take too: crypto libraries differ on keys beyond this
            if not (512 <= n.bit_length() <= 4096 and 3 <= e < 2**31 and e & n & 1):
                return False
            h = {5: hashes.SHA1(), 7: hashes.SHA1(), 8: hashes.SHA256(), 10: hashes.SHA512()}[algorithm]
            rsa.RSAPublicNumbers(e, n).public_key().verify(sig, data, padding.PKCS1v15(), h)
            return True
        if algorithm in (13, 14):
            curve, h, size = (ec.SECP256R1(), hashes.SHA256(), 32) if algorithm == 13 else \
                (ec.SECP384R1(), hashes.SHA384(), 48)
            if len(sig) != 2 * size or len(key) != 2 * size:
                return False
            pub = ec.EllipticCurvePublicKey.from_encoded_point(curve, b"\x04" + key)
            pub.verify(encode_dss_signature(int.from_bytes(sig[:size], "big"), int.from_bytes(sig[size:], "big")),
                       data, ec.ECDSA(h))
            return True
        if algorithm == 15:
            ed25519.Ed25519PublicKey.from_public_bytes(key).verify(sig, data)
            return True
        if algorithm == 16:
            ed448.Ed448PublicKey.from_public_bytes(key).verify(sig, data)
            return True
    except (InvalidSignature, ValueError, IndexError):
        return False
    return False


def rrset_signed_data(sig: RRSIG, owner: str, rtype: int, rclass: int, rdatas: list[bytes]) -> bytes:
    """RFC 4034 §3.1.8.1 / §6: what an RRSIG signs (RDATA of these types contains no names)."""
    labels = _labels(owner)
    if sig.labels < len(labels):      # wildcard expansion (RFC 4035 §5.3.2)
        owner = ".".join(["*"] + labels[len(labels) - sig.labels:])
    head = name_wire(owner) + rtype.to_bytes(2, "big") + rclass.to_bytes(2, "big") + sig.original_ttl.to_bytes(4, "big")
    return sig.signed_prefix + b"".join(head + len(rd).to_bytes(2, "big") + rd for rd in sorted(set(rdatas)))


MIN_DNSSEC_RSA_BITS = 2048


def dnskey_weakness(rdata: bytes) -> Optional[str]:
    """Why a DNSKEY uses an algorithm this project considers weak, or None (as src/dnssec.ts)."""
    alg = rdata[3]
    if alg == 1:
        return "RSA/MD5 (alg 1)"
    if alg in (3, 6):
        return f"DSA (alg {alg})"
    if alg in (5, 7):
        return f"RSA/SHA-1 (alg {alg})"
    if alg == 12:
        return "GOST (alg 12)"
    if alg == 13:
        return "ECDSA P-256 (alg 13)"
    if alg in (8, 10):
        key = rdata[4:]
        if len(key) < 3:
            return f"RSA key of 0 bits (alg {alg})"
        elen, off = ((key[1] << 8) | key[2], 3) if key[0] == 0 else (key[0], 1)
        bits = int.from_bytes(key[off + elen:], "big").bit_length()
        return f"RSA key of {bits} bits (alg {alg})" if bits < MIN_DNSSEC_RSA_BITS else None
    return None


def is_own_zone(zone: str) -> bool:
    """A zone below the TLD: one the domain's owner (or a registrar for them) runs."""
    return zone != "." and "." in zone


def weak_text(links: list[dict]) -> str:
    return "; ".join(f"{w['zone']}: {w['problem']}" for w in links)


def bitmap_types(data: bytes) -> set[int]:
    """The record types in an NSEC or NSEC3 type bitmap (RFC 4034 §4.1.2)."""
    types, i, last = set(), 0, -1
    while i < len(data):
        if i + 2 > len(data) or data[i] <= last or not 1 <= data[i + 1] <= 32 or i + 2 + data[i + 1] > len(data):
            raise ValueError("bad type bitmap")
        last = data[i]
        for j, octet in enumerate(data[i + 2:i + 2 + data[i + 1]]):
            types |= {last * 256 + j * 8 + bit for bit in range(8) if octet & (0x80 >> bit)}
        i += 2 + data[i + 1]
    return types


def nsec_types(rdata: bytes) -> set[int]:
    """The types at an NSEC record's owner; the next owner's name, before them, is never compressed."""
    i = 0
    while i < len(rdata) and 0 < rdata[i] < 64:
        i += 1 + rdata[i]
    if i >= len(rdata) or rdata[i] != 0:
        raise ValueError("bad NSEC")
    return bitmap_types(rdata[i + 1:])


@dataclass
class NSEC3:
    owner: str              # its hash, as the first label has it
    next: str               # the next hash, in the same form
    opt_out: bool
    iterations: int
    salt: bytes
    types: set[int]


def parse_nsec3(owner: str, rdata: bytes) -> NSEC3:
    """An NSEC3 record that a validator has to know: SHA-1, and no flag but opt-out (RFC 5155 §8.1, §8.2)."""
    if len(rdata) < 5 or rdata[0] != 1 or rdata[1] > 1:
        raise ValueError("unknown NSEC3")
    end = 5 + rdata[4]
    if len(rdata) < end + 21 or rdata[end] != 20 or not re.fullmatch("[0-9a-v]{32}", owner):
        raise ValueError("bad NSEC3")
    return NSEC3(owner, base32hex(rdata[end + 1:end + 21]), rdata[1] == 1, (rdata[2] << 8) | rdata[3], rdata[5:end],
                 bitmap_types(rdata[end + 21:]))


def base32hex(digest: bytes) -> str:
    return base64.b32hexencode(digest).decode().lower()


def nsec3_hash(name: str, salt: bytes, iterations: int) -> str:
    """RFC 5155 §5."""
    digest = hashlib.sha1(name_wire(name) + salt).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()
    return base32hex(digest)


def _covers(record: NSEC3, h: str) -> bool:
    """Whether a hash lies between a record's own and the next, which for the last record is the first one's."""
    if record.owner < record.next:
        return record.owner < h < record.next
    return h > record.owner or h < record.next


class DnssecValidator:
    """Validates RRsets from a set of DNS responses against the root trust anchor, as of time `at`, by
    signatures of `algorithms`."""

    def __init__(self, messages: list[bytes], at: int, anchors=None, algorithms=ALGORITHMS):
        self.at, self.anchors, self.algorithms = at, ROOT_TRUST_ANCHORS if anchors is None else anchors, algorithms
        self.pool: dict[tuple[str, int], dict] = {}
        # NSEC and NSEC3 records, message by message: a zone can have changed its chain of them between two answers
        self.denials: list[tuple[str, int, dict]] = []
        for m in messages:
            denials: dict[tuple[str, int], dict] = {}
            for rr in dns_rrs(m):
                sig = parse_rrsig(rr) if rr.rtype == T_RRSIG else None
                rtype = sig.covered if sig else rr.rtype
                sets = [self._set(rr.name, rtype, rr.rclass)]
                if rtype in (T_NSEC, T_NSEC3) and rr.rclass == 1:
                    sets.append(denials.setdefault((rr.name, rtype), {"class": 1, "rdatas": set(), "sigs": []}))
                for s in sets:
                    if sig:
                        s["sigs"].append(sig)
                    else:
                        s["rdatas"].add(rr.rdata)
            self.denials += [(name, rtype, s) for (name, rtype), s in denials.items() if len(s["rdatas"]) == 1]
        self._keys: dict[str, list[bytes]] = {}
        self._ds_types: dict[str, set[int]] = {}
        self._parent: dict[str, str] = {}

    def _set(self, name: str, rtype: int, rclass: int) -> dict:
        return self.pool.setdefault((name, rtype), {"class": rclass, "rdatas": set(), "sigs": []})

    def rrset(self, name: str, rtype: int) -> dict:
        return self.pool.get((name, rtype), {"class": 1, "rdatas": set(), "sigs": []})

    def _verify(self, name: str, rtype: int, keys: list[bytes], signer_zone: Optional[str], rs: Optional[dict] = None) -> str:
        """Check the RRset (or `rs`) with one of `keys`; returns the signer, or raises with the reason."""
        rs = rs or self.rrset(name, rtype)
        if not rs["rdatas"]:
            raise DnssecError(f"no {rtype} records for {name or '.'}")
        reasons = []
        for sig in rs["sigs"]:
            if signer_zone is not None and sig.signer != signer_zone:
                continue
            if not _in_zone(name, sig.signer) or sig.labels > len(_labels(name)):
                reasons.append("signer does not cover the name"); continue
            if not (_serial_le(sig.inception, self.at) and _serial_le(self.at, sig.expiration)):
                reasons.append("signature not valid at the check time"); continue
            data = rrset_signed_data(sig, name, rtype, rs["class"], list(rs["rdatas"]))
            for k in keys or self.zone_keys(sig.signer):
                if k[3] == sig.algorithm and sig.algorithm in self.algorithms and key_tag(k) == sig.key_tag and \
                        verify_dnssec_signature(sig.algorithm, k[4:], sig.signature, data):
                    return sig.signer
            reasons.append(f"no key of {sig.signer or '.'} verifies the signature (alg {sig.algorithm})")
        raise DnssecError(f"{name or '.'} type {rtype}: " + ("; ".join(sorted(set(reasons))) or "unsigned"))

    def validate(self, name: str, rtype: int) -> str:
        """Validate an RRset; returns the signing zone."""
        return self._verify(name, rtype, [], None)

    def zone_keys(self, zone: str, depth: int = 0) -> list[bytes]:
        """The zone's validated DNSKEYs that may sign its data."""
        if zone in self._keys:
            return self._keys[zone]
        if depth > 30:
            raise DnssecError("chain too deep")
        dnskeys = [k for k in self.rrset(zone, T_DNSKEY)["rdatas"] if len(k) > 4 and k[2] == 3]
        if not dnskeys:
            raise DnssecError(f"no DNSKEY for {zone or '.'} in the chain")
        digests: set[int] = set()
        parent = None
        if zone == "":
            trusted = [k for k in dnskeys if any(
                key_tag(k) == t and k[3] == a and ds_digest("", k, d) == h for t, a, d, h in self.anchors)]
        else:
            ds = self.rrset(zone, T_DS)
            if not ds["rdatas"]:
                raise DnssecError(f"no DS for {zone} in the chain")
            parent = self._verify_ds(zone, depth)
            trusted = []
            for d in [d for d in ds["rdatas"] if len(d) >= 4]:
                tag, alg, dtype, digest = (d[0] << 8) | d[1], d[2], d[3], d[4:].hex()
                match = [k for k in dnskeys if key_tag(k) == tag and k[3] == alg and ds_digest(zone, k, dtype) == digest]
                trusted += match
                if match:
                    digests.add(dtype)
            if not trusted:
                raise DnssecError(f"no DNSKEY of {zone} matches its DS in {parent or '.'}")
        if not trusted:
            raise DnssecError("no root DNSKEY matches the trust anchor")
        self._verify(zone, T_DNSKEY, trusted, zone)
        keys = [k for k in dnskeys if ((k[0] << 8) | k[1]) & DNSKEY_ZONE and not ((k[0] << 8) | k[1]) & DNSKEY_REVOKE]
        self._keys[zone] = keys
        self._ds_types[zone] = digests
        if parent is not None:
            self._parent[zone] = parent
        return keys

    def weak_links(self, signer: str) -> list[dict]:
        """The weak links of the chain that validated `signer`, from the signer up to the root."""
        out, zone = [], signer
        while zone is not None:
            problems = {p for p in map(dnskey_weakness, self._keys.get(zone, [])) if p}
            if zone != "" and not any(t != 1 for t in self._ds_types.get(zone, ())):
                problems.add("DS digest SHA-1 only")
            out += [{"zone": zone or ".", "problem": p} for p in sorted(problems)]
            zone = self._parent.get(zone)
        return out

    def has_supported_signature(self, name: str, rtype: int) -> bool:
        """Whether any signature over the RRset uses an algorithm that the service can check."""
        return any(s.algorithm in SERVICE_ALGORITHMS for s in self.rrset(name, rtype)["sigs"])

    def signed_zone_of(self, name: str) -> Optional[str]:
        """The deepest zone below the TLD that holds `name` and is proven signed, or None: also if that zone proves
        that it delegates the name without DNSSEC, as co.uk does for most domains below it."""
        labels = _labels(lower(name))
        for i in range(len(labels) - 1):
            zone = ".".join(labels[i:])
            try:
                self.zone_keys(zone)
            except DnssecError:
                continue
            return None if self._delegates_unsigned(zone, labels[:i]) else zone
        return None

    def _delegates_unsigned(self, zone: str, below: list[str]) -> bool:
        """Whether a zone that is proven signed proves that the name `below` it is not in it, nor in a signed zone
        that it delegates: a name on the way down is delegated without a DS record (RFC 4035 §5.2, RFC 5155 §8.9)
        or with none that can be used. `below` are the name's labels that the zone's own name lacks."""
        records = self._nsec3_records(zone)
        above = zone
        for i in range(len(below) - 1, -1, -1):
            name = ".".join(below[i:] + [zone])
            ds = self.rrset(name, T_DS)["rdatas"]
            if ds and self._signed_by(zone, name, T_DS, self.rrset(name, T_DS)):
                return not any(len(d) > 4 and d[2] in self.algorithms and d[3] in DS_DIGESTS for d in ds)
            for types in self._types_at(zone, name, records):
                if T_NS in types and T_DS not in types and T_SOA not in types:
                    return True
            # Opt-out: the zone leaves unsigned delegations out of its NSEC3 records, so one can be where they have
            # nothing. That is no proof for the record's own label: whoever can forge an answer could always claim it
            if below[i] != RECORD_LABEL and any(
                    (T_NS not in types or T_SOA in types) and T_DNAME not in types for types in self._types_at(zone, above, records)):
                h = nsec3_hash(name, records[0][0].salt, records[0][0].iterations) if records else ""
                if any(r.opt_out and _covers(r, h) and self._signed_by(zone, f"{r.owner}.{zone}", T_NSEC3, s) for r, s in records):
                    return True
            above = name
        return False

    def _nsec3_records(self, zone: str) -> list[tuple[NSEC3, dict]]:
        """The zone's NSEC3 records, not yet verified. They must share their salt and iterations, or none count."""
        out = []
        for name, rtype, s in self.denials:
            label, _, parent = name.partition(".")
            if rtype == T_NSEC3 and parent == zone:
                try:
                    out.append((parse_nsec3(label, next(iter(s["rdatas"]))), s))
                except ValueError:
                    continue
        parameters = {(r.salt, r.iterations) for r, _ in out}
        return out if len(parameters) == 1 and out[0][0].iterations <= NSEC3_MAX_ITERATIONS else []

    def _types_at(self, zone: str, name: str, records: list[tuple[NSEC3, dict]]) -> list[set[int]]:
        """The types that `name` has by each verified NSEC or NSEC3 record of the zone that is about it."""
        out = []
        for owner, rtype, s in self.denials:
            if rtype == T_NSEC and owner == name and self._signed_by(zone, owner, rtype, s):
                try:
                    out.append(nsec_types(next(iter(s["rdatas"]))))
                except ValueError:
                    continue
        if records:
            h = nsec3_hash(name, records[0][0].salt, records[0][0].iterations)
            out += [r.types for r, s in records if r.owner == h and self._signed_by(zone, f"{h}.{zone}", T_NSEC3, s)]
        return out

    def _signed_by(self, zone: str, name: str, rtype: int, s: dict) -> bool:
        """Whether the zone signed this RRset under its own name, not as the expansion of a wildcard."""
        exact = [sig for sig in s["sigs"] if sig.labels == len(_labels(name))]
        try:
            return self._verify(name, rtype, self.zone_keys(zone), zone, {**s, "sigs": exact}) == zone
        except DnssecError:
            return False

    def _verify_ds(self, zone: str, depth: int) -> str:
        """A DS RRset is signed by an ancestor zone (the parent side of the cut)."""
        rs = self.rrset(zone, T_DS)
        for parent in sorted({s.signer for s in rs["sigs"] if s.signer != zone and _in_zone(zone, s.signer)},
                             key=lambda z: -len(z)):
            keys = self.zone_keys(parent, depth + 1)
            return self._verify(zone, T_DS, keys, parent)
        raise DnssecError(f"DS for {zone} is not signed by a parent zone")


DOH_RESOLVERS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query")


def dns_query_wire(name: str, rtype: int) -> bytes:
    """A query with RD and AD set and an EDNS0 OPT record asking for DNSSEC data (DO)."""
    return (b"\x00\x00\x01\x20\x00\x01\x00\x00\x00\x00\x00\x01" + name_wire(name) +
            rtype.to_bytes(2, "big") + b"\x00\x01" +
            # OPT: root name, type 41, UDP size 4096, ext-RCODE 0, version 0, flags DO, no options
            b"\x00" + b"\x00\x29" + b"\x10\x00" + b"\x00\x00\x80\x00" + b"\x00\x00")


class LiveDns:
    """DNS over HTTPS for the monitor's own lookups. Answers are only used once DNSSEC-validated."""

    def __init__(self, http, resolvers=DOH_RESOLVERS):
        self.http, self.resolvers = http, resolvers

    def query(self, name: str, rtype: int) -> bytes:
        q = base64.urlsafe_b64encode(dns_query_wire(name, rtype)).decode().rstrip("=")
        last: Exception = FetchError("no resolvers")
        for url in self.resolvers:
            try:
                answer = self.http.get(f"{url}?dns={q}")
                # A lookup that failed (SERVFAIL, say) says nothing, least of all that the zone is unsigned
                if len(answer) < 12 or answer[3] & 0x0F not in (0, 3):
                    raise FetchError(f"{url}: no answer for {name or '.'}")
                dns_rrs(answer)
                return answer
            except FetchError as e:
                last = e
            except (ValueError, IndexError):
                last = FetchError(f"{url}: an answer for {name or '.'} that can't be read")
        raise last

    def chain(self, name: str) -> list[bytes]:
        labels = _labels(name)
        out = []
        for n in [".".join(labels[i:]) for i in range(len(labels))] + [""]:
            out.append(self.query(n, T_DNSKEY))
            if n:
                out.append(self.query(n, T_DS))
        return out


def zone_signed_now(dns: LiveDns, domain: str, now: int) -> Optional[str]:
    """The DNSSEC-signed zone holding `domain` today (below its TLD), or None if there is none."""
    return DnssecValidator(dns.chain(domain), now).signed_zone_of(domain)
