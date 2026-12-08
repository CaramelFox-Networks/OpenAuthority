#!/usr/bin/env python3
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
"""
OpenAuthority verify-and-install client.

Fetches a trust store release, verifies it against keys you pinned, and
only then writes the trust store. Nothing the server says is taken on
trust: the release's own signatures, checkpoint, inclusion proofs and
evidence decide (docs/PROTOCOL.md §11.1). It is built from the monitor's
code and, like it, shares none with the service.

What it checks, offline, from the release alone:
  - the manifest's hybrid (Ed25519 + ML-DSA-65) or, before the key
    transition, P-256 signature, with the keys pinned in known-epochs.json,
    and the pinned key transition;
  - the checkpoint's signatures and hash;
  - each CA: its certificate matches its fingerprints, is a root that signed
    itself, meets the CA policy, and its IP scope and trust purposes; every
    evidence entry recomputes to its leaf hash and is proven in the
    checkpoint; and the eligibility rules that need no more than the
    evidence (all but the total check count, which needs the whole log);
  - contentHash, and that the release is fresh;
  - with --state, that the log only grew since the last run (and, online,
    a consistency proof from the last checkpoint to this one).
With --dnssec proven it also fetches each check's evidence and validates
its DNSSEC chain to the IANA root before trusting the release's claim.

Usage
-----
    oa_client.py verify  [--release FILE] [--state FILE]
    oa_client.py install --format pem|openssl|p11-kit --output FILE [filters]
    oa_client.py install --system fedora|arch|debian [filters]

Filters (as the API's export): --ip-scope bounded|any, --dnssec any|proven,
--purpose any|email.

Exit status: 0 if the release verified (and was installed), 1 if it did not
verify, 2 on usage or fetch errors.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import oa_monitor as M
from oa_http import FetchError, HttpTransport
from oa_merkle import jcs, leaf_hash, verify_consistency, verify_inclusion
from oa_rules import (
    ca_key_policy_problem, certificate_scope_and_purposes, evaluate_eligibility, history_ca_ids, parse_iso,
    pem_bundle, self_signed_problem,
)

SUPPORTED_FORMATS = (4, 5)
CLOCK_SKEW = timedelta(minutes=5)

EKU = {"serverAuth": "1.3.6.1.5.5.7.3.1", "clientAuth": "1.3.6.1.5.5.7.3.2",
       "codeSigning": "1.3.6.1.5.5.7.3.3", "emailProtection": "1.3.6.1.5.5.7.3.4"}

# Where each system keeps its own trust anchors, and how it rebuilds its trust store.
SYSTEMS = {
    # p11-kit: the purposes are enforced
    "fedora": ("p11-kit", "etc/pki/ca-trust/source/openauthority.p11-kit", ["update-ca-trust", "extract"]),
    "arch": ("p11-kit", "etc/ca-certificates/trust-source/openauthority.p11-kit", ["trust", "extract-compat"]),
    # update-ca-certificates trusts each certificate for everything
    "debian": ("crt-dir", "usr/local/share/ca-certificates/openauthority", ["update-ca-certificates", "--fresh"]),
}


class VerificationError(Exception):
    """The release does not verify; the message lists why."""


@dataclass
class VerifiedRelease:
    manifest: dict
    checkpoint: dict
    certificates: list[dict]                 # manifest entries, each with its "pem" and evidence "entries"
    warnings: list[str] = field(default_factory=list)


# ======================================================================
# Verification
# ======================================================================


def verify_release(rel: dict, epochs: dict, now: datetime, max_age: timedelta) -> VerifiedRelease:
    """Verify a release (the `release` member of /api/export?format=json) with the pinned keys.
    Raises VerificationError listing every problem found."""
    problems: list[str] = []
    m = rel.get("manifest")
    if not isinstance(m, dict) or m.get("type") != "openauthority-trust-store-release":
        raise VerificationError("not a trust store release")
    fmt = m.get("release_format")
    if fmt not in SUPPORTED_FORMATS:
        raise VerificationError(f"release format {fmt} is not supported (this client knows {SUPPORTED_FORMATS})")
    cp = m["checkpoint"]
    msg = jcs(m).encode()
    keys = M.LogKeys.pinned(epochs)

    # The manifest, signed as its format requires
    if hashlib.sha256(msg).hexdigest() != rel.get("manifestSha256"):
        problems.append("manifestSha256 is not the SHA-256 of the manifest")
    if fmt >= 5:
        why = M.hybrid_problem(keys, rel.get("signatures"), msg)
        if why:
            problems.append(f"manifest: {why}")
    elif not (rel.get("signature") and M.ecdsa_p1363_ok(keys.p256, rel["signature"], msg)):
        problems.append("manifest: the P-256 signature does not verify with the pinned key")

    # Its checkpoint, signed as its place relative to the pinned key transition requires
    problems += checkpoint_problems(cp, fmt, keys, epochs.get("key_transition"))

    if m.get("generatedAt") != cp.get("timestamp"):
        problems.append("generatedAt is not the checkpoint's time")
    certs = m.get("certificates", [])
    if m.get("certificateCount") != len(certs):
        problems.append("certificateCount does not match the certificates listed")
    fps = [c["fingerprint_sha256"] for c in certs]
    if fps != sorted(set(fps)):
        problems.append("certificates are not sorted by fingerprint, or repeat")
    as_of = parse_iso(cp["timestamp"])
    if now - as_of > max_age:
        problems.append(f"the release is stale: its checkpoint is {(now - as_of).total_seconds() / 3600:.1f}h old "
                        f"(at most {max_age.total_seconds() / 3600:g}h)")
    if as_of - now > CLOCK_SKEW:
        problems.append("the release's checkpoint is in the future (check this machine's clock)")

    docs = {d.get("fingerprint_sha256"): d for d in rel.get("evidence", [])}
    if len(docs) != len(certs):
        problems.append("there is not exactly one evidence document per certificate")
    out = []
    for c in certs:
        doc = docs.get(c["fingerprint_sha256"])
        if doc is None:
            problems.append(f"CA {c['ca_id']}: no evidence document")
            continue
        problems += [f"CA {c['ca_id']}: {p}" for p in certificate_problems(c, doc, cp, m)]
        out.append({**c, "pem": doc["pem"], "entries": doc["entries"]})
    if not problems and hashlib.sha256(pem_bundle(out).encode()).hexdigest() != m.get("contentHash"):
        problems.append("contentHash is not the SHA-256 of the PEM bundle")
    if problems:
        raise VerificationError("; ".join(problems))
    return VerifiedRelease(m, cp, out, M.release_dnssec_warnings(m))


def checkpoint_problems(cp: dict, fmt: int, keys: M.LogKeys, pinned: Optional[dict]) -> list[str]:
    """Why a release's checkpoint is not signed as docs/PROTOCOL.md §6.2 requires, if it isn't."""
    problems = []
    data = jcs({k: cp[k] for k in ("tree_size", "root_hash", "timestamp", "previous_checkpoint_hash")}).encode()
    if hashlib.sha256(data).hexdigest() != cp.get("checkpoint_hash"):
        problems.append("the checkpoint hash does not match the checkpoint")
    sth = M.sth_message(cp)
    p256_ok = bool(cp.get("signature")) and M.ecdsa_p1363_ok(keys.p256, cp["signature"], sth)
    hybrid = cp.get("signatures")
    if fmt >= 5:
        why = M.hybrid_problem(keys, hybrid, sth)
        if why:
            problems.append(f"checkpoint: {why}")
    if pinned is None:
        if fmt < 5 and not p256_ok:
            problems.append("checkpoint: the P-256 signature does not verify with the pinned key")
        return problems
    tid = pinned["checkpoint_id"]
    if fmt < 5:
        if cp["id"] >= tid:
            problems.append(f"a P-256 release for checkpoint {cp['id']}, at or after the key transition ({tid})")
        elif not p256_ok:
            problems.append("checkpoint: the P-256 signature does not verify with the pinned key")
    elif cp["id"] < tid:
        problems.append(f"a hybrid-signed checkpoint {cp['id']} before the pinned key transition ({tid})")
    elif cp["id"] == tid:
        if cp.get("checkpoint_hash") != pinned["checkpoint_hash"]:
            problems.append("the checkpoint is not the pinned key transition")
        if not p256_ok:
            problems.append("checkpoint: the key transition's P-256 signature does not verify")
    elif cp.get("signature"):
        problems.append("checkpoint: signed with P-256 after the key transition")
    return problems


def certificate_problems(c: dict, doc: dict, cp: dict, m: dict) -> list[str]:
    """Why one release certificate is not backed by its evidence, if it isn't."""
    problems = []
    if hashlib.sha256(jcs(doc).encode()).hexdigest() != c.get("evidence_sha256"):
        problems.append("its evidence does not match evidence_sha256")
    try:
        der = M.pem_to_der(doc["pem"])
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return problems + ["its certificate can't be read"]
    if hashlib.sha256(der).hexdigest() != c["fingerprint_sha256"] or \
            hashlib.sha512(der).hexdigest() != c.get("fingerprint_sha512"):
        problems.append("its certificate does not match its fingerprints")
    for why in (self_signed_problem(der), ca_key_policy_problem(der)):
        if why:
            problems.append(f"its certificate: {why}")
    scope, purposes = certificate_scope_and_purposes(der)
    if c.get("ip_scope") != scope or c.get("trust_purposes") != purposes:
        problems.append("its IP scope or trust purposes are not what its certificate says")
    if parse_iso(c["not_after"]).replace(microsecond=0) != cert.not_valid_after_utc:   # X.509 times are whole seconds
        problems.append("not_after is not its certificate's")

    size, root = cp["tree_size"], bytes.fromhex(cp["root_hash"])
    allowed = history_ca_ids(c["ca_id"], doc["entries"])
    for e in doc["entries"]:
        pos = e["tree_position"]
        entry = {k: e[k] for k in ("ca_id", "check_type", "target", "details", "checked_at", "nonce", "tree_position")}
        entry["success"] = bool(e["success"])
        leaf = leaf_hash(jcs(entry).encode())
        p = e.get("inclusion_proof") or {}
        if e["ca_id"] not in allowed:
            problems.append(f"entry {pos} belongs to another CA")
        elif leaf.hex() != e.get("leaf_hash"):
            problems.append(f"entry {pos} does not match its leaf hash")
        elif (p.get("leaf_index"), p.get("tree_size")) != (pos, size) or not verify_inclusion(
                pos, size, leaf, [bytes.fromhex(h) for h in p.get("path", [])], root):
            problems.append(f"entry {pos} is not proven in the checkpoint")
    if problems:
        return problems
    # The rules the evidence is enough for: all but the total number of checks (rule 4), which needs the whole log
    ok, why = evaluate_eligibility(doc["entries"], c["fingerprint_sha256"], c["not_after"],
                                   parse_iso(cp["timestamp"]), {**m["rules"], "minSuccessfulVerifications": 0})
    return [] if ok else [f"not eligible by its own evidence: {why}"]


def history_problem(state: dict, cp: dict, consistency: Optional[Callable[[int, int], list[bytes]]]) -> Optional[str]:
    """Why this checkpoint can't follow the one installed last time, or None. With `consistency`
    (a function fetching a proof between two sizes), the log must provably extend the old tree."""
    old = state.get("checkpoint")
    if not old:
        return None
    if cp["tree_size"] < old["tree_size"] or cp["id"] < old["id"]:
        return (f"the log went back: checkpoint {cp['id']} (size {cp['tree_size']}) after checkpoint {old['id']} "
                f"(size {old['tree_size']}) last time")
    if cp["id"] == old["id"]:
        return None if cp["checkpoint_hash"] == old["checkpoint_hash"] else \
            f"checkpoint {cp['id']} is not the one seen last time"
    if consistency is not None and not verify_consistency(old["tree_size"], cp["tree_size"],
                                                          bytes.fromhex(old["root_hash"]), bytes.fromhex(cp["root_hash"]),
                                                          consistency(old["tree_size"], cp["tree_size"])):
        return f"the log at size {cp['tree_size']} does not extend the one seen last time (size {old['tree_size']})"
    return None


def dnssec_problems(certs: list[dict], fetch_evidence: Callable[[str], bytes]) -> list[str]:
    """Validate each CA's DNSSEC claim against its evidence, fetched and checked by hash."""
    problems = []
    for c in certs:
        refs = {r.group(1) for e in c["entries"] if e["check_type"] == "dns"
                for r in [M.EVIDENCE_REF.search(e.get("details") or "")] if r}
        evidence = {}
        for h in sorted(refs):
            try:
                evidence[h] = fetch_evidence(h)
            except FetchError:
                pass                      # missing evidence is reported by the claim check
        why = M.release_dnssec_claim_problem(c, c, evidence)
        if why:
            problems.append(f"CA {c['ca_id']}: its DNSSEC status {why}")
    return problems


# ======================================================================
# Selection and output formats
# ======================================================================


def select(certs: list[dict], ip_scope: str, dnssec: str, purpose: str) -> list[dict]:
    """The export filters (README, "How strict")."""
    return [c for c in certs
            if (ip_scope == "any" or c["ip_scope"] in ("permitted", "excluded"))
            and (dnssec == "any" or c["dnssec"]["status"] == "proven")
            and (purpose == "any" or "emailProtection" in c["trust_purposes"])]


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    length = bytes([n]) if n < 0x80 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    return bytes([tag]) + length + body


def _oid(dotted: str) -> bytes:
    a, b, *rest = (int(x) for x in dotted.split("."))
    out = bytearray([40 * a + b])
    for arc in rest:
        chunk, v = [arc & 0x7F], arc >> 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(chunk))
    return _der(0x06, bytes(out))


def _cn(subject: str) -> str:
    """The CN, as extractCN in src/certificates/parsing.ts."""
    m = re.search(r"CN=([^,]+)", subject)
    return m.group(1) if m else subject


def _pem_block(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + \
        f"\n-----END {label}-----\n"


def _rejected(purposes: list[str]) -> list[str]:
    return [EKU["codeSigning"]] + ([] if "emailProtection" in purposes else [EKU["emailProtection"]])


def build_pem(certs: list[dict]) -> str:
    """The release's PEM bundle (src/trust/release.ts buildPemBundle): for every CA, its contentHash."""
    return pem_bundle(certs)


def build_openssl(certs: list[dict]) -> str:
    """OpenSSL TRUSTED CERTIFICATEs (as buildOpenSSLTrusted in src/trust/trust-formats.ts): each
    certificate followed by X509_CERT_AUX { trust, reject [0], alias }."""
    out = []
    for c in certs:
        aux = _der(0x30, _der(0x30, b"".join(_oid(EKU[p]) for p in c["trust_purposes"])) +
                   _der(0xA0, b"".join(_oid(o) for o in _rejected(c["trust_purposes"]))) +
                   _der(0x0C, _cn(c["subject"]).encode()))
        out.append(f"# {c['subject']}\n# Trusted for: {', '.join(c['trust_purposes'])}\n"
                   + _pem_block("TRUSTED CERTIFICATE", M.pem_to_der(c["pem"]) + aux))
    return "\n".join(out)


def _p11_quote(text: str) -> str:
    return '"' + "".join(chr(b) if 0x20 <= b < 0x7F and b not in (0x22, 0x25, 0x5C) else f"%{b:02x}"
                         for b in text.encode()) + '"'


def build_p11kit(certs: list[dict]) -> str:
    """p11-kit trust objects (as buildP11Kit in src/trust/trust-formats.ts): each certificate, and an
    extended key usage extension stapled to its key that limits it to its purposes."""
    out = []
    for c in certs:
        der = M.pem_to_der(c["pem"])
        spki = x509.load_der_x509_certificate(der).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        ekus = _der(0x30, b"".join(_oid(EKU[p]) for p in c["trust_purposes"]))
        ext = _der(0x30, _oid("2.5.29.37") + b"\x01\x01\xff" + _der(0x04, ekus))
        label = _p11_quote(_cn(c["subject"]))
        out.append("\n".join([
            "[p11-kit-object-v1]", f"label: {label}", "class: certificate", "certificate-type: x-509",
            "trusted: true", "modifiable: false", _pem_block("CERTIFICATE", der).rstrip(), "",
            "[p11-kit-object-v1]", f"label: {label}", "class: x-certificate-extension", "object-id: 2.5.29.37",
            'value: "' + "".join(f"%{b:02x}" for b in ext) + '"', "modifiable: false",
            _pem_block("PUBLIC KEY", spki).rstrip(), ""]))
    return "\n".join(out)


BUILDERS = {"pem": build_pem, "openssl": build_openssl, "p11-kit": build_p11kit}


def write_atomic(path: str, text: str) -> None:
    """Replace `path` in one step, so a reader never sees half a trust store."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".openauthority-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def install_crt_dir(directory: str, certs: list[dict]) -> list[str]:
    """One <fingerprint>.crt per CA in a directory this client owns; CAs no longer selected are removed."""
    os.makedirs(directory, exist_ok=True)
    want = {f"{c['fingerprint_sha256']}.crt": c for c in certs}
    removed = []
    for name in sorted(os.listdir(directory)):
        if name.endswith(".crt") and name not in want:
            os.unlink(os.path.join(directory, name))
            removed.append(name)
    for name, c in want.items():
        write_atomic(os.path.join(directory, name), c["pem"].strip() + "\n")
    return removed


# ======================================================================
# Command line
# ======================================================================


def load_json(path: str) -> Any:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv: Optional[list[str]] = None, *, http: Any = None, now: Optional[datetime] = None,
         run: Callable[..., Any] = subprocess.run, out: Any = None) -> int:
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="oa_client.py", description="Verify an OpenAuthority trust store release, "
                                 "and install it only if it verifies.")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("verify", "install"):
        p = sub.add_parser(name)
        p.add_argument("--api", default=M.DEFAULT_API, help="the log's API (default %(default)s)")
        p.add_argument("--release", help="verify this saved release instead of fetching one")
        p.add_argument("--epochs", default=M.DEFAULT_EPOCHS,
                       help="the pinned keys and key transition (known-epochs.json; keep your own copy)")
        p.add_argument("--max-age-hours", type=float, default=48, help="refuse an older release (default 48)")
        p.add_argument("--state", help="remember the checkpoint, and refuse a log that went back")
        p.add_argument("--save-release", help="keep a copy of the verified release")
        p.add_argument("--dnssec", choices=("any", "proven"), default="any",
                       help="proven: only CAs whose every domain is DNSSEC-proven, each validated from its evidence")
        if name == "install":
            p.add_argument("--ip-scope", choices=("bounded", "any"), default="bounded")
            p.add_argument("--purpose", choices=("any", "email"), default="any")
            where = p.add_mutually_exclusive_group(required=True)
            where.add_argument("--system", choices=sorted(SYSTEMS), help="install into this system's trust store")
            where.add_argument("--output", help="write the trust store to this file")
            p.add_argument("--format", choices=sorted(BUILDERS), default="pem", help="with --output (default pem)")
            p.add_argument("--root", default="/", help="with --system: the filesystem root (default /)")
            p.add_argument("--no-update", action="store_true", help="with --system: don't run the system's update")
    args = ap.parse_args(argv)
    now = now or datetime.now(timezone.utc)
    http = http or HttpTransport()
    api = args.api.rstrip("/")
    say = lambda s: print(s, file=out)

    try:
        epochs = load_json(args.epochs)
        if args.release:
            raw = load_json(args.release)
        else:
            raw = json.loads(http.get(f"{api}/export?format=json"))
        rel = raw.get("release", raw)
        state = load_json(args.state) if args.state and os.path.exists(args.state) else {}
    except (OSError, ValueError, FetchError) as e:
        say(f"error: {e}")
        return 2

    try:
        v = verify_release(rel, epochs, now, timedelta(hours=args.max_age_hours))
        online = None if args.release else (lambda a, b: [bytes.fromhex(h) for h in json.loads(
            http.get(f"{api}/transparency/consistency?oldSize={a}&newSize={b}"))["proof"]["proof"]])
        why = history_problem(state, v.checkpoint, online)
        if why:
            raise VerificationError(why)
        if args.dnssec == "proven":
            problems = dnssec_problems([c for c in v.certificates if c["dnssec"]["status"] == "proven"],
                                       lambda h: http.get(f"{api}/evidence/{h}"))
            if problems:
                raise VerificationError("; ".join(problems))
    except FetchError as e:
        say(f"error: {e}")
        return 2
    except (VerificationError, KeyError, TypeError, ValueError) as e:
        say(f"FAILED: the release does not verify: {e}")
        return 1

    cp = v.checkpoint
    say(f"Verified release for checkpoint {cp['id']} (tree size {cp['tree_size']}, {cp['timestamp']}): "
        f"{len(v.certificates)} CA(s), release format {v.manifest['release_format']}")
    for w in v.warnings:
        say(f"warning: {w}")
    if args.save_release:
        write_atomic(args.save_release, json.dumps(rel, indent=2) + "\n")

    if args.command == "install":
        chosen = select(v.certificates, args.ip_scope, args.dnssec, args.purpose)
        if args.output:
            write_atomic(args.output, BUILDERS[args.format](chosen))
            say(f"Wrote {len(chosen)} CA(s) to {args.output} ({args.format})")
        else:
            kind, rel_path, update = SYSTEMS[args.system]
            target = os.path.join(args.root, rel_path)
            if kind == "p11-kit":
                write_atomic(target, build_p11kit(chosen))
            else:
                for name in install_crt_dir(target, chosen):
                    say(f"Removed {name}")
                say("warning: update-ca-certificates trusts each CA for every purpose; "
                    "use --system fedora/arch, or --format openssl or p11-kit, to restrict them")
            say(f"Installed {len(chosen)} CA(s) in {target}")
            if not args.no_update:
                result = run(update, check=False)
                if result.returncode != 0:
                    say(f"error: {' '.join(update)} failed with exit status {result.returncode}")
                    return 2
    else:
        chosen = v.certificates
    if not chosen:
        say("warning: no CA matched; the trust store is empty")
    if args.state:
        write_atomic(args.state, json.dumps({"checkpoint": {k: cp[k] for k in (
            "id", "tree_size", "root_hash", "checkpoint_hash", "timestamp")}}, indent=2) + "\n")
    return 0


if __name__ == "__main__":   # pragma: no cover
    sys.exit(main())
