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
OpenAuthority transparency log monitor.

An independent verifier for a running OpenAuthority instance. It is written
from the specifications (RFC 6962 / RFC 9162 Merkle trees, RFC 8785 JCS,
Rekor hashedrekord, RFC 3161) and deliberately shares no code with the
service it checks. It only uses the public API, Rekor and Sigstore's TUF
repository.

What it checks
--------------
Log         every leaf hash recomputes from its entry; tree positions are
            unique and contiguous; the tree head matches the recomputed root
            and is signed by the pinned key.
Checkpoints every root equals MTH of the log prefix; hashes, the chain and
            signatures verify; stored consistency proofs verify (RFC 9162)
            and equal RFC 6962 PROOF(m, D[n]).
Proofs      sampled (or, with --full, all) inclusion proofs and live
            consistency proofs verify and are canonical.
Anchors     each checkpoint's Rekor entry commits to it, is signed with the
            log key, carries a valid SignedEntryTimestamp and inclusion
            proof under Rekor's TUF-pinned key, and was integrated close to
            the checkpoint's own time; each RFC 3161 token verifies (OpenSSL)
            and is close in time.
Epochs      every Rekor entry under the log key belongs to a current
            checkpoint or to a retired epoch listed in known-epochs.json;
            the genesis checkpoint is the one recorded there.
History     with --state, the log must extend what earlier runs saw: the old
            root must still be the root of the same prefix, the live
            consistency proof must verify, and no previously seen checkpoint
            may change or disappear.

Exit status: 0 if every check passed, 1 if any failed, 2 on usage or fetch
errors.

Usage
-----
    python3 monitor/oa_monitor.py [--state monitor-state.json] [--full]
                                  [--report report.json]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from itertools import pairwise
from typing import Any, Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

from oa_dns import (
    DnssecError, DnssecValidator, LiveDns, SERVICE_ALGORITHMS, T_DNSKEY, T_RRSIG, T_TXT, dns_rrs, is_own_zone, parse_dns_txt, weak_text,
    zone_signed_now,
)
from oa_http import FetchError, HttpTransport
from oa_merkle import Tree, canonical_entry, jcs, leaf_hash, node_hash, verify_consistency, verify_inclusion
from oa_tiles import DEFAULT_ORIGIN, MirrorError, http_getter, read_mirror
from oa_rules import (
    CLOCK_SKEW, EVIDENCE_SINCE, REENROLLED_FROM, RELEASE_RULES, WEAK_LINKS_SINCE, ca_key_policy_problem,
    certificate_not_after, certificate_scope_and_purposes, constraint_broadenings, coverage_problem, evaluate_eligibility,
    evidence_binding_problem, evidence_names, history, history_ca_ids, identity_entry, is_plain_pem, legacy_evidence,
    name_constraints, names_fingerprint, no_space, parse_iso, pem_bundle, rdap_covers, read_evidence, read_json,
    reenrollment_problem, release_evidence, self_signed_problem, subject_public_key_info, subject_text,
)

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_EPOCHS = os.path.join(HERE, "known-epochs.json")
DEFAULT_API = "https://openauthority.dev/api"
REKOR = "https://rekor.sigstore.dev"
TUF = "https://tuf-repo-cdn.sigstore.dev"
MAX_ANCHOR_SKEW_SECONDS = 120
# The Worker retries an anchor that failed (Rekor or the timestamp service was down). A checkpoint
# younger than this missing an anchor is a warning (retry pending); older, a failure.
ANCHOR_PENDING_SECONDS = 24 * 3600
STATE_VERSION = 1
REKOR_MAX_UNREACHABLE = 10
# New entries under the log key, beyond those the log accounts for, that one run looks at: anyone can add copies
REKOR_MAX_NEW = 1000
REKOR_UUID = re.compile("([0-9a-f]{16})?[0-9a-f]{64}")   # a tree id, in most, and the entry's leaf hash
# The monitor is meant to run hourly. GitHub runs scheduled workflows on a best-effort basis (runs come late or not
# at all), so a run that finds the last passing run older than this warns: a gap is time nobody was watching.
MAX_RUN_GAP_HOURS = 12


# ======================================================================
# Crypto helpers
# ======================================================================


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def pem_to_der(pem: str) -> bytes:
    return b64d("".join(l for l in pem.strip().splitlines() if not l.startswith("-----")))


def load_spki(der: bytes):
    return serialization.load_der_public_key(der)


def ecdsa_der_ok(pub, sig: bytes, msg: bytes, prehashed: bool = False) -> bool:
    try:
        algo = ec.ECDSA(Prehashed(hashes.SHA256())) if prehashed else ec.ECDSA(hashes.SHA256())
        pub.verify(sig, msg, algo)
        return True
    except (InvalidSignature, ValueError):
        return False


def ecdsa_p1363_ok(pub, sig_b64: str, msg: bytes) -> bool:
    try:
        raw = b64d(sig_b64)
    except ValueError:   # binascii.Error is a ValueError
        return False
    if len(raw) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    return ecdsa_der_ok(pub, der, msg)


@dataclass
class LogKeys:
    """The log's keys as pinned in known-epochs.json (docs/LOG_KEYS.md): the ECDSA P-256 key, which signs
    checkpoints and releases up to the key transition (and Rekor anchors), and the hybrid Ed25519 +
    ML-DSA-65 keys that sign from the transition on."""
    p256: Any
    ed25519: Any = None
    mldsa: Any = None
    ed25519_raw: Optional[bytes] = None

    @classmethod
    def pinned(cls, epochs: dict) -> "LogKeys":
        keys = cls(load_spki(b64d(epochs["log_public_key"])))
        pins = epochs.get("log_keys")
        if pins:
            keys.ed25519_raw = b64d(pins["ed25519"])
            keys.ed25519 = ed25519.Ed25519PublicKey.from_public_bytes(keys.ed25519_raw)
            keys.mldsa = mldsa.MLDSA65PublicKey.from_public_bytes(b64d(pins["ml-dsa-65"]))
        return keys


def hybrid_problem(keys: LogKeys, sigs: Any, msg: bytes) -> Optional[str]:
    """None if both the Ed25519 and the ML-DSA-65 signature over msg verify with the pinned keys, else why not."""
    if keys.ed25519 is None:
        return "known-epochs.json pins no hybrid keys"
    sigs = as_obj(sigs) if isinstance(sigs, str) else sigs
    if not isinstance(sigs, dict) or not all(isinstance(sigs.get(k), str) for k in ("ed25519", "ml-dsa-65")):
        return "no Ed25519 and ML-DSA-65 signatures"
    for name, pub, sig in (("Ed25519", keys.ed25519, sigs["ed25519"]), ("ML-DSA-65", keys.mldsa, sigs["ml-dsa-65"])):
        try:
            pub.verify(b64d(sig), msg)
        except (InvalidSignature, ValueError):   # binascii.Error is a ValueError
            return f"the {name} signature does not verify"
    return None


def sth_message(c: dict) -> bytes:
    """What every signature over a checkpoint covers (treeHeadMessage in src/merkle/checkpoints.ts)."""
    return jcs({"version": "1.0.0", "treeSize": c["tree_size"], "rootHash": c["root_hash"],
                "timestamp": c["timestamp"], "previousSTH": c["previous_checkpoint_hash"]}).encode()


def key_transition(cps: list[dict]) -> Optional[dict]:
    """The first checkpoint with hybrid signatures, or None."""
    return next((c for c in cps if c.get("signatures")), None)


def as_obj(v: Any) -> Any:
    return json.loads(v) if isinstance(v, str) else v


# ======================================================================
# Results
# ======================================================================


@dataclass
class Check:
    section: str
    label: str
    ok: bool
    detail: str = ""
    warn_only: bool = False


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    unfetched: list[str] = field(default_factory=list)   # the parts that could not be checked, as their data could not be fetched

    def add(self, section: str, label: str, ok: bool, detail: str = "", warn_only: bool = False) -> bool:
        self.checks.append(Check(section, label, bool(ok), detail, warn_only))
        return bool(ok)

    def failures(self) -> list[Check]:
        return [c for c in self.checks if not c.ok and not c.warn_only]

    def warnings(self) -> list[Check]:
        return [c for c in self.checks if not c.ok and c.warn_only]

    def text(self) -> str:
        lines = []
        for k, v in self.facts.items():
            lines.append(f"{k}: {v}")
        section = None
        for c in self.checks:
            if c.section != section:
                section = c.section
                lines.append(f"\n== {section} ==")
            tag = "PASS" if c.ok else ("WARN" if c.warn_only else "FAIL")
            lines.append(f"  [{tag}] {c.label}" + (f" — {c.detail}" if c.detail else ""))
        n_fail, n_warn = len(self.failures()), len(self.warnings())
        lines.append(f"\n{len(self.checks) - n_fail - n_warn}/{len(self.checks)} checks passed"
                     + (f", {n_warn} warning(s)" if n_warn else "")
                     + (f", {n_fail} FAILED" if n_fail else ""))
        lines += [f"NOT CHECKED: {u}" for u in self.unfetched]
        return "\n".join(lines)

    def as_json(self) -> dict:
        return {"facts": self.facts, "checks": [c.__dict__ for c in self.checks],
                "failed": len(self.failures()), "warnings": len(self.warnings()), "unfetched": self.unfetched}


def _ids(xs: list, limit: int = 12) -> str:
    return f"{len(xs)}: {xs[:limit]}{'…' if len(xs) > limit else ''}"


# ======================================================================
# Snapshot
# ======================================================================


@dataclass
class Snapshot:
    export: dict
    tree_head: dict
    public_key_b64: str
    checkpoints: list[dict]
    inclusion: dict[int, dict]
    consistency: dict[tuple[int, int], dict]
    taken_at: float = 0.0
    release: Optional[dict] = None          # /api/export?format=json, or None if not published
    certificates: list = field(default_factory=list)  # /api/certificates (active + probationary)
    evidence: dict = field(default_factory=dict)      # sha256 -> exact bytes served by /api/evidence/<sha256>
    # CA id -> PEM: both sides of each re-enrollment, the CAs of sampled checks, and those the release leaves out
    ca_certs: dict = field(default_factory=dict)
    key_info: dict = field(default_factory=dict)           # /api/transparency/public-key, as served


def release_check_ids(release: Optional[dict], logs: list[dict]) -> set[int]:
    """The ids of the log's entries that a release's evidence shows."""
    shown = {e.get("leaf_hash") for doc in (release or {}).get("release", {}).get("evidence", []) for e in doc.get("entries", [])
             if isinstance(e.get("leaf_hash"), str)}
    return {l["id"] for l in logs if l["leaf_hash"] in shown}


class OpenAuthorityAPI:
    def __init__(self, base: str, http):
        self.base, self.http = base.rstrip("/"), http

    def json(self, path: str) -> Any:
        return read_json(self.http.get(self.base + path))

    def checkpoints(self) -> list[dict]:
        out, page = [], 1
        while True:
            body = self.json(f"/transparency/checkpoints?page={page}&limit=100")
            out += body["checkpoints"]
            if not body["checkpoints"] or page >= body["pagination"]["totalPages"]:
                break
            page += 1
        return sorted(out, key=lambda c: c["id"])

    def snapshot(self, sample_ids: Callable[[list[dict]], list[int]],
                 consistency_pairs: Callable[[int], list[tuple[int, int]]]) -> Snapshot:
        # The log can grow while we read it; retry until the tree head is the same before and after everything that
        # has to agree was read.
        for _ in range(3):
            taken_at = time.time()
            before = self.json("/transparency/tree-head")
            checkpoints = self.checkpoints()
            export = self.json("/audit/export?format=json")
            logs = [l for l in export["logs"] if l.get("leaf_hash")]
            inclusion = {i: self.json(f"/transparency/proof/{i}") for i in sample_ids(logs)}
            consistency = {(m, n): self.json(f"/transparency/consistency?oldSize={m}&newSize={n}")
                           for m, n in consistency_pairs(before["treeSize"])}
            release = self.release()
            certs = self.certificates()
            after = self.json("/transparency/tree-head")
            stable = (before["treeSize"], before["rootHash"], before.get("currentTreeSize")) == \
                (after["treeSize"], after["rootHash"], after.get("currentTreeSize"))
            # A published head (checkpoint) may lag the log; a legacy head covers all of it.
            covered = after.get("currentTreeSize", after["treeSize"])
            if stable and export["merkle_tree"]["size"] == covered:
                break
        else:
            raise FetchError("log kept changing while being read; try again")
        key_info = self.json("/transparency/public-key")
        key = key_info["publicKey"]
        evidence = {}
        # The sampled checks, and those that the release rests on
        ids = set(inclusion) | release_check_ids(release, logs)
        for l in [l for l in logs if l["id"] in ids and l["check_type"] in ("dns", "whois")]:
            m = EVIDENCE_REF.search(l.get("details") or "")
            if m and m.group(1) not in evidence:
                try:
                    evidence[m.group(1)] = self.http.get(f"{self.base}/evidence/{m.group(1)}")
                except FetchError:
                    evidence[m.group(1)] = None
        # Both certificates of every re-enrollment, to check the key and the narrowing here, those that the
        # sampled checks were for, and those of the CAs that the release leaves out
        ca_ids = [l["ca_id"] for l in logs if l["id"] in ids and l["check_type"] in ("dns", "whois")]
        released = {c.get("ca_id") for c in (release or {}).get("release", {}).get("manifest", {}).get("certificates", [])}
        ca_ids += [l["ca_id"] for l in logs if l["check_type"] == "certificate_added" and l["ca_id"] not in released]
        for l in logs:
            m = REENROLLED_FROM.match(l.get("details") or "") if l["check_type"] == "certificate_reenrolled" else None
            ca_ids += [l["ca_id"], int(m.group(1))] if m else []
        ca_certs: dict[int, Optional[str]] = {}
        for ca_id in dict.fromkeys(ca_ids):
            try:
                ca_certs[ca_id] = self.json(f"/certificate/{ca_id}").get("pem_data")
            except FetchError:
                ca_certs[ca_id] = None
        return Snapshot(export, after, key, checkpoints, inclusion, consistency, taken_at, release, certs, evidence,
                        ca_certs, key_info)

    def release(self) -> Optional[dict]:
        try:
            release = self.json("/export?format=json")
        except FetchError as e:
            if e.status != 503:
                raise
            return None
        return release if "release" in release else None   # pre-release servers

    def certificates(self) -> list[dict]:
        certs, page = [], 1
        while True:
            body = self.json(f"/certificates?page={page}&limit=100")
            certs += body["certificates"]
            if not body["certificates"] or page >= body["pagination"].get("totalPages", 1):
                return certs
            page += 1


class Sigstore:
    def __init__(self, http, rekor: str = REKOR, tuf: str = TUF):
        self.http, self.rekor, self.tuf = http, rekor.rstrip("/"), tuf.rstrip("/")

    def trusted_root(self) -> dict:
        ts = json.loads(self.http.get(f"{self.tuf}/timestamp.json"))
        sv = ts["signed"]["meta"]["snapshot.json"]["version"]
        snap = json.loads(self.http.get(f"{self.tuf}/{sv}.snapshot.json"))
        tv = snap["signed"]["meta"]["targets.json"]["version"]
        targets = json.loads(self.http.get(f"{self.tuf}/{tv}.targets.json"))
        h = targets["signed"]["targets"]["trusted_root.json"]["hashes"]["sha256"]
        raw = self.http.get(f"{self.tuf}/targets/{h}.trusted_root.json")
        if hashlib.sha256(raw).hexdigest() != h:
            raise FetchError("trusted_root.json does not match its TUF targets hash")
        return json.loads(raw)

    def served_key(self) -> bytes:
        return pem_to_der(self.http.get(f"{self.rekor}/api/v1/log/publicKey").decode())

    def entry(self, uuid: str) -> dict:
        return json.loads(self.http.get(f"{self.rekor}/api/v1/log/entries/{uuid}"))

    def entries_for_key(self, spki_b64: str) -> list[str]:
        pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(
            spki_b64[i:i + 64] for i in range(0, len(spki_b64), 64)) + "\n-----END PUBLIC KEY-----\n"
        body = {"publicKey": {"format": "x509", "content": base64.b64encode(pem.encode()).decode()}}
        return json.loads(self.http.post_json(f"{self.rekor}/api/v1/index/retrieve", body))


# ======================================================================
# Checks
# ======================================================================


def check_log(snap: Snapshot, keys: LogKeys, R: Report) -> tuple[Tree, list[dict]]:
    S = "Log entries"
    logs = snap.export["logs"]
    with_leaf = [l for l in logs if l.get("leaf_hash")]
    R.add(S, "Every entry has a leaf hash", len(with_leaf) == len(logs),
          "" if len(with_leaf) == len(logs) else f"{len(logs) - len(with_leaf)} without")
    positions = [l["tree_position"] for l in with_leaf]
    dupes = sorted({p for p in positions if positions.count(p) > 1}) if len(set(positions)) != len(positions) else []
    R.add(S, "tree_position values are unique", not dupes, _ids(dupes) if dupes else "")
    R.add(S, "tree_position values are contiguous from 0", set(positions) == set(range(len(positions))))
    by_pos = sorted(with_leaf, key=lambda l: l["tree_position"])
    R.add(S, "Log order matches entry id order", all(a["id"] < b["id"] for a, b in pairwise(by_pos)))
    R.add(S, "Timestamps never go backwards",
          all(a["checked_at"] <= b["checked_at"] for a, b in pairwise(by_pos)))
    # The checkpoints' times are anchored, so an entry's own time can't be far from when it was logged: a check
    # dated ahead would stay fresh until then, and one dated back would shorten probation
    misdated, start, earliest = [], 0, None
    for c in snap.checkpoints:
        at = parse_iso(c["timestamp"])
        for l in by_pos[start:c["tree_size"]]:
            t = parse_iso(l["checked_at"])
            if t > at + CLOCK_SKEW or (earliest and t < earliest - CLOCK_SKEW):
                misdated.append(l["id"])
        start, earliest = max(start, c["tree_size"]), at
    R.add(S, "Every entry is dated between the checkpoint before it and the one that covers it", not misdated,
          _ids(misdated) if misdated else "")
    bad = []
    for l in by_pos:
        if leaf_hash(canonical_entry(l).encode()).hex() != l["leaf_hash"]:
            bad.append(l["id"])
    R.add(S, "Leaf hash = SHA-256(0x00 || JCS(entry))", not bad, _ids(bad) if bad else f"{len(by_pos)} entries")

    tree = Tree([bytes.fromhex(l["leaf_hash"]) for l in by_pos])
    n = len(by_pos)
    root = tree.root(n).hex() if n else ""
    R.facts["tree_size"] = n
    R.facts["root"] = root

    S = "Tree head"
    th = snap.tree_head
    R.add(S, "Export root equals recomputed root",
          snap.export["merkle_tree"] == {"root": root, "size": n})
    msg = jcs({k: th[k] for k in ("version", "treeSize", "rootHash", "timestamp", "previousSTH")}).encode()
    if th.get("signatures"):
        problem = hybrid_problem(keys, th["signatures"], msg)
        R.add(S, "Tree head signatures verify with the pinned hybrid keys", problem is None, problem or "")
    else:
        R.add(S, "Tree head signature verifies with the pinned key",
              bool(th.get("signature")) and ecdsa_p1363_ok(keys.p256, th["signature"], msg))
    if "checkpointHash" in th:
        # Published head = the latest stored checkpoint (never signed on demand).
        latest = snap.checkpoints[-1] if snap.checkpoints else None
        R.add(S, "Tree head is the latest checkpoint", bool(latest) and (
            th["checkpointId"], th["checkpointHash"], th["treeSize"], th["rootHash"], th["timestamp"],
            th["previousSTH"], th.get("signature"), as_obj(th.get("signatures"))) == (
            latest["id"], latest["checkpoint_hash"], latest["tree_size"], latest["root_hash"],
            latest["timestamp"], latest["previous_checkpoint_hash"], latest.get("signature"),
            as_obj(latest.get("signatures"))))
        R.add(S, "Tree head root equals MTH of its tree size",
              1 <= th["treeSize"] <= n and tree.root(th["treeSize"]).hex() == th["rootHash"])
        R.add(S, "Reported current size equals the log", th.get("currentTreeSize") == n)
    else:
        # Legacy: a head signed on request over the whole log.
        R.add(S, "Signed tree head equals recomputed root", th["treeSize"] == n and th["rootHash"] == root)
        if snap.checkpoints:
            R.add(S, "Tree head chains to the latest checkpoint",
                  th["previousSTH"] == snap.checkpoints[-1]["checkpoint_hash"])
    return tree, by_pos


def checkpoint_data(c: dict) -> bytes:
    return jcs({k: c[k] for k in ("tree_size", "root_hash", "timestamp", "previous_checkpoint_hash")}).encode()


def check_checkpoints(snap: Snapshot, tree: Tree, keys: LogKeys, R: Report, pinned_transition: Optional[dict] = None) -> None:
    S = "Checkpoints"
    cps, n = snap.checkpoints, len(tree.leaves)
    R.add(S, "Checkpoints published", bool(cps), f"{len(cps)}")
    fails: dict[str, list] = {}
    prev = None
    transition = key_transition(cps)
    for c in cps:
        def bad(label):
            fails.setdefault(label, []).append(c["id"])
        size = c["tree_size"]
        if prev and size < prev["tree_size"]:
            bad("tree size decreased")
        if prev and c["timestamp"] < prev["timestamp"]:
            bad("timestamp went backwards")
        if parse_iso(c["timestamp"]).timestamp() > snap.taken_at + CLOCK_SKEW.total_seconds():
            bad("dated in the future")
        if not 1 <= size <= n:
            bad("tree size outside the log")
        elif tree.root(size).hex() != c["root_hash"]:
            bad("root_hash != MTH of the log prefix")
        if c["previous_checkpoint_hash"] != (prev["checkpoint_hash"] if prev else "GENESIS"):
            bad("does not chain to the previous checkpoint")
        if hashlib.sha256(checkpoint_data(c)).hexdigest() != c["checkpoint_hash"]:
            bad("checkpoint_hash does not match contents")
        sig_msg = sth_message(c)
        # P-256 up to and including the key transition; the hybrid keys from it on (docs/LOG_KEYS.md)
        after = transition is not None and c["id"] > transition["id"]
        at = transition is not None and c["id"] == transition["id"]
        if after or at:
            if not c.get("signatures"):
                bad("not hybrid-signed after the key transition")
            elif hybrid_problem(keys, c["signatures"], sig_msg):
                bad("hybrid signature does not verify")
        if after:
            if c.get("signature"):
                bad("signed with P-256 after the key transition")
        elif at and prev is not None and not c.get("signature"):
            bad("key transition not cross-signed with P-256")
        elif not at and not c.get("signature"):
            bad("unsigned")
        if not after and c.get("signature") and not ecdsa_p1363_ok(keys.p256, c["signature"], sig_msg):
            bad("signature does not verify")
        prev = c
    for label, title in [
        ("root_hash != MTH of the log prefix", "Every root equals MTH of the log prefix"),
        ("tree size decreased", "Tree size never decreases"),
        ("timestamp went backwards", "Timestamps never go backwards"),
        ("dated in the future", "No checkpoint is dated in the future"),
        ("tree size outside the log", "Every tree size is within the log"),
        ("does not chain to the previous checkpoint", "Every checkpoint chains to the previous one"),
        ("checkpoint_hash does not match contents", "Every checkpoint_hash matches its contents"),
        ("unsigned", "Every checkpoint is signed"),
        ("signature does not verify", "Every signature verifies with the pinned key"),
    ]:
        ids = fails.get(label, [])
        R.add(S, title, not ids, f"{label}: {_ids(ids)}" if ids else "")
    if transition is not None or pinned_transition is not None or keys.ed25519 is not None:
        for label, title in [
            ("not hybrid-signed after the key transition", "Every checkpoint from the key transition on is signed with the hybrid keys"),
            ("hybrid signature does not verify", "Every hybrid signature verifies with the pinned hybrid keys"),
            ("signed with P-256 after the key transition", "No checkpoint after the key transition is signed with P-256"),
            ("key transition not cross-signed with P-256", "The key transition checkpoint is also signed with the P-256 key"),
        ]:
            ids = fails.get(label, [])
            R.add(S, title, not ids, f"{label}: {_ids(ids)}" if ids else "")
        if pinned_transition is not None:
            ok = transition is not None and (transition["id"], transition["checkpoint_hash"]) == (
                pinned_transition["checkpoint_id"], pinned_transition["checkpoint_hash"])
            R.add(S, "The key transition is the one pinned in known-epochs.json", ok,
                  "" if ok else f"pinned checkpoint {pinned_transition['checkpoint_id']}, log has "
                  f"{transition['id'] if transition else 'no hybrid-signed checkpoint'}")
        elif transition is not None:
            R.add(S, "The key transition is pinned in known-epochs.json", False,
                  f"checkpoint {transition['id']} ({transition['checkpoint_hash']}): pin it as key_transition",
                  warn_only=True)

    S = "Stored consistency proofs"
    missing, wrong, noncanon = [], [], []
    for a, b in pairwise(cps):
        cp = as_obj(b.get("consistency_proof"))
        if not cp:
            missing.append(b["id"])
            continue
        inner = cp.get("proof", {})
        path = inner.get("proof", []) if isinstance(inner, dict) else inner
        if cp.get("from_tree_size") != a["tree_size"] or cp.get("to_tree_size") != b["tree_size"] \
                or not verify_consistency(a["tree_size"], b["tree_size"], bytes.fromhex(a["root_hash"]),
                                          bytes.fromhex(b["root_hash"]), [bytes.fromhex(h) for h in path]):
            wrong.append(b["id"])
        elif b["tree_size"] <= n and [h.hex() for h in tree.proof(a["tree_size"], b["tree_size"])] != path:
            noncanon.append(b["id"])
    R.add(S, "Every consecutive pair has a stored proof", not missing, _ids(missing) if missing else "")
    R.add(S, "Every stored proof verifies (RFC 9162)", not wrong,
          _ids(wrong) if wrong else f"{max(len(cps) - 1, 0) - len(missing)}")
    R.add(S, "Every stored proof equals RFC 6962 PROOF(m, D[n])", not noncanon, _ids(noncanon) if noncanon else "")


def check_proofs(snap: Snapshot, tree: Tree, by_pos: list[dict], R: Report) -> None:
    S = "Inclusion proofs"
    by_id = {l["id"]: l for l in by_pos}
    n = len(tree.leaves)
    bad: dict[str, list] = {}
    for eid, body in snap.inclusion.items():
        p, l = body["proof"], by_id.get(eid)
        def fail(label):
            bad.setdefault(label, []).append(eid)
        if l is None or p["leafHash"] != l["leaf_hash"] or p["leafIndex"] != l["tree_position"]:
            fail("does not describe the entry")
            continue
        size = p["treeSize"]
        if not 1 <= size <= n or p["root"] != tree.root(size).hex():
            fail("root is not MTH(treeSize)")
            continue
        sib = [bytes.fromhex(s["hash"]) for s in p["siblings"]]
        h = bytes.fromhex(p["leafHash"])
        for s in p["siblings"]:
            h = node_hash(bytes.fromhex(s["hash"]), h) if s["position"] == "left" else node_hash(h, bytes.fromhex(s["hash"]))
        if h.hex() != p["root"]:
            fail("published siblings do not reach the root")
        if not verify_inclusion(p["leafIndex"], size, bytes.fromhex(p["leafHash"]), sib, bytes.fromhex(p["root"])):
            fail("is not a valid RFC 9162 audit path")
        elif [x.hex() for x in tree.path(p["leafIndex"], size)] != [s["hash"] for s in p["siblings"]]:
            fail("is not RFC 6962 PATH(m, D[n])")
    R.add(S, "Proofs checked", bool(snap.inclusion), f"{len(snap.inclusion)} of {n} entries")
    for label, title in [
        ("does not describe the entry", "Each proof is for the right entry and position"),
        ("root is not MTH(treeSize)", "Each proof's root is MTH(treeSize)"),
        ("published siblings do not reach the root", "Published siblings reach the root"),
        ("is not a valid RFC 9162 audit path", "Each proof is a valid RFC 9162 audit path"),
        ("is not RFC 6962 PATH(m, D[n])", "Each proof equals RFC 6962 PATH(m, D[n])"),
    ]:
        ids = bad.get(label, [])
        R.add(S, title, not ids, f"{label}: {_ids(ids)}" if ids else "")

    S = "Live consistency proofs"
    wrong = []
    for (m, nn), body in snap.consistency.items():
        p = body["proof"]
        path = p.get("proof", []) if isinstance(p, dict) else p
        good = 1 <= m <= nn <= n and verify_consistency(m, nn, tree.root(m), tree.root(nn),
                                                         [bytes.fromhex(h) for h in path])
        if not good or (m < nn and [h.hex() for h in tree.proof(m, nn)] != path):
            wrong.append(f"{m}->{nn}")
    R.add(S, "Live proofs verify and equal PROOF(m, D[n])", not wrong,
          _ids(wrong) if wrong else f"{len(snap.consistency)} pairs")


def published_p256_messages(snap: Snapshot, epochs: dict, origin: str) -> set[str]:
    """The SHA-256 of every message that the log is known to have signed with its P-256 key: anyone can put such a
    signature in Rekor, again or for the first time, as it takes only the signature and the public key."""
    out = {e.get("checkpoint_hash") for ep in epochs["epochs"] for e in ep.get("rekor_entries", [])}
    for c in snap.checkpoints:
        note = f"{origin}\n{c['tree_size']}\n{base64.b64encode(bytes.fromhex(c['root_hash'])).decode()}\n"
        out |= {c["checkpoint_hash"], hashlib.sha256(sth_message(c)).hexdigest(), hashlib.sha256(note.encode()).hexdigest()}
    if snap.release:
        out.add(hashlib.sha256(jcs(snap.release["release"]["manifest"]).encode()).hexdigest())
    return out


def rekor_data_hash(entry: dict) -> Optional[str]:
    """What the signature in a Rekor entry covers: the first 32 bytes of the digest it is about, which is all that
    ECDSA P-256 uses of a longer one. None if the entry isn't of a kind that names a digest."""
    try:
        body = json.loads(b64d(entry["body"]))
        digest = body["spec"]["data"]["hash"]
        # (in lower case: Rekor takes the digits in either, and so the same signature again)
        return str(digest["value"])[:64].lower() if body["kind"] in ("hashedrekord", "rekord") else None
    except (KeyError, TypeError, ValueError):
        return None


def check_anchors(snap: Snapshot, sig: Sigstore, key_der: bytes, key_pub, epochs: dict, state: dict,
                  full: bool, require_rfc3161: bool, R: Report, origin: str = DEFAULT_ORIGIN) -> None:
    S = "Sigstore trust"
    tr = sig.trusted_root()
    rekor_keys = {b64d(t["logId"]["keyId"]).hex(): load_spki(b64d(t["publicKey"]["rawBytes"]))
                  for t in tr.get("tlogs", [])}
    served = sig.served_key()
    R.add(S, "Rekor's served key is in Sigstore's TUF trusted root",
          hashlib.sha256(served).hexdigest() in rekor_keys)

    cps = snap.checkpoints
    verified = state.setdefault("verified_anchors", {})
    S = "Rekor anchors"
    fails: dict[str, list] = {}
    late: list[str] = []      # anchored after a retry: proven to exist only from the anchor's time
    pending: list = []        # recent checkpoints whose anchor is still being retried
    skews: list[float] = []
    checked = 0
    unreachable: list[str] = []   # Rekor entries that couldn't be asked for: Rekor's fault, not the log's

    def fetch_entry(uuid: str) -> dict:
        if len(unreachable) >= REKOR_MAX_UNREACHABLE:   # each took every retry: don't spend the whole run on it
            raise FetchError("Rekor doesn't answer")
        return sig.entry(uuid)

    for c in cps:
        def bad(label, extra=None):
            fails.setdefault(label, []).append(c["id"] if extra is None else f"{c['id']} ({extra})")
        age = snap.taken_at - parse_iso(c["timestamp"]).timestamp()
        # (one dated ahead must not stay "pending" until then)
        retrying = -CLOCK_SKEW.total_seconds() <= age < ANCHOR_PENDING_SECONDS
        uuid = c.get("rekor_entry_uuid")
        if not uuid:
            if retrying:
                pending.append(f"{c['id']} (Rekor)")
            else:
                bad("no Rekor entry recorded")
            continue
        if not full and verified.get(str(c["id"])) == [c["checkpoint_hash"], uuid]:
            continue
        checked += 1
        try:
            if not REKOR_UUID.fullmatch(uuid):
                raise FetchError("no entry can have this UUID", 400)
            resp = fetch_entry(uuid)
        except FetchError as e:
            if e.refused:
                bad("Rekor entry not retrievable")
            else:
                unreachable.append(str(e))
            continue
        if list(resp) != [uuid]:
            bad("Rekor returned a different entry")
            continue
        e = resp[uuid]
        raw = b64d(e["body"])
        body = json.loads(raw)
        lh = leaf_hash(raw)
        ok = True
        if e["logIndex"] != c.get("rekor_log_index"):
            bad("logIndex differs from the checkpoint's"); ok = False
        if uuid[16:] != lh.hex():
            bad("UUID is not the entry's leaf hash"); ok = False
        spec = body.get("spec", {})
        if body.get("kind") != "hashedrekord" or \
                spec.get("data", {}).get("hash") != {"algorithm": "sha256", "value": c["checkpoint_hash"]}:
            bad("entry does not commit to the checkpoint hash"); ok = False
        try:
            entry_key = pem_to_der(b64d(spec["signature"]["publicKey"]["content"]).decode())
        except (KeyError, TypeError, ValueError):   # missing, not text, or not base64
            entry_key = b""
        if entry_key != key_der:
            bad("entry is not under the pinned log key"); ok = False
        elif not ecdsa_der_ok(key_pub, b64d(spec["signature"]["content"]), checkpoint_data(c)):
            bad("entry signature does not verify over the checkpoint"); ok = False
        rk = rekor_keys.get(e["logID"])
        if rk is None:
            bad("entry's Rekor log is not in the trusted root"); ok = False
        else:
            set_msg = jcs({"body": e["body"], "integratedTime": e["integratedTime"],
                           "logID": e["logID"], "logIndex": e["logIndex"]}).encode()
            if not ecdsa_der_ok(rk, b64d(e["verification"]["signedEntryTimestamp"]), set_msg):
                bad("SignedEntryTimestamp does not verify"); ok = False
            ip = e["verification"]["inclusionProof"]
            if not verify_inclusion(ip["logIndex"], ip["treeSize"], lh, [bytes.fromhex(h) for h in ip["hashes"]],
                                    bytes.fromhex(ip["rootHash"])):
                bad("Rekor inclusion proof does not verify"); ok = False
            head, _, sigs = ip["checkpoint"].partition("\n\n")
            lines = head.split("\n")
            try:
                note_ok = len(lines) >= 3 and lines[1] == str(ip["treeSize"]) and \
                    b64d(lines[2]) == bytes.fromhex(ip["rootHash"])
                note_sig = any(
                    ecdsa_der_ok(rk, b64d(m.group(1))[4:], (head + "\n").encode())
                    for m in (re.match(r"^— \S+ (\S+)$", s) for s in sigs.strip().split("\n")) if m)
            except ValueError:   # malformed base64 or hex from Rekor
                note_ok = note_sig = False
            if not note_ok or not note_sig:
                bad("Rekor tree head does not match or verify"); ok = False
        skew = (datetime.fromtimestamp(e["integratedTime"], tz=timezone.utc) - parse_iso(c["timestamp"])).total_seconds()
        skews.append(skew)
        if skew < -5:
            bad("integrated before the checkpoint time", f"{skew:+.0f}s"); ok = False
        elif skew > MAX_ANCHOR_SKEW_SECONDS:
            late.append(f"{c['id']} (Rekor {skew / 3600:+.1f}h)"); ok = False   # re-checked, so it stays visible

        rfc_ok = True
        tokens = [a for a in as_obj(c.get("external_anchors")) or [] if a.get("type") == "rfc3161"]
        if not tokens:
            if retrying:
                pending.append(f"{c['id']} (RFC 3161)"); rfc_ok = False
            elif require_rfc3161:
                bad("no RFC 3161 token"); rfc_ok = False
        else:
            rfc_ok = _check_rfc3161(c, tokens[0]["proof"], bad, late)
        if ok and rfc_ok:
            verified[str(c["id"])] = [c["checkpoint_hash"], uuid]

    R.add(S, "Anchors checked this run", True,
          f"{checked} new or re-checked, {len(cps) - checked} already verified" if not full else f"{checked} (full)")
    for label, title in [
        ("no Rekor entry recorded", "Every checkpoint records a Rekor entry"),
        ("Rekor entry not retrievable", "Every entry can be fetched from Rekor"),
        ("Rekor returned a different entry", "Rekor returns the recorded entry"),
        ("logIndex differs from the checkpoint's", "Rekor logIndex matches the checkpoint"),
        ("UUID is not the entry's leaf hash", "Entry UUID is its RFC 6962 leaf hash"),
        ("entry does not commit to the checkpoint hash", "Entry commits to the checkpoint hash"),
        ("entry is not under the pinned log key", "Entry carries the pinned log key"),
        ("entry signature does not verify over the checkpoint", "Entry signature verifies over the checkpoint"),
        ("entry's Rekor log is not in the trusted root", "Entry's Rekor log is in the TUF trusted root"),
        ("SignedEntryTimestamp does not verify", "Rekor SignedEntryTimestamp verifies"),
        ("Rekor inclusion proof does not verify", "Rekor inclusion proof verifies"),
        ("Rekor tree head does not match or verify", "Rekor tree head matches and verifies"),
        ("integrated before the checkpoint time", "No Rekor entry predates its checkpoint"),
    ]:
        ids = fails.pop(label, [])
        if ids or not (unreachable and title == "Every entry can be fetched from Rekor"):
            R.add(S, title, not ids, f"{label}: {_ids(ids)}" if ids else "")
    if pending:
        R.add(S, "Every checkpoint is anchored", False,
              f"anchor missing, retry pending (under {ANCHOR_PENDING_SECONDS // 3600}h old): {_ids(pending)}",
              warn_only=True)
    if late:
        R.add(S, "Every anchor was made when its checkpoint was", False,
              f"anchored late, after a retry; these are proven to exist only from the anchor's time: {_ids(late)}",
              warn_only=True)
    S = "RFC 3161 timestamps"
    for label, ids in sorted(fails.items()):
        R.add(S, "RFC 3161 token check", False, f"{label}: {_ids(ids)}")
    if not any(c.section == S for c in R.checks):
        R.add(S, "Every token verifies (OpenSSL) and none predates its checkpoint", True)
    if skews:
        s = sorted(skews)
        R.facts["rekor_skew"] = f"median {s[len(s) // 2]:+.1f}s, max {s[-1]:+.1f}s"

    # ---- Every Rekor entry under the log key is accounted for ----
    S = "Epochs"
    current = epochs["epochs"][-1]
    genesis = current.get("genesis", {})
    R.add(S, "First checkpoint is the recorded genesis",
          bool(cps) and cps[0]["id"] == genesis.get("checkpoint_id")
          and cps[0]["checkpoint_hash"] == genesis.get("checkpoint_hash"),
          "" if cps and cps[0]["checkpoint_hash"] == genesis.get("checkpoint_hash") else
          "the log's first checkpoint changed: an undeclared reset or rewrite")
    retired = {e["uuid"][-64:] for ep in epochs["epochs"] if ep.get("status") == "retired"
               for e in ep.get("rekor_entries", [])}
    current_ids = {c["rekor_entry_uuid"][-64:] for c in cps if c.get("rekor_entry_uuid")}
    try:
        indexed = {u[-64:] for u in sig.entries_for_key(snap.public_key_b64)}
    except FetchError as e:
        R.add(S, "Rekor index search", False, str(e), warn_only=True)
        if unreachable:
            R.unfetched.append(f"{len(unreachable)} Rekor entries: {unreachable[0]}")
        return
    candidates = sorted(indexed - current_ids - retired)
    # A checkpoint created after our snapshot can already be in Rekor. Entries
    # integrated after the snapshot started are reported as warnings and
    # checked properly on the next run; anything older is unexplained.
    # A copy: a signature that the log published, put in Rekor once more. It shows nothing that the log doesn't.
    # Anyone can add any number of them, so each is fetched once: its UUID is the hash of what it says. The new ones
    # are taken in a random order, up to a limit, or those beyond it could be kept waiting for good.
    unexplained, newer = [], []
    known = state.setdefault("rekor_copies", [])
    copies = sorted(set(candidates) & set(known))
    fresh = sorted(set(candidates) - set(copies))
    random.shuffle(fresh)
    signed = published_p256_messages(snap, epochs, origin) if fresh else set()
    full_uuid = {u[-64:]: u for u in sig.entries_for_key(snap.public_key_b64)} if fresh else {}
    for leaf in fresh[:REKOR_MAX_NEW]:
        try:
            e = next(iter(fetch_entry(full_uuid[leaf]).values()))
            if e["integratedTime"] >= snap.taken_at - 5:
                newer.append(full_uuid[leaf])
            elif rekor_data_hash(e) in signed and leaf_hash(b64d(e["body"])).hex() == leaf:
                copies.append(leaf)
                known.append(leaf)
            else:
                unexplained.append(full_uuid[leaf])
        except FetchError as err:
            if err.refused:
                unexplained.append(leaf)
            else:
                unreachable.append(str(err))
        except (KeyError, StopIteration):
            unexplained.append(leaf)
    R.add(S, "Every Rekor entry under the log key is a checkpoint or a declared retired entry",
          not unexplained, f"{len(indexed)} indexed: {len(current_ids & indexed)} current, {len(retired & indexed)} retired"
          if not unexplained else f"{len(unexplained)} unexplained (signed with the log key but in no checkpoint "
                                   f"and no declared epoch): {unexplained[:5]}")
    if copies:
        R.add(S, "No published signature was put in Rekor again", False,
              f"{len(copies)} more for messages that the log published with their signatures, which anyone can add: {copies[:5]}",
              warn_only=True)
    if newer:
        R.add(S, "Entries newer than this snapshot", False,
              f"{len(newer)} created after the snapshot; checked on the next run", warn_only=True)
    if unreachable:
        R.unfetched.append(f"{len(unreachable)} Rekor entries: {unreachable[0]}")
    if len(fresh) > REKOR_MAX_NEW:
        R.unfetched.append(f"{len(fresh) - REKOR_MAX_NEW} new Rekor entries under the log key: one run looks at {REKOR_MAX_NEW}, "
                           "and the next goes on")
    not_indexed = sorted(current_ids - indexed)
    R.add(S, "Every checkpoint's entry appears in Rekor's search index", not not_indexed,
          f"{len(not_indexed)} missing (Rekor's index is best-effort; entries are verified by UUID above)",
          warn_only=True)


def _check_rfc3161(c: dict, token_b64: str, bad: Callable, late: Optional[list] = None) -> bool:
    if not shutil.which("openssl"):
        bad("RFC 3161 token not checked (openssl not installed)")
        return False
    ca = next((p for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                           "/etc/ssl/cert.pem") if os.path.exists(p)), None)
    with tempfile.NamedTemporaryFile(suffix=".tsr", delete=False) as fh:
        fh.write(b64d(token_b64))
        path = fh.name
    try:
        args = ["openssl", "ts", "-verify", "-in", path, "-digest", c["checkpoint_hash"]]
        if ca:
            args += ["-CAfile", ca]
        v = subprocess.run(args, capture_output=True, text=True, check=False)
        if "Verification: OK" not in v.stdout:
            bad("RFC 3161 token does not verify")
            return False
        t = subprocess.run(["openssl", "ts", "-reply", "-in", path, "-text"], capture_output=True, text=True, check=False)
        m = re.search(r"Time stamp: (.+)", t.stdout)
        if "Status: Granted" not in t.stdout or not m:
            bad("RFC 3161 status is not granted")
            return False
        gen = datetime.strptime(m.group(1).strip().replace(" GMT", ""), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
        skew = (gen - parse_iso(c["timestamp"])).total_seconds()
        if skew < -5:
            bad("RFC 3161 time is before the checkpoint time", f"{skew:+.0f}s")
            return False
        if skew > MAX_ANCHOR_SKEW_SECONDS:
            (late if late is not None else []).append(f"{c['id']} (RFC 3161 {skew / 3600:+.1f}h)")
            return False
        return True
    finally:
        os.unlink(path)


# ======================================================================
# Verification evidence
# ======================================================================

EVIDENCE_REF = re.compile(r"\[evidence sha256:([0-9a-f]{64})\]\Z")

# A DNS check counts only if two of these independent public resolvers, told apart by the host the
# evidence says was queried, returned the record. The operator's own resolver may appear in the
# evidence as a witness but never counts (src/verification/doh.ts applies the same rule).
INDEPENDENT_DOH_HOSTS = frozenset({"cloudflare-dns.com", "dns.google", "dns.quad9.net"})


def validate_dns_evidence(doc: dict) -> tuple[str, str]:
    """('proven' | 'weak' | 'unsigned' | 'unsupported' | 'no-chain' | 'invalid', detail) for a successful DNS check's evidence."""
    return assess_dns_evidence(doc)[:2]


def independent_answers(doc: dict) -> list[tuple[str, str, bytes]]:
    """(name, host, answer) for each independent resolver's answer in a DNS check's evidence. The operator's own
    resolver never counts, and an answer about another name, signed or not, is no evidence for this one."""
    out = []
    for r in doc.get("responses", []):
        q = r.get("query", "").lower().rstrip(".")
        if not r.get("ok") or not r.get("response") or q not in evidence_names(doc.get("domain", "")):
            continue
        try:
            host = urllib.parse.urlsplit(str(r.get("url"))).hostname
            if host in INDEPENDENT_DOH_HOSTS:
                out.append((q, host, b64d(r["response"])))
        except ValueError:   # not a URL, or not base64
            continue
    return out


def answers_with(raw: bytes, name: str, want: str) -> bool:
    """Whether a DNS message is a response to a question about `name`, with this TXT record in its answer section."""
    msg = parse_dns_txt(raw)
    return msg["is_response"] and msg["questions"] == [name] and any(no_space(t).lower() == want for t in msg["txt"])


def agreed_name(doc: dict) -> Optional[str]:
    """The name that the check passed at: the first of _openauthority.<domain> and <domain> for which two
    independent resolvers returned the record."""
    want = no_space(doc.get("expected_record", "")).lower()
    agree: dict[str, set] = {}
    for q, host, raw in independent_answers(doc):
        try:
            if answers_with(raw, q, want):
                agree.setdefault(q, set()).add(host)
        except (ValueError, IndexError):   # a truncated packet
            continue
    return next((q for q in evidence_names(doc.get("domain", "")) if len(agree.get(q, ())) >= 2), None)


def assess_dns_evidence(doc: dict) -> tuple[str, str, list[dict]]:
    """validate_dns_evidence, plus the validated chain's weak links (as src/verification/dnssec-check.ts):
    'weak' when a zone below the TLD uses a weak algorithm; weak links at the TLD or root leave it 'proven'.
    'unsupported' when it is signed only with an algorithm that the service can't check, and no zone of its name is
    proven signed: no better than unsigned (RFC 4035 §5.2). It is decided, as the service does, from the independent
    resolvers' answers for the name that the check passed at."""
    want = no_space(doc.get("expected_record", "")).lower()
    agreed = agreed_name(doc)
    names = (agreed,) if agreed else evidence_names(doc.get("domain", ""))
    signed: list[tuple[str, bytes]] = []
    for q, _, raw in independent_answers(doc):
        if q not in names:
            continue
        try:
            rrs = dns_rrs(raw)
            has_record = answers_with(raw, q, want)
        except (ValueError, IndexError):
            continue
        if has_record and any(rr.rtype == T_RRSIG and rr.name == q for rr in rrs):
            signed.append((q, raw))
    if signed and not doc.get("dnssec_chain"):
        return "no-chain", "signed answer, but no DNSKEY/DS chain was recorded", []
    try:
        at = int(parse_iso(doc["captured_at"]).timestamp())
        chain_msgs = [b64d(e["response"]) for e in doc.get("dnssec_chain") or [] if e.get("response")]
        # Unsigned, unless the evidence itself proves that a zone holding the name is signed
        if not signed:
            zone = DnssecValidator(chain_msgs, at, algorithms=SERVICE_ALGORITHMS).signed_zone_of(names[0])
            return ("unsigned", "", []) if zone is None else \
                ("invalid", f"{zone} is DNSSEC-signed, but no answer carried signatures", [])
    except (KeyError, ValueError, IndexError):
        return ("invalid", "evidence time or chain is unreadable", []) if signed else ("unsigned", "", [])
    reasons, checkable = [], False
    for q, raw in signed:
        v = None
        try:
            v = DnssecValidator([raw] + chain_msgs, at)
            # Only the TXT record itself counts, not other TXT records in the RRset
            zone = v.validate(q, T_TXT)
        except (DnssecError, ValueError, IndexError) as e:
            checkable = checkable or v is None or v.has_supported_signature(q, T_TXT)
            reasons.append(str(e))
            continue
        links = v.weak_links(zone)
        own = [w for w in links if is_own_zone(w["zone"])]
        if own:
            return "weak", f"{q} signed by {zone or '.'}, with weak algorithms in its own zones: {weak_text(own)}", links
        return "proven", f"{q} signed by {zone or '.'}", links
    if not checkable and DnssecValidator(chain_msgs, at, algorithms=SERVICE_ALGORITHMS).signed_zone_of(signed[0][0]) is None:
        return "unsupported", "signed only with algorithms the service can't check, and no zone of its name is proven signed", []
    return "invalid", reasons[0], []


def _txt_text(rdata: bytes) -> str:
    parts, i = [], 0
    while i < len(rdata):
        parts.append(rdata[i + 1:i + 1 + rdata[i]])
        i += 1 + rdata[i]
    return no_space(b"".join(parts).decode("utf-8", "replace")).lower()


def check_evidence(snap: Snapshot, by_pos: list[dict], R: Report, dns: Optional[LiveDns] = None) -> None:
    S = "Verification evidence"
    silent = [l["id"] for l in by_pos if l["check_type"] in ("dns", "whois") and parse_iso(l["checked_at"]) >= EVIDENCE_SINCE
              and not EVIDENCE_REF.search(l.get("details") or "")]
    R.add(S, "Every check since December 2026 names its evidence", not silent, _ids(silent) if silent else "")
    ids = set(snap.inclusion) | release_check_ids(snap.release, by_pos)
    sampled = [l for l in by_pos if l["id"] in ids and l["check_type"] in ("dns", "whois")]
    with_ref = [(l, EVIDENCE_REF.search(l.get("details") or "")) for l in sampled]
    with_ref = [(l, m.group(1)) for l, m in with_ref if m]
    R.add(S, "Sampled checks with evidence", True, f"{len(with_ref)} of {len(sampled)} checks (sampled, or behind the release) reference evidence")
    if not with_ref:
        return
    # The certificate each check was for: the one that the log names for its CA, whatever the CA list says
    fp512: dict[int, str] = {}
    for ca_id in {l["ca_id"] for l, _ in with_ref}:
        identity = identity_entry([l for l in by_pos if l["ca_id"] == ca_id])
        pem = snap.ca_certs.get(ca_id)
        try:
            der = pem_to_der(pem) if pem else b""
        except ValueError:
            der = b""
        if der and identity and names_fingerprint(identity, hashlib.sha256(der).hexdigest()):
            fp512[ca_id] = hashlib.sha512(der).hexdigest()
    bad: dict[str, list] = {}
    signed = authenticated = 0
    dnssec: dict[str, int] = {}
    dnssec_errors: list[str] = []
    unsigned_domains: dict[str, list] = {}

    def check_one(l: dict, ref: str, fail: Callable[[str], None]) -> None:
        nonlocal signed, authenticated
        raw = snap.evidence.get(ref)
        if raw is None:
            fail("evidence is not retrievable"); return
        if hashlib.sha256(raw).hexdigest() != ref:
            fail("evidence does not match the hash in its entry"); return
        try:
            doc = read_evidence(raw)
        except ValueError:
            fail("evidence can't be read"); return
        if doc.get("success") != bool(l["success"]):
            fail("evidence result differs from the entry")
        if l["ca_id"] not in fp512:
            fail("CA's certificate is not retrievable, or not the one the log names"); return
        unbound = evidence_binding_problem(doc, l, fp512[l["ca_id"]])
        if unbound:
            fail(f"evidence {unbound}"); return
        if l["check_type"] == "dns":
            if l["success"]:
                for r in doc.get("responses", []):
                    if not r.get("ok") or not r.get("response"):
                        continue
                    try:
                        msg = parse_dns_txt(b64d(r["response"]))
                    except (ValueError, IndexError):   # not base64, or a truncated packet
                        continue
                    signed += msg["rrsigs"] > 0
                    authenticated += msg["ad"]
                if agreed_name(doc) is None:
                    fail("raw responses do not show 2 independent resolvers returning the record")
                status, detail = validate_dns_evidence(doc)
                dnssec[status] = dnssec.get(status, 0) + 1
                if status == "no-chain" and parse_iso(doc["captured_at"]) >= WEAK_LINKS_SINCE:
                    fail("evidence of a signed answer leaves out its DNSSEC chain")
                if status in ("unsigned", "unsupported", "no-chain"):
                    unsigned_domains.setdefault((doc["domain"], agreed_name(doc) or doc["domain"]), []).append(l["id"])
                if status == "invalid":
                    fail("evidence's DNSSEC signatures do not validate to the root")
                    dnssec_errors.append(f"{l['id']}: {detail}")
        else:
            if l["success"]:
                # (the registry's own data: a remark of another form is passed over, as the service does)
                response = doc.get("response")
                remarks = response.get("remarks") if isinstance(response, dict) else None
                texts = [d.lower() for r in (remarks if isinstance(remarks, list) else []) if isinstance(r, dict)
                         and isinstance(r.get("description"), list) for d in r["description"] if isinstance(d, str)]
                if not any(doc["expected_hash"] in t for t in texts):
                    fail("RDAP response does not contain the hash in its remarks")
                if not rdap_covers(doc.get("response"), l["target"]):
                    fail("RDAP response is not for a network that holds the range")

    for l, ref in with_ref:
        def fail(label, i=l["id"]):
            bad.setdefault(label, []).append(i)
        try:
            check_one(l, ref, fail)
        except Exception as e:   # not of the shape that evidence has: the others must be checked all the same
            fail("evidence can't be read")
            dnssec_errors.append(f"{l['id']}: {type(e).__name__}")
    for label in ["evidence is not retrievable", "evidence does not match the hash in its entry",
                  "evidence can't be read", "evidence result differs from the entry",
                  "CA's certificate is not retrievable, or not the one the log names", "evidence is for a different check",
                  "evidence expects another certificate", "evidence was not captured when the check was logged",
                  "raw responses do not show 2 independent resolvers returning the record",
                  "evidence's DNSSEC signatures do not validate to the root",
                  "evidence of a signed answer leaves out its DNSSEC chain",
                  "RDAP response does not contain the hash in its remarks",
                  "RDAP response is not for a network that holds the range"]:
        ids = bad.get(label, [])
        detail = _ids(ids) if ids else ""
        if ids and label.startswith("evidence's DNSSEC"):
            detail += f" — {dnssec_errors[0]}"
        R.add(S, f"No check whose {label}", not ids, detail)
    R.facts["dnssec_in_evidence"] = f"{authenticated} AD-flagged, {signed} with RRSIGs"
    if dns is not None and unsigned_domains:
        # Evidence without signatures (or without what it takes to check them) for a zone that is signed today: either the zone was signed
        # later, or the signatures were left out of the evidence. Only a warning, since DNS history
        # can't be re-checked.
        now = int(time.time())
        stripped, unknown = [], []
        for (domain, name), ids in sorted(unsigned_domains.items()):
            try:
                zone = zone_signed_now(dns, name, now)
            except (FetchError, ValueError, IndexError):
                unknown.append(domain)
                continue
            if zone is not None:
                stripped.append(f"{domain} (signed zone {zone}; checks {_ids(ids)})")
        if unknown:
            # One zone whose servers don't answer is its owner's doing, and must not hold up the monitor
            try:
                dns.query("", T_DNSKEY)
            except FetchError as e:
                R.unfetched.append(f"the live DNS lookups: {e}")
            stripped.append(f"could not be looked up: {', '.join(unknown)}")
        R.add(S, "Evidence without checkable signatures is only for zones that are unsigned today", not stripped,
              "; ".join(stripped), warn_only=True)
    if dnssec:
        R.facts["dnssec_validation"] = (f"{dnssec.get('proven', 0)} proven to the root, "
                                        f"{dnssec.get('weak', 0)} validated through a weak algorithm in their own zones, "
                                        f"{dnssec.get('no-chain', 0)} signed without a recorded chain, "
                                        f"{dnssec.get('unsupported', 0)} signed only with an algorithm the service can't check, "
                                        f"{dnssec.get('unsigned', 0)} unsigned")


# ======================================================================
# Trust store releases
# ======================================================================


def _pem_der(pem: str) -> bytes:
    return pem_to_der(pem)


def check_release(snap: Snapshot, tree: Tree, by_pos: list[dict], keys: LogKeys, R: Report, state: Optional[dict] = None) -> None:
    S = "Trust store release"
    seen = (state or {}).get("last_release")
    if seen is not None:
        now = snap.release["release"]["manifest"]["checkpoint"]["id"] if snap.release else None
        R.add(S, "The release is not older than the one seen last time", now is not None and now >= seen,
              f"checkpoint {seen} then, {f'checkpoint {now}' if now is not None else 'none published'} now")
    if snap.release is None:
        R.add(S, "A trust store release is published", False, "none published yet", warn_only=True)
        return
    rel = snap.release["release"]
    m = rel["manifest"]
    cp = m["checkpoint"]
    R.facts["release_checkpoint"] = cp["id"] if isinstance(cp["id"], int) else str(cp["id"])[:100]
    if m.get("release_format", 0) >= 5:
        problem = hybrid_problem(keys, rel.get("signatures"), jcs(m).encode())
        R.add(S, "Manifest signatures verify with the pinned hybrid keys", problem is None, problem or "")
    else:
        R.add(S, "Manifest signature verifies with the pinned key",
              bool(rel.get("signature")) and ecdsa_p1363_ok(keys.p256, rel["signature"], jcs(m).encode()))
        transition = key_transition(snap.checkpoints)
        if transition is not None:
            R.add(S, "A release signed only with P-256 is for a checkpoint before the key transition",
                  cp["id"] < transition["id"], f"release checkpoint {cp['id']}, key transition {transition['id']}")
    R.add(S, "Manifest SHA-256 matches", hashlib.sha256(jcs(m).encode()).hexdigest() == rel.get("manifestSha256"))
    published = {c["id"]: c for c in snap.checkpoints}.get(cp["id"])
    R.add(S, "Release checkpoint is a published checkpoint", bool(published) and all(
        published.get(k) == cp[k] for k in ("tree_size", "root_hash", "timestamp", "previous_checkpoint_hash",
                                            "checkpoint_hash", "signature")) and
        as_obj(published.get("signatures")) == cp.get("signatures"))
    latest = snap.checkpoints[-1]["id"] if snap.checkpoints else None
    R.add(S, "Release is for the latest checkpoint", cp["id"] == latest,
          f"release checkpoint {cp['id']}, latest {latest}", warn_only=True)
    R.add(S, "Release time is the checkpoint time and counts match",
          m["generatedAt"] == cp["timestamp"] and m["certificateCount"] == len(m["certificates"]))
    fingerprints = [c["fingerprint_sha256"] for c in m["certificates"]]
    R.add(S, "It is a trust store release, with its certificates in order of their fingerprints",
          m.get("type") == "openauthority-trust-store-release" and fingerprints == sorted(set(fingerprints)))

    size = cp["tree_size"]
    root = bytes.fromhex(cp["root_hash"])
    if not 1 <= size <= len(tree.leaves) or tree.root(size) != root:
        R.add(S, "Release checkpoint root equals MTH of the log", False)
        return
    docs = {d["fingerprint_sha256"]: d for d in rel.get("evidence", [])}
    by_ca: dict[int, list] = {}
    for l in by_pos[:size]:
        by_ca.setdefault(l["ca_id"], []).append(l)
    bad: dict[str, list] = {}
    expires: dict[str, datetime] = {}
    release_format = m.get("release_format", 0)

    def check_one(c: dict, fp: str, fail: Callable[[str], None]) -> None:
        doc = docs.get(fp)
        if not doc:
            fail("evidence document is missing"); return
        if hashlib.sha256(jcs(doc).encode()).hexdigest() != c["evidence_sha256"]:
            fail("evidence does not match its hash")
        der = _pem_der(doc["pem"])
        if hashlib.sha256(der).hexdigest() != fp or hashlib.sha512(der).hexdigest() != c["fingerprint_sha512"]:
            fail("PEM does not match its fingerprints")
        if not is_plain_pem(doc["pem"], der):
            fail("certificate is not one plain PEM block")
        try:
            if c["subject"] != subject_text(der):
                fail("subject is not what its certificate says")
        except ValueError:
            fail("subject is not what its certificate says")
        try:
            expires[fp] = certificate_not_after(der)
        except ValueError:
            fail("certificate can't be read"); return
        if parse_iso(c["not_after"]).replace(microsecond=0) != expires[fp]:   # (X.509 times are whole seconds)
            fail("not_after is not what its certificate says")
        if self_signed_problem(der):
            fail("certificate is not a root that signed itself")
        if ca_key_policy_problem(der):
            fail("key or signature algorithm the CA policy does not accept")
        if release_format >= 3 and "dnssec" not in c:
            fail("DNSSEC status is missing")
        if release_format >= 4:
            scope, purposes = certificate_scope_and_purposes(der)
            if c.get("ip_scope") != scope or c.get("trust_purposes") != purposes:
                fail("IP scope or trust purposes are not what its certificate says")
        shown = sorted(e["tree_position"] for e in doc["entries"])
        if shown != [e["tree_position"] for e in release_evidence(history(by_ca, c["ca_id"]))]:
            fail("evidence is not every status event and the latest check of each name in the log")
        allowed = history_ca_ids(c["ca_id"], doc["entries"])
        for e in doc["entries"]:
            pos = e["tree_position"]
            if e["ca_id"] not in allowed or pos >= size or by_pos[pos]["leaf_hash"] != e["leaf_hash"]:
                fail("evidence entry is not the log entry at its position"); continue
            obj = {k: e[k] for k in ("ca_id", "check_type", "target", "details", "checked_at", "nonce", "tree_position")}
            obj["success"] = bool(e["success"])
            if leaf_hash(jcs(obj).encode()).hex() != e["leaf_hash"]:
                fail("evidence entry does not match its leaf hash")
            p = e["inclusion_proof"]
            if (p["leaf_index"], p["tree_size"]) != (pos, size) or \
                    [h.hex() for h in tree.path(pos, size)] != p["path"] or \
                    not verify_inclusion(pos, size, bytes.fromhex(e["leaf_hash"]),
                                         [bytes.fromhex(h) for h in p["path"]], root):
                fail("evidence entry is not proven in the checkpoint")

    for c in m["certificates"]:
        def fail(label, fp=c["fingerprint_sha256"][:16]):
            if fp not in bad.setdefault(label, []):
                bad[label].append(fp)
        try:
            check_one(c, c["fingerprint_sha256"], fail)
        except Exception as e:   # not of the shape a release has: the others must be checked all the same
            fail("certificate or evidence can't be read")
            R.facts.setdefault("release_errors", []).append(f"{c['fingerprint_sha256'][:16]}: {type(e).__name__}: {e}"[:200])
    for label in ["certificate or evidence can't be read", "evidence document is missing", "evidence does not match its hash",
                  "PEM does not match its fingerprints", "certificate is not one plain PEM block", "certificate can't be read",
                  "subject is not what its certificate says", "not_after is not what its certificate says",
                  "DNSSEC status is missing", "evidence is not every status event and the latest check of each name in the log",
                  "certificate is not a root that signed itself",
                  "key or signature algorithm the CA policy does not accept", "IP scope or trust purposes are not what its certificate says",
                  "evidence entry is not the log entry at its position", "evidence entry does not match its leaf hash",
                  "evidence entry is not proven in the checkpoint"]:
        ids = bad.get(label, [])
        R.add(S, f"No certificate whose {label}", not ids, _ids(ids) if ids else "")
    R.add(S, "Every certificate has exactly one evidence document", len(docs) == len(m["certificates"]))
    R.add(S, "contentHash is the PEM bundle's SHA-256",
          hashlib.sha256(pem_bundle([{**c, "pem": docs[c["fingerprint_sha256"]]["pem"]} for c in m["certificates"]
                                      if c["fingerprint_sha256"] in docs]).encode()).hexdigest() == m["contentHash"])

    stated = m.get("rules")
    ok = isinstance(stated, dict) and {k: stated.get(k) for k in RELEASE_RULES} == RELEASE_RULES
    R.add(S, "The release's rules are the published ones", ok, "" if ok else f"it states {jcs(stated)}, not {jcs(RELEASE_RULES)}")
    ids = [c["ca_id"] for c in m["certificates"]]
    included = set(ids)
    R.add(S, "No two certificates have the same CA id", len(included) == len(ids))
    listed = {c["id"]: c for c in snap.certificates}
    differ = [c["ca_id"] for c in m["certificates"] for k in ("fingerprint_sha256", "fingerprint_sha512")
              if listed.get(c["ca_id"], c).get(k, c[k]) != c[k]]
    R.add(S, "The CA list names the same certificates", not differ, f"another one for CA {_ids(differ)}" if differ else "")

    # Recompute the release from the whole log prefix, by the published rules whatever the release states:
    # each certificate in it by its own fingerprint, then the CAs it leaves out.
    as_of = parse_iso(cp["timestamp"])
    unsupported, uncovered = [], []
    for c in m["certificates"]:
        entries = history(by_ca, c["ca_id"])
        ok, why = evaluate_eligibility(entries, c["fingerprint_sha256"], None, as_of, RELEASE_RULES)
        if ok and not expires.get(c["fingerprint_sha256"], as_of) > as_of:   # (by the certificate, whatever the release states)
            ok, why = False, "expired, or can't be read"
        named = not ok or identity_entry(entries)["ca_id"] == c["ca_id"]   # (which the rules imply)
        ok, why = (ok, why) if named else (False, "the entry that names its certificate is another CA's")
        if not ok:
            unsupported.append(f"CA {c['ca_id']}: {why if entries else 'no log entries'}")
        why = coverage_problem(_pem_der(docs[c["fingerprint_sha256"]]["pem"]), entries) if c["fingerprint_sha256"] in docs else None
        if why:
            uncovered.append(f"CA {c['ca_id']}: {why}")
    R.add(S, "Every CA in the release is eligible according to the log", not unsupported,
          f"{len(included)} CA(s)" if not unsupported else "; ".join(unsupported[:5]))
    R.add(S, "Every CA in the release is limited to names that passed their checks", not uncovered, "; ".join(uncovered[:5]))
    missing, unknown = [], []
    for ca_id in sorted(by_ca.keys() - included):
        entries = history(by_ca, ca_id)
        if not evaluate_eligibility(entries, None, None, as_of, RELEASE_RULES)[0] or identity_entry(entries)["ca_id"] != ca_id:
            continue
        # By its certificate, if it is the one that the log names
        try:
            der = _pem_der(snap.ca_certs.get(ca_id) or "")
            if not names_fingerprint(identity_entry(entries), hashlib.sha256(der).hexdigest()):
                unknown.append(ca_id)
            elif certificate_not_after(der) > as_of and coverage_problem(der, entries) is None:
                missing.append(ca_id)
        except ValueError:
            unknown.append(ca_id)
    detail = [f"left out: {missing[:10]} (the database may have a status change not yet logged)"] if missing else []
    if unknown:
        detail.append(f"without the certificate that the log names, which would show whether they should be in it: {unknown[:10]}")
    R.add(S, "Every CA the log makes eligible is in the release", not detail, "; ".join(detail), warn_only=True)
    age = datetime.now(timezone.utc) - as_of
    max_hours = RELEASE_RULES["verificationStalenessHours"]
    R.add(S, f"Release is fresh (checkpoint within {max_hours}h)", -CLOCK_SKEW <= age <= timedelta(hours=max_hours),
          f"checkpoint is {age.total_seconds() / 3600:.1f}h old")
    check_release_dnssec(snap, m, docs, R)


def release_dnssec_claim_problem(c: dict, doc: Optional[dict], evidence: dict) -> Optional[str]:
    """Why a release CA's DNSSEC summary isn't backed by its evidence, or None if it is."""
    claim = c["dnssec"]
    entries = (doc or {}).get("entries", [])
    identity = identity_entry(entries)
    latest: dict[str, dict] = {}
    for e in sorted(entries, key=lambda e: e["tree_position"]):
        if e["check_type"] == "dns" and e["success"]:
            latest[e["target"]] = e
    domains = claim.get("domains", [])
    if sorted(d["domain"] for d in domains) != sorted(latest):
        return "does not list exactly the domains checked"
    proven = sum(d["status"] == "proven" for d in domains)
    overall = "proven" if domains and proven == len(domains) else "partial" if proven else "none"
    if claim.get("status") != overall:
        return f"says {claim.get('status')} where its domains make it {overall}"
    for d in domains:
        if d["status"] not in ("proven", "weak"):
            if d.get("weak_links"):
                return f"{d['domain']}: lists weak links for a {d['status']} domain"
            continue
        ref = EVIDENCE_REF.search(latest[d["domain"]].get("details") or "")
        raw = evidence.get(ref.group(1)) if ref else None
        if raw is None or hashlib.sha256(raw).hexdigest() != ref.group(1):
            return f"{d['domain']}: claimed {d['status']}, but its evidence is not retrievable"
        try:
            doc = read_evidence(raw)
        except ValueError:
            return f"{d['domain']}: claimed {d['status']}, but its evidence can't be read"
        # (a domain last checked before the certificate was reissued was checked for the certificate it replaced)
        entry = latest[d["domain"]]
        own = identity is not None and entry["tree_position"] > identity["tree_position"] and entry["ca_id"] == identity["ca_id"]
        unbound = evidence_binding_problem(doc, entry, c["fingerprint_sha512"] if own else None)
        if unbound:
            return f"{d['domain']}: claimed {d['status']}, but its evidence {unbound}"
        status, detail, links = assess_dns_evidence(doc)
        legacy = legacy_evidence(doc)
        if legacy and status == "weak":
            status = "proven"
        if status != d["status"]:
            return f"{d['domain']}: claimed {d['status']}, but its evidence is {status} {detail}".rstrip()
        if d.get("weak_links", []) != ([] if legacy else links):
            return f"{d['domain']}: its weak links are not the ones its evidence's chain shows"
    return None


def release_dnssec_warnings(m: dict) -> list[str]:
    """The weak links a release shows for its proven domains: at the TLD or root (which the domain's owner
    can't change), or in the domain's own zones for evidence from before weak links were recorded."""
    out = []
    for c in m["certificates"]:
        for d in (c.get("dnssec") or {}).get("domains", []):
            if d["status"] == "proven" and d.get("weak_links"):
                out.append(f"CA {c['ca_id']} {d['domain']}: {weak_text(d['weak_links'])}")
    return out


def check_release_dnssec(snap: Snapshot, m: dict, docs: dict, R: Report) -> None:
    """Release format 3: each CA's DNSSEC status must be what its evidence shows (validated here)."""
    S = "Trust store release"
    with_claims = [c for c in m["certificates"] if "dnssec" in c]
    if not with_claims:
        return
    problems = []
    for c in with_claims:
        why = release_dnssec_claim_problem(c, docs.get(c["fingerprint_sha256"]), snap.evidence)
        if why:
            problems.append(f"CA {c['ca_id']}: {why}")
    R.add(S, "Every CA's DNSSEC status is backed by its evidence", not problems, "; ".join(problems[:5]))
    warnings = release_dnssec_warnings(m)
    R.add(S, "No proven domain relies on a weak DNSSEC algorithm (at its TLD or root)", not warnings,
          "; ".join(warnings[:5]), warn_only=True)
    counts = {k: sum(c["dnssec"]["status"] == k for c in with_claims) for k in ("proven", "partial", "none")}
    R.facts["release_dnssec"] = ", ".join(f"{v} {k}" for k, v in counts.items())


# ======================================================================
# Re-enrollments (same key, narrowing only; src/routes/reenroll.ts)
# ======================================================================


def check_reenrollments(snap: Snapshot, by_pos: list[dict], R: Report) -> None:
    """Each re-enrollment: the log names both certificates, they have the same key, and the new
    one grants no more than the old one. Checked from the certificates themselves."""
    S = "Re-enrollments"
    entries = [e for e in by_pos if e["check_type"] == "certificate_reenrolled"]
    if not entries:
        return
    problems = []
    for e in entries:
        m = REENROLLED_FROM.match(e.get("details") or "")
        label = f"CA {e['ca_id']}"
        unlinked = reenrollment_problem(by_pos, e)
        if unlinked:
            problems.append(f"{label}: {unlinked}")
        if not m:
            continue
        old_id, old_fp = int(m.group(1)), m.group(2)
        pems = snap.ca_certs.get(old_id), snap.ca_certs.get(e["ca_id"])
        if not all(pems):
            problems.append(f"{label}: a certificate is not retrievable"); continue
        old_der, new_der = (pem_to_der(p) for p in pems)
        if hashlib.sha256(old_der).hexdigest() != old_fp or not names_fingerprint(e, hashlib.sha256(new_der).hexdigest()):
            problems.append(f"{label}: a certificate is not the one the log names"); continue
        try:
            same_key = subject_public_key_info(old_der) == subject_public_key_info(new_der)
            wider = constraint_broadenings(name_constraints(old_der), name_constraints(new_der))
        except ValueError:
            problems.append(f"{label}: a certificate can't be parsed"); continue
        if not same_key:
            problems.append(f"{label}: a different key than CA {old_id}")
        unsigned = self_signed_problem(new_der)
        if unsigned:
            problems.append(f"{label}: the new certificate is not signed by that key ({unsigned})")
        weak = ca_key_policy_problem(new_der)
        if weak:
            problems.append(f"{label}: the new certificate's key or signature algorithm is not accepted ({weak})")
        if wider:
            problems.append(f"{label}: grants more than CA {old_id}: {'; '.join(wider)}")
    R.add(S, "Every re-enrollment keeps the key, proves it holds it, and only narrows the constraints", not problems,
          f"{len(entries)} re-enrollment(s)" if not problems else "; ".join(problems[:5]))


def check_run_gap(state: dict, now: datetime, max_gap_hours: float, R: Report) -> None:
    """Warn if the last passing run (state["last_run"]) is too long ago: nobody was watching in between."""
    last_run = state.get("last_run")
    if not last_run:
        return
    try:
        gap = now - parse_iso(last_run)
    except (ValueError, TypeError, AttributeError):
        R.add("History since last run", f"The last passing run was within {max_gap_hours:g}h", False,
              f"the state file's last_run is not a time: {last_run!r}", warn_only=True)
        return
    hours = gap.total_seconds() / 3600
    R.facts["hours_since_last_passing_run"] = round(hours, 1)
    R.add("History since last run", f"The last passing run was within {max_gap_hours:g}h", hours <= max_gap_hours,
          f"{hours:.1f}h ago ({last_run})", warn_only=True)


def check_history(snap: Snapshot, tree: Tree, state: dict, R: Report) -> None:
    """Compare against what earlier runs saw."""
    S = "History since last run"
    last = state.get("last_tree_head")
    if not last:
        R.add(S, "No previous run to compare with", True, "this run's view is saved as the baseline")
        return
    n = len(tree.leaves)
    m, old_root = last["treeSize"], last["rootHash"]
    R.facts["previous_tree_size"] = m
    R.add(S, "Log did not shrink", n >= m, f"{m} -> {n}")
    if n >= m and m >= 1:
        R.add(S, "Previously seen root is still the root of that prefix", tree.root(m).hex() == old_root,
              "" if tree.root(m).hex() == old_root else "history was rewritten")
        # The live proof is fetched up to the published tree head, which can lag the log.
        head = snap.tree_head["treeSize"]
        if (m, head) in snap.consistency and m < head <= n:
            p = snap.consistency[(m, head)]["proof"]
            path = p.get("proof", []) if isinstance(p, dict) else p
            R.add(S, f"Live consistency proof {m} -> {head} verifies against the saved root",
                  verify_consistency(m, head, bytes.fromhex(old_root), tree.root(head), [bytes.fromhex(h) for h in path]))
    seen = state.get("seen_checkpoints", {})
    current = {str(c["id"]): c["checkpoint_hash"] for c in snap.checkpoints}
    changed = sorted(int(i) for i, h in seen.items() if i in current and current[i] != h)
    removed = sorted(int(i) for i in seen if i not in current)
    R.add(S, "No previously seen checkpoint changed", not changed, _ids(changed) if changed else "")
    R.add(S, "No previously seen checkpoint disappeared", not removed, _ids(removed) if removed else "")


# ======================================================================
# Orchestration
# ======================================================================


def check_mirror(snap: Snapshot, tree: Tree, by_pos: list[dict], read: Any, R: Report) -> None:
    """The static tlog mirror (oa_tiles.py): verified on its own, then compared with the API's log. `read` is what
    read_mirror gave, before the API's log was read, or its error."""
    S = "Static mirror"
    if isinstance(read, Exception):
        if not isinstance(read, MirrorError) and not (isinstance(read, FetchError) and read.refused):
            raise read
        R.add(S, "Mirror checkpoint is signed by the log key, and its tiles and entries reproduce its root", False, str(read))
        return
    view = read
    R.add(S, "Mirror checkpoint is signed by the log key, and its tiles and entries reproduce its root", True,
          f"size {view.size}")
    n = len(by_pos)
    R.add(S, "Mirror's tree is a prefix of the API's log", view.size <= n and (view.size == 0 or tree.root(view.size) == view.root),
          "" if view.size <= n else f"mirror has {view.size} entries, the API {n}")
    differ = [i for i, e in enumerate(view.entries[:n]) if e != canonical_entry(by_pos[i]).encode()]
    R.add(S, "Every mirror entry is the API's entry at that position", not differ, _ids(differ) if differ else "")
    published = any(c["tree_size"] == view.size and c["root_hash"] == view.root.hex() for c in snap.checkpoints)
    R.add(S, "Mirror checkpoint is one of the log's published checkpoints", published)
    latest = max((c["tree_size"] for c in snap.checkpoints), default=0)
    R.add(S, "Mirror is at the latest checkpoint", view.size >= latest,
          "" if view.size >= latest else f"mirror at {view.size}, latest checkpoint {latest}", warn_only=True)


def check_log_keys(snap: Snapshot, epochs: dict, R: Report) -> None:
    """The hybrid keys that the log serves are the pinned ones."""
    S = "Log key"
    served = snap.key_info.get("logKeys") or None
    pins = epochs.get("log_keys")
    if pins and not served and key_transition(snap.checkpoints) is None:
        # Pinned ahead of the transition (docs/LOG_KEYS.md: pin first, then set the secrets)
        R.add(S, "The pinned hybrid keys are in use", False,
              "known-epochs.json pins hybrid keys the log doesn't serve yet; nothing is signed with them so far",
              warn_only=True)
    elif served or pins:
        same = bool(served and pins) and all(served.get(k, {}).get("publicKey") == pins.get(k) for k in ("ed25519", "ml-dsa-65"))
        R.add(S, "Hybrid log keys equal the pinned keys in known-epochs.json", same,
              "" if same else "the log serves hybrid keys known-epochs.json doesn't pin" if served and not pins
              else "the log serves no hybrid keys" if not served else "the log's hybrid keys changed")


def run(api: OpenAuthorityAPI, sig: Optional[Sigstore], epochs: dict, state: dict, *, full: bool = False,
        sample: int = 25, rekor: bool = True, require_rfc3161: bool = True, seed: Optional[int] = None,
        live_dns: bool = True, mirror: Optional[Callable[[str], bytes]] = None,
        mirror_origin: str = DEFAULT_ORIGIN, max_gap_hours: float = MAX_RUN_GAP_HOURS,
        now: Optional[datetime] = None) -> Report:
    R = Report()
    now = now or datetime.now(timezone.utc)
    rng = random.Random(seed)
    last_size = (state.get("last_tree_head") or {}).get("treeSize", 0)

    def sample_ids(logs: list[dict]) -> list[int]:
        """Every entry added since the last run, plus a random sample of older ones."""
        if full:
            return [l["id"] for l in logs]
        new = [l["id"] for l in logs if l["tree_position"] >= last_size]
        old = [l["id"] for l in logs if l["tree_position"] < last_size]
        if not last_size:
            new, old = [], [l["id"] for l in logs]
        return sorted(set(new) | set(rng.sample(old, min(sample, len(old)))))

    def pairs(n: int) -> list[tuple[int, int]]:
        ps = {(m, n) for m in [2 ** i for i in range(40) if 2 ** i < n]}
        if last_size and last_size <= n:
            ps.add((last_size, n))
        # Random extra pairs; bounded, since a small tree has few distinct pairs.
        want = min(40 if full else 12, len(ps) + n * (n - 1) // 2)
        for _ in range(500):
            if len(ps) >= want or n < 2:
                break
            a, b = sorted(rng.sample(range(1, n + 1), 2))
            ps.add((a, b))
        return sorted(ps)

    # What the log serves is not trusted to have the right shape either: data that a check can't handle is
    # reported as a failure, with everything else that was found, and not left to end the run without a report.
    def guarded(part: str, check: Callable, *args: Any) -> Any:
        try:
            return check(*args)
        except FetchError as e:
            # The other parts are still checked. The run counts neither as passed nor, on its own, as failed.
            R.unfetched.append(f"the {part}: {e}")
        except Exception as e:
            R.add("Monitor", f"The checks of the {part} could be completed", False, f"{type(e).__name__}: {e}"[:300])
        return None

    S = "Log key"
    pinned = epochs["log_public_key"]
    key_der = b64d(pinned)
    keys = LogKeys.pinned(epochs)
    # A checkpoint is stored before it is mirrored, so the mirror read first is never ahead of the log
    mirrored = None
    if mirror is not None:
        try:
            mirrored = read_mirror(mirror, mirror_origin, key_der, keys.ed25519_raw)
        except Exception as e:   # reported with the comparison
            mirrored = e
    snap = guarded("log's data", api.snapshot, sample_ids, pairs)
    if snap is None:
        if R.unfetched:
            raise FetchError(R.unfetched[0].removeprefix("the log's data: "))
        return R

    R.add(S, "Published key equals the pinned key in known-epochs.json", snap.public_key_b64 == pinned,
          "" if snap.public_key_b64 == pinned else "the log's signing key changed")
    key_pub = keys.p256
    guarded("log keys", check_log_keys, snap, epochs, R)
    checked = guarded("log entries", check_log, snap, keys, R)
    if checked is None:
        return R
    tree, by_pos = checked
    guarded("checkpoints", check_checkpoints, snap, tree, keys, R, epochs.get("key_transition"))
    guarded("proofs", check_proofs, snap, tree, by_pos, R)
    guarded("release", check_release, snap, tree, by_pos, keys, R, state)
    guarded("re-enrollments", check_reenrollments, snap, by_pos, R)
    guarded("evidence", check_evidence, snap, by_pos, R, LiveDns(api.http) if live_dns else None)
    guarded("history", check_history, snap, tree, state, R)
    check_run_gap(state, now, max_gap_hours, R)
    if mirror is not None:
        guarded("mirror", check_mirror, snap, tree, by_pos, mirrored, R)
    if rekor and sig is not None:
        guarded("anchors", check_anchors, snap, sig, key_der, key_pub, epochs, state, full, require_rfc3161, R, mirror_origin)

    # Only advance the baseline if everything that must hold did hold.
    if not R.failures() and not R.unfetched:
        state["version"] = STATE_VERSION
        state["last_tree_head"] = {k: snap.tree_head[k] for k in ("treeSize", "rootHash", "timestamp", "signature", "signatures")
                                   if k in snap.tree_head}
        state["seen_checkpoints"] = {str(c["id"]): c["checkpoint_hash"] for c in snap.checkpoints}
        if snap.release:
            state["last_release"] = snap.release["release"]["manifest"]["checkpoint"]["id"]
        state["last_run"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    return R


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--api", default=DEFAULT_API, help="OpenAuthority API base URL")
    ap.add_argument("--epochs", default=DEFAULT_EPOCHS, help="known-epochs.json")
    ap.add_argument("--state", help="state file; enables history checks between runs")
    ap.add_argument("--full", action="store_true", help="check every inclusion proof and re-verify every anchor")
    ap.add_argument("--sample", type=int, default=25, help="random inclusion proofs per run (default 25)")
    ap.add_argument("--no-rekor", action="store_true", help="skip Rekor / RFC 3161 / epoch checks")
    ap.add_argument("--no-dns", action="store_true", help="skip the monitor's own DNS lookups")
    ap.add_argument("--report", help="write a JSON report here")
    ap.add_argument("--mirror", help="also verify the static tlog mirror at this URL and compare it with the API")
    ap.add_argument("--mirror-origin", default=DEFAULT_ORIGIN, help=f"the mirror's checkpoint origin (default {DEFAULT_ORIGIN})")
    ap.add_argument("--max-gap-hours", type=float, default=MAX_RUN_GAP_HOURS,
                    help=f"warn if the last passing run (in --state) is older than this (default {MAX_RUN_GAP_HOURS})")
    args = ap.parse_args(argv)

    with open(args.epochs, encoding="utf-8") as f:
        epochs = json.load(f)
    state = {}
    if args.state and os.path.exists(args.state):
        with open(args.state, encoding="utf-8") as f:
            state = json.load(f)
    # An earlier run's report must not stand for this one if it ends without its own
    if args.report and os.path.exists(args.report):
        os.remove(args.report)
    http = HttpTransport()
    try:
        R = run(OpenAuthorityAPI(args.api, http), Sigstore(http), epochs, state,
                full=args.full, sample=args.sample, rekor=not args.no_rekor, live_dns=not args.no_dns,
                mirror=http_getter(http, args.mirror) if args.mirror else None, mirror_origin=args.mirror_origin,
                max_gap_hours=args.max_gap_hours)
    except FetchError as e:
        print(f"fetch error: {e}", file=sys.stderr)
        return 2
    print(R.text().encode("utf-8", "backslashreplace").decode())   # (text from the log can hold a lone surrogate)
    if args.report:
        with open(args.report + ".tmp", "w", encoding="utf-8") as f:
            json.dump(R.as_json(), f, indent=2)
        os.replace(args.report + ".tmp", args.report)
    if args.state:
        tmp = args.state + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        os.replace(tmp, args.state)
    return 1 if R.failures() else 2 if R.unfetched else 0


if __name__ == "__main__":
    sys.exit(main())
