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
import math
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
from typing import Any, Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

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

# ======================================================================
# RFC 8785 JSON Canonicalization Scheme
# ======================================================================


def jcs(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite number")
        if value.is_integer() and abs(value) < 2**53:
            return str(int(value))
        return repr(value)
    if isinstance(value, str):
        out = ['"']
        for ch in value:
            c = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif c < 0x20:
                out.append({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(c, "\\u%04x" % c))
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs(k) + ":" + jcs(value[k]) for k in keys) + "}"
    raise TypeError(f"cannot canonicalize {type(value).__name__}")


# ======================================================================
# RFC 6962 / RFC 9162 Merkle trees
# ======================================================================


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00" + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


class Tree:
    """RFC 6962 Merkle Tree Hash over a list of leaf hashes (memoised)."""

    def __init__(self, leaves: list[bytes]):
        self.leaves = leaves
        self._memo: dict[tuple[int, int], bytes] = {}

    def mth(self, start: int, n: int) -> bytes:
        key = (start, n)
        if key not in self._memo:
            if n == 1:
                self._memo[key] = self.leaves[start]
            else:
                k = _split(n)
                self._memo[key] = node_hash(self.mth(start, k), self.mth(start + k, n - k))
        return self._memo[key]

    def root(self, n: int) -> bytes:
        return self.mth(0, n)

    def path(self, m: int, n: int, start: int = 0) -> list[bytes]:
        """RFC 6962 §2.1.1 PATH(m, D[n])."""
        if n == 1:
            return []
        k = _split(n)
        if m < k:
            return self.path(m, k, start) + [self.mth(start + k, n - k)]
        return self.path(m - k, n - k, start + k) + [self.mth(start, k)]

    def proof(self, m: int, n: int) -> list[bytes]:
        """RFC 6962 §2.1.2 PROOF(m, D[n])."""
        return self._subproof(m, n, 0, True)

    def _subproof(self, m: int, n: int, start: int, b: bool) -> list[bytes]:
        if m == n:
            return [] if b else [self.mth(start, n)]
        k = _split(n)
        if m <= k:
            return self._subproof(m, k, start, b) + [self.mth(start + k, n - k)]
        return self._subproof(m - k, n - k, start + k, False) + [self.mth(start, k)]


def verify_inclusion(index: int, size: int, leaf: bytes, path: list[bytes], root: bytes) -> bool:
    """RFC 9162 §2.1.3.2."""
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first: int, second: int, r1: bytes, r2: bytes, path: list[bytes]) -> bool:
    """RFC 9162 §2.1.4.2."""
    if first < 1 or first > second:
        return False
    if first == second:
        return not path and r1 == r2
    path = list(path)
    if not path:
        return False
    if first & (first - 1) == 0:
        path = [r1] + path
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == r1 and sr == r2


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


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def as_obj(v: Any) -> Any:
    return json.loads(v) if isinstance(v, str) else v


# ======================================================================
# Transport
# ======================================================================


class FetchError(Exception):
    pass


class HttpTransport:
    """Small urllib wrapper with retries. Tests substitute a fake."""

    def __init__(self, timeout: float = 60, retries: int = 3, delay: float = 0.0):
        self.timeout, self.retries, self.delay = timeout, retries, delay

    def _do(self, req: urllib.request.Request) -> bytes:
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = r.read()
                if self.delay:
                    time.sleep(self.delay)
                return data
            except urllib.error.HTTPError as e:
                if 400 <= e.code < 500 and e.code != 429:
                    raise FetchError(f"{req.full_url}: HTTP {e.code}") from e
                last = e
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last = e
            time.sleep(2 ** attempt)
        raise FetchError(f"{req.full_url}: {last}")

    def get(self, url: str) -> bytes:
        return self._do(urllib.request.Request(url, headers={"User-Agent": "openauthority-monitor/1"}))

    def post_json(self, url: str, body: Any) -> bytes:
        return self._do(urllib.request.Request(
            url, data=json.dumps(body).encode(), method="POST",
            headers={"User-Agent": "openauthority-monitor/1", "Content-Type": "application/json"}))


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
        return "\n".join(lines)

    def as_json(self) -> dict:
        return {"facts": self.facts, "checks": [c.__dict__ for c in self.checks],
                "failed": len(self.failures()), "warnings": len(self.warnings())}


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
    reenrolled_certs: dict = field(default_factory=dict)   # CA id -> PEM, for both sides of each re-enrollment


class OpenAuthorityAPI:
    def __init__(self, base: str, http):
        self.base, self.http = base.rstrip("/"), http

    def json(self, path: str) -> Any:
        return json.loads(self.http.get(self.base + path))

    def checkpoints(self) -> list[dict]:
        out, page = [], 1
        while True:
            body = self.json(f"/transparency/checkpoints?page={page}&limit=100")
            out += body["checkpoints"]
            if page >= body["pagination"]["totalPages"]:
                break
            page += 1
        return sorted(out, key=lambda c: c["id"])

    def snapshot(self, sample_ids: Callable[[list[dict]], list[int]],
                 consistency_pairs: Callable[[int], list[tuple[int, int]]]) -> Snapshot:
        taken_at = time.time()
        # The log can grow while we read it; retry until the tree head is stable.
        for _ in range(3):
            before = self.json("/transparency/tree-head")
            checkpoints = self.checkpoints()
            export = self.json("/audit/export?format=json")
            after = self.json("/transparency/tree-head")
            stable = (before["treeSize"], before["rootHash"], before.get("currentTreeSize")) == \
                (after["treeSize"], after["rootHash"], after.get("currentTreeSize"))
            # A published head (checkpoint) may lag the log; a legacy head covers all of it.
            covered = after.get("currentTreeSize", after["treeSize"])
            if stable and export["merkle_tree"]["size"] == covered:
                break
        else:
            raise FetchError("log kept changing while being read; try again")
        key = self.json("/transparency/public-key")["publicKey"]
        logs = [l for l in export["logs"] if l.get("leaf_hash")]
        inclusion = {i: self.json(f"/transparency/proof/{i}") for i in sample_ids(logs)}
        consistency = {}
        for m, n in consistency_pairs(after["treeSize"]):
            consistency[(m, n)] = self.json(f"/transparency/consistency?oldSize={m}&newSize={n}")
        try:
            release = self.json("/export?format=json")
            release = release if "release" in release else None   # pre-release servers
        except FetchError as e:
            if "HTTP 503" not in str(e):
                raise
            release = None
        certs, page = [], 1
        while True:
            body = self.json(f"/certificates?page={page}&limit=100")
            certs += body["certificates"]
            if page >= body["pagination"].get("totalPages", 1):
                break
            page += 1
        evidence = {}
        ids = set(inclusion)
        wanted = [l for l in logs if l["id"] in ids and l["check_type"] in ("dns", "whois")]
        # ...and the DNS checks behind each release CA's DNSSEC status
        for doc in (release or {}).get("release", {}).get("evidence", []):
            wanted += [e for e in doc.get("entries", []) if e.get("check_type") == "dns"]
        for l in wanted:
            m = EVIDENCE_REF.search(l.get("details") or "")
            if m and m.group(1) not in evidence:
                try:
                    evidence[m.group(1)] = self.http.get(f"{self.base}/evidence/{m.group(1)}")
                except FetchError:
                    evidence[m.group(1)] = None
        # Both certificates of every re-enrollment, to check the key and the narrowing here
        reenrolled: dict[int, Optional[str]] = {}
        for l in logs:
            m = REENROLLED_FROM.match(l.get("details") or "") if l["check_type"] == "certificate_reenrolled" else None
            for ca_id in ([l["ca_id"], int(m.group(1))] if m else []):
                if ca_id not in reenrolled:
                    try:
                        reenrolled[ca_id] = self.json(f"/certificate/{ca_id}").get("pem_data")
                    except FetchError:
                        reenrolled[ca_id] = None
        return Snapshot(export, after, key, checkpoints, inclusion, consistency, taken_at, release, certs, evidence,
                        reenrolled)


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


def check_log(snap: Snapshot, key_pub, R: Report) -> tuple[Tree, list[dict]]:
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
    R.add(S, "Log order matches entry id order", all(a["id"] < b["id"] for a, b in zip(by_pos, by_pos[1:])))
    R.add(S, "Timestamps never go backwards",
          all(a["checked_at"] <= b["checked_at"] for a, b in zip(by_pos, by_pos[1:])))
    bad = []
    for l in by_pos:
        obj = {k: l[k] for k in ("ca_id", "check_type", "target", "details", "checked_at", "nonce", "tree_position")}
        obj["success"] = bool(l["success"])
        if leaf_hash(jcs(obj).encode()).hex() != l["leaf_hash"]:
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
    R.add(S, "Tree head signature verifies with the pinned key",
          bool(th.get("signature")) and ecdsa_p1363_ok(key_pub, th["signature"], msg))
    if "checkpointHash" in th:
        # Published head = the latest stored checkpoint (never signed on demand).
        latest = snap.checkpoints[-1] if snap.checkpoints else None
        R.add(S, "Tree head is the latest checkpoint", bool(latest) and (
            th["checkpointId"], th["checkpointHash"], th["treeSize"], th["rootHash"], th["timestamp"],
            th["previousSTH"], th.get("signature")) == (
            latest["id"], latest["checkpoint_hash"], latest["tree_size"], latest["root_hash"],
            latest["timestamp"], latest["previous_checkpoint_hash"], latest.get("signature")))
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


def check_checkpoints(snap: Snapshot, tree: Tree, key_pub, R: Report) -> None:
    S = "Checkpoints"
    cps, n = snap.checkpoints, len(tree.leaves)
    R.add(S, "Checkpoints published", bool(cps), f"{len(cps)}")
    fails: dict[str, list] = {}
    prev = None
    for c in cps:
        def bad(label):
            fails.setdefault(label, []).append(c["id"])
        size = c["tree_size"]
        if prev and size < prev["tree_size"]:
            bad("tree size decreased")
        if prev and c["timestamp"] < prev["timestamp"]:
            bad("timestamp went backwards")
        if not 1 <= size <= n:
            bad("tree size outside the log")
        elif tree.root(size).hex() != c["root_hash"]:
            bad("root_hash != MTH of the log prefix")
        if c["previous_checkpoint_hash"] != (prev["checkpoint_hash"] if prev else "GENESIS"):
            bad("does not chain to the previous checkpoint")
        if hashlib.sha256(checkpoint_data(c)).hexdigest() != c["checkpoint_hash"]:
            bad("checkpoint_hash does not match contents")
        sig_msg = jcs({"version": "1.0.0", "treeSize": size, "rootHash": c["root_hash"],
                       "timestamp": c["timestamp"], "previousSTH": c["previous_checkpoint_hash"]}).encode()
        if not c.get("signature"):
            bad("unsigned")
        elif not ecdsa_p1363_ok(key_pub, c["signature"], sig_msg):
            bad("signature does not verify")
        prev = c
    for label, title in [
        ("root_hash != MTH of the log prefix", "Every root equals MTH of the log prefix"),
        ("tree size decreased", "Tree size never decreases"),
        ("timestamp went backwards", "Timestamps never go backwards"),
        ("tree size outside the log", "Every tree size is within the log"),
        ("does not chain to the previous checkpoint", "Every checkpoint chains to the previous one"),
        ("checkpoint_hash does not match contents", "Every checkpoint_hash matches its contents"),
        ("unsigned", "Every checkpoint is signed"),
        ("signature does not verify", "Every signature verifies with the pinned key"),
    ]:
        ids = fails.get(label, [])
        R.add(S, title, not ids, f"{label}: {_ids(ids)}" if ids else "")

    S = "Stored consistency proofs"
    missing, wrong, noncanon = [], [], []
    for a, b in zip(cps, cps[1:]):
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


def check_anchors(snap: Snapshot, sig: Sigstore, key_der: bytes, key_pub, epochs: dict, state: dict,
                  full: bool, require_rfc3161: bool, R: Report) -> None:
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
    for c in cps:
        def bad(label, extra=None):
            fails.setdefault(label, []).append(c["id"] if extra is None else f"{c['id']} ({extra})")
        age = snap.taken_at - parse_iso(c["timestamp"]).timestamp()
        uuid = c.get("rekor_entry_uuid")
        if not uuid:
            if age < ANCHOR_PENDING_SECONDS:
                pending.append(f"{c['id']} (Rekor)")
            else:
                bad("no Rekor entry recorded")
            continue
        if not full and verified.get(str(c["id"])) == [c["checkpoint_hash"], uuid]:
            continue
        checked += 1
        try:
            resp = sig.entry(uuid)
        except FetchError:
            bad("Rekor entry not retrievable")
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
            if age < ANCHOR_PENDING_SECONDS:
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
        return
    candidates = sorted(indexed - current_ids - retired)
    # A checkpoint created after our snapshot can already be in Rekor. Entries
    # integrated after the snapshot started are reported as warnings and
    # checked properly on the next run; anything older is unexplained.
    unexplained, newer = [], []
    full_uuid = {u[-64:]: u for u in sig.entries_for_key(snap.public_key_b64)} if candidates else {}
    for leaf in candidates:
        try:
            e = next(iter(sig.entry(full_uuid[leaf]).values()))
            (newer if e["integratedTime"] >= snap.taken_at - 5 else unexplained).append(full_uuid[leaf])
        except (FetchError, KeyError, StopIteration):
            unexplained.append(leaf)
    R.add(S, "Every Rekor entry under the log key is a checkpoint or a declared retired entry",
          not unexplained, f"{len(indexed)} indexed: {len(current_ids & indexed)} current, {len(retired & indexed)} retired"
          if not unexplained else f"{len(unexplained)} unexplained (signed with the log key but in no checkpoint "
                                   f"and no declared epoch): {unexplained[:5]}")
    if newer:
        R.add(S, "Entries newer than this snapshot", False,
              f"{len(newer)} created after the snapshot; checked on the next run", warn_only=True)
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
        v = subprocess.run(args, capture_output=True, text=True)
        if "Verification: OK" not in v.stdout:
            bad("RFC 3161 token does not verify")
            return False
        t = subprocess.run(["openssl", "ts", "-reply", "-in", path, "-text"], capture_output=True, text=True)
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

EVIDENCE_REF = re.compile(r"\[evidence sha256:([0-9a-f]{64})\]")

# A DNS check counts only if two of these independent public resolvers, told apart by the host the
# evidence says was queried, returned the record. The operator's own resolver may appear in the
# evidence as a witness but never counts (src/verification.ts applies the same rule).
INDEPENDENT_DOH_HOSTS = frozenset({"cloudflare-dns.com", "dns.google", "dns.quad9.net"})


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
            ptr = ((n & 0x3F) << 8) | data[off + 1]
            end = off + 2
            name, _ = _dns_name(data, ptr, depth + 1)
            labels.append(name)
            off = None
            break
        labels.append(data[off + 1:off + 1 + n].decode("ascii", "replace"))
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
        questions.append(name.lower())
        off += 4
    txt, sigs = [], 0
    for _ in range(an):
        _, off = _dns_name(data, off)
        rtype = (data[off] << 8) | data[off + 1]
        rdlen = (data[off + 8] << 8) | data[off + 9]
        rd = data[off + 10: off + 10 + rdlen]
        off += 10 + rdlen
        if rtype == 46:
            sigs += 1
        elif rtype == 16:
            parts, i = [], 0
            while i < len(rd):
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

T_TXT, T_OPT, T_DS, T_RRSIG, T_DNSKEY = 16, 41, 43, 46, 48
DNSKEY_ZONE, DNSKEY_REVOKE = 0x0100, 0x0080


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
            out.append(RR(name.lower().rstrip("."), rtype, rclass, ttl, data[off + 10:off + 10 + rdlen], data, off + 10))
        off += 10 + rdlen
    return out


def name_wire(name: str) -> bytes:
    """Canonical (RFC 4034 §6.2) wire form: lower case, uncompressed."""
    out = b""
    for label in [l for l in name.lower().split(".") if l]:
        out += bytes([len(label)]) + label.encode("ascii")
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
    signer = signer.lower().rstrip(".")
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


class DnssecValidator:
    """Validates RRsets from a set of DNS responses against the root trust anchor, as of time `at`."""

    def __init__(self, messages: list[bytes], at: int, anchors=None):
        self.at, self.anchors = at, ROOT_TRUST_ANCHORS if anchors is None else anchors
        self.pool: dict[tuple[str, int], dict] = {}
        for m in messages:
            for rr in dns_rrs(m):
                if rr.rtype == T_RRSIG:
                    sig = parse_rrsig(rr)
                    self._set(rr.name, sig.covered, rr.rclass)["sigs"].append(sig)
                else:
                    self._set(rr.name, rr.rtype, rr.rclass)["rdatas"].add(rr.rdata)
        self._keys: dict[str, list[bytes]] = {}

    def _set(self, name: str, rtype: int, rclass: int) -> dict:
        return self.pool.setdefault((name, rtype), {"class": rclass, "rdatas": set(), "sigs": []})

    def rrset(self, name: str, rtype: int) -> dict:
        return self.pool.get((name, rtype), {"class": 1, "rdatas": set(), "sigs": []})

    def _verify(self, name: str, rtype: int, keys: list[bytes], signer_zone: Optional[str]) -> str:
        """Check the RRset with one of `keys`; returns the signer, or raises with the reason."""
        rs = self.rrset(name, rtype)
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
                if k[3] == sig.algorithm and key_tag(k) == sig.key_tag and \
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
        if zone == "":
            trusted = [k for k in dnskeys if any(
                key_tag(k) == t and k[3] == a and ds_digest("", k, d) == h for t, a, d, h in self.anchors)]
        else:
            ds = self.rrset(zone, T_DS)
            if not ds["rdatas"]:
                raise DnssecError(f"no DS for {zone} in the chain")
            parent = self._verify_ds(zone, depth)
            trusted = []
            for d in ds["rdatas"]:
                tag, alg, dtype, digest = (d[0] << 8) | d[1], d[2], d[3], d[4:].hex()
                trusted += [k for k in dnskeys if key_tag(k) == tag and k[3] == alg and ds_digest(zone, k, dtype) == digest]
            if not trusted:
                raise DnssecError(f"no DNSKEY of {zone} matches its DS in {parent or '.'}")
        if not trusted:
            raise DnssecError("no root DNSKEY matches the trust anchor")
        self._verify(zone, T_DNSKEY, trusted, zone)
        keys = [k for k in dnskeys if ((k[0] << 8) | k[1]) & DNSKEY_ZONE and not ((k[0] << 8) | k[1]) & DNSKEY_REVOKE]
        self._keys[zone] = keys
        return keys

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
                return self.http.get(f"{url}?dns={q}")
            except FetchError as e:
                last = e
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
    v = DnssecValidator(dns.chain(domain), now)
    labels = _labels(domain.lower())
    for i in range(len(labels) - 1):
        zone = ".".join(labels[i:])
        try:
            v.zone_keys(zone)
            return zone
        except DnssecError:
            continue
    return None


def validate_dns_evidence(doc: dict) -> tuple[str, str]:
    """('proven' | 'unsigned' | 'no-chain' | 'invalid', detail) for a successful DNS check's evidence."""
    want = re.sub(r"\s+", "", doc.get("expected_record", "")).lower()
    signed: list[tuple[str, bytes]] = []
    for r in doc.get("responses", []):
        if not r.get("ok") or not r.get("response"):
            continue
        try:
            raw = b64d(r["response"])
            rrs = dns_rrs(raw)
        except (ValueError, IndexError):
            continue
        q = r.get("query", "").lower().rstrip(".")
        has_record = any(rr.rtype == T_TXT and rr.name == q and _txt_text(rr.rdata) == want for rr in rrs)
        if has_record and any(rr.rtype == T_RRSIG and rr.name == q for rr in rrs):
            signed.append((q, raw))
    if not signed:
        return "unsigned", ""
    chain = [e for e in doc.get("dnssec_chain") or [] if e.get("response")]
    if not doc.get("dnssec_chain"):
        return "no-chain", "signed answer, but no DNSKEY/DS chain was recorded"
    try:
        at = int(parse_iso(doc["captured_at"]).timestamp())
        chain_msgs = [b64d(e["response"]) for e in chain]
    except (KeyError, ValueError):
        return "invalid", "evidence time or chain is unreadable"
    reasons = []
    for q, raw in signed:
        try:
            v = DnssecValidator([raw] + chain_msgs, at)
            # Only the TXT record itself counts, not other TXT records in the RRset
            zone = v.validate(q, T_TXT)
            return "proven", f"{q} signed by {zone or '.'}"
        except (DnssecError, ValueError, IndexError) as e:
            reasons.append(str(e))
    return "invalid", reasons[0]


def _txt_text(rdata: bytes) -> str:
    parts, i = [], 0
    while i < len(rdata):
        parts.append(rdata[i + 1:i + 1 + rdata[i]])
        i += 1 + rdata[i]
    return re.sub(r"\s+", "", b"".join(parts).decode("utf-8", "replace")).lower()


def check_evidence(snap: Snapshot, by_pos: list[dict], R: Report, dns: Optional[LiveDns] = None) -> None:
    S = "Verification evidence"
    fp512 = {c["id"]: c["fingerprint_sha512"] for c in snap.certificates if c.get("fingerprint_sha512")}
    if snap.release:
        for c in snap.release["release"]["manifest"]["certificates"]:
            fp512.setdefault(c["ca_id"], c["fingerprint_sha512"])
    sampled = [l for l in by_pos if l["id"] in snap.inclusion and l["check_type"] in ("dns", "whois")]
    with_ref = [(l, EVIDENCE_REF.search(l.get("details") or "")) for l in sampled]
    with_ref = [(l, m.group(1)) for l, m in with_ref if m]
    R.add(S, "Sampled checks with evidence", True, f"{len(with_ref)} of {len(sampled)} sampled checks reference evidence")
    if not with_ref:
        return
    bad: dict[str, list] = {}
    signed = authenticated = 0
    dnssec: dict[str, int] = {}
    dnssec_errors: list[str] = []
    unsigned_domains: dict[str, list] = {}
    for l, ref in with_ref:
        def fail(label):
            bad.setdefault(label, []).append(l["id"])
        raw = snap.evidence.get(ref)
        if raw is None:
            fail("evidence is not retrievable"); continue
        if hashlib.sha256(raw).hexdigest() != ref:
            fail("evidence does not match the hash in its entry"); continue
        doc = json.loads(raw)
        if doc.get("success") != bool(l["success"]):
            fail("evidence result differs from the entry")
        expected_fp = fp512.get(l["ca_id"])
        if l["check_type"] == "dns":
            if doc.get("type") != "openauthority-dns-evidence" or doc.get("domain") != l["target"]:
                fail("evidence is for a different check"); continue
            want = doc.get("expected_record", "")
            if expected_fp and want != f"openauthority-ca-sha512={expected_fp.lower()}":
                fail("evidence expects another certificate's record")
            if l["success"]:
                agree: dict[str, set] = {}
                for r in doc.get("responses", []):
                    if not r.get("ok") or not r.get("response"):
                        continue
                    try:
                        msg = parse_dns_txt(b64d(r["response"]))
                    except (ValueError, IndexError):   # not base64, or a truncated packet
                        continue
                    q = r.get("query", "").lower()
                    signed += msg["rrsigs"] > 0
                    authenticated += msg["ad"]
                    host = urllib.parse.urlsplit(r.get("url") or "").hostname
                    if host not in INDEPENDENT_DOH_HOSTS or r.get("witness"):
                        continue   # the operator's own resolver (a witness) never counts
                    if msg["is_response"] and msg["questions"] == [q] and any(
                            re.sub(r"\s+", "", t).lower() == want.lower() for t in msg["txt"]):
                        agree.setdefault(q, set()).add(host)
                if not any(len(v) >= 2 for v in agree.values()):
                    fail("raw responses do not show 2 independent resolvers returning the record")
                status, detail = validate_dns_evidence(doc)
                dnssec[status] = dnssec.get(status, 0) + 1
                if status == "unsigned":
                    unsigned_domains.setdefault(doc["domain"], []).append(l["id"])
                if status == "invalid":
                    fail("evidence's DNSSEC signatures do not validate to the root")
                    dnssec_errors.append(f"{l['id']}: {detail}")
        else:
            if doc.get("type") != "openauthority-rdap-evidence" or doc.get("range") != l["target"]:
                fail("evidence is for a different check"); continue
            if expected_fp and doc.get("expected_hash") != expected_fp.lower():
                fail("evidence expects another certificate's hash")
            if l["success"]:
                remarks = (doc.get("response") or {}).get("remarks") or []
                text = " ".join(d for r in remarks for d in (r.get("description") or []) if isinstance(d, str)).lower()
                if doc.get("expected_hash", "-") not in text:
                    fail("RDAP response does not contain the hash in its remarks")
    for label in ["evidence is not retrievable", "evidence does not match the hash in its entry",
                  "evidence result differs from the entry", "evidence is for a different check",
                  "evidence expects another certificate's record", "evidence expects another certificate's hash",
                  "raw responses do not show 2 independent resolvers returning the record",
                  "evidence's DNSSEC signatures do not validate to the root",
                  "RDAP response does not contain the hash in its remarks"]:
        ids = bad.get(label, [])
        detail = _ids(ids) if ids else ""
        if ids and label.startswith("evidence's DNSSEC"):
            detail += f" — {dnssec_errors[0]}"
        R.add(S, f"No check whose {label}", not ids, detail)
    R.facts["dnssec_in_evidence"] = f"{authenticated} AD-flagged, {signed} with RRSIGs"
    if dns is not None and unsigned_domains:
        # Evidence without signatures for a zone that is signed today: either the zone was signed
        # later, or the signatures were left out of the evidence. Only a warning, since DNS history
        # can't be re-checked.
        now = int(time.time())
        stripped = []
        for domain, ids in sorted(unsigned_domains.items()):
            try:
                zone = zone_signed_now(dns, domain, now)
            except (FetchError, ValueError, IndexError):
                continue
            if zone is not None:
                stripped.append(f"{domain} (signed zone {zone}; checks {_ids(ids)})")
        R.add(S, "Unsigned evidence is only for zones that are unsigned today", not stripped,
              "; ".join(stripped), warn_only=True)
    if dnssec:
        R.facts["dnssec_validation"] = (f"{dnssec.get('proven', 0)} proven to the root, "
                                        f"{dnssec.get('no-chain', 0)} signed without a recorded chain, "
                                        f"{dnssec.get('unsigned', 0)} unsigned")


# ======================================================================
# Trust store releases
# ======================================================================

STATUS_EVENTS = ("certificate_added", "certificate_promoted", "constraints_reevaluated",
                 "certificate_revoked", "certificate_expired", "certificate_reinstated",
                 "certificate_superseded", "certificate_reenrolled")


def replay_status(entries: list[dict]) -> str:
    """Over a re-enrolled CA's whole history, the predecessor's "superseded" is followed by the
    successor's "reenrolled", which carries the status on. A successor that was first enrolled on its
    own and then adopted by a re-enrollment: its status events before its "reenrolled" entry are
    replaced by the history it adopted, so they are skipped."""
    status, before_superseded = "none", "none"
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
    return status


REENROLLED_FROM = re.compile(r"^Re-enrolled from CA (\d+) \(fingerprint sha256 ([0-9a-f]{64})\)")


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
    if as_of < parse_iso(added["checked_at"]) + timedelta(days=rules["probationaryPeriodDays"]):
        return False, "in probation"
    ok = [e for e in entries if e["check_type"] in ("dns", "whois") and bool(e["success"])]
    if len(ok) < rules["minSuccessfulVerifications"]:
        return False, f"{len(ok)} successful checks"
    if not ok or as_of - parse_iso(ok[-1]["checked_at"]) > timedelta(hours=rules["verificationStalenessHours"]):
        return False, "last check too old"
    if not_after is not None and not parse_iso(not_after) > as_of:
        return False, "expired"
    return True, ""


def _pem_der(pem: str) -> bytes:
    return pem_to_der(pem)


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
    except (ValueError, x509.ExtensionNotFound):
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


def check_release(snap: Snapshot, tree: Tree, by_pos: list[dict], key_pub, R: Report) -> None:
    S = "Trust store release"
    if snap.release is None:
        R.add(S, "A trust store release is published", False, "none published yet", warn_only=True)
        return
    rel = snap.release["release"]
    m = rel["manifest"]
    cp = m["checkpoint"]
    R.facts["release_checkpoint"] = cp["id"]
    R.add(S, "Manifest signature verifies with the pinned key",
          bool(rel.get("signature")) and ecdsa_p1363_ok(key_pub, rel["signature"], jcs(m).encode()))
    R.add(S, "Manifest SHA-256 matches", hashlib.sha256(jcs(m).encode()).hexdigest() == rel.get("manifestSha256"))
    published = {c["id"]: c for c in snap.checkpoints}.get(cp["id"])
    R.add(S, "Release checkpoint is a published checkpoint", bool(published) and all(
        published.get(k) == cp[k] for k in ("tree_size", "root_hash", "timestamp", "previous_checkpoint_hash",
                                            "checkpoint_hash", "signature")))
    latest = snap.checkpoints[-1]["id"] if snap.checkpoints else None
    R.add(S, "Release is for the latest checkpoint", cp["id"] == latest,
          f"release checkpoint {cp['id']}, latest {latest}", warn_only=True)
    R.add(S, "Release time is the checkpoint time and counts match",
          m["generatedAt"] == cp["timestamp"] and m["certificateCount"] == len(m["certificates"]))

    size = cp["tree_size"]
    root = bytes.fromhex(cp["root_hash"])
    if not 1 <= size <= len(tree.leaves) or tree.root(size) != root:
        R.add(S, "Release checkpoint root equals MTH of the log", False)
        return
    docs = {d["fingerprint_sha256"]: d for d in rel.get("evidence", [])}
    bad: dict[str, list] = {}
    bundle_parts = []
    for c in sorted(m["certificates"], key=lambda c: c["fingerprint_sha256"]):
        fp = c["fingerprint_sha256"]
        def fail(label):
            bad.setdefault(label, []).append(fp[:16])
        doc = docs.get(fp)
        if not doc:
            fail("evidence document is missing"); continue
        if hashlib.sha256(jcs(doc).encode()).hexdigest() != c["evidence_sha256"]:
            fail("evidence does not match its hash")
        der = _pem_der(doc["pem"])
        if hashlib.sha256(der).hexdigest() != fp or hashlib.sha512(der).hexdigest() != c["fingerprint_sha512"]:
            fail("PEM does not match its fingerprints")
        trust_line = f"# Trust: {', '.join(c['trust_purposes'])} (never code signing)\n" if "trust_purposes" in c else ""
        bundle_parts.append(f"# Subject: {c['subject']}\n# Fingerprint: {fp}\n{trust_line}{doc['pem']}")
        if m.get("release_format", 0) >= 4:
            scope, purposes = certificate_scope_and_purposes(der)
            if c.get("ip_scope") != scope or c.get("trust_purposes") != purposes:
                fail("IP scope or trust purposes are not what its certificate says")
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
    for label in ["evidence document is missing", "evidence does not match its hash", "PEM does not match its fingerprints",
                  "IP scope or trust purposes are not what its certificate says",
                  "evidence entry is not the log entry at its position", "evidence entry does not match its leaf hash",
                  "evidence entry is not proven in the checkpoint"]:
        ids = bad.get(label, [])
        R.add(S, f"No certificate whose {label}", not ids, _ids(ids) if ids else "")
    R.add(S, "Every certificate has exactly one evidence document", len(docs) == len(m["certificates"]))
    R.add(S, "contentHash is the PEM bundle's SHA-256",
          hashlib.sha256("\n\n".join(bundle_parts).encode()).hexdigest() == m["contentHash"])

    # Recompute the release from the whole log prefix.
    as_of = parse_iso(cp["timestamp"])
    by_ca: dict[int, list] = {}
    for l in by_pos[:size]:
        by_ca.setdefault(l["ca_id"], []).append(l)
    known = {c["ca_id"]: (c["fingerprint_sha256"], c["not_after"]) for c in m["certificates"]}
    for c in snap.certificates:
        known.setdefault(c["id"], (c["fingerprint_sha256"], c["not_after"]))
    included = {c["ca_id"] for c in m["certificates"]}
    expected, reasons = set(), {}
    for ca_id in by_ca:
        fp, na = known.get(ca_id, (None, None))
        ok, why = evaluate_eligibility(history(by_ca, ca_id), fp, na, as_of, m["rules"])
        if ok:
            expected.add(ca_id)
        reasons[ca_id] = why
    unsupported = sorted(included - expected)
    R.add(S, "Every CA in the release is eligible according to the log", not unsupported,
          f"{len(included)} CA(s)" if not unsupported else
          "; ".join(f"CA {i}: {reasons.get(i, 'no log entries')}" for i in unsupported[:5]))
    missing = sorted(expected - included)
    R.add(S, "Every CA the log makes eligible is in the release", not missing,
          "" if not missing else f"left out: {missing[:10]} (the database may have a status change not yet logged)",
          warn_only=True)
    age = datetime.now(timezone.utc) - as_of
    R.add(S, f"Release is fresh (checkpoint within {m['rules']['verificationStalenessHours']}h)",
          age <= timedelta(hours=m["rules"]["verificationStalenessHours"]),
          f"checkpoint is {age.total_seconds() / 3600:.1f}h old")
    check_release_dnssec(snap, m, docs, R)


def release_dnssec_claim_problem(c: dict, doc: Optional[dict], evidence: dict) -> Optional[str]:
    """Why a release CA's DNSSEC summary isn't backed by its evidence, or None if it is."""
    claim = c["dnssec"]
    latest: dict[str, dict] = {}
    for e in sorted((doc or {}).get("entries", []), key=lambda e: e["tree_position"]):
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
        if d["status"] != "proven":
            continue
        ref = EVIDENCE_REF.search(latest[d["domain"]].get("details") or "")
        raw = evidence.get(ref.group(1)) if ref else None
        if raw is None or hashlib.sha256(raw).hexdigest() != ref.group(1):
            return f"{d['domain']}: claimed proven, but its evidence is not retrievable"
        status, detail = validate_dns_evidence(json.loads(raw))
        if status != "proven":
            return f"{d['domain']}: claimed proven, but its evidence is {status} {detail}".rstrip()
    return None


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
    counts = {k: sum(c["dnssec"]["status"] == k for c in with_claims) for k in ("proven", "partial", "none")}
    R.facts["release_dnssec"] = ", ".join(f"{v} {k}" for k, v in counts.items())


# ======================================================================
# Re-enrollments (same key, narrowing only; src/routes/reenroll.ts)
# ======================================================================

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
    except (ValueError, x509.ExtensionNotFound):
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


def check_reenrollments(snap: Snapshot, by_pos: list[dict], R: Report) -> None:
    """Each re-enrollment: the log names both certificates, they have the same key, and the new
    one grants no more than the old one. Checked from the certificates themselves."""
    from cryptography import x509
    S = "Re-enrollments"
    entries = [e for e in by_pos if e["check_type"] == "certificate_reenrolled"]
    if not entries:
        return
    problems = []
    for e in entries:
        m = REENROLLED_FROM.match(e.get("details") or "")
        new_fp = re.findall(r"Fingerprint: ([0-9a-f]{64})", e.get("details") or "")
        label = f"CA {e['ca_id']}"
        if not m or not new_fp:
            problems.append(f"{label}: the entry doesn't name both certificates"); continue
        old_id, old_fp = int(m.group(1)), m.group(2)
        if not any(x["check_type"] == "certificate_superseded" and x["ca_id"] == old_id
                   and x["tree_position"] < e["tree_position"] for x in by_pos):
            problems.append(f"{label}: CA {old_id} has no certificate_superseded entry")
        pems = snap.reenrolled_certs.get(old_id), snap.reenrolled_certs.get(e["ca_id"])
        if not all(pems):
            problems.append(f"{label}: a certificate is not retrievable"); continue
        old_der, new_der = (pem_to_der(p) for p in pems)
        if hashlib.sha256(old_der).hexdigest() != old_fp or hashlib.sha256(new_der).hexdigest() != new_fp[-1]:
            problems.append(f"{label}: a certificate is not the one the log names"); continue
        spki = lambda der: x509.load_der_x509_certificate(der).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if spki(old_der) != spki(new_der):
            problems.append(f"{label}: a different key than CA {old_id}")
        wider = constraint_broadenings(name_constraints(old_der), name_constraints(new_der))
        if wider:
            problems.append(f"{label}: grants more than CA {old_id}: {'; '.join(wider)}")
    R.add(S, "Every re-enrollment keeps the key and only narrows the constraints", not problems,
          f"{len(entries)} re-enrollment(s)" if not problems else "; ".join(problems[:5]))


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


def run(api: OpenAuthorityAPI, sig: Optional[Sigstore], epochs: dict, state: dict, *, full: bool = False,
        sample: int = 25, rekor: bool = True, require_rfc3161: bool = True, seed: Optional[int] = None,
        live_dns: bool = True) -> Report:
    R = Report()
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
        ps = {(m, n) for m in [2 ** i for i in range(0, 40) if 2 ** i < n]}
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

    snap = api.snapshot(sample_ids, pairs)

    S = "Log key"
    pinned = epochs["log_public_key"]
    R.add(S, "Published key equals the pinned key in known-epochs.json", snap.public_key_b64 == pinned,
          "" if snap.public_key_b64 == pinned else "the log's signing key changed")
    key_der = b64d(pinned)
    key_pub = load_spki(key_der)

    tree, by_pos = check_log(snap, key_pub, R)
    check_checkpoints(snap, tree, key_pub, R)
    check_proofs(snap, tree, by_pos, R)
    check_release(snap, tree, by_pos, key_pub, R)
    check_reenrollments(snap, by_pos, R)
    check_evidence(snap, by_pos, R, LiveDns(api.http) if live_dns else None)
    check_history(snap, tree, state, R)
    if rekor and sig is not None:
        check_anchors(snap, sig, key_der, key_pub, epochs, state, full, require_rfc3161, R)

    # Only advance the baseline if everything that must hold did hold.
    if not R.failures():
        state["version"] = STATE_VERSION
        state["last_tree_head"] = {k: snap.tree_head[k] for k in ("treeSize", "rootHash", "timestamp", "signature")}
        state["seen_checkpoints"] = {str(c["id"]): c["checkpoint_hash"] for c in snap.checkpoints}
        state["last_run"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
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
    args = ap.parse_args(argv)

    with open(args.epochs, encoding="utf-8") as f:
        epochs = json.load(f)
    state = {}
    if args.state and os.path.exists(args.state):
        with open(args.state, encoding="utf-8") as f:
            state = json.load(f)
    http = HttpTransport()
    try:
        R = run(OpenAuthorityAPI(args.api, http), Sigstore(http), epochs, state,
                full=args.full, sample=args.sample, rekor=not args.no_rekor, live_dns=not args.no_dns)
    except FetchError as e:
        print(f"fetch error: {e}", file=sys.stderr)
        return 2
    print(R.text())
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(R.as_json(), f, indent=2)
    if args.state:
        tmp = args.state + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        os.replace(tmp, args.state)
    return 1 if R.failures() else 0


if __name__ == "__main__":
    sys.exit(main())
