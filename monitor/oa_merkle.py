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
"""RFC 8785 JSON canonicalization and RFC 6962 / RFC 9162 Merkle trees and proofs, for the monitor.

Part of the OpenAuthority monitor (oa_monitor.py); shares no code with the service."""

from __future__ import annotations

import hashlib
import math
from typing import Any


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
