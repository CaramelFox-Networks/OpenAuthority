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
"""Read and verify the static tlog mirror (C2SP tlog-tiles), without the API.

  python3 oa_tiles.py --mirror https://tlog.openauthority.dev

Verifies the checkpoint's signed note with the log key, reads every entry
bundle and hash tile, and checks that the entries hash to the level-0 tiles,
that every higher tile holds the right subtree hashes, and that the tree
reproduces the checkpoint's root. Exit status: 0 verified, 1 failed, 2 fetch
error. oa_monitor.py --mirror runs the same checks and compares the mirror
with the API.

Part of the OpenAuthority monitor; shares no code with the service."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from oa_http import FetchError, HttpTransport
from oa_merkle import Tree, leaf_hash, sha256

DEFAULT_ORIGIN = "tlog.openauthority.dev"
WIDTH = 256
SIG_TYPE_ED25519 = 0x01
SIG_TYPE_ECDSA = 0x02
DEFAULT_EPOCHS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known-epochs.json")


class MirrorError(Exception):
    pass


def tile_index_path(n: int) -> str:
    """1234067 -> "x001/x234/067"."""
    if n < 0:
        raise ValueError(f"bad tile index {n}")
    groups = []
    while True:
        groups.insert(0, f"{n % 1000:03d}")
        n //= 1000
        if n == 0:
            break
    return "/".join(["x" + g for g in groups[:-1]] + groups[-1:])


def tile_path(level, n: int, width: int = WIDTH) -> str:
    if not 1 <= width <= WIDTH:
        raise ValueError(f"bad tile width {width}")
    return f"tile/{level}/{tile_index_path(n)}" + (f".p/{width}" if width < WIDTH else "")


def note_key_id(spki_der: bytes) -> bytes:
    return hashlib.sha256(spki_der).digest()[:4]


def ed25519_note_key_id(origin: str, public_key: bytes) -> bytes:
    """c2sp.org/signed-note: SHA-256(name || "\\n" || 0x01 || key)[:4]."""
    return hashlib.sha256(origin.encode() + b"\n" + bytes([SIG_TYPE_ED25519]) + public_key).digest()[:4]


def verify_note(note: str, origin: str, spki_der: bytes, ed25519_raw: Optional[bytes] = None) -> tuple[int, bytes]:
    """Verify a checkpoint note's signature by the log key: ECDSA (type 0x02) by the P-256 key, or, with
    `ed25519_raw` (the pinned hybrid Ed25519 key, after the key transition), Ed25519 (type 0x01).
    Return its size and root."""
    sep = note.rfind("\n\n")
    if sep < 0 or not note.endswith("\n"):
        raise MirrorError("checkpoint is not a signed note")
    body = note[:sep + 1]
    lines = body[:-1].split("\n")
    if len(lines) < 3 or lines[0] != origin or not re.fullmatch(r"0|[1-9][0-9]*", lines[1]):
        raise MirrorError(f"checkpoint is not for {origin}")
    try:
        root = base64.b64decode(lines[2], validate=True)
    except binascii.Error:
        root = b""
    if len(root) != 32:
        raise MirrorError("checkpoint root is not a base64 SHA-256 hash")
    pub = serialization.load_der_public_key(spki_der)
    key_id = note_key_id(spki_der)
    ed_id = ed25519_note_key_id(origin, ed25519_raw) if ed25519_raw is not None else None
    for line in note[sep + 2:-1].split("\n"):
        m = re.fullmatch(r"— (\S+) ([A-Za-z0-9+/=]+)", line)
        if not m or m.group(1) != origin:
            continue
        try:
            raw = base64.b64decode(m.group(2), validate=True)
        except binascii.Error:
            continue
        if len(raw) < 5 or raw[:4] not in (key_id, ed_id):
            continue
        try:
            if raw[:4] == key_id:
                pub.verify(raw[4:], body.encode(), ec.ECDSA(hashes.SHA256()))
            else:
                ed25519.Ed25519PublicKey.from_public_bytes(ed25519_raw).verify(raw[4:], body.encode())
        except (InvalidSignature, ValueError) as e:
            raise MirrorError("checkpoint signature does not verify") from e
        return int(lines[1]), root
    raise MirrorError("checkpoint has no signature by the log key")


def parse_bundle(data: bytes, width: int, where: str) -> list[bytes]:
    out, at = [], 0
    while at < len(data):
        if at + 2 > len(data):
            raise MirrorError(f"{where}: truncated length prefix")
        n = int.from_bytes(data[at:at + 2], "big")
        if at + 2 + n > len(data):
            raise MirrorError(f"{where}: truncated entry")
        out.append(data[at + 2:at + 2 + n])
        at += 2 + n
    if len(out) != width:
        raise MirrorError(f"{where}: {len(out)} entries, expected {width}")
    return out


@dataclass
class MirrorView:
    size: int
    root: bytes
    note: str
    entries: list[bytes]
    tree: Tree


def read_mirror(get: Callable[[str], bytes], origin: str, spki_der: bytes,
                ed25519_raw: Optional[bytes] = None) -> MirrorView:
    """Fetch the whole mirror through `get(path)` and verify it. Raises MirrorError or FetchError."""
    note = get("checkpoint").decode("utf-8", "replace")
    size, root = verify_note(note, origin, spki_der, ed25519_raw)
    entries: list[bytes] = []
    leaves: list[bytes] = []
    for n in range((size + WIDTH - 1) // WIDTH):
        width = min(WIDTH, size - n * WIDTH)
        path = tile_path("entries", n, width)
        bundle = parse_bundle(get(path), width, path)
        entries += bundle
        hashes_ = [leaf_hash(e) for e in bundle]
        leaves += hashes_
        tile = get(tile_path(0, n, width))
        if tile != b"".join(hashes_):
            raise MirrorError(f"{tile_path(0, n, width)} does not hold the leaf hashes of {path}")
    tree = Tree(leaves)
    level = 1
    while size // WIDTH ** level:
        unit, count = WIDTH ** level, size // WIDTH ** level
        for n in range((count + WIDTH - 1) // WIDTH):
            width = min(WIDTH, count - n * WIDTH)
            path = tile_path(level, n, width)
            tile = get(path)
            want = b"".join(tree.mth((n * WIDTH + i) * unit, unit) for i in range(width))
            if tile != want:
                raise MirrorError(f"{path} does not hold the level-{8 * level} subtree hashes")
        level += 1
    if (tree.root(size) if size else sha256(b"")) != root:
        raise MirrorError("the mirror's entries do not reproduce the checkpoint's root")
    return MirrorView(size, root, note, entries, tree)


def http_getter(http: HttpTransport, base: str) -> Callable[[str], bytes]:
    base = base.rstrip("/")
    return lambda path: http.get(f"{base}/{path}")


def main(argv: Optional[list[str]] = None, http: Optional[HttpTransport] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--mirror", required=True, help="mirror base URL, e.g. https://tlog.openauthority.dev")
    ap.add_argument("--origin", default=DEFAULT_ORIGIN, help=f"checkpoint origin (default {DEFAULT_ORIGIN})")
    ap.add_argument("--epochs", default=DEFAULT_EPOCHS, help="known-epochs.json, for the pinned log key")
    args = ap.parse_args(argv)
    with open(args.epochs, encoding="utf-8") as f:
        epochs = json.load(f)
    spki = base64.b64decode(epochs["log_public_key"])
    ed = base64.b64decode(epochs["log_keys"]["ed25519"]) if epochs.get("log_keys") else None
    try:
        view = read_mirror(http_getter(http or HttpTransport(), args.mirror), args.origin, spki, ed)
    except FetchError as e:
        print(f"fetch error: {e}", file=sys.stderr)
        return 2
    except MirrorError as e:
        print(f"FAIL: {e}")
        return 1
    print(f"OK: {view.size} entries, root {view.root.hex()}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
