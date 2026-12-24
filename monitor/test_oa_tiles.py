#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for oa_tiles.py, the monitor's tlog-tiles reader, against the conformance mirror and tampered copies."""

import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_http as NET
import oa_merkle as ML
import oa_tiles as TL
from test_conformance import load

V = load("tlog-tiles.json")
SPKI = base64.b64decode(V["public_key"])
KEY = serialization.load_der_private_key(base64.b64decode(V["private_key"]), None)
ORIGIN = V["origin"]


def files():
    return {k: base64.b64decode(b) for k, b in V["files"].items()}


def sign(body: str, key=KEY, spki=SPKI, name=ORIGIN) -> str:
    sig = key.sign(body.encode(), ec.ECDSA(hashes.SHA256()))
    return f"{body}\n— {name} {base64.b64encode(TL.note_key_id(spki) + sig).decode()}\n"


def getter(fs):
    def get(path):
        if path not in fs:
            raise NET.FetchError(f"{path}: HTTP 404", 404)
        return fs[path]
    return get


class Paths(unittest.TestCase):
    def test_tile_paths(self):
        self.assertEqual([TL.tile_index_path(n) for n in (0, 7, 999, 1000, 1234067)],
                         ["000", "007", "999", "x001/000", "x001/x234/067"])
        self.assertEqual(TL.tile_path("entries", 3, 17), "tile/entries/003.p/17")
        self.assertEqual(TL.tile_path(2, 1000), "tile/2/x001/000")
        for bad in (lambda: TL.tile_index_path(-1), lambda: TL.tile_path(0, 0, 0), lambda: TL.tile_path(0, 0, 257)):
            self.assertRaises(ValueError, bad)


class Notes(unittest.TestCase):
    BODY = f"{ORIGIN}\n5\n{base64.b64encode(bytes(32)).decode()}\n"

    def test_valid(self):
        self.assertEqual(TL.verify_note(sign(self.BODY), ORIGIN, SPKI), (5, bytes(32)))

    def test_structure(self):
        good = sign(self.BODY)
        for note, msg in [
            ("no separator\n", "not a signed note"), (good[:-1], "not a signed note"),
            (good.replace(ORIGIN + "\n", "other\n", 1), "not for"),
            (sign(self.BODY.replace("\n5\n", "\n05\n")), "not for"),
            (sign(f"{ORIGIN}\n5\n"), "not for"),
            (sign(self.BODY.replace(base64.b64encode(bytes(32)).decode(), "AAAA")), "not a base64 SHA-256"),
            (sign(self.BODY.replace(base64.b64encode(bytes(32)).decode(), "!!!")), "not a base64 SHA-256"),
        ]:
            with self.subTest(note=note[:40]), self.assertRaisesRegex(TL.MirrorError, msg):
                TL.verify_note(note, ORIGIN, SPKI)

    def test_signatures(self):
        other = ec.generate_private_key(ec.SECP256R1())
        other_spki = other.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        good = sign(self.BODY)
        sig_line = good[good.rindex("—"):]
        head = good[:good.rindex("—")]
        foreign = sign(self.BODY, other, other_spki)
        foreign_line = foreign[foreign.rindex("—"):]
        # Unknown names, keys, junk and bad base64 are skipped; the log's signature still counts
        noisy = head + "— someone.else AAAA\n" + "junk\n" + f"— {ORIGIN} AAA\n" + foreign_line + sig_line
        self.assertEqual(TL.verify_note(noisy, ORIGIN, SPKI)[0], 5)
        with self.assertRaisesRegex(TL.MirrorError, "no signature by the log key"):
            TL.verify_note(foreign, ORIGIN, SPKI)
        with self.assertRaisesRegex(TL.MirrorError, "no signature"):
            TL.verify_note(head + f"— {ORIGIN} {base64.b64encode(TL.note_key_id(SPKI)).decode()}\n", ORIGIN, SPKI)
        with self.assertRaisesRegex(TL.MirrorError, "does not verify"):
            TL.verify_note(good.replace("\n5\n", "\n6\n"), ORIGIN, SPKI)
        junk_sig = base64.b64encode(TL.note_key_id(SPKI) + b"\x30\x00").decode()
        with self.assertRaisesRegex(TL.MirrorError, "does not verify"):
            TL.verify_note(head + f"— {ORIGIN} {junk_sig}\n", ORIGIN, SPKI)


class Bundles(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(TL.parse_bundle(b"\x00\x01a\x00\x00", 2, "b"), [b"a", b""])
        for data, width, msg in [(b"\x00", 1, "truncated length"), (b"\x00\x05ab", 1, "truncated entry"),
                                 (b"\x00\x01a", 2, "1 entries, expected 2")]:
            with self.assertRaisesRegex(TL.MirrorError, msg):
                TL.parse_bundle(data, width, "b")


class ReadMirror(unittest.TestCase):
    def test_reference_mirror(self):
        view = TL.read_mirror(getter(files()), ORIGIN, SPKI)
        self.assertEqual(view.size, 259)
        self.assertEqual(view.root.hex(), V["checkpoints"][-1]["root_hash"])
        self.assertEqual(view.tree.root(259), view.root)

    def test_tampering(self):
        def tampered(path, f):
            fs = files()
            fs[path] = f(fs[path])
            return fs

        flip = lambda b: bytes([b[0] ^ 1]) + b[1:]
        cases = [
            (tampered("tile/0/000", flip), "tile/0/000 does not hold the leaf hashes"),
            (tampered("tile/1/000.p/1", flip), "tile/1/000.p/1 does not hold the level-8"),
            (tampered("tile/entries/001.p/3", lambda b: b[:-1] + b"X"), "tile/0/001.p/3 does not hold"),
        ]
        # Entries and tiles changed consistently, so only the root check catches it
        fs = files()
        canon = [ML.canonical_entry(e).encode() for e in V["entries"]]
        canon[258] = canon[258].replace(b'"ok"', b'"OK"')
        fs["tile/entries/001.p/3"] = b"".join(len(c).to_bytes(2, "big") + c for c in canon[256:])
        fs["tile/0/001.p/3"] = b"".join(ML.leaf_hash(c) for c in canon[256:])
        cases.append((fs, "do not reproduce the checkpoint's root"))
        for fs, msg in cases:
            with self.subTest(msg), self.assertRaisesRegex(TL.MirrorError, msg):
                TL.read_mirror(getter(fs), ORIGIN, SPKI)

        fs = files()
        del fs["tile/1/000.p/1"]
        self.assertRaises(NET.FetchError, TL.read_mirror, getter(fs), ORIGIN, SPKI)

    def test_empty_and_small_logs(self):
        empty = {"checkpoint": sign(f"{ORIGIN}\n0\n{base64.b64encode(ML.sha256(b'')).decode()}\n").encode()}
        self.assertEqual(TL.read_mirror(getter(empty), ORIGIN, SPKI).size, 0)
        one = ML.canonical_entry(V["entries"][0]).encode()
        small = {
            "checkpoint": sign(f"{ORIGIN}\n1\n{base64.b64encode(ML.leaf_hash(one)).decode()}\n").encode(),
            "tile/entries/000.p/1": len(one).to_bytes(2, "big") + one,
            "tile/0/000.p/1": ML.leaf_hash(one),
        }
        self.assertEqual(TL.read_mirror(getter(small), ORIGIN, SPKI).entries, [one])


class Main(unittest.TestCase):
    def run_main(self, fs, key=V["public_key"]):
        class Http:
            def get(self, url):
                return getter(fs)(url.removeprefix("https://m.test/"))
        with tempfile.TemporaryDirectory() as d:
            epochs = os.path.join(d, "epochs.json")
            with open(epochs, "w", encoding="utf-8") as f:
                json.dump({"log_public_key": key}, f)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = TL.main(["--mirror", "https://m.test/", "--origin", ORIGIN, "--epochs", epochs], Http())
        return code, out.getvalue() + err.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_main(files()), (0, f"OK: 259 entries, root {V['checkpoints'][-1]['root_hash']}\n"))
        fs = files()
        fs["tile/0/000"] = bytes(len(fs["tile/0/000"]))
        code, out = self.run_main(fs)
        self.assertEqual(code, 1)
        self.assertIn("FAIL: tile/0/000", out)
        code, out = self.run_main({})
        self.assertEqual(code, 2)
        self.assertIn("fetch error", out)

    def test_http_getter(self):
        seen = []

        class Http:
            def get(self, url):
                seen.append(url)
                return b"x"
        self.assertEqual(TL.http_getter(Http(), "https://m.test/")("checkpoint"), b"x")
        self.assertEqual(seen, ["https://m.test/checkpoint"])


if __name__ == "__main__":
    unittest.main()
