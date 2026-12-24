#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""oa_monitor.py --mirror: the static tlog mirror, checked against the synthetic deployment's API."""

import base64
import io
import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock
from contextlib import redirect_stderr, redirect_stdout

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_http as NET
import oa_merkle as ML
import oa_monitor as M
import oa_tiles as TL
from test_oa_monitor import API, REKOR, TUF, Deployment, failed, run, spki

ORIGIN = "tlog.test"
MIRROR = "https://tlog.test"


def mirror_files(dep, size=None, key=None):
    """The tlog-tiles files for the deployment's log at `size` (default: its latest checkpoint)."""
    size = dep.checkpoints[-1]["tree_size"] if size is None else size
    canon = [ML.canonical_entry(e).encode() for e in dep.entries[:size]]
    tree = ML.Tree([ML.leaf_hash(c) for c in canon])
    fs = {}
    for n in range((size + 255) // 256):
        w = min(256, size - n * 256)
        fs[TL.tile_path("entries", n, w)] = b"".join(len(c).to_bytes(2, "big") + c for c in canon[n * 256:n * 256 + w])
        fs[TL.tile_path(0, n, w)] = b"".join(tree.leaves[n * 256:n * 256 + w])
    if size >= 256:
        fs[TL.tile_path(1, 0, size // 256)] = b"".join(tree.mth(i * 256, 256) for i in range(size // 256))
    key = key or dep.oa_key
    body = f"{ORIGIN}\n{size}\n{base64.b64encode(tree.root(size)).decode()}\n"
    sig = key.sign(body.encode(), ec.ECDSA(hashes.SHA256()))
    fs["checkpoint"] = f"{body}\n— {ORIGIN} {base64.b64encode(TL.note_key_id(spki(key.public_key())) + sig).decode()}\n".encode()
    return fs


def getter(fs):
    def get(path):
        if path not in fs:
            raise NET.FetchError(f"{path}: HTTP 404", 404)
        return fs[path]
    return get


def mirror_checks(rep):
    return {c.label: (c.ok, c.warn_only) for c in rep.checks if c.section == "Static mirror"}


class Mirror(unittest.TestCase):
    def test_clean_mirror_passes(self):
        dep = Deployment(n_entries=300, checkpoint_every=100)
        rep, _ = run(dep, mirror=getter(mirror_files(dep)), mirror_origin=ORIGIN)
        self.assertEqual(failed(rep), [], rep.text())
        self.assertEqual(len(mirror_checks(rep)), 5)
        self.assertTrue(all(ok for ok, _ in mirror_checks(rep).values()))

    def test_lagging_mirror_only_warns(self):
        dep = Deployment(n_entries=21, checkpoint_every=7)
        rep, _ = run(dep, mirror=getter(mirror_files(dep, size=14)), mirror_origin=ORIGIN)
        self.assertEqual(failed(rep), [])
        self.assertEqual(mirror_checks(rep)["Mirror is at the latest checkpoint"], (False, True))

    def test_unpublished_size_fails(self):
        dep = Deployment(n_entries=21, checkpoint_every=7)
        rep, _ = run(dep, mirror=getter(mirror_files(dep, size=10)), mirror_origin=ORIGIN)
        self.assertEqual(failed(rep), ["Static mirror: Mirror checkpoint is one of the log's published checkpoints"])

    def test_mirror_ahead_of_the_api_fails(self):
        dep = Deployment(n_entries=14)
        files = mirror_files(dep)
        dep.entries = dep.entries[:7]
        dep.checkpoints = dep.checkpoints[:1]
        rep, _ = run(dep, mirror=getter(files), mirror_origin=ORIGIN)
        self.assertIn("Static mirror: Mirror's tree is a prefix of the API's log", failed(rep))

    def test_mirror_with_other_entries_fails(self):
        dep = Deployment(n_entries=14)
        other = Deployment(n_entries=14)
        other.oa_key = dep.oa_key
        for e in other.entries:
            e["details"] = "Something else"
            Deployment.rehash(e)
        rep, _ = run(dep, mirror=getter(mirror_files(other)), mirror_origin=ORIGIN)
        f = failed(rep)
        self.assertIn("Static mirror: Every mirror entry is the API's entry at that position", f)
        self.assertIn("Static mirror: Mirror's tree is a prefix of the API's log", f)

    def test_unverifiable_mirror_fails(self):
        dep = Deployment(n_entries=14)
        for fs in (mirror_files(dep, key=ec.generate_private_key(ec.SECP256R1())), {}):
            rep, _ = run(dep, mirror=getter(fs), mirror_origin=ORIGIN)
            self.assertEqual(failed(rep), ["Static mirror: Mirror checkpoint is signed by the log key, and its tiles and "
                                           "entries reproduce its root"])

    def test_a_mirror_out_of_reach_leaves_the_run_incomplete(self):
        def down(path):
            raise NET.FetchError(f"{path}: HTTP 503", 503)
        rep, state = run(Deployment(n_entries=14), mirror=down, mirror_origin=ORIGIN)
        self.assertEqual((failed(rep), "last_tree_head" in state), ([], False))
        self.assertEqual(rep.unfetched, ["the mirror: checkpoint: HTTP 503"])

    def test_a_checkpoint_made_during_the_run(self):
        # The mirror is read first, so it is never ahead of what is read of the API after it
        dep = Deployment(n_entries=14)
        def grow(path):
            files = mirror_files(dep)
            if path == "checkpoint" and len(dep.entries) == 14:
                dep.add_entries(7)
                dep.checkpoint()
                files = mirror_files(dep)
            return getter(files)(path)
        rep, _ = run(dep, mirror=grow, mirror_origin=ORIGIN)
        self.assertEqual(failed(rep), [], rep.text())
        self.assertTrue(all(ok for ok, _ in mirror_checks(rep).values()))

    def test_empty_mirror(self):
        dep = Deployment(n_entries=7)
        empty = {"checkpoint": mirror_files(dep, size=7)["checkpoint"]}
        body = f"{ORIGIN}\n0\n{base64.b64encode(ML.sha256(b'')).decode()}\n"
        sig = dep.oa_key.sign(body.encode(), ec.ECDSA(hashes.SHA256()))
        empty["checkpoint"] = (f"{body}\n— {ORIGIN} "
                               f"{base64.b64encode(TL.note_key_id(spki(dep.oa_key.public_key())) + sig).decode()}\n").encode()
        rep, _ = run(dep, mirror=getter(empty), mirror_origin=ORIGIN)
        checks = mirror_checks(rep)
        self.assertTrue(checks["Mirror's tree is a prefix of the API's log"][0])
        self.assertFalse(checks["Mirror checkpoint is one of the log's published checkpoints"][0])

    def test_command_line(self):
        dep = Deployment(n_entries=14)
        files = mirror_files(dep)

        class Http:
            def __init__(self):
                self.inner = dep.transport()

            def get(self, url):
                if url.startswith(MIRROR + "/"):
                    return getter(files)(url[len(MIRROR) + 1:])
                return self.inner.get(url)

            def post_json(self, url, body):
                return self.inner.post_json(url, body)

        with tempfile.TemporaryDirectory() as d:
            epochs = os.path.join(d, "epochs.json")
            with open(epochs, "w", encoding="utf-8") as f:
                json.dump(dep.epochs(), f)
            real_sig = M.Sigstore
            with mock.patch.object(M, "HttpTransport", Http), \
                    mock.patch.object(M, "Sigstore", lambda http: real_sig(http, REKOR, TUF)):
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = M.main(["--api", API, "--epochs", epochs, "--no-rekor", "--no-dns",
                                   "--mirror", MIRROR + "/", "--mirror-origin", ORIGIN])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("== Static mirror ==", out.getvalue())


if __name__ == "__main__":
    unittest.main()
