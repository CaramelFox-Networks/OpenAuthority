#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The move from the P-256 log key to hybrid Ed25519 + ML-DSA-65 keys (docs/LOG_KEYS.md), as the monitor checks it."""

import base64
import hashlib
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_merkle as ML
import oa_monitor as M
import oa_tiles as TL
from test_oa_monitor import Deployment, failed, run
from test_oa_monitor_mirror import ORIGIN, getter, mirror_files


def recent(dep):
    """One more entry and a checkpoint made now, so the release is fresh."""
    dep.add_entries(1, checkpoint_every=10 ** 9)
    dep.checkpoint(ts=datetime.now(timezone.utc) - timedelta(minutes=5))


def transitioned(release=True, entries=14):
    """A log signed with P-256, then the key transition, then hybrid-only checkpoints."""
    dep = Deployment(n_entries=21)
    dep.start_hybrid()
    dep.add_entries(entries)
    recent(dep)
    if release:
        dep.release_ca_ids = set()
    return dep


def labels(rep, section=None):
    return {c.label: c.ok for c in rep.checks if section is None or c.section == section}


class Transition(unittest.TestCase):
    def test_a_clean_transition_passes(self):
        dep = transitioned()
        t = M.key_transition(dep.checkpoints)
        self.assertEqual(t["id"], 4)
        self.assertTrue(t["signature"])                       # cross-signed with P-256
        self.assertIsNone(dep.checkpoints[-1]["signature"])   # P-256 signs nothing after it
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())
        ok = labels(rep)
        for label in ("Hybrid log keys equal the pinned keys in known-epochs.json",
                      "Tree head signatures verify with the pinned hybrid keys",
                      "Every checkpoint from the key transition on is signed with the hybrid keys",
                      "Every hybrid signature verifies with the pinned hybrid keys",
                      "No checkpoint after the key transition is signed with P-256",
                      "The key transition checkpoint is also signed with the P-256 key",
                      "Manifest signatures verify with the pinned hybrid keys"):
            self.assertTrue(ok[label], label)
        # Until the transition is pinned, a warning says to pin it
        self.assertIn("The key transition is pinned in known-epochs.json", [c.label for c in rep.warnings()])
        dep.pin_transition = True
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [])
        self.assertTrue(labels(rep)["The key transition is the one pinned in known-epochs.json"])
        self.assertNotIn("The key transition is pinned in known-epochs.json", [c.label for c in rep.warnings()])
        self.assertEqual([c for c in rep.warnings() if c.section == "Checkpoints"], [])

    def test_keys_pinned_before_the_transition(self):
        dep = Deployment(n_entries=21)
        recent(dep)
        dep.start_hybrid()            # configured and pinned, but no checkpoint since
        dep.release_ca_ids = set()
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())
        self.assertTrue(labels(rep)["Hybrid log keys equal the pinned keys in known-epochs.json"])

    def test_p256_signature_after_the_transition_fails(self):
        dep = Deployment(n_entries=21)
        dep.start_hybrid()
        dep.p256_after_transition = True
        dep.add_entries(14)
        self.assertIn("Checkpoints: No checkpoint after the key transition is signed with P-256", failed(run(dep)[0]))

    def test_a_checkpoint_without_hybrid_signatures_after_the_transition_fails(self):
        dep = transitioned(release=False)
        c = dep.checkpoints[-1]
        del c["signatures"]
        f = failed(run(dep)[0])
        self.assertIn("Checkpoints: Every checkpoint from the key transition on is signed with the hybrid keys", f)

    def test_a_p256_forgery_after_the_transition_fails(self):
        """With P-256 broken, an attacker signs a new checkpoint with it alone."""
        dep = transitioned(release=False)
        c = dep.checkpoints[-1]
        del c["signatures"]
        c["signature"] = M.base64.b64encode(b"x").decode()
        dep.p256_after_transition = True
        dep.sign_checkpoint(c)
        del c["signatures"]
        f = failed(run(dep)[0])
        self.assertIn("Checkpoints: Every checkpoint from the key transition on is signed with the hybrid keys", f)
        self.assertIn("Checkpoints: No checkpoint after the key transition is signed with P-256", f)

    def test_transition_not_cross_signed_fails(self):
        dep = transitioned(release=False)
        dep.checkpoints[3]["signature"] = None
        self.assertIn("Checkpoints: The key transition checkpoint is also signed with the P-256 key", failed(run(dep)[0]))

    def test_a_new_log_may_start_with_the_hybrid_keys(self):
        dep = Deployment(n_entries=0)
        dep.start_hybrid()
        dep.p256_after_transition = False
        dep.add_entries(14)
        for c in dep.checkpoints:
            if c["id"] == 1:
                c["signature"] = None     # genesis: hybrid only
        rep, _ = run(dep, rekor=False)
        self.assertNotIn("Checkpoints: The key transition checkpoint is also signed with the P-256 key", failed(rep))

    def test_bad_hybrid_signatures_fail(self):
        dep = transitioned(release=False)
        c = dep.checkpoints[-1]
        c["signatures"] = {**c["signatures"], "ml-dsa-65": dep.checkpoints[-2]["signatures"]["ml-dsa-65"]}
        f = failed(run(dep)[0])
        self.assertIn("Checkpoints: Every hybrid signature verifies with the pinned hybrid keys", f)
        self.assertIn("Tree head: Tree head signatures verify with the pinned hybrid keys", f)

    def test_unpinned_or_changed_hybrid_keys_fail(self):
        dep = transitioned(release=False)
        dep.pin_hybrid = False
        rep, _ = run(dep)
        f = failed(rep)
        self.assertIn("Log key: Hybrid log keys equal the pinned keys in known-epochs.json", f)
        self.assertIn("Checkpoints: Every hybrid signature verifies with the pinned hybrid keys", f)
        detail = next(c.detail for c in rep.checks if c.label == "Hybrid log keys equal the pinned keys in known-epochs.json")
        self.assertEqual(detail, "the log serves hybrid keys known-epochs.json doesn't pin")

        # The log swapped its hybrid keys for others
        dep = transitioned(release=False)
        pins = dep.hybrid_public()
        dep.start_hybrid(seed=7)
        dep.add_entries(7)
        ep = dep.epochs()
        ep["log_keys"] = pins
        rep = M.run(M.OpenAuthorityAPI("https://oa.test/api", dep.transport()), None, ep, {}, rekor=False, seed=1,
                    live_dns=False)
        detail = next(c.detail for c in rep.checks if c.label == "Hybrid log keys equal the pinned keys in known-epochs.json")
        self.assertEqual(detail, "the log's hybrid keys changed")
        self.assertIn("Checkpoints: Every hybrid signature verifies with the pinned hybrid keys", failed(rep))

    def test_keys_pinned_before_the_log_uses_them_only_warn(self):
        dep = Deployment(n_entries=14)
        recent(dep)
        dep.start_hybrid()
        ep = dep.epochs()
        dep.hybrid = None   # pinned, but the secrets aren't set yet: nothing hybrid-signed
        rep = M.run(M.OpenAuthorityAPI("https://oa.test/api", dep.transport()), None, ep, {}, rekor=False, seed=1,
                    live_dns=False)
        self.assertEqual(failed(rep), [], rep.text())
        w = next(c for c in rep.checks if c.label == "The pinned hybrid keys are in use")
        self.assertTrue(w.warn_only)
        self.assertNotIn("Hybrid log keys equal the pinned keys in known-epochs.json", labels(rep))

    def test_pinned_keys_the_log_doesnt_serve(self):
        dep = transitioned(release=False)
        ep = dep.epochs()
        dep.hybrid = None   # the log stops serving them
        rep = M.run(M.OpenAuthorityAPI("https://oa.test/api", dep.transport()), None, ep, {}, rekor=False, seed=1,
                    live_dns=False)
        detail = next(c.detail for c in rep.checks if c.label == "Hybrid log keys equal the pinned keys in known-epochs.json")
        self.assertEqual(detail, "the log serves no hybrid keys")

    def test_pinned_transition_rolled_back_or_moved_fails(self):
        dep = transitioned(release=False)
        dep.pin_transition = True
        ep = dep.epochs()
        # The log pretends the transition never happened: every checkpoint P-256 only
        for c in dep.checkpoints:
            c.pop("signatures", None)
        dep.hybrid, dep.p256_after_transition = None, True
        for c in dep.checkpoints:
            dep.sign_checkpoint(c)
        rep = M.run(M.OpenAuthorityAPI("https://oa.test/api", dep.transport()), None, ep, {}, rekor=False, seed=1,
                    live_dns=False)
        self.assertIn("Checkpoints: The key transition is the one pinned in known-epochs.json", failed(rep))
        detail = next(c.detail for c in rep.checks if c.label == "The key transition is the one pinned in known-epochs.json")
        self.assertEqual(detail, "pinned checkpoint 4, log has no hybrid-signed checkpoint")


class Releases(unittest.TestCase):
    def test_a_p256_release_after_the_transition_fails(self):
        dep = transitioned()
        def downgrade(rel):
            m = rel["manifest"]
            m["release_format"] = 4
            m["checkpoint"].pop("signatures")
            rel["signature"] = M.base64.b64encode(dep.oa_key.sign(ML.jcs(m).encode(), M.ec.ECDSA(M.hashes.SHA256()))).decode()
            rel["signatures"] = None
            rel["manifestSha256"] = hashlib.sha256(ML.jcs(m).encode()).hexdigest()
        dep.release_mutator = downgrade
        f = failed(run(dep)[0])
        self.assertIn("Trust store release: A release signed only with P-256 is for a checkpoint before the key transition", f)

    def test_a_format_5_release_needs_both_signatures(self):
        dep = transitioned()
        dep.release_mutator = lambda rel: rel["signatures"].pop("ml-dsa-65")
        rep, _ = run(dep)
        self.assertIn("Trust store release: Manifest signatures verify with the pinned hybrid keys", failed(rep))
        detail = next(c.detail for c in rep.checks if c.label == "Manifest signatures verify with the pinned hybrid keys")
        self.assertEqual(detail, "no Ed25519 and ML-DSA-65 signatures")

    def test_a_p256_release_before_the_transition_is_fine(self):
        dep = Deployment(n_entries=21)
        recent(dep)
        dep.release_ca_ids = set()
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [])
        dep.start_hybrid()
        dep.add_entries(7)
        # The latest release is still the old one (published before the transition)
        old = dep.checkpoints[2]
        dep.release_mutator = None
        real = dep.release_json
        def stale():
            saved = dep.checkpoints
            dep.checkpoints = [c for c in saved if c["id"] <= old["id"]]
            try:
                return real()
            finally:
                dep.checkpoints = saved
        dep.release_json = stale
        rep, _ = run(dep)
        self.assertTrue(labels(rep)["A release signed only with P-256 is for a checkpoint before the key transition"])


class Helpers(unittest.TestCase):
    def test_hybrid_problem(self):
        dep = Deployment(n_entries=7)
        dep.start_hybrid()
        keys = M.LogKeys.pinned(dep.epochs())
        sigs = dep.hybrid_sign(b"m")
        self.assertIsNone(M.hybrid_problem(keys, sigs, b"m"))
        self.assertIsNone(M.hybrid_problem(keys, M.json.dumps(sigs), b"m"))
        self.assertEqual(M.hybrid_problem(keys, sigs, b"x"), "the Ed25519 signature does not verify")
        self.assertEqual(M.hybrid_problem(keys, {**sigs, "ml-dsa-65": "AAAA"}, b"m"), "the ML-DSA-65 signature does not verify")
        self.assertEqual(M.hybrid_problem(keys, {**sigs, "ed25519": "%%%"}, b"m"), "the Ed25519 signature does not verify")
        self.assertEqual(M.hybrid_problem(keys, {"ed25519": sigs["ed25519"]}, b"m"), "no Ed25519 and ML-DSA-65 signatures")
        self.assertEqual(M.hybrid_problem(keys, None, b"m"), "no Ed25519 and ML-DSA-65 signatures")
        self.assertEqual(M.hybrid_problem(M.LogKeys(keys.p256), sigs, b"m"), "known-epochs.json pins no hybrid keys")


class Mirror(unittest.TestCase):
    def ed_note(self, dep, size):
        fs = mirror_files(dep, size)
        ed = dep.hybrid[0]
        body = fs["checkpoint"].decode().split("\n\n")[0] + "\n"
        raw = ed.public_key().public_bytes_raw()
        line = base64.b64encode(TL.ed25519_note_key_id(ORIGIN, raw) + ed.sign(body.encode())).decode()
        fs["checkpoint"] = f"{body}\n— {ORIGIN} {line}\n".encode()
        return fs, raw

    def test_an_ed25519_mirror_checkpoint_verifies_with_the_pinned_key(self):
        dep = transitioned(release=False)
        fs, raw = self.ed_note(dep, dep.checkpoints[-1]["tree_size"])
        rep, _ = run(dep, rekor=False, mirror=getter(fs), mirror_origin=ORIGIN)
        self.assertEqual(failed(rep), [], rep.text())
        # Without the pinned Ed25519 key it can't be verified
        with self.assertRaisesRegex(TL.MirrorError, "no signature by the log key"):
            TL.verify_note(fs["checkpoint"].decode(), ORIGIN, M.b64d(dep.epochs()["log_public_key"]))
        # A forged Ed25519 signature
        other = ed25519.Ed25519PrivateKey.from_private_bytes(b"\x09" * 32)
        note = fs["checkpoint"].decode()
        body = note.split("\n\n")[0] + "\n"
        forged = base64.b64encode(TL.ed25519_note_key_id(ORIGIN, raw) + other.sign(body.encode())).decode()
        with self.assertRaisesRegex(TL.MirrorError, "does not verify"):
            TL.verify_note(f"{body}\n— {ORIGIN} {forged}\n", ORIGIN, M.b64d(dep.epochs()["log_public_key"]), raw)

    def test_the_cli_reads_the_pinned_ed25519_key(self):
        import json
        import tempfile
        from contextlib import redirect_stdout
        import io
        dep = transitioned(release=False)
        fs, _ = self.ed_note(dep, dep.checkpoints[-1]["tree_size"])
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(dep.epochs(), f)
        class Http:
            def get(self, url):
                return getter(fs)(url.split("tlog.test/", 1)[1])
        out = io.StringIO()
        with redirect_stdout(out):
            code = TL.main(["--mirror", "https://tlog.test", "--origin", ORIGIN, "--epochs", f.name], http=Http())
        os.unlink(f.name)
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn(f"OK: {dep.checkpoints[-1]['tree_size']} entries", out.getvalue())


if __name__ == "__main__":
    unittest.main()
