# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Every check the monitor makes, made to fail by the change it exists to catch,
plus the helpers, the HTTP transport and the command line. Uses the synthetic
deployment from test_oa_monitor.py.
"""

import base64
import copy
import hashlib
import http.client
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock as mock
import urllib.error
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_monitor as M
import oa_dns as D
import oa_http as NET
import oa_merkle as ML
import oa_rules as RU
from test_oa_monitor import Deployment, run, failed, iso, p1363, spki, API, REKOR, TUF, T0

from cryptography.hazmat.primitives.asymmetric import ec


def override(dep, match, fn):
    """Route requests whose URL contains `match` through fn(url, body)."""
    real = dep.route

    def route(url):
        body = real(url)
        return fn(url, body) if match in url else body
    dep.route = route


def warned(rep):
    return [f"{c.section}: {c.label}" for c in rep.warnings()]


class Helpers(unittest.TestCase):
    def test_jcs_numbers_strings_and_types(self):
        self.assertEqual(ML.jcs(1.0), "1")
        self.assertEqual(ML.jcs(1.5), "1.5")
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                ML.jcs(bad)
        self.assertEqual(ML.jcs('a"b\\c'), '"a\\"b\\\\c"')
        self.assertEqual(ML.jcs("\U0001F600"), '"\U0001F600"')
        with self.assertRaises(TypeError):
            ML.jcs({1, 2})

    def test_proof_verifiers_reject_impossible_inputs(self):
        t = ML.Tree([ML.leaf_hash(bytes([i])) for i in range(5)])
        self.assertFalse(ML.verify_inclusion(5, 5, t.leaves[0], [], t.root(5)))
        self.assertFalse(ML.verify_inclusion(0, 1, t.leaves[0], [t.leaves[1]], t.root(1)))
        self.assertFalse(ML.verify_consistency(0, 5, t.root(1), t.root(5), []))
        self.assertFalse(ML.verify_consistency(6, 5, t.root(5), t.root(5), []))
        self.assertFalse(ML.verify_consistency(3, 5, t.root(3), t.root(5), []))

    def test_p1363_signature_checks(self):
        pub = ec.generate_private_key(ec.SECP256R1()).public_key()
        self.assertFalse(M.ecdsa_p1363_ok(pub, "%%%not base64", b"m"))
        self.assertFalse(M.ecdsa_p1363_ok(pub, base64.b64encode(b"\x01" * 63).decode(), b"m"))

    def test_report_as_json(self):
        R = M.Report()
        R.add("S", "ok", True)
        R.add("S", "warn", False, warn_only=True)
        R.add("S", "fail", False, "why")
        j = R.as_json()
        self.assertEqual((j["failed"], j["warnings"], len(j["checks"])), (1, 1, 3))

    def test_dns_parser_rejects_malformed_packets(self):
        with self.assertRaises(ValueError):
            D.parse_dns_txt(b"\x00" * 11)
        loop = bytearray(Deployment.dns_wire("a.test", ["x"]))
        loop[12:14] = b"\xc0\x0c"   # the question name points at itself
        with self.assertRaises(ValueError):
            D.parse_dns_txt(bytes(loop))

    def test_dns_parser_counts_rrsigs_and_skips_other_types(self):
        wire = bytearray(Deployment.dns_wire("a.test", []))
        wire[7] = 2
        wire += b"\xc0\x0c\x00\x2e\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"   # RRSIG
        wire += b"\x01b\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"  # A, label + pointer
        msg = D.parse_dns_txt(bytes(wire))
        self.assertEqual((msg["rrsigs"], msg["txt"]), (1, []))


class Eligibility(unittest.TestCase):
    """The monitor's own re-implementation of the log-derived rules."""
    RULES = {"minSuccessfulVerifications": 2, "probationaryPeriodDays": 7, "verificationStalenessHours": 48}
    FP = "ab" * 32

    def entries(self, *events):
        out = []
        for i, (t, days, extra) in enumerate(events):
            out.append({"tree_position": i, "check_type": t, "leaf_hash": "x", "nonce": "n", "success": True,
                        "target": "example.com", "checked_at": iso(T0 + timedelta(days=days)), "details": extra})
        return out

    def evaluate(self, entries, as_of_days=20, not_after=None, fp=FP):
        return RU.evaluate_eligibility(entries, fp, not_after, T0 + timedelta(days=as_of_days), self.RULES)

    def good(self):
        return [("certificate_added", 0, f"Fingerprint: {self.FP}"), ("certificate_promoted", 8, ""),
                ("dns", 18, "ok"), ("dns", 19, "ok")]

    def test_eligible(self):
        self.assertEqual(self.evaluate(self.entries(*self.good())), (True, ""))
        self.assertEqual(self.evaluate(self.entries(*self.good()), fp=None), (True, ""))   # fingerprint not checked

    def test_every_rule(self):
        e = self.entries(*self.good())
        e[1]["leaf_hash"] = ""
        self.assertEqual(self.evaluate(e)[1], "entry without leaf hash")
        self.assertEqual(self.evaluate(self.entries(*self.good()), fp="cd" * 32)[1],
                         "certificate_added names another certificate")
        self.assertEqual(self.evaluate(self.entries(*self.good()), as_of_days=5)[1], "in probation")
        self.assertEqual(self.evaluate(self.entries(*self.good()[:3]))[1], "1 successful checks")
        self.assertEqual(self.evaluate(self.entries(*self.good()), as_of_days=30)[1], "last check of dns example.com too old")
        self.assertEqual(self.evaluate(self.entries(*self.good()), not_after=iso(T0))[1], "expired")
        for at in ("2026-06-03", "2026-06-03T24:00:00Z", "2026-02-30T00:00:00Z", "2026-06-03T00:00:00+01:00", None):
            e = self.entries(*self.good())
            e[1]["checked_at"] = at
            self.assertEqual(self.evaluate(e)[1], "entry without a readable time")

    def test_a_reenrollment_from_a_certificate_the_log_does_not_name(self):
        old = "cd" * 32
        for first, named, ok in ((f"Fingerprint: {old}", old, True), (f"Fingerprint: {old[:16]}...", old, True),
                                 (f"Fingerprint: {old}", "ef" * 32, False)):   # (the entries are of June 2026)
            e = self.entries(("certificate_added", 0, first), ("certificate_promoted", 8, ""), ("dns", 17, "ok"),
                             ("certificate_superseded", 18, "Superseded by CA 2 (Fingerprint: x)"),
                             ("certificate_reenrolled", 18, f"Re-enrolled from CA 1 (fingerprint sha256 {named}). "
                                                            f"Fingerprint: {self.FP}"), ("dns", 19, "ok"))
            for x in e:
                x["ca_id"] = 1 if x["tree_position"] < 4 else 2
            self.assertEqual(self.evaluate(e), (True, "") if ok else (
                False, "re-enrolled from another certificate than CA 1 had"), named)

    def test_freshness_per_target(self):
        e = self.entries(*self.good(), ("dns", 19, "ok"))
        e[-1]["target"] = "second.example"
        self.assertEqual(self.evaluate(e), (True, ""))
        e[-1]["checked_at"] = iso(T0 + timedelta(days=17))
        self.assertEqual(self.evaluate(e)[1], "last check of dns second.example too old")
        # only targets checked after the identity entry count
        e = self.entries(*self.good(), ("certificate_superseded", 19, "Superseded by CA 2 (Fingerprint: x)"),
                         ("certificate_reenrolled", 19, f"Re-enrolled from CA 1 (fingerprint sha256 {self.FP}). Fingerprint: {self.FP}"))
        for x in e:
            x["ca_id"] = 2 if x is e[-1] else 1
        self.assertEqual(self.evaluate(e)[1], "no successful check since certificate_reenrolled")
        e[-1]["details"] = f"Re-enrolled. Fingerprint: {self.FP}"
        self.assertEqual(self.evaluate(e)[1], "a re-enrollment that doesn't name the CA it replaced")

    def test_status_replay(self):
        g = self.good()
        self.assertEqual(RU.replay_status(self.entries(*g, ("constraints_reevaluated", 19, ""))), "probationary")
        self.assertEqual(RU.replay_status(self.entries(*g, ("certificate_expired", 19, ""))), "expired")
        self.assertEqual(RU.replay_status(self.entries(*g, ("certificate_revoked", 19, None), (
            "certificate_reinstated", 19, "Restored status: active"))), "revoked")
        revoked = (*g, ("certificate_revoked", 19, RU.POLICY_REVOCATION_PREFIX))
        self.assertEqual(RU.replay_status(self.entries(*revoked)), "revoked")
        self.assertEqual(RU.replay_status(self.entries(*revoked, ("constraints_reevaluated", 19, ""))), "revoked")
        self.assertEqual(RU.replay_status(self.entries(*revoked, ("certificate_reinstated", 19, "Restored status: active"))),
                         "active")
        self.assertEqual(RU.replay_status(self.entries(*revoked, ("certificate_reinstated", 19, None))), "revoked")


class Transport(unittest.TestCase):
    """HttpTransport against a patched urlopen."""

    def setUp(self):
        self.sleep = mock.patch.object(NET.time, "sleep").start()
        self.addCleanup(mock.patch.stopall)

    def urlopen(self, *outcomes):
        calls = []

        def fake(req, timeout):
            calls.append(req)
            o = outcomes[min(len(calls) - 1, len(outcomes) - 1)]
            if isinstance(o, Exception):
                raise o
            cm = mock.MagicMock()
            cm.__enter__.return_value.read.return_value = o
            return cm
        mock.patch.object(NET.urllib.request, "urlopen", fake).start()
        return calls

    def http_error(self, code):
        return urllib.error.HTTPError("https://x", code, "err", {}, None)

    def test_get_and_post(self):
        calls = self.urlopen(b"data")
        t = NET.HttpTransport(delay=0.5)
        self.assertEqual(t.get("https://x/a"), b"data")
        self.assertEqual(t.post_json("https://x/b", {"k": 1}), b"data")
        self.assertEqual(calls[0].get_header("User-agent"), "openauthority-monitor/1")
        self.assertEqual((calls[1].get_method(), json.loads(calls[1].data)), ("POST", {"k": 1}))
        self.sleep.assert_called_with(0.5)

    def test_client_errors_are_final(self):
        calls = self.urlopen(self.http_error(404))
        with self.assertRaisesRegex(NET.FetchError, "HTTP 404") as e:
            NET.HttpTransport().get("https://x/a")
        self.assertTrue(e.exception.refused)
        self.assertEqual(len(calls), 1)

    def test_server_errors_rate_limits_and_network_errors_are_retried(self):
        calls = self.urlopen(self.http_error(503), self.http_error(429), urllib.error.URLError("reset"), b"ok")
        self.assertEqual(NET.HttpTransport(retries=4).get("https://x/a"), b"ok")
        self.assertEqual(len(calls), 4)
        for code in (503, 429):
            self.urlopen(self.http_error(code))
            with self.assertRaisesRegex(NET.FetchError, f"https://x/a: HTTP {code}$") as e:
                NET.HttpTransport(retries=2).get("https://x/a")
            self.assertEqual((e.exception.status, e.exception.refused), (code, False))
        self.urlopen(TimeoutError("slow"))
        with self.assertRaisesRegex(NET.FetchError, "slow") as e:
            NET.HttpTransport(retries=2).get("https://x/a")
        self.assertFalse(e.exception.refused)
        with self.assertRaisesRegex(NET.FetchError, "not tried"):
            NET.HttpTransport(retries=0).get("https://x/a")
        self.urlopen(http.client.IncompleteRead(b"half"))     # the connection ended before the body did
        with self.assertRaisesRegex(NET.FetchError, "IncompleteRead"):
            NET.HttpTransport(retries=2).get("https://x/a")


class Snapshotting(unittest.TestCase):
    def test_paginates_checkpoints_and_certificates(self):
        dep = Deployment(n_entries=105, checkpoint_every=1)   # 105 checkpoints: two pages of 100
        override(dep, "/certificates", lambda url, body: {"certificates": [{"id": 99}], "pagination": {"totalPages": 2}})
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())

    def test_no_release_yet_over_the_real_transport(self):
        # The API answers 503 until there is one, which the transport asks for again
        busy = lambda url, timeout: (_ for _ in ()).throw(urllib.error.HTTPError(url, 503, "err", {}, None))
        with mock.patch.object(NET.time, "sleep"), mock.patch.object(NET.urllib.request, "urlopen", busy):
            self.assertIsNone(M.OpenAuthorityAPI(API, NET.HttpTransport()).release())
            with self.assertRaises(NET.FetchError):
                M.OpenAuthorityAPI(API, NET.HttpTransport()).checkpoints()

    def test_an_empty_page_is_the_last(self):
        body = {"checkpoints": [], "certificates": [], "pagination": {"totalPages": 10 ** 9}}
        api = M.OpenAuthorityAPI(API, mock.Mock(get=lambda url: json.dumps(body).encode()))
        self.assertEqual((api.checkpoints(), api.certificates()), ([], []))

    def test_gives_up_on_a_log_that_keeps_changing(self):
        dep = Deployment()
        override(dep, "/audit/export", lambda url, body: (dep.add_entries(1), body)[1])
        with self.assertRaisesRegex(NET.FetchError, "kept changing"):
            run(dep)

    def test_export_errors_other_than_503_are_fatal(self):
        dep = Deployment()
        dep.release_ca_ids = []
        real = dep.route
        dep.route = lambda url: (_ for _ in ()).throw(NET.FetchError(f"{url}: HTTP 500", 500)) \
            if url.endswith("/api/export?format=json") else real(url)
        with self.assertRaisesRegex(NET.FetchError, "HTTP 500"):
            run(dep)

    def test_trusted_root_must_match_its_tuf_hash(self):
        dep = Deployment()
        override(dep, "trusted_root.json", lambda url, body: {**body, "tampered": True})
        rep, _ = run(dep)
        self.assertEqual(rep.unfetched, ["the anchors: trusted_root.json does not match its TUF targets hash"])

    def test_a_part_that_cannot_be_fetched_does_not_hide_the_others(self):
        dep = Deployment()
        dep.entries[2]["details"] = "edited"
        real = dep.route
        def route(url):
            if url.startswith(TUF):
                raise NET.FetchError("HTTP 503", 503)
            return real(url)
        dep.route = route
        rep, state = run(dep)
        self.assertTrue(any("Leaf hash" in x for x in failed(rep)))
        self.assertIn("NOT CHECKED: the anchors: HTTP 503", rep.text())
        # Without a failure, the run still doesn't count as one that passed
        dep.entries[2]["details"] = "Verified"
        rep, state = run(dep)
        self.assertEqual((failed(rep), "last_tree_head" in state), ([], False))
        self.assertEqual(rep.as_json()["unfetched"], ["the anchors: HTTP 503"])

    def test_a_key_twice_in_what_the_api_serves(self):
        with self.assertRaisesRegex(ValueError, "a key twice"):
            M.OpenAuthorityAPI(API, mock.Mock(get=lambda url: b'{"a":1,"a":2}')).json("/x")


class Checkpoints(unittest.TestCase):
    def detects(self, dep, needle, **kw):
        rep, _ = run(dep, **kw)
        f = failed(rep)
        self.assertTrue(any(needle in x for x in f), f"expected {needle!r} in {f}")
        return rep

    def resign(self, dep, i):
        dep.sign_checkpoint(dep.checkpoints[i])

    def test_size_and_hash_problems(self):
        dep = Deployment()
        dep.checkpoints[3]["tree_size"] = 1
        rep = self.detects(dep, "Checkpoints")
        self.assertIn("tree size decreased", rep.text())

        dep = Deployment()
        dep.checkpoints[2]["tree_size"] = 1000
        self.assertIn("tree size outside the log", self.detects(dep, "Checkpoints").text())

        dep = Deployment()
        dep.checkpoints[2]["checkpoint_hash"] = "00" * 32
        self.assertIn("checkpoint_hash does not match contents", self.detects(dep, "Checkpoints").text())

    def test_signature_problems(self):
        dep = Deployment()
        dep.checkpoints[1]["signature"] = None
        self.assertIn("unsigned", self.detects(dep, "Checkpoints").text())
        dep = Deployment()
        dep.checkpoints[1]["signature"] = dep.checkpoints[2]["signature"]
        self.assertIn("signature does not verify", self.detects(dep, "Checkpoints").text())

    def test_a_checkpoint_dated_in_the_future(self):
        # Its release would stay fresh until then, and its missing anchor "pending"
        dep = Deployment()
        dep.checkpoint(ts=datetime.now(timezone.utc) + timedelta(days=30))
        dep.rekor_entries.pop()
        dep.checkpoints[-1]["rekor_entry_uuid"] = None
        dep.release_ca_ids = []
        rep = self.detects(dep, "No checkpoint is dated in the future")
        self.assertTrue({"Rekor anchors: Every checkpoint records a Rekor entry",
                         "Trust store release: Release is fresh (checkpoint within 48h)"} <= set(failed(rep)), failed(rep))

    def test_missing_stored_consistency_proof(self):
        dep = Deployment()
        dep.checkpoints[3]["consistency_proof"] = None
        rep, _ = run(dep)
        self.assertIn("4", " ".join(c.detail for c in rep.checks if "stored" in c.label.lower() or "proof" in c.label.lower()))


class Proofs(unittest.TestCase):
    def detects(self, dep, needle):
        rep, _ = run(dep, full=True)
        self.assertIn(needle, rep.text())
        self.assertTrue(failed(rep))

    def mutate_proof(self, dep, eid, fn):
        def change(url, body):
            if url.endswith(f"/transparency/proof/{eid}"):
                fn(body["proof"])
            return body
        override(dep, "/transparency/proof/", change)

    def test_proof_for_another_entry(self):
        dep = Deployment()
        self.mutate_proof(dep, 3, lambda p: p.update(leafIndex=4))
        self.detects(dep, "does not describe the entry")

    def test_proof_against_a_wrong_root(self):
        dep = Deployment()
        self.mutate_proof(dep, 3, lambda p: p.update(root="00" * 32))
        self.detects(dep, "root is not MTH(treeSize)")

    def test_invalid_audit_path(self):
        dep = Deployment()
        self.mutate_proof(dep, 3, lambda p: p.update(siblings=[dict(s, hash="11" * 32) for s in p["siblings"]]))
        self.detects(dep, "is not a valid RFC 9162 audit path")

    def test_path_must_also_be_the_canonical_one(self):
        # A second, independent check: even if the RFC 9162 verifier accepted a
        # path, it must be exactly RFC 6962 PATH(m, D[n]).
        dep = Deployment()
        self.mutate_proof(dep, 3, lambda p: p.update(siblings=[dict(s, hash="11" * 32) for s in p["siblings"]]))
        with mock.patch.object(M, "verify_inclusion", return_value=True):
            self.detects(dep, "is not RFC 6962 PATH(m, D[n])")

    def test_live_consistency_proof_wrong(self):
        dep = Deployment()
        override(dep, "/transparency/consistency", lambda url, body: {"proof": {"proof": ["00" * 32]}})
        rep, _ = run(dep)
        self.assertTrue(any("Live proofs verify" in x for x in failed(rep)))


class Anchors(unittest.TestCase):
    def rep(self, dep, **kw):
        rep, _ = run(dep, full=True, **kw)
        return rep

    def assertAnchorFailure(self, dep, label, **kw):
        rep = self.rep(dep, **kw)
        self.assertIn(label, rep.text())
        self.assertTrue(failed(rep), rep.text())

    def test_checkpoint_without_rekor_entry(self):
        dep = Deployment()
        dep.checkpoints[1]["rekor_entry_uuid"] = None
        self.assertAnchorFailure(dep, "no Rekor entry recorded")

    def test_a_recent_checkpoint_missing_an_anchor_is_pending(self):
        dep = Deployment()
        last = dep.checkpoints[-1]
        assert dep.rekor_entries[-1]["uuid"] == last["rekor_entry_uuid"]
        dep.rekor_entries.pop()                     # Rekor was down: no entry anywhere
        last["rekor_entry_uuid"] = last["rekor_log_index"] = None
        http = dep.transport()
        with mock.patch.object(M, "ANCHOR_PENDING_SECONDS", 10 ** 12):     # every checkpoint counts as recent
            rep = M.run(M.OpenAuthorityAPI(API, http), M.Sigstore(http, REKOR, TUF), dep.epochs(), {},
                        full=True, seed=1, live_dns=False)
        self.assertEqual(failed(rep), [], rep.text())
        pending = next(c.detail for c in rep.warnings() if c.label == "Every checkpoint is anchored")
        self.assertIn(f"{last['id']} (Rekor)", pending)
        self.assertIn("1 (RFC 3161)", pending)        # no tokens in the synthetic deployment, also pending

    def test_rekor_entry_not_retrievable(self):
        dep = Deployment()
        dep.checkpoints[1]["rekor_entry_uuid"] = "ff" * 40
        self.assertAnchorFailure(dep, "Rekor entry not retrievable")
        dep = Deployment()
        dep.checkpoints[1]["rekor_entry_uuid"] = "../publicKey"
        self.assertAnchorFailure(dep, "Rekor entry not retrievable")

    def test_rekor_out_of_reach_leaves_the_run_incomplete(self):
        for status in (503, 429, None):
            dep = Deployment()
            real, asked = dep.route, []
            def route(url, status=status, real=real, asked=asked):
                if "/log/entries/" in url:
                    asked.append(url)
                    raise NET.FetchError(f"{url}: down", status)
                return real(url)
            dep.route = route
            dep.extra_index = [f"{i:080x}" for i in range(20)]
            rep, state = run(dep)
            self.assertEqual((failed(rep), "last_tree_head" in state), ([], False))
            self.assertRegex("; ".join(rep.unfetched), r"^\d+ Rekor entries: https://\S+: down$")
            self.assertEqual(len(asked), M.REKOR_MAX_UNREACHABLE)
            self.assertFalse(any("Every entry can be fetched" in c.label for c in rep.checks))
        # The same when the index can't be searched
        http = dep.transport()
        http.post_json = mock.Mock(side_effect=NET.FetchError("index down"))
        rep = M.run(M.OpenAuthorityAPI(API, http), M.Sigstore(http, REKOR, TUF), dep.epochs(), {}, require_rfc3161=False, seed=1)
        self.assertRegex("; ".join(rep.unfetched), r"Rekor entries")

    def test_other_kinds_of_entry_and_longer_digests(self):
        entry = lambda kind, value, alg="sha256": {"body": base64.b64encode(json.dumps(
            {"kind": kind, "spec": {"data": {"hash": {"algorithm": alg, "value": value}}}}).encode()).decode()}
        for kind, value, alg, want in (("hashedrekord", "ab" * 32, "sha256", "ab" * 32), ("rekord", "ab" * 32, "sha256", "ab" * 32),
                                       ("hashedrekord", "ab" * 32 + "cd" * 16, "sha384", "ab" * 32),
                                       ("hashedrekord", "ab" * 32 + "cd" * 32, "sha512", "ab" * 32), ("dsse", "ab" * 32, "sha256", None)):
            self.assertEqual(M.rekor_data_hash(entry(kind, value, alg)), want)
        self.assertEqual(M.rekor_data_hash(entry("hashedrekord", "aB" * 32)), "ab" * 32)     # Rekor takes either case

    def test_rekor_returns_another_entry(self):
        dep = Deployment()
        other = dep.checkpoints[2]["rekor_entry_uuid"]
        override(dep, dep.checkpoints[1]["rekor_entry_uuid"], lambda url, body: dep.rekor_view(other))
        self.assertAnchorFailure(dep, "Rekor returned a different entry")

    def test_log_index_and_uuid_mismatches(self):
        dep = Deployment()
        dep.checkpoints[1]["rekor_log_index"] = 5
        self.assertAnchorFailure(dep, "logIndex differs from the checkpoint's")

        dep = Deployment()
        uuid = dep.checkpoints[1]["rekor_entry_uuid"]
        fake = uuid[:16] + "ab" * 32
        dep.checkpoints[1]["rekor_entry_uuid"] = fake
        entry = next(e for e in dep.rekor_entries if e["uuid"] == uuid)
        entry["uuid"] = fake
        self.assertAnchorFailure(dep, "UUID is not the entry's leaf hash")

    def edit_rekor_body(self, dep, i, fn):
        uuid = dep.checkpoints[i]["rekor_entry_uuid"]
        entry = next(e for e in dep.rekor_entries if e["uuid"] == uuid)
        body = json.loads(entry["body"])
        fn(body)
        entry["body"] = json.dumps(body).encode()

    def test_entry_key_unreadable(self):
        dep = Deployment()
        self.edit_rekor_body(dep, 1, lambda b: b["spec"]["signature"]["publicKey"].update(
            content=base64.b64encode(b"\xff\xfe not text").decode()))
        self.assertAnchorFailure(dep, "entry is not under the pinned log key")

    def test_rekor_signatures_and_proofs(self):
        def mutate(fn):
            dep = Deployment()
            uuid = dep.checkpoints[1]["rekor_entry_uuid"]
            def change(url, body):
                fn(body[uuid])
                return body
            override(dep, f"/entries/{uuid}", change)
            return dep
        self.assertAnchorFailure(mutate(lambda e: e["verification"].update(
            signedEntryTimestamp=e["verification"]["signedEntryTimestamp"][:-8] + "AAAAAAA=")),
            "SignedEntryTimestamp does not verify")
        self.assertAnchorFailure(mutate(lambda e: e["verification"]["inclusionProof"].update(rootHash="00" * 32)),
                                 "Rekor inclusion proof does not verify")
        def note(text):
            return lambda e: e["verification"]["inclusionProof"].update(checkpoint=text(e["verification"]["inclusionProof"]["checkpoint"]))
        # A different signer line, a signature that isn't base64 (used to crash the monitor), a wrong size
        for edit in (lambda c: c.replace("— rekor.test ", "— rekor.test AAAA"),
                     lambda c: c.split("\n\n")[0] + "\n\n— rekor.test %%%notbase64\n",
                     lambda c: c.replace("\n", "\n9", 1)):
            self.assertAnchorFailure(mutate(note(edit)), "Rekor tree head does not match or verify")

    def test_rfc3161_required_and_checked(self):
        dep = Deployment()
        http = dep.transport()
        rep = M.run(M.OpenAuthorityAPI(API, http), M.Sigstore(http, REKOR, TUF), dep.epochs(), {}, full=True, seed=1)
        self.assertIn("no RFC 3161 token", rep.text())
        dep = Deployment()
        c = dep.checkpoints[0]
        c["external_anchors"] = json.dumps([{"type": "rfc3161", "proof": base64.b64encode(b"not a token").decode()}])
        with mock.patch.object(M, "_check_rfc3161", return_value=False) as chk:
            self.rep(dep)
        chk.assert_called_once()

    def test_unaccounted_entries(self):
        # The index search failing is only a warning
        dep = Deployment()
        http = dep.transport()
        http.post_json = mock.Mock(side_effect=NET.FetchError("index down"))
        rep = M.run(M.OpenAuthorityAPI(API, http), M.Sigstore(http, REKOR, TUF), dep.epochs(), {}, require_rfc3161=False, seed=1)
        self.assertIn("Rekor index search", " ".join(warned(rep)))

        # An indexed entry that Rekor doesn't have is unexplained
        dep = Deployment()
        dep.extra_index = ["ee" * 40]
        rep, _ = run(dep)
        self.assertTrue(any("Every Rekor entry under the log key" in x for x in failed(rep)))

        # ...as is one for which it answers with nothing
        dep = Deployment()
        uuid, _ = dep.add_rekor_entry(b"{}", int(T0.timestamp()))
        override(dep, uuid, lambda url, body: {})
        rep, _ = run(dep)
        self.assertTrue(any("Every Rekor entry under the log key" in x for x in failed(rep)))

        # So is one that isn't the kind of entry the log makes
        dep = Deployment()
        dep.add_rekor_entry(b"{}", int(T0.timestamp()))
        rep, _ = run(dep)
        self.assertTrue(any("Every Rekor entry under the log key" in x for x in failed(rep)))

        # Anyone can enter a signature that the log published. That is no second history
        dep = Deployment()
        dep.release_ca_ids = []
        c = dep.checkpoints[2]
        manifest = ML.jcs(dep.release_json()["manifest"]).encode()
        for msg in (M.checkpoint_data(c), M.sth_message(c), manifest):
            dep.add_rekor_entry(dep.rekor_body(hashlib.sha256(msg).hexdigest(), msg), int(T0.timestamp()))
        rep, _ = run(dep)
        self.assertEqual(failed(rep), ["Trust store release: Release is fresh (checkpoint within 48h)"], rep.text())
        self.assertIn("Epochs: No published signature was put in Rekor again", warned(rep))

        # Any number of times: each copy is looked at once, and only so many in one run
        dep = Deployment()
        msg = M.checkpoint_data(dep.checkpoints[2])
        copies = [dep.add_rekor_entry(dep.rekor_body(f"{int(digest, 16):064x}"[:i] + f"{int(digest, 16):064X}"[i:], msg),
                                      int(T0.timestamp()))[0] for digest in [hashlib.sha256(msg).hexdigest()] for i in range(0, 60, 12)]
        self.assertEqual(len(set(copies)), 5)
        asked = []
        override(dep, "/log/entries/", lambda url, body: asked.append(url.rsplit("/", 1)[1]) or body)
        state = {}
        with mock.patch.object(M, "REKOR_MAX_NEW", 3):
            for looked_at, left in ((3, 2), (2, 0), (0, 0)):
                asked.clear()
                rep, _ = run(dep, state)
                self.assertEqual((failed(rep), len(set(asked) & set(copies))), ([], looked_at), rep.text())
                self.assertEqual(rep.unfetched, [f"{left} new Rekor entries under the log key: one run looks at 3, and the next goes on"]
                                 if left else [])
                self.assertIn("Epochs: No published signature was put in Rekor again", warned(rep))
        self.assertEqual(sorted(state["rekor_copies"]), sorted(u[-64:] for u in copies))

        # An entry that isn't the one its UUID names is no copy
        dep = Deployment()
        uuid, _ = dep.add_rekor_entry(b"{}", int(T0.timestamp()))
        msg = M.checkpoint_data(dep.checkpoints[2])
        copy_of = base64.b64encode(dep.rekor_body(hashlib.sha256(msg).hexdigest(), msg)).decode()
        override(dep, uuid, lambda url, body: {u: {**e, "body": copy_of} for u, e in body.items()})
        rep, _ = run(dep)
        self.assertTrue(any("Every Rekor entry under the log key" in x for x in failed(rep)))

        # An entry newer than the snapshot is a warning, checked next time
        dep = Deployment()
        body = dep.rekor_body("cc" * 32, b"later")
        dep.add_rekor_entry(body, int(datetime.now(timezone.utc).timestamp()) + 60)
        rep, _ = run(dep)
        self.assertIn("Entries newer than this snapshot", " ".join(warned(rep)))


class RFC3161Paths(unittest.TestCase):
    def test_without_openssl(self):
        problems = []
        with mock.patch.object(M.shutil, "which", return_value=None):
            self.assertFalse(M._check_rfc3161({"checkpoint_hash": "00", "timestamp": iso(T0)}, "AA==", problems.append))
        self.assertEqual(problems, ["RFC 3161 token not checked (openssl not installed)"])

    def test_status_not_granted(self):
        problems = []
        outs = [subprocess.CompletedProcess([], 0, "Verification: OK\n", ""),
                subprocess.CompletedProcess([], 0, "Status: Rejection\n", "")]
        with mock.patch.object(M.shutil, "which", return_value="/usr/bin/openssl"), \
             mock.patch.object(M.subprocess, "run", side_effect=outs):
            self.assertFalse(M._check_rfc3161({"checkpoint_hash": "00", "timestamp": iso(T0)}, "AA==",
                                              lambda label, extra=None: problems.append(label)))
        self.assertEqual(problems, ["RFC 3161 status is not granted"])

    def test_failures_are_reported(self):
        dep = Deployment()
        dep.checkpoints[0]["external_anchors"] = json.dumps([{"type": "rfc3161", "proof": "AA=="}])
        def fake(c, token, bad, late=None):
            bad("RFC 3161 token does not verify")
            return False
        with mock.patch.object(M, "_check_rfc3161", side_effect=fake):
            rep, _ = run(dep, full=True)
        self.assertIn("RFC 3161 timestamps: RFC 3161 token check", failed(rep))


class Evidence(unittest.TestCase):
    def deployment(self):
        dep = Deployment()
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        self.ca = dep.add_eligible_ca(now, ca_id=10)
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        dep.release_ca_ids = [10]   # the release tells the monitor each CA's SHA-512 fingerprint
        return dep

    def dns_entries(self, dep):
        return [e for e in dep.entries if e["ca_id"] == 10 and e["check_type"] == "dns"]

    def rewrite(self, dep, fn):
        """Rewrite every DNS check's evidence document and its reference (and leaf)."""
        for e in self.dns_entries(dep):
            ref = M.EVIDENCE_REF.search(e["details"]).group(1)
            doc = json.loads(dep.evidence[ref])
            fn(doc)
            raw = ML.jcs(doc).encode()
            h = hashlib.sha256(raw).hexdigest()
            dep.evidence[h] = raw
            e["details"] = f"Verified [evidence sha256:{h}]"
            dep.rehash(e)
        dep.checkpoints.clear()
        dep.rekor_entries.clear()
        # Rebuild checkpoints over the rewritten log
        entries = dep.entries
        dep.entries = []
        for e in entries:
            dep.entries.append(e)
            if len(dep.entries) % 7 == 0:
                dep.checkpoint()
        dep.checkpoint(ts=datetime.now(timezone.utc) - timedelta(minutes=1))

    def problems(self, dep):
        rep, _ = run(dep, full=True)
        return " ".join(c.detail + " " + c.label for c in rep.checks if c.section == "Verification evidence" and not c.ok)

    def test_missing_evidence(self):
        dep = self.deployment()
        dep.evidence.clear()
        self.assertIn("evidence is not retrievable", self.problems(dep))

    def test_result_check_and_record_mismatches(self):
        dep = self.deployment()
        self.rewrite(dep, lambda d: d.update(success=False))
        self.assertIn("evidence result differs from the entry", self.problems(dep))

        dep = self.deployment()
        self.rewrite(dep, lambda d: d.update(domain="other.test"))
        self.assertIn("evidence is for a different check", self.problems(dep))

        dep = self.deployment()
        self.rewrite(dep, lambda d: d.update(expected_record="openauthority-ca-sha512=" + "00" * 64))
        self.assertIn("evidence expects another certificate", self.problems(dep))

    def test_the_certificate_a_check_was_for_is_the_logs(self):
        label = "CA's certificate is not retrievable, or not the one the log names"
        dep = self.deployment()
        other = dep.make_ca(datetime.now(timezone.utc), 11)
        for pem in (other["pem"], "x", None):
            override(dep, "/api/certificate/", lambda url, body, p=pem: {**body, "pem_data": p})
            self.assertIn(label, self.problems(dep), pem)
        dep = self.deployment()
        real = dep.route
        def missing(url):
            if "/api/certificate/" in url:
                raise NET.FetchError("HTTP 404", 404)
            return real(url)
        dep.route = missing
        self.assertIn(label, self.problems(dep))

    def test_evidence_of_another_shape_is_a_failure_of_its_own(self):
        dep = self.deployment()
        self.rewrite(dep, lambda d: d.update(responses=[1]))
        self.assertIn("evidence can't be read", self.problems(dep))

    def test_answers_about_another_name_do_not_count(self):
        # Two resolvers do return the record, but for a name that isn't the one being checked
        dep = self.deployment()
        def other_name(d):
            q = "_openauthority.attacker.test"
            for r in d["responses"][:3]:
                r.update(query=q, response=base64.b64encode(dep.dns_wire(q, [d["expected_record"]])).decode())
        self.rewrite(dep, other_name)
        self.assertIn("raw responses do not show 2 independent resolvers", self.problems(dep))

    def test_an_old_answer_does_not_pass_for_a_new_check(self):
        dep = self.deployment()
        self.rewrite(dep, lambda d: d.update(captured_at="2026-01-01T00:00:00.000Z"))
        self.assertIn("evidence was not captured when the check was logged", self.problems(dep))

    def test_unparseable_responses_are_skipped(self):
        dep = self.deployment()
        def garble(d):
            d["responses"][0]["response"] = base64.b64encode(b"\x00\x01").decode()
        self.rewrite(dep, garble)
        # Two resolvers remain, one garbled: no longer two agreeing
        self.assertIn("raw responses do not show 2 independent resolvers", self.problems(dep))

    def rdap_deployment(self, doc_fn=lambda d: d, success=True):
        dep = self.deployment()
        fp = self.ca["fingerprint_sha512"]
        at = iso(datetime.now(timezone.utc) - timedelta(minutes=2))
        doc = {"type": "openauthority-rdap-evidence", "version": 1, "range": "192.0.2.0/24", "expected_hash": fp,
               "captured_at": at, "success": success,
               "response": {"startAddress": "192.0.2.0", "endAddress": "192.0.2.255",
                            "remarks": [{"description": ["unrelated", 7, f"openauthority {fp}"]}, {}]}}
        doc = doc_fn(doc)
        raw = ML.jcs(doc).encode()
        h = hashlib.sha256(raw).hexdigest()
        dep.evidence[h] = raw
        last = dep.entries[-1]
        e = {"id": last["id"] + 1, "ca_id": 10, "check_type": "whois", "target": "192.0.2.0/24", "success": success,
             "details": f"Verified [evidence sha256:{h}]", "checked_at": at,
             "nonce": "rdap", "tree_position": len(dep.entries)}
        dep.rehash(e)
        dep.entries.append(e)
        dep.checkpoint(ts=datetime.now(timezone.utc) - timedelta(minutes=1))
        return dep

    def test_rdap_evidence(self):
        self.assertEqual(self.problems(self.rdap_deployment()), "")
        self.assertIn("evidence is for a different check",
                      self.problems(self.rdap_deployment(lambda d: {**d, "range": "198.51.100.0/24"})))
        self.assertIn("evidence expects another certificate",
                      self.problems(self.rdap_deployment(lambda d: {**d, "expected_hash": "00" * 64})))
        self.assertIn("RDAP response does not contain the hash in its remarks",
                      self.problems(self.rdap_deployment(lambda d: {**d, "response": None})))
        self.assertEqual(self.problems(self.rdap_deployment(lambda d: {**d, "response": None}, success=False)), "")
        # Remarks of another form are the registry's business
        odd = lambda d: {**d, "response": {**d["response"], "remarks": [None, 5, {"description": "x"}, *d["response"]["remarks"]]}}
        self.assertEqual(self.problems(self.rdap_deployment(odd)), "")
        self.assertIn("does not contain the hash",
                      self.problems(self.rdap_deployment(lambda d: {**d, "response": {**d["response"], "remarks": 5}})))

    def test_rdap_evidence_of_another_network(self):
        label = "RDAP response is not for a network that holds the range"
        for start, end, ok in (("192.0.0.0", "192.0.255.255", True), ("192.0.2.0", "192.0.2.127", False),
                               ("192.0.2.128", "192.0.2.255", False), ("203.0.113.0", "203.0.113.255", False),
                               ("::", "ffff::", False), (None, None, False), (5, "192.0.2.255", False)):
            found = self.problems(self.rdap_deployment(
                lambda d, a=start, b=end: {**d, "response": {**d["response"], "startAddress": a, "endAddress": b}}))
            self.assertEqual(label not in found, ok, (start, end, found))

    def test_evidence_that_cannot_be_read(self):
        for raw in (b"no JSON", b"[]", b'{"type":"a","type":"openauthority-dns-evidence"}', b"[" * 200_000):
            dep = self.deployment()
            dep.release_ca_ids = []         # (the release's own check of it is ReleaseClaims')
            e = dep.entries[-1]
            h = hashlib.sha256(raw).hexdigest()
            dep.evidence[h] = raw
            e["details"] = f"Verified [evidence sha256:{h}]"
            dep.rehash(e)
            self.assertIn("evidence can't be read", self.problems(dep))

    def test_a_check_that_names_no_evidence_fails(self):
        dep = self.deployment()
        self.assertEqual(self.problems(dep), "")
        dep.entries[-1]["details"] = "Verified"
        dep.rehash(dep.entries[-1])
        self.assertIn("Every check since December 2026 names its evidence", self.problems(dep))


class Releases(unittest.TestCase):
    def deployment(self):
        dep = Deployment()
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        dep.add_eligible_ca(now, ca_id=10)
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        dep.release_ca_ids = [10]
        return dep

    def problems(self, dep):
        rep, _ = run(dep)
        return " ".join(f"{c.label} {c.detail}" for c in rep.checks if c.section == "Trust store release" and not c.ok)

    def test_checkpoint_root_not_in_the_log(self):
        dep = self.deployment()
        dep.release_mutator = lambda rel: rel["manifest"]["checkpoint"].update(root_hash="00" * 32)
        self.assertIn("Release checkpoint root equals MTH of the log", self.problems(dep))

    def test_evidence_problems(self):
        dep = self.deployment()
        dep.release_mutator = lambda rel: rel.update(evidence=[])
        self.assertIn("evidence document is missing", self.problems(dep))

        dep = self.deployment()
        def wrong_position(rel):
            rel["evidence"][0]["entries"][0]["tree_position"] = 0
        dep.release_mutator = wrong_position
        self.assertIn("evidence entry is not the log entry at its position", self.problems(dep))

        dep = self.deployment()
        dep.release_mutator = lambda rel: rel["evidence"][0]["entries"][0].update(details="edited")
        self.assertIn("evidence entry does not match its leaf hash", self.problems(dep))


    def changed(self, fn, sign=True):
        """The problems of a release whose one certificate and evidence document fn changed, signed again."""
        dep = self.deployment()
        def mutate(rel):
            m = rel["manifest"]
            fn(m["certificates"][0], rel["evidence"][0], m)
            m["certificates"][0]["evidence_sha256"] = hashlib.sha256(ML.jcs(rel["evidence"][0]).encode()).hexdigest()
            rel.update(signature=p1363(dep.oa_key, ML.jcs(m).encode()),
                       manifestSha256=hashlib.sha256(ML.jcs(m).encode()).hexdigest())
        dep.release_mutator = mutate
        return self.problems(dep)

    def test_what_a_release_says_of_a_certificate(self):
        self.assertEqual(self.changed(lambda c, d, m: None), "")
        for label, fn in {
            "subject is not what its certificate says": lambda c, d, m: c.update(subject="CN=Another CA"),
            "certificate is not one plain PEM block": lambda c, d, m: d.update(pem=d["pem"] + "\n"),
            "not_after is not what its certificate says": lambda c, d, m: c.update(not_after="2099-01-01T00:00:00.000Z"),
            "DNSSEC status is missing": lambda c, d, m: c.pop("dnssec"),
            "evidence is not every status event and the latest check of each name in the log":
                lambda c, d, m: d["entries"].pop(),
            "certificate or evidence can't be read": lambda c, d, m: d["entries"][0].pop("inclusion_proof"),
            "It is a trust store release": lambda c, d, m: m.update(type="another"),
        }.items():
            self.assertIn(label, self.changed(fn), label)

    def test_a_certificate_that_cannot_be_read(self):
        for fn in ("subject_text", "certificate_not_after"):
            with mock.patch.object(M, fn, side_effect=ValueError("x")):
                self.assertIn("subject is not" if fn == "subject_text" else "certificate can't be read",
                              self.problems(self.deployment()))

    def test_a_release_that_went_back_or_away(self):
        dep = self.deployment()
        rep, state = run(dep)
        self.assertEqual((failed(rep), state["last_release"]), ([], dep.checkpoints[-1]["id"]))
        dep.release_ca_ids = None
        rep, _ = run(dep, state)
        self.assertIn("Trust store release: The release is not older than the one seen last time", failed(rep))

    def test_an_unlogged_certificate_under_a_genuine_cas_id(self):
        """Every other certificate must stand on the log by itself, not on the CA list or another certificate's id."""
        dep = self.deployment()
        fake = dep.make_ca(datetime.now(timezone.utc), 77)

        def smuggle(rel):
            c, doc = copy.deepcopy(rel["manifest"]["certificates"][0]), copy.deepcopy(rel["evidence"][0])
            c.update({k: fake[k] for k in ("fingerprint_sha256", "fingerprint_sha512")})
            doc.update(fingerprint_sha256=fake["fingerprint_sha256"], pem=fake["pem"])
            rel["manifest"]["certificates"].append(c)
            rel["evidence"].append(doc)
        dep.release_mutator = smuggle
        found = self.problems(dep)
        self.assertIn("No two certificates have the same CA id", found)
        self.assertIn("Every CA in the release is eligible according to the log", found)
        self.assertIn("The CA list names the same certificates", found)

    def test_the_cas_certificate_swapped(self):
        """The CA list names the genuine one, which says nothing for the one in the release."""
        dep = self.deployment()
        fake = dep.make_ca(datetime.now(timezone.utc), 77)

        def swap(rel):
            rel["manifest"]["certificates"][0].update({k: fake[k] for k in ("fingerprint_sha256", "fingerprint_sha512")})
            rel["evidence"][0].update(fingerprint_sha256=fake["fingerprint_sha256"], pem=fake["pem"])
        dep.release_mutator = swap
        self.assertIn("Every CA in the release is eligible according to the log", self.problems(dep))

    def test_a_certificate_listed_under_the_id_of_the_ca_it_replaced(self):
        dep = Deployment()
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        old = dep.add_eligible_ca(now, ca_id=10)
        dep.reenroll(now - timedelta(hours=1), old, 11)
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        dep.release_ca_ids = [11]
        self.assertEqual(self.problems(dep), "")
        dep.release_mutator = lambda rel: rel["manifest"]["certificates"][0].update(ca_id=10)
        self.assertIn("Every CA in the release is eligible according to the log", self.problems(dep))

    def test_a_ca_that_the_release_leaves_out(self):
        label = "Every CA the log makes eligible is in the release"
        def left_out(edit=lambda dep, ca: None, **kw):
            dep = Deployment()
            now = datetime.now(timezone.utc) - timedelta(minutes=5)
            ca = dep.add_eligible_ca(now, ca_id=10, **kw)
            dep.flush_ca_history()
            dep.checkpoint(ts=now)
            dep.release_ca_ids = []
            edit(dep, ca)
            c = next(c for c in run(dep)[0].checks if c.label == label)
            self.assertTrue(c.ok or c.warn_only)
            return c.detail
        self.assertIn("left out: [10]", left_out())
        # Its certificate is not limited to names that passed: rightly left out
        self.assertEqual(left_out(permitted=["ca.test", "other.test"]), "")
        # The certificate served is another one, or can't be read
        other = Deployment().make_ca(datetime.now(timezone.utc), 11)
        self.assertEqual(left_out(lambda dep, ca: ca.update(pem=other["pem"])),
                         "without the certificate that the log names, which would show whether they should be in it: [10]")
        self.assertIn("without the certificate", left_out(lambda dep, ca: setattr(dep, "cas", [])))
        self.assertIn("without the certificate", left_out(lambda dep, ca: ca.update(pem="x")))
        # It is another CA's history, or in probation
        self.assertEqual(left_out(lambda dep, ca: None, promote=False), "")

    def test_hybrid_keys_of_another_shape(self):
        dep = self.deployment()
        override(dep, "/public-key", lambda url, body: {**body, "logKeys": ["x"]})
        dep.entries[1]["details"] = "edited"
        rep, _ = run(dep)
        self.assertTrue(any("Leaf hash" in x for x in failed(rep)))     # the other checks still ran
        self.assertTrue(any("log keys" in x for x in failed(rep)), rep.text())

    def test_a_certificate_that_another_cas_entry_names(self):
        """A history the service doesn't write: CA 10 is re-enrolled, with this certificate, from CA 11, which replaced it."""
        dep = Deployment()
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        ca = dep.add_eligible_ca(now, ca_id=10)
        fp, other = ca["fingerprint_sha256"], "ab" * 32
        # (CA 10 was itself re-enrolled, from CA 9)
        i = next(i for i, p in enumerate(dep.pending) if p[2] == "certificate_added")
        dep.pending[i] = (dep.pending[i][0], 9, *dep.pending[i][2:])
        for seconds, ca_id, old_id, old, new in ((0, 10, 9, fp, fp), (1, 11, 10, fp, other), (2, 10, 11, other, fp)):
            dep.pending.append((now - timedelta(days=10) + timedelta(seconds=seconds), old_id, "certificate_superseded",
                                f"Superseded by CA {ca_id} (Fingerprint: {new})", True))
            dep.pending.append((now - timedelta(days=10) + timedelta(seconds=seconds), ca_id, "certificate_reenrolled",
                                f"Re-enrolled from CA {old_id} (fingerprint sha256 {old}). Fingerprint: {new}", True))
        ca["id"] = 11
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        dep.release_ca_ids = [11]
        self.assertIn("CA 11: CA 10 was enrolled more than once, or re-enrolled with a history of its own", self.problems(dep))

    def test_unreachable_data_still_ends_the_run(self):
        dep = self.deployment()
        dep.route = mock.Mock(side_effect=NET.FetchError("HTTP 503", 503))
        with self.assertRaises(NET.FetchError):
            run(dep)

    def test_rules_that_are_not_an_object(self):
        for rules in ([1], "x", 5, None):
            dep = self.deployment()
            dep.release_mutator = lambda rel, r=rules: rel["manifest"].update(rules=r)
            self.assertIn("The release's rules are the published ones", self.problems(dep), rules)

    def test_data_a_check_cannot_handle_is_a_failure_among_the_others(self):
        dep = self.deployment()
        dep.release_mutator = lambda rel: rel["manifest"].pop("checkpoint")
        rep, _ = run(dep)
        self.assertIn("Monitor: The checks of the release could be completed", failed(rep))
        self.assertTrue(any(c.section == "Verification evidence" for c in rep.checks), "the other checks did not run")
        dep.entries[3].pop("checked_at")
        rep, _ = run(dep)
        self.assertIn("Monitor: The checks of the log entries could be completed", failed(rep))
        dep.release_mutator = lambda rel: rel.update(evidence=[5])
        rep, _ = run(dep)
        self.assertEqual(failed(rep), ["Monitor: The checks of the log's data could be completed"])


class History(unittest.TestCase):
    def test_live_proof_checked_against_the_saved_root_when_the_log_is_ahead(self):
        dep = Deployment(n_entries=40)            # checkpoint at 35, log at 40
        _, state = run(dep)
        dep.add_entries(10)                       # checkpoint at 49, log at 50
        rep, _ = run(dep, state)
        self.assertEqual(failed(rep), [], rep.text())
        live = [c for c in rep.checks if c.label.startswith("Live consistency proof 35 -> 49")]
        self.assertEqual([c.ok for c in live], [True], "the live proof since the last run was not checked")

    def test_live_proof_that_does_not_match_the_saved_root(self):
        dep = Deployment(n_entries=35)
        _, state = run(dep)
        state["last_tree_head"]["rootHash"] = "00" * 32
        dep.add_entries(7)
        rep, _ = run(dep, state)
        self.assertIn("History since last run: Live consistency proof 35 -> 42 verifies against the saved root", failed(rep))


class MoreEdges(unittest.TestCase):
    def test_legacy_head_without_checkpoints(self):
        dep = Deployment(n_entries=3, checkpoint_every=100)
        n = len(dep.entries)

        def head():
            th = {"version": "1.0.0", "treeSize": n, "rootHash": dep.tree().root(n).hex(),
                  "timestamp": iso(T0), "previousSTH": "GENESIS"}
            th["signature"] = p1363(dep.oa_key, ML.jcs(th).encode())
            return th
        real = dep.route
        dep.route = lambda url: head() if url.endswith("/transparency/tree-head") else real(url)
        epochs = {"log_public_key": base64.b64encode(spki(dep.oa_key.public_key())).decode(), "epochs": []}
        rep = M.run(M.OpenAuthorityAPI(API, dep.transport()), None, epochs, {}, seed=1)
        labels = [c.label for c in rep.checks if c.section == "Tree head"]
        self.assertIn("Signed tree head equals recomputed root", labels)
        self.assertNotIn("Tree head chains to the latest checkpoint", labels)

    def test_shrunk_log_skips_the_prefix_checks(self):
        dep = Deployment()
        _, state = run(dep)
        state["last_tree_head"]["treeSize"] = 1000
        rep, _ = run(dep, state)
        self.assertIn("History since last run: Log did not shrink", failed(rep))
        self.assertFalse(any(c.label.startswith("Previously seen root") for c in rep.checks))

    def test_rfc3161_without_a_ca_bundle(self):
        outs = [subprocess.CompletedProcess([], 0, "Verification: FAILED\n", "")]
        with mock.patch.object(M.shutil, "which", return_value="/usr/bin/openssl"), \
             mock.patch.object(M.os.path, "exists", return_value=False), \
             mock.patch.object(M.subprocess, "run", side_effect=outs) as run_:
            self.assertFalse(M._check_rfc3161({"checkpoint_hash": "00", "timestamp": iso(T0)}, "AA==", lambda *a: None))
        self.assertNotIn("-CAfile", run_.call_args[0][0])

    def test_failed_checks_with_evidence(self):
        ev = Evidence()
        dep = ev.deployment()
        e = ev.dns_entries(dep)[-1]
        ref = M.EVIDENCE_REF.search(e["details"]).group(1)
        doc = json.loads(dep.evidence[ref])
        doc["success"] = False
        raw = ML.jcs(doc).encode()
        h = hashlib.sha256(raw).hexdigest()
        dep.evidence[h] = raw
        e["details"] = f"TXT record not found [evidence sha256:{h}]"
        e["success"] = False
        dep.rehash(e)
        entries, dep.entries = dep.entries, []
        dep.checkpoints.clear()
        dep.rekor_entries.clear()
        for x in entries:
            dep.entries.append(x)
            if len(dep.entries) % 7 == 0:
                dep.checkpoint()
        dep.checkpoint(ts=datetime.now(timezone.utc) - timedelta(minutes=1))
        self.assertEqual(ev.problems(dep), "")


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.dep = Deployment(n_entries=14)
        self.epochs = os.path.join(self.dir.name, "epochs.json")
        with open(self.epochs, "w", encoding="utf-8") as f:
            json.dump(self.dep.epochs(), f)
        mock.patch.object(M, "HttpTransport", self.dep.transport).start()
        real_sig = M.Sigstore
        mock.patch.object(M, "Sigstore", lambda http: real_sig(http, REKOR, TUF)).start()
        self.addCleanup(mock.patch.stopall)

    def main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = M.main(["--api", API, "--epochs", self.epochs, *args])
        return code, out.getvalue(), err.getvalue()

    def test_clean_run_writes_state_and_report(self):
        state = os.path.join(self.dir.name, "state.json")
        report = os.path.join(self.dir.name, "report.json")
        # The synthetic deployment has no RFC 3161 tokens, which the CLI requires
        code, out, _ = self.main("--state", state, "--report", report)
        self.assertEqual(code, 1)
        self.assertIn("no RFC 3161 token", out)
        code, out, _ = self.main("--state", state, "--report", report, "--no-rekor")
        self.assertEqual(code, 0, out)
        self.assertIn("checks passed", out)
        with open(report, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["failed"], 0)
        with open(state, encoding="utf-8") as f:
            self.assertIn("last_tree_head", json.load(f))
        # A second run reads the state back
        code, out, _ = self.main("--state", state, "--no-rekor")
        self.assertEqual(code, 0, out)
        self.assertIn("Previously seen root", out)

    def test_an_earlier_report_does_not_stand_for_a_run_without_one(self):
        report = os.path.join(self.dir.name, "report.json")
        self.main("--no-rekor", "--report", report)
        self.assertTrue(os.path.exists(report))
        with mock.patch.object(M, "run", side_effect=NET.FetchError("down")):
            self.assertEqual(self.main("--no-rekor", "--report", report)[0], 2)
        self.assertFalse(os.path.exists(report))

    def test_a_release_whose_checkpoint_id_is_not_a_number(self):
        # It is shown in the report, which nothing in it may keep from being written
        report = os.path.join(self.dir.name, "report.json")
        nested = "x"
        for _ in range(900):
            nested = [nested]
        self.dep.release_ca_ids = []
        self.dep.release_mutator = lambda rel: rel["manifest"]["checkpoint"].update(id=nested)
        with mock.patch.object(json, "dump", side_effect=RecursionError), self.assertRaises(RecursionError):
            self.main("--no-rekor", "--report", report)
        self.assertFalse(os.path.exists(report))
        self.assertEqual(self.main("--no-rekor", "--report", report)[0], 1)
        with open(report, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["facts"]["release_checkpoint"], "[" * 100)

    def test_text_that_no_terminal_can_show(self):
        self.dep.entries[2]["check_type"] = "dns\ud800"
        real = M.Report.text
        with mock.patch.object(M.Report, "text", lambda r: real(r) + "\ud800"):
            code, out, _ = self.main("--no-rekor")
        self.assertEqual(code, 1)
        self.assertIn("\\ud800", out)

    def test_failure_exit_code(self):
        self.dep.entries[2]["details"] = "edited"
        code, out, _ = self.main("--full", "--sample", "3")
        self.assertEqual(code, 1)
        self.assertIn("FAILED", out)

    def test_fetch_error_exit_code(self):
        self.dep.route = lambda url: (_ for _ in ()).throw(NET.FetchError("unreachable"))
        code, _, err = self.main()
        self.assertEqual(code, 2)
        self.assertIn("fetch error: unreachable", err)

    def test_script_entry_point(self):
        with mock.patch.object(sys, "argv", ["oa_monitor.py", "--help"]), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                import runpy
                runpy.run_path(M.__file__, run_name="__main__")
        self.assertEqual(cm.exception.code, 0)


class ScopeAndPurposes(unittest.TestCase):
    """Release format 4: the IP scope and trust purposes the monitor derives from a certificate."""

    def cert(self, permitted=None, excluded=None, constrained=True):
        import ipaddress
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "T")])
        b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
             .serial_number(1).not_valid_before(datetime(2026, 1, 1)).not_valid_after(datetime(2027, 1, 1)))
        if constrained:
            conv = lambda xs: [x509.IPAddress(ipaddress.ip_network(x)) if "/" in x else
                               x509.RFC822Name(x[6:]) if x.startswith("email:") else x509.DNSName(x) for x in xs]
            b = b.add_extension(x509.NameConstraints(conv(permitted) or None, conv(excluded) or None), critical=True)
        from cryptography.hazmat.primitives import hashes, serialization
        return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def test_each_scope(self):
        tls, mail = ["serverAuth", "clientAuth"], ["serverAuth", "clientAuth", "emailProtection"]
        cases = [
            (dict(permitted=["a.test", "192.0.2.0/24"], excluded=["::/0"]), ("permitted", tls)),
            (dict(permitted=["a.test", "email:a.test"], excluded=["0.0.0.0/0", "::/0"]), ("excluded", mail)),
            (dict(permitted=["a.test"], excluded=["0.0.0.0/0"]), ("unconstrained", tls)),
            (dict(permitted=["a.test"], excluded=[]), ("unconstrained", tls)),
            (dict(constrained=False), ("unconstrained", tls)),
        ]
        for kw, want in cases:
            self.assertEqual(RU.certificate_scope_and_purposes(self.cert(**kw)), want, kw)


class SubjectText(unittest.TestCase):
    """What conformance/certificates.json doesn't hold: subjects that no X.509 library writes."""

    @staticmethod
    def tlv(tag, *parts):
        body = b"".join(parts)
        return bytes([tag]) + (bytes([len(body)]) if len(body) < 128 else b"\x82" + len(body).to_bytes(2, "big")) + body

    def text(self, oid, tag, value):
        t = self.tlv
        name = t(0x30, t(0x31, t(0x30, t(6, oid), t(tag, value))))
        return RU.subject_text(t(0x30, t(0x30, t(2, b"\1"), t(0x30), t(0x30), t(0x30), name)))

    def test_each_form(self):
        cn = b"\x55\x04\x03"
        for tag, value, want in ((0x0C, "é".encode(), "CN=é"), (0x14, b"\xe9", "CN=é"), (0x1E, b"\0\xe9", "CN=é"),
                                 (0x12, b"12", "CN=12"), (0x13, b"a, b", "CN=a\\, b"), (0x16, b"#a ", "CN=\\#a\\ ")):
            self.assertEqual(self.text(cn, tag, value), want)
        self.assertEqual(self.text(b"\x88\x37\x01", 0x0C, b"x"), "2.999.1=x")
        for oid, tag, value in ((cn, 0x0C, b"\xff"), (cn, 0x0C, b"a\nb"), (cn, 0x0C, "a\u2028b".encode()), (cn, 0x1E, b"\0"),
                                (cn, 0x1E, b"\xd8\x3d\xde\x00"), (cn, 0x03, b"a"), (b"", 0x0C, b"a"), (b"\x55\x84", 0x0C, b"a")):
            with self.assertRaises(ValueError):
                self.text(oid, tag, value)
        with self.assertRaises(ValueError):
            RU.subject_text(b"\x30\x02\x30\x00")

    def test_an_element_that_overruns_its_parent(self):
        der = b"\x30\x03\x02\x02\x01\x01"
        with self.assertRaisesRegex(ValueError, "overruns its parent"):
            RU._children(der, RU._tlv(der, 0))

    def test_an_empty_object_identifier(self):
        with self.assertRaises(ValueError):
            RU._oid(b"")

    def test_a_certificate_of_an_unknown_version(self):
        from cryptography import x509
        with mock.patch.object(x509, "load_der_x509_certificate", side_effect=x509.InvalidVersion("x", 9)):
            with self.assertRaises(ValueError):
                RU.certificate_not_after(b"")


class SelfSigned(unittest.TestCase):
    """A CA must be a root that signed itself (as assertSelfSignedRoot in src/certificate.ts)."""

    def cert(self, signer=None, issuer=None, key_usage=None, ca=True):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "T")])
        iss = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]) if issuer else name
        b = (x509.CertificateBuilder().subject_name(name).issuer_name(iss).public_key(key.public_key())
             .serial_number(1).not_valid_before(datetime(2026, 1, 1)).not_valid_after(datetime(2027, 1, 1))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if key_usage is not None:
            flags = dict(digital_signature=False, content_commitment=False, key_encipherment=False,
                         data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                         encipher_only=False, decipher_only=False)
            b = b.add_extension(x509.KeyUsage(**{**flags, **dict.fromkeys(key_usage, True)}), critical=True)
        return b.sign(signer or key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def test_each_case(self):
        other = ec.generate_private_key(ec.SECP256R1())
        self.assertIsNone(RU.self_signed_problem(self.cert()))
        self.assertIsNone(RU.self_signed_problem(self.cert(key_usage=["key_cert_sign", "crl_sign"])))
        self.assertEqual(RU.self_signed_problem(self.cert(key_usage=["digital_signature"])),
                         "its Key Usage does not allow keyCertSign")
        self.assertEqual(RU.self_signed_problem(self.cert(issuer="Other")), "its issuer and subject differ")
        self.assertEqual(RU.self_signed_problem(self.cert(signer=other)),
                         "its signature does not verify with its own key")
        self.assertEqual(RU.self_signed_problem(self.cert(ca=False)), "its Basic Constraints don't say that it is a CA")
        self.assertEqual(RU.self_signed_problem(b"not a certificate"), "it can't be parsed")


if __name__ == "__main__":
    unittest.main()
