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
import hashlib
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

    def test_freshness_per_target(self):
        e = self.entries(*self.good(), ("dns", 19, "ok"))
        e[-1]["target"] = "second.example"
        self.assertEqual(self.evaluate(e), (True, ""))
        e[-1]["checked_at"] = iso(T0 + timedelta(days=17))
        self.assertEqual(self.evaluate(e)[1], "last check of dns second.example too old")
        # only targets checked after the identity entry count
        e = self.entries(*self.good(), ("certificate_reenrolled", 19, f"Fingerprint: {self.FP}"))
        self.assertEqual(self.evaluate(e)[1], "no successful check since certificate_reenrolled")

    def test_status_replay(self):
        g = self.good()
        self.assertEqual(RU.replay_status(self.entries(*g, ("constraints_reevaluated", 19, ""))), "probationary")
        self.assertEqual(RU.replay_status(self.entries(*g, ("certificate_expired", 19, ""))), "expired")
        revoked = (*g, ("certificate_revoked", 19, ""))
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
        with self.assertRaisesRegex(NET.FetchError, "HTTP 404"):
            NET.HttpTransport().get("https://x/a")
        self.assertEqual(len(calls), 1)

    def test_server_errors_rate_limits_and_network_errors_are_retried(self):
        calls = self.urlopen(self.http_error(503), self.http_error(429), urllib.error.URLError("reset"), b"ok")
        self.assertEqual(NET.HttpTransport(retries=4).get("https://x/a"), b"ok")
        self.assertEqual(len(calls), 4)
        self.urlopen(TimeoutError("slow"))
        with self.assertRaisesRegex(NET.FetchError, "slow"):
            NET.HttpTransport(retries=2).get("https://x/a")


class Snapshotting(unittest.TestCase):
    def test_paginates_checkpoints_and_certificates(self):
        dep = Deployment(n_entries=105, checkpoint_every=1)   # 105 checkpoints: two pages of 100
        override(dep, "/certificates", lambda url, body: {"certificates": [], "pagination": {"totalPages": 2}})
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())

    def test_gives_up_on_a_log_that_keeps_changing(self):
        dep = Deployment()
        override(dep, "/audit/export", lambda url, body: (dep.add_entries(1), body)[1])
        with self.assertRaisesRegex(NET.FetchError, "kept changing"):
            run(dep)

    def test_export_errors_other_than_503_are_fatal(self):
        dep = Deployment()
        dep.release_ca_ids = []
        real = dep.route
        dep.route = lambda url: (_ for _ in ()).throw(NET.FetchError(f"{url}: HTTP 500")) \
            if url.endswith("/api/export?format=json") else real(url)
        with self.assertRaisesRegex(NET.FetchError, "HTTP 500"):
            run(dep)

    def test_trusted_root_must_match_its_tuf_hash(self):
        dep = Deployment()
        override(dep, "trusted_root.json", lambda url, body: {**body, "tampered": True})
        with self.assertRaisesRegex(NET.FetchError, "does not match its TUF targets hash"):
            run(dep)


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

        # An indexed entry that can't be fetched is unexplained
        dep = Deployment()
        dep.extra_index = ["ee" * 40]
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
        self.assertIn("evidence expects another certificate's record", self.problems(dep))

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
        doc = {"type": "openauthority-rdap-evidence", "version": 1, "range": "192.0.2.0/24", "expected_hash": fp,
               "captured_at": "2026-01-01T00:00:00.000Z", "success": success,
               "response": {"remarks": [{"description": ["unrelated", 7, f"openauthority {fp}"]}, {}]}}
        doc = doc_fn(doc)
        raw = ML.jcs(doc).encode()
        h = hashlib.sha256(raw).hexdigest()
        dep.evidence[h] = raw
        last = dep.entries[-1]
        e = {"id": last["id"] + 1, "ca_id": 10, "check_type": "whois", "target": "192.0.2.0/24", "success": success,
             "details": f"Verified [evidence sha256:{h}]", "checked_at": iso(datetime.now(timezone.utc) - timedelta(minutes=2)),
             "nonce": "rdap", "tree_position": len(dep.entries)}
        dep.rehash(e)
        dep.entries.append(e)
        dep.checkpoint(ts=datetime.now(timezone.utc) - timedelta(minutes=1))
        return dep

    def test_rdap_evidence(self):
        self.assertEqual(self.problems(self.rdap_deployment()), "")
        self.assertIn("evidence is for a different check",
                      self.problems(self.rdap_deployment(lambda d: {**d, "range": "198.51.100.0/24"})))
        self.assertIn("evidence expects another certificate's hash",
                      self.problems(self.rdap_deployment(lambda d: {**d, "expected_hash": "00" * 64})))
        self.assertIn("RDAP response does not contain the hash in its remarks",
                      self.problems(self.rdap_deployment(lambda d: {**d, "response": None})))
        self.assertEqual(self.problems(self.rdap_deployment(lambda d: {**d, "response": None}, success=False)), "")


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


class SelfSigned(unittest.TestCase):
    """A CA must be a root that signed itself (as assertSelfSignedRoot in src/certificate.ts)."""

    def cert(self, signer=None, issuer=None, key_usage=None):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "T")])
        iss = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]) if issuer else name
        b = (x509.CertificateBuilder().subject_name(name).issuer_name(iss).public_key(key.public_key())
             .serial_number(1).not_valid_before(datetime(2026, 1, 1)).not_valid_after(datetime(2027, 1, 1))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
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
        self.assertEqual(RU.self_signed_problem(b"not a certificate"), "it can't be parsed")


if __name__ == "__main__":
    unittest.main()
