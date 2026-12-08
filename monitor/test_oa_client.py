#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The verify-and-install client (oa_client.py), against releases built by the test deployment."""

import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_client as C
import oa_merkle as ML
import oa_monitor as M
import oa_http as NET
from test_oa_monitor import Deployment, p1363

NOW = datetime.now(timezone.utc)
API = "https://oa.test/api"


def deployment(hybrid=True, scopes=(None, None), pin_transition=True):
    """A log whose latest checkpoint has a release with two eligible CAs (11 and 12); hybrid-signed by default."""
    dep = Deployment(n_entries=21)
    if hybrid:
        dep.start_hybrid()
        dep.add_entries(7)
    now = NOW - timedelta(minutes=5)
    dep.add_eligible_ca(now, ca_id=11, permitted=scopes[0])
    dep.add_eligible_ca(now, ca_id=12, permitted=scopes[1])
    dep.flush_ca_history()
    dep.checkpoint(ts=now)
    dep.release_ca_ids = {11, 12}
    dep.pin_transition = pin_transition
    for ca in dep.cas:   # X.509 times are whole seconds, as the Worker records them
        ca["not_after"] = ca["not_after"][:19] + ".000Z"
    return dep


def resign(dep, rel):
    """Re-sign a changed manifest, so only the change itself is under test."""
    msg = ML.jcs(rel["manifest"]).encode()
    rel["manifestSha256"] = hashlib.sha256(msg).hexdigest()
    if rel["manifest"]["release_format"] >= 5:
        rel["signatures"] = dep.hybrid_sign(msg)
    else:
        rel["signature"] = p1363(dep.oa_key, msg)
    return rel


def sign_checkpoint(dep, cp, p256=True, hybrid=True):
    cp["checkpoint_hash"] = hashlib.sha256(ML.jcs({k: cp[k] for k in (
        "tree_size", "root_hash", "timestamp", "previous_checkpoint_hash")}).encode()).hexdigest()
    sth = M.sth_message(cp)
    cp["signature"] = p1363(dep.oa_key, sth) if p256 else None
    if hybrid:
        cp["signatures"] = dep.hybrid_sign(sth)
    else:
        cp.pop("signatures", None)


def verify(dep, rel=None, now=NOW, epochs=None):
    return C.verify_release(rel or dep.release_json()["release"], epochs or dep.epochs(), now, timedelta(hours=48))


class Verify(unittest.TestCase):
    def test_a_good_hybrid_release_verifies(self):
        dep = deployment()
        v = verify(dep)
        self.assertEqual([c["ca_id"] for c in v.certificates], sorted(
            [11, 12], key=lambda i: next(c["fingerprint_sha256"] for c in dep.cas if c["id"] == i)))
        self.assertEqual(v.manifest["release_format"], 5)
        self.assertTrue(all("pem" in c and c["entries"] for c in v.certificates))

    def test_a_p256_release_before_the_transition_verifies(self):
        dep = deployment(hybrid=False)
        self.assertEqual(verify(dep).manifest["release_format"], 4)
        # ...and without a pinned transition
        e = dep.epochs()
        e.pop("key_transition", None)
        verify(dep, epochs=e)

    def assertFails(self, needle, dep=None, rel=None, **kw):
        dep = dep or deployment()
        with self.assertRaises(C.VerificationError) as cm:
            verify(dep, rel, **kw)
        self.assertIn(needle, str(cm.exception))
        return str(cm.exception)

    def test_not_a_release(self):
        self.assertFails("not a trust store release", rel={"manifest": []})
        self.assertFails("not a trust store release", rel={"manifest": {"type": "other"}})

    def test_unknown_formats_are_refused(self):
        dep = deployment()
        rel = dep.release_json()["release"]
        rel["manifest"]["release_format"] = 6
        self.assertFails("release format 6 is not supported", dep, rel)

    def test_manifest_hash_and_signatures(self):
        dep = deployment()
        rel = dep.release_json()["release"]
        rel["manifestSha256"] = "00" * 32
        self.assertFails("manifestSha256", dep, rel)
        rel = dep.release_json()["release"]
        rel["signatures"]["ml-dsa-65"] = rel["signatures"]["ed25519"]
        self.assertFails("manifest: the ML-DSA-65 signature does not verify", dep, rel)
        dep4 = deployment(hybrid=False)
        rel = dep4.release_json()["release"]
        rel["signature"] = None
        self.assertFails("manifest: the P-256 signature does not verify", dep4, rel)

    def test_manifest_fields(self):
        dep = deployment()
        for change, needle in [
            (lambda m: m.update(generatedAt="2026-01-01T00:00:00.000Z"), "generatedAt"),
            (lambda m: m.update(certificateCount=5), "certificateCount"),
            (lambda m: m["certificates"].reverse(), "not sorted"),
            (lambda m: m.update(contentHash="00" * 32), "contentHash"),
        ]:
            rel = dep.release_json()["release"]
            change(rel["manifest"])
            self.assertFails(needle, dep, resign(dep, rel))

    def test_freshness(self):
        dep = deployment()
        self.assertFails("the release is stale", dep, now=NOW + timedelta(days=3))
        self.assertFails("in the future", dep, now=NOW - timedelta(hours=1))

    def test_evidence_documents(self):
        dep = deployment()
        rel = dep.release_json()["release"]
        rel["evidence"].pop()
        msg = self.assertFails("not exactly one evidence document per certificate", dep, rel)
        self.assertIn("no evidence document", msg)

    def test_certificate_checks(self):
        dep = deployment()
        def doc_change(f):
            rel = dep.release_json()["release"]
            f(rel["evidence"][0], rel["manifest"]["certificates"][0])
            return rel
        def rehash(d, c):
            c["evidence_sha256"] = hashlib.sha256(ML.jcs(d).encode()).hexdigest()
        cases = [
            (lambda d, c: d["entries"].pop(), "its evidence does not match evidence_sha256"),
            (lambda d, c: (d.update(pem="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), rehash(d, c)),
             "its certificate can't be read"),
            (lambda d, c: c.update(fingerprint_sha512="00" * 64), "does not match its fingerprints"),
            (lambda d, c: c.update(ip_scope="permitted"), "IP scope or trust purposes"),
            (lambda d, c: c.update(not_after="2030-01-01T00:00:00.000Z"), "not_after is not its certificate's"),
            (lambda d, c: (d["entries"][0].update(ca_id=99), rehash(d, c)), "belongs to another CA"),
            (lambda d, c: (d["entries"][0].update(details="changed"), rehash(d, c)), "does not match its leaf hash"),
            (lambda d, c: (d["entries"][0]["inclusion_proof"].update(path=[]), rehash(d, c)),
             "is not proven in the checkpoint"),
            (lambda d, c: (d["entries"][0]["inclusion_proof"].pop("path"), rehash(d, c)),
             "is not proven in the checkpoint"),
        ]
        for f, needle in cases:
            self.assertFails(needle, dep, resign(dep, doc_change(f)))

    def test_a_certificate_the_policy_refuses(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        dep = Deployment(n_entries=21)
        dep.start_hybrid()
        dep.add_entries(7)
        now = NOW - timedelta(minutes=5)
        dep.add_eligible_ca(now, ca_id=11, key=ec.generate_private_key(ec.SECP256R1()))
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        dep.release_ca_ids = {11}
        dep.cas[0]["not_after"] = dep.cas[0]["not_after"][:19] + ".000Z"
        self.assertFails("its certificate: ", dep)

    def test_eligibility_from_the_evidence(self):
        dep = deployment()
        rel = dep.release_json()["release"]
        # Drop the promotion: replaying the status events no longer ends in "active"
        doc, cert = rel["evidence"][0], rel["manifest"]["certificates"][0]
        doc["entries"] = [e for e in doc["entries"] if e["check_type"] != "certificate_promoted"]
        cert["evidence_sha256"] = hashlib.sha256(ML.jcs(doc).encode()).hexdigest()
        self.assertFails("not eligible by its own evidence: log status is probationary", dep, resign(dep, rel))


class Checkpoint(unittest.TestCase):
    def setUp(self):
        self.dep = deployment()
        self.keys = M.LogKeys.pinned(self.dep.epochs())
        self.cp = self.dep.release_json()["release"]["manifest"]["checkpoint"]
        self.t = self.dep.epochs()["key_transition"]

    def problems(self, cp, fmt=5, pinned="default"):
        return C.checkpoint_problems(cp, fmt, self.keys, self.t if pinned == "default" else pinned)

    def test_a_good_checkpoint(self):
        self.assertEqual(self.problems(self.cp), [])

    def test_hash_and_hybrid_signatures(self):
        cp = dict(self.cp, checkpoint_hash="00" * 32)
        self.assertIn("the checkpoint hash does not match the checkpoint", self.problems(cp))
        cp = dict(self.cp, signatures=None)
        self.assertIn("checkpoint: no Ed25519 and ML-DSA-65 signatures", self.problems(cp))

    def test_without_a_pinned_transition(self):
        self.assertEqual(self.problems(self.cp, pinned=None), [])
        cp = copy.deepcopy(self.cp)
        sign_checkpoint(self.dep, cp, p256=True, hybrid=False)
        self.assertEqual(self.problems(cp, fmt=4, pinned=None), [])
        cp["signature"] = None
        self.assertIn("checkpoint: the P-256 signature does not verify with the pinned key",
                      self.problems(cp, fmt=4, pinned=None))

    def test_p256_releases_around_the_transition(self):
        tid = self.t["checkpoint_id"]
        cp = copy.deepcopy(self.cp)
        cp["id"] = tid
        sign_checkpoint(self.dep, cp, hybrid=False)
        self.assertIn(f"a P-256 release for checkpoint {tid}, at or after the key transition ({tid})",
                      self.problems(cp, fmt=4))
        cp["id"] = tid - 1
        self.assertEqual(self.problems(cp, fmt=4), [])
        cp["signature"] = None
        self.assertIn("checkpoint: the P-256 signature does not verify with the pinned key", self.problems(cp, fmt=4))

    def test_hybrid_checkpoints_around_the_transition(self):
        tid = self.t["checkpoint_id"]
        cp = copy.deepcopy(self.cp)
        cp["id"] = tid - 1
        self.assertIn(f"a hybrid-signed checkpoint {tid - 1} before the pinned key transition ({tid})", self.problems(cp))
        cp["id"] = tid
        sign_checkpoint(self.dep, cp, p256=False)
        msgs = self.problems(cp)
        self.assertIn("the checkpoint is not the pinned key transition", msgs)
        self.assertIn("checkpoint: the key transition's P-256 signature does not verify", msgs)
        transition = next(c for c in self.dep.checkpoints if c["id"] == tid)
        good = {k: transition[k] for k in ("id", "tree_size", "root_hash", "timestamp", "previous_checkpoint_hash",
                                            "checkpoint_hash", "signature", "signatures")}
        self.assertEqual(self.problems(good), [])
        cp = copy.deepcopy(self.cp)
        sign_checkpoint(self.dep, cp, p256=True)
        self.assertIn("checkpoint: signed with P-256 after the key transition", self.problems(cp))


class History(unittest.TestCase):
    cp = {"id": 10, "tree_size": 100, "root_hash": "aa" * 32, "checkpoint_hash": "bb" * 32}

    def test_first_run(self):
        self.assertIsNone(C.history_problem({}, self.cp, None))

    def test_the_log_must_not_go_back(self):
        old = {"checkpoint": dict(self.cp, id=11, tree_size=101)}
        self.assertIn("the log went back", C.history_problem(old, self.cp, None))
        old = {"checkpoint": dict(self.cp, tree_size=101)}
        self.assertIn("the log went back", C.history_problem(old, self.cp, None))

    def test_the_same_checkpoint(self):
        self.assertIsNone(C.history_problem({"checkpoint": self.cp}, self.cp, None))
        self.assertIn("is not the one seen last time",
                      C.history_problem({"checkpoint": dict(self.cp, checkpoint_hash="cc" * 32)}, self.cp, None))

    def test_a_consistency_proof_when_online(self):
        leaves = [hashlib.sha256(bytes([i])).digest() for i in range(9)]
        t = ML.Tree(leaves)
        old = {"checkpoint": {"id": 1, "tree_size": 5, "root_hash": t.root(5).hex(), "checkpoint_hash": "x"}}
        new = {"id": 2, "tree_size": 9, "root_hash": t.root(9).hex(), "checkpoint_hash": "y"}
        self.assertIsNone(C.history_problem(old, new, t.proof))
        self.assertIsNone(C.history_problem(old, new, None))          # offline: only the order is checked
        forked = dict(new, root_hash="00" * 32)
        self.assertIn("does not extend the one seen last time", C.history_problem(old, forked, t.proof))


class Dnssec(unittest.TestCase):
    def test_claims_are_checked_against_fetched_evidence(self):
        dep = deployment()
        v = verify(dep)
        certs = copy.deepcopy(v.certificates)
        for c in certs:
            c["dnssec"] = {"status": "proven", "domains": [{"domain": "ca.test", "status": "proven"}]}
        fetched = []
        def fetch(h):
            fetched.append(h)
            if len(fetched) == 1:
                raise NET.FetchError("404")
            return dep.evidence[h]
        problems = C.dnssec_problems(certs, fetch)
        self.assertEqual(len(problems), 2)
        self.assertTrue(all("its DNSSEC status" in p for p in problems))
        self.assertEqual(C.dnssec_problems(v.certificates, fetch), [])   # what the release claims is backed


class Formats(unittest.TestCase):
    def setUp(self):
        dep = deployment(scopes=(["ca.test", "10.0.0.0/8", "email:ca.test"], None))
        self.certs = verify(dep).certificates

    def test_select(self):
        bounded = C.select(self.certs, "bounded", "any", "any")
        self.assertEqual([c["ip_scope"] for c in bounded], ["permitted"])
        self.assertEqual(len(C.select(self.certs, "any", "any", "any")), 2)
        self.assertEqual(len(C.select(self.certs, "any", "any", "email")), 1)
        self.assertEqual(C.select(self.certs, "any", "proven", "any"), [])

    def test_pem_is_the_release_bundle(self):
        text = C.build_pem(self.certs)
        self.assertEqual(text.count("BEGIN CERTIFICATE"), 2)
        self.assertIn("# Trust: serverAuth, clientAuth, emailProtection (never code signing)", text)

    def test_openssl_trusted_certificates(self):
        text = C.build_openssl(self.certs)
        self.assertEqual(text.count("BEGIN TRUSTED CERTIFICATE"), 2)
        blocks = text.split("-----BEGIN TRUSTED CERTIFICATE-----\n")[1:]
        der = M.b64d("".join(blocks[0].split("-----END")[0].split()))
        cert = M.pem_to_der(self.certs[0]["pem"])
        self.assertTrue(der.startswith(cert))
        aux = der[len(cert):]
        self.assertEqual(aux[0], 0x30)
        self.assertIn(C._oid(C.EKU["codeSigning"]), aux)            # always rejected
        self.assertIn(b"Test CA", aux)                              # the alias

    def test_p11kit_objects(self):
        text = C.build_p11kit(self.certs)
        self.assertEqual(text.count("class: certificate\n"), 2)
        self.assertEqual(text.count("object-id: 2.5.29.37"), 2)
        self.assertIn('label: "Test CA ', text)

    def test_der_helpers(self):
        self.assertEqual(C._der(0x04, b"x" * 200)[:3], b"\x04\x81\xc8")
        self.assertEqual(C._oid("1.2.840.113549"), bytes.fromhex("06062a864886f70d"))
        self.assertEqual(C._cn("O=Acme"), "O=Acme")
        self.assertEqual(C._cn("CN=Acme Root, O=Acme"), "Acme Root")
        self.assertEqual(C._p11_quote('a"b%ü'), '"a%22b%25%c3%bc"')

    def test_write_atomic_leaves_nothing_behind_on_failure(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "store.pem")
            with mock.patch("oa_client.os.replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    C.write_atomic(path, "x")
            self.assertEqual(os.listdir(d), [])

    def test_crt_dir_removes_cas_no_longer_selected(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("old.crt", "README"):
                open(os.path.join(d, name), "w").close()
            removed = C.install_crt_dir(d, self.certs[:1])
            self.assertEqual(removed, ["old.crt"])
            self.assertEqual(sorted(os.listdir(d)), sorted(["README", f"{self.certs[0]['fingerprint_sha256']}.crt"]))


class Http:
    def __init__(self, dep, fail_consistency=False):
        self.dep, self.fail_consistency, self.urls = dep, fail_consistency, []

    def get(self, url):
        self.urls.append(url)
        if url == f"{API}/export?format=json":
            return json.dumps(self.dep.release_json()).encode()
        if "/transparency/consistency" in url:
            if self.fail_consistency:
                raise NET.FetchError("HTTP 500")
            q = dict(p.split("=") for p in url.split("?", 1)[1].split("&"))
            t = self.dep.tree()
            return json.dumps({"proof": {"proof": [h.hex() for h in t.proof(int(q["oldSize"]), int(q["newSize"]))]}}).encode()
        if "/evidence/" in url:
            return self.dep.evidence[url.rsplit("/", 1)[1]]
        raise AssertionError(url)


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.dep = deployment(scopes=(["ca.test", "10.0.0.0/8"], None))
        self.epochs = os.path.join(self.d, "epochs.json")
        with open(self.epochs, "w") as f:
            json.dump(self.dep.epochs(), f)

    def tearDown(self):
        self.tmp.cleanup()

    def main(self, *args, http=None, run=None):
        out = io.StringIO()
        code = C.main(list(args), http=http or Http(self.dep),
                      now=NOW, run=run or (lambda *a, **k: SimpleNamespace(returncode=0)), out=out)
        return code, out.getvalue()

    def cmd(self, command, *args):
        return [command, "--epochs", self.epochs, "--api", API, *args]

    def test_verify_online_with_state(self):
        state = os.path.join(self.d, "state.json")
        saved = os.path.join(self.d, "release.json")
        code, out = self.main(*self.cmd("verify", "--state", state, "--save-release", saved))
        self.assertEqual(code, 0, out)
        self.assertIn("Verified release for checkpoint", out)
        self.assertEqual(json.load(open(state))["checkpoint"]["tree_size"], self.dep.checkpoints[-1]["tree_size"])
        # The next run checks a consistency proof from the saved checkpoint
        self.dep.add_entries(3, checkpoint_every=10 ** 9)
        self.dep.checkpoint(ts=NOW - timedelta(minutes=1))
        http = Http(self.dep)
        code, out = self.main(*self.cmd("verify", "--state", state), http=http)
        self.assertEqual(code, 0, out)
        self.assertTrue(any("/transparency/consistency" in u for u in http.urls))
        # A saved release (wrapped or bare) verifies offline
        code, out = self.main(*self.cmd("verify", "--release", saved))
        self.assertEqual(code, 0, out)

    def test_a_log_that_went_back(self):
        state = os.path.join(self.d, "state.json")
        with open(state, "w") as f:
            json.dump({"checkpoint": {"id": 10 ** 6, "tree_size": 10 ** 6, "root_hash": "00" * 32,
                                      "checkpoint_hash": "00" * 32}}, f)
        code, out = self.main(*self.cmd("verify", "--state", state))
        self.assertEqual(code, 1)
        self.assertIn("the log went back", out)

    def test_fetch_errors(self):
        state = os.path.join(self.d, "state.json")
        self.main(*self.cmd("verify", "--state", state))
        self.dep.add_entries(3, checkpoint_every=10 ** 9)
        self.dep.checkpoint(ts=NOW - timedelta(minutes=1))
        code, out = self.main(*self.cmd("verify", "--state", state), http=Http(self.dep, fail_consistency=True))
        self.assertEqual((code, out.strip()), (2, "error: HTTP 500"))
        code, out = self.main("verify", "--epochs", os.path.join(self.d, "missing.json"))
        self.assertEqual(code, 2)
        self.assertIn("error:", out)

    def test_a_release_that_does_not_verify(self):
        self.dep.release_mutator = lambda rel: rel.update(manifestSha256="00" * 32)
        code, out = self.main(*self.cmd("install", "--output", os.path.join(self.d, "x.pem")))
        self.assertEqual(code, 1)
        self.assertIn("FAILED: the release does not verify: manifestSha256", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "x.pem")))

    def test_install_to_a_file_in_each_format(self):
        for fmt, marker in (("pem", "BEGIN CERTIFICATE"), ("openssl", "BEGIN TRUSTED CERTIFICATE"),
                            ("p11-kit", "[p11-kit-object-v1]")):
            path = os.path.join(self.d, f"store.{fmt}")
            code, out = self.main(*self.cmd("install", "--format", fmt, "--output", path))
            self.assertEqual(code, 0, out)
            self.assertIn(f"Wrote 1 CA(s) to {path} ({fmt})", out)    # bounded: CA 12 is unconstrained
            self.assertIn(marker, open(path).read())
        code, out = self.main(*self.cmd("install", "--ip-scope", "any", "--output", os.path.join(self.d, "all.pem")))
        self.assertIn("Wrote 2 CA(s)", out)

    def test_install_into_a_p11kit_system(self):
        calls = []
        def run(cmd, check):
            calls.append(cmd)
            return SimpleNamespace(returncode=0)
        code, out = self.main(*self.cmd("install", "--system", "fedora", "--root", self.d), run=run)
        self.assertEqual(code, 0, out)
        self.assertEqual(calls, [["update-ca-trust", "extract"]])
        self.assertIn("[p11-kit-object-v1]", open(os.path.join(self.d, "etc/pki/ca-trust/source/openauthority.p11-kit")).read())
        code, out = self.main(*self.cmd("install", "--system", "arch", "--root", self.d),
                              run=lambda cmd, check: SimpleNamespace(returncode=3))
        self.assertEqual(code, 2)
        self.assertIn("trust extract-compat failed with exit status 3", out)

    def test_install_into_a_debian_system(self):
        target = os.path.join(self.d, "usr/local/share/ca-certificates/openauthority")
        os.makedirs(target)
        open(os.path.join(target, "gone.crt"), "w").close()
        code, out = self.main(*self.cmd("install", "--system", "debian", "--root", self.d, "--no-update"),
                              run=lambda *a, **k: self.fail("ran the update"))
        self.assertEqual(code, 0, out)
        self.assertIn("Removed gone.crt", out)
        self.assertIn("trusts each CA for every purpose", out)
        self.assertEqual(len(os.listdir(target)), 1)

    def test_dnssec_proven(self):
        code, out = self.main(*self.cmd("install", "--dnssec", "proven", "--output", os.path.join(self.d, "p.pem")))
        self.assertEqual(code, 0, out)
        self.assertIn("warning: no CA matched; the trust store is empty", out)
        # A claim the evidence doesn't back fails the release
        with mock.patch("oa_client.dnssec_problems", return_value=["CA 11: its DNSSEC status is not backed"]):
            code, out = self.main(*self.cmd("verify", "--dnssec", "proven"))
        self.assertEqual(code, 1)
        self.assertIn("CA 11: its DNSSEC status is not backed", out)

    def test_dnssec_evidence_is_fetched_from_the_api(self):
        http = Http(self.dep)
        def claim_proven(certs, fetch):
            fetch(next(iter(self.dep.evidence)))
            return []
        v = verify(self.dep)
        for c in v.certificates:
            c["dnssec"]["status"] = "proven"
        with mock.patch("oa_client.verify_release", return_value=v), \
                mock.patch("oa_client.dnssec_problems", side_effect=claim_proven):
            code, out = self.main(*self.cmd("verify", "--dnssec", "proven"), http=http)
        self.assertEqual(code, 0, out)
        self.assertTrue(any("/evidence/" in u for u in http.urls))

    def test_warnings_are_shown(self):
        v = verify(self.dep)
        v.warnings = ["CA 11 ca.test: test: ECDSA P-256 (alg 13)"]
        with mock.patch("oa_client.verify_release", return_value=v):
            code, out = self.main(*self.cmd("verify"))
        self.assertEqual(code, 0)
        self.assertIn("warning: CA 11 ca.test: test: ECDSA P-256 (alg 13)", out)

    def test_defaults(self):
        with mock.patch("oa_client.HttpTransport", return_value=Http(self.dep)):
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                code = C.main(self.cmd("verify"))
        self.assertEqual(code, 0, out.getvalue())     # the real clock and a real transport by default
        self.assertIn("Verified release", out.getvalue())


if __name__ == "__main__":
    unittest.main()
