#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Offline tests for oa_monitor.py.

  python3 -m unittest discover -s monitor

The end-to-end tests stand up a complete synthetic deployment in memory —
an OpenAuthority API, a Rekor log with its own key, and a TUF trusted root —
with real signatures throughout, then check that the monitor passes a clean
log and fails on each kind of tampering.
"""
import base64
import copy
import hashlib
import json
import os
import shutil
import sys
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oa_monitor as M
import oa_http as NET
import oa_merkle as ML
import oa_rules as RU

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

H = bytes.fromhex


class RFC6962Vectors(unittest.TestCase):
    """Test vectors from the Certificate Transparency reference implementation."""
    LEAVES = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
              bytes(range(0x50, 0x58)), bytes(range(0x60, 0x70))]
    ROOTS = {
        1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        4: "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        5: "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        6: "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    }

    def setUp(self):
        self.t = ML.Tree([ML.leaf_hash(x) for x in self.LEAVES])

    def test_roots(self):
        for n, r in self.ROOTS.items():
            self.assertEqual(self.t.root(n).hex(), r)

    def test_inclusion(self):
        path = [H("96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"),
                H("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"),
                H("6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4")]
        self.assertEqual(self.t.path(0, 8), path)
        self.assertTrue(ML.verify_inclusion(0, 8, self.t.leaves[0], path, self.t.root(8)))
        self.assertFalse(ML.verify_inclusion(1, 8, self.t.leaves[0], path, self.t.root(8)))

    def test_consistency(self):
        cases = {
            (1, 8): ["96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                     "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                     "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"],
            (6, 8): ["0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
                     "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
                     "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"],
            (2, 5): ["5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                     "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"],
        }
        for (m, n), hexes in cases.items():
            path = [H(p) for p in hexes]
            self.assertEqual(self.t.proof(m, n), path)
            self.assertTrue(ML.verify_consistency(m, n, self.t.root(m), self.t.root(n), path))

    def test_exhaustive_valid_and_tampered(self):
        for n in range(1, 34):
            t = ML.Tree([ML.leaf_hash(bytes([i])) for i in range(n)])
            for m in range(n):
                p = t.path(m, n)
                self.assertTrue(ML.verify_inclusion(m, n, t.leaves[m], p, t.root(n)))
                if p:
                    self.assertFalse(ML.verify_inclusion(m, n, t.leaves[m], p[:-1] + [b"\0" * 32], t.root(n)))
            for m in range(1, n):
                p = t.proof(m, n)
                self.assertTrue(ML.verify_consistency(m, n, t.root(m), t.root(n), p))
                self.assertFalse(ML.verify_consistency(m, n, t.root(m), t.root(n), [b"\0" * 32] + p[1:]))
            # The pre-fix OpenAuthority bug: an extra MTH(D[0:m]) for power-of-two m
            for m in (1, 2, 4, 8, 16):
                if m < n:
                    self.assertFalse(ML.verify_consistency(m, n, t.root(m), t.root(n), [t.root(m)] + t.proof(m, n)))


class JCS(unittest.TestCase):
    def test_rfc8785_basics(self):
        self.assertEqual(ML.jcs({"b": 1, "a": [True, None, "x\"\n\u0001é"]}), '{"a":[true,null,"x\\"\\n\\u0001é"],"b":1}')
        self.assertEqual(ML.jcs({"€": 1, "\r": 2, "1": 3}), '{"\\r":2,"1":3,"€":1}')


# ----------------------------------------------------------------------
# Synthetic deployment
# ----------------------------------------------------------------------

API, REKOR, TUF = "https://oa.test/api", "https://rekor.test", "https://tuf.test"
TREE_ID = 123456789
T0 = datetime(2026, 6, 3, 17, 50, tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def spki(pub):
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def p1363(priv, msg):
    r, s = decode_dss_signature(priv.sign(msg, ec.ECDSA(hashes.SHA256())))
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


def der_sig(priv, msg):
    return priv.sign(msg, ec.ECDSA(hashes.SHA256()))


def path_with_positions(t, m, n, start=0):
    if n == 1:
        return []
    k = ML._split(n)
    if m < k:
        return path_with_positions(t, m, k, start) + [{"hash": t.mth(start + k, n - k).hex(), "position": "right"}]
    return path_with_positions(t, m - k, n - k, start + k) + [{"hash": t.mth(start, k).hex(), "position": "left"}]


class Deployment:
    """An in-memory OpenAuthority + Rekor + TUF with real signatures."""

    def __init__(self, n_entries=40, checkpoint_every=7):
        self.oa_key = ec.generate_private_key(ec.SECP256R1())
        self.rekor_key = ec.generate_private_key(ec.SECP256R1())
        self.entries, self.checkpoints, self.rekor_entries = [], [], []
        self.extra_index = []  # extra Rekor UUIDs returned by the index search
        self.legacy_tree_head = False
        self.cas = []            # [{"id", "pem", "fingerprint_sha256", "fingerprint_sha512", "not_after", "subject"}]
        self.release_ca_ids = None   # None: no release published; else the CA ids to include
        self.release_mutator = None
        self.evidence = {}       # sha256 -> bytes
        self.evidence_resolvers = 2     # resolvers that return the record in synthetic evidence
        self.evidence_record = None     # override the TXT record the resolvers return
        self.extra_responses = []       # responses added to synthetic evidence: (resolver, url host, witness)
        self.retired = []
        self.hybrid = None           # (Ed25519, ML-DSA-65) private keys, once the operator configures them
        self.pin_hybrid = True       # known-epochs.json pins the hybrid keys
        self.pin_transition = False  # ...and the key transition
        self.p256_after_transition = False   # misbehaviour: keep signing with P-256 after the transition
        self.add_entries(n_entries, checkpoint_every)

    # ---- OpenAuthority side ----
    def add_entries(self, n, checkpoint_every=7):
        for _ in range(n):
            i = len(self.entries)
            e = {"id": i + 1, "ca_id": 1 + i % 2, "check_type": "dns", "target": f"d{i % 2}.test",
                 "success": True, "details": "Verified", "checked_at": iso(T0 + timedelta(minutes=i)),
                 "nonce": hashlib.md5(str(i).encode()).hexdigest(), "tree_position": i}
            self.rehash(e)
            self.entries.append(e)
            if (i + 1) % checkpoint_every == 0:
                self.checkpoint()

    @staticmethod
    def rehash(e):
        obj = {k: e[k] for k in ("ca_id", "check_type", "target", "success", "details", "checked_at", "nonce",
                                 "tree_position")}
        e["leaf_hash"] = ML.leaf_hash(ML.jcs(obj).encode()).hex()

    def tree(self):
        return ML.Tree([H(e["leaf_hash"]) for e in self.entries])

    def checkpoint(self, ts=None):
        t, n = self.tree(), len(self.entries)
        prev = self.checkpoints[-1] if self.checkpoints else None
        ts = ts or (T0 + timedelta(minutes=n, seconds=30))
        c = {"id": len(self.checkpoints) + 1, "tree_size": n, "root_hash": t.root(n).hex(), "timestamp": iso(ts),
             "previous_checkpoint_hash": prev["checkpoint_hash"] if prev else "GENESIS"}
        self.sign_checkpoint(c)
        if prev:
            m = prev["tree_size"]
            c["consistency_proof"] = json.dumps({"proof_version": 2, "from_tree_size": m, "to_tree_size": n, "proof": {
                "oldSize": m, "newSize": n, "oldRoot": prev["root_hash"], "newRoot": c["root_hash"],
                "proof": [h.hex() for h in t.proof(m, n)]}})
        else:
            c["consistency_proof"] = None
        self.anchor(c, int(ts.timestamp()) + 1)
        self.checkpoints.append(c)

    def start_hybrid(self, seed=1):
        """Configure hybrid Ed25519 + ML-DSA-65 log keys: the next checkpoint is the key transition."""
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
        self.hybrid = (ed25519.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32),
                       mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes([seed + 100]) * 32))

    def hybrid_public(self):
        ed, pq = self.hybrid
        return {"ed25519": base64.b64encode(ed.public_key().public_bytes_raw()).decode(),
                "ml-dsa-65": base64.b64encode(pq.public_key().public_bytes_raw()).decode()}

    def hybrid_sign(self, msg: bytes):
        ed, pq = self.hybrid
        return {"ed25519": base64.b64encode(ed.sign(msg)).decode(), "ml-dsa-65": base64.b64encode(pq.sign(msg)).decode()}

    def sign_checkpoint(self, c):
        data = M.checkpoint_data(c)
        c["checkpoint_hash"] = hashlib.sha256(data).hexdigest()
        msg = ML.jcs({"version": "1.0.0", "treeSize": c["tree_size"], "rootHash": c["root_hash"],
                      "timestamp": c["timestamp"], "previousSTH": c["previous_checkpoint_hash"]}).encode()
        transitioned = any(x.get("signatures") for x in self.checkpoints if x["id"] != c["id"])
        # P-256 up to and including the key transition, the hybrid keys from it on
        c["signature"] = p1363(self.oa_key, msg) if not transitioned or self.p256_after_transition else None
        if self.hybrid:
            c["signatures"] = self.hybrid_sign(msg)

    # ---- CAs and releases ----
    def make_ca(self, now, ca_id, key=None, permitted=("ca.test",), excluded=None, signer=None):
        """A self-signed CA; permitted/excluded: strings like "a.test", "10.0.0.0/8", "email:a.test"
        (both None: no Name Constraints).
        With `signer`, signed by that key instead of its own (a forgery)."""
        import ipaddress
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        key = key or ec.generate_private_key(ec.SECP384R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Test CA {ca_id}")])
        b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
             .serial_number(ca_id).not_valid_before(now - timedelta(days=30))
             .not_valid_after(now + timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
        if permitted is not None or excluded is not None:
            conv = lambda xs: [x509.IPAddress(ipaddress.ip_network(x)) if "/" in x else
                               x509.RFC822Name(x[6:]) if x.startswith("email:") else x509.DNSName(x) for x in xs]
            b = b.add_extension(x509.NameConstraints(conv(permitted or []) or None, conv(excluded or []) or None),
                                critical=True)
        p256 = isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name == "secp256r1"
        cert = b.sign(signer or key, hashes.SHA256() if p256 else hashes.SHA384())
        der = cert.public_bytes(serialization.Encoding.DER)
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        ca = {"id": ca_id, "pem": pem, "subject": f"CN=Test CA {ca_id}", "key": key,
              "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
              "fingerprint_sha512": hashlib.sha512(der).hexdigest(),
              "not_after": iso(now + timedelta(days=365))}
        self.cas.append(ca)
        return ca

    def reenroll(self, now, old, ca_id, permitted=("ca.test",), excluded=None, key=None, uploaded_at=None, signer=None):
        """Re-enroll `old` as `ca_id` (the same key unless given), as src/routes/reenroll.ts logs it.
        With `uploaded_at`, the new certificate was first uploaded as a CA of its own, then adopted."""
        new = self.make_ca(now, ca_id, key or old["key"], permitted, excluded, signer)
        pending = self.__dict__.setdefault("pending", [])
        if uploaded_at is not None:
            pending.append((uploaded_at, ca_id, "certificate_added", "Certificate added to trust store. "
                            f"Subject: {new['subject']}, Fingerprint: {new['fingerprint_sha256']}", True))
        pending.append((now, old["id"], "certificate_superseded",
                        f"Superseded by CA {ca_id} (Fingerprint: {new['fingerprint_sha256']})", True))
        pending.append((now + timedelta(seconds=1), ca_id, "certificate_reenrolled",
                        f"Re-enrolled from CA {old['id']} (fingerprint sha256 {old['fingerprint_sha256']}). "
                        f"Subject: {new['subject']}, Fingerprint: {new['fingerprint_sha256']}", True))
        pending.append((now + timedelta(seconds=2), ca_id, "dns",
                        f"Verified [evidence sha256:{self.make_dns_evidence(new, 'ca.test', now + timedelta(seconds=2))}]", True))
        return new

    def add_eligible_ca(self, now, checks=28, promote=True, ca_id=10, permitted=("ca.test",), excluded=None, signer=None, key=None):
        ca = self.make_ca(now, ca_id, key, permitted, excluded, signer)
        pending = self.__dict__.setdefault("pending", [])
        def add(check_type, at, details, success=True):
            if check_type == "dns":
                details = f"Verified [evidence sha256:{self.make_dns_evidence(ca, 'ca.test', at)}]"
            pending.append((at, ca_id, check_type, details, success))
        add("certificate_added", now - timedelta(days=10),
            f"Certificate added to trust store. Subject: {ca['subject']}, Fingerprint: {ca['fingerprint_sha256']}")
        for k in range(checks - 1, -1, -1):
            at = now - timedelta(hours=2 + 6 * k)
            if promote and k == 11:
                add("certificate_promoted", at - timedelta(seconds=1), "promoted")
            add("dns", at, "Verified")
        return ca

    @staticmethod
    def dns_wire(qname, txts):
        out = bytearray([0x12, 0x34, 0x81, 0x80, 0, 1, 0, len(txts), 0, 0, 0, 0])
        for label in qname.split("."):
            out += bytes([len(label)]) + label.encode()
        out += b"\x00\x00\x10\x00\x01"
        for t in txts:
            b = t.encode()
            out += b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c" + (len(b) + 1).to_bytes(2, "big") + bytes([len(b)]) + b
        return bytes(out)

    def make_dns_evidence(self, ca, domain, at):
        """The evidence of a check logged at `at`, stored; returns its hash."""
        want = f"openauthority-ca-sha512={ca['fingerprint_sha512']}"
        record = self.evidence_record or want
        q = f"_openauthority.{domain}"
        responses = []
        for i, name in enumerate(["Cloudflare", "Google", "Quad9"]):
            txts = [record] if i < self.evidence_resolvers else []
            host = {"Cloudflare": "cloudflare-dns.com", "Google": "dns.google", "Quad9": "dns.quad9.net"}[name]
            responses.append({"resolver": name, "query": q, "url": f"https://{host}/dns-query?dns=x", "ok": True,
                              "response": base64.b64encode(self.dns_wire(q, txts)).decode(),
                              "authenticated": False, "signatures": 0})
        for name, host, witness in self.extra_responses:
            responses.append({"resolver": name, "query": q, "url": f"https://{host}/dns-query?dns=x", "ok": True,
                              "response": base64.b64encode(self.dns_wire(q, [record])).decode(),
                              **({"witness": True} if witness else {})})
        responses.append({"resolver": "CaramelFox", "query": q, "ok": False, "error": "HTTP 500"})
        doc = {"type": "openauthority-dns-evidence", "version": 1, "domain": domain, "expected_record": want,
               "captured_at": iso(at - timedelta(milliseconds=200)), "success": True, "responses": responses}
        raw = ML.jcs(doc).encode()
        h = hashlib.sha256(raw).hexdigest()
        self.evidence[h] = raw
        return h

    def flush_ca_history(self):
        """Append pending CA events in time order, as a real log would interleave them."""
        for at, ca_id, check_type, details, success in sorted(self.__dict__.pop("pending", []), key=lambda x: x[0]):
            i = len(self.entries)
            e = {"id": i + 1, "ca_id": ca_id, "check_type": check_type, "target": "ca.test", "success": success,
                 "details": details, "checked_at": iso(at), "nonce": hashlib.md5(f"ca{i}".encode()).hexdigest(),
                 "tree_position": i}
            self.rehash(e)
            self.entries.append(e)

    def dnssec_domain(self, domain, entry):
        """What the Worker records: the evidence's dnssec.status (or "not recorded") and its weak links."""
        m = M.EVIDENCE_REF.search(entry.get("details") or "")
        doc = json.loads(self.evidence[m.group(1)]) if m and m.group(1) in self.evidence else {}
        d = doc.get("dnssec") or {}
        return {"domain": domain, "status": d.get("status", "not recorded"),
                **({"weak_links": d["weak_links"]} if d.get("weak_links") else {})}

    def release_json(self):
        c = self.checkpoints[-1]
        t, size = self.tree(), c["tree_size"]
        rules = {"minSuccessfulVerifications": 28, "probationaryPeriodDays": 7, "verificationStalenessHours": 48}
        certs, docs = [], []
        for ca in sorted([x for x in self.cas if x["id"] in self.release_ca_ids], key=lambda x: x["fingerprint_sha256"]):
            by_ca = {}
            for e in self.entries[:size]:
                by_ca.setdefault(e["ca_id"], []).append(e)
            mine = RU.history(by_ca, ca["id"])
            status = [e for e in mine if e["check_type"] in RU.STATUS_EVENTS]
            ok = [e for e in mine if e["check_type"] == "dns" and e["success"]]
            latest = {e["target"]: e for e in ok}          # the latest successful check of each domain
            chosen = sorted(status + list(latest.values()), key=lambda e: e["tree_position"])
            entries = []
            for e in chosen:
                d = dict(e)
                d["inclusion_proof"] = {"leaf_index": e["tree_position"], "tree_size": size,
                                        "path": [h.hex() for h in t.path(e["tree_position"], size)]}
                entries.append(d)
            doc = {"fingerprint_sha256": ca["fingerprint_sha256"], "pem": ca["pem"], "entries": entries}
            docs.append(doc)
            domains = [self.dnssec_domain(d, e) for d, e in sorted(latest.items())]
            proven = sum(d["status"] == "proven" for d in domains)
            certs.append({"ca_id": ca["id"], "fingerprint_sha256": ca["fingerprint_sha256"],
                          "fingerprint_sha512": ca["fingerprint_sha512"], "subject": ca["subject"],
                          "not_after": ca["not_after"], "evidence_sha256": hashlib.sha256(ML.jcs(doc).encode()).hexdigest(),
                          "dnssec": {"status": "proven" if domains and proven == len(domains) else
                                     "partial" if proven else "none", "domains": domains}})
            certs[-1]["ip_scope"], certs[-1]["trust_purposes"] = RU.certificate_scope_and_purposes(M.pem_to_der(ca["pem"]))
        bundle = "\n\n".join(f"# Subject: {x['subject']}\n# Fingerprint: {x['fingerprint_sha256']}\n"
                               f"# Trust: {', '.join(x['trust_purposes'])} (never code signing)\n{d['pem']}"
                               for x, d in zip(certs, docs, strict=True))
        hybrid = bool(c.get("signatures"))
        checkpoint = {k: c[k] for k in ("id", "tree_size", "root_hash", "timestamp",
                                        "previous_checkpoint_hash", "checkpoint_hash", "signature")}
        if hybrid:
            checkpoint["signatures"] = c["signatures"]
        manifest = {"type": "openauthority-trust-store-release", "release_format": 5 if hybrid else 4, "version": "1.0.0",
                    "generatedAt": c["timestamp"],
                    "checkpoint": checkpoint,
                    "rules": rules, "certificateCount": len(certs), "certificates": certs,
                    "contentHash": hashlib.sha256(bundle.encode()).hexdigest(), "canonicalization": "RFC8785-JCS"}
        rel = {"id": 1, "manifest": manifest,
               "signature": None if hybrid else p1363(self.oa_key, ML.jcs(manifest).encode()),
               "signatures": self.hybrid_sign(ML.jcs(manifest).encode()) if hybrid else None,
               "signatureAlgorithm": "Ed25519+ML-DSA-65" if hybrid else "ECDSA-P256-SHA256",
               "manifestSha256": hashlib.sha256(ML.jcs(manifest).encode()).hexdigest(), "evidence": docs}
        if self.release_mutator:
            self.release_mutator(rel)
        return {"manifest": manifest, "release": rel}

    # ---- Rekor side ----
    def rekor_body(self, checkpoint_hash, signed_data, key=None):
        key = key or self.oa_key
        pem = serialization.load_der_public_key(spki(key.public_key())).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        return json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": checkpoint_hash}},
            "signature": {"content": base64.b64encode(der_sig(key, signed_data)).decode(),
                          "publicKey": {"content": base64.b64encode(pem).decode()}}}}).encode()

    def add_rekor_entry(self, body, integrated):
        idx = len(self.rekor_entries)
        uuid = f"{TREE_ID:016x}" + ML.leaf_hash(body).hex()
        self.rekor_entries.append({"uuid": uuid, "body": body, "integratedTime": integrated, "logIndex": 1000 + idx,
                                   "shardIndex": idx})
        return uuid, 1000 + idx

    def anchor(self, c, integrated):
        uuid, log_index = self.add_rekor_entry(self.rekor_body(c["checkpoint_hash"], M.checkpoint_data(c)), integrated)
        c["rekor_entry_uuid"], c["rekor_log_index"] = uuid, log_index
        c["external_anchors"] = json.dumps([{"type": "rekor", "proof": json.dumps({"uuid": uuid})}])

    def rekor_view(self, uuid):
        t = ML.Tree([ML.leaf_hash(e["body"]) for e in self.rekor_entries])
        size = len(self.rekor_entries)
        root = t.root(size)
        e = next(x for x in self.rekor_entries if x["uuid"] == uuid)
        log_id = hashlib.sha256(spki(self.rekor_key.public_key())).hexdigest()
        body_b64 = base64.b64encode(e["body"]).decode()
        set_sig = der_sig(self.rekor_key, ML.jcs({"body": body_b64, "integratedTime": e["integratedTime"],
                                                 "logID": log_id, "logIndex": e["logIndex"]}).encode())
        head = f"rekor.test - {TREE_ID}\n{size}\n{base64.b64encode(root).decode()}\n"
        note = head + "\n— rekor.test " + base64.b64encode(b"\x01\x02\x03\x04" + der_sig(
            self.rekor_key, head.encode())).decode() + "\n"
        return {uuid: {"body": body_b64, "integratedTime": e["integratedTime"], "logID": log_id,
                       "logIndex": e["logIndex"], "verification": {
                           "signedEntryTimestamp": base64.b64encode(set_sig).decode(),
                           "inclusionProof": {"logIndex": e["shardIndex"], "treeSize": size, "rootHash": root.hex(),
                                              "hashes": [h.hex() for h in t.path(e["shardIndex"], size)],
                                              "checkpoint": note}}}}

    # ---- Epoch file ----
    def epochs(self):
        g = self.checkpoints[0]
        out = {"log_public_key": base64.b64encode(spki(self.oa_key.public_key())).decode(), "epochs": [
            {"epoch": 0, "status": "retired", "rekor_entries": [{"uuid": u} for u in self.retired]},
            {"epoch": 1, "status": "current", "genesis": {"checkpoint_id": g["id"],
                                                          "checkpoint_hash": g["checkpoint_hash"]}}]}
        if self.hybrid and self.pin_hybrid:
            out["log_keys"] = self.hybrid_public()
        t = M.key_transition(self.checkpoints)
        if self.pin_transition and t:
            out["key_transition"] = {"checkpoint_id": t["id"], "checkpoint_hash": t["checkpoint_hash"]}
        return out

    # ---- HTTP ----
    def transport(self):
        dep = self

        class Fake:
            def get(self, url):
                if "/api/evidence/" in url:
                    h = url.rsplit("/", 1)[1]
                    if h not in dep.evidence:
                        raise NET.FetchError("404", 404)
                    return dep.evidence[h]
                return json.dumps(dep.route(url)).encode() if not url.endswith("/publicKey") else \
                    serialization.load_der_public_key(spki(dep.rekor_key.public_key())).public_bytes(
                        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

            def post_json(self, url, body):
                assert url == f"{REKOR}/api/v1/index/retrieve"
                mine = base64.b64decode(body["publicKey"]["content"]).decode()
                want = serialization.load_der_public_key(spki(dep.oa_key.public_key())).public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
                assert "".join(mine.split()) == "".join(want.split())
                return json.dumps([e["uuid"] for e in dep.rekor_entries] + dep.extra_index).encode()
        return Fake()

    def trusted_root(self):
        k = spki(self.rekor_key.public_key())
        return json.dumps({"tlogs": [{"baseUrl": REKOR, "logId": {"keyId": base64.b64encode(hashlib.sha256(k).digest()).decode()},
                                      "publicKey": {"rawBytes": base64.b64encode(k).decode()}}]}).encode()

    def route(self, url):
        u = urlparse(url)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        path = u.path
        base = f"{u.scheme}://{u.netloc}"
        if base == TUF:
            tr = self.trusted_root()
            h = hashlib.sha256(tr).hexdigest()
            if path == "/timestamp.json":
                return {"signed": {"meta": {"snapshot.json": {"version": 7}}}}
            if path == "/7.snapshot.json":
                return {"signed": {"meta": {"targets.json": {"version": 9}}}}
            if path == "/9.targets.json":
                return {"signed": {"targets": {"trusted_root.json": {"hashes": {"sha256": h}}}}}
            if path == f"/targets/{h}.trusted_root.json":
                return json.loads(tr)
        if base == REKOR and path.startswith("/api/v1/log/entries/"):
            uuid = path.rsplit("/", 1)[1]
            if not any(e["uuid"] == uuid for e in self.rekor_entries):
                raise NET.FetchError("404", 404)
            return self.rekor_view(uuid)
        path = path[len("/api"):]
        t, n = self.tree(), len(self.entries)
        if path == "/transparency/tree-head":
            if self.legacy_tree_head:
                th = {"version": "1.0.0", "treeSize": n, "rootHash": t.root(n).hex(),
                      "timestamp": iso(T0 + timedelta(days=1)), "previousSTH": self.checkpoints[-1]["checkpoint_hash"]}
                th["signature"] = p1363(self.oa_key, ML.jcs({k: th[k] for k in (
                    "version", "treeSize", "rootHash", "timestamp", "previousSTH")}).encode())
                return th
            c = self.checkpoints[-1]
            th = {"version": "1.0.0", "treeSize": c["tree_size"], "rootHash": c["root_hash"],
                  "timestamp": c["timestamp"], "previousSTH": c["previous_checkpoint_hash"],
                  "checkpointId": c["id"], "checkpointHash": c["checkpoint_hash"], "currentTreeSize": n}
            if c.get("signature"):
                th["signature"] = c["signature"]
            if c.get("signatures"):
                th["signatures"] = c["signatures"]
            return th
        if path == "/export":
            if self.release_ca_ids is None:
                raise NET.FetchError(f"{url}: HTTP 503", 503)
            return self.release_json()
        if path == "/certificates":
            return {"certificates": [{"id": c["id"], "fingerprint_sha256": c["fingerprint_sha256"],
                                      "fingerprint_sha512": c["fingerprint_sha512"], "not_after": c["not_after"]} for c in self.cas],
                    "pagination": {"totalPages": 1}}
        if path.startswith("/certificate/"):
            ca = next((c for c in self.cas if c["id"] == int(path.rsplit("/", 1)[1])), None)
            if ca is None:
                raise NET.FetchError(f"{url}: HTTP 404", 404)
            return {"id": ca["id"], "pem_data": ca["pem"]}
        if path == "/transparency/public-key":
            out = {"publicKey": base64.b64encode(spki(self.oa_key.public_key())).decode()}
            if self.hybrid:
                out["logKeys"] = {k: {"publicKey": v} for k, v in self.hybrid_public().items()}
            return out
        if path == "/audit/export":
            return {"logs": copy.deepcopy(self.entries), "merkle_tree": {"root": t.root(n).hex(), "size": n}}
        if path == "/transparency/checkpoints":
            page, per = int(q["page"]), int(q["limit"])
            cps = list(reversed(self.checkpoints))
            return {"checkpoints": copy.deepcopy(cps[(page - 1) * per: page * per]),
                    "pagination": {"totalPages": max(1, -(-len(cps) // per))}}
        if path.startswith("/transparency/proof/"):
            eid = int(path.rsplit("/", 1)[1])
            e = self.entries[eid - 1]
            m = e["tree_position"]
            return {"entryId": eid, "proof": {"leafHash": e["leaf_hash"], "leafIndex": m, "treeSize": n,
                                              "root": t.root(n).hex(), "siblings": path_with_positions(t, m, n)}}
        if path == "/transparency/consistency":
            m, nn = int(q["oldSize"]), int(q["newSize"])
            return {"proof": {"proof": [h.hex() for h in t.proof(m, nn)] if m < nn else []}}
        raise AssertionError(f"unexpected URL {url}")


def run(dep, state=None, **kw):
    state = {} if state is None else state
    http = dep.transport()
    kw.setdefault("live_dns", False)
    rep = M.run(M.OpenAuthorityAPI(API, http), M.Sigstore(http, REKOR, TUF), dep.epochs(), state,
                require_rfc3161=False, seed=1, **kw)
    return rep, state


def failed(rep):
    return [f"{c.section}: {c.label}" for c in rep.failures()]


class EndToEnd(unittest.TestCase):
    def test_clean_log_passes_and_second_run_compares(self):
        dep = Deployment()
        rep, state = run(dep, full=True)
        self.assertEqual(failed(rep), [], rep.text())
        dep.add_entries(10)
        rep2, _ = run(dep, state)
        self.assertEqual(failed(rep2), [], rep2.text())
        self.assertTrue(any(c.label.startswith("Previously seen root") and c.ok for c in rep2.checks))

    def assertDetects(self, dep, needle, state=None, **kw):
        rep, _ = run(dep, state, **kw)
        f = failed(rep)
        self.assertTrue(any(needle in x for x in f), f"expected a failure containing {needle!r}, got {f}")

    def test_tiny_logs_do_not_hang(self):
        # Regression: picking 40 distinct consistency pairs looped forever on a 4-leaf tree.
        for n in (1, 2, 4):
            dep = Deployment(n_entries=n, checkpoint_every=1)
            rep, _ = run(dep, full=True)
            self.assertEqual(failed(rep), [], rep.text())

    def test_log_ahead_of_latest_checkpoint(self):
        dep = Deployment(n_entries=40, checkpoint_every=7)  # 40 entries, last checkpoint at 35
        self.assertEqual(dep.checkpoints[-1]["tree_size"], 35)
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())

    def test_legacy_tree_head_still_supported(self):
        dep = Deployment(n_entries=35)
        dep.legacy_tree_head = True
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())

    def test_tree_head_not_latest_checkpoint(self):
        dep = Deployment()
        real = dep.route
        def route(url):
            body = real(url)
            if url.endswith("/transparency/tree-head"):
                c = dep.checkpoints[-2]
                body.update({"treeSize": c["tree_size"], "rootHash": c["root_hash"], "timestamp": c["timestamp"],
                             "previousSTH": c["previous_checkpoint_hash"], "signature": c["signature"],
                             "checkpointId": c["id"], "checkpointHash": c["checkpoint_hash"]})
            return body
        dep.route = route
        self.assertDetects(dep, "Tree head is the latest checkpoint")

    def release_deployment(self, **kw):
        dep = Deployment()
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        dep.add_eligible_ca(now, ca_id=10)
        dep.add_eligible_ca(now, ca_id=11, **kw)
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        return dep

    def test_release_verifies_and_matches_the_log(self):
        dep = self.release_deployment()
        dep.release_ca_ids = {10, 11}
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())
        self.assertTrue(any(c.label.startswith("Every CA in the release is eligible") and c.ok for c in rep.checks))

    def test_release_with_an_ineligible_ca_fails(self):
        dep = self.release_deployment(promote=False)   # CA 11 never promoted
        dep.release_ca_ids = {10, 11}
        self.assertDetects(dep, "Every CA in the release is eligible according to the log")

    def test_release_with_a_ca_not_signed_by_its_own_key_fails(self):
        dep = self.release_deployment(signer=ec.generate_private_key(ec.SECP256R1()))   # CA 11 is a forgery
        dep.release_ca_ids = {10, 11}
        self.assertDetects(dep, "No certificate whose certificate is not a root that signed itself")

    def test_release_with_a_ca_the_key_policy_refuses_fails(self):
        dep = self.release_deployment(key=ec.generate_private_key(ec.SECP256R1()))   # CA 11 is ECDSA P-256
        dep.release_ca_ids = {10, 11}
        self.assertDetects(dep, "No certificate whose key or signature algorithm the CA policy does not accept")

    def test_release_with_a_ca_that_permits_a_name_nobody_checked_fails(self):
        dep = self.release_deployment(permitted=["ca.test", "victim.test"])   # CA 11's checks are of ca.test only
        dep.release_ca_ids = {10, 11}
        rep, _ = run(dep)
        self.assertEqual(len(failed(rep)), 1, rep.text())
        self.assertIn("CA 11: permitted DNS name victim.test has not passed a check", rep.text())

    def test_release_with_an_unconstrained_ca_fails(self):
        dep = self.release_deployment(permitted=None)
        dep.release_ca_ids = {10, 11}
        rep, _ = run(dep)
        self.assertEqual(len(failed(rep)), 1, rep.text())
        self.assertIn("CA 11: it has no Name Constraints", rep.text())

    def test_release_that_states_weaker_rules_fails_and_is_judged_by_the_published_ones(self):
        dep = self.release_deployment(checks=12)                 # too few under the published rules
        dep.release_ca_ids = {10, 11}
        dep.release_mutator = lambda r: r["manifest"]["rules"].update(minSuccessfulVerifications=1)
        self.assertDetects(dep, "The release's rules are the published ones")
        self.assertDetects(dep, "Every CA in the release is eligible according to the log")
        for rules in (None, {}, {"minSuccessfulVerifications": 28, "probationaryPeriodDays": 7}):
            dep = self.release_deployment()
            dep.release_ca_ids = {10, 11}
            dep.release_mutator = lambda r, rules=rules: r["manifest"].__setitem__("rules", rules)
            self.assertDetects(dep, "The release's rules are the published ones")

    def test_entries_dated_away_from_their_checkpoints_fail(self):
        label = "Every entry is dated between the checkpoint before it and the one that covers it"
        for minutes, ok in ((4, True), (6, False), (-4, True), (-6, False)):
            dep = Deployment(n_entries=14)            # checkpoints cover entries 0-6 and 7-13
            c = dep.checkpoints[-1 if minutes > 0 else 0]
            e = dep.entries[13 if minutes > 0 else 7]
            e["checked_at"] = iso(M.parse_iso(c["timestamp"]) + timedelta(minutes=minutes))
            rep, _ = run(dep)
            self.assertEqual(next(x for x in rep.checks if x.label == label).ok, ok, minutes)

    def test_release_omitting_an_eligible_ca_only_warns(self):
        dep = self.release_deployment()
        dep.release_ca_ids = {10}
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())
        self.assertTrue(any("Every CA the log makes eligible" in c.label for c in rep.warnings()))

    def test_releases_before_format_4_carry_no_scope_to_check(self):
        dep = self.release_deployment()
        dep.release_ca_ids = {10, 11}
        dep.release_mutator = lambda r: r["manifest"].__setitem__("release_format", 3)
        rep, _ = run(dep)
        self.assertFalse(any("IP scope or trust purposes" in c.detail or "IP scope or trust purposes" in c.label
                             for c in rep.failures()))

    def test_release_tampering(self):
        cases = {
            "IP scope or trust purposes are not what its certificate says":
                lambda r: r["manifest"]["certificates"][0].__setitem__("trust_purposes", ["serverAuth", "clientAuth", "codeSigning"]),
            "Manifest signature verifies": lambda r: r["manifest"]["certificates"][0].__setitem__("subject", "CN=Evil"),
            "evidence entry is not proven": lambda r: r["evidence"][0]["entries"][0]["inclusion_proof"]["path"].__setitem__(0, "ab" * 32),
            "PEM does not match": lambda r: r["evidence"][0].__setitem__("pem", r["evidence"][1]["pem"]),
        }
        for needle, mutate in cases.items():
            dep = self.release_deployment()
            dep.release_ca_ids = {10, 11}
            dep.release_mutator = mutate
            self.assertDetects(dep, needle)

    def test_evidence_verifies(self):
        dep = self.release_deployment()
        dep.release_ca_ids = {10, 11}
        rep, _ = run(dep, full=True)
        self.assertEqual(failed(rep), [], rep.text())
        ev = next(c for c in rep.checks if c.label == "Sampled checks with evidence")
        self.assertIn("56 of 96", ev.detail)  # the 40 base entries predate evidence

    def test_evidence_tampering(self):
        dep = self.release_deployment()
        h = next(iter(dep.evidence))
        dep.evidence[h] = dep.evidence[h].replace(b'"success":true', b'"success":false')
        self.assertDetects(dep, "does not match the hash in its entry", full=True)

    def test_evidence_with_one_resolver_fails(self):
        dep = Deployment()
        dep.evidence_resolvers = 1
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        dep.add_eligible_ca(now, ca_id=10)
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        self.assertDetects(dep, "do not show 2 independent resolvers", full=True)

    def test_only_independent_resolvers_count(self):
        def deployment(extra):
            dep = Deployment()
            dep.evidence_resolvers = 1          # one independent resolver has the record
            dep.extra_responses = extra
            now = datetime.now(timezone.utc) - timedelta(minutes=5)
            dep.add_eligible_ca(now, ca_id=10)
            dep.flush_ca_history()
            dep.checkpoint(ts=now)
            return dep
        # The operator's resolver agreeing doesn't make two, flagged as a witness or not
        for extra in ([("CaramelFox", "root.dns.caramelfox.net", True)],
                      [("CaramelFox", "root.dns.caramelfox.net", False)],
                      # nor does the same host under another name
                      [("Cloudflare-2", "cloudflare-dns.com", False)]):
            self.assertDetects(deployment(extra), "do not show 2 independent resolvers", full=True)
        # A second independent resolver does, by its host and not by what the evidence calls it
        for witness in (False, True):
            rep, _ = run(deployment([("Google", "dns.google", witness)]), full=True)
            self.assertFalse(any("independent resolvers" in x for x in failed(rep)), failed(rep))

    def test_evidence_for_another_record_fails(self):
        dep = Deployment()
        dep.evidence_record = "openauthority-ca-sha512=" + "00" * 64
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        dep.add_eligible_ca(now, ca_id=10)
        dep.flush_ca_history()
        dep.checkpoint(ts=now)
        self.assertDetects(dep, "do not show 2 independent resolvers", full=True)

    def test_no_release_yet_only_warns(self):
        dep = self.release_deployment()
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())

    def test_edited_entry(self):
        dep = Deployment()
        dep.entries[5]["details"] = "edited"
        self.assertDetects(dep, "Leaf hash")

    def test_entry_rewritten_with_new_leaf_hash(self):
        dep = Deployment()
        dep.entries[5]["details"] = "edited"
        dep.rehash(dep.entries[5])
        self.assertDetects(dep, "Every root equals MTH")

    def test_duplicate_position(self):
        dep = Deployment()
        dep.entries[3]["tree_position"] = 4
        self.assertDetects(dep, "unique")

    def test_history_rewritten_between_runs(self):
        dep = Deployment()
        _, state = run(dep)
        # The operator rewrites an old entry and rebuilds everything consistently, re-signing
        # checkpoints and anchoring them again.
        dep.entries[2]["details"] = "rewritten"
        dep.rehash(dep.entries[2])
        old = dep.checkpoints
        dep.checkpoints = []
        entries, dep.entries = dep.entries, []
        for e in entries:
            dep.entries.append(e)
            if len(dep.entries) % 7 == 0:
                dep.checkpoint()
        self.assertNotEqual(old[0]["checkpoint_hash"], dep.checkpoints[0]["checkpoint_hash"])
        self.assertDetects(dep, "Previously seen root is still", state)

    def test_run_gap(self):
        dep = Deployment()
        t0 = datetime(2026, 12, 8, 0, 17, tzinfo=timezone.utc)
        _, state = run(dep, now=t0)
        self.assertEqual(state["last_run"], "2026-12-08T00:17:00Z")
        label = "The last passing run was within 12h"
        rep, state = run(dep, state, now=t0 + timedelta(hours=1))
        self.assertTrue(any(c.label == label and c.ok for c in rep.checks))
        self.assertEqual(rep.facts["hours_since_last_passing_run"], 1.0)
        rep, state = run(dep, state, now=t0 + timedelta(hours=14))
        gap = [c for c in rep.warnings() if c.label == label]
        self.assertEqual(len(gap), 1)
        self.assertIn("13.0h ago (2026-12-08T01:17:00Z)", gap[0].detail)
        self.assertEqual(failed(rep), [])
        rep, _ = run(dep, state, now=t0 + timedelta(hours=20), max_gap_hours=24)
        self.assertTrue(any(c.label == "The last passing run was within 24h" and c.ok for c in rep.checks))

    def test_run_gap_unreadable_time(self):
        dep = Deployment()
        _, state = run(dep)
        for bad in ("yesterday", 12345, "2026-12-08T00:00:00"):
            state["last_run"] = bad
            rep, _ = run(dep, dict(state))
            gap = [c for c in rep.warnings() if c.label.startswith("The last passing run")]
            self.assertEqual(len(gap), 1, bad)
            self.assertIn("not a time", gap[0].detail)

    def test_checkpoint_removed_between_runs(self):
        dep = Deployment()
        _, state = run(dep)
        dep.checkpoints.pop()
        self.assertDetects(dep, "disappeared", state)

    def test_checkpoint_timestamp_changed_and_rehashed(self):
        dep = Deployment()
        c = dep.checkpoints[2]
        c["timestamp"] = iso(T0 - timedelta(days=30))
        dep.sign_checkpoint(c)  # operator re-signs, but the Rekor entry still has the old hash
        self.assertDetects(dep, "Entry commits to the checkpoint hash")

    def test_unexplained_rekor_entry_under_log_key(self):
        dep = Deployment()
        # A second history signed with the log key that is not in any checkpoint
        dep.add_rekor_entry(dep.rekor_body("ab" * 32, b"forked checkpoint"), int(T0.timestamp()) + 99)
        self.assertDetects(dep, "Every Rekor entry under the log key")

    def test_declared_retired_entries_are_accepted(self):
        dep = Deployment()
        uuid, _ = dep.add_rekor_entry(dep.rekor_body("cd" * 32, b"old epoch"), int(T0.timestamp()) - 3600)
        dep.retired.append(uuid)
        rep, _ = run(dep)
        self.assertEqual(failed(rep), [], rep.text())

    def test_genesis_changed(self):
        dep = Deployment()
        ep = dep.epochs()
        ep["epochs"][-1]["genesis"]["checkpoint_hash"] = "00" * 32
        http = dep.transport()
        rep = M.run(M.OpenAuthorityAPI(API, http), M.Sigstore(http, REKOR, TUF), ep, {}, require_rfc3161=False, seed=1)
        self.assertIn("Epochs: First checkpoint is the recorded genesis", failed(rep))

    def test_key_swapped(self):
        dep = Deployment()
        ep = dep.epochs()
        dep.oa_key = ec.generate_private_key(ec.SECP256R1())  # served key changes
        http = dep.transport()
        rep = M.run(M.OpenAuthorityAPI(API, http), M.Sigstore(http, REKOR, TUF), ep, {}, require_rfc3161=False, seed=1)
        self.assertIn("Log key: Published key equals the pinned key in known-epochs.json", failed(rep))

    def test_late_anchor_is_a_warning_that_stays(self):
        # A retried anchor: proven to exist only from the anchor's time, and reported every run
        dep = Deployment()
        dep.rekor_entries[1]["integratedTime"] += 86400
        rep, state = run(dep)
        self.assertEqual(failed(rep), [], rep.text())
        late = [c for c in rep.warnings() if c.label == "Every anchor was made when its checkpoint was"]
        self.assertIn("(Rekor +24.0h)", late[0].detail)
        rep, _ = run(dep, state)
        self.assertTrue(any(c.label == "Every anchor was made when its checkpoint was" for c in rep.warnings()))

    def test_anchor_before_the_checkpoint(self):
        dep = Deployment()
        dep.rekor_entries[1]["integratedTime"] -= 3600
        self.assertDetects(dep, "No Rekor entry predates its checkpoint")

    def test_untrusted_rekor_key(self):
        dep = Deployment()
        real = dep.trusted_root
        other = ec.generate_private_key(ec.SECP256R1())
        dep.trusted_root = lambda: json.dumps({"tlogs": [{"logId": {"keyId": base64.b64encode(
            hashlib.sha256(spki(other.public_key())).digest()).decode()}, "publicKey": {
            "rawBytes": base64.b64encode(spki(other.public_key())).decode()}}]}).encode()
        self.assertDetects(dep, "TUF trusted root")
        dep.trusted_root = real

    def test_bad_stored_consistency_proof(self):
        dep = Deployment()
        cp = json.loads(dep.checkpoints[3]["consistency_proof"])
        cp["proof"]["proof"] = [dep.checkpoints[2]["root_hash"]] + cp["proof"]["proof"]
        dep.checkpoints[3]["consistency_proof"] = json.dumps(cp)
        self.assertDetects(dep, "Every stored proof")

    def test_failed_run_does_not_advance_baseline(self):
        dep = Deployment()
        _, state = run(dep)
        baseline = copy.deepcopy(state["last_tree_head"])
        dep.entries[1]["details"] = "edited"
        run(dep, state)
        self.assertEqual(state["last_tree_head"], baseline)


class EpochFiles(unittest.TestCase):
    """docs/LOG_EPOCHS.md must agree with monitor/known-epochs.json."""

    def setUp(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "known-epochs.json"), encoding="utf-8") as f:
            self.ep = json.load(f)
        with open(os.path.join(here, "..", "docs", "LOG_EPOCHS.md"), encoding="utf-8") as f:
            self.doc = f.read()

    def test_structure(self):
        retired = [e for e in self.ep["epochs"] if e["status"] == "retired"]
        self.assertEqual(self.ep["epochs"][-1]["status"], "current")
        for ep in retired:
            uuids = [e["uuid"] for e in ep["rekor_entries"]]
            self.assertEqual(len(uuids), ep["rekor_entry_count"])
            self.assertEqual(len(set(uuids)), len(uuids))
            self.assertTrue(all(len(u) == 80 for u in uuids))
            times = [e["integratedTime"] for e in ep["rekor_entries"]]
            self.assertEqual((min(times), max(times)), (ep["first_entry"], ep["last_entry"]))
            # Retired entries must all predate the current genesis
            self.assertLess(ep["last_entry"], self.ep["epochs"][-1]["genesis"]["timestamp"])

    def test_doc_matches_data(self):
        key = self.ep["log_public_key"]
        pem = "\n".join(key[i:i + 64] for i in range(0, len(key), 64))
        self.assertIn(pem, self.doc)
        self.assertIn(hashlib.sha256(base64.b64decode(key)).hexdigest(), self.doc)
        g = self.ep["epochs"][-1]["genesis"]
        self.assertIn(f"`{g['checkpoint_hash']}`", self.doc)
        self.assertIn(f"`{g['rekor_entry_uuid']}`", self.doc)
        r = self.ep["epochs"][0]
        self.assertIn(f"| {r['rekor_entry_count']} (", self.doc)
        for t in (r["first_entry"], r["last_entry"]):
            self.assertIn(t.replace("T", " ").replace("Z", " UTC"), self.doc)


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class RFC3161(unittest.TestCase):
    """A real DigiCert token from the live log (checkpoint 391)."""

    def setUp(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "testdata", "rfc3161-checkpoint-391.json"), encoding="utf-8") as f:
            self.fx = json.load(f)

    def check(self, c):
        problems = []
        ok = M._check_rfc3161(c, self.fx["token"], lambda label, extra=None: problems.append(label))
        return ok, problems

    def test_real_token_verifies(self):
        ok, problems = self.check({"checkpoint_hash": self.fx["checkpoint_hash"], "timestamp": self.fx["timestamp"]})
        self.assertTrue(ok, problems)

    def test_wrong_digest_fails(self):
        ok, problems = self.check({"checkpoint_hash": "00" * 32, "timestamp": self.fx["timestamp"]})
        self.assertFalse(ok)
        self.assertIn("RFC 3161 token does not verify", problems)

    def test_a_token_from_before_the_checkpoint_fails(self):
        ts = (RU.parse_iso(self.fx["timestamp"]) + M.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        ok, problems = self.check({"checkpoint_hash": self.fx["checkpoint_hash"], "timestamp": ts})
        self.assertFalse(ok)
        self.assertIn("RFC 3161 time is before the checkpoint time", problems)

    def test_a_late_token_is_reported_as_late(self):
        late, problems = [], []
        c = {"id": 9, "checkpoint_hash": self.fx["checkpoint_hash"], "timestamp": "2026-01-01T00:00:00.000Z"}
        self.assertFalse(M._check_rfc3161(c, self.fx["token"], lambda label, extra=None: problems.append(label), late))
        self.assertEqual(problems, [])
        self.assertTrue(late[0].startswith("9 (RFC 3161 +"), late)
        self.assertFalse(self.check(c)[0])      # without a list to report to, still not verified


if __name__ == "__main__":
    unittest.main()
