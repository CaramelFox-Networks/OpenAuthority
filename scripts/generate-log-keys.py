#!/usr/bin/env python3
# OpenAuthority — SPDX-License-Identifier: AGPL-3.0-or-later
#
# Generate the hybrid log keys (Ed25519 + ML-DSA-65). See docs/LOG_KEYS.md.
#
#   python3 scripts/generate-log-keys.py
#
# Needs `cryptography` with ML-DSA support (tested with 50.0.2: pip install -r monitor/requirements.txt).
# Prints the two secret seeds, to set with `wrangler secret put`, and the
# public keys as the `log_keys` entry for monitor/known-epochs.json. Nothing
# is written to disk: keep the seeds offline (a password manager or paper)
# and clear the terminal afterwards.

import base64
import json
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_keys(ed_seed: bytes, ml_seed: bytes) -> dict:
    """The public keys the Worker derives from the two seeds (src/crypto/log-keys.ts)."""
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed).public_key().public_bytes(*RAW)
    ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(ml_seed).public_key().public_bytes(*RAW)
    return {"ed25519": base64.b64encode(ed).decode(), "ml-dsa-65": base64.b64encode(ml).decode()}


def main() -> None:
    ed_seed, ml_seed = secrets.token_bytes(32), secrets.token_bytes(32)
    b64 = lambda b: base64.b64encode(b).decode()
    print("Secrets (keep these offline; anyone with them can sign as the log):\n")
    print(f"  LOG_ED25519_SEED = {b64(ed_seed)}")
    print(f"  LOG_MLDSA65_SEED = {b64(ml_seed)}\n")
    print("Set them with:\n")
    print("  npx wrangler secret put LOG_ED25519_SEED")
    print("  npx wrangler secret put LOG_MLDSA65_SEED\n")
    print("Pin the public keys in monitor/known-epochs.json:\n")
    print('  "log_keys": ' + json.dumps(public_keys(ed_seed, ml_seed), indent=2).replace("\n", "\n  "))


if __name__ == "__main__":
    main()
