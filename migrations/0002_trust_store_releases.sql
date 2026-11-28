-- Trust store releases: the trust store as of one signed checkpoint.
-- Built by the cron job after each checkpoint (src/trust/release.ts) and
-- served by every export format. See docs/TRUST_STORE_RELEASES.md.

CREATE TABLE IF NOT EXISTS trust_store_releases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  checkpoint_id INTEGER NOT NULL UNIQUE REFERENCES transparency_checkpoints(id),
  manifest TEXT NOT NULL,           -- RFC 8785 canonical JSON (this is what is signed)
  manifest_sha256 TEXT NOT NULL,
  signature TEXT,                   -- ECDSA P-256 (IEEE P1363, base64) over manifest
  certificate_count INTEGER NOT NULL,
  excluded TEXT,                    -- JSON: active CAs left out, and why
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trust_store_release_certificates (
  release_id INTEGER NOT NULL REFERENCES trust_store_releases(id),
  fingerprint_sha256 TEXT NOT NULL,
  evidence TEXT NOT NULL,           -- canonical JSON evidence document, hashed in the manifest
  PRIMARY KEY (release_id, fingerprint_sha256)
);
