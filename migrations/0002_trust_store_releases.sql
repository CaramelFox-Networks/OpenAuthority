CREATE TABLE IF NOT EXISTS trust_store_releases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  checkpoint_id INTEGER NOT NULL UNIQUE REFERENCES transparency_checkpoints(id),
  manifest TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  signature TEXT,
  certificate_count INTEGER NOT NULL,
  excluded TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trust_store_release_certificates (
  release_id INTEGER NOT NULL REFERENCES trust_store_releases(id),
  fingerprint_sha256 TEXT NOT NULL,
  evidence TEXT NOT NULL,
  PRIMARY KEY (release_id, fingerprint_sha256)
);
