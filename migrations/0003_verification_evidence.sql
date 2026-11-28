-- Raw evidence behind each DNS / RDAP check (src/services/evidence.ts).
-- The check's log entry records the SHA-256 of `content`, so the log commits
-- to it; GET /api/evidence/<sha256> serves it.

CREATE TABLE IF NOT EXISTS verification_evidence (
  sha256 TEXT PRIMARY KEY,          -- SHA-256 of content
  ca_id INTEGER NOT NULL REFERENCES certificate_authorities(id),
  kind TEXT NOT NULL,               -- 'dns' | 'whois'
  target TEXT NOT NULL,
  captured_at TEXT NOT NULL,
  content TEXT NOT NULL             -- RFC 8785 canonical JSON evidence document
);

CREATE INDEX IF NOT EXISTS idx_evidence_ca ON verification_evidence(ca_id, captured_at);
