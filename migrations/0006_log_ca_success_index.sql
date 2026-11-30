CREATE INDEX IF NOT EXISTS idx_log_ca_success ON verification_log(ca_id, success, check_type, checked_at);
