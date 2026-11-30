CREATE TABLE IF NOT EXISTS cron_status (
  step TEXT PRIMARY KEY,
  last_run_at TEXT NOT NULL,
  last_success_at TEXT,
  last_error TEXT,
  consecutive_failures INTEGER NOT NULL
);
