-- MTP Sentinel AI — expansion: document store + richer project/job/report/authz columns.
-- The Worker also creates sentinel_docs lazily, so it works before this migration runs.
CREATE TABLE IF NOT EXISTS sentinel_docs (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT DEFAULT (datetime('now'))
);

ALTER TABLE projects ADD COLUMN description TEXT;
ALTER TABLE projects ADD COLUMN updated_at TEXT DEFAULT (datetime('now'));
ALTER TABLE project_files ADD COLUMN name TEXT;
ALTER TABLE project_files ADD COLUMN telegram_file_id TEXT;
ALTER TABLE project_files ADD COLUMN storage TEXT;
ALTER TABLE jobs ADD COLUMN project_id TEXT;
ALTER TABLE jobs ADD COLUMN progress INTEGER DEFAULT 0;
ALTER TABLE jobs ADD COLUMN error TEXT;
ALTER TABLE jobs ADD COLUMN report_id TEXT;
ALTER TABLE jobs ADD COLUMN chat_id INTEGER;
ALTER TABLE reports ADD COLUMN owner_telegram_id INTEGER;
ALTER TABLE reports ADD COLUMN kind TEXT;
ALTER TABLE reports ADD COLUMN title TEXT;
ALTER TABLE reports ADD COLUMN project_id TEXT;
ALTER TABLE scan_authorizations ADD COLUMN owner_telegram_id INTEGER;
ALTER TABLE scan_authorizations ADD COLUMN tool TEXT;
ALTER TABLE scan_authorizations ADD COLUMN target TEXT;
ALTER TABLE scan_authorizations ADD COLUMN status TEXT DEFAULT 'pending';
ALTER TABLE scan_authorizations ADD COLUMN expires_at TEXT;
ALTER TABLE scan_authorizations ADD COLUMN job_id TEXT;
ALTER TABLE api_usage ADD COLUMN kind TEXT;
ALTER TABLE api_usage ADD COLUMN detail TEXT;
ALTER TABLE users ADD COLUMN last_seen TEXT;

CREATE INDEX IF NOT EXISTS idx_files_project ON project_files(project_id, created_at);
CREATE INDEX IF NOT EXISTS idx_reports_owner ON reports(owner_telegram_id, created_at);
CREATE INDEX IF NOT EXISTS idx_authz_owner ON scan_authorizations(owner_telegram_id, created_at);
CREATE INDEX IF NOT EXISTS idx_usage_user ON api_usage(telegram_id, created_at);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, created_at);
