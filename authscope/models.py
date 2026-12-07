"""SQLite schema and small data models; intentionally no ORM/dependency."""
from dataclasses import dataclass

@dataclass(frozen=True)
class ToolDefinition:
    key: str
    label: str
    description: str
    docs: str

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100),
 scope_host TEXT NOT NULL,
 include_subdomains INTEGER NOT NULL DEFAULT 0,
 lab_mode INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS captures (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 filename TEXT NOT NULL,
 imported_count INTEGER NOT NULL,
 skipped_count INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS traffic (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
 host TEXT NOT NULL, scheme TEXT NOT NULL, port INTEGER, method TEXT NOT NULL,
 path TEXT NOT NULL, route TEXT NOT NULL, query_keys TEXT NOT NULL,
 request_fields TEXT NOT NULL, response_fields TEXT NOT NULL,
 auth_kind TEXT NOT NULL, request_mime TEXT NOT NULL,
 response_mime TEXT NOT NULL, status INTEGER NOT NULL, duration_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_traffic_project ON traffic(project_id);
CREATE TABLE IF NOT EXISTS jobs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 tool TEXT NOT NULL,
 target TEXT NOT NULL,
 settings_json TEXT NOT NULL,
 command_preview TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','failed','cancelled')),
 result_count INTEGER NOT NULL DEFAULT 0,
 error_text TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 started_at TEXT, finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_project ON jobs(project_id, id DESC);
CREATE TABLE IF NOT EXISTS findings (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
 project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 tool TEXT NOT NULL,
 value TEXT NOT NULL,
 title TEXT NOT NULL DEFAULT '',
 detail TEXT NOT NULL DEFAULT '',
 severity TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(job_id, tool, value)
);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id, id DESC);
CREATE TABLE IF NOT EXISTS checklist (
 project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 step_id TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'todo' CHECK(state IN ('todo','done','review')),
 evidence TEXT NOT NULL DEFAULT '',
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(project_id, step_id)
);
CREATE TABLE IF NOT EXISTS api_templates (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 label TEXT NOT NULL,
 method TEXT NOT NULL,
 url TEXT NOT NULL,
 body TEXT NOT NULL DEFAULT '',
 source TEXT NOT NULL DEFAULT 'manual',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_api_templates ON api_templates(project_id,id DESC);
CREATE TABLE IF NOT EXISTS api_test_runs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 template_id INTEGER REFERENCES api_templates(id) ON DELETE SET NULL,
 test_type TEXT NOT NULL,
 verdict TEXT NOT NULL,
 result_json TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_api_tests ON api_test_runs(project_id,id DESC);
"""
