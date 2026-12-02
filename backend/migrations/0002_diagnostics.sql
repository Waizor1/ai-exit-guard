-- Diagnostic bug reports submitted from AI Exit Guard (Windows / macOS).
-- Stores strictly sanitized system & routing telemetry (no proxy credentials or traffic).

CREATE TABLE IF NOT EXISTS diagnostic_reports (
    report_id TEXT PRIMARY KEY,          -- e.g. "DBG-7F3A2C"
    platform TEXT NOT NULL,              -- "windows" | "darwin" | "linux" | "unknown"
    app_version TEXT NOT NULL,
    user_note TEXT,
    contact TEXT,
    findings_json TEXT NOT NULL,         -- JSON array of heuristic finding strings
    payload_json TEXT NOT NULL,          -- Full sanitized diagnostic JSON
    payload_bytes INTEGER NOT NULL,
    client_ip_hash TEXT,                 -- SHA-256 prefix for rate limiting only
    telegram_sent INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_diag_created_at ON diagnostic_reports(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_diag_ip_created ON diagnostic_reports(client_ip_hash, created_at DESC);
