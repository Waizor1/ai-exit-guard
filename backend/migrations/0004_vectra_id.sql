-- Vectra ID account linking for cross-device purchase sync and reinstall recovery.
ALTER TABLE guard_orders ADD COLUMN vectra_user_id INTEGER;
ALTER TABLE internal_proxy_orders ADD COLUMN vectra_user_id INTEGER;

CREATE INDEX IF NOT EXISTS idx_guard_orders_vectra_user ON guard_orders(vectra_user_id);
CREATE INDEX IF NOT EXISTS idx_internal_proxy_vectra_user ON internal_proxy_orders(vectra_user_id);

CREATE TABLE IF NOT EXISTS guard_auth_sessions (
    session_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,               -- "pending" | "approved" | "consumed" | "expired"
    vectra_user_id INTEGER,
    display_name TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS guard_user_tokens (
    token_hash TEXT PRIMARY KEY,        -- SHA-256 hex of raw grd_* bearer token
    vectra_user_id INTEGER NOT NULL,
    display_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_guard_user_tokens_uid ON guard_user_tokens(vectra_user_id);
