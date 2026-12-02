-- Standalone SQLite schema for guard-store (AI Exit Guard + Vectra Pay proxy RPC).
-- All timestamps are UTC RFC3339 strings; all money amounts are integer whole rubles or USD cents/floats.

CREATE TABLE IF NOT EXISTS fx_rates (
    pair TEXT PRIMARY KEY,
    ask_rate REAL NOT NULL,
    source TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS guard_orders (
    order_id TEXT PRIMARY KEY,
    product_id TEXT NOT NULL,           -- "proxy" | "vectra_card" | "claude_account"
    options_json TEXT NOT NULL,         -- validated normalized selection JSON
    amount_rub INTEGER NOT NULL,
    supplier_cost_usd REAL NOT NULL,
    fx_rate REAL NOT NULL,
    state TEXT NOT NULL,                -- "awaiting_payment" | "paid_pending_fulfillment" | "fulfilling" | "fulfilled" | "expired" | "needs_review" | "error"
    payment_provider TEXT,              -- "antilopay" | "platega" | "rollypay"
    provider_payment_id TEXT,
    provider_payment_url TEXT,
    customer_email TEXT,
    supplier_name TEXT,                 -- "proxy_cheap" | "cyberyozh" | "inventory" | "hybrid"
    supplier_order_id TEXT,
    inventory_item_id TEXT,
    delivered_payload_enc TEXT,         -- AES-256-GCM encrypted JSON of StorePurchased
    failure_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    paid_at TEXT,
    fulfilled_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_guard_orders_state ON guard_orders(state);
CREATE INDEX IF NOT EXISTS idx_guard_orders_provider_pid ON guard_orders(payment_provider, provider_payment_id);
CREATE INDEX IF NOT EXISTS idx_guard_orders_expires ON guard_orders(expires_at);

CREATE TABLE IF NOT EXISTS inventory_items (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,                 -- "vectra_card" | "claude_account"
    sku TEXT NOT NULL,                  -- e.g. "usd_20", "usd_100", "usd_200", "free_verified"
    status TEXT NOT NULL,               -- "available" | "reserved" | "claimed" | "disabled"
    payload_enc TEXT NOT NULL,          -- AES-256-GCM encrypted credentials JSON
    reserved_order_id TEXT,
    reserved_until TEXT,
    claimed_order_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inventory_avail ON inventory_items(kind, sku, status);
CREATE INDEX IF NOT EXISTS idx_inventory_reserved ON inventory_items(reserved_order_id);

-- Idempotency & tracking ledger for internal Vectra Pay proxy fulfillment calls (/internal/v1/proxy/orders).
CREATE TABLE IF NOT EXISTS internal_proxy_orders (
    reference TEXT PRIMARY KEY,         -- Caller idempotency key (e.g. DigitalOrder.idem_key)
    supplier_name TEXT NOT NULL,        -- "proxy_cheap" | "cyberyozh"
    supplier_order_id TEXT NOT NULL,
    country TEXT NOT NULL,
    months INTEGER NOT NULL,
    cost_usd REAL NOT NULL,
    status TEXT NOT NULL,               -- "submitting" | "pending" | "completed" | "failed" | "uncertain"
    payload_enc TEXT,                   -- AES-256-GCM encrypted ProxyCredentials JSON once active
    error_detail TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_internal_proxy_supplier_oid ON internal_proxy_orders(supplier_order_id);
