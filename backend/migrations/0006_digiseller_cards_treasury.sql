-- Digiseller two-way commerce, reloadable 3DS cards, encrypted OTP events, and AutoTreasury ledger.

CREATE TABLE IF NOT EXISTS digiseller_deliveries (
    unique_code TEXT PRIMARY KEY,
    invoice_id INTEGER NOT NULL UNIQUE,
    digiseller_product_id INTEGER NOT NULL,
    order_id TEXT NOT NULL,
    amount_usd REAL NOT NULL,
    state TEXT NOT NULL,
    delivered_payload_enc TEXT,
    error_text TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_digiseller_deliveries_order
    ON digiseller_deliveries(order_id);

CREATE TABLE IF NOT EXISTS digiseller_agent_sales (
    sale_key TEXT PRIMARY KEY,
    product_id INTEGER NOT NULL,
    order_id TEXT,
    agent_amount REAL NOT NULL,
    agent_currency TEXT NOT NULL,
    operation_date TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_digiseller_agent_sales_order
    ON digiseller_agent_sales(order_id)
    WHERE order_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS issued_cards (
    card_order_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    provider_card_id TEXT NOT NULL UNIQUE,
    balance_cents INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    last_four TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS card_events (
    event_id TEXT PRIMARY KEY,
    card_order_id TEXT NOT NULL,
    provider_card_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    otp_code_enc TEXT,
    merchant TEXT NOT NULL DEFAULT '',
    amount_cents INTEGER,
    currency TEXT NOT NULL DEFAULT 'USD',
    status TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_card_events_order_created
    ON card_events(card_order_id, created_at DESC);

CREATE TABLE IF NOT EXISTS treasury_payouts (
    payout_id TEXT PRIMARY KEY,
    target_supplier TEXT NOT NULL,
    wallet_masked TEXT NOT NULL,
    amount_usdt REAL NOT NULL,
    platega_tx_id TEXT,
    state TEXT NOT NULL,
    error_text TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_treasury_payouts_supplier_created
    ON treasury_payouts(target_supplier, created_at DESC);
