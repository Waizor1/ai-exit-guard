ALTER TABLE treasury_payouts ADD COLUMN provider TEXT NOT NULL DEFAULT 'platega';
ALTER TABLE treasury_payouts ADD COLUMN fee_usdt REAL NOT NULL DEFAULT 0.0;
