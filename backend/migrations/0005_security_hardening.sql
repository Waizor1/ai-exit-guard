-- Security hardening migration:
-- 1. Track hashed client IP on guard_orders to cap concurrent unpaid awaiting_payment orders per IP.
-- 2. Track whether an order was created with Vectra ID Bearer auth (distinguishes authenticated
--    desktop orders from guest orders later linked in the browser via /bind-user).
-- 3. Track desired proxy protocol on internal_proxy_orders so pending recovery preserves HTTP vs SOCKS5.

ALTER TABLE guard_orders ADD COLUMN client_ip_hash TEXT;
CREATE INDEX IF NOT EXISTS idx_guard_orders_ip_state ON guard_orders(client_ip_hash, state, expires_at);

ALTER TABLE guard_orders ADD COLUMN created_with_auth INTEGER NOT NULL DEFAULT 0;
UPDATE guard_orders SET created_with_auth = 1 WHERE vectra_user_id IS NOT NULL AND state = 'fulfilled';

ALTER TABLE internal_proxy_orders ADD COLUMN protocol TEXT NOT NULL DEFAULT 'socks5';
