-- Track supplier-assigned proxy asset ID (e.g. Proxy-Cheap proxy ID) to support
-- extending the exact same static IP without issuing a new address.
ALTER TABLE guard_orders ADD COLUMN supplier_proxy_id TEXT;
