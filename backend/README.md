# guard-store (Rust)

Standalone Rust microservice container (`axum` + `tokio` + `sqlx` SQLite WAL + `reqwest` + `aes-gcm` + `rsa`) powering:

1. **AI Exit Guard Store API** (`/v1/guard/*`) — Dedicated Static ISP Proxies (76 countries via Proxy-Cheap + CyberYozh fallback), Prepaid Vectra Pay Cards (`$20/$100/$200`), and Verified Claude Accounts (+ optional personal IP bound to `Claude`).
2. **Hosted Checkout** (`/v1/guard/checkout/{orderId}`) — Antilopay SBP (0% merchant fee), Platega, and RollyPay with webhooks + authoritative status polling.
3. **Vectra Pay Internal Proxy RPC** (`/internal/v1/proxy/*`) — idempotent supplier facade consumed by Vectra Pay (`store_api` / `store_worker`) so `pay.vectra-pro.net` can sell all 76 countries natively without duplicating supplier code in Python.

## Quick Start (Local)

```bash
cp .env.example .env
# Fill GUARD_PAYLOAD_SECRET, PROXY_CHEAP_API_KEY, PROXY_CHEAP_API_SECRET
cargo run
```

## Docker Deployment on `api-app`

```bash
cp .env.example .env
# Edit .env with prod secrets (Antilopay/Platega/Proxy-Cheap/CyberYozh)
docker compose up -d --build
curl -s http://127.0.0.1:33090/v1/guard/health
```

Then add `Caddyfile.snippet` inside `api-app.vectra-pro.net` in `Vectra_Backend/caddy/Caddyfile` and reload Caddy.

## Loading Card / Claude Account Inventory

```bash
curl -X POST http://127.0.0.1:33090/v1/guard/admin/inventory/cards \
  -H "Authorization: Bearer $GUARD_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "items": [{
      "card_number": "4815000011119042",
      "card_exp": "09/29",
      "card_cvc": "419",
      "billing_address": "131 Continental Dr, Newark, DE 19713",
      "amount_usd": 20
    }]
  }'
```

Inventory items are encrypted at rest with AES-256-GCM (`GUARD_PAYLOAD_SECRET`) and immediately toggle `"available": true` on `GET /v1/guard/catalog`.
