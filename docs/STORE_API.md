# AI Exit Guard & Vectra Pay Store API Contract

Base URL (AI Exit Guard): `https://api-app.vectra-pro.net/v1/guard` (overrideable via `AI_GUARD_STORE_URL` for staging).

Standalone Rust microservice: [backend/](/Users/waizor/Projects/active/tools/AIExitGuard/backend/README.md) (`guard-store`, Docker container `guard_store:33090`, SQLite WAL, AES-256-GCM at-rest encryption, live Rapira FX guard).

When the backend returns `404` / `503` or is unreachable, the app falls back to a calm «Скоро» state with disabled payment buttons. As soon as `GET /catalog` returns `200 OK` with `"available": true`, the Store activates automatically without requiring an app update.

---

## 1. Public API (AI Exit Guard `/v1/guard/*`)

### `GET /v1/guard/health`
Readiness & diagnostics probe (DB, Rapira USDT/RUB FX, live proxy country count, supplier balances, enabled payment gateways).

### `GET /v1/guard/catalog`
Returns available products, live RUB prices, and all in-stock proxy countries (up to 76 countries from Proxy-Cheap Dedicated Static Residential ISP + CyberYozh fallback, sorted with top 7 priority countries first).

```json
{
  "products": [
    {
      "id": "proxy",
      "title": "Чистый прокси",
      "subtitle": "Статический IP без скачков и банов",
      "available": true,
      "priceLabel": "от 490 ₽ / мес",
      "countries": ["Нидерланды", "Германия", "США", "Финляндия", "Великобритания", "Сингапур", "Япония", "...75+ стран"],
      "months": [1, 3]
    },
    {
      "id": "vectra_card",
      "title": "Карта Vectra Pay",
      "subtitle": "Для оплаты Claude, ChatGPT и Cursor",
      "available": true,
      "priceLabel": "от 2 280 ₽",
      "amountsUsd": [20, 100, 200]
    },
    {
      "id": "claude_account",
      "title": "Аккаунт Claude",
      "subtitle": "Верифицированный · можно сразу с IP",
      "available": true,
      "priceLabel": "от 1 490 ₽",
      "bundleLabel": "Добавить личный IP"
    }
  ]
}
```

### `POST /v1/guard/orders`
Creates an order with a high-entropy unguessable `ord_<32 hex>` token, checks live supplier balance / reserves encrypted inventory, and returns the hosted checkout URL.

Request examples (accepts both Russian country names and ISO-2 codes):
- Proxy: `{"productId": "proxy", "country": "Нидерланды", "months": 1}`
- Vectra Pay card: `{"productId": "vectra_card", "amountUsd": 20}`
- Claude account: `{"productId": "claude_account", "withProxy": true}`

Response (`201 Created`):
```json
{
  "state": "pending",
  "orderId": "ord_9f2a...",
  "paymentUrl": "https://api-app.vectra-pro.net/v1/guard/checkout/ord_9f2a..."
}
```

### `GET /v1/guard/orders/{orderId}`
Polled by AI Exit Guard (macOS & Windows) every 3 seconds. Always returns HTTP `200 OK` while pending/fulfilling/paid/expired so the desktop poller never aborts prematurely.

Response while awaiting payment or provisioning:
```json
{"state": "pending", "orderId": "ord_9f2a..."}
```

Response when fulfilled:
```json
{
  "state": "paid",
  "orderId": "ord_9f2a...",
  "item": {
    "id": "item_8c1d...",
    "kind": "proxy",
    "title": "Прокси · Нидерланды",
    "country": "Нидерланды",
    "expiresAt": "02.01.2027",
    "proxyLine": "socks5://user:pass@host:port"
  }
}
```

For `kind: "claude_account"` with `withProxy: true`, `item` includes `accountEmail`, `accountPass`, `proxyLine`, and `bindService: "Claude"` so Guard automatically binds the dedicated IP specifically to the Claude profile.

### Hosted Checkout & Webhooks
- `GET /v1/guard/checkout/{orderId}` — dark-mode checkout page with **Antilopay SBP** (primary, 0% merchant fee), **Platega**, and **RollyPay**, auto-polling, and 1-click Copy on delivery.
- `POST /v1/guard/checkout/{orderId}/pay` — initiates provider payment session.
- `POST /v1/guard/webhooks/{antilopay,platega,rollypay}` — cryptographically verified webhooks (RSA PKCS#1 v1.5 + IP allowlist for Antilopay, MerchantId/Secret for Platega, HMAC-SHA256 for RollyPay).

---

## 2. Admin Inventory API (`/v1/guard/admin/*`, `Authorization: Bearer $GUARD_ADMIN_TOKEN`)
- `POST /v1/guard/admin/inventory/cards` — load prepaid Visa cards (encrypted at rest via AES-256-GCM).
- `POST /v1/guard/admin/inventory/claude-accounts` — load verified Claude accounts (encrypted at rest).
- `GET /v1/guard/admin/inventory/summary` — counts of available/reserved/claimed stock per SKU.
- `GET /v1/guard/admin/orders` — recent orders overview (never leaks secrets).
- `POST /v1/guard/admin/orders/{orderId}/retry` — retry fulfillment for a paid `needs_review` order.

---

## 3. Vectra Pay Internal Proxy RPC (`/internal/v1/proxy/*`, `Authorization: Bearer $GUARD_INTERNAL_TOKEN`)
Consumed over the internal Docker bridge (`bloobcat_network`) by Vectra Pay (`store_api` / `store_worker`, branch `feat/store-proxy`):
- `GET /internal/v1/proxy/catalog` — 75+ countries with RU/EN/ZH names, live stock, and USD costs.
- `GET /internal/v1/proxy/balance` — live Proxy-Cheap + CyberYozh USD balances.
- `POST /internal/v1/proxy/quote` — authoritative live USD cost for `{country, months}`.
- `POST /internal/v1/proxy/orders` — idempotent on `reference` (`DigitalOrder.idem_key`) — buys proxy once and polls `PENDING → ACTIVE`.
- `GET /internal/v1/proxy/orders/{id_or_ref}` — status & credentials lookup.
