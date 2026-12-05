use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    FromRow, SqlitePool,
};
use std::str::FromStr;

#[derive(Clone)]
pub struct Db {
    pool: SqlitePool,
}

#[derive(Debug, Clone, FromRow)]
pub struct FxRateRow {
    pub pair: String,
    pub ask_rate: f64,
    pub source: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct GuardOrderRow {
    pub order_id: String,
    pub product_id: String,
    pub options_json: String,
    pub amount_rub: i64,
    pub supplier_cost_usd: f64,
    pub fx_rate: f64,
    pub state: String,
    pub payment_provider: Option<String>,
    pub provider_payment_id: Option<String>,
    pub provider_payment_url: Option<String>,
    pub customer_email: Option<String>,
    pub supplier_name: Option<String>,
    pub supplier_order_id: Option<String>,
    pub supplier_proxy_id: Option<String>,
    pub vectra_user_id: Option<i64>,
    pub inventory_item_id: Option<String>,
    pub delivered_payload_enc: Option<String>,
    pub failure_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: String,
    pub paid_at: Option<String>,
    pub fulfilled_at: Option<String>,
    #[serde(skip_serializing)]
    pub client_ip_hash: Option<String>,
    #[serde(skip_serializing)]
    pub created_with_auth: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct InventoryItemRow {
    pub id: String,
    pub kind: String,
    pub sku: String,
    pub status: String,
    pub payload_enc: String,
    pub reserved_order_id: Option<String>,
    pub reserved_until: Option<String>,
    pub claimed_order_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct InventorySummaryRow {
    pub kind: String,
    pub sku: String,
    pub available: i64,
    pub reserved: i64,
    pub claimed: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct InternalProxyOrderRow {
    pub reference: String,
    pub supplier_name: String,
    pub supplier_order_id: String,
    pub country: String,
    pub months: i64,
    pub cost_usd: f64,
    pub status: String,
    pub payload_enc: Option<String>,
    pub error_detail: Option<String>,
    pub vectra_user_id: Option<i64>,
    pub protocol: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct GuardAuthSessionRow {
    pub session_id: String,
    pub status: String,
    pub vectra_user_id: Option<i64>,
    pub display_name: Option<String>,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct GuardUserTokenRow {
    pub token_hash: String,
    pub vectra_user_id: i64,
    pub display_name: String,
    pub created_at: String,
    pub last_used_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct DiagnosticReportRow {
    pub report_id: String,
    pub platform: String,
    pub app_version: String,
    pub user_note: Option<String>,
    pub contact: Option<String>,
    pub findings_json: String,
    pub payload_json: String,
    pub payload_bytes: i64,
    pub telegram_sent: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct DiagnosticReportSummary {
    pub report_id: String,
    pub platform: String,
    pub app_version: String,
    pub user_note: Option<String>,
    pub contact: Option<String>,
    pub findings_json: String,
    pub payload_bytes: i64,
    pub telegram_sent: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct DigisellerDeliveryRow {
    pub unique_code: String,
    pub invoice_id: i64,
    pub digiseller_product_id: i64,
    pub order_id: String,
    pub amount_usd: f64,
    pub state: String,
    #[serde(skip_serializing)]
    pub delivered_payload_enc: Option<String>,
    pub error_text: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct DigisellerAgentSaleRow {
    pub sale_key: String,
    pub product_id: i64,
    pub order_id: Option<String>,
    pub agent_amount: f64,
    pub agent_currency: String,
    pub operation_date: String,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct IssuedCardRow {
    pub card_order_id: String,
    pub provider: String,
    pub provider_card_id: String,
    pub balance_cents: i64,
    pub status: String,
    pub last_four: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct CardEventRow {
    pub event_id: String,
    pub card_order_id: String,
    pub provider_card_id: String,
    pub kind: String,
    pub otp_code_enc: Option<String>,
    pub merchant: String,
    pub amount_cents: Option<i64>,
    pub currency: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct TreasuryPayoutRow {
    pub payout_id: String,
    pub provider: String,
    pub target_supplier: String,
    pub wallet_masked: String,
    pub amount_usdt: f64,
    pub fee_usdt: f64,
    pub platega_tx_id: Option<String>,
    pub state: String,
    pub error_text: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl Db {
    pub async fn connect(database_url: &str) -> Result<Self> {
        let opts = SqliteConnectOptions::from_str(database_url)
            .with_context(|| format!("invalid sqlite database_url: {database_url}"))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(10))
            .foreign_keys(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await
            .context("failed to connect to sqlite")?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .context("failed to run sqlite migrations")?;

        Ok(Self { pool })
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub async fn ping(&self) -> Result<()> {
        sqlx::query_scalar::<_, i64>("SELECT 1")
            .fetch_one(&self.pool)
            .await?;
        Ok(())
    }

    // ── FX rates ────────────────────────────────────────────────────────────

    pub async fn upsert_fx_rate(&self, pair: &str, ask_rate: f64, source: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO fx_rates (pair, ask_rate, source, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(pair) DO UPDATE SET
                ask_rate = excluded.ask_rate,
                source = excluded.source,
                updated_at = excluded.updated_at
            "#,
        )
        .bind(pair)
        .bind(ask_rate)
        .bind(source)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_fx_rate(&self, pair: &str) -> Result<Option<FxRateRow>> {
        let row = sqlx::query_as::<_, FxRateRow>(
            "SELECT pair, ask_rate, source, updated_at FROM fx_rates WHERE pair = ?",
        )
        .bind(pair)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    // ── Inventory pool (vectra_card & claude_account) ───────────────────────

    pub async fn add_inventory_item(
        &self,
        id: &str,
        kind: &str,
        sku: &str,
        payload_enc: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO inventory_items (id, kind, sku, status, payload_enc, created_at, updated_at)
            VALUES (?, ?, ?, 'available', ?, ?, ?)
            "#,
        )
        .bind(id)
        .bind(kind)
        .bind(sku)
        .bind(payload_enc)
        .bind(&now)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn inventory_summary(&self) -> Result<Vec<InventorySummaryRow>> {
        let rows = sqlx::query_as::<_, InventorySummaryRow>(
            r#"
            SELECT
                kind,
                sku,
                SUM(CASE WHEN status = 'available' THEN 1 ELSE 0 END) AS available,
                SUM(CASE WHEN status = 'reserved' THEN 1 ELSE 0 END) AS reserved,
                SUM(CASE WHEN status = 'claimed' THEN 1 ELSE 0 END) AS claimed
            FROM inventory_items
            GROUP BY kind, sku
            ORDER BY kind, sku
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn count_available_inventory(&self, kind: &str, sku: &str) -> Result<i64> {
        let cnt = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM inventory_items WHERE kind = ? AND sku = ? AND status = 'available'",
        )
        .bind(kind)
        .bind(sku)
        .fetch_one(&self.pool)
        .await?;
        Ok(cnt)
    }

    /// Atomically reserve one available inventory item for an order.
    pub async fn reserve_inventory_item(
        &self,
        kind: &str,
        sku: &str,
        order_id: &str,
        reserve_secs: i64,
    ) -> Result<Option<String>> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let until_str = (now + Duration::seconds(reserve_secs)).to_rfc3339();

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let candidate: Option<String> = sqlx::query_scalar(
            r#"
            SELECT id FROM inventory_items
            WHERE kind = ? AND sku = ? AND status = 'available'
            ORDER BY created_at ASC
            LIMIT 1
            "#,
        )
        .bind(kind)
        .bind(sku)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(item_id) = candidate else {
            tx.rollback().await?;
            return Ok(None);
        };

        let affected = sqlx::query(
            r#"
            UPDATE inventory_items
            SET status = 'reserved',
                reserved_order_id = ?,
                reserved_until = ?,
                updated_at = ?
            WHERE id = ? AND status = 'available'
            "#,
        )
        .bind(order_id)
        .bind(&until_str)
        .bind(&now_str)
        .bind(&item_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if affected == 1 {
            tx.commit().await?;
            Ok(Some(item_id))
        } else {
            tx.rollback().await?;
            Ok(None)
        }
    }

    /// Claim the reserved inventory item (or allocate a fresh available one if reservation expired)
    /// and return its encrypted payload.
    pub async fn claim_inventory_item(
        &self,
        preferred_item_id: Option<&str>,
        kind: &str,
        sku: &str,
        order_id: &str,
    ) -> Result<Option<InventoryItemRow>> {
        let now_str = Utc::now().to_rfc3339();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        // Idempotent: already claimed by this order?
        if let Some(existing) = sqlx::query_as::<_, InventoryItemRow>(
            "SELECT * FROM inventory_items WHERE claimed_order_id = ? LIMIT 1",
        )
        .bind(order_id)
        .fetch_optional(&mut *tx)
        .await?
        {
            tx.commit().await?;
            return Ok(Some(existing));
        }

        // First try the item reserved for this order.
        let target_id = if let Some(pid) = preferred_item_id {
            let found: Option<String> = sqlx::query_scalar(
                r#"
                SELECT id FROM inventory_items
                WHERE id = ? AND ((status = 'reserved' AND reserved_order_id = ?) OR status = 'available')
                "#,
            )
            .bind(pid)
            .bind(order_id)
            .fetch_optional(&mut *tx)
            .await?;
            found
        } else {
            None
        };

        let target_id = match target_id {
            Some(id) => Some(id),
            None => {
                sqlx::query_scalar::<_, String>(
                    r#"
                    SELECT id FROM inventory_items
                    WHERE kind = ? AND sku = ? AND status = 'available'
                    ORDER BY created_at ASC
                    LIMIT 1
                    "#,
                )
                .bind(kind)
                .bind(sku)
                .fetch_optional(&mut *tx)
                .await?
            }
        };

        let Some(item_id) = target_id else {
            tx.rollback().await?;
            return Ok(None);
        };

        let affected = sqlx::query(
            r#"
            UPDATE inventory_items
            SET status = 'claimed',
                claimed_order_id = ?,
                reserved_order_id = NULL,
                reserved_until = NULL,
                updated_at = ?
            WHERE id = ?
              AND ((status = 'reserved' AND reserved_order_id = ?) OR status = 'available')
            "#,
        )
        .bind(order_id)
        .bind(&now_str)
        .bind(&item_id)
        .bind(order_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if affected != 1 {
            tx.rollback().await?;
            return Ok(None);
        }

        let row = sqlx::query_as::<_, InventoryItemRow>(
            "SELECT * FROM inventory_items WHERE id = ?",
        )
        .bind(&item_id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(Some(row))
    }

    pub async fn release_expired_inventory_reservations(&self) -> Result<u64> {
        let now_str = Utc::now().to_rfc3339();
        let res = sqlx::query(
            r#"
            UPDATE inventory_items
            SET status = 'available',
                reserved_order_id = NULL,
                reserved_until = NULL,
                updated_at = ?
            WHERE status = 'reserved'
              AND reserved_until IS NOT NULL
              AND reserved_until < ?
            "#,
        )
        .bind(&now_str)
        .bind(&now_str)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn release_inventory_for_order(&self, order_id: &str) -> Result<u64> {
        let now_str = Utc::now().to_rfc3339();
        let res = sqlx::query(
            r#"
            UPDATE inventory_items
            SET status = 'available',
                reserved_order_id = NULL,
                reserved_until = NULL,
                updated_at = ?
            WHERE status = 'reserved' AND reserved_order_id = ?
            "#,
        )
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    // ── Guard orders ────────────────────────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub async fn create_guard_order(
        &self,
        order_id: &str,
        product_id: &str,
        options_json: &str,
        amount_rub: i64,
        supplier_cost_usd: f64,
        fx_rate: f64,
        inventory_item_id: Option<&str>,
        vectra_user_id: Option<i64>,
        ttl_secs: i64,
    ) -> Result<GuardOrderRow> {
        self.create_guard_order_with_ip(
            order_id,
            product_id,
            options_json,
            amount_rub,
            supplier_cost_usd,
            fx_rate,
            inventory_item_id,
            vectra_user_id,
            None,
            ttl_secs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_guard_order_with_ip(
        &self,
        order_id: &str,
        product_id: &str,
        options_json: &str,
        amount_rub: i64,
        supplier_cost_usd: f64,
        fx_rate: f64,
        inventory_item_id: Option<&str>,
        vectra_user_id: Option<i64>,
        client_ip_hash: Option<&str>,
        ttl_secs: i64,
    ) -> Result<GuardOrderRow> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let exp_str = (now + Duration::seconds(ttl_secs)).to_rfc3339();

        let created_with_auth: i64 = if vectra_user_id.is_some() { 1 } else { 0 };
        sqlx::query(
            r#"
            INSERT INTO guard_orders (
                order_id, product_id, options_json, amount_rub, supplier_cost_usd, fx_rate,
                state, inventory_item_id, vectra_user_id, client_ip_hash, created_with_auth,
                created_at, updated_at, expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'awaiting_payment', ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(order_id)
        .bind(product_id)
        .bind(options_json)
        .bind(amount_rub)
        .bind(supplier_cost_usd)
        .bind(fx_rate)
        .bind(inventory_item_id)
        .bind(vectra_user_id)
        .bind(client_ip_hash)
        .bind(created_with_auth)
        .bind(&now_str)
        .bind(&now_str)
        .bind(&exp_str)
        .execute(&self.pool)
        .await?;

        self.get_guard_order(order_id)
            .await?
            .context("created order disappeared")
    }

    pub async fn count_active_unpaid_orders_for_ip(&self, client_ip_hash: &str) -> Result<i64> {
        let now_str = Utc::now().to_rfc3339();
        let count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM guard_orders
            WHERE client_ip_hash = ?
              AND state = 'awaiting_payment'
              AND expires_at > ?
            "#,
        )
        .bind(client_ip_hash)
        .bind(&now_str)
        .fetch_one(&self.pool)
        .await?;
        Ok(count)
    }

    pub async fn get_guard_order(&self, order_id: &str) -> Result<Option<GuardOrderRow>> {
        let row = sqlx::query_as::<_, GuardOrderRow>(
            "SELECT * FROM guard_orders WHERE order_id = ?",
        )
        .bind(order_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn find_guard_order_by_provider_pid(
        &self,
        provider: &str,
        provider_payment_id: &str,
    ) -> Result<Option<GuardOrderRow>> {
        let row = sqlx::query_as::<_, GuardOrderRow>(
            "SELECT * FROM guard_orders WHERE payment_provider = ? AND provider_payment_id = ?",
        )
        .bind(provider)
        .bind(provider_payment_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Attach a provider payment session and extend `expires_at` (and any inventory reservation)
    /// to at least `now + 15m` so buyers paying via SBP/3DS aren't expired mid-checkout.
    pub async fn attach_payment_session(
        &self,
        order_id: &str,
        provider: &str,
        provider_payment_id: &str,
        payment_url: &str,
        customer_email: Option<&str>,
    ) -> Result<bool> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let min_expires = now + Duration::minutes(15);

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing_exp: Option<String> = sqlx::query_scalar(
            "SELECT expires_at FROM guard_orders WHERE order_id = ? AND state = 'awaiting_payment'",
        )
        .bind(order_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(cur_exp_str) = existing_exp else {
            tx.rollback().await?;
            return Ok(false);
        };

        let new_exp_str = DateTime::parse_from_rfc3339(&cur_exp_str)
            .map(|dt| dt.with_timezone(&Utc).max(min_expires).to_rfc3339())
            .unwrap_or_else(|_| min_expires.to_rfc3339());

        let affected = sqlx::query(
            r#"
            UPDATE guard_orders
            SET payment_provider = ?,
                provider_payment_id = ?,
                provider_payment_url = ?,
                customer_email = COALESCE(?, customer_email),
                expires_at = ?,
                updated_at = ?
            WHERE order_id = ? AND state = 'awaiting_payment'
            "#,
        )
        .bind(provider)
        .bind(provider_payment_id)
        .bind(payment_url)
        .bind(customer_email)
        .bind(&new_exp_str)
        .bind(&now_str)
        .bind(order_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if affected == 1 {
            let _ = sqlx::query(
                r#"
                UPDATE inventory_items
                SET reserved_until = ?,
                    updated_at = ?
                WHERE status = 'reserved' AND reserved_order_id = ?
                "#,
            )
            .bind(&new_exp_str)
            .bind(&now_str)
            .bind(order_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(true)
        } else {
            tx.rollback().await?;
            Ok(false)
        }
    }

    /// Atomically transition an unpaid order to `paid_pending_fulfillment`.
    /// Returns true if this call performed the transition (idempotent).
    pub async fn mark_order_paid(&self, order_id: &str) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            UPDATE guard_orders
            SET state = 'paid_pending_fulfillment',
                paid_at = COALESCE(paid_at, ?),
                updated_at = ?
            WHERE order_id = ? AND state IN ('awaiting_payment', 'expired')
            "#,
        )
        .bind(&now_str)
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    /// Atomically claim a paid order for fulfillment so only ONE worker ever buys from the supplier.
    pub async fn claim_order_for_fulfillment(&self, order_id: &str) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            UPDATE guard_orders
            SET state = 'fulfilling',
                updated_at = ?
            WHERE order_id = ? AND state = 'paid_pending_fulfillment'
            "#,
        )
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    pub async fn record_supplier_order(
        &self,
        order_id: &str,
        supplier_name: &str,
        supplier_order_id: &str,
    ) -> Result<()> {
        self.record_supplier_order_with_proxy(order_id, supplier_name, supplier_order_id, None)
            .await
    }

    pub async fn record_supplier_order_with_proxy(
        &self,
        order_id: &str,
        supplier_name: &str,
        supplier_order_id: &str,
        supplier_proxy_id: Option<&str>,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE guard_orders
            SET supplier_name = ?,
                supplier_order_id = ?,
                supplier_proxy_id = COALESCE(?, supplier_proxy_id),
                updated_at = ?
            WHERE order_id = ?
            "#,
        )
        .bind(supplier_name)
        .bind(supplier_order_id)
        .bind(supplier_proxy_id)
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Touch `updated_at` while actively polling an in-flight supplier order so stale-order
    /// crash recovery never reclaims a live fulfillment task.
    pub async fn touch_order_heartbeat(&self, order_id: &str) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE guard_orders
            SET updated_at = ?
            WHERE order_id = ? AND state = 'fulfilling'
            "#,
        )
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn mark_order_fulfilled(
        &self,
        order_id: &str,
        supplier_name: &str,
        supplier_order_id: Option<&str>,
        supplier_proxy_id: Option<&str>,
        delivered_payload_enc: &str,
    ) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            UPDATE guard_orders
            SET state = 'fulfilled',
                supplier_name = ?,
                supplier_order_id = COALESCE(?, supplier_order_id),
                supplier_proxy_id = COALESCE(?, supplier_proxy_id),
                delivered_payload_enc = ?,
                failure_reason = NULL,
                fulfilled_at = ?,
                updated_at = ?
            WHERE order_id = ? AND state = 'fulfilling'
            "#,
        )
        .bind(supplier_name)
        .bind(supplier_order_id)
        .bind(supplier_proxy_id)
        .bind(delivered_payload_enc)
        .bind(&now_str)
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    /// Update the encrypted delivered payload of an already-fulfilled order (e.g. after protocol
    /// switch) while preserving the original `fulfilled_at` timestamp.
    pub async fn update_delivered_payload(
        &self,
        order_id: &str,
        delivered_payload_enc: &str,
    ) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            UPDATE guard_orders
            SET delivered_payload_enc = ?,
                updated_at = ?
            WHERE order_id = ? AND state = 'fulfilled'
            "#,
        )
        .bind(delivered_payload_enc)
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    pub async fn mark_order_needs_review(&self, order_id: &str, reason: &str) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE guard_orders
            SET state = 'needs_review',
                failure_reason = ?,
                updated_at = ?
            WHERE order_id = ? AND state != 'fulfilled'
            "#,
        )
        .bind(reason)
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn reset_order_for_retry(&self, order_id: &str) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            UPDATE guard_orders
            SET state = 'paid_pending_fulfillment',
                failure_reason = NULL,
                updated_at = ?
            WHERE order_id = ? AND state IN ('needs_review', 'error') AND paid_at IS NOT NULL
            "#,
        )
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    /// Atomically transition an `awaiting_payment` order to `expired`.
    /// Returns `true` ONLY when this call performed the transition, and releases inventory only then.
    pub async fn mark_order_expired(&self, order_id: &str) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            UPDATE guard_orders
            SET state = 'expired',
                updated_at = ?
            WHERE order_id = ? AND state = 'awaiting_payment'
            "#,
        )
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if affected == 1 {
            self.release_inventory_for_order(order_id).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// List `awaiting_payment` orders that actually started a provider payment session, so abandoned
    /// unpaid orders without a payment session can never starve active checkout polling.
    pub async fn list_pending_payment_orders(&self, limit: i64) -> Result<Vec<GuardOrderRow>> {
        let rows = sqlx::query_as::<_, GuardOrderRow>(
            r#"
            SELECT * FROM guard_orders
            WHERE state = 'awaiting_payment'
              AND provider_payment_id IS NOT NULL
            ORDER BY updated_at ASC
            LIMIT ?
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Bulk-expire abandoned `awaiting_payment` orders without a payment session whose TTL passed.
    pub async fn expire_abandoned_unpaid_orders(&self, limit: i64) -> Result<u64> {
        let now_str = Utc::now().to_rfc3339();
        let ids: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT order_id FROM guard_orders
            WHERE state = 'awaiting_payment'
              AND provider_payment_id IS NULL
              AND expires_at <= ?
            ORDER BY expires_at ASC
            LIMIT ?
            "#,
        )
        .bind(&now_str)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut expired = 0u64;
        for oid in ids {
            if self.mark_order_expired(&oid).await? {
                expired += 1;
            }
        }
        Ok(expired)
    }

    /// List recently expired orders that have a `provider_payment_id` within a grace window
    /// (e.g. 30 minutes) to catch late SBP / bank payment confirmations.
    pub async fn list_recently_expired_payment_orders(
        &self,
        grace_secs: i64,
        limit: i64,
    ) -> Result<Vec<GuardOrderRow>> {
        let since_str = (Utc::now() - Duration::seconds(grace_secs)).to_rfc3339();
        let rows = sqlx::query_as::<_, GuardOrderRow>(
            r#"
            SELECT * FROM guard_orders
            WHERE state = 'expired'
              AND provider_payment_id IS NOT NULL
              AND expires_at >= ?
            ORDER BY updated_at ASC
            LIMIT ?
            "#,
        )
        .bind(&since_str)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_paid_unfulfilled_orders(&self, limit: i64) -> Result<Vec<GuardOrderRow>> {
        let rows = sqlx::query_as::<_, GuardOrderRow>(
            r#"
            SELECT * FROM guard_orders
            WHERE state = 'paid_pending_fulfillment'
            ORDER BY paid_at ASC
            LIMIT ?
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Recover orders stuck in `state = 'fulfilling'` longer than `stale_after_secs` (e.g. after
    /// an OOM/restart mid-fulfillment). Resets back to `paid_pending_fulfillment` up to
    /// `max_recoveries` times, or escalates to `needs_review` if attempts are exhausted.
    /// Returns `(requeued_order_ids, escalated_order_ids)`.
    pub async fn recover_stuck_fulfilling_orders(
        &self,
        stale_after_secs: i64,
        max_recoveries: u32,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let cutoff = now - Duration::seconds(stale_after_secs);

        let rows = sqlx::query_as::<_, GuardOrderRow>(
            r#"
            SELECT * FROM guard_orders
            WHERE state = 'fulfilling'
            ORDER BY updated_at ASC
            LIMIT 50
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut requeued = Vec::new();
        let mut escalated = Vec::new();

        for row in rows {
            let is_stale = DateTime::parse_from_rfc3339(&row.updated_at)
                .map(|dt| dt.with_timezone(&Utc) <= cutoff)
                .unwrap_or(false);
            if !is_stale {
                continue;
            }

            let prior_attempts = row
                .failure_reason
                .as_deref()
                .and_then(|s| s.strip_prefix("stale_recovery:"))
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(0);

            if prior_attempts >= max_recoveries {
                let affected = sqlx::query(
                    r#"
                    UPDATE guard_orders
                    SET state = 'needs_review',
                        failure_reason = ?,
                        updated_at = ?
                    WHERE order_id = ? AND state = 'fulfilling' AND updated_at = ?
                    "#,
                )
                .bind("fulfillment_stuck_after_retries")
                .bind(&now_str)
                .bind(&row.order_id)
                .bind(&row.updated_at)
                .execute(&self.pool)
                .await?
                .rows_affected();
                if affected == 1 {
                    escalated.push(row.order_id);
                }
            } else {
                let marker = format!("stale_recovery:{}", prior_attempts + 1);
                let affected = sqlx::query(
                    r#"
                    UPDATE guard_orders
                    SET state = 'paid_pending_fulfillment',
                        failure_reason = ?,
                        updated_at = ?
                    WHERE order_id = ? AND state = 'fulfilling' AND updated_at = ?
                    "#,
                )
                .bind(&marker)
                .bind(&now_str)
                .bind(&row.order_id)
                .bind(&row.updated_at)
                .execute(&self.pool)
                .await?
                .rows_affected();
                if affected == 1 {
                    requeued.push(row.order_id);
                }
            }
        }

        Ok((requeued, escalated))
    }

    pub async fn list_recent_orders(&self, limit: i64) -> Result<Vec<GuardOrderRow>> {
        let rows = sqlx::query_as::<_, GuardOrderRow>(
            "SELECT * FROM guard_orders ORDER BY created_at DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Pending proxy spend reserved by active orders (to avoid overselling supplier balance).
    /// Counts only paid/fulfilling orders and awaiting_payment orders that started checkout
    /// (`provider_payment_id IS NOT NULL`), and excludes the Claude account portion on bundles.
    pub async fn reserved_proxy_usd(&self, claude_account_cost_usd: f64) -> Result<f64> {
        let now_str = Utc::now().to_rfc3339();
        let sum: Option<f64> = sqlx::query_scalar(
            r#"
            SELECT COALESCE(SUM(
                CASE
                    WHEN product_id = 'claude_account' THEN
                        COALESCE(
                            CAST(json_extract(options_json, '$.proxy_cost_usd') AS REAL),
                            MAX(0.0, supplier_cost_usd - ?)
                        )
                    ELSE supplier_cost_usd
                END
            ), 0.0)
            FROM guard_orders
            WHERE (
                product_id IN ('proxy', 'proxy_renew')
                OR (product_id = 'claude_account' AND json_extract(options_json, '$.with_proxy') = 1)
            )
              AND (
                state IN ('paid_pending_fulfillment', 'fulfilling')
                OR (state = 'awaiting_payment' AND provider_payment_id IS NOT NULL AND expires_at > ?)
              )
            "#,
        )
        .bind(claude_account_cost_usd)
        .bind(&now_str)
        .fetch_one(&self.pool)
        .await?;
        Ok(sum.unwrap_or(0.0))
    }

    // ── Internal Vectra Pay proxy ledger (idempotency on `reference`) ───────

    pub async fn get_internal_proxy_order(
        &self,
        reference: &str,
    ) -> Result<Option<InternalProxyOrderRow>> {
        let row = sqlx::query_as::<_, InternalProxyOrderRow>(
            "SELECT * FROM internal_proxy_orders WHERE reference = ?",
        )
        .bind(reference)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn find_internal_proxy_by_supplier_oid(
        &self,
        supplier_order_id: &str,
    ) -> Result<Option<InternalProxyOrderRow>> {
        let row = sqlx::query_as::<_, InternalProxyOrderRow>(
            "SELECT * FROM internal_proxy_orders WHERE supplier_order_id = ? OR reference = ? LIMIT 1",
        )
        .bind(supplier_order_id)
        .bind(supplier_order_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Atomically insert a new `submitting` internal proxy order row. Returns `true` if inserted
    /// (caller owns submission), `false` if `reference` already exists (replay).
    pub async fn insert_internal_proxy_submitting(
        &self,
        reference: &str,
        country: &str,
        months: i64,
        cost_usd: f64,
        vectra_user_id: Option<i64>,
        protocol: &str,
    ) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            INSERT OR IGNORE INTO internal_proxy_orders (
                reference, supplier_name, supplier_order_id, country, months, cost_usd,
                status, vectra_user_id, protocol, created_at, updated_at
            )
            VALUES (?, '', '', ?, ?, ?, 'submitting', ?, ?, ?, ?)
            "#,
        )
        .bind(reference)
        .bind(country)
        .bind(months)
        .bind(cost_usd)
        .bind(vectra_user_id)
        .bind(protocol)
        .bind(&now_str)
        .bind(&now_str)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    // ── Vectra ID auth sessions, tokens, and cross-device purchase recovery ─

    pub async fn create_auth_session(&self, session_id: &str, ttl_secs: i64) -> Result<()> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let exp_str = (now + Duration::seconds(ttl_secs)).to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO guard_auth_sessions (session_id, status, created_at, expires_at)
            VALUES (?, 'pending', ?, ?)
            "#,
        )
        .bind(session_id)
        .bind(&now_str)
        .bind(&exp_str)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_auth_session(&self, session_id: &str) -> Result<Option<GuardAuthSessionRow>> {
        let row = sqlx::query_as::<_, GuardAuthSessionRow>(
            "SELECT * FROM guard_auth_sessions WHERE session_id = ?",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn approve_auth_session(
        &self,
        session_id: &str,
        vectra_user_id: i64,
        display_name: &str,
    ) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            UPDATE guard_auth_sessions
            SET status = 'approved',
                vectra_user_id = ?,
                display_name = ?
            WHERE session_id = ? AND status = 'pending' AND expires_at > ?
            "#,
        )
        .bind(vectra_user_id)
        .bind(display_name)
        .bind(session_id)
        .bind(&now_str)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    pub async fn consume_approved_auth_session(
        &self,
        session_id: &str,
    ) -> Result<Option<(i64, String)>> {
        let now_str = Utc::now().to_rfc3339();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query_as::<_, GuardAuthSessionRow>(
            "SELECT * FROM guard_auth_sessions WHERE session_id = ? AND status = 'approved' AND expires_at > ?",
        )
        .bind(session_id)
        .bind(&now_str)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(sess) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        if is_expired_iso(&sess.expires_at) {
            tx.rollback().await?;
            return Ok(None);
        }
        let affected = sqlx::query(
            "UPDATE guard_auth_sessions SET status = 'consumed' WHERE session_id = ? AND status = 'approved' AND expires_at > ?",
        )
        .bind(session_id)
        .bind(&now_str)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if affected != 1 {
            tx.rollback().await?;
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some((
            sess.vectra_user_id.unwrap_or(0),
            sess.display_name.unwrap_or_default(),
        )))
    }

    pub async fn prune_guard_auth_sessions(&self) -> Result<u64> {
        let now_str = Utc::now().to_rfc3339();
        let res = sqlx::query(
            r#"
            DELETE FROM guard_auth_sessions
            WHERE status IN ('consumed', 'expired')
               OR expires_at <= ?
            "#,
        )
        .bind(&now_str)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn create_user_token(
        &self,
        token_hash: &str,
        vectra_user_id: i64,
        display_name: &str,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO guard_user_tokens (token_hash, vectra_user_id, display_name, created_at, last_used_at)
            VALUES (?, ?, ?, ?, ?)
            "#,
        )
        .bind(token_hash)
        .bind(vectra_user_id)
        .bind(display_name)
        .bind(&now_str)
        .bind(&now_str)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn resolve_user_token(&self, token_hash: &str) -> Result<Option<GuardUserTokenRow>> {
        let row = sqlx::query_as::<_, GuardUserTokenRow>(
            "SELECT * FROM guard_user_tokens WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(ref token_row) = row {
            let now = Utc::now();
            let should_touch = DateTime::parse_from_rfc3339(&token_row.last_used_at)
                .map(|dt| (now - dt.with_timezone(&Utc)) >= Duration::minutes(5))
                .unwrap_or(true);
            if should_touch {
                let now_str = now.to_rfc3339();
                let _ = sqlx::query(
                    "UPDATE guard_user_tokens SET last_used_at = ? WHERE token_hash = ?",
                )
                .bind(&now_str)
                .bind(token_hash)
                .execute(&self.pool)
                .await;
            }
        }
        Ok(row)
    }

    pub async fn revoke_user_token(&self, token_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM guard_user_tokens WHERE token_hash = ?")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn bind_order_to_user(&self, order_id: &str, vectra_user_id: i64) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            UPDATE guard_orders
            SET vectra_user_id = ?, updated_at = ?
            WHERE order_id = ? AND vectra_user_id IS NULL
            "#,
        )
        .bind(vectra_user_id)
        .bind(&now_str)
        .bind(order_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    pub async fn list_fulfilled_guard_orders_for_user(
        &self,
        vectra_user_id: i64,
    ) -> Result<Vec<GuardOrderRow>> {
        let rows = sqlx::query_as::<_, GuardOrderRow>(
            r#"
            SELECT * FROM guard_orders
            WHERE vectra_user_id = ? AND state = 'fulfilled'
            ORDER BY COALESCE(fulfilled_at, updated_at) DESC
            LIMIT 200
            "#,
        )
        .bind(vectra_user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_completed_internal_proxies_for_user(
        &self,
        vectra_user_id: i64,
    ) -> Result<Vec<InternalProxyOrderRow>> {
        let rows = sqlx::query_as::<_, InternalProxyOrderRow>(
            r#"
            SELECT * FROM internal_proxy_orders
            WHERE vectra_user_id = ? AND status = 'completed' AND payload_enc IS NOT NULL
            ORDER BY updated_at DESC
            LIMIT 200
            "#,
        )
        .bind(vectra_user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_internal_proxy_order(
        &self,
        reference: &str,
        supplier_name: &str,
        supplier_order_id: &str,
        cost_usd: f64,
        status: &str,
        payload_enc: Option<&str>,
        error_detail: Option<&str>,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE internal_proxy_orders
            SET supplier_name = ?,
                supplier_order_id = ?,
                cost_usd = ?,
                status = ?,
                payload_enc = COALESCE(?, payload_enc),
                error_detail = ?,
                updated_at = ?
            WHERE reference = ?
            "#,
        )
        .bind(supplier_name)
        .bind(supplier_order_id)
        .bind(cost_usd)
        .bind(status)
        .bind(payload_enc)
        .bind(error_detail)
        .bind(&now_str)
        .bind(reference)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ── Diagnostic bug reports ──────────────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_diagnostic_report(
        &self,
        report_id: &str,
        platform: &str,
        app_version: &str,
        user_note: Option<&str>,
        contact: Option<&str>,
        findings_json: &str,
        payload_json: &str,
        client_ip_hash: Option<&str>,
    ) -> Result<String> {
        let now_str = Utc::now().to_rfc3339();
        let payload_bytes = payload_json.len() as i64;
        sqlx::query(
            r#"
            INSERT INTO diagnostic_reports (
                report_id, platform, app_version, user_note, contact,
                findings_json, payload_json, payload_bytes, client_ip_hash,
                telegram_sent, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            "#,
        )
        .bind(report_id)
        .bind(platform)
        .bind(app_version)
        .bind(user_note)
        .bind(contact)
        .bind(findings_json)
        .bind(payload_json)
        .bind(payload_bytes)
        .bind(client_ip_hash)
        .bind(&now_str)
        .execute(&self.pool)
        .await?;
        Ok(now_str)
    }

    pub async fn mark_diagnostic_telegram_sent(&self, report_id: &str) -> Result<()> {
        sqlx::query("UPDATE diagnostic_reports SET telegram_sent = 1 WHERE report_id = ?")
            .bind(report_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn count_recent_diagnostics_by_ip_hash(
        &self,
        ip_hash: &str,
        window_secs: i64,
    ) -> Result<i64> {
        let since = (Utc::now() - Duration::seconds(window_secs)).to_rfc3339();
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM diagnostic_reports WHERE client_ip_hash = ? AND created_at >= ?",
        )
        .bind(ip_hash)
        .bind(&since)
        .fetch_one(&self.pool)
        .await?;
        Ok(count)
    }

    pub async fn list_recent_diagnostics(&self, limit: i64) -> Result<Vec<DiagnosticReportSummary>> {
        let rows = sqlx::query_as::<_, DiagnosticReportSummary>(
            r#"
            SELECT report_id, platform, app_version, user_note, contact,
                   findings_json, payload_bytes, telegram_sent, created_at
            FROM diagnostic_reports
            ORDER BY created_at DESC
            LIMIT ?
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn get_diagnostic_report(
        &self,
        report_id: &str,
    ) -> Result<Option<DiagnosticReportRow>> {
        let row = sqlx::query_as::<_, DiagnosticReportRow>(
            r#"
            SELECT report_id, platform, app_version, user_note, contact,
                   findings_json, payload_json, payload_bytes, telegram_sent, created_at
            FROM diagnostic_reports
            WHERE report_id = ?
            "#,
        )
        .bind(report_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    // ── Digiseller outbound auto-delivery & partner sales ────────────────────

    pub async fn get_digiseller_delivery(
        &self,
        unique_code: &str,
    ) -> Result<Option<DigisellerDeliveryRow>> {
        let row = sqlx::query_as::<_, DigisellerDeliveryRow>(
            "SELECT * FROM digiseller_deliveries WHERE unique_code = ?",
        )
        .bind(unique_code)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Atomically claim a Digiseller unique_code for delivery (re-claimable if previous attempt failed).
    pub async fn claim_digiseller_delivery(
        &self,
        unique_code: &str,
        invoice_id: i64,
        digiseller_product_id: i64,
        order_id: &str,
        amount_usd: f64,
    ) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing = sqlx::query_as::<_, DigisellerDeliveryRow>(
            "SELECT * FROM digiseller_deliveries WHERE unique_code = ? OR invoice_id = ? LIMIT 1",
        )
        .bind(unique_code)
        .bind(invoice_id)
        .fetch_optional(&mut *tx)
        .await?;

        match existing {
            Some(row) if row.state == "fulfilled" || row.state == "fulfilling" => {
                tx.rollback().await?;
                Ok(false)
            }
            Some(_) => {
                let affected = sqlx::query(
                    r#"
                    UPDATE digiseller_deliveries
                    SET state = 'fulfilling',
                        error_text = NULL,
                        updated_at = ?
                    WHERE unique_code = ? AND state = 'failed'
                    "#,
                )
                .bind(&now_str)
                .bind(unique_code)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                tx.commit().await?;
                Ok(affected == 1)
            }
            None => {
                sqlx::query(
                    r#"
                    INSERT INTO digiseller_deliveries (
                        unique_code, invoice_id, digiseller_product_id, order_id,
                        amount_usd, state, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, 'fulfilling', ?, ?)
                    "#,
                )
                .bind(unique_code)
                .bind(invoice_id)
                .bind(digiseller_product_id)
                .bind(order_id)
                .bind(amount_usd)
                .bind(&now_str)
                .bind(&now_str)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(true)
            }
        }
    }

    pub async fn mark_digiseller_delivery_fulfilled(
        &self,
        unique_code: &str,
        delivered_payload_enc: &str,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE digiseller_deliveries
            SET state = 'fulfilled',
                delivered_payload_enc = ?,
                error_text = NULL,
                updated_at = ?
            WHERE unique_code = ?
            "#,
        )
        .bind(delivered_payload_enc)
        .bind(&now_str)
        .bind(unique_code)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn mark_digiseller_delivery_failed(
        &self,
        unique_code: &str,
        error_text: &str,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE digiseller_deliveries
            SET state = 'failed',
                error_text = ?,
                updated_at = ?
            WHERE unique_code = ? AND state != 'fulfilled'
            "#,
        )
        .bind(error_text)
        .bind(&now_str)
        .bind(unique_code)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Insert an already-fulfilled `guard_orders` record (e.g. from external Digiseller purchase).
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_fulfilled_guard_order(
        &self,
        order_id: &str,
        product_id: &str,
        options_json: &str,
        amount_rub: i64,
        supplier_cost_usd: f64,
        fx_rate: f64,
        payment_provider: &str,
        provider_payment_id: &str,
        supplier_name: &str,
        supplier_order_id: Option<&str>,
        supplier_proxy_id: Option<&str>,
        delivered_payload_enc: &str,
        vectra_user_id: Option<i64>,
    ) -> Result<()> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let exp_str = (now + Duration::hours(1)).to_rfc3339();
        sqlx::query(
            r#"
            INSERT OR IGNORE INTO guard_orders (
                order_id, product_id, options_json, amount_rub, supplier_cost_usd, fx_rate,
                state, payment_provider, provider_payment_id, supplier_name,
                supplier_order_id, supplier_proxy_id, vectra_user_id,
                delivered_payload_enc, created_with_auth,
                created_at, updated_at, expires_at, paid_at, fulfilled_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'fulfilled', ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(order_id)
        .bind(product_id)
        .bind(options_json)
        .bind(amount_rub)
        .bind(supplier_cost_usd)
        .bind(fx_rate)
        .bind(payment_provider)
        .bind(provider_payment_id)
        .bind(supplier_name)
        .bind(supplier_order_id)
        .bind(supplier_proxy_id)
        .bind(vectra_user_id)
        .bind(delivered_payload_enc)
        .bind(&now_str)
        .bind(&now_str)
        .bind(&exp_str)
        .bind(&now_str)
        .bind(&now_str)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn record_digiseller_agent_sale(
        &self,
        sale_key: &str,
        product_id: i64,
        order_id: Option<&str>,
        agent_amount: f64,
        agent_currency: &str,
        operation_date: &str,
    ) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            INSERT OR IGNORE INTO digiseller_agent_sales (
                sale_key, product_id, order_id, agent_amount, agent_currency, operation_date, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(sale_key)
        .bind(product_id)
        .bind(order_id)
        .bind(agent_amount)
        .bind(agent_currency)
        .bind(operation_date)
        .bind(&now_str)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    // ── Reloadable 3DS cards & OTP events ────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_issued_card(
        &self,
        card_order_id: &str,
        provider: &str,
        provider_card_id: &str,
        balance_cents: i64,
        status: &str,
        last_four: &str,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO issued_cards (
                card_order_id, provider, provider_card_id, balance_cents, status, last_four, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(card_order_id) DO UPDATE SET
                balance_cents = excluded.balance_cents,
                status = excluded.status,
                updated_at = excluded.updated_at
            "#,
        )
        .bind(card_order_id)
        .bind(provider)
        .bind(provider_card_id)
        .bind(balance_cents)
        .bind(status)
        .bind(last_four)
        .bind(&now_str)
        .bind(&now_str)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_issued_card_by_order(
        &self,
        card_order_id: &str,
    ) -> Result<Option<IssuedCardRow>> {
        let row = sqlx::query_as::<_, IssuedCardRow>(
            "SELECT * FROM issued_cards WHERE card_order_id = ?",
        )
        .bind(card_order_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn get_issued_card_by_provider_id(
        &self,
        provider_card_id: &str,
    ) -> Result<Option<IssuedCardRow>> {
        let row = sqlx::query_as::<_, IssuedCardRow>(
            "SELECT * FROM issued_cards WHERE provider_card_id = ?",
        )
        .bind(provider_card_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn increment_issued_card_balance(
        &self,
        card_order_id: &str,
        delta_cents: i64,
    ) -> Result<Option<IssuedCardRow>> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE issued_cards
            SET balance_cents = MAX(0, balance_cents + ?),
                updated_at = ?
            WHERE card_order_id = ?
            "#,
        )
        .bind(delta_cents)
        .bind(&now_str)
        .bind(card_order_id)
        .execute(&self.pool)
        .await?;
        self.get_issued_card_by_order(card_order_id).await
    }

    pub async fn set_issued_card_balance_and_status(
        &self,
        provider_card_id: &str,
        balance_cents: Option<i64>,
        status: Option<&str>,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE issued_cards
            SET balance_cents = COALESCE(?, balance_cents),
                status = COALESCE(?, status),
                updated_at = ?
            WHERE provider_card_id = ?
            "#,
        )
        .bind(balance_cents)
        .bind(status)
        .bind(&now_str)
        .bind(provider_card_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_card_event(
        &self,
        event_id: &str,
        card_order_id: &str,
        provider_card_id: &str,
        kind: &str,
        otp_code_enc: Option<&str>,
        merchant: &str,
        amount_cents: Option<i64>,
        currency: &str,
        status: &str,
    ) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            r#"
            INSERT OR IGNORE INTO card_events (
                event_id, card_order_id, provider_card_id, kind, otp_code_enc,
                merchant, amount_cents, currency, status, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(event_id)
        .bind(card_order_id)
        .bind(provider_card_id)
        .bind(kind)
        .bind(otp_code_enc)
        .bind(merchant)
        .bind(amount_cents)
        .bind(currency)
        .bind(status)
        .bind(&now_str)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected == 1)
    }

    pub async fn list_card_events_for_order(
        &self,
        card_order_id: &str,
        limit: i64,
    ) -> Result<Vec<CardEventRow>> {
        let rows = sqlx::query_as::<_, CardEventRow>(
            r#"
            SELECT * FROM card_events
            WHERE card_order_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            "#,
        )
        .bind(card_order_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Pending USD reserved on Buvei or DarkStore in-flight orders to prevent overselling.
    pub async fn reserved_supplier_usd(&self, product_ids: &[&str]) -> Result<f64> {
        if product_ids.is_empty() {
            return Ok(0.0);
        }
        let now_str = Utc::now().to_rfc3339();
        let placeholders = vec!["?"; product_ids.len()].join(", ");
        let query_str = format!(
            r#"
            SELECT COALESCE(SUM(supplier_cost_usd), 0.0)
            FROM guard_orders
            WHERE product_id IN ({placeholders})
              AND (payment_provider IS NULL OR payment_provider != 'digiseller_partner')
              AND (
                state IN ('paid_pending_fulfillment', 'fulfilling')
                OR (state = 'awaiting_payment' AND provider_payment_id IS NOT NULL AND expires_at > ?)
              )
            "#
        );
        let mut q = sqlx::query_scalar::<_, Option<f64>>(&query_str);
        for pid in product_ids {
            q = q.bind(*pid);
        }
        let sum = q.bind(&now_str).fetch_one(&self.pool).await?;
        Ok(sum.unwrap_or(0.0))
    }

    // ── AutoTreasury payouts ─────────────────────────────────────────────────

    pub async fn insert_treasury_payout(
        &self,
        payout_id: &str,
        provider: &str,
        target_supplier: &str,
        wallet_masked: &str,
        amount_usdt: f64,
        fee_usdt: f64,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO treasury_payouts (
                payout_id, provider, target_supplier, wallet_masked, amount_usdt, fee_usdt, state, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'initiated', ?, ?)
            "#,
        )
        .bind(payout_id)
        .bind(provider)
        .bind(target_supplier)
        .bind(wallet_masked)
        .bind(amount_usdt)
        .bind(fee_usdt)
        .bind(&now_str)
        .bind(&now_str)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_treasury_payout_state(
        &self,
        payout_id: &str,
        state: &str,
        external_tx_id: Option<&str>,
        fee_usdt: Option<f64>,
        error_text: Option<&str>,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE treasury_payouts
            SET state = ?,
                platega_tx_id = COALESCE(?, platega_tx_id),
                fee_usdt = COALESCE(?, fee_usdt),
                error_text = ?,
                updated_at = ?
            WHERE payout_id = ?
            "#,
        )
        .bind(state)
        .bind(external_tx_id)
        .bind(fee_usdt)
        .bind(error_text)
        .bind(&now_str)
        .bind(payout_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn sum_treasury_payouts_since(&self, since_iso: &str) -> Result<f64> {
        let sum: Option<f64> = sqlx::query_scalar(
            r#"
            SELECT COALESCE(SUM(amount_usdt), 0.0)
            FROM treasury_payouts
            WHERE state IN ('initiated', 'succeeded') AND created_at >= ?
            "#,
        )
        .bind(since_iso)
        .fetch_one(&self.pool)
        .await?;
        Ok(sum.unwrap_or(0.0))
    }

    pub async fn latest_treasury_payout_for_supplier(
        &self,
        target_supplier: &str,
    ) -> Result<Option<TreasuryPayoutRow>> {
        let row = sqlx::query_as::<_, TreasuryPayoutRow>(
            r#"
            SELECT * FROM treasury_payouts
            WHERE target_supplier = ? AND state IN ('initiated', 'succeeded')
            ORDER BY created_at DESC
            LIMIT 1
            "#,
        )
        .bind(target_supplier)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_recent_treasury_payouts(&self, limit: i64) -> Result<Vec<TreasuryPayoutRow>> {
        let rows = sqlx::query_as::<_, TreasuryPayoutRow>(
            "SELECT * FROM treasury_payouts ORDER BY created_at DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }
}

pub fn is_expired_iso(expires_at: &str) -> bool {
    DateTime::parse_from_rfc3339(expires_at)
        .map(|dt| dt.with_timezone(&Utc) <= Utc::now())
        .unwrap_or(false)
}
