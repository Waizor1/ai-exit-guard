use crate::config::Config;
use crate::countries;
use crate::crypto::{generate_token_id, PayloadCipher};
use crate::db::{Db, GuardOrderRow};
use crate::payments::{
    validate_payment_amount_and_currency, NormalizedPaymentStatus, PaymentGateways,
};
use crate::ratelimit::{BoundedCooldown, BoundedRateLimiter};
use crate::suppliers::buvei::{self, BuveiClient};
use crate::suppliers::darkstore::DarkStoreClient;
use crate::suppliers::digiseller::DigisellerClient;
use crate::suppliers::inventory::InventoryPool;
use crate::suppliers::ProxySuppliers;
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tracing::{error, info, warn};

/// Exact wire contract expected by AI Exit Guard (`store.go` / `Store.swift` / `Guard.cs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorePurchased {
    pub id: String,
    pub kind: String, // "proxy" | "vectra_card" | "claude_account"
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(rename = "expiresAt", skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(rename = "proxyLine", skip_serializing_if = "Option::is_none")]
    pub proxy_line: Option<String>,
    #[serde(rename = "cardNumber", skip_serializing_if = "Option::is_none")]
    pub card_number: Option<String>,
    #[serde(rename = "cardExp", skip_serializing_if = "Option::is_none")]
    pub card_exp: Option<String>,
    #[serde(rename = "cardCvc", skip_serializing_if = "Option::is_none")]
    pub card_cvc: Option<String>,
    #[serde(rename = "billingAddress", skip_serializing_if = "Option::is_none")]
    pub billing_address: Option<String>,
    #[serde(rename = "amountUsd", skip_serializing_if = "Option::is_none")]
    pub amount_usd: Option<i32>,
    #[serde(rename = "accountEmail", skip_serializing_if = "Option::is_none")]
    pub account_email: Option<String>,
    #[serde(rename = "accountPass", skip_serializing_if = "Option::is_none")]
    pub account_pass: Option<String>,
    #[serde(rename = "bindService", skip_serializing_if = "Option::is_none")]
    pub bind_service: Option<String>,
    #[serde(rename = "orderId", default, skip_serializing_if = "Option::is_none")]
    pub order_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reloadable: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NormalizedOrderOptions {
    #[serde(default)]
    pub country_iso2: Option<String>,
    #[serde(default)]
    pub months: Option<u32>,
    #[serde(default)]
    pub amount_usd: Option<i32>,
    #[serde(default)]
    pub with_proxy: bool,
    #[serde(default)]
    pub preferred_supplier: Option<String>,
    #[serde(default)]
    pub renew_order_id: Option<String>,
    #[serde(default)]
    pub renew_proxy_id: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(rename = "bindService", alias = "bind_service", default, skip_serializing_if = "Option::is_none")]
    pub bind_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digiseller_product_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digiseller_id_po: Option<i64>,
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Config,
    pub db: Db,
    pub http: reqwest::Client,
    pub cipher: PayloadCipher,
    pub fx: crate::fx::FxService,
    pub suppliers: ProxySuppliers,
    pub digiseller: Option<DigisellerClient>,
    pub darkstore: Option<DarkStoreClient>,
    pub buvei: Option<BuveiClient>,
    pub inventory: InventoryPool,
    pub payments: PaymentGateways,
    pub order_rate_limiter: BoundedRateLimiter,
    pub auth_rate_limiter: BoundedRateLimiter,
    pub diag_rate_limiter: BoundedRateLimiter,
    pub payment_poll_cooldown: BoundedCooldown,
}

impl AppState {
    /// Send a best-effort Telegram alert to the operator chat (never fails the caller).
    pub async fn notify_admin(&self, text: &str) {
        let (Some(token), Some(chat_id)) = (
            self.cfg.telegram_bot_token.as_deref(),
            self.cfg.telegram_admin_chat_id.as_deref(),
        ) else {
            return;
        };
        let base = self.cfg.telegram_api_base.trim_end_matches('/');
        let url = format!("{base}/bot{token}/sendMessage");
        let res = self
            .http
            .post(&url)
            .timeout(std::time::Duration::from_secs(6))
            .json(&serde_json::json!({
                "chat_id": chat_id,
                "text": text,
                "disable_web_page_preview": true
            }))
            .send()
            .await;
        if let Err(e) = res {
            warn!(error = %e.without_url(), "failed to send Telegram admin alert");
        }
    }

    /// Send a best-effort Telegram document (JSON diagnostic report) with caption to the operator chat.
    /// Returns true if Telegram accepted the upload.
    pub async fn notify_admin_document(
        &self,
        filename: &str,
        content: &[u8],
        caption: &str,
    ) -> bool {
        let (Some(token), Some(chat_id)) = (
            self.cfg.telegram_bot_token.as_deref(),
            self.cfg.telegram_admin_chat_id.as_deref(),
        ) else {
            return false;
        };
        let boundary = format!("----GuardDiag{}", uuid::Uuid::new_v4().simple());
        let safe_name: String = filename
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let safe_name = if safe_name.is_empty() {
            "report.json".to_string()
        } else {
            safe_name
        };
        // Telegram caption limit is 1024 UTF-16 code units; keep a conservative UTF-8 char cap.
        let short_caption: String = caption.chars().take(950).collect();

        let mut body = Vec::with_capacity(content.len() + 512);
        let push_field = |buf: &mut Vec<u8>, name: &str, val: &str| {
            buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            buf.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
            buf.extend_from_slice(val.as_bytes());
            buf.extend_from_slice(b"\r\n");
        };
        push_field(&mut body, "chat_id", chat_id);
        push_field(&mut body, "caption", &short_caption);
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"document\"; filename=\"{safe_name}\"\r\nContent-Type: application/json\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(content);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let base = self.cfg.telegram_api_base.trim_end_matches('/');
        let url = format!("{base}/bot{token}/sendDocument");
        match self
            .http
            .post(&url)
            .timeout(std::time::Duration::from_secs(6))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => true,
            Ok(resp) => {
                warn!(status = %resp.status(), "Telegram sendDocument returned non-success");
                self.notify_admin(&short_caption).await;
                false
            }
            Err(e) => {
                warn!(error = %e.without_url(), "failed to send Telegram diagnostic document");
                false
            }
        }
    }

    /// Check provider payment status for an `awaiting_payment` (or recently expired) order and
    /// trigger fulfillment if paid. Throttled per `order_id` for client-driven HTTP polls.
    pub async fn poll_payment_and_maybe_fulfill(&self, order: &GuardOrderRow) -> Result<GuardOrderRow> {
        self.poll_payment_and_maybe_fulfill_inner(order, true).await
    }

    /// Unthrottled payment status check used by the background reconciler loop.
    pub async fn poll_payment_and_maybe_fulfill_unthrottled(
        &self,
        order: &GuardOrderRow,
    ) -> Result<GuardOrderRow> {
        self.poll_payment_and_maybe_fulfill_inner(order, false).await
    }

    async fn poll_payment_and_maybe_fulfill_inner(
        &self,
        order: &GuardOrderRow,
        enforce_cooldown: bool,
    ) -> Result<GuardOrderRow> {
        if order.state != "awaiting_payment" && order.state != "expired" {
            return Ok(order.clone());
        }
        let (Some(provider), Some(pid)) = (
            order.payment_provider.as_deref(),
            order.provider_payment_id.as_deref(),
        ) else {
            return Ok(order.clone());
        };
        if provider == "digiseller_partner" {
            return Ok(order.clone());
        }

        if enforce_cooldown && !self.cfg.dry_run && !self.payment_poll_cooldown.try_acquire(&order.order_id) {
            return Ok(order.clone());
        }

        let status_res = self
            .payments
            .check_payment(provider, &order.order_id, pid)
            .await?;

        match status_res.status {
            NormalizedPaymentStatus::Succeeded => {
                if let Err(reason) = validate_payment_amount_and_currency(
                    provider,
                    order.amount_rub,
                    status_res.amount_rub,
                    status_res.currency.as_deref(),
                ) {
                    warn!(
                        order_id = %order.order_id,
                        provider,
                        reported_amount = ?status_res.amount_rub,
                        reported_currency = ?status_res.currency,
                        expected_rub = order.amount_rub,
                        %reason,
                        "payment status poll failed amount/currency validation -> needs_review"
                    );
                    self.db
                        .mark_order_needs_review(&order.order_id, &reason)
                        .await?;
                    self.notify_admin(&format!(
                        "⚠️ Guard Store: заказ {} требует проверки ({reason}; сумма={:?}, валюта={:?}, ожидалось {} RUB)",
                        order.order_id, status_res.amount_rub, status_res.currency, order.amount_rub
                    ))
                    .await;
                    return self
                        .db
                        .get_guard_order(&order.order_id)
                        .await?
                        .ok_or_else(|| anyhow!("order vanished"));
                }
                if self.db.mark_order_paid(&order.order_id).await? {
                    info!(order_id = %order.order_id, provider, "payment confirmed via status poll");
                }
                let updated = self
                    .db
                    .get_guard_order(&order.order_id)
                    .await?
                    .ok_or_else(|| anyhow!("order vanished"))?;
                let st = self.clone();
                let oid = order.order_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = st.fulfill_order(&oid).await {
                        warn!(order_id = %oid, error = %e, "background fulfillment after payment poll failed");
                    }
                });
                return Ok(updated);
            }
            NormalizedPaymentStatus::Canceled => {
                // Only expire if the order itself is past TTL — user may retry with another rail.
                if order.state == "awaiting_payment" && crate::db::is_expired_iso(&order.expires_at)
                {
                    let _ = self.db.mark_order_expired(&order.order_id).await?;
                }
            }
            NormalizedPaymentStatus::Pending => {}
        }

        self.db
            .get_guard_order(&order.order_id)
            .await?
            .ok_or_else(|| anyhow!("order vanished"))
    }

    /// Idempotently fulfill a paid order. Atomic DB claim ensures only one caller ever buys from a supplier.
    pub async fn fulfill_order(&self, order_id: &str) -> Result<()> {
        let Some(order) = self.db.get_guard_order(order_id).await? else {
            return Ok(());
        };
        if order.state == "fulfilled" {
            return Ok(());
        }
        if !self.db.claim_order_for_fulfillment(order_id).await? {
            return Ok(());
        }

        let res = self.execute_fulfillment(&order).await;
        match res {
            Ok((supplier_name, supplier_order_id, supplier_proxy_id, purchased)) => {
                let payload_json = serde_json::to_string(&purchased)?;
                let enc = self.cipher.encrypt_str(&payload_json)?;
                let updated = self
                    .db
                    .mark_order_fulfilled(
                        order_id,
                        &supplier_name,
                        supplier_order_id.as_deref(),
                        supplier_proxy_id.as_deref(),
                        &enc,
                    )
                    .await?;
                if updated {
                    info!(
                        order_id,
                        product_id = %order.product_id,
                        supplier = %supplier_name,
                        "order fulfilled and encrypted at rest"
                    );
                } else {
                    warn!(
                        order_id,
                        supplier = %supplier_name,
                        "mark_order_fulfilled updated 0 rows (order was no longer in fulfilling state)"
                    );
                }
            }
            Err(err) => {
                let reason = err.to_string();
                error!(order_id, error = %reason, "order fulfillment failed -> needs_review");
                self.db.mark_order_needs_review(order_id, &reason).await?;
                self.notify_admin(&format!(
                    "🚨 Guard Store: не удалось выдать оплаченный заказ {} ({}): {}",
                    order_id, order.product_id, reason
                ))
                .await;
            }
        }
        Ok(())
    }

    fn proxy_cost_ceiling_usd(
        &self,
        quoted_proxy_usd: f64,
        amount_rub: i64,
        fx_rate: f64,
        fixed_other_cost_usd: f64,
    ) -> Option<f64> {
        if !quoted_proxy_usd.is_finite() || quoted_proxy_usd <= 0.0 {
            return None;
        }
        let mut ceiling = quoted_proxy_usd * 1.20;
        if fx_rate.is_finite() && fx_rate > 0.0 && amount_rub > 0 {
            let worst_gw = crate::pricing::worst_enabled_gateway_cost_pct(&self.cfg);
            let net_rub = (amount_rub as f64) * (1.0 - worst_gw / 100.0);
            let max_affordable = (net_rub / fx_rate) - fixed_other_cost_usd;
            if max_affordable.is_finite() {
                ceiling = ceiling.min(max_affordable.max(0.0));
            }
        }
        Some(ceiling)
    }

    async fn execute_fulfillment(
        &self,
        order: &GuardOrderRow,
    ) -> Result<(String, Option<String>, Option<String>, StorePurchased)> {
        let opts: NormalizedOrderOptions =
            serde_json::from_str(&order.options_json).context("invalid options_json")?;
        let item_id = generate_token_id("item");

        match order.product_id.as_str() {
            "proxy" => {
                let cc = opts.country_iso2.as_deref().unwrap_or("NL");
                let months = opts.months.unwrap_or(1);
                let desired_proto = opts.protocol.as_deref().unwrap_or("socks5");

                // Resume existing supplier order if we crashed after placing it!
                let (supplier_name, supplier_oid, maybe_creds) =
                    if let (Some(sup), Some(oid)) = (
                        order.supplier_name.as_deref().filter(|s| !s.is_empty()),
                        order.supplier_order_id.as_deref().filter(|s| !s.is_empty()),
                    ) {
                        let c = self
                            .suppliers
                            .fetch_existing_order_proxy(sup, oid, cc, desired_proto)
                            .await?;
                        (sup.to_string(), oid.to_string(), c)
                    } else {
                        let max_cost_usd = self.proxy_cost_ceiling_usd(
                            order.supplier_cost_usd,
                            order.amount_rub,
                            order.fx_rate,
                            0.0,
                        );
                        let (created, dry_creds) = self
                            .suppliers
                            .place_order(
                                cc,
                                months,
                                opts.preferred_supplier.as_deref(),
                                desired_proto,
                                max_cost_usd,
                            )
                            .await?;
                        let initial_pid = if created.supplier == "cyberyozh" {
                            Some(created.supplier_order_id.as_str())
                        } else {
                            dry_creds.as_ref().and_then(|c| c.supplier_proxy_id.as_deref())
                        };
                        // Persist supplier_order_id IMMEDIATELY before polling so a crash during
                        // activation polling can NEVER trigger a duplicate supplier purchase!
                        self.db
                            .record_supplier_order_with_proxy(
                                &order.order_id,
                                &created.supplier,
                                &created.supplier_order_id,
                                initial_pid,
                            )
                            .await?;
                        let creds = if dry_creds.is_some() {
                            dry_creds
                        } else {
                            let db = self.db.clone();
                            let oid = order.order_id.clone();
                            self.suppliers
                                .wait_for_order_active(
                                    &created.supplier,
                                    &created.supplier_order_id,
                                    cc,
                                    desired_proto,
                                    Duration::from_secs(30),
                                    move || {
                                        let db = db.clone();
                                        let oid = oid.clone();
                                        async move {
                                            let _ = db.touch_order_heartbeat(&oid).await;
                                        }
                                    },
                                )
                                .await?
                        };
                        (created.supplier, created.supplier_order_id, creds)
                    };

                let creds = maybe_creds.ok_or_else(|| {
                    anyhow!("supplier order {supplier_oid} still PENDING after poll window")
                })?;

                let country_ru = countries::display_ru(&creds.country);
                let expires_short = creds
                    .expires_at
                    .as_deref()
                    .map(format_expiry_short)
                    .unwrap_or_else(|| {
                        (Utc::now() + chrono::Duration::days(i64::from(months) * 30))
                            .format("%d.%m.%Y")
                            .to_string()
                    });
                let renewable = matches!(supplier_name.as_str(), "proxy_cheap" | "dry_run")
                    && creds.supplier_proxy_id.is_some();

                let purchased = StorePurchased {
                    id: item_id,
                    kind: "proxy".to_string(),
                    title: format!("Прокси · {country_ru}"),
                    country: Some(country_ru),
                    expires_at: Some(expires_short),
                    proxy_line: Some(creds.primary_line),
                    card_number: None,
                    card_exp: None,
                    card_cvc: None,
                    billing_address: None,
                    amount_usd: None,
                    account_email: None,
                    account_pass: None,
                    bind_service: opts.bind_service.clone(),
                    order_id: Some(order.order_id.clone()),
                    renewable: Some(renewable),
                    reloadable: None,
                };
                Ok((
                    supplier_name,
                    Some(supplier_oid),
                    creds.supplier_proxy_id,
                    purchased,
                ))
            }
            "proxy_renew" => {
                let proxy_id = opts
                    .renew_proxy_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("proxy_renew missing renew_proxy_id"))?;
                let months = opts.months.unwrap_or(1);
                let fallback_cc = opts.country_iso2.as_deref().unwrap_or("NL");

                let orig_item = match opts.renew_order_id.as_deref() {
                    Some(orig_oid) => self
                        .db
                        .get_guard_order(orig_oid)
                        .await?
                        .and_then(|o| self.decrypt_delivered_item(&o).ok().flatten()),
                    None => None,
                };

                // Double-extend protection: if a supplier_order_id is already recorded on this
                // renewal order (e.g. crash after place_extension), NEVER extend a second time!
                // Recover by fetching the extended proxy directly by `proxy_id`.
                let (supplier_name, supplier_oid, maybe_creds) = if let Some(existing_oid) =
                    order.supplier_order_id.as_deref().filter(|s| !s.is_empty())
                {
                    let sup = order
                        .supplier_name
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("proxy_cheap");
                    let existing = self
                        .suppliers
                        .fetch_proxy_by_id(sup, proxy_id, fallback_cc)
                        .await
                        .ok()
                        .flatten();
                    if let Some(creds) = existing {
                        (sup.to_string(), existing_oid.to_string(), Some(creds))
                    } else {
                        return Err(anyhow!(
                            "proxy_renew supplier_order_id {existing_oid} already recorded; unable to fetch proxy {proxy_id}; refusing duplicate extension"
                        ));
                    }
                } else {
                    let (created, direct_expires, dry_creds) = self
                        .suppliers
                        .place_extension(proxy_id, months, fallback_cc)
                        .await?;
                    // Persist supplier_order_id & proxy_id IMMEDIATELY before fetching metadata.
                    self.db
                        .record_supplier_order_with_proxy(
                            &order.order_id,
                            &created.supplier,
                            &created.supplier_order_id,
                            Some(proxy_id),
                        )
                        .await?;
                    let _ = self.db.touch_order_heartbeat(&order.order_id).await;
                    let maybe_creds = if dry_creds.is_some() {
                        dry_creds
                    } else {
                        let mut fetched = self
                            .suppliers
                            .fetch_proxy_by_id(&created.supplier, proxy_id, fallback_cc)
                            .await
                            .ok()
                            .flatten();
                        if let (Some(c), Some(exp)) = (fetched.as_mut(), direct_expires) {
                            if c.expires_at.is_none() {
                                c.expires_at = Some(exp);
                            }
                        }
                        fetched
                    };
                    (created.supplier, created.supplier_order_id, maybe_creds)
                };

                let country_ru = maybe_creds
                    .as_ref()
                    .map(|c| countries::display_ru(&c.country))
                    .or_else(|| orig_item.as_ref().and_then(|i| i.country.clone()))
                    .unwrap_or_else(|| countries::display_ru(fallback_cc));
                let expires_short = maybe_creds
                    .as_ref()
                    .and_then(|c| c.expires_at.as_deref())
                    .map(format_expiry_short)
                    .unwrap_or_else(|| {
                        (Utc::now() + chrono::Duration::days(i64::from(months) * 30))
                            .format("%d.%m.%Y")
                            .to_string()
                    });
                let proxy_line = maybe_creds
                    .as_ref()
                    .map(|c| c.primary_line.clone())
                    .or_else(|| orig_item.as_ref().and_then(|i| i.proxy_line.clone()));
                let bind_service = opts
                    .bind_service
                    .clone()
                    .or_else(|| orig_item.as_ref().and_then(|i| i.bind_service.clone()));

                let purchased = StorePurchased {
                    id: orig_item
                        .as_ref()
                        .map(|i| i.id.clone())
                        .unwrap_or(item_id),
                    kind: "proxy".to_string(),
                    title: format!("Прокси · {country_ru}"),
                    country: Some(country_ru),
                    expires_at: Some(expires_short),
                    proxy_line,
                    card_number: None,
                    card_exp: None,
                    card_cvc: None,
                    billing_address: None,
                    amount_usd: None,
                    account_email: None,
                    account_pass: None,
                    bind_service,
                    order_id: Some(order.order_id.clone()),
                    renewable: Some(true),
                    reloadable: None,
                };
                Ok((
                    supplier_name,
                    Some(supplier_oid),
                    Some(proxy_id.to_string()),
                    purchased,
                ))
            }
            "vectra_card" => {
                let amount_usd = opts.amount_usd.unwrap_or(20);
                if let Some(card) = self
                    .inventory
                    .claim_card(
                        order.inventory_item_id.as_deref(),
                        amount_usd,
                        &order.order_id,
                    )
                    .await?
                {
                    let purchased = StorePurchased {
                        id: item_id,
                        kind: "vectra_card".to_string(),
                        title: format!("Карта Vectra Pay · ${}", card.amount_usd),
                        country: Some(card.country),
                        expires_at: Some(card.card_exp.clone()),
                        proxy_line: None,
                        card_number: Some(card.card_number),
                        card_exp: Some(card.card_exp),
                        card_cvc: Some(card.card_cvc),
                        billing_address: Some(card.billing_address),
                        amount_usd: Some(card.amount_usd),
                        account_email: None,
                        account_pass: None,
                        bind_service: None,
                        order_id: Some(order.order_id.clone()),
                        renewable: None,
                        reloadable: Some(false),
                    };
                    return Ok((
                        "inventory".to_string(),
                        order.inventory_item_id.clone(),
                        None,
                        purchased,
                    ));
                }

                let details = if let Some(buvei) = &self.buvei {
                    buvei
                        .create_card(amount_usd, &order.order_id, self.cfg.card_issue_fee_usd)
                        .await?
                } else if self.cfg.dry_run {
                    buvei::dry_run_issue_card(
                        &order.order_id,
                        amount_usd,
                        "251 Little Falls Dr, Wilmington, DE 19808, US",
                    )
                } else {
                    return Err(anyhow!("inventory exhausted and buvei not configured for ${amount_usd}"));
                };

                self.db
                    .upsert_issued_card(
                        &order.order_id,
                        &details.provider,
                        &details.provider_card_id,
                        i64::from(details.amount_usd) * 100,
                        "active",
                        &details.last_four,
                    )
                    .await?;
                let _ = self
                    .db
                    .insert_card_event(
                        &format!("open_{}", order.order_id),
                        &order.order_id,
                        &details.provider_card_id,
                        "topup",
                        None,
                        "Открытие карты Vectra Pay",
                        Some(i64::from(details.amount_usd) * 100),
                        "USD",
                        "SUCCEEDED",
                    )
                    .await;

                let purchased = StorePurchased {
                    id: item_id,
                    kind: "vectra_card".to_string(),
                    title: format!("Карта Vectra Pay · ${}", details.amount_usd),
                    country: Some(details.country),
                    expires_at: Some(details.card_exp.clone()),
                    proxy_line: None,
                    card_number: Some(details.card_number),
                    card_exp: Some(details.card_exp),
                    card_cvc: Some(details.card_cvc),
                    billing_address: Some(details.billing_address),
                    amount_usd: Some(details.amount_usd),
                    account_email: None,
                    account_pass: None,
                    bind_service: None,
                    order_id: Some(order.order_id.clone()),
                    renewable: None,
                    reloadable: Some(true),
                };
                Ok((
                    details.provider,
                    Some(details.provider_card_id.clone()),
                    Some(details.provider_card_id),
                    purchased,
                ))
            }
            "vectra_card_topup" => {
                let card_order_id = opts
                    .renew_order_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("vectra_card_topup missing renew_order_id"))?
                    .to_string();
                let amount_usd = opts
                    .amount_usd
                    .ok_or_else(|| anyhow!("vectra_card_topup missing amount_usd"))?;

                let card_row = self
                    .db
                    .get_issued_card_by_order(&card_order_id)
                    .await?
                    .ok_or_else(|| anyhow!("issued card not found for {card_order_id}"))?;
                let orig_order = self
                    .db
                    .get_guard_order(&card_order_id)
                    .await?
                    .ok_or_else(|| anyhow!("original card order {card_order_id} missing"))?;
                let mut orig_item = self
                    .decrypt_delivered_item(&orig_order)?
                    .ok_or_else(|| anyhow!("original card order {card_order_id} payload missing"))?;

                let already_funded = order
                    .supplier_order_id
                    .as_deref()
                    .is_some_and(|s| !s.is_empty());
                if !already_funded {
                    if card_row.provider == "buvei" {
                        let buvei = self
                            .buvei
                            .as_ref()
                            .ok_or_else(|| anyhow!("buvei not configured for card topup"))?;
                        buvei
                            .fund_card(&card_row.provider_card_id, amount_usd, &order.order_id)
                            .await?;
                    } else if card_row.provider != "dry_run" || !self.cfg.dry_run {
                        return Err(anyhow!("card provider {} is not reloadable", card_row.provider));
                    }
                    self.db
                        .record_supplier_order_with_proxy(
                            &order.order_id,
                            &card_row.provider,
                            &order.order_id,
                            Some(&card_row.provider_card_id),
                        )
                        .await?;
                }

                let updated_card = self
                    .db
                    .increment_issued_card_balance(&card_order_id, i64::from(amount_usd) * 100)
                    .await?
                    .unwrap_or_else(|| card_row.clone());
                let new_usd = (updated_card.balance_cents / 100).max(0) as i32;
                let _ = self
                    .db
                    .insert_card_event(
                        &format!("topup_{}", order.order_id),
                        &card_order_id,
                        &card_row.provider_card_id,
                        "topup",
                        None,
                        "Пополнение карты",
                        Some(i64::from(amount_usd) * 100),
                        "USD",
                        "SUCCEEDED",
                    )
                    .await;

                orig_item.amount_usd = Some(new_usd);
                orig_item.title = format!("Карта Vectra Pay · ${new_usd}");
                orig_item.order_id = Some(card_order_id.clone());
                orig_item.reloadable = Some(true);
                let orig_enc = self.cipher.encrypt_str(&serde_json::to_string(&orig_item)?)?;
                let _ = self
                    .db
                    .update_delivered_payload(&card_order_id, &orig_enc)
                    .await;

                Ok((
                    card_row.provider,
                    Some(order.order_id.clone()),
                    Some(card_row.provider_card_id),
                    orig_item,
                ))
            }
            "claude_account" => {
                let mut proxy_line = None;
                let mut bind_service = None;
                let mut country_label = None;
                let mut supplier_name = if order.inventory_item_id.is_some() {
                    "inventory".to_string()
                } else {
                    "darkstore".to_string()
                };
                let mut supplier_oid = order.inventory_item_id.clone();
                let mut supplier_pid = None;
                let mut expires_at = None;
                let mut renewable = None;

                // Buy any bundled IP BEFORE consuming external DarkStore balance so proxy retry
                // never risks buying a second KYC account on retry.
                if opts.with_proxy {
                    let cc = opts
                        .country_iso2
                        .as_deref()
                        .unwrap_or(&self.cfg.claude_default_country);
                    let (sup_raw, sup_oid, maybe_creds) = if let Some(existing_oid) =
                        order.supplier_order_id.as_deref().filter(|s| !s.is_empty())
                    {
                        let clean_sup = order
                            .supplier_name
                            .as_deref()
                            .map(|s| s.strip_prefix("hybrid:").unwrap_or(s))
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                anyhow!(
                                    "bundled proxy supplier_order_id {existing_oid} recorded without supplier_name"
                                )
                            })?;
                        let c = self
                            .suppliers
                            .fetch_existing_order_proxy(clean_sup, existing_oid, cc, "socks5")
                            .await?;
                        (clean_sup.to_string(), existing_oid.to_string(), c)
                    } else {
                        let quoted_proxy_usd = opts.proxy_cost_usd.unwrap_or_else(|| {
                            (order.supplier_cost_usd - self.cfg.claude_account_cost_usd).max(0.0)
                        });
                        let acct_fixed_usd = order.supplier_cost_usd - quoted_proxy_usd;
                        let max_cost_usd = self.proxy_cost_ceiling_usd(
                            quoted_proxy_usd,
                            order.amount_rub,
                            order.fx_rate,
                            acct_fixed_usd.max(0.0),
                        );
                        let (created, dry_creds) = self
                            .suppliers
                            .place_order(
                                cc,
                                1,
                                opts.preferred_supplier.as_deref(),
                                "socks5",
                                max_cost_usd,
                            )
                            .await?;
                        let initial_pid = if created.supplier == "cyberyozh" {
                            Some(created.supplier_order_id.as_str())
                        } else {
                            dry_creds.as_ref().and_then(|c| c.supplier_proxy_id.as_deref())
                        };
                        self.db
                            .record_supplier_order_with_proxy(
                                &order.order_id,
                                &created.supplier,
                                &created.supplier_order_id,
                                initial_pid,
                            )
                            .await?;
                        let c = if dry_creds.is_some() {
                            dry_creds
                        } else {
                            let db = self.db.clone();
                            let oid = order.order_id.clone();
                            self.suppliers
                                .wait_for_order_active(
                                    &created.supplier,
                                    &created.supplier_order_id,
                                    cc,
                                    "socks5",
                                    Duration::from_secs(30),
                                    move || {
                                        let db = db.clone();
                                        let oid = oid.clone();
                                        async move {
                                            let _ = db.touch_order_heartbeat(&oid).await;
                                        }
                                    },
                                )
                                .await?
                        };
                        (created.supplier, created.supplier_order_id, c)
                    };
                    let creds = maybe_creds.ok_or_else(|| {
                        anyhow!("bundled proxy order {sup_oid} still PENDING")
                    })?;
                    let is_pc = matches!(sup_raw.as_str(), "proxy_cheap" | "dry_run")
                        && creds.supplier_proxy_id.is_some();
                    proxy_line = Some(creds.primary_line);
                    bind_service = Some("Claude".to_string());
                    country_label = Some(countries::display_ru(&creds.country));
                    expires_at = creds.expires_at.as_deref().map(format_expiry_short);
                    supplier_name = format!("hybrid:{sup_raw}");
                    supplier_oid = Some(sup_oid);
                    supplier_pid = creds.supplier_proxy_id;
                    renewable = Some(is_pc);
                }

                let (acct_email, acct_pass) = if order.inventory_item_id.is_some() {
                    let acct = self
                        .inventory
                        .claim_claude_account(order.inventory_item_id.as_deref(), &order.order_id)
                        .await?
                        .ok_or_else(|| anyhow!("inventory exhausted for claude_account"))?;
                    (acct.account_email, acct.account_pass)
                } else if let Some(ds) = &self.darkstore {
                    let max_acct_usd = order.supplier_cost_usd - opts.proxy_cost_usd.unwrap_or(0.0);
                    let bought = ds.buy_one_account(max_acct_usd.max(1.0)).await?;
                    if !opts.with_proxy {
                        supplier_name = "darkstore".to_string();
                        supplier_oid = Some(bought.supplier_order_id);
                    }
                    (bought.account_email, bought.account_pass)
                } else {
                    return Err(anyhow!("no inventory or darkstore supplier configured for claude_account"));
                };

                let title = if opts.with_proxy {
                    "Аккаунт Claude (KYC) + личный IP".to_string()
                } else {
                    "Аккаунт Claude (KYC)".to_string()
                };

                let purchased = StorePurchased {
                    id: item_id,
                    kind: "claude_account".to_string(),
                    title,
                    country: country_label,
                    expires_at,
                    proxy_line,
                    card_number: None,
                    card_exp: None,
                    card_cvc: None,
                    billing_address: None,
                    amount_usd: None,
                    account_email: Some(acct_email),
                    account_pass: Some(acct_pass),
                    bind_service,
                    order_id: Some(order.order_id.clone()),
                    renewable,
                    reloadable: None,
                };
                Ok((supplier_name, supplier_oid, supplier_pid, purchased))
            }
            other => Err(anyhow!("unknown product_id: {other}")),
        }
    }

    pub fn decrypt_delivered_item(&self, order: &GuardOrderRow) -> Result<Option<StorePurchased>> {
        let Some(enc) = order.delivered_payload_enc.as_deref() else {
            return Ok(None);
        };
        let plain = self.cipher.decrypt_str(enc)?;
        let item: StorePurchased = serde_json::from_str(&plain)?;
        Ok(Some(item))
    }

    pub async fn refresh_secondary_suppliers(&self) {
        if let Some(ref ds) = self.digiseller {
            if let Err(e) = ds.refresh_kyc_partner_pool().await {
                warn!(error = %e, "failed to refresh Digiseller KYC partner pool");
            }
        }
        if let Some(ref dark) = self.darkstore {
            if let Err(e) = dark.refresh_snapshot().await {
                warn!(error = %e, "failed to refresh DarkStore snapshot");
            }
        }
        if let Some(ref buvei) = self.buvei {
            if let Err(e) = buvei.refresh_balance_usd().await {
                warn!(error = %e, "failed to refresh Buvei wallet balance");
            }
        }
    }
}

pub fn format_expiry_short(raw: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return dt.format("%d.%m.%Y").to_string();
    }
    raw.chars().take(10).collect()
}
