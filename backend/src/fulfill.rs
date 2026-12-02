use crate::config::Config;
use crate::countries;
use crate::crypto::{generate_token_id, PayloadCipher};
use crate::db::{Db, GuardOrderRow};
use crate::payments::{NormalizedPaymentStatus, PaymentGateways};
use crate::suppliers::inventory::InventoryPool;
use crate::suppliers::ProxySuppliers;
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Config,
    pub db: Db,
    pub http: reqwest::Client,
    pub cipher: PayloadCipher,
    pub fx: crate::fx::FxService,
    pub suppliers: ProxySuppliers,
    pub inventory: InventoryPool,
    pub payments: PaymentGateways,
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
            warn!(error = %e, "failed to send Telegram admin alert");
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
                warn!(error = %e, "failed to send Telegram diagnostic document");
                false
            }
        }
    }

    /// Check provider payment status for an `awaiting_payment` order and trigger fulfillment if paid.
    pub async fn poll_payment_and_maybe_fulfill(&self, order: &GuardOrderRow) -> Result<GuardOrderRow> {
        if order.state != "awaiting_payment" {
            return Ok(order.clone());
        }
        let (Some(provider), Some(pid)) = (
            order.payment_provider.as_deref(),
            order.provider_payment_id.as_deref(),
        ) else {
            return Ok(order.clone());
        };

        let status_res = self
            .payments
            .check_payment(provider, &order.order_id, pid)
            .await?;

        match status_res.status {
            NormalizedPaymentStatus::Succeeded => {
                if let Some(paid_rub) = status_res.amount_rub {
                    if paid_rub + 1.0 < order.amount_rub as f64 {
                        let reason = format!(
                            "underpaid: provider reported {paid_rub:.2} RUB < expected {} RUB",
                            order.amount_rub
                        );
                        warn!(order_id = %order.order_id, %reason);
                        self.db
                            .mark_order_needs_review(&order.order_id, &reason)
                            .await?;
                        self.notify_admin(&format!(
                            "⚠️ Guard Store: заказ {} недоплачен ({reason})",
                            order.order_id
                        ))
                        .await;
                        return self
                            .db
                            .get_guard_order(&order.order_id)
                            .await?
                            .ok_or_else(|| anyhow!("order vanished"));
                    }
                }
                if self.db.mark_order_paid(&order.order_id).await? {
                    info!(order_id = %order.order_id, provider, "payment confirmed via status poll");
                }
                self.fulfill_order(&order.order_id).await?;
            }
            NormalizedPaymentStatus::Canceled => {
                // Only expire if the order itself is past TTL — user may retry with another rail.
                if crate::db::is_expired_iso(&order.expires_at) {
                    self.db.mark_order_expired(&order.order_id).await?;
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
            Ok((supplier_name, supplier_order_id, purchased)) => {
                let payload_json = serde_json::to_string(&purchased)?;
                let enc = self.cipher.encrypt_str(&payload_json)?;
                self.db
                    .mark_order_fulfilled(
                        order_id,
                        &supplier_name,
                        supplier_order_id.as_deref(),
                        &enc,
                    )
                    .await?;
                info!(
                    order_id,
                    product_id = %order.product_id,
                    supplier = %supplier_name,
                    "order fulfilled and encrypted at rest"
                );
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

    async fn execute_fulfillment(
        &self,
        order: &GuardOrderRow,
    ) -> Result<(String, Option<String>, StorePurchased)> {
        let opts: NormalizedOrderOptions =
            serde_json::from_str(&order.options_json).context("invalid options_json")?;
        let item_id = generate_token_id("item");

        match order.product_id.as_str() {
            "proxy" => {
                let cc = opts.country_iso2.as_deref().unwrap_or("NL");
                let months = opts.months.unwrap_or(1);

                // Resume existing supplier order if we crashed after placing it!
                let (supplier_name, supplier_oid, maybe_creds) =
                    if let (Some(sup), Some(oid)) = (
                        order.supplier_name.as_deref(),
                        order.supplier_order_id.as_deref(),
                    ) {
                        let c = self
                            .suppliers
                            .fetch_existing_order_proxy(sup, oid, cc)
                            .await?;
                        (sup.to_string(), oid.to_string(), c)
                    } else {
                        let (created, creds) = self
                            .suppliers
                            .purchase_and_wait(cc, months, opts.preferred_supplier.as_deref())
                            .await?;
                        self.db
                            .record_supplier_order(
                                &order.order_id,
                                &created.supplier,
                                &created.supplier_order_id,
                            )
                            .await?;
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
                    bind_service: None,
                };
                Ok((supplier_name, Some(supplier_oid), purchased))
            }
            "vectra_card" => {
                let amount_usd = opts.amount_usd.unwrap_or(20);
                let card = self
                    .inventory
                    .claim_card(
                        order.inventory_item_id.as_deref(),
                        amount_usd,
                        &order.order_id,
                    )
                    .await?
                    .ok_or_else(|| {
                        anyhow!("inventory exhausted for vectra_card ${amount_usd}")
                    })?;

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
                };
                Ok(("inventory".to_string(), order.inventory_item_id.clone(), purchased))
            }
            "claude_account" => {
                let acct = self
                    .inventory
                    .claim_claude_account(order.inventory_item_id.as_deref(), &order.order_id)
                    .await?
                    .ok_or_else(|| anyhow!("inventory exhausted for claude_account"))?;

                let mut proxy_line = None;
                let mut bind_service = None;
                let mut country_label = None;
                let mut supplier_name = "inventory".to_string();
                let mut supplier_oid = order.inventory_item_id.clone();

                if opts.with_proxy {
                    let cc = opts
                        .country_iso2
                        .as_deref()
                        .unwrap_or(&self.cfg.claude_default_country);
                    let (created, maybe_creds) = self
                        .suppliers
                        .purchase_and_wait(cc, 1, opts.preferred_supplier.as_deref())
                        .await?;
                    self.db
                        .record_supplier_order(
                            &order.order_id,
                            &created.supplier,
                            &created.supplier_order_id,
                        )
                        .await?;
                    let creds = maybe_creds.ok_or_else(|| {
                        anyhow!(
                            "bundled proxy order {} still PENDING",
                            created.supplier_order_id
                        )
                    })?;
                    proxy_line = Some(creds.primary_line);
                    bind_service = Some("Claude".to_string());
                    country_label = Some(countries::display_ru(&creds.country));
                    supplier_name = format!("hybrid:{}", created.supplier);
                    supplier_oid = Some(created.supplier_order_id);
                }

                let title = if opts.with_proxy {
                    "Аккаунт Claude + личный IP".to_string()
                } else {
                    "Аккаунт Claude".to_string()
                };

                let purchased = StorePurchased {
                    id: item_id,
                    kind: "claude_account".to_string(),
                    title,
                    country: country_label,
                    expires_at: None,
                    proxy_line,
                    card_number: None,
                    card_exp: None,
                    card_cvc: None,
                    billing_address: None,
                    amount_usd: None,
                    account_email: Some(acct.account_email),
                    account_pass: Some(acct.account_pass),
                    bind_service,
                };
                Ok((supplier_name, supplier_oid, purchased))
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
}

fn format_expiry_short(raw: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return dt.format("%d.%m.%Y").to_string();
    }
    raw.chars().take(10).collect()
}
