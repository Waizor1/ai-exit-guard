use crate::config::PlategaConfig;
use crate::crypto::ct_eq;
use crate::payments::{
    parse_finite_amount, NormalizedPaymentStatus, PaymentCreateResult, PaymentStatusResult,
};
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct PlategaClient {
    http: reqwest::Client,
    cfg: PlategaConfig,
}

impl PlategaClient {
    pub fn new(http: reqwest::Client, cfg: PlategaConfig) -> Self {
        Self { http, cfg }
    }

    pub fn min_charge_rub(&self) -> i64 {
        self.cfg.min_charge_rub
    }

    pub fn verify_webhook_headers(&self, merchant_id: &str, secret: &str) -> bool {
        ct_eq(merchant_id.trim(), &self.cfg.merchant_id) && ct_eq(secret.trim(), &self.cfg.secret)
    }

    pub async fn create_payment(
        &self,
        order_id: &str,
        amount_rub: i64,
        return_url: &str,
        failed_url: &str,
    ) -> Result<PaymentCreateResult> {
        let (path, body) = if let Some(method) = self.cfg.payment_method {
            (
                "/transaction/process",
                json!({
                    "paymentMethod": method,
                    "paymentDetails": {
                        "amount": amount_rub,
                        "currency": "RUB"
                    },
                    "description": format!("Цифровые услуги Vectra · {order_id}"),
                    "return": return_url,
                    "failedUrl": failed_url,
                    "payload": order_id
                }),
            )
        } else {
            (
                "/v2/transaction/process",
                json!({
                    "paymentDetails": {
                        "amount": amount_rub,
                        "currency": "RUB"
                    },
                    "description": format!("Цифровые услуги Vectra · {order_id}"),
                    "return": return_url,
                    "failedUrl": failed_url,
                    "payload": order_id
                }),
            )
        };

        let url = format!("{}{path}", self.cfg.base_url);
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .header("X-MerchantId", &self.cfg.merchant_id)
            .header("X-Secret", &self.cfg.secret)
            .json(&body)
            .send()
            .await
            .context("platega create payment failed")?;

        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid platega create JSON")?;
        if !status.is_success() {
            bail!("platega create returned HTTP {status}: {data}");
        }

        let tx_id = data
            .get("transactionId")
            .or_else(|| data.get("id"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("platega create missing transactionId"))?
            .to_string();
        let redirect = data
            .get("redirect")
            .or_else(|| data.get("redirectUrl"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("platega create missing redirect URL"))?
            .to_string();

        Ok(PaymentCreateResult {
            provider: "platega".to_string(),
            provider_payment_id: tx_id,
            payment_url: redirect,
        })
    }

    pub async fn check_payment(&self, transaction_id: &str) -> Result<PaymentStatusResult> {
        let url = format!("{}/transaction/{transaction_id}", self.cfg.base_url);
        let resp = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .header("X-MerchantId", &self.cfg.merchant_id)
            .header("X-Secret", &self.cfg.secret)
            .send()
            .await
            .context("platega transaction status request failed")?;
        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid platega status JSON")?;
        if !status.is_success() {
            bail!("platega status returned HTTP {status}");
        }

        let raw_status = data
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        let normalized = match raw_status.as_str() {
            "CONFIRMED" => NormalizedPaymentStatus::Succeeded,
            "CANCELED" | "CANCELLED" | "EXPIRED" | "CHARGEBACK" | "CHARGEBACKED" => {
                NormalizedPaymentStatus::Canceled
            }
            _ => NormalizedPaymentStatus::Pending,
        };

        let amount_rub = data
            .get("paymentDetails")
            .and_then(|pd| pd.get("amount"))
            .or_else(|| data.get("amount"))
            .and_then(parse_finite_amount);
        let currency = data
            .get("paymentDetails")
            .and_then(|pd| pd.get("currency"))
            .or_else(|| data.get("currency"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Ok(PaymentStatusResult {
            status: normalized,
            amount_rub,
            currency,
        })
    }

    pub fn has_payout_credentials(&self) -> bool {
        self.cfg
            .payout_kid
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && self
                .cfg
                .payout_secret
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }

    pub fn compute_payout_hmac(
        secret: &str,
        method: &str,
        path: &str,
        ts_secs: i64,
        raw_body: &str,
    ) -> Result<String> {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
            .map_err(|_| anyhow!("invalid platega payout secret"))?;
        let msg = format!("{}{}{ts_secs}{raw_body}", method.to_ascii_uppercase(), path);
        mac.update(msg.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    /// Fetch available USDT balance (`amount - frozenBalance`) from Platega `/balance/all`.
    pub async fn get_usdt_balance(&self) -> Result<Option<f64>> {
        let url = format!("{}/balance/all", self.cfg.base_url);
        let resp = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .header("X-MerchantId", &self.cfg.merchant_id)
            .header("X-Secret", &self.cfg.secret)
            .send()
            .await
            .context("platega /balance/all failed")?;
        if !resp.status().is_success() {
            bail!("platega /balance/all returned HTTP {}", resp.status());
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .context("invalid platega /balance/all JSON")?;
        let list = val
            .as_array()
            .ok_or_else(|| anyhow!("platega /balance/all did not return JSON array"))?;
        for entry in list {
            let curr = entry
                .get("currency")
                .or_else(|| entry.get("currencyCode"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if curr.eq_ignore_ascii_case("USDT") {
                let total = entry.get("amount").and_then(parse_finite_amount).unwrap_or(0.0);
                let frozen = entry
                    .get("frozenBalance")
                    .and_then(|v| v.as_f64())
                    .filter(|n| n.is_finite() && *n > 0.0)
                    .unwrap_or(0.0);
                return Ok(Some((total - frozen).max(0.0)));
            }
        }
        Ok(Some(0.0))
    }

    /// Execute an automatic USDT TRC20 crypto payout via Platega Payout API.
    pub async fn create_crypto_payout(
        &self,
        idempotency_key: &str,
        wallet_address: &str,
        amount_usdt: f64,
    ) -> Result<String> {
        let kid = self
            .cfg
            .payout_kid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("PLATEGA_PAYOUT_KID is not configured"))?;
        let secret = self
            .cfg
            .payout_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("PLATEGA_PAYOUT_SECRET is not configured"))?;

        let path = "/api/v1/payouts/crypto";
        let payload = if let Some(wid) = self
            .cfg
            .payout_wallet_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            json!({
                "walletId": wid,
                "amount": amount_usdt,
                "payoutMethod": "CRYPTO"
            })
        } else {
            json!({
                "walletAddress": wallet_address.trim(),
                "currency": "USDT",
                "network": "TRX-TRC20",
                "amount": amount_usdt,
                "payoutMethod": "CRYPTO"
            })
        };
        let raw_body = serde_json::to_string(&payload)?;
        let ts = Utc::now().timestamp();
        let sig = Self::compute_payout_hmac(secret, "POST", path, ts, &raw_body)?;
        let auth_hdr = format!("PG-HMAC kid={kid}, ts={ts}, sig={sig}");

        let url = format!("{}{path}", self.cfg.base_url);
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Authorization", auth_hdr)
            .header("Idempotency-Key", idempotency_key)
            .body(raw_body)
            .send()
            .await
            .context("platega crypto payout request failed")?;
        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid platega crypto payout JSON")?;
        if !status.is_success() {
            bail!("platega crypto payout HTTP {status}: {data}");
        }
        let tx_id = data
            .get("id")
            .or_else(|| data.get("payoutId"))
            .or_else(|| data.get("transactionId"))
            .and_then(|v| v.as_str())
            .unwrap_or(idempotency_key)
            .to_string();
        Ok(tx_id)
    }
}
