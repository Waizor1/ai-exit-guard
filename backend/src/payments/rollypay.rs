use crate::config::RollyPayConfig;
use crate::crypto::ct_eq;
use crate::payments::{
    parse_finite_amount, parse_non_negative_amount, NormalizedPaymentStatus, PaymentCreateResult,
    PaymentStatusResult,
};
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::json;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize)]
pub struct RollyPayBalance {
    pub available_usdt: f64,
    pub hold_usdt: f64,
    pub pending_conversion_rub: f64,
}

#[derive(Debug, Clone)]
pub struct RollyPayPayoutResult {
    pub tx_id: String,
    pub status: String,
    pub gross_amount_usdt: f64,
    pub net_amount_usdt: f64,
    pub fee_usdt: f64,
}

#[derive(Clone)]
pub struct RollyPayClient {
    http: reqwest::Client,
    cfg: RollyPayConfig,
}

impl RollyPayClient {
    pub fn new(http: reqwest::Client, cfg: RollyPayConfig) -> Self {
        Self { http, cfg }
    }

    pub fn min_charge_rub(&self) -> i64 {
        self.cfg.min_charge_rub
    }

    pub fn gateway_cost_pct(&self) -> f64 {
        self.cfg.gateway_cost_pct
    }

    pub fn payout_fee_usdt(&self) -> f64 {
        self.cfg.payout_fee_usdt
    }

    pub fn has_payout_credentials(&self) -> bool {
        self.cfg.payout_enabled
            && self
                .cfg
                .terminal_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }

    pub fn verify_webhook_signature(
        &self,
        timestamp: &str,
        raw_body: &[u8],
        sig_hex: &str,
    ) -> bool {
        let ts_trimmed = timestamp.trim();
        if ts_trimmed.is_empty() {
            return false;
        }
        let ts_secs = if let Ok(n) = ts_trimmed.parse::<i64>() {
            if n > 1_000_000_000_000 {
                n / 1000
            } else {
                n
            }
        } else if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts_trimmed) {
            dt.timestamp()
        } else {
            return false;
        };
        let now_secs = chrono::Utc::now().timestamp();
        if now_secs.abs_diff(ts_secs) > 600 {
            return false;
        }

        let Ok(mut mac) = HmacSha256::new_from_slice(self.cfg.signing_secret.as_bytes()) else {
            return false;
        };
        mac.update(ts_trimmed.as_bytes());
        mac.update(b".");
        mac.update(raw_body);
        let expected = hex::encode(mac.finalize().into_bytes());
        ct_eq(&expected, &sig_hex.trim().to_ascii_lowercase())
    }

    pub async fn create_payment(
        &self,
        order_id: &str,
        amount_rub: i64,
        success_url: &str,
        fail_url: &str,
    ) -> Result<PaymentCreateResult> {
        let url = format!("{}/api/v1/payments", self.cfg.base_url);
        let mut body = json!({
            "amount": format!("{amount_rub}.00"),
            "payment_currency": "RUB",
            "order_id": order_id,
            "description": format!("Цифровые услуги Vectra · {order_id}"),
            "success_redirect_url": success_url,
            "fail_redirect_url": fail_url
        });
        if let Some(tid) = &self.cfg.terminal_id {
            body["terminal_id"] = json!(tid);
        }

        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .header("X-API-Key", &self.cfg.api_key)
            .header("X-Nonce", uuid::Uuid::new_v4().to_string())
            .json(&body)
            .send()
            .await
            .context("rollypay create payment failed")?;

        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid rollypay create JSON")?;
        if !status.is_success() {
            bail!("rollypay create returned HTTP {status}: {data}");
        }

        let payment_id = data
            .get("payment_id")
            .or_else(|| data.get("id"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("rollypay create missing payment_id"))?
            .to_string();
        let pay_url = data
            .get("pay_url")
            .or_else(|| data.get("payment_url"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("rollypay create missing pay_url"))?
            .to_string();

        Ok(PaymentCreateResult {
            provider: "rollypay".to_string(),
            provider_payment_id: payment_id,
            payment_url: pay_url,
        })
    }

    pub async fn check_payment(&self, payment_id: &str) -> Result<PaymentStatusResult> {
        let url = format!("{}/api/v1/payments/{payment_id}", self.cfg.base_url);
        let resp = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .header("X-API-Key", &self.cfg.api_key)
            .header("X-Nonce", uuid::Uuid::new_v4().to_string())
            .send()
            .await
            .context("rollypay status request failed")?;
        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid rollypay status JSON")?;
        if !status.is_success() {
            bail!("rollypay status returned HTTP {status}");
        }

        let raw_status = data
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let normalized = match raw_status.as_str() {
            "paid" => NormalizedPaymentStatus::Succeeded,
            "expired" | "canceled" | "cancelled" | "refunded" | "chargeback" => {
                NormalizedPaymentStatus::Canceled
            }
            _ => NormalizedPaymentStatus::Pending,
        };

        let amount_rub = data
            .get("amount")
            .or_else(|| data.get("paid_amount"))
            .or_else(|| data.get("original_amount"))
            .and_then(parse_finite_amount);
        let currency = data
            .get("payment_currency")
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

    /// Query terminal USDT balance (`GET /api/v1/balance?terminal_id=...`).
    /// RollyPay requires `terminal_id` on this endpoint even when using API keys.
    pub async fn get_balance(&self) -> Result<Option<RollyPayBalance>> {
        let Some(tid) = self
            .cfg
            .terminal_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let mut parsed = url::Url::parse(&format!("{}/api/v1/balance", self.cfg.base_url))
            .context("invalid RollyPay base_url")?;
        parsed.query_pairs_mut().append_pair("terminal_id", tid);

        let resp = self
            .http
            .get(parsed)
            .header("Accept", "application/json")
            .header("X-API-Key", &self.cfg.api_key)
            .header("X-Nonce", uuid::Uuid::new_v4().to_string())
            .send()
            .await
            .context("rollypay balance request failed")?;
        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid rollypay balance JSON")?;
        if !status.is_success() {
            bail!("rollypay /balance returned HTTP {status}: {data}");
        }
        let available_usdt = data
            .get("available_usdt")
            .and_then(parse_non_negative_amount)
            .unwrap_or(0.0);
        let hold_usdt = data
            .get("hold_usdt")
            .and_then(parse_non_negative_amount)
            .unwrap_or(0.0);
        let pending_conversion_rub = data
            .get("pending_conversion_rub")
            .and_then(parse_non_negative_amount)
            .unwrap_or(0.0);
        Ok(Some(RollyPayBalance {
            available_usdt,
            hold_usdt,
            pending_conversion_rub,
        }))
    }

    /// Query RollyPay USDT/RUB settlement rate (`GET /api/v1/rate`).
    pub async fn get_rate(&self) -> Result<Option<f64>> {
        let mut parsed = url::Url::parse(&format!("{}/api/v1/rate", self.cfg.base_url))
            .context("invalid RollyPay base_url")?;
        if let Some(tid) = self
            .cfg
            .terminal_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parsed.query_pairs_mut().append_pair("terminal_id", tid);
        }
        let resp = self
            .http
            .get(parsed)
            .header("Accept", "application/json")
            .header("X-API-Key", &self.cfg.api_key)
            .header("X-Nonce", uuid::Uuid::new_v4().to_string())
            .send()
            .await
            .context("rollypay rate request failed")?;
        if !resp.status().is_success() {
            bail!("rollypay /rate returned HTTP {}", resp.status());
        }
        let data: serde_json::Value = resp.json().await.context("invalid rollypay rate JSON")?;
        Ok(data.get("rate").and_then(parse_finite_amount))
    }

    /// Execute an automatic USDT payout (`POST /api/v1/payouts?terminal_id=...`).
    /// RollyPay deducts its network fee *from* `amount_usdt`, so we add `payout_fee_usdt`
    /// onto `net_amount_usdt` so the target supplier receives the full net chunk.
    pub async fn create_usdt_payout(
        &self,
        idempotency_key: &str,
        wallet_address: &str,
        net_amount_usdt: f64,
    ) -> Result<RollyPayPayoutResult> {
        if !self.cfg.payout_enabled {
            bail!("ROLLYPAY_PAYOUT_ENABLED is false");
        }
        if !net_amount_usdt.is_finite() || net_amount_usdt <= 0.0 {
            bail!("invalid RollyPay net_amount_usdt: {net_amount_usdt}");
        }
        let tid = self
            .cfg
            .terminal_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("ROLLYPAY_TERMINAL_ID is required for payouts"))?;

        let fee = self.cfg.payout_fee_usdt.max(0.0);
        let gross = net_amount_usdt + fee;
        if gross < 10.0 {
            bail!("rollypay payout gross amount must be at least 10.00 USDT");
        }

        let mut parsed = url::Url::parse(&format!("{}/api/v1/payouts", self.cfg.payout_base_url))
            .context("invalid RollyPay payout_base_url")?;
        parsed.query_pairs_mut().append_pair("terminal_id", tid);

        let body = json!({
            "amount_usdt": format!("{gross:.2}"),
            "wallet_address": wallet_address.trim(),
            "network": self.cfg.payout_network,
            "idempotency_key": idempotency_key
        });
        let resp = self
            .http
            .post(parsed)
            .header("Accept", "application/json")
            .header("X-API-Key", &self.cfg.api_key)
            .header("X-Nonce", uuid::Uuid::new_v4().to_string())
            .json(&body)
            .send()
            .await
            .context("rollypay payout request failed")?;
        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid rollypay payout JSON")?;
        if !status.is_success() {
            bail!("rollypay payout HTTP {status}: {data}");
        }

        let tx_id = data
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or(idempotency_key)
            .to_string();
        let payout_status = data
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("created")
            .to_string();
        let parsed_gross = data
            .get("amount_usdt")
            .and_then(parse_finite_amount)
            .unwrap_or(gross);
        let parsed_net = data
            .get("net_amount_usdt")
            .and_then(parse_finite_amount)
            .unwrap_or(net_amount_usdt);
        let actual_fee = (parsed_gross - parsed_net).max(0.0);

        Ok(RollyPayPayoutResult {
            tx_id,
            status: payout_status,
            gross_amount_usdt: parsed_gross,
            net_amount_usdt: parsed_net,
            fee_usdt: actual_fee,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_webhook_signature_roundtrip() {
        let cfg = RollyPayConfig {
            base_url: "https://rollypay.io".into(),
            api_key: "key".into(),
            signing_secret: "whsec_test_123456".into(),
            terminal_id: None,
            min_charge_rub: 100,
            gateway_cost_pct: 4.0,
            payout_enabled: false,
            payout_base_url: "https://rollypay.io".into(),
            payout_network: "TRC-20".into(),
            payout_fee_usdt: 3.0,
        };
        let client = RollyPayClient::new(reqwest::Client::new(), cfg);
        let now = chrono::Utc::now().timestamp();
        let ts = now.to_string();
        let body = br#"{"payment_id":"rp_1","order_id":"ord_1","status":"paid"}"#;
        let sign = |t: &str, b: &[u8]| {
            let mut mac = HmacSha256::new_from_slice(b"whsec_test_123456").unwrap();
            mac.update(t.as_bytes());
            mac.update(b".");
            mac.update(b);
            hex::encode(mac.finalize().into_bytes())
        };
        let sig = sign(&ts, body);

        assert!(client.verify_webhook_signature(&ts, body, &sig));
        assert!(!client.verify_webhook_signature(&ts, br#"{}"#, &sig));

        // Reject empty or stale (>600s) timestamps even with a matching HMAC.
        let empty_sig = sign("", body);
        assert!(!client.verify_webhook_signature("", body, &empty_sig));
        let stale_ts = (now - 601).to_string();
        let stale_sig = sign(&stale_ts, body);
        assert!(!client.verify_webhook_signature(&stale_ts, body, &stale_sig));
        let future_ts = (now + 601).to_string();
        let future_sig = sign(&future_ts, body);
        assert!(!client.verify_webhook_signature(&future_ts, body, &future_sig));

        // Extreme i64::MIN / i64::MAX timestamps must return false without overflowing/panicking.
        let min_ts = i64::MIN.to_string();
        let min_sig = sign(&min_ts, body);
        assert!(!client.verify_webhook_signature(&min_ts, body, &min_sig));
        let max_ts = i64::MAX.to_string();
        let max_sig = sign(&max_ts, body);
        assert!(!client.verify_webhook_signature(&max_ts, body, &max_sig));
    }
}
