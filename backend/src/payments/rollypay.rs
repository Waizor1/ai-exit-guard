use crate::config::RollyPayConfig;
use crate::crypto::ct_eq;
use crate::payments::{
    parse_finite_amount, NormalizedPaymentStatus, PaymentCreateResult, PaymentStatusResult,
};
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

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
            gateway_cost_pct: 1.0,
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
