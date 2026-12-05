use crate::config::PlategaConfig;
use crate::crypto::ct_eq;
use crate::payments::{
    parse_finite_amount, parse_non_negative_amount, NormalizedPaymentStatus, PaymentCreateResult,
    PaymentStatusResult,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct PlategaPayoutResult {
    pub tx_id: String,
    pub status: String,
    pub amount_usdt_debited: Option<f64>,
    pub native_amount: Option<f64>,
    pub provider_fee_usdt: Option<f64>,
}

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

    pub fn gateway_cost_pct(&self) -> f64 {
        self.cfg.gateway_cost_pct
    }

    pub fn payout_fee_usdt(&self) -> f64 {
        self.cfg.payout_fee_usdt
    }

    pub fn payout_free_threshold_usdt(&self) -> f64 {
        self.cfg.payout_free_threshold_usdt
    }

    pub fn estimated_payout_fee_usdt(&self, amount_usdt: f64) -> f64 {
        if amount_usdt >= self.cfg.payout_free_threshold_usdt {
            0.0
        } else {
            self.cfg.payout_fee_usdt
        }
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

    /// Official Platega Payout API signature (`PG-HMAC`):
    /// `Base64(HMAC-SHA256(SECRET, "METHOD\nPATH\nts\nidempotency-key\nsha256_hex(body)"))`.
    pub fn compute_payout_hmac(
        secret: &str,
        method: &str,
        path: &str,
        ts_secs: i64,
        idempotency_key: &str,
        raw_body: &str,
    ) -> Result<String> {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
            .map_err(|_| anyhow!("invalid platega payout secret"))?;
        let body_hash = hex::encode(Sha256::digest(raw_body.as_bytes()));
        let msg = format!(
            "{}\n{}\n{}\n{}\n{}",
            method.to_ascii_uppercase(),
            path,
            ts_secs,
            idempotency_key,
            body_hash
        );
        mac.update(msg.as_bytes());
        Ok(B64.encode(mac.finalize().into_bytes()))
    }

    /// Fetch available USDT balance from Platega `/balance/all` (accepting `0.0`).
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
                if let Some(avail) = entry.get("available").and_then(parse_non_negative_amount) {
                    return Ok(Some(avail));
                }
                let total = entry
                    .get("amount")
                    .and_then(parse_non_negative_amount)
                    .unwrap_or(0.0);
                let frozen = entry
                    .get("frozenBalance")
                    .and_then(parse_non_negative_amount)
                    .unwrap_or(0.0);
                let dispute_frozen = entry
                    .get("disputeFrozenBalance")
                    .and_then(parse_non_negative_amount)
                    .unwrap_or(0.0);
                return Ok(Some((total - frozen - dispute_frozen).max(0.0)));
            }
        }
        Ok(Some(0.0))
    }

    /// Execute an automatic USDT crypto payout via Platega Payout API (`POST /api/v1/payouts/crypto`).
    pub async fn create_crypto_payout(
        &self,
        idempotency_key: &str,
        wallet_address: &str,
        amount_usdt: f64,
    ) -> Result<PlategaPayoutResult> {
        if !amount_usdt.is_finite() || amount_usdt < 10.0 {
            bail!("platega crypto payout minimum is 10 USDT");
        }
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
                "network": self.cfg.payout_network,
                "amount": amount_usdt,
                "payoutMethod": "CRYPTO"
            })
        };
        let raw_body = serde_json::to_string(&payload)?;
        let ts = Utc::now().timestamp();
        let sig = Self::compute_payout_hmac(secret, "POST", path, ts, idempotency_key, &raw_body)?;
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
            .get("withdrawalRecordId")
            .or_else(|| data.get("id"))
            .or_else(|| data.get("payoutId"))
            .or_else(|| data.get("transactionId"))
            .and_then(|v| v.as_str())
            .unwrap_or(idempotency_key)
            .to_string();
        let payout_status = data
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("CREATED")
            .to_string();
        let amount_usdt_debited = data
            .get("amountUsdtDebited")
            .and_then(parse_non_negative_amount);
        let native_amount = data.get("nativeAmount").and_then(parse_non_negative_amount);
        let provider_fee_usdt = data.get("providerFee").and_then(parse_non_negative_amount);
        Ok(PlategaPayoutResult {
            tx_id,
            status: payout_status,
            amount_usdt_debited,
            native_amount,
            provider_fee_usdt,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_platega_cfg() -> PlategaConfig {
        PlategaConfig {
            base_url: "https://app.platega.io".into(),
            merchant_id: "m_1".into(),
            secret: "s_1".into(),
            payment_method: Some(2),
            min_charge_rub: 100,
            gateway_cost_pct: 7.0,
            payout_kid: Some("kid_1".into()),
            payout_secret: Some("super_secret_key".into()),
            payout_wallet_id: None,
            payout_network: "TRX-TRC20".into(),
            payout_fee_usdt: 3.0,
            payout_free_threshold_usdt: 1000.0,
        }
    }

    #[test]
    fn payout_hmac_matches_canonical_newline_sha256_base64_spec() {
        let secret = "super_secret_key";
        let get_sig =
            PlategaClient::compute_payout_hmac(secret, "GET", "/api/v1/sbp-banks", 1719403200, "", "")
                .unwrap();
        let expected_get_msg =
            "GET\n/api/v1/sbp-banks\n1719403200\n\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(expected_get_msg.as_bytes());
        assert_eq!(get_sig, B64.encode(mac.finalize().into_bytes()));

        let body = r#"{"walletAddress":"T123","amount":300,"payoutMethod":"CRYPTO"}"#;
        let idem = "00000000-0000-0000-0000-446655440000";
        let post_sig = PlategaClient::compute_payout_hmac(
            secret,
            "post",
            "/api/v1/payouts/crypto",
            1719403200,
            idem,
            body,
        )
        .unwrap();
        let body_hex = hex::encode(Sha256::digest(body.as_bytes()));
        let expected_post_msg = format!(
            "POST\n/api/v1/payouts/crypto\n1719403200\n{idem}\n{body_hex}"
        );
        let mut mac2 = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac2.update(expected_post_msg.as_bytes());
        assert_eq!(post_sig, B64.encode(mac2.finalize().into_bytes()));
    }

    #[test]
    fn estimated_payout_fee_respects_free_threshold() {
        let client = PlategaClient::new(reqwest::Client::new(), test_platega_cfg());
        assert!((client.estimated_payout_fee_usdt(300.0) - 3.0).abs() < 1e-9);
        assert!((client.estimated_payout_fee_usdt(999.99) - 3.0).abs() < 1e-9);
        assert!((client.estimated_payout_fee_usdt(1000.0) - 0.0).abs() < 1e-9);
        assert!((client.estimated_payout_fee_usdt(1365.48) - 0.0).abs() < 1e-9);
    }
}
