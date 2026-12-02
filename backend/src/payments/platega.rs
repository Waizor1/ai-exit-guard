use crate::config::PlategaConfig;
use crate::crypto::ct_eq;
use crate::payments::{
    parse_finite_amount, NormalizedPaymentStatus, PaymentCreateResult, PaymentStatusResult,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;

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
}
