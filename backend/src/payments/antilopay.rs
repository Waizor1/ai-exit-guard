use crate::config::AntilopayConfig;
use crate::payments::{
    parse_finite_amount, NormalizedPaymentStatus, PaymentCreateResult, PaymentStatusResult,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rsa::{
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey},
    pkcs1v15::{Signature, SigningKey, VerifyingKey},
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    signature::{SignatureEncoding, Signer, Verifier},
    RsaPrivateKey, RsaPublicKey,
};
use serde_json::json;
use sha2::Sha256;
use std::net::IpAddr;

#[derive(Clone)]
pub struct AntilopayClient {
    http: reqwest::Client,
    cfg: AntilopayConfig,
    private_key: RsaPrivateKey,
    callback_public_key: RsaPublicKey,
}

impl AntilopayClient {
    pub fn new(http: reqwest::Client, cfg: AntilopayConfig) -> Result<Self> {
        let private_key = parse_rsa_private_key(&cfg.private_key)
            .context("invalid ANTILOPAY_PRIVATE_KEY")?;
        let callback_public_key = parse_rsa_public_key(&cfg.callback_public_key)
            .context("invalid ANTILOPAY_CALLBACK_PUBLIC_KEY")?;
        Ok(Self {
            http,
            cfg,
            private_key,
            callback_public_key,
        })
    }

    pub fn min_charge_rub(&self) -> i64 {
        self.cfg.min_charge_rub
    }

    pub fn is_callback_ip_allowed(&self, ip: IpAddr) -> bool {
        self.cfg.allowed_callback_ips.is_empty() || self.cfg.allowed_callback_ips.contains(&ip)
    }

    pub fn sign_body(&self, body: &[u8]) -> String {
        let signing_key = SigningKey::<Sha256>::new(self.private_key.clone());
        let sig = signing_key.sign(body);
        B64.encode(sig.to_bytes())
    }

    pub fn verify_webhook_signature(&self, raw_body: &[u8], sig_b64: &str) -> bool {
        let Ok(sig_bytes) = B64.decode(sig_b64.trim()) else {
            return false;
        };
        let Ok(sig) = Signature::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        let verifying_key = VerifyingKey::<Sha256>::new(self.callback_public_key.clone());
        verifying_key.verify(raw_body, &sig).is_ok()
    }

    /// Create an Antilopay SBP redirect payment.
    /// Deliberately omits `prefer_methods` (prod project has SBP-only enabled) and uses neutral
    /// product copy (`"Цифровые услуги Vectra"`).
    pub async fn create_payment(
        &self,
        order_id: &str,
        amount_rub: i64,
        success_url: &str,
        fail_url: &str,
        customer_email: Option<&str>,
    ) -> Result<PaymentCreateResult> {
        let email = customer_email
            .map(str::trim)
            .filter(|e| e.contains('@') && e.len() <= 160)
            .unwrap_or(&self.cfg.fallback_email);

        let body_val = json!({
            "project_identificator": self.cfg.project_id,
            "amount": amount_rub,
            "order_id": order_id,
            "currency": "RUB",
            "product_name": self.cfg.product_name,
            "product_type": "services",
            "description": format!("Заказ #{order_id}"),
            "success_url": success_url,
            "fail_url": fail_url,
            "customer": {
                "email": email
            }
        });
        // Compact JSON bytes signed verbatim.
        let body_bytes = serde_json::to_vec(&body_val)?;
        let signature = self.sign_body(&body_bytes);

        let url = format!("{}/payment/create", self.cfg.base_url);
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("X-Apay-Secret-Id", &self.cfg.secret_id)
            .header("X-Apay-Sign", &signature)
            .header("X-Apay-Sign-Version", "1")
            .body(body_bytes)
            .send()
            .await
            .context("antilopay create_payment request failed")?;

        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid antilopay create_payment JSON")?;
        if !status.is_success() || data.get("code").and_then(|v| v.as_i64()).unwrap_or(0) != 0 {
            let err = data
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("antilopay create failed");
            bail!("antilopay create_payment failed (HTTP {status}): {err}");
        }

        let payment_id = data
            .get("payment_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("antilopay response missing payment_id"))?
            .to_string();
        let payment_url = data
            .get("payment_url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("antilopay response missing payment_url"))?
            .to_string();

        Ok(PaymentCreateResult {
            provider: "antilopay".to_string(),
            provider_payment_id: payment_id,
            payment_url,
        })
    }

    /// Authoritative status check by merchant `order_id` (`POST /payment/check`).
    pub async fn check_payment(&self, order_id: &str) -> Result<PaymentStatusResult> {
        let body_val = json!({
            "project_identificator": self.cfg.project_id,
            "order_id": order_id
        });
        let body_bytes = serde_json::to_vec(&body_val)?;
        let signature = self.sign_body(&body_bytes);

        let url = format!("{}/payment/check", self.cfg.base_url);
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("X-Apay-Secret-Id", &self.cfg.secret_id)
            .header("X-Apay-Sign", &signature)
            .header("X-Apay-Sign-Version", "1")
            .body(body_bytes)
            .send()
            .await
            .context("antilopay payment/check request failed")?;

        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid antilopay check JSON")?;
        if !status.is_success() {
            bail!("antilopay payment/check returned HTTP {status}");
        }

        let raw_status = data
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let normalized = match raw_status.as_str() {
            "success" => NormalizedPaymentStatus::Succeeded,
            "fail" | "expired" | "cancelled" | "canceled" | "cancel" => {
                NormalizedPaymentStatus::Canceled
            }
            _ => NormalizedPaymentStatus::Pending,
        };

        let amount_rub = data
            .get("original_amount")
            .or_else(|| data.get("amount"))
            .and_then(parse_finite_amount);
        let currency = data
            .get("currency")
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

pub fn parse_rsa_private_key(raw: &str) -> Result<RsaPrivateKey> {
    let trimmed = raw.trim();
    if trimmed.contains("-----BEGIN") {
        return RsaPrivateKey::from_pkcs8_pem(trimmed)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(trimmed))
            .map_err(|e| anyhow!("RSA PEM private key parse error: {e}"));
    }
    let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let der = B64
        .decode(&clean)
        .context("base64 decode of RSA private key failed")?;
    RsaPrivateKey::from_pkcs8_der(&der)
        .or_else(|_| RsaPrivateKey::from_pkcs1_der(&der))
        .map_err(|e| anyhow!("RSA DER private key parse error: {e}"))
}

pub fn parse_rsa_public_key(raw: &str) -> Result<RsaPublicKey> {
    let trimmed = raw.trim();
    if trimmed.contains("-----BEGIN") {
        return RsaPublicKey::from_public_key_pem(trimmed)
            .or_else(|_| RsaPublicKey::from_pkcs1_pem(trimmed))
            .map_err(|e| anyhow!("RSA PEM public key parse error: {e}"));
    }
    let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let der = B64
        .decode(&clean)
        .context("base64 decode of RSA public key failed")?;
    RsaPublicKey::from_public_key_der(&der)
        .or_else(|_| RsaPublicKey::from_pkcs1_der(&der))
        .map_err(|e| anyhow!("RSA DER public key parse error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};

    #[test]
    fn rsa_der_base64_sign_and_verify_roundtrip() {
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);

        let priv_b64 = B64.encode(priv_key.to_pkcs8_der().unwrap().as_bytes());
        let pub_b64 = B64.encode(pub_key.to_public_key_der().unwrap().as_bytes());

        let cfg = AntilopayConfig {
            base_url: "https://example.invalid".into(),
            project_id: "proj_1".into(),
            secret_id: "sec_1".into(),
            private_key: priv_b64,
            callback_public_key: pub_b64,
            allowed_callback_ips: Default::default(),
            min_charge_rub: 50,
            product_name: "Цифровые услуги Vectra".into(),
            fallback_email: "noemail@vectra-pro.net".into(),
            gateway_cost_pct: 0.0,
        };
        let client = AntilopayClient::new(reqwest::Client::new(), cfg).unwrap();
        let body = br#"{"order_id":"ord_123","status":"SUCCESS","original_amount":490}"#;
        let sig = client.sign_body(body);
        assert!(client.verify_webhook_signature(body, &sig));
        assert!(!client.verify_webhook_signature(br#"{"tampered":true}"#, &sig));
    }
}
