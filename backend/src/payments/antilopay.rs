use crate::config::AntilopayConfig;
use crate::payments::{
    parse_finite_amount, parse_non_negative_amount, NormalizedPaymentStatus, PaymentCreateResult,
    PaymentStatusResult,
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
use serde::Serialize;
use serde_json::json;
use sha2::Sha256;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize)]
pub struct AntilopayBalance {
    pub rub_available: f64,
    pub rub_blocked: f64,
    pub rub_withdraw: f64,
    pub usd_available: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct AntilopayPayoutResult {
    pub withdraw_id: String,
    pub amount_rub: f64,
    pub estimated_fee_rub: f64,
    pub estimated_fee_usdt: f64,
}

#[derive(Clone)]
pub struct AntilopayClient {
    http: reqwest::Client,
    cfg: AntilopayConfig,
    private_key: RsaPrivateKey,
    callback_public_key: RsaPublicKey,
    payout_private_key: Option<RsaPrivateKey>,
}

impl AntilopayClient {
    pub fn new(http: reqwest::Client, cfg: AntilopayConfig) -> Result<Self> {
        let private_key = parse_rsa_private_key(&cfg.private_key)
            .context("invalid ANTILOPAY_PRIVATE_KEY")?;
        let callback_public_key = parse_rsa_public_key(&cfg.callback_public_key)
            .context("invalid ANTILOPAY_CALLBACK_PUBLIC_KEY")?;
        let payout_private_key = match cfg
            .payout_private_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(pk) => Some(
                parse_rsa_private_key(pk)
                    .context("invalid ANTILOPAY_PAYOUT_PRIVATE_KEY")?,
            ),
            None => None,
        };
        Ok(Self {
            http,
            cfg,
            private_key,
            callback_public_key,
            payout_private_key,
        })
    }

    pub fn min_charge_rub(&self) -> i64 {
        self.cfg.min_charge_rub
    }

    pub fn gateway_cost_pct(&self) -> f64 {
        self.cfg.gateway_cost_pct
    }

    pub fn payout_fee_pct(&self) -> f64 {
        self.cfg.payout_fee_pct
    }

    pub fn payout_fee_fixed_rub(&self) -> f64 {
        self.cfg.payout_fee_fixed_rub
    }

    pub fn has_payout_credentials(&self) -> bool {
        self.payout_private_key.is_some()
    }

    /// Compute `(amount_rub, fee_rub, total_rub_needed)` for a target USDT payout under
    /// `fee_type: "BALANCE"` (`amount_rub * fee_pct/100 + fee_fixed_rub`).
    pub fn required_rub_for_usdt(&self, target_usdt: f64, usdt_rub_rate: f64) -> (f64, f64, f64) {
        let amount_rub = (target_usdt * usdt_rub_rate).ceil();
        let fee_rub = amount_rub * (self.cfg.payout_fee_pct / 100.0) + self.cfg.payout_fee_fixed_rub;
        (amount_rub, fee_rub, amount_rub + fee_rub)
    }

    pub fn sign_payout_body(&self, body: &[u8]) -> Result<String> {
        let pk = self
            .payout_private_key
            .as_ref()
            .ok_or_else(|| anyhow!("ANTILOPAY_PAYOUT_PRIVATE_KEY is not configured"))?;
        let signing_key = SigningKey::<Sha256>::new(pk.clone());
        let sig = signing_key.sign(body);
        Ok(B64.encode(sig.to_bytes()))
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

    /// Query project RUB / USD balances (`POST /project/balance`).
    pub async fn get_balance(&self) -> Result<AntilopayBalance> {
        let body_val = json!({
            "project_identificator": self.cfg.project_id
        });
        let body_bytes = serde_json::to_vec(&body_val)?;
        let signature = self.sign_body(&body_bytes);

        let url = format!("{}/project/balance", self.cfg.base_url);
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
            .context("antilopay project/balance request failed")?;
        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid antilopay project/balance JSON")?;
        let code = data.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        if !status.is_success() || code != 0 {
            let err = data
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("project/balance failed");
            bail!("antilopay project/balance failed (HTTP {status}, code={code}): {err}");
        }
        let rub = data.get("rub").unwrap_or(&serde_json::Value::Null);
        let rub_available = rub
            .get("available")
            .and_then(parse_non_negative_amount)
            .unwrap_or(0.0);
        let rub_blocked = rub
            .get("blocked")
            .and_then(parse_non_negative_amount)
            .unwrap_or(0.0);
        let rub_withdraw = rub
            .get("withdraw")
            .and_then(parse_non_negative_amount)
            .unwrap_or(0.0);
        let usd_available = data
            .get("usd")
            .and_then(|u| u.get("available"))
            .and_then(parse_non_negative_amount);
        Ok(AntilopayBalance {
            rub_available,
            rub_blocked,
            rub_withdraw,
            usd_available,
        })
    }

    /// Query current USDT/RUB payout rate (`GET /withdraw/ratio`).
    /// Sends explicit `User-Agent` and `X-Apay-Secret-Id` to satisfy Antilopay WAF.
    pub async fn get_usdt_rub_ratio(&self) -> Result<f64> {
        let url = format!("{}/withdraw/ratio", self.cfg.base_url);
        let resp = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .header("User-Agent", "guard-store/1.0")
            .header("X-Apay-Secret-Id", &self.cfg.secret_id)
            .send()
            .await
            .context("antilopay withdraw/ratio request failed")?;
        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid antilopay withdraw/ratio JSON")?;
        let code = data.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        if !status.is_success() || code != 0 {
            let err = data
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("withdraw/ratio failed");
            bail!("antilopay withdraw/ratio failed (HTTP {status}, code={code}): {err}");
        }
        data.get("USDTRUB")
            .and_then(parse_finite_amount)
            .ok_or_else(|| anyhow!("antilopay withdraw/ratio USDTRUB unavailable"))
    }

    /// Execute a TRC20 USDT payout from Antilopay RUB balance (`POST /withdraw/create`).
    pub async fn create_usdt_payout(
        &self,
        order_id: &str,
        wallet_address: &str,
        target_usdt: f64,
        usdt_rub_rate: f64,
    ) -> Result<AntilopayPayoutResult> {
        if !target_usdt.is_finite() || target_usdt <= 0.0 {
            bail!("invalid Antilopay target_usdt: {target_usdt}");
        }
        if !usdt_rub_rate.is_finite() || usdt_rub_rate <= 0.0 {
            bail!("invalid Antilopay usdt_rub_rate: {usdt_rub_rate}");
        }
        let (amount_rub, fee_rub, _) = self.required_rub_for_usdt(target_usdt, usdt_rub_rate);
        if amount_rub < 1000.0 {
            bail!("antilopay TRON USDT payout minimum is 1000 RUB");
        }

        let body_val = json!({
            "project_identificator": self.cfg.project_id,
            "order_id": order_id,
            "amount": amount_rub,
            "method": "CRYPTO_TRON_USDT",
            "account": wallet_address.trim(),
            "fee_type": "BALANCE",
            "comment": "Vectra AutoTreasury"
        });
        let body_bytes = serde_json::to_vec(&body_val)?;
        let signature = self.sign_payout_body(&body_bytes)?;

        let url = format!("{}/withdraw/create", self.cfg.base_url);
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
            .context("antilopay withdraw/create request failed")?;
        let status = resp.status();
        let data: serde_json::Value = resp
            .json()
            .await
            .context("invalid antilopay withdraw/create JSON")?;
        let code = data.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        if !status.is_success() || code != 0 {
            let err = data
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("withdraw/create failed");
            bail!("antilopay withdraw/create failed (HTTP {status}, code={code}): {err}");
        }
        let withdraw_id = data
            .get("withdraw_id")
            .and_then(|v| v.as_str())
            .unwrap_or(order_id)
            .to_string();
        Ok(AntilopayPayoutResult {
            withdraw_id,
            amount_rub,
            estimated_fee_rub: fee_rub,
            estimated_fee_usdt: fee_rub / usdt_rub_rate,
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
            private_key: priv_b64.clone(),
            callback_public_key: pub_b64,
            allowed_callback_ips: Default::default(),
            min_charge_rub: 50,
            product_name: "Цифровые услуги Vectra".into(),
            fallback_email: "noemail@vectra-pro.net".into(),
            gateway_cost_pct: 4.5,
            payout_private_key: Some(priv_b64.clone()),
            payout_fee_pct: 4.0,
            payout_fee_fixed_rub: 300.0,
        };
        let client = AntilopayClient::new(reqwest::Client::new(), cfg).unwrap();
        let body = br#"{"order_id":"ord_123","status":"SUCCESS","original_amount":490}"#;
        let sig = client.sign_body(body);
        assert!(client.verify_webhook_signature(body, &sig));
        assert!(!client.verify_webhook_signature(br#"{"tampered":true}"#, &sig));

        assert!(client.has_payout_credentials());
        let payout_sig = client.sign_payout_body(body).unwrap();
        assert!(client.verify_webhook_signature(body, &payout_sig));

        let (amt_rub, fee_rub, total_rub) = client.required_rub_for_usdt(300.0, 87.21);
        assert_eq!(amt_rub, 26163.0);
        assert!((fee_rub - (26163.0 * 0.04 + 300.0)).abs() < 1e-6);
        assert!((total_rub - (amt_rub + fee_rub)).abs() < 1e-6);
    }
}
