use crate::config::BuveiConfig;
use crate::countries;
use crate::crypto::{ct_eq, generate_token_id};
use anyhow::{anyhow, bail, Context, Result};
use axum::http::HeaderMap;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, warn};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct IssuedCardDetails {
    pub provider: String,
    pub provider_card_id: String,
    pub card_number: String,
    pub card_exp: String,
    pub card_cvc: String,
    pub billing_address: String,
    pub country: String,
    pub amount_usd: i32,
    pub last_four: String,
}

#[derive(Debug, Clone)]
pub struct ParsedBuveiWebhookEvent {
    pub event_id: String,
    pub event_type: String,
    pub provider_card_id: String,
    pub merchant: String,
    pub amount_cents: Option<i64>,
    pub currency: String,
    pub status: String,
    pub balance_cents: Option<i64>,
    pub otp_code: Option<String>,
}

#[derive(Clone)]
pub struct BuveiClient {
    http: reqwest::Client,
    cfg: BuveiConfig,
    balance_cache: Arc<RwLock<Option<f64>>>,
}

impl BuveiClient {
    pub fn new(http: reqwest::Client, cfg: BuveiConfig) -> Self {
        Self {
            http,
            cfg,
            balance_cache: Arc::new(RwLock::new(None)),
        }
    }

    pub fn billing_address(&self) -> &str {
        &self.cfg.billing_address
    }

    pub fn deposit_address(&self) -> Option<&str> {
        self.cfg
            .deposit_usdt_trc20
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub async fn cached_balance_usd(&self) -> Option<f64> {
        *self.balance_cache.read().await
    }

    /// Sign a Buvei OpenAPI v1 request: `Base64(HMAC-SHA256("{ts_ms}.{METHOD}.{path}.{nonce}[.{body}]", api_secret))`.
    pub fn compute_signature(
        method: &str,
        path: &str,
        ts_ms: i64,
        nonce: &str,
        body_str: Option<&str>,
        api_secret: &str,
    ) -> Result<String> {
        let upper_method = method.to_ascii_uppercase();
        let mut payload = format!("{ts_ms}.{upper_method}.{path}.{nonce}");
        if matches!(upper_method.as_str(), "POST" | "PUT" | "PATCH") {
            if let Some(b) = body_str.filter(|s| !s.is_empty()) {
                payload.push('.');
                payload.push_str(b);
            }
        }
        let mut mac = HmacSha256::new_from_slice(api_secret.as_bytes())
            .map_err(|_| anyhow!("invalid buvei secret length"))?;
        mac.update(payload.as_bytes());
        Ok(B64.encode(mac.finalize().into_bytes()))
    }

    fn request_path(&self, suffix: &str) -> Result<String> {
        let full = format!("{}{}", self.cfg.base_url.trim_end_matches('/'), suffix);
        let u = url::Url::parse(&full).context("invalid buvei URL")?;
        Ok(u.path().to_string())
    }

    async fn signed_request(
        &self,
        method: &str,
        suffix: &str,
        body_val: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        let full_url = format!("{}{}", self.cfg.base_url.trim_end_matches('/'), suffix);
        let path = self.request_path(suffix)?;
        let ts_ms = Utc::now().timestamp_millis();
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let body_str = match body_val {
            Some(v) => Some(serde_json::to_string(v)?),
            None => None,
        };
        let sig = Self::compute_signature(
            method,
            &path,
            ts_ms,
            &nonce,
            body_str.as_deref(),
            &self.cfg.api_secret,
        )?;

        let mut req = match method {
            "GET" => self.http.get(&full_url),
            "POST" => self.http.post(&full_url),
            other => bail!("unsupported buvei method: {other}"),
        };
        req = req
            .header("Accept", "application/json")
            .header("X-API-Key", &self.cfg.api_key)
            .header("X-Timestamp", ts_ms.to_string())
            .header("X-Nonce", &nonce)
            .header("X-Signature", sig);
        if let Some(ik) = idempotency_key {
            req = req.header("X-Idempotency-Key", ik);
        }
        if let Some(ref b) = body_str {
            req = req
                .header("Content-Type", "application/json")
                .body(b.clone());
        }

        let resp = req.send().await.context("buvei API request failed")?;
        let status = resp.status();
        let val: Value = resp.json().await.context("invalid buvei JSON")?;
        if !status.is_success() {
            bail!("buvei HTTP {status}: {val}");
        }
        let code = val.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
        if code != 0 {
            let msg = val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("buvei error");
            bail!("buvei code={code}: {msg}");
        }
        Ok(val)
    }

    pub async fn get_balance_usd(&self) -> Result<f64> {
        let val = self.signed_request("GET", "/wallet/balance", None, None).await?;
        let usd = extract_balance_usd(&val)
            .ok_or_else(|| anyhow!("buvei wallet/balance missing USD amount"))?;
        *self.balance_cache.write().await = Some(usd);
        Ok(usd)
    }

    pub async fn refresh_balance_usd(&self) -> Result<f64> {
        self.get_balance_usd().await
    }

    pub async fn create_card(
        &self,
        amount_usd: i32,
        order_id: &str,
        issue_fee_usd: f64,
    ) -> Result<IssuedCardDetails> {
        let bal = self.get_balance_usd().await?;
        let needed = f64::from(amount_usd) + issue_fee_usd;
        if bal < needed {
            bail!("buvei wallet balance (${bal:.2}) insufficient for ${amount_usd} card");
        }

        let mut body = json!({
            "currency": "USD",
            "initial_balance": i64::from(amount_usd) * 100,
            "card_label": order_id,
        });
        if let Some(ref bin) = self.cfg.bin_id {
            if !bin.trim().is_empty() {
                body["bin_id"] = json!(bin.trim());
            }
        }
        let val = self
            .signed_request("POST", "/cards", Some(&body), Some(order_id))
            .await?;
        let data = val.get("data").unwrap_or(&val);
        let card_id = data
            .get("cardId")
            .or_else(|| data.get("id"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("buvei create card missing cardId"))?
            .to_string();

        let mut pan = data
            .get("pan")
            .or_else(|| data.get("cardNumber"))
            .or_else(|| data.get("number"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let mut exp = extract_expiry(data).unwrap_or_default();
        let mut cvc = data
            .get("cvv")
            .or_else(|| data.get("cvc"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        // If PAN or CVV is masked in the creation payload, fetch sensitive details endpoint.
        if pan.is_empty() || pan.contains('*') || pan.contains('x') || cvc.is_empty() || cvc.contains('*') {
            for suffix in [format!("/cards/{card_id}/sensitive"), format!("/cards/{card_id}")] {
                if let Ok(det_val) = self.signed_request("GET", &suffix, None, None).await {
                    let det = det_val.get("data").unwrap_or(&det_val);
                    if let Some(p) = det
                        .get("pan")
                        .or_else(|| det.get("cardNumber"))
                        .or_else(|| det.get("number"))
                        .and_then(|v| v.as_str())
                    {
                        if !p.contains('*') && !p.contains('x') && p.len() >= 12 {
                            pan = p.trim().to_string();
                        }
                    }
                    if exp.is_empty() {
                        if let Some(e) = extract_expiry(det) {
                            exp = e;
                        }
                    }
                    if let Some(c) = det
                        .get("cvv")
                        .or_else(|| det.get("cvc"))
                        .and_then(|v| v.as_str())
                    {
                        if !c.contains('*') && c.len() >= 3 {
                            cvc = c.trim().to_string();
                        }
                    }
                    if !pan.is_empty() && !cvc.is_empty() {
                        break;
                    }
                }
            }
        }

        if pan.is_empty() || cvc.is_empty() || exp.is_empty() {
            bail!("buvei card {card_id} missing full PAN/EXP/CVV after lookup");
        }
        let digits: String = pan.chars().filter(|c| c.is_ascii_digit()).collect();
        let last_four = digits
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>();

        let _ = self.get_balance_usd().await;
        info!(card_id = %card_id, last_four = %last_four, amount_usd, "issued reloadable Buvei 3DS card");
        Ok(IssuedCardDetails {
            provider: "buvei".to_string(),
            provider_card_id: card_id,
            card_number: format_pan_groups(&digits),
            card_exp: exp,
            card_cvc: cvc,
            billing_address: self.cfg.billing_address.clone(),
            country: countries::display_ru("US"),
            amount_usd,
            last_four,
        })
    }

    pub async fn fund_card(
        &self,
        provider_card_id: &str,
        amount_usd: i32,
        topup_order_id: &str,
    ) -> Result<()> {
        let bal = self.get_balance_usd().await?;
        if bal < f64::from(amount_usd) {
            bail!("buvei wallet balance (${bal:.2}) insufficient to fund +${amount_usd}");
        }
        let body = json!({
            "amount": i64::from(amount_usd) * 100
        });
        let suffix = format!("/cards/{provider_card_id}/funding");
        self.signed_request("POST", &suffix, Some(&body), Some(topup_order_id))
            .await?;
        let _ = self.get_balance_usd().await;
        Ok(())
    }

    pub fn verify_webhook(&self, headers: &HeaderMap, raw_body: &[u8]) -> bool {
        let sig = headers
            .get("x-signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim();
        if sig.is_empty() {
            return false;
        }
        let secret = self
            .cfg
            .webhook_secret
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.cfg.api_secret);
        let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
            return false;
        };

        // 1. Check raw-body HMAC (Base64 and Hex)
        mac.update(raw_body);
        let raw_digest = mac.finalize().into_bytes();
        if ct_eq(sig, &B64.encode(raw_digest)) || ct_eq(&sig.to_ascii_lowercase(), &hex::encode(raw_digest)) {
            return true;
        }

        // 2. Check OpenAPI v1 signed webhook format (`{ts}.POST.{path}.{nonce}.{raw_body}`)
        let ts = headers
            .get("x-timestamp")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim();
        let nonce = headers
            .get("x-nonce")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim();
        if !ts.is_empty() && !nonce.is_empty() {
            let body_str = std::str::from_utf8(raw_body).unwrap_or("");
            if let Ok(ts_i64) = ts.parse::<i64>() {
                for path in ["/v1/guard/webhooks/buvei", "/api/v1/guard/webhooks/buvei"] {
                    if let Ok(expected) =
                        Self::compute_signature("POST", path, ts_i64, nonce, Some(body_str), secret)
                    {
                        if ct_eq(sig, &expected) {
                            return true;
                        }
                    }
                }
            }
        }
        warn!("rejected Buvei webhook with invalid signature");
        false
    }
}

pub fn dry_run_issue_card(order_id: &str, amount_usd: i32, billing_address: &str) -> IssuedCardDetails {
    let suffix = format!(
        "{:04}",
        order_id.bytes().fold(1042u32, |acc, b| (acc * 33 + u32::from(b)) % 10000)
    );
    IssuedCardDetails {
        provider: "dry_run".to_string(),
        provider_card_id: format!("dry_card_{}", generate_token_id("bc")),
        card_number: format!("4532 8910 2345 {suffix}"),
        card_exp: "12/29".to_string(),
        card_cvc: "842".to_string(),
        billing_address: billing_address.to_string(),
        country: countries::display_ru("US"),
        amount_usd,
        last_four: suffix,
    }
}

pub fn parse_webhook_event(raw_body: &[u8]) -> Result<ParsedBuveiWebhookEvent> {
    let val: Value = serde_json::from_slice(raw_body).context("invalid buvei webhook JSON")?;
    let data = val.get("data").unwrap_or(&val);
    let provider_card_id = data
        .get("cardId")
        .or_else(|| data.get("card_id"))
        .or_else(|| data.pointer("/card/id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("buvei webhook missing cardId"))?
        .to_string();

    let event_type = val
        .get("event")
        .or_else(|| val.get("eventType"))
        .or_else(|| val.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("TRANSACTION")
        .to_ascii_uppercase();

    let event_id = val
        .get("eventId")
        .or_else(|| data.get("operationId"))
        .or_else(|| data.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let h = crate::crypto::sha256_hex(std::str::from_utf8(raw_body).unwrap_or(""));
            format!("bv_{}", &h[..20])
        });

    let merchant = data
        .get("merchantName")
        .or_else(|| data.get("merchant"))
        .or_else(|| data.get("description"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let amount_cents = data.get("amount").and_then(|v| v.as_i64());
    let currency = data
        .get("currency")
        .and_then(|v| v.as_str())
        .unwrap_or("USD")
        .trim()
        .to_ascii_uppercase();
    let status = data
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("PENDING")
        .trim()
        .to_ascii_uppercase();
    let balance_cents = data
        .get("availableBalance")
        .or_else(|| data.get("cardBalance"))
        .or_else(|| data.get("balance"))
        .and_then(|v| v.as_i64());

    let otp_code = extract_otp_from_value(data)
        .or_else(|| extract_otp_from_value(&val));

    Ok(ParsedBuveiWebhookEvent {
        event_id,
        event_type,
        provider_card_id,
        merchant,
        amount_cents,
        currency,
        status,
        balance_cents,
        otp_code,
    })
}

fn extract_otp_from_value(v: &Value) -> Option<String> {
    for key in ["otp", "otpCode", "threeDsCode", "verificationCode", "authCode", "code"] {
        if let Some(raw) = v.get(key).and_then(|x| match x {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }) {
            if (4..=8).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_digit()) {
                return Some(raw);
            }
        }
    }
    for text_key in ["message", "description", "memo", "remark"] {
        if let Some(txt) = v.get(text_key).and_then(|x| x.as_str()) {
            let low = txt.to_ascii_lowercase();
            if low.contains("3ds") || low.contains("otp") || low.contains("code") || low.contains("verif") {
                for tok in txt.split(|c: char| !c.is_ascii_digit()) {
                    if (4..=8).contains(&tok.len()) {
                        return Some(tok.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_balance_usd(val: &Value) -> Option<f64> {
    let data = val.get("data").unwrap_or(val);
    // Buvei returns integer cents on `available` / `balance` in open-api/v1.
    for key in ["availableUsd", "balanceUsd"] {
        if let Some(n) = data.get(key).and_then(|v| v.as_f64()) {
            if n.is_finite() {
                return Some(n);
            }
        }
    }
    for key in ["available", "availableBalance", "balance"] {
        if let Some(v) = data.get(key) {
            if let Some(cents) = v.as_i64() {
                return Some((cents as f64) / 100.0);
            }
            if let Some(f) = v.as_f64() {
                if f.is_finite() {
                    return Some(f);
                }
            }
        }
    }
    None
}

fn extract_expiry(v: &Value) -> Option<String> {
    if let Some(exp) = v.get("expiry").or_else(|| v.get("exp")).and_then(|x| x.as_str()) {
        let trimmed = exp.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let mm = v
        .get("expiryMonth")
        .or_else(|| v.get("expMonth"))
        .and_then(|x| x.as_i64())?;
    let yy_raw = v
        .get("expiryYear")
        .or_else(|| v.get("expYear"))
        .and_then(|x| x.as_i64())?;
    let yy = yy_raw % 100;
    Some(format!("{mm:02}/{yy:02}"))
}

fn format_pan_groups(digits: &str) -> String {
    digits
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_buvei_openapi_spec() {
        let sig = BuveiClient::compute_signature(
            "POST",
            "/open-api/v1/cards/card_1/funding",
            1700000000123,
            "nonce1234",
            Some(r#"{"amount":5000}"#),
            "sec_test",
        )
        .unwrap();
        let mut mac = HmacSha256::new_from_slice(b"sec_test").unwrap();
        mac.update(br#"1700000000123.POST./open-api/v1/cards/card_1/funding.nonce1234.{"amount":5000}"#);
        let expected = B64.encode(mac.finalize().into_bytes());
        assert_eq!(sig, expected);
    }

    #[test]
    fn webhook_otp_parser_extracts_3ds_code() {
        let raw = br#"{
            "event": "TRANSACTION",
            "eventId": "evt_3ds_1",
            "data": {
                "cardId": "card_99",
                "merchantName": "ANTHROPIC",
                "amount": 2000,
                "currency": "USD",
                "status": "OTP_REQUIRED",
                "message": "Your 3DS verification code is 482910 for Anthropic"
            }
        }"#;
        let parsed = parse_webhook_event(raw).unwrap();
        assert_eq!(parsed.provider_card_id, "card_99");
        assert_eq!(parsed.otp_code.as_deref(), Some("482910"));
        assert_eq!(parsed.merchant, "ANTHROPIC");
    }
}
