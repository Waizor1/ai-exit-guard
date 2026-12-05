pub mod antilopay;
pub mod platega;
pub mod rollypay;

use crate::config::Config;
use crate::payments::antilopay::AntilopayClient;
use crate::payments::platega::PlategaClient;
use crate::payments::rollypay::RollyPayClient;
use anyhow::{bail, Result};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::warn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NormalizedPaymentStatus {
    Pending,
    Succeeded,
    Canceled,
}

#[derive(Debug, Clone)]
pub struct PaymentCreateResult {
    pub provider: String,
    pub provider_payment_id: String,
    pub payment_url: String,
}

#[derive(Debug, Clone)]
pub struct PaymentStatusResult {
    pub status: NormalizedPaymentStatus,
    pub amount_rub: Option<f64>,
    pub currency: Option<String>,
}

fn parse_raw_finite_f64(v: &serde_json::Value) -> Option<f64> {
    let n = match v {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }?;
    n.is_finite().then_some(n)
}

/// Parse a JSON numeric or string payment amount, rejecting NaN, Inf, zero, and negative values.
pub fn parse_finite_amount(v: &serde_json::Value) -> Option<f64> {
    parse_raw_finite_f64(v).filter(|n| *n > 0.0)
}

/// Parse a JSON numeric or string non-negative balance, rate, or fee (`>= 0.0`, finite).
pub fn parse_non_negative_amount(v: &serde_json::Value) -> Option<f64> {
    parse_raw_finite_f64(v).filter(|n| *n >= 0.0)
}

/// Fail-closed validation of reported payment amount and currency (`RUB`).
/// For RUB-only gateways (Antilopay, Platega, RollyPay), an absent/empty currency field
/// defaults to `RUB`, while any non-empty non-`RUB` currency fails closed into `needs_review`.
/// Returns a concise failure reason suitable for `guard_orders.failure_reason` when invalid.
pub fn validate_payment_amount_and_currency(
    provider: &str,
    expected_rub: i64,
    paid_amount: Option<f64>,
    currency: Option<&str>,
) -> std::result::Result<(), String> {
    if let Some(curr) = currency.map(str::trim).filter(|s| !s.is_empty()) {
        if !curr.eq_ignore_ascii_case("RUB") {
            return Err(format!("{provider}_currency_mismatch"));
        }
    }
    let Some(paid) = paid_amount else {
        return Err(format!("{provider}_missing_amount"));
    };
    if !paid.is_finite() || paid <= 0.0 {
        return Err(format!("{provider}_invalid_amount"));
    }
    if paid + 1.0 < expected_rub as f64 {
        return Err(format!("{provider}_underpaid"));
    }
    Ok(())
}

/// Validate a provider-returned payment redirect URL before storing or returning to clients.
/// Requires `https://` in production; allows `http://` only in `dry_run` or localhost/loopback tests.
pub fn is_valid_payment_url(raw: &str, dry_run: bool) -> bool {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return false;
    };
    match parsed.scheme() {
        "https" => parsed.host_str().is_some(),
        "http" if dry_run => parsed.host_str().is_some(),
        "http" => matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1")),
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PaymentMethodInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub subtitle: &'static str,
    pub badge: &'static str,
}

#[derive(Clone)]
pub struct PaymentGateways {
    pub antilopay: Option<AntilopayClient>,
    pub platega: Option<PlategaClient>,
    pub rollypay: Option<RollyPayClient>,
    pub dry_run: bool,
    prefer_platega_for_treasury: Arc<AtomicBool>,
}

impl PaymentGateways {
    pub fn new(cfg: &Config, http: reqwest::Client) -> Result<Self> {
        let antilopay = match &cfg.antilopay {
            Some(c) => Some(AntilopayClient::new(http.clone(), c.clone())?),
            None => None,
        };
        let platega = cfg
            .platega
            .clone()
            .map(|c| PlategaClient::new(http.clone(), c));
        let rollypay = cfg.rollypay.clone().map(|c| RollyPayClient::new(http, c));
        Ok(Self {
            antilopay,
            platega,
            rollypay,
            dry_run: cfg.dry_run,
            prefer_platega_for_treasury: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn set_prefer_platega_for_treasury(&self, val: bool) {
        self.prefer_platega_for_treasury.store(val, Ordering::Relaxed);
    }

    pub fn prefer_platega_for_treasury(&self) -> bool {
        self.prefer_platega_for_treasury.load(Ordering::Relaxed)
    }

    pub fn provider_chain_for_method(&self, method_or_provider: &str, amount_rub: i64) -> Vec<&'static str> {
        let mut chain = Vec::new();
        let can_ap = self
            .antilopay
            .as_ref()
            .is_some_and(|c| amount_rub >= c.min_charge_rub());
        let can_pl = self
            .platega
            .as_ref()
            .is_some_and(|c| amount_rub >= c.min_charge_rub());
        let can_rp = self
            .rollypay
            .as_ref()
            .is_some_and(|c| amount_rub >= c.min_charge_rub());
        let prefer_pl = can_pl && self.prefer_platega_for_treasury();

        match method_or_provider {
            "sbp" | "card" => {
                if prefer_pl {
                    chain.push("platega");
                }
                if can_ap {
                    chain.push("antilopay");
                }
                if can_rp {
                    chain.push("rollypay");
                }
                if can_pl && !prefer_pl {
                    chain.push("platega");
                }
            }
            "crypto" if can_rp => {
                chain.push("rollypay");
            }
            "antilopay" if can_ap => chain.push("antilopay"),
            "platega" if can_pl => chain.push("platega"),
            "rollypay" if can_rp => chain.push("rollypay"),
            _ => {}
        }
        chain
    }

    pub fn enabled_methods_for_amount(&self, amount_rub: i64) -> Vec<PaymentMethodInfo> {
        let mut out = Vec::new();
        if !self.provider_chain_for_method("sbp", amount_rub).is_empty() {
            out.push(PaymentMethodInfo {
                id: "sbp",
                title: "СБП · по QR-коду",
                subtitle: "Мгновенная оплата в приложении банка РФ",
                badge: "Рекомендуем",
            });
        }
        if !self.provider_chain_for_method("card", amount_rub).is_empty() {
            out.push(PaymentMethodInfo {
                id: "card",
                title: "Банковская карта РФ",
                subtitle: "Мир, Visa и Mastercard российских банков",
                badge: "",
            });
        }
        if !self.provider_chain_for_method("crypto", amount_rub).is_empty() {
            out.push(PaymentMethodInfo {
                id: "crypto",
                title: "USDT / Криптовалюта",
                subtitle: "Быстрое зачисление криптовалютой",
                badge: "",
            });
        }
        out
    }

    /// Create a payment session with automatic multi-gateway failover for semantic methods (`sbp`/`card`/`crypto`).
    pub async fn create_payment_with_failover(
        &self,
        method_or_provider: &str,
        order_id: &str,
        amount_rub: i64,
        return_url: &str,
        fail_url: &str,
        customer_email: Option<&str>,
    ) -> Result<PaymentCreateResult> {
        let chain = self.provider_chain_for_method(method_or_provider, amount_rub);
        if chain.is_empty() {
            bail!("no payment gateway available for {method_or_provider} ({amount_rub} RUB)");
        }
        let mut last_err = None;
        for provider in chain {
            match self
                .create_payment(
                    provider,
                    order_id,
                    amount_rub,
                    return_url,
                    fail_url,
                    customer_email,
                )
                .await
            {
                Ok(res) => return Ok(res),
                Err(e) => {
                    warn!(
                        order_id,
                        method = method_or_provider,
                        provider,
                        error = %e,
                        "payment gateway failed; attempting next failover provider"
                    );
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all payment gateways failed")))
    }

    pub async fn create_payment(
        &self,
        provider: &str,
        order_id: &str,
        amount_rub: i64,
        return_url: &str,
        fail_url: &str,
        customer_email: Option<&str>,
    ) -> Result<PaymentCreateResult> {
        let res = match provider {
            "antilopay" => {
                let Some(client) = &self.antilopay else {
                    bail!("antilopay gateway is not enabled");
                };
                client
                    .create_payment(order_id, amount_rub, return_url, fail_url, customer_email)
                    .await?
            }
            "platega" => {
                let Some(client) = &self.platega else {
                    bail!("platega gateway is not enabled");
                };
                client
                    .create_payment(order_id, amount_rub, return_url, fail_url)
                    .await?
            }
            "rollypay" => {
                let Some(client) = &self.rollypay else {
                    bail!("rollypay gateway is not enabled");
                };
                client
                    .create_payment(order_id, amount_rub, return_url, fail_url)
                    .await?
            }
            other => bail!("unknown payment provider: {other}"),
        };
        if !is_valid_payment_url(&res.payment_url, self.dry_run) {
            bail!(
                "provider {provider} returned disallowed payment_url scheme: {}",
                res.payment_url
            );
        }
        Ok(res)
    }

    pub async fn check_payment(
        &self,
        provider: &str,
        order_id: &str,
        provider_payment_id: &str,
    ) -> Result<PaymentStatusResult> {
        match provider {
            "antilopay" => {
                let Some(client) = &self.antilopay else {
                    bail!("antilopay gateway is not enabled");
                };
                // Antilopay checks by merchant `order_id`.
                client.check_payment(order_id).await
            }
            "platega" => {
                let Some(client) = &self.platega else {
                    bail!("platega gateway is not enabled");
                };
                client.check_payment(provider_payment_id).await
            }
            "rollypay" => {
                let Some(client) = &self.rollypay else {
                    bail!("rollypay gateway is not enabled");
                };
                client.check_payment(provider_payment_id).await
            }
            other => bail!("unknown payment provider: {other}"),
        }
    }
}
