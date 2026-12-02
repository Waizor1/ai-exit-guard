pub mod antilopay;
pub mod platega;
pub mod rollypay;

use crate::config::Config;
use crate::payments::antilopay::AntilopayClient;
use crate::payments::platega::PlategaClient;
use crate::payments::rollypay::RollyPayClient;
use anyhow::{bail, Result};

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
}

#[derive(Debug, Clone)]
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
        })
    }

    pub fn enabled_methods_for_amount(&self, amount_rub: i64) -> Vec<PaymentMethodInfo> {
        let mut out = Vec::new();
        if let Some(a) = &self.antilopay {
            if amount_rub >= a.min_charge_rub() {
                out.push(PaymentMethodInfo {
                    id: "antilopay",
                    title: "СБП (QR / банк РФ)",
                    subtitle: "Быстрая оплата по QR · без скрытых наценок",
                    badge: "Рекомендуем",
                });
            }
        }
        if let Some(p) = &self.platega {
            if amount_rub >= p.min_charge_rub() {
                out.push(PaymentMethodInfo {
                    id: "platega",
                    title: "Карта РФ / СБП · Platega",
                    subtitle: "Мир, Visa, Mastercard российских банков",
                    badge: "",
                });
            }
        }
        if let Some(r) = &self.rollypay {
            if amount_rub >= r.min_charge_rub() {
                out.push(PaymentMethodInfo {
                    id: "rollypay",
                    title: "СБП / Крипта · RollyPay",
                    subtitle: "Альтернативный шлюз и USDT",
                    badge: "",
                });
            }
        }
        out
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
        match provider {
            "antilopay" => {
                let Some(client) = &self.antilopay else {
                    bail!("antilopay gateway is not enabled");
                };
                client
                    .create_payment(order_id, amount_rub, return_url, fail_url, customer_email)
                    .await
            }
            "platega" => {
                let Some(client) = &self.platega else {
                    bail!("platega gateway is not enabled");
                };
                client
                    .create_payment(order_id, amount_rub, return_url, fail_url)
                    .await
            }
            "rollypay" => {
                let Some(client) = &self.rollypay else {
                    bail!("rollypay gateway is not enabled");
                };
                client
                    .create_payment(order_id, amount_rub, return_url, fail_url)
                    .await
            }
            other => bail!("unknown payment provider: {other}"),
        }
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
