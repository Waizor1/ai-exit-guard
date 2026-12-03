use crate::config::DarkStoreConfig;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct DarkStoreSnapshot {
    pub balance_usd: f64,
    pub stock: i64,
    pub price_usd: f64,
}

#[derive(Debug, Clone)]
pub struct DarkStorePurchasedAccount {
    pub supplier_order_id: String,
    pub account_email: String,
    pub account_pass: String,
    pub cost_usd: f64,
}

#[derive(Clone)]
pub struct DarkStoreClient {
    http: reqwest::Client,
    cfg: DarkStoreConfig,
    cache: Arc<RwLock<Option<DarkStoreSnapshot>>>,
}

impl DarkStoreClient {
    pub fn new(http: reqwest::Client, cfg: DarkStoreConfig) -> Self {
        Self {
            http,
            cfg,
            cache: Arc::new(RwLock::new(None)),
        }
    }

    pub fn deposit_address(&self) -> Option<&str> {
        self.cfg
            .deposit_usdt_trc20
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub fn has_claude_product(&self) -> bool {
        self.cfg
            .claude_product_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }

    pub async fn cached_snapshot(&self) -> Option<DarkStoreSnapshot> {
        self.cache.read().await.clone()
    }

    pub async fn can_fulfill_now(&self, reserved_usd: f64) -> Option<DarkStoreSnapshot> {
        let snap = self.cache.read().await.clone()?;
        if snap.stock > 0 && snap.price_usd > 0.0 && snap.balance_usd >= snap.price_usd + reserved_usd + 0.50 {
            Some(snap)
        } else {
            None
        }
    }

    pub async fn get_balance_usd(&self) -> Result<f64> {
        let url = format!(
            "{}/api/v1/user/balance?key={}",
            self.cfg.base_url, self.cfg.api_key
        );
        let resp = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await
            .context("darkstore balance request failed")?;
        if !resp.status().is_success() {
            bail!("darkstore balance returned HTTP {}", resp.status());
        }
        let val: Value = resp.json().await.context("invalid darkstore balance JSON")?;
        extract_number(&val, &["balance", "balance_usd", "data.balance", "usd"])
            .ok_or_else(|| anyhow!("darkstore balance missing numeric balance"))
    }

    pub async fn refresh_snapshot(&self) -> Result<DarkStoreSnapshot> {
        let bal = self.get_balance_usd().await?;
        let (mut stock, mut price_usd) = (0i64, 0.0f64);
        if let Some(pid) = self.cfg.claude_product_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let url = format!(
                "{}/api/v1/product/list?key={}&only_in_stock=true",
                self.cfg.base_url, self.cfg.api_key
            );
            let resp = self
                .http
                .get(&url)
                .header("Accept", "application/json")
                .send()
                .await
                .context("darkstore product/list failed")?;
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    let items = val
                        .get("data")
                        .or_else(|| val.get("products"))
                        .or_else(|| val.get("items"))
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_else(|| val.as_array().cloned().unwrap_or_default());
                    for it in items {
                        let id_match = it
                            .get("id")
                            .map(|v| match v {
                                Value::Number(n) => n.to_string() == pid,
                                Value::String(s) => s.trim() == pid,
                                _ => false,
                            })
                            .unwrap_or(false);
                        if id_match {
                            stock = it
                                .get("count")
                                .or_else(|| it.get("stock"))
                                .or_else(|| it.get("quantity"))
                                .and_then(|v| v.as_i64())
                                .unwrap_or(1);
                            price_usd = extract_number(&it, &["price_usd", "priceUsd", "price"])
                                .unwrap_or(0.0);
                            break;
                        }
                    }
                }
            } else {
                warn!(status = %resp.status(), "darkstore product/list non-success");
            }
        }
        let snap = DarkStoreSnapshot {
            balance_usd: bal,
            stock,
            price_usd,
        };
        *self.cache.write().await = Some(snap.clone());
        info!(balance_usd = bal, stock, price_usd, "refreshed DarkStore snapshot");
        Ok(snap)
    }

    pub async fn buy_one_account(&self, expected_max_usd: f64) -> Result<DarkStorePurchasedAccount> {
        let pid = self
            .cfg
            .claude_product_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("DARKSTORE_CLAUDE_PRODUCT_ID is not configured"))?;
        let snap = self.refresh_snapshot().await?;
        if snap.stock <= 0 {
            bail!("darkstore product {pid} out of stock");
        }
        if snap.price_usd <= 0.0 || snap.price_usd > expected_max_usd * 1.15 {
            bail!(
                "darkstore price ${:.2} exceeds ceiling ${:.2}",
                snap.price_usd,
                expected_max_usd
            );
        }
        let url = format!(
            "{}/api/v1/order/create?key={}",
            self.cfg.base_url, self.cfg.api_key
        );
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .json(&json!({
                "product_id": pid,
                "count": 1
            }))
            .send()
            .await
            .context("darkstore order/create failed")?;
        let status = resp.status();
        let data: Value = resp.json().await.context("invalid darkstore order JSON")?;
        if !status.is_success() {
            bail!("darkstore order/create returned HTTP {status}");
        }
        let oid = data
            .get("order_id")
            .or_else(|| data.pointer("/data/order_id"))
            .or_else(|| data.get("id"))
            .and_then(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .unwrap_or_else(|| format!("ds_{}", uuid::Uuid::new_v4().simple()));
        let raw_line = data
            .pointer("/data/accounts/0")
            .or_else(|| data.pointer("/accounts/0"))
            .or_else(|| data.pointer("/data/items/0"))
            .or_else(|| data.get("content"))
            .or_else(|| data.get("account"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("darkstore order missing delivered account line"))?;
        let (email, pass) = parse_account_line(raw_line)
            .ok_or_else(|| anyhow!("unparseable darkstore account line"))?;
        let _ = self.refresh_snapshot().await;
        Ok(DarkStorePurchasedAccount {
            supplier_order_id: oid,
            account_email: email,
            account_pass: pass,
            cost_usd: snap.price_usd,
        })
    }
}

pub fn parse_account_line(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let sep = if trimmed.contains('|') {
        '|'
    } else if trimmed.contains(':') {
        ':'
    } else {
        return None;
    };
    let mut parts = trimmed.splitn(2, sep);
    let email = parts.next()?.trim();
    let pass = parts.next()?.trim();
    if email.is_empty() || pass.is_empty() {
        return None;
    }
    Some((email.to_string(), pass.to_string()))
}

fn extract_number(val: &Value, keys: &[&str]) -> Option<f64> {
    for k in keys {
        let v = if k.contains('.') {
            let ptr = format!("/{}", k.replace('.', "/"));
            val.pointer(&ptr)
        } else {
            val.get(*k)
        };
        if let Some(n) = v.and_then(|x| match x {
            Value::Number(num) => num.as_f64(),
            Value::String(s) => s.trim().trim_start_matches('$').parse::<f64>().ok(),
            _ => None,
        }) {
            if n.is_finite() {
                return Some(n);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_account_line_supports_colon_and_pipe() {
        assert_eq!(
            parse_account_line("user@mail.com:pass123:mailpass456"),
            Some(("user@mail.com".into(), "pass123:mailpass456".into()))
        );
        assert_eq!(
            parse_account_line("u@x.io|p@ss"),
            Some(("u@x.io".into(), "p@ss".into()))
        );
        assert_eq!(parse_account_line("invalid_no_sep"), None);
    }
}
