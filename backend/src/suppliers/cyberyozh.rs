use crate::config::CyberYozhConfig;
use crate::suppliers::{ProxyCredentials, SupplierCountryStock, SupplierOrderCreated};
use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::sleep;
use tracing::{info, warn};

const SHOP_CACHE_TTL_SECS: i64 = 600;
type ShopCache = Arc<RwLock<Option<(DateTime<Utc>, Vec<ShopProduct>)>>>;

#[derive(Clone)]
pub struct CyberYozhClient {
    http: reqwest::Client,
    cfg: CyberYozhConfig,
    shop_cache: ShopCache,
}

#[derive(Debug, Deserialize)]
struct ShopPage {
    #[serde(default)]
    results: Vec<ShopGroup>,
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ShopGroup {
    #[serde(default)]
    proxy_products: Vec<ShopProduct>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ShopProduct {
    pub id: String,
    pub name: Option<String>,
    pub proxy_category: Option<String>,
    pub location_country_code: Option<String>,
    pub stock_status: Option<String>,
    pub days: Option<u32>,
    pub price_usd: Option<serde_json::Value>,
    pub discounted_price: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct HistoryPage {
    #[serde(default)]
    results: Vec<HistoryProxy>,
}

#[derive(Debug, Deserialize)]
struct HistoryProxy {
    id: String,
    connection_host: Option<String>,
    connection_port: Option<u16>,
    connection_login: Option<String>,
    connection_password: Option<String>,
    access_expires_at: Option<String>,
    geoip: Option<GeoIpBlock>,
}

#[derive(Debug, Deserialize)]
struct GeoIpBlock {
    #[serde(rename = "countryCode2")]
    country_code_2: Option<String>,
    #[serde(rename = "ispName")]
    isp_name: Option<String>,
}

impl CyberYozhClient {
    pub fn new(http: reqwest::Client, cfg: CyberYozhConfig) -> Self {
        Self {
            http,
            cfg,
            shop_cache: Arc::new(RwLock::new(None)),
        }
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.header("X-Api-Key", &self.cfg.api_key)
            .header("Accept", "application/json")
    }

    pub async fn get_balance_usd(&self) -> Result<f64> {
        let url = format!("{}/api/v2/users/balance/", self.cfg.base_url);
        let resp = self
            .auth(self.http.get(&url))
            .send()
            .await
            .context("cyberyozh balance request failed")?;
        if !resp.status().is_success() {
            bail!("cyberyozh balance returned HTTP {}", resp.status());
        }
        let val: serde_json::Value = resp.json().await.context("invalid cyberyozh balance JSON")?;
        let bal = match val {
            serde_json::Value::Number(n) => n.as_f64(),
            serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
            serde_json::Value::Object(map) => map
                .get("balance")
                .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse().ok())),
            _ => None,
        }
        .ok_or_else(|| anyhow!("unparseable cyberyozh balance"))?;
        Ok(bal)
    }

    /// Paginate `/api/v1/proxies/shop/?proxy_category=residential_static&page_size=100`
    /// and update the in-memory SKU cache.
    pub async fn fetch_residential_static_products(&self) -> Result<Vec<ShopProduct>> {
        let mut out = Vec::new();
        let mut page = 1usize;
        while page <= 20 {
            let url = format!(
                "{}/api/v1/proxies/shop/?page={page}&page_size=100&proxy_category=residential_static",
                self.cfg.base_url
            );
            let mut attempt = 0u32;
            let body: ShopPage = loop {
                attempt += 1;
                let resp = self
                    .auth(self.http.get(&url))
                    .send()
                    .await
                    .context("cyberyozh shop request failed")?;
                let status = resp.status();
                if status == reqwest::StatusCode::TOO_MANY_REQUESTS && attempt <= 3 {
                    let retry_secs = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(1)
                        .clamp(1, 5);
                    warn!(page, attempt, retry_secs, "cyberyozh shop rate-limited (429); backing off");
                    sleep(Duration::from_secs(retry_secs)).await;
                    continue;
                }
                if !status.is_success() {
                    if !out.is_empty() {
                        warn!(page, status = %status, collected = out.len(), "cyberyozh shop partial page error; keeping collected SKUs");
                        *self.shop_cache.write().await = Some((Utc::now(), out.clone()));
                        return Ok(out);
                    }
                    bail!("cyberyozh shop returned HTTP {status}");
                }
                break resp.json().await.context("invalid cyberyozh shop JSON")?;
            };
            for group in body.results {
                for p in group.proxy_products {
                    if p.proxy_category.as_deref() == Some("residential_static")
                        && p.stock_status.as_deref() == Some("in_stock")
                    {
                        out.push(p);
                    }
                }
            }
            if body.next.is_none() {
                break;
            }
            page += 1;
        }
        *self.shop_cache.write().await = Some((Utc::now(), out.clone()));
        Ok(out)
    }

    /// Return cached `residential_static` SKUs if warm (<= 10m), else refresh from API.
    pub async fn get_residential_static_products(&self) -> Result<Vec<ShopProduct>> {
        {
            let guard = self.shop_cache.read().await;
            if let Some((ts, cached)) = guard.as_ref() {
                if !cached.is_empty() && (Utc::now() - *ts).num_seconds() < SHOP_CACHE_TTL_SECS {
                    return Ok(cached.clone());
                }
            }
        }
        self.fetch_residential_static_products().await
    }

    pub async fn fetch_options(&self) -> Result<Vec<SupplierCountryStock>> {
        let products = self.fetch_residential_static_products().await?;
        let mut by_country: HashMap<String, f64> = HashMap::new();
        for p in products {
            if p.days != Some(30) {
                continue;
            }
            let Some(cc) = p.location_country_code.as_deref() else {
                continue;
            };
            let iso2 = cc.trim().to_ascii_uppercase();
            if iso2.len() != 2 {
                continue;
            }
            let Some(price) = extract_price(&p) else {
                continue;
            };
            by_country
                .entry(iso2)
                .and_modify(|cur| {
                    if price < *cur {
                        *cur = price;
                    }
                })
                .or_insert(price);
        }
        Ok(by_country
            .into_iter()
            .map(|(iso2, price)| SupplierCountryStock {
                iso2,
                supplier: "cyberyozh".to_string(),
                stock: 10,
                isps: vec![],
                months_supported: vec![1],
                estimated_1m_usd: price,
            })
            .collect())
    }

    pub async fn find_cheapest_sku(&self, country: &str, months: u32) -> Result<ShopProduct> {
        let target_days = months
            .checked_mul(30)
            .ok_or_else(|| anyhow!("invalid duration: {months} months"))?;
        let target_cc = country.trim().to_ascii_uppercase();
        let products = self.get_residential_static_products().await?;
        let mut matches: Vec<(f64, ShopProduct)> = products
            .into_iter()
            .filter(|p| {
                p.location_country_code
                    .as_deref()
                    .map(|c| c.eq_ignore_ascii_case(&target_cc))
                    .unwrap_or(false)
                    && p.days == Some(target_days)
            })
            .filter_map(|p| extract_price(&p).map(|price| (price, p)))
            .collect();
        matches.sort_by(|a, b| a.0.total_cmp(&b.0));
        matches
            .into_iter()
            .next()
            .map(|(_, p)| p)
            .ok_or_else(|| anyhow!("cyberyozh has no in-stock {target_cc} {target_days}d SKU"))
    }

    /// Execute the CyberYozh purchase and return immediately with `supplier_order_id`
    /// so the caller can persist it in SQLite BEFORE looking up credentials.
    pub async fn buy_product_only(&self, product: &ShopProduct) -> Result<SupplierOrderCreated> {
        let cost = extract_price(product).ok_or_else(|| {
            anyhow!(
                "cyberyozh SKU {} missing valid positive USD price",
                product.id
            )
        })?;
        let url = format!("{}/api/v1/proxies/shop/buy_proxies/", self.cfg.base_url);
        let payload = serde_json::json!([{
            "id": product.id,
            "auto_renew": false
        }]);
        let resp = self
            .auth(self.http.post(&url))
            .json(&payload)
            .send()
            .await
            .context("cyberyozh buy_proxies failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("cyberyozh buy_proxies returned HTTP {status}: {text}");
        }
        let body: serde_json::Value = resp.json().await.context("invalid cyberyozh buy JSON")?;
        let first = body
            .as_array()
            .and_then(|a| a.first())
            .unwrap_or(&body);
        let proxy_id = first
            .get("id")
            .and_then(|v| v.as_str())
            .or_else(|| first.get("proxy_id").and_then(|v| v.as_str()))
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("cy_{}", uuid::Uuid::new_v4()));
        let country = product
            .location_country_code
            .clone()
            .unwrap_or_else(|| "US".to_string())
            .to_ascii_uppercase();

        info!(
            supplier = "cyberyozh",
            supplier_order_id = %proxy_id,
            country = %country,
            cost,
            "purchased CyberYozh fallback proxy"
        );

        Ok(SupplierOrderCreated {
            supplier: "cyberyozh".to_string(),
            supplier_order_id: proxy_id,
            total_price_usd: cost,
        })
    }

    pub async fn buy_product(
        &self,
        product: &ShopProduct,
    ) -> Result<(SupplierOrderCreated, Option<ProxyCredentials>)> {
        let created = self.buy_product_only(product).await?;
        let country = product
            .location_country_code
            .clone()
            .unwrap_or_else(|| "US".to_string())
            .to_ascii_uppercase();
        let creds = self
            .lookup_proxy_by_id(&created.supplier_order_id, &country)
            .await
            .ok()
            .flatten();
        Ok((created, creds))
    }

    pub async fn lookup_proxy_by_id(
        &self,
        proxy_id: &str,
        fallback_country: &str,
    ) -> Result<Option<ProxyCredentials>> {
        let url = format!("{}/api/v1/proxies/history/?page=1", self.cfg.base_url);
        let resp = self
            .auth(self.http.get(&url))
            .send()
            .await
            .context("cyberyozh history request failed")?;
        if !resp.status().is_success() {
            bail!("cyberyozh history returned HTTP {}", resp.status());
        }
        let body: HistoryPage = resp.json().await.context("invalid cyberyozh history JSON")?;
        let Some(p) = body.results.into_iter().find(|item| item.id == proxy_id) else {
            return Ok(None);
        };
        let Some(host) = p.connection_host else {
            return Ok(None);
        };
        let Some(port) = p.connection_port else {
            return Ok(None);
        };
        let username = p.connection_login.unwrap_or_default();
        let password = p.connection_password.unwrap_or_default();
        let enc_u = utf8_percent_encode(&username, NON_ALPHANUMERIC).to_string();
        let enc_p = utf8_percent_encode(&password, NON_ALPHANUMERIC).to_string();
        let auth_prefix = if !username.is_empty() || !password.is_empty() {
            format!("{enc_u}:{enc_p}@")
        } else {
            String::new()
        };
        let socks5_url = format!("socks5://{auth_prefix}{host}:{port}");
        let country = p
            .geoip
            .as_ref()
            .and_then(|g| g.country_code_2.clone())
            .unwrap_or_else(|| fallback_country.to_string())
            .to_ascii_uppercase();

        Ok(Some(ProxyCredentials {
            supplier: "cyberyozh".to_string(),
            supplier_order_id: p.id.clone(),
            supplier_proxy_id: Some(p.id),
            country,
            primary_line: socks5_url.clone(),
            socks5_url: Some(socks5_url),
            http_url: None,
            host: host.clone(),
            socks5_port: Some(port),
            http_port: None,
            username,
            password,
            public_ip: host,
            isp_name: p.geoip.and_then(|g| g.isp_name),
            expires_at: p.access_expires_at,
        }))
    }
}

pub(crate) fn extract_price(p: &ShopProduct) -> Option<f64> {
    let parse = |v: &serde_json::Value| -> Option<f64> {
        let n = match v {
            serde_json::Value::Number(n) => n.as_f64(),
            serde_json::Value::String(s) => {
                s.trim().trim_start_matches('$').trim().parse::<f64>().ok()
            }
            _ => None,
        }?;
        if n.is_finite() && n > 0.0 {
            Some(n)
        } else {
            None
        }
    };
    p.discounted_price
        .as_ref()
        .and_then(parse)
        .or_else(|| p.price_usd.as_ref().and_then(parse))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sku(discounted: Option<serde_json::Value>, price: Option<serde_json::Value>) -> ShopProduct {
        ShopProduct {
            id: "sku_1".into(),
            name: None,
            proxy_category: Some("residential_static".into()),
            location_country_code: Some("NL".into()),
            stock_status: Some("in_stock".into()),
            days: Some(30),
            price_usd: price,
            discounted_price: discounted,
        }
    }

    #[test]
    fn extract_price_rejects_invalid_and_falls_back_to_price_usd() {
        assert_eq!(
            extract_price(&sku(Some(json!("$4.99")), Some(json!("6.00")))),
            Some(4.99)
        );
        // Empty / zero / negative / NaN discounted_price falls back to valid price_usd
        assert_eq!(
            extract_price(&sku(Some(json!("")), Some(json!("$5.50")))),
            Some(5.50)
        );
        assert_eq!(
            extract_price(&sku(Some(json!(0)), Some(json!(5.80)))),
            Some(5.80)
        );
        assert_eq!(
            extract_price(&sku(Some(json!("NaN")), Some(json!("$7.25")))),
            Some(7.25)
        );
        assert_eq!(
            extract_price(&sku(Some(json!(-1.0)), Some(json!("6.10")))),
            Some(6.10)
        );
        // Both invalid -> None (never hardcoded 5.39)
        assert_eq!(extract_price(&sku(Some(json!("0")), Some(json!("NaN")))), None);
        assert_eq!(extract_price(&sku(None, None)), None);
    }
}
