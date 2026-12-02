use crate::config::ProxyCheapConfig;
use crate::suppliers::{IspOption, ProxyCredentials, SupplierCountryStock, SupplierOrderCreated};
use anyhow::{anyhow, bail, Context, Result};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{info, warn};

const SERVICE_ID: &str = "static-residential-ipv4";

#[derive(Clone)]
pub struct ProxyCheapClient {
    http: reqwest::Client,
    cfg: ProxyCheapConfig,
}

#[derive(Debug, Deserialize)]
struct BalanceResp {
    balance: f64,
}

#[derive(Debug, Deserialize)]
struct OptionsResp {
    #[serde(default)]
    countries: Vec<String>,
    #[serde(default)]
    isps: HashMap<String, Vec<RawIsp>>,
    #[serde(default)]
    periods: Option<PeriodsBlock>,
    #[serde(default)]
    metadata: Option<OptionsMetadata>,
}

#[derive(Debug, Deserialize)]
struct RawIsp {
    id: String,
    label: String,
}

#[derive(Debug, Deserialize)]
struct PeriodsBlock {
    #[serde(default)]
    months: Vec<u32>,
}

#[derive(Debug, Deserialize)]
struct OptionsMetadata {
    #[serde(default)]
    availability: Option<AvailabilityBlock>,
}

#[derive(Debug, Deserialize)]
struct AvailabilityBlock {
    #[serde(default)]
    countries: HashMap<String, i64>,
}

#[derive(Debug, Serialize)]
struct PriceReq<'a> {
    #[serde(rename = "planId")]
    plan_id: &'a str,
    quantity: u32,
    country: &'a str,
    #[serde(rename = "ispId", skip_serializing_if = "Option::is_none")]
    isp_id: Option<&'a str>,
    period: PeriodSpec,
}

#[derive(Debug, Serialize)]
struct PeriodSpec {
    unit: &'static str,
    value: u32,
}

#[derive(Debug, Deserialize)]
struct PriceResp {
    #[serde(rename = "finalPrice")]
    final_price: f64,
}

#[derive(Debug, Serialize)]
struct ExecuteReq<'a> {
    #[serde(rename = "planId")]
    plan_id: &'a str,
    quantity: u32,
    country: &'a str,
    #[serde(rename = "ispId", skip_serializing_if = "Option::is_none")]
    isp_id: Option<&'a str>,
    period: PeriodSpec,
    #[serde(rename = "autoExtend")]
    auto_extend: AutoExtendSpec,
}

#[derive(Debug, Serialize)]
struct AutoExtendSpec {
    #[serde(rename = "isEnabled")]
    is_enabled: bool,
}

#[derive(Debug, Deserialize)]
struct ExecuteResp {
    id: String,
    #[serde(rename = "totalPrice")]
    total_price: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct ExtendPeriodReq {
    #[serde(rename = "periodInMonths")]
    period_in_months: u32,
}

#[derive(Debug, Deserialize)]
struct ProxiesListResp {
    #[serde(default)]
    proxies: Vec<OrderProxyItem>,
}

fn json_id_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.trim().to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn extract_usd_price(val: &serde_json::Value) -> Option<f64> {
    let parse_num = |v: &serde_json::Value| -> Option<f64> {
        match v {
            serde_json::Value::Number(n) => n.as_f64(),
            serde_json::Value::String(s) => s.trim().trim_start_matches('$').parse::<f64>().ok(),
            _ => None,
        }
        .filter(|x| x.is_finite() && *x > 0.0)
    };
    for key in ["finalPrice", "totalPrice", "price", "amount"] {
        if let Some(v) = val.get(key) {
            if let Some(p) = parse_num(v) {
                return Some(p);
            }
            if let Some(nested) = v.get("finalPrice").or_else(|| v.get("amount")).and_then(parse_num) {
                return Some(nested);
            }
        }
    }
    parse_num(val)
}

#[derive(Debug, Deserialize)]
struct OrderProxyItem {
    id: serde_json::Value,
    status: String,
    authentication: Option<ProxyAuth>,
    connection: Option<ProxyConnection>,
    #[serde(rename = "expiresAt")]
    expires_at: Option<String>,
    metadata: Option<ProxyItemMeta>,
    #[serde(default, alias = "countryCode")]
    country: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProxyAuth {
    username: Option<String>,
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProxyConnection {
    #[serde(rename = "publicIp")]
    public_ip: Option<String>,
    #[serde(rename = "connectIp")]
    connect_ip: Option<String>,
    #[serde(rename = "httpPort")]
    http_port: Option<u16>,
    #[serde(rename = "httpsPort")]
    https_port: Option<u16>,
    #[serde(rename = "socks5Port")]
    socks5_port: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct ProxyItemMeta {
    #[serde(rename = "ispName")]
    isp_name: Option<String>,
}

/// Prefer major residential broadband ISPs over Lumina/Lietpark when a country offers multiple ISPs.
pub fn pick_preferred_isp(isps: &[IspOption]) -> Option<&IspOption> {
    if isps.is_empty() {
        return None;
    }
    let priority_keywords = [
        "liberty global",
        "comcast",
        "at&t",
        "verizon",
        "windstream",
        "orange",
        "telefonica",
        "vodafone",
        "deutsche telekom",
        "centurylink",
        "astound",
        "virgin media",
        "bt",
        "telia",
        "dna",
        "elisa",
        "singtel",
        "ntt",
    ];
    for kw in priority_keywords {
        if let Some(found) = isps
            .iter()
            .find(|isp| isp.label.to_lowercase().contains(kw))
        {
            return Some(found);
        }
    }
    let deprioritized = ["lumina", "lietpark", "cogent", "datacamp"];
    if let Some(clean) = isps.iter().find(|isp| {
        let low = isp.label.to_lowercase();
        !deprioritized.iter().any(|bad| low.contains(bad))
    }) {
        return Some(clean);
    }
    isps.first()
}

impl ProxyCheapClient {
    pub fn new(http: reqwest::Client, cfg: ProxyCheapConfig) -> Self {
        Self { http, cfg }
    }

    fn auth_headers(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.header("X-Api-Key", &self.cfg.api_key)
            .header("X-Api-Secret", &self.cfg.api_secret)
            .header("Accept", "application/json")
    }

    pub async fn get_balance_usd(&self) -> Result<f64> {
        let url = format!("{}/account/balance", self.cfg.base_url);
        let resp = self
            .auth_headers(self.http.get(&url))
            .send()
            .await
            .context("proxy-cheap balance request failed")?;
        if !resp.status().is_success() {
            bail!("proxy-cheap balance returned HTTP {}", resp.status());
        }
        let body: BalanceResp = resp.json().await.context("invalid proxy-cheap balance JSON")?;
        if !body.balance.is_finite() {
            bail!("proxy-cheap returned non-finite balance");
        }
        Ok(body.balance)
    }

    pub async fn fetch_options(&self) -> Result<Vec<SupplierCountryStock>> {
        let url = format!("{}/v2/order/{SERVICE_ID}", self.cfg.base_url);
        let resp = self
            .auth_headers(self.http.post(&url))
            .json(&serde_json::json!({ "planId": self.cfg.plan_id }))
            .send()
            .await
            .context("proxy-cheap options request failed")?;
        if !resp.status().is_success() {
            bail!("proxy-cheap options returned HTTP {}", resp.status());
        }
        let body: OptionsResp = resp.json().await.context("invalid proxy-cheap options JSON")?;
        let avail_map = body
            .metadata
            .and_then(|m| m.availability)
            .map(|a| a.countries)
            .unwrap_or_default();
        let supported_months = body
            .periods
            .map(|p| p.months)
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| vec![1, 3, 6]);

        let mut out = Vec::with_capacity(body.countries.len());
        for cc in body.countries {
            let iso2 = cc.trim().to_ascii_uppercase();
            if iso2.len() != 2 {
                continue;
            }
            let stock = avail_map.get(&iso2).copied().unwrap_or(1);
            if stock <= 0 {
                continue;
            }
            let isps: Vec<IspOption> = body
                .isps
                .get(&iso2)
                .map(|list| {
                    list.iter()
                        .map(|r| IspOption {
                            id: r.id.clone(),
                            label: r.label.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default();

            // Proxy-Cheap Dedicated ISP is uniformly $3.59/mo ($2.87 for AT/DK/HN); live /price
            // verifies the exact dollar price before every purchase.
            let est_1m = match iso2.as_str() {
                "AT" | "DK" | "HN" => 2.87,
                _ => 3.59,
            };

            out.push(SupplierCountryStock {
                iso2,
                supplier: "proxy_cheap".to_string(),
                stock,
                isps,
                months_supported: supported_months.clone(),
                estimated_1m_usd: est_1m,
            });
        }
        Ok(out)
    }

    pub async fn get_price_usd(
        &self,
        country: &str,
        months: u32,
        isp_id: Option<&str>,
    ) -> Result<f64> {
        let url = format!("{}/v2/order/{SERVICE_ID}/price", self.cfg.base_url);
        let req = PriceReq {
            plan_id: &self.cfg.plan_id,
            quantity: 1,
            country,
            isp_id,
            period: PeriodSpec {
                unit: "months",
                value: months,
            },
        };
        let resp = self
            .auth_headers(self.http.post(&url))
            .json(&req)
            .send()
            .await
            .context("proxy-cheap price request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("proxy-cheap price returned HTTP {status}: {text}");
        }
        let body: PriceResp = resp.json().await.context("invalid proxy-cheap price JSON")?;
        if !body.final_price.is_finite() || body.final_price <= 0.0 {
            bail!("invalid proxy-cheap price: {}", body.final_price);
        }
        Ok(body.final_price)
    }

    pub async fn execute_order(
        &self,
        country: &str,
        months: u32,
        isp_id: Option<&str>,
    ) -> Result<SupplierOrderCreated> {
        let url = format!("{}/v2/order/{SERVICE_ID}/execute", self.cfg.base_url);
        let req = ExecuteReq {
            plan_id: &self.cfg.plan_id,
            quantity: 1,
            country,
            isp_id,
            period: PeriodSpec {
                unit: "months",
                value: months,
            },
            auto_extend: AutoExtendSpec { is_enabled: false },
        };
        let resp = self
            .auth_headers(self.http.post(&url))
            .json(&req)
            .send()
            .await
            .context("proxy-cheap execute request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("proxy-cheap execute returned HTTP {status}: {text}");
        }
        let body: ExecuteResp = resp.json().await.context("invalid proxy-cheap execute JSON")?;
        let total_price_usd = body
            .total_price
            .as_ref()
            .and_then(|v| match v {
                serde_json::Value::Number(n) => n.as_f64(),
                serde_json::Value::String(s) => s.parse::<f64>().ok(),
                _ => None,
            })
            .unwrap_or(0.0);
        info!(
            supplier = "proxy_cheap",
            supplier_order_id = %body.id,
            country,
            months,
            total_price_usd,
            "placed Proxy-Cheap dedicated ISP order"
        );
        Ok(SupplierOrderCreated {
            supplier: "proxy_cheap".to_string(),
            supplier_order_id: body.id,
            total_price_usd,
        })
    }

    /// Switch a Proxy-Cheap static proxy protocol (`"SOCKS5"` or `"HTTP"`).
    pub async fn change_protocol(&self, proxy_id: &str, new_type: &str) -> Result<()> {
        let safe_id = proxy_id.trim();
        if safe_id.is_empty()
            || !safe_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("invalid proxy_id for change-protocol");
        }
        let target = new_type.trim().to_ascii_uppercase();
        if target != "SOCKS5" && target != "HTTP" {
            bail!("unsupported protocol target: {target}");
        }
        let url = format!("{}/proxies/{safe_id}/change-protocol", self.cfg.base_url);
        let resp = self
            .auth_headers(self.http.post(&url))
            .json(&serde_json::json!({ "newType": target }))
            .send()
            .await
            .context("proxy-cheap change-protocol request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("proxy-cheap change-protocol returned HTTP {status}: {text}");
        }
        info!(
            supplier = "proxy_cheap",
            proxy_id = safe_id,
            new_type = %target,
            "switched Proxy-Cheap proxy protocol"
        );
        Ok(())
    }

    /// Calculate live USD cost to extend an existing proxy by `months` months
    /// (`POST /proxies/{id}/period-extension-price`).
    pub async fn get_extend_price_usd(&self, proxy_id: &str, months: u32) -> Result<f64> {
        let safe_id = proxy_id.trim();
        if safe_id.is_empty() || !safe_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("invalid proxy_id for extension price");
        }
        let url = format!(
            "{}/proxies/{safe_id}/period-extension-price",
            self.cfg.base_url
        );
        let req = ExtendPeriodReq {
            period_in_months: months,
        };
        let resp = self
            .auth_headers(self.http.post(&url))
            .json(&req)
            .send()
            .await
            .context("proxy-cheap period-extension-price request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("proxy-cheap period-extension-price returned HTTP {status}: {text}");
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .context("invalid proxy-cheap period-extension-price JSON")?;
        extract_usd_price(&body)
            .ok_or_else(|| anyhow!("proxy-cheap period-extension-price missing valid price: {body}"))
    }

    /// Extend an existing Proxy-Cheap static proxy's period in place (keeps exact same IP/port/creds).
    pub async fn extend_proxy_period(
        &self,
        proxy_id: &str,
        months: u32,
    ) -> Result<(SupplierOrderCreated, Option<String>)> {
        let safe_id = proxy_id.trim();
        if safe_id.is_empty() || !safe_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("invalid proxy_id for extension");
        }
        let url = format!("{}/proxies/{safe_id}/extend-period", self.cfg.base_url);
        let req = ExtendPeriodReq {
            period_in_months: months,
        };
        let resp = self
            .auth_headers(self.http.post(&url))
            .json(&req)
            .send()
            .await
            .context("proxy-cheap extend-period request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("proxy-cheap extend-period returned HTTP {status}: {text}");
        }
        let text = resp.text().await.unwrap_or_default();
        let body: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({}));
        let ext_order_id = body
            .get("orderId")
            .or_else(|| body.get("id"))
            .map(json_id_to_string)
            .filter(|s| !s.is_empty() && s != "null")
            .unwrap_or_else(|| format!("ext_{safe_id}_{}", uuid::Uuid::new_v4().simple()));
        let total_price_usd = extract_usd_price(&body).unwrap_or(0.0);
        let expires_at = body
            .get("expiresAt")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        info!(
            supplier = "proxy_cheap",
            proxy_id = safe_id,
            months,
            supplier_order_id = %ext_order_id,
            total_price_usd,
            "extended Proxy-Cheap dedicated ISP proxy in place"
        );
        Ok((
            SupplierOrderCreated {
                supplier: "proxy_cheap".to_string(),
                supplier_order_id: ext_order_id,
                total_price_usd,
            },
            expires_at,
        ))
    }

    /// Fetch an individual Proxy-Cheap proxy by its numeric/string proxy ID (`GET /proxies/{id}` or `GET /proxies`).
    pub async fn fetch_proxy_by_id(
        &self,
        proxy_id: &str,
        fallback_country: &str,
    ) -> Result<Option<ProxyCredentials>> {
        let safe_id = proxy_id.trim();
        if safe_id.is_empty() || !safe_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("invalid proxy_id");
        }
        let direct_url = format!("{}/proxies/{safe_id}", self.cfg.base_url);
        if let Ok(resp) = self.auth_headers(self.http.get(&direct_url)).send().await {
            if resp.status().is_success() {
                if let Ok(item) = resp.json::<OrderProxyItem>().await {
                    return item_to_credentials(item, safe_id, fallback_country).map(Some);
                }
            }
        }
        let list_url = format!("{}/proxies", self.cfg.base_url);
        let resp = self
            .auth_headers(self.http.get(&list_url))
            .send()
            .await
            .context("proxy-cheap list proxies request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("proxy-cheap list proxies returned HTTP {status}: {text}");
        }
        let body: ProxiesListResp = resp
            .json()
            .await
            .context("invalid proxy-cheap list proxies JSON")?;
        let found = body
            .proxies
            .into_iter()
            .find(|p| json_id_to_string(&p.id) == safe_id);
        match found {
            Some(item) => item_to_credentials(item, safe_id, fallback_country).map(Some),
            None => Ok(None),
        }
    }

    /// Fetch proxies created for a Proxy-Cheap order.
    /// Returns `Ok(None)` while the proxy is still `PENDING`, `Ok(Some(creds))` when `ACTIVE`.
    pub async fn fetch_order_proxy(
        &self,
        supplier_order_id: &str,
        country: &str,
    ) -> Result<Option<ProxyCredentials>> {
        let url = format!("{}/orders/{supplier_order_id}/proxies", self.cfg.base_url);
        let resp = self
            .auth_headers(self.http.get(&url))
            .send()
            .await
            .context("proxy-cheap order proxies request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("proxy-cheap order proxies returned HTTP {status}: {text}");
        }
        let items: Vec<OrderProxyItem> = resp
            .json()
            .await
            .context("invalid proxy-cheap order proxies JSON")?;

        let Some(item) = items.into_iter().next() else {
            return Ok(None);
        };
        let status_up = item.status.to_ascii_uppercase();
        if status_up == "PENDING" || status_up == "PROCESSING" {
            return Ok(None);
        }
        if status_up != "ACTIVE" {
            warn!(
                supplier_order_id,
                status = %item.status,
                proxy_id = %item.id,
                "proxy-cheap proxy entered unexpected status"
            );
            bail!("proxy-cheap proxy status is {}", item.status);
        }
        item_to_credentials(item, supplier_order_id, country).map(Some)
    }
}

fn item_to_credentials(
    item: OrderProxyItem,
    supplier_order_id: &str,
    fallback_country: &str,
) -> Result<ProxyCredentials> {
    let proxy_id = json_id_to_string(&item.id);
    let conn = item
        .connection
        .ok_or_else(|| anyhow!("proxy-cheap ACTIVE proxy missing connection block"))?;
    let auth = item
        .authentication
        .ok_or_else(|| anyhow!("proxy-cheap ACTIVE proxy missing authentication block"))?;
    let host = conn
        .connect_ip
        .or_else(|| conn.public_ip.clone())
        .ok_or_else(|| anyhow!("proxy-cheap ACTIVE proxy missing connectIp/publicIp"))?;
    let public_ip = conn.public_ip.unwrap_or_else(|| host.clone());
    let username = auth.username.unwrap_or_default();
    let password = auth.password.unwrap_or_default();
    let socks5_port = conn.socks5_port;
    let http_port = conn.http_port.or(conn.https_port);

    let enc_u = utf8_percent_encode(&username, NON_ALPHANUMERIC).to_string();
    let enc_p = utf8_percent_encode(&password, NON_ALPHANUMERIC).to_string();
    let auth_prefix = if !username.is_empty() || !password.is_empty() {
        format!("{enc_u}:{enc_p}@")
    } else {
        String::new()
    };

    // Canonical URL compatible with BOTH macOS and Windows AI Exit Guard (never `socks5h://`!).
    let socks5_url = socks5_port.map(|p| format!("socks5://{auth_prefix}{host}:{p}"));
    let http_url = http_port.map(|p| format!("http://{auth_prefix}{host}:{p}"));
    let primary_line = socks5_url
        .clone()
        .or_else(|| http_url.clone())
        .ok_or_else(|| anyhow!("proxy-cheap proxy returned neither socks5Port nor httpPort"))?;
    let cc = item
        .country
        .as_deref()
        .filter(|s| s.trim().len() == 2)
        .unwrap_or(fallback_country)
        .to_ascii_uppercase();

    Ok(ProxyCredentials {
        supplier: "proxy_cheap".to_string(),
        supplier_order_id: supplier_order_id.to_string(),
        supplier_proxy_id: if proxy_id.is_empty() || proxy_id == "null" {
            None
        } else {
            Some(proxy_id)
        },
        country: cc,
        primary_line,
        socks5_url,
        http_url,
        host,
        socks5_port,
        http_port,
        username,
        password,
        public_ip,
        isp_name: item.metadata.and_then(|m| m.isp_name),
        expires_at: item.expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isp_selector_prefers_liberty_global_over_lumina() {
        let isps = vec![
            IspOption {
                id: "1".into(),
                label: "Lumina Broadband".into(),
            },
            IspOption {
                id: "2".into(),
                label: "Liberty Global".into(),
            },
        ];
        let picked = pick_preferred_isp(&isps).unwrap();
        assert_eq!(picked.id, "2");
        assert_eq!(picked.label, "Liberty Global");
    }

    #[test]
    fn isp_selector_falls_back_to_lumina_when_only_option() {
        let isps = vec![IspOption {
            id: "1".into(),
            label: "Lumina Broadband".into(),
        }];
        let picked = pick_preferred_isp(&isps).unwrap();
        assert_eq!(picked.id, "1");
    }
}
