pub mod buvei;
pub mod cyberyozh;
pub mod darkstore;
pub mod digiseller;
pub mod inventory;
pub mod proxy_cheap;

use crate::config::Config;
use crate::countries;
use crate::suppliers::cyberyozh::CyberYozhClient;
use crate::suppliers::proxy_cheap::{pick_preferred_isp, ProxyCheapClient};
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupplierCountryStock {
    pub iso2: String,
    pub supplier: String,
    pub stock: i64,
    pub isps: Vec<IspOption>,
    pub months_supported: Vec<u32>,
    pub estimated_1m_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupplierOrderCreated {
    pub supplier: String,
    pub supplier_order_id: String,
    pub total_price_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCredentials {
    pub supplier: String,
    pub supplier_order_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplier_proxy_id: Option<String>,
    pub country: String,
    pub primary_line: String,
    pub socks5_url: Option<String>,
    pub http_url: Option<String>,
    pub host: String,
    pub socks5_port: Option<u16>,
    pub http_port: Option<u16>,
    pub username: String,
    pub password: String,
    pub public_ip: String,
    pub isp_name: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyQuote {
    pub supplier: String,
    pub country: String,
    pub months: u32,
    pub cost_usd: f64,
    pub isp_id: Option<String>,
    pub isp_label: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SupplierCatalogSnapshot {
    pub countries: Vec<SupplierCountryStock>,
    pub proxy_cheap_balance_usd: Option<f64>,
    pub cyberyozh_balance_usd: Option<f64>,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Clone)]
pub struct ProxySuppliers {
    proxy_cheap: Option<ProxyCheapClient>,
    cyberyozh: Option<CyberYozhClient>,
    dry_run: bool,
    cache: Arc<RwLock<SupplierCatalogSnapshot>>,
}

impl ProxySuppliers {
    pub fn new(cfg: &Config, http: reqwest::Client) -> Self {
        let proxy_cheap = cfg
            .proxy_cheap
            .clone()
            .map(|c| ProxyCheapClient::new(http.clone(), c));
        let cyberyozh = cfg
            .cyberyozh
            .clone()
            .map(|c| CyberYozhClient::new(http, c));
        Self {
            proxy_cheap,
            cyberyozh,
            dry_run: cfg.dry_run,
            cache: Arc::new(RwLock::new(SupplierCatalogSnapshot::default())),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.proxy_cheap.is_some() || self.cyberyozh.is_some()
    }

    pub fn has_proxy_cheap(&self) -> bool {
        self.proxy_cheap.is_some()
    }

    pub fn has_cyberyozh(&self) -> bool {
        self.cyberyozh.is_some()
    }

    /// Refresh live country availability & balances from configured suppliers.
    pub async fn refresh_catalog(&self) -> Result<SupplierCatalogSnapshot> {
        let mut merged: HashMap<String, SupplierCountryStock> = HashMap::new();
        let mut pc_balance: Option<f64> = None;
        let mut cy_balance: Option<f64> = None;

        if let Some(pc) = &self.proxy_cheap {
            match pc.get_balance_usd().await {
                Ok(b) => pc_balance = Some(b),
                Err(e) => warn!(error = %e, "proxy-cheap balance refresh failed"),
            }
            match pc.fetch_options().await {
                Ok(list) => {
                    info!(count = list.len(), "loaded Proxy-Cheap countries");
                    for item in list {
                        merged.insert(item.iso2.clone(), item);
                    }
                }
                Err(e) => warn!(error = %e, "proxy-cheap options refresh failed"),
            }
        }

        let pc_funded = self.dry_run || pc_balance.unwrap_or(0.0) >= 3.60;
        if let Some(cy) = &self.cyberyozh {
            match cy.get_balance_usd().await {
                Ok(b) => cy_balance = Some(b),
                Err(e) => warn!(error = %e, "cyberyozh balance refresh failed"),
            }
            // Fetch CyberYozh's 2-page static-residential catalog whenever Proxy-Cheap is empty or unfunded.
            let need_cy_catalog = merged.is_empty() || !pc_funded;
            if need_cy_catalog {
                match cy.fetch_options().await {
                    Ok(list) => {
                        info!(count = list.len(), "loaded CyberYozh fallback countries");
                        if !pc_funded {
                            // Proxy-Cheap is currently unfunded: reflect CyberYozh's real active SKU
                            // prices and availability so browse tiles match live checkout quotes exactly.
                            let mut cy_map: HashMap<String, SupplierCountryStock> = list
                                .into_iter()
                                .map(|item| (item.iso2.clone(), item))
                                .collect();
                            for (iso2, entry) in merged.iter_mut() {
                                if let Some(cy_item) = cy_map.remove(iso2) {
                                    entry.supplier = cy_item.supplier;
                                    entry.estimated_1m_usd = cy_item.estimated_1m_usd;
                                    entry.months_supported = cy_item.months_supported;
                                    entry.stock = cy_item.stock;
                                } else {
                                    entry.stock = 0;
                                }
                            }
                            for (iso2, cy_item) in cy_map {
                                merged.insert(iso2, cy_item);
                            }
                        } else {
                            for item in list {
                                merged.entry(item.iso2.clone()).or_insert(item);
                            }
                        }
                    }
                    Err(e) => warn!(error = %e, "cyberyozh options refresh failed"),
                }
            }
        }

        let mut countries_vec: Vec<SupplierCountryStock> = merged.into_values().collect();
        countries_vec.sort_by_key(|c| countries::sort_key(&c.iso2));

        let snap = SupplierCatalogSnapshot {
            countries: countries_vec,
            proxy_cheap_balance_usd: pc_balance,
            cyberyozh_balance_usd: cy_balance,
            updated_at: Some(Utc::now()),
        };
        *self.cache.write().await = snap.clone();
        Ok(snap)
    }

    pub async fn snapshot(&self) -> SupplierCatalogSnapshot {
        self.cache.read().await.clone()
    }

    /// Total liquid USD balance across configured proxy suppliers.
    pub async fn total_live_balance_usd(&self) -> Result<(Option<f64>, Option<f64>)> {
        let pc_bal = match &self.proxy_cheap {
            Some(pc) => pc.get_balance_usd().await.ok(),
            None => None,
        };
        let cy_bal = match &self.cyberyozh {
            Some(cy) => cy.get_balance_usd().await.ok(),
            None => None,
        };
        {
            let mut guard = self.cache.write().await;
            if pc_bal.is_some() {
                guard.proxy_cheap_balance_usd = pc_bal;
            }
            if cy_bal.is_some() {
                guard.cyberyozh_balance_usd = cy_bal;
            }
        }
        Ok((pc_bal, cy_bal))
    }

    /// Whether at least one supplier has enough headroom for a single 1-month proxy (`>= $4.00`).
    pub async fn can_sell_proxies_now(&self) -> bool {
        if self.dry_run {
            return true;
        }
        let snap = self.cache.read().await;
        if snap.countries.is_empty() {
            return false;
        }
        let pc_ok = snap.proxy_cheap_balance_usd.unwrap_or(0.0) >= 3.60;
        let cy_ok = snap.cyberyozh_balance_usd.unwrap_or(0.0) >= 5.50;
        pc_ok || cy_ok
    }

    /// Authoritative live USD quote for a country & duration, checking real supplier balance + reserved spend.
    pub async fn live_quote_and_check_balance(
        &self,
        country_iso2: &str,
        months: u32,
        reserved_usd: f64,
    ) -> Result<ProxyQuote> {
        let cc = country_iso2.trim().to_ascii_uppercase();
        if !matches!(months, 1 | 3 | 6) {
            bail!("unsupported duration: {months} months");
        }
        let snap = self.cache.read().await.clone();
        let preferred_isp = snap
            .countries
            .iter()
            .find(|c| c.iso2 == cc)
            .and_then(|c| pick_preferred_isp(&c.isps))
            .cloned();

        // 1. Primary: Proxy-Cheap
        if let Some(pc) = &self.proxy_cheap {
            let isp_id = preferred_isp.as_ref().map(|i| i.id.as_str());
            if let Ok(price_usd) = pc.get_price_usd(&cc, months, isp_id).await {
                if self.dry_run {
                    return Ok(ProxyQuote {
                        supplier: "proxy_cheap".to_string(),
                        country: cc,
                        months,
                        cost_usd: price_usd,
                        isp_id: preferred_isp.as_ref().map(|i| i.id.clone()),
                        isp_label: preferred_isp.as_ref().map(|i| i.label.clone()),
                    });
                }
                let bal = pc.get_balance_usd().await.unwrap_or(0.0);
                if bal >= price_usd + reserved_usd + 0.25 {
                    return Ok(ProxyQuote {
                        supplier: "proxy_cheap".to_string(),
                        country: cc,
                        months,
                        cost_usd: price_usd,
                        isp_id: preferred_isp.as_ref().map(|i| i.id.clone()),
                        isp_label: preferred_isp.as_ref().map(|i| i.label.clone()),
                    });
                }
                warn!(
                    balance = bal,
                    needed = price_usd + reserved_usd,
                    country = %cc,
                    "Proxy-Cheap balance insufficient; checking CyberYozh fallback"
                );
            }
        }

        // 2. Fallback: CyberYozh (supports 1 month / 30d static residential)
        if let Some(cy) = &self.cyberyozh {
            if let Ok(sku) = cy.find_cheapest_sku(&cc, months).await {
                if let Some(price_usd) = cyberyozh::extract_price(&sku) {
                    if self.dry_run {
                        return Ok(ProxyQuote {
                            supplier: "cyberyozh".to_string(),
                            country: cc,
                            months,
                            cost_usd: price_usd,
                            isp_id: Some(sku.id),
                            isp_label: sku.name,
                        });
                    }
                    let bal = cy.get_balance_usd().await.unwrap_or(0.0);
                    if bal >= price_usd + reserved_usd + 0.25 {
                        return Ok(ProxyQuote {
                            supplier: "cyberyozh".to_string(),
                            country: cc,
                            months,
                            cost_usd: price_usd,
                            isp_id: Some(sku.id),
                            isp_label: sku.name,
                        });
                    }
                }
            }
        }

        bail!("no proxy supplier currently has both stock and sufficient balance for {cc} ({months}m)")
    }

    /// Place a proxy order at the supplier and return IMMEDIATELY with `SupplierOrderCreated`
    /// (without polling for activation) so the caller can persist `supplier_order_id` BEFORE polling!
    /// In `dry_run`, returns mock credentials immediately as `Some(creds)`.
    pub async fn place_order(
        &self,
        country_iso2: &str,
        months: u32,
        preferred_supplier: Option<&str>,
        protocol: &str,
        max_cost_usd: Option<f64>,
    ) -> Result<(SupplierOrderCreated, Option<ProxyCredentials>)> {
        if !matches!(months, 1 | 3 | 6) {
            bail!("unsupported duration: {months} months");
        }
        let cc = country_iso2.trim().to_ascii_uppercase();
        let want_http = protocol.eq_ignore_ascii_case("http");
        if self.dry_run {
            let oid = format!("dry_{}", uuid::Uuid::new_v4());
            let expires = (Utc::now() + chrono::Duration::days(i64::from(months) * 30))
                .format("%Y-%m-%d")
                .to_string();
            let primary = if want_http {
                "http://demo_user:demo_pass@203.0.113.10:8080".to_string()
            } else {
                "socks5://demo_user:demo_pass@203.0.113.10:1080".to_string()
            };
            let creds = ProxyCredentials {
                supplier: "dry_run".to_string(),
                supplier_order_id: oid.clone(),
                supplier_proxy_id: Some(format!("dry_px_{}", uuid::Uuid::new_v4().simple())),
                country: cc.clone(),
                primary_line: primary,
                socks5_url: if want_http {
                    None
                } else {
                    Some("socks5://demo_user:demo_pass@203.0.113.10:1080".to_string())
                },
                http_url: if want_http {
                    Some("http://demo_user:demo_pass@203.0.113.10:8080".to_string())
                } else {
                    None
                },
                host: "203.0.113.10".to_string(),
                socks5_port: if want_http { None } else { Some(1080) },
                http_port: if want_http { Some(8080) } else { None },
                username: "demo_user".to_string(),
                password: "demo_pass".to_string(),
                public_ip: "203.0.113.10".to_string(),
                isp_name: Some("DryRun ISP".to_string()),
                expires_at: Some(expires),
            };
            return Ok((
                SupplierOrderCreated {
                    supplier: "dry_run".to_string(),
                    supplier_order_id: oid,
                    total_price_usd: 3.59 * f64::from(months),
                },
                Some(creds),
            ));
        }

        let snap = self.cache.read().await.clone();
        let preferred_isp = snap
            .countries
            .iter()
            .find(|c| c.iso2 == cc)
            .and_then(|c| pick_preferred_isp(&c.isps))
            .map(|i| i.id.clone());

        let try_pc_first = preferred_supplier != Some("cyberyozh");

        if try_pc_first {
            if let Some(pc) = &self.proxy_cheap {
                match pc
                    .execute_order(&cc, months, preferred_isp.as_deref())
                    .await
                {
                    Ok(created) => return Ok((created, None)),
                    Err(e) => {
                        warn!(error = %e, country = %cc, "Proxy-Cheap execute failed; trying fallback if available");
                        if self.cyberyozh.is_none() {
                            return Err(e);
                        }
                    }
                }
            }
        }

        if let Some(cy) = &self.cyberyozh {
            let sku = cy.find_cheapest_sku(&cc, months).await?;
            let sku_price = cyberyozh::extract_price(&sku)
                .ok_or_else(|| anyhow!("cyberyozh SKU {} has invalid price", sku.id))?;
            if let Some(ceiling) = max_cost_usd {
                if !ceiling.is_finite() || sku_price > ceiling {
                    bail!(
                        "cyberyozh fallback SKU {} costs ${sku_price:.2}, exceeding max allowed cost ${ceiling:.2}",
                        sku.id
                    );
                }
            }
            let created = cy.buy_product_only(&sku).await?;
            return Ok((created, None));
        }

        Err(anyhow!("no proxy supplier configured"))
    }

    /// Poll a previously placed supplier order until it becomes ACTIVE (up to `max_wait`),
    /// invoking `on_heartbeat` on every poll iteration and performing automatic HTTP -> SOCKS5
    /// protocol switch when requested.
    pub async fn wait_for_order_active<F, Fut>(
        &self,
        supplier: &str,
        supplier_order_id: &str,
        country_iso2: &str,
        protocol: &str,
        max_wait: Duration,
        mut on_heartbeat: F,
    ) -> Result<Option<ProxyCredentials>>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let cc = country_iso2.trim().to_ascii_uppercase();
        let deadline = tokio::time::Instant::now() + max_wait;

        match supplier {
            "proxy_cheap" => {
                let pc = self
                    .proxy_cheap
                    .as_ref()
                    .ok_or_else(|| anyhow!("proxy_cheap not configured"))?;
                let mut attempt = 0u32;
                loop {
                    on_heartbeat().await;
                    match pc.fetch_order_proxy(supplier_order_id, &cc).await {
                        Ok(Some(creds)) => {
                            let final_creds = self
                                .ensure_proxy_cheap_protocol(pc, creds, &cc, protocol)
                                .await;
                            return Ok(Some(final_creds));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            warn!(
                                supplier_order_id,
                                attempt,
                                error = %e,
                                "transient error polling Proxy-Cheap order proxies"
                            );
                        }
                    }
                    attempt += 1;
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Ok(None);
                    }
                    let wait_for = Duration::from_secs(2).min(deadline - now);
                    sleep(wait_for).await;
                }
            }
            "cyberyozh" => {
                let cy = self
                    .cyberyozh
                    .as_ref()
                    .ok_or_else(|| anyhow!("cyberyozh not configured"))?;
                for attempt in 0..3 {
                    on_heartbeat().await;
                    match cy.lookup_proxy_by_id(supplier_order_id, &cc).await {
                        Ok(Some(creds)) => return Ok(Some(creds)),
                        Ok(None) => {}
                        Err(e) => {
                            warn!(
                                supplier_order_id,
                                attempt,
                                error = %e,
                                "transient error looking up CyberYozh proxy"
                            );
                        }
                    }
                    let now = tokio::time::Instant::now();
                    if attempt == 2 || now >= deadline {
                        break;
                    }
                    sleep(Duration::from_secs(1).min(deadline - now)).await;
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    async fn ensure_proxy_cheap_protocol(
        &self,
        pc: &ProxyCheapClient,
        mut creds: ProxyCredentials,
        country: &str,
        protocol: &str,
    ) -> ProxyCredentials {
        let want_http = protocol.eq_ignore_ascii_case("http");
        // Proxy-Cheap provisions Static Residential IPv4 as HTTP by default.
        // When the buyer wants SOCKS5 (the default), switch automatically via `change-protocol`;
        // when they explicitly picked HTTP, keep HTTP untouched so their once-per-month switch stays free.
        if !want_http && creds.socks5_port.is_none() {
            if let Some(pid) = creds.supplier_proxy_id.clone() {
                match pc.change_protocol(&pid, "SOCKS5").await {
                    Ok(()) => {
                        for attempt in 0..5 {
                            sleep(Duration::from_millis(if attempt == 0 {
                                600
                            } else {
                                1000
                            }))
                            .await;
                            if let Ok(Some(updated)) = pc.fetch_proxy_by_id(&pid, country).await {
                                if updated.socks5_port.is_some() {
                                    creds = updated;
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!(
                            proxy_id = %pid,
                            error = %e,
                            "change-protocol to SOCKS5 failed; keeping HTTP credentials"
                        );
                    }
                }
            }
        }
        creds
    }

    /// Execute a real proxy purchase (or dry-run mock if `GUARD_DRY_RUN=true`) and poll until ACTIVE.
    /// `protocol`: `"socks5"` (default) or `"http"`.
    pub async fn purchase_and_wait(
        &self,
        country_iso2: &str,
        months: u32,
        preferred_supplier: Option<&str>,
        protocol: &str,
        max_cost_usd: Option<f64>,
    ) -> Result<(SupplierOrderCreated, Option<ProxyCredentials>)> {
        let (created, dry_creds) = self
            .place_order(
                country_iso2,
                months,
                preferred_supplier,
                protocol,
                max_cost_usd,
            )
            .await?;
        if dry_creds.is_some() {
            return Ok((created, dry_creds));
        }
        let creds = self
            .wait_for_order_active(
                &created.supplier,
                &created.supplier_order_id,
                country_iso2,
                protocol,
                Duration::from_secs(30),
                || async {},
            )
            .await?;
        Ok((created, creds))
    }

    /// Authoritative live USD quote to extend an existing Proxy-Cheap static proxy in place.
    pub async fn live_extend_quote_and_check_balance(
        &self,
        proxy_id: &str,
        months: u32,
        reserved_usd: f64,
    ) -> Result<ProxyQuote> {
        if !matches!(months, 1 | 3 | 6) {
            bail!("unsupported extension duration: {months} months");
        }
        if self.dry_run {
            return Ok(ProxyQuote {
                supplier: "dry_run".to_string(),
                country: "NL".to_string(),
                months,
                cost_usd: 3.59 * f64::from(months),
                isp_id: None,
                isp_label: None,
            });
        }
        let pc = self
            .proxy_cheap
            .as_ref()
            .ok_or_else(|| anyhow!("proxy_cheap not configured for renewal"))?;
        let price_usd = pc.get_extend_price_usd(proxy_id, months).await?;
        let bal = pc.get_balance_usd().await.unwrap_or(0.0);
        if bal < price_usd + reserved_usd + 0.25 {
            bail!(
                "proxy-cheap balance (${bal:.2}) insufficient for renewal (${price_usd:.2} + reserved ${reserved_usd:.2})"
            );
        }
        Ok(ProxyQuote {
            supplier: "proxy_cheap".to_string(),
            country: String::new(),
            months,
            cost_usd: price_usd,
            isp_id: None,
            isp_label: None,
        })
    }

    /// Execute an in-place Proxy-Cheap extension and return immediately so the caller can persist
    /// `supplier_order_id` BEFORE fetching updated proxy metadata.
    pub async fn place_extension(
        &self,
        proxy_id: &str,
        months: u32,
        fallback_country: &str,
    ) -> Result<(SupplierOrderCreated, Option<String>, Option<ProxyCredentials>)> {
        if !matches!(months, 1 | 3 | 6) {
            bail!("unsupported extension duration: {months} months");
        }
        let cc = fallback_country.trim().to_ascii_uppercase();
        if self.dry_run {
            let oid = format!("dry_ext_{}", uuid::Uuid::new_v4().simple());
            let expires = (Utc::now() + chrono::Duration::days(i64::from(months) * 30))
                .to_rfc3339();
            let creds = ProxyCredentials {
                supplier: "dry_run".to_string(),
                supplier_order_id: oid.clone(),
                supplier_proxy_id: Some(proxy_id.to_string()),
                country: if cc.len() == 2 { cc } else { "NL".to_string() },
                primary_line: "socks5://demo_user:demo_pass@203.0.113.10:1080".to_string(),
                socks5_url: Some("socks5://demo_user:demo_pass@203.0.113.10:1080".to_string()),
                http_url: Some("http://demo_user:demo_pass@203.0.113.10:8080".to_string()),
                host: "203.0.113.10".to_string(),
                socks5_port: Some(1080),
                http_port: Some(8080),
                username: "demo_user".to_string(),
                password: "demo_pass".to_string(),
                public_ip: "203.0.113.10".to_string(),
                isp_name: Some("DryRun ISP".to_string()),
                expires_at: Some(expires.clone()),
            };
            return Ok((
                SupplierOrderCreated {
                    supplier: "dry_run".to_string(),
                    supplier_order_id: oid,
                    total_price_usd: 3.59 * f64::from(months),
                },
                Some(expires),
                Some(creds),
            ));
        }

        let pc = self
            .proxy_cheap
            .as_ref()
            .ok_or_else(|| anyhow!("proxy_cheap not configured for renewal"))?;
        let (created, direct_expires) = pc.extend_proxy_period(proxy_id, months).await?;
        Ok((created, direct_expires, None))
    }

    /// Fetch an individual supplier proxy asset by its `supplier_proxy_id` (used for renewals & recovery).
    pub async fn fetch_proxy_by_id(
        &self,
        supplier: &str,
        proxy_id: &str,
        fallback_country: &str,
    ) -> Result<Option<ProxyCredentials>> {
        let cc = fallback_country.trim().to_ascii_uppercase();
        let cc_use = if cc.len() == 2 { cc } else { "NL".to_string() };
        match supplier {
            "proxy_cheap" => {
                let pc = self
                    .proxy_cheap
                    .as_ref()
                    .ok_or_else(|| anyhow!("proxy_cheap not configured"))?;
                pc.fetch_proxy_by_id(proxy_id, &cc_use).await
            }
            "dry_run" if self.dry_run => Ok(Some(ProxyCredentials {
                supplier: "dry_run".to_string(),
                supplier_order_id: format!("dry_fetch_{proxy_id}"),
                supplier_proxy_id: Some(proxy_id.to_string()),
                country: cc_use,
                primary_line: "socks5://demo_user:demo_pass@203.0.113.10:1080".to_string(),
                socks5_url: Some("socks5://demo_user:demo_pass@203.0.113.10:1080".to_string()),
                http_url: Some("http://demo_user:demo_pass@203.0.113.10:8080".to_string()),
                host: "203.0.113.10".to_string(),
                socks5_port: Some(1080),
                http_port: Some(8080),
                username: "demo_user".to_string(),
                password: "demo_pass".to_string(),
                public_ip: "203.0.113.10".to_string(),
                isp_name: Some("DryRun ISP".to_string()),
                expires_at: None,
            })),
            _ => Ok(None),
        }
    }

    /// Extend an existing Proxy-Cheap static IP in place and fetch updated credentials/expiry.
    pub async fn extend_and_fetch(
        &self,
        proxy_id: &str,
        months: u32,
        fallback_country: &str,
    ) -> Result<(SupplierOrderCreated, Option<ProxyCredentials>)> {
        let (created, direct_expires, dry_creds) = self
            .place_extension(proxy_id, months, fallback_country)
            .await?;
        if dry_creds.is_some() {
            return Ok((created, dry_creds));
        }
        let mut creds = self
            .fetch_proxy_by_id(&created.supplier, proxy_id, fallback_country)
            .await
            .ok()
            .flatten();
        if let (Some(c), Some(exp)) = (creds.as_mut(), direct_expires) {
            if c.expires_at.is_none() {
                c.expires_at = Some(exp);
            }
        }
        Ok((created, creds))
    }

    /// Switch an existing Proxy-Cheap static proxy between `"SOCKS5"` and `"HTTP"` and return fresh credentials.
    pub async fn switch_proxy_protocol(
        &self,
        proxy_id: &str,
        protocol: &str,
        fallback_country: &str,
    ) -> Result<ProxyCredentials> {
        let target = if protocol.eq_ignore_ascii_case("http") {
            "HTTP"
        } else if protocol.eq_ignore_ascii_case("socks5") {
            "SOCKS5"
        } else {
            bail!("unsupported protocol: {protocol}");
        };
        let cc = fallback_country.trim().to_ascii_uppercase();
        let cc_use = if cc.len() == 2 { cc } else { "NL".to_string() };
        if self.dry_run {
            let is_http = target == "HTTP";
            return Ok(ProxyCredentials {
                supplier: "dry_run".to_string(),
                supplier_order_id: format!("dry_proto_{proxy_id}"),
                supplier_proxy_id: Some(proxy_id.to_string()),
                country: cc_use,
                primary_line: if is_http {
                    "http://demo_user:demo_pass@203.0.113.10:8080".to_string()
                } else {
                    "socks5://demo_user:demo_pass@203.0.113.10:1080".to_string()
                },
                socks5_url: if is_http {
                    None
                } else {
                    Some("socks5://demo_user:demo_pass@203.0.113.10:1080".to_string())
                },
                http_url: if is_http {
                    Some("http://demo_user:demo_pass@203.0.113.10:8080".to_string())
                } else {
                    None
                },
                host: "203.0.113.10".to_string(),
                socks5_port: if is_http { None } else { Some(1080) },
                http_port: if is_http { Some(8080) } else { None },
                username: "demo_user".to_string(),
                password: "demo_pass".to_string(),
                public_ip: "203.0.113.10".to_string(),
                isp_name: Some("DryRun ISP".to_string()),
                expires_at: None,
            });
        }
        let pc = self
            .proxy_cheap
            .as_ref()
            .ok_or_else(|| anyhow!("proxy_cheap not configured"))?;
        pc.change_protocol(proxy_id, target).await?;
        for attempt in 0..5 {
            sleep(Duration::from_millis(if attempt == 0 { 600 } else { 1000 })).await;
            if let Ok(Some(creds)) = pc.fetch_proxy_by_id(proxy_id, &cc_use).await {
                let matched = (target == "SOCKS5" && creds.socks5_port.is_some())
                    || (target == "HTTP" && creds.http_port.is_some());
                if matched || attempt == 4 {
                    return Ok(creds);
                }
            }
        }
        bail!("proxy-cheap protocol switched to {target}, but updated proxy credentials could not be fetched")
    }

    pub async fn fetch_existing_order_proxy(
        &self,
        supplier: &str,
        supplier_order_id: &str,
        country: &str,
        desired_protocol: &str,
    ) -> Result<Option<ProxyCredentials>> {
        match supplier {
            "proxy_cheap" => {
                let pc = self
                    .proxy_cheap
                    .as_ref()
                    .ok_or_else(|| anyhow!("proxy_cheap not configured"))?;
                let maybe = pc.fetch_order_proxy(supplier_order_id, country).await?;
                match maybe {
                    Some(creds) => Ok(Some(
                        self.ensure_proxy_cheap_protocol(pc, creds, country, desired_protocol)
                            .await,
                    )),
                    None => Ok(None),
                }
            }
            "cyberyozh" => {
                let cy = self
                    .cyberyozh
                    .as_ref()
                    .ok_or_else(|| anyhow!("cyberyozh not configured"))?;
                cy.lookup_proxy_by_id(supplier_order_id, country).await
            }
            _ => Ok(None),
        }
    }
}
