pub mod cyberyozh;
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

        if let Some(cy) = &self.cyberyozh {
            match cy.get_balance_usd().await {
                Ok(b) => cy_balance = Some(b),
                Err(e) => warn!(error = %e, "cyberyozh balance refresh failed"),
            }
            // Only fetch CyberYozh's 25-page catalog if Proxy-Cheap yielded empty or has zero balance.
            let need_cy_catalog = merged.is_empty() || pc_balance.unwrap_or(0.0) < 3.60;
            if need_cy_catalog {
                match cy.fetch_options().await {
                    Ok(list) => {
                        info!(count = list.len(), "loaded CyberYozh fallback countries");
                        for item in list {
                            merged.entry(item.iso2.clone()).or_insert(item);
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
                let price_usd = sku
                    .discounted_price
                    .as_ref()
                    .or(sku.price_usd.as_ref())
                    .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse().ok()))
                    .unwrap_or(5.39);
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

        bail!("no proxy supplier currently has both stock and sufficient balance for {cc} ({months}m)")
    }

    /// Execute a real proxy purchase (or dry-run mock if `GUARD_DRY_RUN=true`) and poll until ACTIVE.
    pub async fn purchase_and_wait(
        &self,
        country_iso2: &str,
        months: u32,
        preferred_supplier: Option<&str>,
    ) -> Result<(SupplierOrderCreated, Option<ProxyCredentials>)> {
        let cc = country_iso2.trim().to_ascii_uppercase();
        if self.dry_run {
            let oid = format!("dry_{}", uuid::Uuid::new_v4());
            let expires = (Utc::now() + chrono::Duration::days(i64::from(months) * 30))
                .format("%Y-%m-%d")
                .to_string();
            let creds = ProxyCredentials {
                supplier: "dry_run".to_string(),
                supplier_order_id: oid.clone(),
                country: cc.clone(),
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
                    Ok(created) => {
                        let creds = self
                            .poll_proxy_cheap_until_active(pc, &created.supplier_order_id, &cc)
                            .await?;
                        return Ok((created, creds));
                    }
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
            return cy.buy_product(&sku).await;
        }

        Err(anyhow!("no proxy supplier configured"))
    }

    async fn poll_proxy_cheap_until_active(
        &self,
        pc: &ProxyCheapClient,
        supplier_order_id: &str,
        country: &str,
    ) -> Result<Option<ProxyCredentials>> {
        // Proxy-Cheap usually transitions PENDING -> ACTIVE within 2-15 seconds.
        for attempt in 0..15 {
            if attempt > 0 {
                sleep(Duration::from_secs(2)).await;
            }
            match pc.fetch_order_proxy(supplier_order_id, country).await {
                Ok(Some(creds)) => return Ok(Some(creds)),
                Ok(None) => continue,
                Err(e) => {
                    warn!(
                        supplier_order_id,
                        attempt,
                        error = %e,
                        "transient error polling Proxy-Cheap order proxies"
                    );
                }
            }
        }
        Ok(None)
    }

    pub async fn fetch_existing_order_proxy(
        &self,
        supplier: &str,
        supplier_order_id: &str,
        country: &str,
    ) -> Result<Option<ProxyCredentials>> {
        match supplier {
            "proxy_cheap" => {
                let pc = self
                    .proxy_cheap
                    .as_ref()
                    .ok_or_else(|| anyhow!("proxy_cheap not configured"))?;
                pc.fetch_order_proxy(supplier_order_id, country).await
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
