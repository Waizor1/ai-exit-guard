use crate::config::{DigisellerConfig, DigisellerPartnerSlotConfig};
use crate::countries;
use crate::crypto::sha256_hex;
use anyhow::{anyhow, bail, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{info, warn};

const TOKEN_TTL: Duration = Duration::from_secs(90 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigisellerKycOffer {
    pub product_id: i64,
    pub seller_id: i64,
    pub id_po: Option<i64>,
    pub title: String,
    pub price_rub: i64,
    pub price_usd: f64,
    pub agency_fee_pct: f64,
    pub agency_sum_usd: f64,
    pub has_sbp: bool,
}

#[derive(Debug, Clone)]
pub struct DigisellerUniqueCodeInfo {
    pub unique_code: String,
    pub invoice_id: i64,
    pub product_id: i64,
    pub amount_usd: f64,
    pub buyer_email: Option<String>,
    pub country_iso2: String,
    pub months: u32,
}

#[derive(Debug, Clone)]
pub struct DigisellerAgentSale {
    pub sale_key: String,
    pub product_id: i64,
    pub order_id: Option<String>,
    pub agent_amount: f64,
    pub agent_currency: String,
    pub operation_date: String,
}

#[derive(Clone)]
pub struct DigisellerClient {
    http: reqwest::Client,
    cfg: DigisellerConfig,
    token_cache: Arc<RwLock<Option<(String, Instant)>>>,
    kyc_offer: Arc<RwLock<Option<DigisellerKycOffer>>>,
    partner_slot_offers: Arc<RwLock<HashMap<String, DigisellerKycOffer>>>,
}

impl DigisellerClient {
    pub fn new(http: reqwest::Client, cfg: DigisellerConfig) -> Self {
        Self {
            http,
            cfg,
            token_cache: Arc::new(RwLock::new(None)),
            kyc_offer: Arc::new(RwLock::new(None)),
            partner_slot_offers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn seller_id(&self) -> i64 {
        self.cfg.seller_id
    }

    pub fn has_api_key(&self) -> bool {
        self.cfg
            .api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
    }

    pub fn payment_form_url(&self) -> &str {
        &self.cfg.payment_form_url
    }

    pub fn partner_slots(&self) -> &[DigisellerPartnerSlotConfig] {
        &self.cfg.partner_slots
    }

    pub fn partner_slot(&self, slot_id: &str) -> Option<&DigisellerPartnerSlotConfig> {
        self.cfg.partner_slots.iter().find(|s| s.id == slot_id)
    }

    pub async fn cached_kyc_offer(&self) -> Option<DigisellerKycOffer> {
        self.kyc_offer.read().await.clone()
    }

    pub async fn cached_partner_slot_offer(&self, slot_id: &str) -> Option<DigisellerKycOffer> {
        self.partner_slot_offers.read().await.get(slot_id).cloned()
    }

    /// Compute Digiseller API login signature: `SHA256(api_key + timestamp)`.
    pub fn compute_apilogin_sign(api_key: &str, timestamp: i64) -> String {
        sha256_hex(&format!("{api_key}{timestamp}"))
    }

    pub async fn get_token(&self) -> Result<String> {
        {
            let guard = self.token_cache.read().await;
            if let Some((ref tok, fetched_at)) = *guard {
                if fetched_at.elapsed() < TOKEN_TTL {
                    return Ok(tok.clone());
                }
            }
        }

        let api_key = self
            .cfg
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("DIGISELLER_API_KEY is not configured"))?;

        let ts = Utc::now().timestamp();
        let sign = Self::compute_apilogin_sign(api_key, ts);
        let url = format!("{}/api/apilogin", self.cfg.base_url);
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .json(&json!({
                "seller_id": self.cfg.seller_id,
                "timestamp": ts,
                "sign": sign,
            }))
            .send()
            .await
            .context("digiseller apilogin request failed")?;
        let status = resp.status();
        let data: Value = resp
            .json()
            .await
            .context("invalid digiseller apilogin JSON")?;
        if !status.is_success() {
            bail!("digiseller apilogin returned HTTP {status}");
        }
        let retval = data.get("retval").and_then(|v| v.as_i64()).unwrap_or(-1);
        if retval != 0 {
            let desc = data
                .get("endesc")
                .or_else(|| data.get("desc"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            bail!("digiseller apilogin rejected (retval={retval}): {desc}");
        }
        let token = data
            .get("token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("digiseller apilogin missing token"))?
            .to_string();

        *self.token_cache.write().await = Some((token.clone(), Instant::now()));
        Ok(token)
    }

    /// Query Digiseller's public product endpoint for all configured KYC and partner-slot
    /// product IDs (deduplicated), select the best available offer with SBP support & highest
    /// partner payout for each pool, and cache the results.
    pub async fn refresh_kyc_partner_pool(&self) -> Result<Option<DigisellerKycOffer>> {
        let mut unique_pids: Vec<i64> = Vec::new();
        let mut seen = HashSet::new();
        for &pid in &self.cfg.kyc_product_ids {
            if seen.insert(pid) {
                unique_pids.push(pid);
            }
        }
        for slot in &self.cfg.partner_slots {
            for &pid in &slot.product_ids {
                if seen.insert(pid) {
                    unique_pids.push(pid);
                }
            }
        }

        let mut fetched: HashMap<i64, DigisellerKycOffer> = HashMap::new();
        for pid in unique_pids {
            match self.fetch_product_offer(pid).await {
                Ok(Some(offer)) => {
                    fetched.insert(pid, offer);
                }
                Ok(None) => {}
                Err(e) => warn!(product_id = pid, error = %e, "digiseller partner product check failed"),
            }
        }

        let pick_best = |pids: &[i64]| -> Option<DigisellerKycOffer> {
            let mut best: Option<DigisellerKycOffer> = None;
            for &pid in pids {
                if let Some(offer) = fetched.get(&pid) {
                    let replace = match &best {
                        None => true,
                        Some(cur) => {
                            (offer.has_sbp, offer.agency_fee_pct, offer.agency_sum_usd)
                                > (cur.has_sbp, cur.agency_fee_pct, cur.agency_sum_usd)
                        }
                    };
                    if replace {
                        best = Some(offer.clone());
                    }
                }
            }
            best
        };

        let best = pick_best(&self.cfg.kyc_product_ids);
        if let Some(ref b) = best {
            info!(
                product_id = b.product_id,
                price_rub = b.price_rub,
                agency_sum_usd = b.agency_sum_usd,
                has_sbp = b.has_sbp,
                "selected best Digiseller Passport KYC partner offer"
            );
        }
        *self.kyc_offer.write().await = best.clone();

        let mut slot_offers: HashMap<String, DigisellerKycOffer> = HashMap::new();
        for slot in &self.cfg.partner_slots {
            if let Some(b) = pick_best(&slot.product_ids) {
                info!(
                    slot_id = %slot.id,
                    product_id = b.product_id,
                    price_rub = b.price_rub,
                    agency_sum_usd = b.agency_sum_usd,
                    has_sbp = b.has_sbp,
                    "selected best Digiseller partner slot offer"
                );
                slot_offers.insert(slot.id.clone(), b);
            }
        }
        *self.partner_slot_offers.write().await = slot_offers;

        Ok(best)
    }

    async fn fetch_product_offer(&self, product_id: i64) -> Result<Option<DigisellerKycOffer>> {
        let url = format!(
            "{}/api/products/{product_id}/data?format=json&transp=cors",
            self.cfg.base_url
        );
        let resp = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await
            .context("digiseller product fetch failed")?;
        if !resp.status().is_success() {
            bail!("digiseller product {product_id} returned HTTP {}", resp.status());
        }
        let body: Value = resp
            .json()
            .await
            .context("invalid digiseller product JSON")?;
        let Some(p) = body.get("product") else {
            return Ok(None);
        };
        let is_avail = match p.get("is_available") {
            Some(Value::Number(n)) => n.as_i64() == Some(1),
            Some(Value::Bool(b)) => *b,
            _ => false,
        };
        if !is_avail {
            return Ok(None);
        }

        let mut has_sbp = false;
        let mut sbp_rub: Option<f64> = None;
        if let Some(methods) = p.get("payment_methods").and_then(|v| v.as_array()) {
            for m in methods {
                let code = m.get("code").and_then(|v| v.as_str()).unwrap_or("");
                let hide = m.get("hide").and_then(|v| v.as_i64()).unwrap_or(1);
                if code.eq_ignore_ascii_case("sbp") && hide == 0 {
                    has_sbp = true;
                    sbp_rub = m
                        .get("currencies")
                        .and_then(|c| c.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|cur| cur.get("price"))
                        .and_then(|v| v.as_f64());
                    break;
                }
            }
        }

        let default_rub = p
            .pointer("/prices/default/RUB")
            .or_else(|| p.pointer("/prices/initial/RUB"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let effective_rub = sbp_rub.unwrap_or(default_rub).ceil() as i64;
        if effective_rub <= 0 {
            return Ok(None);
        }

        let price_usd = p
            .pointer("/prices/initial/USD")
            .or_else(|| p.pointer("/prices/default/USD"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let agency_fee_pct = p.get("agency_fee").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let agency_sum_usd = p.get("agency_sum").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let title = p
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("Аккаунт Claude KYC")
            .to_string();

        // Resolve required default option bundle `id_po` so `oplata.info/asp2/pay.asp` opens straight
        // onto payment without throwing "required option not selected".
        let mut required_selections = Vec::new();
        if let Some(opts) = p.get("options").and_then(|v| v.as_array()) {
            for opt in opts {
                let required = opt.get("required").and_then(|v| v.as_i64()).unwrap_or(0) == 1;
                if !required {
                    continue;
                }
                let Some(oid) = opt.get("id").and_then(|v| v.as_i64()) else {
                    continue;
                };
                if let Some(vars) = opt.get("variants").and_then(|v| v.as_array()) {
                    let chosen = vars
                        .iter()
                        .find(|v| v.get("default").and_then(|d| d.as_i64()) == Some(1))
                        .or_else(|| vars.first());
                    if let Some(vid) = chosen.and_then(|v| v.get("value")).and_then(|v| v.as_i64())
                    {
                        required_selections.push(json!({"id": oid, "value": {"id": vid}}));
                    } else {
                        return Ok(None);
                    }
                } else {
                    return Ok(None);
                }
            }
        }

        let id_po = if !required_selections.is_empty() {
            let opt_url = format!("{}/api/purchases/options", self.cfg.base_url);
            let opt_resp = self
                .http
                .post(&opt_url)
                .header("Accept", "application/json")
                .json(&json!({
                    "product_id": product_id,
                    "options": required_selections,
                    "unit_cnt": 1,
                    "lang": "ru-RU",
                    "ip": "1.1.1.1"
                }))
                .send()
                .await
                .context("digiseller purchases/options failed")?;
            let opt_val: Value = opt_resp
                .json()
                .await
                .context("invalid digiseller purchases/options JSON")?;
            if opt_val.get("retval").and_then(|v| v.as_i64()) != Some(0) {
                return Ok(None);
            }
            opt_val.get("id_po").and_then(|v| v.as_i64())
        } else {
            None
        };

        Ok(Some(DigisellerKycOffer {
            product_id,
            seller_id: self.cfg.seller_id,
            id_po,
            title,
            price_rub: effective_rub,
            price_usd,
            agency_fee_pct,
            agency_sum_usd,
            has_sbp,
        }))
    }

    /// Verify a Digiseller 16-char unique purchase code for auto-delivering our proxy orders.
    pub async fn verify_unique_code(&self, raw_code: &str) -> Result<DigisellerUniqueCodeInfo> {
        let code = raw_code.trim();
        if code.len() != 16 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
            bail!("Код Digiseller должен состоять из 16 латинских букв и цифр.");
        }
        let token = self.get_token().await?;
        let url = format!(
            "{}/api/purchases/unique-code/{code}?token={token}",
            self.cfg.base_url
        );
        let resp = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await
            .context("digiseller unique-code lookup failed")?;
        if !resp.status().is_success() {
            bail!("digiseller unique-code returned HTTP {}", resp.status());
        }
        let data: Value = resp
            .json()
            .await
            .context("invalid digiseller unique-code JSON")?;
        let retval = data.get("retval").and_then(|v| v.as_i64()).unwrap_or(-1);
        if retval != 0 {
            let desc = data
                .get("retdesc")
                .and_then(|v| v.as_str())
                .unwrap_or("Уникальный код не найден.");
            bail!("{desc}");
        }

        let inv = data
            .get("inv")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| anyhow!("digiseller unique-code missing inv"))?;
        let product_id = data.get("id_goods").and_then(|v| v.as_i64()).unwrap_or(0);
        let amount_usd = data
            .get("amount_usd")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let buyer_email = data
            .get("email")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut months = self
            .cfg
            .proxy_product_map
            .get(&product_id)
            .copied()
            .unwrap_or(1);
        let mut country_iso2: Option<String> = None;
        if let Some(opts) = data.get("options").and_then(|v| v.as_array()) {
            for opt in opts {
                let val = opt.get("value").and_then(|v| v.as_str()).unwrap_or("").trim();
                let name = opt.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                if country_iso2.is_none() {
                    if let Some(iso) = countries::resolve_to_iso2(val) {
                        country_iso2 = Some(iso);
                    }
                }
                let combined = format!("{name} {val}").to_lowercase();
                if combined.contains("6 мес") || combined.contains("6 month") {
                    months = 6;
                } else if combined.contains("3 мес") || combined.contains("3 month") {
                    months = 3;
                }
            }
        }

        Ok(DigisellerUniqueCodeInfo {
            unique_code: code.to_string(),
            invoice_id: inv,
            product_id,
            amount_usd,
            buyer_email,
            country_iso2: country_iso2.unwrap_or_else(|| "NL".to_string()),
            months,
        })
    }

    /// Poll partner (agent) sales over the last 48 hours to reconcile referrals and alert Telegram.
    pub async fn poll_recent_agent_sales(&self) -> Result<Vec<DigisellerAgentSale>> {
        if !self.has_api_key() {
            return Ok(Vec::new());
        }
        let token = self.get_token().await?;
        let now = Utc::now();
        let start = (now - ChronoDuration::hours(48))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let finish = (now + ChronoDuration::hours(24))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let url = format!("{}/api/agent-sales/v2?token={token}", self.cfg.base_url);
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .json(&json!({
                "date_start": start,
                "date_finish": finish,
                "returned": 1,
                "page": 1,
                "rows": 100
            }))
            .send()
            .await
            .context("digiseller agent-sales request failed")?;
        if !resp.status().is_success() {
            bail!("digiseller agent-sales returned HTTP {}", resp.status());
        }
        let data: Value = resp
            .json()
            .await
            .context("invalid digiseller agent-sales JSON")?;
        let arr = data
            .get("sales")
            .or_else(|| data.get("rows"))
            .or_else(|| data.pointer("/content/rows"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let pid = item.get("product_id").and_then(|v| v.as_i64()).unwrap_or(0);
            let amt = item
                .get("agent_amount")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let curr = item
                .get("agent_currency")
                .and_then(|v| v.as_str())
                .unwrap_or("USD")
                .to_string();
            let op_date = item
                .get("operation_date")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let referer = item.get("referer").and_then(|v| v.as_str()).unwrap_or("");
            let order_id = extract_order_id_from_referer(referer);
            let sale_key = match &order_id {
                Some(oid) => format!("ord:{oid}:{pid}:{op_date}"),
                None => format!(
                    "sale:{pid}:{op_date}:{}",
                    sha256_hex(&format!("{amt:.4}|{curr}|{referer}"))
                ),
            };
            out.push(DigisellerAgentSale {
                sale_key,
                product_id: pid,
                order_id,
                agent_amount: amt,
                agent_currency: curr,
                operation_date: op_date,
            });
        }
        Ok(out)
    }

    /// Create our Static ISP Proxy product on Digiseller with automatic external delivery URL.
    pub async fn create_uniquefixed_product(
        &self,
        name: &str,
        description: &str,
        price_rub: i64,
        deliver_url: &str,
        category_id: i64,
    ) -> Result<Value> {
        let token = self.get_token().await?;
        let url = format!("{}/api/product/create/uniquefixed?token={token}", self.cfg.base_url);
        let payload = json!({
            "content_type": "text",
            "name": [{"locale": "ru-RU", "value": name}],
            "description": [{"locale": "ru-RU", "value": description}],
            "add_info": [{"locale": "ru-RU", "value": "Автоматическая выдача 24/7 через AI Exit Guard: после оплаты перейдите по ссылке или введите 16-значный код покупки прямо в AI Exit Guard (Магазин -> Мои покупки)."}],
            "price": { "price": price_rub, "currency": "RUB" },
            "categories": [{"category_id": category_id}],
            "comission_partner": 10,
            "guarantee": 30,
            "verify_code": {
                "auto_verify": true,
                "url": deliver_url
            },
            "enabled": true
        });
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .json(&payload)
            .send()
            .await
            .context("digiseller product create failed")?;
        let status = resp.status();
        let data: Value = resp
            .json()
            .await
            .context("invalid digiseller product create JSON")?;
        if !status.is_success() {
            bail!("digiseller product create HTTP {status}: {data}");
        }
        Ok(data)
    }
}

pub fn extract_order_id_from_referer(referer: &str) -> Option<String> {
    let idx = referer.find("ord_")?;
    let tail = &referer[idx..];
    let id: String = tail
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        .take(96)
        .map(|b| b as char)
        .collect();
    if id.len() > 6 {
        Some(id)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apilogin_sign_matches_digiseller_spec() {
        let sig = DigisellerClient::compute_apilogin_sign("my_secret_key", 1700000000);
        assert_eq!(
            sig,
            sha256_hex("my_secret_key1700000000")
        );
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn extract_order_id_from_referer_parses_redirect_url() {
        let oid = extract_order_id_from_referer(
            "https://pay.vectra-pro.net/api/v1/guard/digiseller/redirect/ord_abc123XYZ?foo=1",
        );
        assert_eq!(oid.as_deref(), Some("ord_abc123XYZ"));
        assert_eq!(extract_order_id_from_referer("https://plati.market"), None);
    }
}
