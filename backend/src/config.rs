use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::env;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: String,
    pub database_url: String,
    pub public_base_url: String,
    pub checkout_public_base_url: Option<String>,
    pub dry_run: bool,

    // Security & encryption
    pub payload_secret: String,
    pub payload_secret_old: Vec<String>,
    pub admin_token: String,
    pub internal_token: String,
    pub trusted_proxy_ips: HashSet<IpAddr>,

    // FX (Rapira)
    pub rapira_url: String,
    pub fx_refresh_secs: u64,
    pub fx_max_age_secs: i64,
    pub fx_max_jump_pct: f64,
    pub fx_buffer_pct: f64,

    // Pricing defaults & floors
    pub proxy_price_1m_rub: i64,
    pub proxy_price_3m_rub: i64,
    pub proxy_price_6m_rub: i64,
    pub proxy_min_margin_pct: f64,
    pub card_markup_pct: f64,
    pub card_issue_fee_usd: f64,
    pub card_topup_fee_usd: f64,
    pub card_topup_markup_pct: f64,
    pub claude_account_rub: i64,
    pub claude_account_cost_usd: f64,
    pub claude_ip_bundle_rub: i64,
    pub claude_default_country: String,
    pub order_ttl_secs: i64,

    // Suppliers
    pub proxy_cheap: Option<ProxyCheapConfig>,
    pub cyberyozh: Option<CyberYozhConfig>,
    pub digiseller: Option<DigisellerConfig>,
    pub darkstore: Option<DarkStoreConfig>,
    pub buvei: Option<BuveiConfig>,
    pub treasury: TreasuryConfig,
    pub supplier_low_balance_usd: f64,

    // Payment gateways
    pub antilopay: Option<AntilopayConfig>,
    pub platega: Option<PlategaConfig>,
    pub rollypay: Option<RollyPayConfig>,

    // Optional Telegram admin alerts
    pub telegram_api_base: String,
    pub telegram_bot_token: Option<String>,
    pub telegram_admin_chat_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProxyCheapConfig {
    pub base_url: String,
    pub api_key: String,
    pub api_secret: String,
    pub plan_id: String,
}

#[derive(Debug, Clone)]
pub struct CyberYozhConfig {
    pub base_url: String,
    pub api_key: String,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct DigisellerPartnerSlotConfig {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub badge: Option<String>,
    #[serde(default)]
    pub product_ids: Vec<i64>,
}

#[derive(Debug, Clone)]
pub struct DigisellerConfig {
    pub base_url: String,
    pub payment_form_url: String,
    pub seller_id: i64,
    pub api_key: Option<String>,
    pub kyc_product_ids: Vec<i64>,
    pub proxy_product_map: std::collections::HashMap<i64, u32>,
    pub partner_slots: Vec<DigisellerPartnerSlotConfig>,
}

#[derive(Debug, Clone)]
pub struct DarkStoreConfig {
    pub base_url: String,
    pub api_key: String,
    pub claude_product_id: Option<String>,
    pub deposit_usdt_trc20: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BuveiConfig {
    pub base_url: String,
    pub api_key: String,
    pub api_secret: String,
    pub bin_id: Option<String>,
    pub billing_address: String,
    pub deposit_usdt_trc20: Option<String>,
    pub webhook_secret: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TreasuryConfig {
    pub enabled: bool,
    pub low_watermark_usd: f64,
    pub topup_chunk_usd: f64,
    pub daily_cap_usd: f64,
    pub cooldown_secs: i64,
    pub steer_to_platega: bool,
    pub payout_priority: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AntilopayConfig {
    pub base_url: String,
    pub project_id: String,
    pub secret_id: String,
    pub private_key: String,
    pub callback_public_key: String,
    pub allowed_callback_ips: HashSet<IpAddr>,
    pub min_charge_rub: i64,
    pub product_name: String,
    pub fallback_email: String,
    pub gateway_cost_pct: f64,
    pub payout_private_key: Option<String>,
    pub payout_fee_pct: f64,
    pub payout_fee_fixed_rub: f64,
}

#[derive(Debug, Clone)]
pub struct PlategaConfig {
    pub base_url: String,
    pub merchant_id: String,
    pub secret: String,
    pub payment_method: Option<i32>,
    pub min_charge_rub: i64,
    pub gateway_cost_pct: f64,
    pub payout_kid: Option<String>,
    pub payout_secret: Option<String>,
    pub payout_wallet_id: Option<String>,
    pub payout_network: String,
    pub payout_fee_usdt: f64,
    pub payout_free_threshold_usdt: f64,
}

#[derive(Debug, Clone)]
pub struct RollyPayConfig {
    pub base_url: String,
    pub api_key: String,
    pub signing_secret: String,
    pub terminal_id: Option<String>,
    pub min_charge_rub: i64,
    pub gateway_cost_pct: f64,
    pub payout_enabled: bool,
    pub payout_base_url: String,
    pub payout_network: String,
    pub payout_fee_usdt: f64,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bind_addr = env_str("GUARD_BIND_ADDR", "0.0.0.0:33090");
        let database_url = env_str("GUARD_DATABASE_URL", "sqlite:///data/guard-store.db?mode=rwc");
        let public_base_url = env_str("GUARD_PUBLIC_BASE_URL", "https://api-app.vectra-pro.net")
            .trim_end_matches('/')
            .to_string();
        let checkout_public_base_url = env_opt("GUARD_CHECKOUT_BASE_URL")
            .map(|s| s.trim_end_matches('/').to_string());
        let dry_run = env_bool("GUARD_DRY_RUN", false);

        let payload_secret = env::var("GUARD_PAYLOAD_SECRET").unwrap_or_default();
        if payload_secret.len() < 32 {
            bail!("GUARD_PAYLOAD_SECRET must be set and at least 32 characters long");
        }
        let payload_secret_old = env::var("GUARD_PAYLOAD_SECRET_OLD")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() >= 32)
            .collect();

        let admin_token = env::var("GUARD_ADMIN_TOKEN").unwrap_or_default();
        let internal_token = env::var("GUARD_INTERNAL_TOKEN").unwrap_or_default();
        let raw_trusted_proxies = env_str("GUARD_TRUSTED_PROXY_IPS", "185.4.65.6,38.244.215.38");
        let mut trusted_proxy_ips = HashSet::new();
        for part in raw_trusted_proxies.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                if let Ok(ip) = p.parse::<IpAddr>() {
                    trusted_proxy_ips.insert(ip);
                }
            }
        }

        let proxy_cheap = match (
            env_opt("PROXY_CHEAP_API_KEY"),
            env_opt("PROXY_CHEAP_API_SECRET"),
        ) {
            (Some(api_key), Some(api_secret)) => Some(ProxyCheapConfig {
                base_url: env_str("PROXY_CHEAP_BASE_URL", "https://api.proxy-cheap.com")
                    .trim_end_matches('/')
                    .to_string(),
                api_key,
                api_secret,
                plan_id: env_str("PROXY_CHEAP_PLAN_ID", "standard"),
            }),
            _ => None,
        };

        let cyberyozh = env_opt("CYBERYOZH_API_KEY").map(|api_key| CyberYozhConfig {
            base_url: env_str("CYBERYOZH_BASE_URL", "https://app.cyberyozh.com")
                .trim_end_matches('/')
                .to_string(),
            api_key,
        });

        let digiseller = match env_opt("DIGISELLER_SELLER_ID")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&id| id > 0)
        {
            Some(seller_id) => {
                let raw_kyc = env_str(
                    "DIGISELLER_KYC_PRODUCT_IDS",
                    "6466694,6383208",
                );
                let kyc_product_ids = raw_kyc
                    .split(',')
                    .filter_map(|p| p.trim().parse::<i64>().ok())
                    .filter(|&id| id > 0)
                    .collect();
                let raw_map = env_str("DIGISELLER_PROXY_PRODUCT_MAP", "");
                let mut proxy_product_map = std::collections::HashMap::new();
                for entry in raw_map.split(',') {
                    let trimmed = entry.trim();
                    if let Some((pid_s, months_s)) = trimmed.split_once(':') {
                        if let (Ok(pid), Ok(months)) =
                            (pid_s.trim().parse::<i64>(), months_s.trim().parse::<u32>())
                        {
                            if pid > 0 && matches!(months, 1 | 3 | 6) {
                                proxy_product_map.insert(pid, months);
                            }
                        }
                    }
                }
                let partner_slots = match env_opt("DIGISELLER_PARTNER_SLOTS") {
                    Some(raw) => parse_partner_slots(&raw)?,
                    None => Vec::new(),
                };
                Some(DigisellerConfig {
                    base_url: env_str("DIGISELLER_BASE_URL", "https://api.digiseller.com")
                        .trim_end_matches('/')
                        .to_string(),
                    payment_form_url: env_str(
                        "DIGISELLER_PAYMENT_FORM_URL",
                        "https://oplata.info/asp2/pay.asp",
                    ),
                    seller_id,
                    api_key: env_opt("DIGISELLER_API_KEY"),
                    kyc_product_ids,
                    proxy_product_map,
                    partner_slots,
                })
            }
            None => None,
        };

        let darkstore = env_opt("DARKSTORE_API_KEY").map(|api_key| DarkStoreConfig {
            base_url: env_str("DARKSTORE_BASE_URL", "https://darkstore.bz")
                .trim_end_matches('/')
                .to_string(),
            api_key,
            claude_product_id: env_opt("DARKSTORE_CLAUDE_PRODUCT_ID"),
            deposit_usdt_trc20: env_opt("DARKSTORE_DEPOSIT_USDT_TRC20"),
        });

        let buvei = match (env_opt("BUVEI_API_KEY"), env_opt("BUVEI_API_SECRET")) {
            (Some(api_key), Some(api_secret)) => Some(BuveiConfig {
                base_url: env_str("BUVEI_BASE_URL", "https://api.buvei.com/open-api/v1")
                    .trim_end_matches('/')
                    .to_string(),
                api_key,
                api_secret,
                bin_id: env_opt("BUVEI_BIN_ID"),
                billing_address: env_str(
                    "BUVEI_BILLING_ADDRESS",
                    "251 Little Falls Dr, Wilmington, DE 19808, US",
                ),
                deposit_usdt_trc20: env_opt("BUVEI_DEPOSIT_USDT_TRC20"),
                webhook_secret: env_opt("BUVEI_WEBHOOK_SECRET"),
            }),
            _ => None,
        };

        let raw_priority = env_str(
            "GUARD_TREASURY_PAYOUT_PRIORITY",
            "rollypay,antilopay,platega",
        );
        let mut payout_priority = Vec::new();
        for tok in raw_priority.split(',') {
            let p = tok.trim().to_ascii_lowercase();
            if matches!(p.as_str(), "rollypay" | "antilopay" | "platega")
                && !payout_priority.contains(&p)
            {
                payout_priority.push(p);
            }
        }
        if payout_priority.is_empty() {
            payout_priority = vec![
                "rollypay".to_string(),
                "antilopay".to_string(),
                "platega".to_string(),
            ];
        }

        let treasury = TreasuryConfig {
            enabled: env_bool("GUARD_TREASURY_ENABLED", true),
            low_watermark_usd: env_f64("GUARD_TREASURY_LOW_WATERMARK_USD", 100.0)?,
            topup_chunk_usd: env_f64("GUARD_TREASURY_TOPUP_CHUNK_USD", 300.0)?,
            daily_cap_usd: env_f64("GUARD_TREASURY_DAILY_CAP_USD", 1000.0)?,
            cooldown_secs: env_i64("GUARD_TREASURY_COOLDOWN_SECS", 7200)?,
            steer_to_platega: env_bool("GUARD_TREASURY_STEER_TO_PLATEGA", false),
            payout_priority,
        };

        let antilopay = if env_bool("GUARD_ANTILOPAY_ENABLED", true) {
            match (
                env_opt("ANTILOPAY_PROJECT_ID"),
                env_opt("ANTILOPAY_SECRET_ID"),
                env_opt("ANTILOPAY_PRIVATE_KEY"),
                env_opt("ANTILOPAY_CALLBACK_PUBLIC_KEY"),
            ) {
                (Some(project_id), Some(secret_id), Some(private_key), Some(callback_public_key)) => {
                    let raw_ips = env_str(
                        "ANTILOPAY_ALLOWED_CALLBACK_IPS",
                        "81.177.221.226,87.228.9.243",
                    );
                    let mut allowed_callback_ips = HashSet::new();
                    for part in raw_ips.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            if let Ok(ip) = p.parse::<IpAddr>() {
                                allowed_callback_ips.insert(ip);
                            }
                        }
                    }
                    Some(AntilopayConfig {
                        base_url: env_str("ANTILOPAY_BASE_URL", "https://lk.antilopay.com/api/v1")
                            .trim_end_matches('/')
                            .to_string(),
                        project_id,
                        secret_id,
                        private_key,
                        callback_public_key,
                        allowed_callback_ips,
                        min_charge_rub: env_i64("ANTILOPAY_MIN_CHARGE_RUB", 50)?,
                        product_name: env_str("ANTILOPAY_PRODUCT_NAME", "Цифровые услуги Vectra"),
                        fallback_email: env_str(
                            "ANTILOPAY_FALLBACK_EMAIL",
                            "noemail@vectra-pro.net",
                        ),
                        // Buyer pays 2.7% acquiring on top, while TRON USDT payout costs 4% + 300 RUB.
                        gateway_cost_pct: env_f64("ANTILOPAY_GATEWAY_COST_PCT", 4.5)?,
                        payout_private_key: env_opt("ANTILOPAY_PAYOUT_PRIVATE_KEY"),
                        payout_fee_pct: env_f64("ANTILOPAY_PAYOUT_FEE_PCT", 4.0)?,
                        payout_fee_fixed_rub: env_f64("ANTILOPAY_PAYOUT_FEE_FIXED_RUB", 300.0)?,
                    })
                }
                _ => None,
            }
        } else {
            None
        };

        let platega = if env_bool("GUARD_PLATEGA_ENABLED", true) {
            match (env_opt("PLATEGA_MERCHANT_ID"), env_opt("PLATEGA_SECRET")) {
                (Some(merchant_id), Some(secret)) => Some(PlategaConfig {
                    base_url: env_str("PLATEGA_BASE_URL", "https://app.platega.io")
                        .trim_end_matches('/')
                        .to_string(),
                    merchant_id,
                    secret,
                    payment_method: env_opt("PLATEGA_PAYMENT_METHOD")
                        .and_then(|v| v.parse::<i32>().ok()),
                    min_charge_rub: env_i64("PLATEGA_MIN_CHARGE_RUB", 100)?,
                    // Measured 4.5% merchant fee + ~1.96% FX spread vs Rapira (~6.4% all-in), 7% safety default.
                    gateway_cost_pct: env_f64("PLATEGA_GATEWAY_COST_PCT", 7.0)?,
                    payout_kid: env_opt("PLATEGA_PAYOUT_KID"),
                    payout_secret: env_opt("PLATEGA_PAYOUT_SECRET"),
                    payout_wallet_id: env_opt("PLATEGA_PAYOUT_WALLET_ID"),
                    payout_network: env_str("PLATEGA_PAYOUT_NETWORK", "TRX-TRC20"),
                    payout_fee_usdt: env_f64("PLATEGA_PAYOUT_FEE_USDT", 3.0)?,
                    payout_free_threshold_usdt: env_f64(
                        "PLATEGA_PAYOUT_FREE_THRESHOLD_USDT",
                        1000.0,
                    )?,
                }),
                _ => None,
            }
        } else {
            None
        };

        let rollypay = if env_bool("GUARD_ROLLYPAY_ENABLED", true) {
            match (
                env_opt("ROLLYPAY_API_KEY"),
                env_opt("ROLLYPAY_SIGNING_SECRET"),
            ) {
                (Some(api_key), Some(signing_secret)) => {
                    let base_url = env_str("ROLLYPAY_BASE_URL", "https://rollypay.io")
                        .trim_end_matches('/')
                        .to_string();
                    let payout_base_url = env_opt("ROLLYPAY_PAYOUT_BASE_URL")
                        .map(|s| s.trim_end_matches('/').to_string())
                        .unwrap_or_else(|| base_url.clone());
                    Some(RollyPayConfig {
                        base_url,
                        api_key,
                        signing_secret,
                        terminal_id: env_opt("ROLLYPAY_TERMINAL_ID"),
                        min_charge_rub: env_i64("ROLLYPAY_MIN_CHARGE_RUB", 100)?,
                        // Verified ~3.68% FX spread on T+1 USDT conversion vs Rapira ask.
                        gateway_cost_pct: env_f64("ROLLYPAY_GATEWAY_COST_PCT", 4.0)?,
                        payout_enabled: env_bool("ROLLYPAY_PAYOUT_ENABLED", false),
                        payout_base_url,
                        payout_network: env_str("ROLLYPAY_PAYOUT_NETWORK", "TRC-20"),
                        payout_fee_usdt: env_f64("ROLLYPAY_PAYOUT_FEE_USDT", 3.0)?,
                    })
                }
                _ => None,
            }
        } else {
            None
        };

        Ok(Self {
            bind_addr,
            database_url,
            public_base_url,
            checkout_public_base_url,
            dry_run,
            payload_secret,
            payload_secret_old,
            admin_token,
            internal_token,
            trusted_proxy_ips,
            rapira_url: env_str("RAPIRA_RATES_URL", "https://api.rapira.net/open/market/rates"),
            fx_refresh_secs: env_u64("GUARD_FX_REFRESH_SECS", 300)?,
            fx_max_age_secs: env_i64("GUARD_FX_MAX_AGE_SECS", 48 * 3600)?,
            fx_max_jump_pct: env_f64("GUARD_FX_MAX_JUMP_PCT", 25.0)?,
            fx_buffer_pct: env_f64("GUARD_FX_BUFFER_PCT", 2.0)?,
            proxy_price_1m_rub: env_i64("GUARD_PROXY_PRICE_1M_RUB", 550)?,
            proxy_price_3m_rub: env_i64("GUARD_PROXY_PRICE_3M_RUB", 1490)?,
            proxy_price_6m_rub: env_i64("GUARD_PROXY_PRICE_6M_RUB", 2790)?,
            proxy_min_margin_pct: env_f64("GUARD_PROXY_MIN_MARGIN_PCT", 25.0)?,
            card_markup_pct: env_f64("GUARD_CARD_MARKUP_PCT", 10.0)?,
            card_issue_fee_usd: env_f64("GUARD_CARD_ISSUE_FEE_USD", 5.0)?,
            card_topup_fee_usd: env_f64("GUARD_CARD_TOPUP_FEE_USD", 1.0)?,
            card_topup_markup_pct: env_f64("GUARD_CARD_TOPUP_MARKUP_PCT", 10.0)?,
            claude_account_rub: env_i64("GUARD_CLAUDE_ACCOUNT_RUB", 5990)?,
            claude_account_cost_usd: env_f64("GUARD_CLAUDE_ACCOUNT_COST_USD", 38.0)?,
            claude_ip_bundle_rub: env_i64("GUARD_CLAUDE_IP_BUNDLE_RUB", 490)?,
            claude_default_country: env_str("GUARD_CLAUDE_DEFAULT_COUNTRY", "US")
                .to_uppercase(),
            order_ttl_secs: env_i64("GUARD_ORDER_TTL_SECS", 1800)?,
            proxy_cheap,
            cyberyozh,
            digiseller,
            darkstore,
            buvei,
            treasury,
            supplier_low_balance_usd: env_f64("GUARD_SUPPLIER_LOW_BALANCE_USD", 25.0)?,
            antilopay,
            platega,
            rollypay,
            telegram_api_base: env_str("GUARD_TELEGRAM_API_BASE", "https://api.telegram.org")
                .trim_end_matches('/')
                .to_string(),
            telegram_bot_token: env_opt("GUARD_TELEGRAM_BOT_TOKEN"),
            telegram_admin_chat_id: env_opt("GUARD_TELEGRAM_ADMIN_CHAT_ID"),
        })
    }

    pub fn has_any_payment_gateway(&self) -> bool {
        self.antilopay.is_some() || self.platega.is_some() || self.rollypay.is_some()
    }

    pub fn checkout_url(&self, order_id: &str) -> String {
        if let Some(base) = &self.checkout_public_base_url {
            format!("{base}/{order_id}")
        } else {
            format!("{}/v1/guard/checkout/{order_id}", self.public_base_url)
        }
    }
}

fn env_str(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn env_opt(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_bool(key: &str, default: bool) -> bool {
    match env_opt(key).as_deref() {
        Some("1") | Some("true") | Some("TRUE") | Some("yes") | Some("on") => true,
        Some("0") | Some("false") | Some("FALSE") | Some("no") | Some("off") => false,
        _ => default,
    }
}

fn env_i64(key: &str, default: i64) -> Result<i64> {
    match env_opt(key) {
        Some(v) => v.parse::<i64>().with_context(|| format!("invalid {key}")),
        None => Ok(default),
    }
}

fn env_u64(key: &str, default: u64) -> Result<u64> {
    match env_opt(key) {
        Some(v) => v.parse::<u64>().with_context(|| format!("invalid {key}")),
        None => Ok(default),
    }
}

fn env_f64(key: &str, default: f64) -> Result<f64> {
    match env_opt(key) {
        Some(v) => v.parse::<f64>().with_context(|| format!("invalid {key}")),
        None => Ok(default),
    }
}

pub fn parse_partner_slots(raw: &str) -> Result<Vec<DigisellerPartnerSlotConfig>> {
    let parsed: Vec<DigisellerPartnerSlotConfig> =
        serde_json::from_str(raw).context("invalid DIGISELLER_PARTNER_SLOTS JSON array")?;
    let mut out = Vec::with_capacity(parsed.len());
    let mut seen = HashSet::new();
    for mut slot in parsed {
        let slug = slot.id.trim().strip_prefix("partner:").unwrap_or(slot.id.trim());
        if slug.is_empty()
            || slug.len() > 40
            || !slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            bail!("invalid partner slot id: {:?}", slot.id);
        }
        let full_id = format!("partner:{slug}");
        if !seen.insert(full_id.clone()) {
            bail!("duplicate partner slot id: {full_id}");
        }
        let title = slot.title.trim().to_string();
        if title.is_empty() {
            bail!("partner slot {full_id} missing title");
        }
        let subtitle = slot.subtitle.trim().to_string();
        slot.id = full_id;
        slot.title = title;
        slot.subtitle = subtitle;
        slot.description = slot
            .description
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        slot.icon = slot
            .icon
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        slot.badge = slot
            .badge
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        slot.product_ids.retain(|&id| id > 0);
        if slot.product_ids.is_empty() {
            bail!("partner slot {} must list at least one positive product_id", slot.id);
        }
        out.push(slot);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_partner_slots_normalizes_and_validates() {
        let raw = r#"[
            {"id":"claude_verify","title":"Верификация Claude","subtitle":"Через партнёра · СБП","icon":"shield","product_ids":[6466694, 0, -5, 6383208]},
            {"id":"partner:claude_pro","title":"Claude Pro","subtitle":"KYC + 1 мес Pro","product_ids":[6264614]}
        ]"#;
        let slots = parse_partner_slots(raw).unwrap();
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[0].id, "partner:claude_verify");
        assert_eq!(slots[0].product_ids, vec![6466694, 6383208]);
        assert_eq!(slots[1].id, "partner:claude_pro");
        assert!(parse_partner_slots(r#"[{"id":"bad id!","title":"X","subtitle":"Y","product_ids":[1]}]"#).is_err());
        assert!(parse_partner_slots(r#"[{"id":"dup","title":"X","subtitle":"Y","product_ids":[1]},{"id":"partner:dup","title":"Z","subtitle":"Y","product_ids":[2]}]"#).is_err());
    }
}
