use crate::config::Config;
use anyhow::{bail, Result};

/// Round RUB up cleanly to the nearest 10 ₽ (e.g. 483 -> 490) for tidy retail prices.
pub fn round_up_10(amount: f64) -> i64 {
    let ceil = amount.ceil() as i64;
    if ceil <= 0 {
        return 0;
    }
    let rem = ceil % 10;
    if rem == 0 {
        ceil
    } else {
        ceil + (10 - rem)
    }
}

/// Format RUB with narrow non-breaking spaces matching Russian UI conventions (`1 290 ₽`).
pub fn format_rub(amount: i64) -> String {
    let s = amount.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 4);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(b as char);
    }
    format!("{out} ₽")
}

#[derive(Debug, Clone)]
pub struct PriceQuote {
    pub retail_rub: i64,
    pub supplier_cost_usd: f64,
    pub fx_rate: f64,
    pub min_safe_rub: i64,
}

/// Compute the minimum break-even + margin floor in RUB for a given USD supplier cost,
/// worst-case enabled gateway fee, and FX buffer.
pub fn compute_safe_floor_rub(
    supplier_cost_usd: f64,
    fx_ask_rate: f64,
    fx_buffer_pct: f64,
    worst_gateway_cost_pct: f64,
    min_margin_pct: f64,
) -> Result<i64> {
    if !supplier_cost_usd.is_finite() || supplier_cost_usd <= 0.0 {
        bail!("invalid supplier_cost_usd: {supplier_cost_usd}");
    }
    if !fx_ask_rate.is_finite() || fx_ask_rate <= 0.0 {
        bail!("invalid fx_ask_rate: {fx_ask_rate}");
    }
    let denom = 1.0 - (worst_gateway_cost_pct / 100.0);
    if denom <= 0.1 {
        bail!("gateway_cost_pct too high: {worst_gateway_cost_pct}");
    }
    let cogs_rub = supplier_cost_usd * fx_ask_rate * (1.0 + fx_buffer_pct / 100.0);
    let required_gross = cogs_rub * (1.0 + min_margin_pct / 100.0) / denom;
    Ok(round_up_10(required_gross))
}

/// Worst-case gateway cost across currently enabled payment rails (so no payment rail
/// can push an order into negative margin).
pub fn worst_enabled_gateway_cost_pct(cfg: &Config) -> f64 {
    let mut worst = 0.0_f64;
    if let Some(a) = &cfg.antilopay {
        worst = worst.max(a.gateway_cost_pct);
    }
    if let Some(p) = &cfg.platega {
        worst = worst.max(p.gateway_cost_pct);
    }
    if let Some(r) = &cfg.rollypay {
        worst = worst.max(r.gateway_cost_pct);
    }
    worst
}

/// Quote a dedicated static ISP proxy order (1, 3, or 6 months).
/// Always enforces the fail-closed margin floor so neither a FX spike nor a fallback to
/// a pricier supplier (e.g. CyberYozh $5.39 vs Proxy-Cheap $3.59) can ever lose money.
pub fn quote_proxy(
    cfg: &Config,
    months: u32,
    supplier_cost_usd: f64,
    fx_ask_rate: f64,
) -> Result<PriceQuote> {
    let configured_target = match months {
        1 => cfg.proxy_price_1m_rub,
        3 => cfg.proxy_price_3m_rub,
        6 => cfg.proxy_price_6m_rub,
        _ => bail!("unsupported proxy duration: {months} months"),
    };
    let worst_gw = worst_enabled_gateway_cost_pct(cfg);
    let floor = compute_safe_floor_rub(
        supplier_cost_usd,
        fx_ask_rate,
        cfg.fx_buffer_pct,
        worst_gw,
        cfg.proxy_min_margin_pct,
    )?;
    let retail_rub = configured_target.max(floor);
    Ok(PriceQuote {
        retail_rub,
        supplier_cost_usd,
        fx_rate: fx_ask_rate,
        min_safe_rub: floor,
    })
}

/// Quote a Vectra Pay reloadable 3DS virtual Visa card ($5 / $10 / $20 / $50 / $100 / $200).
pub fn quote_vectra_card(
    cfg: &Config,
    amount_usd: i32,
    fx_ask_rate: f64,
) -> Result<PriceQuote> {
    if !matches!(amount_usd, 5 | 10 | 20 | 50 | 100 | 200) {
        bail!("unsupported card denomination: ${amount_usd}");
    }
    let supplier_cost_usd = f64::from(amount_usd) + cfg.card_issue_fee_usd;
    let worst_gw = worst_enabled_gateway_cost_pct(cfg);
    let retail_rub = compute_safe_floor_rub(
        supplier_cost_usd,
        fx_ask_rate,
        cfg.fx_buffer_pct,
        worst_gw,
        cfg.card_markup_pct,
    )?;
    Ok(PriceQuote {
        retail_rub,
        supplier_cost_usd,
        fx_rate: fx_ask_rate,
        min_safe_rub: retail_rub,
    })
}

/// Quote a top-up onto an existing reloadable Vectra Pay card ($5..=$1000).
pub fn quote_card_topup(
    cfg: &Config,
    amount_usd: i32,
    fx_ask_rate: f64,
) -> Result<PriceQuote> {
    if !(5..=1000).contains(&amount_usd) {
        bail!("unsupported card topup amount: ${amount_usd}");
    }
    let supplier_cost_usd = f64::from(amount_usd) + cfg.card_topup_fee_usd;
    let worst_gw = worst_enabled_gateway_cost_pct(cfg);
    let retail_rub = compute_safe_floor_rub(
        supplier_cost_usd,
        fx_ask_rate,
        cfg.fx_buffer_pct,
        worst_gw,
        cfg.card_topup_markup_pct,
    )?;
    Ok(PriceQuote {
        retail_rub,
        supplier_cost_usd,
        fx_rate: fx_ask_rate,
        min_safe_rub: retail_rub,
    })
}

/// Quote a verified Claude account (optionally bundled with a dedicated personal IP).
pub fn quote_claude_account(
    cfg: &Config,
    with_proxy: bool,
    proxy_cost_usd: f64,
    fx_ask_rate: f64,
) -> Result<PriceQuote> {
    let supplier_cost_usd = if with_proxy {
        cfg.claude_account_cost_usd + proxy_cost_usd
    } else {
        cfg.claude_account_cost_usd
    };
    let configured_target = if with_proxy {
        cfg.claude_account_rub + cfg.claude_ip_bundle_rub
    } else {
        cfg.claude_account_rub
    };
    let worst_gw = worst_enabled_gateway_cost_pct(cfg);
    let floor = compute_safe_floor_rub(
        supplier_cost_usd,
        fx_ask_rate,
        cfg.fx_buffer_pct,
        worst_gw,
        cfg.proxy_min_margin_pct,
    )?;
    Ok(PriceQuote {
        retail_rub: configured_target.max(floor),
        supplier_cost_usd,
        fx_rate: fx_ask_rate,
        min_safe_rub: floor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_rub_groups_thousands() {
        assert_eq!(format_rub(490), "490 ₽");
        assert_eq!(format_rub(1290), "1 290 ₽");
        assert_eq!(format_rub(12490), "12 490 ₽");
    }

    #[test]
    fn proxy_floor_protects_margin_against_supplier_or_fx_spike() {
        // Proxy-Cheap $3.59 at 86.57 RUB/USDT, 2% FX buffer, 8% Platega worst-case, 15% min margin
        // COGS = 3.59 * 86.57 * 1.02 = 317.00 RUB
        // Floor = 317 * 1.15 / 0.92 = 396.25 -> 400 RUB. Configured 490 RUB wins!
        let floor_pc = compute_safe_floor_rub(3.59, 86.57, 2.0, 8.0, 15.0).unwrap();
        assert_eq!(floor_pc, 400);

        // CyberYozh fallback $5.39 -> COGS = 475.95 -> Floor = 594.9 -> 600 RUB > 490 RUB!
        let floor_cy = compute_safe_floor_rub(5.39, 86.57, 2.0, 8.0, 15.0).unwrap();
        assert_eq!(floor_cy, 600);
        assert!(floor_cy > 490);
    }

    #[test]
    fn card_pricing_never_underprices_nominal() {
        let floor = compute_safe_floor_rub(23.0, 86.57, 2.0, 0.0, 12.0).unwrap();
        // 23 * 86.57 * 1.02 * 1.12 = 2274.6 -> 2280 RUB
        assert_eq!(floor, 2280);
    }

    #[test]
    fn topup_and_high_margin_card_pricing_enforces_floor() {
        let mut cfg = dummy_cfg();
        cfg.card_issue_fee_usd = 9.0;
        cfg.card_markup_pct = 18.0;
        cfg.card_topup_fee_usd = 2.0;
        cfg.card_topup_markup_pct = 16.0;

        let card_q = quote_vectra_card(&cfg, 5, 86.57).unwrap();
        assert!((card_q.supplier_cost_usd - 14.0).abs() < 1e-6);
        assert!(card_q.retail_rub >= 1450);

        let topup_q = quote_card_topup(&cfg, 50, 86.57).unwrap();
        assert!((topup_q.supplier_cost_usd - 52.0).abs() < 1e-6);
        assert!(topup_q.retail_rub >= 5330);
        assert!(quote_card_topup(&cfg, 4, 86.57).is_err());
    }

    fn dummy_cfg() -> Config {
        Config {
            bind_addr: "127.0.0.1:0".into(),
            database_url: "sqlite::memory:".into(),
            public_base_url: "https://example.test".into(),
            checkout_public_base_url: None,
            dry_run: true,
            payload_secret: "x".repeat(32),
            payload_secret_old: vec![],
            admin_token: "adm".into(),
            internal_token: "int".into(),
            trusted_proxy_ips: Default::default(),
            rapira_url: "https://api.rapira.net/open/market/rates".into(),
            fx_refresh_secs: 300,
            fx_max_age_secs: 3600,
            fx_max_jump_pct: 25.0,
            fx_buffer_pct: 2.0,
            proxy_price_1m_rub: 690,
            proxy_price_3m_rub: 1790,
            proxy_price_6m_rub: 3290,
            proxy_min_margin_pct: 35.0,
            card_markup_pct: 18.0,
            card_issue_fee_usd: 9.0,
            card_topup_fee_usd: 2.0,
            card_topup_markup_pct: 16.0,
            claude_account_rub: 6490,
            claude_account_cost_usd: 38.0,
            claude_ip_bundle_rub: 600,
            claude_default_country: "US".into(),
            order_ttl_secs: 1800,
            proxy_cheap: None,
            cyberyozh: None,
            digiseller: None,
            darkstore: None,
            buvei: None,
            treasury: crate::config::TreasuryConfig {
                enabled: false,
                low_watermark_usd: 100.0,
                topup_chunk_usd: 300.0,
                daily_cap_usd: 1000.0,
                cooldown_secs: 7200,
                steer_to_platega: false,
                payout_priority: vec![
                    "rollypay".into(),
                    "antilopay".into(),
                    "platega".into(),
                ],
            },
            supplier_low_balance_usd: 25.0,
            antilopay: None,
            platega: None,
            rollypay: None,
            telegram_api_base: "https://api.telegram.org".into(),
            telegram_bot_token: None,
            telegram_admin_chat_id: None,
        }
    }
}
