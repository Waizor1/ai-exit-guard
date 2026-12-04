use crate::countries;
use crate::crypto::generate_token_id;
use crate::db::is_expired_iso;
use crate::fulfill::{format_expiry_short, AppState, NormalizedOrderOptions, StorePurchased};
use crate::pricing::{self, format_rub};
use crate::ratelimit::client_ip_bucket_with_trusted;
use crate::routes::auth::{is_order_access_allowed, resolve_optional_user};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tracing::{error, warn};

const MAX_CONCURRENT_UNPAID_PER_IP: i64 = 5;

fn with_sensitive_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn is_proxy_cheap_order(supplier_name: Option<&str>, dry_run: bool) -> bool {
    let Some(raw) = supplier_name else {
        return false;
    };
    let sup = raw.strip_prefix("hybrid:").unwrap_or(raw);
    sup == "proxy_cheap" || (dry_run && sup == "dry_run")
}

fn normalize_bind_service(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.eq_ignore_ascii_case("Claude") {
        Ok(Some("Claude".to_string()))
    } else if s.eq_ignore_ascii_case("ChatGPT") {
        Ok(Some("ChatGPT".to_string()))
    } else if s.eq_ignore_ascii_case("Antigravity") {
        Ok(Some("Antigravity".to_string()))
    } else {
        Err("Доступные сервисы для автопривязки: Claude, ChatGPT или Antigravity.")
    }
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub db: bool,
    pub dry_run: bool,
    pub fx_rate: Option<f64>,
    pub fx_source: Option<String>,
    pub proxy_countries: usize,
    pub payment_gateways: Vec<&'static str>,
    pub buvei_enabled: bool,
    pub darkstore_enabled: bool,
    pub digiseller_enabled: bool,
    pub prefer_platega_for_treasury: bool,
}

#[derive(Debug, Serialize)]
pub struct CatalogResponse {
    pub products: Vec<CatalogProduct>,
}

#[derive(Debug, Serialize)]
pub struct CatalogProduct {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub title: String,
    pub subtitle: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge: Option<String>,
    pub available: bool,
    #[serde(rename = "priceLabel", skip_serializing_if = "Option::is_none")]
    pub price_label: Option<String>,
    #[serde(rename = "pricesRub", skip_serializing_if = "Option::is_none")]
    pub prices_rub: Option<BTreeMap<String, i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub countries: Option<Vec<String>>,
    #[serde(rename = "amountsUsd", skip_serializing_if = "Option::is_none")]
    pub amounts_usd: Option<Vec<i32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub months: Option<Vec<u32>>,
    #[serde(rename = "bundleLabel", skip_serializing_if = "Option::is_none")]
    pub bundle_label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateOrderRequest {
    #[serde(rename = "productId")]
    pub product_id: String,
    pub country: Option<String>,
    pub months: Option<u32>,
    #[serde(rename = "amountUsd")]
    pub amount_usd: Option<i32>,
    #[serde(rename = "withProxy")]
    pub with_proxy: Option<bool>,
    #[serde(rename = "renewOrderId")]
    pub renew_order_id: Option<String>,
    pub protocol: Option<String>,
    #[serde(rename = "bindService", default)]
    pub bind_service: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OrderResponse {
    pub state: String,
    #[serde(rename = "orderId", skip_serializing_if = "Option::is_none")]
    pub order_id: Option<String>,
    #[serde(rename = "paymentUrl", skip_serializing_if = "Option::is_none")]
    pub payment_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<StorePurchased>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub async fn health(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = state.db.ping().await.is_ok();
    let fx = state.fx.peek().await;
    let sup = state.suppliers.snapshot().await;
    let mut gateways = Vec::new();
    if state.payments.antilopay.is_some() {
        gateways.push("antilopay");
    }
    if state.payments.platega.is_some() {
        gateways.push("platega");
    }
    if state.payments.rollypay.is_some() {
        gateways.push("rollypay");
    }
    let ok = db_ok && fx.is_some();
    let status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(HealthResponse {
            ok,
            db: db_ok,
            dry_run: state.cfg.dry_run,
            fx_rate: fx.as_ref().map(|f| f.ask_rate),
            fx_source: fx.map(|f| f.source),
            proxy_countries: sup.countries.len(),
            payment_gateways: gateways,
            buvei_enabled: state.buvei.is_some(),
            darkstore_enabled: state.darkstore.is_some(),
            digiseller_enabled: state.digiseller.is_some(),
            prefer_platega_for_treasury: state.payments.prefer_platega_for_treasury(),
        }),
    )
}

pub async fn catalog(State(state): State<AppState>) -> impl IntoResponse {
    let fx_fresh = state.fx.current_fresh().await.ok();
    let has_gw = state.cfg.has_any_payment_gateway() || state.cfg.dry_run;

    // 1. Dedicated Static ISP Proxy (up to 76 countries)
    let sup_snap = state.suppliers.snapshot().await;
    let proxy_countries_ru: Vec<String> = if !sup_snap.countries.is_empty() {
        sup_snap
            .countries
            .iter()
            .filter(|c| c.stock > 0)
            .map(|c| countries::display_ru(&c.iso2))
            .collect()
    } else {
        countries::PRIORITY_COUNTRIES
            .iter()
            .map(|cc| countries::display_ru(cc))
            .collect()
    };

    let proxy_available =
        fx_fresh.is_some() && has_gw && state.suppliers.can_sell_proxies_now().await;
    let pc_active = sup_snap.proxy_cheap_balance_usd.unwrap_or(0.0) >= 3.60
        || state.cfg.dry_run
        || !state.suppliers.has_cyberyozh();
    let base_1m_cost = if pc_active { 3.59 } else { 5.39 };
    let proxy_months = if state.suppliers.has_proxy_cheap() && pc_active {
        vec![1, 3, 6]
    } else {
        vec![1, 3]
    };
    let proxy_price_label = fx_fresh.as_ref().and_then(|fx| {
        pricing::quote_proxy(&state.cfg, 1, base_1m_cost, fx.ask_rate)
            .ok()
            .map(|q| format!("от {} / мес", format_rub(q.retail_rub)))
    });
    let proxy_prices_rub = fx_fresh
        .as_ref()
        .map(|fx| {
            let mut m = BTreeMap::new();
            for months in [1u32, 3, 6] {
                if let Ok(q) = pricing::quote_proxy(
                    &state.cfg,
                    months,
                    base_1m_cost * f64::from(months),
                    fx.ask_rate,
                ) {
                    m.insert(months.to_string(), q.retail_rub);
                }
            }
            m
        })
        .filter(|m| !m.is_empty());

    // 2. Vectra Pay reloadable 3DS Visa card (inventory OR Buvei OpenAPI OR dry_run)
    let avail_inv_cards = state
        .inventory
        .available_card_amounts()
        .await
        .unwrap_or_default();
    let buvei_bal = match &state.buvei {
        Some(b) => b.cached_balance_usd().await,
        None => None,
    };
    let buvei_active = state.cfg.dry_run
        || buvei_bal.is_some_and(|bal| bal >= 5.0 + state.cfg.card_issue_fee_usd);
    let mut card_amounts = if buvei_active {
        vec![5, 20, 50, 100, 200]
    } else if !avail_inv_cards.is_empty() {
        avail_inv_cards.clone()
    } else {
        vec![20, 100, 200]
    };
    for amt in &avail_inv_cards {
        if !card_amounts.contains(amt) {
            card_amounts.push(*amt);
        }
    }
    card_amounts.sort_unstable();
    let cards_available =
        fx_fresh.is_some() && has_gw && (!avail_inv_cards.is_empty() || buvei_active);
    let card_subtitle = if buvei_active {
        "Пополняемая 3DS-карта · коды прямо в Guard"
    } else {
        "Для оплаты Claude, ChatGPT и Cursor"
    };
    let card_price_label = fx_fresh.as_ref().and_then(|fx| {
        let min_usd = card_amounts.first().copied().unwrap_or(20);
        pricing::quote_vectra_card(&state.cfg, min_usd, fx.ask_rate)
            .ok()
            .map(|q| format!("от {}", format_rub(q.retail_rub)))
    });
    let card_prices_rub = fx_fresh
        .as_ref()
        .map(|fx| {
            let mut m = BTreeMap::new();
            for &amt in &card_amounts {
                if let Ok(q) = pricing::quote_vectra_card(&state.cfg, amt, fx.ask_rate) {
                    m.insert(amt.to_string(), q.retail_rub);
                }
            }
            m
        })
        .filter(|m| !m.is_empty());

    // 3. Passport KYC Verified Claude Account (+ optional personal IP)
    // Tier 1: local inventory -> Tier 2: DarkStore wholesale API -> Tier 3: Zero-balance Digiseller partner
    let has_inv_claude = state
        .inventory
        .has_available_claude_account()
        .await
        .unwrap_or(false);
    let ds_snap = match &state.darkstore {
        Some(ds) => ds.can_fulfill_now(0.0).await,
        None => None,
    };
    let digi_offer = match &state.digiseller {
        Some(ds) => ds.cached_kyc_offer().await,
        None => None,
    };

    let (claude_available, claude_subtitle, claude_bundle_label, claude_price_label, claude_prices_rub) =
        if has_inv_claude || ds_snap.is_some() {
            let effective_cost_usd = ds_snap
                .as_ref()
                .map(|s| s.price_usd.max(state.cfg.claude_account_cost_usd))
                .unwrap_or(state.cfg.claude_account_cost_usd);
            let mut cfg_tier = state.cfg.clone();
            cfg_tier.claude_account_cost_usd = effective_cost_usd;
            let avail = fx_fresh.is_some() && has_gw;
            let plabel = fx_fresh.as_ref().and_then(|fx| {
                pricing::quote_claude_account(&cfg_tier, false, 0.0, fx.ask_rate)
                    .ok()
                    .map(|q| format!("от {}", format_rub(q.retail_rub)))
            });
            let map = fx_fresh
                .as_ref()
                .map(|fx| {
                    let mut m = BTreeMap::new();
                    if let Ok(q) = pricing::quote_claude_account(&cfg_tier, false, 0.0, fx.ask_rate)
                    {
                        m.insert("base".to_string(), q.retail_rub);
                    }
                    if let Ok(q) = pricing::quote_claude_account(
                        &cfg_tier,
                        true,
                        base_1m_cost,
                        fx.ask_rate,
                    ) {
                        m.insert("withProxy".to_string(), q.retail_rub);
                    }
                    m
                })
                .filter(|m| !m.is_empty());
            (
                avail,
                "Пройден паспортный KYC · родная почта",
                Some("Добавить личный IP".to_string()),
                plabel,
                map,
            )
        } else if let Some(ref offer) = digi_offer {
            let mut m = BTreeMap::new();
            m.insert("base".to_string(), offer.price_rub);
            (
                true,
                "Пройден паспортный KYC · родная почта",
                None,
                Some(format!("от {}", format_rub(offer.price_rub))),
                Some(m),
            )
        } else {
            let plabel = fx_fresh.as_ref().and_then(|fx| {
                pricing::quote_claude_account(&state.cfg, false, 0.0, fx.ask_rate)
                    .ok()
                    .map(|q| format!("от {}", format_rub(q.retail_rub)))
            });
            let map = fx_fresh
                .as_ref()
                .map(|fx| {
                    let mut m = BTreeMap::new();
                    if let Ok(q) = pricing::quote_claude_account(&state.cfg, false, 0.0, fx.ask_rate)
                    {
                        m.insert("base".to_string(), q.retail_rub);
                    }
                    if let Ok(q) = pricing::quote_claude_account(
                        &state.cfg,
                        true,
                        base_1m_cost,
                        fx.ask_rate,
                    ) {
                        m.insert("withProxy".to_string(), q.retail_rub);
                    }
                    m
                })
                .filter(|m| !m.is_empty());
            (
                false,
                "Пройден паспортный KYC · родная почта",
                Some("Добавить личный IP".to_string()),
                plabel,
                map,
            )
        };

    let mut products = vec![
        CatalogProduct {
            id: "proxy".to_string(),
            kind: None,
            title: "Чистый прокси".to_string(),
            subtitle: "Статический IP без скачков и банов".to_string(),
            description: None,
            icon: None,
            badge: None,
            available: proxy_available,
            price_label: proxy_price_label,
            prices_rub: proxy_prices_rub,
            countries: Some(proxy_countries_ru),
            amounts_usd: None,
            months: Some(proxy_months),
            bundle_label: None,
        },
        CatalogProduct {
            id: "vectra_card".to_string(),
            kind: None,
            title: "Карта Vectra Pay".to_string(),
            subtitle: card_subtitle.to_string(),
            description: None,
            icon: None,
            badge: None,
            available: cards_available,
            price_label: card_price_label,
            prices_rub: card_prices_rub,
            countries: None,
            amounts_usd: Some(card_amounts),
            months: None,
            bundle_label: None,
        },
        CatalogProduct {
            id: "claude_account".to_string(),
            kind: None,
            title: "Аккаунт Claude".to_string(),
            subtitle: claude_subtitle.to_string(),
            description: None,
            icon: None,
            badge: None,
            available: claude_available,
            price_label: claude_price_label,
            prices_rub: claude_prices_rub,
            countries: None,
            amounts_usd: None,
            months: None,
            bundle_label: claude_bundle_label,
        },
    ];

    if let Some(ref ds) = state.digiseller {
        for slot in ds.partner_slots() {
            let offer = ds.cached_partner_slot_offer(&slot.id).await;
            let (available, price_label, prices_rub) = match offer {
                Some(ref o) => {
                    let mut m = BTreeMap::new();
                    m.insert("base".to_string(), o.price_rub);
                    (true, Some(format!("от {}", format_rub(o.price_rub))), Some(m))
                }
                None => (false, None, None),
            };
            products.push(CatalogProduct {
                id: slot.id.clone(),
                kind: Some("partner_slot".to_string()),
                title: slot.title.clone(),
                subtitle: slot.subtitle.clone(),
                description: slot.description.clone(),
                icon: slot.icon.clone(),
                badge: slot.badge.clone(),
                available,
                price_label,
                prices_rub,
                countries: None,
                amounts_usd: None,
                months: None,
                bundle_label: None,
            });
        }
    }

    Json(CatalogResponse { products })
}

pub async fn create_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateOrderRequest>,
) -> impl IntoResponse {
    let ip_bucket = if state.cfg.dry_run {
        None
    } else {
        Some(client_ip_bucket_with_trusted(
            &headers,
            &state.cfg.trusted_proxy_ips,
        ))
    };
    if let Some(ref bucket) = ip_bucket {
        // Atomic check-and-increment BEFORE any DB or outbound supplier calls (prevents TOCTOU
        // and protects supplier `/price` APIs from burst abuse).
        if !state.order_rate_limiter.check_and_record(bucket) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(OrderResponse {
                    state: "error".into(),
                    order_id: None,
                    payment_url: None,
                    item: None,
                    detail: Some("Слишком много заказов за последний час. Попробуйте позже.".into()),
                }),
            );
        }
        match state.db.count_active_unpaid_orders_for_ip(bucket).await {
            Ok(active) if active >= MAX_CONCURRENT_UNPAID_PER_IP => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(OrderResponse {
                        state: "error".into(),
                        order_id: None,
                        payment_url: None,
                        item: None,
                        detail: Some(
                            "У вас уже есть несколько неоплаченных заказов. Оплатите существующий или подождите его истечения."
                                .into(),
                        ),
                    }),
                );
            }
            Err(e) => warn!(error = %e, "failed to count active unpaid orders for IP"),
            _ => {}
        }
    }

    let authed_uid = resolve_optional_user(&state, &headers)
        .await
        .map(|u| u.vectra_user_id);
    let is_partner_slot = req.product_id.starts_with("partner:");
    let fx = if req.product_id == "claude_account" || is_partner_slot {
        match state.fx.current_fresh().await {
            Ok(f) => Some(f),
            Err(e) => {
                // Zero-balance Digiseller partner fallback doesn't need Rapira FX when offer is cached in RUB.
                let has_digi = match &state.digiseller {
                    Some(ds) if is_partner_slot => {
                        ds.cached_partner_slot_offer(&req.product_id).await.is_some()
                    }
                    Some(ds) => ds.cached_kyc_offer().await.is_some(),
                    None => false,
                };
                if !has_digi {
                    warn!(error = %e, "refusing order creation: FX unavailable");
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some("Курс валют временно обновляется. Попробуйте через минуту.".into()),
                        }),
                    );
                }
                None
            }
        }
    } else {
        match state.fx.current_fresh().await {
            Ok(f) => Some(f),
            Err(e) => {
                warn!(error = %e, "refusing order creation: FX unavailable");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(OrderResponse {
                        state: "error".into(),
                        order_id: None,
                        payment_url: None,
                        item: None,
                        detail: Some("Курс валют временно обновляется. Попробуйте через минуту.".into()),
                    }),
                );
            }
        }
    };
    let fx_ask = fx.as_ref().map(|f| f.ask_rate).unwrap_or(86.0);

    if !is_partner_slot && !state.cfg.has_any_payment_gateway() && !state.cfg.dry_run {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(OrderResponse {
                state: "soon".into(),
                order_id: None,
                payment_url: None,
                item: None,
                detail: Some("Сервис оплаты временно отключён.".into()),
            }),
        );
    }

    let order_id = generate_token_id("ord");
    let reserved_usd = state
        .db
        .reserved_proxy_usd(state.cfg.claude_account_cost_usd)
        .await
        .unwrap_or(0.0);

    let (amount_rub, supplier_cost_usd, options, inventory_item_id, partner_payment) = match req
        .product_id
        .as_str()
    {
        "proxy" => {
            let raw_country = req.country.as_deref().unwrap_or("NL");
            let Some(iso2) = countries::resolve_to_iso2(raw_country) else {
                return bad_request("Неизвестная страна прокси.");
            };
            let months = req.months.unwrap_or(1);
            if !matches!(months, 1 | 3 | 6) {
                return bad_request("Доступный срок прокси: 1, 3 или 6 месяцев.");
            }
            let sup_quote = match state
                .suppliers
                .live_quote_and_check_balance(&iso2, months, reserved_usd)
                .await
            {
                Ok(q) => q,
                Err(e) => {
                    warn!(country = %iso2, months, error = %e, "proxy supplier unavailable");
                    return (
                        StatusCode::CONFLICT,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some(
                                "Выбранная страна временно закончилась. Выберите другую или повторите чуть позже."
                                    .into(),
                            ),
                        }),
                    );
                }
            };
            let price = match pricing::quote_proxy(&state.cfg, months, sup_quote.cost_usd, fx_ask) {
                Ok(p) => p,
                Err(_) => return bad_request("Не удалось рассчитать стоимость прокси."),
            };
            let protocol = match req.protocol.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
                None => Some("socks5".to_string()),
                Some(ref p) if p.is_empty() || p == "socks5" => Some("socks5".to_string()),
                Some(ref p) if p == "http" => Some("http".to_string()),
                _ => return bad_request("Доступный протокол прокси: socks5 или http."),
            };
            let bind_service = match normalize_bind_service(req.bind_service.as_deref()) {
                Ok(b) => b,
                Err(msg) => return bad_request(msg),
            };
            (
                price.retail_rub,
                price.supplier_cost_usd,
                NormalizedOrderOptions {
                    country_iso2: Some(iso2),
                    months: Some(months),
                    amount_usd: None,
                    with_proxy: false,
                    preferred_supplier: Some(sup_quote.supplier),
                    renew_order_id: None,
                    renew_proxy_id: None,
                    protocol,
                    bind_service,
                    proxy_cost_usd: None,
                    digiseller_product_id: None,
                    digiseller_id_po: None,
                },
                None,
                None,
            )
        }
        "proxy_renew" => {
            let Some(orig_oid) = req
                .renew_order_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return bad_request("Не указан заказ для продления прокси.");
            };
            let months = req.months.unwrap_or(1);
            if !matches!(months, 1 | 3 | 6) {
                return bad_request("Доступный срок продления: 1, 3 или 6 месяцев.");
            }
            let Some(orig_order) = state.db.get_guard_order(orig_oid).await.ok().flatten() else {
                return bad_request("Исходный заказ прокси не найден.");
            };
            if let Some(owner_uid) = orig_order.vectra_user_id {
                if authed_uid != Some(owner_uid) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some(
                                "Этот заказ привязан к другому аккаунту Vectra ID.".into(),
                            ),
                        }),
                    );
                }
            }
            if orig_order.state != "fulfilled" {
                return bad_request("Исходный заказ ещё не выдан и не может быть продлён.");
            }
            if !is_proxy_cheap_order(orig_order.supplier_name.as_deref(), state.cfg.dry_run) {
                return bad_request("Этот прокси не поддерживает продление текущего IP.");
            }
            let Some(proxy_id) = orig_order
                .supplier_proxy_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return bad_request("Этот прокси не поддерживает продление текущего IP.");
            };
            let orig_opts: NormalizedOrderOptions =
                serde_json::from_str(&orig_order.options_json).unwrap_or_default();
            let req_bind = match normalize_bind_service(req.bind_service.as_deref()) {
                Ok(b) => b,
                Err(msg) => return bad_request(msg),
            };
            let bind_service = req_bind.or(orig_opts.bind_service);
            let iso2 = orig_opts.country_iso2.unwrap_or_else(|| "NL".to_string());
            let sup_quote = match state
                .suppliers
                .live_extend_quote_and_check_balance(proxy_id, months, reserved_usd)
                .await
            {
                Ok(q) => q,
                Err(e) => {
                    warn!(orig_oid, proxy_id, months, error = %e, "proxy renewal quote failed");
                    return (
                        StatusCode::CONFLICT,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some(
                                "Не удалось продлить этот IP (возможно, истёк срок восстановления или недостаточно баланса поставщика)."
                                    .into(),
                            ),
                        }),
                    );
                }
            };
            let price = match pricing::quote_proxy(&state.cfg, months, sup_quote.cost_usd, fx_ask) {
                Ok(p) => p,
                Err(_) => return bad_request("Не удалось рассчитать стоимость продления."),
            };
            (
                price.retail_rub,
                price.supplier_cost_usd,
                NormalizedOrderOptions {
                    country_iso2: Some(iso2),
                    months: Some(months),
                    amount_usd: None,
                    with_proxy: false,
                    preferred_supplier: Some(sup_quote.supplier),
                    renew_order_id: Some(orig_oid.to_string()),
                    renew_proxy_id: Some(proxy_id.to_string()),
                    protocol: None,
                    bind_service,
                    proxy_cost_usd: None,
                    digiseller_product_id: None,
                    digiseller_id_po: None,
                },
                None,
                None,
            )
        }
        "vectra_card" => {
            let amount_usd = req.amount_usd.unwrap_or(20);
            if !matches!(amount_usd, 5 | 10 | 20 | 50 | 100 | 200) {
                return bad_request("Доступные номиналы карты: $5, $20, $50, $100, $200.");
            }
            let reserved_id = match state
                .inventory
                .reserve_card(amount_usd, &order_id, state.cfg.order_ttl_secs)
                .await
            {
                Ok(id_opt) => id_opt,
                Err(_) => return server_error("Ошибка резервирования карты."),
            };

            if reserved_id.is_none() {
                if let Some(ref buvei) = state.buvei {
                    let reserved_buvei = state
                        .db
                        .reserved_supplier_usd(&["vectra_card", "vectra_card_topup"])
                        .await
                        .unwrap_or(0.0);
                    let needed = f64::from(amount_usd) + state.cfg.card_issue_fee_usd + reserved_buvei;
                    let bal = buvei.get_balance_usd().await.unwrap_or(0.0);
                    if !state.cfg.dry_run && bal < needed {
                        return (
                            StatusCode::CONFLICT,
                            Json(OrderResponse {
                                state: "error".into(),
                                order_id: None,
                                payment_url: None,
                                item: None,
                                detail: Some("Карты временно пополняются (AutoTreasury). Попробуйте через пару минут.".into()),
                            }),
                        );
                    }
                } else if !state.cfg.dry_run {
                    return (
                        StatusCode::CONFLICT,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some(format!("Карты номиналом ${amount_usd} временно разобраны.")),
                        }),
                    );
                }
            }

            let price = match pricing::quote_vectra_card(&state.cfg, amount_usd, fx_ask) {
                Ok(p) => p,
                Err(_) => {
                    let _ = state.db.release_inventory_for_order(&order_id).await;
                    return bad_request("Не удалось рассчитать стоимость карты.");
                }
            };
            (
                price.retail_rub,
                price.supplier_cost_usd,
                NormalizedOrderOptions {
                    country_iso2: Some("US".into()),
                    months: None,
                    amount_usd: Some(amount_usd),
                    with_proxy: false,
                    preferred_supplier: None,
                    renew_order_id: None,
                    renew_proxy_id: None,
                    protocol: None,
                    bind_service: None,
                    proxy_cost_usd: None,
                    digiseller_product_id: None,
                    digiseller_id_po: None,
                },
                reserved_id,
                None,
            )
        }
        "vectra_card_topup" => {
            let Some(orig_oid) = req
                .renew_order_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return bad_request("Не указана карта для пополнения.");
            };
            let amount_usd = req.amount_usd.unwrap_or(20);
            if !(5..=1000).contains(&amount_usd) {
                return bad_request("Сумма пополнения карты: от $5 до $1000.");
            }
            let Some(orig_order) = state.db.get_guard_order(orig_oid).await.ok().flatten() else {
                return bad_request("Карта не найдена.");
            };
            if let Some(owner_uid) = orig_order.vectra_user_id {
                if authed_uid != Some(owner_uid) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some("Эта карта привязана к другому аккаунту Vectra ID.".into()),
                        }),
                    );
                }
            }
            if orig_order.state != "fulfilled" {
                return bad_request("Карта ещё не выпущена.");
            }
            let Some(card_row) = state.db.get_issued_card_by_order(orig_oid).await.ok().flatten() else {
                return bad_request("Эта карта не поддерживает пополнение.");
            };
            if card_row.provider != "buvei" && !(card_row.provider == "dry_run" && state.cfg.dry_run) {
                return bad_request("Эта карта не поддерживает пополнение.");
            }
            if let Some(ref buvei) = state.buvei {
                let reserved_buvei = state
                    .db
                    .reserved_supplier_usd(&["vectra_card", "vectra_card_topup"])
                    .await
                    .unwrap_or(0.0);
                let bal = buvei.get_balance_usd().await.unwrap_or(0.0);
                if !state.cfg.dry_run && bal < f64::from(amount_usd) + reserved_buvei {
                    return (
                        StatusCode::CONFLICT,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some("Шлюз карт пополняется. Попробуйте через пару минут.".into()),
                        }),
                    );
                }
            } else if !state.cfg.dry_run {
                return bad_request("Провайдер пополнения карт временно недоступен.");
            }

            let price = match pricing::quote_card_topup(&state.cfg, amount_usd, fx_ask) {
                Ok(p) => p,
                Err(_) => return bad_request("Не удалось рассчитать стоимость пополнения."),
            };
            (
                price.retail_rub,
                price.supplier_cost_usd,
                NormalizedOrderOptions {
                    country_iso2: Some("US".into()),
                    months: None,
                    amount_usd: Some(amount_usd),
                    with_proxy: false,
                    preferred_supplier: Some(card_row.provider),
                    renew_order_id: Some(orig_oid.to_string()),
                    renew_proxy_id: Some(card_row.provider_card_id),
                    protocol: None,
                    bind_service: None,
                    proxy_cost_usd: None,
                    digiseller_product_id: None,
                    digiseller_id_po: None,
                },
                None,
                None,
            )
        }
        "claude_account" => {
            let with_proxy = req.with_proxy.unwrap_or(false);
            let country_iso2 = req
                .country
                .as_deref()
                .and_then(countries::resolve_to_iso2)
                .unwrap_or_else(|| state.cfg.claude_default_country.clone());

            let reserved_id = match state
                .inventory
                .reserve_claude_account(&order_id, state.cfg.order_ttl_secs)
                .await
            {
                Ok(id_opt) => id_opt,
                Err(_) => return server_error("Ошибка резервирования аккаунта."),
            };

            let ds_reserved = state
                .db
                .reserved_supplier_usd(&["claude_account"])
                .await
                .unwrap_or(0.0);
            let ds_snap = if reserved_id.is_none() {
                match &state.darkstore {
                    Some(ds) => ds.can_fulfill_now(ds_reserved).await,
                    None => None,
                }
            } else {
                None
            };

            if reserved_id.is_some() || ds_snap.is_some() {
                let (proxy_cost, pref_sup) = if with_proxy {
                    match state
                        .suppliers
                        .live_quote_and_check_balance(&country_iso2, 1, reserved_usd)
                        .await
                    {
                        Ok(q) => (q.cost_usd, Some(q.supplier)),
                        Err(e) => {
                            let _ = state.db.release_inventory_for_order(&order_id).await;
                            warn!(error = %e, "bundled proxy unavailable for claude_account");
                            return (
                                StatusCode::CONFLICT,
                                Json(OrderResponse {
                                    state: "error".into(),
                                    order_id: None,
                                    payment_url: None,
                                    item: None,
                                    detail: Some(
                                        "Личный IP временно недоступен. Попробуйте позже или оформите аккаунт без IP."
                                            .into(),
                                    ),
                                }),
                            );
                        }
                    }
                } else {
                    (0.0, None)
                };

                let mut cfg_tier = state.cfg.clone();
                if let Some(ref snap) = ds_snap {
                    cfg_tier.claude_account_cost_usd =
                        snap.price_usd.max(state.cfg.claude_account_cost_usd);
                }

                let price = match pricing::quote_claude_account(
                    &cfg_tier,
                    with_proxy,
                    proxy_cost,
                    fx_ask,
                ) {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = state.db.release_inventory_for_order(&order_id).await;
                        return bad_request("Не удалось рассчитать стоимость заказа.");
                    }
                };

                (
                    price.retail_rub,
                    price.supplier_cost_usd,
                    NormalizedOrderOptions {
                        country_iso2: Some(country_iso2),
                        months: if with_proxy { Some(1) } else { None },
                        amount_usd: None,
                        with_proxy,
                        preferred_supplier: pref_sup,
                        renew_order_id: None,
                        renew_proxy_id: None,
                        protocol: None,
                        bind_service: None,
                        proxy_cost_usd: if with_proxy { Some(proxy_cost) } else { None },
                        digiseller_product_id: None,
                        digiseller_id_po: None,
                    },
                    reserved_id,
                    None,
                )
            } else if let Some(offer) = match &state.digiseller {
                Some(ds) => ds.cached_kyc_offer().await,
                None => None,
            } {
                if with_proxy {
                    return bad_request(
                        "Для партнёрского KYC-аккаунта личный IP приобретается отдельно в разделе «Чистый прокси».",
                    );
                }
                let redir_url = crate::routes::digiseller::digiseller_redirect_url(
                    &state.cfg,
                    &order_id,
                );
                (
                    offer.price_rub,
                    0.0,
                    NormalizedOrderOptions {
                        country_iso2: Some("US".into()),
                        months: None,
                        amount_usd: None,
                        with_proxy: false,
                        preferred_supplier: Some("digiseller_partner".into()),
                        renew_order_id: None,
                        renew_proxy_id: None,
                        protocol: None,
                        bind_service: None,
                        proxy_cost_usd: None,
                        digiseller_product_id: Some(offer.product_id),
                        digiseller_id_po: offer.id_po,
                    },
                    None,
                    Some(("digiseller_partner".to_string(), offer.product_id.to_string(), redir_url)),
                )
            } else {
                return (
                    StatusCode::CONFLICT,
                    Json(OrderResponse {
                        state: "error".into(),
                        order_id: None,
                        payment_url: None,
                        item: None,
                        detail: Some("KYC-аккаунты Claude временно разобраны.".into()),
                    }),
                );
            }
        }
        slot_id if slot_id.starts_with("partner:") => {
            let Some(ref ds) = state.digiseller else {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(OrderResponse {
                        state: "soon".into(),
                        order_id: None,
                        payment_url: None,
                        item: None,
                        detail: Some("Партнёрские сервисы временно отключены.".into()),
                    }),
                );
            };
            if ds.partner_slot(slot_id).is_none() {
                return bad_request("Неизвестный партнёрский слот.");
            }
            let Some(offer) = ds.cached_partner_slot_offer(slot_id).await else {
                return (
                    StatusCode::CONFLICT,
                    Json(OrderResponse {
                        state: "error".into(),
                        order_id: None,
                        payment_url: None,
                        item: None,
                        detail: Some("Партнёрское предложение временно недоступно.".into()),
                    }),
                );
            };
            let redir_url =
                crate::routes::digiseller::digiseller_redirect_url(&state.cfg, &order_id);
            (
                offer.price_rub,
                0.0,
                NormalizedOrderOptions {
                    country_iso2: None,
                    months: None,
                    amount_usd: None,
                    with_proxy: false,
                    preferred_supplier: Some("digiseller_partner".into()),
                    renew_order_id: None,
                    renew_proxy_id: None,
                    protocol: None,
                    bind_service: None,
                    proxy_cost_usd: None,
                    digiseller_product_id: Some(offer.product_id),
                    digiseller_id_po: offer.id_po,
                },
                None,
                Some((
                    "digiseller_partner".to_string(),
                    offer.product_id.to_string(),
                    redir_url,
                )),
            )
        }
        _ => return bad_request("Неизвестный товар."),
    };

    let options_json = match serde_json::to_string(&options) {
        Ok(s) => s,
        Err(_) => return server_error("Ошибка сериализации параметров заказа."),
    };

    if let Err(e) = state
        .db
        .create_guard_order_with_ip(
            &order_id,
            &req.product_id,
            &options_json,
            amount_rub,
            supplier_cost_usd,
            fx_ask,
            inventory_item_id.as_deref(),
            authed_uid,
            ip_bucket.as_deref(),
            state.cfg.order_ttl_secs,
        )
        .await
    {
        warn!(error = %e, "failed to create guard_order");
        let _ = state.db.release_inventory_for_order(&order_id).await;
        return server_error("Не удалось создать заказ.");
    }

    let payment_url = if let Some((prov, prov_pid, ref redir_url)) = partner_payment {
        if !state
            .db
            .attach_payment_session(&order_id, &prov, &prov_pid, redir_url, None)
            .await
            .unwrap_or(false)
        {
            return server_error("Не удалось привязать партнёрский чекаут Digiseller.");
        }
        redir_url.clone()
    } else {
        state.cfg.checkout_url(&order_id)
    };
    (
        StatusCode::CREATED,
        Json(OrderResponse {
            state: "pending".into(),
            order_id: Some(order_id),
            payment_url: Some(payment_url),
            item: None,
            detail: None,
        }),
    )
}

/// Polled every 3s by AI Exit Guard (`Store.swift`).
/// ALWAYS returns HTTP 200 for known accessible orders (even while fulfilling or awaiting payment)
/// because AI Exit Guard's `storePollOrder` treats non-200 HTTP status as a fatal polling error.
/// Vectra ID-owned orders require matching `Authorization: Bearer grd_*` (returns 403 otherwise).
pub async fn get_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
) -> impl IntoResponse {
    let Some(mut order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return with_sensitive_headers(
            (
                StatusCode::OK,
                Json(OrderResponse {
                    state: "error".into(),
                    order_id: Some(order_id),
                    payment_url: None,
                    item: None,
                    detail: Some("Заказ не найден.".into()),
                }),
            )
                .into_response(),
        );
    };

    if !is_order_access_allowed(&state, &headers, &order).await {
        return with_sensitive_headers(
            (
                StatusCode::FORBIDDEN,
                Json(OrderResponse {
                    state: "error".into(),
                    order_id: Some(order.order_id),
                    payment_url: None,
                    item: None,
                    detail: Some(
                        "Этот заказ привязан к аккаунту Vectra ID. Войдите в AI Exit Guard."
                            .into(),
                    ),
                }),
            )
                .into_response(),
        );
    }

    // Opportunistic authoritative check if payment session exists and still pending
    if order.state == "awaiting_payment" && order.provider_payment_id.is_some() {
        if let Ok(updated) = state.poll_payment_and_maybe_fulfill(&order).await {
            order = updated;
        }
    }

    if order.state == "awaiting_payment" && is_expired_iso(&order.expires_at) {
        match state.db.mark_order_expired(&order.order_id).await {
            Ok(true) => order.state = "expired".to_string(),
            _ => {
                if let Ok(Some(fresh)) = state.db.get_guard_order(&order.order_id).await {
                    order = fresh;
                }
            }
        }
    }

    let resp = match order.state.as_str() {
        "fulfilled" => match state.decrypt_delivered_item(&order) {
            Ok(Some(item)) => OrderResponse {
                state: "paid".into(),
                order_id: Some(order.order_id),
                payment_url: None,
                item: Some(item),
                detail: None,
            },
            _ => OrderResponse {
                state: "error".into(),
                order_id: Some(order.order_id),
                payment_url: None,
                item: None,
                detail: Some("Оплата прошла, но выдача требует проверки поддержки.".into()),
            },
        },
        "awaiting_payment" => {
            let pay_url = if order.payment_provider.as_deref() == Some("digiseller_partner") {
                order
                    .provider_payment_url
                    .clone()
                    .unwrap_or_else(|| crate::routes::digiseller::digiseller_redirect_url(&state.cfg, &order.order_id))
            } else {
                state.cfg.checkout_url(&order.order_id)
            };
            OrderResponse {
                state: "pending".into(),
                order_id: Some(order.order_id.clone()),
                payment_url: Some(pay_url),
                item: None,
                detail: None,
            }
        }
        "paid_pending_fulfillment" | "fulfilling" => OrderResponse {
            state: "pending".into(),
            order_id: Some(order.order_id),
            payment_url: None,
            item: None,
            detail: Some("Оплата получена, выдаём заказ…".into()),
        },
        "expired" => OrderResponse {
            state: "expired".into(),
            order_id: Some(order.order_id),
            payment_url: None,
            item: None,
            detail: Some("Время оплаты истекло.".into()),
        },
        _ => OrderResponse {
            state: "error".into(),
            order_id: Some(order.order_id),
            payment_url: None,
            item: None,
            detail: Some(
                "Оплата получена, но автоматическая выдача задержалась. Поддержка уже уведомлена."
                    .into(),
            ),
        },
    };

    with_sensitive_headers((StatusCode::OK, Json(resp)).into_response())
}

#[derive(Debug, Deserialize)]
pub struct SwitchProtocolRequest {
    pub protocol: String,
}

/// Switch protocol (`socks5` <-> `http`) on an already-fulfilled Proxy-Cheap order.
pub async fn switch_order_protocol(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
    Json(req): Json<SwitchProtocolRequest>,
) -> impl IntoResponse {
    let target = req.protocol.trim().to_ascii_lowercase();
    if target != "socks5" && target != "http" {
        return with_sensitive_headers(
            bad_request("Доступные протоколы: socks5 или http.").into_response(),
        );
    }
    let Some(order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return with_sensitive_headers(bad_request("Заказ не найден.").into_response());
    };
    if let Some(owner_uid) = order.vectra_user_id {
        let authed_uid = resolve_optional_user(&state, &headers)
            .await
            .map(|u| u.vectra_user_id);
        if authed_uid != Some(owner_uid) {
            return with_sensitive_headers(
                (
                    StatusCode::FORBIDDEN,
                    Json(OrderResponse {
                        state: "error".into(),
                        order_id: Some(order.order_id),
                        payment_url: None,
                        item: None,
                        detail: Some("Этот заказ привязан к другому аккаунту Vectra ID.".into()),
                    }),
                )
                    .into_response(),
            );
        }
    }
    if order.state != "fulfilled" {
        return with_sensitive_headers(bad_request("Заказ ещё не выдан.").into_response());
    }
    if !is_proxy_cheap_order(order.supplier_name.as_deref(), state.cfg.dry_run) {
        return with_sensitive_headers(
            bad_request("Этот прокси не поддерживает переключение протокола.").into_response(),
        );
    }
    let Some(proxy_id) = order
        .supplier_proxy_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return with_sensitive_headers(
            bad_request("Этот прокси не поддерживает переключение протокола.").into_response(),
        );
    };

    // Decrypt existing delivered item BEFORE calling supplier so corrupted/undecryptable rows
    // fail safely with HTTP 500 and can NEVER wipe bundled `claude_account` credentials.
    let mut item = match state.decrypt_delivered_item(&order) {
        Ok(Some(it)) => it,
        Ok(None) => {
            error!(
                order_id = %order.order_id,
                "fulfilled order missing delivered payload during switch_order_protocol"
            );
            return with_sensitive_headers(
                server_error("Не удалось прочитать данные заказа.").into_response(),
            );
        }
        Err(e) => {
            error!(
                order_id = %order.order_id,
                error = %e,
                "decrypt_delivered_item failed during switch_order_protocol"
            );
            return with_sensitive_headers(
                server_error("Не удалось расшифровать данные заказа.").into_response(),
            );
        }
    };

    let opts: NormalizedOrderOptions =
        serde_json::from_str(&order.options_json).unwrap_or_default();
    let fallback_cc = opts.country_iso2.as_deref().unwrap_or("NL");

    match state
        .suppliers
        .switch_proxy_protocol(proxy_id, &target, fallback_cc)
        .await
    {
        Ok(creds) => {
            item.proxy_line = Some(creds.primary_line);
            item.order_id = Some(order.order_id.clone());
            item.renewable = Some(true);
            if let Some(ref exp) = creds.expires_at {
                item.expires_at = Some(format_expiry_short(exp));
            }
            if item.bind_service.is_none() {
                item.bind_service = opts.bind_service.clone();
            }
            let json_str = match serde_json::to_string(&item) {
                Ok(s) => s,
                Err(e) => {
                    error!(order_id = %order.order_id, error = %e, "failed to serialize updated delivered item");
                    return with_sensitive_headers(
                        server_error("Не удалось сохранить обновлённые данные заказа.")
                            .into_response(),
                    );
                }
            };
            let enc = match state.cipher.encrypt_str(&json_str) {
                Ok(e) => e,
                Err(e) => {
                    error!(order_id = %order.order_id, error = %e, "failed to encrypt updated delivered item");
                    return with_sensitive_headers(
                        server_error("Не удалось зашифровать обновлённые данные заказа.")
                            .into_response(),
                    );
                }
            };
            if let Err(e) = state
                .db
                .update_delivered_payload(&order.order_id, &enc)
                .await
            {
                error!(order_id = %order.order_id, error = %e, "failed to persist updated delivered payload");
                return with_sensitive_headers(
                    server_error("Протокол переключён, но не удалось обновить запись заказа.")
                        .into_response(),
                );
            }
            with_sensitive_headers(
                (
                    StatusCode::OK,
                    Json(OrderResponse {
                        state: "paid".into(),
                        order_id: Some(order.order_id),
                        payment_url: None,
                        item: Some(item),
                        detail: None,
                    }),
                )
                    .into_response(),
            )
        }
        Err(e) => {
            warn!(order_id, proxy_id, target, error = %e, "switch_order_protocol failed");
            with_sensitive_headers(
                (
                    StatusCode::CONFLICT,
                    Json(OrderResponse {
                        state: "error".into(),
                        order_id: Some(order.order_id),
                        payment_url: None,
                        item: None,
                        detail: Some(
                            "Не удалось переключить протокол (поставщик разрешает смену 1 раз в месяц)."
                                .into(),
                        ),
                    }),
                )
                    .into_response(),
            )
        }
    }
}

fn bad_request(msg: &str) -> (StatusCode, Json<OrderResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(OrderResponse {
            state: "error".into(),
            order_id: None,
            payment_url: None,
            item: None,
            detail: Some(msg.into()),
        }),
    )
}

fn server_error(msg: &str) -> (StatusCode, Json<OrderResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(OrderResponse {
            state: "error".into(),
            order_id: None,
            payment_url: None,
            item: None,
            detail: Some(msg.into()),
        }),
    )
}
