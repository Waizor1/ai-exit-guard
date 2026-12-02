use crate::countries;
use crate::crypto::{generate_token_id, sha256_hex};
use crate::db::is_expired_iso;
use crate::fulfill::{AppState, NormalizedOrderOptions, StorePurchased};
use crate::pricing::{self, format_rub};
use crate::routes::auth::resolve_optional_user;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::warn;

const ORDER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(3600);
const ORDER_RATE_LIMIT_MAX_PER_HOUR: usize = 20;

static ORDER_RATE_LIMITER: OnceLock<Mutex<HashMap<String, VecDeque<Instant>>>> = OnceLock::new();

fn order_rate_limiter() -> &'static Mutex<HashMap<String, VecDeque<Instant>>> {
    ORDER_RATE_LIMITER.get_or_init(|| Mutex::new(HashMap::new()))
}

fn client_ip_hash(headers: &HeaderMap) -> Option<String> {
    let ip = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .or_else(|| {
            let xff = headers.get("x-forwarded-for")?.to_str().ok()?;
            for part in xff.rsplit(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                return trimmed.parse::<IpAddr>().ok();
            }
            None
        })?;
    Some(sha256_hex(&ip.to_string())[..16].to_string())
}

fn is_order_rate_limited(ip_hash: &str) -> bool {
    let now = Instant::now();
    let Ok(mut map) = order_rate_limiter().lock() else {
        return false;
    };
    if let Some(q) = map.get_mut(ip_hash) {
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= ORDER_RATE_LIMIT_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        q.len() >= ORDER_RATE_LIMIT_MAX_PER_HOUR
    } else {
        false
    }
}

fn record_order_creation(ip_hash: &str) {
    let now = Instant::now();
    let Ok(mut map) = order_rate_limiter().lock() else {
        return;
    };
    if map.len() > 2048 {
        map.retain(|_, q| {
            while let Some(&front) = q.front() {
                if now.duration_since(front) >= ORDER_RATE_LIMIT_WINDOW {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }
    let q = map.entry(ip_hash.to_string()).or_default();
    while let Some(&front) = q.front() {
        if now.duration_since(front) >= ORDER_RATE_LIMIT_WINDOW {
            q.pop_front();
        } else {
            break;
        }
    }
    q.push_back(now);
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
}

#[derive(Debug, Serialize)]
pub struct CatalogResponse {
    pub products: Vec<CatalogProduct>,
}

#[derive(Debug, Serialize)]
pub struct CatalogProduct {
    pub id: String,
    pub title: String,
    pub subtitle: String,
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

    // 2. Vectra Pay prepaid Visa card
    let avail_cards = state
        .inventory
        .available_card_amounts()
        .await
        .unwrap_or_default();
    let cards_available = fx_fresh.is_some() && has_gw && !avail_cards.is_empty();
    let card_amounts = if avail_cards.is_empty() {
        vec![20, 100, 200]
    } else {
        avail_cards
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

    // 3. Verified Claude Account (+ optional personal IP)
    let has_claude = state
        .inventory
        .has_available_claude_account()
        .await
        .unwrap_or(false);
    let claude_available = fx_fresh.is_some() && has_gw && has_claude;
    let claude_price_label = fx_fresh.as_ref().and_then(|fx| {
        pricing::quote_claude_account(&state.cfg, false, 0.0, fx.ask_rate)
            .ok()
            .map(|q| format!("от {}", format_rub(q.retail_rub)))
    });
    let claude_prices_rub = fx_fresh
        .as_ref()
        .map(|fx| {
            let mut m = BTreeMap::new();
            if let Ok(q) = pricing::quote_claude_account(&state.cfg, false, 0.0, fx.ask_rate) {
                m.insert("base".to_string(), q.retail_rub);
            }
            if let Ok(q) =
                pricing::quote_claude_account(&state.cfg, true, base_1m_cost, fx.ask_rate)
            {
                m.insert("withProxy".to_string(), q.retail_rub);
            }
            m
        })
        .filter(|m| !m.is_empty());

    Json(CatalogResponse {
        products: vec![
            CatalogProduct {
                id: "proxy".to_string(),
                title: "Чистый прокси".to_string(),
                subtitle: "Статический IP без скачков и банов".to_string(),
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
                title: "Карта Vectra Pay".to_string(),
                subtitle: "Для оплаты Claude, ChatGPT и Cursor".to_string(),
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
                title: "Аккаунт Claude".to_string(),
                subtitle: "Верифицированный · можно сразу с IP".to_string(),
                available: claude_available,
                price_label: claude_price_label,
                prices_rub: claude_prices_rub,
                countries: None,
                amounts_usd: None,
                months: None,
                bundle_label: Some("Добавить личный IP".to_string()),
            },
        ],
    })
}

pub async fn create_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateOrderRequest>,
) -> impl IntoResponse {
    let ip_hash = if state.cfg.dry_run {
        None
    } else {
        client_ip_hash(&headers)
    };
    if let Some(ref h) = ip_hash {
        if is_order_rate_limited(h) {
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
    }

    let authed_uid = resolve_optional_user(&state, &headers)
        .await
        .map(|u| u.vectra_user_id);
    let fx = match state.fx.current_fresh().await {
        Ok(f) => f,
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
    };

    if !state.cfg.has_any_payment_gateway() && !state.cfg.dry_run {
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
    let reserved_usd = state.db.reserved_proxy_usd().await.unwrap_or(0.0);

    let (amount_rub, supplier_cost_usd, options, inventory_item_id) = match req.product_id.as_str()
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
            let price = match pricing::quote_proxy(&state.cfg, months, sup_quote.cost_usd, fx.ask_rate) {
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
                },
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
            let price = match pricing::quote_proxy(&state.cfg, months, sup_quote.cost_usd, fx.ask_rate) {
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
                },
                None,
            )
        }
        "vectra_card" => {
            let amount_usd = req.amount_usd.unwrap_or(20);
            if !matches!(amount_usd, 20 | 100 | 200) {
                return bad_request("Доступные номиналы карты: $20, $100, $200.");
            }
            let reserved_id = match state
                .inventory
                .reserve_card(amount_usd, &order_id, state.cfg.order_ttl_secs)
                .await
            {
                Ok(Some(id)) => id,
                Ok(None) => {
                    return (
                        StatusCode::CONFLICT,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some(format!(
                                "Карты номиналом ${amount_usd} временно разобраны."
                            )),
                        }),
                    );
                }
                Err(_) => return server_error("Ошибка резервирования карты."),
            };
            let price = match pricing::quote_vectra_card(&state.cfg, amount_usd, fx.ask_rate) {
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
                },
                Some(reserved_id),
            )
        }
        "claude_account" => {
            let with_proxy = req.with_proxy.unwrap_or(false);
            let country_iso2 = req
                .country
                .as_deref()
                .and_then(countries::resolve_to_iso2)
                .unwrap_or_else(|| state.cfg.claude_default_country.clone());

            let (proxy_cost, pref_sup) = if with_proxy {
                match state
                    .suppliers
                    .live_quote_and_check_balance(&country_iso2, 1, reserved_usd)
                    .await
                {
                    Ok(q) => (q.cost_usd, Some(q.supplier)),
                    Err(e) => {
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

            let reserved_id = match state
                .inventory
                .reserve_claude_account(&order_id, state.cfg.order_ttl_secs)
                .await
            {
                Ok(Some(id)) => id,
                Ok(None) => {
                    return (
                        StatusCode::CONFLICT,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some("Аккаунты Claude временно разобраны.".into()),
                        }),
                    );
                }
                Err(_) => return server_error("Ошибка резервирования аккаунта."),
            };

            let price = match pricing::quote_claude_account(
                &state.cfg,
                with_proxy,
                proxy_cost,
                fx.ask_rate,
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
                },
                Some(reserved_id),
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
        .create_guard_order(
            &order_id,
            &req.product_id,
            &options_json,
            amount_rub,
            supplier_cost_usd,
            fx.ask_rate,
            inventory_item_id.as_deref(),
            authed_uid,
            state.cfg.order_ttl_secs,
        )
        .await
    {
        warn!(error = %e, "failed to create guard_order");
        let _ = state.db.release_inventory_for_order(&order_id).await;
        return server_error("Не удалось создать заказ.");
    }

    if let Some(ref h) = ip_hash {
        record_order_creation(h);
    }

    let payment_url = state.cfg.checkout_url(&order_id);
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
/// ALWAYS returns HTTP 200 for known orders (even while fulfilling or awaiting payment) because
/// AI Exit Guard's `storePollOrder` treats ANY non-200 HTTP status as a fatal polling error.
pub async fn get_order(
    State(state): State<AppState>,
    Path(order_id): Path<String>,
) -> impl IntoResponse {
    let Some(mut order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return (
            StatusCode::OK,
            Json(OrderResponse {
                state: "error".into(),
                order_id: Some(order_id),
                payment_url: None,
                item: None,
                detail: Some("Заказ не найден.".into()),
            }),
        );
    };

    // Opportunistic authoritative check if payment session exists and still pending
    if order.state == "awaiting_payment" && order.provider_payment_id.is_some() {
        if let Ok(updated) = state.poll_payment_and_maybe_fulfill(&order).await {
            order = updated;
        }
    }

    if order.state == "awaiting_payment" && is_expired_iso(&order.expires_at) {
        let _ = state.db.mark_order_expired(&order.order_id).await;
        order.state = "expired".to_string();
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
        "awaiting_payment" => OrderResponse {
            state: "pending".into(),
            order_id: Some(order.order_id.clone()),
            payment_url: Some(state.cfg.checkout_url(&order.order_id)),
            item: None,
            detail: None,
        },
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

    (StatusCode::OK, Json(resp))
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
        return bad_request("Доступные протоколы: socks5 или http.");
    }
    let Some(order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return bad_request("Заказ не найден.");
    };
    if let Some(owner_uid) = order.vectra_user_id {
        let authed_uid = resolve_optional_user(&state, &headers)
            .await
            .map(|u| u.vectra_user_id);
        if authed_uid != Some(owner_uid) {
            return (
                StatusCode::FORBIDDEN,
                Json(OrderResponse {
                    state: "error".into(),
                    order_id: Some(order.order_id),
                    payment_url: None,
                    item: None,
                    detail: Some("Этот заказ привязан к другому аккаунту Vectra ID.".into()),
                }),
            );
        }
    }
    if order.state != "fulfilled" {
        return bad_request("Заказ ещё не выдан.");
    }
    if !is_proxy_cheap_order(order.supplier_name.as_deref(), state.cfg.dry_run) {
        return bad_request("Этот прокси не поддерживает переключение протокола.");
    }
    let Some(proxy_id) = order
        .supplier_proxy_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return bad_request("Этот прокси не поддерживает переключение протокола.");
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
            let mut item = state
                .decrypt_delivered_item(&order)
                .ok()
                .flatten()
                .unwrap_or(StorePurchased {
                    id: order.order_id.clone(),
                    kind: "proxy".to_string(),
                    title: format!("Прокси · {}", countries::display_ru(&creds.country)),
                    country: Some(countries::display_ru(&creds.country)),
                    expires_at: None,
                    proxy_line: None,
                    card_number: None,
                    card_exp: None,
                    card_cvc: None,
                    billing_address: None,
                    amount_usd: None,
                    account_email: None,
                    account_pass: None,
                    bind_service: opts.bind_service.clone(),
                    order_id: Some(order.order_id.clone()),
                    renewable: Some(true),
                });
            item.proxy_line = Some(creds.primary_line);
            item.order_id = Some(order.order_id.clone());
            item.renewable = Some(true);
            if item.bind_service.is_none() {
                item.bind_service = opts.bind_service.clone();
            }
            if let Ok(json_str) = serde_json::to_string(&item) {
                if let Ok(enc) = state.cipher.encrypt_str(&json_str) {
                    let _ = state
                        .db
                        .mark_order_fulfilled(
                            &order.order_id,
                            order.supplier_name.as_deref().unwrap_or("proxy_cheap"),
                            order.supplier_order_id.as_deref(),
                            Some(proxy_id),
                            &enc,
                        )
                        .await;
                }
            }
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
        }
        Err(e) => {
            warn!(order_id, proxy_id, target, error = %e, "switch_order_protocol failed");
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
