use crate::countries;
use crate::crypto::generate_token_id;
use crate::db::is_expired_iso;
use crate::fulfill::{AppState, NormalizedOrderOptions, StorePurchased};
use crate::pricing::{self, format_rub};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub db: bool,
    pub dry_run: bool,
    pub fx_rate: Option<f64>,
    pub fx_source: Option<String>,
    pub proxy_countries: usize,
    pub proxy_cheap_balance_usd: Option<f64>,
    pub cyberyozh_balance_usd: Option<f64>,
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
            proxy_cheap_balance_usd: sup.proxy_cheap_balance_usd,
            cyberyozh_balance_usd: sup.cyberyozh_balance_usd,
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
    let proxy_price_label = fx_fresh.as_ref().and_then(|fx| {
        let base_cost = if sup_snap.proxy_cheap_balance_usd.unwrap_or(0.0) >= 3.60 || state.cfg.dry_run {
            3.59
        } else {
            5.39
        };
        pricing::quote_proxy(&state.cfg, 1, base_cost, fx.ask_rate)
            .ok()
            .map(|q| format!("от {} / мес", format_rub(q.retail_rub)))
    });

    // 2. Vectra Pay prepaid Visa card
    let avail_cards = state
        .inventory
        .available_card_amounts()
        .await
        .unwrap_or_default();
    let cards_available = fx_fresh.is_some() && has_gw && !avail_cards.is_empty();
    let card_price_label = fx_fresh.as_ref().and_then(|fx| {
        let min_usd = avail_cards.first().copied().unwrap_or(20);
        pricing::quote_vectra_card(&state.cfg, min_usd, fx.ask_rate)
            .ok()
            .map(|q| format!("от {}", format_rub(q.retail_rub)))
    });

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

    Json(CatalogResponse {
        products: vec![
            CatalogProduct {
                id: "proxy".to_string(),
                title: "Чистый прокси".to_string(),
                subtitle: "Статический IP без скачков и банов".to_string(),
                available: proxy_available,
                price_label: proxy_price_label,
                countries: Some(proxy_countries_ru),
                amounts_usd: None,
                months: Some(vec![1, 3]),
                bundle_label: None,
            },
            CatalogProduct {
                id: "vectra_card".to_string(),
                title: "Карта Vectra Pay".to_string(),
                subtitle: "Для оплаты Claude, ChatGPT и Cursor".to_string(),
                available: cards_available,
                price_label: card_price_label,
                countries: None,
                amounts_usd: Some(if avail_cards.is_empty() {
                    vec![20, 100, 200]
                } else {
                    avail_cards
                }),
                months: None,
                bundle_label: None,
            },
            CatalogProduct {
                id: "claude_account".to_string(),
                title: "Аккаунт Claude".to_string(),
                subtitle: "Верифицированный · можно сразу с IP".to_string(),
                available: claude_available,
                price_label: claude_price_label,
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
    Json(req): Json<CreateOrderRequest>,
) -> impl IntoResponse {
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
            (
                price.retail_rub,
                price.supplier_cost_usd,
                NormalizedOrderOptions {
                    country_iso2: Some(iso2),
                    months: Some(months),
                    amount_usd: None,
                    with_proxy: false,
                    preferred_supplier: Some(sup_quote.supplier),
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
            state.cfg.order_ttl_secs,
        )
        .await
    {
        warn!(error = %e, "failed to create guard_order");
        let _ = state.db.release_inventory_for_order(&order_id).await;
        return server_error("Не удалось создать заказ.");
    }

    let payment_url = format!("{}/v1/guard/checkout/{order_id}", state.cfg.public_base_url);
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
            payment_url: Some(format!(
                "{}/v1/guard/checkout/{}",
                state.cfg.public_base_url, order.order_id
            )),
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
