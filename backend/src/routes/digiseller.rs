use crate::config::Config;
use crate::countries;
use crate::crypto::generate_token_id;
use crate::db::is_expired_iso;
use crate::fulfill::{format_expiry_short, AppState, NormalizedOrderOptions, StorePurchased};
use crate::ratelimit::client_ip_bucket_with_trusted;
use crate::routes::admin::check_admin_auth;
use crate::routes::auth::resolve_optional_user;
use crate::routes::public::OrderResponse;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use tracing::{error, info, warn};

pub fn digiseller_origin(cfg: &Config) -> String {
    // Always route Digiseller HTML redirect/deliver pages through the direct backend origin
    // (`https://api-app.vectra-pro.net/v1/guard`) so hop-1 frontend Caddy's `form-action 'self'`
    // and `Referrer-Policy: strict-origin-when-cross-origin` never block oplata.info form POST
    // or strip `ord_*` from Referer.
    format!("{}/v1/guard", cfg.public_base_url.trim_end_matches('/'))
}

pub fn digiseller_redirect_url(cfg: &Config, order_id: &str) -> String {
    format!("{}/digiseller/redirect/{order_id}", digiseller_origin(cfg))
}

pub fn digiseller_deliver_url(cfg: &Config) -> String {
    format!("{}/digiseller/deliver", digiseller_origin(cfg))
}

fn with_referrer_preserved(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("unsafe-url"),
    );
    resp
}

fn with_no_store(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Auto-submitting POST checkout bridge to `oplata.info/asp2/pay.asp` with partner `agent`
/// and `typecurr=ATM` (SBP), preserving `Referer` so `/api/agent-sales/v2` matches `ord_*`.
pub async fn redirect_partner(
    State(state): State<AppState>,
    Path(order_id): Path<String>,
) -> impl IntoResponse {
    let Some(order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return with_no_store(
            (StatusCode::NOT_FOUND, Html("<h3>Заказ не найден</h3>".to_string())).into_response(),
        );
    };
    if order.payment_provider.as_deref() != Some("digiseller_partner") {
        return with_no_store(
            (StatusCode::BAD_REQUEST, Html("<h3>Неверный тип чекаута</h3>".to_string()))
                .into_response(),
        );
    }
    if is_expired_iso(&order.expires_at) || order.state == "expired" {
        return with_no_store(
            (StatusCode::GONE, Html("<h3>Время оплаты истекло</h3>".to_string())).into_response(),
        );
    }
    let Some(ref digi) = state.digiseller else {
        return with_no_store(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Html("<h3>Интеграция Digiseller отключена</h3>".to_string()),
            )
                .into_response(),
        );
    };

    let opts: NormalizedOrderOptions =
        serde_json::from_str(&order.options_json).unwrap_or_default();
    let pid = opts.digiseller_product_id.unwrap_or(0);
    if pid <= 0 {
        return with_no_store(
            (StatusCode::BAD_REQUEST, Html("<h3>Товар не найден</h3>".to_string())).into_response(),
        );
    }

    let id_po_input = opts
        .digiseller_id_po
        .map(|po| format!(r#"<input type="hidden" name="id_po" value="{po}" />"#))
        .unwrap_or_default();
    let failpage = format!("{}?failed=1", state.cfg.checkout_url(&order.order_id));

    let (page_title, page_desc) = match digi.partner_slot(&order.product_id) {
        Some(slot) => (
            format!("Переход к оплате · {}", slot.title),
            format!(
                "{}. Если переадресация не сработала, нажмите кнопку ниже.",
                slot.description
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&slot.subtitle)
            ),
        ),
        None => (
            "Переход к оплате Claude KYC · Vectra".to_string(),
            "Аккаунт Claude (паспортный KYC) с мгновенной выдачей. Если переадресация не сработала, нажмите кнопку ниже.".to_string(),
        ),
    };

    let html = format!(
        r#"<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="referrer" content="unsafe-url">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{page_title_esc}</title>
<style>
body{{margin:0;min-height:100vh;background:#0b0e14;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:grid;place-items:center;padding:20px}}
.card{{max-width:420px;width:100%;background:#131823;border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:24px;text-align:center}}
.btn{{margin-top:14px;background:#3b82f6;color:#fff;border:0;border-radius:10px;padding:11px 18px;font-weight:600;cursor:pointer}}
</style>
</head>
<body>
<div class="card">
  <h2 style="margin:0 0 8px">Переходим к оплате…</h2>
  <p style="color:#94a3b8;font-size:13.5px;margin:0">{page_desc_esc}</p>
  <form id="digi" action="{form_url}" method="post">
    <input type="hidden" name="id_d" value="{pid}" />
    {id_po_input}
    <input type="hidden" name="agent" value="{agent}" />
    <input type="hidden" name="typecurr" value="ATM" />
    <input type="hidden" name="lang" value="ru-RU" />
    <input type="hidden" name="failpage" value="{failpage_esc}" />
    <button class="btn" type="submit">Перейти к оплате</button>
  </form>
</div>
<script>document.getElementById('digi').submit();</script>
</body>
</html>"#,
        page_title_esc = esc_html(&page_title),
        page_desc_esc = esc_html(&page_desc),
        form_url = esc_html(digi.payment_form_url()),
        agent = digi.seller_id(),
        failpage_esc = esc_html(&failpage),
    );
    with_referrer_preserved((StatusCode::OK, Html(html)).into_response())
}

#[derive(Debug, Deserialize, Default)]
pub struct DeliverQuery {
    #[serde(default, alias = "uniqueCode", alias = "unique_code")]
    pub uniquecode: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RedeemRequest {
    #[serde(alias = "uniquecode", alias = "unique_code", alias = "uniqueCode")]
    pub unique_code: String,
}

async fn fulfill_digiseller_code(
    state: &AppState,
    raw_code: &str,
    claim_uid: Option<i64>,
) -> Result<(String, StorePurchased), (StatusCode, String)> {
    let normalized: String = raw_code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .collect();
    let code = normalized.as_str();
    if code.len() != 16 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Код Digiseller должен состоять из 16 латинских букв и цифр.".into(),
        ));
    }

    // 1. Check already-delivered record first (idempotent & fast, zero double-buy).
    if let Some(existing) = state
        .db
        .get_digiseller_delivery(code)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        if existing.state == "fulfilled" {
            if let Some(ord) = state
                .db
                .get_guard_order(&existing.order_id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            {
                if let Some(owner) = ord.vectra_user_id {
                    if claim_uid.is_some() && claim_uid != Some(owner) {
                        return Err((
                            StatusCode::FORBIDDEN,
                            "Этот код уже активирован на другом аккаунте Vectra ID.".into(),
                        ));
                    }
                } else if let Some(uid) = claim_uid {
                    let _ = state.db.bind_order_to_user(&existing.order_id, uid).await;
                }
            }
            if let Some(enc) = existing.delivered_payload_enc {
                let plain = state
                    .cipher
                    .decrypt_str(&enc)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                let item: StorePurchased = serde_json::from_str(&plain)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                return Ok((existing.order_id, item));
            }
        } else if existing.state == "fulfilling" {
            return Err((
                StatusCode::CONFLICT,
                "Заказ сейчас выдаётся — повторите через 3 секунды.".into(),
            ));
        }
    }

    // 2. Verify code against Digiseller API.
    let Some(ref digi) = state.digiseller else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Интеграция Digiseller сейчас отключена.".into(),
        ));
    };
    let info = digi
        .verify_unique_code(code)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // 3. Quote and verify profit ceiling before buying from proxy supplier.
    let reserved_usd = state
        .db
        .reserved_proxy_usd(state.cfg.claude_account_cost_usd)
        .await
        .unwrap_or(0.0);
    let quote = state
        .suppliers
        .live_quote_and_check_balance(&info.country_iso2, info.months, reserved_usd)
        .await
        .map_err(|e| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("Поставщик прокси временно недоступен: {e}"),
            )
        })?;
    if info.amount_usd > 0.0 && quote.cost_usd > info.amount_usd * 0.92 {
        warn!(
            code,
            paid_usd = info.amount_usd,
            supplier_cost = quote.cost_usd,
            "refusing unprofitable digiseller delivery"
        );
        return Err((
            StatusCode::CONFLICT,
            "Сумма заказа на Digiseller ниже себестоимости прокси. Обратитесь в поддержку.".into(),
        ));
    }

    // 4. Atomic claim for fulfillment.
    let order_id = generate_token_id("ord");
    let claimed = state
        .db
        .claim_digiseller_delivery(
            code,
            info.invoice_id,
            info.product_id,
            &order_id,
            info.amount_usd,
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !claimed {
        // Race with concurrent deliver: check if fulfilled now.
        if let Ok(Some(row)) = state.db.get_digiseller_delivery(code).await {
            if row.state == "fulfilled" {
                if let Some(enc) = row.delivered_payload_enc {
                    if let Ok(plain) = state.cipher.decrypt_str(&enc) {
                        if let Ok(item) = serde_json::from_str::<StorePurchased>(&plain) {
                            return Ok((row.order_id, item));
                        }
                    }
                }
            }
        }
        return Err((
            StatusCode::CONFLICT,
            "Код сейчас обрабатывается — обновите страницу через несколько секунд.".into(),
        ));
    }

    // 5. Purchase proxy from upstream supplier.
    let buy_res = state
        .suppliers
        .purchase_and_wait(
            &info.country_iso2,
            info.months,
            Some(&quote.supplier),
            "socks5",
            Some(quote.cost_usd * 1.15),
        )
        .await;

    let (created, creds_opt) = match buy_res {
        Ok(res) => res,
        Err(e) => {
            let msg = e.to_string();
            let _ = state.db.mark_digiseller_delivery_failed(code, &msg).await;
            state
                .notify_admin(&format!(
                    "🚨 Digiseller: не удалось выдать прокси по коду {code}: {msg}"
                ))
                .await;
            return Err((StatusCode::BAD_GATEWAY, msg));
        }
    };
    let Some(creds) = creds_opt else {
        let msg = "Поставщик прокси ещё активирует заказ — обновите через 10 секунд".to_string();
        let _ = state.db.mark_digiseller_delivery_failed(code, &msg).await;
        return Err((StatusCode::SERVICE_UNAVAILABLE, msg));
    };

    let country_ru = countries::display_ru(&creds.country);
    let expires_short = creds
        .expires_at
        .as_deref()
        .map(format_expiry_short)
        .unwrap_or_else(|| {
            (Utc::now() + chrono::Duration::days(i64::from(info.months) * 30))
                .format("%d.%m.%Y")
                .to_string()
        });
    let renewable = matches!(created.supplier.as_str(), "proxy_cheap" | "dry_run")
        && creds.supplier_proxy_id.is_some();

    let item = StorePurchased {
        id: generate_token_id("item"),
        kind: "proxy".to_string(),
        title: format!("Прокси · {country_ru} (Plati)"),
        country: Some(country_ru),
        expires_at: Some(expires_short),
        proxy_line: Some(creds.primary_line),
        card_number: None,
        card_exp: None,
        card_cvc: None,
        billing_address: None,
        amount_usd: None,
        account_email: None,
        account_pass: None,
        bind_service: None,
        order_id: Some(order_id.clone()),
        renewable: Some(renewable),
        reloadable: None,
    };

    let payload_json = serde_json::to_string(&item)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let enc = state
        .cipher
        .encrypt_str(&payload_json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let fx_ask = state
        .fx
        .peek()
        .await
        .map(|f| f.ask_rate)
        .unwrap_or(86.0);
    let amount_rub = (info.amount_usd * fx_ask).round() as i64;
    let opts_json = serde_json::to_string(&NormalizedOrderOptions {
        country_iso2: Some(creds.country),
        months: Some(info.months),
        protocol: Some("socks5".into()),
        preferred_supplier: Some(created.supplier.clone()),
        ..Default::default()
    })
    .unwrap_or_else(|_| "{}".into());

    if let Err(e) = state
        .db
        .insert_fulfilled_guard_order(
            &order_id,
            "proxy",
            &opts_json,
            amount_rub.max(0),
            quote.cost_usd,
            fx_ask,
            "digiseller_external",
            code,
            &created.supplier,
            Some(&created.supplier_order_id),
            creds.supplier_proxy_id.as_deref(),
            &enc,
            claim_uid,
        )
        .await
    {
        error!(code, order_id, error = %e, "failed to record fulfilled guard order for digiseller delivery");
    }

    let _ = state
        .db
        .mark_digiseller_delivery_fulfilled(code, &enc)
        .await;
    info!(
        code,
        order_id,
        supplier = %created.supplier,
        "auto-delivered proxy for external Digiseller purchase"
    );

    Ok((order_id, item))
}

/// Outbound Digiseller `deliver_url` endpoint (`GET` or `POST` with `uniquecode`).
pub async fn deliver(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DeliverQuery>,
) -> impl IntoResponse {
    if !state.cfg.dry_run {
        let bucket = client_ip_bucket_with_trusted(&headers, &state.cfg.trusted_proxy_ips);
        if !state.order_rate_limiter.check_and_record(&bucket) {
            return with_no_store(
                (StatusCode::TOO_MANY_REQUESTS, Html("<h3>Слишком много запросов</h3>".to_string()))
                    .into_response(),
            );
        }
    }

    let code = q.uniquecode.unwrap_or_default();
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json") && !a.contains("text/html"));

    match fulfill_digiseller_code(&state, &code, None).await {
        Ok((order_id, item)) => {
            if wants_json {
                with_no_store(
                    (
                        StatusCode::OK,
                        Json(OrderResponse {
                            state: "paid".into(),
                            order_id: Some(order_id),
                            payment_url: None,
                            item: Some(item),
                            detail: None,
                        }),
                    )
                        .into_response(),
                )
            } else {
                let html = render_delivered_html(&code, &item);
                with_no_store((StatusCode::OK, Html(html)).into_response())
            }
        }
        Err((status, msg)) => {
            if wants_json {
                with_no_store(
                    (
                        status,
                        Json(OrderResponse {
                            state: "error".into(),
                            order_id: None,
                            payment_url: None,
                            item: None,
                            detail: Some(msg),
                        }),
                    )
                        .into_response(),
                )
            } else {
                let html = format!(
                    r#"<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Выдача заказа · AI Exit Guard</title>
<style>body{{margin:0;background:#0b0e14;color:#f1f5f9;font-family:-apple-system,sans-serif;display:grid;place-items:center;min-height:100vh;padding:20px}}.card{{max-width:440px;background:#131823;border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:24px}}</style></head>
<body><div class="card"><h2>Не удалось выдать заказ</h2><p style="color:#fca5a5">{}</p></div></body></html>"#,
                    esc_html(&msg)
                );
                with_no_store((status, Html(html)).into_response())
            }
        }
    }
}

/// JSON API called by AI Exit Guard clients ("Активировать код Plati / Digiseller").
pub async fn redeem_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RedeemRequest>,
) -> impl IntoResponse {
    if !state.cfg.dry_run {
        let bucket = client_ip_bucket_with_trusted(&headers, &state.cfg.trusted_proxy_ips);
        if !state.order_rate_limiter.check_and_record(&bucket) {
            return with_no_store(
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(OrderResponse {
                        state: "error".into(),
                        order_id: None,
                        payment_url: None,
                        item: None,
                        detail: Some("Слишком много попыток. Попробуйте позже.".into()),
                    }),
                )
                    .into_response(),
            );
        }
    }
    let authed_uid = resolve_optional_user(&state, &headers)
        .await
        .map(|u| u.vectra_user_id);

    match fulfill_digiseller_code(&state, &req.unique_code, authed_uid).await {
        Ok((order_id, item)) => with_no_store(
            (
                StatusCode::OK,
                Json(OrderResponse {
                    state: "paid".into(),
                    order_id: Some(order_id),
                    payment_url: None,
                    item: Some(item),
                    detail: None,
                }),
            )
                .into_response(),
        ),
        Err((status, msg)) => with_no_store(
            (
                status,
                Json(OrderResponse {
                    state: "error".into(),
                    order_id: None,
                    payment_url: None,
                    item: None,
                    detail: Some(msg),
                }),
            )
                .into_response(),
        ),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct SyncProductsRequest {
    #[serde(default)]
    pub category_id: Option<i64>,
}

/// Admin helper: publish AI Exit Guard Static ISP Proxy SKUs (1m, 3m, 6m) onto Digiseller in one call.
pub async fn admin_sync_products(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<SyncProductsRequest>>,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let Some(ref digi) = state.digiseller else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "digiseller is not configured"})),
        );
    };
    if !digi.has_api_key() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "DIGISELLER_API_KEY is not configured"})),
        );
    }

    let category_id = payload.and_then(|p| p.category_id).unwrap_or(11484);
    let deliver_url = digiseller_deliver_url(&state.cfg);
    let skus = [
        (
            "AI Exit Guard · Чистый прокси 1 мес (Claude / ChatGPT / Cursor)",
            "Персональный статический ISP IPv4 без блокировок. Выберите нужную страну при оформлении или активируйте код прямо в приложении AI Exit Guard.",
            state.cfg.proxy_price_1m_rub,
        ),
        (
            "AI Exit Guard · Чистый прокси 3 мес (Claude / ChatGPT / Cursor)",
            "Персональный статический ISP IPv4 на 3 месяца с автоактивацией в AI Exit Guard.",
            state.cfg.proxy_price_3m_rub,
        ),
        (
            "AI Exit Guard · Чистый прокси 6 мес (Claude / ChatGPT / Cursor)",
            "Персональный статический ISP IPv4 на 6 месяцев с автоактивацией в AI Exit Guard.",
            state.cfg.proxy_price_6m_rub,
        ),
    ];

    let mut created = Vec::new();
    for (name, desc, price_rub) in skus {
        match digi
            .create_uniquefixed_product(name, desc, price_rub, &deliver_url, category_id)
            .await
        {
            Ok(res) => created.push(json!({"name": name, "price_rub": price_rub, "response": res})),
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({"error": e.to_string(), "created": created})),
                );
            }
        }
    }
    (
        StatusCode::CREATED,
        Json(json!({"ok": true, "deliver_url": deliver_url, "created": created})),
    )
}

fn render_delivered_html(unique_code: &str, item: &StorePurchased) -> String {
    let proxy_line = esc_html(item.proxy_line.as_deref().unwrap_or(""));
    let country = esc_html(item.country.as_deref().unwrap_or(""));
    let expires = esc_html(item.expires_at.as_deref().unwrap_or(""));
    let code_esc = esc_html(unique_code.trim());
    format!(
        r#"<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · Выдано</title>
<style>
body{{margin:0;min-height:100vh;background:#0b0e14;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;justify-content:center;align-items:center;padding:20px}}
.card{{max-width:480px;width:100%;background:#131823;border:1px solid rgba(255,255,255,.09);border-radius:18px;padding:24px}}
.box{{background:#0f141e;border:1px solid rgba(255,255,255,.08);border-radius:12px;padding:12px;margin-top:10px;font-family:ui-monospace,Menlo,monospace;font-size:13px;word-break:break-all}}
.muted{{color:#94a3b8;font-size:13px;line-height:1.45}}
</style>
</head>
<body>
<div class="card">
  <div style="color:#86efac;font-size:12px;font-weight:700;text-transform:uppercase">Оплачено и выдано 24/7</div>
  <h2 style="margin:6px 0 6px">{title}</h2>
  <p class="muted">Локация: {country} · Действует до: {expires}</p>
  <div class="box">{proxy_line}</div>
  <p class="muted" style="margin-top:14px">Чтобы подключить прокси в 1 клик в <strong>AI Exit Guard</strong>, откройте <em>Магазин → Мои покупки → Активировать код Plati / Digiseller</em> и введите:</p>
  <div class="box" style="color:#67e8f9;font-weight:700;text-align:center">{code_esc}</div>
</div>
</body>
</html>"#,
        title = esc_html(&item.title),
    )
}
