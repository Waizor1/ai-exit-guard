use crate::countries;
use crate::db::{is_expired_iso, GuardOrderRow};
use crate::fulfill::{AppState, NormalizedOrderOptions, StorePurchased};
use crate::payments::{is_valid_payment_url, PaymentMethodInfo};
use crate::pricing::format_rub;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

fn with_sensitive_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

#[derive(Debug, Deserialize)]
pub struct StartPaymentRequest {
    #[serde(default, alias = "method")]
    pub provider: String,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct CheckoutQuery {
    #[serde(default)]
    pub returned: Option<String>,
    #[serde(default)]
    pub failed: Option<String>,
    #[serde(default)]
    pub paid: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CheckoutInfoResponse {
    #[serde(rename = "orderId")]
    pub order_id: String,
    #[serde(rename = "shortCode")]
    pub short_code: String,
    #[serde(rename = "productId")]
    pub product_id: String,
    pub title: String,
    pub subtitle: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(rename = "countryIso2", skip_serializing_if = "Option::is_none")]
    pub country_iso2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub months: Option<u32>,
    #[serde(rename = "amountRub")]
    pub amount_rub: i64,
    pub state: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: String,
    #[serde(rename = "remainingSecs")]
    pub remaining_secs: i64,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    pub methods: Vec<PaymentMethodInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<StorePurchased>,
}

#[derive(Debug, Serialize)]
pub struct StartPaymentResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn sanitize_query_flag(val: Option<String>) -> Option<String> {
    let v = val?;
    let trimmed = v.trim();
    if trimmed.is_empty()
        || trimmed.len() > 16
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(trimmed.to_string())
}

pub async fn checkout_page(
    State(state): State<AppState>,
    Path(order_id): Path<String>,
    Query(q): Query<CheckoutQuery>,
) -> impl IntoResponse {
    // When the branded Vectra Pay checkout origin (`https://pay.vectra-pro.net/guard`) is configured,
    // redirect legacy `/v1/guard/checkout/{id}` links cleanly onto it.
    if let Some(base) = &state.cfg.checkout_public_base_url {
        if order_id.is_empty()
            || order_id.len() > 96
            || !order_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return with_sensitive_headers(
                (StatusCode::BAD_REQUEST, Html(render_not_found_html(&order_id))).into_response(),
            );
        }
        let mut target = format!("{}/{order_id}", base.trim_end_matches('/'));
        let mut qs = Vec::new();
        if let Some(v) = sanitize_query_flag(q.returned) {
            qs.push(format!("returned={v}"));
        }
        if let Some(v) = sanitize_query_flag(q.failed) {
            qs.push(format!("failed={v}"));
        }
        if let Some(v) = sanitize_query_flag(q.paid) {
            qs.push(format!("paid={v}"));
        }
        if !qs.is_empty() {
            target.push('?');
            target.push_str(&qs.join("&"));
        }
        return with_sensitive_headers(Redirect::temporary(&target).into_response());
    }

    let Some(mut order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return with_sensitive_headers(
            (
                StatusCode::NOT_FOUND,
                Html(render_not_found_html(&order_id)),
            )
                .into_response(),
        );
    };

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

    let html = render_checkout_html(&state, &order);
    with_sensitive_headers((StatusCode::OK, Html(html)).into_response())
}

/// JSON checkout state consumed by the flagship React checkout at `https://pay.vectra-pro.net/guard/{orderId}`.
/// For Vectra ID-owned orders, `item` is always omitted from this unauthenticated browser endpoint
/// (the browser displays "Доставлено в AI Exit Guard" while the signed-in desktop app polls `get_order`).
pub async fn checkout_info(
    State(state): State<AppState>,
    _headers: HeaderMap,
    Path(order_id): Path<String>,
) -> impl IntoResponse {
    let Some(mut order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return with_sensitive_headers(
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "order_not_found"})),
            )
                .into_response(),
        );
    };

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

    let (title, subtitle) = describe_order(&order);
    let opts: NormalizedOrderOptions =
        serde_json::from_str(&order.options_json).unwrap_or_default();
    let country_ru = opts.country_iso2.as_deref().map(countries::display_ru);
    let remaining_secs = chrono::DateTime::parse_from_rfc3339(&order.expires_at)
        .map(|dt| (dt.with_timezone(&Utc) - Utc::now()).num_seconds().max(0))
        .unwrap_or(0);
    let short_code = order
        .order_id
        .strip_prefix("ord_")
        .unwrap_or(&order.order_id)
        .chars()
        .take(6)
        .collect::<String>()
        .to_ascii_uppercase();
    let methods = state.payments.enabled_methods_for_amount(order.amount_rub);
    // Never expose decrypted credentials on unauthenticated browser checkout_info for orders
    // created by an authenticated Vectra ID desktop client (desktop polls GET /orders/{id} with Bearer).
    // Guest-created orders keep checkout delivery intact even if the browser later ran /bind-user.
    let item = if order.state == "fulfilled" && order.created_with_auth == 0 {
        state.decrypt_delivered_item(&order).ok().flatten()
    } else {
        None
    };
    // Map internal fulfillment/review states to the public checkout state contract
    // expected by GuardCheckoutApp.tsx (`awaiting_payment` | `paid` | `fulfilled` | `expired` | `failed`).
    let public_state = match order.state.as_str() {
        "paid_pending_fulfillment" | "fulfilling" => "paid".to_string(),
        "needs_review" | "error" => "failed".to_string(),
        other => other.to_string(),
    };

    with_sensitive_headers(
        (
            StatusCode::OK,
            Json(
                serde_json::to_value(CheckoutInfoResponse {
                    order_id: order.order_id,
                    short_code,
                    product_id: order.product_id,
                    title,
                    subtitle,
                    country: country_ru,
                    country_iso2: opts.country_iso2,
                    months: opts.months,
                    amount_rub: order.amount_rub,
                    state: public_state,
                    expires_at: order.expires_at,
                    remaining_secs,
                    dry_run: state.cfg.dry_run,
                    methods,
                    item,
                })
                .unwrap_or_default(),
            ),
        )
            .into_response(),
    )
}

pub async fn start_payment(
    State(state): State<AppState>,
    Path(order_id): Path<String>,
    Json(req): Json<StartPaymentRequest>,
) -> impl IntoResponse {
    let Some(order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(StartPaymentResponse {
                ok: false,
                payment_url: None,
                error: Some("Заказ не найден.".into()),
            }),
        );
    };

    if order.state != "awaiting_payment" {
        return (
            StatusCode::CONFLICT,
            Json(StartPaymentResponse {
                ok: false,
                payment_url: None,
                error: Some("Этот заказ уже оплачен или истёк.".into()),
            }),
        );
    }

    if is_expired_iso(&order.expires_at) {
        let expired_now = state
            .db
            .mark_order_expired(&order.order_id)
            .await
            .unwrap_or(false);
        if !expired_now {
            if let Ok(Some(fresh)) = state.db.get_guard_order(&order.order_id).await {
                if fresh.state != "expired" {
                    return (
                        StatusCode::CONFLICT,
                        Json(StartPaymentResponse {
                            ok: false,
                            payment_url: None,
                            error: Some("Этот заказ уже оплачен или истёк.".into()),
                        }),
                    );
                }
            }
        }
        return (
            StatusCode::GONE,
            Json(StartPaymentResponse {
                ok: false,
                payment_url: None,
                error: Some("Время оплаты истекло. Создайте новый заказ в приложении.".into()),
            }),
        );
    }

    // Dry-run instant demo payment completion (ONLY when GUARD_DRY_RUN=true).
    if state.cfg.dry_run && req.provider == "dry_run" {
        let _ = state.db.mark_order_paid(&order.order_id).await;
        let _ = state.fulfill_order(&order.order_id).await;
        let done_url = format!("{}?paid=1", state.cfg.checkout_url(&order.order_id));
        return (
            StatusCode::OK,
            Json(StartPaymentResponse {
                ok: true,
                payment_url: Some(done_url),
                error: None,
            }),
        );
    }

    // Reuse existing active payment URL whenever the already-attached provider is part of the
    // failover chain for the requested method (prevents duplicate provider sessions after failover).
    let chain = state
        .payments
        .provider_chain_for_method(&req.provider, order.amount_rub);
    if let Some(existing_provider) = order.payment_provider.as_deref() {
        if chain.contains(&existing_provider) {
            if let Some(existing_url) = order.provider_payment_url.as_deref() {
                if is_valid_payment_url(existing_url, state.cfg.dry_run) {
                    return (
                        StatusCode::OK,
                        Json(StartPaymentResponse {
                            ok: true,
                            payment_url: Some(existing_url.to_string()),
                            error: None,
                        }),
                    );
                }
            }
        }
    }

    let base_checkout = state.cfg.checkout_url(&order.order_id);
    let return_url = format!("{base_checkout}?returned=1");
    let fail_url = format!("{base_checkout}?failed=1");

    match state
        .payments
        .create_payment_with_failover(
            &req.provider,
            &order.order_id,
            order.amount_rub,
            &return_url,
            &fail_url,
            req.email.as_deref(),
        )
        .await
    {
        Ok(created) => {
            if !is_valid_payment_url(&created.payment_url, state.cfg.dry_run) {
                warn!(
                    order_id = %order.order_id,
                    provider = %created.provider,
                    "refusing to store or redirect to invalid payment_url scheme"
                );
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(StartPaymentResponse {
                        ok: false,
                        payment_url: None,
                        error: Some(
                            "Платёжный шлюз вернул некорректную ссылку. Попробуйте другой способ оплаты."
                                .into(),
                        ),
                    }),
                );
            }
            match state
                .db
                .attach_payment_session(
                    &order.order_id,
                    &created.provider,
                    &created.provider_payment_id,
                    &created.payment_url,
                    req.email.as_deref(),
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    warn!(
                        order_id = %order.order_id,
                        provider = %created.provider,
                        "attach_payment_session updated 0 rows (order state changed concurrently)"
                    );
                    return (
                        StatusCode::CONFLICT,
                        Json(StartPaymentResponse {
                            ok: false,
                            payment_url: None,
                            error: Some("Этот заказ уже оплачен или истёк.".into()),
                        }),
                    );
                }
                Err(e) => {
                    warn!(order_id = %order.order_id, error = %e, "failed to save payment session");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(StartPaymentResponse {
                            ok: false,
                            payment_url: None,
                            error: Some("Не удалось сохранить платёжную сессию. Попробуйте ещё раз.".into()),
                        }),
                    );
                }
            }
            info!(
                order_id = %order.order_id,
                provider = %created.provider,
                amount_rub = order.amount_rub,
                "created payment session"
            );
            (
                StatusCode::OK,
                Json(StartPaymentResponse {
                    ok: true,
                    payment_url: Some(created.payment_url),
                    error: None,
                }),
            )
        }
        Err(e) => {
            warn!(order_id = %order.order_id, provider = %req.provider, error = %e, "payment creation failed");
            (
                StatusCode::BAD_GATEWAY,
                Json(StartPaymentResponse {
                    ok: false,
                    payment_url: None,
                    error: Some("Платёжный шлюз временно недоступен. Попробуйте другой способ оплаты.".into()),
                }),
            )
        }
    }
}

fn describe_order(order: &GuardOrderRow) -> (String, String) {
    let opts: NormalizedOrderOptions =
        serde_json::from_str(&order.options_json).unwrap_or_default();
    match order.product_id.as_str() {
        "proxy" => {
            let cc = opts.country_iso2.as_deref().unwrap_or("NL");
            let ru = countries::display_ru(cc);
            let m = opts.months.unwrap_or(1);
            let m_word = match m {
                1 => "1 месяц",
                3 => "3 месяца",
                6 => "6 месяцев",
                _ => "месяцев",
            };
            (
                format!("Чистый прокси · {ru}"),
                format!("Статический ISP IPv4 · {m_word} · автоподключение в Guard"),
            )
        }
        "proxy_renew" => {
            let cc = opts.country_iso2.as_deref().unwrap_or("NL");
            let ru = countries::display_ru(cc);
            let m = opts.months.unwrap_or(1);
            let m_word = match m {
                1 => "1 месяц",
                3 => "3 месяца",
                6 => "6 месяцев",
                _ => "месяцев",
            };
            (
                format!("Продление прокси · {ru}"),
                format!("Продление текущего IP · +{m_word} · настройки не меняются"),
            )
        }
        "vectra_card" => {
            let amt = opts.amount_usd.unwrap_or(20);
            (
                format!("Карта Vectra Pay · ${amt}"),
                "Пополняемая 3DS-карта + Billing Address (US)".to_string(),
            )
        }
        "vectra_card_topup" => {
            let amt = opts.amount_usd.unwrap_or(20);
            (
                format!("Пополнение карты Vectra Pay · +${amt}"),
                "Мгновенное зачисление на вашу виртуальную карту".to_string(),
            )
        }
        "claude_account" => {
            if opts.with_proxy {
                (
                    "Аккаунт Claude (KYC) + личный IP".to_string(),
                    "Паспортный KYC + выделенный IP на 1 месяц".to_string(),
                )
            } else {
                (
                    "Аккаунт Claude (KYC)".to_string(),
                    "Паспортный KYC · доступ к родной почте".to_string(),
                )
            }
        }
        _ => ("Цифровой заказ Vectra".to_string(), String::new()),
    }
}

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn render_not_found_html(order_id: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Заказ не найден · Vectra</title>
<style>body{{margin:0;background:#0b0e14;color:#e6edf7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:grid;place-items:center;min-height:100vh;padding:20px}}
.card{{max-width:420px;width:100%;background:#131823;border:1px solid rgba(255,255,255,.08);border-radius:18px;padding:24px;text-align:center}}</style></head>
<body><div class="card"><h2>Заказ не найден</h2><p style="color:#94a3b8;font-size:14px">Идентификатор <code>{}</code> не существует или был удалён.</p></div></body></html>"#,
        esc_html(order_id)
    )
}

fn render_checkout_html(state: &AppState, order: &GuardOrderRow) -> String {
    let (title, subtitle) = describe_order(order);
    let price_str = format_rub(order.amount_rub);
    let methods = state.payments.enabled_methods_for_amount(order.amount_rub);

    let mut method_buttons = String::new();
    for m in &methods {
        let badge = if m.badge.is_empty() {
            String::new()
        } else {
            format!(r#"<span class="badge">{}</span>"#, esc_html(m.badge))
        };
        method_buttons.push_str(&format!(
            r#"<button class="method-btn" data-provider="{id}" onclick="startPay('{id}')">
  <div class="method-head"><strong>{title}</strong>{badge}</div>
  <div class="method-sub">{sub}</div>
</button>"#,
            id = m.id,
            title = esc_html(m.title),
            badge = badge,
            sub = esc_html(m.subtitle),
        ));
    }
    if state.cfg.dry_run {
        method_buttons.push_str(
            r#"<button class="method-btn dry" data-provider="dry_run" onclick="startPay('dry_run')">
  <div class="method-head"><strong>Тестовая оплата (DRY-RUN)</strong><span class="badge">DEV</span></div>
  <div class="method-sub">Мгновенная имитация оплаты без списания денег</div>
</button>"#,
        );
    }

    let order_id_esc = esc_html(&order.order_id);
    let state_esc = esc_html(&order.state);

    format!(
        r#"<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title_esc} · Оплата Vectra</title>
<style>
:root {{
  --bg:#0b0e14; --card:#131823; --card2:#182030; --border:rgba(255,255,255,.09);
  --text:#f1f5f9; --muted:#94a3b8; --accent:#3b82f6; --ok:#22c55e; --warn:#f59e0b;
}}
* {{ box-sizing:border-box; }}
body {{
  margin:0; min-height:100vh; background:radial-gradient(ellipse 80% 40% at 50% -10%, rgba(59,130,246,.16), transparent 70%), var(--bg);
  color:var(--text); font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  display:flex; justify-content:center; align-items:flex-start; padding:28px 16px;
}}
.wrap {{ width:100%; max-width:460px; display:flex; flex-direction:column; gap:14px; }}
.brand {{ display:flex; align-items:center; justify-content:space-between; padding:0 4px; }}
.brand-title {{ font-weight:700; font-size:15px; letter-spacing:-.01em; }}
.brand-id {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:var(--muted); }}
.card {{ background:var(--card); border:1px solid var(--border); border-radius:18px; padding:20px; }}
.order-title {{ font-size:20px; font-weight:700; margin:0 0 6px; }}
.order-sub {{ font-size:13.5px; color:var(--muted); margin:0 0 16px; line-height:1.4; }}
.price-row {{ display:flex; justify-content:space-between; align-items:baseline; padding-top:14px; border-top:1px solid var(--border); }}
.price-label {{ color:var(--muted); font-size:13px; }}
.price-val {{ font-size:26px; font-weight:800; font-variant-numeric:tabular-nums; }}
.section-label {{ font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); margin:0 0 10px; }}
.methods {{ display:flex; flex-direction:column; gap:10px; }}
.method-btn {{
  width:100%; text-align:left; background:var(--card2); border:1px solid var(--border); border-radius:14px;
  padding:14px 16px; color:var(--text); cursor:pointer; transition:border-color .15s, transform .1s, background .15s;
}}
.method-btn:hover {{ border-color:rgba(96,165,250,.55); background:#1c2638; }}
.method-btn:active {{ transform:scale(.99); }}
.method-btn:disabled {{ opacity:.55; cursor:wait; }}
.method-head {{ display:flex; align-items:center; justify-content:space-between; gap:8px; font-size:15px; }}
.method-sub {{ font-size:12.5px; color:var(--muted); margin-top:4px; }}
.badge {{ font-size:11px; font-weight:600; background:rgba(59,130,246,.2); color:#93c5fd; padding:2px 8px; border-radius:999px; }}
.email-input {{
  width:100%; background:#0f141e; border:1px solid var(--border); border-radius:12px;
  color:var(--text); padding:11px 13px; font-size:14px; margin-bottom:14px; outline:none;
}}
.email-input:focus {{ border-color:var(--accent); }}
.status-box {{ font-size:13.5px; color:var(--muted); line-height:1.45; }}
.status-box.ok {{ color:#86efac; }}
.status-box.err {{ color:#fca5a5; }}
.cred-row {{
  display:flex; align-items:center; justify-content:space-between; gap:10px;
  background:#0f141e; border:1px solid var(--border); border-radius:12px; padding:11px 12px; margin-top:8px;
}}
.cred-label {{ font-size:11px; color:var(--muted); margin-bottom:2px; }}
.cred-val {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12.5px; word-break:break-all; }}
.copy-btn {{
  flex-shrink:0; background:rgba(59,130,246,.2); color:#bfdbfe; border:1px solid rgba(59,130,246,.35);
  border-radius:8px; padding:6px 10px; font-size:12px; font-weight:600; cursor:pointer;
}}
.hidden {{ display:none; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">
    <span class="brand-title">Vectra · AI Exit Guard</span>
    <span class="brand-id">{order_id_esc}</span>
  </div>

  <div class="card">
    <h1 class="order-title">{title_esc}</h1>
    <p class="order-sub">{sub_esc}</p>
    <div class="price-row">
      <span class="price-label">К оплате</span>
      <span class="price-val">{price_esc}</span>
    </div>
  </div>

  <div id="pay-panel" class="card {pay_hidden}">
    <div class="section-label">Email для чека (необязательно)</div>
    <input id="email" class="email-input" type="email" placeholder="you@example.com" autocomplete="email">
    <div class="section-label">Выберите способ оплаты</div>
    <div class="methods">{method_buttons}</div>
    <p id="err-msg" class="status-box err hidden" style="margin-top:12px"></p>
  </div>

  <div id="pending-panel" class="card {pending_hidden}">
    <div class="section-label">Статус заказа</div>
    <p class="status-box">Ожидаем подтверждения оплаты и выдаём заказ… Это обычно занимает 5–15 секунд. Можно вернуться в AI Exit Guard — товар появится автоматически.</p>
  </div>

  <div id="done-panel" class="card hidden">
    <div class="section-label" style="color:#86efac">Оплачено и выдано</div>
    <p class="status-box ok" style="margin:0 0 10px">Товар автоматически передан в AI Exit Guard. Также вы можете скопировать данные здесь:</p>
    <div id="creds-host"></div>
  </div>
</div>

<script>
const ORDER_ID = "{order_id_esc}";
const INITIAL_STATE = "{state_esc}";

async function startPay(provider) {{
  const errEl = document.getElementById('err-msg');
  errEl.classList.add('hidden');
  document.querySelectorAll('.method-btn').forEach(b => b.disabled = true);
  try {{
    const email = (document.getElementById('email')?.value || '').trim();
    const res = await fetch('/v1/guard/checkout/' + ORDER_ID + '/pay', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ provider, email: email || null }})
    }});
    const data = await res.json();
    if (!res.ok || !data.ok || !data.payment_url) {{
      throw new Error(data.error || 'Не удалось создать платёж.');
    }}
    window.location.href = data.payment_url;
  }} catch (e) {{
    errEl.textContent = e.message || String(e);
    errEl.classList.remove('hidden');
    document.querySelectorAll('.method-btn').forEach(b => b.disabled = false);
  }}
}}

function addCred(host, label, value) {{
  if (!value) return;
  const row = document.createElement('div');
  row.className = 'cred-row';
  const left = document.createElement('div');
  left.style.minWidth = '0';
  const l = document.createElement('div');
  l.className = 'cred-label';
  l.textContent = label;
  const v = document.createElement('div');
  v.className = 'cred-val';
  v.textContent = value;
  left.append(l, v);
  const btn = document.createElement('button');
  btn.className = 'copy-btn';
  btn.textContent = 'Копировать';
  btn.onclick = async () => {{
    await navigator.clipboard.writeText(value);
    btn.textContent = 'Скопировано';
    setTimeout(() => btn.textContent = 'Копировать', 1500);
  }};
  row.append(left, btn);
  host.appendChild(row);
}}

async function pollStatus() {{
  try {{
    const res = await fetch('/v1/guard/checkout/' + ORDER_ID + '/info', {{ headers: {{ 'Accept': 'application/json' }} }});
    const data = await res.json();
    if (data.state === 'fulfilled') {{
      document.getElementById('pay-panel').classList.add('hidden');
      document.getElementById('pending-panel').classList.add('hidden');
      document.getElementById('done-panel').classList.remove('hidden');
      const host = document.getElementById('creds-host');
      host.innerHTML = '';
      if (data.item) {{
        const it = data.item;
        addCred(host, 'Строка прокси', it.proxyLine);
        addCred(host, 'Номер карты', it.cardNumber);
        addCred(host, 'Срок / CVC', it.cardExp ? (it.cardExp + (it.cardCvc ? ' · ' + it.cardCvc : '')) : '');
        addCred(host, 'Billing Address', it.billingAddress);
        addCred(host, 'Почта / Логин', it.accountEmail);
        addCred(host, 'Пароль', it.accountPass);
      }} else {{
        const note = document.createElement('p');
        note.className = 'status-box ok';
        note.textContent = 'Доставлено в AI Exit Guard.';
        host.appendChild(note);
      }}
      return;
    }}
    if (data.state === 'expired' || data.state === 'failed' || data.state === 'needs_review' || data.state === 'error') {{
      document.getElementById('pay-panel').classList.add('hidden');
      document.getElementById('pending-panel').classList.remove('hidden');
      document.querySelector('#pending-panel .status-box').textContent = data.state === 'expired' ? 'Время оплаты истекло.' : 'Заказ закрыт.';
      return;
    }}
  }} catch (_) {{}}
  setTimeout(pollStatus, 3000);
}}

if (INITIAL_STATE !== 'awaiting_payment' || window.location.search.includes('returned=1') || window.location.search.includes('paid=1')) {{
  if (INITIAL_STATE === 'paid_pending_fulfillment' || INITIAL_STATE === 'fulfilling' || window.location.search.includes('returned=1')) {{
    document.getElementById('pending-panel').classList.remove('hidden');
  }}
  pollStatus();
}}
</script>
</body>
</html>"#,
        title_esc = esc_html(&title),
        sub_esc = esc_html(&subtitle),
        price_esc = esc_html(&price_str),
        pay_hidden = if order.state == "awaiting_payment" {
            ""
        } else {
            "hidden"
        },
        pending_hidden = if matches!(
            order.state.as_str(),
            "paid_pending_fulfillment" | "fulfilling"
        ) {
            ""
        } else {
            "hidden"
        },
    )
}
