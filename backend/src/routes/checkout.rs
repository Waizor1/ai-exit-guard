use crate::countries;
use crate::db::{is_expired_iso, GuardOrderRow};
use crate::fulfill::{AppState, NormalizedOrderOptions};
use crate::pricing::format_rub;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{Html, IntoResponse},
    Json,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

#[derive(Debug, Deserialize)]
pub struct StartPaymentRequest {
    pub provider: String,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct StartPaymentResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn checkout_page(
    State(state): State<AppState>,
    Path(order_id): Path<String>,
) -> impl IntoResponse {
    let Some(mut order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Html(render_not_found_html(&order_id)),
        );
    };

    if order.state == "awaiting_payment" && order.provider_payment_id.is_some() {
        if let Ok(updated) = state.poll_payment_and_maybe_fulfill(&order).await {
            order = updated;
        }
    }

    if order.state == "awaiting_payment" && is_expired_iso(&order.expires_at) {
        let _ = state.db.mark_order_expired(&order.order_id).await;
        order.state = "expired".to_string();
    }

    let html = render_checkout_html(&state, &order);
    (StatusCode::OK, Html(html))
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
        let _ = state.db.mark_order_expired(&order.order_id).await;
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
        let done_url = format!(
            "{}/v1/guard/checkout/{}?paid=1",
            state.cfg.public_base_url, order.order_id
        );
        return (
            StatusCode::OK,
            Json(StartPaymentResponse {
                ok: true,
                payment_url: Some(done_url),
                error: None,
            }),
        );
    }

    // Reuse existing active payment URL if the user clicked the same provider twice.
    if order.payment_provider.as_deref() == Some(req.provider.as_str()) {
        if let Some(existing_url) = order.provider_payment_url.as_deref() {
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

    let return_url = format!(
        "{}/v1/guard/checkout/{}?returned=1",
        state.cfg.public_base_url, order.order_id
    );
    let fail_url = format!(
        "{}/v1/guard/checkout/{}?failed=1",
        state.cfg.public_base_url, order.order_id
    );

    match state
        .payments
        .create_payment(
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
            if let Err(e) = state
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
                warn!(order_id = %order.order_id, error = %e, "failed to save payment session");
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
        serde_json::from_str(&order.options_json).unwrap_or(NormalizedOrderOptions {
            country_iso2: None,
            months: None,
            amount_usd: None,
            with_proxy: false,
            preferred_supplier: None,
        });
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
        "vectra_card" => {
            let amt = opts.amount_usd.unwrap_or(20);
            (
                format!("Карта Vectra Pay · ${amt}"),
                "Предоплаченная Visa + готовый Billing Address (US)".to_string(),
            )
        }
        "claude_account" => {
            if opts.with_proxy {
                (
                    "Аккаунт Claude + личный IP".to_string(),
                    "Верифицированный аккаунт + выделенный IP на 1 месяц".to_string(),
                )
            } else {
                (
                    "Аккаунт Claude".to_string(),
                    "Верифицированный аккаунт с доступом к почте".to_string(),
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
    const res = await fetch('/v1/guard/orders/' + ORDER_ID, {{ headers: {{ 'Accept': 'application/json' }} }});
    const data = await res.json();
    if (data.state === 'paid' && data.item) {{
      document.getElementById('pay-panel').classList.add('hidden');
      document.getElementById('pending-panel').classList.add('hidden');
      document.getElementById('done-panel').classList.remove('hidden');
      const host = document.getElementById('creds-host');
      host.innerHTML = '';
      const it = data.item;
      addCred(host, 'Строка прокси', it.proxyLine);
      addCred(host, 'Номер карты', it.cardNumber);
      addCred(host, 'Срок / CVC', it.cardExp ? (it.cardExp + (it.cardCvc ? ' · ' + it.cardCvc : '')) : '');
      addCred(host, 'Billing Address', it.billingAddress);
      addCred(host, 'Почта / Логин', it.accountEmail);
      addCred(host, 'Пароль', it.accountPass);
      return;
    }}
    if (data.state === 'expired' || data.state === 'error') {{
      document.getElementById('pay-panel').classList.add('hidden');
      document.getElementById('pending-panel').classList.remove('hidden');
      document.querySelector('#pending-panel .status-box').textContent = data.detail || 'Заказ закрыт.';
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
