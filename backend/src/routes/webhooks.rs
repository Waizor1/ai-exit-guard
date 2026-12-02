use crate::fulfill::AppState;
use crate::payments::{parse_finite_amount, validate_payment_amount_and_currency};
use crate::ratelimit::extract_client_ip_with_trusted;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde_json::json;
use tracing::{info, warn};

pub async fn antilopay_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let Some(client) = &state.payments.antilopay else {
        return (StatusCode::NOT_FOUND, Json(json!({"status": "disabled"})));
    };

    let ip_allowlist_enforced = state
        .cfg
        .antilopay
        .as_ref()
        .is_some_and(|c| !c.allowed_callback_ips.is_empty());
    match extract_client_ip_with_trusted(&headers, &state.cfg.trusted_proxy_ips) {
        Some(ip) if !client.is_callback_ip_allowed(ip) => {
            warn!(%ip, "rejected Antilopay webhook from unlisted IP");
            return (StatusCode::FORBIDDEN, Json(json!({"status": "forbidden"})));
        }
        Some(_) => {}
        None if ip_allowlist_enforced && !state.cfg.dry_run => {
            warn!("rejected Antilopay webhook with missing client IP while allowlist is enforced");
            return (StatusCode::FORBIDDEN, Json(json!({"status": "forbidden"})));
        }
        None => {}
    }

    let sig = headers
        .get("x-apay-callback")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !client.verify_webhook_signature(&body, sig) {
        warn!("rejected Antilopay webhook with invalid RSA signature");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"status": "invalid_signature"})),
        );
    }

    let Ok(data) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"status": "bad_json"})));
    };
    if let Some(cb_type) = data
        .get("type")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !cb_type.eq_ignore_ascii_case("payment") {
            info!(cb_type, "ignoring non-payment Antilopay webhook");
            return (StatusCode::OK, Json(json!({"status": "ignored"})));
        }
    }
    let order_id = data
        .get("order_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let status = data
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    let orig_amount = data
        .get("original_amount")
        .or_else(|| data.get("amount"))
        .and_then(parse_finite_amount);
    let currency = data.get("currency").and_then(|v| v.as_str());

    let Some(order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        // Return 200 OK if another service's order hits this endpoint so provider stops retrying.
        return (StatusCode::OK, Json(json!({"status": "ignored"})));
    };

    if status == "SUCCESS" {
        if let Err(reason) = validate_payment_amount_and_currency(
            "antilopay",
            order.amount_rub,
            orig_amount,
            currency,
        ) {
            warn!(
                order_id,
                paid = ?orig_amount,
                currency = ?currency,
                expected = order.amount_rub,
                %reason,
                "Antilopay webhook failed amount/currency validation -> needs_review"
            );
            let _ = state.db.mark_order_needs_review(&order_id, &reason).await;
            state
                .notify_admin(&format!(
                    "⚠️ Guard Store: вебхук Antilopay для заказа {order_id} требует проверки ({reason}; сумма={orig_amount:?}, валюта={currency:?}, ожидалось {} RUB)",
                    order.amount_rub
                ))
                .await;
            return (StatusCode::OK, Json(json!({"status": "review"})));
        }
        if state.db.mark_order_paid(&order_id).await.unwrap_or(false) {
            info!(order_id, "Antilopay webhook confirmed payment");
        }
        let st = state.clone();
        tokio::spawn(async move {
            let _ = st.fulfill_order(&order_id).await;
        });
    }

    (StatusCode::OK, Json(json!({"status": "ok"})))
}

pub async fn platega_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let Some(client) = &state.payments.platega else {
        return (StatusCode::NOT_FOUND, Json(json!({"status": "disabled"})));
    };

    let merchant = headers
        .get("x-merchantid")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let secret = headers
        .get("x-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !client.verify_webhook_headers(merchant, secret) {
        warn!("rejected Platega webhook with invalid headers");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"status": "invalid_signature"})),
        );
    }

    let Ok(data) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"status": "bad_json"})));
    };

    let tx_id = data
        .get("id")
        .or_else(|| data.get("transactionId"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let payload_oid = data
        .get("payload")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let status = data
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();

    let order = if !payload_oid.is_empty() {
        state.db.get_guard_order(payload_oid).await.ok().flatten()
    } else {
        None
    };
    let order = match order {
        Some(o) => Some(o),
        None if !tx_id.is_empty() => state
            .db
            .find_guard_order_by_provider_pid("platega", tx_id)
            .await
            .ok()
            .flatten(),
        None => None,
    };

    let Some(order) = order else {
        return (StatusCode::OK, Json(json!({"status": "ignored"})));
    };

    if status == "CONFIRMED" {
        let amount = data
            .get("paymentDetails")
            .and_then(|d| d.get("amount"))
            .or_else(|| data.get("amount"))
            .and_then(parse_finite_amount);
        let currency = data
            .get("paymentDetails")
            .and_then(|d| d.get("currency"))
            .or_else(|| data.get("currency"))
            .and_then(|v| v.as_str());
        if let Err(reason) =
            validate_payment_amount_and_currency("platega", order.amount_rub, amount, currency)
        {
            warn!(
                order_id = %order.order_id,
                paid = ?amount,
                currency = ?currency,
                expected = order.amount_rub,
                %reason,
                "Platega webhook failed amount/currency validation -> needs_review"
            );
            let _ = state
                .db
                .mark_order_needs_review(&order.order_id, &reason)
                .await;
            state
                .notify_admin(&format!(
                    "⚠️ Guard Store: вебхук Platega для заказа {} требует проверки ({reason}; сумма={amount:?}, валюта={currency:?}, ожидалось {} RUB)",
                    order.order_id, order.amount_rub
                ))
                .await;
            return (StatusCode::OK, Json(json!({"status": "review"})));
        }
        let oid = order.order_id.clone();
        if state.db.mark_order_paid(&oid).await.unwrap_or(false) {
            info!(order_id = %oid, "Platega webhook confirmed payment");
        }
        let st = state.clone();
        tokio::spawn(async move {
            let _ = st.fulfill_order(&oid).await;
        });
    }

    (StatusCode::OK, Json(json!({"status": "ok"})))
}

pub async fn rollypay_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let Some(client) = &state.payments.rollypay else {
        return (StatusCode::NOT_FOUND, Json(json!({"status": "disabled"})));
    };

    let ts = headers
        .get("x-timestamp")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get("x-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !client.verify_webhook_signature(ts, &body, sig) {
        warn!("rejected RollyPay webhook with invalid HMAC");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"status": "invalid_signature"})),
        );
    }

    let Ok(data) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"status": "bad_json"})));
    };

    let order_id = data
        .get("order_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let payment_id = data
        .get("payment_id")
        .or_else(|| data.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let status = data
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let order = if !order_id.is_empty() {
        state.db.get_guard_order(&order_id).await.ok().flatten()
    } else {
        None
    };
    let order = match order {
        Some(o) => Some(o),
        None if !payment_id.is_empty() => state
            .db
            .find_guard_order_by_provider_pid("rollypay", payment_id)
            .await
            .ok()
            .flatten(),
        None => None,
    };

    let Some(order) = order else {
        return (StatusCode::OK, Json(json!({"status": "ignored"})));
    };

    if status == "paid" {
        let currency = data
            .get("payment_currency")
            .or_else(|| data.get("currency"))
            .and_then(|v| v.as_str());
        let amount = data
            .get("amount")
            .or_else(|| data.get("paid_amount"))
            .or_else(|| data.get("original_amount"))
            .and_then(parse_finite_amount);
        if let Err(reason) =
            validate_payment_amount_and_currency("rollypay", order.amount_rub, amount, currency)
        {
            warn!(
                order_id = %order.order_id,
                paid = ?amount,
                currency = ?currency,
                expected = order.amount_rub,
                %reason,
                "RollyPay webhook failed amount/currency validation -> needs_review"
            );
            let _ = state
                .db
                .mark_order_needs_review(&order.order_id, &reason)
                .await;
            state
                .notify_admin(&format!(
                    "⚠️ Guard Store: вебхук RollyPay для заказа {} требует проверки ({reason}; сумма={amount:?}, валюта={currency:?}, ожидалось {} RUB)",
                    order.order_id, order.amount_rub
                ))
                .await;
            return (StatusCode::OK, Json(json!({"status": "review"})));
        }
        let oid = order.order_id.clone();
        if state.db.mark_order_paid(&oid).await.unwrap_or(false) {
            info!(order_id = %oid, "RollyPay webhook confirmed payment");
        }
        let st = state.clone();
        tokio::spawn(async move {
            let _ = st.fulfill_order(&oid).await;
        });
    }

    (StatusCode::OK, Json(json!({"status": "ok"})))
}
