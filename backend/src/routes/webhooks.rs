use crate::fulfill::AppState;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde_json::json;
use std::net::IpAddr;
use tracing::{info, warn};

/// Extract client IP from X-Forwarded-For / X-Real-IP (behind trusted Caddy proxy).
fn extract_client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            if let Ok(ip) = first.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = xri.trim().parse::<IpAddr>() {
            return Some(ip);
        }
    }
    None
}

pub async fn antilopay_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let Some(client) = &state.payments.antilopay else {
        return (StatusCode::NOT_FOUND, Json(json!({"status": "disabled"})));
    };

    if let Some(ip) = extract_client_ip(&headers) {
        if !client.is_callback_ip_allowed(ip) {
            warn!(%ip, "rejected Antilopay webhook from unlisted IP");
            return (StatusCode::FORBIDDEN, Json(json!({"status": "forbidden"})));
        }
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
        .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse().ok()));

    let Some(order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        // Return 200 OK if another service's order hits this endpoint so provider stops retrying.
        return (StatusCode::OK, Json(json!({"status": "ignored"})));
    };

    if status == "SUCCESS" {
        if let Some(paid) = orig_amount {
            if paid + 1.0 < order.amount_rub as f64 {
                warn!(order_id, paid, expected = order.amount_rub, "Antilopay underpayment");
                let _ = state
                    .db
                    .mark_order_needs_review(&order_id, "antilopay_underpaid")
                    .await;
                return (StatusCode::OK, Json(json!({"status": "review"})));
            }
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
            .get("amount")
            .or_else(|| data.get("paymentDetails").and_then(|d| d.get("amount")))
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse().ok()));
        if let Some(paid) = amount {
            if paid + 1.0 < order.amount_rub as f64 {
                let _ = state
                    .db
                    .mark_order_needs_review(&order.order_id, "platega_underpaid")
                    .await;
                return (StatusCode::OK, Json(json!({"status": "review"})));
            }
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
