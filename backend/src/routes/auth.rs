//! Vectra ID device-link authentication & cross-device purchase recovery for AI Exit Guard.
//!
//! Flow:
//! 1. Desktop app calls `POST /v1/guard/auth/start` -> opens `https://pay.vectra-pro.net/guard/auth?session=<id>`.
//! 2. Browser signs in via standard Vectra ID (Telegram / Email / Google) and hits
//!    `POST /api/store/guard-auth/approve` on `bloobcat_store_api`.
//! 3. `bloobcat_store_api` verifies the real Vectra JWT and calls `POST /internal/v1/auth/approve`
//!    here over the private Docker bridge with `GUARD_INTERNAL_TOKEN`.
//! 4. Desktop app polls `GET /v1/guard/auth/poll/{session_id}` and receives a long-lived `grd_*`
//!    bearer token (stored hashed in SQLite).
//! 5. With `Authorization: Bearer grd_*`:
//!    - `GET /v1/guard/me` returns profile (`vectraUserId`, `displayName`).
//!    - `GET /v1/guard/me/purchases` returns ALL fulfilled Guard Store + Vectra Pay proxy purchases
//!      for this Vectra ID, deduplicated by `supplier_proxy_id` (latest expiry/protocol wins!).
//!    - `POST /v1/guard/me/claim` adopts prior guest `orderIds` from this device into Vectra ID.

use crate::countries;
use crate::crypto::{generate_token_id, sha256_hex};
use crate::db::{is_expired_iso, GuardUserTokenRow};
use crate::fulfill::{format_expiry_short, AppState, StorePurchased};
use crate::ratelimit::client_ip_bucket_with_trusted;
use crate::suppliers::ProxyCredentials;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use tracing::{error, info};

const AUTH_SESSION_TTL_SECS: i64 = 600;

/// Extract & verify optional `Authorization: Bearer grd_*` user token.
pub async fn resolve_optional_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Option<GuardUserTokenRow> {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| s.starts_with("grd_"))?;
    let hash = sha256_hex(raw);
    state.db.resolve_user_token(&hash).await.ok().flatten()
}

/// Shared IDOR check for polling order/card state belonging to a Vectra ID user.
pub async fn is_order_access_allowed(
    state: &AppState,
    headers: &HeaderMap,
    order: &crate::db::GuardOrderRow,
) -> bool {
    let Some(owner_uid) = order.vectra_user_id else {
        return true;
    };
    let authed_uid = resolve_optional_user(state, headers)
        .await
        .map(|u| u.vectra_user_id);
    if order.created_with_auth != 0 {
        authed_uid == Some(owner_uid)
    } else {
        authed_uid.is_none() || authed_uid == Some(owner_uid)
    }
}

fn require_bearer_raw(headers: &HeaderMap) -> Option<String> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| s.starts_with("grd_"))
        .map(str::to_string)
}

pub async fn start_auth(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !state.cfg.dry_run {
        let bucket = client_ip_bucket_with_trusted(&headers, &state.cfg.trusted_proxy_ips);
        if !state.auth_rate_limiter.check_and_record(&bucket) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"error": "too_many_requests"})),
            );
        }
    }
    let session_id = generate_token_id("gauth");
    if let Err(e) = state
        .db
        .create_auth_session(&session_id, AUTH_SESSION_TTL_SECS)
        .await
    {
        error!(error = %e, "failed to create Guard auth session");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "internal_error"})),
        );
    }
    let base = state
        .cfg
        .checkout_public_base_url
        .as_deref()
        .unwrap_or("https://pay.vectra-pro.net/guard")
        .trim_end_matches('/');
    let auth_url = format!("{base}/auth?session={session_id}");
    (
        StatusCode::CREATED,
        Json(json!({
            "sessionId": session_id,
            "authUrl": auth_url,
            "expiresInSecs": AUTH_SESSION_TTL_SECS
        })),
    )
}

pub async fn poll_auth(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
) -> impl IntoResponse {
    let Some(sess) = state.db.get_auth_session(&session_id).await.ok().flatten() else {
        return (
            StatusCode::OK,
            Json(json!({"state": "expired", "detail": "Сессия входа не найдена."})),
        );
    };

    // Always enforce expiration FIRST so an expired session (even if previously approved) can NEVER be consumed!
    if is_expired_iso(&sess.expires_at) {
        return (
            StatusCode::OK,
            Json(json!({"state": "expired", "detail": "Время входа истекло. Начните заново."})),
        );
    }

    if sess.status == "consumed" {
        return (
            StatusCode::OK,
            Json(json!({"state": "expired", "detail": "Сессия входа уже использована."})),
        );
    }

    if sess.status == "approved" {
        if let Ok(Some((uid, display_name))) =
            state.db.consume_approved_auth_session(&session_id).await
        {
            let raw_token = format!("{}_{}", generate_token_id("grd"), generate_token_id("k"));
            let token_hash = sha256_hex(&raw_token);
            if let Err(e) = state
                .db
                .create_user_token(&token_hash, uid, &display_name)
                .await
            {
                error!(vectra_user_id = uid, error = %e, "failed to create Guard user token");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"state": "error", "detail": "Не удалось завершить вход. Попробуйте ещё раз."})),
                );
            }
            info!(vectra_user_id = uid, "minted Guard Vectra ID device token");
            return (
                StatusCode::OK,
                Json(json!({
                    "state": "authenticated",
                    "token": raw_token,
                    "vectraUserId": uid,
                    "displayName": display_name
                })),
            );
        }
        return (
            StatusCode::OK,
            Json(json!({"state": "expired", "detail": "Сессия входа истекла или уже использована."})),
        );
    }

    (StatusCode::OK, Json(json!({"state": "pending"})))
}

pub async fn get_me(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let Some(user) = resolve_optional_user(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        );
    };
    (
        StatusCode::OK,
        Json(json!({
            "vectraUserId": user.vectra_user_id,
            "displayName": user.display_name
        })),
    )
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(raw) = require_bearer_raw(&headers) {
        let _ = state.db.revoke_user_token(&sha256_hex(&raw)).await;
    }
    (StatusCode::OK, Json(json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct ClaimOrdersRequest {
    #[serde(rename = "orderIds", default)]
    pub order_ids: Vec<String>,
}

/// Bind guest orders made on this machine before sign-in to the authenticated Vectra ID.
pub async fn claim_orders(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClaimOrdersRequest>,
) -> impl IntoResponse {
    let Some(user) = resolve_optional_user(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        );
    };
    let mut claimed = 0usize;
    for raw_id in req.order_ids.iter().take(100) {
        let oid = raw_id.trim();
        if oid.is_empty() || oid.len() > 96 {
            continue;
        }
        if let Ok(true) = state.db.bind_order_to_user(oid, user.vectra_user_id).await {
            claimed += 1;
        }
    }
    (
        StatusCode::OK,
        Json(json!({"ok": true, "claimed": claimed})),
    )
}

/// Unified recovery list: ALL fulfilled AI Exit Guard orders + Vectra Pay proxy orders
/// belonging to this Vectra ID, deduplicated by `supplier_proxy_id` (newest renewal/protocol wins).
pub async fn list_my_purchases(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(user) = resolve_optional_user(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        );
    };

    let mut items: Vec<StorePurchased> = Vec::new();
    let mut seen_proxy_ids: HashSet<String> = HashSet::new();

    // 1. Direct AI Exit Guard orders (ordered newest fulfilled first so latest renewal wins!)
    if let Ok(rows) = state
        .db
        .list_fulfilled_guard_orders_for_user(user.vectra_user_id)
        .await
    {
        for row in rows {
            if let Some(pid) = row
                .supplier_proxy_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !seen_proxy_ids.insert(pid.to_string()) {
                    continue;
                }
            }
            if let Ok(Some(mut item)) = state.decrypt_delivered_item(&row) {
                if item.order_id.is_none() {
                    item.order_id = Some(row.order_id.clone());
                }
                if item.renewable.is_none() && row.supplier_proxy_id.is_some() {
                    item.renewable = Some(true);
                }
                items.push(item);
            }
        }
    }

    // 2. Proxies bought via Vectra Pay (`pay.vectra-pro.net/store`) linked to the same Vectra ID!
    if let Ok(rows) = state
        .db
        .list_completed_internal_proxies_for_user(user.vectra_user_id)
        .await
    {
        for row in rows {
            let Some(enc) = row.payload_enc.as_deref() else {
                continue;
            };
            let Ok(plain) = state.cipher.decrypt_str(enc) else {
                continue;
            };
            let Ok(creds) = serde_json::from_str::<ProxyCredentials>(&plain) else {
                continue;
            };
            if let Some(pid) = creds
                .supplier_proxy_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !seen_proxy_ids.insert(pid.to_string()) {
                    continue;
                }
            }
            let country_ru = countries::display_ru(&creds.country);
            let expires_short = creds.expires_at.as_deref().map(format_expiry_short);
            items.push(StorePurchased {
                id: format!("vpay_{}", row.reference),
                kind: "proxy".to_string(),
                title: format!("Прокси · {country_ru} (Vectra Pay)"),
                country: Some(country_ru),
                expires_at: expires_short,
                proxy_line: Some(creds.primary_line),
                card_number: None,
                card_exp: None,
                card_cvc: None,
                billing_address: None,
                amount_usd: None,
                account_email: None,
                account_pass: None,
                bind_service: None,
                order_id: None,
                renewable: Some(false),
                reloadable: None,
            });
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "vectraUserId": user.vectra_user_id,
            "displayName": user.display_name,
            "items": items
        })),
    )
}
