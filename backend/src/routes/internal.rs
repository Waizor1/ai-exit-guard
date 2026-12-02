//! Internal Supplier RPC consumed by Vectra Pay (`store_api` / `store_worker`).
//!
//! Protected by Bearer `GUARD_INTERNAL_TOKEN`. All Proxy-Cheap + CyberYozh supplier logic,
//! 76-country RU/EN/ZH localization, ISP priority, and idempotency live here in Rust so
//! Vectra Pay gets «Чистые прокси» cleanly without duplicating supplier clients in Python.

use crate::countries;
use crate::crypto::{ct_eq, sha256_hex};
use crate::fulfill::AppState;
use crate::suppliers::ProxyCredentials;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Duration;
use tracing::{error, info, warn};

/// Cap synchronous activation polling well below the 45s `TimeoutLayer` so callers receive
/// `"status": "pending"` with a persisted `supplier_order_id` instead of losing a paid order.
const INTERNAL_SYNC_POLL_CAP: Duration = Duration::from_secs(20);

fn check_internal_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if state.cfg.internal_token.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "GUARD_INTERNAL_TOKEN is not configured"})),
        ));
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth.strip_prefix("Bearer ").unwrap_or("");
    if !ct_eq(token, &state.cfg.internal_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        ));
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct InternalCountryEntry {
    pub iso2: String,
    pub name_ru: String,
    pub name_en: String,
    pub name_zh: String,
    pub stock: i64,
    pub supplier: String,
    pub cost_usd_1m: f64,
    pub cost_usd_3m: f64,
    pub months_supported: Vec<u32>,
    pub priority: bool,
}

pub async fn proxy_catalog(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    let mut snap = state.suppliers.snapshot().await;
    if snap.countries.is_empty() && state.suppliers.is_configured() {
        if let Ok(fresh) = state.suppliers.refresh_catalog().await {
            snap = fresh;
        }
    }
    let items: Vec<InternalCountryEntry> = snap
        .countries
        .iter()
        .map(|c| InternalCountryEntry {
            iso2: c.iso2.clone(),
            name_ru: countries::display_ru(&c.iso2),
            name_en: countries::display_en(&c.iso2),
            name_zh: countries::display_zh(&c.iso2),
            stock: c.stock,
            supplier: c.supplier.clone(),
            cost_usd_1m: c.estimated_1m_usd,
            cost_usd_3m: (c.estimated_1m_usd * 3.0 * 100.0).round() / 100.0,
            months_supported: if c.months_supported.contains(&3) {
                vec![1, 3]
            } else {
                vec![1]
            },
            priority: countries::PRIORITY_COUNTRIES.contains(&c.iso2.as_str()),
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "countries": items,
            "updated_at": snap.updated_at.map(|t| t.to_rfc3339())
        })),
    )
}

pub async fn proxy_balance(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    let (pc, cy) = state
        .suppliers
        .total_live_balance_usd()
        .await
        .unwrap_or((None, None));
    let total = pc.unwrap_or(0.0) + cy.unwrap_or(0.0);
    (
        StatusCode::OK,
        Json(json!({
            "balance_usd": total,
            "proxy_cheap_usd": pc,
            "cyberyozh_usd": cy,
            "dry_run": state.cfg.dry_run
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct InternalQuoteRequest {
    pub country: String,
    #[serde(default = "default_one")]
    pub months: u32,
}

fn default_one() -> u32 {
    1
}

pub async fn proxy_quote(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InternalQuoteRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    if !matches!(req.months, 1 | 3 | 6) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_months"})),
        );
    }
    let Some(iso2) = countries::resolve_to_iso2(&req.country) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_country"})),
        );
    };
    let reserved = state
        .db
        .reserved_proxy_usd(state.cfg.claude_account_cost_usd)
        .await
        .unwrap_or(0.0);
    match state
        .suppliers
        .live_quote_and_check_balance(&iso2, req.months, reserved)
        .await
    {
        Ok(q) => (
            StatusCode::OK,
            Json(json!({
                "country": q.country,
                "name_ru": countries::display_ru(&q.country),
                "name_en": countries::display_en(&q.country),
                "name_zh": countries::display_zh(&q.country),
                "months": q.months,
                "cost_usd": q.cost_usd,
                "supplier": q.supplier,
                "isp_label": q.isp_label
            })),
        ),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "out_of_stock", "detail": e.to_string()})),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct InternalCreateOrderRequest {
    pub reference: String,
    pub country: String,
    #[serde(default = "default_one")]
    pub months: u32,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub vectra_user_id: Option<i64>,
}

/// Idempotent proxy fulfillment for Vectra Pay (`reference` = `DigitalOrder.idem_key`).
/// Replaying the same `reference` NEVER double-buys from Proxy-Cheap/CyberYozh!
pub async fn proxy_create_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InternalCreateOrderRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    let reference = req.reference.trim();
    if reference.is_empty() || reference.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_reference"})),
        );
    }
    if !matches!(req.months, 1 | 3 | 6) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_months"})),
        );
    }
    let Some(iso2) = countries::resolve_to_iso2(&req.country) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_country"})),
        );
    };

    let protocol = match req.protocol.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        Some(ref p) if p == "http" => "http",
        _ => "socks5",
    };

    // Atomic idempotency claim on `reference`.
    let inserted = match state
        .db
        .insert_internal_proxy_submitting(
            reference,
            &iso2,
            i64::from(req.months),
            0.0,
            req.vectra_user_id,
            protocol,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            );
        }
    };

    if !inserted {
        // Already submitted earlier — return current state without placing a second supplier order.
        return render_existing_internal_order(&state, reference).await;
    }

    let (created, dry_creds) = match state
        .suppliers
        .place_order(&iso2, req.months, None, protocol, None)
        .await
    {
        Ok(res) => res,
        Err(e) => {
            let msg = e.to_string();
            warn!(reference, error = %msg, "internal Vectra Pay proxy order failed");
            if let Err(db_err) = state
                .db
                .update_internal_proxy_order(reference, "", "", 0.0, "failed", None, Some(&msg))
                .await
            {
                error!(reference, error = %db_err, "failed to record failed internal proxy order in DB");
            }
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "reference": reference,
                    "status": "failed",
                    "error": msg
                })),
            );
        }
    };

    // IMMEDIATELY persist `supplier_order_id` as `pending` BEFORE polling activation so a crash
    // or timeout can NEVER lose track of the paid supplier order!
    if let Err(db_err) = state
        .db
        .update_internal_proxy_order(
            reference,
            &created.supplier,
            &created.supplier_order_id,
            created.total_price_usd,
            "pending",
            None,
            None,
        )
        .await
    {
        error!(
            reference,
            supplier = %created.supplier,
            supplier_order_id = %created.supplier_order_id,
            error = %db_err,
            "CRITICAL: failed to persist supplier_order_id after placing internal proxy order"
        );
        state
            .notify_admin(&format!(
                "🚨 Guard Store: не удалось записать internal proxy order {reference} (supplier={} oid={}): {db_err}",
                created.supplier, created.supplier_order_id
            ))
            .await;
    }

    let maybe_creds = if dry_creds.is_some() {
        dry_creds
    } else {
        match state
            .suppliers
            .wait_for_order_active(
                &created.supplier,
                &created.supplier_order_id,
                &iso2,
                protocol,
                INTERNAL_SYNC_POLL_CAP,
                || async {},
            )
            .await
        {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    reference,
                    supplier_order_id = %created.supplier_order_id,
                    error = %e,
                    "internal proxy activation poll errored; returning pending so caller can poll status"
                );
                None
            }
        }
    };

    let (status, enc) = if let Some(creds) = &maybe_creds {
        match serde_json::to_string(creds).map(|s| state.cipher.encrypt_str(&s)) {
            Ok(Ok(e)) => ("completed", Some(e)),
            Ok(Err(e)) => {
                error!(reference, error = %e, "failed to encrypt internal proxy credentials");
                ("pending", None)
            }
            Err(e) => {
                error!(reference, error = %e, "failed to serialize internal proxy credentials");
                ("pending", None)
            }
        }
    } else {
        ("pending", None)
    };

    if status == "completed" {
        if let Err(db_err) = state
            .db
            .update_internal_proxy_order(
                reference,
                &created.supplier,
                &created.supplier_order_id,
                created.total_price_usd,
                status,
                enc.as_deref(),
                None,
            )
            .await
        {
            error!(
                reference,
                supplier_order_id = %created.supplier_order_id,
                error = %db_err,
                "failed to persist completed internal proxy credentials in DB"
            );
        }
    }

    info!(
        reference,
        supplier = %created.supplier,
        supplier_order_id = %created.supplier_order_id,
        status,
        "processed internal Vectra Pay proxy order"
    );

    (
        StatusCode::OK,
        Json(json!({
            "reference": reference,
            "supplier": created.supplier,
            "supplier_order_id": created.supplier_order_id,
            "cost_usd": created.total_price_usd,
            "status": status,
            "proxy": maybe_creds
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct InternalExtendQuoteRequest {
    pub proxy_id: String,
    #[serde(default = "default_one")]
    pub months: u32,
}

pub async fn proxy_extend_quote(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InternalExtendQuoteRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    if !matches!(req.months, 1 | 3 | 6) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_months"})),
        );
    }
    let proxy_id = req.proxy_id.trim();
    if proxy_id.is_empty()
        || proxy_id.len() > 64
        || !proxy_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_proxy_id"})),
        );
    }
    let reserved = state
        .db
        .reserved_proxy_usd(state.cfg.claude_account_cost_usd)
        .await
        .unwrap_or(0.0);
    match state
        .suppliers
        .live_extend_quote_and_check_balance(proxy_id, req.months, reserved)
        .await
    {
        Ok(q) => (
            StatusCode::OK,
            Json(json!({
                "proxy_id": proxy_id,
                "months": q.months,
                "cost_usd": q.cost_usd,
                "supplier": q.supplier
            })),
        ),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "cannot_extend", "detail": e.to_string()})),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct InternalExtendOrderRequest {
    pub reference: String,
    pub proxy_id: String,
    #[serde(default = "default_one")]
    pub months: u32,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub vectra_user_id: Option<i64>,
}

/// Idempotent proxy period extension for Vectra Pay (`reference` = `DigitalOrder.idem_key`).
/// Replaying the same `reference` NEVER double-extends or double-charges!
pub async fn proxy_extend_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InternalExtendOrderRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    let reference = req.reference.trim();
    if reference.is_empty() || reference.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_reference"})),
        );
    }
    if !matches!(req.months, 1 | 3 | 6) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_months"})),
        );
    }
    let proxy_id = req.proxy_id.trim();
    if proxy_id.is_empty()
        || proxy_id.len() > 64
        || !proxy_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_proxy_id"})),
        );
    }
    let fallback_cc = req
        .country
        .as_deref()
        .and_then(countries::resolve_to_iso2)
        .unwrap_or_else(|| "NL".to_string());

    let inserted = match state
        .db
        .insert_internal_proxy_submitting(
            reference,
            &fallback_cc,
            i64::from(req.months),
            0.0,
            req.vectra_user_id,
            "socks5",
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            );
        }
    };

    if !inserted {
        return render_existing_internal_order(&state, reference).await;
    }

    let (created, direct_expires, dry_creds) = match state
        .suppliers
        .place_extension(proxy_id, req.months, &fallback_cc)
        .await
    {
        Ok(res) => res,
        Err(e) => {
            let msg = e.to_string();
            warn!(reference, proxy_id, error = %msg, "internal Vectra Pay proxy extend failed");
            if let Err(db_err) = state
                .db
                .update_internal_proxy_order(reference, "", "", 0.0, "failed", None, Some(&msg))
                .await
            {
                error!(reference, error = %db_err, "failed to record failed internal proxy extend in DB");
            }
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "reference": reference,
                    "status": "failed",
                    "error": msg
                })),
            );
        }
    };

    // IMMEDIATELY persist `supplier_order_id` BEFORE fetching updated proxy metadata!
    if let Err(db_err) = state
        .db
        .update_internal_proxy_order(
            reference,
            &created.supplier,
            &created.supplier_order_id,
            created.total_price_usd,
            "pending",
            None,
            None,
        )
        .await
    {
        error!(
            reference,
            proxy_id,
            supplier = %created.supplier,
            supplier_order_id = %created.supplier_order_id,
            error = %db_err,
            "CRITICAL: failed to persist supplier_order_id after internal proxy extension"
        );
        state
            .notify_admin(&format!(
                "🚨 Guard Store: не удалось записать internal proxy extend {reference} (proxy={proxy_id} oid={}): {db_err}",
                created.supplier_order_id
            ))
            .await;
    }

    let maybe_creds = if dry_creds.is_some() {
        dry_creds
    } else {
        let mut fetched = match tokio::time::timeout(
            INTERNAL_SYNC_POLL_CAP,
            state
                .suppliers
                .fetch_proxy_by_id(&created.supplier, proxy_id, &fallback_cc),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                warn!(reference, proxy_id, error = %e, "post-extend proxy fetch failed");
                None
            }
            Err(_) => {
                warn!(reference, proxy_id, "post-extend proxy fetch timed out");
                None
            }
        };
        if let (Some(c), Some(exp)) = (fetched.as_mut(), direct_expires) {
            if c.expires_at.is_none() {
                c.expires_at = Some(exp);
            }
        }
        fetched
    };

    let enc = maybe_creds
        .as_ref()
        .and_then(|c| serde_json::to_string(c).ok())
        .and_then(|s| state.cipher.encrypt_str(&s).ok());

    if let Err(db_err) = state
        .db
        .update_internal_proxy_order(
            reference,
            &created.supplier,
            &created.supplier_order_id,
            created.total_price_usd,
            "completed",
            enc.as_deref(),
            None,
        )
        .await
    {
        error!(
            reference,
            proxy_id,
            supplier_order_id = %created.supplier_order_id,
            error = %db_err,
            "failed to mark internal proxy extension completed in DB"
        );
    }

    info!(
        reference,
        proxy_id,
        months = req.months,
        supplier = %created.supplier,
        supplier_order_id = %created.supplier_order_id,
        "extended internal Vectra Pay proxy in place"
    );

    (
        StatusCode::OK,
        Json(json!({
            "reference": reference,
            "supplier": created.supplier,
            "supplier_order_id": created.supplier_order_id,
            "cost_usd": created.total_price_usd,
            "status": "completed",
            "proxy": maybe_creds
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct InternalSwitchProtocolRequest {
    pub proxy_id: String,
    pub protocol: String,
    #[serde(default)]
    pub country: Option<String>,
}

pub async fn proxy_switch_protocol(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InternalSwitchProtocolRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    let proxy_id = req.proxy_id.trim();
    if proxy_id.is_empty()
        || proxy_id.len() > 64
        || !proxy_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_proxy_id"})),
        );
    }
    let target = req.protocol.trim().to_ascii_lowercase();
    if target != "socks5" && target != "http" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_protocol"})),
        );
    }
    let fallback_cc = req
        .country
        .as_deref()
        .and_then(countries::resolve_to_iso2)
        .unwrap_or_else(|| "NL".to_string());
    match state
        .suppliers
        .switch_proxy_protocol(proxy_id, &target, &fallback_cc)
        .await
    {
        Ok(creds) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "protocol": target,
                "proxy": creds
            })),
        ),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "protocol_switch_failed", "detail": e.to_string()})),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct ApproveGuardAuthRequest {
    pub session_id: String,
    pub vectra_user_id: i64,
    #[serde(default)]
    pub display_name: String,
}

/// Called by `bloobcat_store_api` after validating the user's real Vectra ID JWT on `pay.vectra-pro.net/guard/auth`.
pub async fn approve_guard_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApproveGuardAuthRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    let sid = req.session_id.trim();
    if sid.is_empty() || req.vectra_user_id <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_auth_payload"})),
        );
    }
    let name = if req.display_name.trim().is_empty() {
        format!("Vectra #{}", req.vectra_user_id)
    } else {
        req.display_name.trim().to_string()
    };
    match state
        .db
        .approve_auth_session(sid, req.vectra_user_id, &name)
        .await
    {
        Ok(true) => {
            let sid_prefix = &sha256_hex(sid)[..8];
            info!(
                session_id_hash = sid_prefix,
                vectra_user_id = req.vectra_user_id,
                "approved Guard Vectra ID device-link session"
            );
            (StatusCode::OK, Json(json!({"ok": true})))
        }
        Ok(false) => (
            StatusCode::GONE,
            Json(json!({"error": "session_expired_or_used"})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct BindOrderUserRequest {
    pub vectra_user_id: i64,
}

pub async fn bind_order_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
    Json(req): Json<BindOrderUserRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    if req.vectra_user_id <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_user_id"})),
        );
    }
    match state
        .db
        .bind_order_to_user(&order_id, req.vectra_user_id)
        .await
    {
        Ok(bound) => (StatusCode::OK, Json(json!({"ok": true, "bound": bound}))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

pub async fn proxy_get_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_or_ref): Path<String>,
) -> impl IntoResponse {
    if let Err(resp) = check_internal_auth(&state, &headers) {
        return resp;
    }
    render_existing_internal_order(&state, &id_or_ref).await
}

async fn render_existing_internal_order(
    state: &AppState,
    id_or_ref: &str,
) -> (StatusCode, Json<serde_json::Value>) {
    let Some(mut row) = state
        .db
        .find_internal_proxy_by_supplier_oid(id_or_ref)
        .await
        .ok()
        .flatten()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "order_not_found"})),
        );
    };

    // If still pending at supplier, poll live once to see if ACTIVE now.
    if row.status == "pending" && !row.supplier_order_id.is_empty() {
        if let Ok(Some(creds)) = state
            .suppliers
            .fetch_existing_order_proxy(
                &row.supplier_name,
                &row.supplier_order_id,
                &row.country,
                &row.protocol,
            )
            .await
        {
            match serde_json::to_string(&creds).map(|s| state.cipher.encrypt_str(&s)) {
                Ok(Ok(enc)) => {
                    if let Err(db_err) = state
                        .db
                        .update_internal_proxy_order(
                            &row.reference,
                            &row.supplier_name,
                            &row.supplier_order_id,
                            row.cost_usd,
                            "completed",
                            Some(&enc),
                            None,
                        )
                        .await
                    {
                        error!(
                            reference = %row.reference,
                            error = %db_err,
                            "failed to persist completed internal proxy order during poll"
                        );
                    } else {
                        row.status = "completed".to_string();
                        row.payload_enc = Some(enc);
                    }
                }
                Ok(Err(e)) => {
                    error!(reference = %row.reference, error = %e, "failed to encrypt polled internal proxy credentials");
                }
                Err(e) => {
                    error!(reference = %row.reference, error = %e, "failed to serialize polled internal proxy credentials");
                }
            }
        }
    }

    let creds: Option<ProxyCredentials> = row
        .payload_enc
        .as_deref()
        .and_then(|enc| state.cipher.decrypt_str(enc).ok())
        .and_then(|s| serde_json::from_str(&s).ok());

    (
        StatusCode::OK,
        Json(json!({
            "reference": row.reference,
            "supplier": row.supplier_name,
            "supplier_order_id": row.supplier_order_id,
            "country": row.country,
            "months": row.months,
            "cost_usd": row.cost_usd,
            "status": row.status,
            "proxy": creds,
            "error": row.error_detail
        })),
    )
}
