use crate::crypto::ct_eq;
use crate::fulfill::AppState;
use crate::suppliers::inventory::{CardInventoryPayload, ClaudeAccountPayload};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;

pub(crate) fn check_admin_auth(state: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if state.cfg.admin_token.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "GUARD_ADMIN_TOKEN is not configured"})),
        ));
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth.strip_prefix("Bearer ").unwrap_or("");
    if !ct_eq(token, &state.cfg.admin_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct AddCardsRequest {
    pub items: Vec<CardInventoryPayload>,
}

#[derive(Debug, Deserialize)]
pub struct AddClaudeAccountsRequest {
    pub items: Vec<ClaudeAccountPayload>,
}

pub async fn add_cards(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddCardsRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let mut added = Vec::new();
    for card in &req.items {
        match state.inventory.add_card(card).await {
            Ok(id) => added.push(id),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string(), "added": added})),
                );
            }
        }
    }
    (
        StatusCode::CREATED,
        Json(json!({"added_count": added.len(), "ids": added})),
    )
}

pub async fn add_claude_accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddClaudeAccountsRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    let mut added = Vec::new();
    for acct in &req.items {
        match state.inventory.add_claude_account(acct).await {
            Ok(id) => added.push(id),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string(), "added": added})),
                );
            }
        }
    }
    (
        StatusCode::CREATED,
        Json(json!({"added_count": added.len(), "ids": added})),
    )
}

pub async fn inventory_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.inventory.summary().await {
        Ok(rows) => (StatusCode::OK, Json(json!({"items": rows}))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

pub async fn list_orders(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.db.list_recent_orders(100).await {
        Ok(mut rows) => {
            // Never expose encrypted payloads or secrets on the list view.
            for r in &mut rows {
                r.delivered_payload_enc = None;
            }
            (StatusCode::OK, Json(json!({"orders": rows})))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

pub async fn retry_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.db.reset_order_for_retry(&order_id).await {
        Ok(true) => {
            let st = state.clone();
            let oid = order_id.clone();
            tokio::spawn(async move {
                let _ = st.fulfill_order(&oid).await;
            });
            (
                StatusCode::ACCEPTED,
                Json(json!({"status": "queued_for_retry", "order_id": order_id})),
            )
        }
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "order is not eligible for retry"})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

pub async fn list_diagnostics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.db.list_recent_diagnostics(50).await {
        Ok(rows) => (StatusCode::OK, Json(json!({"reports": rows}))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

pub async fn get_diagnostic(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(report_id): Path<String>,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }
    match state.db.get_diagnostic_report(&report_id).await {
        Ok(Some(row)) => {
            let parsed_report: serde_json::Value =
                serde_json::from_str(&row.payload_json).unwrap_or(json!({}));
            let findings: serde_json::Value =
                serde_json::from_str(&row.findings_json).unwrap_or(json!([]));
            (
                StatusCode::OK,
                Json(json!({
                    "report_id": row.report_id,
                    "platform": row.platform,
                    "app_version": row.app_version,
                    "user_note": row.user_note,
                    "contact": row.contact,
                    "findings": findings,
                    "payload_bytes": row.payload_bytes,
                    "telegram_sent": row.telegram_sent == 1,
                    "created_at": row.created_at,
                    "report": parsed_report,
                })),
            )
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "diagnostic report not found"})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    }
}
