use crate::fulfill::AppState;
use crate::routes::admin::check_admin_auth;
use crate::routes::auth::is_order_access_allowed;
use crate::suppliers::buvei::parse_webhook_event;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use serde_json::json;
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

#[derive(Debug, Serialize)]
pub struct CardOtpPayload {
    pub code: String,
    pub merchant: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct CardEventItem {
    pub id: String,
    pub kind: String,
    pub merchant: String,
    #[serde(rename = "amountUsd", skip_serializing_if = "Option::is_none")]
    pub amount_usd: Option<f64>,
    pub currency: String,
    pub status: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct CardStateResponse {
    pub ok: bool,
    #[serde(rename = "orderId")]
    pub order_id: String,
    pub reloadable: bool,
    #[serde(rename = "balanceUsd")]
    pub balance_usd: f64,
    pub status: String,
    #[serde(rename = "lastFour")]
    pub last_four: String,
    #[serde(rename = "latestOtp", skip_serializing_if = "Option::is_none")]
    pub latest_otp: Option<CardOtpPayload>,
    pub events: Vec<CardEventItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Live balance, 3DS OTP codes, and transaction feed for a reloadable Vectra Pay card.
pub async fn get_card_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
) -> impl IntoResponse {
    let Some(order) = state.db.get_guard_order(&order_id).await.ok().flatten() else {
        return with_sensitive_headers(
            (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "detail": "Карта не найдена."})),
            )
                .into_response(),
        );
    };

    if !is_order_access_allowed(&state, &headers, &order).await {
        return with_sensitive_headers(
            (
                StatusCode::FORBIDDEN,
                Json(json!({"ok": false, "detail": "Эта карта привязана к другому аккаунту Vectra ID."})),
            )
                .into_response(),
        );
    }

    let Some(card) = state
        .db
        .get_issued_card_by_order(&order_id)
        .await
        .ok()
        .flatten()
    else {
        return with_sensitive_headers(
            (
                StatusCode::OK,
                Json(CardStateResponse {
                    ok: true,
                    order_id,
                    reloadable: false,
                    balance_usd: 0.0,
                    status: "static".into(),
                    last_four: String::new(),
                    latest_otp: None,
                    events: vec![],
                    detail: None,
                }),
            )
                .into_response(),
        );
    };

    let raw_events = state
        .db
        .list_card_events_for_order(&order_id, 20)
        .await
        .unwrap_or_default();

    let mut latest_otp: Option<CardOtpPayload> = None;
    let mut events = Vec::with_capacity(raw_events.len());
    for ev in raw_events {
        if latest_otp.is_none() {
            if let Some(ref enc) = ev.otp_code_enc {
                if let Ok(code) = state.cipher.decrypt_str(enc) {
                    if !code.trim().is_empty() {
                        latest_otp = Some(CardOtpPayload {
                            code,
                            merchant: ev.merchant.clone(),
                            created_at: ev.created_at.clone(),
                        });
                    }
                }
            }
        }
        events.push(CardEventItem {
            id: ev.event_id,
            kind: ev.kind,
            merchant: ev.merchant,
            amount_usd: ev.amount_cents.map(|c| (c as f64) / 100.0),
            currency: ev.currency,
            status: ev.status,
            created_at: ev.created_at,
        });
    }

    with_sensitive_headers(
        (
            StatusCode::OK,
            Json(CardStateResponse {
                ok: true,
                order_id,
                reloadable: card.provider == "buvei" || card.provider == "dry_run",
                balance_usd: (card.balance_cents as f64) / 100.0,
                status: card.status,
                last_four: card.last_four,
                latest_otp,
                events,
                detail: None,
            }),
        )
            .into_response(),
    )
}

/// Real-time transaction & 3DS OTP webhook receiver from Buvei.
pub async fn buvei_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let Some(ref buvei) = state.buvei else {
        return (StatusCode::NOT_FOUND, Json(json!({"status": "disabled"})));
    };

    if !buvei.verify_webhook(&headers, &body) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"status": "invalid_signature"})),
        );
    }

    let ev = match parse_webhook_event(&body) {
        Ok(parsed) => parsed,
        Err(e) => {
            warn!(error = %e, "invalid Buvei webhook payload");
            return (StatusCode::BAD_REQUEST, Json(json!({"status": "bad_payload"})));
        }
    };

    let Some(card) = state
        .db
        .get_issued_card_by_provider_id(&ev.provider_card_id)
        .await
        .ok()
        .flatten()
    else {
        return (StatusCode::OK, Json(json!({"status": "ignored"})));
    };

    let next_status = if ev.event_type.contains("CARD_DISABLED") {
        Some("frozen")
    } else if ev.event_type.contains("CARD_ENABLED") {
        Some("active")
    } else {
        None
    };
    if ev.balance_cents.is_some() || next_status.is_some() {
        let _ = state
            .db
            .set_issued_card_balance_and_status(&ev.provider_card_id, ev.balance_cents, next_status)
            .await;
    }

    let otp_enc = match ev.otp_code {
        Some(ref code) => state.cipher.encrypt_str(code).ok(),
        None => None,
    };
    let kind = if otp_enc.is_some() { "otp" } else { "tx" };

    if let Err(e) = state
        .db
        .insert_card_event(
            &ev.event_id,
            &card.card_order_id,
            &ev.provider_card_id,
            kind,
            otp_enc.as_deref(),
            &ev.merchant,
            ev.amount_cents,
            &ev.currency,
            &ev.status,
        )
        .await
    {
        warn!(error = %e, "failed to store Buvei card event");
    } else {
        info!(
            card_order_id = %card.card_order_id,
            kind,
            merchant = %ev.merchant,
            status = %ev.status,
            "recorded Buvei card event"
        );
    }

    (StatusCode::OK, Json(json!({"status": "ok"})))
}

/// Admin endpoint to inspect AutoTreasury state, all gateway live balances/rates, and payouts.
pub async fn admin_treasury_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = check_admin_auth(&state, &headers) {
        return resp;
    }

    let pl_fut = async {
        match &state.payments.platega {
            Some(pl) => match pl.get_usdt_balance().await {
                Ok(bal) => (bal, None::<String>),
                Err(e) => (None, Some(e.to_string())),
            },
            None => (None, None),
        }
    };
    let rp_bal_fut = async {
        match &state.payments.rollypay {
            Some(rp) => rp.get_balance().await,
            None => Ok(None),
        }
    };
    let rp_rate_fut = async {
        match &state.payments.rollypay {
            Some(rp) => rp.get_rate().await,
            None => Ok(None),
        }
    };
    let ap_bal_fut = async {
        match &state.payments.antilopay {
            Some(ap) => Some(ap.get_balance().await),
            None => None,
        }
    };
    let ap_rate_fut = async {
        match &state.payments.antilopay {
            Some(ap) => Some(ap.get_usdt_rub_ratio().await),
            None => None,
        }
    };

    let ((platega_usdt, pl_err), rp_bal_res, rp_rate_res, ap_bal_opt, ap_rate_opt) =
        tokio::join!(pl_fut, rp_bal_fut, rp_rate_fut, ap_bal_fut, ap_rate_fut);

    let platega_info = state.payments.platega.as_ref().map(|pl| {
        json!({
            "enabled": true,
            "available_usdt": platega_usdt,
            "error": pl_err,
            "payout_ready": pl.has_payout_credentials(),
            "gateway_cost_pct": pl.gateway_cost_pct(),
            "payout_network": state.cfg.platega.as_ref().map(|c| c.payout_network.as_str()).unwrap_or("TRX-TRC20"),
            "payout_fee_usdt": pl.payout_fee_usdt(),
            "payout_free_threshold_usdt": pl.payout_free_threshold_usdt(),
        })
    });

    let rollypay_info = state.payments.rollypay.as_ref().map(|rp| {
        let (bal, err) = match &rp_bal_res {
            Ok(b) => (b.as_ref(), None),
            Err(e) => (None, Some(e.to_string())),
        };
        let rate = rp_rate_res.as_ref().ok().copied().flatten();
        json!({
            "enabled": true,
            "available_usdt": bal.map(|b| b.available_usdt),
            "hold_usdt": bal.map(|b| b.hold_usdt),
            "pending_conversion_rub": bal.map(|b| b.pending_conversion_rub),
            "usdt_rub_rate": rate,
            "error": err,
            "payout_ready": rp.has_payout_credentials(),
            "payout_enabled": state.cfg.rollypay.as_ref().is_some_and(|c| c.payout_enabled),
            "gateway_cost_pct": rp.gateway_cost_pct(),
            "payout_network": state.cfg.rollypay.as_ref().map(|c| c.payout_network.as_str()).unwrap_or("TRC-20"),
            "payout_fee_usdt": rp.payout_fee_usdt(),
        })
    });

    let antilopay_info = state.payments.antilopay.as_ref().map(|ap| {
        let (bal, bal_err) = match &ap_bal_opt {
            Some(Ok(b)) => (Some(b), None),
            Some(Err(e)) => (None, Some(e.to_string())),
            None => (None, None),
        };
        let (rate, rate_err) = match &ap_rate_opt {
            Some(Ok(r)) => (Some(*r), None),
            Some(Err(e)) => (None, Some(e.to_string())),
            None => (None, None),
        };
        let approx_usdt_available = match (bal, rate) {
            (Some(b), Some(r)) if r > 0.0 => {
                let net_rub = (b.rub_available - ap.payout_fee_fixed_rub()).max(0.0);
                let usdt = net_rub / (1.0 + ap.payout_fee_pct() / 100.0) / r;
                Some((usdt * 100.0).floor() / 100.0)
            }
            _ => None,
        };
        json!({
            "enabled": true,
            "rub_available": bal.map(|b| b.rub_available),
            "rub_blocked": bal.map(|b| b.rub_blocked),
            "rub_withdraw": bal.map(|b| b.rub_withdraw),
            "usd_available": bal.and_then(|b| b.usd_available),
            "usdt_rub_rate": rate,
            "approx_usdt_available": approx_usdt_available,
            "error": bal_err.or(rate_err),
            "payout_ready": ap.has_payout_credentials(),
            "gateway_cost_pct": ap.gateway_cost_pct(),
            "payout_fee_pct": ap.payout_fee_pct(),
            "payout_fee_fixed_rub": ap.payout_fee_fixed_rub(),
        })
    });

    let buvei_bal = match &state.buvei {
        Some(b) => b.cached_balance_usd().await,
        None => None,
    };
    let darkstore_snap = match &state.darkstore {
        Some(d) => d.cached_snapshot().await,
        None => None,
    };
    let payouts = state
        .db
        .list_recent_treasury_payouts(20)
        .await
        .unwrap_or_default();

    (
        StatusCode::OK,
        Json(json!({
            "enabled": state.cfg.treasury.enabled,
            "prefer_platega_for_treasury": state.payments.prefer_platega_for_treasury(),
            "steer_to_platega": state.cfg.treasury.steer_to_platega,
            "topup_chunk_usd": state.cfg.treasury.topup_chunk_usd,
            "daily_cap_usd": state.cfg.treasury.daily_cap_usd,
            "payout_priority": state.cfg.treasury.payout_priority,
            "platega_usdt_balance": platega_usdt,
            "buvei_balance_usd": buvei_bal,
            "darkstore_balance_usd": darkstore_snap.as_ref().map(|s| s.balance_usd),
            "darkstore_stock": darkstore_snap.as_ref().map(|s| s.stock),
            "gateways": {
                "platega": platega_info,
                "rollypay": rollypay_info,
                "antilopay": antilopay_info,
            },
            "recent_payouts": payouts,
        })),
    )
}
