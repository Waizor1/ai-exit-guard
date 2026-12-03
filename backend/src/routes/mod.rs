pub mod admin;
pub mod auth;
pub mod cards;
pub mod checkout;
pub mod diagnostics;
pub mod digiseller;
pub mod internal;
pub mod public;
pub mod webhooks;

use crate::fulfill::AppState;
use axum::{
    http::StatusCode,
    routing::{get, post},
    Router,
};
use std::time::Duration;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};

pub fn build_router(state: AppState) -> Router {
    Router::new()
        // AI Exit Guard public API (`/v1/guard/*`)
        .route("/v1/guard/health", get(public::health))
        .route("/v1/guard/catalog", get(public::catalog))
        .route("/v1/guard/orders", post(public::create_order))
        .route("/v1/guard/orders/{order_id}", get(public::get_order))
        .route(
            "/v1/guard/orders/{order_id}/protocol",
            post(public::switch_order_protocol),
        )
        // Reloadable 3DS cards & Buvei webhook
        .route("/v1/guard/cards/{order_id}/state", get(cards::get_card_state))
        .route("/v1/guard/webhooks/buvei", post(cards::buvei_webhook))
        // Two-way Digiseller integration (partner KYC redirect + Plati auto-delivery/redeem)
        .route(
            "/v1/guard/digiseller/redirect/{order_id}",
            get(digiseller::redirect_partner),
        )
        .route(
            "/v1/guard/digiseller/deliver",
            get(digiseller::deliver).post(digiseller::deliver),
        )
        .route("/v1/guard/digiseller/redeem", post(digiseller::redeem_code))
        // Vectra ID device-link auth & cross-device purchase recovery
        .route("/v1/guard/auth/start", post(auth::start_auth))
        .route("/v1/guard/auth/poll/{session_id}", get(auth::poll_auth))
        .route("/v1/guard/auth/logout", post(auth::logout))
        .route("/v1/guard/me", get(auth::get_me))
        .route("/v1/guard/me/purchases", get(auth::list_my_purchases))
        .route("/v1/guard/me/claim", post(auth::claim_orders))
        .route(
            "/v1/guard/diagnostics",
            post(diagnostics::submit_diagnostic),
        )
        // Hosted checkout page & JSON info API
        .route("/v1/guard/checkout/{order_id}", get(checkout::checkout_page))
        .route(
            "/v1/guard/checkout/{order_id}/info",
            get(checkout::checkout_info),
        )
        .route(
            "/v1/guard/checkout/{order_id}/pay",
            post(checkout::start_payment),
        )
        // Payment provider webhooks
        .route(
            "/v1/guard/webhooks/antilopay",
            post(webhooks::antilopay_webhook),
        )
        .route("/v1/guard/webhooks/platega", post(webhooks::platega_webhook))
        .route(
            "/v1/guard/webhooks/rollypay",
            post(webhooks::rollypay_webhook),
        )
        // Admin API (Bearer GUARD_ADMIN_TOKEN)
        .route("/v1/guard/admin/inventory/cards", post(admin::add_cards))
        .route(
            "/v1/guard/admin/inventory/claude-accounts",
            post(admin::add_claude_accounts),
        )
        .route(
            "/v1/guard/admin/inventory/summary",
            get(admin::inventory_summary),
        )
        .route("/v1/guard/admin/orders", get(admin::list_orders))
        .route(
            "/v1/guard/admin/orders/{order_id}/retry",
            post(admin::retry_order),
        )
        .route("/v1/guard/admin/diagnostics", get(admin::list_diagnostics))
        .route(
            "/v1/guard/admin/diagnostics/{report_id}",
            get(admin::get_diagnostic),
        )
        .route(
            "/v1/guard/admin/digiseller/sync-products",
            post(digiseller::admin_sync_products),
        )
        .route("/v1/guard/admin/treasury", get(cards::admin_treasury_status))
        // Vectra Pay internal proxy supplier RPC (Bearer GUARD_INTERNAL_TOKEN)
        .route("/internal/v1/proxy/catalog", get(internal::proxy_catalog))
        .route("/internal/v1/proxy/balance", get(internal::proxy_balance))
        .route("/internal/v1/proxy/quote", post(internal::proxy_quote))
        .route("/internal/v1/proxy/orders", post(internal::proxy_create_order))
        .route(
            "/internal/v1/proxy/extend/quote",
            post(internal::proxy_extend_quote),
        )
        .route("/internal/v1/proxy/extend", post(internal::proxy_extend_order))
        .route(
            "/internal/v1/proxy/protocol",
            post(internal::proxy_switch_protocol),
        )
        .route(
            "/internal/v1/proxy/orders/{id_or_ref}",
            get(internal::proxy_get_order),
        )
        .route(
            "/internal/v1/auth/approve",
            post(internal::approve_guard_auth),
        )
        .route(
            "/internal/v1/orders/{order_id}/bind-user",
            post(internal::bind_order_user),
        )
        .layer(RequestBodyLimitLayer::new(256 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(45),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
