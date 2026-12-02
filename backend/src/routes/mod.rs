pub mod admin;
pub mod checkout;
pub mod diagnostics;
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
            "/v1/guard/diagnostics",
            post(diagnostics::submit_diagnostic),
        )
        // Hosted checkout page
        .route("/v1/guard/checkout/{order_id}", get(checkout::checkout_page))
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
        // Vectra Pay internal proxy supplier RPC (Bearer GUARD_INTERNAL_TOKEN)
        .route("/internal/v1/proxy/catalog", get(internal::proxy_catalog))
        .route("/internal/v1/proxy/balance", get(internal::proxy_balance))
        .route("/internal/v1/proxy/quote", post(internal::proxy_quote))
        .route("/internal/v1/proxy/orders", post(internal::proxy_create_order))
        .route(
            "/internal/v1/proxy/orders/{id_or_ref}",
            get(internal::proxy_get_order),
        )
        .layer(RequestBodyLimitLayer::new(256 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(45),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
