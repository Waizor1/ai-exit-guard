use crate::db::is_expired_iso;
use crate::fulfill::AppState;
use std::time::Duration;
use tokio::time::sleep;
use tracing::{error, info, warn};

/// Spawn background maintenance loops (FX refresh, supplier catalog refresh, payment/order reconciler).
pub fn spawn_background_workers(state: AppState) {
    // 1. Rapira FX refresher
    let fx_state = state.clone();
    tokio::spawn(async move {
        let interval = Duration::from_secs(fx_state.cfg.fx_refresh_secs.max(60));
        loop {
            if let Err(e) = fx_state.fx.refresh().await {
                warn!(error = %e, "background FX refresh failed");
            }
            sleep(interval).await;
        }
    });

    // 2. Proxy supplier catalog & balance refresher (every 10 minutes)
    let sup_state = state.clone();
    tokio::spawn(async move {
        let interval = Duration::from_secs(600);
        let mut alerted_low = false;
        loop {
            if sup_state.suppliers.is_configured() {
                match sup_state.suppliers.refresh_catalog().await {
                    Ok(snap) => {
                        let best_bal = snap
                            .proxy_cheap_balance_usd
                            .unwrap_or(0.0)
                            .max(snap.cyberyozh_balance_usd.unwrap_or(0.0));
                        if !sup_state.cfg.dry_run
                            && best_bal < sup_state.cfg.supplier_low_balance_usd
                        {
                            if !alerted_low {
                                alerted_low = true;
                                sup_state
                                    .notify_admin(&format!(
                                        "⚠️ Guard Store: низкий баланс поставщиков прокси (Proxy-Cheap: ${:.2}, CyberYozh: ${:.2})",
                                        snap.proxy_cheap_balance_usd.unwrap_or(0.0),
                                        snap.cyberyozh_balance_usd.unwrap_or(0.0)
                                    ))
                                    .await;
                            }
                        } else {
                            alerted_low = false;
                        }
                    }
                    Err(e) => warn!(error = %e, "background supplier catalog refresh failed"),
                }
            }
            sleep(interval).await;
        }
    });

    // 3. Order reconciler & reservation reaper (every 5 seconds)
    let rec_state = state.clone();
    tokio::spawn(async move {
        info!("order reconciler loop started");
        loop {
            reconcile_once(&rec_state).await;
            sleep(Duration::from_secs(5)).await;
        }
    });
}

pub async fn reconcile_once(state: &AppState) {
    // Release expired inventory reservations first.
    if let Err(e) = state.db.release_expired_inventory_reservations().await {
        warn!(error = %e, "failed to release expired inventory reservations");
    }

    // Check awaiting_payment orders against providers (catches missed webhooks or shared creds).
    if let Ok(pending) = state.db.list_pending_payment_orders(25).await {
        for order in pending {
            if order.provider_payment_id.is_some() {
                if let Err(e) = state.poll_payment_and_maybe_fulfill(&order).await {
                    warn!(order_id = %order.order_id, error = %e, "payment poll failed");
                }
            }
            if is_expired_iso(&order.expires_at) {
                if let Ok(Some(fresh)) = state.db.get_guard_order(&order.order_id).await {
                    if fresh.state == "awaiting_payment" {
                        let _ = state.db.mark_order_expired(&order.order_id).await;
                    }
                }
            }
        }
    }

    // Recover orders wedged in `fulfilling` (e.g. after crash/OOM) older than 90 seconds.
    match state.db.recover_stuck_fulfilling_orders(90, 3).await {
        Ok((requeued, escalated)) => {
            for oid in requeued {
                warn!(order_id = %oid, "recovered stuck fulfilling order -> paid_pending_fulfillment");
            }
            for oid in escalated {
                error!(order_id = %oid, "stuck fulfilling order exceeded retries -> needs_review");
                state
                    .notify_admin(&format!(
                        "🚨 Guard Store: заказ {oid} завис в статусе fulfilling после нескольких попыток и переведён в needs_review"
                    ))
                    .await;
            }
        }
        Err(e) => warn!(error = %e, "failed to recover stuck fulfilling orders"),
    }

    // Drain any paid_pending_fulfillment orders (e.g. after a restart or manual retry).
    if let Ok(paid) = state.db.list_paid_unfulfilled_orders(20).await {
        for order in paid {
            if let Err(e) = state.fulfill_order(&order.order_id).await {
                warn!(order_id = %order.order_id, error = %e, "reconciler fulfill failed");
            }
        }
    }
}
