use crate::crypto::generate_token_id;
use crate::db::is_expired_iso;
use crate::fulfill::{AppState, StorePurchased};
use crate::treasury::reconcile_treasury;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::sleep;
use tracing::{error, info, warn};

const RECONCILE_CONCURRENCY: usize = 4;
const EXPIRED_PAYMENT_GRACE_SECS: i64 = 1800;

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

    // 4. Secondary supplier refresher (Digiseller KYC pool, DarkStore, Buvei) & AutoTreasury (every 3 minutes)
    let sec_state = state.clone();
    tokio::spawn(async move {
        let interval = Duration::from_secs(180);
        loop {
            sec_state.refresh_secondary_suppliers().await;
            reconcile_treasury(&sec_state).await;
            sleep(interval).await;
        }
    });

    // 5. Digiseller partner sales reconciler (every 60 seconds)
    let digi_state = state.clone();
    tokio::spawn(async move {
        let interval = Duration::from_secs(60);
        loop {
            reconcile_digiseller_partner_sales(&digi_state).await;
            sleep(interval).await;
        }
    });
}

async fn reconcile_digiseller_partner_sales(state: &AppState) {
    let Some(ref digi) = state.digiseller else {
        return;
    };
    let sales = match digi.poll_recent_agent_sales().await {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "digiseller agent sales poll failed");
            return;
        }
    };
    for sale in sales {
        let Ok(true) = state
            .db
            .record_digiseller_agent_sale(
                &sale.sale_key,
                sale.product_id,
                sale.order_id.as_deref(),
                sale.agent_amount,
                &sale.agent_currency,
                &sale.operation_date,
            )
            .await
        else {
            continue;
        };
        if let Some(ref oid) = sale.order_id {
            if let Ok(Some(ord)) = state.db.get_guard_order(oid).await {
                if ord.payment_provider.as_deref() == Some("digiseller_partner")
                    && matches!(ord.state.as_str(), "awaiting_payment" | "expired")
                {
                    let _ = state.db.mark_order_paid(oid).await;
                    if state.db.claim_order_for_fulfillment(oid).await.unwrap_or(false) {
                        let item = StorePurchased {
                            id: generate_token_id("item"),
                            kind: "claude_account".to_string(),
                            title: "Аккаунт Claude (KYC)".to_string(),
                            country: None,
                            expires_at: None,
                            proxy_line: None,
                            card_number: None,
                            card_exp: None,
                            card_cvc: None,
                            billing_address: None,
                            amount_usd: None,
                            account_email: Some("Выдан на вашу почту Digiseller (oplata.info)".to_string()),
                            account_pass: None,
                            bind_service: None,
                            order_id: Some(oid.clone()),
                            renewable: None,
                            reloadable: None,
                        };
                        if let Ok(js) = serde_json::to_string(&item) {
                            if let Ok(enc) = state.cipher.encrypt_str(&js) {
                                let _ = state
                                    .db
                                    .mark_order_fulfilled(
                                        oid,
                                        "digiseller_partner",
                                        Some(&sale.sale_key),
                                        None,
                                        &enc,
                                    )
                                    .await;
                            }
                        }
                    }
                }
            }
        }
        state
            .notify_admin(&format!(
                "💰 Digiseller партнёрская продажа #{}: +{:.2} {} (товар {})",
                sale.order_id.as_deref().unwrap_or("direct"),
                sale.agent_amount,
                sale.agent_currency,
                sale.product_id
            ))
            .await;
    }
}

pub async fn reconcile_once(state: &AppState) {
    // Release expired inventory reservations first.
    if let Err(e) = state.db.release_expired_inventory_reservations().await {
        warn!(error = %e, "failed to release expired inventory reservations");
    }

    // Prune expired/consumed auth sessions to keep `guard_auth_sessions` bounded.
    if let Err(e) = state.db.prune_guard_auth_sessions().await {
        warn!(error = %e, "failed to prune guard auth sessions");
    }

    // Bulk-expire abandoned unpaid orders that never started a payment session.
    if let Err(e) = state.db.expire_abandoned_unpaid_orders(200).await {
        warn!(error = %e, "failed to expire abandoned unpaid orders");
    }

    // Check awaiting_payment orders with active payment sessions AND recently-expired orders
    // (30-min grace window for late SBP/bank settlements) with bounded concurrency.
    let mut to_poll = Vec::new();
    if let Ok(pending) = state.db.list_pending_payment_orders(25).await {
        to_poll.extend(pending);
    }
    if let Ok(recently_expired) = state
        .db
        .list_recently_expired_payment_orders(EXPIRED_PAYMENT_GRACE_SECS, 25)
        .await
    {
        to_poll.extend(recently_expired);
    }

    if !to_poll.is_empty() {
        let sem = Arc::new(Semaphore::new(RECONCILE_CONCURRENCY));
        let mut set = JoinSet::new();
        for order in to_poll {
            let st = state.clone();
            let sem = Arc::clone(&sem);
            set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                if order.provider_payment_id.is_some()
                    && order.payment_provider.as_deref() != Some("digiseller_partner")
                {
                    if let Err(e) = st.poll_payment_and_maybe_fulfill_unthrottled(&order).await {
                        warn!(order_id = %order.order_id, error = %e, "payment poll failed");
                    }
                }
                if order.state == "awaiting_payment" && is_expired_iso(&order.expires_at) {
                    if let Ok(Some(fresh)) = st.db.get_guard_order(&order.order_id).await {
                        if fresh.state == "awaiting_payment" {
                            let _ = st.db.mark_order_expired(&order.order_id).await;
                        }
                    }
                }
            });
        }
        while set.join_next().await.is_some() {}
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

    // Drain any paid_pending_fulfillment orders with bounded concurrency.
    if let Ok(paid) = state.db.list_paid_unfulfilled_orders(20).await {
        if !paid.is_empty() {
            let sem = Arc::new(Semaphore::new(RECONCILE_CONCURRENCY));
            let mut set = JoinSet::new();
            for order in paid {
                let st = state.clone();
                let sem = Arc::clone(&sem);
                set.spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return;
                    };
                    if let Err(e) = st.fulfill_order(&order.order_id).await {
                        warn!(order_id = %order.order_id, error = %e, "reconciler fulfill failed");
                    }
                });
            }
            while set.join_next().await.is_some() {}
        }
    }
}
