use crate::fulfill::AppState;
use chrono::{DateTime, Duration, NaiveTime, Utc};
use tracing::{error, info, warn};

fn mask_trc20(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.len() <= 8 {
        return "T***".to_string();
    }
    let tail: String = trimmed
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("T…{tail}")
}

/// Autonomous self-refilling treasury loop.
/// Keeps auto-refillable suppliers (Buvei 3DS cards, DarkStore KYC accounts) topped up via
/// Platega USDT TRC20 Payout API using already-settled RUB revenue, strictly within daily cap
/// and cooldown limits, and temporarily routes acquiring traffic to Platega when USDT liquidity
/// is needed to fulfill an upcoming refill.
pub async fn reconcile_treasury(state: &AppState) {
    if !state.cfg.treasury.enabled || state.cfg.dry_run {
        state.payments.set_prefer_platega_for_treasury(false);
        return;
    }

    let Some(platega) = &state.payments.platega else {
        state.payments.set_prefer_platega_for_treasury(false);
        return;
    };
    if !platega.has_payout_credentials() {
        state.payments.set_prefer_platega_for_treasury(false);
        return;
    }

    // Collect candidates: `(supplier_name, live_balance_usd, deposit_trc20_addr)`.
    let mut needing_refill: Vec<(&'static str, f64, String)> = Vec::new();
    let watermark = state.cfg.treasury.low_watermark_usd;

    if let Some(buvei) = &state.buvei {
        if let Some(addr) = buvei.deposit_address() {
            match buvei.refresh_balance_usd().await {
                Ok(bal) if bal < watermark => {
                    needing_refill.push(("buvei", bal, addr.to_string()));
                }
                Ok(_) => {}
                Err(e) => warn!(error = %e, "treasury failed to poll Buvei balance"),
            }
        }
    }

    if let Some(ds) = &state.darkstore {
        if let Some(addr) = ds.deposit_address() {
            match ds.refresh_snapshot().await {
                Ok(snap) if snap.balance_usd < watermark => {
                    needing_refill.push(("darkstore", snap.balance_usd, addr.to_string()));
                }
                Ok(_) => {}
                Err(e) => warn!(error = %e, "treasury failed to poll DarkStore balance"),
            }
        }
    }

    if needing_refill.is_empty() {
        state.payments.set_prefer_platega_for_treasury(false);
        return;
    }

    let chunk = state.cfg.treasury.topup_chunk_usd.max(15.0);
    let mut platega_usdt = match platega.get_usdt_balance().await {
        Ok(Some(b)) => b,
        Ok(None) => 0.0,
        Err(e) => {
            warn!(error = %e, "treasury failed to query Platega USDT balance");
            return;
        }
    };

    // If Platega USDT liquidity isn't enough for one topup chunk (+$5 network fee headroom),
    // temporarily steer SBP/Card checkout traffic through Platega until enough revenue settles.
    if platega_usdt < chunk + 5.0 {
        state.payments.set_prefer_platega_for_treasury(true);
        info!(
            platega_usdt,
            needed = chunk + 5.0,
            "AutoTreasury enabled temporary Platega liquidity preference"
        );
        return;
    } else {
        state.payments.set_prefer_platega_for_treasury(false);
    }

    let now = Utc::now();
    let today_start = now
        .date_naive()
        .and_time(NaiveTime::MIN)
        .and_utc()
        .to_rfc3339();
    let mut spent_today = state
        .db
        .sum_treasury_payouts_since(&today_start)
        .await
        .unwrap_or(0.0);

    for (supplier, bal, wallet_addr) in needing_refill {
        if platega_usdt < chunk + 5.0 {
            state.payments.set_prefer_platega_for_treasury(true);
            break;
        }
        if spent_today + chunk > state.cfg.treasury.daily_cap_usd {
            warn!(
                supplier,
                spent_today,
                daily_cap = state.cfg.treasury.daily_cap_usd,
                "AutoTreasury reached daily USD cap; skipping refill"
            );
            break;
        }
        if let Ok(Some(last)) = state.db.latest_treasury_payout_for_supplier(supplier).await {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&last.created_at) {
                let elapsed = now - dt.with_timezone(&Utc);
                if elapsed < Duration::seconds(state.cfg.treasury.cooldown_secs) {
                    continue;
                }
            }
        }

        let payout_id = uuid::Uuid::new_v4().to_string();
        let masked = mask_trc20(&wallet_addr);
        if let Err(e) = state
            .db
            .insert_treasury_payout(&payout_id, supplier, &masked, chunk)
            .await
        {
            warn!(error = %e, supplier, "failed to record treasury_payouts row");
            continue;
        }

        match platega
            .create_crypto_payout(&payout_id, &wallet_addr, chunk)
            .await
        {
            Ok(tx_id) => {
                let _ = state
                    .db
                    .update_treasury_payout_state(&payout_id, "succeeded", Some(&tx_id), None)
                    .await;
                spent_today += chunk;
                platega_usdt -= chunk + 2.0;
                info!(supplier, bal, chunk, tx_id = %tx_id, "AutoTreasury payout succeeded");
                state
                    .notify_admin(&format!(
                        "🔄 AutoTreasury: автопополнение {supplier} на ${chunk:.0} USDT ({masked}) из выручки Platega (tx={tx_id})"
                    ))
                    .await;
            }
            Err(e) => {
                let msg = e.to_string();
                let _ = state
                    .db
                    .update_treasury_payout_state(&payout_id, "failed", None, Some(&msg))
                    .await;
                error!(supplier, error = %msg, "AutoTreasury payout failed");
                state
                    .notify_admin(&format!(
                        "⚠️ AutoTreasury: ошибка автопополнения {supplier} на ${chunk:.0} USDT: {msg}"
                    ))
                    .await;
            }
        }
    }
}
