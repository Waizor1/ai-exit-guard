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

#[derive(Debug, Clone)]
enum RailLiquidity {
    RollyPay {
        available_usdt: f64,
        fee_usdt: f64,
    },
    Antilopay {
        rub_available: f64,
        usdt_rub_rate: f64,
    },
    Platega {
        available_usdt: f64,
        estimated_fee_usdt: f64,
    },
}

#[derive(Debug, Clone)]
struct PayoutRail {
    provider: &'static str,
    liquidity: RailLiquidity,
    failed_this_tick: bool,
}

impl PayoutRail {
    fn can_fund(&self, state: &AppState, chunk_usdt: f64) -> bool {
        if self.failed_this_tick {
            return false;
        }
        match &self.liquidity {
            RailLiquidity::RollyPay {
                available_usdt,
                fee_usdt,
            } => *available_usdt >= chunk_usdt + *fee_usdt && chunk_usdt + *fee_usdt >= 10.0,
            RailLiquidity::Antilopay {
                rub_available,
                usdt_rub_rate,
            } => state.payments.antilopay.as_ref().is_some_and(|ap| {
                let (amt_rub, _, total_rub) = ap.required_rub_for_usdt(chunk_usdt, *usdt_rub_rate);
                amt_rub >= 1000.0 && *rub_available >= total_rub
            }),
            RailLiquidity::Platega {
                available_usdt,
                estimated_fee_usdt,
            } => *available_usdt >= chunk_usdt + *estimated_fee_usdt && chunk_usdt >= 10.0,
        }
    }

    fn estimated_fee_usdt(&self, state: &AppState, chunk_usdt: f64) -> f64 {
        match &self.liquidity {
            RailLiquidity::RollyPay { fee_usdt, .. } => *fee_usdt,
            RailLiquidity::Antilopay { usdt_rub_rate, .. } => state
                .payments
                .antilopay
                .as_ref()
                .map(|ap| {
                    let (_, fee_rub, _) = ap.required_rub_for_usdt(chunk_usdt, *usdt_rub_rate);
                    if *usdt_rub_rate > 0.0 {
                        fee_rub / *usdt_rub_rate
                    } else {
                        0.0
                    }
                })
                .unwrap_or(0.0),
            RailLiquidity::Platega {
                estimated_fee_usdt, ..
            } => *estimated_fee_usdt,
        }
    }
}

async fn collect_payout_rails(state: &AppState, chunk: f64) -> Vec<PayoutRail> {
    let mut rails = Vec::new();
    for name in &state.cfg.treasury.payout_priority {
        match name.as_str() {
            "rollypay" => {
                if let Some(rp) = &state.payments.rollypay {
                    if rp.has_payout_credentials() {
                        match rp.get_balance().await {
                            Ok(Some(b)) => rails.push(PayoutRail {
                                provider: "rollypay",
                                liquidity: RailLiquidity::RollyPay {
                                    available_usdt: b.available_usdt,
                                    fee_usdt: rp.payout_fee_usdt(),
                                },
                                failed_this_tick: false,
                            }),
                            Ok(None) => {}
                            Err(e) => {
                                warn!(error = %e, "treasury failed to query RollyPay USDT balance")
                            }
                        }
                    }
                }
            }
            "antilopay" => {
                if let Some(ap) = &state.payments.antilopay {
                    if ap.has_payout_credentials() {
                        match (ap.get_balance().await, ap.get_usdt_rub_ratio().await) {
                            (Ok(bal), Ok(rate)) => rails.push(PayoutRail {
                                provider: "antilopay",
                                liquidity: RailLiquidity::Antilopay {
                                    rub_available: bal.rub_available,
                                    usdt_rub_rate: rate,
                                },
                                failed_this_tick: false,
                            }),
                            (Err(e), _) => {
                                warn!(error = %e, "treasury failed to query Antilopay balance")
                            }
                            (_, Err(e)) => {
                                warn!(error = %e, "treasury failed to query Antilopay USDTRUB rate")
                            }
                        }
                    }
                }
            }
            "platega" => {
                if let Some(pl) = &state.payments.platega {
                    if pl.has_payout_credentials() {
                        match pl.get_usdt_balance().await {
                            Ok(bal) => rails.push(PayoutRail {
                                provider: "platega",
                                liquidity: RailLiquidity::Platega {
                                    available_usdt: bal.unwrap_or(0.0),
                                    estimated_fee_usdt: pl.estimated_payout_fee_usdt(chunk),
                                },
                                failed_this_tick: false,
                            }),
                            Err(e) => {
                                warn!(error = %e, "treasury failed to query Platega USDT balance")
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    rails
}

/// Autonomous self-refilling treasury loop.
/// Keeps auto-refillable suppliers (Buvei 3DS cards, DarkStore KYC accounts) topped up in
/// cost priority order across payout-ready gateways (`GUARD_TREASURY_PAYOUT_PRIORITY`),
/// strictly within daily cap and cooldown limits. Never redirects cheap acquiring traffic
/// onto Platega unless `GUARD_TREASURY_STEER_TO_PLATEGA=true` is explicitly enabled.
pub async fn reconcile_treasury(state: &AppState) {
    if !state.cfg.treasury.enabled || state.cfg.dry_run {
        state.payments.set_prefer_platega_for_treasury(false);
        return;
    }

    let any_payout_configured = state
        .payments
        .rollypay
        .as_ref()
        .is_some_and(|c| c.has_payout_credentials())
        || state
            .payments
            .antilopay
            .as_ref()
            .is_some_and(|c| c.has_payout_credentials())
        || state
            .payments
            .platega
            .as_ref()
            .is_some_and(|c| c.has_payout_credentials());

    if !any_payout_configured {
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
    let mut rails = collect_payout_rails(state, chunk).await;
    if rails.is_empty() {
        state.payments.set_prefer_platega_for_treasury(false);
        return;
    }

    let platega_payout_ready = state
        .payments
        .platega
        .as_ref()
        .is_some_and(|p| p.has_payout_credentials());

    if !rails.iter().any(|r| r.can_fund(state, chunk)) {
        let should_steer = state.cfg.treasury.steer_to_platega && platega_payout_ready;
        state.payments.set_prefer_platega_for_treasury(should_steer);
        if should_steer {
            info!(
                chunk,
                "AutoTreasury enabled temporary Platega liquidity preference"
            );
        }
        return;
    }
    state.payments.set_prefer_platega_for_treasury(false);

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

        let Some(rail_idx) = rails.iter().position(|r| r.can_fund(state, chunk)) else {
            let should_steer = state.cfg.treasury.steer_to_platega && platega_payout_ready;
            state.payments.set_prefer_platega_for_treasury(should_steer);
            break;
        };

        let chosen_provider = rails[rail_idx].provider;
        let est_fee = rails[rail_idx].estimated_fee_usdt(state, chunk);
        let payout_id = uuid::Uuid::new_v4().to_string();
        let masked = mask_trc20(&wallet_addr);
        if let Err(e) = state
            .db
            .insert_treasury_payout(
                &payout_id,
                chosen_provider,
                supplier,
                &masked,
                chunk,
                est_fee,
            )
            .await
        {
            warn!(error = %e, supplier, "failed to record treasury_payouts row");
            continue;
        }

        let outcome: anyhow::Result<(String, f64, f64)> = match &rails[rail_idx].liquidity {
            RailLiquidity::RollyPay { .. } => {
                let rp = state.payments.rollypay.as_ref().expect("rollypay checked");
                rp.create_usdt_payout(&payout_id, &wallet_addr, chunk)
                    .await
                    .map(|res| (res.tx_id, res.fee_usdt, res.gross_amount_usdt))
            }
            RailLiquidity::Antilopay { usdt_rub_rate, .. } => {
                let rate = *usdt_rub_rate;
                let ap = state.payments.antilopay.as_ref().expect("antilopay checked");
                ap.create_usdt_payout(&payout_id, &wallet_addr, chunk, rate)
                    .await
                    .map(|res| {
                        (
                            res.withdraw_id,
                            res.estimated_fee_usdt,
                            res.amount_rub + res.estimated_fee_rub,
                        )
                    })
            }
            RailLiquidity::Platega { .. } => {
                let pl = state.payments.platega.as_ref().expect("platega checked");
                pl.create_crypto_payout(&payout_id, &wallet_addr, chunk)
                    .await
                    .map(|res| {
                        let actual_fee = res.provider_fee_usdt.unwrap_or(est_fee);
                        let debited = res.amount_usdt_debited.unwrap_or(chunk + actual_fee);
                        (res.tx_id, actual_fee, debited)
                    })
            }
        };

        match outcome {
            Ok((tx_id, actual_fee, debited)) => {
                let _ = state
                    .db
                    .update_treasury_payout_state(
                        &payout_id,
                        "succeeded",
                        Some(&tx_id),
                        Some(actual_fee),
                        None,
                    )
                    .await;
                spent_today += chunk;
                match &mut rails[rail_idx].liquidity {
                    RailLiquidity::RollyPay { available_usdt, .. }
                    | RailLiquidity::Platega { available_usdt, .. } => {
                        *available_usdt = (*available_usdt - debited).max(0.0);
                    }
                    RailLiquidity::Antilopay { rub_available, .. } => {
                        *rub_available = (*rub_available - debited).max(0.0);
                    }
                }
                info!(
                    provider = chosen_provider,
                    supplier,
                    bal,
                    chunk,
                    actual_fee,
                    tx_id = %tx_id,
                    "AutoTreasury payout succeeded"
                );
                state
                    .notify_admin(&format!(
                        "🔄 AutoTreasury: автопополнение {supplier} на ${chunk:.0} USDT ({masked}) через {chosen_provider} (комиссия ${actual_fee:.2} USDT, tx={tx_id})"
                    ))
                    .await;
            }
            Err(e) => {
                let msg = e.to_string();
                rails[rail_idx].failed_this_tick = true;
                let _ = state
                    .db
                    .update_treasury_payout_state(&payout_id, "failed", None, None, Some(&msg))
                    .await;
                error!(
                    provider = chosen_provider,
                    supplier,
                    error = %msg,
                    "AutoTreasury payout failed"
                );
                state
                    .notify_admin(&format!(
                        "⚠️ AutoTreasury: ошибка автопополнения {supplier} через {chosen_provider} на ${chunk:.0} USDT: {msg}"
                    ))
                    .await;
            }
        }
    }
}
