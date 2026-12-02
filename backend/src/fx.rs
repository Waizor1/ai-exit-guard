use crate::config::Config;
use crate::db::Db;
use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, warn};

const FX_PAIR: &str = "USDT/RUB";
const MIN_PLAUSIBLE_RATE: f64 = 30.0;
const MAX_PLAUSIBLE_RATE: f64 = 500.0;

#[derive(Debug, Clone)]
pub struct FxSnapshot {
    pub ask_rate: f64,
    pub source: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct FxService {
    http: reqwest::Client,
    db: Db,
    rapira_url: String,
    max_age_secs: i64,
    max_jump_pct: f64,
    cache: Arc<RwLock<Option<FxSnapshot>>>,
}

#[derive(Debug, Deserialize)]
struct RapiraEnvelope {
    data: Vec<RapiraSymbol>,
}

#[derive(Debug, Deserialize)]
struct RapiraSymbol {
    symbol: Option<String>,
    #[serde(rename = "askPrice")]
    ask_price: Option<serde_json::Value>,
    close: Option<serde_json::Value>,
}

impl FxService {
    pub async fn new(cfg: &Config, db: Db, http: reqwest::Client) -> Result<Self> {
        let initial = match db.get_fx_rate(FX_PAIR).await? {
            Some(row) => DateTime::parse_from_rfc3339(&row.updated_at)
                .ok()
                .map(|dt| FxSnapshot {
                    ask_rate: row.ask_rate,
                    source: row.source,
                    updated_at: dt.with_timezone(&Utc),
                }),
            None => None,
        };

        Ok(Self {
            http,
            db,
            rapira_url: cfg.rapira_url.clone(),
            max_age_secs: cfg.fx_max_age_secs,
            max_jump_pct: cfg.fx_max_jump_pct,
            cache: Arc::new(RwLock::new(initial)),
        })
    }

    /// Seed an explicit FX rate (used in tests or emergency boot).
    pub async fn seed_rate(&self, ask_rate: f64, source: &str) -> Result<()> {
        validate_plausible_rate(ask_rate)?;
        self.db.upsert_fx_rate(FX_PAIR, ask_rate, source).await?;
        let snap = FxSnapshot {
            ask_rate,
            source: source.to_string(),
            updated_at: Utc::now(),
        };
        *self.cache.write().await = Some(snap);
        Ok(())
    }

    /// Fetch live `USDT/RUB` `askPrice` from Rapira with directional jump guard.
    /// NEVER falls back to CBR/mid-market rates (which miss the RU crypto/FX premium and cause losses).
    pub async fn refresh(&self) -> Result<FxSnapshot> {
        let resp = self
            .http
            .get(&self.rapira_url)
            .header("Accept", "application/json")
            .send()
            .await
            .context("rapira request failed")?;
        if !resp.status().is_success() {
            bail!("rapira returned HTTP {}", resp.status());
        }
        let body: RapiraEnvelope = resp.json().await.context("invalid rapira JSON")?;
        let sym = body
            .data
            .into_iter()
            .find(|s| s.symbol.as_deref() == Some(FX_PAIR))
            .ok_or_else(|| anyhow!("rapira response missing {FX_PAIR}"))?;

        let raw_ask = sym
            .ask_price
            .as_ref()
            .and_then(parse_json_f64)
            .or_else(|| sym.close.as_ref().and_then(parse_json_f64))
            .ok_or_else(|| anyhow!("rapira {FX_PAIR} missing askPrice"))?;

        validate_plausible_rate(raw_ask)?;

        // Jump guard against poisoned upstream feed
        if let Some(prev) = self.cache.read().await.as_ref() {
            let pct_diff = ((raw_ask - prev.ask_rate).abs() / prev.ask_rate) * 100.0;
            if pct_diff > self.max_jump_pct {
                warn!(
                    prev = prev.ask_rate,
                    new = raw_ask,
                    pct_diff,
                    "rejecting suspicious Rapira FX jump"
                );
                bail!(
                    "FX jump guard rejected {raw_ask:.2} vs previous {:.2} ({pct_diff:.1}%)",
                    prev.ask_rate
                );
            }
        }

        self.db.upsert_fx_rate(FX_PAIR, raw_ask, "rapira").await?;
        let snap = FxSnapshot {
            ask_rate: raw_ask,
            source: "rapira".to_string(),
            updated_at: Utc::now(),
        };
        *self.cache.write().await = Some(snap.clone());
        info!(ask_rate = raw_ask, source = "rapira", "refreshed USDT/RUB FX");
        Ok(snap)
    }

    /// Return a fresh FX snapshot, failing closed if missing or older than `fx_max_age_secs`.
    pub async fn current_fresh(&self) -> Result<FxSnapshot> {
        let guard = self.cache.read().await;
        let Some(snap) = guard.as_ref() else {
            bail!("FX rate unavailable (Rapira has not synced yet)");
        };
        let age = (Utc::now() - snap.updated_at).num_seconds();
        if age > self.max_age_secs {
            bail!(
                "FX rate stale ({age}s old, max {}s) — failing closed",
                self.max_age_secs
            );
        }
        Ok(snap.clone())
    }

    pub async fn peek(&self) -> Option<FxSnapshot> {
        self.cache.read().await.clone()
    }
}

fn validate_plausible_rate(rate: f64) -> Result<()> {
    if !rate.is_finite() || !(MIN_PLAUSIBLE_RATE..=MAX_PLAUSIBLE_RATE).contains(&rate) {
        bail!("implausible USDT/RUB rate: {rate}");
    }
    Ok(())
}

fn parse_json_f64(v: &serde_json::Value) -> Option<f64> {
    match v {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plausible_rate_bounds() {
        assert!(validate_plausible_rate(86.57).is_ok());
        assert!(validate_plausible_rate(0.0).is_err());
        assert!(validate_plausible_rate(f64::NAN).is_err());
        assert!(validate_plausible_rate(9999.0).is_err());
    }
}
