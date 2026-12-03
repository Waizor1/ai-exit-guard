pub mod config;
pub mod countries;
pub mod crypto;
pub mod db;
pub mod fulfill;
pub mod fx;
pub mod payments;
pub mod pricing;
pub mod ratelimit;
pub mod routes;
pub mod suppliers;
pub mod treasury;
pub mod worker;

use crate::config::Config;
use crate::crypto::PayloadCipher;
use crate::db::Db;
use crate::fulfill::AppState;
use crate::fx::FxService;
use crate::payments::PaymentGateways;
use crate::ratelimit::{BoundedCooldown, BoundedRateLimiter, MAX_RATE_LIMIT_KEYS};
use crate::suppliers::buvei::BuveiClient;
use crate::suppliers::darkstore::DarkStoreClient;
use crate::suppliers::digiseller::DigisellerClient;
use crate::suppliers::inventory::InventoryPool;
use crate::suppliers::ProxySuppliers;
use anyhow::Result;
use std::time::Duration;

pub async fn build_state(cfg: Config) -> Result<AppState> {
    let http = reqwest::Client::builder()
        .user_agent("VectraGuardStore/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(25))
        .build()?;

    let db = Db::connect(&cfg.database_url).await?;
    let cipher = PayloadCipher::new(&cfg.payload_secret, &cfg.payload_secret_old)?;
    let fx = FxService::new(&cfg, db.clone(), http.clone()).await?;
    let suppliers = ProxySuppliers::new(&cfg, http.clone());
    let digiseller = cfg
        .digiseller
        .clone()
        .map(|c| DigisellerClient::new(http.clone(), c));
    let darkstore = cfg
        .darkstore
        .clone()
        .map(|c| DarkStoreClient::new(http.clone(), c));
    let buvei = cfg
        .buvei
        .clone()
        .map(|c| BuveiClient::new(http.clone(), c));
    let inventory = InventoryPool::new(db.clone(), cipher.clone());
    let payments = PaymentGateways::new(&cfg, http.clone())?;

    Ok(AppState {
        cfg,
        db,
        http,
        cipher,
        fx,
        suppliers,
        digiseller,
        darkstore,
        buvei,
        inventory,
        payments,
        order_rate_limiter: BoundedRateLimiter::new(
            Duration::from_secs(3600),
            20,
            MAX_RATE_LIMIT_KEYS,
        ),
        auth_rate_limiter: BoundedRateLimiter::new(
            Duration::from_secs(3600),
            20,
            MAX_RATE_LIMIT_KEYS,
        ),
        diag_rate_limiter: BoundedRateLimiter::new(
            Duration::from_secs(3600),
            15,
            MAX_RATE_LIMIT_KEYS,
        ),
        payment_poll_cooldown: BoundedCooldown::new(Duration::from_secs(4), MAX_RATE_LIMIT_KEYS),
    })
}
