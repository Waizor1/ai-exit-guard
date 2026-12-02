use anyhow::Result;
use guard_store::config::Config;
use guard_store::{build_state, routes, worker};
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("guard_store=info,tower_http=info")),
        )
        .with(tracing_subscriber::fmt::layer().compact())
        .init();

    let cfg = Config::from_env()?;
    let bind_addr = cfg.bind_addr.clone();
    let state = build_state(cfg).await?;

    // Warm FX & supplier catalog eagerly on boot so the very first /catalog request is live.
    if let Err(e) = state.fx.refresh().await {
        warn!(error = %e, "initial Rapira FX refresh failed (will retry in background)");
    }
    if state.suppliers.is_configured() {
        if let Err(e) = state.suppliers.refresh_catalog().await {
            warn!(error = %e, "initial proxy supplier catalog refresh failed");
        }
    }

    worker::spawn_background_workers(state.clone());

    let app = routes::build_router(state);
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(%bind_addr, "guard-store listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    info!("guard-store stopped cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
