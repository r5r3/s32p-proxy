//! `s32p-webui` — the self-service portal.
//!
//! It serves the single-page app, relays a login to `s32p-admind`, which
//! performs the bind (web UI design §4.1), and keeps the portal token that
//! comes back in a session of its own (§3.3). The browser holds an opaque
//! cookie and nothing else.
//!
//! Unprivileged, and a different process from the proxy: it can act on the
//! bucket metadata of people who are signed in, and on nothing else (§2).

mod api;
mod buckets;
mod config;
mod keys;
mod public;
mod ratelimit;
mod recipients;
mod s3;
mod server;
mod session;
mod shares;
mod statics;
mod theme;
mod tls;

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use config::Config;
use tokio::net::TcpListener;

/// How often expired sessions and aged-out rate-limit entries are dropped.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Parser, Debug)]
#[command(name = "s32p-webui", about = "s32p self-service portal")]
struct Args {
    #[arg(long, default_value = "/etc/s32p/webui.yaml")]
    config: std::path::PathBuf,
    /// Check the configuration and exit without binding anything.
    #[arg(long)]
    check:  bool,
}

/// Install the process-level rustls crypto provider.
///
/// Before any rustls use, and for the reason `s32p-admind`'s `main` gives at
/// length: a workspace build links both `ring` and `aws-lc-rs`, so rustls finds
/// no unambiguous default and panics at the first handshake rather than at
/// compile time.
fn install_crypto_provider() -> bool {
    rustls::crypto::aws_lc_rs::default_provider().install_default().is_ok()
}

fn main() -> Result<()> {
    let provider_installed = install_crypto_provider();

    // Before tokio starts its workers: `time` will not determine the local
    // offset once other threads exist.
    let timer = tracing_subscriber::fmt::time::OffsetTime::local_rfc_3339().unwrap_or_else(|_| {
        tracing_subscriber::fmt::time::OffsetTime::new(
            time::UtcOffset::UTC,
            time::format_description::well_known::Rfc3339,
        )
    });
    tracing_subscriber::fmt()
        .with_timer(timer)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    if !provider_installed {
        tracing::warn!("a rustls CryptoProvider was already installed; using that one");
    }

    let args = Args::parse();
    let cfg = Config::load(&args.config)?;

    // Everything that can be refused before a socket opens, is: an operator
    // who learns about an unreadable service key from the first person trying
    // to sign in has an outage with no obvious cause.
    let service = cfg.admin_api.credentials()?;
    let trust = cfg.admin_api.trust()?;
    let tls = tls::server_config(&cfg.server.tls)?;
    let theme =
        theme::Theme::load(cfg.theme.dir.as_deref())?.named(cfg.theme.product_name.as_ref());
    let client =
        s32p_api::Client::new(&cfg.admin_api.url, trust).context("build the admin API client")?;

    if args.check {
        println!("configuration ok: {} -> {}", cfg.server.bind, client.base_url());
        return Ok(());
    }

    if service.is_none() {
        tracing::warn!(
            "no service credential is configured: logins are relayed unsigned, and the audit \
             trail will not tell them from a `s32p login`"
        );
    }

    if !statics::is_built() {
        tracing::warn!(
            "this binary carries no frontend: every page answers 503 with a note to run \
             `pixi run webui-build`"
        );
    }

    let sessions = Arc::new(session::Sessions::new(
        cfg.idle_timeout(),
        cfg.absolute_max(),
        cfg.session_limits(),
    ));
    let edge = Arc::new(ratelimit::Edge::new(&cfg.login.edge_rate_limit));
    let state = api::WebState {
        client: Arc::new(client),
        service,
        sessions: Arc::clone(&sessions),
        edge: Arc::clone(&edge),
        trusted_proxies: Arc::new(cfg.login.trusted_proxies.clone()),
        theme: Arc::new(theme),
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build the tokio runtime")?;

    runtime.block_on(async move {
        let listener = TcpListener::bind(cfg.server.bind)
            .await
            .with_context(|| format!("bind {}", cfg.server.bind))?;

        // Sessions and rate-limit entries expire whether or not anybody comes
        // back for them; without this the tokens of people who closed their
        // laptop would sit in memory until they did.
        tokio::spawn({
            let sessions = Arc::clone(&sessions);
            let edge = Arc::clone(&edge);
            async move {
                let mut tick = tokio::time::interval(SWEEP_INTERVAL);
                loop {
                    tick.tick().await;
                    let ended = sessions.sweep();
                    edge.sweep();
                    if ended > 0 {
                        tracing::debug!(ended, live = sessions.live(), "swept expired sessions");
                    }
                }
            }
        });

        tracing::info!(
            bind = %cfg.server.bind,
            admin_api = %state.client.base_url(),
            service_key = state.service.as_ref().map_or("-", |c| c.access_key()),
            theme = %state.theme.source(),
            idle_timeout_mins = cfg.session.idle_timeout_mins,
            absolute_max_hours = cfg.session.absolute_max_hours,
            "s32p-webui listening"
        );
        server::serve(listener, tls, server::router(state), server::shutdown_signal()).await
    })
}
