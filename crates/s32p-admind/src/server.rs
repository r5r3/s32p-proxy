//! The listener and the router.

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use axum::{
    Router,
    response::{IntoResponse, Response},
};
use http::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use s32p_api::{ApiError, ErrorCode};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::{
    auth::{self, AuthState, Authenticated},
    source_filter::SourceFilter,
};

/// The peer's real address, taken from the accepted socket and injected into
/// every request.
///
/// Read from the connection and **never** from `X-Forwarded-For` or any other
/// header: those are client-supplied, and the source filter (companion §8.1)
/// would be a filter on a value the client chooses. Injected here because the
/// accept loop is the only place the true address exists.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

/// The routes this service serves. There are none yet: an authenticated request
/// to any path answers the error contract's `not_found`, which is also how an
/// unknown path is answered once there are real routes.
pub fn router(auth_state: AuthState) -> Router {
    Router::new()
        .fallback(not_found)
        // Over every route, the fallback included: an unauthenticated caller is
        // told it is unauthenticated, not which paths exist.
        .layer(axum::middleware::from_fn_with_state(auth_state, auth::authenticate))
        // Outermost, so the line is written for every request — including the
        // ones authentication refuses, which are the ones worth tracing.
        .layer(axum::middleware::from_fn(log_request))
}

/// One line per request, carrying the peer address and, once authentication has
/// succeeded, who the caller is.
///
/// At `info`, unlike the proxy's per-request logging: this service answers a
/// handful of requests a minute from a web UI backend and a CLI, so a request
/// log is affordable here and is the record an operator reaches for first — who
/// asked, for what, and what they got. The peer comes from [`PeerAddr`], which
/// is the accepted socket's address and never a client-supplied header.
///
/// This is **not** the audit trail. Companion §8.3 requires a structured event
/// per mutation, written when the mutation happens; this line is written for
/// every request, including the ones that never authenticated — which is
/// exactly what a bad signature leaves behind. `uid` and `access_key` are `-`
/// for those.
async fn log_request(request: Request<axum::body::Body>, next: axum::middleware::Next) -> Response {
    let peer = request.extensions().get::<PeerAddr>().map(|p| p.0);
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let started = std::time::Instant::now();

    let response = next.run(request).await;

    // Display-formatted, not `Debug`: a `String` field would be logged quoted,
    // and an operator greps this line for a bare address. A missing peer means
    // the accept loop did not set one, which is worth seeing rather than hiding.
    let peer = peer.map(|p| p.to_string()).unwrap_or_else(|| "unknown".to_string());
    let who = response.extensions().get::<Authenticated>();
    let uid = who.map_or_else(|| "-".to_string(), |w| w.uid.to_string());
    let access_key = who.map_or_else(|| "-".to_string(), |w| w.access_key.clone());
    let user = who.map_or_else(|| "-".to_string(), |w| w.username.clone());
    tracing::info!(
        peer = %peer,
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        uid = %uid,
        access_key = %access_key,
        user = %user,
        duration_ms = started.elapsed().as_millis(),
        "request"
    );
    response
}

/// Answers an authenticated request for anything that is not a route.
/// `log_request` records the peer, the path and the caller.
async fn not_found() -> impl IntoResponse {
    let body = ApiError::new(ErrorCode::NotFound);
    (body.http_status(), axum::Json(body))
}

/// Serve until `shutdown` resolves, then stop accepting.
///
/// In-flight connections are left to finish on their own: this phase serves
/// reads only, so there is nothing a half-finished request could have committed.
/// A mutation-carrying phase wants a drain with a deadline here, which is what
/// the proxy's `shutdown_grace_period_secs` does.
pub async fn serve(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    sources: SourceFilter,
    app: Router,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => accepted.context("accept")?,
            () = &mut shutdown => {
                tracing::info!("shutting down: no longer accepting connections");
                return Ok(());
            }
        };

        // Before the handshake: see `source_filter`. At `debug`, because there is
        // no request to log and a refused source that could make this service
        // write a line per connection would have a log-flooding lever.
        if !sources.allows(peer.ip()) {
            tracing::debug!(peer = %peer, "connection refused by allowed_source_cidrs");
            drop(stream);
            continue;
        }

        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    // A failed handshake is routine: a scanner, a plaintext
                    // client, a wrong CA. Not worth more than a debug line, and
                    // worth never being an error that stops the loop.
                    tracing::debug!(peer = %peer, error = %e, "TLS handshake failed");
                    return;
                }
            };

            // `hyper::service::service_fn` over the router, per axum's own
            // low-level TLS example: it is what lets the peer address be
            // attached per request without a separate connection-info layer.
            let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(PeerAddr(peer));
                app.clone().call(req)
            });

            if let Err(e) = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls_stream), service)
                .await
            {
                tracing::debug!(peer = %peer, error = %e, "connection ended with an error");
            }
        });
    }
}

/// `SIGTERM` or `SIGINT`. systemd sends the first; a terminal sends the second.
pub async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot listen for SIGTERM; only SIGINT will stop this");
            return std::future::pending().await;
        }
    };
    let mut int = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot listen for SIGINT");
            return std::future::pending().await;
        }
    };

    let which = tokio::select! {
        _ = term.recv() => "SIGTERM",
        _ = int.recv() => "SIGINT",
    };
    tracing::info!(signal = which, "shutdown requested");
}
