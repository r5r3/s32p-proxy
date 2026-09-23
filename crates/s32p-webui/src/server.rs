//! The listener, the router, and the headers every answer carries.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
use axum::{Router, response::Response};
use http::{HeaderValue, Request, header};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::{api::WebState, statics};

/// How long a connection may take to complete its TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a request head may take to arrive, and therefore also how long an
/// idle keep-alive connection is held.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Connections served at once, handshakes included. A browser opens a handful;
/// this is the bound that keeps somebody who only opens connections from
/// taking the portal down.
const MAX_CONNECTIONS: usize = 512;

/// Pause after an accept error that is about the process rather than one
/// connection — out of descriptors, or of memory.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// The content security policy of design §8.
///
/// `default-src 'none'` and then exactly what the page needs. No inline script
/// and no inline style — Vite emits files, not `<style>` blocks — and **no
/// external fetch of any kind**, which is what makes an operator-supplied
/// theme (§6.2) unable to talk to anything but this service. A stylesheet can
/// exfiltrate with `background: url(https://…)` otherwise, and the one-time
/// secret of §3.5 is what it would be aimed at.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
                   img-src 'self' data:; font-src 'self'; connect-src 'self'; \
                   frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// The peer's real address, from the accepted socket.
///
/// An extension rather than a header, so that no client can set it. The one
/// place a header is read instead is `X-Forwarded-For` from a peer the
/// operator has named in `trusted_proxies` (§8).
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

/// The API, and the SPA behind everything the API does not answer.
pub fn router(state: WebState) -> Router {
    crate::api::routes(state)
        .fallback(statics::serve)
        .layer(axum::middleware::from_fn(security_headers))
        .layer(axum::middleware::from_fn(log_request))
}

/// The headers of §8, on every answer including the errors.
async fn security_headers(
    request: Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    // Nothing under `/api/` is cacheable: every answer is about the person who
    // asked, and one of them carries a key's secret exactly once (§3.5). A
    // default, so a route that wants to say something stronger still can.
    if is_api && !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    // `/theme/*` sets its own, stricter policy (a sandbox around operator-
    // supplied files), so this one is a default and not an override.
    if !headers.contains_key("content-security-policy") {
        headers.insert("content-security-policy", HeaderValue::from_static(CSP));
    }
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    // Unconditional, because this service has no plaintext listener: the only
    // way to reach it is the way this header describes.
    //
    // **Without `includeSubDomains`, deliberately.** The portal is one host on
    // a site's domain, and this header would speak for all of its neighbours —
    // including any that are still http. That is the site's decision to make
    // in its own preload entry, not one to take from here.
    headers.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
    // A document from this origin shares no browsing-context group with
    // whatever opened it, so a page that opens the portal cannot reach into it
    // through `window.opener`. §3.5's show-once secret is the page this is for.
    headers.insert(CROSS_ORIGIN_OPENER_POLICY, HeaderValue::from_static("same-origin"));
    // Nothing this service serves is a subresource of another site — not the
    // SPA, not the theme.
    headers.insert(CROSS_ORIGIN_RESOURCE_POLICY, HeaderValue::from_static("same-origin"));
    // The portal needs no camera, no microphone, no location and no payment
    // instrument. Saying so is how a dependency that quietly starts wanting one
    // becomes visible.
    headers.insert(PERMISSIONS_POLICY, HeaderValue::from_static(PERMISSIONS));
    response
}

const CROSS_ORIGIN_OPENER_POLICY: &str = "cross-origin-opener-policy";
const CROSS_ORIGIN_RESOURCE_POLICY: &str = "cross-origin-resource-policy";
const PERMISSIONS_POLICY: &str = "permissions-policy";
const PERMISSIONS: &str =
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=()";

/// One line per request: who asked, for what, and what they got.
///
/// Bodies are never logged, on any path. This is where the password enters the
/// system (§4.1), and the cheapest way to be sure it is never written down is
/// for no code here to be able to write one.
async fn log_request(request: Request<axum::body::Body>, next: axum::middleware::Next) -> Response {
    let peer = request.extensions().get::<PeerAddr>().map(|p| p.0);
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let started = std::time::Instant::now();

    let response = next.run(request).await;

    let peer = peer.map_or_else(|| "unknown".to_string(), |p| p.to_string());
    let status = response.status().as_u16();
    let duration_ms = started.elapsed().as_millis();
    // The SPA's own files are a page load's worth of lines each time somebody
    // opens the portal; the API is what an operator reads this log for.
    if path.starts_with("/api/") {
        tracing::info!(peer = %peer, method = %method, path = %path, status, duration_ms, "request");
    } else {
        tracing::debug!(peer = %peer, method = %method, path = %path, status, duration_ms, "request");
    }
    response
}

/// Serve until `shutdown` resolves.
///
/// Modelled on `s32p-admind`'s accept loop, and for the same reasons: a slot
/// taken before the connection is accepted, so nothing is accepted that cannot
/// be served; no accept error ends the loop, so "open enough connections"
/// cannot stop the service.
pub async fn serve(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    app: Router,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        let next = async {
            let slot =
                Arc::clone(&slots).acquire_owned().await.expect("the semaphore is never closed");
            (slot, listener.accept().await)
        };
        let (slot, accepted) = tokio::select! {
            n = next => n,
            () = &mut shutdown => break,
        };

        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) if is_connection_error(&e) => {
                tracing::debug!(error = %e, "a connection failed before it was accepted");
                continue;
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    pause_ms = ACCEPT_ERROR_BACKOFF.as_millis(),
                    "accept failed; pausing before the next accept"
                );
                drop(slot);
                tokio::select! {
                    () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => continue,
                    () = &mut shutdown => break,
                }
            }
        };

        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let tls_stream =
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(peer = %peer, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(peer = %peer, "TLS handshake timed out");
                        return;
                    }
                };

            let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(PeerAddr(peer));
                app.clone().call(req)
            });

            let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT);

            if let Err(e) = builder.serve_connection(TokioIo::new(tls_stream), service).await {
                tracing::debug!(peer = %peer, error = %e, "connection ended with an error");
            }
        });
    }

    tracing::info!("shutting down: no longer accepting connections");
    Ok(())
}

fn is_connection_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
    matches!(e.kind(), ConnectionAborted | ConnectionRefused | ConnectionReset)
}

/// `SIGTERM` or `SIGINT`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_says_what_section_8_says() {
        for directive in [
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "img-src 'self' data:",
            "font-src 'self'",
            "connect-src 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
            "form-action 'self'",
        ] {
            assert!(CSP.contains(directive), "the policy is missing {directive}: {CSP}");
        }
        assert!(!CSP.contains("unsafe-inline"), "no inline script or style: {CSP}");
        assert!(!CSP.contains("http"), "nothing external at all: {CSP}");
    }

    #[tokio::test]
    async fn every_answer_carries_the_isolation_headers_too() {
        use tower::ServiceExt;

        let app = Router::new()
            .route("/", axum::routing::get(|| async { "an answer" }))
            .layer(axum::middleware::from_fn(security_headers));
        let response = app
            .oneshot(
                Request::builder().uri("/").body(axum::body::Body::empty()).expect("a request"),
            )
            .await
            .expect("an answer");
        let headers = response.headers();
        assert_eq!(headers[CROSS_ORIGIN_OPENER_POLICY], "same-origin");
        assert_eq!(headers[CROSS_ORIGIN_RESOURCE_POLICY], "same-origin");
        assert_eq!(headers[PERMISSIONS_POLICY], PERMISSIONS);
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        // The portal speaks for its own host and not for its neighbours.
        let hsts = headers[header::STRICT_TRANSPORT_SECURITY].to_str().expect("ascii");
        assert!(!hsts.contains("includeSubDomains"), "{hsts}");
    }
}
