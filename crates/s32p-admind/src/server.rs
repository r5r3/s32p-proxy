//! The listener and the router.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
use axum::{Router, response::Response};
use http::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::{
    api::{self, ApiState},
    auth::{self, AuthState, Authenticated},
    credentials::{self, CredentialState},
    host_pin::{self, ServerNames},
    login::{self, LoginState},
    registration::RegistrationState,
    shares::SharesState,
    source_filter::SourceFilter,
};

// Connection limits. Constants rather than settings, like `auth::MAX_BODY_BYTES`:
// this service answers small requests at human rates, so each bound has one
// sensible value, and a knob would only ever be turned the unsafe way.
//
// Together they are what keeps a client that merely opens connections from
// taking the service down. `allowed_source_cidrs` does not help here: once the
// CLI runs on login nodes, every user on the cluster is an allowed source.

/// How long a connection may take to complete its TLS handshake. A connection
/// that sends nothing would otherwise hold a descriptor for as long as its
/// client likes.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a request head may take to arrive. hyper starts this clock whenever
/// it waits for a head — after the handshake, and again after each response — so
/// it bounds a trickled header and an idle keep-alive connection alike. The body
/// has its own bound, `auth::BODY_READ_TIMEOUT`.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// This clock is also what closes an idle connection a client is holding, so it
/// bounds how long a client may keep one in its pool. `s32p-api`'s pool drops
/// a connection first (`POOL_IDLE_TIMEOUT`), which is what keeps a request
/// from being sent down a connection this service has already closed.
///
/// It matters because the commands that carry a password read first and post
/// afterwards, with a person typing in between: `s32p keys rotate` lists the
/// caller's keys, prompts, and posts. Reusing the connection then failed with
/// rustls' "peer closed connection without sending TLS close_notify", and
/// reqwest does not retry a request with a body — so a slow typist could not
/// rotate a key at all.
#[cfg(test)]
const _: () = assert!(
    s32p_api::POOL_IDLE_TIMEOUT.as_secs() < HEADER_READ_TIMEOUT.as_secs(),
    "a client's pool must give a connection up before this service closes it"
);

/// Connections served at once, handshakes included.
///
/// Below systemd's default soft descriptor limit of 1024, so a flood reaches
/// this cap rather than the descriptor limit, and the OpenBao client and the
/// log still get descriptors when it does. At the cap the accept loop stops
/// accepting and the kernel's backlog holds the queue.
const MAX_CONNECTIONS: usize = 256;

/// Pause after an accept error that is not about one connection — out of
/// descriptors, or of memory. An immediate retry would fail the same way, in a
/// loop, writing a log line per iteration.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// The peer's real address, taken from the accepted socket and injected into
/// every request.
///
/// Read from the connection and **never** from `X-Forwarded-For` or any other
/// header: those are client-supplied, and the source filter (companion §8.1)
/// would be a filter on a value the client chooses. Injected here because the
/// accept loop is the only place the true address exists.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

/// The routes that exist only where the deployment configured them.
///
/// A struct rather than four more parameters: each one is `Option<_>` of a
/// state, they are always passed together, and at the call sites that have none
/// — every unit test of another route — `Features::default()` says that in one
/// word instead of four `None`s whose order has to be counted.
pub struct Features {
    /// The key routes of companion §10.1.
    pub credentials:  Option<CredentialState>,
    /// Registering and unregistering a bucket (§9).
    pub registration: Option<RegistrationState>,
    /// Sharing, and the local names that go with it (§4.4).
    pub shares:       Option<SharesState>,
    /// Publishing a bucket for anonymous read (§17).
    pub public:       Option<crate::public::PublicState>,
    /// Suggesting who to share with: present only where `directory_search`
    /// names a directory to ask (§15 Q8b).
    pub recipients:   Option<crate::recipients::RecipientsState>,
    /// What this deployment looks like to an S3 client (web UI §12 Q13).
    /// Always served where anything is: a deployment that knows none of it
    /// answers an empty object, which is what the portal renders as *ask an
    /// operator*.
    pub s3:           crate::s3::S3State,
}

impl Default for Features {
    fn default() -> Self {
        Self {
            credentials:  None,
            registration: None,
            shares:       None,
            public:       None,
            recipients:   None,
            s3:           crate::s3::S3State { facts: None },
        }
    }
}

/// The service: [`api::routes`], logout, the credential routes, the
/// registration routes and the share routes behind authentication and its per-uid limits; login
/// beside it, when a provider is configured; all of it behind the server-name
/// pin, and that behind the request log.
pub fn router(
    auth_state: AuthState,
    api_state: ApiState,
    login: Option<LoginState>,
    names: ServerNames,
    features: Features,
) -> Router {
    let Features { credentials, registration, shares, public, recipients, s3 } = features;
    let mut routes = api::routes(api_state)
        .merge(login::logout_routes(auth_state.tokens.clone()))
        .merge(crate::s3::routes(s3));
    if let Some(credentials) = credentials {
        routes = routes.merge(credentials::routes(credentials));
    }
    if let Some(registration) = registration {
        routes = routes.merge(crate::registration::routes(registration));
    }
    if let Some(shares) = shares {
        routes = routes.merge(crate::shares::routes(shares));
    }
    if let Some(public) = public {
        routes = routes.merge(crate::public::routes(public));
    }
    if let Some(recipients) = recipients {
        routes = routes.merge(crate::recipients::routes(recipients));
    }
    let uid_limits = auth_state.uid_limits.clone();
    let authenticated = routes
        // Behind authentication, which names the uid a request counts against;
        // over the reads too (companion §8.3).
        .layer(axum::middleware::from_fn_with_state(uid_limits, crate::ratelimit::per_uid))
        // Over every route, the fallback included: an unauthenticated caller is
        // told it is unauthenticated, not which paths exist.
        .layer(axum::middleware::from_fn_with_state(auth_state, auth::authenticate));
    let service = match login {
        // Beside authentication rather than behind it: login authenticates by
        // password, and a signature there is optional (companion §10.6).
        Some(login) => login::login_routes(login).merge(authenticated),
        None => authenticated,
    };
    // In front of login and authentication alike: a request addressed to another
    // listener is not looked at further (companion §8.1).
    let service = service.layer(axum::middleware::from_fn_with_state(names, host_pin::pin));
    // Outermost, so the line is written for every request — including the ones
    // authentication refuses, which are the ones worth tracing.
    service.layer(axum::middleware::from_fn(log_request))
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
    let status = response.status().as_u16();
    let duration_ms = started.elapsed().as_millis();
    macro_rules! line {
        ($level:ident) => {
            tracing::$level!(
                peer = %peer,
                method = %method,
                path = %path,
                status,
                uid = %uid,
                access_key = %access_key,
                user = %user,
                duration_ms,
                "request"
            )
        };
    }
    // A source already throttled is flooding, and its refusals are not worth a
    // line each at `info` (companion §8.3).
    if response.extensions().get::<crate::ratelimit::Throttled>().is_some() {
        line!(debug);
    } else {
        line!(info);
    }
    response
}

/// Serve until `shutdown` resolves, then stop accepting.
///
/// In-flight connections are **not** drained. Returning ends `block_on` in
/// `main`, and dropping the runtime cancels every connection task at its next
/// await, so a request half-way through is cut off. Acceptable while this
/// service serves reads only — a cancelled read leaves nothing half-written — but
/// a mutation-carrying phase needs a drain with a deadline here, which is what
/// the proxy's `shutdown_grace_period_secs` does.
///
/// Returns only on shutdown. No accept error ends the loop: an error that did
/// would make "open enough idle connections to exhaust the descriptor limit" a
/// way to stop the service.
pub async fn serve(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    sources: SourceFilter,
    app: Router,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        // A slot before the connection, so that at the cap nothing is accepted
        // that could not be served.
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
            // One connection's failure, reported for that connection alone.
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
            // Held for the connection's lifetime, whichever way it ends.
            let _slot = slot;

            let tls_stream =
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        // A failed handshake is routine: a scanner, a plaintext
                        // client, a wrong CA. Not worth more than a debug line, and
                        // worth never being an error that stops the loop.
                        tracing::debug!(peer = %peer, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(peer = %peer, "TLS handshake timed out");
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

            // The header timeout needs a timer: without one hyper does not
            // enforce it at all, whatever its documented default.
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

/// An accept error that concerns one connection — its client gave up between
/// the kernel queueing it and this process accepting it — as opposed to one
/// about the process, such as running out of descriptors.
fn is_connection_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
    matches!(e.kind(), ConnectionAborted | ConnectionRefused | ConnectionReset)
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
