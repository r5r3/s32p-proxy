use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use async_trait::async_trait;
use clap::Parser;
use pingora::{
    Error, ErrorType, Result as PResult,
    http::{RequestHeader, ResponseHeader, StatusCode},
    listeners::tls::TlsSettings,
    proxy::{ProxyHttp, Session, http_proxy_service},
    server::{Server, ShutdownWatch, configuration::ServerConf},
    services::background::{BackgroundService, background_service},
    upstreams::peer::{HttpPeer, PeerOptions},
};
use rustls::crypto::{CryptoProvider, aws_lc_rs};

mod admind_channel;
mod browse_workers;
mod config;
mod conn_limit;
mod nss_listener;
mod responses;
mod session;
mod usage;
mod worker_manager;
mod worker_slots;

use s32p_directory::{
    Directory, ProxyDirectory, UserDoc, openbao::OpenBaoDirectory, yaml::YamlDirectory,
};
use s32p_support;
use session::{SessionMode, SessionStore};
use worker_manager::{WorkerEndpoint, WorkerHandle, WorkerManager};

#[derive(Parser, Debug)]
#[command(version, about = "S3 to POSIX proxy", long_about = None)]
struct Cli {
    #[arg(short, long, default_value = "etc/s32p-proxy.yaml")]
    config: PathBuf,
}

struct S3ProxyApp {
    directory:               Arc<dyn Directory>,
    workers:                 Arc<WorkerManager>,
    sessions:                Arc<SessionStore>,
    session_ttl:             Duration,
    routing:                 config::RoutingConfig,
    virtual_hosted_suffixes: Vec<String>, // from config.server.virtual_hosted_suffixes
    /// Per-IP concurrent-request cap + keep-alive idle override. The
    /// keep-alive setting is load-bearing — Pingora's default is to never
    /// time out an idle keep-alive connection.
    conn_limiter:            Arc<conn_limit::ConnectionLimiter>,
    /// Requests counted per access key, drained by `admind` over the channel
    /// and written there as `last_used_at` (`usage.rs`).
    usage:                   Arc<usage::UsageCounts>,
    /// `public_sharing.enabled`: whether anonymous requests can be served
    /// from published buckets at all (companion §17). Off: every
    /// unauthenticated request gets the same 403 as an unknown key.
    public_enabled:          bool,
}

/// Pingora background service that terminates worker processes on graceful
/// shutdown. Pingora flips its `ShutdownWatch` to `true` when SIGTERM/SIGQUIT
/// arrives; we await that, kill every worker, and let the grace period run
/// down on the now-empty slot map. SIGINT (fast shutdown) doesn't broadcast,
/// so this future never wakes — `kill_on_drop(true)` on the spawn `Command`
/// is what catches that path during runtime teardown.
struct WorkerShutdownService {
    workers: Arc<WorkerManager>,
}

#[async_trait]
impl BackgroundService for WorkerShutdownService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        if shutdown.changed().await.is_err() {
            return;
        }
        tracing::info!("graceful shutdown received; terminating worker processes");
        self.workers.shutdown().await;
        tracing::info!("all worker processes terminated");
    }
}

#[derive(Clone, Default)]
struct ProxyCtx {
    uid:               Option<u32>,
    username:          Option<String>,
    // Preserve original host EXACTLY (important for SigV4 verification in worker)
    orig_host:         Option<String>,
    // Selected worker profile (used as part of worker key)
    worker_profile:    Option<String>,
    // Selected upstream (per-user worker)
    upstream:          Option<WorkerEndpoint>,
    // Optional handle (for touch/logging)
    worker:            Option<Arc<WorkerHandle>>,
    // True when the proxy validated this request using a session credential
    // (rather than long-term creds). `upstream_request_filter` uses this to
    // inject `X-S32P-Validated: <worker_token>` so the gateway short-circuits
    // its own SigV4 re-check.
    session_validated: bool,
    // True when the request carried no credential at all and was authorized
    // against a published bucket's public name (companion §17). Same
    // `X-S32P-Validated` short-circuit: the proxy did the whole check.
    anonymous:         bool,
    // Source IP this request reserved a per-IP limiter slot for. `Some(ip)`
    // means `logging()` must `release(ip)` on completion; `None` means the
    // request bypassed the cap (loopback, UDS peer, or cap disabled). Set
    // in `request_filter` once admission has been granted.
    limiter_slot:      Option<std::net::IpAddr>,
}

impl ProxyCtx {
    fn set_user(&mut self, user: &UserDoc) {
        self.uid = Some(user.uid);
        self.username = Some(user.username.clone());
    }
}

/// Pingora background service that answers workers' name lookups.
///
/// The abstract socket is bound at startup, before Pingora's
/// `Server::bootstrap`, so a worker can be given the name in its environment
/// whenever it spawns; the accept loop needs the tokio runtime, so it starts
/// here. It is a service rather than something the first S3 request starts
/// lazily, because a browse worker's lookups arrive over the `admind` channel
/// and a proxy can serve those without ever seeing an S3 request.
struct NssListenerService {
    listener: Mutex<Option<std::os::unix::net::UnixListener>>,
}

#[async_trait]
impl BackgroundService for NssListenerService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some(std_listener) = self.listener.lock().unwrap().take() else {
            tracing::warn!("nss-proxy listener missing at start; lookups will fail");
            return;
        };
        // The handle is held for as long as this service runs: dropping it
        // aborts the accept loop and every worker's lookups fail.
        let _handle = match nss_listener::start_accept_loop(std_listener) {
            Ok(handle) => {
                tracing::info!("nss-proxy accept loop started");
                handle
            }
            Err(e) => {
                tracing::error!(error = %e, "nss-proxy accept loop failed to start");
                return;
            }
        };
        let _ = shutdown.changed().await;
    }
}

/// Whether a classified anonymous request may be proxied at all (companion
/// §17.4 step 4), on the classified op rather than just the path: exactly
/// `GetObject`/`HeadObject` with a key, plus — only when the owner enabled
/// listing (§17.10 Q8) — a bucket-level `ListObjectsV1`/`V2` with no key.
/// Object sub-resources (`?acl`, `?tagging`, `?versionId=…`, list-parts, …)
/// classify as other ops and are refused with the same uniform 403 — `?acl`
/// would name the owner.
fn anonymous_shape_allowed(
    op: &s32p_support::classifier::S3Op,
    key: Option<&str>,
    listable: bool,
) -> bool {
    use s32p_support::classifier::{ReadOp, S3Op};
    match (op, key) {
        (S3Op::Read(ReadOp::GetObject | ReadOp::HeadObject), Some(key)) => !key.is_empty(),
        (S3Op::Read(ReadOp::ListObjectsV1 | ReadOp::ListObjectsV2), None) => listable,
        _ => false,
    }
}

impl S3ProxyApp {
    /// The one refusal every branch of the anonymous path shares: a generic
    /// 403 `AccessDenied`, identical for every cause (companion §17.4).
    async fn deny_anonymous(session: &mut Session, req: &RequestHeader) -> PResult<bool> {
        responses::respond_s3_error(
            session,
            StatusCode::FORBIDDEN,
            responses::error_code::ACCESS_DENIED,
            "Access Denied",
            Some(req.uri.path()),
            None,
        )
        .await?;
        Ok(true)
    }

    /// The anonymous path (companion §17.4): `GET`/`HEAD` of a known object
    /// key from a published bucket — and, when the owner enabled listing
    /// (§17.10 Q8), a bucket-level list — read-only, served by the one worker
    /// per bucket running as the owner. Everything else is refused outright:
    /// every write verb, every object sub-resource (`?acl`, `?tagging`, … —
    /// `?acl` would name the owner, so only the exact `GetObject`/`HeadObject`
    /// ops are proxied), and bucket-level `GET` when listing is off. An
    /// unknown or unpublished name, the switch off, a path outside the public
    /// roots and a gone owner all get the same uniform 403. Only an overload
    /// of the public-worker ceiling is answered differently (503 `SlowDown`),
    /// because it is not an authorization answer.
    async fn handle_anonymous(
        &self,
        session: &mut Session,
        req: &RequestHeader,
        class: &s32p_support::classifier::S3RequestClass,
        action: &config::RouteAction,
        ctx: &mut ProxyCtx,
    ) -> PResult<bool> {
        if !self.public_enabled {
            tracing::debug!(path = req.uri.path(), "anonymous request; public sharing is disabled");
            return Self::deny_anonymous(session, req).await;
        }
        let profile = match action {
            config::RouteAction::Proxy { worker_profile } => worker_profile.as_str(),
            _ => return Self::deny_anonymous(session, req).await,
        };
        // Cheap gates before the directory read: only read verbs can ever be
        // served anonymously, and a bucket name is needed to resolve the
        // publication at all.
        if !matches!(req.method.as_str(), "GET" | "HEAD") {
            return Self::deny_anonymous(session, req).await;
        }
        let Some(bucket) = class.bucket.as_deref().filter(|b| !b.is_empty()) else {
            return Self::deny_anonymous(session, req).await;
        };
        let view = match self.directory.public_bucket_by_name(bucket).await {
            Ok(v) => v,
            Err(e) => {
                // Fail closed: a directory error is answered like a miss, and
                // logged, so it cannot be told apart from one either.
                tracing::warn!(error = %format!("{e:#}"), bucket, "public name lookup failed; refusing anonymously");
                return Self::deny_anonymous(session, req).await;
            }
        };
        let Some(view) = view else {
            return Self::deny_anonymous(session, req).await;
        };
        // The shape gate, on the classified op, not just the path.
        if !anonymous_shape_allowed(&class.op, class.key.as_deref(), view.listable) {
            return Self::deny_anonymous(session, req).await;
        }
        if !worker_manager::data_path_under_allowed_root(
            &view.data_path,
            self.workers.public_roots(),
        ) {
            tracing::warn!(
                bucket,
                data_path = %view.data_path,
                "published bucket outside allowed_public_data_path_roots; refusing"
            );
            return Self::deny_anonymous(session, req).await;
        }

        // Access log with the source IP and no uid: anonymous requests have
        // none (§17.8).
        let client_ip = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|sa| sa.ip().to_string())
            .unwrap_or_else(|| "unix".to_string());
        tracing::info!(
            client_ip = %client_ip,
            method = req.method.as_str(),
            path = req.uri.path(),
            bucket = %bucket,
            public_name = %view.public_name,
            "anonymous public request"
        );

        let access_key = worker_manager::public_worker_key(&view.bucket_id);
        let h = match self.workers.get_running(&access_key, profile).await {
            Some(h) => {
                h.touch();
                h
            }
            None => match self.workers.ensure_public_running(&view, profile).await {
                Ok(h) => h,
                Err(e)
                    if e.downcast_ref::<worker_manager::PublicRootRefused>().is_some()
                        || e.downcast_ref::<worker_manager::IdentityRefused>().is_some() =>
                {
                    // Outside the public roots, or the owner no longer exists:
                    // the bucket is dark, and the answer is the uniform 403.
                    Self::deny_anonymous(session, req).await?;
                    return Ok(true);
                }
                Err(e) if e.downcast_ref::<worker_manager::PublicCeilingReached>().is_some() => {
                    responses::respond_s3_error(
                        session,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SlowDown",
                        "too many public buckets are being served; retry later",
                        Some(req.uri.path()),
                        None,
                    )
                    .await?;
                    return Ok(true);
                }
                Err(e) => {
                    tracing::error!(error = %e, bucket, "failed to start public worker");
                    responses::respond_s3_error(
                        session,
                        StatusCode::SERVICE_UNAVAILABLE,
                        responses::error_code::SERVICE_UNAVAILABLE,
                        "failed to start worker",
                        Some(req.uri.path()),
                        None,
                    )
                    .await?;
                    return Ok(true);
                }
            },
        };

        ctx.worker_profile = Some(profile.to_string());
        ctx.upstream = Some(h.endpoint.clone());
        ctx.worker = Some(h);
        ctx.anonymous = true;
        Ok(false)
    }
}

#[async_trait]
impl ProxyHttp for S3ProxyApp {
    type CTX = ProxyCtx;

    fn new_ctx(&self) -> Self::CTX {
        ProxyCtx::default()
    }

    /// Fires before `request_filter`, after the first request's headers
    /// have been read on this connection. Used to override Pingora's
    /// `KeepaliveStatus::Infinite` default with a finite idle timeout,
    /// closing the "open one connection, sit on the FD forever after a
    /// completed request" path. The same timeout is reapplied each
    /// request — calling it every time is cheap and keeps the contract
    /// in one place.
    async fn early_request_filter(
        &self,
        session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> PResult<()> {
        let secs = self.conn_limiter.keepalive_idle_secs;
        if secs > 0 {
            session.set_keepalive(Some(secs));
        }
        Ok(())
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> PResult<bool> {
        // Per-IP admission control. Runs before any other work so a
        // throttled IP doesn't get to drive SigV4 verification, directory
        // lookups, or worker spawn. Loopback peers (and UDS — non-Inet
        // `client_addr`) bypass the cap; see `conn_limit.rs` for the
        // rationale. The slot is released in `logging()`.
        let peer_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        match self.conn_limiter.acquire(peer_ip) {
            conn_limit::AcquireOutcome::Acquired(ip) => {
                ctx.limiter_slot = Some(ip);
            }
            conn_limit::AcquireOutcome::Bypassed => {}
            conn_limit::AcquireOutcome::Throttled(ip) => {
                tracing::debug!(
                    client_ip = %ip,
                    "per-IP concurrency cap exceeded; returning 429 SlowDown"
                );
                let path = session.req_header().uri.path().to_string();
                responses::respond_slow_down(session, "request rate too high", Some(&path), 1)
                    .await?;
                return Ok(true);
            }
        }

        // Start background sweepers lazily (we are now inside tokio).
        self.workers.start_sweeper();
        self.workers.start_reconciler();
        self.sessions.start_cleanup();

        let start = Instant::now();

        // HTTP/2 sends authority in `:authority` instead of a `Host` header.
        // SigV4 always signs `host` (it's the canonical name for the authority),
        // so synthesize a `Host` header from `:authority` if missing — otherwise
        // verification fails with "signed header 'host' missing in request".
        if session.req_header().headers.get("host").is_none()
            && let Some(authority) = session.req_header().uri.authority()
        {
            let v = authority.as_str().to_string();
            session.req_header_mut().insert_header("host", &v)?;
        }

        // SECURITY: strip any client-supplied trust header. Only the proxy
        // itself is allowed to inject this in `upstream_request_filter`; a
        // request arriving with it from the public listener is either
        // confused (proxy chain?) or hostile (spoof attempt).
        session.req_header_mut().remove_header("x-s32p-validated");

        // IMPORTANT: clone header so we don't hold an immutable borrow of `session`
        let req: RequestHeader = session.req_header().clone();

        // Classify (no body required).
        // This logic is shared with the gateway now (in s32p-support),
        // so routing decisions won't drift.
        let class = s32p_support::classifier::classify_with_headers(
            req.method.as_str(),
            &req.uri,
            Some(&req.headers),
            &self.virtual_hosted_suffixes,
        );
        let key = s32p_support::classifier::class_key(&class);

        // Determine route action from config.
        // If routing for the specific class is not configured,
        // fall back to the "other" route.
        let (_selected_key, action) = match self.routing.class_map.get(key) {
            Some(a) => (key, a),
            None => match self.routing.class_map.get("other") {
                Some(a) => {
                    // Surface routing-config gaps so operators don't silently
                    // route a new class (e.g. `service`) through the
                    // catch-all `other` arm. Repeated noise here is a
                    // hint to add an explicit entry to `routing.class_map`.
                    tracing::warn!(
                        requested_class = key,
                        fallback_class = "other",
                        "no routing configured for class; falling back to 'other' — add an explicit class_map entry"
                    );
                    ("other", a)
                }
                None => {
                    return Err(Error::explain(
                        ErrorType::InternalError,
                        format!(
                            "no routing configured for class '{key}' and no fallback 'other' route"
                        ),
                    ));
                }
            },
        };

        tracing::debug!(
            ?class,
            class_key = key,
            ?action,
            "classified request and selected route action"
        );

        // 0) Anonymous requests: no `Authorization` header and no presign
        // params. They can only be served from a published bucket
        // (companion §17); every refusal on this path is the same uniform 403,
        // so an anonymous caller cannot distinguish "not published" from "does
        // not exist" from "disabled on this site".
        if s32p_support::request_is_anonymous(&req.uri, &req.headers) {
            return self.handle_anonymous(session, &req, &class, action, ctx).await;
        }

        let method = req.method.as_str();
        let path = req.uri.path();
        // SigV4 signature / STS token redacted to an 8-char prefix for
        // log output; everything else in the query passes through.
        let query_log =
            s32p_support::log_redact::redact_query_for_log(req.uri.query().unwrap_or(""));

        let host = req.headers.get("host").and_then(|v| v.to_str().ok()).map(|s| s.to_string());

        ctx.orig_host = host.clone();

        tracing::debug!(
            method = method,
            path = path,
            query = %query_log,
            host = host.as_deref().unwrap_or("<missing-host>"),
            "incoming request"
        );

        // Surface request shapes the classifier doesn't recognise.
        // `S3Op::Other` is the fallback bucket for verbs/paths/queries we
        // haven't explicitly classified — finding them in production logs
        // lets us decide whether to add an explicit branch (with its own
        // class key) or accept routing them via `class_map.other`. Includes
        // `user_agent` to identify the source client and `action` to show
        // where the request is being routed today.
        if matches!(class.op, s32p_support::classifier::S3Op::Other) {
            let user_agent = req
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<missing>");
            tracing::warn!(
                method = method,
                path = path,
                query = %query_log,
                host = host.as_deref().unwrap_or("<missing-host>"),
                user_agent = user_agent,
                action = ?action,
                "request classified as Other (unrecognised S3 op shape); consider adding an explicit classifier branch"
            );
        }

        // 1) Extract access key cheaply (no SigV4 check yet)
        let access_key = match s32p_support::extract_access_key_from_request(&req.uri, &req.headers)
        {
            Ok(k) => k,
            Err(e) => {
                // Verbose reason stays in the log; the client gets a generic
                // message. The error chain here only carries request-derived
                // parse detail (echoed client input), but reflecting it would
                // still violate the response/reason separation rule.
                tracing::warn!(error = %e, "failed to extract access key");
                responses::respond_s3_error(
                    session,
                    StatusCode::FORBIDDEN,
                    responses::error_code::ACCESS_DENIED,
                    "invalid or missing credentials",
                    Some(req.uri.path()),
                    None,
                )
                .await?;
                return Ok(true);
            }
        };

        // 2) Resolve access_key → user. Check the session store first: an
        // ephemeral session credential pre-empts the long-term Directory
        // lookup. SigV4 validation (with the ephemeral secret) happens here
        // too because the worker can't redo it later — workers don't have a
        // Directory and can't see the session store.
        let (user, session_validated) = if let Some(entry) = self.sessions.lookup(&access_key) {
            // Validate the session token bound at mint time. AWS S3 Express
            // sends it as `x-amz-s3session-token` on every data-plane request;
            // we require an exact, constant-time match against the value we
            // stored. This is the second factor on top of the ephemeral
            // secret: an attacker who scraped the access key from a log but
            // never saw the token cannot use the session.
            //
            // Checked before bucket/SigV4 so a probing caller cannot
            // distinguish "valid session, wrong everything else" from any
            // other 403 via the response — all session-bound rejections
            // share the same generic AccessDenied shape.
            //
            // Header-SigV4 requests carry the token in `x-amz-s3session-token`;
            // presigned URLs carry it in the query as `X-Amz-S3session-Token`
            // (boto3 / aws-cli SDK emit it this way for service=s3express).
            // Either form is acceptable; check header first, fall back to
            // query.
            let header_token = req
                .headers
                .get("x-amz-s3session-token")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let provided_token = header_token
                .or_else(|| presign_session_token_from_query(req.uri.query().unwrap_or("")))
                .unwrap_or_default();
            let provided_token = provided_token.as_str();
            let token_ok = provided_token.len() == entry.session_token.len()
                && constant_time_eq::constant_time_eq(
                    provided_token.as_bytes(),
                    entry.session_token.as_bytes(),
                );
            if !token_ok {
                tracing::debug!(
                    real_access_key = entry.real_access_key.as_str(),
                    token_present = !provided_token.is_empty(),
                    "session-token validation failed; rejecting"
                );
                responses::respond_s3_error(
                    session,
                    StatusCode::FORBIDDEN,
                    responses::error_code::ACCESS_DENIED,
                    "Access Denied",
                    Some(req.uri.path()),
                    None,
                )
                .await?;
                return Ok(true);
            }

            // Cross-bucket scope. A session minted for bucket A must not be
            // accepted on bucket B. The response is a generic AccessDenied:
            // a probing caller must not be able to distinguish "valid session,
            // wrong bucket" from any other 403 via the message body.
            if class.bucket.as_deref() != Some(entry.bucket.as_str()) {
                tracing::debug!(
                    session_bucket = entry.bucket.as_str(),
                    request_bucket = class.bucket.as_deref().unwrap_or("<none>"),
                    real_access_key = entry.real_access_key.as_str(),
                    "session credentials replayed against a different bucket; rejecting"
                );
                responses::respond_s3_error(
                    session,
                    StatusCode::FORBIDDEN,
                    responses::error_code::ACCESS_DENIED,
                    "Access Denied",
                    Some(req.uri.path()),
                    None,
                )
                .await?;
                return Ok(true);
            }

            // ReadOnly session: reject writes (proxy-side enforcement; the
            // worker can't tell ReadOnly from ReadWrite — they have the same
            // SigV4 shape — so this check must live here).
            if matches!(entry.mode, SessionMode::ReadOnly) && class.op.needs_write() {
                responses::respond_s3_error(
                    session,
                    StatusCode::FORBIDDEN,
                    responses::error_code::ACCESS_DENIED,
                    "session is ReadOnly; write operations are not permitted",
                    Some(req.uri.path()),
                    None,
                )
                .await?;
                return Ok(true);
            }

            // Re-check the real user via Directory every request. If the
            // operator revoked the long-term identity since the session was
            // minted, the session must die with it.
            let real_user =
                match self.directory.user_by_access_key(&entry.real_access_key).await.map_err(
                    |e| Error::explain(ErrorType::InternalError, format!("directory error: {e:#}")),
                )? {
                    Some(u) => u,
                    None => {
                        self.sessions.invalidate(&access_key);
                        responses::respond_s3_error(
                            session,
                            StatusCode::FORBIDDEN,
                            responses::error_code::ACCESS_DENIED,
                            "session owner has been removed",
                            Some(req.uri.path()),
                            None,
                        )
                        .await?;
                        return Ok(true);
                    }
                };

            // Validate SigV4 with the *ephemeral* secret bound to this
            // session. Same verifier as the long-term path; only the secret
            // differs.
            match s32p_support::verify_sigv4_request_any(
                req.method.as_str(),
                &req.uri,
                &req.headers,
                None,
                &entry.secret_key,
                Some(req.uri.path()),
            ) {
                Ok(()) => {}
                Err(rej) => {
                    tracing::debug!(
                        method = req.method.as_str(),
                        path = req.uri.path(),
                        reason = %rej.reason,
                        "session-signed request rejected at proxy SigV4 check"
                    );
                    responses::respond_hyper(session, rej.response, true).await?;
                    return Ok(true);
                }
            }

            (real_user, true)
        } else {
            // Long-term credentials: standard Directory lookup.
            match self.directory.user_by_access_key(&access_key).await.map_err(|e| {
                Error::explain(ErrorType::InternalError, format!("directory error: {e:#}"))
            })? {
                Some(u) => (u, false),
                None => {
                    responses::respond_s3_error(
                        session,
                        StatusCode::FORBIDDEN,
                        responses::error_code::INVALID_ACCESS_KEY_ID,
                        "unknown access key",
                        Some(req.uri.path()),
                        None,
                    )
                    .await?;
                    return Ok(true);
                }
            }
        };
        // A disabled key is refused here, before a worker, a bucket read or a
        // routing decision — whichever way it authenticated (§10.9 control 3).
        // The deprovisioning sweep sets the stamp when the document's username
        // no longer resolves, or resolves to another uid; an operator may set it
        // by hand. A session signed with the *ephemeral* secret dies with it
        // too: the long-term identity behind it is what was disabled.
        if let Some(disabled_at) = user.disabled_at {
            tracing::warn!(
                access_key = access_key.as_str(),
                username = user.username.as_str(),
                uid = user.uid,
                disabled_at,
                "refusing a request signed with a disabled access key"
            );
            if session_validated {
                self.sessions.invalidate(&access_key);
            }
            responses::respond_s3_error(
                session,
                StatusCode::FORBIDDEN,
                responses::error_code::ACCESS_DENIED,
                "access key is disabled",
                Some(req.uri.path()),
                None,
            )
            .await?;
            return Ok(true);
        }
        // Only a person's key reaches S3. A service credential — the web UI
        // backend's — exists to relay logins to `s32p-admind` and is refused
        // here exactly as an unknown key is, so that stealing it off the portal
        // host is not a way into the data its uid can read. A kind written by a
        // newer build is refused too: what it may do is not this build's to
        // guess. Here rather than at the lookup, so that a session minted before
        // the key became one dies with it, as a disabled key's does.
        if !user.kind.is_long_term() {
            tracing::warn!(
                access_key = access_key.as_str(),
                username = user.username.as_str(),
                uid = user.uid,
                kind = user.kind.as_str(),
                "refusing an S3 request signed with a key that is not a person's: a service \
                 credential authenticates nothing on this listener"
            );
            if session_validated {
                self.sessions.invalidate(&access_key);
            }
            responses::respond_s3_error(
                session,
                StatusCode::FORBIDDEN,
                responses::error_code::INVALID_ACCESS_KEY_ID,
                "unknown access key",
                Some(req.uri.path()),
                None,
            )
            .await?;
            return Ok(true);
        }
        ctx.set_user(&user);
        ctx.session_validated = session_validated;

        // 2.0) SSE reject. The gateway has no encryption path — any server-
        // side encryption variant (SSE-C, SSE-S3, SSE-KMS, SSE-KMS-DSSE)
        // would result in plaintext storage while the client believes its
        // body was encrypted at rest. Reject at the proxy with an AWS-shaped
        // 400 InvalidRequest before any routing decision, so the failure
        // surfaces immediately regardless of which class/action the request
        // would otherwise hit. No SigV4 pre-check needed — this is a
        // structural header-shape gate that exposes no routing or user state.
        if let Some(kind) = s32p_support::utils::detect_unsupported_sse(&req.headers) {
            tracing::info!(
                method = req.method.as_str(),
                path = req.uri.path(),
                access_key = %user.access_key,
                sse_kind = ?kind,
                "rejected server-side-encryption request (not supported by this proxy)"
            );
            let resp = s32p_support::s3resp::sse_not_supported(kind, Some(req.uri.path()));
            responses::respond_hyper(session, resp, /* close = */ true).await?;
            return Ok(true);
        }

        // 2a) If routing says NotImplemented: validate SigV4 first (unless we
        // already validated via session), then reply with NotImplemented.
        // Validating up front prevents unauthenticated callers from probing
        // the routing table.
        if let config::RouteAction::NotImplemented { message } = action {
            if !session_validated
                && validate_sigv4_header_only_or_reject(session, &req, &user).await?
            {
                return Ok(true); // already responded with auth/signature error
            }

            responses::respond_not_implemented(session, message, Some(req.uri.path()), None)
                .await?;
            return Ok(true);
        }

        // 2a*) AwsCompat: return the AWS-shaped feature-disabled response
        // for the specific op (200 + empty config for GetBucketVersioning,
        // 404 + ObjectLockConfigurationNotFoundError for Get-Object-Lock,
        // etc.), falling back to 501 for ops without an AWS equivalent.
        // Same SigV4 pre-check as NotImplemented — we never want to expose
        // the per-op response to unauthenticated probes.
        if let config::RouteAction::AwsCompat = action {
            if !session_validated
                && validate_sigv4_header_only_or_reject(session, &req, &user).await?
            {
                return Ok(true);
            }

            responses::respond_aws_compat(session, &class.op, Some(req.uri.path())).await?;
            return Ok(true);
        }

        // 2a') CreateSession: mint an ephemeral session for the caller, return
        // the AWS-shaped XML credentials. Sessions can't beget sessions —
        // CreateSession must be driven with long-term IAM creds.
        if let config::RouteAction::CreateSession = action {
            if session_validated {
                responses::respond_s3_error(
                    session,
                    StatusCode::BAD_REQUEST,
                    responses::error_code::INVALID_REQUEST,
                    "CreateSession requires long-term credentials",
                    Some(req.uri.path()),
                    None,
                )
                .await?;
                return Ok(true);
            }
            if validate_sigv4_header_only_or_reject(session, &req, &user).await? {
                return Ok(true);
            }

            let bucket = match class.bucket.as_deref() {
                Some(b) if !b.is_empty() => b.to_string(),
                _ => {
                    responses::respond_s3_error(
                        session,
                        StatusCode::BAD_REQUEST,
                        responses::error_code::INVALID_REQUEST,
                        "CreateSession requires a bucket",
                        Some(req.uri.path()),
                        None,
                    )
                    .await?;
                    return Ok(true);
                }
            };

            let mode = SessionMode::from_header(
                req.headers.get("x-amz-create-session-mode").and_then(|v| v.to_str().ok()),
            );

            let entry =
                match self.sessions.create(&user.access_key, &bucket, mode, self.session_ttl) {
                    Some(e) => e,
                    None => {
                        responses::respond_s3_error(
                            session,
                            StatusCode::SERVICE_UNAVAILABLE,
                            responses::error_code::SERVICE_UNAVAILABLE,
                            "session store is at capacity",
                            Some(req.uri.path()),
                            None,
                        )
                        .await?;
                        return Ok(true);
                    }
                };

            let body = s32p_support::s3xml::create_session_result_body(
                &entry.access_key,
                &entry.secret_key,
                &entry.session_token,
                entry.expires_at_system,
            )
            .map_err(|e| Error::explain(ErrorType::InternalError, format!("xml: {e}")))?;

            let resp =
                s32p_support::s3resp::response_bytes(StatusCode::OK, "application/xml", body, []);
            responses::respond_hyper(session, resp, /* close = */ false).await?;
            return Ok(true);
        }

        // 2b) Routing says Proxy: select worker profile
        let profile = match action {
            config::RouteAction::Proxy { worker_profile } => worker_profile.as_str(),
            config::RouteAction::NotImplemented { .. }
            | config::RouteAction::CreateSession
            | config::RouteAction::AwsCompat => {
                unreachable!()
            }
        };
        ctx.worker_profile = Some(profile.to_string());

        // 3) If worker already running: NO proxy-side SigV4 verify (just route).
        // Applies to both reads and writes: the worker re-validates SigV4 on
        // every request and now also enforces bucket-ACL access levels using
        // the snapshot the proxy stages into S32P_BUCKET_ACL at spawn (see
        // `worker_manager::format_bucket_acl`).
        if let Some(h) = self.workers.get_running(user.access_key.as_str(), profile).await {
            h.touch();
            ctx.upstream = Some(h.endpoint.clone());
            ctx.worker = Some(h);

            tracing::debug!(
                uid = user.uid,
                username = user.username.as_str(),
                profile = profile,
                addr = %ctx.upstream.clone().unwrap(),
                elapsed_ms = start.elapsed().as_millis(),
                "worker already running; routing without proxy-side sigv4 verify"
            );
            return Ok(false);
        }

        // 4) Worker not running: verify header-only before spawn (anti-DoS gate).
        // Skip if we already validated via session credentials above; sessions
        // sign with `s3express` and a different secret, which the long-term
        // path would reject.
        if !session_validated && validate_sigv4_header_only_or_reject(session, &req, &user).await? {
            return Ok(true); // already responded with auth/signature error, no spawn
        }

        // 5) Start worker on demand (profile-specific)
        // For session-validated requests, `access_key` is the ephemeral key
        // (not in the Directory). Look up buckets via `user.access_key`,
        // which we resolved to the real long-term identity earlier.
        let buckets = self
            .directory
            .buckets_for_access_key(&user.access_key)
            .await
            .map_err(|e| {
                Error::explain(ErrorType::InternalError, format!("directory buckets error: {e:#}"))
            })?
            .views;

        // Start worker with staged root
        let h = match self.workers.ensure_running(&user, &buckets, profile).await {
            Ok(h) => h,
            Err(e) if e.downcast_ref::<worker_manager::IdentityRefused>().is_some() => {
                // Already logged at warn by the worker manager with the
                // specifics; the client gets a deliberately generic 403.
                responses::respond_s3_error(
                    session,
                    StatusCode::FORBIDDEN,
                    responses::error_code::ACCESS_DENIED,
                    "access key is not bound to a valid unix identity",
                    Some(req.uri.path()),
                    None,
                )
                .await?;
                return Ok(true);
            }
            Err(e) => {
                tracing::error!(
                    uid = user.uid,
                    username = user.username.as_str(),
                    profile = profile,
                    error = %e,
                    "failed to start worker"
                );
                responses::respond_s3_error(
                    session,
                    StatusCode::SERVICE_UNAVAILABLE,
                    responses::error_code::SERVICE_UNAVAILABLE,
                    &format!("failed to start worker: {e:#}"),
                    Some(req.uri.path()),
                    None,
                )
                .await?;
                return Ok(true);
            }
        };

        let posix_root = h.posix_root.display().to_string();
        h.touch();
        ctx.upstream = Some(h.endpoint.clone());
        ctx.worker = Some(h);

        tracing::info!(
            uid = user.uid,
            username = user.username.as_str(),
            profile = profile,
            root = %posix_root,
            addr = %ctx.upstream.clone().unwrap(),
            elapsed_ms = start.elapsed().as_millis(),
            "worker started; routing request"
        );

        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PResult<Box<HttpPeer>> {
        let ep = ctx
            .upstream
            .clone()
            .ok_or_else(|| Error::explain(ErrorType::InternalError, "no upstream selected"))?;

        let peer = match ep {
            WorkerEndpoint::Tcp(addr) => {
                let mut peer = HttpPeer::new(addr, false, "localhost".to_string());

                let mut opts = PeerOptions::new();
                opts.tcp_recv_buf = Some(8 * 1024 * 1024); // 8 MiB receive buffer on the upstream TCP socket
                peer.options = opts;

                peer
            }
            WorkerEndpoint::Uds(path) => {
                // HttpPeer::new_uds returns Result<...> so map it into Pingora's error type.
                let peer = HttpPeer::new_uds(
                    path.to_string_lossy().as_ref(),
                    false,
                    "localhost".to_string(),
                )
                .map_err(|e| {
                    Error::explain(ErrorType::InternalError, format!("new_uds failed: {e}"))
                })?;

                // TCP-only socket options don't apply to UDS; leave options default.
                peer
            }
        };

        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> PResult<()>
    where
        Self::CTX: Send + Sync,
    {
        // IMPORTANT for SigV4: do NOT let Host change when proxying to 127.0.0.1:PORT
        if let Some(host) = ctx.orig_host.as_deref() {
            upstream_request.insert_header("Host", host)?;
        }

        // Stamp client IP onto the upstream request so the gateway can log it.
        // We *replace* any client-supplied X-Forwarded-For — clients shouldn't
        // be sending it, and trusting it would let them spoof the peer. Safe
        // for SigV4: AWS SDKs don't include x-forwarded-for in SignedHeaders,
        // so the worker's re-validation is unaffected.
        if let Some(addr) = session.client_addr() {
            // SocketAddr's Display includes the port for Inet variants ("ip:port");
            // strip it so the header is just the IP. Pingora's wrapper covers
            // both inet and unix; for unix sockets we just record "unix".
            let ip = addr
                .as_inet()
                .map(|sa| sa.ip().to_string())
                .unwrap_or_else(|| "unix".to_string());
            upstream_request.insert_header("X-Forwarded-For", ip)?;
        } else {
            upstream_request.remove_header("x-forwarded-for");
        }

        // Remove hop-by-hop headers (safe: usually not in SignedHeaders)
        upstream_request.remove_header("connection");
        upstream_request.remove_header("proxy-connection");
        upstream_request.remove_header("keep-alive");
        upstream_request.remove_header("te");
        upstream_request.remove_header("upgrade");

        // If this request was validated by the proxy itself — via a session
        // credential, or anonymously against a published bucket — hand the
        // worker its own per-spawn token so it can skip SigV4 re-validation.
        // The trust chain is: (a) connection is loopback/UDS, (b) header
        // present, (c) value matches the worker's env-loaded
        // `S32P_WORKER_TOKEN`. All three are checked in the gateway.
        if (ctx.session_validated || ctx.anonymous)
            && let Some(handle) = ctx.worker.as_ref()
        {
            upstream_request.insert_header("X-S32P-Validated", handle.worker_token.as_str())?;
        }

        tracing::debug!(
            uid = ctx.uid.unwrap_or(0),
            profile = ctx.worker_profile.as_deref().unwrap_or("<none>"),
            upstream = %ctx.upstream.as_ref().map(|ep| ep.to_string()).unwrap_or_else(|| "<none>".to_string()),
            "sending request upstream"
        );

        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        _ctx: &mut Self::CTX,
    ) -> PResult<()>
    where
        Self::CTX: Send + Sync,
    {
        // Response is not signed; safe to modify headers here.
        upstream_response.insert_header("Server", "s32p-proxy")?;
        upstream_response.remove_header("alt-svc");
        Ok(())
    }

    async fn logging(
        &self,
        session: &mut Session,
        e: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) {
        // Release the per-IP limiter slot reserved in `request_filter`.
        // Must run regardless of how the request terminated (success,
        // upstream error, body filter failure) so we don't leak counters
        // and eventually 429 a legitimate client.
        if let Some(ip) = ctx.limiter_slot.take() {
            self.conn_limiter.release(ip);
        }

        let status = session.response_written().map(|r| r.status.as_u16()).unwrap_or(0);

        // Usage for `admind`'s `last_used_at`: this request was served by a
        // worker of that key, and neither the proxy nor the worker refused its
        // credential. A key whose count stays empty is one nothing uses.
        if let Some(worker) = &ctx.worker {
            if !matches!(status, 401 | 403) {
                self.usage.record(worker.key.access_key.as_str());
            }
        }
        let client = session
            .client_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "<unknown>".to_string());
        let user_agent = session
            .req_header()
            .headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<missing>")
            .to_string();

        // Replicate Pingora's `Session::request_summary()` shape with the
        // SigV4 signature / STS token redacted to an 8-char prefix.
        // `request_summary()` formats as `"METHOD URI, Host: HOST"` and
        // would otherwise emit a presigned URL's full signature into
        // info-level access logs.
        let req_header = session.req_header();
        let host = req_header
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<missing>");
        let uri_log = s32p_support::log_redact::redact_uri_for_log(&req_header.uri);
        let summary = format!("{} {}, Host: {}", req_header.method, uri_log, host);

        if let Some(err) = e {
            tracing::warn!(
                client = %client,
                uid = ctx.uid.unwrap_or(0),
                username = ctx.username.as_deref().unwrap_or("<unknown>"),
                profile = ctx.worker_profile.as_deref().unwrap_or("<none>"),
                status = status,
                user_agent = user_agent.as_str(),
                error = %err,
                "{}",
                summary
            );
        } else {
            tracing::info!(
                client = %client,
                uid = ctx.uid.unwrap_or(0),
                username = ctx.username.as_deref().unwrap_or("<unknown>"),
                profile = ctx.worker_profile.as_deref().unwrap_or("<none>"),
                status = status,
                user_agent = user_agent.as_str(),
                "{}",
                summary
            );
        }
    }
}

/// Extract `X-Amz-S3session-Token` from a SigV4 presigned-URL query string.
///
/// Returns `None` if the param is absent or empty. Case-insensitive on the
/// key (botocore emits `X-Amz-S3session-Token`, lowercase variants are
/// accepted defensively). The value is percent-decoded by `form_urlencoded`.
fn presign_session_token_from_query(q: &str) -> Option<String> {
    if q.is_empty() {
        return None;
    }
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        if k.eq_ignore_ascii_case("x-amz-s3session-token") {
            let v = v.into_owned();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

async fn validate_sigv4_header_only_or_reject(
    session: &mut Session,
    req: &RequestHeader,
    user: &UserDoc,
) -> PResult<bool> {
    match s32p_support::verify_sigv4_request_any(
        req.method.as_str(),
        &req.uri,
        &req.headers,
        None, // proxy already selected `user` based on extracted access key
        &user.secret_key,
        Some(req.uri.path()),
    ) {
        Ok(()) => Ok(false),
        Err(rej) => {
            let client = session
                .client_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "<unknown>".to_string());
            let query_log =
                s32p_support::log_redact::redact_query_for_log(req.uri.query().unwrap_or(""));
            tracing::debug!(
                client = %client,
                method = req.method.as_str(),
                path = req.uri.path(),
                query = %query_log,
                username = user.username.as_str(),
                status = rej.response.status().as_u16(),
                reason = %rej.reason,
                "proxy sigv4 verification rejected request (pre-spawn gate)"
            );
            responses::respond_hyper(session, rej.response, /* close = */ true).await?;
            Ok(true)
        }
    }
}

/// Install aws-lc-rs as the process-wide rustls provider, ordered so the
/// fastest cipher is preferred.
///
/// Returns `false` if another component had already installed a provider,
/// in which case that provider's cipher order applies instead. pingora
/// installs `ring` from inside `TlsSettings::build()` (and ignores the
/// error if one is already present), so losing this race is a normal
/// condition, not a corrupted state — it costs a performance preference,
/// which is not worth aborting startup over.
#[must_use]
fn rustls_prefer_fast_cipher() -> bool {
    // Prefer AES-128 first, then AES-256.
    //
    // NOTE: rustls uses the provider’s cipher_suites order as server preference.
    // We keep CHACHA as a fallback after AES.
    use rustls::crypto::aws_lc_rs::cipher_suite::*;

    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        // TLS 1.3
        TLS13_AES_128_GCM_SHA256,
        //TLS13_AES_256_GCM_SHA384,
        //TLS13_CHACHA20_POLY1305_SHA256,

        // TLS 1.2 (ECDHE + AES-GCM), AES-128 first
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        //TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        //TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,

        // TLS 1.2 fallback
        //TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        //TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];

    CryptoProvider::install_default(provider).is_ok()
}

/// The three deployment facts only this process holds, for the `admind`
/// channel (`s32p_support::channel::ProxyFacts`).
///
/// The propagation figure is the sum this system has always written by hand in
/// two other places: the bucket cache's TTL, plus the reconciler's interval and
/// the grace it gives a worker it replaces. Everything a change has to outlast
/// before an S3 client sees it.
///
/// `server.listen` is deliberately not consulted for the endpoint. It is a
/// bind address, and answering with it would put `0.0.0.0:9000` into somebody's
/// client configuration — an answer that looks ready and fails, which is worse
/// than saying nothing.
fn proxy_facts(cfg: &config::Config) -> s32p_support::channel::ProxyFacts {
    let lifecycle = &cfg.workers.lifecycle;
    let seconds = cfg.auth.cache.buckets_ttl_secs
        + lifecycle.reconcile_interval_secs
        + lifecycle.reconcile_grace_secs;
    s32p_support::channel::ProxyFacts {
        endpoint:               cfg.server.public_endpoint.clone(),
        region:                 cfg.server.region.clone(),
        // Saturating rather than `as`: a TTL near `u64::MAX` parses as YAML,
        // and this number is printed to a person as a number of seconds.
        propagation_secs:       u32::try_from(seconds).unwrap_or(u32::MAX),
        public_sharing_enabled: cfg.public_sharing.enabled,
    }
}

fn main() -> Result<()> {
    // Must stay first. Every rustls consumer in this process reads the
    // process-level provider rather than installing its own: the TLS
    // listener, and reqwest inside the OpenBao directory client. Both
    // `ring` and `aws-lc-rs` are linked, so there is no unambiguous
    // built-in default for them to fall back on.
    //
    // Reported after the tracing subscriber is up — a warning here would
    // be emitted before there is anything to receive it.
    let cipher_pref_applied = rustls_prefer_fast_cipher();

    let cli = Cli::parse();

    // Load config first to get log level from config file
    let mut cfg = config::Config::from_path(&cli.config)?;

    // Resolve placeholders in the config (e.g., {{install_bin_dir}})
    // Determine the install_bin_dir: use the directory of the current executable
    let install_bin_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "target/debug".to_string());
    cfg.resolve_placeholders(&install_bin_dir)?;

    // Determine log level: config file takes precedence, then RUST_LOG env var, then default
    let log_filter = if let Some(log_level) = &cfg.server.log_level {
        log_level.clone()
    } else {
        std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string())
    };

    // Local-time formatter; offset is taken from libc's localtime_r so it
    // works even if a background thread already exists (e.g. allocator).
    let timer = tracing_subscriber::fmt::time::OffsetTime::new(
        s32p_support::utils::local_utc_offset(),
        time::format_description::well_known::Rfc3339,
    );
    let log_format = cfg.server.log_format.as_deref().unwrap_or("text");
    let builder = tracing_subscriber::fmt().with_timer(timer).with_env_filter(log_filter);
    match log_format {
        "json" => builder.json().init(),
        "text" => builder.init(),
        other => anyhow::bail!("server.log_format must be \"text\" or \"json\", got {other:?}"),
    }

    if !cipher_pref_applied {
        tracing::warn!(
            "a rustls CryptoProvider was already installed; \
             AES-128-first cipher preference not applied"
        );
    }

    // Build directory backend. One object serves the data path and the browse
    // workers, so one cache sits in front of the backend for both.
    let inner_directory: Arc<dyn ProxyDirectory> = match cfg.auth.backend {
        config::AuthBackend::Yaml => {
            let y = cfg.auth.yaml.as_ref().context("auth.yaml missing")?;
            s32p_support::secret_file::stat_or_reject(std::path::Path::new(&y.path))
                .context("auth.yaml.path")?;
            Arc::new(YamlDirectory::from_path(&y.path)?)
        }
        config::AuthBackend::OpenBao => {
            let o = cfg.auth.openbao.as_ref().context("auth.openbao missing")?;

            s32p_support::secret_file::stat_or_reject(std::path::Path::new(&o.role_id_file))
                .context("auth.openbao.role_id_file")?;
            let role_id = fs::read_to_string(&o.role_id_file)
                .with_context(|| format!("failed to read role_id_file {}", o.role_id_file))?
                .trim()
                .to_string();

            s32p_support::secret_file::stat_or_reject(std::path::Path::new(&o.secret_id_file))
                .context("auth.openbao.secret_id_file")?;
            let secret_id = fs::read_to_string(&o.secret_id_file)
                .with_context(|| format!("failed to read secret_id_file {}", o.secret_id_file))?
                .trim()
                .to_string();

            Arc::new(OpenBaoDirectory::new(
                o.address.clone(),
                o.approle_mount.clone(),
                role_id,
                secret_id,
                o.kv_mount.clone(),
                o.prefix.clone(),
            )?)
        }
    };

    // Optional TTL cache in front of the directory backend.
    //
    // Default-on for OpenBao (every uncached request hits Vault); off for
    // YAML (lookups are an in-memory HashMap clone — caching just adds a
    // lock cost). The user can flip either default by setting
    // `auth.cache.enabled` explicitly in YAML.
    let cache_enabled = cfg
        .auth
        .cache
        .enabled
        .unwrap_or(matches!(cfg.auth.backend, config::AuthBackend::OpenBao));
    let directory: Arc<dyn ProxyDirectory> = if cache_enabled {
        let cache_cfg = s32p_directory::CacheConfig {
            user_ttl:     std::time::Duration::from_secs(cfg.auth.cache.user_ttl_secs),
            buckets_ttl:  std::time::Duration::from_secs(cfg.auth.cache.buckets_ttl_secs),
            negative_ttl: std::time::Duration::from_secs(cfg.auth.cache.negative_ttl_secs),
            max_entries:  cfg.auth.cache.max_entries,
        };
        tracing::info!(
            backend = ?cfg.auth.backend,
            user_ttl_secs = cfg.auth.cache.user_ttl_secs,
            buckets_ttl_secs = cfg.auth.cache.buckets_ttl_secs,
            negative_ttl_secs = cfg.auth.cache.negative_ttl_secs,
            max_entries = cfg.auth.cache.max_entries,
            "directory cache enabled"
        );
        Arc::new(s32p_directory::CachingDirectory::new(inner_directory, cache_cfg))
    } else {
        tracing::info!(
            backend = ?cfg.auth.backend,
            "directory cache disabled"
        );
        inner_directory
    };

    let listen = cfg.server.listen.clone();

    // Bind the abstract NSS lookup socket up-front so the name is reserved
    // before any worker spawns. The accept loop is started lazily on the
    // first request, once Pingora's tokio runtime is up.
    let (nss_std_listener, nss_sock_env_value) =
        nss_listener::bind().context("failed to bind nss-proxy listener")?;

    let data_directory: Arc<dyn Directory> = directory.clone();
    let workers = WorkerManager::new(
        cfg.workers.clone(),
        cfg.server.clone(),
        nss_sock_env_value.clone(),
        data_directory,
        cfg.public_workers.clone().unwrap_or_default(),
    );
    if cfg.public_sharing.enabled {
        tracing::info!(
            max_active = cfg.public_workers.as_ref().map_or(8, |p| p.max_active),
            "public bucket sharing is ENABLED: published buckets are served anonymously, read-only"
        );
    }
    if workers.identity_check_active() {
        tracing::info!(
            ttl_secs = cfg.workers.identity_check.ttl_secs,
            "unix identity check active: getpwnam(username).uid must match the directory before a worker spawns"
        );
    } else if !cfg.workers.identity_check.enabled {
        tracing::warn!(
            "workers.identity_check.enabled = false: a directory entry whose uid no longer \
             belongs to its username will still get a worker spawned as that uid"
        );
    } else {
        tracing::info!(
            "unix identity check inert: proxy is not switching uid (not root, or \
             launcher.pass_user_flag_if_root = false)"
        );
    }

    let browse_directory: Arc<dyn s32p_directory::BrowseRootDirectory> = directory.clone();
    let browse = browse_workers::BrowseWorkers::new(
        &cfg.workers,
        &cfg.server,
        nss_sock_env_value.clone(),
        browse_directory,
    );
    if browse.is_some() && !cfg.workers.launcher.landlock {
        tracing::warn!(
            "workers.browse without launcher.landlock: browse workers see everything their \
             uid can, not only their roots"
        );
    }
    let admind_channel = match &cfg.admind_channel {
        Some(channel) => Some((
            admind_channel::bind(channel).context("failed to bind admind_channel.socket")?,
            PathBuf::from(&channel.socket),
        )),
        None => {
            if browse.is_some() {
                tracing::warn!(
                    "workers.browse is configured but admind_channel is not: nothing can ask \
                     a browse worker"
                );
            }
            None
        }
    };

    let sessions = Arc::new(SessionStore::new(
        cfg.session.max_active,
        Duration::from_secs(cfg.session.cleanup_interval_secs),
    ));
    // Cleanup task is started lazily from request_filter (same pattern as
    // WorkerManager::start_sweeper) — pingora's Server::bootstrap() runs
    // before the tokio runtime exists, so we can't spawn here.
    tracing::info!(
        ttl_secs = cfg.session.ttl_secs,
        cleanup_interval_secs = cfg.session.cleanup_interval_secs,
        max_active = cfg.session.max_active,
        "session store initialized"
    );

    let conn_limiter = Arc::new(conn_limit::ConnectionLimiter::new(&cfg.server.connection_limits));
    tracing::info!(
        per_ip = cfg.server.connection_limits.max_concurrent_requests_per_ip,
        keepalive_idle_secs = cfg.server.connection_limits.keepalive_idle_secs,
        loopback_bypass = cfg.server.connection_limits.trusted_loopback_bypass,
        "connection limiter initialized"
    );

    let usage = Arc::new(usage::UsageCounts::new());
    let channel_directory: Arc<dyn Directory> = directory.clone();

    let app = S3ProxyApp {
        directory,
        workers: workers.clone(),
        sessions,
        session_ttl: Duration::from_secs(cfg.session.ttl_secs),
        routing: cfg.routing.clone(),
        virtual_hosted_suffixes: cfg.server.virtual_hosted_suffixes.clone(),
        conn_limiter,
        usage: usage.clone(),
        public_enabled: cfg.public_sharing.enabled,
    };

    let pingora_conf = ServerConf {
        grace_period_seconds: Some(cfg.server.shutdown_grace_period_secs),
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, pingora_conf);
    server.bootstrap();

    let mut proxy = http_proxy_service(&server.configuration, app);

    if cfg.server.public_scheme == "https" {
        let key_path = cfg.server.tls_key_path.as_ref().unwrap();
        s32p_support::secret_file::stat_or_reject(std::path::Path::new(key_path))
            .context("server.tls_key_path")?;
        let mut tls_settings =
            TlsSettings::intermediate(cfg.server.tls_cert_path.as_ref().unwrap(), key_path)
                .context("failed to load TLS settings (check certificate/key paths and format)")?;
        tls_settings.enable_h2();
        proxy.add_tls_with_settings(&cfg.server.listen, None, tls_settings);
        tracing::info!("TLS enabled, listening on {}", listen);
    } else {
        proxy.add_tcp(&listen);
        tracing::info!("TLS disabled, listening on {}", listen);
    }

    server.add_service(proxy);
    server.add_service(background_service(
        "nss-lookup",
        NssListenerService { listener: Mutex::new(Some(nss_std_listener)) },
    ));
    let channel_workers = workers.clone();
    server.add_service(background_service("worker-shutdown", WorkerShutdownService { workers }));
    if let Some((listener, socket)) = admind_channel {
        let facts = proxy_facts(&cfg);
        // Said here because nobody else will say it. The portal cannot hand
        // anybody a working client configuration without this, and the person
        // who finds that out is a user staring at `<endpoint>` — who is told to
        // use the address they already use for S3, and is asked to carry no
        // message here. So this line is the whole of the operator's notice.
        match &facts.endpoint {
            Some(endpoint) => tracing::info!(
                endpoint,
                region = %facts.region,
                propagation_secs = facts.propagation_secs,
                "the admind channel reports this deployment's S3 facts"
            ),
            None => tracing::warn!(
                region = %facts.region,
                propagation_secs = facts.propagation_secs,
                "server.public_endpoint is not set: the self-service portal cannot show anybody \
                 a ready-to-use client configuration, and prints a placeholder for the address \
                 instead. Set it to the address S3 clients use for this proxy"
            ),
        }
        server.add_service(background_service(
            "admind-channel",
            admind_channel::AdmindChannelService::new(
                listener,
                socket,
                admind_channel::Channel {
                    browse,
                    directory: channel_directory,
                    workers: channel_workers,
                    usage,
                    facts,
                },
            ),
        ));
    }
    server.run_forever();
}

#[cfg(test)]
mod anonymous_shape_tests {
    use s32p_support::classifier::{MultipartOp, ReadOp, S3Op, WriteOp};

    use super::anonymous_shape_allowed;

    #[test]
    fn only_object_reads_are_proxied_anonymously_regardless_of_listing() {
        // The owner's listing flag never opens anything but a bucket list.
        for listable in [false, true] {
            assert!(anonymous_shape_allowed(
                &S3Op::Read(ReadOp::GetObject),
                Some("a/b.txt"),
                listable
            ));
            assert!(anonymous_shape_allowed(&S3Op::Read(ReadOp::HeadObject), Some("k"), listable));
            // Object sub-resources classify as their own ops and stay closed —
            // `?acl` would name the owner.
            for op in [
                S3Op::Read(ReadOp::GetObjectAcl),
                S3Op::Read(ReadOp::GetObjectTagging),
                S3Op::Read(ReadOp::GetBucketAcl),
                S3Op::Read(ReadOp::HeadBucket),
                S3Op::Read(ReadOp::GetBucketLocation),
                S3Op::Multipart(MultipartOp::ListParts { upload_id: "x".into() }),
                S3Op::Write(WriteOp::PutObject),
            ] {
                assert!(!anonymous_shape_allowed(&op, Some("k"), listable), "{op:?}");
                assert!(!anonymous_shape_allowed(&op, None, listable), "{op:?}");
            }
        }
        // An empty key is a bucket-level address, not an object read.
        assert!(!anonymous_shape_allowed(&S3Op::Read(ReadOp::GetObject), Some(""), false));
        assert!(!anonymous_shape_allowed(&S3Op::Read(ReadOp::GetObject), None, true));
    }

    #[test]
    fn bucket_list_is_proxied_only_when_the_owner_enabled_listing() {
        for op in [ReadOp::ListObjectsV1, ReadOp::ListObjectsV2] {
            assert!(anonymous_shape_allowed(&S3Op::Read(op.clone()), None, true));
            assert!(!anonymous_shape_allowed(&S3Op::Read(op.clone()), None, false));
            // A list with a key is not a list.
            assert!(!anonymous_shape_allowed(&S3Op::Read(op), Some("k"), true));
        }
        // Service-level list is never anonymous.
        assert!(!anonymous_shape_allowed(&S3Op::Read(ReadOp::ListBuckets), None, true));
    }
}
