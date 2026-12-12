//! Authentication: turning a request into an identity, or refusing it.
//!
//! SigV4, signed with the caller's own S3 credential and checked by the same
//! verifier the proxy uses (companion §8.1) — plus the one thing that verifier
//! deliberately does not do. On the S3 data path `UNSIGNED-PAYLOAD` is
//! legitimate and the body is never read; here the body *is* the operation, so
//! it is read, hashed and compared with the digest the signature covered.
//!
//! # Order
//!
//! Cheapest refusal first, and nothing that can be refused on the request's
//! shape costs a directory lookup:
//!
//! 1. `Authorization` parses, and its scope names service `s3`;
//! 2. the payload is declared signed — a hex digest, itself a signed header;
//! 3. the body is read, bounded by [`MAX_BODY_BYTES`];
//! 4. the access key is found — among the portal tokens in this process's
//!    memory, or else in the directory, at most [`MAX_CONCURRENT_LOOKUPS`]
//!    lookups at once and none for a source whose failed authentications have
//!    spent its allowance — and the signature verified, a failure spending the
//!    source's allowance;
//! 5. the body is compared with the declared digest;
//! 6. a portal token's use is counted.
//!
//! The body is read before the caller is known because the signature covers its
//! hash. That is what the bound is for.
//!
//! # Portal tokens
//!
//! A token ([`crate::tokens`]) is verified like a long-term key, against the
//! secret the token store holds, and costs no directory lookup and no lookup
//! slot. Its use is counted only at step 6, after the signature and the body
//! have both been verified: the access key is in the request log, and a lookup
//! that counted as use would let anyone who read it keep the token alive
//! without the secret. An ended token — expired, revoked, or lost in a restart —
//! is refused like an unknown key, but without a directory lookup: no directory
//! key may have a token's shape (`layout::validate_new_access_key`).
//!
//! # Service credentials
//!
//! A key of kind `service` — the web UI backend's — is verified by [`verify`]
//! like any other, because login takes it as the relaying agent's signature
//! (`crate::login`). Everywhere else, [`authenticate`] refuses it as an unknown
//! key: it is an operator's credential under some uid, and acting as that uid
//! — registering, sharing, issuing keys — is not what it exists for. The proxy
//! refuses it on the S3 listener for the same reason. So a stolen service
//! credential opens relayed logins, which still need a person's password, and
//! nothing more.
//!
//! # Failed authentications
//!
//! The lookup cap protects the directory, not this service: a flood of invented
//! keys still crowds out everyone while it lasts. So a failed authentication
//! spends its source's allowance — the one every login spends too
//! ([`crate::ratelimit`]) — and a source that has spent it is refused
//! `too_many_attempts` before its next lookup, its request line written at
//! `debug` rather than once per request (companion §8.3). Only failures spend it:
//! every user of a login node, and every portal user behind the web UI's host,
//! shares an address, and none of them should run out for succeeding. A portal
//! token is never refused by it; it costs no lookup to protect. Nor does an ended
//! one spend it: after a restart, every token a web UI or a login node holds
//! fails at once, and that is no flood.
//!
//! # What an unauthenticated caller can learn
//!
//! From the response, nothing about which access keys exist. An unknown key and
//! a wrong secret answer the same code ([`ErrorCode::InvalidCredentials`]), and
//! an unknown key is verified against [`DECOY_SECRET`] rather than refused
//! before the HMAC, so this process takes the same steps for both. That is not a
//! latency guarantee: the directory lookup dominates the time, and a document
//! that exists may take measurably longer to fetch than one that does not.
//!
//! A live portal token's access key is answered without a directory lookup, so
//! its timing can tell it apart from other keys. That says a token exists, which
//! its access key in a log line said already; using it still takes the secret.
//!
//! And a skewed clock answers `request_expired` whether or not the key exists —
//! the skew check does not depend on the secret, so reporting it only for real
//! keys would turn the one actionable authentication error into an existence
//! oracle.
//!
//! # Replay across listeners
//!
//! The proxy's S3 listener accepts the same credentials under the same service
//! name, so a header-signed request is valid on both for the length of the skew
//! window, wherever the paths overlap:
//!
//! - Every route here is under `/v1/`; with path-style S3 addressing that is a
//!   bucket named `v1`, which cannot exist (bucket names are 3–63 characters).
//! - With **virtual-hosted** addressing they do overlap: an object key starting
//!   `v1/` produces exactly such a path.
//!
//! A replay needs the signed request itself, which TLS on both listeners keeps
//! between the client and the endpoint it chose. Beyond that, this service
//! refuses any request not addressed to one of its `server_names` before it gets
//! here (`crate::host_pin`), so a request made for the proxy carries the wrong
//! name. The other direction is the proxy's to refuse, and rests on this
//! service's name not ending in one of the proxy's `virtual_hosted_suffixes`.

use std::{sync::Arc, time::Duration};

use axum::{
    body::{Body, Bytes},
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http::{HeaderValue, header::RETRY_AFTER, request::Parts};
use s32p_api::{ApiError, ErrorCode};
use s32p_directory::{Directory, KeyKind};
use s32p_support::{
    HEADER_SIGV4_MAX_SKEW, RequestTimeSkewed, SignedPayloadError, check_signed_payload_header,
    ephemeral::is_temporary_access_key, parse_authorization, verify_payload_matches,
    verify_sigv4_header_only,
};
use tokio::sync::Semaphore;

use crate::{
    config::RateLimitConfig,
    login::retry_after_secs,
    ratelimit::{RateLimits, SourceKey, Throttled, UidLimits},
    server::PeerAddr,
    tokens::PortalTokens,
};

/// The largest request body accepted, in bytes.
///
/// A constant rather than a setting. Phase 2 has no request bodies at all and
/// the largest the design foresees is a share or a key's scope list; a knob
/// would only ever be turned up, and the bound exists because the body is
/// buffered before the caller is known.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// How long the body may take to arrive once the head has.
///
/// hyper's header-read timeout stops at the end of the head, and the body is
/// read here, so this is where a client trickling a body it declared is cut
/// off. Without it, one byte a minute holds a connection slot indefinitely.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Directory lookups authentication may have in flight at once, across every
/// caller.
///
/// Authentication has to read the key's document before the signature can be
/// checked, so every request with a well-formed `Authorization` header — an
/// unknown key included — costs an OpenBao read, and that OpenBao is the one
/// the proxy's data path depends on. No limit keyed on the caller can bound
/// that: the uid is known only after the read, and every user of a login node
/// shares its source address. This cap bounds it whoever is sending
/// (companion §8.3). Sixteen is the bound one resolution's fan-out already
/// holds itself to against OpenBao.
///
/// It protects the directory, not this service: a flood still crowds out
/// legitimate callers for as long as it lasts.
pub const MAX_CONCURRENT_LOOKUPS: usize = 16;

/// How long a request waits for a lookup slot before it is refused as
/// `overloaded`. Long enough to absorb a burst — a page issues its calls
/// concurrently — and short enough that a flood turns into quick refusals
/// rather than connections held open.
pub const LOOKUP_WAIT: Duration = Duration::from_secs(2);

/// The SigV4 service every client signs for.
///
/// Clients sign with an S3 credential through a standard S3 signer, so `s3` is
/// what they send, and requiring it makes the contract explicit. The **region**
/// is deliberately not checked: there is no meaningful region in this
/// deployment, the signature binds whichever scope was used, and pinning one
/// would add a value that `s32p-ctl`, the web UI backend and this service must
/// agree on, with a signature failure as the only symptom when they do not.
const SIGV4_SERVICE: &str = "s3";

/// Verified against when the access key does not exist, so that an unknown key
/// takes the same steps here as a wrong secret. Without it "no such key" would
/// return before the HMAC and "wrong secret" after it — a difference in this
/// process's own work. It does not equalise latency, which is dominated by the
/// directory lookup before it.
const DECOY_SECRET: &str = "s32p-admind-decoy-secret-not-a-credential";

/// Who is asking. Inserted into the request for handlers, and into the response
/// so the request log can name the caller.
#[derive(Clone, Debug)]
pub struct Authenticated {
    pub access_key:   String,
    /// The directory's username for the key — what an operator reads in the log.
    pub username:     String,
    /// What every authorisation decision is made against (companion §8.2: no
    /// "on behalf of", every mutation checked against the caller's uid).
    pub uid:          u32,
    /// Whether a portal token signed, rather than a long-term key. Logout ends
    /// only a portal token.
    pub portal_token: bool,
    /// Whether a **service** credential signed (`kind: Service`) — the web
    /// UI's own. Only a login relayed under one may open a confirmation window
    /// (`crate::tokens`); a person signing their own login with a long-term
    /// key gets a token like `s32p login`'s.
    pub service:      bool,
}

#[derive(Clone)]
pub struct AuthState {
    /// Uncached: this service answers at human request rates, and a cached
    /// answer could lag a mutation it has just made (companion §6.2).
    pub directory:  Arc<dyn Directory>,
    /// Looked in before the directory.
    pub tokens:     Arc<PortalTokens>,
    /// Per source: spent by failed authentications here and by every login,
    /// which shares it (`LoginState::limits`).
    pub limits:     Arc<RateLimits>,
    /// Per uid, over every authenticated route (`ratelimit::per_uid`).
    pub uid_limits: Arc<UidLimits>,
    /// The slots of [`MAX_CONCURRENT_LOOKUPS`]. Shared by every clone of the
    /// state, so the cap is process-wide rather than per connection.
    lookups:        Arc<Semaphore>,
}

impl AuthState {
    pub fn new(
        directory: Arc<dyn Directory>,
        tokens: Arc<PortalTokens>,
        limits: &RateLimitConfig,
    ) -> Self {
        Self {
            directory,
            tokens,
            limits: Arc::new(RateLimits::new(limits)),
            uid_limits: Arc::new(UidLimits::new(&limits.per_uid)),
            lookups: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    }
}

/// The middleware in front of every route but login: [`verify`], then the
/// route, with the caller in the request for the handler and in the response for
/// the request log.
pub async fn authenticate(
    State(state): State<AuthState>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let (who, body) = match verify(&state, &parts, body).await {
        Ok(verified) => verified,
        Err(refused) => return refused,
    };
    // A service credential relays logins and does nothing else: see the module
    // docs. Answered as an unknown key is, and not counted against the source —
    // the signature was good, and the source is the web UI's host, which every
    // portal user shares.
    if who.service {
        tracing::warn!(
            access_key = %who.access_key,
            username = %who.username,
            uid = who.uid,
            path = parts.uri.path(),
            "refusing a service credential outside login: it authenticates nothing else"
        );
        return reply(ErrorCode::InvalidCredentials);
    }
    parts.extensions.insert(who.clone());
    let mut response = next.run(Request::from_parts(parts, Body::from(body))).await;
    response.extensions_mut().insert(who);
    response
}

/// Steps 1 to 6 of the module docs: the caller and the body the signature
/// covered, or the response that refuses the request.
///
/// Also what login runs when a relayed login carries a signature, which is
/// optional there but must verify when present (companion §10.6).
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
pub async fn verify(
    state: &AuthState,
    parts: &Parts,
    body: Body,
) -> Result<(Authenticated, Bytes), Response> {
    // 1. The header, and the service it was signed for.
    let auth = match parse_authorization(&parts.headers) {
        Ok(a) => a,
        Err(e) => return Err(refuse(ErrorCode::InvalidCredentials, None, &e)),
    };
    if auth.service != SIGV4_SERVICE {
        let reason = format!("signed for service {:?}, expected {SIGV4_SERVICE:?}", auth.service);
        return Err(refuse(ErrorCode::InvalidCredentials, Some(&auth.access_key), &reason));
    }

    // 2. A payload the signature can cover.
    let declared = match check_signed_payload_header(&parts.headers, &auth.signed_headers) {
        Ok(d) => d.to_string(),
        Err(e) => {
            let code = match e {
                SignedPayloadError::Unsigned(_) => ErrorCode::UnsignedPayload,
                _ => ErrorCode::MalformedRequest,
            };
            return Err(refuse(code, Some(&auth.access_key), &e));
        }
    };

    // 3. The body, bounded in size and in time.
    let body = read_body(body, Some(&auth.access_key)).await?;

    // 4. The caller, and the secret to verify against. A portal token is in this
    //    process's memory. Any other key is looked up in the directory, in one of
    //    a bounded number of slots, held for the lookup alone and given back
    //    before anything else.
    let source = SourceKey::peer(parts.extensions.get::<PeerAddr>().map(|p| p.0.ip()));
    let token = state.tokens.get(&auth.access_key);
    // A portal token's shape, and no live token: see the module docs.
    let ended = token.is_none() && is_temporary_access_key(&auth.access_key);
    let (caller, secret) = match &token {
        Some(token) => {
            let caller = Authenticated {
                access_key:   token.access_key.clone(),
                username:     token.meta.username.clone(),
                uid:          token.owner,
                portal_token: true,
                service:      false,
            };
            (Some(caller), token.secret_key.clone())
        }
        None if ended => (None, DECOY_SECRET.to_string()),
        None => {
            // Not for a source whose failed authentications have spent its
            // allowance: see the module docs.
            if let Err(retry) = state.limits.allows(&source) {
                return Err(throttled(retry, &auth.access_key));
            }
            let user = {
                let _slot = match tokio::time::timeout(LOOKUP_WAIT, state.lookups.acquire()).await {
                    Ok(slot) => slot.expect("the semaphore is never closed"),
                    Err(_) => {
                        let reason = format!("no directory lookup slot within {LOOKUP_WAIT:?}");
                        return Err(refuse(ErrorCode::Overloaded, Some(&auth.access_key), &reason));
                    }
                };
                match state.directory.user_by_access_key(&auth.access_key).await {
                    Ok(u) => u,
                    Err(e) => {
                        tracing::warn!(
                            access_key = %auth.access_key,
                            error = %format!("{e:#}"),
                            "directory lookup failed during authentication"
                        );
                        return Err(reply(ErrorCode::Internal));
                    }
                }
            };
            match user {
                // A disabled key authenticates nothing (§10.9 control 3), and
                // it is refused the way an unknown one is — verified against the
                // decoy secret, so a disabled key and a key that never existed
                // take the same path and the same time. A *portal token* is not
                // affected here: it carries its own ephemeral secret and no
                // document, so the sweep ends the person's tokens itself when it
                // disables their key.
                Some(user) if user.disabled_at.is_some() => {
                    tracing::warn!(
                        access_key = %auth.access_key,
                        username = %user.username,
                        uid = user.uid,
                        disabled_at = user.disabled_at,
                        "refusing an authentication with a disabled access key"
                    );
                    (None, DECOY_SECRET.to_string())
                }
                // A kind a newer build wrote: neither a person's key nor the
                // web UI's, so nothing this build may let it do — refused the
                // way a disabled one is, on login as everywhere else.
                Some(user) if !user.kind.is_long_term() && user.kind != KeyKind::Service => {
                    tracing::warn!(
                        access_key = %auth.access_key,
                        username = %user.username,
                        uid = user.uid,
                        kind = user.kind.as_str(),
                        "refusing an authentication with a key of a kind this build does not know"
                    );
                    (None, DECOY_SECRET.to_string())
                }
                Some(user) => {
                    let caller = Authenticated {
                        service:      user.kind == KeyKind::Service,
                        access_key:   user.access_key,
                        username:     user.username,
                        uid:          user.uid,
                        portal_token: false,
                    };
                    (Some(caller), user.secret_key)
                }
                None => (None, DECOY_SECRET.to_string()),
            }
        }
    };
    let verified = verify_sigv4_header_only(
        parts.method.as_str(),
        &parts.uri,
        &parts.headers,
        &auth,
        &secret,
        Some(HEADER_SIGV4_MAX_SKEW),
    );
    // Each refusal here is a failed authentication, which spends its source's
    // allowance — unless it was an ended token's: see the module docs.
    let failed = |code, reason: &dyn std::fmt::Display| {
        if !ended {
            let _ = state.limits.admit(&source);
        }
        refuse(code, Some(&auth.access_key), reason)
    };
    let who = match (caller, verified) {
        // Before the existence check, deliberately: see the module docs.
        (_, Err(e)) if e.downcast_ref::<RequestTimeSkewed>().is_some() => {
            return Err(failed(ErrorCode::RequestExpired, &e));
        }
        (Some(who), Ok(())) => who,
        (Some(_), Err(e)) => return Err(failed(ErrorCode::InvalidCredentials, &e)),
        (None, _) => return Err(failed(ErrorCode::InvalidCredentials, &"unknown access key")),
    };

    // 5. The body the signature covered, and no other.
    if let Err(e) = verify_payload_matches(&declared, &body) {
        return Err(refuse(ErrorCode::BodyHashMismatch, Some(&auth.access_key), &e));
    }

    // 6. A portal token's use, now that the request is verified: see the module
    //    docs.
    if token.is_some() {
        state.tokens.touch(&who.access_key);
    }

    Ok((who, body))
}

/// A request body, bounded in size and in time.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
pub async fn read_body(body: Body, access_key: Option<&str>) -> Result<Bytes, Response> {
    match tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, MAX_BODY_BYTES)).await
    {
        Ok(Ok(b)) => Ok(b),
        Ok(Err(e)) => {
            let reason = format!("body unreadable or larger than {MAX_BODY_BYTES} bytes: {e}");
            Err(refuse(ErrorCode::MalformedRequest, access_key, &reason))
        }
        Err(_) => {
            let reason = format!("body not received within {BODY_READ_TIMEOUT:?}");
            Err(refuse(ErrorCode::MalformedRequest, access_key, &reason))
        }
    }
}

pub(crate) fn reply(code: ErrorCode) -> Response {
    let body = ApiError::new(code);
    (body.http_status(), axum::Json(body)).into_response()
}

/// Refuse with a code, and keep the reason server-side.
///
/// At `debug`: the request log already records every refusal at `info` with
/// its peer and status, and the reason for a signature mismatch carries the
/// canonical request — useful when diagnosing a client, too verbose for every
/// scanner that reaches the socket.
fn refuse(code: ErrorCode, access_key: Option<&str>, reason: &dyn std::fmt::Display) -> Response {
    tracing::debug!(
        code = code.as_str(),
        access_key = access_key.unwrap_or("-"),
        reason = %reason,
        "request refused"
    );
    reply(code)
}

/// A source whose failed authentications have spent its allowance:
/// `429 too_many_attempts` with `Retry-After`, marked for the request log to
/// write at `debug`.
fn throttled(retry: Duration, access_key: &str) -> Response {
    let reason = "the source's failed authentications have spent its allowance";
    let mut response = refuse(ErrorCode::TooManyAttempts, Some(access_key), &reason);
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(retry_after_secs(retry)));
    response.extensions_mut().insert(Throttled);
    response
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use tower::ServiceExt;

    use super::*;
    use crate::{
        config::{SourceLimit, UidLimit},
        ratelimit::PLACE_WAIT,
    };

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn app() -> axum::Router {
        app_with(&RateLimitConfig::default()).0
    }

    /// A directory with one known key, `KNOWNKEY` of uid 4242, behind `limits`.
    fn app_with(limits: &RateLimitConfig) -> (axum::Router, AuthState) {
        let yaml = "version: 1\nusers:\n  - access_key: KNOWNKEY\n    secret_key: known-secret\n    \
                    username: someone\n    uid: 4242\n    gid: 4242\nbuckets: []\n";
        let dir = s32p_directory::yaml::YamlDirectory::from_str(yaml).expect("test directory");
        let dir = Arc::new(dir);
        let state = AuthState::new(dir.clone(), tokens(), limits);
        let router = crate::server::router(
            state.clone(),
            crate::api::ApiState::new(dir),
            None,
            names(),
            crate::server::Features::default(),
        );
        (router, state)
    }

    /// `request`, as if it arrived from `address`.
    fn from(address: &str, mut request: Request<Body>) -> Request<Body> {
        let peer = format!("{address}:40000").parse().unwrap();
        request.extensions_mut().insert(PeerAddr(peer));
        request
    }

    fn per_source(per_minute: u32) -> RateLimitConfig {
        RateLimitConfig { per_source: SourceLimit { per_minute }, ..RateLimitConfig::default() }
    }

    fn per_uid(per_minute: u32, concurrent: usize) -> RateLimitConfig {
        RateLimitConfig {
            per_uid: UidLimit { per_minute, concurrent },
            ..RateLimitConfig::default()
        }
    }

    fn tokens() -> Arc<PortalTokens> {
        Arc::new(PortalTokens::new(&crate::config::PortalTokenConfig::default()))
    }

    /// The name every test request is addressed to.
    fn names() -> crate::host_pin::ServerNames {
        crate::host_pin::ServerNames::new(&["admind.example".to_string()]).unwrap()
    }

    /// The service with `tokens`, over a directory that never answers. A request
    /// that reaches the directory hangs; under a paused clock, a timeout turns the
    /// hang into a failure.
    fn stalled_with(tokens: Arc<PortalTokens>) -> axum::Router {
        let stalled = Arc::new(Stalled);
        crate::server::router(
            AuthState::new(stalled.clone(), tokens, &RateLimitConfig::default()),
            crate::api::ApiState::new(stalled),
            None,
            names(),
            crate::server::Features::default(),
        )
    }

    /// A request signed as `s32p` signs one, to a route that does not exist: past
    /// authentication, the fallback answers `not_found`.
    fn signed(access_key: &str, secret_key: &str, body: &[u8]) -> Request<Body> {
        signed_to("/v1/nope", access_key, secret_key, body)
    }

    /// A request for `path`, signed as `s32p` signs one.
    fn signed_to(path: &str, access_key: &str, secret_key: &str, body: &[u8]) -> Request<Body> {
        let mut request = http::Request::builder()
            .method("GET")
            .uri(format!("https://admind.example:8081{path}"))
            .body(body.to_vec())
            .unwrap();
        let now = std::time::SystemTime::now();
        s32p_support::sign_request(&mut request, access_key, secret_key, "us-east-1", "s3", now)
            .unwrap();
        let (mut parts, body) = request.into_parts();
        // Origin-form, as hyper hands a request to the router.
        parts.uri = path.parse().unwrap();
        Request::from_parts(parts, Body::from(body))
    }

    async fn answer_without_the_directory(
        router: axum::Router,
        request: Request<Body>,
    ) -> (StatusCode, String) {
        tokio::time::timeout(LOOKUP_WAIT, answer_with(router, request))
            .await
            .expect("a portal token must not wait on the directory")
    }

    /// A directory whose lookups never return: an OpenBao that has stopped
    /// answering.
    struct Stalled;

    #[async_trait::async_trait]
    impl s32p_directory::PersonDirectory for Stalled {
        async fn buckets_for_uid(
            &self,
            _: u32,
        ) -> anyhow::Result<Option<s32p_directory::Resolved>> {
            std::future::pending().await
        }
    }

    #[async_trait::async_trait]
    impl s32p_directory::BrowseRootDirectory for Stalled {
        async fn browse_roots_for_uid(
            &self,
            _: u32,
        ) -> anyhow::Result<Option<Vec<s32p_directory::BrowseRootView>>> {
            std::future::pending().await
        }
    }

    #[async_trait::async_trait]
    impl Directory for Stalled {
        async fn user_by_access_key(
            &self,
            _: &str,
        ) -> anyhow::Result<Option<s32p_directory::UserDoc>> {
            std::future::pending().await
        }

        async fn buckets_for_access_key(
            &self,
            _: &str,
        ) -> anyhow::Result<s32p_directory::Resolved> {
            std::future::pending().await
        }

        async fn public_bucket_by_name(
            &self,
            _: &str,
        ) -> anyhow::Result<Option<s32p_directory::PublicBucketView>> {
            Ok(None)
        }
    }

    fn amz_now() -> (String, String) {
        let now = time::OffsetDateTime::now_utc();
        let stamp = now
            .format(time::macros::format_description!("[year][month][day]T[hour][minute][second]Z"))
            .unwrap();
        (stamp[..8].to_string(), stamp)
    }

    /// A request shaped like a signed one, with a signature that is wrong.
    fn shaped(
        access_key: &str,
        service: &str,
        date: (String, String),
        payload: Option<&str>,
        body: Vec<u8>,
    ) -> Request<Body> {
        let (day, stamp) = date;
        let mut b = Request::builder()
            .method("POST")
            .uri("/v1/nope")
            .header("host", "admind.example:8081")
            .header("x-amz-date", stamp)
            .header(
                "authorization",
                format!(
                    "AWS4-HMAC-SHA256 Credential={access_key}/{day}/us-east-1/{service}/aws4_request, \
                     SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={}",
                    "0".repeat(64)
                ),
            );
        if let Some(p) = payload {
            b = b.header("x-amz-content-sha256", p);
        }
        b.body(Body::from(body)).unwrap()
    }

    async fn answer(request: Request<Body>) -> (StatusCode, String) {
        answer_with(app(), request).await
    }

    /// For tests that need state shared across requests: every router built by
    /// `app()` has lookup slots of its own.
    async fn answer_with(router: axum::Router, request: Request<Body>) -> (StatusCode, String) {
        let response = router.oneshot(request).await.expect("the router is infallible");
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    fn code(c: &str) -> String {
        format!(r#"{{"error":"{c}"}}"#)
    }

    #[tokio::test]
    async fn no_authorization_is_invalid_credentials() {
        let request = Request::builder()
            .uri("/v1/nope")
            .header("host", "admind.example")
            .body(Body::empty())
            .unwrap();
        assert_eq!(answer(request).await, (StatusCode::UNAUTHORIZED, code("invalid_credentials")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_for_another_host_is_refused_before_authentication() {
        // Correctly signed, and for the proxy's name: a replay across listeners.
        // The directory never answers, so reaching authentication would hang.
        let tokens = tokens();
        let token = tokens.issue(4242, "alice").unwrap();
        let mut request = http::Request::builder()
            .method("GET")
            .uri("https://bucket.s3.example/v1/nope")
            .body(Vec::new())
            .unwrap();
        s32p_support::sign_request(
            &mut request,
            &token.access_key,
            &token.secret_key,
            "us-east-1",
            "s3",
            std::time::SystemTime::now(),
        )
        .unwrap();
        let (mut parts, body) = request.into_parts();
        parts.uri = "/v1/nope".parse().unwrap();
        let request = Request::from_parts(parts, Body::from(body));

        let answered = answer_without_the_directory(stalled_with(tokens.clone()), request).await;
        assert_eq!(answered, (StatusCode::MISDIRECTED_REQUEST, code("misdirected_request")));
        let now = tokens.get(&token.access_key).expect("live");
        assert_eq!(now.expires_at, token.expires_at, "never authenticated, so no use");
    }

    #[tokio::test]
    async fn a_signature_for_another_service_is_refused() {
        let r = shaped("KNOWNKEY", "execute-api", amz_now(), Some(EMPTY_SHA256), vec![]);
        assert_eq!(answer(r).await, (StatusCode::UNAUTHORIZED, code("invalid_credentials")));
    }

    #[tokio::test]
    async fn an_unsigned_payload_is_refused() {
        let r = shaped("KNOWNKEY", "s3", amz_now(), Some("UNSIGNED-PAYLOAD"), vec![]);
        assert_eq!(answer(r).await, (StatusCode::BAD_REQUEST, code("unsigned_payload")));
    }

    #[tokio::test]
    async fn a_missing_payload_digest_is_malformed() {
        let r = shaped("KNOWNKEY", "s3", amz_now(), None, vec![]);
        assert_eq!(answer(r).await, (StatusCode::BAD_REQUEST, code("malformed_request")));
    }

    #[tokio::test]
    async fn an_oversized_body_is_refused() {
        let r =
            shaped("KNOWNKEY", "s3", amz_now(), Some(EMPTY_SHA256), vec![b'x'; MAX_BODY_BYTES + 1]);
        assert_eq!(answer(r).await, (StatusCode::BAD_REQUEST, code("malformed_request")));
    }

    #[tokio::test]
    async fn an_unknown_key_and_a_wrong_signature_answer_alike() {
        let unknown =
            answer(shaped("NOSUCHKEY", "s3", amz_now(), Some(EMPTY_SHA256), vec![])).await;
        let wrong = answer(shaped("KNOWNKEY", "s3", amz_now(), Some(EMPTY_SHA256), vec![])).await;
        assert_eq!(unknown, (StatusCode::UNAUTHORIZED, code("invalid_credentials")));
        assert_eq!(unknown, wrong);
    }

    #[tokio::test]
    async fn a_skewed_clock_is_request_expired_whether_or_not_the_key_exists() {
        // The skew check does not depend on the secret. Reporting it only for
        // keys that exist would make `request_expired` an existence oracle.
        let old = || ("20200101".to_string(), "20200101T000000Z".to_string());
        let known = answer(shaped("KNOWNKEY", "s3", old(), Some(EMPTY_SHA256), vec![])).await;
        let unknown = answer(shaped("NOSUCHKEY", "s3", old(), Some(EMPTY_SHA256), vec![])).await;
        assert_eq!(known, (StatusCode::UNAUTHORIZED, code("request_expired")));
        assert_eq!(unknown, known);
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_stops_arriving_is_refused() {
        // Declared, and never sent. The clock is paused, so the timeout elapses
        // as soon as nothing else can make progress; the outer bound turns a
        // missing timeout into a failure rather than a hung test.
        let stalled =
            Body::from_stream(futures_util::stream::pending::<Result<Vec<u8>, std::io::Error>>());
        let (parts, _) =
            shaped("KNOWNKEY", "s3", amz_now(), Some(EMPTY_SHA256), vec![]).into_parts();
        let answered = tokio::time::timeout(
            BODY_READ_TIMEOUT * 2,
            answer(Request::from_parts(parts, stalled)),
        )
        .await
        .expect("a stalled body must be cut off, not waited for");
        assert_eq!(answered, (StatusCode::BAD_REQUEST, code("malformed_request")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_beyond_the_cap_is_refused_as_overloaded() {
        let stalled = Arc::new(Stalled);
        let state = AuthState::new(stalled.clone(), tokens(), &RateLimitConfig::default());
        let router = crate::server::router(
            state.clone(),
            crate::api::ApiState::new(stalled),
            None,
            names(),
            crate::server::Features::default(),
        );
        let request = || shaped("ANYKEY", "s3", amz_now(), Some(EMPTY_SHA256), vec![]);

        for _ in 0..MAX_CONCURRENT_LOOKUPS {
            let (r, req) = (router.clone(), request());
            tokio::spawn(async move { answer_with(r, req).await });
        }
        // Until every slot is held by a lookup that will never finish. Bounded,
        // so a slot that is not held across the lookup fails here, not hangs.
        for _ in 0..100_000 {
            if state.lookups.available_permits() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(state.lookups.available_permits(), 0, "the stalled lookups must hold the slots");

        let answered = tokio::time::timeout(LOOKUP_WAIT * 2, answer_with(router, request()))
            .await
            .expect("a request beyond the cap must be refused, not queued indefinitely");
        assert_eq!(answered, (StatusCode::SERVICE_UNAVAILABLE, code("overloaded")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_portal_token_is_verified_without_the_directory() {
        let tokens = tokens();
        let token = tokens.issue(4242, "alice").unwrap();
        let request = signed(&token.access_key, &token.secret_key, b"");
        let response = tokio::time::timeout(LOOKUP_WAIT, stalled_with(tokens).oneshot(request))
            .await
            .expect("a portal token must not wait on the directory")
            .expect("the router is infallible");

        assert_eq!(response.status(), StatusCode::NOT_FOUND, "authenticated, then no such route");
        let who = response.extensions().get::<Authenticated>().expect("the caller, for the log");
        assert_eq!(
            (who.uid, who.username.as_str(), who.access_key.as_str()),
            (4242, "alice", token.access_key.as_str())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_verified_request_counts_as_use_of_its_token() {
        let tokens = tokens();
        let token = tokens.issue(4242, "alice").unwrap();
        let request = signed(&token.access_key, &token.secret_key, b"");
        let answered = answer_without_the_directory(stalled_with(tokens.clone()), request).await;
        assert_eq!(answered, (StatusCode::NOT_FOUND, code("not_found")));

        let now = tokens.get(&token.access_key).expect("live");
        assert!(now.expires_at > token.expires_at, "the idle time starts again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_with_the_wrong_secret_is_refused_and_not_counted_as_use() {
        let tokens = tokens();
        let token = tokens.issue(4242, "alice").unwrap();
        let request = signed(&token.access_key, "not-the-secret", b"");
        let answered = answer_without_the_directory(stalled_with(tokens.clone()), request).await;
        assert_eq!(answered, (StatusCode::UNAUTHORIZED, code("invalid_credentials")));

        let now = tokens.get(&token.access_key).expect("live");
        assert_eq!(now.expires_at, token.expires_at, "a refused request is no use");
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_request_with_a_swapped_body_is_not_counted_as_use() {
        let tokens = tokens();
        let token = tokens.issue(4242, "alice").unwrap();
        let (parts, _) = signed(&token.access_key, &token.secret_key, b"signed").into_parts();
        let request = Request::from_parts(parts, Body::from("swapped"));
        let answered = answer_without_the_directory(stalled_with(tokens.clone()), request).await;
        assert_eq!(answered, (StatusCode::BAD_REQUEST, code(ErrorCode::BodyHashMismatch.as_str())));

        let now = tokens.get(&token.access_key).expect("live");
        assert_eq!(now.expires_at, token.expires_at, "a refused request is no use");
    }

    #[tokio::test(start_paused = true)]
    async fn a_finished_lookup_gives_its_slot_back() {
        let router = app();
        for _ in 0..MAX_CONCURRENT_LOOKUPS * 2 {
            let r = shaped("NOSUCHKEY", "s3", amz_now(), Some(EMPTY_SHA256), vec![]);
            assert_eq!(
                answer_with(router.clone(), r).await,
                (StatusCode::UNAUTHORIZED, code("invalid_credentials"))
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_lost_in_a_restart_costs_no_lookup_and_spends_nothing() {
        // A directory that never answers, and a store that never held the token.
        let stalled = Arc::new(Stalled);
        let state = AuthState::new(stalled.clone(), tokens(), &per_source(1));
        let router = crate::server::router(
            state.clone(),
            crate::api::ApiState::new(stalled),
            None,
            names(),
            crate::server::Features::default(),
        );
        let lost = format!("ASIA{}", "A".repeat(16));
        for _ in 0..5 {
            let request = from("10.0.0.7", signed(&lost, "its-secret", b""));
            let answered = tokio::time::timeout(LOOKUP_WAIT, answer_with(router.clone(), request))
                .await
                .expect("an ended token must not wait on the directory");
            assert_eq!(answered, (StatusCode::UNAUTHORIZED, code("invalid_credentials")));
        }
        let here = SourceKey::Address("10.0.0.7".parse().unwrap());
        assert_eq!(state.limits.allows(&here), Ok(()), "nothing was spent");
    }

    async fn body_of(response: Response) -> String {
        let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn a_disabled_key_authenticates_nothing_however_well_it_is_signed() {
        // The stamp the deprovisioning sweep sets, and what an operator sets by
        // hand (§10.9 control 3): a key whose person has left still has its
        // secret, so the signature is perfect and the answer is still no.
        let yaml = concat!(
            "version: 1\nusers:\n  - access_key: GONEKEY\n",
            "    secret_key: known-secret\n    username: departed\n",
            "    uid: 4242\n    gid: 4242\n    disabled_at: 1700000000\nbuckets: []\n"
        );
        let dir = Arc::new(s32p_directory::yaml::YamlDirectory::from_str(yaml).expect("yaml"));
        let state = AuthState::new(dir.clone(), tokens(), &RateLimitConfig::default());
        let router = crate::server::router(
            state,
            crate::api::ApiState::new(dir),
            None,
            names(),
            crate::server::Features::default(),
        );

        // Refused as an unknown key is, down to the code: a disabled key and one
        // that never existed take the same path and the same time.
        let answered = answer_with(router, signed("GONEKEY", "known-secret", b"")).await;
        assert_eq!(answered, (StatusCode::UNAUTHORIZED, code("invalid_credentials")));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_authentications_spend_their_source_and_then_its_lookups_are_refused() {
        let (router, state) = app_with(&per_source(2));
        let here = |request| from("10.0.0.7", request);
        let unknown = shaped("NOSUCHKEY", "s3", amz_now(), Some(EMPTY_SHA256), vec![]);
        for request in [unknown, signed("KNOWNKEY", "not-the-secret", b"")] {
            let answered = answer_with(router.clone(), here(request)).await;
            assert_eq!(answered, (StatusCode::UNAUTHORIZED, code("invalid_credentials")));
        }

        // The right secret, from the spent source: refused before the lookup.
        let right = here(signed("KNOWNKEY", "known-secret", b""));
        let response = router.clone().oneshot(right).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[RETRY_AFTER], "30");
        assert!(response.extensions().get::<Throttled>().is_some(), "for the log, at debug");
        assert_eq!(body_of(response).await, code("too_many_attempts"));

        // Another source is served, and so is a portal token from this one.
        let elsewhere = from("10.0.0.8", signed("KNOWNKEY", "known-secret", b""));
        let answered = answer_with(router.clone(), elsewhere).await;
        assert_eq!(answered, (StatusCode::NOT_FOUND, code("not_found")));
        let token = state.tokens.issue(4242, "someone").unwrap();
        let with_token = here(signed(&token.access_key, &token.secret_key, b""));
        let answered = answer_with(router.clone(), with_token).await;
        assert_eq!(answered, (StatusCode::NOT_FOUND, code("not_found")));

        tokio::time::advance(Duration::from_secs(30)).await;
        let again = here(signed("KNOWNKEY", "known-secret", b""));
        let answered = answer_with(router, again).await;
        assert_eq!(answered, (StatusCode::NOT_FOUND, code("not_found")), "it refills");
    }

    #[tokio::test(start_paused = true)]
    async fn a_verified_request_spends_nothing_of_its_source() {
        let (router, _) = app_with(&per_source(1));
        for _ in 0..5 {
            let request = from("10.0.0.7", signed("KNOWNKEY", "known-secret", b""));
            assert_eq!(answer_with(router.clone(), request).await.0, StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_uid_past_its_rate_is_refused_and_another_is_served() {
        let (router, state) = app_with(&per_uid(2, 4));
        for _ in 0..2 {
            let answered =
                answer_with(router.clone(), signed("KNOWNKEY", "known-secret", b"")).await;
            assert_eq!(answered, (StatusCode::NOT_FOUND, code("not_found")));
        }
        let response =
            router.clone().oneshot(signed("KNOWNKEY", "known-secret", b"")).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[RETRY_AFTER], "30");
        let who = response.extensions().get::<Authenticated>().expect("the caller, for the log");
        assert_eq!(who.uid, 4242);
        assert_eq!(body_of(response).await, code("too_many_requests"));

        let token = state.tokens.issue(4343, "other").unwrap();
        let other = signed(&token.access_key, &token.secret_key, b"");
        assert_eq!(answer_with(router, other).await, (StatusCode::NOT_FOUND, code("not_found")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_uid_with_every_place_taken_waits_and_is_then_refused() {
        let stalled = Arc::new(Stalled);
        let state = AuthState::new(stalled.clone(), tokens(), &per_uid(120, 2));
        let router = crate::server::router(
            state.clone(),
            crate::api::ApiState::new(stalled),
            None,
            names(),
            crate::server::Features::default(),
        );
        // A resolution that never finishes holds its place.
        let alice = state.tokens.issue(4242, "alice").unwrap();
        let buckets = || signed_to("/v1/buckets", &alice.access_key, &alice.secret_key, b"");
        for _ in 0..2 {
            let (r, req) = (router.clone(), buckets());
            tokio::spawn(async move { answer_with(r, req).await });
        }
        for _ in 0..100_000 {
            if state.uid_limits.in_flight(4242) == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(state.uid_limits.in_flight(4242), 2, "the stalled requests must hold them");

        let answered = tokio::time::timeout(PLACE_WAIT * 2, answer_with(router.clone(), buckets()))
            .await
            .expect("a request beyond the places must be refused, not queued indefinitely");
        assert_eq!(answered, (StatusCode::TOO_MANY_REQUESTS, code("too_many_requests")));

        let bob = state.tokens.issue(4343, "bob").unwrap();
        let other = signed(&bob.access_key, &bob.secret_key, b"");
        assert_eq!(answer_with(router, other).await, (StatusCode::NOT_FOUND, code("not_found")));
    }
}
