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
//! 4. the access key is looked up — at most [`MAX_CONCURRENT_LOOKUPS`] at once —
//!    and the signature verified;
//! 5. the body is compared with the declared digest.
//!
//! The body is read before the caller is known because the signature covers its
//! hash. That is what the bound is for.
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
//! And a skewed clock answers `request_expired` whether or not the key exists —
//! the skew check does not depend on the secret, so reporting it only for real
//! keys would turn the one actionable authentication error into an existence
//! oracle.
//!
//! # Replay across listeners
//!
//! `Host` is not checked, and the proxy's S3 listener accepts the same
//! credentials under the same service name, so a header-signed request is valid
//! on both for the length of the skew window. What keeps that from mattering
//! today is worth knowing before any of it changes:
//!
//! - A replay needs the signed request itself, which TLS on both listeners keeps
//!   between the client and the endpoint it chose.
//! - The paths overlap only partly. Every route here is under `/v1/`; with
//!   path-style S3 addressing that is a bucket named `v1`, which cannot exist
//!   (bucket names are 3–63 characters). With **virtual-hosted** addressing they
//!   do overlap: an object key starting `v1/` produces exactly such a path, and
//!   the proxy reads a request carrying this service's `Host` as addressing a
//!   bucket whenever that hostname ends in one of its `virtual_hosted_suffixes`.
//!
//! Pinning `Host` to this service's configured name closes both directions, and
//! is required before the first endpoint that mutates (companion §8.1).

use std::{sync::Arc, time::Duration};

use axum::{
    body::Body,
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use s32p_api::{ApiError, ErrorCode};
use s32p_directory::Directory;
use s32p_support::{
    HEADER_SIGV4_MAX_SKEW, RequestTimeSkewed, SignedPayloadError, check_signed_payload_header,
    parse_authorization, verify_payload_matches, verify_sigv4_header_only,
};
use tokio::sync::Semaphore;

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
    pub access_key: String,
    /// The directory's username for the key — what an operator reads in the log.
    pub username:   String,
    /// What every authorisation decision is made against (companion §8.2: no
    /// "on behalf of", every mutation checked against the caller's uid).
    pub uid:        u32,
}

#[derive(Clone)]
pub struct AuthState {
    /// Uncached: this service answers at human request rates, and a cached
    /// answer could lag a mutation it has just made (companion §6.2).
    pub directory: Arc<dyn Directory>,
    /// The slots of [`MAX_CONCURRENT_LOOKUPS`]. Shared by every clone of the
    /// state, so the cap is process-wide rather than per connection.
    lookups:       Arc<Semaphore>,
}

impl AuthState {
    pub fn new(directory: Arc<dyn Directory>) -> Self {
        Self { directory, lookups: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)) }
    }
}

pub async fn authenticate(
    State(state): State<AuthState>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();

    // 1. The header, and the service it was signed for.
    let auth = match parse_authorization(&parts.headers) {
        Ok(a) => a,
        Err(e) => return refuse(ErrorCode::InvalidCredentials, None, &e),
    };
    if auth.service != SIGV4_SERVICE {
        let reason = format!("signed for service {:?}, expected {SIGV4_SERVICE:?}", auth.service);
        return refuse(ErrorCode::InvalidCredentials, Some(&auth.access_key), &reason);
    }

    // 2. A payload the signature can cover.
    let declared = match check_signed_payload_header(&parts.headers, &auth.signed_headers) {
        Ok(d) => d.to_string(),
        Err(e) => {
            let code = match e {
                SignedPayloadError::Unsigned(_) => ErrorCode::UnsignedPayload,
                _ => ErrorCode::MalformedRequest,
            };
            return refuse(code, Some(&auth.access_key), &e);
        }
    };

    // 3. The body, bounded in size and in time.
    let body =
        match tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, MAX_BODY_BYTES))
            .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                let reason = format!("body unreadable or larger than {MAX_BODY_BYTES} bytes: {e}");
                return refuse(ErrorCode::MalformedRequest, Some(&auth.access_key), &reason);
            }
            Err(_) => {
                let reason = format!("body not received within {BODY_READ_TIMEOUT:?}");
                return refuse(ErrorCode::MalformedRequest, Some(&auth.access_key), &reason);
            }
        };

    // 4. The caller, in one of a bounded number of lookup slots. The slot is
    //    held for the lookup alone and given back before anything else.
    let user = {
        let _slot = match tokio::time::timeout(LOOKUP_WAIT, state.lookups.acquire()).await {
            Ok(slot) => slot.expect("the semaphore is never closed"),
            Err(_) => {
                let reason = format!("no directory lookup slot within {LOOKUP_WAIT:?}");
                return refuse(ErrorCode::Overloaded, Some(&auth.access_key), &reason);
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
                return reply(ErrorCode::Internal);
            }
        }
    };
    let secret = user.as_ref().map_or(DECOY_SECRET, |u| u.secret_key.as_str());
    let verified = verify_sigv4_header_only(
        parts.method.as_str(),
        &parts.uri,
        &parts.headers,
        &auth,
        secret,
        Some(HEADER_SIGV4_MAX_SKEW),
    );
    let user = match (user, verified) {
        // Before the existence check, deliberately: see the module docs.
        (_, Err(e)) if e.downcast_ref::<RequestTimeSkewed>().is_some() => {
            return refuse(ErrorCode::RequestExpired, Some(&auth.access_key), &e);
        }
        (Some(user), Ok(())) => user,
        (Some(_), Err(e)) => {
            return refuse(ErrorCode::InvalidCredentials, Some(&auth.access_key), &e);
        }
        (None, _) => {
            return refuse(
                ErrorCode::InvalidCredentials,
                Some(&auth.access_key),
                &"unknown access key",
            );
        }
    };

    // 5. The body the signature covered, and no other.
    if let Err(e) = verify_payload_matches(&declared, &body) {
        return refuse(ErrorCode::BodyHashMismatch, Some(&auth.access_key), &e);
    }

    let who = Authenticated {
        access_key: user.access_key,
        username:   user.username,
        uid:        user.uid,
    };
    parts.extensions.insert(who.clone());
    let mut response = next.run(Request::from_parts(parts, Body::from(body))).await;
    response.extensions_mut().insert(who);
    response
}

fn reply(code: ErrorCode) -> Response {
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

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use tower::ServiceExt;

    use super::*;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// A directory with one known key. Nothing here gets far enough to need a
    /// correct signature, so no signer is involved.
    fn app() -> axum::Router {
        let yaml = "version: 1\nusers:\n  - access_key: KNOWNKEY\n    secret_key: known-secret\n    \
                    username: someone\n    uid: 4242\n    gid: 4242\nbuckets: []\n";
        let dir = s32p_directory::yaml::YamlDirectory::from_str(yaml).expect("test directory");
        let dir = Arc::new(dir);
        crate::server::router(AuthState::new(dir.clone()), crate::api::ApiState { people: dir })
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
        let request = Request::builder().uri("/v1/nope").body(Body::empty()).unwrap();
        assert_eq!(answer(request).await, (StatusCode::UNAUTHORIZED, code("invalid_credentials")));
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
        let state = AuthState::new(stalled.clone());
        let router = crate::server::router(state.clone(), crate::api::ApiState { people: stalled });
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
}
