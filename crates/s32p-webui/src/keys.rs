//! `/api/keys` — the caller's long-term S3 keys (design §3.5, §3.6, §7.4).
//!
//! The first routes in this service that call the admin API for something other
//! than a login, and they are the shape every later phase takes: the session
//! names a portal token, and that token signs the call. The browser holds no
//! credential of its own and never has.
//!
//! Three things make this module different from a plain relay:
//!
//! - **The password comes back.** Creating and rotating a key carry it again,
//!   and so does widening a key's scope (§3.6, companion §8.6 measure 4): the
//!   token says who is asking, the fresh bind authorises the act. Deleting a
//!   key only takes reach away and carries none (design note 2026-12-09). So the login's rules apply here
//!   too — no `Debug` that could print one, no body in any log line, and the
//!   copy this process holds dies with the request.
//! - **Two answers carry a secret**, and each carries it once (§3.5). They are
//!   marked `no-store` here as well as by the middleware, because that one is a
//!   default and this is the response it exists for.
//! - **The access key is a path segment.** `paths::credential` and its
//!   neighbours substitute the name into the path without escaping it, so a
//!   name outside the character set could aim a signed request at a different
//!   route. It is checked here, before anything is signed.

use axum::{
    Json, Router,
    extract::{Path, State, rejection::JsonRejection},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use s32p_api::{
    CreateKeyRequest, ErrorCode, IssuedKey, PasswordRequest, ScopeRequest, validate_access_key,
};

use crate::api::{self, Intent, WebState, refuse};

/// A scope is a list of bucket ids, and somebody with a great many buckets may
/// put a great many of them on one key. Larger than the service's default,
/// which is sized for a login body.
const MAX_SCOPE_BYTES: usize = 64 * 1024;

pub fn routes() -> Router<WebState> {
    Router::new()
        .route("/api/keys", get(list).post(create))
        .route("/api/keys/{access_key}", delete(remove))
        .route("/api/keys/{access_key}/rotate", post(rotate))
        .route(
            "/api/keys/{access_key}/scope",
            put(scope).route_layer(axum::extract::DefaultBodyLimit::max(MAX_SCOPE_BYTES)),
        )
}

/// `GET /api/keys` — what this person holds, and how many they may.
///
/// Never a secret: the wire type has no field for one, which is §3.5's rule
/// expressed where it cannot be forgotten.
async fn list(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    match state.client.keys(&session.token).await {
        Ok(keys) => Json(keys).into_response(),
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `POST /api/keys {suffix?, password}` — a new key, and its secret, once.
async fn create(
    State(state): State<WebState>,
    headers: HeaderMap,
    body: Result<Json<CreateKeyRequest>, JsonRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    let Ok(Json(create)) = body else {
        return refuse(ErrorCode::MalformedRequest);
    };
    if create.password.is_empty() {
        // An empty password is an anonymous bind at the far end. `admind`
        // closes that; this one does not leave the building.
        return refuse(ErrorCode::InvalidPassword);
    }
    match state.client.create_key(&session.token, &create).await {
        Ok(key) => {
            tracing::info!(user = %session.username, key = %key.access_key, "created a key");
            issued(StatusCode::CREATED, &key)
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `POST /api/keys/{access_key}/rotate {password}` — a new secret for a key
/// that keeps its name, shown once.
async fn rotate(
    State(state): State<WebState>,
    Path(access_key): Path<String>,
    headers: HeaderMap,
    body: Result<Json<PasswordRequest>, JsonRejection>,
) -> Response {
    let (session, password) = match change(&state, &headers, &access_key, body) {
        Ok(both) => both,
        Err(why) => return refuse(why),
    };
    match state.client.rotate_key(&session.token, &access_key, &password).await {
        Ok(key) => {
            tracing::info!(user = %session.username, key = %key.access_key, "rotated a key");
            issued(StatusCode::OK, &key)
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `DELETE /api/keys/{access_key}` — the key gone. No password: it only takes
/// reach away; the page asks for a yes instead. Any body is not read.
async fn remove(
    State(state): State<WebState>,
    Path(access_key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if validate_access_key(&access_key).is_err() {
        return refuse(ErrorCode::NotFound);
    }
    match state.client.delete_key(&session.token, &access_key).await {
        Ok(()) => {
            tracing::info!(user = %session.username, key = %access_key, "deleted a key");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `PUT /api/keys/{access_key}/scope {bucket_ids, password?}` — which of this
/// person's buckets the key may see, or `null` for all of them.
///
/// **The password only for a widening** (§3.6): narrowing a key somebody
/// already holds gains them nothing, while `null` or a bucket the scope does
/// not name yet is more reach. `admind` decides which a request is, and
/// answers a widening without one `password_required`.
async fn scope(
    State(state): State<WebState>,
    Path(access_key): Path<String>,
    headers: HeaderMap,
    body: Result<Json<ScopeRequest>, JsonRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if validate_access_key(&access_key).is_err() {
        return refuse(ErrorCode::NotFound);
    }
    let Ok(Json(scope)) = body else {
        return refuse(ErrorCode::MalformedRequest);
    };
    if scope.password.as_deref() == Some("") {
        // An empty password is an anonymous bind at the far end. `admind`
        // closes that; this one does not leave the building.
        return refuse(ErrorCode::InvalidPassword);
    }
    match state.client.set_key_scope(&session.token, &access_key, &scope).await {
        Ok(key) => {
            tracing::info!(
                user = %session.username,
                key = %key.access_key,
                buckets = key.scope.as_ref().map_or(-1, |ids| ids.len() as i64),
                "set a key's scope"
            );
            Json(key).into_response()
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// What the two routes that always carry a password have to establish first.
///
/// In this order, and the order is the point: a request that cannot prove it
/// came from our own page, or that names a key that cannot exist, is refused
/// **before** the password is read — so neither costs an attempt, and neither
/// tells the caller anything by taking longer.
fn change(
    state: &WebState,
    headers: &HeaderMap,
    access_key: &str,
    body: Result<Json<PasswordRequest>, JsonRejection>,
) -> Result<(crate::session::Session, PasswordRequest), ErrorCode> {
    let session = api::session_for(state, headers, Intent::Change)?;
    if validate_access_key(access_key).is_err() {
        // The same answer as a key that is somebody else's, which is what
        // `admind` gives: no answer here confirms another person's key.
        return Err(ErrorCode::NotFound);
    }
    let Ok(Json(password)) = body else {
        return Err(ErrorCode::MalformedRequest);
    };
    if password.password.is_empty() {
        return Err(ErrorCode::InvalidPassword);
    }
    Ok((session, password))
}

/// A response carrying a secret (§3.5, §7.4).
///
/// `no-store` here as well as in the middleware: there it is a default for
/// everything under `/api/`, and this is the response it exists for. A secret
/// in a disk cache would outlive the one view that was ever meant to show it.
fn issued(status: StatusCode, key: &IssuedKey) -> Response {
    let mut response = (status, Json(key)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use axum::body::Body;
    use http::{Request, header};
    use s32p_api::{Client, Credentials, Trust};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        api::{CSRF_HEADER, SESSION_COOKIE},
        ratelimit::Edge,
        session::Sessions,
        theme::Theme,
    };

    /// The service, and a browser that is signed in.
    ///
    /// The admin API it points at does not exist, on purpose: every refusal
    /// below is one this service reaches on its own, and a call that went out
    /// anyway would come back `internal` and fail the test that expects it not
    /// to have gone.
    fn signed_in() -> (Router, String, String) {
        let sessions = Arc::new(Sessions::new(
            Duration::from_secs(600),
            Duration::from_secs(3600),
            crate::session::Limits::default(),
        ));
        let issued = sessions
            .begin(None, "robert".into(), Credentials::new("ASIAPORTAL", "token-secret"))
            .expect("room for a session");
        let state = WebState {
            client:          Arc::new(
                Client::new("https://127.0.0.1:1", Trust::SystemRoots).expect("a client"),
            ),
            service:         None,
            sessions:        Arc::clone(&sessions),
            edge:            Arc::new(Edge::new(&crate::config::EdgeRateLimit::default())),
            trusted_proxies: Arc::new(vec![]),
            theme:           Arc::new(Theme::load(None).expect("the built-in theme")),
        };
        (crate::server::router(state), issued.id, issued.csrf)
    }

    /// The code in an answer, and its status.
    async fn answer(router: &Router, request: Request<Body>) -> (u16, String) {
        let response = router.clone().oneshot(request).await.expect("an answer");
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.expect("a body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn request(method: &str, path: &str, session: &str, csrf: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(csrf) = csrf {
            builder = builder.header(CSRF_HEADER, csrf);
        }
        builder.body(Body::from(r#"{"password":"a password"}"#)).expect("a request")
    }

    #[tokio::test]
    async fn a_browser_with_no_session_is_told_to_sign_in() {
        let (router, _, _) = signed_in();
        let (status, body) = answer(
            &router,
            Request::builder().uri("/api/keys").body(Body::empty()).expect("a request"),
        )
        .await;
        assert_eq!(status, 401);
        assert!(body.contains("invalid_credentials"), "{body}");
    }

    #[tokio::test]
    async fn a_change_without_the_sessions_own_csrf_token_is_refused() {
        let (router, session, csrf) = signed_in();
        for header in [None, Some("not the token")] {
            let (status, body) =
                answer(&router, request("POST", "/api/keys", &session, header)).await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("malformed_request"), "{body}");
        }
        // …and the same request with it gets as far as the admin API, which
        // here is a port nothing listens on.
        let (status, _) =
            answer(&router, request("POST", "/api/keys", &session, Some(&csrf))).await;
        assert_eq!(status, 500, "with the token, the request is relayed");
    }

    #[tokio::test]
    async fn a_name_that_could_not_be_a_key_is_refused_before_anything_is_signed() {
        let (router, session, csrf) = signed_in();
        // `paths::credential` substitutes the name into the path without
        // escaping it, so these are the strings that would aim a signed
        // request somewhere else. A 404 is this service refusing; a 500 would
        // mean it tried.
        // Spelled as a browser would have to send them.
        for name in ["..", "..%2Fbuckets", "a%2Fb", "a%20b", "a%00b", ""] {
            for (method, path) in [
                ("DELETE", format!("/api/keys/{name}")),
                ("POST", format!("/api/keys/{name}/rotate")),
                ("PUT", format!("/api/keys/{name}/scope")),
            ] {
                let (status, _) =
                    answer(&router, request(method, &path, &session, Some(&csrf))).await;
                assert!(
                    matches!(status, 404 | 405),
                    "{method} {path} answered {status}, so it was relayed"
                );
            }
        }
    }

    #[tokio::test]
    async fn an_empty_password_never_leaves_the_building() {
        let (router, session, csrf) = signed_in();
        let empty = |method: &str, path: &str, body: &'static str| {
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"))
                .header(CSRF_HEADER, csrf.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("a request")
        };
        for (method, path, body) in [
            ("POST", "/api/keys", r#"{"password":""}"#),
            ("POST", "/api/keys/robert-ci/rotate", r#"{"password":""}"#),
            ("PUT", "/api/keys/robert-ci/scope", r#"{"bucket_ids":null,"password":""}"#),
        ] {
            let (status, answered) = answer(&router, empty(method, path, body)).await;
            assert_eq!(status, 403, "{method} {path}: {answered}");
            assert!(answered.contains("invalid_password"), "{answered}");
        }
    }

    #[tokio::test]
    async fn nothing_under_api_may_be_cached() {
        let (router, session, _) = signed_in();
        let response = router
            .oneshot(request("GET", "/api/keys", &session, None))
            .await
            .expect("an answer");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
}
