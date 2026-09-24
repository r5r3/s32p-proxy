//! The buckets this person can see, where they may look for more, and the
//! registration that makes one (design §7.1, §7.3).
//!
//! `GET /api/buckets` arrived in phase 2, before the page that renders it:
//! scope editing confines a key to some of its owner's buckets (§3.6) and
//! `PUT /v1/credentials/{ak}/scope` takes bucket *ids*, which nobody can choose
//! from. Browsing and registering are phase 4, and all three are relays — every
//! rule about what may be listed and what may be registered is `admind`'s and
//! the browse worker's, not this service's.
//!
//! Two things are worth saying here:
//!
//! - **The browse query is passed on as a typed query, not as a string.**
//!   `paths::browse` builds it from parameters because SigV4 signs what is
//!   written, and a separator written literally where a value belongs is a
//!   signature the service will not verify.
//! - **Unregistering is the one act on this page that is about data**, and it
//!   is the one act here that touches none. It removes the bucket and leaves
//!   every byte where it is (§12 Q4); what ends is S3 access, for the owner and
//!   for everybody they shared it with, and `ends_within_secs` says when. The
//!   page is what has to make that difference clear — this is a relay like the
//!   rest, and `admind` decides whose bucket it is.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use http::{HeaderMap, StatusCode};
use s32p_api::{BrowseQuery, ErrorCode, PasswordRequest, RegisterRequest};

use crate::api::{self, Intent, WebState, bucket_in_path, refuse};

pub fn routes() -> Router<WebState> {
    Router::new()
        .route("/api/buckets", get(list).post(register))
        .route("/api/buckets/{bucket_id}", delete(unregister))
        .route("/api/browse", get(browse))
}

/// `GET /api/buckets` — every bucket the caller sees, and the conflicts among
/// them, in the one call §7.0 asks for.
async fn list(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    match state.client.buckets(&session.token).await {
        Ok(buckets) => Json(buckets).into_response(),
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `GET /api/browse` — the roots this person may look in, and one directory's
/// contents when the query names one.
///
/// The query is this route's whole input and it is typed, so a parameter that
/// is not one of the four is refused here rather than signed and sent.
async fn browse(
    State(state): State<WebState>,
    headers: HeaderMap,
    query: Result<Query<BrowseQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    let Ok(Query(query)) = query else {
        return refuse(ErrorCode::MalformedRequest);
    };
    match state.client.browse(&session.token, &query).await {
        Ok(answer) => Json(answer).into_response(),
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `POST /api/buckets {data_path, name, password}` — a directory of this
/// person's own, served over S3 (§7.1).
///
/// The password again, as every act that changes what a credential can reach
/// does (§3.6). **Nothing about the directory is checked here**: whether it
/// exists, whether it is theirs, and whether it is under a root they may
/// register in are the proxy's and `admind`'s answers, and a second opinion
/// from this service would be one that could disagree with them.
async fn register(
    State(state): State<WebState>,
    headers: HeaderMap,
    body: Result<Json<RegisterRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    let Ok(Json(register)) = body else {
        return refuse(ErrorCode::MalformedRequest);
    };
    if register.password.is_empty() {
        // An empty password is an anonymous bind at the far end. `admind`
        // closes that; this one does not leave the building.
        return refuse(ErrorCode::InvalidPassword);
    }
    match state.client.register(&session.token, &register).await {
        Ok(made) => {
            tracing::info!(
                user = %session.username,
                bucket = %made.name,
                root = %made.root,
                "registered a bucket"
            );
            (StatusCode::CREATED, Json(made)).into_response()
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `DELETE /api/buckets/{id} {password}` — a bucket removed from the service,
/// and nothing removed from the disk (§7.2, §12 Q4).
///
/// The password, as every act that changes what a credential reaches does
/// (§3.6) — and this one changes what *everybody's* credentials reach, since
/// the shares go with the bucket. Withdrawing a single share carries none,
/// which is not an inconsistency: that narrows one grant and this ends them
/// all, the owner's included.
async fn unregister(
    State(state): State<WebState>,
    Path(bucket_id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<PasswordRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if let Err(why) = bucket_in_path(&bucket_id) {
        return refuse(why);
    }
    let Ok(Json(password)) = body else {
        return refuse(ErrorCode::MalformedRequest);
    };
    if password.password.is_empty() {
        return refuse(ErrorCode::InvalidPassword);
    }
    match state.client.unregister(&session.token, &bucket_id, &password).await {
        Ok(gone) => {
            tracing::info!(
                user = %session.username,
                bucket = %bucket_id,
                name = %gone.name,
                ends_within_secs = gone.ends_within_secs,
                "unregistered a bucket; the files were not touched"
            );
            Json(gone).into_response()
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use axum::body::Body;
    use http::{Request, header};
    use s32p_api::{Client, Credentials, Trust};
    use tower::ServiceExt;

    use crate::{
        api::{CSRF_HEADER, SESSION_COOKIE, WebState},
        ratelimit::Edge,
        session::Sessions,
        theme::Theme,
    };

    /// The service, and a browser that is signed in. The admin API it points at
    /// does not exist, on purpose: every refusal below is one this service
    /// reaches on its own, and a call that went out anyway comes back
    /// `internal` — a 500 is therefore the evidence that a request *was*
    /// relayed.
    fn signed_in() -> (axum::Router, String, String) {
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

    async fn answer(router: &axum::Router, request: Request<Body>) -> (u16, String) {
        let response = router.clone().oneshot(request).await.expect("an answer");
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.expect("a body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn unregistering(path: &str, session: &str, csrf: Option<&str>, body: &str) -> Request<Body> {
        let mut builder = Request::builder()
            .method("DELETE")
            .uri(path)
            .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(csrf) = csrf {
            builder = builder.header(CSRF_HEADER, csrf);
        }
        builder.body(Body::from(body.to_owned())).expect("a request")
    }

    const PASSWORD: &str = r#"{"password":"a password"}"#;

    #[tokio::test]
    async fn unregistering_without_a_session_is_told_to_sign_in() {
        let (router, _, _) = signed_in();
        let (status, body) = answer(
            &router,
            Request::builder()
                .method("DELETE")
                .uri("/api/buckets/b-1234")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(PASSWORD))
                .expect("a request"),
        )
        .await;
        assert_eq!(status, 401);
        assert!(body.contains("invalid_credentials"), "{body}");
    }

    #[tokio::test]
    async fn unregistering_without_the_sessions_own_csrf_token_is_refused() {
        let (router, session, csrf) = signed_in();
        for header in [None, Some("not the token")] {
            let (status, body) =
                answer(&router, unregistering("/api/buckets/b-1234", &session, header, PASSWORD))
                    .await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("malformed_request"), "{body}");
        }
        let (status, _) =
            answer(&router, unregistering("/api/buckets/b-1234", &session, Some(&csrf), PASSWORD))
                .await;
        assert_eq!(status, 500, "with the token, the request is relayed");
    }

    #[tokio::test]
    async fn an_id_that_could_not_be_a_bucket_is_refused_before_anything_is_signed() {
        let (router, session, csrf) = signed_in();
        // `paths::bucket` substitutes the id into the path without escaping it,
        // so these are the strings that would aim a signed DELETE somewhere
        // else — at another bucket's shares, or at a credential. A 404 or a 405
        // is this service refusing; a 500 would mean it tried.
        for id in ["..", "..%2Fcredentials%2Fself", "a%2Fb", "a%20b", "a%00b", "b-1234%3Fx%3D1"] {
            let (status, _) = answer(
                &router,
                unregistering(&format!("/api/buckets/{id}"), &session, Some(&csrf), PASSWORD),
            )
            .await;
            assert!(
                matches!(status, 404 | 405),
                "/api/buckets/{id} answered {status}, so it was relayed"
            );
        }
    }

    #[tokio::test]
    async fn an_empty_password_never_leaves_the_building() {
        let (router, session, csrf) = signed_in();
        let (status, body) = answer(
            &router,
            unregistering("/api/buckets/b-1234", &session, Some(&csrf), r#"{"password":""}"#),
        )
        .await;
        assert_eq!(status, 403, "{body}");
        assert!(body.contains("invalid_password"), "{body}");
    }

    #[tokio::test]
    async fn a_body_that_is_not_a_password_request_is_refused() {
        let (router, session, csrf) = signed_in();
        for body in ["{}", r#"{"passwort":"a password"}"#, "not json"] {
            let (status, answered) =
                answer(&router, unregistering("/api/buckets/b-1234", &session, Some(&csrf), body))
                    .await;
            assert_eq!(status, 400, "{body}: {answered}");
            assert!(answered.contains("malformed_request"), "{answered}");
        }
    }
}
