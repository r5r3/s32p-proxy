//! The routes: what an authenticated caller can ask for.
//!
//! Everything here runs behind `auth::authenticate`, so every handler has an
//! [`Authenticated`] and decides against its **uid** — never against the access
//! key that signed, and never against a parameter naming somebody (companion
//! §8.2). A person holds several keys, and a list that depended on which one
//! signed would show the same person different buckets in the portal and in
//! `s32p-ctl` (§6.1).

use std::{cell::RefCell, collections::HashMap, sync::Arc};

use axum::{
    Extension, Json, Router,
    extract::State,
    response::{IntoResponse, Response},
    routing::get,
};
use s32p_api::{ApiError, BucketsResponse, ErrorCode, paths};
use s32p_directory::{PersonDirectory, Resolved, posix_users::username_for_uid};

use crate::auth::Authenticated;

#[derive(Clone)]
pub struct ApiState {
    /// Uncached, like authentication's directory (companion §6.2), and asked for
    /// a person's view rather than a key's.
    pub people: Arc<dyn PersonDirectory>,
}

/// The routes, and what answers everything else.
///
/// A path that is not a route, and a method a route does not serve, both answer
/// the error contract's `not_found` rather than axum's empty 404 and 405: every
/// response body on this service is a code.
pub fn routes(state: ApiState) -> Router {
    Router::new()
        .route(paths::BUCKETS, get(buckets))
        .route(paths::CONFLICTS, get(conflicts))
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .with_state(state)
}

/// `GET /v1/buckets`: the person's buckets and the conflicts among them, from
/// one resolution.
async fn buckets(
    State(state): State<ApiState>,
    Extension(who): Extension<Authenticated>,
) -> Response {
    match person_view(&state, &who).await {
        Ok(resolved) => {
            Json(BucketsResponse::from_resolved(&resolved, who.uid, usernames())).into_response()
        }
        Err(code) => reply(code),
    }
}

/// `GET /v1/conflicts`: the same resolution, projected (companion §6.2
/// requirement 2) — not a second lookup that could disagree with the first.
async fn conflicts(
    State(state): State<ApiState>,
    Extension(who): Extension<Authenticated>,
) -> Response {
    match person_view(&state, &who).await {
        Ok(resolved) => {
            let response = BucketsResponse::from_resolved(&resolved, who.uid, usernames());
            Json(response.conflicts_only()).into_response()
        }
        Err(code) => reply(code),
    }
}

async fn not_found() -> Response {
    reply(ErrorCode::NotFound)
}

/// The caller's buckets as a person, or the code that refuses them.
async fn person_view(state: &ApiState, who: &Authenticated) -> Result<Resolved, ErrorCode> {
    match state.people.buckets_for_uid(who.uid).await {
        Ok(Some(resolved)) => Ok(resolved),
        // Authenticated, but the uid is not a person on this host: an account
        // removed after its key was issued. Refused rather than answered with an
        // empty list, which would read as "you have no buckets" (§6.1).
        Ok(None) => {
            tracing::info!(
                uid = who.uid,
                access_key = %who.access_key,
                "the caller's uid has no passwd entry; refusing as not_entitled"
            );
            Err(ErrorCode::NotEntitled)
        }
        Err(e) => {
            tracing::warn!(
                uid = who.uid,
                error = %format!("{e:#}"),
                "resolving the caller's buckets failed"
            );
            Err(ErrorCode::Internal)
        }
    }
}

/// Owner usernames for display, looked up once per uid per response.
///
/// A failed lookup shows as no username rather than failing the page: the uid
/// is the identity and the name only decoration (`s32p_api::UserRef`), and a
/// page of shared buckets must not break because one owner's account is gone.
fn usernames() -> impl Fn(u32) -> Option<String> {
    let seen: RefCell<HashMap<u32, Option<String>>> = RefCell::new(HashMap::new());
    move |uid| {
        seen.borrow_mut()
            .entry(uid)
            .or_insert_with(|| username_for_uid(uid).ok().flatten())
            .clone()
    }
}

fn reply(code: ErrorCode) -> Response {
    let body = ApiError::new(code);
    (body.http_status(), Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use http::{Request, StatusCode};
    use s32p_api::{ConflictsResponse, UserRef};
    use s32p_directory::yaml::YamlDirectory;
    use tower::ServiceExt;

    use super::*;

    /// An owner with no passwd entry, as in the integration suite.
    const OTHER: u32 = 525_252;
    /// A uid no passwd database here has.
    const NOBODY: u32 = 3_999_999_999;

    fn me() -> (u32, u32, String) {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        (uid, gid, username_for_uid(uid).unwrap().expect("own uid resolves"))
    }

    /// The running user owns `data`; `OTHER` shares `theirs` under a name of its
    /// own and `clash` under the owned name; `legacy` is a retired grant to the
    /// running user's access key.
    fn directory() -> Arc<YamlDirectory> {
        let (uid, gid, name) = me();
        let yaml = format!(
            "version: 1\nusers:\n  - access_key: me\n    secret_key: s\n    username: {name}\n    uid: {uid}\n    gid: {gid}\nbuckets:\n\
             \x20 - id: mine\n    name: data\n    data_path: /m\n    owner_uid: {uid}\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_write}}]\n\
             \x20 - id: theirs\n    name: theirs\n    data_path: /t\n    owner_uid: {OTHER}\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_only, share_as: from-them}}]\n\
             \x20 - id: clash\n    name: clash\n    data_path: /c\n    owner_uid: {OTHER}\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_only, share_as: data}}]\n\
             \x20 - id: legacy\n    name: legacy\n    data_path: /l\n    acl: [{{principal: {{type: access_key, access_key: me}}, access: read_only}}]\n"
        );
        Arc::new(YamlDirectory::from_str(&yaml).expect("test directory"))
    }

    /// A request as `uid`, with authentication already done.
    async fn ask(
        people: Arc<dyn PersonDirectory>,
        uid: u32,
        method: &str,
        path: &str,
    ) -> (StatusCode, Vec<u8>) {
        let who = Authenticated { access_key: "me".into(), username: "someone".into(), uid };
        let app = routes(ApiState { people }).layer(Extension(who));
        let request = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
        let response = app.oneshot(request).await.expect("the router is infallible");
        let status = response.status();
        (status, axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap().to_vec())
    }

    fn code(c: &str) -> Vec<u8> {
        format!(r#"{{"error":"{c}"}}"#).into_bytes()
    }

    #[tokio::test]
    async fn the_list_is_the_persons_and_paths_go_to_owners_only() {
        let (uid, _, name) = me();
        let (status, body) = ask(directory(), uid, "GET", paths::BUCKETS).await;
        assert_eq!(status, StatusCode::OK);
        let r: BucketsResponse = serde_json::from_slice(&body).unwrap();

        let ids: Vec<&str> = r.buckets.iter().map(|b| b.bucket_id.as_str()).collect();
        assert_eq!(ids, ["mine", "theirs"], "`legacy` is a key's grant, not the person's");

        let mine = &r.buckets[0];
        assert!(mine.owned);
        assert_eq!(mine.data_path.as_deref(), Some("/m"));
        assert_eq!(mine.owner, Some(UserRef { uid, username: Some(name) }));

        let theirs = &r.buckets[1];
        assert_eq!(theirs.name, "from-them");
        assert!(!theirs.owned);
        assert_eq!(theirs.data_path, None, "a recipient is not told the path");
        assert_eq!(theirs.owner, Some(UserRef { uid: OTHER, username: None }));

        assert_eq!(r.conflicts.len(), 1, "{:?}", r.conflicts);
        assert_eq!(r.conflicts[0].bucket_id, "clash");
        assert_eq!(r.conflicts[0].kept_by, "mine");
    }

    #[tokio::test]
    async fn conflicts_are_the_same_list_on_their_own() {
        let (uid, ..) = me();
        let (_, all) = ask(directory(), uid, "GET", paths::BUCKETS).await;
        let (status, body) = ask(directory(), uid, "GET", paths::CONFLICTS).await;
        assert_eq!(status, StatusCode::OK);
        let all: BucketsResponse = serde_json::from_slice(&all).unwrap();
        let only: ConflictsResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(only, all.conflicts_only());
    }

    #[tokio::test]
    async fn a_uid_without_a_passwd_entry_is_not_entitled() {
        let answer = ask(directory(), NOBODY, "GET", paths::BUCKETS).await;
        assert_eq!(answer, (StatusCode::FORBIDDEN, code("not_entitled")));
        let answer = ask(directory(), NOBODY, "GET", paths::CONFLICTS).await;
        assert_eq!(answer, (StatusCode::FORBIDDEN, code("not_entitled")));
    }

    /// A directory that fails every resolution.
    struct Failing;

    #[async_trait::async_trait]
    impl PersonDirectory for Failing {
        async fn buckets_for_uid(&self, _: u32) -> anyhow::Result<Option<Resolved>> {
            Err(anyhow::anyhow!("the directory is down"))
        }
    }

    #[tokio::test]
    async fn a_directory_failure_is_internal_and_says_nothing_more() {
        let (uid, ..) = me();
        let answer = ask(Arc::new(Failing), uid, "GET", paths::BUCKETS).await;
        assert_eq!(answer, (StatusCode::INTERNAL_SERVER_ERROR, code("internal")));
    }

    #[tokio::test]
    async fn anything_that_is_not_a_route_answers_the_error_contract() {
        let (uid, ..) = me();
        for (method, path) in
            [("POST", paths::BUCKETS), ("DELETE", paths::CONFLICTS), ("GET", "/v1/nope")]
        {
            let answer = ask(directory(), uid, method, path).await;
            assert_eq!(answer, (StatusCode::NOT_FOUND, code("not_found")), "{method} {path}");
        }
    }
}
