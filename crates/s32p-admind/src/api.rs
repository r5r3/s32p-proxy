//! The routes: what an authenticated caller can ask for.
//!
//! Everything here runs behind `auth::authenticate`, so every handler has an
//! [`Authenticated`] and decides against its **uid** — never against the access
//! key that signed, and never against a parameter naming somebody (companion
//! §8.2). A person holds several keys, and a list that depended on which one
//! signed would show the same person different buckets in the portal and in
//! `s32p-ctl` (§6.1).
//!
//! `GET /v1/browse` is the one route that needs something outside this process:
//! only the proxy can read a directory as a person. What it decides *before*
//! asking — which roots exist for this uid, and which one a path is in — is in
//! [`crate::browse`].

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

use axum::{
    Extension, Json, Router,
    extract::{Query, State, rejection::QueryRejection},
    response::{IntoResponse, Response},
    routing::get,
};
use s32p_api::{ApiError, BrowseQuery, BrowseResponse, BucketsResponse, ErrorCode, paths};
use s32p_directory::{AdminDirectory, Resolved, posix_users::username_for_uid};
use s32p_support::channel::UidListRequest;

use crate::{
    auth::Authenticated,
    browse::{self, Target},
    proxy_channel::{Browse, BrowseFailure},
};

#[derive(Clone)]
pub struct ApiState {
    /// Uncached, like authentication's directory (companion §6.2), and asked for
    /// a person's view rather than a key's: their buckets, and the browse roots
    /// they hold a grant on.
    pub directory:   Arc<dyn AdminDirectory>,
    /// The proxy's channel, when one is configured. `None` means browsing is
    /// unavailable — nothing else here needs the proxy, so the other routes are
    /// served as usual.
    pub browse:      Option<Arc<dyn Browse>>,
    /// An owner's username by uid, for display: a blocking NSS lookup, which
    /// [`owner_names`] runs off the async workers. A field so that a test can
    /// make it hang.
    pub usernames:   fn(u32) -> Option<String>,
    /// `auth.required_group`: the group without which nobody can log in at all.
    ///
    /// Here for one job — a browse root granted to it is granted to *everyone*,
    /// and the answer says so rather than naming a group that means nothing to
    /// the person reading it ([`BrowseVia`]). Unset only where no login
    /// provider is configured, and then a group grant is reported as the group
    /// it is.
    pub login_group: Option<String>,
}

impl ApiState {
    pub fn new(directory: Arc<dyn AdminDirectory>) -> Self {
        Self {
            directory,
            browse: None,
            usernames: |uid| username_for_uid(uid).ok().flatten(),
            login_group: None,
        }
    }

    /// With `auth.required_group`, so a root open to everybody says so.
    pub fn with_login_group(mut self, group: Option<String>) -> Self {
        self.login_group = group;
        self
    }

    /// With the proxy's channel, so `GET /v1/browse` can be served.
    pub fn with_browse(mut self, browse: Arc<dyn Browse>) -> Self {
        self.browse = Some(browse);
        self
    }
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
        .route(paths::BROWSE, get(browse_route))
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
    let resolved = match person_view(&state, &who).await {
        Ok(resolved) => resolved,
        Err(code) => return reply(code),
    };
    let owners = resolved
        .views
        .iter()
        .map(|v| v.owner_uid)
        .chain(resolved.shadowed.iter().map(|s| s.owner_uid));
    let names = owner_names(state.usernames, owners).await;
    let response = BucketsResponse::from_resolved(&resolved, who.uid, |uid| {
        names.get(&uid).cloned().flatten()
    });
    Json(response).into_response()
}

/// `GET /v1/conflicts`: the same resolution, projected (companion §6.2
/// requirement 2) — not a second lookup that could disagree with the first.
async fn conflicts(
    State(state): State<ApiState>,
    Extension(who): Extension<Authenticated>,
) -> Response {
    let resolved = match person_view(&state, &who).await {
        Ok(resolved) => resolved,
        Err(code) => return reply(code),
    };
    // Only the conflicts' owners: the bucket list `from_resolved` also builds is
    // dropped by the projection, so its owners' names are not looked up.
    let names = owner_names(state.usernames, resolved.shadowed.iter().map(|s| s.owner_uid)).await;
    let response = BucketsResponse::from_resolved(&resolved, who.uid, |uid| {
        names.get(&uid).cloned().flatten()
    });
    Json(response.conflicts_only()).into_response()
}

/// `GET /v1/browse`: the roots the caller holds a grant on, and — when the
/// query named one — a directory beneath one of them, read by their own browse
/// worker.
///
/// The roots are answered whatever else the query asked for, so a browse page
/// costs one call (web UI design §7.0), and they come from the directory here
/// rather than from the proxy: the picker then works even while browsing itself
/// does not.
async fn browse_route(
    State(state): State<ApiState>,
    Extension(who): Extension<Authenticated>,
    query: Result<Query<BrowseQuery>, QueryRejection>,
) -> Response {
    // A parameter this API does not know, or a `limit` that is not a number:
    // refused as this service's own code rather than as axum's body.
    let Ok(Query(query)) = query else {
        return reply(ErrorCode::MalformedRequest);
    };
    let roots = match state.directory.browse_roots_for_uid(who.uid).await {
        Ok(Some(roots)) => roots,
        // As for buckets: authenticated, but the uid is not a person on this
        // host (§6.1).
        Ok(None) => {
            tracing::info!(
                uid = who.uid,
                access_key = %who.access_key,
                "the caller's uid has no passwd entry; refusing as not_entitled"
            );
            return reply(ErrorCode::NotEntitled);
        }
        Err(e) => {
            tracing::warn!(
                uid = who.uid,
                error = %format!("{e:#}"),
                "reading the caller's browse roots failed"
            );
            return reply(ErrorCode::Internal);
        }
    };

    let (root, path) = match browse::target_for(&query, &roots) {
        Ok(Target::Roots) => {
            return Json(BrowseResponse {
                roots:   browse::roots_view(&roots, state.login_group.as_deref()),
                listing: None,
            })
            .into_response();
        }
        Ok(Target::Listing { root, path }) => (root, path),
        Err(code) => return reply(code),
    };

    let Some(channel) = state.browse.as_ref() else {
        tracing::warn!(
            uid = who.uid,
            "a browse call arrived but proxy_channel is not configured; nothing can read a \
             directory as a person"
        );
        return reply(ErrorCode::BrowseUnavailable);
    };
    let request = UidListRequest {
        uid:   who.uid,
        root:  root.name.clone(),
        path:  path.clone(),
        after: query.after.clone(),
        limit: query.limit,
    };
    match channel.list(request).await {
        Ok(answer) => Json(BrowseResponse {
            roots:   browse::roots_view(&roots, state.login_group.as_deref()),
            listing: Some(browse::listing_view(root, &path, &roots, answer)),
        })
        .into_response(),
        Err(failure) => {
            // A refusal is the worker's answer and is logged by the channel; an
            // unreachable proxy is this deployment's problem and says so once
            // per call.
            if let BrowseFailure::Unreachable(e) = &failure {
                tracing::warn!(
                    uid = who.uid,
                    root = %root.name,
                    error = %format!("{e:#}"),
                    "the proxy could not answer a browse call"
                );
            }
            reply(browse::failure_code(&failure))
        }
    }
}

pub(crate) async fn not_found() -> Response {
    reply(ErrorCode::NotFound)
}

/// The caller's buckets as a person, or the code that refuses them.
async fn person_view(state: &ApiState, who: &Authenticated) -> Result<Resolved, ErrorCode> {
    match state.directory.buckets_for_uid(who.uid).await {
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

/// Owner usernames for display, one lookup per distinct uid.
///
/// On tokio's blocking pool: `getpwuid_r` goes through NSS, which can stall
/// while SSSD waits on LDAP, and on an async worker the stall would hold every
/// request queued there — other callers' authentication included.
///
/// A failed lookup shows as no username rather than failing the page: the uid
/// is the identity and the name only decoration (`s32p_api::UserRef`), and a
/// page of shared buckets must not break because one owner's account is gone.
async fn owner_names(
    lookup: fn(u32) -> Option<String>,
    owners: impl Iterator<Item = Option<u32>>,
) -> HashMap<u32, Option<String>> {
    let uids: BTreeSet<u32> = owners.flatten().collect();
    if uids.is_empty() {
        return HashMap::new();
    }
    let lookups = tokio::task::spawn_blocking(move || {
        uids.into_iter().map(|uid| (uid, lookup(uid))).collect()
    });
    lookups.await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "the owner name lookups failed; answering without usernames");
        HashMap::new()
    })
}

fn reply(code: ErrorCode) -> Response {
    let body = ApiError::new(code);
    (body.http_status(), Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Condvar, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use axum::body::Body;
    use http::{Request, StatusCode};
    use s32p_api::{BrowseGrant, ConflictsResponse, UserRef};
    use s32p_directory::yaml::YamlDirectory;
    use s32p_support::browse_ctl::{
        CtlError, Entry, ErrorCode as CtlErrorCode, ListResponse, Meta,
    };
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

    /// The routes over `state`, as `uid`, with authentication already done.
    fn app(state: ApiState, uid: u32) -> Router {
        let who = Authenticated {
            access_key: "me".into(),
            username: "someone".into(),
            uid,
            portal_token: false,
            service: false,
        };
        routes(state).layer(Extension(who))
    }

    fn get(path: &str) -> Request<Body> {
        Request::builder().uri(path).body(Body::empty()).unwrap()
    }

    /// A request as `uid`.
    async fn ask(
        directory: Arc<dyn AdminDirectory>,
        uid: u32,
        method: &str,
        path: &str,
    ) -> (StatusCode, Vec<u8>) {
        let request = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
        let response = app(ApiState::new(directory), uid)
            .oneshot(request)
            .await
            .expect("the router is infallible");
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
    impl s32p_directory::PersonDirectory for Failing {
        async fn buckets_for_uid(&self, _: u32) -> anyhow::Result<Option<Resolved>> {
            Err(anyhow::anyhow!("the directory is down"))
        }
    }

    #[async_trait::async_trait]
    impl s32p_directory::BrowseRootDirectory for Failing {
        async fn browse_roots_for_uid(
            &self,
            _: u32,
        ) -> anyhow::Result<Option<Vec<s32p_directory::BrowseRootView>>> {
            Err(anyhow::anyhow!("the directory is down"))
        }
    }

    #[tokio::test]
    async fn a_directory_failure_is_internal_and_says_nothing_more() {
        let (uid, ..) = me();
        for path in [paths::BUCKETS, paths::BROWSE] {
            let answer = ask(Arc::new(Failing), uid, "GET", path).await;
            assert_eq!(answer, (StatusCode::INTERNAL_SERVER_ERROR, code("internal")), "{path}");
        }
    }

    /// A directory with two browse roots for the running user: one they may
    /// register in, one nested inside it, and one granted to somebody else.
    fn with_roots() -> Arc<YamlDirectory> {
        let (uid, gid, name) = me();
        let yaml = format!(
            "version: 1\nusers:\n  - access_key: me\n    secret_key: s\n    username: {name}\n    uid: {uid}\n    gid: {gid}\nbuckets: []\n\
             browse_roots:\n\
             \x20 - id: r-home\n    name: home\n    path: /scratch/users\n    acl: [{{principal: {{type: uid, uid: {uid}}}, grant: browse_register}}]\n\
             \x20 - id: r-shared\n    name: shared\n    path: /scratch/users/shared\n    acl: [{{principal: {{type: uid, uid: {uid}}}, grant: browse}}]\n\
             \x20 - id: r-theirs\n    name: theirs\n    path: /data/theirs\n    acl: [{{principal: {{type: uid, uid: {OTHER}}}, grant: browse}}]\n"
        );
        Arc::new(YamlDirectory::from_str(&yaml).expect("test directory"))
    }

    /// A proxy that records what it was asked and answers what it was told to.
    struct FakeProxy {
        asked:  Mutex<Vec<UidListRequest>>,
        answer: Mutex<Option<Result<ListResponse, CtlErrorCode>>>,
    }

    impl FakeProxy {
        fn listing(entries: Vec<Entry>, next: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                asked:  Mutex::new(Vec::new()),
                answer: Mutex::new(Some(Ok(ListResponse {
                    entries,
                    next: next.map(str::to_string),
                }))),
            })
        }

        fn refusing(code: CtlErrorCode) -> Arc<Self> {
            Arc::new(Self { asked: Mutex::new(Vec::new()), answer: Mutex::new(Some(Err(code))) })
        }

        fn asked(&self) -> Vec<UidListRequest> {
            self.asked.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl Browse for FakeProxy {
        async fn list(&self, request: UidListRequest) -> Result<ListResponse, BrowseFailure> {
            self.asked.lock().unwrap().push(request);
            match self.answer.lock().unwrap().clone() {
                Some(Ok(answer)) => Ok(answer),
                Some(Err(code)) => Err(BrowseFailure::Refused(CtlError::new(code, "no"))),
                None => Err(BrowseFailure::Unreachable(anyhow::anyhow!("no socket"))),
            }
        }
    }

    fn dir_entry(name: &str, uid: u32) -> Entry {
        Entry {
            name:    name.to_string(),
            symlink: false,
            meta:    Some(Meta {
                is_dir: true,
                uid,
                gid: 100,
                owner: Some("alice".into()),
                group: Some("physics".into()),
                mode: 0o750,
                size: 4096,
                mtime: 17,
            }),
        }
    }

    /// `GET /v1/browse` with `query`, as the running user, against `proxy`.
    async fn browse_as(
        uid: u32,
        proxy: Option<Arc<dyn Browse>>,
        query: &str,
    ) -> (StatusCode, Vec<u8>) {
        let mut state = ApiState::new(with_roots());
        if let Some(proxy) = proxy {
            state = state.with_browse(proxy);
        }
        let response = app(state, uid)
            .oneshot(get(&format!("{}{query}", paths::BROWSE)))
            .await
            .expect("the router is infallible");
        let status = response.status();
        (status, axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap().to_vec())
    }

    fn answered(body: &[u8]) -> BrowseResponse {
        serde_json::from_slice(body).expect("a browse response")
    }

    #[tokio::test]
    async fn the_roots_are_answered_without_asking_the_proxy_anything() {
        let (uid, ..) = me();
        // No channel at all: the picker still works, which is why the roots are
        // read here and not there.
        let (status, body) = browse_as(uid, None, "").await;
        assert_eq!(status, StatusCode::OK);
        let answer = answered(&body);
        assert_eq!(
            answer
                .roots
                .iter()
                .map(|r| (r.name.as_str(), r.path.as_str(), r.grant))
                .collect::<Vec<_>>(),
            [
                ("home", "/scratch/users", BrowseGrant::BrowseRegister),
                ("shared", "/scratch/users/shared", BrowseGrant::Browse),
            ],
            "only roots this uid holds a grant on, by name"
        );
        assert!(answer.listing.is_none());
    }

    #[tokio::test]
    async fn a_listing_names_the_uids_own_worker_and_carries_the_pages_absolute_path() {
        let (uid, ..) = me();
        let proxy = FakeProxy::listing(vec![dir_entry("runs", uid)], Some("runs"));
        let (status, body) =
            browse_as(uid, Some(proxy.clone()), "?root=home&path=alice&after=a&limit=2").await;
        assert_eq!(status, StatusCode::OK);

        let asked = proxy.asked();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            (asked[0].uid, asked[0].root.as_str(), asked[0].path.as_str()),
            (uid, "home", "alice"),
            "as the caller's uid, never as the key that signed"
        );
        assert_eq!((asked[0].after.as_deref(), asked[0].limit), (Some("a"), Some(2)));

        let listing = answered(&body).listing.expect("a listing");
        assert_eq!((listing.root.as_str(), listing.path.as_str()), ("home", "alice"));
        assert_eq!(listing.data_path, "/scratch/users/alice", "what a registration will name");
        assert_eq!(listing.next.as_deref(), Some("runs"));
        let entry = &listing.entries[0];
        assert_eq!(entry.name, "runs");
        let meta = entry.meta.as_ref().expect("metadata the UI decides on");
        assert_eq!((meta.uid, meta.owner.as_deref(), meta.mode), (uid, Some("alice"), 0o750));
        // The roots come back with the listing: one call per page.
        assert_eq!(answered(&body).roots.len(), 2);
    }

    #[tokio::test]
    async fn an_absolute_path_is_resolved_to_the_root_that_holds_it() {
        let (uid, ..) = me();
        let proxy = FakeProxy::listing(vec![], None);
        let (status, body) =
            browse_as(uid, Some(proxy.clone()), "?path=/scratch/users/shared/x").await;
        assert_eq!(status, StatusCode::OK);
        // The nested root is the deeper one, so that is where it lands.
        let asked = proxy.asked();
        assert_eq!((asked[0].root.as_str(), asked[0].path.as_str()), ("shared", "x"));
        let listing = answered(&body).listing.expect("a listing");
        assert_eq!(listing.data_path, "/scratch/users/shared/x");
    }

    #[tokio::test]
    async fn a_path_under_no_granted_root_is_refused_before_the_proxy_is_asked() {
        let (uid, ..) = me();
        for query in ["?path=/etc", "?path=/data/theirs", "?root=theirs", "?root=nope"] {
            let proxy = FakeProxy::listing(vec![], None);
            let answer = browse_as(uid, Some(proxy.clone()), query).await;
            assert_eq!(answer, (StatusCode::NOT_FOUND, code("not_found")), "{query}");
            assert!(proxy.asked().is_empty(), "{query}");
        }
    }

    #[tokio::test]
    async fn a_query_this_api_does_not_understand_is_malformed() {
        let (uid, ..) = me();
        for query in [
            "?recursive=true",
            "?root=home&limit=lots",
            "?path=alice",
            "?path=/scratch/users/../etc",
            "?root=home&path=/scratch/users/alice",
        ] {
            let proxy = FakeProxy::listing(vec![], None);
            let answer = browse_as(uid, Some(proxy.clone()), query).await;
            assert_eq!(answer, (StatusCode::BAD_REQUEST, code("malformed_request")), "{query}");
            assert!(proxy.asked().is_empty(), "{query}");
        }
    }

    #[tokio::test]
    async fn a_refusal_is_answered_as_this_apis_own_code() {
        let (uid, ..) = me();
        let cases = [
            (CtlErrorCode::TooLarge, StatusCode::UNPROCESSABLE_ENTITY, "directory_too_large"),
            (CtlErrorCode::NotADirectory, StatusCode::CONFLICT, "not_a_directory"),
            (CtlErrorCode::PermissionDenied, StatusCode::FORBIDDEN, "permission_denied"),
            (CtlErrorCode::Busy, StatusCode::SERVICE_UNAVAILABLE, "overloaded"),
            (CtlErrorCode::Unavailable, StatusCode::SERVICE_UNAVAILABLE, "browse_unavailable"),
            (CtlErrorCode::NotFound, StatusCode::NOT_FOUND, "not_found"),
        ];
        for (refused, status, want) in cases {
            let answer =
                browse_as(uid, Some(FakeProxy::refusing(refused)), "?root=home&path=alice").await;
            assert_eq!(answer, (status, code(want)), "{refused:?}");
        }
    }

    #[tokio::test]
    async fn browsing_a_directory_without_a_channel_is_unavailable() {
        let (uid, ..) = me();
        // The roots answered above; a directory cannot be read without the
        // proxy, and that is not the caller's doing.
        let answer = browse_as(uid, None, "?root=home").await;
        assert_eq!(answer, (StatusCode::SERVICE_UNAVAILABLE, code("browse_unavailable")));
    }

    #[tokio::test]
    async fn a_uid_that_is_no_person_here_is_not_entitled_to_browse() {
        let proxy = FakeProxy::listing(vec![], None);
        let answer = browse_as(NOBODY, Some(proxy.clone()), "").await;
        assert_eq!(answer, (StatusCode::FORBIDDEN, code("not_entitled")));
        assert!(proxy.asked().is_empty());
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

    /// Set by [`stalling_lookup`] once entered; the test then releases it.
    static ENTERED: AtomicBool = AtomicBool::new(false);
    static RELEASE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

    /// A username lookup that hangs, as `getpwuid_r` does while SSSD waits on an
    /// unreachable LDAP server — until released, or for two seconds.
    fn stalling_lookup(_: u32) -> Option<String> {
        ENTERED.store(true, Ordering::SeqCst);
        let (lock, released) = &RELEASE;
        let guard = lock.lock().unwrap();
        drop(released.wait_timeout_while(guard, Duration::from_secs(2), |r| !*r).unwrap());
        None
    }

    // `tokio::test` runs one thread: a lookup on it would stop this test too.
    #[tokio::test]
    async fn an_owner_name_lookup_does_not_hold_the_async_worker() {
        let (uid, ..) = me();
        let state = ApiState { usernames: stalling_lookup, ..ApiState::new(directory()) };
        let pending = tokio::spawn(app(state, uid).oneshot(get(paths::BUCKETS)));

        // Were the lookup on this thread, this loop could not run again until the
        // lookup gave up — and by then the request would be answered.
        while !ENTERED.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        assert!(!pending.is_finished(), "the lookup ran on the async worker");

        *RELEASE.0.lock().unwrap() = true;
        RELEASE.1.notify_all();
        let response = pending.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
