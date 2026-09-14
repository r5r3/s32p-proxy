//! `POST /v1/auth/login` and `POST /v1/auth/logout`: getting a portal token, and
//! giving it back (companion §8.5, §10.6).
//!
//! # Login
//!
//! The one route that takes a password, and the one where a SigV4 signature is
//! optional: `s32p login` has no credential yet, and the web UI signs to say it
//! relayed the login. Three rules keep optional from meaning weak (§10.6):
//!
//! 1. a signature that is present must verify — a bad one is `401`, never a
//!    fall-through to the unsigned path;
//! 2. the signer is never compared with the username and authorises nothing: it
//!    is recorded in the audit event as the relaying agent, and that is all;
//! 3. a signed request's body must be the one it signed, as on every route.
//!
//! A query string is refused outright, so that a presigned-URL signature cannot
//! ride along unverified.
//!
//! Then, cheapest first, and the password reaches the provider only if nothing
//! else refuses it:
//!
//! 1. an empty or whitespace-only password is refused. Most directories bind
//!    anonymously on an empty password; this line is what stands between that
//!    and a token;
//! 2. a username outside the access-key charset is refused: usernames name keys
//!    later, and one must never reach a DN or a search filter in a form that
//!    could change its meaning;
//! 3. `root`, and every account in `auth.never_login`, is refused — compared
//!    case-insensitively, since a directory may accept `Root`. **Before the
//!    provider**, so that such an account's password is never tried here, and a
//!    directory's lockout policy cannot be tripped for it through this endpoint;
//! 4. the provider checks the password;
//! 5. the canonical username is checked against the same list, and uid 0
//!    refused, whatever was typed;
//! 6. a user outside `required_group` is `403 not_entitled`. Safe to tell apart:
//!    only someone holding the password gets this far;
//! 7. a token is issued; a full store is `503 overloaded`.
//!
//! Every refusal before step 6 is the same `401 invalid_credentials`. A wrong
//! password and an unknown user take the same steps in the provider; steps 1 to
//! 3 take fewer, which tells a caller only that no password was tried.
//!
//! # Logout
//!
//! Signed with a portal token, it revokes that token and no other: the route
//! takes no parameter, so there is nothing to point elsewhere. Signed with a
//! long-term key it is `not_found` — there is no session to end — so a replayed
//! S3 request cannot log anybody out. A token already gone is `401` like any
//! unknown key, which a client treats as logged out (web UI design §3.3).
//!
//! # Audit
//!
//! One event per login and per logout, successful or not, at `info` under the
//! `audit` target (companion §8.3): action, outcome, status, the reason for a
//! refusal, the username as typed — quoted, since it is the caller's text — and
//! the canonical one, the uid and token once known, the relaying agent, and the
//! peer address. Never the password.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Json, Router,
    extract::{Request, State},
    response::{IntoResponse, Response},
    routing::post,
};
use http::{StatusCode, header::AUTHORIZATION};
use s32p_api::{ErrorCode, LoginRequest, LoginResponse, paths};
use s32p_directory::directory::layout::validate_access_key;

use crate::{
    auth::{self, AuthState, Authenticated},
    provider::AuthProvider,
    server::PeerAddr,
    tokens::PortalTokens,
};

/// Never logs in, whether or not `auth.never_login` lists it.
const ALWAYS_BARRED: &str = "root";

#[derive(Clone)]
pub struct LoginState {
    pub provider:       Arc<dyn AuthProvider>,
    pub tokens:         Arc<PortalTokens>,
    /// Verifies a relaying agent's signature, when a login carries one.
    pub auth:           AuthState,
    pub required_group: String,
    pub never_login:    Arc<[String]>,
}

impl LoginState {
    /// Whether `username` names an account that never logs in. Case-insensitive,
    /// so that the list is not one capital letter from useless.
    fn barred(&self, username: &str) -> bool {
        username.eq_ignore_ascii_case(ALWAYS_BARRED)
            || self.never_login.iter().any(|n| n.eq_ignore_ascii_case(username))
    }
}

/// `POST /v1/auth/login`. Outside authentication: it does its own, optionally.
pub fn login_routes(state: LoginState) -> Router {
    Router::new()
        .route(paths::LOGIN, post(login))
        .method_not_allowed_fallback(not_found)
        .with_state(state)
}

/// `POST /v1/auth/logout`, for behind authentication.
pub fn logout_routes(tokens: Arc<PortalTokens>) -> Router {
    Router::new()
        .route(paths::LOGOUT, post(logout))
        .method_not_allowed_fallback(not_found)
        .with_state(tokens)
}

async fn not_found() -> Response {
    auth::reply(ErrorCode::NotFound)
}

async fn login(State(state): State<LoginState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let mut event = Event::new("login", parts.extensions.get::<PeerAddr>().map(|p| p.0));

    if parts.uri.query().is_some() {
        return event.refuse(ErrorCode::MalformedRequest, "query string");
    }
    let body = if parts.headers.contains_key(AUTHORIZATION) {
        match auth::verify(&state.auth, &parts, body).await {
            Ok((agent, body)) => {
                event.agent = Some(agent.access_key);
                body
            }
            Err(refused) => return event.refused_by(refused, "relaying agent's signature"),
        }
    } else {
        match auth::read_body(body, None).await {
            Ok(body) => body,
            Err(refused) => return event.refused_by(refused, "body unreadable"),
        }
    };
    let Ok(LoginRequest { username, password }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not a login request");
    };
    event.typed = Some(username.clone());

    // 1–3: refused before any password is tried.
    if password.trim().is_empty() {
        return event.refuse(ErrorCode::InvalidCredentials, "empty password");
    }
    if validate_access_key(&username).is_err() {
        return event.refuse(ErrorCode::InvalidCredentials, "username outside the charset");
    }
    if state.barred(&username) {
        return event.refuse(ErrorCode::InvalidCredentials, "never_login");
    }

    // 4. The password.
    let person = match state.provider.authenticate(&username, &password).await {
        Ok(Some(person)) => person,
        Ok(None) => return event.refuse(ErrorCode::InvalidCredentials, "not authenticated"),
        Err(e) => {
            tracing::warn!(
                provider = state.provider.name(),
                error = %format!("{e:#}"),
                "the login provider could not answer"
            );
            return event.refuse(ErrorCode::Internal, "provider failed");
        }
    };
    drop(password);
    event.username = Some(person.username.clone());
    event.uid = Some(person.uid);

    // 5–6. Who that turned out to be.
    if person.uid == 0 || state.barred(&person.username) {
        return event.refuse(ErrorCode::InvalidCredentials, "never_login");
    }
    if !person.groups.contains(&state.required_group) {
        return event.refuse(ErrorCode::NotEntitled, "required_group");
    }

    // 7. The token.
    let Ok(token) = state.tokens.issue(person.uid, &person.username) else {
        return event.refuse(ErrorCode::Overloaded, "portal token store full");
    };
    event.token = Some(token.access_key.clone());
    event.succeed(StatusCode::OK);
    Json(LoginResponse {
        access_key:            token.access_key,
        secret_key:            token.secret_key,
        username:              person.username,
        idle_timeout_secs:     state.tokens.idle().as_secs(),
        expires_at_epoch_secs: epoch_secs(token.ends_at),
    })
    .into_response()
}

async fn logout(
    State(tokens): State<Arc<PortalTokens>>,
    Extension(who): Extension<Authenticated>,
    peer: Option<Extension<PeerAddr>>,
) -> Response {
    let mut event = Event::new("logout", peer.map(|p| p.0.0));
    event.username = Some(who.username.clone());
    event.uid = Some(who.uid);
    event.token = Some(who.access_key.clone());

    if !who.portal_token {
        return event.refuse(ErrorCode::NotFound, "signed with a long-term key");
    }
    // Gone already if it expired since authentication: logged out either way.
    tokens.revoke(&who.access_key);
    event.succeed(StatusCode::NO_CONTENT);
    StatusCode::NO_CONTENT.into_response()
}

fn epoch_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// One audit event, filled in as the request reveals who is asking.
struct Event {
    action:   &'static str,
    peer:     Option<SocketAddr>,
    agent:    Option<String>,
    typed:    Option<String>,
    username: Option<String>,
    uid:      Option<u32>,
    token:    Option<String>,
}

impl Event {
    fn new(action: &'static str, peer: Option<SocketAddr>) -> Self {
        Self { action, peer, agent: None, typed: None, username: None, uid: None, token: None }
    }

    fn refuse(&self, code: ErrorCode, reason: &str) -> Response {
        self.emit("refused", code.http_status(), reason);
        auth::reply(code)
    }

    /// A refusal authentication has already answered.
    fn refused_by(&self, response: Response, reason: &str) -> Response {
        self.emit("refused", response.status(), reason);
        response
    }

    fn succeed(&self, status: StatusCode) {
        self.emit("success", status, "-");
    }

    fn emit(&self, outcome: &str, status: StatusCode, reason: &str) {
        let shown = |value: Option<String>| value.unwrap_or_else(|| "-".to_string());
        tracing::info!(
            target: "audit",
            action = %self.action,
            outcome = %outcome,
            status = status.as_u16(),
            reason = %reason,
            typed = %shown(self.typed.as_ref().map(|t| format!("{t:?}"))),
            username = %shown(self.username.clone()),
            uid = %shown(self.uid.map(|u| u.to_string())),
            token = %shown(self.token.clone()),
            agent = %shown(self.agent.clone()),
            peer = %shown(self.peer.map(|p| p.to_string())),
            "{}",
            self.action
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::body::Body;
    use tower::ServiceExt;

    use super::*;
    use crate::{api::ApiState, config::PortalTokenConfig, provider::Person};

    /// A long-term key in the test directory.
    const KEY: &str = "KNOWNKEY";
    const KEY_SECRET: &str = "known-secret"; // a test fixture, not a real secret

    /// Every password is `right`. Counts the passwords it is asked to check.
    #[derive(Default)]
    struct Table {
        calls: AtomicUsize,
        down:  bool,
    }

    #[async_trait::async_trait]
    impl AuthProvider for Table {
        fn name(&self) -> &'static str {
            "table"
        }

        async fn authenticate(
            &self,
            username: &str,
            password: &str,
        ) -> anyhow::Result<Option<Person>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.down {
                anyhow::bail!("the directory is unreachable");
            }
            let person = |name: &str, uid: u32, groups: &[&str]| Person {
                username: name.into(),
                uid,
                groups: groups.iter().map(|g| g.to_string()).collect(),
            };
            let found = match username {
                // A directory that folds case, as LDAP may.
                "alice" | "Alice" => person("alice", 4242, &["s3-users"]),
                "bob" => person("bob", 4343, &["staff"]),
                "dave" => person("dave", 4444, &["s3-users"]),
                // Other spellings that turn out to be accounts that never log in.
                "admin-alias" => person("storage-admin", 4545, &["s3-users"]),
                "toor" => person("toor", 0, &["s3-users"]),
                _ => return Ok(None),
            };
            Ok((password == "right").then_some(found))
        }
    }

    struct Service {
        router:   Router,
        tokens:   Arc<PortalTokens>,
        provider: Arc<Table>,
    }

    fn service_with(provider: Table, cfg: PortalTokenConfig, login: bool) -> Service {
        let yaml = "version: 1\nusers:\n  - access_key: KNOWNKEY\n    secret_key: known-secret\n    \
                    username: someone\n    uid: 4242\n    gid: 4242\nbuckets: []\n";
        let dir = Arc::new(s32p_directory::yaml::YamlDirectory::from_str(yaml).unwrap());
        let tokens = Arc::new(PortalTokens::new(&cfg));
        let provider = Arc::new(provider);
        let auth = AuthState::new(dir.clone(), tokens.clone());
        let login = login.then(|| LoginState {
            provider:       provider.clone(),
            tokens:         tokens.clone(),
            auth:           auth.clone(),
            required_group: "s3-users".into(),
            never_login:    Arc::from(vec!["storage-admin".to_string()]),
        });
        let router = crate::server::router(auth, ApiState::new(dir), login);
        Service { router, tokens, provider }
    }

    fn service() -> Service {
        service_with(Table::default(), PortalTokenConfig::default(), true)
    }

    fn body(username: &str, password: &str) -> String {
        serde_json::json!({ "username": username, "password": password }).to_string()
    }

    fn unsigned(path: &str, body: String) -> Request<Body> {
        Request::builder().method("POST").uri(path).body(Body::from(body)).unwrap()
    }

    /// Signed as `s32p` signs, then in origin-form, as hyper hands it over.
    fn signed(method: &str, path: &str, body: &[u8], key: &str, secret: &str) -> Request<Body> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://admind.example:8081{path}"))
            .body(body.to_vec())
            .unwrap();
        s32p_support::sign_request(&mut request, key, secret, "us-east-1", "s3", SystemTime::now())
            .unwrap();
        let (mut parts, body) = request.into_parts();
        parts.uri = path.parse().unwrap();
        Request::from_parts(parts, Body::from(body))
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let response = router.clone().oneshot(request).await.expect("the router is infallible");
        let status = response.status();
        (status, axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap().to_vec())
    }

    fn code(c: ErrorCode) -> Vec<u8> {
        format!(r#"{{"error":"{}"}}"#, c.as_str()).into_bytes()
    }

    async fn log_in(service: &Service, username: &str) -> LoginResponse {
        let request = unsigned(paths::LOGIN, body(username, "right"));
        let (status, body) = call(&service.router, request).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        serde_json::from_slice(&body).unwrap()
    }

    /// Whether `token` authenticates: a route that does not exist answers
    /// `not_found` to a caller who is, and `invalid_credentials` to one who is not.
    async fn authenticates(service: &Service, token: &LoginResponse) -> bool {
        let request = signed("GET", "/v1/nope", b"", &token.access_key, &token.secret_key);
        match call(&service.router, request).await {
            (StatusCode::NOT_FOUND, _) => true,
            (StatusCode::UNAUTHORIZED, _) => false,
            other => panic!("neither authenticated nor refused: {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_right_password_gets_a_portal_token_that_authenticates() {
        let service = service();
        let before = SystemTime::now();
        let token = log_in(&service, "Alice").await;

        assert_eq!(token.username, "alice", "the canonical spelling, not the typed one");
        assert!(token.access_key.starts_with("ASIA"), "{token:?}");
        assert_eq!(token.idle_timeout_secs, 3600);
        let absolute = epoch_secs(before) + 43_200;
        assert!((absolute..=absolute + 5).contains(&token.expires_at_epoch_secs), "{token:?}");
        assert!(authenticates(&service, &token).await);
    }

    #[tokio::test]
    async fn a_wrong_password_an_unknown_user_and_a_barred_account_are_refused_alike() {
        let service = service();
        for (username, password) in [
            ("alice", "wrong"),
            ("carol", "right"),
            ("root", "right"),
            ("Storage-Admin", "right"),
            ("admin-alias", "right"),
            ("toor", "right"),
        ] {
            let answer =
                call(&service.router, unsigned(paths::LOGIN, body(username, password))).await;
            assert_eq!(
                answer,
                (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)),
                "{username}"
            );
        }
    }

    #[tokio::test]
    async fn no_password_is_tried_for_a_blank_password_a_bad_username_or_a_barred_account() {
        let service = service();
        for (username, password) in [
            ("alice", ""),
            ("alice", "   "),
            ("alice", "\t\n"),
            ("alice,ou=people", "right"),
            ("alice\\", "right"),
            ("alice bob", "right"),
            ("*", "right"),
            ("", "right"),
            ("ROOT", "right"),
            ("storage-admin", "right"),
            // Listed in lower case; the list must not be one capital letter from
            // useless.
            ("Storage-Admin", "right"),
        ] {
            let answer =
                call(&service.router, unsigned(paths::LOGIN, body(username, password))).await;
            assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{username:?} {password:?}");
        }
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn outside_the_required_group_is_not_entitled() {
        let service = service();
        let answer = call(&service.router, unsigned(paths::LOGIN, body("bob", "right"))).await;
        assert_eq!(answer, (StatusCode::FORBIDDEN, code(ErrorCode::NotEntitled)));
    }

    #[tokio::test]
    async fn a_provider_that_cannot_answer_is_internal_not_a_wrong_password() {
        let service = service_with(
            Table { down: true, ..Table::default() },
            PortalTokenConfig::default(),
            true,
        );
        let answer = call(&service.router, unsigned(paths::LOGIN, body("alice", "right"))).await;
        assert_eq!(answer, (StatusCode::INTERNAL_SERVER_ERROR, code(ErrorCode::Internal)));
    }

    #[tokio::test]
    async fn a_full_token_store_is_overloaded() {
        let cfg =
            PortalTokenConfig { max_active: 1, max_per_uid: 1, ..PortalTokenConfig::default() };
        let service = service_with(Table::default(), cfg, true);
        log_in(&service, "alice").await;
        let answer = call(&service.router, unsigned(paths::LOGIN, body("dave", "right"))).await;
        assert_eq!(answer, (StatusCode::SERVICE_UNAVAILABLE, code(ErrorCode::Overloaded)));
    }

    #[tokio::test]
    async fn anything_but_a_login_request_is_malformed() {
        let service = service();
        let with_query = Request::builder()
            .method("POST")
            .uri("/v1/auth/login?X-Amz-Signature=00")
            .body(Body::from(body("alice", "right")))
            .unwrap();
        let answer = call(&service.router, with_query).await;
        assert_eq!(answer, (StatusCode::BAD_REQUEST, code(ErrorCode::MalformedRequest)));

        for text in [
            "not json",
            r#"{"username":"alice"}"#,
            r#"{"username":"alice","password":"right","uid":0}"#,
        ] {
            let answer = call(&service.router, unsigned(paths::LOGIN, text.into())).await;
            assert_eq!(
                answer,
                (StatusCode::BAD_REQUEST, code(ErrorCode::MalformedRequest)),
                "{text}"
            );
        }
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_signature_that_is_present_must_verify_even_with_the_right_password() {
        let service = service();
        let login = body("alice", "right");
        let request = signed("POST", paths::LOGIN, login.as_bytes(), KEY, "not-the-secret");
        let answer = call(&service.router, request).await;
        assert_eq!(answer, (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)));
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0, "no password was tried");
    }

    #[tokio::test]
    async fn a_login_relayed_under_a_valid_signature_is_served() {
        let service = service();
        let login = body("alice", "right");
        let request = signed("POST", paths::LOGIN, login.as_bytes(), KEY, KEY_SECRET);
        let (status, body) = call(&service.router, request).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let token: LoginResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(token.username, "alice", "the signer is not who logs in");
    }

    #[tokio::test]
    async fn logout_revokes_exactly_the_token_that_signed_it() {
        let service = service();
        let first = log_in(&service, "alice").await;
        let second = log_in(&service, "alice").await;

        let request = signed("POST", paths::LOGOUT, b"", &first.access_key, &first.secret_key);
        assert_eq!(call(&service.router, request).await, (StatusCode::NO_CONTENT, Vec::new()));
        assert!(!authenticates(&service, &first).await, "the signing token is gone");
        assert!(authenticates(&service, &second).await, "another session is not");
        assert!(service.tokens.get(&first.access_key).is_none());

        let again = signed("POST", paths::LOGOUT, b"", &first.access_key, &first.secret_key);
        let answer = call(&service.router, again).await;
        assert_eq!(answer, (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)));
    }

    #[tokio::test]
    async fn logout_signed_with_a_long_term_key_ends_nothing() {
        let service = service();
        let token = log_in(&service, "alice").await;
        let request = signed("POST", paths::LOGOUT, b"", KEY, KEY_SECRET);
        let answer = call(&service.router, request).await;
        assert_eq!(answer, (StatusCode::NOT_FOUND, code(ErrorCode::NotFound)));
        assert!(authenticates(&service, &token).await, "the same uid's portal session stands");
    }

    #[tokio::test]
    async fn without_a_provider_login_is_not_served() {
        let service = service_with(Table::default(), PortalTokenConfig::default(), false);
        let answer = call(&service.router, unsigned(paths::LOGIN, body("alice", "right"))).await;
        assert_eq!(answer, (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)));
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn another_method_answers_the_error_contract() {
        let service = service();
        let get = |path: &str| Request::builder().uri(path).body(Body::empty()).unwrap();
        let answer = call(&service.router, get(paths::LOGIN)).await;
        assert_eq!(answer, (StatusCode::NOT_FOUND, code(ErrorCode::NotFound)));
        // Logout is behind authentication: unsigned, it says only that.
        let answer = call(&service.router, get(paths::LOGOUT)).await;
        assert_eq!(answer, (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)));
    }
}
