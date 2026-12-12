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
//!    is recorded in the audit event as the relaying agent, and it names the
//!    allowance the request is counted against ([`crate::ratelimit`]);
//! 3. a signed request's body must be the one it signed, as on every route.
//!
//! A query string is refused outright, so that a presigned-URL signature cannot
//! ride along unverified.
//!
//! Then, cheapest first, and the password reaches the provider only if nothing
//! else refuses it:
//!
//! 1. a source past its ceiling is `429 too_many_attempts`, with `Retry-After`;
//! 2. a username outside the access-key charset is refused: usernames name keys
//!    later, and one must never reach a DN or a search filter in a form that
//!    could change its meaning;
//! 3. the username's turn is waited for, if its recent logins failed: one check
//!    starts per delay window, so attempts arriving together each wait for one
//!    of their own. Every attempt naming it waits alike, whatever it is refused
//!    for next;
//! 4. an empty or whitespace-only password is refused. Most directories bind
//!    anonymously on an empty password; this line is what stands between that
//!    and a token;
//! 5. `root`, and every account in `auth.never_login`, is refused — compared
//!    case-insensitively, since a directory may accept `Root`. **Before the
//!    provider**, so that such an account's password is never tried here, and a
//!    directory's lockout policy cannot be tripped for it through this endpoint;
//! 6. the provider checks the password. A directory answers with a username,
//!    whose passwd account — canonical name, uid, groups — login looks up
//!    ([`account_of`]); a username with none there is `403 not_entitled`;
//! 7. the canonical username is checked against the same list, and uid 0
//!    refused, whatever was typed;
//! 8. a user outside `required_group` is `403 not_entitled`. Safe to tell apart:
//!    only someone holding the password gets this far;
//! 9. a token is issued; a full store is `503 overloaded`.
//!
//! Every refusal from step 2 to step 7 is the same `401 invalid_credentials`,
//! and those from step 4 on count as the username's failures. A wrong password
//! and an unknown user take the same steps in the provider; steps 4 and 5 take
//! fewer, which tells a caller only that no password was tried.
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
//! the canonical one, the uid and token once known, how long a delay held the
//! login, the relaying agent, and the peer address. Never the password.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Json, Router,
    extract::{Request, State},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use http::{
    HeaderValue, StatusCode,
    header::{AUTHORIZATION, RETRY_AFTER},
};
use s32p_api::{Confirmation, ErrorCode, LoginRequest, LoginResponse, paths};
use s32p_directory::directory::{
    layout::validate_access_key, posix_groups::groups_for_user, posix_users::account_for_username,
};

use crate::{
    audit::Event,
    auth::{self, AuthState, Authenticated},
    provider::{AuthProvider, Identity, Person},
    ratelimit::{RateLimits, SourceKey, Throttled, TooManyWaiting},
    server::PeerAddr,
    tokens::PortalTokens,
};

/// Never logs in, whether or not `auth.never_login` lists it.
const ALWAYS_BARRED: &str = "root";

#[derive(Clone)]
pub struct LoginState {
    pub provider:       Arc<dyn AuthProvider>,
    pub tokens:         Arc<PortalTokens>,
    pub limits:         Arc<RateLimits>,
    /// Verifies a relaying agent's signature, when a login carries one.
    pub auth:           AuthState,
    pub required_group: String,
    pub never_login:    Arc<[String]>,
    /// The passwd account of a username a directory accepted: [`account_of`],
    /// unless a test stands in for NSS.
    pub accounts:       fn(&str) -> anyhow::Result<Option<Person>>,
}

impl LoginState {
    /// Whether `username` names an account that never logs in. Case-insensitive,
    /// so that the list is not one capital letter from useless.
    fn barred(&self, username: &str) -> bool {
        username.eq_ignore_ascii_case(ALWAYS_BARRED)
            || self.never_login.iter().any(|n| n.eq_ignore_ascii_case(username))
    }

    /// The person `username` names, if they could log in here — the rule a
    /// share's recipient is held to (decided for phase 5): a passwd account,
    /// not root and not in `never_login`, in `required_group`. Everything
    /// [`check`] asks except the password. `Ok(None)` for any of those failing,
    /// without saying which. On the blocking pool, as NSS may stall.
    ///
    /// **The lookup happens first**, for a barred name as for any other. It is
    /// wasted work for `root`, and it is what keeps the refusal uniform in time
    /// as well as in code: returning early for the barred ones made them answer
    /// in a fraction of the time, which read out `auth.never_login` to anyone
    /// who could time two requests (5.8). Login itself still refuses a barred
    /// name *before* the provider — no password of theirs is ever tried — which
    /// is a different rule from this one.
    pub(crate) async fn could_log_in(&self, username: &str) -> anyhow::Result<Option<Person>> {
        if username.trim().is_empty() {
            return Ok(None);
        }
        let (accounts, lookup) = (self.accounts, username.to_string());
        let person = tokio::task::spawn_blocking(move || accounts(&lookup)).await??;
        Ok(person.filter(|p| {
            p.uid != 0
                && !self.barred(username)
                && !self.barred(&p.username)
                && p.groups.contains(&self.required_group)
        }))
    }
}

/// `POST /v1/auth/login`. Outside authentication: it does its own, optionally.
pub fn login_routes(state: LoginState) -> Router {
    Router::new()
        .route(paths::LOGIN, post(login))
        .method_not_allowed_fallback(not_found)
        .with_state(state)
}

/// `POST /v1/auth/logout` and `/v1/auth/confirmation`, for behind
/// authentication.
pub fn logout_routes(tokens: Arc<PortalTokens>) -> Router {
    Router::new()
        .route(paths::LOGOUT, post(logout))
        .route(paths::CONFIRMATION, get(confirmation).delete(end_confirmation))
        .method_not_allowed_fallback(not_found)
        .with_state(tokens)
}

async fn not_found() -> Response {
    auth::reply(ErrorCode::NotFound)
}

async fn login(State(state): State<LoginState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let peer = parts.extensions.get::<PeerAddr>().map(|p| p.0);
    let peer_source = SourceKey::peer(peer.map(|p| p.ip()));
    let mut event = Event::new("login", peer);

    if parts.uri.query().is_some() {
        return event.refuse(ErrorCode::MalformedRequest, "query string");
    }
    let (agent, body) = if parts.headers.contains_key(AUTHORIZATION) {
        match auth::verify(&state.auth, &parts, body).await {
            Ok((agent, body)) => (Some(agent), body),
            // Not free: a signature that failed has spent its address's
            // allowance already, in authentication.
            Err(refused) => return event.refused_by(refused, "relaying agent's signature"),
        }
    } else {
        match auth::read_body(body, None).await {
            Ok(body) => (None, body),
            Err(refused) => return event.refused_by(refused, "body unreadable"),
        }
    };
    event.agent = agent.as_ref().map(|a| a.access_key.clone());

    // 1. The source's ceiling.
    let source = agent.as_ref().map_or(peer_source, |a| SourceKey::Agent(a.uid));
    if let Err(retry) = state.limits.admit(&source) {
        let mut refused = event.refuse(ErrorCode::TooManyAttempts, "source over its ceiling");
        refused
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(retry_after_secs(retry)));
        refused.extensions_mut().insert(Throttled);
        return refused;
    }

    let Ok(LoginRequest { username, password }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not a login request");
    };
    event.typed = Some(username.clone());

    // 2. A name that can be one.
    if validate_access_key(&username).is_err() {
        return event.refuse(ErrorCode::InvalidCredentials, "username outside the charset");
    }

    // 3. The username's turn.
    let turn = match state.limits.wait_turn(&username, &source).await {
        Ok(turn) => {
            event.waited = Some(turn.waited);
            turn
        }
        Err(TooManyWaiting) => {
            return event.refuse(ErrorCode::Overloaded, "too many logins waiting");
        }
    };

    // 4–8.
    let person = match check(&state, &username, &password, &mut event).await {
        Ok(person) => {
            turn.succeeded();
            person
        }
        Err((code, reason)) => {
            match code {
                ErrorCode::InvalidCredentials => turn.failed(),
                // The password was right.
                ErrorCode::NotEntitled => turn.succeeded(),
                // No verdict on the password: the turn was no failure.
                _ => drop(turn),
            }
            return event.refuse(code, reason);
        }
    };
    drop(password);

    // 9. The token.
    // Relayed by the web UI — signed with its service credential — or not: only
    // the first may open a confirmation window later (design note 2026-12-09).
    let relayed = agent.as_ref().is_some_and(|a| a.service);
    let Ok(token) = state.tokens.issue_for(person.uid, &person.username, relayed) else {
        // `error`, and not the `debug` a refusal usually gets: nobody can log
        // in until a token times out, and the person who met it is told to try
        // later and nothing else. This line is the only way an operator finds
        // out, so it names the setting to raise.
        tracing::error!(
            live = state.tokens.live(),
            "the portal token store is full: no login can be issued a token until one times out. \
             Raise auth.portal_tokens.max_active"
        );
        return event.refuse(ErrorCode::TooManySessions, "portal token store full");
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

/// Steps 4 to 8: whether `password` makes `username` someone who may log in.
///
/// Also the check a change to a key makes of the password it carries
/// (`crate::credentials`), so the two cannot come to disagree.
pub(crate) async fn check(
    state: &LoginState,
    username: &str,
    password: &str,
    event: &mut Event,
) -> Result<Person, (ErrorCode, &'static str)> {
    if password.trim().is_empty() {
        return Err((ErrorCode::InvalidCredentials, "empty password"));
    }
    if state.barred(username) {
        return Err((ErrorCode::InvalidCredentials, "never_login"));
    }

    let identity = match state.provider.authenticate(username, password).await {
        Ok(Some(identity)) => identity,
        Ok(None) => return Err((ErrorCode::InvalidCredentials, "not authenticated")),
        Err(e) => {
            tracing::warn!(
                provider = state.provider.name(),
                error = %format!("{e:#}"),
                "the login provider could not answer"
            );
            return Err((ErrorCode::Internal, "provider failed"));
        }
    };
    let (person, directory_uid) = match identity {
        Identity::Person(person) => (person, None),
        // On the blocking pool: NSS can stall while SSSD waits on its directory.
        Identity::Username { name, uid } => {
            let (accounts, lookup) = (state.accounts, name.clone());
            match tokio::task::spawn_blocking(move || accounts(&lookup)).await {
                Ok(Ok(Some(person))) => (person, uid),
                Ok(Ok(None)) => {
                    event.username = Some(name);
                    return Err((ErrorCode::NotEntitled, "no passwd account"));
                }
                Ok(Err(e)) => {
                    tracing::warn!(
                        username = %name,
                        error = %format!("{e:#}"),
                        "the passwd lookup for a login failed"
                    );
                    return Err((ErrorCode::Internal, "passwd lookup failed"));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "the passwd lookup for a login did not finish");
                    return Err((ErrorCode::Internal, "passwd lookup failed"));
                }
            }
        }
    };
    event.username = Some(person.username.clone());
    event.uid = Some(person.uid);

    // The entry that accepted the password must be this account's, not another
    // person's entry of the same name (`ldap.verify_uid_attribute`).
    if let Some(uid) = directory_uid
        && uid != person.uid
    {
        tracing::warn!(
            username = %person.username,
            passwd_uid = person.uid,
            directory_uid = uid,
            "the directory entry that accepted the password carries another uid than the passwd \
             account of that name; refusing"
        );
        return Err((ErrorCode::InvalidCredentials, "the directory entry is another uid"));
    }

    if person.uid == 0 || state.barred(&person.username) {
        return Err((ErrorCode::InvalidCredentials, "never_login"));
    }
    if !person.groups.contains(&state.required_group) {
        return Err((ErrorCode::NotEntitled, "required_group"));
    }
    Ok(person)
}

/// The passwd account of a username a directory accepted: its canonical name,
/// uid and groups, from the operating system.
///
/// Looked up as typed, then in lower case. A directory that accepted `Alice`
/// accepted the one entry `alice` names, and NSS may compare case where the
/// directory did not. The canonical name is the `pw_name` that lookup finds —
/// not the first name of its uid, which is another name when two share a uid.
/// Blocking, since NSS may wait on SSSD.
pub fn account_of(username: &str) -> anyhow::Result<Option<Person>> {
    for spelling in spellings(username) {
        let Some(account) = account_for_username(&spelling)? else { continue };
        let groups = groups_for_user(&account.username, account.gid)?;
        return Ok(Some(Person { username: account.username, uid: account.uid, groups }));
    }
    Ok(None)
}

/// The spellings of a username to look up in passwd, in order: as typed, then
/// in lower case if that is different.
fn spellings(username: &str) -> Vec<String> {
    let lower = username.to_ascii_lowercase();
    let mut spellings = vec![username.to_string()];
    if lower != username {
        spellings.push(lower);
    }
    spellings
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

/// `GET /v1/auth/confirmation`: the signing token's *recently confirmed*
/// window, so the web UI knows whether to show a password field at all.
async fn confirmation(
    State(tokens): State<Arc<PortalTokens>>,
    Extension(who): Extension<Authenticated>,
) -> Response {
    if !who.portal_token {
        return auth::reply(ErrorCode::NotFound);
    }
    Json(confirmation_of(&tokens, &who.access_key)).into_response()
}

/// `DELETE /v1/auth/confirmation`: the person's *lock* button. The next change
/// that needs the password asks for it again.
async fn end_confirmation(
    State(tokens): State<Arc<PortalTokens>>,
    Extension(who): Extension<Authenticated>,
    peer: Option<Extension<PeerAddr>>,
) -> Response {
    let event = Event::for_caller("confirmation.end", peer.map(|p| p.0.0), &who);
    if !who.portal_token {
        return event.refuse(ErrorCode::NotFound, "signed with a long-term key");
    }
    tokens.end_confirmation(&who.access_key);
    event.succeed(StatusCode::OK);
    Json(confirmation_of(&tokens, &who.access_key)).into_response()
}

fn confirmation_of(tokens: &PortalTokens, access_key: &str) -> Confirmation {
    let relayed = tokens.get(access_key).is_some_and(|t| t.meta.relayed);
    Confirmation {
        confirmed_until_epoch_secs: tokens.confirmed_until(access_key).map(epoch_secs),
        window_secs:                if relayed { tokens.window().as_secs() } else { 0 },
    }
}

fn epoch_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Whole seconds, rounded up: a client that retries after exactly this long
/// finds an allowance there.
pub(crate) fn retry_after_secs(retry: Duration) -> u64 {
    retry.as_secs() + u64::from(retry.subsec_nanos() > 0)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::body::Body;
    use tokio::time::Instant;
    use tower::ServiceExt;

    use super::*;
    use crate::{
        api::ApiState,
        config::{PortalTokenConfig, RateLimitConfig, SourceLimit},
    };

    /// The service's name, which every request here is addressed to.
    const HOST: &str = "admind.example";

    /// A long-term key in the test directory, of uid 4242 — alice's uid.
    const KEY: &str = "KNOWNKEY";
    const KEY_SECRET: &str = "known-secret"; // a test fixture, not a real secret
    /// The web UI backend's credential: a service key.
    const WEBUI_KEY: &str = "WEBUIKEY";
    const WEBUI_SECRET: &str = "webui-secret"; // a test fixture, not a real secret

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
        ) -> anyhow::Result<Option<Identity>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.down {
                anyhow::bail!("the directory is unreachable");
            }
            let person = |name: &str, uid: u32, groups: &[&str]| {
                Identity::Person(Person {
                    username: name.into(),
                    uid,
                    groups: groups.iter().map(|g| g.to_string()).collect(),
                })
            };
            let found = match username {
                // A directory that folds case, as LDAP may.
                "alice" | "Alice" => person("alice", 4242, &["s3-users"]),
                "bob" => person("bob", 4343, &["staff"]),
                "dave" => person("dave", 4444, &["s3-users"]),
                // Other spellings that turn out to be accounts that never log in.
                "admin-alias" => person("storage-admin", 4545, &["s3-users"]),
                "toor" => person("toor", 0, &["s3-users"]),
                // As a directory answers: a username, for login to look up.
                "Erin" | "erin" | "ghost" | "broken" => {
                    Identity::Username { name: username.to_string(), uid: None }
                }
                // Entries carrying a uid: erin's, and another person's of her name.
                "erin-entry" => Identity::Username { name: "erin".into(), uid: Some(4646) },
                "not-erin" => Identity::Username { name: "erin".into(), uid: Some(9999) },
                _ => return Ok(None),
            };
            Ok((password == "right").then_some(found))
        }
    }

    /// NSS as these tests see it: `erin` has an account under either spelling a
    /// directory accepts, `ghost` has none, and `broken` cannot be looked up.
    fn accounts(username: &str) -> anyhow::Result<Option<Person>> {
        match username.to_ascii_lowercase().as_str() {
            "erin" => Ok(Some(Person {
                username: "erin".into(),
                uid:      4646,
                groups:   vec!["s3-users".into()],
            })),
            "broken" => anyhow::bail!("SSSD is not answering"),
            _ => Ok(None),
        }
    }

    #[derive(Default)]
    struct Setup {
        provider: Table,
        tokens:   PortalTokenConfig,
        limits:   RateLimitConfig,
        no_login: bool,
    }

    struct Service {
        router:   Router,
        tokens:   Arc<PortalTokens>,
        provider: Arc<Table>,
    }

    fn service_with(setup: Setup) -> Service {
        let yaml = "version: 1\nusers:\n  - access_key: KNOWNKEY\n    secret_key: known-secret\n    \
                    username: someone\n    uid: 4242\n    gid: 4242\n  \
                    - access_key: WEBUIKEY\n    secret_key: webui-secret\n    \
                    username: portal\n    uid: 4747\n    gid: 4747\n    kind: service\n\
                    buckets: []\n";
        let dir = Arc::new(s32p_directory::yaml::YamlDirectory::from_str(yaml).unwrap());
        let tokens = Arc::new(PortalTokens::new(&setup.tokens));
        let provider = Arc::new(setup.provider);
        let auth = AuthState::new(dir.clone(), tokens.clone(), &setup.limits);
        let login = (!setup.no_login).then(|| LoginState {
            provider: provider.clone(),
            tokens: tokens.clone(),
            limits: auth.limits.clone(),
            auth: auth.clone(),
            required_group: "s3-users".into(),
            never_login: Arc::from(vec!["storage-admin".to_string()]),
            accounts,
        });
        let names = crate::host_pin::ServerNames::new(&[HOST.to_string()]).unwrap();
        let router = crate::server::router(
            auth,
            ApiState::new(dir),
            login,
            names,
            crate::server::Features::default(),
        );
        Service { router, tokens, provider }
    }

    fn service() -> Service {
        service_with(Setup::default())
    }

    fn per_minute(per_minute: u32) -> RateLimitConfig {
        RateLimitConfig { per_source: SourceLimit { per_minute }, ..RateLimitConfig::default() }
    }

    fn body(username: &str, password: &str) -> String {
        serde_json::json!({ "username": username, "password": password }).to_string()
    }

    fn unsigned(path: &str, body: String) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("host", HOST)
            .body(Body::from(body))
            .unwrap()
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

    async fn respond(router: &Router, request: Request<Body>) -> Response {
        router.clone().oneshot(request).await.expect("the router is infallible")
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let response = respond(router, request).await;
        let status = response.status();
        (status, axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap().to_vec())
    }

    async fn attempt(service: &Service, username: &str, password: &str) -> (StatusCode, Vec<u8>) {
        call(&service.router, unsigned(paths::LOGIN, body(username, password))).await
    }

    fn code(c: ErrorCode) -> Vec<u8> {
        format!(r#"{{"error":"{}"}}"#, c.as_str()).into_bytes()
    }

    async fn log_in(service: &Service, username: &str) -> LoginResponse {
        let (status, body) = attempt(service, username, "right").await;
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

    // Every test runs on a paused clock, so that a delay a test causes costs no
    // time; the ones about delays measure them on it.

    #[tokio::test(start_paused = true)]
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

    #[tokio::test(start_paused = true)]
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
            assert_eq!(
                attempt(&service, username, password).await,
                (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)),
                "{username}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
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
            let answer = attempt(&service, username, password).await;
            assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{username:?} {password:?}");
        }
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_username_a_directory_accepts_is_logged_in_as_its_system_account() {
        let service = service();
        let token = log_in(&service, "Erin").await;
        assert_eq!(token.username, "erin", "passwd's spelling");
        assert!(authenticates(&service, &token).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_directory_user_with_no_system_account_is_not_entitled() {
        let service = service();
        let answer = attempt(&service, "ghost", "right").await;
        assert_eq!(answer, (StatusCode::FORBIDDEN, code(ErrorCode::NotEntitled)));
        let answer = attempt(&service, "broken", "right").await;
        assert_eq!(answer, (StatusCode::INTERNAL_SERVER_ERROR, code(ErrorCode::Internal)));
    }

    #[test]
    fn a_username_is_looked_up_as_typed_then_in_lower_case() {
        // Whatever this host's NSS does with case: the order is the provider's.
        assert_eq!(spellings("Alice"), ["Alice", "alice"]);
        assert_eq!(spellings("ALICE.SMITH"), ["ALICE.SMITH", "alice.smith"]);
        assert_eq!(spellings("alice"), ["alice"], "one lookup when there is no other spelling");
    }

    #[test]
    fn a_system_account_is_found_as_typed_and_in_lower_case() {
        let uid = unsafe { libc::getuid() };
        let name = s32p_directory::posix_users::username_for_uid(uid)
            .unwrap()
            .expect("own uid resolves");
        let found = account_of(&name).unwrap().expect("own account");
        assert_eq!((found.username.as_str(), found.uid), (name.as_str(), uid));
        assert!(!found.groups.is_empty(), "the primary group at least");

        if name == name.to_ascii_lowercase() && name != name.to_ascii_uppercase() {
            let shouted =
                account_of(&name.to_ascii_uppercase()).unwrap().expect("another spelling");
            assert_eq!(shouted.username, name);
        }
        assert_eq!(account_of("no-such-user-s32p-test").unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn outside_the_required_group_is_not_entitled() {
        let service = service();
        let answer = attempt(&service, "bob", "right").await;
        assert_eq!(answer, (StatusCode::FORBIDDEN, code(ErrorCode::NotEntitled)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_that_cannot_answer_is_internal_not_a_wrong_password() {
        let service = service_with(Setup {
            provider: Table { down: true, ..Table::default() },
            ..Setup::default()
        });
        let answer = attempt(&service, "alice", "right").await;
        assert_eq!(answer, (StatusCode::INTERNAL_SERVER_ERROR, code(ErrorCode::Internal)));
    }

    /// A full store is **not** `overloaded` (2026-09-24, web UI §6.3).
    ///
    /// Both are 503 and neither is the caller's fault, but the advice differs:
    /// `overloaded` clears in seconds and a retry is right, while this clears
    /// only when somebody's token times out. The person is told to come back
    /// later and asked for nothing else; the log beside this refusal is what an
    /// operator acts on.
    #[tokio::test(start_paused = true)]
    async fn a_full_token_store_is_its_own_answer_and_not_overloaded() {
        let tokens =
            PortalTokenConfig { max_active: 1, max_per_uid: 1, ..PortalTokenConfig::default() };
        let service = service_with(Setup { tokens, ..Setup::default() });
        log_in(&service, "alice").await;
        let answer = attempt(&service, "dave", "right").await;
        assert_eq!(answer, (StatusCode::SERVICE_UNAVAILABLE, code(ErrorCode::TooManySessions)));
        assert_ne!(answer.1, code(ErrorCode::Overloaded), "the two carry different advice");
    }

    #[tokio::test(start_paused = true)]
    async fn anything_but_a_login_request_is_malformed() {
        let service = service();
        let with_query = Request::builder()
            .method("POST")
            .uri("/v1/auth/login?X-Amz-Signature=00")
            .header("host", HOST)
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

    #[tokio::test(start_paused = true)]
    async fn a_signature_that_is_present_must_verify_even_with_the_right_password() {
        let service = service();
        let login = body("alice", "right");
        let request = signed("POST", paths::LOGIN, login.as_bytes(), KEY, "not-the-secret");
        let answer = call(&service.router, request).await;
        assert_eq!(answer, (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)));
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0, "no password was tried");
    }

    #[tokio::test(start_paused = true)]
    async fn an_entry_carrying_another_uid_logs_no_one_in() {
        let service = service();
        assert_eq!(attempt(&service, "erin-entry", "right").await.0, StatusCode::OK);
        let answered = attempt(&service, "not-erin", "right").await;
        assert_eq!(answered.0, StatusCode::UNAUTHORIZED, "the password was another person's");
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_relayed_under_a_valid_signature_is_served() {
        let service = service();
        let login = body("alice", "right");
        let request = signed("POST", paths::LOGIN, login.as_bytes(), KEY, KEY_SECRET);
        let (status, body) = call(&service.router, request).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let token: LoginResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(token.username, "alice", "the signer is not who logs in");
    }

    #[tokio::test(start_paused = true)]
    async fn a_service_key_relays_a_login_and_authenticates_nothing_else() {
        let service = service();
        let login = body("alice", "right");
        let request = signed("POST", paths::LOGIN, login.as_bytes(), WEBUI_KEY, WEBUI_SECRET);
        let (status, body) = call(&service.router, request).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let token: LoginResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(token.username, "alice");
        assert!(service.tokens.get(&token.access_key).unwrap().meta.relayed, "a relayed token");
        assert!(authenticates(&service, &token).await, "alice's token is alice's to use");

        // Signed by the service key itself, every other route answers as an
        // unknown key would — the fallback, which a real caller is told
        // `not_found` by, and logout, which sits behind authentication too.
        for (method, path) in [("GET", "/v1/nope"), ("GET", "/v1/buckets"), ("POST", paths::LOGOUT)]
        {
            let request = signed(method, path, b"", WEBUI_KEY, WEBUI_SECRET);
            let answered = call(&service.router, request).await;
            assert_eq!(
                answered,
                (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)),
                "{method} {path}"
            );
        }

        // Refusing it spends nothing: the web UI's host is every portal user's
        // source, and a misconfigured relay must not lock them out.
        let limited = service_with(Setup { limits: per_minute(1), ..Setup::default() });
        for _ in 0..3 {
            let request = signed("GET", "/v1/nope", b"", WEBUI_KEY, WEBUI_SECRET);
            assert_eq!(call(&limited.router, request).await.0, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(attempt(&limited, "alice", "right").await.0, StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_past_its_ceiling_is_refused_and_told_when_to_retry() {
        let service = service_with(Setup { limits: per_minute(2), ..Setup::default() });
        for _ in 0..2 {
            assert_eq!(attempt(&service, "bob", "right").await.0, StatusCode::FORBIDDEN);
        }
        let response =
            respond(&service.router, unsigned(paths::LOGIN, body("alice", "right"))).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[RETRY_AFTER], "30", "one request every 30 seconds refills");
        let answer = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(answer.to_vec(), code(ErrorCode::TooManyAttempts));
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 2, "no password was tried");

        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(attempt(&service, "alice", "right").await.0, StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn a_relayed_login_counts_against_its_signers_uid() {
        let service = service_with(Setup { limits: per_minute(1), ..Setup::default() });
        let token = log_in(&service, "alice").await;
        assert_eq!(attempt(&service, "alice", "right").await.0, StatusCode::TOO_MANY_REQUESTS);

        // Relayed from the web UI's own host. The address alice's logins came
        // from has spent its allowance, and a key signing from there would not
        // even be looked up (`auth`, on failed authentications).
        fn from_the_web_ui<B>(mut request: http::Request<B>) -> http::Request<B> {
            request.extensions_mut().insert(PeerAddr("10.0.0.9:443".parse().unwrap()));
            request
        }
        let login = body("alice", "right");
        let by_key = signed("POST", paths::LOGIN, login.as_bytes(), KEY, KEY_SECRET);
        let answered = call(&service.router, from_the_web_ui(by_key)).await.0;
        assert_eq!(answered, StatusCode::OK, "its own allowance");

        // Alice's token is uid 4242 too: a fresh credential is not a fresh
        // allowance.
        let by_token =
            signed("POST", paths::LOGIN, login.as_bytes(), &token.access_key, &token.secret_key);
        let answered = call(&service.router, from_the_web_ui(by_token)).await.0;
        assert_eq!(answered, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_under_a_bad_signature_still_spends_the_allowance() {
        let service = service_with(Setup { limits: per_minute(1), ..Setup::default() });
        let login = body("alice", "right");
        let forged = signed("POST", paths::LOGIN, login.as_bytes(), KEY, "not-the-secret");
        assert_eq!(call(&service.router, forged).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(
            attempt(&service, "alice", "right").await.0,
            StatusCode::TOO_MANY_REQUESTS,
            "forging signatures is not a free way to try"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_right_password_outside_the_group_is_not_slowed_down() {
        let service = service();
        for _ in 0..3 {
            assert_eq!(attempt(&service, "bob", "right").await.0, StatusCode::FORBIDDEN);
        }
        let started = Instant::now();
        assert_eq!(attempt(&service, "bob", "right").await.0, StatusCode::FORBIDDEN);
        assert_eq!(started.elapsed(), Duration::ZERO, "a right password is not a failure");
    }

    #[tokio::test(start_paused = true)]
    async fn failures_slow_the_next_attempt_and_never_refuse_it() {
        let service = service();
        for _ in 0..3 {
            assert_eq!(attempt(&service, "alice", "wrong").await.0, StatusCode::UNAUTHORIZED);
        }
        let started = Instant::now();
        assert_eq!(attempt(&service, "alice", "right").await.0, StatusCode::OK);
        assert_eq!(started.elapsed(), Duration::from_secs(2), "500 ms, doubled twice");

        let started = Instant::now();
        assert_eq!(attempt(&service, "alice", "wrong").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(started.elapsed(), Duration::ZERO, "the success cleared the delay");
    }

    #[tokio::test(start_paused = true)]
    async fn every_refusal_for_a_slowed_username_waits_alike() {
        let service = service();
        for _ in 0..2 {
            let answer = attempt(&service, "Storage-Admin", "right").await;
            assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
        }
        let started = Instant::now();
        assert_eq!(attempt(&service, "storage-admin", "").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(started.elapsed(), Duration::from_secs(1), "barred, blank, or wrong: all wait");
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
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

    #[tokio::test(start_paused = true)]
    async fn logout_signed_with_a_long_term_key_ends_nothing() {
        let service = service();
        let token = log_in(&service, "alice").await;
        let request = signed("POST", paths::LOGOUT, b"", KEY, KEY_SECRET);
        let answer = call(&service.router, request).await;
        assert_eq!(answer, (StatusCode::NOT_FOUND, code(ErrorCode::NotFound)));
        assert!(authenticates(&service, &token).await, "the same uid's portal session stands");
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_provider_login_is_not_served() {
        let service = service_with(Setup { no_login: true, ..Setup::default() });
        let answer = attempt(&service, "alice", "right").await;
        assert_eq!(answer, (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)));
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn another_method_answers_the_error_contract() {
        let service = service();
        let get = |path: &str| {
            Request::builder().uri(path).header("host", HOST).body(Body::empty()).unwrap()
        };
        let answer = call(&service.router, get(paths::LOGIN)).await;
        assert_eq!(answer, (StatusCode::NOT_FOUND, code(ErrorCode::NotFound)));
        // Logout is behind authentication: unsigned, it says only that.
        let answer = call(&service.router, get(paths::LOGOUT)).await;
        assert_eq!(answer, (StatusCode::UNAUTHORIZED, code(ErrorCode::InvalidCredentials)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_addressed_to_another_host_tries_no_password() {
        let service = service();
        let mut request = unsigned(paths::LOGIN, body("alice", "right"));
        request.headers_mut().insert("host", "bucket.s3.example".parse().unwrap());
        let answer = call(&service.router, request).await;
        assert_eq!(answer, (StatusCode::MISDIRECTED_REQUEST, code(ErrorCode::MisdirectedRequest)));
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_secs(Duration::from_secs(30)), 30);
        assert_eq!(retry_after_secs(Duration::from_millis(30_001)), 31);
    }
}
