//! The three routes the browser calls: sign in, sign out, and who am I.
//!
//! Everything else the SPA will do (phases 2–5) goes through the same shape —
//! the session names a portal token, and that token signs a call to `admind`.
//! Nothing here composes a sentence: an answer carries a code and the SPA owns
//! the prose (design §6.3).

use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::State,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use ipnet::IpNet;
use s32p_api::{ApiError, Client, ClientError, Credentials, ErrorCode, LoginRequest};
use serde::Deserialize;

use crate::{
    buckets, keys, public,
    ratelimit::{Edge, Verdict},
    server::PeerAddr,
    session::{Session, Sessions},
    shares,
    theme::Theme,
};

/// The session identifier. Opaque, `HttpOnly`: the page never reads it.
///
/// The `__Host-` prefix is a rule the browser enforces on whoever sets the
/// cookie: `Secure`, `Path=/`, and **no `Domain`** — so it belongs to this
/// origin and to no other. On a site where the portal is one host among many
/// under the same registrable domain, that is the difference between a cookie
/// only this service can write and one any neighbour can plant or overwrite.
/// The attributes below already satisfied the rule; the name is what makes the
/// browser keep everybody else to it.
pub const SESSION_COOKIE: &str = "__Host-s32p_session";
/// The CSRF token's copy the page *does* read, to echo in [`CSRF_HEADER`].
/// Not `HttpOnly` by design — that is what "double submit" means. `__Host-`
/// for the reason above, and here it is the point: the whole mechanism rests
/// on nobody but this origin being able to set this cookie.
pub const CSRF_COOKIE: &str = "__Host-s32p_csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";

/// A login body is two short strings; anything larger is not one.
const MAX_BODY_BYTES: usize = 4 * 1024;

#[derive(Clone)]
pub struct WebState {
    /// One client for the process, not one per request (§9): it pools the
    /// connections to `admind`, and a new one per call would pay a TCP and a
    /// TLS handshake every time.
    pub client:          Arc<Client>,
    /// This service's own credential, when it has one. It signs the login
    /// relay, so the audit trail tells a portal login from a `s32p login`
    /// (§4.1) — a signature that describes rather than authorises, which is
    /// why serving without one is allowed.
    pub service:         Option<Credentials>,
    pub sessions:        Arc<Sessions>,
    pub edge:            Arc<Edge>,
    pub trusted_proxies: Arc<Vec<IpNet>>,
    /// The site's look and its strings, read at startup (§6.2).
    pub theme:           Arc<Theme>,
}

pub fn routes(state: WebState) -> Router {
    Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/session", get(whoami))
        .route("/api/confirmation", get(confirmation).delete(end_confirmation))
        .route("/api/site", get(site))
        .route("/theme/{*path}", get(theme_file))
        .merge(keys::routes())
        .merge(buckets::routes())
        .merge(shares::routes())
        .merge(public::routes())
        .merge(crate::recipients::routes())
        .merge(crate::s3::routes())
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

/// What a request is asking to do, which decides what it has to prove.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    /// A read. The session is enough.
    Read,
    /// Anything that changes something, which must also carry the session's
    /// own CSRF token in [`CSRF_HEADER`].
    Change,
}

/// The session this request is made in, or the code that says why there is
/// none to act in.
///
/// A code rather than a response: deciding *why* a request is refused belongs
/// here, and rendering it belongs with the caller, which is the same division
/// the rest of this service keeps between `admind` and the SPA.
///
/// The CSRF check is against the **session's** token rather than merely
/// against a matching cookie, because here there is a session to check it
/// against — the double submit in [`login`] is what a request with no session
/// yet has to make do with.
///
/// A request that fails either check does not count as use: an idle timeout
/// that a forged request could keep pushing back is not an idle timeout.
pub fn session_for(
    state: &WebState,
    headers: &HeaderMap,
    intent: Intent,
) -> Result<Session, ErrorCode> {
    let Some(id) = cookie(headers, SESSION_COOKIE) else {
        return Err(ErrorCode::InvalidCredentials);
    };
    let Some(session) = state.sessions.peek(&id) else {
        return Err(ErrorCode::InvalidCredentials);
    };
    if intent == Intent::Change
        && !constant_time_eq(header_value(headers, CSRF_HEADER).as_bytes(), session.csrf.as_bytes())
    {
        return Err(ErrorCode::MalformedRequest);
    }
    state.sessions.touch(&id);
    Ok(session)
}

/// What a call to `admind` that did not succeed becomes here.
///
/// A refusal is relayed by its code, because the SPA owns the prose for every
/// one of them (§6.3) and this service inventing a second vocabulary would
/// mean two catalogues. Anything else is this deployment's problem and not the
/// browser's: it goes to the log, where an operator can act on it.
///
/// **One of `admind`'s refusals means something different here than it does
/// there, and so is logged here too.** `misdirected_request` is, from
/// `admind`'s side, a client that used a name it does not answer to — the
/// client's own doing, and `debug` there. From this side it is *our*
/// `admin_api.url`, which is this deployment's misconfiguration and nobody
/// else's. The browser is told only that the storage service cannot be
/// reached, and is asked to pass nothing on, so this line is the whole record.
///
/// A full store at `admind` is **not** logged again here: it writes that with
/// its own live count, which says more than a relay could, and one condition
/// deserves one line.
///
/// [`relayed`] is what a route with a session calls; this is for the two that
/// have none.
pub fn failed(e: ClientError) -> Response {
    match e {
        ClientError::Api(e) => {
            if e.error == ErrorCode::MisdirectedRequest {
                tracing::error!(
                    "admind refused our address as one of its server names: admin_api.url does \
                     not match a name it serves"
                );
            }
            refuse(e.error)
        }
        e => {
            tracing::error!(error = %format_args!("{e:#}"), "the admin API could not be reached");
            refuse(ErrorCode::Internal)
        }
    }
}

/// [`failed`], and **the session ends if `admind` no longer knows its token**.
///
/// `admind` retires a uid's oldest portal token when they pass
/// `auth.portal_tokens.max_per_uid`, and it does not tell anybody. Without
/// this the session here outlives the token it holds until its own idle
/// timeout — a slot spent on an entry that can do nothing, and a person
/// looking at a page that fails every request while appearing signed in
/// (§12 Q12). Ending it means the shell asks `/api/session`, gets a 401, and
/// shows the login form, which is the truth.
///
/// Only `invalid_credentials` does this. Every other refusal is about the
/// request, not about the token: `not_found`, a taken name or a bad password
/// leave the session exactly as it was.
pub fn relayed(state: &WebState, session: &Session, e: ClientError) -> Response {
    if let ClientError::Api(api) = &e
        && api.error == ErrorCode::InvalidCredentials
        && state.sessions.end(&session.id).is_some()
    {
        tracing::debug!(
            user = %session.username,
            "admind no longer knows this session's portal token; ended the session"
        );
    }
    failed(e)
}

/// The one request body in this product that carries a password.
///
/// No `Debug`, on purpose: there is no formatting of this type that could put
/// the password in a log line, because there is no formatting of this type.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBody {
    username: String,
    password: String,
}

#[derive(serde::Serialize)]
struct Who<'a> {
    username: &'a str,
}

/// What `GET /api/site` answers: what this deployment is, which the page
/// cannot work out for itself.
#[derive(serde::Serialize)]
struct SiteAnswer<'a> {
    /// The site's own strings, per language, fallbacks applied (§6.2).
    strings: &'a std::collections::BTreeMap<String, crate::theme::Site>,
}

/// `GET /api/site` — the site's own strings, per language (§6.2).
///
/// Every string is optional and the SPA has a sentence of its own for each, so
/// a deployment that configures nothing still reads correctly. Sent for both
/// languages at once, with the fallbacks already applied, so switching
/// language does not need another request.
///
/// **It no longer says where S3 clients point** (§12 Q13). That was three
/// facts of the proxy's, written a second time here where they could drift;
/// `GET /api/s3` relays the proxy's own answer. This route stays public
/// because §7.8's not-entitled page needs the site's sentence before anybody
/// has signed in, and the S3 facts have no such caller.
async fn site(State(state): State<WebState>) -> Response {
    // Not cached: an operator who edits `theme.toml` restarts the service, and
    // a page that then kept yesterday's support address would be worse than an
    // extra request per load. (`no-store` would be set by the middleware in any
    // case; this route said so before there was one.)
    let answer = SiteAnswer { strings: &state.theme.strings };
    let mut response = Json(answer).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /theme/*` — the site's files, falling back to the built-in ones.
///
/// The rules that make this safe are in `theme.rs`, which is where the
/// directory is a trust boundary.
async fn theme_file(
    State(state): State<WebState>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    state.theme.serve(&path).await
}

/// `POST /api/login` — the relay (§4.1).
///
/// This service renders the form and hands the credentials to `admind`, which
/// performs the bind. The password is relayed inside this one request and
/// dropped: not logged, not stored in the session, never on disk.
async fn login(
    State(state): State<WebState>,
    peer: Option<axum::Extension<PeerAddr>>,
    headers: HeaderMap,
    body: Result<Json<LoginBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    // Before anything is read: a request that cannot prove it came from our own
    // page does not get to spend a login attempt.
    if !csrf_matches_cookie(&headers) {
        return refuse(ErrorCode::MalformedRequest);
    }
    let Ok(Json(body)) = body else {
        return refuse(ErrorCode::MalformedRequest);
    };

    if let Some(address) = client_address(&headers, &state, peer.map(|p| p.0))
        && let Verdict::Refuse { retry_after_secs } = state.edge.admit_source(address)
    {
        return refuse_with_retry(ErrorCode::TooManyAttempts, retry_after_secs);
    }

    // An empty password is an anonymous LDAP bind at the other end, which
    // `admind` closes (companion §8.5) — and this one never leaves the
    // building. The same answer as a wrong one, because it is one.
    if body.username.trim().is_empty() || body.password.is_empty() {
        return refuse(ErrorCode::InvalidCredentials);
    }

    // The username's turn. A delay, never a refusal: a block keyed on a
    // username is a lockout anybody could trigger against anybody.
    let wait = state.edge.delay_for(&body.username);
    if wait > Duration::ZERO {
        tokio::time::sleep(wait).await;
    }

    let request = LoginRequest { username: body.username.clone(), password: body.password };
    let relayed = match &state.service {
        Some(service) => state.client.login_as(&request, service).await,
        None => state.client.login(&request).await,
    };
    let token = match relayed {
        Ok(token) => token,
        Err(ClientError::Api(e)) => {
            if e.error == ErrorCode::InvalidCredentials {
                state.edge.note_failure(&body.username);
            }
            // Relayed as it came: `not_entitled` in particular is the §7.8
            // page and not a login error, and only `admind` can tell the two
            // apart.
            return refuse(e.error);
        }
        Err(e) => {
            // The cause belongs in the log, where an operator can act on it —
            // not in an answer to a browser.
            tracing::error!(error = %format_args!("{e:#}"), "the admin API could not be reached");
            return refuse(ErrorCode::Internal);
        }
    };

    state.edge.note_success(&body.username);

    // The identifier the browser arrives with is never the one it leaves with
    // (§8), and the old entry goes with it.
    let previous = cookie(&headers, SESSION_COOKIE);
    let issued = match state.sessions.begin(
        previous.as_deref(),
        token.username.clone(),
        Credentials::from(&token),
    ) {
        Ok(issued) => issued,
        Err(_full) => {
            // The person is told to try later and asked for nothing else, so
            // this line is the only way an operator learns of it.
            tracing::error!(
                live = state.sessions.live(),
                "the session store is full: nobody can sign in until a session times out. \
                 Raise session.max_sessions"
            );
            return refuse(ErrorCode::TooManySessions);
        }
    };

    // A session of theirs this login retired (§12 Q12). Its token is revoked
    // here rather than left to time out, so `admind`'s store and this one hold
    // the same set — an entry here whose token is already gone there is a slot
    // spent on nothing. Best effort, as logout's is: the local session is gone
    // either way, and the token expires on its own if this does not land.
    for retired in issued.retired {
        match state.client.logout(&retired.token).await {
            Ok(()) => tracing::debug!(
                user = %retired.username,
                "retired this person's oldest session: they are at session.max_per_user"
            ),
            Err(e) => tracing::warn!(
                user = %retired.username,
                error = %format_args!("{e:#}"),
                "could not revoke a retired session's portal token; it will expire on its own"
            ),
        }
    }

    tracing::info!(user = %token.username, "signed in");
    let mut response = (StatusCode::OK, Json(Who { username: &token.username })).into_response();
    set_cookie(&mut response, SESSION_COOKIE, &issued.id, Attributes::SESSION);
    set_cookie(&mut response, CSRF_COOKIE, &issued.csrf, Attributes::READABLE);
    response
}

/// `POST /api/logout` — end the session here, and the token at `admind` (§3.3).
///
/// **Idempotent.** A `401` from `admind` means the token was already gone —
/// after a restart it always is — and that is a successful logout. The one
/// thing this must never do is leave somebody signed in because the token it
/// wanted to revoke had expired.
async fn logout(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let Some(id) = cookie(&headers, SESSION_COOKIE) else {
        // Nothing to end. Still a successful logout, and still clears whatever
        // the browser is holding.
        return signed_out();
    };
    // Read without counting it as use: a request that is about to fail its
    // CSRF check must not have extended the session it failed to end.
    let Some(session) = state.sessions.peek(&id) else {
        return signed_out();
    };
    // The token this ends is named by the session, so the check is against the
    // session's own CSRF token and not merely against a cookie.
    if !constant_time_eq(header_value(&headers, CSRF_HEADER).as_bytes(), session.csrf.as_bytes()) {
        return refuse(ErrorCode::MalformedRequest);
    }

    let session = state.sessions.end(&id).unwrap_or(session);
    match state.client.logout(&session.token).await {
        Ok(()) => {}
        Err(ClientError::Api(e)) if e.error == ErrorCode::InvalidCredentials => {
            tracing::debug!(user = %session.username, "the portal token had already expired");
        }
        Err(e) => {
            // The local session is gone either way; the token expires on its
            // own idle timeout at `admind`.
            tracing::warn!(
                user = %session.username,
                error = %format_args!("{e:#}"),
                "could not revoke the portal token; it will expire on its own"
            );
        }
    }
    tracing::info!(user = %session.username, "signed out");
    signed_out()
}

/// `GET /api/session` — who this browser is, if anybody.
///
/// Also where a browser with no CSRF token gets one, because the SPA asks this
/// before it shows the login form.
async fn whoami(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let live = cookie(&headers, SESSION_COOKIE).and_then(|id| state.sessions.touch(&id));
    match live {
        Some(session) => {
            let mut response =
                (StatusCode::OK, Json(Who { username: &session.username })).into_response();
            set_cookie(&mut response, CSRF_COOKIE, &session.csrf, Attributes::READABLE);
            response
        }
        None => {
            let mut response = refuse(ErrorCode::InvalidCredentials);
            if cookie(&headers, CSRF_COOKIE).is_none() {
                set_cookie(
                    &mut response,
                    CSRF_COOKIE,
                    &crate::session::opaque_token(),
                    Attributes::READABLE,
                );
            }
            response
        }
    }
}

/// `GET /api/confirmation` — whether a password typed a moment ago still stands
/// in for the next one (design note 2026-12-09). `admind` holds the window, on
/// the session's token; this only asks, so a page knows whether to show a
/// password field at all.
async fn confirmation(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let session = match session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    match state.client.confirmation(&session.token).await {
        Ok(confirmation) => Json(confirmation).into_response(),
        Err(e) => relayed(&state, &session, e),
    }
}

/// `DELETE /api/confirmation` — the *lock* button: the next change that needs
/// the password asks for it again.
async fn end_confirmation(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let session = match session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    match state.client.end_confirmation(&session.token).await {
        Ok(confirmation) => Json(confirmation).into_response(),
        Err(e) => relayed(&state, &session, e),
    }
}

/// `204`, the session gone — and a **fresh** CSRF token for the form that
/// comes next.
///
/// Clearing that token as well would leave the page with nothing to echo, and
/// the login it renders a moment later would be refused as malformed. The
/// token is not a secret and is not tied to the session that ended: it is one
/// half of a double submit, and the half that matters is that only this origin
/// can read it.
fn signed_out() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    clear_cookie(&mut response, SESSION_COOKIE);
    set_cookie(&mut response, CSRF_COOKIE, &crate::session::opaque_token(), Attributes::READABLE);
    response
}

/// A bucket id that may be put into a signed path, or the refusal.
///
/// `paths::bucket` and its neighbours substitute the value into the path and
/// do not escape it, so an id holding `?` would end the path and leave `admind`
/// acting on what came before it, and one holding `/` would address another
/// route outright. The answer is `not_found`, which is also what `admind`
/// answers for a bucket that is not the caller's — so no answer here says
/// whether an id exists.
pub fn bucket_in_path(bucket_id: &str) -> Result<(), ErrorCode> {
    s32p_api::validate_bucket_id(bucket_id).map_err(|_| ErrorCode::NotFound)
}

/// An error in the wire shape `admind` uses, so the SPA maps one catalogue of
/// codes and not two.
pub fn refuse(code: ErrorCode) -> Response {
    (code.http_status(), Json(ApiError::new(code))).into_response()
}

fn refuse_with_retry(code: ErrorCode, seconds: u64) -> Response {
    let mut response = refuse(code);
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// Which address a login is counted against.
///
/// The peer, as the accept loop saw it — never a header, which is why it
/// arrives as a request extension a client cannot set. The one exception is
/// the peer being a proxy the operator has named in `trusted_proxies`: then
/// the last entry of `X-Forwarded-For` is the address that proxy accepted (§8).
fn client_address(headers: &HeaderMap, state: &WebState, peer: Option<PeerAddr>) -> Option<IpAddr> {
    let peer = peer?.0.ip();
    if !state.trusted_proxies.iter().any(|net| net.contains(&peer)) {
        return Some(peer);
    }
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .or(Some(peer))
}

/// The value of `name` in the request's `Cookie` header.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let jar = headers.get(header::COOKIE)?.to_str().ok()?;
    jar.split(';').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key.trim() == name).then(|| value.trim().to_string())
    })
}

fn header_value(headers: &HeaderMap, name: &str) -> String {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
}

/// The double-submit check for a request with no session yet: the header must
/// carry what the cookie carries.
fn csrf_matches_cookie(headers: &HeaderMap) -> bool {
    let Some(from_cookie) = cookie(headers, CSRF_COOKIE) else {
        return false;
    };
    !from_cookie.is_empty()
        && constant_time_eq(header_value(headers, CSRF_HEADER).as_bytes(), from_cookie.as_bytes())
}

/// Equality that does not return early.
///
/// These are tokens an attacker may guess at; comparing them with `==` leaks
/// how long the common prefix was.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// What a cookie is set with. `Secure` is unconditional: this service has no
/// plaintext listener (see `config`), so a cookie that is not `Secure` would
/// only ever be one that travels further than it should.
struct Attributes {
    http_only: bool,
}

impl Attributes {
    const READABLE: Self = Self { http_only: false };
    const SESSION: Self = Self { http_only: true };
}

fn set_cookie(response: &mut Response, name: &str, value: &str, attributes: Attributes) {
    let http_only = if attributes.http_only { "; HttpOnly" } else { "" };
    let cookie = format!("{name}={value}; Path=/; Secure; SameSite=Strict{http_only}");
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn clear_cookie(response: &mut Response, name: &str) {
    let cookie = format!("{name}=; Path=/; Secure; SameSite=Strict; Max-Age=0");
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                http::HeaderName::from_bytes(name.as_bytes()).expect("a header name"),
                HeaderValue::from_str(value).expect("a header value"),
            );
        }
        headers
    }

    #[test]
    fn a_cookie_is_read_out_of_a_jar_with_others_in_it() {
        let headers = headers(&[(
            "cookie",
            "lang=de; __Host-s32p_session=abc123; __Host-s32p_csrf=deadbeef",
        )]);
        assert_eq!(cookie(&headers, SESSION_COOKIE).as_deref(), Some("abc123"));
        assert_eq!(cookie(&headers, CSRF_COOKIE).as_deref(), Some("deadbeef"));
        assert_eq!(cookie(&headers, "nothing"), None);
    }

    #[test]
    fn the_csrf_check_needs_both_halves_and_they_must_agree() {
        let both = headers(&[("cookie", "__Host-s32p_csrf=token"), ("x-csrf-token", "token")]);
        assert!(csrf_matches_cookie(&both));

        let header_only = headers(&[("x-csrf-token", "token")]);
        assert!(!csrf_matches_cookie(&header_only), "a header alone proves nothing");

        let cookie_only = headers(&[("cookie", "__Host-s32p_csrf=token")]);
        assert!(!csrf_matches_cookie(&cookie_only), "a cookie alone is what a forged form sends");

        let mismatch = headers(&[("cookie", "__Host-s32p_csrf=token"), ("x-csrf-token", "other")]);
        assert!(!csrf_matches_cookie(&mismatch));

        let empty = headers(&[("cookie", "__Host-s32p_csrf="), ("x-csrf-token", "")]);
        assert!(!csrf_matches_cookie(&empty), "two empty strings are not a match");
    }

    /// A service holding exactly one signed-in session, and that session.
    fn one_session() -> (WebState, Session) {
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
                Client::new("https://127.0.0.1:1", s32p_api::Trust::SystemRoots).expect("a client"),
            ),
            service:         None,
            sessions:        Arc::clone(&sessions),
            edge:            Arc::new(Edge::new(&crate::config::EdgeRateLimit::default())),
            trusted_proxies: Arc::new(vec![]),
            theme:           Arc::new(Theme::load(None).expect("the built-in theme")),
        };
        let session = sessions.touch(&issued.id).expect("live");
        (state, session)
    }

    #[test]
    fn a_forwarded_for_is_believed_from_a_trusted_proxy_and_from_nobody_else() {
        let state = |trusted: &str| WebState {
            client:          Arc::new(
                Client::new("https://admin.example.org", s32p_api::Trust::SystemRoots)
                    .expect("a client"),
            ),
            service:         Some(Credentials::new("a", "b")),
            sessions:        Arc::new(Sessions::new(
                Duration::from_secs(60),
                Duration::from_secs(600),
                crate::session::Limits::default(),
            )),
            edge:            Arc::new(Edge::new(&crate::config::EdgeRateLimit::default())),
            trusted_proxies: Arc::new(vec![trusted.parse::<IpNet>().expect("a network")]),
            theme:           Arc::new(Theme::load(None).expect("the built-in theme")),
        };
        let request = headers(&[("x-forwarded-for", "203.0.113.4, 198.51.100.7")]);
        let peer = Some(PeerAddr("10.0.0.9:4444".parse().expect("an address")));

        assert_eq!(
            client_address(&request, &state("10.0.0.0/24"), peer),
            Some("198.51.100.7".parse().expect("an address")),
            "the last entry is the address the trusted proxy itself accepted"
        );
        assert_eq!(
            client_address(&request, &state("192.0.2.0/24"), peer),
            Some("10.0.0.9".parse().expect("an address")),
            "from an untrusted peer the header is not read at all"
        );
    }

    #[test]
    fn the_session_cookie_is_not_readable_by_the_page_and_the_csrf_one_is() {
        let mut response = StatusCode::OK.into_response();
        set_cookie(&mut response, SESSION_COOKIE, "abc", Attributes::SESSION);
        set_cookie(&mut response, CSRF_COOKIE, "def", Attributes::READABLE);
        let set: Vec<String> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().expect("ascii").to_string())
            .collect();

        let session = set.iter().find(|c| c.starts_with(SESSION_COOKIE)).expect("the session");
        assert!(session.contains("HttpOnly"), "{session}");
        assert!(session.contains("Secure"), "{session}");
        assert!(session.contains("SameSite=Strict"), "{session}");

        let csrf = set.iter().find(|c| c.starts_with(CSRF_COOKIE)).expect("the csrf token");
        assert!(!csrf.contains("HttpOnly"), "the page has to read this one: {csrf}");
        assert!(csrf.contains("Secure") && csrf.contains("SameSite=Strict"), "{csrf}");
    }

    #[test]
    fn signing_out_ends_the_session_and_leaves_a_token_for_the_next_login() {
        let response = signed_out();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let set: Vec<String> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().expect("ascii").to_string())
            .collect();
        assert_eq!(set.len(), 2);

        let session = set.iter().find(|c| c.starts_with(SESSION_COOKIE)).expect("the session");
        assert!(session.contains("Max-Age=0"), "the session is over: {session}");

        // …and the login form that comes next has something to echo. Clearing
        // this one too is what made signing in again fail without a reload.
        let csrf = set.iter().find(|c| c.starts_with(CSRF_COOKIE)).expect("the csrf token");
        assert!(!csrf.contains("Max-Age=0"), "a new token, not a cleared one: {csrf}");
        let value = csrf.split_once('=').expect("a value").1.split(';').next().expect("a value");
        assert_eq!(value.len(), 64, "256 bits in hex: {csrf}");
    }

    #[test]
    fn both_cookies_are_host_locked() {
        // `__Host-` is only honoured with `Secure`, `Path=/` and no `Domain`.
        let mut response = StatusCode::OK.into_response();
        set_cookie(&mut response, SESSION_COOKIE, "abc", Attributes::SESSION);
        clear_cookie(&mut response, CSRF_COOKIE);
        for value in response.headers().get_all(header::SET_COOKIE) {
            let cookie = value.to_str().expect("ascii");
            assert!(cookie.starts_with("__Host-"), "{cookie}");
            assert!(cookie.contains("; Secure"), "{cookie}");
            assert!(cookie.contains("; Path=/;"), "{cookie}");
            assert!(!cookie.contains("Domain="), "{cookie}");
        }
    }

    /// §12 Q12's other half: `admind` retires a uid's oldest portal token
    /// without telling anybody, and the session here must not outlive it.
    #[tokio::test]
    async fn a_session_whose_token_admind_has_dropped_is_ended_here() {
        let (state, session) = one_session();

        let answer = relayed(
            &state,
            &session,
            ClientError::Api(ApiError::new(ErrorCode::InvalidCredentials)),
        );

        assert_eq!(answer.status(), ErrorCode::InvalidCredentials.http_status());
        assert!(
            state.sessions.touch(&session.id).is_none(),
            "the session outlived the token it holds"
        );
        assert_eq!(state.sessions.live(), 0);
    }

    /// And nothing else ends it: a refusal about the *request* leaves the
    /// person signed in, which is the whole reason this is one code and not
    /// every failure.
    #[tokio::test]
    async fn a_refusal_about_the_request_leaves_the_session_alone() {
        for code in [ErrorCode::NotFound, ErrorCode::InvalidPassword, ErrorCode::BucketNameTaken] {
            let (state, session) = one_session();

            relayed(&state, &session, ClientError::Api(ApiError::new(code)));

            assert!(state.sessions.touch(&session.id).is_some(), "{code:?} ended the session");
        }
    }
}
