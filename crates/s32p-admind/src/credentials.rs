//! `/v1/credentials`: a person's long-term keys (companion §10.6).
//!
//! - `GET /v1/credentials/self` — the caller's keys, from any of their
//!   credentials. Never a secret.
//! - `POST /v1/credentials {suffix?, password}` — a new key, named like the
//!   username or `<username>-<suffix>` (§10.1). `201`, with the secret.
//! - `POST /v1/credentials/{access_key}/rotate {password}` — a new secret for one
//!   of the caller's keys. `200`, with the secret.
//! - `DELETE /v1/credentials/{access_key}` — `204`. No password: it only takes
//!   reach away (design note 2026-12-09).
//! - `PUT /v1/credentials/{access_key}/scope {bucket_ids, password?}` — the
//!   buckets one of the caller's keys may see, or `null` for all of the
//!   person's. `200`.
//!
//! # Scope
//!
//! Narrowing a key carries no password: it gains nothing. **Widening one does**
//! — `null` for a key that has a scope, or a bucket its scope does not name yet
//! ([`widens`]) — because it is more reach for a credential that may already be
//! out of its person's hands; without one the answer is `password_required`.
//! Either way only a portal token signs it, so a leaked scoped key cannot
//! unscope itself or its siblings. Every id must be
//! a bucket the person sees now, named or hidden by a name collision; any other
//! is `invalid_scope`, whether it exists or not. The proxy applies the scope
//! after resolution (`Resolved::scoped`), so it confines the key's worker too.
//!
//! # Who may change a key
//!
//! Only a **portal token** signs a change, and the **password** comes with
//! every one that issues a secret or widens a key: [`crate::authorize`] holds
//! that rule, and its reasons, for every route held to it. The token says who;
//! the password authorises. So neither a web UI holding a user's token nor a
//! leaked long-term key can mint a credential.
//!
//! A key is the caller's when its document names the caller's uid **and**
//! username and is a person's key, not a service's (§10.1). Any other key, and a
//! key that does not exist, is `not_found` alike, so no answer confirms another
//! person's key name.
//!
//! # Order
//!
//! Cheapest refusal first, and nothing that can be refused without the password
//! costs a password attempt: no login provider (`not_found`), a long-term key
//! signing, a malformed body, and a name that cannot be a key — for a creation
//! `invalid_key_name`, including a portal token's shape; for a rotation or a
//! deletion `not_found`, as for any key not the caller's. Then the password.
//! Then what only a caller holding it may learn: whether the name is taken,
//! whether the key is theirs, whether they hold too many.
//!
//! # What this does not do yet
//!
//! The proxy caches a key for up to `user_ttl` (30 s), so a rotated-away secret
//! keeps working there, and a new one does not yet, for that long (§10.5). This
//! service reads the directory uncached and is current at once.

use std::{collections::HashSet, sync::Arc};

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use http::{HeaderValue, StatusCode, header::CACHE_CONTROL};
use s32p_api::{
    CreateKeyRequest, ErrorCode, IssuedKey, KeyView, KeysResponse, PasswordRequest, ScopeRequest,
    paths,
};
use s32p_directory::{
    KeyKind, PersonDirectory, UserDoc,
    directory::{
        layout::{validate_access_key, validate_new_access_key},
        posix_users::{PosixIds, ids_for_username},
    },
    now_unix,
};

use crate::{
    audit::Event,
    auth::{self, Authenticated},
    authorize,
    keys::KeyStore,
    login::LoginState,
    proxy_channel::Invalidate,
    ratelimit::Place,
    server::PeerAddr,
};

#[derive(Clone)]
pub struct CredentialState {
    pub keys:     Arc<dyn KeyStore>,
    /// The person's buckets, which a scope may name.
    pub people:   Arc<dyn PersonDirectory>,
    /// Login's password check. `None` when no login provider is configured:
    /// keys are listed, and never changed.
    pub login:    Option<LoginState>,
    /// `credentials.max_keys_per_user`.
    pub max_keys: u32,
    /// A passwd entry by name — for whether a key name is another account's, and
    /// a new key's gid. [`ids_for_username`], unless a test stands in for NSS.
    pub passwd:   fn(&str) -> anyhow::Result<Option<PosixIds>>,
    /// The proxy, told about every key this service writes
    /// ([`crate::proxy_channel`]). `None` when no channel is configured, and
    /// then a change reaches the proxy when its cache expires.
    pub channel:  Option<Arc<dyn Invalidate>>,
    /// Held from counting a person's keys to storing a new one, so the limit is
    /// exact for this process. Two creations at once are rare; one waiting for
    /// the other costs nothing.
    pub creating: Arc<tokio::sync::Mutex<()>>,
}

impl CredentialState {
    pub fn new(
        keys: Arc<dyn KeyStore>,
        people: Arc<dyn PersonDirectory>,
        login: Option<LoginState>,
        max_keys: u32,
    ) -> Self {
        Self {
            keys,
            people,
            login,
            max_keys,
            passwd: ids_for_username,
            creating: Arc::default(),
            channel: None,
        }
    }

    /// Tell `channel` about every key these routes write.
    pub fn with_channel(mut self, channel: Arc<dyn Invalidate>) -> Self {
        self.channel = Some(channel);
        self
    }

    /// The proxy holds a key it must now forget. Best effort: the write has
    /// happened, and the proxy's cache TTL bounds how long the old one lives.
    async fn forget(&self, access_key: &str) {
        if let Some(channel) = &self.channel {
            channel.invalidate(access_key).await;
        }
    }
}

/// The most bucket ids one scope may name: far more than a key is scoped to,
/// and few enough that checking them costs nothing.
const MAX_SCOPE_BUCKETS: usize = 1000;

/// The routes, for behind authentication.
pub fn routes(state: CredentialState) -> Router {
    Router::new()
        .route(paths::CREDENTIALS_SELF, get(list))
        .route(paths::CREDENTIALS, post(create))
        .route(paths::CREDENTIAL, delete(remove))
        .route(paths::CREDENTIAL_ROTATE, post(rotate))
        .route(paths::CREDENTIAL_SCOPE, put(set_scope))
        .method_not_allowed_fallback(not_found)
        .with_state(state)
}

async fn not_found() -> Response {
    auth::reply(ErrorCode::NotFound)
}

async fn list(
    State(state): State<CredentialState>,
    Extension(who): Extension<Authenticated>,
) -> Response {
    let keys = match state.keys.keys_of(who.uid).await {
        Ok(keys) => keys,
        Err(e) => {
            tracing::warn!(uid = who.uid, error = %format!("{e:#}"), "listing a caller's keys failed");
            return auth::reply(ErrorCode::Internal);
        }
    };
    let mut keys: Vec<KeyView> =
        keys.iter().filter(|key| owned_by(key, &who)).map(KeyView::from).collect();
    keys.sort_by(|a, b| a.access_key.cmp(&b.access_key));
    no_store(Json(KeysResponse { keys, max_keys: state.max_keys }).into_response())
}

async fn create(
    State(state): State<CredentialState>,
    Extension(who): Extension<Authenticated>,
    peer: Option<Extension<PeerAddr>>,
    place: Option<Extension<Place>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("credential.create", peer.map(|p| p.0.0), &who);
    let login = match authorize::provider(state.login.as_ref(), &who, &event) {
        Ok(login) => login,
        Err(refused) => return refused,
    };
    let Ok(CreateKeyRequest { suffix, password }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not a key request");
    };
    let Some(access_key) = key_name(&who.username, suffix.as_deref()) else {
        return event.refuse(ErrorCode::InvalidKeyName, "suffix cannot name a key");
    };
    event.target = Some(access_key.clone());

    let person =
        match authorize::recheck(login, &who, &password, place.as_deref(), &mut event).await {
            Ok(person) => person,
            Err(refused) => return refused,
        };
    drop(password);

    // On the blocking pool: NSS can stall while SSSD waits on its directory.
    let (passwd, name, own) = (state.passwd, access_key.clone(), person.username.clone());
    let looked_up =
        tokio::task::spawn_blocking(move || anyhow::Ok((passwd(&name)?, passwd(&own)?))).await;
    let (holder, own) = match looked_up {
        Ok(Ok(found)) => found,
        Ok(Err(e)) => return failed(&event, "passwd lookup failed", &e),
        Err(e) => return failed(&event, "passwd lookup did not finish", &e.into()),
    };
    // `alice-ci` may be a person of its own.
    if holder.is_some_and(|ids| ids.uid != person.uid) {
        return event.refuse(ErrorCode::KeyNameTaken, "the name is another account's");
    }
    let Some(own) = own else {
        return event.refuse(ErrorCode::NotEntitled, "no passwd account");
    };

    let _creating = state.creating.lock().await;
    let held = match state.keys.keys_of(person.uid).await {
        Ok(held) => held,
        Err(e) => return failed(&event, "listing the caller's keys failed", &e),
    };
    // Counted as listed. A service's credential under the same uid is the
    // operator's, and a key naming another username a previous holder's of the
    // uid: this person can neither see nor delete either.
    if held.iter().filter(|key| owned_by(key, &who)).count() >= state.max_keys as usize {
        return event.refuse(ErrorCode::TooManyKeys, "max_keys_per_user");
    }

    let key = UserDoc {
        access_key,
        secret_key: s32p_support::keygen::secret_key(),
        username: person.username,
        uid: person.uid,
        gid: own.gid,
        kind: KeyKind::LongTerm,
        created_at: Some(now_unix()),
        rotated_at: None,
        last_used_at: None,
        // A new key sees everything its person sees until its owner narrows it.
        scope: None,
        // Nothing disables a key at birth: the sweep judges it on a pass, and
        // a person whose username does not resolve cannot get this far anyway —
        // login is what authorises this, and it asks the provider (§10.9).
        disabled_at: None,
    };
    match state.keys.create(&key).await {
        Ok(true) => {}
        Ok(false) => return event.refuse(ErrorCode::KeyNameTaken, "a key by that name exists"),
        Err(e) => return failed(&event, "storing the key failed", &e),
    }
    // A probe for this name may have left a negative entry in the proxy's cache.
    state.forget(&key.access_key).await;
    event.succeed(StatusCode::CREATED);
    issued(StatusCode::CREATED, &key)
}

async fn rotate(
    State(state): State<CredentialState>,
    Extension(who): Extension<Authenticated>,
    Path(access_key): Path<String>,
    peer: Option<Extension<PeerAddr>>,
    place: Option<Extension<Place>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("credential.rotate", peer.map(|p| p.0.0), &who);
    event.target = Some(access_key.clone());
    let checked = checked_key(&state, &who, &access_key, &body, place.as_deref(), &mut event);
    let (key, version) = match checked.await {
        Ok(found) => found,
        Err(refused) => return refused,
    };

    let rotated = UserDoc {
        secret_key: s32p_support::keygen::secret_key(),
        rotated_at: Some(now_unix()),
        ..key
    };
    match state.keys.replace(&rotated, version).await {
        Ok(true) => {}
        Ok(false) => {
            return event.refuse(ErrorCode::ConcurrentChange, "the key changed since it was read");
        }
        Err(e) => return failed(&event, "storing the rotated key failed", &e),
    }
    state.forget(&rotated.access_key).await;
    event.succeed(StatusCode::OK);
    issued(StatusCode::OK, &rotated)
}

async fn remove(
    State(state): State<CredentialState>,
    Extension(who): Extension<Authenticated>,
    Path(access_key): Path<String>,
    peer: Option<Extension<PeerAddr>>,
) -> Response {
    let mut event = Event::for_caller("credential.delete", peer.map(|p| p.0.0), &who);
    event.target = Some(access_key.clone());
    // A portal token, and no password: a deletion only takes reach away. Any
    // body — a client from before that sent `{password}` included — is not read.
    if let Err(refused) = authorize::provider(state.login.as_ref(), &who, &event) {
        return refused;
    }
    let (key, version) = match owned_key(&state, &who, &access_key, &event).await {
        Ok(found) => found,
        Err(refused) => return refused,
    };

    // Over the version the ownership check was made on: a key rotated, or handed
    // to another uid by an operator, since then is not the one this caller was
    // shown to own.
    match state.keys.delete_at(&key.access_key, version).await {
        Ok(true) => {}
        Ok(false) => {
            return event.refuse(ErrorCode::ConcurrentChange, "the key changed since it was read");
        }
        Err(e) => return failed(&event, "deleting the key failed", &e),
    }
    state.forget(&key.access_key).await;
    event.succeed(StatusCode::NO_CONTENT);
    StatusCode::NO_CONTENT.into_response()
}

async fn set_scope(
    State(state): State<CredentialState>,
    Extension(who): Extension<Authenticated>,
    Path(access_key): Path<String>,
    peer: Option<Extension<PeerAddr>>,
    place: Option<Extension<Place>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("credential.scope", peer.map(|p| p.0.0), &who);
    event.target = Some(access_key.clone());
    let login = match authorize::provider(state.login.as_ref(), &who, &event) {
        Ok(login) => login,
        Err(refused) => return refused,
    };
    let Ok(ScopeRequest { bucket_ids, password }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not a scope request");
    };
    let scope = bucket_ids.map(|mut ids| {
        ids.sort();
        ids.dedup();
        ids
    });
    if scope.as_ref().is_some_and(|ids| ids.len() > MAX_SCOPE_BUCKETS) {
        return event.refuse(ErrorCode::InvalidScope, "too many buckets");
    }

    let (key, version) = match owned_key(&state, &who, &access_key, &event).await {
        Ok(found) => found,
        Err(refused) => return refused,
    };
    if let Some(ids) = &scope {
        let person = match state.people.buckets_for_uid(who.uid).await {
            Ok(Some(person)) => person,
            Ok(None) => return event.refuse(ErrorCode::NotEntitled, "no passwd account"),
            Err(e) => return failed(&event, "resolving the caller's buckets failed", &e),
        };
        // A bucket a name collision hides is still the person's: the scope keeps
        // it, and it shows once the collision is settled.
        let seen: HashSet<&str> = person
            .views
            .iter()
            .map(|v| v.bucket_id.as_str())
            .chain(person.shadowed.iter().map(|s| s.bucket_id.as_str()))
            .collect();
        if ids.iter().any(|id| !seen.contains(id.as_str())) {
            return event.refuse(ErrorCode::InvalidScope, "a bucket the caller does not see");
        }
    }

    // Last, once everything that could refuse it anyway has: a widening is
    // more reach for this key, so the password authorises it. A narrowing does
    // not look at a password it was sent.
    // Or a window a password opened a moment ago (design note 2026-12-09):
    // a scope issues no secret. Creating and rotating do, and always ask.
    if widens(key.scope.as_deref(), scope.as_deref())
        && let Err(refused) =
            authorize::step_up(login, &who, password, place.as_deref(), &mut event).await
    {
        return refused;
    }

    let scoped = UserDoc { scope, ..key };
    match state.keys.replace(&scoped, version).await {
        Ok(true) => {}
        Ok(false) => {
            return event.refuse(ErrorCode::ConcurrentChange, "the key changed since it was read");
        }
        Err(e) => return failed(&event, "storing the scope failed", &e),
    }
    state.forget(&scoped.access_key).await;
    event.succeed(StatusCode::OK);
    no_store(Json(KeyView::from(&scoped)).into_response())
}

/// Whether replacing a key's scope `from` with `to` lets it reach a bucket it
/// could not before. `None` is every bucket the person sees: nothing is wider,
/// and anything is narrower or the same.
fn widens(from: Option<&[String]>, to: Option<&[String]>) -> bool {
    match (from, to) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(from), Some(to)) => to.iter().any(|id| !from.contains(id)),
    }
}

/// Why a key that is not the caller's, or no key at all, is `not_found`.
const NOT_THEIRS: &str = "no such key of the caller's";

/// For a rotation: the key the path names, once the password is checked, and
/// only if it is the caller's.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
async fn checked_key(
    state: &CredentialState,
    who: &Authenticated,
    access_key: &str,
    body: &[u8],
    place: Option<&Place>,
    event: &mut Event,
) -> Result<(UserDoc, u64), Response> {
    let login = authorize::provider(state.login.as_ref(), who, event)?;
    let Ok(PasswordRequest { password }) = serde_json::from_slice(body) else {
        return Err(event.refuse(ErrorCode::MalformedRequest, "not a password request"));
    };
    // No key has such a name, so no password is spent finding that out.
    if validate_access_key(access_key).is_err() {
        return Err(event.refuse(ErrorCode::NotFound, NOT_THEIRS));
    }
    authorize::recheck(login, who, &password, place, event).await?;
    drop(password);
    owned_key(state, who, access_key, event).await
}

/// The key the path names, and the version it was read at — only if it is the
/// caller's.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
async fn owned_key(
    state: &CredentialState,
    who: &Authenticated,
    access_key: &str,
    event: &Event,
) -> Result<(UserDoc, u64), Response> {
    if validate_access_key(access_key).is_err() {
        return Err(event.refuse(ErrorCode::NotFound, NOT_THEIRS));
    }
    match state.keys.get(access_key).await {
        Ok(Some((key, version))) if owned_by(&key, who) => Ok((key, version)),
        Ok(_) => Err(event.refuse(ErrorCode::NotFound, NOT_THEIRS)),
        Err(e) => Err(failed(event, "reading the key failed", &e)),
    }
}

/// Whether `key` is one of the caller's own: a person's key naming their uid and
/// their username. A key naming another username under the same uid belongs to
/// whoever held that name (companion §10.1).
fn owned_by(key: &UserDoc, who: &Authenticated) -> bool {
    key.kind == KeyKind::LongTerm && key.uid == who.uid && key.username == who.username
}

/// The key a creation names: the username, or `<username>-<suffix>`. `None` for
/// an empty suffix, a name outside the access-key charset, or a portal token's
/// shape, which the store would refuse only after the password.
fn key_name(username: &str, suffix: Option<&str>) -> Option<String> {
    let name = match suffix {
        None => username.to_string(),
        Some("") => return None,
        Some(suffix) => format!("{username}-{suffix}"),
    };
    validate_new_access_key(&name).is_ok().then_some(name)
}

/// An internal failure: logged with its cause, answered without one.
fn failed(event: &Event, what: &'static str, error: &anyhow::Error) -> Response {
    tracing::warn!(action = event.action, error = %format!("{error:#}"), "{what}");
    event.refuse(ErrorCode::Internal, what)
}

fn issued(status: StatusCode, key: &UserDoc) -> Response {
    no_store((status, Json(IssuedKey::from(key))).into_response())
}

/// Nothing along the way may keep a copy: a secret, or a listing of keys.
fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::SystemTime,
    };

    use axum::body::Body;
    use http::{HeaderMap, Request};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        api::ApiState,
        auth::AuthState,
        config::{PortalTokenConfig, RateLimitConfig, UidLimit, UsernameLimit},
        host_pin::ServerNames,
        ratelimit::RateLimits,
        static_users::StaticUsers,
        tokens::PortalTokens,
    };

    const ALICE: u32 = 4242;
    const BOB: u32 = 4343;
    const PASSWORD: &str = "right"; // a test fixture, not a real secret
    /// Alice's long-term key in the test directory.
    const KEY: &str = "KNOWNKEY";
    const KEY_SECRET: &str = "known-secret"; // a test fixture, not a real secret

    /// A directory's keys in memory, each at a version.
    #[derive(Default)]
    struct Memory {
        keys:  Mutex<BTreeMap<String, (UserDoc, u64)>>,
        /// Every replacement loses a race.
        raced: AtomicBool,
    }

    impl Memory {
        fn with(keys: &[UserDoc]) -> Arc<Self> {
            let memory = Self::default();
            for key in keys {
                memory.keys.lock().unwrap().insert(key.access_key.clone(), (key.clone(), 1));
            }
            Arc::new(memory)
        }

        fn key(&self, access_key: &str) -> Option<UserDoc> {
            self.keys.lock().unwrap().get(access_key).map(|(key, _)| key.clone())
        }

        fn names(&self) -> Vec<String> {
            self.keys.lock().unwrap().keys().cloned().collect()
        }
    }

    #[async_trait::async_trait]
    impl KeyStore for Memory {
        async fn all(&self) -> anyhow::Result<Vec<UserDoc>> {
            let keys = self.keys.lock().unwrap();
            Ok(keys.values().map(|(key, _)| key.clone()).collect())
        }

        async fn keys_of(&self, uid: u32) -> anyhow::Result<Vec<UserDoc>> {
            let keys = self.keys.lock().unwrap();
            Ok(keys
                .values()
                .filter(|(key, _)| key.uid == uid)
                .map(|(key, _)| key.clone())
                .collect())
        }

        async fn get(&self, access_key: &str) -> anyhow::Result<Option<(UserDoc, u64)>> {
            Ok(self.keys.lock().unwrap().get(access_key).cloned())
        }

        async fn create(&self, key: &UserDoc) -> anyhow::Result<bool> {
            let mut keys = self.keys.lock().unwrap();
            if keys.contains_key(&key.access_key) {
                return Ok(false);
            }
            keys.insert(key.access_key.clone(), (key.clone(), 1));
            Ok(true)
        }

        async fn replace(&self, key: &UserDoc, version: u64) -> anyhow::Result<bool> {
            let mut keys = self.keys.lock().unwrap();
            let current = keys.get(&key.access_key).map(|(_, v)| *v);
            if self.raced.load(Ordering::SeqCst) || current != Some(version) {
                return Ok(false);
            }
            keys.insert(key.access_key.clone(), (key.clone(), version + 1));
            Ok(true)
        }

        async fn delete_at(&self, access_key: &str, version: u64) -> anyhow::Result<bool> {
            let mut keys = self.keys.lock().unwrap();
            if self.raced.load(Ordering::SeqCst)
                || keys.get(access_key).map(|(_, v)| *v) != Some(version)
            {
                return Ok(false);
            }
            keys.remove(access_key);
            Ok(true)
        }
    }

    fn key(access_key: &str, uid: u32, username: &str, kind: KeyKind) -> UserDoc {
        UserDoc {
            last_used_at: None,
            access_key: access_key.into(),
            secret_key: format!("{access_key}-old-secret"),
            username: username.into(),
            uid,
            gid: uid,
            kind,
            created_at: Some(1_700_000_000),
            rotated_at: None,
            scope: None,
            disabled_at: None,
        }
    }

    /// NSS as these tests see it: alice, and an account `alice-taken`.
    fn passwd(name: &str) -> anyhow::Result<Option<PosixIds>> {
        Ok(match name {
            "alice" => Some(PosixIds { uid: ALICE, gid: 4200 }),
            "alice-taken" => Some(PosixIds { uid: 9999, gid: 9999 }),
            _ => None,
        })
    }

    struct Service {
        router:      Router,
        tokens:      Arc<PortalTokens>,
        limits:      Arc<RateLimits>,
        /// The keys the routes told the proxy to forget, in order.
        invalidated: Arc<Recorder>,
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl Invalidate for Recorder {
        async fn invalidate(&self, access_key: &str) {
            self.0.lock().unwrap().push(access_key.to_string());
        }
    }

    impl Recorder {
        fn seen(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    fn service_with(keys: Arc<Memory>, max_keys: u32, with_login: bool) -> Service {
        service_limited(keys, max_keys, with_login, &RateLimitConfig::default())
    }

    fn service_limited(
        keys: Arc<Memory>,
        max_keys: u32,
        with_login: bool,
        limits: &RateLimitConfig,
    ) -> Service {
        let yaml = format!(
            "version: 1\nusers:\n  - access_key: {KEY}\n    secret_key: {KEY_SECRET}\n    \
             username: alice\n    uid: {ALICE}\n    gid: {ALICE}\nbuckets: []\n"
        );
        let dir = Arc::new(s32p_directory::yaml::YamlDirectory::from_str(&yaml).unwrap());
        let tokens = Arc::new(PortalTokens::new(&PortalTokenConfig::default()));
        let auth = AuthState::new(dir.clone(), tokens.clone(), limits);
        let users = format!(
            "users:\n  - username: alice\n    password: {PASSWORD}\n    uid: {ALICE}\n    \
             groups: [s3-users]\n"
        );
        let login = with_login.then(|| LoginState {
            provider:       Arc::new(StaticUsers::from_yaml_str(&users).unwrap()),
            tokens:         tokens.clone(),
            limits:         auth.limits.clone(),
            auth:           auth.clone(),
            required_group: "s3-users".into(),
            never_login:    Arc::from(Vec::new()),
            accounts:       crate::login::account_of,
        });
        let invalidated = Arc::new(Recorder::default());
        let credentials = CredentialState {
            keys,
            people: Arc::new(Sees),
            login: login.clone(),
            max_keys,
            passwd,
            creating: Arc::default(),
            channel: Some(invalidated.clone()),
        };
        let names = ServerNames::new(&["admind.example".to_string()]).unwrap();
        let rate_limits = auth.limits.clone();
        let router = crate::server::router(
            auth,
            ApiState::new(dir),
            login,
            names,
            crate::server::Features { credentials: Some(credentials), ..Default::default() },
        );
        Service { router, tokens, limits: rate_limits, invalidated }
    }

    fn service(keys: Arc<Memory>) -> Service {
        service_with(keys, 5, true)
    }

    /// Alice's portal token.
    fn token(service: &Service) -> (String, String) {
        let token = service.tokens.issue(ALICE, "alice").unwrap();
        (token.access_key, token.secret_key)
    }

    fn long_term() -> (String, String) {
        (KEY.to_string(), KEY_SECRET.to_string())
    }

    /// Signed as `s32p` signs, then in origin-form, as hyper hands it over.
    fn signed(
        method: &str,
        path: &str,
        body: &str,
        (key, secret): &(String, String),
    ) -> Request<Body> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://admind.example:8081{path}"))
            .body(body.as_bytes().to_vec())
            .unwrap();
        s32p_support::sign_request(&mut request, key, secret, "us-east-1", "s3", SystemTime::now())
            .unwrap();
        let (mut parts, body) = request.into_parts();
        parts.uri = path.parse().unwrap();
        Request::from_parts(parts, Body::from(body))
    }

    async fn call(service: &Service, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = service.router.clone().oneshot(request).await.expect("infallible");
        let (status, headers) = (response.status(), response.headers().clone());
        let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap().to_vec();
        (status, headers, body)
    }

    async fn answer(service: &Service, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let (status, _, body) = call(service, request).await;
        (status, body)
    }

    fn code(c: ErrorCode) -> (StatusCode, Vec<u8>) {
        (c.http_status(), format!(r#"{{"error":"{}"}}"#, c.as_str()).into_bytes())
    }

    fn password(p: &str) -> String {
        serde_json::json!({ "password": p }).to_string()
    }

    fn create_body(suffix: Option<&str>, p: &str) -> String {
        match suffix {
            Some(s) => serde_json::json!({ "suffix": s, "password": p }).to_string(),
            None => password(p),
        }
    }

    fn rotate_path(access_key: &str) -> String {
        paths::credential_rotate(access_key)
    }

    /// The buckets alice sees: `b-1` and `b-2` by name, and `b-3` hidden by a
    /// name collision. Nobody else is a person here.
    struct Sees;

    #[async_trait::async_trait]
    impl PersonDirectory for Sees {
        async fn buckets_for_uid(
            &self,
            uid: u32,
        ) -> anyhow::Result<Option<s32p_directory::Resolved>> {
            if uid != ALICE {
                return Ok(None);
            }
            let view = |id: &str| s32p_directory::BucketView {
                bucket_id:       id.into(),
                bucket_name:     id.into(),
                data_path:       format!("/{id}"),
                access:          s32p_directory::AccessLevel::ReadWrite,
                owner_uid:       Some(ALICE),
                name_source:     s32p_directory::NameSource::Owner,
                public:          None,
                public_listable: None,
                public_assigned: false,
            };
            let hidden = s32p_directory::Shadowed {
                bucket_id:   "b-3".into(),
                name:        "b-1".into(),
                shadowed_by: "b-1".into(),
                owner_uid:   None,
                name_source: s32p_directory::NameSource::Owner,
            };
            Ok(Some(s32p_directory::Resolved {
                views:    vec![view("b-1"), view("b-2")],
                shadowed: vec![hidden],
            }))
        }
    }

    fn scope_body(ids: Option<&[&str]>) -> String {
        serde_json::json!({ "bucket_ids": ids }).to_string()
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_is_narrowed_to_buckets_its_person_sees_without_a_password() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        let path = paths::credential_scope("alice-ci");
        let body = scope_body(Some(&["b-3", "b-1", "b-1"]));
        let (status, headers, body) =
            call(&service, signed("PUT", &path, &body, &token(&service))).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(headers[CACHE_CONTROL], "no-store");

        let shown: KeyView = serde_json::from_slice(&body).unwrap();
        let stored = keys.key("alice-ci").unwrap();
        // Sorted and once each; a hidden bucket is the person's too.
        assert_eq!(stored.scope, Some(vec!["b-1".to_string(), "b-3".to_string()]));
        assert_eq!(shown.scope, stored.scope);
        assert_eq!(stored.secret_key, "alice-ci-old-secret", "nothing else changes");

        // Narrower again: still no password, and one sent along is not checked.
        let body = serde_json::json!({ "bucket_ids": ["b-1"], "password": "wrong" }).to_string();
        let request = signed("PUT", &path, &body, &token(&service));
        assert_eq!(answer(&service, request).await.0, StatusCode::OK);
        assert_eq!(keys.key("alice-ci").unwrap().scope, Some(vec!["b-1".to_string()]));
    }

    #[tokio::test(start_paused = true)]
    async fn widening_a_scope_takes_the_password() {
        let mut scoped = key("alice-ci", ALICE, "alice", KeyKind::LongTerm);
        scoped.scope = Some(vec!["b-1".into()]);
        let keys = Memory::with(&[scoped]);
        let service = service(keys.clone());
        let path = paths::credential_scope("alice-ci");
        let with = |ids: Option<&[&str]>, password: Option<&str>| {
            serde_json::json!({ "bucket_ids": ids, "password": password }).to_string()
        };
        let now = || keys.key("alice-ci").unwrap().scope;
        let one = Some(vec!["b-1".to_string()]);

        // A bucket the scope does not name yet, and every bucket: both wider.
        let cases: [Option<&[&str]>; 2] = [Some(&["b-1", "b-2"]), None];
        for ids in cases {
            let bare = serde_json::json!({ "bucket_ids": ids }).to_string();
            let request = signed("PUT", &path, &bare, &token(&service));
            assert_eq!(
                answer(&service, request).await,
                code(ErrorCode::PasswordRequired),
                "{ids:?}"
            );
            let request = signed("PUT", &path, &with(ids, Some("wrong")), &token(&service));
            assert_eq!(
                answer(&service, request).await,
                code(ErrorCode::InvalidPassword),
                "{ids:?}"
            );
            assert_eq!(now(), one, "{ids:?}: nothing changed");
        }

        let request =
            signed("PUT", &path, &with(Some(&["b-1", "b-2"]), Some(PASSWORD)), &token(&service));
        assert_eq!(answer(&service, request).await.0, StatusCode::OK);
        assert_eq!(now(), Some(vec!["b-1".to_string(), "b-2".to_string()]));
        let request = signed("PUT", &path, &with(None, Some(PASSWORD)), &token(&service));
        assert_eq!(answer(&service, request).await.0, StatusCode::OK);
        assert_eq!(now(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_window_widens_a_scope_but_never_issues_a_secret() {
        // Design note 2026-12-09: a password typed a moment ago in the web UI
        // stands in for a widening — but creating or rotating a key always
        // wants it typed, window or not.
        let mut scoped = key("alice-ci", ALICE, "alice", KeyKind::LongTerm);
        scoped.scope = Some(vec!["b-1".into()]);
        let keys = Memory::with(&[scoped]);
        let service = service(keys.clone());
        let issued = service.tokens.issue_for(ALICE, "alice", true).unwrap();
        let portal = (issued.access_key, issued.secret_key);
        service.tokens.confirm(&portal.0).expect("a relayed token opens a window");

        let path = paths::credential_scope("alice-ci");
        let wider = serde_json::json!({ "bucket_ids": ["b-1", "b-2"] }).to_string();
        let (status, _) = answer(&service, signed("PUT", &path, &wider, &portal)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(keys.key("alice-ci").unwrap().scope.map(|s| s.len()), Some(2));

        for (method, path) in
            [("POST", paths::CREDENTIALS.to_string()), ("POST", rotate_path("alice-ci"))]
        {
            let answered = answer(&service, signed(method, &path, "{}", &portal)).await;
            assert_eq!(
                answered,
                code(ErrorCode::MalformedRequest),
                "{method} {path}: no password, no secret"
            );
        }
        assert_eq!(keys.names(), ["alice-ci"]);
        assert_eq!(keys.key("alice-ci").unwrap().secret_key, "alice-ci-old-secret");
    }

    #[test]
    fn what_widens_a_scope() {
        let ids = |list: &[&str]| list.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let (one, two) = (ids(&["b-1"]), ids(&["b-1", "b-2"]));
        assert!(!widens(None, None));
        assert!(!widens(None, Some(&one)), "every bucket is the widest there is");
        assert!(widens(Some(&one), None));
        assert!(widens(Some(&one), Some(&two)));
        assert!(!widens(Some(&two), Some(&one)));
        assert!(!widens(Some(&one), Some(&one)));
        assert!(!widens(Some(&one), Some(&[])));
        assert!(widens(Some(&[]), Some(&one)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_scope_naming_a_bucket_the_person_does_not_see_is_refused() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        let many: Vec<String> = (0..=MAX_SCOPE_BUCKETS).map(|i| format!("b-{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        for ids in [&["b-1", "b-other"][..], &["nonexistent"][..], &many[..]] {
            let body = scope_body(Some(ids));
            let request =
                signed("PUT", &paths::credential_scope("alice-ci"), &body, &token(&service));
            assert_eq!(
                answer(&service, request).await,
                code(ErrorCode::InvalidScope),
                "{}",
                ids.len()
            );
        }
        assert_eq!(keys.key("alice-ci").unwrap().scope, None);

        // Too many ids is refused before anything is read: for a key that does
        // not exist, `invalid_scope` rather than `not_found`.
        let body = scope_body(Some(&many));
        let request = signed("PUT", &paths::credential_scope("nosuchkey"), &body, &token(&service));
        assert_eq!(answer(&service, request).await, code(ErrorCode::InvalidScope));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_portal_token_scopes_a_key_and_only_the_callers_own() {
        let keys = Memory::with(&[
            key("alice-ci", ALICE, "alice", KeyKind::LongTerm),
            key("bob", BOB, "bob", KeyKind::LongTerm),
            key("webui", ALICE, "alice", KeyKind::Service),
        ]);
        let service = service(keys.clone());
        let body = scope_body(Some(&["b-1"]));
        let path = paths::credential_scope("alice-ci");
        let answered = answer(&service, signed("PUT", &path, &body, &long_term())).await;
        assert_eq!(answered, code(ErrorCode::PortalTokenRequired));
        for access_key in ["bob", "webui", "nosuchkey"] {
            let path = paths::credential_scope(access_key);
            let answered = answer(&service, signed("PUT", &path, &body, &token(&service))).await;
            assert_eq!(answered, code(ErrorCode::NotFound), "{access_key}");
        }
        for access_key in ["alice-ci", "bob", "webui"] {
            assert_eq!(keys.key(access_key).unwrap().scope, None, "{access_key}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_scope_request_must_say_what_the_scope_is() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        let path = paths::credential_scope("alice-ci");
        for body in ["{}", r#"{"bucket_ids":"b-1"}"#, r#"{"bucket_ids":["b-1"],"uid":0}"#] {
            let answered = answer(&service, signed("PUT", &path, body, &token(&service))).await;
            assert_eq!(answered, code(ErrorCode::MalformedRequest), "{body}");
        }
        assert_eq!(keys.key("alice-ci").unwrap().scope, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_scope_change_that_loses_a_race_writes_nothing() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        keys.raced.store(true, Ordering::SeqCst);
        let service = service(keys.clone());
        let body = scope_body(Some(&["b-1"]));
        let request = signed("PUT", &paths::credential_scope("alice-ci"), &body, &token(&service));
        assert_eq!(answer(&service, request).await, code(ErrorCode::ConcurrentChange));
        assert_eq!(keys.key("alice-ci").unwrap().scope, None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_callers_keys_are_listed_without_a_secret_whichever_credential_signs() {
        let keys = Memory::with(&[
            key("alice", ALICE, "alice", KeyKind::LongTerm),
            key("alice-ci", ALICE, "alice", KeyKind::LongTerm),
            key("webui", ALICE, "alice", KeyKind::Service),
            key("bob", BOB, "bob", KeyKind::LongTerm),
            // A previous holder of the uid, by another name.
            key("olduser", ALICE, "olduser", KeyKind::LongTerm),
        ]);
        let service = service(keys);

        for signer in [token(&service), long_term()] {
            let (status, headers, body) =
                call(&service, signed("GET", paths::CREDENTIALS_SELF, "", &signer)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers[CACHE_CONTROL], "no-store");
            let listed: KeysResponse = serde_json::from_slice(&body).unwrap();
            let names: Vec<&str> = listed.keys.iter().map(|k| k.access_key.as_str()).collect();
            assert_eq!(names, ["alice", "alice-ci"]);
            assert_eq!(listed.max_keys, 5);
            assert!(!String::from_utf8(body).unwrap().contains("secret"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_is_created_named_like_the_username_and_its_secret_shown_once() {
        let keys = Memory::with(&[]);
        let service = service(keys.clone());
        let request = signed("POST", paths::CREDENTIALS, &password(PASSWORD), &token(&service));
        let (status, headers, body) = call(&service, request).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        assert_eq!(headers[CACHE_CONTROL], "no-store");

        let issued: IssuedKey = serde_json::from_slice(&body).unwrap();
        assert_eq!(issued.access_key, "alice");
        assert_eq!(issued.secret_key.len(), 43);
        let stored = keys.key("alice").expect("stored");
        assert_eq!(stored.secret_key, issued.secret_key);
        assert_eq!((stored.username.as_str(), stored.uid, stored.gid), ("alice", ALICE, 4200));
        assert_eq!((stored.kind, stored.rotated_at), (KeyKind::LongTerm, None));
        assert!(stored.created_at.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn every_credential_change_tells_the_proxy_to_forget_the_key() {
        let keys = Memory::with(&[]);
        let service = service(keys.clone());

        let create = signed("POST", paths::CREDENTIALS, &password(PASSWORD), &token(&service));
        assert_eq!(call(&service, create).await.0, StatusCode::CREATED);
        let rotate = signed("POST", &rotate_path("alice"), &password(PASSWORD), &token(&service));
        assert_eq!(call(&service, rotate).await.0, StatusCode::OK);
        let scope = signed(
            "PUT",
            &paths::credential_scope("alice"),
            &scope_body(Some(&["b-1"])),
            &token(&service),
        );
        assert_eq!(call(&service, scope).await.0, StatusCode::OK);
        let delete = signed("DELETE", &paths::credential("alice"), "", &token(&service));
        assert_eq!(call(&service, delete).await.0, StatusCode::NO_CONTENT);

        assert_eq!(service.invalidated.seen(), ["alice"; 4]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_change_tells_the_proxy_nothing() {
        let keys = Memory::with(&[]);
        let service = service(keys.clone());

        // Wrong password, an unknown key, and a scope naming a bucket the
        // caller cannot see: nothing was written, so nothing is forgotten.
        let wrong = signed("POST", paths::CREDENTIALS, &password("nope"), &token(&service));
        assert_ne!(call(&service, wrong).await.0, StatusCode::CREATED);
        let missing =
            signed("POST", &rotate_path("nosuchkey"), &password(PASSWORD), &token(&service));
        assert_ne!(call(&service, missing).await.0, StatusCode::OK);
        assert!(service.invalidated.seen().is_empty(), "{:?}", service.invalidated.seen());
    }

    #[tokio::test(start_paused = true)]
    async fn a_suffix_names_a_key_after_the_username() {
        let keys = Memory::with(&[]);
        let service = service(keys.clone());
        let body = create_body(Some("ci"), PASSWORD);
        let (status, _) =
            answer(&service, signed("POST", paths::CREDENTIALS, &body, &token(&service))).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(keys.names(), ["alice-ci"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_suffix_that_cannot_name_a_key_is_refused_before_the_password() {
        let keys = Memory::with(&[]);
        let service = service(keys.clone());
        let too_long = "x".repeat(128);
        for suffix in ["", "a/b", " ci", "ci?version=1", too_long.as_str()] {
            // The wrong password: had it been tried, this would be `invalid_password`.
            let body = create_body(Some(suffix), "wrong");
            let answered =
                answer(&service, signed("POST", paths::CREDENTIALS, &body, &token(&service))).await;
            assert_eq!(answered, code(ErrorCode::InvalidKeyName), "{suffix:?}");
        }
        assert!(keys.names().is_empty());
    }

    #[test]
    fn a_username_of_a_portal_tokens_shape_names_no_key() {
        assert_eq!(key_name("ASIAABCDEFGHIJKLMNOP", None), None);
        assert_eq!(key_name("asiaabcdefghijklmnop", None).as_deref(), Some("asiaabcdefghijklmnop"));
        assert_eq!(
            key_name("ASIA", Some("ABCDEFGHIJKLMNOP")).as_deref(),
            Some("ASIA-ABCDEFGHIJKLMNOP")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_cannot_be_a_key_is_refused_before_the_password() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        let too_long = "x".repeat(129);
        // The wrong password: had it been tried, this would be `invalid_password`.
        let body = password("wrong");
        for name in ["a%2Fb", "%20ci", "ci%3Fversion=1", too_long.as_str()] {
            for (method, path) in [("POST", rotate_path(name)), ("DELETE", paths::credential(name))]
            {
                let answered =
                    answer(&service, signed(method, &path, &body, &token(&service))).await;
                assert_eq!(answered, code(ErrorCode::NotFound), "{method} {name:?}");
            }
        }
        // A name that could be a key still costs the password.
        let path = rotate_path("nosuchkey");
        let answered = answer(&service, signed("POST", &path, &body, &token(&service))).await;
        assert_eq!(answered, code(ErrorCode::InvalidPassword));
        assert_eq!(keys.key("alice-ci").unwrap().secret_key, "alice-ci-old-secret");
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_portal_token_may_create_rotate_or_delete() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        let body = password(PASSWORD);
        for (method, path) in [
            ("POST", paths::CREDENTIALS.to_string()),
            ("POST", rotate_path("alice-ci")),
            ("DELETE", paths::credential("alice-ci")),
        ] {
            let answered = answer(&service, signed(method, &path, &body, &long_term())).await;
            assert_eq!(answered, code(ErrorCode::PortalTokenRequired), "{method} {path}");
        }
        assert_eq!(keys.key("alice-ci").unwrap().secret_key, "alice-ci-old-secret");
        assert_eq!(keys.names(), ["alice-ci"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wrong_password_is_invalid_password_and_changes_nothing() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        let body = password("wrong");
        for (method, path) in
            [("POST", paths::CREDENTIALS.to_string()), ("POST", rotate_path("alice-ci"))]
        {
            let answered = answer(&service, signed(method, &path, &body, &token(&service))).await;
            assert_eq!(answered, code(ErrorCode::InvalidPassword), "{method} {path}");
        }
        assert_eq!(keys.names(), ["alice-ci"]);
        assert_eq!(keys.key("alice-ci").unwrap().secret_key, "alice-ci-old-secret");
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_is_a_key_or_another_account_is_taken() {
        let keys = Memory::with(&[key("alice", BOB, "previous-alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        for suffix in [None, Some("taken")] {
            let body = create_body(suffix, PASSWORD);
            let answered =
                answer(&service, signed("POST", paths::CREDENTIALS, &body, &token(&service))).await;
            assert_eq!(answered, code(ErrorCode::KeyNameTaken), "{suffix:?}");
        }
        assert_eq!(keys.names(), ["alice"]);
        assert_eq!(keys.key("alice").unwrap().uid, BOB, "the holder's key is untouched");
    }

    #[tokio::test(start_paused = true)]
    async fn no_one_holds_more_than_max_keys_per_user() {
        // Neither a service credential under the same uid nor a key a previous
        // holder of the uid left is counted: neither is listed to this person.
        let keys = Memory::with(&[
            key("webui", ALICE, "alice", KeyKind::Service),
            key("olduser-ci", ALICE, "olduser", KeyKind::LongTerm),
        ]);
        let service = service_with(keys.clone(), 2, true);
        for suffix in [None, Some("ci")] {
            let body = create_body(suffix, PASSWORD);
            let (status, _) =
                answer(&service, signed("POST", paths::CREDENTIALS, &body, &token(&service))).await;
            assert_eq!(status, StatusCode::CREATED, "{suffix:?}");
        }
        let body = create_body(Some("laptop"), PASSWORD);
        let answered =
            answer(&service, signed("POST", paths::CREDENTIALS, &body, &token(&service))).await;
        assert_eq!(answered, code(ErrorCode::TooManyKeys));
        assert_eq!(keys.names(), ["alice", "alice-ci", "olduser-ci", "webui"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_change_waiting_out_a_password_delay_holds_no_place() {
        // One place per uid, and five seconds' delay after a wrong password:
        // longer than a request waits for a place.
        let limits = RateLimitConfig {
            per_username: UsernameLimit { base_delay_ms: 5000, max_delay_s: 30 },
            per_uid: UidLimit { per_minute: 120, concurrent: 1 },
            ..RateLimitConfig::default()
        };
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service_limited(keys, 5, true, &limits);
        let token = token(&service);
        let wrong = signed("POST", &rotate_path("alice-ci"), &password("wrong"), &token);
        assert_eq!(answer(&service, wrong).await, code(ErrorCode::InvalidPassword));

        let rotation = signed("POST", &rotate_path("alice-ci"), &password(PASSWORD), &token);
        let router = service.router.clone();
        let rotated = tokio::spawn(async move { router.oneshot(rotation).await.unwrap().status() });
        for _ in 0..100_000 {
            if service.limits.waiting_now() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(service.limits.waiting_now(), 1, "the rotation must wait out the delay");

        let listed = signed("GET", paths::CREDENTIALS_SELF, "", &token);
        assert_eq!(answer(&service, listed).await.0, StatusCode::OK, "its place was given back");
        assert_eq!(rotated.await.unwrap(), StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rotation_replaces_the_secret_and_keeps_the_name_and_date() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        let request =
            signed("POST", &rotate_path("alice-ci"), &password(PASSWORD), &token(&service));
        let (status, headers, body) = call(&service, request).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(headers[CACHE_CONTROL], "no-store");

        let issued: IssuedKey = serde_json::from_slice(&body).unwrap();
        let stored = keys.key("alice-ci").unwrap();
        assert_eq!(
            (issued.access_key.as_str(), &issued.secret_key),
            ("alice-ci", &stored.secret_key)
        );
        assert_ne!(stored.secret_key, "alice-ci-old-secret");
        assert_eq!(stored.created_at, Some(1_700_000_000));
        assert!(stored.rotated_at.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_whose_username_is_another_uid_now_changes_nothing() {
        // Issued when `alice` was uid 9999; passwd, through the provider, now
        // says 4242 — a recycled name, and the token's holder is not that person.
        let keys = Memory::with(&[key("alice-ci", 9999, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        let token = service.tokens.issue(9999, "alice").unwrap();
        let signer = (token.access_key, token.secret_key);
        let body = password(PASSWORD);
        // Deleting is not among them: it asks for no password, so nothing asks
        // the provider who `alice` is now, and the key named for uid 9999 is the
        // token's own holder's to delete.
        for (method, path) in
            [("POST", paths::CREDENTIALS.to_string()), ("POST", rotate_path("alice-ci"))]
        {
            let answered = answer(&service, signed(method, &path, &body, &signer)).await;
            assert_eq!(answered, code(ErrorCode::NotEntitled), "{method} {path}");
        }
        assert_eq!(keys.names(), ["alice-ci"]);
        assert_eq!(keys.key("alice-ci").unwrap().secret_key, "alice-ci-old-secret");
    }

    #[tokio::test(start_paused = true)]
    async fn a_deletion_that_loses_a_race_deletes_nothing() {
        // The key the ownership check was made on is not the key stored now: an
        // operator handed it to another uid, or rotated it, in between. Deleting
        // it would delete a key nobody asked about.
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        keys.raced.store(true, Ordering::SeqCst);
        let service = service(keys.clone());
        let request = signed("DELETE", &paths::credential("alice-ci"), "", &token(&service));
        assert_eq!(answer(&service, request).await, code(ErrorCode::ConcurrentChange));
        assert_eq!(keys.names(), ["alice-ci"]);
        assert!(service.invalidated.seen().is_empty(), "and the proxy is told nothing");
    }

    #[tokio::test(start_paused = true)]
    async fn a_rotation_that_loses_a_race_writes_nothing() {
        let keys = Memory::with(&[key("alice-ci", ALICE, "alice", KeyKind::LongTerm)]);
        keys.raced.store(true, Ordering::SeqCst);
        let service = service(keys.clone());
        let request =
            signed("POST", &rotate_path("alice-ci"), &password(PASSWORD), &token(&service));
        assert_eq!(answer(&service, request).await, code(ErrorCode::ConcurrentChange));
        assert_eq!(keys.key("alice-ci").unwrap().secret_key, "alice-ci-old-secret");
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_that_is_not_the_callers_is_not_found() {
        let keys = Memory::with(&[
            key("bob", BOB, "bob", KeyKind::LongTerm),
            key("webui", ALICE, "alice", KeyKind::Service),
            key("olduser", ALICE, "olduser", KeyKind::LongTerm),
        ]);
        let service = service(keys.clone());
        let body = password(PASSWORD);
        for access_key in ["bob", "webui", "olduser", "nosuchkey", "..x"] {
            for (method, path) in
                [("POST", rotate_path(access_key)), ("DELETE", paths::credential(access_key))]
            {
                let answered =
                    answer(&service, signed(method, &path, &body, &token(&service))).await;
                assert_eq!(answered, code(ErrorCode::NotFound), "{method} {path}");
            }
        }
        assert_eq!(keys.names(), ["bob", "olduser", "webui"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_deletion_removes_the_key() {
        let keys = Memory::with(&[
            key("alice", ALICE, "alice", KeyKind::LongTerm),
            key("alice-ci", ALICE, "alice", KeyKind::LongTerm),
        ]);
        let service = service(keys.clone());
        let request = signed("DELETE", &paths::credential("alice-ci"), "", &token(&service));
        let (status, _) = answer(&service, request).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(keys.names(), ["alice"]);
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_login_provider_keys_are_listed_but_never_changed() {
        let keys = Memory::with(&[key("alice", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service_with(keys.clone(), 5, false);
        let (status, _) =
            answer(&service, signed("GET", paths::CREDENTIALS_SELF, "", &token(&service))).await;
        assert_eq!(status, StatusCode::OK);

        let body = password(PASSWORD);
        for (method, path) in [
            ("POST", paths::CREDENTIALS.to_string()),
            ("POST", rotate_path("alice")),
            ("DELETE", paths::credential("alice")),
        ] {
            let answered = answer(&service, signed(method, &path, &body, &token(&service))).await;
            assert_eq!(answered, code(ErrorCode::NotFound), "{method} {path}");
        }
        assert_eq!(keys.key("alice").unwrap().secret_key, "alice-old-secret");
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_is_not_the_request_is_malformed() {
        let keys = Memory::with(&[key("alice", ALICE, "alice", KeyKind::LongTerm)]);
        let service = service(keys.clone());
        for body in ["", "not json", r#"{"password":"right","uid":0}"#] {
            // A deletion reads no body, so none of these is malformed for it.
            for (method, path) in
                [("POST", paths::CREDENTIALS.to_string()), ("POST", rotate_path("alice"))]
            {
                let answered =
                    answer(&service, signed(method, &path, body, &token(&service))).await;
                assert_eq!(answered, code(ErrorCode::MalformedRequest), "{method} {path} {body}");
            }
        }
        assert_eq!(keys.key("alice").unwrap().secret_key, "alice-old-secret");
    }

    #[test]
    fn a_key_is_named_like_the_username_or_after_it() {
        assert_eq!(key_name("alice", None).as_deref(), Some("alice"));
        assert_eq!(key_name("alice", Some("ci")).as_deref(), Some("alice-ci"));
        assert_eq!(key_name("alice", Some("ci.2_x-y")).as_deref(), Some("alice-ci.2_x-y"));
        for refused in ["", "a/b", "a b", "a\u{e9}"] {
            assert_eq!(key_name("alice", Some(refused)), None, "{refused:?}");
        }
    }
}
