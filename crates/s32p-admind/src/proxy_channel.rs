//! What `admind` asks of the proxy, over the proxy's own Unix socket.
//!
//! Four calls, `admind`'s side of [`s32p_support::channel`]:
//!
//! - [`Browse::list`] has the person's own browse worker read one directory
//!   level, for `GET /v1/browse`. Unlike the two best-effort calls below it is
//!   **not** best effort: a person is waiting for it, so its refusal is the
//!   request's ([`BrowseFailure`]) — and it is one of the two calls that may
//!   have to wait for a worker to be started, hence their own, longer deadline
//!   ([`BROWSE_TIMEOUT`]).
//! - [`Stat::stat`] asks the same worker what one path *is*: the ownership
//!   proof a registration needs (companion §7.2). The answer carries the
//!   absolute path it was taken on, composed by the proxy, which is the path a
//!   registration stores rather than one this service composes
//!   ([`channel::UidStatResponse`]).
//! - After every credential write, [`Invalidate::invalidate`] tells the proxy to
//!   forget that key, so a rotated secret works at once rather than after the
//!   proxy's cache TTL, and a worker still holding the old one is retired. It is
//!   **best effort**: the key is already stored, so a proxy that cannot be
//!   reached costs freshness and not the change. It is logged at warn and the
//!   caller's request still succeeds.
//! - [`Facts::facts`] reads the three deployment facts only the proxy holds
//!   (`ProxyFacts`). **Cached**, because they are static for the proxy's
//!   lifetime and because the one page that needs them cannot retry: §7.4's
//!   view shows a secret once, so a proxy that happened to be down for that
//!   request would leave a hole in the client configuration and offer no
//!   second chance. [`CachedFacts`] reads once, refreshes slowly, and keeps
//!   answering with what it last got.
//! - [`spawn_usage_poller`] drains the proxy's per-key counts and writes
//!   `last_used_at`, at most once per key per hour. The throttle compares the
//!   polled time with the value the document already holds rather than
//!   remembering what it wrote, so a restart does not rewrite every active key.
//!   A count that is not worth a write is dropped: this is usage, not
//!   accounting.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use s32p_directory::UserDoc;
use s32p_support::{
    browse_ctl::{CtlError, ErrorCode as CtlErrorCode, ListResponse},
    channel::{
        self, InvalidateRequest, InvalidateResponse, KeyUsage, ProxyFacts, UidListRequest,
        UidStatRequest, UidStatResponse, UsageReport,
    },
};
use tokio::net::UnixStream;

use crate::keys::KeyStore;

/// One call to the proxy. Invalidation and the usage poll are answered out of
/// the proxy's own memory, so one that has not answered within this is not
/// going to.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// A browse call, which is *not* answered from memory: the proxy may first have
/// to start the uid's browse worker and then wait for it to read a directory
/// that may itself be slow ([`channel::BROWSE_WORKER_WORST_CASE`]).
///
/// Derived from that worst case rather than chosen, so a call the proxy is
/// still going to answer is never abandoned here. With the 10 seconds above, a
/// cold worker on a loaded host lost *every* first call — the person saw
/// `browse_unavailable` while their own worker was coming up, and only a retry
/// worked.
///
/// A ceiling, not a latency: a listing normally answers in milliseconds. A
/// client of this API needs a timeout at least as long, and the Rust client's
/// default is 30 s (`s32p_api::Client`), so a browse call added there must ask
/// for more, as a login does.
const BROWSE_TIMEOUT: Duration =
    Duration::from_secs(channel::BROWSE_WORKER_WORST_CASE.as_secs() + 15);

/// A usage report holds one entry per key used since the last poll.
const ANSWER_MAX_BYTES: usize = 8 * 1024 * 1024;

/// `last_used_at` is written again once the polled time is this much newer than
/// the stored one: one write per key per hour.
const WRITE_INTERVAL_SECS: i64 = 3600;

/// Told about a key every credential route has just written. A trait so those
/// routes can be tested without a proxy.
#[async_trait]
pub trait Invalidate: Send + Sync {
    async fn invalidate(&self, access_key: &str);
}

/// Told about a person whose grants a share has just changed, so the proxy
/// drops what each of their keys was resolved to see and retires the workers
/// holding the old bucket set — a withdrawn share ends at once rather than at
/// the end of the cache's TTL. A trait so the share routes can be tested
/// without a proxy.
#[async_trait]
pub trait InvalidatePerson: Send + Sync {
    /// `true` once the proxy has answered that it dropped what it held: only
    /// then may a caller be told the change is in effect.
    async fn invalidate_uid(&self, uid: u32) -> bool;
}

/// Why a browse call carries no listing.
#[derive(Debug)]
pub enum BrowseFailure {
    /// The proxy, or the worker behind it, refused the call and said why. The
    /// code is passed on — mapped onto this API's own set, which is narrower.
    Refused(CtlError),
    /// Nothing usable came back: browsing is not configured here, the socket
    /// could not be reached, or the answer was not this call's. Not the
    /// caller's doing, and a retry may work.
    Unreachable(anyhow::Error),
}

impl BrowseFailure {
    /// The worker's code, when there is one.
    pub fn code(&self) -> Option<CtlErrorCode> {
        match self {
            Self::Refused(e) => Some(e.code),
            Self::Unreachable(_) => None,
        }
    }
}

/// One directory level, read by the uid's own browse worker. A trait so the
/// route can be tested without a proxy.
#[async_trait]
pub trait Browse: Send + Sync {
    async fn list(&self, request: UidListRequest) -> Result<ListResponse, BrowseFailure>;
}

/// What one path **is**, as the uid's own worker sees it: the check in front of
/// a registration (companion §7.1, §7.2).
///
/// The request says which purpose it is for
/// ([`s32p_support::channel::StatPurpose`]), and the proxy requires
/// `browse_register` on the root for a registration's — checked there as well as
/// here, because the proxy is the side that acts as the person (§8.4, phase
/// 4.0). A trait, like [`Browse`], so the route can be tested without a proxy.
#[async_trait]
pub trait Stat: Send + Sync {
    async fn stat(&self, request: UidStatRequest) -> Result<UidStatResponse, BrowseFailure>;
}

/// The deployment facts, however they are come by. A trait so a route can be
/// tested without a proxy, and so a deployment with no channel is simply one
/// that has none of this rather than a special case in every caller.
#[async_trait]
pub trait Facts: Send + Sync {
    /// The last known answer, or `None` if the proxy has never given one.
    async fn facts(&self) -> Option<ProxyFacts>;
}

/// How long a known answer is used before the proxy is asked again.
///
/// Long, because nothing here changes without a proxy restart. Short enough
/// that a restart with new configuration is picked up within a coffee break
/// rather than needing one here too.
const FACTS_REFRESH: Duration = Duration::from_secs(300);

/// How long to wait after a failed attempt before trying again.
///
/// **A floor on the retry rate, and it is load-bearing.** Without it a proxy
/// that is down means every share, withdrawal and alias pays a full
/// [`CALL_TIMEOUT`] waiting for a socket nothing is listening on — and pays it
/// one at a time, since a single lock covers the call. Shorter than
/// [`FACTS_REFRESH`], because a deployment that knows nothing is a worse state
/// to stay in than one holding a slightly old answer.
const FACTS_RETRY: Duration = Duration::from_secs(30);

/// [`Facts`] over the channel, holding the last answer.
///
/// **A failure never clears what is held.** The proxy going down does not
/// change where it can be reached or what it signs for, so forgetting those
/// would turn a transient outage into a client configuration with a hole in
/// it — and §7.4's view is shown once, so there is no second chance to fill
/// it. A proxy that has *never* answered is the only case with nothing to say.
pub struct CachedFacts {
    proxy: Arc<ProxyChannel>,
    held:  tokio::sync::Mutex<Held>,
}

/// The last attempt and what is known, which are **not** the same thing: an
/// attempt that failed still counts against the retry floor, and a value from
/// an older attempt is still the best answer there is.
#[derive(Default)]
struct Held {
    asked: Option<Instant>,
    known: Option<ProxyFacts>,
}

impl Held {
    /// Whether the proxy is worth asking again.
    fn stale(&self) -> bool {
        let interval = if self.known.is_some() { FACTS_REFRESH } else { FACTS_RETRY };
        self.asked.is_none_or(|asked| asked.elapsed() >= interval)
    }
}

impl CachedFacts {
    pub fn new(proxy: Arc<ProxyChannel>) -> Self {
        Self { proxy, held: tokio::sync::Mutex::new(Held::default()) }
    }
}

#[async_trait]
impl Facts for CachedFacts {
    async fn facts(&self) -> Option<ProxyFacts> {
        // One lock across the call, so a burst of requests on a cold cache
        // makes one call to the proxy and not one each.
        let mut held = self.held.lock().await;
        if held.stale() {
            // Before the call, not after: a call that times out has still been
            // made, and the next request must not make it again at once.
            held.asked = Some(Instant::now());
            match self.proxy.facts().await {
                Ok(facts) => held.known = Some(facts),
                Err(e) => tracing::warn!(
                    error = %e,
                    holding = held.known.is_some(),
                    "the proxy did not say what this deployment looks like"
                ),
            }
        }
        held.known.clone()
    }
}

/// How long a change that could not be announced takes to arrive.
///
/// The proxy's own figure where there is one, and the configured
/// `sharing.group_propagation_secs` where there is not — no channel, or a proxy
/// that has not answered yet. Written once here because sharing, aliasing and
/// unregistering all have to say the same number, and a deployment where they
/// disagreed would be one where two pages contradict each other about the same
/// wait.
pub async fn propagation_secs(facts: Option<&Arc<dyn Facts>>, configured: u32) -> u32 {
    match facts {
        Some(facts) => facts.facts().await.map_or(configured, |f| f.propagation_secs),
        None => configured,
    }
}

pub struct ProxyChannel {
    socket: PathBuf,
}

impl ProxyChannel {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self { socket: socket.into() }
    }

    /// Drain the proxy's usage counts.
    pub async fn usage(&self) -> Result<UsageReport> {
        self.post(channel::CHANNEL_USAGE_PATH, Vec::new()).await
    }

    /// What this deployment looks like from outside. See [`CachedFacts`],
    /// which is what callers use.
    pub async fn facts(&self) -> Result<ProxyFacts> {
        self.post(channel::CHANNEL_FACTS_PATH, Vec::new()).await
    }

    async fn post<T: serde::de::DeserializeOwned>(&self, path: &str, body: Vec<u8>) -> Result<T> {
        let (status, bytes) = self.exchange(path, body, CALL_TIMEOUT).await?;
        if !status.is_success() {
            return Err(anyhow!(
                "the proxy answered {status}: {}",
                String::from_utf8_lossy(&bytes)
            ));
        }
        serde_json::from_slice(&bytes).context("the proxy's answer is not this call's")
    }

    /// The status and body of one call, refusals included, within `deadline`.
    async fn exchange(
        &self,
        path: &str,
        body: Vec<u8>,
        deadline: Duration,
    ) -> Result<(http::StatusCode, Bytes)> {
        let exchange = async {
            let stream = UnixStream::connect(&self.socket)
                .await
                .with_context(|| format!("connecting to {}", self.socket.display()))?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .context("handshake")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let request = Request::post(path)
                .header(header::HOST, "localhost")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(body)))
                .context("building the request")?;
            let response = sender.send_request(request).await.context("sending the request")?;
            let status = response.status();
            let bytes = Limited::new(response.into_body(), ANSWER_MAX_BYTES)
                .collect()
                .await
                .map_err(|e| anyhow!("reading the answer: {e}"))?
                .to_bytes();
            Ok((status, bytes))
        };
        tokio::time::timeout(deadline, exchange)
            .await
            .map_err(|_| anyhow!("no answer within {deadline:?}"))?
    }
}

impl ProxyChannel {
    /// One browse call: a request naming the uid to act as, and either the
    /// worker's answer or the refusal that stands in for it.
    ///
    /// Both calls are made with [`BROWSE_TIMEOUT`], since either may have to
    /// wait for the uid's worker to be started.
    async fn browse_call<A: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        uid: u32,
        request: &impl serde::Serialize,
        what: &'static str,
    ) -> Result<A, BrowseFailure> {
        let body = serde_json::to_vec(request)
            .map_err(|e| BrowseFailure::Unreachable(anyhow!("serialising the request: {e}")))?;
        let (status, bytes) = self
            .exchange(path, body, BROWSE_TIMEOUT)
            .await
            .map_err(BrowseFailure::Unreachable)?;
        if status.is_success() {
            return serde_json::from_slice(&bytes).map_err(|e| {
                BrowseFailure::Unreachable(anyhow!("the proxy's answer is not {what}: {e}"))
            });
        }
        // A refusal carries the code; anything else from a socket answering
        // this path is the proxy misbehaving, not the caller erring.
        match serde_json::from_slice::<CtlError>(&bytes) {
            Ok(refusal) => {
                tracing::debug!(
                    uid,
                    code = ?refusal.code,
                    message = %refusal.message,
                    "the proxy refused a browse call"
                );
                Err(BrowseFailure::Refused(refusal))
            }
            Err(e) => Err(BrowseFailure::Unreachable(anyhow!(
                "the proxy answered {status} with no code: {e}"
            ))),
        }
    }
}

#[async_trait]
impl Browse for ProxyChannel {
    async fn list(&self, request: UidListRequest) -> Result<ListResponse, BrowseFailure> {
        self.browse_call(channel::CHANNEL_LIST_PATH, request.uid, &request, "a listing")
            .await
    }
}

#[async_trait]
impl Stat for ProxyChannel {
    async fn stat(&self, request: UidStatRequest) -> Result<UidStatResponse, BrowseFailure> {
        self.browse_call(channel::CHANNEL_STAT_PATH, request.uid, &request, "a stat")
            .await
    }
}

#[async_trait]
impl Invalidate for ProxyChannel {
    async fn invalidate(&self, access_key: &str) {
        self.send_invalidation(
            &InvalidateRequest::for_access_key(access_key),
            "a credential change",
        )
        .await;
    }
}

#[async_trait]
impl InvalidatePerson for ProxyChannel {
    async fn invalidate_uid(&self, uid: u32) -> bool {
        self.send_invalidation(&InvalidateRequest::for_uid(uid), "a change to a person's grants")
            .await
    }
}

/// Telling the proxy about a published bucket's public name: its cached
/// resolution is dropped and its anonymous worker retired (companion §17.4).
#[async_trait]
pub trait InvalidatePublic: Send + Sync {
    /// `true` once the proxy has answered that it dropped what it held: only
    /// then may a caller be told the change is in effect.
    async fn invalidate_public_name(&self, name: &str, bucket_id: &str) -> bool;
}

#[async_trait]
impl InvalidatePublic for ProxyChannel {
    async fn invalidate_public_name(&self, name: &str, bucket_id: &str) -> bool {
        self.send_invalidation(
            &InvalidateRequest::for_public_name(name, bucket_id),
            "a change to a public name",
        )
        .await
    }
}

impl ProxyChannel {
    /// Best effort, by design: the write has happened, and a proxy that cannot
    /// be told notices when its cache expires. So a failure is logged, never
    /// an error for the caller whose change it was — but it is reported, as
    /// `false`, so that nobody is told a change is in effect that is not yet.
    async fn send_invalidation(&self, request: &InvalidateRequest, what: &str) -> bool {
        let body = match serde_json::to_vec(request) {
            Ok(body) => body,
            Err(e) => {
                tracing::error!(error = %e, "the invalidation request is not serializable");
                return false;
            }
        };
        match self.post::<InvalidateResponse>(channel::CHANNEL_INVALIDATE_PATH, body).await {
            Ok(answer) => {
                tracing::debug!(
                    access_key = request.access_key.as_deref(),
                    uid = request.uid,
                    workers_retired = answer.workers_retired,
                    "the proxy was told about {what}"
                );
                true
            }
            Err(e) => {
                tracing::warn!(
                access_key = request.access_key.as_deref(),
                uid = request.uid,
                socket = %self.socket.display(),
                error = %format!("{e:#}"),
                "the proxy could not be told about {what}; it will notice when its cache \
                 expires"
                );
                false
            }
        }
    }
}

/// Drain the counts every `interval` and write what they are worth, for as long
/// as the process runs.
pub fn spawn_usage_poller(channel: Arc<ProxyChannel>, keys: Arc<dyn KeyStore>, interval: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            match channel.usage().await {
                Ok(report) => record(keys.as_ref(), &report).await,
                Err(e) => tracing::warn!(
                    error = %format!("{e:#}"),
                    "polling the proxy's usage counts failed"
                ),
            }
        }
    });
}

/// Write each key's `last_used_at`, leaving the ones written within the hour.
async fn record(keys: &dyn KeyStore, report: &UsageReport) {
    if report.dropped > 0 {
        tracing::warn!(
            dropped = report.dropped,
            "the proxy could not attribute some requests to a key: its usage table was full"
        );
    }
    let (mut written, mut left) = (0usize, 0usize);
    for used in &report.keys {
        match write_one(keys, used).await {
            Ok(true) => written += 1,
            Ok(false) => left += 1,
            Err(e) => tracing::warn!(
                access_key = %used.access_key,
                error = %format!("{e:#}"),
                "writing last_used_at failed"
            ),
        }
    }
    if !report.keys.is_empty() {
        tracing::debug!(keys = report.keys.len(), written, left, "usage counts polled");
    }
}

/// Whether this key's usage was written. `Ok(false)` covers a key deleted since
/// the proxy served it, one written within the hour, and one changed under us.
async fn write_one(keys: &dyn KeyStore, used: &KeyUsage) -> Result<bool> {
    let Some((key, version)) = keys.get(&used.access_key).await? else {
        return Ok(false);
    };
    if !due(key.last_used_at, used.last_used_at) {
        return Ok(false);
    }
    let updated = UserDoc { last_used_at: Some(used.last_used_at), ..key };
    // A rotation, or another poller, wrote first: that value stands, and the
    // next poll carries the next requests.
    keys.replace(&updated, version).await
}

/// Whether `polled` is worth a write beside `stored`: a first use, or an hour on
/// from the stored one.
fn due(stored: Option<i64>, polled: i64) -> bool {
    match stored {
        None => true,
        Some(stored) => polled.saturating_sub(stored) >= WRITE_INTERVAL_SECS,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet},
        sync::Mutex,
    };

    use s32p_directory::KeyKind;
    use s32p_support::browse_ctl::ErrorCode as CtlErrorCode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn key(access_key: &str, last_used_at: Option<i64>) -> UserDoc {
        UserDoc {
            access_key: access_key.to_string(),
            secret_key: "secret".to_string(),
            username: "alice".to_string(),
            uid: 1000,
            gid: 1000,
            kind: KeyKind::LongTerm,
            created_at: Some(1),
            rotated_at: None,
            last_used_at,
            scope: None,
            disabled_at: None,
        }
    }

    #[derive(Default)]
    struct Store {
        docs:      Mutex<HashMap<String, (UserDoc, u64)>>,
        conflicts: Mutex<HashSet<String>>,
    }

    impl Store {
        fn with(keys: Vec<UserDoc>) -> Self {
            let store = Self::default();
            for key in keys {
                store.docs.lock().unwrap().insert(key.access_key.clone(), (key, 1));
            }
            store
        }

        fn stored(&self, access_key: &str) -> Option<Option<i64>> {
            self.docs.lock().unwrap().get(access_key).map(|(key, _)| key.last_used_at)
        }
    }

    #[async_trait]
    impl KeyStore for Store {
        async fn all(&self) -> Result<Vec<UserDoc>> {
            unreachable!("the usage poller does not list the directory")
        }

        async fn keys_of(&self, _uid: u32) -> Result<Vec<UserDoc>> {
            unimplemented!("the poller looks keys up by access key")
        }

        async fn get(&self, access_key: &str) -> Result<Option<(UserDoc, u64)>> {
            Ok(self.docs.lock().unwrap().get(access_key).cloned())
        }

        async fn create(&self, _key: &UserDoc) -> Result<bool> {
            unimplemented!("the poller writes no new key")
        }

        async fn replace(&self, key: &UserDoc, _version: u64) -> Result<bool> {
            if self.conflicts.lock().unwrap().contains(&key.access_key) {
                return Ok(false);
            }
            self.docs.lock().unwrap().insert(key.access_key.clone(), (key.clone(), 2));
            Ok(true)
        }

        async fn delete_at(&self, _access_key: &str, _version: u64) -> Result<bool> {
            unimplemented!("the poller deletes nothing")
        }
    }

    fn used(access_key: &str, last_used_at: i64) -> KeyUsage {
        KeyUsage { access_key: access_key.to_string(), requests: 3, last_used_at }
    }

    /// A socket that answers one call as the proxy's channel would, and keeps
    /// the request it was sent.
    ///
    /// The two browse calls have no other coverage inside this service: what
    /// they send, and what they make of an answer, is otherwise only visible
    /// with a whole proxy running.
    struct FakeProxy {
        _dir:    tempfile::TempDir,
        socket:  PathBuf,
        request: Arc<Mutex<Vec<u8>>>,
    }

    impl FakeProxy {
        fn answering(status: &'static str, body: &'static str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("channel.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            let request = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&request);
            tokio::spawn(async move {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                // One read is enough for a request this small, and the answer
                // does not depend on having all of it.
                let n = conn.read(&mut buf).await.unwrap();
                seen.lock().unwrap().extend_from_slice(&buf[..n]);
                let answer = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length:                      {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                conn.write_all(answer.as_bytes()).await.unwrap();
                conn.flush().await.unwrap();
            });
            Self { _dir: dir, socket, request }
        }

        /// A socket that accepts and never answers, as a proxy still starting
        /// the person's worker looks from here.
        fn silent() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("channel.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            tokio::spawn(async move {
                let held = listener.accept().await.unwrap();
                // Kept open, unanswered, for as long as the test runs.
                std::future::pending::<()>().await;
                drop(held);
            });
            Self { _dir: dir, socket, request: Arc::new(Mutex::new(Vec::new())) }
        }

        fn channel(&self) -> ProxyChannel {
            ProxyChannel::new(&self.socket)
        }

        fn was_sent(&self) -> String {
            String::from_utf8_lossy(&self.request.lock().unwrap()).to_string()
        }
    }

    fn registration_stat() -> UidStatRequest {
        UidStatRequest {
            uid:     1000,
            root:    "scratch".to_string(),
            path:    "alice/runs".to_string(),
            purpose: channel::StatPurpose::Register,
        }
    }

    #[tokio::test]
    async fn a_registration_stat_asks_as_the_person_and_says_what_it_is_for() {
        let proxy = FakeProxy::answering(
            "200 OK",
            r#"{"data_path":"/mnt/scratch/alice/runs","dev":1,"ino":2,"uid":1000,"gid":1000,"owner":"alice","mode":493,"is_dir":true}"#,
        );
        let answer = Stat::stat(&proxy.channel(), registration_stat()).await.unwrap();

        // The path is the proxy's to compose, and the one a registration stores.
        assert_eq!(answer.data_path, "/mnt/scratch/alice/runs");
        assert_eq!((answer.stat.uid, answer.stat.is_dir), (1000, true));

        let sent = proxy.was_sent();
        assert!(sent.starts_with("POST /v1/browse/stat "), "{sent}");
        // Without the purpose the proxy would take it for a plain stat and not
        // require `browse_register` (phase 4.0).
        assert!(sent.contains(r#""purpose":"register""#), "{sent}");
        assert!(sent.contains(r#""uid":1000"#), "{sent}");
    }

    #[tokio::test]
    async fn a_refused_stat_carries_the_proxys_own_code() {
        let proxy = FakeProxy::answering(
            "403 Forbidden",
            r#"{"code":"no_register_grant","message":"that root is granted browse"}"#,
        );
        let failure = Stat::stat(&proxy.channel(), registration_stat()).await.unwrap_err();
        assert_eq!(failure.code(), Some(CtlErrorCode::NoRegisterGrant));
        // And it is one of this API's codes by the time a caller sees it.
        assert_eq!(crate::browse::failure_code(&failure), s32p_api::ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn an_answer_that_is_not_a_stat_is_not_the_callers_doing() {
        for (status, body) in [
            // The right status, the wrong shape.
            ("200 OK", r#"{"ino":2}"#),
            // A failure with no code at all.
            ("500 Internal Server Error", "<html>"),
        ] {
            let proxy = FakeProxy::answering(status, body);
            let failure = Stat::stat(&proxy.channel(), registration_stat()).await.unwrap_err();
            assert!(matches!(failure, BrowseFailure::Unreachable(_)), "{status}");
            assert_eq!(failure.code(), None);
        }

        // And a socket that is not there at all.
        let nowhere = ProxyChannel::new("/nonexistent/s32p-admind-test.sock");
        let failure = Stat::stat(&nowhere, registration_stat()).await.unwrap_err();
        assert!(matches!(failure, BrowseFailure::Unreachable(_)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stat_outwaits_a_worker_being_started() {
        // On a virtual clock: nothing here sleeps for real.
        let proxy = FakeProxy::silent();
        let channel = proxy.channel();
        let mut call = Box::pin(Stat::stat(&channel, registration_stat()));

        // Past the deadline the two in-memory calls use, a stat is still
        // waiting — the proxy may be starting this person's browse worker, and
        // giving up here is the defect 3.6b fixed.
        let waited = CALL_TIMEOUT + Duration::from_secs(5);
        assert!(tokio::time::timeout(waited, &mut call).await.is_err());

        // Past the proxy's own worst case, it gives up rather than hang.
        let failure = tokio::time::timeout(BROWSE_TIMEOUT, &mut call).await.unwrap().unwrap_err();
        assert!(matches!(failure, BrowseFailure::Unreachable(_)));
        assert_eq!(crate::browse::failure_code(&failure), s32p_api::ErrorCode::BrowseUnavailable);
    }

    #[test]
    fn a_browse_call_is_waited_for_longer_than_the_proxy_may_take() {
        // The defect this guards: at 10 seconds — the deadline the other two
        // calls use — a browse call whose worker still had to be started was
        // abandoned here while the proxy went on to answer it.
        assert!(
            BROWSE_TIMEOUT > channel::BROWSE_WORKER_WORST_CASE,
            "{BROWSE_TIMEOUT:?} must outlast the proxy's {:?}",
            channel::BROWSE_WORKER_WORST_CASE
        );
        assert!(CALL_TIMEOUT < BROWSE_TIMEOUT);
    }

    #[test]
    fn a_first_use_is_written_and_one_within_the_hour_is_not() {
        assert!(due(None, NOW));
        assert!(due(Some(NOW - 3600), NOW));
        assert!(due(Some(NOW - 7200), NOW));
        assert!(!due(Some(NOW - 600), NOW));
        assert!(!due(Some(NOW), NOW));
        // A count from before what is stored never moves it backwards.
        assert!(!due(Some(NOW), NOW - 600));
    }

    #[tokio::test]
    async fn the_counts_are_written_once_an_hour_and_a_deleted_or_changed_key_is_left() {
        let store = Store::with(vec![
            key("fresh", None),
            key("recent", Some(NOW - 600)),
            key("stale", Some(NOW - 7200)),
            key("raced", None),
        ]);
        store.conflicts.lock().unwrap().insert("raced".to_string());

        let report = UsageReport {
            keys:    vec![
                used("fresh", NOW),
                used("recent", NOW),
                used("stale", NOW),
                used("raced", NOW),
                used("deleted", NOW),
            ],
            dropped: 0,
        };
        record(&store, &report).await;

        assert_eq!(store.stored("fresh"), Some(Some(NOW)), "a first use is written");
        assert_eq!(store.stored("recent"), Some(Some(NOW - 600)), "written within the hour");
        assert_eq!(store.stored("stale"), Some(Some(NOW)), "an hour on, written again");
        assert_eq!(store.stored("raced"), Some(None), "a key changed under us is left");
        assert_eq!(store.stored("deleted"), None);
    }

    /// `Held` is the whole of the caching decision, and the part with
    /// consequences is what happens when the proxy is **down** — see
    /// [`FACTS_RETRY`]. It is tested here rather than through `CachedFacts`
    /// because the alternative is a test that waits half a minute.
    #[test]
    fn a_proxy_that_has_never_answered_is_asked_again_soon_but_not_at_once() {
        let never = Held::default();
        assert!(never.stale(), "nothing has been asked yet");

        let just_failed = Held { asked: Some(Instant::now()), known: None };
        assert!(
            !just_failed.stale(),
            "a failed attempt still counts: otherwise every share pays the call timeout again"
        );

        let failed_a_while_ago =
            Held { asked: Instant::now().checked_sub(FACTS_RETRY), known: None };
        assert!(failed_a_while_ago.stale(), "a deployment knowing nothing keeps trying");
    }

    #[test]
    fn a_known_answer_is_kept_far_longer_than_a_failure_is() {
        let facts = ProxyFacts {
            endpoint:               None,
            region:                 "us-east-1".into(),
            propagation_secs:       120,
            public_sharing_enabled: false,
        };
        let held = |ago: Duration| Held {
            asked: Instant::now().checked_sub(ago),
            known: Some(facts.clone()),
        };
        assert!(!held(FACTS_RETRY).stale(), "nothing here changes without a proxy restart");
        assert!(held(FACTS_REFRESH).stale(), "but a restart is picked up without one here");
    }
}
