//! What `admind` asks of the proxy, over the proxy's own Unix socket.
//!
//! Three calls, `admind`'s side of [`s32p_support::channel`]:
//!
//! - [`Browse::list`] has the person's own browse worker read one directory
//!   level, for `GET /v1/browse`. Unlike the two below it is **not** best
//!   effort: a person is waiting for it, so its refusal is the request's
//!   ([`BrowseFailure`]) — and it is the one call that may have to wait for a
//!   worker to be started, hence its own, longer deadline
//!   ([`BROWSE_TIMEOUT`]).
//! - After every credential write, [`Invalidate::invalidate`] tells the proxy to
//!   forget that key, so a rotated secret works at once rather than after the
//!   proxy's cache TTL, and a worker still holding the old one is retired. It is
//!   **best effort**: the key is already stored, so a proxy that cannot be
//!   reached costs freshness and not the change. It is logged at warn and the
//!   caller's request still succeeds.
//! - [`spawn_usage_poller`] drains the proxy's per-key counts and writes
//!   `last_used_at`, at most once per key per hour. The throttle compares the
//!   polled time with the value the document already holds rather than
//!   remembering what it wrote, so a restart does not rewrite every active key.
//!   A count that is not worth a write is dropped: this is usage, not
//!   accounting.

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use s32p_directory::UserDoc;
use s32p_support::{
    browse_ctl::{CtlError, ErrorCode as CtlErrorCode, ListResponse},
    channel::{self, InvalidateRequest, InvalidateResponse, KeyUsage, UidListRequest, UsageReport},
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

#[async_trait]
impl Browse for ProxyChannel {
    async fn list(&self, request: UidListRequest) -> Result<ListResponse, BrowseFailure> {
        let uid = request.uid;
        let body = serde_json::to_vec(&request)
            .map_err(|e| BrowseFailure::Unreachable(anyhow!("serialising the request: {e}")))?;
        let (status, bytes) = self
            .exchange(channel::CHANNEL_LIST_PATH, body, BROWSE_TIMEOUT)
            .await
            .map_err(BrowseFailure::Unreachable)?;
        if status.is_success() {
            return serde_json::from_slice(&bytes).map_err(|e| {
                BrowseFailure::Unreachable(anyhow!("the proxy's answer is not a listing: {e}"))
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
impl Invalidate for ProxyChannel {
    async fn invalidate(&self, access_key: &str) {
        let request = InvalidateRequest { access_key: access_key.to_string() };
        let body = match serde_json::to_vec(&request) {
            Ok(body) => body,
            Err(e) => {
                tracing::error!(error = %e, "the invalidation request is not serializable");
                return;
            }
        };
        match self.post::<InvalidateResponse>(channel::CHANNEL_INVALIDATE_PATH, body).await {
            Ok(answer) => tracing::debug!(
                access_key,
                workers_retired = answer.workers_retired,
                "the proxy forgot the key"
            ),
            Err(e) => tracing::warn!(
                access_key,
                socket = %self.socket.display(),
                error = %format!("{e:#}"),
                "the proxy could not be told about a credential change; it will notice when its \
                 cache expires"
            ),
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

        async fn delete(&self, _access_key: &str) -> Result<()> {
            unimplemented!("the poller deletes nothing")
        }
    }

    fn used(access_key: &str, last_used_at: i64) -> KeyUsage {
        KeyUsage { access_key: access_key.to_string(), requests: 3, last_used_at }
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
}
