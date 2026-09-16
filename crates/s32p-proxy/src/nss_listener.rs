//! Proxy-side NSS lookup listener.
//!
//! Binds a Linux abstract-namespace UDS at `@s32p-nss-<pid>` and answers a
//! tiny request/response protocol ([`s32p_support::nss_proto`]) that lets
//! workers resolve uid → username and gid → group name without needing
//! `/etc/passwd` or `/etc/group` in their Landlock allow list. The abstract
//! socket has no filesystem presence — the kernel frees the name automatically
//! when the listening fd is closed and there is no chown/chmod/cleanup
//! boilerplate.
//!
//! There is exactly one listener per proxy process; every worker connects
//! to it by name. The name is namespaced by the proxy's pid so multiple
//! proxy instances on the same host do not collide.
//!
//! `getpwuid_r`/`getgrgid_r` are dispatched via `tokio::task::spawn_blocking`
//! because SSSD-backed NSS can stall — keeping them off the listener's reactor
//! thread is essential.
//!
//! **One cache for every worker.** Each worker caches what it asked for
//! (`nss_client`), but workers are per uid — a data worker per person and key,
//! a browse worker per person — so each starts with nothing cached and a
//! listing of a directory holding one entry per account asks about every
//! account again. The cache here is what makes that cheap, and it is the only
//! one on hosts whose NSS has nothing caching underneath it.

use std::{
    os::{linux::net::SocketAddrExt, unix::net::SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use s32p_support::{
    name_cache::NameCache,
    nss_lookup,
    nss_proto::{self, NameKind},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    task::JoinHandle,
};

/// How long a name — or the knowledge that an id has none — is held. Accounts
/// come and go on a scale of days; five minutes bounds how long a listing shows
/// a name that has just changed.
pub const CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// At most this many `(kind, id)` pairs. Past it the answer still goes back,
/// uncached: the id space that reaches this listener is bounded by the accounts
/// on the host, and a cap keeps a pathological tree from growing the process.
pub const CACHE_CAPACITY: usize = 50_000;

/// The blocking lookup, as a field so a test can count its calls and answer
/// without touching the host's NSS.
type Lookup = fn(NameKind, u32) -> Option<String>;

/// Synchronous startup half: reserves the abstract socket name with the
/// kernel and returns the `std::os::unix::net::UnixListener` plus the
/// `@`-prefixed env value workers will receive. Safe to call before the
/// tokio runtime exists (Pingora's `Server::bootstrap()` runs before its
/// runtime is up). The accept loop is started later by [`start_accept_loop`]
/// from inside the runtime.
pub fn bind() -> Result<(std::os::unix::net::UnixListener, String)> {
    let abstract_name = format!("s32p-nss-{}", std::process::id());
    let env_value = format!("{}{}", nss_proto::ABSTRACT_PREFIX, abstract_name);

    let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())
        .context("build abstract SocketAddr for nss listener")?;
    let std_listener = std::os::unix::net::UnixListener::bind_addr(&addr)
        .with_context(|| format!("bind abstract nss socket {env_value:?}"))?;
    std_listener
        .set_nonblocking(true)
        .context("set abstract nss listener non-blocking")?;
    tracing::info!(socket = %env_value, "nss-proxy listener bound (accept loop pending)");
    Ok((std_listener, env_value))
}

/// Handle to the running listener task. Dropping aborts the accept loop and
/// the cache sweeper; no filesystem cleanup is needed for an abstract socket.
pub struct NssListenerHandle {
    accept_task: JoinHandle<()>,
    sweeper:     JoinHandle<()>,
}

impl Drop for NssListenerHandle {
    fn drop(&mut self) {
        self.accept_task.abort();
        self.sweeper.abort();
    }
}

/// Tokio-runtime half: wrap the pre-bound listener and spawn the accept
/// loop plus the cache sweeper. Must be called from inside a tokio runtime
/// (same constraint as the replay-cache sweeper).
pub fn start_accept_loop(
    std_listener: std::os::unix::net::UnixListener,
) -> Result<NssListenerHandle> {
    start_with_lookup(std_listener, nss_lookup::lookup_name_blocking)
}

fn start_with_lookup(
    std_listener: std::os::unix::net::UnixListener,
    lookup: Lookup,
) -> Result<NssListenerHandle> {
    let listener =
        UnixListener::from_std(std_listener).context("wrap std UnixListener into tokio")?;
    let cache = Arc::new(NameCache::new(CACHE_CAPACITY));
    let accept_task = tokio::spawn(accept_loop(listener, Arc::clone(&cache), lookup));
    // Half the TTL, as the gateway's own cache is swept: an expired entry is
    // held for at most one half-window before its memory comes back.
    let sweeper = tokio::spawn(async move {
        let mut tick = tokio::time::interval(CACHE_TTL / 2);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let stats = cache.sweep();
            tracing::debug!(
                before = stats.before,
                after = stats.after,
                removed = stats.removed,
                elapsed_us = stats.elapsed.as_micros() as u64,
                "nss-proxy cache sweep"
            );
        }
    });
    Ok(NssListenerHandle { accept_task, sweeper })
}

async fn accept_loop(listener: UnixListener, cache: Arc<NameCache>, lookup: Lookup) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                tokio::spawn(serve_connection(stream, Arc::clone(&cache), lookup));
            }
            Err(e) => {
                tracing::warn!(error = %e, "nss-proxy accept error; continuing");
                // Backoff briefly so a persistent error doesn't spin.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn serve_connection(
    mut stream: tokio::net::UnixStream,
    cache: Arc<NameCache>,
    lookup: Lookup,
) {
    let mut req_buf = [0u8; nss_proto::REQUEST_LEN];
    loop {
        // EOF on the worker side ends the connection cleanly; any other read
        // error is logged at debug since it's almost always "worker exited".
        if let Err(e) = stream.read_exact(&mut req_buf).await {
            if e.kind() != std::io::ErrorKind::UnexpectedEof {
                tracing::debug!(error = %e, "nss-proxy connection read error");
            }
            return;
        }
        let (kind, id) = nss_proto::decode_request(req_buf);

        let name = match cache.get(kind, id) {
            Some(hit) => hit,
            None => {
                let looked_up = match tokio::task::spawn_blocking(move || lookup(kind, id)).await {
                    Ok(opt) => opt,
                    Err(e) => {
                        tracing::warn!(
                            kind = kind.label(),
                            id,
                            error = %e,
                            "nss-proxy blocking lookup join error"
                        );
                        // Not cached: a panicked or cancelled task says
                        // nothing about whether the id has a name.
                        let _ = stream.write_all(&[0u8]).await;
                        continue;
                    }
                };
                cache.insert(kind, id, looked_up.clone(), CACHE_TTL);
                looked_up
            }
        };

        let bytes = match nss_proto::encode_response(name.as_deref()) {
            Ok(b) => b,
            Err(_) => {
                // Name overflowed 255 bytes — fall through as unknown.
                tracing::warn!(
                    kind = kind.label(),
                    id,
                    "nss-proxy name exceeds wire limit; returning miss"
                );
                vec![0]
            }
        };
        if let Err(e) = stream.write_all(&bytes).await {
            tracing::debug!(error = %e, "nss-proxy connection write error");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::UnixStream;

    use super::*;

    /// Counted per `(kind, id)` so a test can prove the cache answered.
    static USER_CALLS: AtomicUsize = AtomicUsize::new(0);
    static GROUP_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn counting_lookup(kind: NameKind, id: u32) -> Option<String> {
        match kind {
            NameKind::User => {
                USER_CALLS.fetch_add(1, Ordering::SeqCst);
                (id == 1000).then(|| "alice".to_string())
            }
            NameKind::Group => {
                GROUP_CALLS.fetch_add(1, Ordering::SeqCst);
                (id == 2000).then(|| "physics".to_string())
            }
        }
    }

    async fn ask(stream: &mut UnixStream, kind: NameKind, id: u32) -> Option<String> {
        let req = nss_proto::encode_request(kind, id).expect("an askable id");
        stream.write_all(&req).await.unwrap();
        let mut len = [0u8; 1];
        stream.read_exact(&mut len).await.unwrap();
        if len[0] == 0 {
            return None;
        }
        let mut name = vec![0u8; len[0] as usize];
        stream.read_exact(&mut name).await.unwrap();
        Some(String::from_utf8(name).unwrap())
    }

    #[tokio::test]
    async fn both_tables_are_answered_and_asked_about_once() {
        USER_CALLS.store(0, Ordering::SeqCst);
        GROUP_CALLS.store(0, Ordering::SeqCst);

        let (listener, env_value) = bind().expect("bind the abstract socket");
        let _handle = start_with_lookup(listener, counting_lookup).expect("start the loop");

        let name = env_value.strip_prefix('@').unwrap();
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let std_stream = std::os::unix::net::UnixStream::connect_addr(&addr).unwrap();
        std_stream.set_nonblocking(true).unwrap();
        let mut stream = UnixStream::from_std(std_stream).unwrap();

        assert_eq!(ask(&mut stream, NameKind::User, 1000).await.as_deref(), Some("alice"));
        assert_eq!(ask(&mut stream, NameKind::Group, 2000).await.as_deref(), Some("physics"));
        // The same number in the other table is a different question.
        assert_eq!(ask(&mut stream, NameKind::User, 2000).await, None);
        assert_eq!(ask(&mut stream, NameKind::Group, 1000).await, None);

        // Repeats, including the two misses, come from the cache.
        for _ in 0..3 {
            assert_eq!(ask(&mut stream, NameKind::User, 1000).await.as_deref(), Some("alice"));
            assert_eq!(ask(&mut stream, NameKind::Group, 2000).await.as_deref(), Some("physics"));
            assert_eq!(ask(&mut stream, NameKind::User, 2000).await, None);
            assert_eq!(ask(&mut stream, NameKind::Group, 1000).await, None);
        }

        assert_eq!(USER_CALLS.load(Ordering::SeqCst), 2, "one lookup per uid asked about");
        assert_eq!(GROUP_CALLS.load(Ordering::SeqCst), 2, "one lookup per gid asked about");
    }
}
