//! One worker per key, started once however many callers ask for it together.
//! Shared by the data workers ([`crate::worker_manager`]) and the browse
//! workers ([`crate::browse_workers`]).
//!
//! The first caller that finds no usable worker starts one; the others wait for
//! it. Three rules keep that true when callers race or go away:
//!
//! - **The start runs in its own task.** A caller dropped mid-start, as hyper
//!   drops a request whose client hung up, cannot leave the slot `Starting` for
//!   good, and a start that panics releases the slot as well.
//! - **A waiter registers for the wake-up before it lets the lock go.**
//!   `Notify::notify_waiters` wakes only the futures that exist when it is
//!   called, so a start finishing in between would otherwise wake nobody.
//! - **A slot leaves the map only under its own lock and once `Stopped`, and a
//!   start begins only in a slot the map still holds.** So every running worker
//!   can be found by its key, by the sweeper and the reconciler included, and no
//!   worker runs in a slot nobody can reach.

use std::{fmt, hash::Hash, sync::Arc};

use dashmap::DashMap;
use tokio::sync::{Mutex, Notify};

/// A worker a slot can hold.
pub(crate) trait SlotWorker: Send + Sync + 'static {
    fn is_alive(&self) -> impl Future<Output = bool> + Send;
}

/// The start panicked. The slot is released all the same.
#[derive(Debug)]
pub(crate) struct StartPanicked;

impl fmt::Display for StartPanicked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the worker start panicked")
    }
}

impl std::error::Error for StartPanicked {}

pub(crate) struct WorkerSlots<K, W> {
    map: DashMap<K, Arc<Slot<W>>>,
}

struct Slot<W> {
    state:  Mutex<State<W>>,
    notify: Notify,
}

enum State<W> {
    Stopped,
    Starting,
    Running(Arc<W>),
}

impl<K, W> WorkerSlots<K, W>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    W: SlotWorker,
{
    pub(crate) fn new() -> Self {
        Self { map: DashMap::new() }
    }

    /// The worker for `key`: the running one when `accept` takes it and it is
    /// alive, or else the one `start` makes. Concurrent callers share one start.
    ///
    /// `start` is handed the worker it replaces, one that exited or that
    /// `accept` refused, to stop first. It runs to the end even when this call
    /// is dropped.
    pub(crate) async fn ensure<E, F, Fut>(
        &self,
        key: &K,
        accept: impl Fn(&W) -> bool,
        start: F,
    ) -> Result<Arc<W>, E>
    where
        E: From<StartPanicked> + Send + 'static,
        F: FnOnce(Option<Arc<W>>) -> Fut,
        Fut: Future<Output = Result<Arc<W>, E>> + Send + 'static,
    {
        loop {
            let slot = self.slot(key);
            let mut state = slot.state.lock().await;
            let replaced = match &*state {
                State::Starting => {
                    let notified = slot.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    drop(state);
                    notified.await;
                    continue;
                }
                State::Stopped => None,
                State::Running(w) => {
                    if accept(w) && w.is_alive().await {
                        return Ok(Arc::clone(w));
                    }
                    Some(Arc::clone(w))
                }
            };
            // Stopped and taken out of the map since it was looked up.
            if !self.holds(key, &slot) {
                continue;
            }
            *state = State::Starting;
            drop(state);

            let started = start(replaced);
            let finish = tokio::spawn(async move {
                let started =
                    tokio::spawn(started).await.unwrap_or_else(|_| Err(E::from(StartPanicked)));
                *slot.state.lock().await = match &started {
                    Ok(w) => State::Running(Arc::clone(w)),
                    Err(_) => State::Stopped,
                };
                slot.notify.notify_waiters();
                started
            });
            return finish.await.unwrap_or_else(|_| Err(E::from(StartPanicked)));
        }
    }

    /// The running worker for `key`, alive or not.
    pub(crate) async fn running(&self, key: &K) -> Option<Arc<W>> {
        let slot = self.map.get(key).map(|s| Arc::clone(s.value()))?;
        let state = slot.state.lock().await;
        match &*state {
            State::Running(w) => Some(Arc::clone(w)),
            _ => None,
        }
    }

    /// Every running worker, with its key.
    pub(crate) async fn all_running(&self) -> Vec<(K, Arc<W>)> {
        let mut running = Vec::new();
        for (key, slot) in self.snapshot() {
            let state = slot.state.lock().await;
            if let State::Running(w) = &*state {
                running.push((key, Arc::clone(w)));
            }
        }
        running
    }

    /// Stop `worker` if it is still `key`'s running worker and `still` holds
    /// for it, both checked under the slot's lock: the slot becomes `Stopped`
    /// and leaves the map. Whether it was stopped; the caller terminates it.
    pub(crate) async fn stop_if(
        &self,
        key: &K,
        worker: &Arc<W>,
        still: impl FnOnce(&W) -> bool,
    ) -> bool {
        let Some(slot) = self.map.get(key).map(|s| Arc::clone(s.value())) else {
            return false;
        };
        let mut state = slot.state.lock().await;
        let current = matches!(&*state, State::Running(w) if Arc::ptr_eq(w, worker));
        if !current || !still(worker) {
            return false;
        }
        *state = State::Stopped;
        self.map.remove_if(key, |_, s| Arc::ptr_eq(s, &slot));
        true
    }

    /// Stop every running worker and take the stopped slots out of the map. A
    /// start in progress is left to finish. The caller terminates what is
    /// returned.
    pub(crate) async fn stop_all(&self) -> Vec<(K, Arc<W>)> {
        let mut stopped = Vec::new();
        for (key, slot) in self.snapshot() {
            let mut state = slot.state.lock().await;
            if matches!(&*state, State::Starting) {
                continue;
            }
            if let State::Running(w) = std::mem::replace(&mut *state, State::Stopped) {
                stopped.push((key.clone(), w));
            }
            self.map.remove_if(&key, |_, s| Arc::ptr_eq(s, &slot));
        }
        stopped
    }

    fn slot(&self, key: &K) -> Arc<Slot<W>> {
        let slot = self.map.entry(key.clone()).or_insert_with(|| {
            Arc::new(Slot { state: Mutex::new(State::Stopped), notify: Notify::new() })
        });
        Arc::clone(slot.value())
    }

    fn holds(&self, key: &K, slot: &Arc<Slot<W>>) -> bool {
        self.map.get(key).is_some_and(|s| Arc::ptr_eq(s.value(), slot))
    }

    /// The slots, so no map guard is held across an await.
    fn snapshot(&self) -> Vec<(K, Arc<Slot<W>>)> {
        self.map.iter().map(|e| (e.key().clone(), Arc::clone(e.value()))).collect()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };

    use tokio::time::{sleep, timeout};

    use super::*;

    #[derive(Debug)]
    struct Fake {
        id:    usize,
        alive: AtomicBool,
    }

    impl SlotWorker for Fake {
        fn is_alive(&self) -> impl Future<Output = bool> + Send {
            let alive = self.alive.load(Ordering::SeqCst);
            async move { alive }
        }
    }

    #[derive(Debug, PartialEq)]
    enum Failed {
        Panicked,
        Refused,
    }

    impl From<StartPanicked> for Failed {
        fn from(_: StartPanicked) -> Self {
            Failed::Panicked
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A start that takes `delay` and makes worker number `starts`.
    async fn worker(starts: Arc<AtomicUsize>, delay: Duration) -> Result<Arc<Fake>, Failed> {
        let id = starts.fetch_add(1, Ordering::SeqCst) + 1;
        sleep(delay).await;
        Ok(Arc::new(Fake { id, alive: AtomicBool::new(true) }))
    }

    async fn panicking() -> Result<Arc<Fake>, Failed> {
        panic!("a start that panics, on purpose")
    }

    #[tokio::test]
    async fn a_caller_dropped_mid_start_leaves_the_start_to_finish() {
        let slots = WorkerSlots::<u32, Fake>::new();
        let starts = Arc::new(AtomicUsize::new(0));

        let dropped =
            timeout(ms(20), slots.ensure(&1, |_| true, |_| worker(Arc::clone(&starts), ms(200))));
        assert!(dropped.await.is_err());
        let next =
            timeout(ms(2000), slots.ensure(&1, |_| true, |_| worker(Arc::clone(&starts), ms(0))))
                .await
                .expect("the next caller waits for the start, not forever")
                .unwrap();
        assert_eq!((next.id, starts.load(Ordering::SeqCst)), (1, 1));
    }

    #[tokio::test]
    async fn a_start_that_panics_or_fails_releases_the_slot() {
        let slots = WorkerSlots::<u32, Fake>::new();
        let starts = Arc::new(AtomicUsize::new(0));

        assert_eq!(
            slots.ensure(&1, |_| true, |_| panicking()).await.unwrap_err(),
            Failed::Panicked
        );
        timeout(ms(2000), slots.ensure(&1, |_| true, |_| async { Err(Failed::Refused) }))
            .await
            .expect("a panicked start leaves the slot starting")
            .unwrap_err();
        assert_eq!(
            slots
                .ensure(&1, |_| true, |_| async { Err(Failed::Refused) })
                .await
                .unwrap_err(),
            Failed::Refused
        );
        let w = slots
            .ensure(&1, |_| true, |_| worker(Arc::clone(&starts), ms(0)))
            .await
            .unwrap();
        assert_eq!(w.id, 1);
    }

    #[tokio::test]
    async fn a_dead_or_refused_worker_is_replaced_and_handed_to_the_start() {
        let slots = WorkerSlots::<u32, Fake>::new();
        let starts = Arc::new(AtomicUsize::new(0));
        let first = slots
            .ensure(&1, |_| true, |_| worker(Arc::clone(&starts), ms(0)))
            .await
            .unwrap();

        first.alive.store(false, Ordering::SeqCst);
        let mut replaced = None;
        let second = slots
            .ensure(
                &1,
                |_| true,
                |old| {
                    replaced = old.map(|w| w.id);
                    worker(Arc::clone(&starts), ms(0))
                },
            )
            .await
            .unwrap();
        assert_eq!((second.id, replaced.take()), (2, Some(1)));

        let third = slots
            .ensure(
                &1,
                |w| w.id != 2,
                |old| {
                    replaced = old.map(|w| w.id);
                    worker(Arc::clone(&starts), ms(0))
                },
            )
            .await
            .unwrap();
        assert_eq!((third.id, replaced.take()), (3, Some(2)));
        let again = slots
            .ensure(&1, |_| true, |_| worker(Arc::clone(&starts), ms(0)))
            .await
            .unwrap();
        assert_eq!(again.id, 3);
    }

    #[tokio::test]
    async fn stopping_takes_only_the_current_worker_and_frees_its_key() {
        let slots = WorkerSlots::<u32, Fake>::new();
        let starts = Arc::new(AtomicUsize::new(0));
        let first = slots
            .ensure(&1, |_| true, |_| worker(Arc::clone(&starts), ms(0)))
            .await
            .unwrap();

        assert!(!slots.stop_if(&1, &first, |_| false).await, "refused by the check under the lock");
        assert_eq!(slots.running(&1).await.map(|w| w.id), Some(1));
        assert!(slots.stop_if(&1, &first, |_| true).await);
        assert!(slots.running(&1).await.is_none() && slots.is_empty());
        assert!(!slots.stop_if(&1, &first, |_| true).await, "already stopped");

        let second = slots
            .ensure(&1, |_| true, |_| worker(Arc::clone(&starts), ms(0)))
            .await
            .unwrap();
        assert!(!slots.stop_if(&1, &first, |_| true).await, "a stale worker stops nothing");
        assert_eq!(slots.running(&1).await.map(|w| w.id), Some(second.id));

        slots
            .ensure(&2, |_| true, |_| worker(Arc::clone(&starts), ms(0)))
            .await
            .unwrap();
        let mut stopped: Vec<u32> = slots.stop_all().await.into_iter().map(|(k, _)| k).collect();
        stopped.sort_unstable();
        assert_eq!(stopped, [1, 2]);
        assert!(slots.all_running().await.is_empty() && slots.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_share_one_start_and_none_misses_its_end() {
        let slots = Arc::new(WorkerSlots::<u32, Fake>::new());
        for key in 0..300u32 {
            let starts = Arc::new(AtomicUsize::new(0));
            let callers: Vec<_> = (0..8)
                .map(|_| {
                    let (slots, starts) = (Arc::clone(&slots), Arc::clone(&starts));
                    tokio::spawn(async move {
                        slots.ensure(&key, |_| true, |_| worker(starts, ms(0))).await.map(|w| w.id)
                    })
                })
                .collect();
            for caller in callers {
                let id = timeout(ms(5000), caller)
                    .await
                    .expect("a caller missed the end of the start")
                    .unwrap()
                    .unwrap();
                assert_eq!(id, 1);
            }
            assert_eq!(starts.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_worker_started_while_another_is_stopped_stays_within_reach() {
        let slots = Arc::new(WorkerSlots::<u32, Fake>::new());
        let starts = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));

        let stopper = {
            let (slots, stopped, done) =
                (Arc::clone(&slots), Arc::clone(&stopped), Arc::clone(&done));
            tokio::spawn(async move {
                while !done.load(Ordering::SeqCst) {
                    for (key, w) in slots.all_running().await {
                        if slots.stop_if(&key, &w, |_| true).await {
                            w.alive.store(false, Ordering::SeqCst);
                            stopped.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    tokio::task::yield_now().await;
                }
            })
        };
        let callers: Vec<_> = (0..4)
            .map(|_| {
                let (slots, starts) = (Arc::clone(&slots), Arc::clone(&starts));
                tokio::spawn(async move {
                    for _ in 0..500 {
                        let starts = Arc::clone(&starts);
                        slots.ensure(&0, |_| true, |_| worker(starts, ms(0))).await.unwrap();
                    }
                })
            })
            .collect();
        for caller in callers {
            timeout(ms(30_000), caller)
                .await
                .expect("a caller never got its worker")
                .unwrap();
        }
        done.store(true, Ordering::SeqCst);
        stopper.await.unwrap();

        // A worker started in a slot already out of the map would be neither
        // running nor ever stopped.
        let running = slots.all_running().await.len();
        assert_eq!(starts.load(Ordering::SeqCst), stopped.load(Ordering::SeqCst) + running);
    }
}
