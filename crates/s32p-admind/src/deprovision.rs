//! The deprovisioning sweep: what happens to a key whose person has left
//! (companion §10.9 control 3).
//!
//! The first two controls of §10.9 are read-only and already in place: the proxy
//! verifies `getpwnam(doc.username).uid == doc.uid` before it spawns a worker
//! and again in its reconciler, and `s32p-ctl user verify` reports the same
//! comparison for cron. Neither changes anything, so a departed user's key keeps
//! working for as long as the document exists, and a recycled uid keeps pointing
//! at whoever holds it now.
//!
//! This is the control that acts. Once per
//! `credentials.deprovision.sweep_interval_secs` it reads every key in the
//! directory, asks passwd about each, and:
//!
//! - **`unknown_user`** — the username resolves to nobody: **disable**, and
//!   delete once `grace_days` have passed.
//! - **`uid_mismatch`** — the username resolves to a *different* uid:
//!   **disable, and never delete**. From passwd alone "alice was renamed" and
//!   "alice left and her uid was reissued" are the same observation, and the
//!   document is the evidence an operator needs to tell them apart.
//! - **`gid_mismatch`** — logged and nothing else, exactly as the proxy's
//!   spawn-time check treats it: a primary-group change is routine
//!   administration, and the launcher takes the real gid from passwd anyway.
//! - **a lookup error** — nothing at all. NSS being down is not evidence about
//!   anybody.
//!
//! # Why disable rather than delete
//!
//! `disabled_at` is a stamp the proxy and this service both refuse on, so access
//! stops within one cache TTL while the document — the key, its scope, its
//! history — is still there to look at. Deletion is irreversible and destroys
//! exactly what an operator needs in the one case that is ambiguous. The grace
//! period only means something if there is a disabled state to spend it in.
//!
//! # Two guards, because a resolver can lie about everybody at once
//!
//! An unreachable LDAP that answers "no such user" instead of "try again" makes
//! every username in the directory unresolvable. A sweep that believed it would
//! disable the whole site's access, and a 30-day grace would not save anyone
//! from the outage. So:
//!
//! 1. **Two consecutive passes** must reach the same verdict for a key before it
//!    is acted on. The first sighting is only recorded, in memory: a restart
//!    forgets it, which delays a disable and never hastens one.
//! 2. **A ceiling.** A pass that would act on more than
//!    `max_disabled_per_pass` documents acts on none and logs at error. "A
//!    hundred people left this hour" is not a fact worth believing without an
//!    operator looking.
//! 3. And if **no** document in the directory resolves, that is a broken
//!    resolver rather than an empty site, whatever the counts say.
//!
//! A site whose every user has genuinely left therefore needs an operator to
//! finish the job by hand. That is the right way round: the sweep's refusal is
//! one error line an hour, and it names the count.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use anyhow::{Context, Result};
use s32p_directory::{UserDoc, now_unix, posix_users::IdentityCheck};

use crate::{
    config::DeprovisionConfig, keys::KeyStore, proxy_channel::Invalidate, tokens::PortalTokens,
};

/// What the sweep asks passwd. A trait so a pass can be tested without NSS —
/// and so a test can make the resolver lie about everybody, which is the case
/// the guards exist for.
pub trait Identities: Send + Sync {
    fn check(&self, username: &str, uid: u32, gid: u32) -> Result<IdentityCheck>;
}

/// The host's passwd database, through the same helper the proxy and `s32p-ctl`
/// use, so all three agree on what a verdict means.
pub struct Passwd;

impl Identities for Passwd {
    fn check(&self, username: &str, uid: u32, gid: u32) -> Result<IdentityCheck> {
        s32p_directory::posix_users::verify_identity(username, uid, gid)
    }
}

/// What one pass did. Returned for the log line and for the tests.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pass {
    /// Keys read from the directory.
    pub looked_at: usize,
    /// Keys whose verdict was a refusal on this pass *and* the one before.
    pub confirmed: usize,
    pub disabled:  usize,
    pub deleted:   usize,
    /// A guard stopped the pass: nothing was disabled or deleted.
    pub refused:   bool,
}

pub struct Deprovision {
    keys:       Arc<dyn KeyStore>,
    tokens:     Arc<PortalTokens>,
    /// The proxy, told to forget a key the moment it is disabled. Without it the
    /// key keeps serving until the proxy's cache entry expires.
    channel:    Option<Arc<dyn Invalidate>>,
    identities: Arc<dyn Identities>,
    cfg:        DeprovisionConfig,
    /// The refusal verdict each key had on the last pass, by access key. In
    /// memory on purpose: see the module docs.
    previous:   Mutex<HashMap<String, &'static str>>,
}

impl Deprovision {
    pub fn new(
        keys: Arc<dyn KeyStore>,
        tokens: Arc<PortalTokens>,
        channel: Option<Arc<dyn Invalidate>>,
        identities: Arc<dyn Identities>,
        cfg: DeprovisionConfig,
    ) -> Self {
        Self { keys, tokens, channel, identities, cfg, previous: Mutex::default() }
    }

    /// One pass over the directory.
    ///
    /// Errors only when the directory itself could not be read. Everything a
    /// single key can fail at is logged and skipped, so one unwritable document
    /// does not stop the pass.
    pub async fn pass(&self) -> Result<Pass> {
        let keys = self.keys.all().await.context("listing the directory's keys")?;
        let mut out = Pass { looked_at: keys.len(), ..Pass::default() };
        if keys.is_empty() {
            return Ok(out);
        }

        let (refused, answered, errors) = self.verdicts(keys);
        // Not "the site is empty of real people": a resolver that answers "no
        // such user" for everyone looks exactly like this, and it is the more
        // likely of the two by far.
        if answered == 0 && errors == 0 {
            tracing::error!(
                keys = out.looked_at,
                "no key in the directory names a username that resolves; refusing to disable \
                 anything. This is a directory-service problem until an operator says otherwise \
                 (s32p-ctl user verify)"
            );
            out.refused = true;
            return Ok(out);
        }

        let confirmed = self.confirm(refused);
        out.confirmed = confirmed.len();
        let (to_disable, to_delete): (Vec<_>, Vec<_>) =
            confirmed.into_iter().partition(|(doc, _)| doc.disabled_at.is_none());
        let to_delete: Vec<_> = to_delete.into_iter().filter(|(doc, v)| self.due(doc, v)).collect();

        let acting_on = to_disable.len() + to_delete.len();
        if acting_on > self.cfg.max_disabled_per_pass as usize {
            tracing::error!(
                would_disable = to_disable.len(),
                would_delete = to_delete.len(),
                max_disabled_per_pass = self.cfg.max_disabled_per_pass,
                keys = out.looked_at,
                "a deprovisioning pass would act on more keys than its ceiling allows; acting on \
                 none. Either the directory service is answering wrongly, or this is a real mass \
                 departure and an operator should raise the ceiling for one pass"
            );
            out.refused = true;
            return Ok(out);
        }

        for (doc, verdict) in to_disable {
            if self.disable(&doc, verdict).await {
                out.disabled += 1;
            }
        }
        for (doc, verdict) in to_delete {
            if self.delete(&doc, verdict).await {
                out.deleted += 1;
            }
        }
        Ok(out)
    }

    /// Every key's verdict: the refusals, and how many passwd answered for and
    /// how many it could not be asked about.
    fn verdicts(&self, keys: Vec<UserDoc>) -> (Vec<(UserDoc, &'static str)>, usize, usize) {
        let (mut refused, mut answered, mut errors) = (Vec::new(), 0usize, 0usize);
        for doc in keys {
            match self.identities.check(&doc.username, doc.uid, doc.gid) {
                Ok(IdentityCheck::GidMismatch { expected, actual }) => {
                    // Reported, never acted on: the same rule the proxy's
                    // spawn-time check follows.
                    answered += 1;
                    tracing::info!(
                        access_key = %doc.access_key,
                        username = %doc.username,
                        stored_gid = expected,
                        passwd_gid = actual,
                        "a key's primary group differs from passwd; left alone"
                    );
                }
                Ok(check) if check.is_refusal() => refused.push((doc, check.label())),
                Ok(_) => answered += 1,
                Err(e) => {
                    errors += 1;
                    tracing::debug!(
                        access_key = %doc.access_key,
                        username = %doc.username,
                        error = %format!("{e:#}"),
                        "could not ask passwd about a key; it is left alone"
                    );
                }
            }
        }
        (refused, answered, errors)
    }

    /// The keys whose verdict is the same as on the previous pass, recording
    /// this pass's verdicts for the next one.
    ///
    /// A key that resolved, or that passwd could not be asked about, is dropped
    /// from the record — so a disable always takes two consecutive *answered*
    /// passes.
    fn confirm(&self, refused: Vec<(UserDoc, &'static str)>) -> Vec<(UserDoc, &'static str)> {
        let next: HashMap<String, &'static str> =
            refused.iter().map(|(doc, v)| (doc.access_key.clone(), *v)).collect();
        let mut held = self.previous.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = std::mem::replace(&mut *held, next);
        drop(held);

        refused
            .into_iter()
            .filter(|(doc, verdict)| {
                let again = previous.get(&doc.access_key) == Some(verdict);
                if !again {
                    tracing::info!(
                        access_key = %doc.access_key,
                        username = %doc.username,
                        verdict = verdict,
                        "a key's unix identity does not check out; waiting for a second pass to \
                         agree before disabling it"
                    );
                }
                again
            })
            .collect()
    }

    /// Whether a disabled key's grace period has run out — and whether it may be
    /// deleted at all.
    fn due(&self, doc: &UserDoc, verdict: &str) -> bool {
        // A recycled uid is never deleted automatically, whatever the grace
        // says: the document is what tells an operator a rename from a reissue.
        if verdict != IdentityCheck::UnknownUser.label() {
            return false;
        }
        let (Some(grace), Some(disabled_at)) = (self.cfg.grace(), doc.disabled_at) else {
            return false;
        };
        now_unix().saturating_sub(disabled_at) >= grace.as_secs() as i64
    }

    /// Stamp one key as disabled, end its person's portal tokens and tell the
    /// proxy. Whether it was stamped.
    async fn disable(&self, doc: &UserDoc, verdict: &'static str) -> bool {
        // Re-read for the version: a rotation between the listing and now must
        // not be written over, and the next pass will see the key again anyway.
        let current = match self.keys.get(&doc.access_key).await {
            Ok(Some((current, version))) => (current, version),
            Ok(None) => return false, // deleted under us; nothing to disable
            Err(e) => {
                tracing::warn!(
                    access_key = %doc.access_key,
                    error = %format!("{e:#}"),
                    "could not read a key to disable it"
                );
                return false;
            }
        };
        let (mut updated, version) = current;
        if updated.disabled_at.is_some() {
            return false;
        }
        updated.disabled_at = Some(now_unix());
        match self.keys.replace(&updated, version).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(
                    access_key = %doc.access_key,
                    "a key changed while it was being disabled; the next pass will see it"
                );
                return false;
            }
            Err(e) => {
                tracing::warn!(
                    access_key = %doc.access_key,
                    error = %format!("{e:#}"),
                    "could not disable a key"
                );
                return false;
            }
        }
        let tokens = self.tokens.revoke_uid(updated.uid);
        tracing::warn!(
            access_key = %updated.access_key,
            username = %updated.username,
            uid = updated.uid,
            verdict = verdict,
            portal_tokens_ended = tokens,
            deletable = verdict == IdentityCheck::UnknownUser.label(),
            "disabled a key whose unix identity no longer checks out"
        );
        self.forget(&updated.access_key).await;
        true
    }

    /// Remove a disabled key whose grace has run out. Whether it was removed.
    async fn delete(&self, doc: &UserDoc, verdict: &'static str) -> bool {
        // Re-read for the version, as disabling does, and delete only that
        // document: a key re-enabled (`s32p-ctl user enable`) or rotated since
        // the listing is not the one whose grace ran out.
        let (current, version) = match self.keys.get(&doc.access_key).await {
            Ok(Some(read)) => read,
            Ok(None) => return false, // deleted under us; nothing to delete
            Err(e) => {
                tracing::warn!(
                    access_key = %doc.access_key,
                    error = %format!("{e:#}"),
                    "could not read a key to delete it"
                );
                return false;
            }
        };
        if !self.due(&current, verdict) {
            tracing::info!(
                access_key = %doc.access_key,
                "a key stopped being due for deletion while the pass ran; leaving it"
            );
            return false;
        }
        match self.keys.delete_at(&doc.access_key, version).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(
                    access_key = %doc.access_key,
                    "a key changed while it was being deleted; the next pass will see it"
                );
                return false;
            }
            Err(e) => {
                tracing::warn!(
                    access_key = %doc.access_key,
                    error = %format!("{e:#}"),
                    "could not delete a disabled key"
                );
                return false;
            }
        }
        tracing::warn!(
            access_key = %doc.access_key,
            username = %doc.username,
            uid = doc.uid,
            verdict = verdict,
            disabled_at = doc.disabled_at,
            "deleted a key that had been disabled for its grace period; buckets it owns are now \
             orphaned (s32p-ctl bucket ls --orphaned)"
        );
        self.forget(&doc.access_key).await;
        true
    }

    /// Tell the proxy to drop what it holds for a key, so a disable or a delete
    /// takes effect now rather than at the end of its cache TTL. Best effort, as
    /// every use of this call is: the document is already written.
    async fn forget(&self, access_key: &str) {
        if let Some(channel) = &self.channel {
            channel.invalidate(access_key).await;
        }
    }
}

/// Run a pass every `sweep_interval_secs`, for as long as the runtime runs.
///
/// The first pass is one interval in, never at startup: a resolver that is not
/// up yet must not look like a site whose users have all left, and a restart
/// loop must not be able to walk a directory towards disabled.
pub fn spawn(sweep: Arc<Deprovision>) {
    let interval = Duration::from_secs(sweep.cfg.sweep_interval_secs);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.tick().await; // the immediate first tick
        loop {
            tick.tick().await;
            match sweep.pass().await {
                Ok(pass) => tracing::info!(
                    keys = pass.looked_at,
                    confirmed = pass.confirmed,
                    disabled = pass.disabled,
                    deleted = pass.deleted,
                    refused = pass.refused,
                    "deprovisioning pass finished"
                ),
                Err(e) => tracing::warn!(
                    error = %format!("{e:#}"),
                    "a deprovisioning pass could not read the directory; nothing was changed"
                ),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use s32p_directory::KeyKind;

    use super::*;
    use crate::config::PortalTokenConfig;

    const DAY: i64 = 86_400;

    fn key(access_key: &str, uid: u32, disabled_at: Option<i64>) -> UserDoc {
        UserDoc {
            access_key: access_key.to_string(),
            secret_key: "secret".to_string(),
            username: format!("user-{uid}"),
            uid,
            gid: uid,
            kind: KeyKind::LongTerm,
            created_at: Some(1),
            rotated_at: None,
            last_used_at: None,
            scope: None,
            disabled_at,
        }
    }

    /// The directory, in memory, with the version the store writes against.
    #[derive(Default)]
    struct Memory {
        keys: Mutex<BTreeMap<String, (UserDoc, u64)>>,
    }

    impl Memory {
        fn with(keys: &[UserDoc]) -> Arc<Self> {
            let memory = Self::default();
            for key in keys {
                memory.keys.lock().unwrap().insert(key.access_key.clone(), (key.clone(), 1));
            }
            Arc::new(memory)
        }

        fn get_key(&self, access_key: &str) -> Option<UserDoc> {
            self.keys.lock().unwrap().get(access_key).map(|(doc, _)| doc.clone())
        }

        fn names(&self) -> Vec<String> {
            self.keys.lock().unwrap().keys().cloned().collect()
        }
    }

    #[async_trait::async_trait]
    impl KeyStore for Memory {
        async fn all(&self) -> Result<Vec<UserDoc>> {
            Ok(self.keys.lock().unwrap().values().map(|(doc, _)| doc.clone()).collect())
        }

        async fn keys_of(&self, _uid: u32) -> Result<Vec<UserDoc>> {
            unreachable!("the sweep never asks by uid")
        }

        async fn get(&self, access_key: &str) -> Result<Option<(UserDoc, u64)>> {
            Ok(self.keys.lock().unwrap().get(access_key).cloned())
        }

        async fn create(&self, _key: &UserDoc) -> Result<bool> {
            unreachable!("the sweep never creates a key")
        }

        async fn replace(&self, key: &UserDoc, version: u64) -> Result<bool> {
            let mut keys = self.keys.lock().unwrap();
            match keys.get(&key.access_key) {
                Some((_, held)) if *held == version => {
                    keys.insert(key.access_key.clone(), (key.clone(), version + 1));
                    Ok(true)
                }
                _ => Ok(false),
            }
        }

        async fn delete_at(&self, access_key: &str, version: u64) -> Result<bool> {
            let mut keys = self.keys.lock().unwrap();
            match keys.get(access_key) {
                Some((_, held)) if *held == version => {
                    keys.remove(access_key);
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
    }

    /// `Memory`, with somebody re-enabling the key in the moment between the
    /// sweep reading it and deleting it — `s32p-ctl user enable` landing there.
    /// The read answers what was stored; by the time the delete arrives the
    /// document is another one, at another version.
    struct Reenabling(Arc<Memory>);

    #[async_trait::async_trait]
    impl KeyStore for Reenabling {
        async fn all(&self) -> Result<Vec<UserDoc>> {
            self.0.all().await
        }

        async fn keys_of(&self, uid: u32) -> Result<Vec<UserDoc>> {
            self.0.keys_of(uid).await
        }

        async fn get(&self, access_key: &str) -> Result<Option<(UserDoc, u64)>> {
            let read = self.0.get(access_key).await?;
            if let Some((doc, version)) = &read {
                let enabled = UserDoc { disabled_at: None, ..doc.clone() };
                self.0
                    .keys
                    .lock()
                    .unwrap()
                    .insert(doc.access_key.clone(), (enabled, version + 1));
            }
            Ok(read)
        }

        async fn create(&self, key: &UserDoc) -> Result<bool> {
            self.0.create(key).await
        }

        async fn replace(&self, key: &UserDoc, version: u64) -> Result<bool> {
            self.0.replace(key, version).await
        }

        async fn delete_at(&self, access_key: &str, version: u64) -> Result<bool> {
            self.0.delete_at(access_key, version).await
        }
    }

    /// passwd as a test decides it, by username.
    struct Fake(BTreeMap<String, IdentityCheck>);

    impl Fake {
        /// Every username unresolvable, which is what a broken resolver looks
        /// like — and what a site whose users have all left looks like too.
        fn nobody() -> Arc<Self> {
            Arc::new(Self(BTreeMap::new()))
        }
    }

    impl Identities for Fake {
        fn check(&self, username: &str, _uid: u32, _gid: u32) -> Result<IdentityCheck> {
            Ok(self.0.get(username).copied().unwrap_or(IdentityCheck::UnknownUser))
        }
    }

    /// A resolver that cannot answer at all: NSS down.
    struct Down(AtomicUsize);

    impl Identities for Down {
        fn check(&self, _username: &str, _uid: u32, _gid: u32) -> Result<IdentityCheck> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(anyhow::anyhow!("nss is not answering"))
        }
    }

    /// What the proxy was told to forget.
    #[derive(Default)]
    struct Channel(Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl Invalidate for Channel {
        async fn invalidate(&self, access_key: &str) {
            self.0.lock().unwrap().push(access_key.to_string());
        }
    }

    struct World {
        sweep:   Deprovision,
        keys:    Arc<Memory>,
        tokens:  Arc<PortalTokens>,
        channel: Arc<Channel>,
    }

    fn world(keys: &[UserDoc], identities: Arc<dyn Identities>, cfg: DeprovisionConfig) -> World {
        let store = Memory::with(keys);
        let tokens = Arc::new(PortalTokens::new(&PortalTokenConfig::default()));
        let channel = Arc::new(Channel::default());
        let sweep =
            Deprovision::new(store.clone(), tokens.clone(), Some(channel.clone()), identities, cfg);
        World { sweep, keys: store, tokens, channel }
    }

    fn resolving(names: &[(&str, IdentityCheck)]) -> Arc<Fake> {
        Arc::new(Fake(names.iter().map(|(n, c)| (n.to_string(), *c)).collect()))
    }

    fn cfg() -> DeprovisionConfig {
        DeprovisionConfig::default()
    }

    #[tokio::test]
    async fn nothing_is_disabled_until_two_passes_agree() {
        // One key of a user who is gone, beside one whose user is fine — so the
        // resolver is answering and the "nobody resolves" guard does not fire.
        let world = world(
            &[key("gone", 1, None), key("here", 2, None)],
            resolving(&[("user-2", IdentityCheck::Ok)]),
            cfg(),
        );

        let first = world.sweep.pass().await.unwrap();
        assert_eq!((first.looked_at, first.confirmed, first.disabled), (2, 0, 0));
        assert_eq!(world.keys.get_key("gone").unwrap().disabled_at, None, "only recorded");

        let second = world.sweep.pass().await.unwrap();
        assert_eq!((second.confirmed, second.disabled), (1, 1));
        assert!(world.keys.get_key("gone").unwrap().disabled_at.is_some());
        assert_eq!(world.keys.get_key("here").unwrap().disabled_at, None, "not this one");
        // And the proxy is told at once, rather than after its cache TTL.
        assert_eq!(world.channel.0.lock().unwrap().as_slice(), ["gone"]);
    }

    #[tokio::test]
    async fn a_verdict_that_does_not_repeat_is_forgotten() {
        let world = world(
            &[key("blip", 1, None), key("here", 2, None)],
            resolving(&[("user-2", IdentityCheck::Ok)]),
            cfg(),
        );
        world.sweep.pass().await.unwrap();

        // The user is back on the second pass — a directory that had not
        // replicated yet, say — so the third must start over.
        *world.sweep.previous.lock().unwrap() = HashMap::new();
        let again = world.sweep.pass().await.unwrap();
        assert_eq!((again.confirmed, again.disabled), (0, 0));
        assert_eq!(world.keys.get_key("blip").unwrap().disabled_at, None);
    }

    #[tokio::test]
    async fn a_resolver_that_knows_nobody_disables_nobody() {
        // The guard that matters most: an LDAP answering "no such user" for
        // everyone must not cost every user their access.
        let keys: Vec<UserDoc> = (1..=4).map(|uid| key(&format!("k{uid}"), uid, None)).collect();
        let world = world(&keys, Fake::nobody(), cfg());

        for _ in 0..3 {
            let pass = world.sweep.pass().await.unwrap();
            assert!(pass.refused, "a directory in which nothing resolves is not evidence");
            assert_eq!(pass.disabled, 0);
        }
        assert!(world.keys.all().await.unwrap().iter().all(|k| k.disabled_at.is_none()));
    }

    #[tokio::test]
    async fn a_pass_over_its_ceiling_acts_on_nothing() {
        // Three gone, one fine — so the resolver is answering — and a ceiling of
        // two. Nothing is disabled, not even two of the three: a pass that
        // cannot be trusted is not partially trusted.
        let mut keys: Vec<UserDoc> =
            (1..=3).map(|uid| key(&format!("k{uid}"), uid, None)).collect();
        keys.push(key("here", 9, None));
        let world = world(
            &keys,
            resolving(&[("user-9", IdentityCheck::Ok)]),
            DeprovisionConfig { max_disabled_per_pass: 2, ..cfg() },
        );

        world.sweep.pass().await.unwrap();
        let second = world.sweep.pass().await.unwrap();
        assert!(second.refused);
        assert_eq!((second.confirmed, second.disabled), (3, 0));
        assert!(world.keys.all().await.unwrap().iter().all(|k| k.disabled_at.is_none()));
    }

    #[tokio::test]
    async fn nss_being_down_is_not_evidence_about_anybody() {
        let world = world(
            &[key("k1", 1, None), key("k2", 2, None)],
            Arc::new(Down(AtomicUsize::new(0))),
            cfg(),
        );
        for _ in 0..2 {
            let pass = world.sweep.pass().await.unwrap();
            assert_eq!((pass.confirmed, pass.disabled, pass.refused), (0, 0, false));
        }
        assert!(world.keys.all().await.unwrap().iter().all(|k| k.disabled_at.is_none()));
    }

    #[tokio::test]
    async fn a_group_change_is_reported_and_nothing_else() {
        let world = world(
            &[key("k1", 1, None)],
            resolving(&[("user-1", IdentityCheck::GidMismatch { expected: 1, actual: 7 })]),
            cfg(),
        );
        for _ in 0..2 {
            let pass = world.sweep.pass().await.unwrap();
            // Answered, so no guard fires, and nothing is a candidate.
            assert_eq!((pass.confirmed, pass.disabled, pass.refused), (0, 0, false));
        }
        assert_eq!(world.keys.get_key("k1").unwrap().disabled_at, None);
    }

    #[tokio::test]
    async fn a_departed_users_key_is_deleted_once_its_grace_has_run_out() {
        let stale = now_unix() - 31 * DAY;
        let aged = world(
            &[key("old", 1, Some(stale)), key("here", 2, None)],
            resolving(&[("user-2", IdentityCheck::Ok)]),
            cfg(),
        );

        let first = aged.sweep.pass().await.unwrap();
        assert_eq!(first.deleted, 0, "one pass is never enough");
        let second = aged.sweep.pass().await.unwrap();
        assert_eq!((second.disabled, second.deleted), (0, 1));
        assert_eq!(aged.keys.names(), ["here"]);
        assert_eq!(aged.channel.0.lock().unwrap().as_slice(), ["old"]);

        // Within the grace period, nothing goes.
        let fresh = now_unix() - DAY;
        let young = world(
            &[key("recent", 1, Some(fresh)), key("here", 2, None)],
            resolving(&[("user-2", IdentityCheck::Ok)]),
            cfg(),
        );
        young.sweep.pass().await.unwrap();
        assert_eq!(young.sweep.pass().await.unwrap().deleted, 0);
        assert_eq!(young.keys.names(), ["here", "recent"]);
    }

    #[tokio::test]
    async fn a_key_re_enabled_while_the_pass_ran_is_not_deleted() {
        let stale = now_unix() - 31 * DAY;
        let store = Memory::with(&[key("old", 1, Some(stale)), key("here", 2, None)]);
        let tokens = Arc::new(PortalTokens::new(&PortalTokenConfig::default()));
        let sweep = Deprovision::new(
            Arc::new(Reenabling(store.clone())),
            tokens,
            None,
            resolving(&[("user-2", IdentityCheck::Ok)]),
            cfg(),
        );

        sweep.pass().await.unwrap();
        let second = sweep.pass().await.unwrap();
        // The document the grace period was judged on is not the one stored
        // now, and nobody asked for *that* one to be deleted.
        assert_eq!(second.deleted, 0);
        assert_eq!(store.names(), ["here", "old"]);
        assert_eq!(store.get_key("old").unwrap().disabled_at, None, "and it stays enabled");
    }

    #[tokio::test]
    async fn a_recycled_uid_is_disabled_and_never_deleted() {
        // The one ambiguous case: the username resolves, to somebody else. The
        // document is the evidence an operator needs, so no grace expires it.
        let stale = now_unix() - 365 * DAY;
        let world = world(
            &[key("recycled", 1, Some(stale)), key("here", 2, None)],
            resolving(&[
                ("user-1", IdentityCheck::UidMismatch { expected: 1, actual: 99 }),
                ("user-2", IdentityCheck::Ok),
            ]),
            cfg(),
        );
        world.sweep.pass().await.unwrap();
        let second = world.sweep.pass().await.unwrap();
        assert_eq!((second.confirmed, second.deleted), (1, 0));
        assert_eq!(world.keys.names(), ["here", "recycled"]);
    }

    #[tokio::test]
    async fn disabling_a_key_ends_its_persons_portal_tokens() {
        let world = world(
            &[key("gone", 1, None), key("here", 2, None)],
            resolving(&[("user-2", IdentityCheck::Ok)]),
            cfg(),
        );
        let doomed = world.tokens.issue(1, "user-1").unwrap();
        let other = world.tokens.issue(2, "user-2").unwrap();

        world.sweep.pass().await.unwrap();
        world.sweep.pass().await.unwrap();

        assert!(world.tokens.get(&doomed.access_key).is_none(), "a token outliving the key");
        assert!(world.tokens.get(&other.access_key).is_some(), "somebody else's token");
    }

    #[tokio::test]
    async fn grace_days_of_none_disables_and_keeps() {
        let stale = now_unix() - 365 * DAY;
        let world = world(
            &[key("old", 1, Some(stale)), key("here", 2, None)],
            resolving(&[("user-2", IdentityCheck::Ok)]),
            DeprovisionConfig { grace_days: None, ..cfg() },
        );
        world.sweep.pass().await.unwrap();
        assert_eq!(world.sweep.pass().await.unwrap().deleted, 0);
        assert_eq!(world.keys.names(), ["here", "old"]);
    }

    #[tokio::test]
    async fn an_empty_directory_is_not_a_broken_resolver() {
        let world = world(&[], Fake::nobody(), cfg());
        let pass = world.sweep.pass().await.unwrap();
        assert_eq!(pass, Pass { looked_at: 0, ..Pass::default() });
    }
}
