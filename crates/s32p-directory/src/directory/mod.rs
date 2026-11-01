use anyhow::Result;
use async_trait::async_trait;

pub mod browse;
pub mod file;
pub mod layout;
mod nss;
pub mod openbao;
pub mod posix_groups;
pub mod posix_users;
pub mod resolve;
pub mod types;
pub mod yaml;

pub use file::{
    DirectoryFileV1, load_directory_yaml_file, parse_directory_yaml_str,
    render_directory_yaml_string, save_directory_yaml_file,
};
pub use layout::{
    DirectoryLayout, IndexDoc, KeyIndexDoc, check_owned_names_unique, inherit_acl_created_at,
    normalize_acl, owned_name_conflicts, principal_key, validate_access_key, validate_acl,
    validate_bucket_id, validate_bucket_name, validate_principal,
};
pub use resolve::{
    Caller, Candidate, Grant, NameRank, NameSource, Resolved, Shadowed, effective_grant,
    resolve_in_memory, resolve_visible,
};
pub use types::{
    AccessLevel, AclEntry, AliasDoc, BrowseAclEntry, BrowseGrant, BrowseRootDoc, BrowseRootView,
    BucketDoc, BucketView, KeyKind, Principal, PublicBucketView, PublicDoc, UserDoc, now_unix,
};

#[async_trait]
pub trait Directory: Send + Sync {
    async fn user_by_access_key(&self, access_key: &str) -> Result<Option<UserDoc>>;
    /// Everything resolution decided for this caller: the buckets they see,
    /// and the ones a name collision hid from them. Both come out of one pass,
    /// so a caller that needs the conflicts — the admin API, reporting them to
    /// the user — costs no extra backend read. See `resolve`.
    ///
    /// The group lookup runs on tokio's blocking pool (NSS can stall), so this
    /// must be called inside a tokio runtime.
    async fn buckets_for_access_key(&self, access_key: &str) -> Result<Resolved>;

    /// Forget whatever is held for `access_key`, so the next read asks the
    /// backend again. `s32p-admind` calls this over the proxy's channel after
    /// it has created, rotated, deleted or rescoped a key, in place of waiting
    /// out a TTL. A backend holds nothing, so this does nothing by default;
    /// `CachingDirectory` overrides it.
    async fn invalidate_access_key(&self, _access_key: &str) {}

    /// Forget what is held for every key of `uid` that decides what it sees —
    /// its resolved buckets and its browse roots — after a share to that person
    /// was made or withdrawn. The keys themselves are not touched: a share
    /// changes no credential. Nothing by default, as above.
    async fn invalidate_uid(&self, _uid: u32) {}

    /// Resolve one public name to the bucket served under it anonymously
    /// (companion §17.4). `Ok(None)` when nothing is published under that
    /// name. This is the proxy's anonymous path, so it belongs to this trait
    /// and its cache — not to `PersonDirectory`, which has no anonymous caller.
    ///
    /// A name that cannot be a bucket name cannot be a public name, and is
    /// answered `Ok(None)` without a request, as a key that cannot exist is.
    async fn public_bucket_by_name(&self, name: &str) -> Result<Option<PublicBucketView>>;

    /// Forget what is held for `name`'s public resolution, so the next read
    /// asks the backend again. `s32p-admind` calls this over the proxy's
    /// channel after a publish, rotation or unpublish, in place of waiting out
    /// a TTL. Nothing by default, as above.
    async fn invalidate_public_name(&self, _name: &str) {}
}

/// A **person's** view: every bucket a uid can see, whichever of their
/// credentials is asking (companion §6.1).
///
/// A trait of its own rather than a method on [`Directory`]. The data path
/// resolves per access key and never asks for this, and the admin service that
/// does reads uncached — so the caching decorator does not implement it, and
/// cannot be handed to a caller that needs it.
///
/// It differs from [`Directory::buckets_for_access_key`] in exactly two ways. No
/// access-key grant matches, because those belong to one key and are retired
/// (companion §15 Q9). And groups are looked up with the username and primary
/// gid of the uid's passwd entry, since a uid has no document of its own, where
/// the key's view uses the ones in its `UserDoc`.
///
/// So for a key that no access-key grant names, the two views are equal, names
/// and conflicts included — **when its `UserDoc` agrees with passwd**. The data
/// path refuses a key whose username is unknown or belongs to another uid
/// (`posix_users::check_identity`), but serves, with a warning, one whose
/// primary gid is stale: for that key the views differ in the grants to the
/// stale and the current primary group. So they do for a username that is a
/// second passwd name of the same uid. `s32p-ctl user verify` reports both.
#[async_trait]
pub trait PersonDirectory: Send + Sync {
    /// `Ok(None)` if the uid has no passwd entry: a person who does not exist on
    /// this host is refused, not handed an empty list. `Err` if the passwd or
    /// group lookup itself failed.
    ///
    /// Both lookups run on tokio's blocking pool (NSS can stall), so this must be
    /// called inside a tokio runtime.
    async fn buckets_for_uid(&self, uid: u32) -> Result<Option<Resolved>>;
}

/// The browse roots a **person** holds a grant on (companion §9), by uid.
///
/// A trait of its own, handing out a type of its own: nothing that stages a data
/// worker takes a [`BrowseRootView`], so no code path turns a root into a bucket.
/// Browsing is asked for by uid, with no access key involved, so only group and
/// uid grants exist.
#[async_trait]
pub trait BrowseRootDirectory: Send + Sync {
    /// Sorted by name. `Ok(None)` if the uid has no passwd entry, as for
    /// [`PersonDirectory::buckets_for_uid`]; `Err` if a lookup failed.
    ///
    /// The group lookup runs on tokio's blocking pool (NSS can stall), so this
    /// must be called inside a tokio runtime.
    async fn browse_roots_for_uid(&self, uid: u32) -> Result<Option<Vec<BrowseRootView>>>;
}

/// What the proxy reads: [`Directory`] for the data path and
/// [`BrowseRootDirectory`] for its browse workers, as one object, so that one
/// cache in front of the backend serves both.
pub trait ProxyDirectory: Directory + BrowseRootDirectory {}

impl<T: Directory + BrowseRootDirectory + ?Sized> ProxyDirectory for T {}

/// What `s32p-admind` reads for the routes: [`PersonDirectory`] for a person's
/// buckets and [`BrowseRootDirectory`] for the roots they may look in, as one
/// object. Both answer by uid and both are uncached there, so splitting them
/// across two handles would only mean two ways to hold the same client.
pub trait AdminDirectory: PersonDirectory + BrowseRootDirectory {}

impl<T: PersonDirectory + BrowseRootDirectory + ?Sized> AdminDirectory for T {}
