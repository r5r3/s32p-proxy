use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserDoc {
    pub access_key: String,
    pub secret_key: String,
    pub username:   String,
    pub uid:        u32,
    pub gid:        u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BucketDoc {
    pub id:         String,
    pub name:       String,
    pub data_path:  String,
    #[serde(default)]
    pub acl:        Vec<AclEntry>,
    /// The Unix user who registered this bucket, and whose namespace `name`
    /// belongs to. `None` means operator-created: nobody owns it, and it has
    /// no privileged namespace — such buckets share the `_operator` name
    /// space instead.
    ///
    /// Ownership decides *naming*, not visibility: it gives `name` rank 0 in
    /// `resolve`, ahead of anything another user can push at this caller. A
    /// bucket is still only visible through its ACL, so an owner with no
    /// grant on their own bucket sees nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_uid:  Option<u32>,
    /// Unix seconds at creation. `None` on documents written before the field
    /// existed; those are treated as *older than anything dated* wherever age
    /// is used as a tie-break, because they demonstrably predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AclEntry {
    pub principal:  Principal,
    pub access:     AccessLevel,
    /// The name this grant offers the *recipient*, chosen by whoever shared
    /// the bucket. `None` falls back to `BucketDoc::name`, which is what every
    /// pre-existing grant does. It is a proposal, not a reservation: the
    /// recipient's own names and aliases outrank it, and a collision between
    /// two shares is settled by `resolve`, never by rejecting the grant here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_as:   Option<String>,
    /// Unix seconds at which this grant was first made. Preserved across
    /// re-writes of the ACL (see `layout::inherit_acl_created_at`), so the
    /// value means "incumbent since", not "last touched". Same `None`
    /// semantics as `BucketDoc::created_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Principal {
    AccessKey {
        access_key: String,
    },
    /// A Unix user, by uid. What self-service shares are granted to, because a
    /// user may hold several access keys and a grant addressed to one of them
    /// would vanish when that key is deleted. `AccessKey` remains for
    /// operator-created and legacy documents and is still honoured.
    Uid {
        uid: u32,
    },
    GroupName {
        name: String,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    ReadOnly,
    ReadWrite,
}

#[derive(Clone, Debug)]
pub struct BucketView {
    pub bucket_id:   String,
    pub bucket_name: String,
    pub data_path:   String,
    pub access:      AccessLevel,
}

/// One document per Unix user, holding the local names that user has chosen
/// for buckets shared with them. Keyed by `bucket_id` so a rename by the
/// sharer, or a change to the bucket's canonical name, cannot silently
/// re-point an alias at a different bucket.
///
/// An alias outranks anything pushed at the user (rank 1 in `resolve`) but not
/// their own ownership (rank 0), so an alias on a bucket the caller owns is
/// inert — write paths should refuse it rather than store a setting that does
/// nothing.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AliasDoc {
    /// `bucket_id` -> the name this user sees it under.
    #[serde(default)]
    pub names: BTreeMap<String, String>,
}

/// Current time as unix seconds, for `created_at` stamps. Saturates at 0 if
/// the clock is before the epoch rather than panicking in a write path.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
