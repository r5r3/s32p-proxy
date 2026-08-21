use std::time::{SystemTime, UNIX_EPOCH};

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
    AccessKey { access_key: String },
    GroupName { name: String },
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

/// Current time as unix seconds, for `created_at` stamps. Saturates at 0 if
/// the clock is before the epoch rather than panicking in a write path.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
