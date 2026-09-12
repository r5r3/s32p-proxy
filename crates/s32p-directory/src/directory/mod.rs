use anyhow::Result;
use async_trait::async_trait;

pub mod file;
pub mod layout;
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
    DirectoryLayout, IndexDoc, check_owned_names_unique, inherit_acl_created_at, normalize_acl,
    owned_name_conflicts, principal_key, validate_access_key, validate_acl, validate_bucket_name,
    validate_principal,
};
pub use resolve::{
    Caller, Candidate, Grant, NameRank, NameSource, Resolved, Shadowed, effective_grant,
    resolve_visible,
};
pub use types::{
    AccessLevel, AclEntry, AliasDoc, BucketDoc, BucketView, Principal, UserDoc, now_unix,
};

#[async_trait]
pub trait Directory: Send + Sync {
    async fn user_by_access_key(&self, access_key: &str) -> Result<Option<UserDoc>>;
    /// Everything resolution decided for this caller: the buckets they see,
    /// and the ones a name collision hid from them. Both come out of one pass,
    /// so a caller that needs the conflicts — the admin API, reporting them to
    /// the user — costs no extra backend read. See `resolve`.
    async fn buckets_for_access_key(&self, access_key: &str) -> Result<Resolved>;
}
