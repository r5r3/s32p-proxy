//! Where buckets are written: the directory, through the `s32p-admin` AppRole.
//!
//! A trait so the registration routes can be tested without an OpenBao, as
//! [`crate::keys`] is for credentials. The one implementation is `OpenBaoAdmin`,
//! whose writes keep the ACL indices and the per-owner name claim that makes a
//! name definitely the caller's or definitely not (companion §4.1, §7.2).

use anyhow::Result;
use async_trait::async_trait;
use s32p_admin::OpenBaoAdmin;
use s32p_directory::{AclEntry, BucketDoc};

#[async_trait]
pub trait BucketStore: Send + Sync {
    /// One bucket by id, or `None`.
    async fn get(&self, bucket_id: &str) -> Result<Option<BucketDoc>>;

    /// Store a registered bucket, returning its id. `Ok(None)` when the name is
    /// already this owner's — the caller's answer to give, not a failure.
    async fn create_owned(
        &self,
        owner_uid: u32,
        name: &str,
        data_path: &str,
        acl: Vec<AclEntry>,
    ) -> Result<Option<String>>;

    /// The names this owner holds, one per bucket they own: what the quota
    /// counts.
    async fn owned_names(&self, owner_uid: u32) -> Result<Vec<String>>;

    /// Remove the bucket, its ACL index entries and its name claim, if
    /// `owner_uid` owns it **when it is removed** — not only when it was read
    /// before. `false` if it is not there or not theirs. **The filesystem is
    /// never touched** (companion §7.4).
    async fn delete_owned(&self, bucket_id: &str, owner_uid: u32) -> Result<bool>;
}

#[async_trait]
impl BucketStore for OpenBaoAdmin {
    async fn get(&self, bucket_id: &str) -> Result<Option<BucketDoc>> {
        self.get_bucket(bucket_id).await
    }

    async fn create_owned(
        &self,
        owner_uid: u32,
        name: &str,
        data_path: &str,
        acl: Vec<AclEntry>,
    ) -> Result<Option<String>> {
        self.create_owned_bucket(owner_uid, name, data_path, acl).await
    }

    async fn owned_names(&self, owner_uid: u32) -> Result<Vec<String>> {
        OpenBaoAdmin::owned_names(self, owner_uid).await
    }

    async fn delete_owned(&self, bucket_id: &str, owner_uid: u32) -> Result<bool> {
        self.delete_bucket_where(bucket_id, |b| b.owner_uid == Some(owner_uid)).await
    }
}
