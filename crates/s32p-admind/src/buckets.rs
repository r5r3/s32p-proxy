//! Where buckets are written: the directory, through the `s32p-admin` AppRole.
//!
//! A trait so the registration routes can be tested without an OpenBao, as
//! [`crate::keys`] is for credentials. The one implementation is `OpenBaoAdmin`,
//! whose writes keep the ACL indices and the per-owner name claim that makes a
//! name definitely the caller's or definitely not (companion §4.1, §7.2).

use anyhow::{Context, Result};
use async_trait::async_trait;
use s32p_admin::{OpenBaoAdmin, PublicWrite, put_grant};
use s32p_directory::{AccessLevel, AclEntry, BucketDoc, Principal};

/// What a share did.
#[derive(Clone, Debug)]
pub enum ShareWrite {
    /// Stored: the grant as it now stands, its date kept if it replaced one.
    Written(AclEntry),
    /// No such bucket, or not the caller's — at the write, not only when it
    /// was read before.
    NotTheirs,
    /// A new grant would take the bucket past the limit. A replaced one never
    /// does.
    TooMany,
}

/// What a withdrawal did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unshare {
    Removed,
    /// The bucket is theirs and carries no grant to that principal.
    NoSuchGrant,
    NotTheirs,
}

/// What an unpublish did (companion §17.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unpublish {
    Removed,
    /// The bucket is theirs and was not published.
    NotPublic,
    NotTheirs,
}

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
    /// before. The document as it was removed, so the caller knows whom it
    /// granted; `None` if it is not there or not theirs. **The filesystem is
    /// never touched** (companion §7.4).
    async fn delete_owned(&self, bucket_id: &str, owner_uid: u32) -> Result<Option<BucketDoc>>;

    /// Grant `principal` on the bucket if `owner_uid` owns it when the grant is
    /// written, and if a new grant keeps it within `max_shares` (companion
    /// §4.4). Add-or-replace, as [`put_grant`] does it.
    ///
    /// The owner's own grant is not a share and is not counted: it is what they
    /// read their own bucket through, and counting it made a configured N mean
    /// N-1 recipients.
    async fn share(
        &self,
        bucket_id: &str,
        owner_uid: u32,
        principal: Principal,
        access: AccessLevel,
        share_as: Option<String>,
        max_shares: usize,
    ) -> Result<ShareWrite>;

    /// Withdraw `principal`'s grant if `owner_uid` owns the bucket when it is
    /// withdrawn.
    async fn unshare(
        &self,
        bucket_id: &str,
        owner_uid: u32,
        principal: &Principal,
    ) -> Result<Unshare>;

    /// The names a group already sees its shared buckets under, as
    /// `(bucket_id, name)`: what a share to it is checked against.
    async fn group_share_names(&self, group: &str) -> Result<Vec<(String, String)>>;

    /// Publish `bucket_id` under `public_name` with the given `listable`
    /// flag, or re-publish it under a new one, if `owner_uid` owns it **when
    /// the write lands** (companion §17.6, §17.10 Q8). The public-name claim
    /// is made by the same conditional write.
    async fn set_public(
        &self,
        bucket_id: &str,
        owner_uid: u32,
        public_name: &str,
        listable: bool,
        published_by: &str,
    ) -> Result<PublicWrite>;

    /// Withdraw the publication, if `owner_uid` owns the bucket when it is
    /// withdrawn.
    async fn unpublish(&self, bucket_id: &str, owner_uid: u32) -> Result<Unpublish>;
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

    async fn delete_owned(&self, bucket_id: &str, owner_uid: u32) -> Result<Option<BucketDoc>> {
        self.delete_bucket_where(bucket_id, |b| b.owner_uid == Some(owner_uid)).await
    }

    async fn share(
        &self,
        bucket_id: &str,
        owner_uid: u32,
        principal: Principal,
        access: AccessLevel,
        share_as: Option<String>,
        max_shares: usize,
    ) -> Result<ShareWrite> {
        // Decided inside the write, so a retried write decides again on what it
        // replaces.
        let mut outcome = ShareWrite::NotTheirs;
        self.modify_bucket(bucket_id, |bucket| {
            if bucket.owner_uid != Some(owner_uid) {
                outcome = ShareWrite::NotTheirs;
                return Ok(false);
            }
            let new = !bucket.acl.iter().any(|e| e.principal == principal);
            if new && shares_on(bucket) >= max_shares {
                outcome = ShareWrite::TooMany;
                return Ok(false);
            }
            put_grant(bucket, principal.clone(), access, share_as.clone());
            let entry = bucket.acl.iter().find(|e| e.principal == principal).cloned();
            outcome = ShareWrite::Written(entry.expect("put_grant leaves the grant in place"));
            Ok(true)
        })
        .await?;
        Ok(outcome)
    }

    async fn unshare(
        &self,
        bucket_id: &str,
        owner_uid: u32,
        principal: &Principal,
    ) -> Result<Unshare> {
        let mut outcome = Unshare::NotTheirs;
        self.modify_bucket(bucket_id, |bucket| {
            if bucket.owner_uid != Some(owner_uid) {
                outcome = Unshare::NotTheirs;
                return Ok(false);
            }
            let before = bucket.acl.len();
            bucket.acl.retain(|e| e.principal != *principal);
            let removed = bucket.acl.len() != before;
            outcome = if removed { Unshare::Removed } else { Unshare::NoSuchGrant };
            Ok(removed)
        })
        .await?;
        Ok(outcome)
    }

    async fn group_share_names(&self, group: &str) -> Result<Vec<(String, String)>> {
        OpenBaoAdmin::group_share_names(self, group).await
    }

    async fn set_public(
        &self,
        bucket_id: &str,
        owner_uid: u32,
        public_name: &str,
        listable: bool,
        published_by: &str,
    ) -> Result<PublicWrite> {
        s32p_directory::validate_bucket_name(public_name).context("public name")?;
        // Decided inside the write, so a retried write decides again on what it
        // replaces — the same rule as `share`.
        let mut outcome = PublicWrite::NotTheirs;
        self.modify_bucket(bucket_id, |bucket| {
            if bucket.owner_uid != Some(owner_uid) {
                outcome = PublicWrite::NotTheirs;
                return Ok(false);
            }
            // An operator-assigned name stays assigned while it stays the
            // name — a listing toggle keeps it; a rotation, which replaces it
            // with a random one, ends it (design note 2026-12-09).
            let assigned_by = bucket
                .public
                .as_ref()
                .filter(|cur| cur.name == public_name)
                .and_then(|cur| cur.assigned_by.clone());
            let new = s32p_directory::PublicDoc {
                name: public_name.to_string(),
                published_at: s32p_directory::now_unix(),
                published_by: published_by.to_string(),
                listable,
                assigned_by,
            };
            outcome = match &bucket.public {
                Some(cur) if cur.name == new.name && cur.listable == new.listable => {
                    PublicWrite::Unchanged
                }
                Some(cur) if cur.name == new.name => {
                    PublicWrite::Updated { name: new.name.clone() }
                }
                Some(cur) => {
                    PublicWrite::Renamed { old: cur.name.clone(), name: new.name.clone() }
                }
                None => PublicWrite::Published { name: new.name.clone() },
            };
            bucket.public = Some(new);
            Ok(true)
        })
        .await?;
        Ok(outcome)
    }

    async fn unpublish(&self, bucket_id: &str, owner_uid: u32) -> Result<Unpublish> {
        let mut outcome = Unpublish::NotTheirs;
        self.modify_bucket(bucket_id, |bucket| {
            if bucket.owner_uid != Some(owner_uid) {
                outcome = Unpublish::NotTheirs;
                return Ok(false);
            }
            let removed = bucket.public.take().is_some();
            outcome = if removed { Unpublish::Removed } else { Unpublish::NotPublic };
            Ok(removed)
        })
        .await?;
        Ok(outcome)
    }
}

/// Where a person's local names for shared buckets are written (companion §4.2
/// rank 1): one document per uid. A trait so the alias routes can be tested
/// without an OpenBao.
#[async_trait]
pub trait AliasStore: Send + Sync {
    /// Name the bucket `name` for `uid`. The caller has checked that it is a
    /// bucket they see and do not own.
    async fn set(&self, uid: u32, bucket_id: &str, name: &str) -> Result<()>;

    /// Drop it. `false` if there was none.
    async fn remove(&self, uid: u32, bucket_id: &str) -> Result<bool>;
}

#[async_trait]
impl AliasStore for OpenBaoAdmin {
    async fn set(&self, uid: u32, bucket_id: &str, name: &str) -> Result<()> {
        self.set_alias(uid, bucket_id, name).await
    }

    async fn remove(&self, uid: u32, bucket_id: &str) -> Result<bool> {
        self.remove_alias(uid, bucket_id).await
    }
}

/// How many shares a bucket carries: every grant but the owner's own, which is
/// how they reach their own bucket rather than a share of it.
pub fn shares_on(bucket: &BucketDoc) -> usize {
    bucket
        .acl
        .iter()
        .filter(|e| !matches!(e.principal, Principal::Uid { uid } if Some(uid) == bucket.owner_uid))
        .count()
}
