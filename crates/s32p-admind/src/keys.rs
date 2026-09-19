//! Where people's long-term keys are kept: the directory, written through the
//! `s32p-admin` AppRole (companion §10.2, §10.8).
//!
//! A trait so that the credential routes can be tested without an OpenBao; the
//! one implementation is `OpenBaoAdmin`, whose writes keep the per-uid key index
//! (`DirectoryLayout::idx_uid_keys`).

use anyhow::Result;
use async_trait::async_trait;
use s32p_admin::OpenBaoAdmin;
use s32p_directory::UserDoc;

#[async_trait]
pub trait KeyStore: Send + Sync {
    /// Every key the uid holds: its key index's entries whose document still
    /// names that uid.
    async fn keys_of(&self, uid: u32) -> Result<Vec<UserDoc>>;

    /// Every key in the directory, for the one caller that is not about a
    /// person: the deprovisioning sweep (companion §10.9), which has to judge
    /// documents nobody is asking about.
    async fn all(&self) -> Result<Vec<UserDoc>>;

    /// A key, and the version it was read at.
    async fn get(&self, access_key: &str) -> Result<Option<(UserDoc, u64)>>;

    /// Stores a new key only if no key has its name. `false` if one does.
    async fn create(&self, key: &UserDoc) -> Result<bool>;

    /// Replaces a key only if it is still at `version`. `false` if it changed.
    async fn replace(&self, key: &UserDoc, version: u64) -> Result<bool>;

    /// Deletes a key — every version of it — with its index entry and any grant
    /// naming it, which would otherwise reach the next key given that name.
    /// Only while it is still at `version`, the one it was read at: `false` if
    /// it changed, and nothing is deleted. Every caller decides on a document
    /// it read — this key is the caller's, this key has been disabled long
    /// enough — and a key rotated, re-enabled or handed over since is not the
    /// one that decision was about.
    async fn delete_at(&self, access_key: &str, version: u64) -> Result<bool>;
}

#[async_trait]
impl KeyStore for OpenBaoAdmin {
    async fn keys_of(&self, uid: u32) -> Result<Vec<UserDoc>> {
        self.keys_for_uid(uid).await
    }

    async fn all(&self) -> Result<Vec<UserDoc>> {
        self.list_users().await
    }

    async fn get(&self, access_key: &str) -> Result<Option<(UserDoc, u64)>> {
        self.get_user_versioned(access_key).await
    }

    async fn create(&self, key: &UserDoc) -> Result<bool> {
        self.create_user_if_absent(key).await
    }

    async fn replace(&self, key: &UserDoc, version: u64) -> Result<bool> {
        self.replace_user_if_unchanged(key, version).await
    }

    async fn delete_at(&self, access_key: &str, version: u64) -> Result<bool> {
        self.delete_user_at(access_key, true, version).await
    }
}
