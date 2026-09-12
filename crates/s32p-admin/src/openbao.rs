use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, anyhow};
pub use s32p_directory::openbao_client::OpenBaoAuth;
use s32p_directory::{
    DirectoryFileV1,
    directory::layout::{
        DirectoryLayout, IndexDoc, NameClaimDoc, normalize_acl, principal_key, validate_bucket_name,
    },
    now_unix,
    openbao_client::{CasOutcome, OpenBaoClient, build_openbao_http_client},
    parse_directory_yaml_str, render_directory_yaml_string,
    types::{AccessLevel, AclEntry, AliasDoc, BucketDoc, Principal, UserDoc},
};
use s32p_support::utils::trim_slashes;
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

/// What happened when a canonical name was claimed.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NameClaim {
    /// The claim is ours now.
    Claimed,
    /// We already held it — a re-write of the same bucket.
    AlreadyOurs,
    /// Another bucket holds it.
    HeldByOther(String),
    /// Held when we wrote, gone when we read it back.
    Vanished,
}

#[derive(Clone, Debug)]
pub struct AppRoleCredentials {
    pub role_name: String,
    pub role_id:   String,
    pub secret_id: String,
}

#[derive(Clone, Debug)]
pub struct SetupResult {
    pub proxy: AppRoleCredentials,
    pub admin: AppRoleCredentials,
}

#[derive(Clone)]
pub struct OpenBaoAdmin {
    kv_mount: String,
    layout:   DirectoryLayout,
    client:   OpenBaoClient,
}

impl OpenBaoAdmin {
    pub fn new_token(
        address: impl Into<String>,
        token: impl Into<String>,
        kv_mount: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Result<Self> {
        let http = build_openbao_http_client()?;
        Ok(Self {
            kv_mount: trim_slashes(&kv_mount.into()),
            layout:   DirectoryLayout::new(prefix.into()),
            client:   OpenBaoClient::new_token(address, token, http),
        })
    }

    pub fn new_approle(
        address: impl Into<String>,
        approle_mount: impl Into<String>,
        role_id: impl Into<String>,
        secret_id: impl Into<String>,
        kv_mount: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Result<Self> {
        let http = build_openbao_http_client()?;
        Ok(Self {
            kv_mount: trim_slashes(&kv_mount.into()),
            layout:   DirectoryLayout::new(prefix.into()),
            client:   OpenBaoClient::new_approle(address, approle_mount, role_id, secret_id, http),
        })
    }

    pub fn kv_mount(&self) -> &str {
        &self.kv_mount
    }

    pub fn prefix(&self) -> &str {
        self.layout.prefix()
    }

    /* ----------------------------- Setup ----------------------------- */

    pub async fn setup(
        address: String,
        root_token: String,
        approle_mount: String,
        kv_mount: String,
        prefix: String,
    ) -> Result<SetupResult> {
        let http = build_openbao_http_client()?;
        let client = OpenBaoClient::new_token(address, root_token, http);

        let kv_mount = trim_slashes(&kv_mount);
        let prefix = trim_slashes(&prefix);

        client.ensure_kv_v2_mount(&kv_mount).await?;
        client.enable_auth_approle(&approle_mount).await?;

        let proxy_role = "s32p-proxy";
        let admin_role = "s32p-admin";

        let proxy_policy = format!(
            r#"
path "{kv_mount}/data/{prefix}/*" {{
  capabilities = ["read"]
}}

path "{kv_mount}/metadata/{prefix}/*" {{
  capabilities = ["list","read"]
}}
"#
        );

        let admin_policy = format!(
            r#"
path "{kv_mount}/data/{prefix}/*" {{
  capabilities = ["create","read","update","delete","list"]
}}

path "{kv_mount}/metadata/{prefix}/*" {{
  capabilities = ["create","read","update","delete","list"]
}}
"#
        );

        client.set_acl_policy(proxy_role, &proxy_policy).await?;
        client.set_acl_policy(admin_role, &admin_policy).await?;

        client
            .set_approle_role(&approle_mount, proxy_role, &[proxy_role.to_string()])
            .await?;
        client
            .set_approle_role(&approle_mount, admin_role, &[admin_role.to_string()])
            .await?;

        let proxy_role_id = client.read_approle_role_id(&approle_mount, proxy_role).await?;
        let proxy_secret_id = client.generate_approle_secret_id(&approle_mount, proxy_role).await?;

        let admin_role_id = client.read_approle_role_id(&approle_mount, admin_role).await?;
        let admin_secret_id = client.generate_approle_secret_id(&approle_mount, admin_role).await?;

        Ok(SetupResult {
            proxy: AppRoleCredentials {
                role_name: proxy_role.to_string(),
                role_id:   proxy_role_id,
                secret_id: proxy_secret_id,
            },
            admin: AppRoleCredentials {
                role_name: admin_role.to_string(),
                role_id:   admin_role_id,
                secret_id: admin_secret_id,
            },
        })
    }

    /* ----------------------------- KV helpers ----------------------------- */

    async fn kv_put<T: Serialize>(&self, rel_path: &str, doc: &T) -> Result<()> {
        self.client.kv2_write(&self.kv_mount, rel_path, doc).await
    }

    async fn kv_get_opt<T: DeserializeOwned + Send>(&self, rel_path: &str) -> Result<Option<T>> {
        self.client.kv2_read_opt(&self.kv_mount, rel_path).await
    }

    async fn kv_delete_metadata(&self, rel_path: &str) -> Result<()> {
        self.client.kv2_delete_metadata(&self.kv_mount, rel_path).await
    }

    async fn kv_list_opt(&self, rel_path: &str) -> Result<Option<Vec<String>>> {
        self.client.kv2_list_opt(&self.kv_mount, rel_path).await
    }

    /* ----------------------------- Index helpers ----------------------------- */

    async fn index_read(&self, rel_path: &str) -> Result<IndexDoc> {
        Ok(self.kv_get_opt::<IndexDoc>(rel_path).await?.unwrap_or_default())
    }

    async fn index_write(&self, rel_path: &str, idx: &IndexDoc) -> Result<()> {
        if idx.bucket_ids.is_empty() {
            self.kv_delete_metadata(rel_path).await?;
        } else {
            self.kv_put(rel_path, idx).await?;
        }
        Ok(())
    }

    async fn index_add_bucket(&self, rel_path: &str, bucket_id: &str) -> Result<()> {
        let mut idx = self.index_read(rel_path).await?;
        if !idx.bucket_ids.iter().any(|x| x == bucket_id) {
            idx.bucket_ids.push(bucket_id.to_string());
            idx.bucket_ids.sort();
            idx.bucket_ids.dedup();
            self.index_write(rel_path, &idx).await?;
        }
        Ok(())
    }

    async fn index_remove_bucket(&self, rel_path: &str, bucket_id: &str) -> Result<()> {
        let mut idx = self.index_read(rel_path).await?;
        let before = idx.bucket_ids.len();
        idx.bucket_ids.retain(|x| x != bucket_id);
        if idx.bucket_ids.len() != before {
            self.index_write(rel_path, &idx).await?;
        }
        Ok(())
    }

    /// The index a grant to this principal belongs in. The **only** place that
    /// mapping is made, and an exhaustive match, so a new `Principal` variant
    /// is a compile error here rather than a grant that quietly never gets
    /// indexed.
    fn idx_for_principal(&self, p: &Principal) -> String {
        match p {
            Principal::AccessKey { access_key } => self.layout.idx_access_key(access_key),
            Principal::Uid { uid } => self.layout.idx_uid_grant(*uid),
            Principal::GroupName { name } => self.layout.idx_group(name),
        }
    }

    async fn add_bucket_to_indices(&self, bucket_id: &str, acl: &[AclEntry]) -> Result<()> {
        for e in acl {
            self.index_add_bucket(&self.idx_for_principal(&e.principal), bucket_id).await?;
        }
        Ok(())
    }

    async fn remove_bucket_from_indices(&self, bucket_id: &str, acl: &[AclEntry]) -> Result<()> {
        for e in acl {
            self.index_remove_bucket(&self.idx_for_principal(&e.principal), bucket_id)
                .await?;
        }
        Ok(())
    }

    /* ----------------------------- Users ----------------------------- */

    pub async fn upsert_user(&self, mut user: UserDoc) -> Result<()> {
        if user.secret_key.trim().is_empty() {
            return Err(anyhow!("user.secret_key must not be empty"));
        }
        if user.username.trim().is_empty() {
            return Err(anyhow!("user.username must not be empty"));
        }

        user.access_key = user.access_key.trim().to_string();
        user.secret_key = user.secret_key.trim().to_string();
        user.username = user.username.trim().to_string();

        // Access key is stored as a KV path segment (`users/<access_key>`) and
        // must agree with the ACL access-key principal allowlist, so a created
        // user can always be named by a grant. Rejects empty too.
        s32p_directory::validate_access_key(&user.access_key)?;

        self.kv_put(&self.layout.user(&user.access_key), &user).await?;
        Ok(())
    }

    pub async fn get_user(&self, access_key: &str) -> Result<Option<UserDoc>> {
        let ak = access_key.trim();
        if ak.is_empty() {
            return Err(anyhow!("access_key must not be empty"));
        }
        self.kv_get_opt::<UserDoc>(&self.layout.user(ak)).await
    }

    pub async fn delete_user(&self, access_key: &str, cleanup_acls: bool) -> Result<()> {
        let ak = access_key.trim();
        if ak.is_empty() {
            return Err(anyhow!("access_key must not be empty"));
        }

        if cleanup_acls {
            let idx = self.index_read(&self.layout.idx_access_key(ak)).await?;
            for bucket_id in idx.bucket_ids {
                if let Some(mut b) =
                    self.kv_get_opt::<BucketDoc>(&self.layout.bucket(&bucket_id)).await?
                {
                    let before = b.acl.len();
                    b.acl.retain(|e| match &e.principal {
                        Principal::AccessKey { access_key } => access_key != ak,
                        _ => true,
                    });
                    if b.acl.len() != before {
                        self.set_bucket_acl(&bucket_id, b.acl).await?;
                    }
                }
            }
        }

        self.kv_delete_metadata(&self.layout.user(ak)).await?;
        self.kv_delete_metadata(&self.layout.idx_access_key(ak)).await?;
        Ok(())
    }

    pub async fn list_users(&self) -> Result<Vec<UserDoc>> {
        let mut out = Vec::new();

        let Some(keys) = self.kv_list_opt(&self.layout.users_root()).await? else {
            return Ok(out);
        };

        for k in keys {
            let k = k.trim_end_matches('/');
            if k.is_empty() {
                continue;
            }
            if let Some(u) = self.kv_get_opt::<UserDoc>(&self.layout.user(k)).await? {
                out.push(u);
            }
        }

        out.sort_by(|a, b| a.access_key.cmp(&b.access_key));
        Ok(out)
    }

    /* -------------------------- Canonical names -------------------------- */

    /// Try to record `bucket_id` as the holder of `name` in `owner_uid`'s
    /// namespace. `cas = 0` makes this a claim: concurrent attempts serialise
    /// in the directory and exactly one wins.
    async fn claim_name(
        &self,
        owner_uid: Option<u32>,
        name: &str,
        bucket_id: &str,
    ) -> Result<NameClaim> {
        let path = self.layout.idx_name(owner_uid, name);
        let doc = NameClaimDoc { bucket_id: bucket_id.to_string() };

        match self.client.kv2_write_cas(&self.kv_mount, &path, &doc, 0).await? {
            CasOutcome::Written => Ok(NameClaim::Claimed),
            CasOutcome::Conflict => {
                // Somebody holds it. Who decides whether this is a no-op or a
                // refusal, so read it back rather than guessing.
                match self.kv_get_opt::<NameClaimDoc>(&path).await? {
                    Some(held) if held.bucket_id == bucket_id => Ok(NameClaim::AlreadyOurs),
                    Some(held) => Ok(NameClaim::HeldByOther(held.bucket_id)),
                    // Claimed and released between our write and our read. Rare
                    // and self-correcting: the caller retries or the next write
                    // claims it.
                    None => Ok(NameClaim::Vanished),
                }
            }
        }
    }

    /// Drop a claim, but only if it still points at `bucket_id`. Guarding on
    /// the holder keeps a late delete from freeing a name somebody else has
    /// since taken.
    async fn release_name(
        &self,
        owner_uid: Option<u32>,
        name: &str,
        bucket_id: &str,
    ) -> Result<()> {
        let path = self.layout.idx_name(owner_uid, name);
        match self.kv_get_opt::<NameClaimDoc>(&path).await? {
            Some(held) if held.bucket_id == bucket_id => {
                self.kv_delete_metadata(&path).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Enforce the claim for a bucket that is being created, renamed, or having
    /// its owner changed.
    ///
    /// **An owned name is enforced; an owner-less one is only recorded.** For a
    /// real owner a taken name is a refusal — that is the whole point of the
    /// index, and self-service registration needs a definite answer. For
    /// `_operator` a duplicate is reported and allowed through: operators have
    /// always been able to create two buckets with the same name, resolution
    /// shadows the loser deterministically, and turning that into a hard error
    /// would break existing workflows to enforce a namespace nobody registers
    /// into.
    async fn reserve_name(
        &self,
        owner_uid: Option<u32>,
        name: &str,
        bucket_id: &str,
    ) -> Result<()> {
        match self.claim_name(owner_uid, name, bucket_id).await? {
            NameClaim::Claimed | NameClaim::AlreadyOurs => Ok(()),
            NameClaim::Vanished => Ok(()),
            NameClaim::HeldByOther(holder) => {
                if owner_uid.is_none() {
                    tracing::warn!(
                        name,
                        bucket_id,
                        holder = holder.as_str(),
                        "two owner-less buckets share a name; resolution will shadow one of \
                         them. Rename one, or give them owners."
                    );
                    return Ok(());
                }
                Err(anyhow!(
                    "name {name:?} is already used by bucket {holder} for this owner; \
                     pick another name"
                ))
            }
        }
    }

    /* ----------------------------- Buckets ----------------------------- */

    pub async fn create_bucket(
        &self,
        name: &str,
        data_path: &str,
        acl: Vec<AclEntry>,
    ) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let bucket = BucketDoc {
            id: id.clone(),
            name: name.to_string(),
            data_path: data_path.to_string(),
            acl,
            // Operator-created: no owner, so no privileged namespace. Ownership
            // arrives with self-service registration and `bucket set-owner`.
            owner_uid: None,
            created_at: Some(s32p_directory::now_unix()),
        };
        self.upsert_bucket(bucket).await?;
        Ok(id)
    }

    pub async fn upsert_bucket(&self, mut bucket: BucketDoc) -> Result<()> {
        if bucket.id.trim().is_empty() {
            return Err(anyhow!("bucket.id must not be empty"));
        }
        if bucket.name.trim().is_empty() {
            return Err(anyhow!("bucket.name must not be empty (id={})", bucket.id));
        }
        if bucket.data_path.trim().is_empty() {
            return Err(anyhow!("bucket.data_path must not be empty (id={})", bucket.id));
        }

        bucket.id = bucket.id.trim().to_string();
        bucket.name = bucket.name.trim().to_string();
        bucket.data_path = bucket.data_path.trim().to_string();
        s32p_directory::validate_bucket_name(&bucket.name)
            .with_context(|| format!("bucket id {}", bucket.id))?;
        s32p_directory::validate_acl(&bucket.acl)
            .with_context(|| format!("bucket {} ({})", bucket.id, bucket.name))?;
        let existing = self.kv_get_opt::<BucketDoc>(&self.layout.bucket(&bucket.id)).await?;
        if let Some(old) = &existing {
            // Re-writing a bucket must not re-date it or its standing grants:
            // `created_at` decides who keeps a contested name (resolve.rs).
            bucket.created_at = old.created_at.or(bucket.created_at);
            bucket.acl = s32p_directory::inherit_acl_created_at(&old.acl, bucket.acl);
        }
        bucket.acl = normalize_acl(bucket.acl);

        // Claim the name before the document is written, so a refused claim
        // leaves nothing behind. On a rename the old claim is released only
        // after the new one succeeds — the reverse order would free the old
        // name and then fail, leaving the bucket holding neither.
        let previous_name_claim = existing
            .as_ref()
            .filter(|old| old.name != bucket.name || old.owner_uid != bucket.owner_uid)
            .map(|old| (old.owner_uid, old.name.clone()));
        self.reserve_name(bucket.owner_uid, &bucket.name, &bucket.id).await?;

        if let Some(old) = existing {
            let old_acl = normalize_acl(old.acl);
            let new_acl = bucket.acl.clone();

            // Diff on the principals themselves, never on a parsed
            // `principal_key` string: the string form needs a catch-all arm,
            // and a catch-all here means a grant kind the dispatch does not
            // know is stored in the document but never indexed — invisible to
            // the read path, with nothing to warn about it.
            let old_by_key: HashMap<String, Principal> = old_acl
                .iter()
                .map(|e| (principal_key(&e.principal), e.principal.clone()))
                .collect();
            let new_by_key: HashMap<String, Principal> = new_acl
                .iter()
                .map(|e| (principal_key(&e.principal), e.principal.clone()))
                .collect();

            for (key, principal) in &old_by_key {
                if !new_by_key.contains_key(key) {
                    self.index_remove_bucket(&self.idx_for_principal(principal), &bucket.id)
                        .await?;
                }
            }
            for (key, principal) in &new_by_key {
                if !old_by_key.contains_key(key) {
                    self.index_add_bucket(&self.idx_for_principal(principal), &bucket.id).await?;
                }
            }
        } else {
            self.add_bucket_to_indices(&bucket.id, &bucket.acl).await?;
        }

        self.kv_put(&self.layout.bucket(&bucket.id), &bucket).await?;

        if let Some((old_owner, old_name)) = previous_name_claim {
            self.release_name(old_owner, &old_name, &bucket.id).await?;
        }
        Ok(())
    }

    pub async fn delete_bucket(&self, bucket_id: &str) -> Result<()> {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }

        let Some(bucket) = self.kv_get_opt::<BucketDoc>(&self.layout.bucket(bid)).await? else {
            return Ok(());
        };

        self.remove_bucket_from_indices(bid, &bucket.acl).await?;
        self.release_name(bucket.owner_uid, &bucket.name, bid).await?;
        self.kv_delete_metadata(&self.layout.bucket(bid)).await?;
        Ok(())
    }

    pub async fn list_buckets(&self) -> Result<Vec<BucketDoc>> {
        let mut out = Vec::new();

        let Some(keys) = self.kv_list_opt(&self.layout.buckets_root()).await? else {
            return Ok(out);
        };

        for k in keys {
            let k = k.trim_end_matches('/');
            if k.is_empty() {
                continue;
            }
            if let Some(b) = self.kv_get_opt::<BucketDoc>(&self.layout.bucket(k)).await? {
                out.push(b);
            }
        }

        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub async fn set_bucket_acl(&self, bucket_id: &str, acl: Vec<AclEntry>) -> Result<()> {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }

        let Some(mut bucket) = self.kv_get_opt::<BucketDoc>(&self.layout.bucket(bid)).await? else {
            return Err(anyhow!("bucket not found: {bid}"));
        };

        bucket.acl = acl;
        self.upsert_bucket(bucket).await?;
        Ok(())
    }

    pub async fn get_bucket(&self, bucket_id: &str) -> Result<Option<BucketDoc>> {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }
        self.kv_get_opt::<BucketDoc>(&self.layout.bucket(bid)).await
    }

    /// Grant one person access to one bucket, by uid.
    ///
    /// Add-or-replace on that one principal; every other grant is left alone,
    /// which is what makes this safe to run against a live bucket where
    /// `set_bucket_acl` would replace the whole list. A re-share keeps the
    /// original `created_at`, so re-stating a grant does not cost the recipient
    /// their incumbency on a contested name (`resolve`).
    pub async fn share_bucket(
        &self,
        bucket_id: &str,
        uid: u32,
        access: AccessLevel,
        share_as: Option<String>,
    ) -> Result<()> {
        if let Some(name) = &share_as {
            validate_bucket_name(name).context("share_as")?;
        }

        let Some(bucket) = self.get_bucket(bucket_id).await? else {
            return Err(anyhow!("bucket not found: {}", bucket_id.trim()));
        };

        let previous = bucket
            .acl
            .iter()
            .find(|e| matches!(&e.principal, Principal::Uid { uid: u } if *u == uid));
        let created_at = previous.and_then(|e| e.created_at).or_else(|| Some(now_unix()));

        let mut acl: Vec<AclEntry> = bucket
            .acl
            .iter()
            .filter(|e| !matches!(&e.principal, Principal::Uid { uid: u } if *u == uid))
            .cloned()
            .collect();
        acl.push(AclEntry { principal: Principal::Uid { uid }, access, share_as, created_at });

        self.set_bucket_acl(bucket_id, acl).await
    }

    /// Withdraw one person's grant. `false` if they had none.
    pub async fn unshare_bucket(&self, bucket_id: &str, uid: u32) -> Result<bool> {
        let Some(bucket) = self.get_bucket(bucket_id).await? else {
            return Err(anyhow!("bucket not found: {}", bucket_id.trim()));
        };
        let before = bucket.acl.len();
        let acl: Vec<AclEntry> = bucket
            .acl
            .into_iter()
            .filter(|e| !matches!(&e.principal, Principal::Uid { uid: u } if *u == uid))
            .collect();
        if acl.len() == before {
            return Ok(false);
        }
        self.set_bucket_acl(bucket_id, acl).await?;
        Ok(true)
    }

    /// Create any missing name claims for existing buckets. The one-off
    /// migration for a directory that predates the index. Returns how many
    /// claims were written.
    ///
    /// Idempotent and non-destructive: a name already claimed by its own bucket
    /// is left alone, and a name claimed by a *different* bucket is reported
    /// rather than stolen — that is a pre-existing duplicate, which resolution
    /// already handles by shadowing, and picking a winner here would change
    /// which bucket a user's scripts reach.
    pub async fn reindex_names(&self, buckets: &[BucketDoc]) -> Result<usize> {
        let mut written = 0usize;
        for b in buckets {
            match self.claim_name(b.owner_uid, &b.name, &b.id).await? {
                NameClaim::Claimed => written += 1,
                NameClaim::AlreadyOurs | NameClaim::Vanished => {}
                NameClaim::HeldByOther(holder) => {
                    tracing::warn!(
                        name = b.name.as_str(),
                        bucket_id = b.id.as_str(),
                        owner_uid = ?b.owner_uid,
                        holder = holder.as_str(),
                        "name already claimed by another bucket; leaving the existing claim in \
                         place. Rename one of them to resolve it."
                    );
                }
            }
        }
        Ok(written)
    }

    /* ----------------------------- Aliases ----------------------------- */

    pub async fn get_alias(&self, uid: u32) -> Result<AliasDoc> {
        Ok(self
            .kv_get_opt::<AliasDoc>(&self.layout.aliases(uid))
            .await?
            .unwrap_or_default())
    }

    /// Give one user a local name for one bucket.
    ///
    /// Two rules are enforced here rather than at the caller, because both are
    /// properties of the data and every write path has to honour them:
    ///
    /// * **The name is held to the bucket-name rules.** An alias becomes a
    ///   `BucketView::bucket_name`, which is staged as a directory name and
    ///   served to S3 clients, so anything a canonical name may not be, an
    ///   alias may not be either.
    /// * **An owner may not alias their own bucket.** Ownership already gives
    ///   `bucket.name` rank 0 and an alias is rank 1, so the alias could never
    ///   take effect (`resolve`). Storing a setting that provably does nothing
    ///   is worse than refusing it: the user would rename a bucket, see no
    ///   change, and have nothing to look at. Owners rename the bucket itself.
    pub async fn set_alias(&self, uid: u32, bucket_id: &str, name: &str) -> Result<()> {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }
        validate_bucket_name(name).context("alias name")?;

        // Requiring the bucket to exist catches the typo at the point it is
        // made. A *stale* alias left behind by a deleted bucket stays inert and
        // harmless (see the YAML loader), so this is not an invariant the read
        // path depends on.
        let Some(bucket) = self.kv_get_opt::<BucketDoc>(&self.layout.bucket(bid)).await? else {
            return Err(anyhow!("bucket not found: {bid}"));
        };
        if bucket.owner_uid == Some(uid) {
            return Err(anyhow!(
                "uid {uid} owns bucket {bid}, so an alias on it would never apply: \
                 rename the bucket instead of aliasing it"
            ));
        }

        let mut doc = self.get_alias(uid).await?;
        doc.names.insert(bid.to_string(), name.to_string());
        self.kv_put(&self.layout.aliases(uid), &doc).await?;
        Ok(())
    }

    /// Drop one user's local name for one bucket. Removing the last alias
    /// deletes the document rather than leaving an empty one behind.
    pub async fn remove_alias(&self, uid: u32, bucket_id: &str) -> Result<bool> {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }

        let mut doc = self.get_alias(uid).await?;
        if doc.names.remove(bid).is_none() {
            return Ok(false);
        }
        if doc.names.is_empty() {
            self.kv_delete_metadata(&self.layout.aliases(uid)).await?;
        } else {
            self.kv_put(&self.layout.aliases(uid), &doc).await?;
        }
        Ok(true)
    }

    /// Every user's alias document, keyed by uid. Used by the YAML export so
    /// an export/import cycle does not silently drop local names.
    pub async fn list_aliases(&self) -> Result<BTreeMap<u32, AliasDoc>> {
        let mut out = BTreeMap::new();

        let Some(keys) = self.kv_list_opt(&self.layout.aliases_root()).await? else {
            return Ok(out);
        };

        for k in keys {
            let k = k.trim_end_matches('/');
            if k.is_empty() {
                continue;
            }
            let Ok(uid) = k.parse::<u32>() else {
                tracing::warn!(key = k, "alias document key is not a uid; skipping it");
                continue;
            };
            if let Some(doc) = self.kv_get_opt::<AliasDoc>(&self.layout.aliases(uid)).await?
                && !doc.names.is_empty()
            {
                out.insert(uid, doc);
            }
        }

        Ok(out)
    }

    /* ----------------------------- Import / Export ----------------------------- */

    pub async fn export_yaml_string(&self) -> Result<String> {
        let users = self.list_users().await?;
        let buckets = self.list_buckets().await?;
        let aliases = self.list_aliases().await?;

        let root = DirectoryFileV1 { version: 1, users, buckets, aliases };

        render_directory_yaml_string(&root)
    }

    pub async fn export_yaml_file(&self, path: &str) -> Result<()> {
        use std::{
            fs::{self, OpenOptions, Permissions},
            io::Write,
            os::unix::fs::{OpenOptionsExt, PermissionsExt},
        };
        let s = self.export_yaml_string().await?;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("open yaml file {path}"))?;
        f.write_all(s.as_bytes()).with_context(|| format!("write yaml file {path}"))?;
        fs::set_permissions(path, Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 yaml file {path}"))?;
        Ok(())
    }

    async fn purge_tree(&self, rel_path: &str) -> Result<()> {
        let mut stack: Vec<String> = vec![rel_path.trim_matches('/').to_string()];

        while let Some(cur_rel) = stack.pop() {
            let full = self.layout.join(&cur_rel);

            let Some(keys) = self.kv_list_opt(&full).await? else {
                continue;
            };

            for k in keys {
                if k.ends_with('/') {
                    let subdir = k.trim_end_matches('/');
                    let next_rel = if cur_rel.is_empty() {
                        subdir.to_string()
                    } else {
                        format!("{}/{}", cur_rel, subdir)
                    };
                    stack.push(next_rel);
                } else {
                    let leaf_rel =
                        if cur_rel.is_empty() { k.clone() } else { format!("{}/{}", cur_rel, k) };
                    let leaf_full = self.layout.join(&leaf_rel);
                    self.kv_delete_metadata(&leaf_full).await?;
                }
            }
        }

        Ok(())
    }

    pub async fn import_yaml_string(&self, yaml: &str, replace: bool) -> Result<()> {
        let root = parse_directory_yaml_str(yaml)?;

        if replace {
            self.purge_tree("users").await?;
            self.purge_tree("buckets").await?;
            self.purge_tree("index").await?;
            self.purge_tree("aliases").await?;
        }

        for u in root.users {
            self.upsert_user(u).await?;
        }

        for mut b in root.buckets {
            b.acl = normalize_acl(b.acl);
            self.upsert_bucket(b).await?;
        }

        // Written directly rather than through `set_alias`: the buckets are in
        // place by now, but an imported document may legitimately carry an
        // alias whose bucket the import does not include, and the whole point
        // of an import is to reproduce the document it was given.
        for (uid, doc) in root.aliases {
            if doc.names.is_empty() {
                continue;
            }
            self.kv_put(&self.layout.aliases(uid), &doc).await?;
        }

        Ok(())
    }

    pub async fn import_yaml_file(&self, path: &str, replace: bool) -> Result<()> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read yaml file {path}"))?;
        self.import_yaml_string(&text, replace).await
    }

    /* ----------------------------- VersityGW IAM JSON import ----------------------------- */

    /// Import users from a VersityGW IAM JSON string. Always merges (existing
    /// users with the same access_key are overwritten). Buckets/ACLs are not
    /// touched: VG IAM has no bucket concept.
    pub async fn import_versity_iam_string(
        &self,
        json: &str,
        filter: &crate::versity_iam::ImportFilter,
        on_missing: crate::versity_iam::OnMissingUser,
    ) -> Result<crate::versity_iam::ImportReport> {
        let file = crate::versity_iam::parse_versity_iam_str(json)?;
        let (users, report) =
            crate::versity_iam::versity_iam_to_user_docs(&file, filter, on_missing)?;
        for u in users {
            self.upsert_user(u).await?;
        }
        Ok(report)
    }

    pub async fn import_versity_iam_file(
        &self,
        path: &str,
        filter: &crate::versity_iam::ImportFilter,
        on_missing: crate::versity_iam::OnMissingUser,
    ) -> Result<crate::versity_iam::ImportReport> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read versity iam file {path}"))?;
        self.import_versity_iam_string(&text, filter, on_missing).await
    }
}
