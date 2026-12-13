use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
};

use anyhow::{Context, Result, anyhow};
pub use s32p_directory::openbao_client::OpenBaoAuth;
use s32p_directory::{
    DirectoryFileV1,
    directory::{
        browse::{
            BrowseIndexDoc, BrowseNameClaimDoc, check_browse_names_unique,
            inherit_browse_acl_created_at, normalize_browse_acl, validate_browse_root,
            validate_browse_root_id, with_browse_grant, without_browse_grant,
        },
        layout::{
            DirectoryLayout, IndexDoc, KeyIndexDoc, NameClaimDoc, OPERATOR_NAMESPACE,
            check_owned_names_unique, check_public_names_unique, normalize_acl, principal_key,
            validate_bucket_id, validate_bucket_name, validate_group_name, validate_public_doc,
        },
    },
    now_unix,
    openbao_client::{CasOutcome, OpenBaoClient, SecretIdInfo, build_openbao_http_client},
    parse_directory_yaml_str, render_directory_yaml_string,
    types::{
        AccessLevel, AclEntry, AliasDoc, BrowseGrant, BrowseRootDoc, BucketDoc, Principal,
        PublicDoc, UserDoc,
    },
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

/// What publishing or re-publishing a bucket did (companion §17.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicWrite {
    /// The bucket was not public; it is now, under `name`.
    Published { name: String },
    /// It was public under `old`; it is now public under `name` (a suffix
    /// change or a prefix rotation).
    Renamed { old: String, name: String },
    /// It was already public under this name, and only another field changed
    /// (the `listable` flag, §17.10 Q8).
    Updated { name: String },
    /// It was already public under this name with these settings; nothing was
    /// written.
    Unchanged,
    /// The bucket is not the caller's (or does not exist); nothing was written.
    NotTheirs,
}

/// A public name is held by another bucket. Surfaced as a typed error so the
/// admin API can answer `public_name_taken` (409) instead of a bare string
/// match; a retry mints a new random prefix, so the caller should retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicNameTaken {
    pub name:   String,
    pub holder: String,
}

impl fmt::Display for PublicNameTaken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "public name {:?} is already published by bucket {}", self.name, self.holder)
    }
}

impl std::error::Error for PublicNameTaken {}

/// Why a claim has nothing behind it any more.
///
/// Both cases are the residue of a failure between the two writes that make
/// a rename: [`OpenBaoAdmin::upsert_bucket`] claims the new name *before* it
/// writes the document and releases the old claim *after*, so an interruption
/// in either gap leaves a claim the document does not corroborate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaleReason {
    /// No bucket with that id exists any more.
    Vanished,
    /// The bucket exists but is not called this, or has a different owner.
    /// Its real claim is under another key.
    Moved,
}

/// A claim no bucket backs. Removing it is what makes the name usable
/// again; leaving it there blocks the name for that owner forever, because
/// nothing else in the system ever looks at a claim it did not expect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleClaim {
    pub owner_uid: Option<u32>,
    pub name:      String,
    /// The bucket id the claim names.
    pub bucket_id: String,
    pub reason:    StaleReason,
}

/// What one reconcile pass found, and what it did about it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameIndexReport {
    /// Buckets with no claim on their own name. Written on a write run.
    pub missing:        Vec<(Option<u32>, String, String)>,
    pub claims_written: usize,
    /// Claims with no bucket behind them. Deleted on a write run.
    pub stale:          Vec<StaleClaim>,
    pub claims_removed: usize,
    /// Claims that look stale but are younger than the grace period, so
    /// they were left alone. A registration between its two writes looks
    /// exactly like an abandoned claim, and deleting one would hand its name
    /// to somebody else.
    pub too_young:      usize,
    /// Two buckets of **one owner** under one name, as `(owner, name,
    /// bucket_id, the bucket the claim names)`. Nothing here can repair it —
    /// which of them keeps the name is the owner's to say — but nothing else
    /// reports it either: `check_owned_names_unique` runs only on an import.
    /// Owner-less duplicates are not listed: the `_operator` namespace has
    /// always tolerated them and resolution shadows the loser deterministically.
    pub duplicates:     Vec<(Option<u32>, String, String, String)>,
}

impl NameIndexReport {
    /// Whether the index and the documents disagree at all — what a monitoring
    /// check watches.
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.stale.is_empty() && self.duplicates.is_empty()
    }

    /// Whether anything is left for another pass: the exit-code condition for
    /// the CLI. A write run repairs what it found, so what is left of it is a
    /// claim too young to judge and a duplicate name, which no repair can
    /// settle — which of the two buckets keeps the name is the owner's to say.
    pub fn outstanding(&self, wrote: bool) -> bool {
        if wrote { self.too_young > 0 || !self.duplicates.is_empty() } else { !self.is_clean() }
    }
}

/// How often a change to a uid's key index is tried when another writer
/// changed the index between the read and the write.
/// Give `principal` a grant on `bucket`, replacing one it already holds: the
/// edit every share makes, whoever makes it. A replaced grant keeps its
/// `created_at`, so re-stating a share does not cost the recipient their
/// incumbency on a contested name (`resolve`); a new one is dated now.
pub fn put_grant(
    bucket: &mut BucketDoc,
    principal: Principal,
    access: AccessLevel,
    share_as: Option<String>,
) {
    let created_at = bucket
        .acl
        .iter()
        .find(|e| e.principal == principal)
        .and_then(|e| e.created_at)
        .or_else(|| Some(now_unix()));
    bucket.acl.retain(|e| e.principal != principal);
    bucket.acl.push(AclEntry { principal, access, share_as, created_at });
}

const KEY_INDEX_ATTEMPTS: usize = 8;

/// The same, for a bucket's grant index.
const INDEX_ATTEMPTS: usize = 8;

/// How often a name claim is tried when the claim standing in its way is
/// released while it is being read back.
const CLAIM_ATTEMPTS: usize = 8;

/// How often a change to a bucket document is tried when another writer
/// changed the document between the read and the write. Each attempt is
/// computed afresh from what is stored then, so a retry is never a blind
/// overwrite.
const BUCKET_WRITE_ATTEMPTS: usize = 8;

/// Why an entry in a uid's key index names no key of that uid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaleKeyReason {
    /// No key by that name exists.
    Vanished,
    /// The key exists and belongs to this uid instead.
    OtherUid(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleKeyEntry {
    pub uid:        u32,
    pub access_key: String,
    pub reason:     StaleKeyReason,
}

/// What one [`OpenBaoAdmin::reindex_keys`] pass found, and what it did about it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyIndexReport {
    /// Keys their uid's index does not name, as `(uid, access_key)`. Added on a
    /// write run. Only an interruption between the two writes of an older
    /// build, or a directory written before the index, leaves one.
    pub missing:         Vec<(u32, String)>,
    pub entries_written: usize,
    /// Entries naming no key of their uid. Removed on a write run.
    pub stale:           Vec<StaleKeyEntry>,
    pub entries_removed: usize,
    /// Entries that look stale, in an index written within the grace period,
    /// so they were left alone: a key being created has its entry before its
    /// document.
    pub too_young:       usize,
}

impl KeyIndexReport {
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.stale.is_empty()
    }

    /// Whether anything is left for another pass. What a run answers with, and
    /// the two runs mean different things by it: a check run found something,
    /// or a write run could not repair everything it was asked to — which is
    /// only ever an entry too young to judge, since every other finding is
    /// repaired or raised.
    pub fn outstanding(&self, wrote: bool) -> bool {
        if wrote { self.too_young > 0 } else { !self.is_clean() }
    }
}

/// One uid's key index as stored.
struct KeyIndexRow {
    uid:         u32,
    access_keys: Vec<String>,
    /// When the index was last written, by the directory's clock.
    written_at:  Option<i64>,
}

/// What the key index should gain and lose to agree with the key documents.
///
/// Pure, so the rules are tested without a directory. An entry's age is its
/// index's: the directory keeps one time per document, the time of its latest
/// write, and an entry is never younger than that — so an index untouched for
/// the grace period holds no entry of a creation still in flight. An unknown
/// age counts as too young.
fn plan_key_index(
    users: &[UserDoc],
    rows: &[KeyIndexRow],
    now: i64,
    min_age_secs: i64,
) -> KeyIndexReport {
    let uid_of: HashMap<&str, u32> = users.iter().map(|u| (u.access_key.as_str(), u.uid)).collect();
    let indexed: HashSet<(u32, &str)> = rows
        .iter()
        .flat_map(|row| row.access_keys.iter().map(move |key| (row.uid, key.as_str())))
        .collect();

    let mut report = KeyIndexReport::default();
    for row in rows {
        let old_enough = row.written_at.is_some_and(|at| now.saturating_sub(at) >= min_age_secs);
        for key in &row.access_keys {
            let reason = match uid_of.get(key.as_str()) {
                Some(&uid) if uid == row.uid => continue,
                Some(&uid) => StaleKeyReason::OtherUid(uid),
                None => StaleKeyReason::Vanished,
            };
            if !old_enough {
                report.too_young += 1;
                continue;
            }
            report
                .stale
                .push(StaleKeyEntry { uid: row.uid, access_key: key.clone(), reason });
        }
    }
    for user in users {
        if !indexed.contains(&(user.uid, user.access_key.as_str())) {
            report.missing.push((user.uid, user.access_key.clone()));
        }
    }

    report.missing.sort();
    report.stale.sort_by(|a, b| (a.uid, &a.access_key).cmp(&(b.uid, &b.access_key)));
    report
}

/// What a key written without `upsert_user`'s trimming must already be.
fn validate_key(key: &UserDoc) -> Result<()> {
    if key.secret_key.is_empty() {
        return Err(anyhow!("a key's secret must not be empty"));
    }
    if key.username.trim().is_empty() {
        return Err(anyhow!("a key's username must not be empty"));
    }
    s32p_directory::directory::layout::validate_new_access_key(&key.access_key)
}

/// One claim as the index holds it.
struct ClaimRow {
    owner_uid:  Option<u32>,
    name:       String,
    bucket_id:  String,
    /// From the directory's clock; `None` if it reported none.
    created_at: Option<i64>,
}

/// One public-name claim as the index holds it, for the repair pass.
struct PublicClaimRow {
    name:       String,
    bucket_id:  String,
    /// From the directory's clock; `None` if it reported none.
    created_at: Option<i64>,
}

/// A public-name claim no bucket backs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicStaleClaim {
    pub name:      String,
    pub bucket_id: String,
    pub reason:    StaleReason,
}

/// What one reconcile pass over the public-name index found, and did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublicNameIndexReport {
    /// Public buckets with no claim on their public name. Written on a write run.
    pub missing:        Vec<(String, String)>,
    pub claims_written: usize,
    /// Claims with no bucket behind them. Deleted on a write run.
    pub stale:          Vec<PublicStaleClaim>,
    pub claims_removed: usize,
    /// Claims that look stale but are younger than the grace period, so they
    /// were left alone: a publish between its two writes looks exactly like an
    /// abandoned claim.
    pub too_young:      usize,
    /// Two buckets published under one public name, as `(name, bucket_id, the
    /// bucket the claim names)`. No repair can settle which keeps it.
    pub duplicates:     Vec<(String, String, String)>,
}

impl PublicNameIndexReport {
    /// Whether the index and the documents disagree at all.
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.stale.is_empty() && self.duplicates.is_empty()
    }

    /// Whether anything is left for another pass: the exit-code condition for
    /// the CLI.
    pub fn outstanding(&self, wrote: bool) -> bool {
        if wrote { self.too_young > 0 || !self.duplicates.is_empty() } else { !self.is_clean() }
    }
}

#[derive(Clone, Debug)]
pub struct AppRoleCredentials {
    pub role_name: String,
    pub role_id:   String,
    pub secret_id: String,
}

/// What one `setup` run issued: one entry per role it was asked to set up.
#[derive(Clone, Debug, Default)]
pub struct SetupResult {
    pub proxy:  Option<AppRoleCredentials>,
    pub admin:  Option<AppRoleCredentials>,
    pub admind: Option<AppRoleCredentials>,
}

/// The metadata key a secret id's host is recorded under.
pub const HOST_METADATA_KEY: &str = "s32p_host";

/// What every secret id a `setup` run issues carries: the host that will hold
/// it, and the addresses it (and the tokens it logs in to) is accepted from.
/// Both empty: a plain secret id, bound by its role only.
#[derive(Clone, Debug, Default)]
pub struct SecretIdBinding {
    pub host:  Option<String>,
    pub cidrs: Vec<String>,
}

/// What one `setup` run does beyond the fixed structure: which roles, bound
/// to which addresses, and what their new secret ids carry.
#[derive(Clone, Debug)]
pub struct SetupPlan {
    pub roles:   SetupRoles,
    pub cidrs:   RoleCidrs,
    pub binding: SecretIdBinding,
}

/// The roles a `setup` run writes, binds and issues secret ids for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupRoles {
    pub proxy:  bool,
    pub admin:  bool,
    pub admind: bool,
}

impl SetupRoles {
    pub const ALL: SetupRoles = SetupRoles { proxy: true, admin: true, admind: true };

    pub fn is_empty(&self) -> bool {
        !(self.proxy || self.admin || self.admind)
    }
}

/// The proxy's AppRole: read-only on the directory.
pub const PROXY_ROLE: &str = "s32p-proxy";
/// The operator's AppRole, for `s32p-ctl`: read and write.
pub const ADMIN_ROLE: &str = "s32p-admin";
/// `s32p-admind`'s AppRole: read and write, under a policy of its own so that
/// it can be narrowed, bound and revoked apart from the operator's.
pub const ADMIND_ROLE: &str = "s32p-admind";

/// The source addresses each role is bound to (`secret_id_bound_cidrs` and
/// `token_bound_cidrs`). `None` leaves a role's binding as it is, so a re-run
/// of setup that names no address keeps one set earlier.
#[derive(Clone, Debug, Default)]
pub struct RoleCidrs {
    pub proxy:  Option<Vec<String>>,
    pub admin:  Option<Vec<String>>,
    pub admind: Option<Vec<String>>,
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
        plan: &SetupPlan,
    ) -> Result<SetupResult> {
        let SetupPlan { roles, cidrs, binding } = plan;
        if roles.is_empty() {
            return Err(anyhow!("setup: no role to set up"));
        }
        let http = build_openbao_http_client()?;
        let client = OpenBaoClient::new_token(address, root_token, http);

        let kv_mount = trim_slashes(&kv_mount);
        let prefix = trim_slashes(&prefix);

        client.ensure_kv_v2_mount(&kv_mount).await?;
        client.enable_auth_approle(&approle_mount).await?;

        let read_policy = format!(
            r#"
path "{kv_mount}/data/{prefix}/*" {{
  capabilities = ["read"]
}}

path "{kv_mount}/metadata/{prefix}/*" {{
  capabilities = ["list","read"]
}}
"#
        );

        let write_policy = format!(
            r#"
path "{kv_mount}/data/{prefix}/*" {{
  capabilities = ["create","read","update","delete","list"]
}}

path "{kv_mount}/metadata/{prefix}/*" {{
  capabilities = ["create","read","update","delete","list"]
}}
"#
        );

        // Each role has a policy of the same name. Only the roles asked for are
        // written: a role left out keeps its policy, binding and secret ids.
        let mut metadata = BTreeMap::new();
        if let Some(host) = &binding.host {
            metadata.insert(HOST_METADATA_KEY.to_string(), host.clone());
        }
        let mut result = SetupResult::default();
        let wanted = [
            (roles.proxy, PROXY_ROLE, &read_policy, &cidrs.proxy, &mut result.proxy),
            (roles.admin, ADMIN_ROLE, &write_policy, &cidrs.admin, &mut result.admin),
            (roles.admind, ADMIND_ROLE, &write_policy, &cidrs.admind, &mut result.admind),
        ];
        for (want, role, policy, bound, slot) in wanted {
            if !want {
                continue;
            }
            client.set_acl_policy(role, policy).await?;
            client.set_approle_role(&approle_mount, role, &[role.to_string()]).await?;
            if let Some(bound) = bound {
                client.set_approle_role_cidrs(&approle_mount, role, bound).await?;
            }
            *slot = Some(AppRoleCredentials {
                role_name: role.to_string(),
                role_id:   client.read_approle_role_id(&approle_mount, role).await?,
                secret_id: client
                    .generate_approle_secret_id_with(
                        &approle_mount,
                        role,
                        &metadata,
                        &binding.cidrs,
                    )
                    .await
                    .with_context(|| format!("issuing a secret id for {role}"))?,
            });
        }
        Ok(result)
    }

    /* ----------------------------- AppRole secret ids ----------------------------- */

    /// Every secret id of `role`, oldest first. One that disappears between
    /// the listing and its lookup is left out.
    pub async fn list_secret_ids(
        &self,
        approle_mount: &str,
        role: &str,
    ) -> Result<Vec<SecretIdInfo>> {
        let accessors = self.client.list_approle_secret_id_accessors(approle_mount, role).await?;
        let mut out = Vec::with_capacity(accessors.len());
        for accessor in accessors {
            if let Some(info) = self
                .client
                .lookup_approle_secret_id_accessor(approle_mount, role, &accessor)
                .await?
            {
                out.push(info);
            }
        }
        out.sort_by(|a, b| {
            a.created_at_nanos
                .unwrap_or(i128::MIN)
                .cmp(&b.created_at_nanos.unwrap_or(i128::MIN))
                .then_with(|| a.accessor.cmp(&b.accessor))
        });
        Ok(out)
    }

    /// The secret id `secret_id` of `role`, by value: what an in-use file holds.
    pub async fn find_secret_id(
        &self,
        approle_mount: &str,
        role: &str,
        secret_id: &str,
    ) -> Result<Option<SecretIdInfo>> {
        self.client.lookup_approle_secret_id(approle_mount, role, secret_id).await
    }

    /// Revoke one secret id of `role` by its accessor.
    pub async fn destroy_secret_id(
        &self,
        approle_mount: &str,
        role: &str,
        accessor: &str,
    ) -> Result<()> {
        self.client
            .destroy_approle_secret_id_accessor(approle_mount, role, accessor)
            .await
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

    /// The newest version at `rel_path`, deleted or not: what a check-and-set
    /// write must name where a document was deleted but its metadata kept.
    /// `0` where nothing was ever written.
    async fn newest_version(&self, rel_path: &str) -> Result<u64> {
        self.client.kv2_current_version(&self.kv_mount, rel_path).await
    }

    /* ----------------------------- Index helpers ----------------------------- */

    async fn index_read(&self, rel_path: &str) -> Result<IndexDoc> {
        Ok(self.kv_get_opt::<IndexDoc>(rel_path).await?.unwrap_or_default())
    }

    /// Make the grant index at `rel_path` name `bucket_id` (`present`) or not.
    /// `true` if the index changed.
    ///
    /// With check-and-set, as the key index is: once people share their own
    /// buckets, two owners sharing to one recipient at once write the same
    /// index, and an entry lost there is a grant the read path never finds — the
    /// share is stored and invisible. An index left empty is written empty
    /// rather than deleted, since a delete cannot be conditional on the version.
    async fn bucket_index_update(
        &self,
        rel_path: &str,
        bucket_id: &str,
        present: bool,
    ) -> Result<bool> {
        let mut deleted = false;
        for _ in 0..INDEX_ATTEMPTS {
            // An index whose newest version is deleted reads as none but keeps
            // its versions, so the `cas = 0` a first write names is refused
            // there for as long as its metadata lives — which would block every
            // write through this index, not just this one. Its newest version
            // is what such a write has to name, and it is read **before** the
            // document, never after: a write landing between the two is then
            // either seen by the read or refused by the version, where the
            // other order would write over it with an index computed without it.
            // Asked only once `cas = 0` has been refused, so an index that is
            // simply new costs no extra round trip.
            let floor = if deleted { self.newest_version(rel_path).await? } else { 0 };
            let read = self.client.kv2_read_with_meta::<IndexDoc>(&self.kv_mount, rel_path).await?;
            deleted = read.is_none();
            let (mut idx, version) = match read {
                Some((idx, meta)) => (idx, meta.version),
                None => (IndexDoc::default(), floor),
            };
            if idx.bucket_ids.iter().any(|x| x == bucket_id) == present {
                return Ok(false);
            }
            if present {
                idx.bucket_ids.push(bucket_id.to_string());
                idx.bucket_ids.sort();
                idx.bucket_ids.dedup();
            } else {
                idx.bucket_ids.retain(|x| x != bucket_id);
            }
            match self.client.kv2_write_cas(&self.kv_mount, rel_path, &idx, version).await? {
                CasOutcome::Written => return Ok(true),
                CasOutcome::Conflict => continue,
            }
        }
        Err(anyhow!(
            "the grant index {rel_path} kept changing while bucket {bucket_id} was being written \
             to it; try again"
        ))
    }

    async fn index_add_bucket(&self, principal: &Principal, bucket_id: &str) -> Result<()> {
        self.bucket_index_update(&self.idx_for_principal(principal), bucket_id, true)
            .await?;
        Ok(())
    }

    /// Take `bucket_id` out of `principal`'s grant index once the bucket no
    /// longer grants it.
    ///
    /// A write of the bucket racing this can grant the principal again and make
    /// sure of the entry, all before this takes it out. So the document is read
    /// again afterwards, and the entry put back if it grants the principal:
    /// whichever of the two finishes last, a grant keeps its entry. The rule
    /// every bucket write follows is that an index may name a bucket that does
    /// not grant its principal — the read path checks the ACL and drops it — but
    /// never miss one that does.
    async fn index_remove_bucket(&self, principal: &Principal, bucket_id: &str) -> Result<()> {
        let path = self.idx_for_principal(principal);
        if !self.bucket_index_update(&path, bucket_id, false).await? {
            return Ok(());
        }
        let key = principal_key(principal);
        if self
            .get_bucket(bucket_id)
            .await?
            .is_some_and(|b| b.acl.iter().any(|e| principal_key(&e.principal) == key))
        {
            self.bucket_index_update(&path, bucket_id, true).await?;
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

    /* ----------------------------- Key index ----------------------------- */

    /// Make `uid`'s key index name `access_key` (`present`) or not. `true` if
    /// the index changed.
    ///
    /// With check-and-set: a person creating two keys at once, or an operator
    /// and `admind` writing together, must not lose each other's entries — a key
    /// its index does not name is missing from its owner's listing and from the
    /// count `max_keys_per_user` is held to. An index left empty is written
    /// empty rather than deleted, since a delete cannot be conditional on the
    /// version.
    async fn key_index_update(&self, uid: u32, access_key: &str, present: bool) -> Result<bool> {
        let path = self.layout.idx_uid_keys(uid);
        let mut deleted = false;
        for _ in 0..KEY_INDEX_ATTEMPTS {
            // A deleted index keeps its versions, and `cas = 0` is refused
            // there: without this, one soft-deleted index would block every key
            // write of its uid for good. The version is read before the
            // document, and only once `cas = 0` has been refused
            // (`bucket_index_update` says the rest).
            let floor = if deleted { self.newest_version(&path).await? } else { 0 };
            let read = self.client.kv2_read_with_meta::<KeyIndexDoc>(&self.kv_mount, &path).await?;
            deleted = read.is_none();
            let (mut doc, version) = match read {
                Some((doc, meta)) => (doc, meta.version),
                None => (KeyIndexDoc::default(), floor),
            };
            if doc.access_keys.iter().any(|k| k == access_key) == present {
                return Ok(false);
            }
            if present {
                doc.access_keys.push(access_key.to_string());
                doc.access_keys.sort();
            } else {
                doc.access_keys.retain(|k| k != access_key);
            }
            match self.client.kv2_write_cas(&self.kv_mount, &path, &doc, version).await? {
                CasOutcome::Written => return Ok(true),
                CasOutcome::Conflict => continue,
            }
        }
        Err(anyhow!(
            "the key index of uid {uid} kept changing while {access_key} was being written to it; \
             try again"
        ))
    }

    /// Take `access_key` out of `uid`'s key index once its document no longer
    /// names `uid`. `false` if it was not there, or had to be put back.
    ///
    /// A write of the key racing this can find the entry still there, store the
    /// document and make sure of the entry again, all before this takes it out.
    /// So the document is read again afterwards, and the entry put back if it
    /// names `uid`: whichever of the two finishes last, a key keeps its entry.
    async fn key_index_remove(&self, uid: u32, access_key: &str) -> Result<bool> {
        let removed = self.key_index_update(uid, access_key, false).await?;
        if self.get_user(access_key).await?.is_some_and(|key| key.uid == uid) {
            self.key_index_update(uid, access_key, true).await?;
            return Ok(false);
        }
        Ok(removed)
    }

    /// Every uid's key index, with the time each was last written.
    async fn list_key_index_rows(&self) -> Result<Vec<KeyIndexRow>> {
        let mut out = Vec::new();
        let Some(keys) = self.kv_list_opt(&self.layout.idx_uid_keys_root()).await? else {
            return Ok(out);
        };
        for key in keys {
            let Ok(uid) = key.parse::<u32>() else {
                tracing::warn!(key = key.as_str(), "key index entry is not a uid; skipping it");
                continue;
            };
            let path = self.layout.idx_uid_keys(uid);
            // Listed but unreadable: deleted between the list and the read.
            if let Some((doc, meta)) =
                self.client.kv2_read_with_meta::<KeyIndexDoc>(&self.kv_mount, &path).await?
            {
                out.push(KeyIndexRow {
                    uid,
                    access_keys: doc.access_keys,
                    written_at: meta.created_at,
                });
            }
        }
        Ok(out)
    }

    /* ----------------------------- Users ----------------------------- */

    /// Store a key, whether or not one by its name exists. A stored one keeps
    /// what writing it again must not change (`UserDoc::keep_from`). Refused,
    /// with nothing written, if another write changes the key between this
    /// one's read and its write.
    pub async fn upsert_user(&self, user: UserDoc) -> Result<()> {
        self.write_user(user, None).await
    }

    /// [`Self::upsert_user`] for a caller that read the key first, at `version`
    /// (`0`: there was none), and built `user` from it: refused, with nothing
    /// written, if the key has changed since. Otherwise a rotation or deletion
    /// made in between would be undone by a document built from the key it
    /// replaced.
    pub async fn upsert_user_at(&self, user: UserDoc, version: u64) -> Result<()> {
        self.write_user(user, Some(version)).await
    }

    /// Set or clear a key's `disabled_at` stamp (companion §10.9), over the
    /// version it was read at. `None` for the key, if there is none.
    ///
    /// The one write that may **clear** the stamp: `UserDoc::keep_from` carries
    /// it forward through every ordinary write on purpose, so that rotating a
    /// secret cannot re-enable a key a sweep or an operator refused. Re-enabling
    /// has to be its own act.
    pub async fn set_user_disabled(
        &self,
        access_key: &str,
        disabled_at: Option<i64>,
    ) -> Result<Option<UserDoc>> {
        let Some((mut user, version)) = self.get_user_versioned(access_key).await? else {
            return Ok(None);
        };
        if user.disabled_at == disabled_at {
            return Ok(Some(user));
        }
        user.disabled_at = disabled_at;
        if !self.replace_user_if_unchanged(&user, version).await? {
            return Err(anyhow!(
                "key {access_key} changed while its disabled stamp was being written, and                  nothing was written; try again"
            ));
        }
        Ok(Some(user))
    }

    async fn write_user(&self, mut user: UserDoc, read_at: Option<u64>) -> Result<()> {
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
        // user can always be named by a grant. Rejects empty too, and the shape
        // of a temporary key.
        s32p_directory::directory::layout::validate_new_access_key(&user.access_key)?;

        let (uid, access_key) = (user.uid, user.access_key.clone());
        let path = self.layout.user(&access_key);
        // The newest version first, then the key: a key created between the two
        // reads is seen, never written over.
        let newest = self.newest_version(&path).await?;
        let (previous, version) =
            match self.client.kv2_read_with_meta::<UserDoc>(&self.kv_mount, &path).await? {
                Some((doc, meta)) => (Some(doc), meta.version),
                // A deleted key keeps its versions (`delete_user`), so a write
                // names the newest, deleted or not.
                None => (None, newest),
            };
        let changed = || {
            anyhow!(
                "key {access_key} changed while it was being written, and nothing was written; \
                 try again"
            )
        };
        // `0`: the caller read no key.
        let moved = match read_at {
            None => false,
            Some(0) => previous.is_some(),
            Some(read_at) => previous.is_none() || read_at != version,
        };
        if moved {
            return Err(changed());
        }
        if let Some(prev) = &previous {
            // `user add` and `user edit` have no scope to give, and re-adding a
            // key must not silently widen it.
            user.keep_from(prev);
        }

        // Before the document, so no key is ever stored where its owner's index
        // cannot find it (`DirectoryLayout::idx_uid_keys`).
        self.key_index_update(uid, &access_key, true).await?;
        // Over the version read only: a blind write puts back a key deleted, or
        // a secret rotated, since then.
        if self.client.kv2_write_cas(&self.kv_mount, &path, &user, version).await?
            == CasOutcome::Conflict
        {
            return Err(changed());
        }
        // Once more after it, for a removal racing this write (`key_index_remove`).
        self.key_index_update(uid, &access_key, true).await?;
        // After it: until the document named another uid, the old one held the
        // key.
        if let Some(prev) = previous
            && prev.uid != uid
        {
            self.key_index_remove(prev.uid, &access_key).await?;
        }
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
        self.delete_user_where(access_key, cleanup_acls, None).await.map(|_| ())
    }

    /// [`Self::delete_user`] for a caller that read the key first, at `version`,
    /// and decided on *that* document: `false`, with nothing deleted, if the key
    /// has changed since.
    ///
    /// The decision is always about a document — this key is the caller's, this
    /// key has been disabled long enough — and a key that changed in between may
    /// be a different one: rotated, re-enabled, or handed to another uid by an
    /// operator. Whoever made that change wrote a key that nobody asked to
    /// delete.
    pub async fn delete_user_at(
        &self,
        access_key: &str,
        cleanup_acls: bool,
        version: u64,
    ) -> Result<bool> {
        self.delete_user_where(access_key, cleanup_acls, Some(version)).await
    }

    /// Delete a key, optionally only while it is still at `version`. `false`
    /// when it is not, and nothing was deleted.
    ///
    /// **What it means to fail.** The document is what a caller holds: once its
    /// newest version is gone, the key is gone — it authenticates nothing,
    /// `self` does not list it, and no error afterwards brings it back. What
    /// comes after is index cleanup, which `reindex-keys` repairs, so it is
    /// logged and not raised: a caller told "deleting the key failed" about a
    /// key that is already deleted would retry something that cannot be done
    /// twice. Before that point every failure is raised, and the message says
    /// whether the secret was already replaced.
    async fn delete_user_where(
        &self,
        access_key: &str,
        cleanup_acls: bool,
        version: Option<u64>,
    ) -> Result<bool> {
        let ak = access_key.trim();
        if ak.is_empty() {
            return Err(anyhow!("access_key must not be empty"));
        }

        // Before anything is touched, the ACL cleanup included: a caller whose
        // document is no longer the stored one asked about a key that is not
        // there any more, and must take nothing with it. The write below is
        // conditional in its own right, for a change that lands after this.
        if let Some(read_at) = version {
            let path = self.layout.user(ak);
            let stored = self.client.kv2_read_with_meta::<UserDoc>(&self.kv_mount, &path).await?;
            if stored.map(|(_, meta)| meta.version) != Some(read_at) {
                return Ok(false);
            }
        }

        if cleanup_acls {
            let idx = self.index_read(&self.layout.idx_access_key(ak)).await?;
            for bucket_id in idx.bucket_ids {
                // A bucket deleted since the index was read has nothing to clean.
                self.modify_bucket(&bucket_id, |b| {
                    let before = b.acl.len();
                    b.acl.retain(|e| match &e.principal {
                        Principal::AccessKey { access_key } => access_key != ak,
                        _ => true,
                    });
                    Ok(b.acl.len() != before)
                })
                .await?;
            }
        }

        // Not its metadata: a key's versions outlive it. Overwritten first with a
        // copy whose secret nobody holds, then deleted, the version count moves
        // past every version a reader may still hold and never starts over — so a
        // write built from this key cannot land on its name again, nor on a key
        // created under it later (companion §10.2).
        let path = self.layout.user(ak);
        let stored = self.client.kv2_read_with_meta::<UserDoc>(&self.kv_mount, &path).await?;
        if let Some((key, meta)) = &stored {
            // The caller decided on the document it read, not on this one.
            if version.is_some_and(|read_at| read_at != meta.version) {
                return Ok(false);
            }
            let unusable =
                UserDoc { secret_key: s32p_support::keygen::secret_key(), ..key.clone() };
            if self
                .client
                .kv2_write_cas(&self.kv_mount, &path, &unusable, meta.version)
                .await?
                == CasOutcome::Conflict
            {
                return Err(anyhow!(
                    "key {ak} changed while it was being deleted, and nothing was deleted; try \
                     again"
                ));
            }
            self.client.kv2_delete_latest(&self.kv_mount, &path).await.with_context(|| {
                format!(
                    "key {ak} can no longer be used — its secret has been replaced with one \
                     nobody holds — but its document is still there; try again"
                )
            })?;
        } else if version.is_some_and(|read_at| read_at != 0) {
            // Deleted under the caller, by whoever else was asked to.
            return Ok(false);
        }
        // From here the key is gone for everyone who might use it, and what is
        // left is the indices. A failure is worth saying out loud and not worth
        // raising: `s32p-ctl reindex-keys --write` is the repair.
        if let Err(e) = self.kv_delete_metadata(&self.layout.idx_access_key(ak)).await {
            tracing::warn!(
                access_key = ak,
                error = %format!("{e:#}"),
                "a deleted key's grant index could not be removed; it names buckets that no \
                 longer grant it, which the read path drops"
            );
        }
        // After the document, like every removal from the key index.
        if let Some((stored, _)) = stored
            && let Err(e) = self.key_index_remove(stored.uid, ak).await
        {
            tracing::warn!(
                access_key = ak,
                uid = stored.uid,
                error = %format!("{e:#}"),
                "a deleted key could not be taken out of its uid's key index; it counts towards \
                 that person's key limit until `s32p-ctl reindex-keys --write` removes it"
            );
        }
        Ok(true)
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

    /// Every key `uid` holds: the entries of its key index whose document still
    /// names that uid. An entry with nothing behind it, or naming another uid's
    /// key, is what an interrupted write leaves (`DirectoryLayout::idx_uid_keys`),
    /// and is skipped.
    pub async fn keys_for_uid(&self, uid: u32) -> Result<Vec<UserDoc>> {
        let index = self
            .kv_get_opt::<KeyIndexDoc>(&self.layout.idx_uid_keys(uid))
            .await?
            .unwrap_or_default();
        let mut keys = Vec::new();
        for access_key in index.access_keys {
            if s32p_directory::validate_access_key(&access_key).is_err() {
                continue;
            }
            if let Some(key) = self.get_user(&access_key).await?
                && key.uid == uid
            {
                keys.push(key);
            }
        }
        Ok(keys)
    }

    /// A key and the KV version it was read at, for
    /// [`Self::replace_user_if_unchanged`]. `None`, without a request, for a
    /// name that could not be a key.
    pub async fn get_user_versioned(&self, access_key: &str) -> Result<Option<(UserDoc, u64)>> {
        if s32p_directory::validate_access_key(access_key).is_err() {
            return Ok(None);
        }
        let path = self.layout.user(access_key);
        let read = self.client.kv2_read_with_meta::<UserDoc>(&self.kv_mount, &path).await?;
        Ok(read.map(|(key, meta)| (key, meta.version)))
    }

    /// Store a new key only if no key has its name — check-and-set on the name's
    /// newest version — so two
    /// creations of one name cannot both believe they won, and neither
    /// overwrites a key it never read (companion §10.2). `false` if the name is
    /// taken.
    ///
    /// The index entry is added first, as by every write. A name already taken is
    /// refused before that; one taken in the moment between leaves an entry that
    /// readers skip and `reindex_keys` removes.
    pub async fn create_user_if_absent(&self, key: &UserDoc) -> Result<bool> {
        validate_key(key)?;
        let path = self.layout.user(&key.access_key);
        // The newest version first, then whether a key is there, as `write_user`
        // reads them. A name a key was deleted from keeps its versions
        // (`delete_user`), and a new key is written over the newest.
        let newest = self.newest_version(&path).await?;
        if self.get_user(&key.access_key).await?.is_some() {
            return Ok(false);
        }
        self.key_index_update(key.uid, &key.access_key, true).await?;
        if self.client.kv2_write_cas(&self.kv_mount, &path, key, newest).await?
            == CasOutcome::Conflict
        {
            return Ok(false);
        }
        // Once more after it, for a removal racing this write (`key_index_remove`).
        self.key_index_update(key.uid, &key.access_key, true).await?;
        Ok(true)
    }

    /// Replace a key only if it is still at `version`, so a concurrent rotation
    /// fails instead of silently winning (companion §10.2). `false` if it changed.
    ///
    /// For a key read at `version`, and so under the same uid; its index entry is
    /// made sure of all the same.
    pub async fn replace_user_if_unchanged(&self, key: &UserDoc, version: u64) -> Result<bool> {
        validate_key(key)?;
        self.key_index_update(key.uid, &key.access_key, true).await?;
        let path = self.layout.user(&key.access_key);
        let outcome = self.client.kv2_write_cas(&self.kv_mount, &path, key, version).await?;
        Ok(outcome == CasOutcome::Written)
    }

    /* -------------------------- Canonical names -------------------------- */

    /// Try to record `bucket_id` as the holder of `name` in `owner_uid`'s
    /// namespace. `cas = 0` makes this a claim: concurrent attempts serialise
    /// in the directory and exactly one wins.
    ///
    /// A claim that was held when we wrote and gone when we read it back — the
    /// holder was released in between — is **tried again**, not reported as
    /// success. Taking it for success wrote a bucket whose name nothing claimed,
    /// and a later registration of that name then succeeded too, leaving one
    /// owner with two buckets of one name: exactly what this index exists to
    /// prevent. It happens when an owner unregisters one bucket while
    /// registering another under its name. `Vanished` is left for the case that
    /// keeps happening, where a caller retrying makes no sense either.
    async fn claim_name(
        &self,
        owner_uid: Option<u32>,
        name: &str,
        bucket_id: &str,
    ) -> Result<NameClaim> {
        let path = self.layout.idx_name(owner_uid, name);
        let doc = NameClaimDoc { bucket_id: bucket_id.to_string() };

        for _ in 0..CLAIM_ATTEMPTS {
            match self.client.kv2_write_cas(&self.kv_mount, &path, &doc, 0).await? {
                CasOutcome::Written => return Ok(NameClaim::Claimed),
                CasOutcome::Conflict => {
                    // Somebody holds it. Who decides whether this is a no-op or
                    // a refusal, so read it back rather than guessing.
                    match self.kv_get_opt::<NameClaimDoc>(&path).await? {
                        Some(held) if held.bucket_id == bucket_id => {
                            return Ok(NameClaim::AlreadyOurs);
                        }
                        Some(held) => return Ok(NameClaim::HeldByOther(held.bucket_id)),
                        // Claimed and released between our write and our read.
                        None => continue,
                    }
                }
            }
        }
        Ok(NameClaim::Vanished)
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

    /// Drop `bucket_id`'s claim on `name` because a write moved it elsewhere —
    /// unless the stored document, read afterwards, is called that again.
    ///
    /// A concurrent write can rename the bucket back, find the claim still there
    /// and so not make it, all before this removes it. Reading the document
    /// after the release and claiming again if it uses the name means whichever
    /// finishes last, a bucket keeps the claim on its name.
    async fn release_name_unless_used(
        &self,
        owner_uid: Option<u32>,
        name: &str,
        bucket_id: &str,
    ) -> Result<()> {
        self.release_name(owner_uid, name, bucket_id).await?;
        if self
            .get_bucket(bucket_id)
            .await?
            .is_some_and(|b| b.name == name && b.owner_uid == owner_uid)
        {
            // Somebody may have taken the name in between. Nothing here can
            // undo that — the other bucket holds it now — but a claim that did
            // not land must not pass in silence: `reindex-names` reports the
            // duplicate, and this line says when it appeared.
            match self.claim_name(owner_uid, name, bucket_id).await? {
                NameClaim::Claimed | NameClaim::AlreadyOurs => {}
                NameClaim::HeldByOther(holder) => tracing::warn!(
                    name,
                    bucket_id,
                    holder = holder.as_str(),
                    "the name of a bucket was taken by another bucket while it was being given \
                     up and claimed again; `reindex-names` reports the duplicate"
                ),
                NameClaim::Vanished => tracing::warn!(
                    name,
                    bucket_id,
                    "the claim on a bucket's own name could not be made again; \
                     `reindex-names --write` restores it"
                ),
            }
        }
        Ok(())
    }

    /// Try to record `bucket_id` as the holder of the **public** name `name`
    /// (companion §17.2). Same CAS-claim shape as [`Self::claim_name`], but in
    /// the global public namespace: a public name is the address anonymous
    /// clients use, so unlike a canonical name it is unique across *all*
    /// buckets, and a name held by another bucket is always a refusal.
    async fn claim_public_name(&self, name: &str, bucket_id: &str) -> Result<NameClaim> {
        let path = self.layout.idx_public_name(name);
        let doc = NameClaimDoc { bucket_id: bucket_id.to_string() };

        for _ in 0..CLAIM_ATTEMPTS {
            match self.client.kv2_write_cas(&self.kv_mount, &path, &doc, 0).await? {
                CasOutcome::Written => return Ok(NameClaim::Claimed),
                CasOutcome::Conflict => {
                    match self.kv_get_opt::<NameClaimDoc>(&path).await? {
                        Some(held) if held.bucket_id == bucket_id => {
                            return Ok(NameClaim::AlreadyOurs);
                        }
                        Some(held) => return Ok(NameClaim::HeldByOther(held.bucket_id)),
                        // Claimed and released between our write and our read.
                        None => continue,
                    }
                }
            }
        }
        Ok(NameClaim::Vanished)
    }

    /// Drop a public-name claim, but only if it still points at `bucket_id` —
    /// the same guard as [`Self::release_name`], so a late unpublish cannot
    /// free a name somebody else has since taken.
    async fn release_public_name(&self, name: &str, bucket_id: &str) -> Result<()> {
        let path = self.layout.idx_public_name(name);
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
    ///
    /// `true` if this call made the claim, so that a write which then does not
    /// land knows the claim is its own to give back.
    async fn reserve_name(
        &self,
        owner_uid: Option<u32>,
        name: &str,
        bucket_id: &str,
    ) -> Result<bool> {
        match self.claim_name(owner_uid, name, bucket_id).await? {
            NameClaim::Claimed => Ok(true),
            NameClaim::AlreadyOurs | NameClaim::Vanished => Ok(false),
            NameClaim::HeldByOther(holder) => {
                if owner_uid.is_none() {
                    tracing::warn!(
                        name,
                        bucket_id,
                        holder = holder.as_str(),
                        "two owner-less buckets share a name; resolution will shadow one of \
                         them. Rename one, or give them owners."
                    );
                    return Ok(false);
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
            public: None,
        };
        self.create_new_bucket(bucket).await?;
        Ok(id)
    }

    /// Store a bucket a person registered (companion §7.2): **owned**, so its
    /// name is claimed in that person's own namespace and a name already theirs
    /// is a refusal rather than a shadowed duplicate.
    ///
    /// `Ok(None)` is that refusal — the caller's answer to give, not an error.
    /// The name is claimed before the document is written, as every bucket
    /// write does it, so a failure in between leaves a claim with nothing
    /// behind it and `reindex-names` is what clears it.
    pub async fn create_owned_bucket(
        &self,
        owner_uid: u32,
        name: &str,
        data_path: &str,
        acl: Vec<AclEntry>,
    ) -> Result<Option<String>> {
        s32p_directory::validate_bucket_name(name)?;
        let id = Uuid::new_v4().to_string();
        match self.claim_name(Some(owner_uid), name, &id).await? {
            NameClaim::HeldByOther(holder) => {
                tracing::info!(
                    name,
                    owner_uid,
                    holder = holder.as_str(),
                    "the name is already this owner's; refusing the registration"
                );
                return Ok(None);
            }
            NameClaim::Claimed | NameClaim::AlreadyOurs | NameClaim::Vanished => {}
        }
        self.create_new_bucket(BucketDoc {
            id: id.clone(),
            name: name.to_string(),
            data_path: data_path.to_string(),
            acl,
            owner_uid: Some(owner_uid),
            created_at: Some(s32p_directory::now_unix()),
            public: None,
        })
        .await?;
        Ok(Some(id))
    }

    /// Write a bucket under an id just generated. `cas = 0`, so this can only
    /// create: a fresh UUID that is already taken is a fault to report, never a
    /// document to replace.
    async fn create_new_bucket(&self, bucket: BucketDoc) -> Result<()> {
        let id = bucket.id.clone();
        match self.write_bucket(bucket, None).await? {
            CasOutcome::Written => Ok(()),
            CasOutcome::Conflict => Err(anyhow!("bucket id {id} was already taken")),
        }
    }

    /// The canonical names this owner holds — one per bucket they own, which is
    /// what `registration.max_buckets_per_user` counts.
    ///
    /// From the claim index rather than by listing every bucket: the index is
    /// what a name is refused against, so counting it counts exactly what the
    /// person may still create. A claim whose bucket is gone counts until
    /// `reindex-names` removes it, exactly as a stale key-index entry counts
    /// towards `max_keys_per_user`.
    pub async fn owned_names(&self, owner_uid: u32) -> Result<Vec<String>> {
        let root = self.layout.idx_name_root(Some(owner_uid));
        let Some(names) = self.kv_list_opt(&root).await? else {
            return Ok(Vec::new());
        };
        Ok(names
            .into_iter()
            .map(|n| n.trim_end_matches('/').to_string())
            .filter(|n| !n.is_empty())
            .collect())
    }

    /// Store `bucket` as given, whatever is stored under its id now — the
    /// operator's write (`bucket add --bucket-id`, `import-yaml`).
    ///
    /// Last writer wins for the document, deliberately: that is what an
    /// operator stating a bucket means. What check-and-set still buys here is
    /// that the indices and the name claim are moved from the document this
    /// write actually replaced, never from an older one read before a
    /// concurrent change.
    pub async fn upsert_bucket(&self, bucket: BucketDoc) -> Result<()> {
        // Before the first read: the id is a KV path segment, and the client's
        // own guard would otherwise refuse it first, with a message about KV
        // paths rather than about the id the operator typed.
        validate_bucket_id(bucket.id.trim())?;
        let path = self.layout.bucket(bucket.id.trim());
        for _ in 0..BUCKET_WRITE_ATTEMPTS {
            let stored = self.client.kv2_read_with_meta::<BucketDoc>(&self.kv_mount, &path).await?;
            let stored = stored.map(|(doc, meta)| (doc, meta.version));
            match self.write_bucket(bucket.clone(), stored).await? {
                CasOutcome::Written => return Ok(()),
                CasOutcome::Conflict => continue,
            }
        }
        Err(anyhow!("bucket {} kept changing while it was being written; try again", bucket.id))
    }

    /// Change one stored bucket: `change` edits a copy of what is stored and
    /// says whether it changed anything. `Ok(None)` if there is no such bucket.
    ///
    /// The write is conditional on the version `change` was shown, and on a
    /// conflict the bucket is read again and `change` run on that — so it may
    /// run more than once, and must compute its edit from the document it is
    /// given rather than from anything read before. Two consequences that
    /// phase 5 depends on: two concurrent shares of one bucket both land, and a
    /// bucket deleted meanwhile stays deleted — a write conditional on a version
    /// of a document that no longer exists is refused, so nothing here can
    /// write an unregistered bucket back.
    ///
    /// Returns the document as stored afterwards: the new one, or the unchanged
    /// one if `change` said there was nothing to do.
    pub async fn modify_bucket<F>(
        &self,
        bucket_id: &str,
        mut change: F,
    ) -> Result<Option<BucketDoc>>
    where
        F: FnMut(&mut BucketDoc) -> Result<bool> + Send,
    {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }
        let path = self.layout.bucket(bid);
        for _ in 0..BUCKET_WRITE_ATTEMPTS {
            let Some((stored, meta)) =
                self.client.kv2_read_with_meta::<BucketDoc>(&self.kv_mount, &path).await?
            else {
                return Ok(None);
            };
            let mut changed = stored.clone();
            if !change(&mut changed)? {
                return Ok(Some(stored));
            }
            // The id is the document's address: an edit may not move it.
            changed.id = stored.id.clone();
            match self.write_bucket(changed, Some((stored, meta.version))).await? {
                CasOutcome::Written => return self.get_bucket(bid).await,
                CasOutcome::Conflict => continue,
            }
        }
        Err(anyhow!("bucket {bid} kept changing while it was being written; try again"))
    }

    /// The one place a bucket document is written: `bucket` replaces `stored`,
    /// the document and KV version it was computed from, or is created if
    /// `stored` is `None`. `Conflict` if the stored version is no longer
    /// `stored`'s.
    ///
    /// The order is what keeps the indices and the name claims safe to read at
    /// any moment, including after an interruption or a lost race:
    ///
    /// 1. The new name is claimed. A name another bucket of this owner holds is
    ///    a refusal, and nothing has been written.
    /// 2. Each principal the write adds is put in its grant index.
    /// 3. The document is written, conditional on the version.
    /// 4. Only then are withdrawn principals taken out of their indices and the
    ///    old name released.
    ///
    /// So an index may name a bucket that does not grant its principal, which
    /// the read path checks and ignores, but never misses one that does; and a
    /// claim may outlive its bucket's use of the name, which `reindex-names`
    /// clears, but a bucket's own name is never unclaimed. A write that loses
    /// the race gives back a claim it made and leaves any index entries it
    /// added: they are of the harmless kind, and the retry wants them anyway.
    async fn write_bucket(
        &self,
        mut bucket: BucketDoc,
        stored: Option<(BucketDoc, u64)>,
    ) -> Result<CasOutcome> {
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
        validate_bucket_id(&bucket.id)?;
        bucket.name = bucket.name.trim().to_string();
        bucket.data_path = bucket.data_path.trim().to_string();
        s32p_directory::validate_bucket_name(&bucket.name)
            .with_context(|| format!("bucket id {}", bucket.id))?;
        s32p_directory::validate_acl(&bucket.acl)
            .with_context(|| format!("bucket {} ({})", bucket.id, bucket.name))?;
        if let Some((old, _)) = &stored {
            // Re-writing a bucket must not re-date it or its standing grants:
            // `created_at` decides who keeps a contested name (resolve.rs).
            bucket.created_at = old.created_at.or(bucket.created_at);
            bucket.acl = s32p_directory::inherit_acl_created_at(&old.acl, bucket.acl);
        }
        bucket.acl = normalize_acl(bucket.acl);
        if let Some(public) = &bucket.public {
            validate_public_doc(public)
                .with_context(|| format!("bucket {} ({})", bucket.id, bucket.name))?;
        }

        // 1. The name. Claimed on every write, not only on a rename, so a write
        // also repairs a claim an interruption lost.
        let renamed = stored
            .as_ref()
            .is_none_or(|(old, _)| old.name != bucket.name || old.owner_uid != bucket.owner_uid);
        let claimed_now = self.reserve_name(bucket.owner_uid, &bucket.name, &bucket.id).await?;

        // 1b. The public name, same shape: claimed on every write that changes
        // it, in the global public index (companion §17.2). A name held by
        // another bucket is always a refusal — the public namespace has no
        // per-owner scoping to soften it.
        let cur_public = bucket.public.as_ref().map(|p| p.name.as_str());
        let public_changed = stored
            .as_ref()
            .is_none_or(|(old, _)| old.public.as_ref().map(|p| p.name.as_str()) != cur_public);
        let claimed_public_now = match &bucket.public {
            Some(public) if public_changed => {
                match self.claim_public_name(&public.name, &bucket.id).await? {
                    NameClaim::Claimed => true,
                    NameClaim::AlreadyOurs | NameClaim::Vanished => false,
                    NameClaim::HeldByOther(holder) => {
                        return Err(PublicNameTaken { name: public.name.clone(), holder }.into());
                    }
                }
            }
            _ => false,
        };

        // 2. Grants added. Diffed on the principals themselves, never on a
        // parsed `principal_key` string: the string form needs a catch-all arm,
        // and a catch-all here means a grant kind the dispatch does not know is
        // stored in the document but never indexed — invisible to the read
        // path, with nothing to warn about it.
        let old_by_key: HashMap<String, Principal> = stored
            .as_ref()
            .map(|(old, _)| {
                normalize_acl(old.acl.clone())
                    .into_iter()
                    .map(|e| (principal_key(&e.principal), e.principal))
                    .collect()
            })
            .unwrap_or_default();
        let new_by_key: HashMap<String, Principal> = bucket
            .acl
            .iter()
            .map(|e| (principal_key(&e.principal), e.principal.clone()))
            .collect();
        let added: Vec<&Principal> = new_by_key
            .iter()
            .filter(|(key, _)| !old_by_key.contains_key(*key))
            .map(|(_, principal)| principal)
            .collect();
        for principal in &added {
            self.index_add_bucket(principal, &bucket.id).await?;
        }

        // 3. The document.
        let version = stored.as_ref().map_or(0, |(_, version)| *version);
        let path = self.layout.bucket(&bucket.id);
        if self.client.kv2_write_cas(&self.kv_mount, &path, &bucket, version).await?
            == CasOutcome::Conflict
        {
            if claimed_now && renamed {
                self.release_name_unless_used(bucket.owner_uid, &bucket.name, &bucket.id)
                    .await?;
            }
            if claimed_public_now && let Some(public) = &bucket.public {
                self.release_public_name(&public.name, &bucket.id).await?;
            }
            return Ok(CasOutcome::Conflict);
        }

        // 4a. The grants this write added, made sure of **again**, now that the
        // document naming them is the stored one.
        //
        // Before the write is not enough: the entry may already have been there,
        // in which case step 2 wrote nothing — and a writer withdrawing that same
        // principal can take it out between step 2 and here, then look at a
        // document older than this one and decide not to put it back. The grant
        // would be stored and never found, and no pass reconciles a grant index.
        // A re-check costs one read where the entry is already present, which is
        // the ordinary case.
        for principal in &added {
            self.index_add_bucket(principal, &bucket.id).await?;
        }

        // 4b. Grants withdrawn, and the name given up.
        for (key, principal) in &old_by_key {
            if !new_by_key.contains_key(key) {
                self.index_remove_bucket(principal, &bucket.id).await?;
            }
        }
        // 4c. The public name given up, once the document that no longer uses
        // it is the stored one. Guarded on the holder, so a rotation that
        // finished between the two writes keeps its claim.
        if let Some((old, _)) = stored.as_ref().filter(|_| public_changed)
            && let Some(old_public) = &old.public
        {
            self.release_public_name(&old_public.name, &bucket.id).await?;
        }
        if let Some((old, _)) = stored.filter(|_| renamed) {
            self.release_name_unless_used(old.owner_uid, &old.name, &bucket.id).await?;
        }
        Ok(CasOutcome::Written)
    }

    /// Remove a bucket: its document, its grant index entries and its name
    /// claim. **The filesystem is never touched.**
    pub async fn delete_bucket(&self, bucket_id: &str) -> Result<()> {
        self.delete_bucket_where(bucket_id, |_| true).await?;
        Ok(())
    }

    /// Remove a bucket only if `keep_going` accepts the stored document, as it
    /// is when it is removed. The document that was removed, grants and all —
    /// who has just lost access is whoever it granted — or `None` if there was
    /// no such bucket, or it was not accepted.
    ///
    /// A KV v2 delete cannot be conditional on a version, so the condition is
    /// made by a write that can: every grant is withdrawn with check-and-set on
    /// the version `keep_going` was shown, and only then is the document
    /// deleted. That makes "the owner unregisters" mean the owner as of the
    /// deletion, not as of an earlier read, and it puts a concurrent share
    /// either before the withdrawal — seen and un-indexed here — or after it,
    /// where it lands on a document with no other grant, and is removed with
    /// it. The one residue is that last case's index entry, naming a bucket
    /// that no longer exists, which the read path skips.
    pub async fn delete_bucket_where<F>(
        &self,
        bucket_id: &str,
        keep_going: F,
    ) -> Result<Option<BucketDoc>>
    where
        F: Fn(&BucketDoc) -> bool + Send,
    {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }
        let path = self.layout.bucket(bid);
        for _ in 0..BUCKET_WRITE_ATTEMPTS {
            let Some((bucket, meta)) =
                self.client.kv2_read_with_meta::<BucketDoc>(&self.kv_mount, &path).await?
            else {
                return Ok(None);
            };
            if !keep_going(&bucket) {
                return Ok(None);
            }
            let withdrawn = BucketDoc { acl: Vec::new(), ..bucket.clone() };
            if self
                .client
                .kv2_write_cas(&self.kv_mount, &path, &withdrawn, meta.version)
                .await?
                == CasOutcome::Conflict
            {
                continue;
            }
            // The document first: from here no write conditional on any
            // version of it can land, so nothing puts it back.
            //
            // A failure here would otherwise leave the bucket alive with every
            // grant erased — the withdrawal above is what made the delete
            // conditional — so the grants go back before the error is returned,
            // and the caller's retry starts from the bucket as it was.
            if let Err(deleting) = self.kv_delete_metadata(&path).await {
                let restored = self
                    .client
                    .kv2_write_cas(&self.kv_mount, &path, &bucket, meta.version + 1)
                    .await;
                return match restored {
                    Ok(CasOutcome::Written) => Err(deleting
                        .context("the bucket could not be deleted; its grants were put back")),
                    // Somebody wrote it meanwhile, so the empty ACL is already
                    // gone; or the restore itself failed, which is worth its own
                    // sentence because the grants are then only in the previous
                    // KV version.
                    Ok(CasOutcome::Conflict) => Err(deleting),
                    Err(restoring) => Err(deleting.context(format!(
                        "the bucket could not be deleted, and its grants could not be put back \
                         ({restoring:#}); the version before this call still holds them"
                    ))),
                };
            }
            for e in &bucket.acl {
                self.index_remove_bucket(&e.principal, bid).await?;
            }
            self.release_name(bucket.owner_uid, &bucket.name, bid).await?;
            if let Some(public) = &bucket.public {
                self.release_public_name(&public.name, bid).await?;
            }
            return Ok(Some(bucket));
        }
        Err(anyhow!("bucket {bid} kept changing while it was being deleted; try again"))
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

    /// Replace a bucket's whole ACL. Standing grants keep their dates.
    pub async fn set_bucket_acl(&self, bucket_id: &str, acl: Vec<AclEntry>) -> Result<()> {
        let found = self
            .modify_bucket(bucket_id, |bucket| {
                bucket.acl = acl.clone();
                Ok(true)
            })
            .await?;
        if found.is_none() {
            return Err(anyhow!("bucket not found: {}", bucket_id.trim()));
        }
        Ok(())
    }

    /// Hand a bucket to another owner, or to none. The name claim moves into
    /// the new owner's namespace and is refused if they already use the name;
    /// moving *to* `_operator` cannot be refused — that namespace warns on a
    /// duplicate rather than rejecting, since operator-created buckets have
    /// always been allowed to share a name.
    pub async fn set_bucket_owner(&self, bucket_id: &str, owner_uid: Option<u32>) -> Result<()> {
        let found = self
            .modify_bucket(bucket_id, |bucket| {
                let changed = bucket.owner_uid != owner_uid;
                bucket.owner_uid = owner_uid;
                Ok(changed)
            })
            .await?;
        if found.is_none() {
            return Err(anyhow!("bucket not found: {}", bucket_id.trim()));
        }
        Ok(())
    }

    pub async fn get_bucket(&self, bucket_id: &str) -> Result<Option<BucketDoc>> {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }
        self.kv_get_opt::<BucketDoc>(&self.layout.bucket(bid)).await
    }

    /// Grant a person (`Principal::Uid`) or a group (`Principal::GroupName`)
    /// access to one bucket.
    ///
    /// Add-or-replace on that one principal; every other grant is left alone,
    /// which is what makes this safe to run against a live bucket where
    /// `set_bucket_acl` would replace the whole list. A re-share keeps the
    /// original `created_at`, so re-stating a grant does not cost the recipient
    /// their incumbency on a contested name (`resolve`). An access-key grant is
    /// refused: they are retired (companion §15 Q9), and nothing that shares
    /// writes one.
    pub async fn share_bucket(
        &self,
        bucket_id: &str,
        principal: Principal,
        access: AccessLevel,
        share_as: Option<String>,
    ) -> Result<()> {
        if let Principal::AccessKey { access_key } = &principal {
            return Err(anyhow!(
                "access-key grants are retired; share with the key's person instead of \
                 {access_key}"
            ));
        }
        if let Some(name) = &share_as {
            validate_bucket_name(name).context("share_as")?;
        }

        let found = self
            .modify_bucket(bucket_id, |bucket| {
                put_grant(bucket, principal.clone(), access, share_as.clone());
                Ok(true)
            })
            .await?;
        if found.is_none() {
            return Err(anyhow!("bucket not found: {}", bucket_id.trim()));
        }
        Ok(())
    }

    /// Withdraw one principal's grant. `false` if it had none.
    pub async fn unshare_bucket(&self, bucket_id: &str, principal: &Principal) -> Result<bool> {
        let mut removed = false;
        let found = self
            .modify_bucket(bucket_id, |bucket| {
                let before = bucket.acl.len();
                bucket.acl.retain(|e| e.principal != *principal);
                removed = bucket.acl.len() != before;
                Ok(removed)
            })
            .await?;
        if found.is_none() {
            return Err(anyhow!("bucket not found: {}", bucket_id.trim()));
        }
        Ok(removed)
    }

    /// The names `group` already sees its shared buckets under, as
    /// `(bucket_id, name)`: what a new share to the group is checked against
    /// (companion §4.4).
    ///
    /// The group's **own** grants only, from its index, never its members'
    /// views: enumerating members is a denial-of-service lever and widens the
    /// availability answer to the union of their namespaces, and late binding
    /// for a member is shadowing's job (§4.3). An index entry whose bucket no
    /// longer grants the group is skipped, as the read path skips it.
    pub async fn group_share_names(&self, group: &str) -> Result<Vec<(String, String)>> {
        // The name becomes a KV path segment.
        validate_group_name(group)?;
        let principal = Principal::GroupName { name: group.to_string() };
        let idx = self.index_read(&self.idx_for_principal(&principal)).await?;
        let mut out = Vec::new();
        for bucket_id in idx.bucket_ids {
            let Some(bucket) = self.get_bucket(&bucket_id).await? else {
                continue;
            };
            if let Some(entry) = bucket.acl.iter().find(|e| e.principal == principal) {
                let name = entry.share_as.clone().unwrap_or_else(|| bucket.name.clone());
                out.push((bucket.id.clone(), name));
            }
        }
        Ok(out)
    }

    /* --------------------------- Public buckets --------------------------- */

    /// Publish `bucket_id` under `public_name`, or re-publish it under a new
    /// one (suffix change or prefix rotation, companion §17.2). The name is
    /// claimed in the global public index by the write itself
    /// ([`Self::write_bucket`]); a name another bucket holds is refused there.
    ///
    /// `listable` is the owner's per-bucket choice whether anonymous callers
    /// may list the keys (§17.10 Q8). `published_by` is recorded on the
    /// document, as `created_by` records a registration. Re-publishing
    /// re-stamps `published_at`.
    ///
    /// `assigned_by` names the operator when the name is one they chose
    /// (`s32p-ctl bucket publish --name`, design note 2026-12-09); such a name
    /// must not have the random shape ([`validate_assigned_public_name`]).
    pub async fn set_bucket_public(
        &self,
        bucket_id: &str,
        public_name: &str,
        listable: bool,
        published_by: &str,
        assigned_by: Option<&str>,
    ) -> Result<PublicWrite> {
        validate_bucket_name(public_name).context("public name")?;
        if assigned_by.is_some() {
            s32p_directory::validate_assigned_public_name(public_name)?;
        }
        let mut outcome = PublicWrite::Unchanged;
        let found = self
            .modify_bucket(bucket_id, |bucket| {
                let new = PublicDoc {
                    name: public_name.to_string(),
                    published_at: now_unix(),
                    published_by: published_by.to_string(),
                    listable,
                    assigned_by: assigned_by.map(str::to_string),
                };
                match &bucket.public {
                    Some(cur)
                        if cur.name == new.name
                            && cur.listable == new.listable
                            && cur.assigned_by == new.assigned_by =>
                    {
                        outcome = PublicWrite::Unchanged;
                        Ok(false)
                    }
                    old => {
                        outcome = match old {
                            Some(old) if old.name == new.name => {
                                PublicWrite::Updated { name: new.name.clone() }
                            }
                            Some(old) => PublicWrite::Renamed {
                                old:  old.name.clone(),
                                name: new.name.clone(),
                            },
                            None => PublicWrite::Published { name: new.name.clone() },
                        };
                        bucket.public = Some(new);
                        Ok(true)
                    }
                }
            })
            .await?;
        match found {
            None => Err(anyhow!("bucket not found: {}", bucket_id.trim())),
            Some(_) => Ok(outcome),
        }
    }

    /// Withdraw a bucket's publication. `false` if it was not public. The
    /// claim in the public index is released by the same write.
    pub async fn clear_bucket_public(&self, bucket_id: &str) -> Result<bool> {
        let mut removed = false;
        let found = self
            .modify_bucket(bucket_id, |bucket| {
                removed = bucket.public.is_some();
                if removed {
                    bucket.public = None;
                }
                Ok(removed)
            })
            .await?;
        if found.is_none() {
            return Err(anyhow!("bucket not found: {}", bucket_id.trim()));
        }
        Ok(removed)
    }

    /* ----------------------------- Browse roots ----------------------------- */

    /// The index a browse-root grant to this principal belongs in. Exhaustive,
    /// as [`Self::idx_for_principal`] is. An access key has none: a root is never
    /// granted to one (`validate_browse_acl`).
    fn idx_for_browse_principal(&self, p: &Principal) -> Result<String> {
        match p {
            Principal::GroupName { name } => Ok(self.layout.idx_browse_group(name)),
            Principal::Uid { uid } => Ok(self.layout.idx_browse_uid(*uid)),
            Principal::AccessKey { access_key } => {
                Err(anyhow!("a browse root cannot be granted to access key {access_key:?}"))
            }
        }
    }

    /// Make the root index at `rel_path` name `root_id` (`present`) or not. An
    /// index left empty is removed.
    async fn browse_index_update(
        &self,
        rel_path: &str,
        root_id: &str,
        present: bool,
    ) -> Result<()> {
        let mut idx = self.kv_get_opt::<BrowseIndexDoc>(rel_path).await?.unwrap_or_default();
        if idx.root_ids.iter().any(|id| id == root_id) == present {
            return Ok(());
        }
        if present {
            idx.root_ids.push(root_id.to_string());
            idx.root_ids.sort();
        } else {
            idx.root_ids.retain(|id| id != root_id);
        }
        if idx.root_ids.is_empty() {
            self.kv_delete_metadata(rel_path).await
        } else {
            self.kv_put(rel_path, &idx).await
        }
    }

    /// Claim `name` for `root_id`, with check-and-set: of two roots taking one
    /// name at once, one is refused.
    async fn claim_browse_name(&self, name: &str, root_id: &str) -> Result<()> {
        let path = self.layout.idx_browse_name(name);
        let claim = BrowseNameClaimDoc { root_id: root_id.to_string() };
        if self.client.kv2_write_cas(&self.kv_mount, &path, &claim, 0).await? == CasOutcome::Written
        {
            return Ok(());
        }
        match self.kv_get_opt::<BrowseNameClaimDoc>(&path).await? {
            Some(held) if held.root_id == root_id => Ok(()),
            Some(held) => Err(anyhow!(
                "browse root name {name:?} is already used by browse root {}; pick another name",
                held.root_id
            )),
            None => Err(anyhow!(
                "the claim on browse root name {name:?} changed while it was being made; try again"
            )),
        }
    }

    /// Drop the claim on `name`, but only if `root_id` still holds it.
    async fn release_browse_name(&self, name: &str, root_id: &str) -> Result<()> {
        let path = self.layout.idx_browse_name(name);
        if self
            .kv_get_opt::<BrowseNameClaimDoc>(&path)
            .await?
            .is_some_and(|held| held.root_id == root_id)
        {
            self.kv_delete_metadata(&path).await?;
        }
        Ok(())
    }

    /// Store a browse root, whether or not one by its id exists (companion §9).
    ///
    /// Its name is claimed before the document is written and a name it gives up
    /// released after, so a refusal leaves nothing behind and an interruption at
    /// most a claim. Each grant is made sure of in its index before the document,
    /// and a withdrawn one taken out after, so an index may name a root that no
    /// longer grants its principal but never misses one that does. A re-written
    /// root keeps its date and the dates of its standing grants.
    pub async fn upsert_browse_root(&self, mut root: BrowseRootDoc) -> Result<()> {
        root.id = root.id.trim().to_string();
        root.name = root.name.trim().to_string();
        root.path = root.path.trim().to_string();
        validate_browse_root(&root)?;
        let existing = self.get_browse_root(&root.id).await?;
        if let Some(stored) = &existing {
            root.created_at = stored.created_at.or(root.created_at);
            root.acl = inherit_browse_acl_created_at(&stored.acl, root.acl);
        }
        root.acl = normalize_browse_acl(root.acl);

        self.claim_browse_name(&root.name, &root.id).await?;
        for e in &root.acl {
            self.browse_index_update(&self.idx_for_browse_principal(&e.principal)?, &root.id, true)
                .await?;
        }
        self.kv_put(&self.layout.browse_root(&root.id), &root).await?;

        if let Some(stored) = existing {
            let kept: HashSet<String> =
                root.acl.iter().map(|e| principal_key(&e.principal)).collect();
            for e in stored.acl.iter().filter(|e| !kept.contains(&principal_key(&e.principal))) {
                // A stored access-key grant has no index to leave.
                if let Ok(path) = self.idx_for_browse_principal(&e.principal) {
                    self.browse_index_update(&path, &root.id, false).await?;
                }
            }
            if stored.name != root.name {
                self.release_browse_name(&stored.name, &root.id).await?;
            }
        }
        Ok(())
    }

    /// Remove a browse root. `false` if there was none. The filesystem is not
    /// touched.
    ///
    /// The document goes first, then its index entries and its name, so an
    /// interruption leaves entries and a claim with nothing behind them, never a
    /// root its indexes do not name.
    pub async fn delete_browse_root(&self, root_id: &str) -> Result<bool> {
        let Some(root) = self.get_browse_root(root_id).await? else {
            return Ok(false);
        };
        self.kv_delete_metadata(&self.layout.browse_root(&root.id)).await?;
        for e in &root.acl {
            if let Ok(path) = self.idx_for_browse_principal(&e.principal) {
                self.browse_index_update(&path, &root.id, false).await?;
            }
        }
        self.release_browse_name(&root.name, &root.id).await?;
        Ok(true)
    }

    /// One browse root. An id that cannot be a root's is an error, since it would
    /// become a KV path segment.
    pub async fn get_browse_root(&self, root_id: &str) -> Result<Option<BrowseRootDoc>> {
        let root_id = root_id.trim();
        validate_browse_root_id(root_id)?;
        self.kv_get_opt(&self.layout.browse_root(root_id)).await
    }

    /// Every browse root, sorted by id.
    pub async fn list_browse_roots(&self) -> Result<Vec<BrowseRootDoc>> {
        let mut out = Vec::new();
        let Some(ids) = self.kv_list_opt(&self.layout.browse_roots_root()).await? else {
            return Ok(out);
        };
        for id in ids {
            if validate_browse_root_id(&id).is_err() {
                tracing::warn!(
                    key = id.as_str(),
                    "the browse root tree holds a key no root has; skipping it"
                );
                continue;
            }
            // Listed but unreadable: removed between the list and the read.
            if let Some(root) = self.get_browse_root(&id).await? {
                out.push(root);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Set `principal`'s grant on a root to `grant`, leaving every other grant
    /// alone. A grant it held keeps its date.
    pub async fn grant_browse_root(
        &self,
        root_id: &str,
        principal: Principal,
        grant: BrowseGrant,
    ) -> Result<()> {
        let Some(mut root) = self.get_browse_root(root_id).await? else {
            return Err(anyhow!("browse root not found: {}", root_id.trim()));
        };
        root.acl = with_browse_grant(&root.acl, principal, grant, now_unix());
        self.upsert_browse_root(root).await
    }

    /// Withdraw `principal`'s grant on a root. `false` if it held none.
    pub async fn revoke_browse_root(&self, root_id: &str, principal: &Principal) -> Result<bool> {
        let Some(mut root) = self.get_browse_root(root_id).await? else {
            return Err(anyhow!("browse root not found: {}", root_id.trim()));
        };
        let Some(acl) = without_browse_grant(&root.acl, principal) else {
            return Ok(false);
        };
        root.acl = acl;
        self.upsert_browse_root(root).await?;
        Ok(true)
    }

    /// Every claim in the index.
    ///
    /// Two levels of listing and one read each: the namespaces under
    /// [`DirectoryLayout::idx_names_root`], then the names in each. A name
    /// cannot contain `/`, so nothing deeper is legitimate — anything found
    /// there is reported and skipped rather than guessed at.
    async fn list_name_claims(&self) -> Result<Vec<ClaimRow>> {
        let mut out = Vec::new();

        let Some(namespaces) = self.kv_list_opt(&self.layout.idx_names_root()).await? else {
            return Ok(out);
        };

        for ns in namespaces {
            let ns = ns.trim_end_matches('/');
            if ns.is_empty() {
                continue;
            }
            let owner_uid = if ns == OPERATOR_NAMESPACE {
                None
            } else {
                match ns.parse::<u32>() {
                    Ok(uid) => Some(uid),
                    Err(_) => {
                        tracing::warn!(
                            namespace = ns,
                            "name index namespace is neither a uid nor {OPERATOR_NAMESPACE}; \
                                 skipping it"
                        );
                        continue;
                    }
                }
            };

            let Some(names) = self.kv_list_opt(&self.layout.idx_name_root(owner_uid)).await? else {
                continue;
            };

            for name in names {
                if name.ends_with('/') {
                    tracing::warn!(
                        namespace = ns,
                        key = name.as_str(),
                        "name index holds a directory where a claim should be; skipping it"
                    );
                    continue;
                }
                let path = self.layout.idx_name(owner_uid, &name);
                let read =
                    self.client.kv2_read_with_meta::<NameClaimDoc>(&self.kv_mount, &path).await?;
                // Listed but unreadable: deleted between the list and the
                // read. Nothing to reconcile.
                if let Some((doc, meta)) = read {
                    out.push(ClaimRow {
                        owner_uid,
                        name,
                        bucket_id: doc.bucket_id,
                        created_at: meta.created_at,
                    });
                }
            }
        }

        Ok(out)
    }

    /// Make the name index agree with the bucket documents, in both
    /// directions.
    ///
    /// # Why both directions
    ///
    /// Claims are written before the document they describe and released
    /// after it, so an interruption can leave a claim with nothing behind it
    /// (`stale`) or a bucket with no claim on its own name (`missing`).
    /// Only the second was repairable before, which meant a leaked claim
    /// blocked its name for that owner permanently: no bucket is called
    /// that, so no bucket-driven pass ever looks at the key, and the owner
    /// gets "already used by bucket X" naming a bucket that is not using it.
    ///
    /// # Order, and the grace period
    ///
    /// Stale claims go first, so a bucket whose name a leaked claim was
    /// holding gets it back in the same run rather than the next one.
    ///
    /// A claim is only removed once it is older than `min_age_secs`, and a
    /// claim whose age is unknown is never removed. This is the one subtle
    /// part: a registration that has claimed its name but not yet written
    /// its document is indistinguishable from an abandoned claim, and
    /// deleting it would let a second registration take a name the first
    /// already owns. The age comes from the directory's own clock, in the
    /// same read that fetches the claim, so it costs nothing — and it is the
    /// only clock both processes share.
    ///
    /// Idempotent, and safe to run against a live directory.
    pub async fn reindex_names(
        &self,
        buckets: &[BucketDoc],
        write: bool,
        min_age_secs: i64,
    ) -> Result<NameIndexReport> {
        let mut report = NameIndexReport::default();

        let by_id: HashMap<&str, &BucketDoc> = buckets.iter().map(|b| (b.id.as_str(), b)).collect();
        let claims = self.list_name_claims().await?;
        let now = now_unix();

        // Pass 1: claims nothing backs.
        let mut held: HashMap<(Option<u32>, String), String> = HashMap::new();
        for row in claims {
            let reason = match by_id.get(row.bucket_id.as_str()) {
                None => Some(StaleReason::Vanished),
                Some(b) if b.owner_uid != row.owner_uid || b.name != row.name => {
                    Some(StaleReason::Moved)
                }
                Some(_) => None,
            };

            let Some(reason) = reason else {
                held.insert((row.owner_uid, row.name), row.bucket_id);
                continue;
            };

            // Unknown age counts as too young: we cannot prove the claim is
            // not a registration in flight, and the cost of being wrong is
            // handing somebody else's name away.
            let old_enough =
                row.created_at.is_some_and(|at| now.saturating_sub(at) >= min_age_secs);
            if !old_enough {
                report.too_young += 1;
                held.insert((row.owner_uid, row.name), row.bucket_id);
                continue;
            }

            if write {
                self.release_name(row.owner_uid, &row.name, &row.bucket_id).await?;
                report.claims_removed += 1;
            }
            report.stale.push(StaleClaim {
                owner_uid: row.owner_uid,
                name: row.name,
                bucket_id: row.bucket_id,
                reason,
            });
        }

        // Pass 2: buckets with no claim on their own name.
        for b in buckets {
            let key = (b.owner_uid, b.name.clone());
            match held.get(&key) {
                // Already ours: nothing to do.
                Some(holder) if holder == &b.id => continue,
                // Held by a live bucket: a duplicate. Claiming here would only
                // fail, so it is not attempted and not called missing — but it
                // is reported, since an owner may not have two buckets of one
                // name and nothing else would say so.
                Some(holder) => {
                    if b.owner_uid.is_some() {
                        report.duplicates.push((
                            b.owner_uid,
                            b.name.clone(),
                            b.id.clone(),
                            holder.clone(),
                        ));
                    }
                    continue;
                }
                None => {}
            }

            report.missing.push((b.owner_uid, b.name.clone(), b.id.clone()));
            if !write {
                continue;
            }
            match self.claim_name(b.owner_uid, &b.name, &b.id).await? {
                NameClaim::Claimed => {
                    report.claims_written += 1;
                    held.insert(key, b.id.clone());
                }
                NameClaim::AlreadyOurs | NameClaim::Vanished => {
                    held.insert(key, b.id.clone());
                }
                // Somebody claimed it between the listing and now.
                NameClaim::HeldByOther(holder) => {
                    tracing::warn!(
                        name = b.name.as_str(),
                        bucket_id = b.id.as_str(),
                        owner_uid = ?b.owner_uid,
                        holder = holder.as_str(),
                        "name was claimed by another bucket while reindexing; leaving the \
                         existing claim in place"
                    );
                    held.insert(key, holder);
                }
            }
        }

        report.missing.sort();
        report
            .stale
            .sort_by(|a, b| a.owner_uid.cmp(&b.owner_uid).then_with(|| a.name.cmp(&b.name)));
        Ok(report)
    }

    /* ------------------------ Public-name index ------------------------ */

    /// Every public-name claim as the index holds it, for a repair pass.
    async fn list_public_name_claims(&self) -> Result<Vec<PublicClaimRow>> {
        let mut out = Vec::new();
        let Some(names) = self.kv_list_opt(&self.layout.idx_public_name_root()).await? else {
            return Ok(out);
        };
        for name in names {
            let name = name.trim_end_matches('/').to_string();
            if name.is_empty() {
                continue;
            }
            // A name that cannot be a bucket name could never have been
            // claimed (writes validate); skip rather than hand the KV client
            // an unsafe segment.
            if validate_bucket_name(&name).is_err() {
                tracing::warn!(
                    name = name.as_str(),
                    "public name index holds an invalid name; skipping it"
                );
                continue;
            }
            let path = self.layout.idx_public_name(&name);
            let read =
                self.client.kv2_read_with_meta::<NameClaimDoc>(&self.kv_mount, &path).await?;
            if let Some((doc, meta)) = read {
                out.push(PublicClaimRow {
                    name,
                    bucket_id: doc.bucket_id,
                    created_at: meta.created_at,
                });
            }
        }
        Ok(out)
    }

    /// Make the public-name index agree with the bucket documents, in both
    /// directions — the same job [`Self::reindex_names`] does for canonical
    /// names, but over the one global namespace: claims nothing backs are
    /// dropped once past the grace period, and public buckets with no claim
    /// get one written. A public name claimed by two buckets is reported as a
    /// duplicate; no repair can settle which of them keeps it.
    ///
    /// Idempotent, and safe to run against a live directory.
    pub async fn reindex_public_names(
        &self,
        buckets: &[BucketDoc],
        write: bool,
        min_age_secs: i64,
    ) -> Result<PublicNameIndexReport> {
        let mut report = PublicNameIndexReport::default();

        let by_id: HashMap<&str, &BucketDoc> = buckets.iter().map(|b| (b.id.as_str(), b)).collect();
        let claims = self.list_public_name_claims().await?;
        let now = now_unix();

        // Pass 1: claims nothing backs.
        let mut held: HashMap<String, String> = HashMap::new();
        for row in claims {
            let reason = match by_id.get(row.bucket_id.as_str()) {
                None => Some(StaleReason::Vanished),
                Some(b) => match &b.public {
                    Some(p) if p.name == row.name => None,
                    _ => Some(StaleReason::Moved),
                },
            };

            let Some(reason) = reason else {
                held.insert(row.name, row.bucket_id);
                continue;
            };

            // Unknown age counts as too young, as in `reindex_names`: we cannot
            // prove the claim is not a publish in flight.
            let old_enough =
                row.created_at.is_some_and(|at| now.saturating_sub(at) >= min_age_secs);
            if !old_enough {
                report.too_young += 1;
                held.insert(row.name, row.bucket_id);
                continue;
            }

            if write {
                self.release_public_name(&row.name, &row.bucket_id).await?;
                report.claims_removed += 1;
            }
            report.stale.push(PublicStaleClaim {
                name: row.name,
                bucket_id: row.bucket_id,
                reason,
            });
        }

        // Pass 2: public buckets with no claim on their public name.
        for b in buckets {
            let Some(public) = &b.public else { continue };
            match held.get(&public.name) {
                Some(holder) if holder == &b.id => continue,
                Some(holder) => {
                    report.duplicates.push((public.name.clone(), b.id.clone(), holder.clone()));
                    continue;
                }
                None => {}
            }

            report.missing.push((public.name.clone(), b.id.clone()));
            if !write {
                continue;
            }
            match self.claim_public_name(&public.name, &b.id).await? {
                NameClaim::Claimed => {
                    report.claims_written += 1;
                    held.insert(public.name.clone(), b.id.clone());
                }
                NameClaim::AlreadyOurs | NameClaim::Vanished => {
                    held.insert(public.name.clone(), b.id.clone());
                }
                NameClaim::HeldByOther(holder) => {
                    tracing::warn!(
                        name = public.name.as_str(),
                        bucket_id = b.id.as_str(),
                        holder = holder.as_str(),
                        "public name was claimed by another bucket while reindexing; leaving the \
                         existing claim in place"
                    );
                    held.insert(public.name.clone(), holder);
                }
            }
        }

        report.missing.sort();
        report.stale.sort_by(|a, b| a.name.cmp(&b.name));
        report.duplicates.sort();
        Ok(report)
    }

    /// Make the key index agree with the key documents: every key named in its
    /// uid's index, and no entry naming anything else.
    ///
    /// `users` is every key document, listed by the caller. Stale entries are
    /// removed only from an index older than `min_age_secs` (see
    /// `plan_key_index`), and each is re-read first, so a key created since the
    /// listing keeps its entry; one created during the removal gets it back
    /// (`key_index_remove`).
    ///
    /// Idempotent, and safe to run against a live directory.
    pub async fn reindex_keys(
        &self,
        users: &[UserDoc],
        write: bool,
        min_age_secs: i64,
    ) -> Result<KeyIndexReport> {
        let rows = self.list_key_index_rows().await?;
        let mut report = plan_key_index(users, &rows, now_unix(), min_age_secs);
        if !write {
            return Ok(report);
        }

        let mut stale = Vec::new();
        for entry in std::mem::take(&mut report.stale) {
            let exists_now = s32p_directory::validate_access_key(&entry.access_key).is_ok()
                && self.get_user(&entry.access_key).await?.is_some_and(|u| u.uid == entry.uid);
            if exists_now {
                continue;
            }
            // `false`: the key came back while the entry was being removed, and
            // the entry with it (`key_index_remove`). It is not stale, and
            // reporting it as removed would say the opposite of what happened.
            if !self.key_index_remove(entry.uid, &entry.access_key).await? {
                continue;
            }
            report.entries_removed += 1;
            stale.push(entry);
        }
        report.stale = stale;

        for (uid, access_key) in &report.missing {
            if self.key_index_update(*uid, access_key, true).await? {
                report.entries_written += 1;
            }
        }
        Ok(report)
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

        self.modify_alias(uid, |names| {
            let changed = names.get(bid).map(String::as_str) != Some(name);
            names.insert(bid.to_string(), name.to_string());
            changed
        })
        .await?;
        Ok(())
    }

    /// Drop one user's local name for one bucket. `false` if they had none.
    pub async fn remove_alias(&self, uid: u32, bucket_id: &str) -> Result<bool> {
        let bid = bucket_id.trim();
        if bid.is_empty() {
            return Err(anyhow!("bucket_id must not be empty"));
        }
        self.modify_alias(uid, |names| names.remove(bid).is_some()).await
    }

    /// Change one user's alias document with check-and-set, as every bucket
    /// write is (phase 5.0): `change` edits the names as stored and says whether
    /// it changed anything, and a lost race reads and runs it again. Two
    /// changes of one person's at once — two tabs of the portal — both land.
    ///
    /// An emptied document is written empty rather than deleted: a delete cannot
    /// be conditional on the version, and the read path and `list_aliases` take
    /// an empty document as no aliases.
    async fn modify_alias<F>(&self, uid: u32, mut change: F) -> Result<bool>
    where
        F: FnMut(&mut BTreeMap<String, String>) -> bool + Send,
    {
        let path = self.layout.aliases(uid);
        for _ in 0..INDEX_ATTEMPTS {
            let (mut doc, version) =
                match self.client.kv2_read_with_meta::<AliasDoc>(&self.kv_mount, &path).await? {
                    Some((doc, meta)) => (doc, meta.version),
                    None => (AliasDoc::default(), 0),
                };
            if !change(&mut doc.names) {
                return Ok(false);
            }
            match self.client.kv2_write_cas(&self.kv_mount, &path, &doc, version).await? {
                CasOutcome::Written => return Ok(true),
                CasOutcome::Conflict => continue,
            }
        }
        Err(anyhow!(
            "the aliases of uid {uid} kept changing while they were being written; try again"
        ))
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
        let browse_roots = self.list_browse_roots().await?;

        let root = DirectoryFileV1 { version: 1, users, buckets, browse_roots, aliases };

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

    /// Write a whole directory document, replacing or merging.
    ///
    /// # Why the name check happens here and not in `upsert_bucket`
    ///
    /// Per-owner name uniqueness is enforced one bucket at a time, by a
    /// check-and-set claim (`reserve_name`). That is the right mechanism
    /// for concurrent single writers and the wrong one for a bulk write: the
    /// refusal would arrive from the middle of the loop below, with some
    /// buckets already written and — in `replace` mode — the *previous*
    /// directory already purged. A document the YAML loader accepts (it only
    /// warns about duplicates, because failing a load would take down access to
    /// every unrelated bucket) could therefore destroy the directory it was
    /// imported over.
    ///
    /// So the whole resulting bucket set is checked before the first write, and
    /// a conflict is a clean refusal that changes nothing.
    pub async fn import_yaml_string(&self, yaml: &str, replace: bool) -> Result<()> {
        let root = parse_directory_yaml_str(yaml)?;

        // What the directory holds now — nothing, as far as this import is
        // concerned, when it is about to be purged.
        let existing: BTreeMap<String, BucketDoc> = if replace {
            BTreeMap::new()
        } else {
            self.list_buckets().await?.into_iter().map(|b| (b.id.clone(), b)).collect()
        };

        // And what it will hold once the import is applied: the document
        // written over that, keyed by id, so re-importing a bucket that already
        // exists is an overwrite rather than a collision with itself.
        let mut effective = existing.clone();
        for b in &root.buckets {
            effective.insert(b.id.clone(), b.clone());
        }
        check_owned_names_unique(effective.values())
            .context("the imported directory would not be resolvable")?;
        // Public names are unique globally, so an import that publishes two
        // buckets under one name is refused before the first write, as above.
        // The claims themselves are made by each `upsert_bucket` below.
        check_public_names_unique(effective.values())
            .context("the imported directory would not be resolvable")?;

        // Browse-root names likewise, which are unique among all roots.
        let existing_roots: BTreeMap<String, BrowseRootDoc> = if replace {
            BTreeMap::new()
        } else {
            self.list_browse_roots().await?.into_iter().map(|r| (r.id.clone(), r)).collect()
        };
        let mut effective_roots = existing_roots.clone();
        for r in &root.browse_roots {
            effective_roots.insert(r.id.clone(), r.clone());
        }
        check_browse_names_unique(effective_roots.values())
            .context("the imported directory would not be resolvable")?;

        if replace {
            self.purge_tree("users").await?;
            self.purge_tree("buckets").await?;
            self.purge_tree("browse_roots").await?;
            self.purge_tree("index").await?;
            self.purge_tree("aliases").await?;
        }

        // As for bucket names below: a root this import renames gives its old
        // name up first, so another root of the import can take it.
        for r in &root.browse_roots {
            if let Some(old) = existing_roots.get(&r.id)
                && old.name != r.name
            {
                self.release_browse_name(&old.name, &old.id).await?;
            }
        }

        // Merging into a live directory, a rename can only be applied if the
        // name it vacates is free by the time some *other* bucket in the same
        // import claims it. Nothing orders the loop below to guarantee that —
        // two buckets swapping names is enough to break any order — so the
        // claims this import moves away from are released up front. The set as a
        // whole is already known to be conflict-free, and every claim released
        // here is re-made by the bucket that now owns the name.
        for b in &root.buckets {
            if let Some(old) = existing.get(&b.id)
                && (old.name != b.name || old.owner_uid != b.owner_uid)
            {
                self.release_name(old.owner_uid, &old.name, &old.id).await?;
            }
        }

        for u in root.users {
            self.upsert_user(u).await?;
        }

        for mut b in root.buckets {
            b.acl = normalize_acl(b.acl);
            self.upsert_bucket(b).await?;
        }

        for r in root.browse_roots {
            self.upsert_browse_root(r).await?;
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

#[cfg(test)]
mod tests {
    use s32p_directory::types::KeyKind;

    use super::*;

    const NOW: i64 = 1_800_000_000;
    const HOUR: i64 = 3600;

    fn key(access_key: &str, uid: u32) -> UserDoc {
        UserDoc {
            last_used_at: None,
            access_key: access_key.into(),
            secret_key: "s".into(),
            username: "someone".into(),
            uid,
            gid: uid,
            kind: KeyKind::LongTerm,
            created_at: None,
            rotated_at: None,
            scope: None,
            disabled_at: None,
        }
    }

    fn row(uid: u32, keys: &[&str], written_at: Option<i64>) -> KeyIndexRow {
        KeyIndexRow { uid, access_keys: keys.iter().map(|k| k.to_string()).collect(), written_at }
    }

    fn stale(uid: u32, access_key: &str, reason: StaleKeyReason) -> StaleKeyEntry {
        StaleKeyEntry { uid, access_key: access_key.into(), reason }
    }

    #[test]
    fn an_index_naming_every_key_of_its_uid_is_clean() {
        let users = [key("alice", 1000), key("alice-ci", 1000), key("bob", 1001)];
        let rows = [row(1000, &["alice", "alice-ci"], Some(NOW)), row(1001, &["bob"], Some(NOW))];
        let report = plan_key_index(&users, &rows, NOW, HOUR);
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.too_young, 0);
    }

    #[test]
    fn a_key_its_uids_index_does_not_name_is_missing() {
        // Never indexed, and indexed under the uid it used to have.
        let users = [key("alice", 1000), key("moved", 1001)];
        let rows = [row(1000, &["moved"], Some(NOW - 2 * HOUR))];
        let report = plan_key_index(&users, &rows, NOW, HOUR);
        assert_eq!(report.missing, [(1000, "alice".to_string()), (1001, "moved".to_string())]);
        assert_eq!(report.stale, [stale(1000, "moved", StaleKeyReason::OtherUid(1001))]);
    }

    #[test]
    fn an_entry_with_no_key_behind_it_is_stale_once_its_index_is_old_enough() {
        let users = [key("alice", 1000)];
        let old = [row(1000, &["alice", "ghost"], Some(NOW - HOUR))];
        let report = plan_key_index(&users, &old, NOW, HOUR);
        assert_eq!(report.stale, [stale(1000, "ghost", StaleKeyReason::Vanished)]);
        assert_eq!(report.too_young, 0);

        for written_at in [Some(NOW - HOUR + 1), None] {
            let young = [row(1000, &["alice", "ghost"], written_at)];
            let report = plan_key_index(&users, &young, NOW, HOUR);
            assert!(report.stale.is_empty(), "{written_at:?}: a key may be being created");
            assert_eq!(report.too_young, 1, "{written_at:?}");
        }
    }

    #[test]
    fn a_young_index_still_reports_what_it_is_missing() {
        let users = [key("alice", 1000), key("alice-ci", 1000)];
        let rows = [row(1000, &["alice"], Some(NOW))];
        let report = plan_key_index(&users, &rows, NOW, HOUR);
        assert_eq!(report.missing, [(1000, "alice-ci".to_string())]);
    }

    #[test]
    fn a_repair_run_is_only_done_when_it_left_nothing_behind() {
        let users = [key("alice", 1000)];
        let rows = [row(1000, &["alice", "ghost"], Some(NOW - HOUR))];
        let found = plan_key_index(&users, &rows, NOW, HOUR);
        // A check run answers for what it found; a write run repaired it.
        assert!(found.outstanding(false), "{found:?}");
        assert!(!found.outstanding(true), "{found:?}");

        let young = [row(1000, &["alice", "ghost"], Some(NOW))];
        let left = plan_key_index(&users, &young, NOW, HOUR);
        assert!(left.is_clean(), "nothing a check run would call wrong");
        assert!(!left.outstanding(false));
        // But a run asked to repair could not judge that entry, and saying
        // nothing is left would be saying the index is known good.
        assert!(left.outstanding(true), "{left:?}");
    }

    #[test]
    fn a_name_repair_run_answers_for_the_duplicates_it_cannot_settle() {
        let repaired = NameIndexReport {
            missing: vec![(Some(1000), "data".into(), "b-1".into())],
            claims_written: 1,
            ..NameIndexReport::default()
        };
        assert!(repaired.outstanding(false), "a check run found something");
        assert!(!repaired.outstanding(true), "a write run wrote it");

        let duplicate = NameIndexReport {
            duplicates: vec![(Some(1000), "data".into(), "b-2".into(), "b-1".into())],
            ..NameIndexReport::default()
        };
        assert!(duplicate.outstanding(true), "which bucket keeps the name is the owner's to say");

        let young = NameIndexReport { too_young: 1, ..NameIndexReport::default() };
        assert!(young.outstanding(true), "a claim a repair run could not judge");
        assert!(!young.outstanding(false), "a check run leaves it for the next one");
    }
}
