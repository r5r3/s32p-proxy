use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::LazyLock,
};

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::directory::types::{AclEntry, BucketDoc, Principal, PublicDoc};

/// Allowed access-key principal: must start with `[A-Za-z0-9_]`, then up to 127
/// more of `[A-Za-z0-9_.-]`. Same shape as [`GROUP_NAME_RE`], because access
/// keys are commonly POSIX usernames (`first.last`) and the two rules must not
/// disagree about which identifiers are nameable. Excludes
/// empty/whitespace/`/`/`*` so the value is safe as an OpenBao KV path segment
/// (`users/<access_key>`, `index/access_key/<access_key>`); the leading-char
/// rule means the value can never be `.` or `..`, keeping it traversal-safe.
static ACCESS_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$").expect("valid access_key regex")
});

/// Allowed group-name principal: must start with `[A-Za-z0-9_]`, then up to 63
/// more of `[A-Za-z0-9_.-]`. Permits typical POSIX group names (e.g.
/// `s3-team`, `domain.users`) while excluding empty, leading separators, `/`,
/// whitespace, and `*`. Leading-char rule means the value can never be `.` or
/// `..`, keeping `index/group/<name>` traversal-safe.
static GROUP_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$").expect("valid group regex"));

/// Whether `name` can be the principal of a group grant — and so whether an
/// `index/group/<name>` document for it can exist at all.
pub fn validate_group_name(name: &str) -> Result<()> {
    if !GROUP_NAME_RE.is_match(name) {
        bail!("invalid ACL principal group_name {name:?}: must match {}", GROUP_NAME_RE.as_str());
    }
    Ok(())
}

/// S3 general-purpose bucket-name rule: 3–63 chars of `[a-z0-9.-]`, beginning
/// and ending with a letter or digit. (`{1,61}` interior + the two anchored
/// ends = length 3–63.) Adjacent dots are rejected by a separate check in
/// [`validate_bucket_name`].
static BUCKET_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$").expect("valid bucket regex")
});

/// Namespace segment holding the claims of buckets with no owner. `_` is
/// outside the bucket-name charset and a uid is a number, so neither a real
/// owner nor a bucket name can collide with it.
pub const OPERATOR_NAMESPACE: &str = "_operator";

/// Validate a bucket name against the S3 general-purpose naming rule, enforced
/// at *creation* (not only when the name is later interpolated into a worker's
/// staging path). Mirrors the access-key/principal validators: rejecting bad
/// names where an operator creates them, rather than only catching them at the
/// filesystem-path boundary.
///
/// Enforces: length 3–63, charset `[a-z0-9.-]`, begins/ends alphanumeric, and
/// no consecutive dots. Deliberately **not** enforced (out of scope, matching
/// the gateway's pragmatic level): the IPv4-address-format prohibition and the
/// reserved prefix/suffix rules (`xn--`, `-s3alias`, …). The proxy's
/// `validate_bucket_link_name` remains as an independent path-safety backstop
/// at the symlink-construction step, since the name's source (a hand-editable
/// directory backend) is a separate trust boundary.
/// A bucket **id**: what a route addresses a bucket by
/// (`/v1/buckets/{bucket_id}/…`) and what its KV document is keyed on. A uuid
/// as registration generates one, or an operator's own id.
///
/// Held to `[A-Za-z0-9._-]`, at most 128 characters, and never beginning with a
/// dot — so it stays one path segment in a URL and one segment of a KV path,
/// and cannot be `.` or `..`. Nothing checked it before: `bucket add
/// --bucket-id "a/b"` was stored and every route built from it was then
/// malformed (phase 5.8).
pub fn validate_bucket_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 {
        bail!("invalid bucket id {id:?}: must be 1–128 characters");
    }
    if id.starts_with('.') {
        bail!("invalid bucket id {id:?}: must not begin with a dot");
    }
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        bail!("invalid bucket id {id:?}: must be letters, digits, '.', '_' and '-'");
    }
    Ok(())
}

pub fn validate_bucket_name(name: &str) -> Result<()> {
    if !BUCKET_NAME_RE.is_match(name) {
        bail!(
            "invalid bucket name {name:?}: must be 3–63 chars of [a-z0-9.-], \
             beginning and ending with a letter or digit"
        );
    }
    if name.contains("..") {
        bail!("invalid bucket name {name:?}: must not contain consecutive dots");
    }
    Ok(())
}

/// Validate an access-key identifier against [`ACCESS_KEY_RE`]. Shared by user
/// creation (`UserDoc.access_key`) and the ACL access-key principal so the two
/// can never disagree — an access key you can create must also be one you can
/// grant. Both store the value as an OpenBao KV path segment, so the
/// character-set bound is also a path-traversal guard.
pub fn validate_access_key(access_key: &str) -> Result<()> {
    if !ACCESS_KEY_RE.is_match(access_key) {
        bail!("invalid access_key {access_key:?}: must match {}", ACCESS_KEY_RE.as_str());
    }
    Ok(())
}

/// [`validate_access_key`] for a key being written, which also must not have the
/// shape of a temporary key — a portal token's or an S3 session's
/// (`s32p_support::ephemeral::is_temporary_access_key`). `admind` answers a key
/// of that shape it does not hold without asking the directory. A key read keeps
/// [`validate_access_key`], so one stored before this rule still resolves.
pub fn validate_new_access_key(access_key: &str) -> Result<()> {
    validate_access_key(access_key)?;
    if s32p_support::ephemeral::is_temporary_access_key(access_key) {
        bail!(
            "invalid access_key {access_key:?}: `ASIA` and 16 base32 characters is the shape of a \
             temporary key, reserved for portal tokens and S3 sessions"
        );
    }
    Ok(())
}

/// Reject ACL principals whose identifier is empty, a wildcard, or otherwise
/// outside the allowed character set. Under the exact-equality ACL matcher an
/// empty/`*` principal can never name a real caller, so it is always an
/// operator mistake (a silently dead entry); the character-set bound also
/// keeps both principal kinds safe as OpenBao KV path segments. Called at
/// every ingestion point (YAML parse/render, `s32p-ctl` grant parsing, and
/// the OpenBao admin write path) so neither backend can persist a bad entry.
pub fn validate_principal(p: &Principal) -> Result<()> {
    match p {
        Principal::AccessKey { access_key } => validate_access_key(access_key)?,
        // Any uid is structurally valid: it is a number, it cannot be empty or
        // a wildcard, and it is safe as a KV path segment. Whether it names a
        // real user is an NSS question, checked where grants are created.
        Principal::Uid { .. } => {}
        Principal::GroupName { name } => validate_group_name(name)?,
    }
    Ok(())
}

/// Validate every entry in an ACL: its principal (see [`validate_principal`])
/// and the name it proposes for the recipient.
///
/// `share_as` is held to the bucket-name rules for exactly the reason an alias
/// is (`DirectoryFileV1::validate`): it becomes the recipient's
/// `BucketView::bucket_name`, which is staged as a directory name in their
/// worker's root and served to S3 clients. The staging step has its own
/// path-safety backstop, but that backstop fails the *whole* staging — so a
/// name it rejects does not cost the recipient this one bucket, it costs them
/// every bucket they have, on every request, until an operator edits the ACL.
/// One grant from anyone allowed to set an ACL must not be able to do that, so
/// the name is checked here, at every ingestion point, rather than only where
/// the two paths that happen to construct it today already check it.
pub fn validate_acl(acl: &[AclEntry]) -> Result<()> {
    for e in acl {
        validate_principal(&e.principal)?;
        if let Some(name) = &e.share_as {
            validate_bucket_name(name)
                .with_context(|| format!("share_as for {}", principal_key(&e.principal)))?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct DirectoryLayout {
    prefix: String,
}

impl DirectoryLayout {
    pub fn new(prefix: impl Into<String>) -> Self {
        let p = prefix.into();
        let p = p.trim().trim_matches('/').to_string();
        Self { prefix: p }
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Join a path relative to the directory prefix.
    /// Examples:
    ///  prefix="s32p", rel="users/AKIA..." -> "s32p/users/AKIA..."
    pub fn join(&self, rel: &str) -> String {
        let rel = rel.trim().trim_matches('/');
        if rel.is_empty() {
            return self.prefix.clone();
        }
        if self.prefix.is_empty() { rel.to_string() } else { format!("{}/{}", self.prefix, rel) }
    }

    pub fn users_root(&self) -> String {
        self.join("users")
    }

    pub fn buckets_root(&self) -> String {
        self.join("buckets")
    }

    pub fn index_root(&self) -> String {
        self.join("index")
    }

    pub fn aliases_root(&self) -> String {
        self.join("aliases")
    }

    pub fn user(&self, access_key: &str) -> String {
        self.join(&format!("users/{}", access_key))
    }

    pub fn bucket(&self, bucket_id: &str) -> String {
        self.join(&format!("buckets/{}", bucket_id))
    }

    pub fn idx_access_key(&self, access_key: &str) -> String {
        self.join(&format!("index/access_key/{}", access_key))
    }

    pub fn idx_group(&self, group_name: &str) -> String {
        self.join(&format!("index/group/{}", group_name))
    }

    /// Buckets carrying a `Principal::Uid` grant for this user. Separate from
    /// `index/access_key/` because a uid grant belongs to the person, not to
    /// any one of their keys.
    pub fn idx_uid_grant(&self, uid: u32) -> String {
        self.join(&format!("index/uid_grant/{}", uid))
    }

    /// The access keys one uid holds (companion §10.4): what a person's keys are
    /// listed from, and counted from against `max_keys_per_user`. **Never read on
    /// the S3 path** — nothing there asks which keys a uid holds.
    ///
    /// It may name too much, never too little. Every write adds a key's entry
    /// before the key's document is written and removes it only after the
    /// document is deleted, so an interruption leaves an entry with nothing
    /// behind it, never a key its index does not name. A write makes sure of the
    /// entry again after the document, and a removal reads the document again
    /// after the entry, so a key deleted and written again at once keeps its
    /// entry whichever finishes last. A reader therefore drops
    /// entries whose document is missing or names another uid, and
    /// `s32p-ctl reindex-keys` prunes them.
    pub fn idx_uid_keys(&self, uid: u32) -> String {
        self.join(&format!("index/uid/{}", uid))
    }

    /// Every uid's key index, for a repair pass that has to enumerate them.
    pub fn idx_uid_keys_root(&self) -> String {
        self.join("index/uid")
    }

    /// One document per user holding their local bucket names.
    pub fn aliases(&self, uid: u32) -> String {
        self.join(&format!("aliases/{}", uid))
    }

    /// Root of every per-owner name namespace, for a repair pass that has to
    /// enumerate claims rather than look one up. Its children are uid segments
    /// plus [`OPERATOR_NAMESPACE`], and each child's children are the claims —
    /// a bucket name cannot contain `/`, so the tree is exactly this deep.
    pub fn idx_names_root(&self) -> String {
        self.join("index/name")
    }

    /// Claim on one canonical name inside one owner's namespace.
    ///
    /// **Names are unique per owner, never globally.** Resolution is per user
    /// and only an owner ever sees the canonical name bare, so nothing needs
    /// global uniqueness — and a global index would answer "does a bucket
    /// called X exist anywhere?" to anyone who can attempt a registration, as
    /// well as handing each user a squatting budget over everyone else.
    ///
    /// Buckets with no owner share the reserved `_operator` namespace. `_` is
    /// outside the bucket-name charset, so no real owner uid and no bucket name
    /// can collide with the reserved segment.
    pub fn idx_name(&self, owner_uid: Option<u32>, name: &str) -> String {
        match owner_uid {
            Some(uid) => self.join(&format!("index/name/{}/{}", uid, name)),
            None => self.join(&format!("index/name/{OPERATOR_NAMESPACE}/{}", name)),
        }
    }

    /// All claims in one owner's namespace, for listing and repair.
    pub fn idx_name_root(&self, owner_uid: Option<u32>) -> String {
        match owner_uid {
            Some(uid) => self.join(&format!("index/name/{}", uid)),
            None => self.join(&format!("index/name/{OPERATOR_NAMESPACE}")),
        }
    }

    /// The claim on one public name (companion §17.2). Unlike a canonical name,
    /// the public namespace is **global**: a public name is the address
    /// anonymous clients use, so two buckets may never share one. The random
    /// prefix (§17.2) makes a collision practically impossible; the CAS claim
    /// makes it impossible. Under `index/`, so an `import --replace` clears it.
    pub fn idx_public_name(&self, name: &str) -> String {
        self.join(&format!("index/public_name/{name}"))
    }

    /// Every public-name claim, for listing and repair.
    pub fn idx_public_name_root(&self) -> String {
        self.join("index/public_name")
    }

    /// Every browse root's document (companion §9.2). A tree of its own: data
    /// resolution neither lists nor reads it, so a root never becomes a bucket.
    pub fn browse_roots_root(&self) -> String {
        self.join("browse_roots")
    }

    pub fn browse_root(&self, root_id: &str) -> String {
        self.join(&format!("browse_roots/{root_id}"))
    }

    /// Browse roots granted to a group. Apart from `index/group/`, which names
    /// buckets only.
    pub fn idx_browse_group(&self, group_name: &str) -> String {
        self.join(&format!("index/browse_group/{group_name}"))
    }

    /// Browse roots granted to a uid. Apart from `index/uid_grant/`, which names
    /// buckets only.
    pub fn idx_browse_uid(&self, uid: u32) -> String {
        self.join(&format!("index/browse_uid/{uid}"))
    }

    /// The claim on one browse-root name (§9.5). Unique among all roots, since a
    /// root is asked for by its name alone.
    pub fn idx_browse_name(&self, name: &str) -> String {
        self.join(&format!("index/browse_name/{name}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IndexDoc {
    #[serde(default)]
    pub bucket_ids: Vec<String>,
}

/// One uid's access keys, sorted. See [`DirectoryLayout::idx_uid_keys`].
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct KeyIndexDoc {
    #[serde(default)]
    pub access_keys: Vec<String>,
}

/// A claim on one canonical name: which bucket holds it. One document per
/// `(owner, name)` pair, written with check-and-set so two concurrent
/// registrations cannot both believe they won. See
/// [`DirectoryLayout::idx_name`].
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NameClaimDoc {
    pub bucket_id: String,
}

/// Buckets that would contend for one name inside one **owner's** namespace,
/// as `(owner_uid, name, bucket_ids)` with the ids sorted. Empty when the set
/// satisfies the invariant [`NameClaimDoc`] exists to enforce.
///
/// Owner-less buckets are deliberately not reported: the `_operator` namespace
/// has always tolerated duplicates, and resolution shadows the loser
/// deterministically (`resolve`). Buckets are keyed by id first, so the same id
/// appearing twice is an overwrite of one bucket, never a conflict between two.
pub fn owned_name_conflicts<'a, I>(buckets: I) -> Vec<(u32, String, Vec<String>)>
where
    I: IntoIterator<Item = &'a BucketDoc>,
{
    let mut by_name: BTreeMap<(u32, &str), BTreeSet<&str>> = BTreeMap::new();
    for b in buckets {
        if let Some(owner) = b.owner_uid {
            by_name.entry((owner, b.name.as_str())).or_default().insert(b.id.as_str());
        }
    }
    by_name
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|((owner, name), ids)| {
            (owner, name.to_string(), ids.into_iter().map(str::to_string).collect())
        })
        .collect()
}

/// A bucket's public document, held to the bucket-name rules at every
/// ingestion point — the same reason `share_as` and aliases are
/// (`validate_acl`): the public name is staged as the public worker's
/// directory name and served to S3 clients, and the staging backstop fails
/// the *whole* staging, not one bucket (§5).
pub fn validate_public_doc(public: &PublicDoc) -> Result<()> {
    validate_bucket_name(&public.name).context("public name")?;
    if let Some(by) = &public.assigned_by {
        validate_assigned_public_name(&public.name)?;
        if by.trim().is_empty() {
            bail!("an assigned public name must record who assigned it");
        }
    }
    Ok(())
}

/// Length of the random prefix of a composed public name, in characters of
/// `[a-z0-9]` (§17.2). `s32p_api::PUBLIC_PREFIX_LEN` is this constant.
pub const PUBLIC_PREFIX_LEN: usize = 12;

/// Whether `name` has the shape of a name composed from a random prefix:
/// [`PUBLIC_PREFIX_LEN`] characters of `[a-z0-9]`, alone or followed by a
/// dash. An operator-assigned name must not have it (design note
/// 2026-12-09): the shapes stay disjoint, so an assigned name can never be
/// read as prefix plus suffix, nor collide with a name minted later.
pub fn looks_like_random_public_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= PUBLIC_PREFIX_LEN
        && bytes[..PUBLIC_PREFIX_LEN]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && matches!(bytes.get(PUBLIC_PREFIX_LEN), None | Some(b'-'))
}

/// The rules for a public name an operator assigns (`s32p-ctl bucket publish
/// --name`): a valid bucket name, and not of the random shape
/// ([`looks_like_random_public_name`]).
pub fn validate_assigned_public_name(name: &str) -> Result<()> {
    validate_bucket_name(name).context("public name")?;
    if looks_like_random_public_name(name) {
        bail!(
            "public name {name:?} looks like a random one ({PUBLIC_PREFIX_LEN} letters or digits, \
             alone or before a dash); choose a name of another shape"
        );
    }
    Ok(())
}

/// Public names that would be claimed twice, as `(name, bucket_ids)` with the
/// ids sorted. The public namespace is global, so — unlike
/// [`owned_name_conflicts`] — two buckets with one public name is always a
/// conflict, whatever their owners.
pub fn public_name_conflicts<'a, I>(buckets: I) -> Vec<(String, Vec<String>)>
where
    I: IntoIterator<Item = &'a BucketDoc>,
{
    let mut by_name: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for b in buckets {
        if let Some(public) = &b.public {
            by_name.entry(public.name.as_str()).or_default().insert(b.id.as_str());
        }
    }
    by_name
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(name, ids)| (name.to_string(), ids.into_iter().map(str::to_string).collect()))
        .collect()
}

/// Refuse a set of buckets whose public names are not unique. Runs before the
/// first write of a bulk import, as [`check_owned_names_unique`] does for
/// canonical names: the refusal must arrive before part of the batch is
/// applied, not in the middle of it.
pub fn check_public_names_unique<'a, I>(buckets: I) -> Result<()>
where
    I: IntoIterator<Item = &'a BucketDoc>,
{
    let conflicts = public_name_conflicts(buckets);
    if conflicts.is_empty() {
        return Ok(());
    }
    let detail = conflicts
        .iter()
        .map(|(name, ids)| format!("public name {name:?}: {}", ids.join(", ")))
        .collect::<Vec<_>>()
        .join("; ");
    bail!(
        "public names must be unique, but {} would be claimed twice ({detail}). \
         Re-publish one bucket under another name, and try again",
        conflicts.len()
    )
}

/// Refuse a set of buckets whose owned names are not unique.
///
/// The OpenBao backend enforces this one bucket at a time, with a check-and-set
/// claim per name ([`DirectoryLayout::idx_name`]) — which is the right mechanism
/// for concurrent writers but the wrong one for a bulk write, because the
/// refusal arrives in the middle of the batch with part of it already applied.
/// Checking the whole set up front turns that into a clean refusal before the
/// first write.
pub fn check_owned_names_unique<'a, I>(buckets: I) -> Result<()>
where
    I: IntoIterator<Item = &'a BucketDoc>,
{
    let conflicts = owned_name_conflicts(buckets);
    if conflicts.is_empty() {
        return Ok(());
    }
    let detail = conflicts
        .iter()
        .map(|(owner, name, ids)| format!("uid {owner} name {name:?}: {}", ids.join(", ")))
        .collect::<Vec<_>>()
        .join("; ");
    bail!(
        "names must be unique per owner, but {} would be claimed twice ({detail}). \
         Rename one bucket in each pair, or clear an owner, and try again",
        conflicts.len()
    )
}

/// Stable string key for principals, useful for sorting/merging.
pub fn principal_key(p: &Principal) -> String {
    match p {
        Principal::AccessKey { access_key } => format!("ak:{access_key}"),
        Principal::Uid { uid } => format!("uid:{uid}"),
        Principal::GroupName { name } => format!("group:{name}"),
    }
}

/// Merge duplicate principals by taking the maximum access level and the
/// oldest `created_at` (`None` counts as oldest). Also sorts entries for
/// stable storage/diffs.
///
/// `share_as` of the first entry that carries one survives. Two entries for the
/// same principal proposing *different* names is an operator mistake — there is
/// no meaningful union of two names — so this resolves it rather than
/// pretending to merge it.
pub fn normalize_acl(acl: Vec<AclEntry>) -> Vec<AclEntry> {
    let mut map: HashMap<String, AclEntry> = HashMap::new();

    for e in acl {
        let key = principal_key(&e.principal);
        map.entry(key)
            .and_modify(|cur| {
                cur.access = std::cmp::max(cur.access, e.access);
                cur.created_at = oldest(cur.created_at, e.created_at);
                if cur.share_as.is_none() {
                    cur.share_as = e.share_as.clone();
                }
            })
            .or_insert(e);
    }

    let mut out: Vec<AclEntry> = map.into_values().collect();
    out.sort_by(|a, b| principal_key(&a.principal).cmp(&principal_key(&b.principal)));
    out
}

/// Carry `created_at` forward from an existing ACL onto a replacement ACL for
/// the same bucket, per principal. An `acl-set` that re-states a grant must not
/// re-date it: `created_at` means "incumbent since", and name resolution uses
/// it to decide who keeps a contested name (`resolve`). New principals keep
/// whatever stamp the caller gave them.
pub fn inherit_acl_created_at(existing: &[AclEntry], new: Vec<AclEntry>) -> Vec<AclEntry> {
    let old: HashMap<String, Option<i64>> =
        existing.iter().map(|e| (principal_key(&e.principal), e.created_at)).collect();
    new.into_iter()
        .map(|mut e| {
            if let Some(prev) = old.get(&principal_key(&e.principal)) {
                e.created_at = oldest(*prev, e.created_at);
            }
            e
        })
        .collect()
}

/// What converting one bucket's access-key grants did, or would do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyGrantChange {
    /// The grant now names `uid`, the uid of the user the key belongs to.
    /// `merged` when the ACL already granted that uid directly, so the two
    /// became one. Grants of two keys of one person also become one, but
    /// neither was there before, so neither is `merged`.
    Converted { access_key: String, uid: u32, merged: bool },
    /// No user holds the key. The grant reaches nobody now — and would reach
    /// whoever is next given a key by that name, so it is dropped, not kept.
    Orphaned { access_key: String },
}

/// Replace every access-key grant in `acl` with a grant to the uid that key
/// belongs to, keeping its access level, `share_as` and `created_at`.
///
/// Access-key grants are retired: a grant belongs to a person, and which of
/// their keys may use it is a property of the key (companion §15 Q9). `uid_of`
/// maps an access key to its user's uid, `None` for a key no user holds.
///
/// Where the uid already holds a grant on the bucket, the two merge the way
/// [`normalize_acl`] merges any duplicate principal — the higher access, the
/// older `created_at` — with one addition: entries are ordered the way
/// resolution ranks the name of one caller's grants beforehand, so the
/// `share_as` that survives is the one resolution would have picked: a named
/// grant before an unnamed one, then the older, then the lesser name. Keeping
/// the oldest `created_at` is what keeps the bucket's claim on a contested name.
///
/// Returns the new ACL and what changed. An ACL with no access-key grant comes
/// back normalised, with no changes.
pub fn convert_access_key_grants(
    acl: &[AclEntry],
    uid_of: impl Fn(&str) -> Option<u32>,
) -> (Vec<AclEntry>, Vec<KeyGrantChange>) {
    let granted_uids: BTreeSet<u32> = acl
        .iter()
        .filter_map(|e| match e.principal {
            Principal::Uid { uid } => Some(uid),
            _ => None,
        })
        .collect();

    let mut changes = Vec::new();
    let mut out = Vec::with_capacity(acl.len());
    for e in acl {
        let Principal::AccessKey { access_key } = &e.principal else {
            out.push(e.clone());
            continue;
        };
        match uid_of(access_key) {
            Some(uid) => {
                changes.push(KeyGrantChange::Converted {
                    access_key: access_key.clone(),
                    uid,
                    merged: granted_uids.contains(&uid),
                });
                out.push(AclEntry { principal: Principal::Uid { uid }, ..e.clone() });
            }
            None => changes.push(KeyGrantChange::Orphaned { access_key: access_key.clone() }),
        }
    }

    // Within a principal, in the order `resolve` ranks one caller's names —
    // named first, then oldest (`None` is oldest), then the lesser name — so
    // that `normalize_acl` keeping the first `share_as` it meets keeps
    // resolution's choice. Without the last component, two grants of equal age
    // (two undated legacy grants, say) would keep whichever the ACL listed first.
    out.sort_by(|a, b| {
        let key = |e: &AclEntry| {
            (
                principal_key(&e.principal),
                e.share_as.is_none(),
                e.created_at.unwrap_or(i64::MIN),
                e.share_as.clone(),
            )
        };
        key(a).cmp(&key(b))
    });
    (normalize_acl(out), changes)
}

/// `None` is older than any `Some`.
fn oldest(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (None, _) | (_, None) => None,
        (Some(x), Some(y)) => Some(x.min(y)),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_bucket_id_stays_one_path_segment() {
        for ok in ["b-1", "8f2c9e1a-0b3d-4f5e-8a7b-6c5d4e3f2a1b", "bkt.data_2"] {
            assert!(validate_bucket_id(ok).is_ok(), "{ok}");
        }
        // Each of these addressed another route, broke a signature, or was not
        // a KV path segment at all.
        for bad in ["", "a/b", "..", ".hidden", "a b", "a?b", "a%2Fb", &"x".repeat(129)] {
            assert!(validate_bucket_id(bad).is_err(), "{bad:?}");
        }
    }
    use super::*;
    use crate::directory::types::AccessLevel;

    /* ------------------------- key grant conversion ------------------------- */

    fn grant(
        principal: Principal,
        access: AccessLevel,
        created_at: Option<i64>,
        share_as: Option<&str>,
    ) -> AclEntry {
        AclEntry { principal, access, share_as: share_as.map(str::to_string), created_at }
    }

    /// `alice` and `alice-ci` are one person; nobody holds any other key.
    fn owner_of(access_key: &str) -> Option<u32> {
        match access_key {
            "alice" | "alice-ci" => Some(1000),
            _ => None,
        }
    }

    #[test]
    fn a_key_grant_becomes_a_uid_grant_with_the_same_access_name_and_age() {
        let team = Principal::GroupName { name: "team".into() };
        let acl = vec![
            grant(
                Principal::AccessKey { access_key: "alice".into() },
                AccessLevel::ReadWrite,
                Some(7),
                Some("shared-name"),
            ),
            grant(team.clone(), AccessLevel::ReadOnly, Some(1), None),
        ];
        let (out, changes) = convert_access_key_grants(&acl, owner_of);

        assert_eq!(
            changes,
            vec![KeyGrantChange::Converted {
                access_key: "alice".into(),
                uid:        1000,
                merged:     false,
            }]
        );
        assert_eq!(out.len(), 2);
        let g = out.iter().find(|e| e.principal == Principal::Uid { uid: 1000 }).unwrap();
        assert_eq!(
            (g.access, g.created_at, g.share_as.as_deref()),
            (AccessLevel::ReadWrite, Some(7), Some("shared-name"))
        );
        assert!(out.iter().any(|e| e.principal == team), "other grants are left alone");
    }

    #[test]
    fn key_grants_merge_into_the_persons_grant_as_resolution_would_name_it() {
        // The person already holds a newer, unnamed, read-only uid grant; two of
        // their keys hold named grants of different ages. The merged grant takes
        // the higher access, the oldest age, and the older *named* share — in
        // whatever order the ACL lists them.
        let uid = grant(Principal::Uid { uid: 1000 }, AccessLevel::ReadOnly, Some(500), None);
        let older = grant(
            Principal::AccessKey { access_key: "alice".into() },
            AccessLevel::ReadWrite,
            Some(100),
            Some("older-name"),
        );
        let newer = grant(
            Principal::AccessKey { access_key: "alice-ci".into() },
            AccessLevel::ReadOnly,
            Some(300),
            Some("newer-name"),
        );

        for acl in [
            vec![uid.clone(), older.clone(), newer.clone()],
            vec![newer.clone(), uid.clone(), older.clone()],
        ] {
            let (out, changes) = convert_access_key_grants(&acl, owner_of);
            assert_eq!(out.len(), 1, "{out:?}");
            let g = &out[0];
            assert_eq!(g.principal, Principal::Uid { uid: 1000 });
            assert_eq!(
                (g.access, g.created_at, g.share_as.as_deref()),
                (AccessLevel::ReadWrite, Some(100), Some("older-name"))
            );
            assert!(
                changes
                    .iter()
                    .all(|c| matches!(c, KeyGrantChange::Converted { merged: true, .. }))
            );
            assert_eq!(changes.len(), 2);
        }
    }

    #[test]
    fn a_merge_keeps_the_name_the_key_saw_between_grants_of_equal_age() {
        // Two grants of equal age — two undated legacy grants, or two stamped in
        // the same second — naming the bucket differently. Resolution picks the
        // lesser name, and so must the merge, in either ACL order: otherwise
        // converting renames the bucket for its person.
        for age in [None, Some(7)] {
            let key_grant = grant(
                Principal::AccessKey { access_key: "alice".into() },
                AccessLevel::ReadOnly,
                age,
                Some("zzz"),
            );
            let uid_grant =
                grant(Principal::Uid { uid: 1000 }, AccessLevel::ReadOnly, age, Some("aaa"));

            for acl in [
                vec![key_grant.clone(), uid_grant.clone()],
                vec![uid_grant.clone(), key_grant.clone()],
            ] {
                let before = BucketDoc {
                    id:         "b".into(),
                    name:       "canonical".into(),
                    data_path:  "/b".into(),
                    acl:        acl.clone(),
                    owner_uid:  None,
                    created_at: None,
                    public:     None,
                };
                let seen = crate::directory::resolve::effective_grant(
                    &before,
                    Some("alice"),
                    1000,
                    &std::collections::HashSet::new(),
                )
                .unwrap();

                let (out, _) = convert_access_key_grants(&acl, owner_of);
                assert_eq!(out.len(), 1, "{out:?}");
                assert_eq!(out[0].share_as, seen.share_as, "age {age:?}, ACL {acl:?}");
                assert_eq!(out[0].share_as.as_deref(), Some("aaa"));
            }
        }
    }

    #[test]
    fn two_keys_of_one_person_are_not_reported_as_merged_into_a_grant_that_was_not_there() {
        let acl = vec![
            grant(
                Principal::AccessKey { access_key: "alice".into() },
                AccessLevel::ReadOnly,
                Some(1),
                None,
            ),
            grant(
                Principal::AccessKey { access_key: "alice-ci".into() },
                AccessLevel::ReadWrite,
                Some(2),
                None,
            ),
        ];
        let (out, changes) = convert_access_key_grants(&acl, owner_of);

        assert_eq!(out.len(), 1, "one person, one grant: {out:?}");
        assert_eq!((out[0].access, out[0].created_at), (AccessLevel::ReadWrite, Some(1)));
        assert_eq!(changes.len(), 2);
        assert!(
            changes
                .iter()
                .all(|c| matches!(c, KeyGrantChange::Converted { merged: false, .. })),
            "the uid held no grant before: {changes:?}"
        );
    }

    #[test]
    fn a_grant_to_a_key_nobody_holds_is_dropped() {
        let acl = vec![
            grant(
                Principal::AccessKey { access_key: "ghost".into() },
                AccessLevel::ReadWrite,
                None,
                None,
            ),
            grant(Principal::Uid { uid: 2000 }, AccessLevel::ReadOnly, None, None),
        ];
        let (out, changes) = convert_access_key_grants(&acl, owner_of);
        assert_eq!(changes, vec![KeyGrantChange::Orphaned { access_key: "ghost".into() }]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].principal, Principal::Uid { uid: 2000 });
    }

    #[test]
    fn an_acl_without_key_grants_is_unchanged() {
        let acl = vec![
            grant(Principal::Uid { uid: 2000 }, AccessLevel::ReadOnly, Some(3), Some("n-a")),
            grant(Principal::GroupName { name: "team".into() }, AccessLevel::ReadWrite, None, None),
        ];
        let (out, changes) = convert_access_key_grants(&acl, owner_of);
        assert!(changes.is_empty());
        let key = |e: &AclEntry| principal_key(&e.principal);
        assert_eq!(
            out.iter().map(key).collect::<Vec<_>>(),
            normalize_acl(acl).iter().map(key).collect::<Vec<_>>()
        );
    }

    fn ak(s: &str) -> Principal {
        Principal::AccessKey { access_key: s.to_string() }
    }
    fn uid_p(u: u32) -> Principal {
        Principal::Uid { uid: u }
    }
    fn grp(s: &str) -> Principal {
        Principal::GroupName { name: s.to_string() }
    }

    #[test]
    fn name_index_paths_separate_owners_from_the_operator_namespace() {
        let l = DirectoryLayout::new("s32p");
        assert_eq!(l.idx_name(Some(1000), "data"), "s32p/index/name/1000/data");
        assert_eq!(l.idx_name(None, "data"), "s32p/index/name/_operator/data");
        // Names are unique per owner, not globally: the same name under two
        // owners is two different documents, so one user's registration can
        // never tell them anything about another's.
        assert_ne!(l.idx_name(Some(1000), "data"), l.idx_name(Some(1001), "data"));
        // `_` is outside the bucket-name charset, so no owner uid and no bucket
        // name can collide with the reserved segment.
        assert!(validate_bucket_name("_operator").is_err());
    }

    #[test]
    fn alias_and_uid_grant_paths() {
        let l = DirectoryLayout::new("s32p");
        assert_eq!(l.aliases(1000), "s32p/aliases/1000");
        assert_eq!(l.idx_uid_grant(1000), "s32p/index/uid_grant/1000");
        // Both live under trees `purge_tree` already walks, so an
        // `import --replace` clears them.
        assert!(l.idx_uid_grant(1000).starts_with(&l.index_root()));
        assert!(l.idx_name(Some(1000), "d").starts_with(&l.index_root()));
        assert!(l.aliases(1000).starts_with(&l.aliases_root()));
    }

    #[test]
    fn a_key_index_is_its_own_tree_apart_from_uid_grants() {
        let l = DirectoryLayout::new("s32p");
        assert_eq!(l.idx_uid_keys(1000), "s32p/index/uid/1000");
        let root = format!("{}/", l.idx_uid_keys_root());
        assert!(l.idx_uid_keys(1000).starts_with(&root));
        // Under `index`, so an `import --replace` clears it before rebuilding.
        assert!(l.idx_uid_keys_root().starts_with(&l.index_root()));
        // And a listing of it never meets a uid grant.
        assert!(!l.idx_uid_grant(1000).starts_with(&root));
    }

    #[test]
    fn public_name_paths_are_a_global_tree_under_index() {
        let l = DirectoryLayout::new("s32p");
        assert_eq!(l.idx_public_name("k3x9v2-data"), "s32p/index/public_name/k3x9v2-data");
        // One global namespace, unlike index/name/<owner>/<name>.
        assert_eq!(l.idx_public_name("data"), l.idx_public_name("data"));
        // Under `index`, so an `import --replace` clears it before rebuilding.
        assert!(l.idx_public_name("data").starts_with(&l.index_root()));
        assert_eq!(l.idx_public_name_root(), "s32p/index/public_name");
    }

    #[test]
    fn public_names_must_be_unique_globally_and_are_held_to_the_name_rules() {
        let publ = |name: &str| {
            Some(PublicDoc {
                name:         name.to_string(),
                published_at: 1_700_000_000,
                published_by: "alice".into(),
                listable:     false,
                assigned_by:  None,
            })
        };
        let set = [
            tap_public(b("b1", "data", Some(1000)), publ("k3x9v2-data")),
            tap_public(b("b2", "other", Some(1001)), publ("k3x9v2-data")),
        ];
        // Different owners do not save a collision: the public namespace is
        // global, because the name is the anonymous address.
        let conflicts = public_name_conflicts(&set);
        assert_eq!(
            conflicts,
            vec![("k3x9v2-data".to_string(), vec!["b1".to_string(), "b2".to_string()])]
        );
        let err = check_public_names_unique(&set).expect_err("a duplicate public name is refused");
        assert!(format!("{err:#}").contains("k3x9v2-data"));

        // One per name is fine, and a bucket with no publication claims nothing.
        let ok =
            [tap_public(b("b1", "data", Some(1000)), publ("k3x9v2-data")), b("b2", "x-y", None)];
        check_public_names_unique(&ok).expect("distinct public names pass");

        // The name is staged as a directory name, so it is held to the rules.
        assert!(
            validate_public_doc(&PublicDoc {
                name:         "UPPER".into(),
                published_at: 1,
                published_by: "alice".into(),
                listable:     false,
                assigned_by:  None,
            })
            .is_err()
        );
        assert!(
            validate_public_doc(&PublicDoc {
                name:         "k3x9v2-data".into(),
                published_at: 1,
                published_by: "alice".into(),
                listable:     true,
                assigned_by:  None,
            })
            .is_ok()
        );
    }

    #[test]
    fn an_assigned_public_name_never_has_the_random_shape() {
        for random in ["k3x9v2abc012", "k3x9v2abc012-data", "000000000000-x"] {
            assert!(looks_like_random_public_name(random), "{random}");
            assert!(validate_assigned_public_name(random).is_err(), "{random}");
        }
        for chosen in ["climate-data", "lmu-open-data", "k3x9v2abc0123", "k3x9v2abc01.x", "data"] {
            assert!(!looks_like_random_public_name(chosen), "{chosen}");
            validate_assigned_public_name(chosen).expect(chosen);
        }
        assert!(validate_assigned_public_name("Climate").is_err(), "the bucket-name rules hold");

        let doc = |name: &str, by: &str| PublicDoc {
            name:         name.into(),
            published_at: 1,
            published_by: "root".into(),
            listable:     false,
            assigned_by:  Some(by.into()),
        };
        validate_public_doc(&doc("climate-data", "root")).expect("an assigned name");
        assert!(validate_public_doc(&doc("k3x9v2abc012", "root")).is_err(), "random shape");
        assert!(validate_public_doc(&doc("climate-data", " ")).is_err(), "nobody assigned it");
    }

    #[test]
    fn a_uid_principal_gets_its_own_stable_key() {
        // `normalize_acl` and the index diff in `s32p-admin` both key on this,
        // so a uid grant must not collide with an access key called "1000".
        assert_eq!(principal_key(&Principal::Uid { uid: 1000 }), "uid:1000");
        assert_ne!(principal_key(&Principal::Uid { uid: 1000 }), principal_key(&ak("1000")));
    }

    #[test]
    fn valid_access_keys_accepted() {
        // Dots are allowed after the first char: access keys are commonly POSIX
        // usernames (`first.last`).
        for s in
            ["TESTACCESSKEY123", "AKIA1234567890", "a", "user_1-2", "first.last", &"k".repeat(128)]
        {
            assert!(validate_principal(&ak(s)).is_ok(), "should accept access_key {s:?}");
        }
    }

    #[test]
    fn invalid_access_keys_rejected() {
        // empty, whitespace, wildcard, path separator, leading separator (can't
        // become `.`/`..`), control, and over-length all rejected.
        for s in
            ["", " ", "ab cd", "*", "a/b", ".", "..", ".hidden", "-bad", "key\n", &"k".repeat(129)]
        {
            assert!(validate_principal(&ak(s)).is_err(), "should reject access_key {s:?}");
        }
    }

    #[test]
    fn valid_group_names_accepted() {
        for s in ["s3-team", "domain.users", "_internal", "g1", &"g".repeat(64)] {
            assert!(validate_principal(&grp(s)).is_ok(), "should accept group_name {s:?}");
        }
    }

    #[test]
    fn invalid_group_names_rejected() {
        // empty, wildcard, leading separator (can't become `.`/`..`), path
        // separator, whitespace, and over-length all rejected.
        for s in ["", "*", ".", "..", "-bad", ".hidden", "a/b", "team x", &"g".repeat(65)] {
            assert!(validate_principal(&grp(s)).is_err(), "should reject group_name {s:?}");
        }
    }

    #[test]
    fn validate_access_key_matches_principal_rule() {
        // User-creation validation must agree with the ACL access-key
        // principal rule, so a created user can always be named by a grant.
        for s in ["TESTACCESSKEY123", "user_1-2", "first.last"] {
            assert!(validate_access_key(s).is_ok());
            assert!(validate_principal(&ak(s)).is_ok());
        }
        for s in ["", "*", "a/b", "..", "-bad", "bad key"] {
            assert!(validate_access_key(s).is_err());
            assert!(validate_principal(&ak(s)).is_err());
        }
    }

    #[test]
    fn valid_bucket_names_accepted() {
        for s in [
            "test",
            "scratch",
            "boto3-directory",
            "test-bucket-000",
            "test-dirbucket-000--use1-az4--x-s3", // double hyphens are fine
            "a1b",
            "my.bucket.name",
            &"b".repeat(63),
        ] {
            assert!(validate_bucket_name(s).is_ok(), "should accept bucket name {s:?}");
        }
    }

    #[test]
    fn invalid_bucket_names_rejected() {
        for s in [
            "",
            "ab",            // too short (<3)
            &"b".repeat(64), // too long (>63)
            "UPPER",         // uppercase
            "under_score",   // underscore not in charset
            "-leading",      // must begin alphanumeric
            "trailing-",     // must end alphanumeric
            ".dot",          // must begin alphanumeric
            "dot.",          // must end alphanumeric
            "a..b",          // consecutive dots
            "has space",     // whitespace
            "bad/slash",     // path separator
        ] {
            assert!(validate_bucket_name(s).is_err(), "should reject bucket name {s:?}");
        }
    }

    fn b(id: &str, name: &str, owner_uid: Option<u32>) -> BucketDoc {
        BucketDoc {
            id: id.to_string(),
            name: name.to_string(),
            data_path: format!("/data/{id}"),
            acl: vec![],
            owner_uid,
            created_at: None,
            public: None,
        }
    }

    fn tap_public(mut bucket: BucketDoc, public: Option<PublicDoc>) -> BucketDoc {
        bucket.public = public;
        bucket
    }

    #[test]
    fn a_share_as_is_held_to_the_bucket_name_rules() {
        // It becomes the recipient's `BucketView::bucket_name`, and a name the
        // worker's staging step rejects costs them *every* bucket, not this one.
        for bad in ["x", "UPPER", "has/slash", "..", "-leading", "has space"] {
            let acl = vec![AclEntry {
                principal:  ak("alice"),
                access:     AccessLevel::ReadOnly,
                share_as:   Some(bad.to_string()),
                created_at: None,
            }];
            let err = validate_acl(&acl).expect_err(&format!("share_as {bad:?} must be rejected"));
            let msg = format!("{err:#}");
            assert!(
                msg.contains("share_as for ak:alice"),
                "the error should say which grant is at fault: {msg}"
            );
        }
    }

    #[test]
    fn a_valid_share_as_is_accepted() {
        let acl = vec![AclEntry {
            principal:  uid_p(1000),
            access:     AccessLevel::ReadOnly,
            share_as:   Some("their-name".to_string()),
            created_at: None,
        }];
        validate_acl(&acl).expect("a well-formed share_as must be accepted");
    }

    #[test]
    fn owned_names_must_be_unique_within_one_owner() {
        let set = [b("b1", "shared", Some(1000)), b("b2", "shared", Some(1000))];
        let conflicts = owned_name_conflicts(&set);
        assert_eq!(
            conflicts,
            vec![(1000, "shared".to_string(), vec!["b1".to_string(), "b2".to_string()])]
        );

        let err = check_owned_names_unique(&set).expect_err("a duplicate must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("uid 1000"), "the error should name the owner: {msg}");
        assert!(msg.contains("b1, b2"), "the error should name both buckets: {msg}");
    }

    #[test]
    fn the_same_name_under_two_owners_is_not_a_conflict() {
        let set = [b("b1", "project", Some(1000)), b("b2", "project", Some(1001))];
        assert!(owned_name_conflicts(&set).is_empty());
        check_owned_names_unique(&set).expect("names are scoped to an owner");
    }

    #[test]
    fn owner_less_duplicates_are_tolerated() {
        // The `_operator` namespace has always allowed two buckets to share a
        // name; resolution shadows the loser. Only owned names are enforced.
        let set = [b("b1", "legacy", None), b("b2", "legacy", None)];
        assert!(owned_name_conflicts(&set).is_empty());
        check_owned_names_unique(&set).expect("operator duplicates stay allowed");
    }

    #[test]
    fn one_bucket_listed_twice_is_an_overwrite_not_a_conflict() {
        // How an import of a bucket that already exists arrives: the same id
        // twice. That is one bucket being rewritten, not two contending.
        let set = [b("b1", "same", Some(1000)), b("b1", "same", Some(1000))];
        assert!(owned_name_conflicts(&set).is_empty());
        check_owned_names_unique(&set).expect("an overwrite is not a conflict");
    }

    #[test]
    fn validate_acl_reports_first_bad_entry() {
        let acl = vec![
            AclEntry {
                principal:  ak("good"),
                access:     AccessLevel::ReadOnly,
                share_as:   None,
                created_at: None,
            },
            AclEntry {
                principal:  ak(""),
                access:     AccessLevel::ReadWrite,
                share_as:   None,
                created_at: None,
            },
        ];
        let err = validate_acl(&acl).unwrap_err().to_string();
        assert!(err.contains("access_key"), "error should name the field: {err}");
    }

    fn e(p: Principal, access: AccessLevel, at: Option<i64>) -> AclEntry {
        AclEntry { principal: p, access, share_as: None, created_at: at }
    }

    #[test]
    fn normalize_acl_keeps_max_access_and_oldest_stamp() {
        let out = normalize_acl(vec![
            e(ak("a"), AccessLevel::ReadOnly, Some(200)),
            e(ak("a"), AccessLevel::ReadWrite, Some(100)),
            e(grp("g"), AccessLevel::ReadOnly, Some(5)),
            e(grp("g"), AccessLevel::ReadOnly, None),
        ]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].access, AccessLevel::ReadWrite);
        assert_eq!(out[0].created_at, Some(100));
        assert_eq!(out[1].created_at, None, "undated entry is the oldest");
    }

    #[test]
    fn inherit_acl_created_at_preserves_incumbency_for_known_principals() {
        let existing = vec![
            e(ak("a"), AccessLevel::ReadOnly, Some(100)),
            e(grp("g"), AccessLevel::ReadOnly, None),
        ];
        let out = inherit_acl_created_at(
            &existing,
            vec![
                e(ak("a"), AccessLevel::ReadWrite, Some(900)), // re-stated: keeps 100
                e(grp("g"), AccessLevel::ReadWrite, Some(900)), // re-stated: keeps None
                e(ak("new"), AccessLevel::ReadOnly, Some(900)), // new: keeps 900
            ],
        );
        assert_eq!(out[0].created_at, Some(100));
        assert_eq!(out[0].access, AccessLevel::ReadWrite, "access is the caller's, not inherited");
        assert_eq!(out[1].created_at, None);
        assert_eq!(out[2].created_at, Some(900));
    }
}
