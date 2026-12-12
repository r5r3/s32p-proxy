use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::directory::resolve::NameSource;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserDoc {
    pub access_key:   String,
    pub secret_key:   String,
    pub username:     String,
    pub uid:          u32,
    pub gid:          u32,
    /// A person's key, or a service's credential (companion §10.1). Every
    /// document written before the field is a person's key; the field is
    /// written only for a service, so those documents stay exactly as they were.
    #[serde(default, skip_serializing_if = "KeyKind::is_long_term")]
    pub kind:         KeyKind,
    /// Unix seconds at which the key was first stored. `None` on documents
    /// written before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at:   Option<i64>,
    /// Unix seconds at which the secret last changed. `None` if it has not
    /// changed since the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at:   Option<i64>,
    /// Unix seconds at which a request last used this key. The proxy counts
    /// usage and `s32p-admind` writes it from the counts it polls, at most once
    /// per key per hour, so it is approximate by design and lags by up to that
    /// hour. `None` on a key nothing has used since the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    /// The ids of the buckets this key is confined to (companion §10.1): its
    /// person's view, narrowed to these after resolution (`Resolved::scoped`).
    /// `None`, every bucket the person can see. A scope cannot widen a key: an
    /// id the person cannot see matches nothing.
    ///
    /// **A proxy older than this field ignores it**: upgrade proxies before a
    /// scope is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope:        Option<Vec<String>>,
    /// Unix seconds at which this key was disabled. **Set means refuse it**
    /// (companion §10.9 control 3): the proxy refuses the request and
    /// `s32p-admind` refuses the authentication, both before anything is
    /// spawned or read.
    ///
    /// The deprovisioning sweep sets it when the document's username no longer
    /// resolves, or resolves to another uid — a departed user, or a recycled
    /// name. It is a *stamp*, not a deletion, because from passwd alone
    /// "renamed" and "left, and the uid was reissued" are the same observation,
    /// and only an operator knows which it was. It is also what makes the grace
    /// period mean anything.
    ///
    /// Part of the document, not only of the sweep: `GET /v1/credentials/self`
    /// returns it as the key's status, so a key disabled during its grace period
    /// looks disabled on the profile page.
    ///
    /// **A proxy older than this field ignores it**, exactly as for `scope`:
    /// upgrade proxies before enabling the sweep, or a disabled key keeps
    /// serving until its cache entry expires on a proxy that cannot see the
    /// stamp at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at:  Option<i64>,
}

impl UserDoc {
    /// Keep from `stored`, the key this document is written over, what writing a
    /// key again must not change: when it was created, and its scope unless this
    /// document gives one. A new secret is a rotation, whoever writes it, and is
    /// stamped; the same secret keeps the stored stamp. The kind is the writer's
    /// to give.
    pub fn keep_from(&mut self, stored: &UserDoc) {
        self.created_at = stored.created_at.or(self.created_at);
        self.scope = self.scope.take().or_else(|| stored.scope.clone());
        self.rotated_at = if stored.secret_key != self.secret_key {
            Some(now_unix())
        } else {
            self.rotated_at.or(stored.rotated_at)
        };
        // A disabled key stays disabled through a rewrite. Rotating a secret,
        // narrowing a scope or any other ordinary write must not re-enable what
        // the sweep or an operator refused; clearing the stamp is its own,
        // deliberate act (`s32p-ctl user enable`).
        self.disabled_at = self.disabled_at.or(stored.disabled_at);
    }
}

/// What a key is for.
///
/// **Open by design**: a kind this build does not know is kept as
/// [`KeyKind::Other`] rather than refused. The field is part of `UserDoc`, so a
/// kind a newer build writes would otherwise make the whole document
/// unreadable, and an older build rewriting it — a rotation, a scope — could
/// not keep it. Read is not accepted, though: **only a person's key
/// authenticates**. The proxy refuses every other kind on the S3 listener, and
/// `s32p-admind` accepts a [`KeyKind::Service`] key only as the relaying
/// agent's signature on a login and refuses an unknown kind outright — what a
/// kind this build has never heard of may do is not its to guess. Nor is an
/// unknown kind a person's to manage (`owned_by`): only an operator may.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum KeyKind {
    /// A person's own key, which they may list, create, rotate and delete
    /// themselves (companion §10.6).
    #[default]
    LongTerm,
    /// A service's credential, such as the web UI backend's. An operator's to
    /// manage: never listed or managed as one of a person's keys. It signs the
    /// web UI's login relay and nothing else: refused on the S3 listener and on
    /// every other route of `s32p-admind`.
    Service,
    /// A kind written by a build newer than this one, kept exactly as it was
    /// read so that an older build rewriting the document — a rotation, a
    /// scope — does not silently turn it into something else.
    Other(String),
}

impl KeyKind {
    pub fn is_long_term(&self) -> bool {
        *self == KeyKind::LongTerm
    }

    /// As it is stored, which is also how it is read back.
    pub fn as_str(&self) -> &str {
        match self {
            KeyKind::LongTerm => "long_term",
            KeyKind::Service => "service",
            KeyKind::Other(kind) => kind,
        }
    }
}

impl Serialize for KeyKind {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for KeyKind {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let kind = String::deserialize(d)?;
        Ok(match kind.as_str() {
            "long_term" => KeyKind::LongTerm,
            "service" => KeyKind::Service,
            _ => KeyKind::Other(kind),
        })
    }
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
    /// Anonymous read-only publication of this bucket (companion §17). `None`
    /// is not public. The public name is an **external alias only**: it appears
    /// in no per-user view, and its claim lives in a *global* namespace
    /// (`index/public_name/`), unlike the canonical name's per-owner one.
    ///
    /// A proxy older than this field ignores it, and so serves nothing
    /// anonymously: an old proxy simply has no public path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public:     Option<PublicDoc>,
}

/// A bucket published for anonymous read (companion §17.2): the external name
/// it is served under, and who published it and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicDoc {
    /// `<random-prefix>-<suffix>`, a valid bucket name — the address anonymous
    /// clients use. Held to `validate_bucket_name` at every ingestion point,
    /// like `share_as` and aliases, because it is staged as the public worker's
    /// directory name.
    pub name:         String,
    /// Unix seconds at publication, or at the last re-publication (rotation or
    /// suffix change re-stamps it).
    pub published_at: i64,
    /// The username that published it, recorded as `created_by` records one.
    pub published_by: String,
    /// The owner's choice (Decided 2026-11-01, §17.10 Q8): may anonymous
    /// callers list this bucket's keys? Default `false` — "get with known
    /// name only". The capability URL still gates who may list.
    #[serde(default)]
    pub listable:     bool,
    /// The operator who assigned this name with `s32p-ctl bucket publish
    /// --name` (design note 2026-12-09, §17.2), or `None` for a name composed
    /// from a random prefix. An assigned name is **not** a capability: anyone
    /// can guess it. It never has the random shape
    /// ([`crate::looks_like_random_public_name`]), so the two kinds cannot be
    /// confused, and the owner cannot edit it as a suffix — only rotate it to a
    /// random name or withdraw it. Absent on documents written before the
    /// field existed, which were all random.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_by:  Option<String>,
}

/// What the proxy resolves one public name to: the single bucket served under
/// it, read-only, as its owner. Never a per-user view — an anonymous caller has
/// no user, so there are no ranks to resolve against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicBucketView {
    pub bucket_id:   String,
    pub public_name: String,
    pub owner_uid:   Option<u32>,
    pub data_path:   String,
    /// Whether anonymous callers may list the bucket's keys (§17.10 Q8).
    /// Decided by the owner on the document, enforced per request by the
    /// proxy's anonymous gate.
    pub listable:    bool,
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

// `PartialEq`/`Eq`/`Hash`: a principal is an identity, and the code compares and
// keys on identities — the ACL diff in `s32p-admin` does, and so does
// `NameSource`, which carries one into an API response.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketView {
    pub bucket_id:       String,
    pub bucket_name:     String,
    pub data_path:       String,
    pub access:          AccessLevel,
    /// Who owns the bucket, if anyone. A *fact about the bucket*, not about the
    /// caller — whether the caller owns it is `owner_uid == Some(caller.uid)`,
    /// which the admin API derives.
    pub owner_uid:       Option<u32>,
    /// Why the name above is the name: ownership, the caller's own alias, or the
    /// ACL entry that supplied it.
    ///
    /// Carried here, on the value the data path already resolves and caches,
    /// rather than looked up by the admin API on its own. The API has to explain
    /// a name to the person seeing it ("`data` from group `physics`"), and §6.2
    /// requirement 2 is that one fill serves both consumers — a second lookup
    /// would put a round trip on a path the budget says has none.
    pub name_source:     NameSource,
    /// The public name this bucket is published under, if any (companion §17).
    /// Carried on the view for the same reason as `name_source` — the bucket
    /// list shows it — but the data path never reads it: staging and the worker
    /// fingerprint do not use it, so it costs nothing on the hot path.
    pub public:          Option<String>,
    /// Whether the publication allows anonymous listing (`PublicDoc.listable`,
    /// companion §17.10 Q8). `None` when the bucket is not published. The data
    /// path never reads this; the admin API's bucket list shows it.
    pub public_listable: Option<bool>,
    /// Whether that public name was assigned by the operators
    /// (`PublicDoc.assigned_by`) rather than composed from a random prefix.
    /// `false` when the bucket is not published. Read only by the admin API.
    pub public_assigned: bool,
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

/// A place people may browse, and register buckets beneath (companion §9): a
/// directory, the name it is asked for by, and who may do which.
///
/// **Stored apart from buckets**, under `browse_roots/<id>` with indexes of its
/// own, and parsed into a type of its own. Data resolution reads `buckets/` and
/// the bucket indexes only, so a root reaches no worker staging whatever its
/// document says, and a proxy older than roots never reads one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseRootDoc {
    pub id:         String,
    /// What a person asks for it by. One root's among all roots, and held to
    /// the bucket-name rules. A bucket may carry the same name: the two never
    /// meet.
    pub name:       String,
    /// The absolute directory browsing starts at.
    pub path:       String,
    #[serde(default)]
    pub acl:        Vec<BrowseAclEntry>,
    /// Unix seconds at creation. `None` if it was not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
}

/// One grant on a browse root, to a group or a uid — never to an access key:
/// browsing is asked for by uid, with no key involved (companion §9.7). A root
/// meant for everyone is granted to the login group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseAclEntry {
    pub principal:  Principal,
    pub grant:      BrowseGrant,
    /// Unix seconds at which the grant was first made, kept when it is
    /// re-stated. `None` if it was not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
}

/// What a browse-root grant allows. Ordered, so a person reached by several
/// grants holds the widest. Kept apart from [`AccessLevel`] (companion §9.3): a
/// maximum across the two would mean nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowseGrant {
    /// List the directories beneath the root.
    Browse,
    /// List them, and register a bucket on one the person owns (§7.2).
    BrowseRegister,
}

impl BrowseGrant {
    /// As it is written in a document and on the command line.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Browse => "browse",
            Self::BrowseRegister => "browse_register",
        }
    }
}

/// A browse root one person holds a grant on, as it is handed out. Nothing that
/// stages a data worker takes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowseRootView {
    pub root_id: String,
    pub name:    String,
    pub path:    String,
    /// The widest of the grants that reach the person.
    pub grant:   BrowseGrant,
    /// The caller's own identities that carried that grant, in the document's
    /// order — a group they are in, or their uid. Usually one; a root can reach
    /// somebody several ways.
    ///
    /// For explaining the root to the person looking at it. A grant to the
    /// login group means *everyone*, but which group that is belongs to
    /// `s32p-admind`'s configuration, so the facts are carried here and the
    /// sentence is chosen there.
    pub via:     Vec<Principal>,
}

/// Current time as unix seconds, for `created_at` stamps. Saturates at 0 if
/// the clock is before the epoch rather than panicking in a write path.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BEFORE_THE_KEY_FIELDS: &str =
        r#"{"access_key":"alice","secret_key":"s","username":"alice","uid":1000,"gid":1000}"#;

    #[test]
    fn a_document_from_before_the_key_fields_is_an_undated_persons_key() {
        let doc: UserDoc = serde_json::from_str(BEFORE_THE_KEY_FIELDS).unwrap();
        assert_eq!(
            (doc.kind.clone(), doc.created_at, doc.rotated_at),
            (KeyKind::LongTerm, None, None)
        );
        assert_eq!(doc.scope, None, "unscoped");
        assert_eq!(
            serde_json::to_string(&doc).unwrap(),
            BEFORE_THE_KEY_FIELDS,
            "and it is written back exactly as it was"
        );
    }

    #[test]
    fn a_service_credential_and_its_dates_round_trip() {
        let doc = UserDoc {
            kind: KeyKind::Service,
            created_at: Some(1_700_000_000),
            rotated_at: Some(1_700_000_100),
            ..serde_json::from_str(BEFORE_THE_KEY_FIELDS).unwrap()
        };
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["kind"], "service");
        assert_eq!(
            (json["created_at"].as_i64(), json["rotated_at"].as_i64()),
            (Some(1_700_000_000), Some(1_700_000_100))
        );

        let back: UserDoc = serde_json::from_value(json).unwrap();
        assert_eq!(
            (back.kind, back.created_at, back.rotated_at),
            (KeyKind::Service, Some(1_700_000_000), Some(1_700_000_100))
        );
    }

    #[test]
    fn a_kind_this_build_does_not_know_is_kept_rather_than_refused() {
        let json =
            BEFORE_THE_KEY_FIELDS.replace(r#""uid":1000"#, r#""kind":"delegated","uid":1000"#);
        // The whole document would be unreadable otherwise, and with it the key.
        let doc: UserDoc = serde_json::from_str(&json).unwrap();
        assert_eq!(doc.kind, KeyKind::Other("delegated".into()));
        assert!(!doc.kind.is_long_term(), "and so not a key its uid may manage");
        assert_eq!(
            serde_json::to_value(&doc).unwrap()["kind"],
            "delegated",
            "written back as it was read, so an older build does not reclassify it"
        );
    }

    #[test]
    fn a_disabled_stamp_round_trips_and_survives_every_ordinary_write() {
        let enabled: UserDoc = serde_json::from_str(BEFORE_THE_KEY_FIELDS).unwrap();
        assert_eq!(enabled.disabled_at, None, "a document from before the field is enabled");
        assert!(
            !serde_json::to_string(&enabled).unwrap().contains("disabled_at"),
            "and is written back without it"
        );

        let disabled = UserDoc { disabled_at: Some(1_700_000_000), ..enabled.clone() };
        let json = serde_json::to_value(&disabled).unwrap();
        assert_eq!(json["disabled_at"].as_i64(), Some(1_700_000_000));

        // The point of the field: an ordinary write over a disabled key does not
        // re-enable it, whatever else it changes. A rotation is the case that
        // matters — a departed user's client asking for a new secret.
        let mut rotation = UserDoc {
            secret_key: "a-new-secret".to_string(),
            ..serde_json::from_value(json).unwrap()
        };
        rotation.disabled_at = None;
        rotation.keep_from(&disabled);
        assert_eq!(rotation.disabled_at, Some(1_700_000_000), "still refused");
        assert!(rotation.rotated_at.is_some(), "and still a rotation");
    }

    #[test]
    fn a_scope_is_written_and_read_back_and_an_empty_one_is_kept() {
        for scope in [vec!["b-1".to_string(), "b-2".to_string()], vec![]] {
            let doc = UserDoc {
                scope: Some(scope.clone()),
                ..serde_json::from_str(BEFORE_THE_KEY_FIELDS).unwrap()
            };
            let json = serde_json::to_value(&doc).unwrap();
            assert_eq!(json["scope"], serde_json::json!(scope));
            let back: UserDoc = serde_json::from_value(json).unwrap();
            // An empty scope is a key that sees nothing, not an unscoped one.
            assert_eq!(back.scope, Some(scope));
        }
    }

    #[test]
    fn a_key_written_again_keeps_its_date_and_scope_and_dates_a_new_secret() {
        let stored = UserDoc {
            created_at: Some(1_600_000_000),
            rotated_at: Some(1_650_000_000),
            scope: Some(vec!["b-1".into()]),
            ..serde_json::from_str(BEFORE_THE_KEY_FIELDS).unwrap()
        };
        let written = |secret_key: &str, scope: Option<Vec<String>>| {
            let mut doc = UserDoc {
                secret_key: secret_key.into(),
                created_at: Some(now_unix()),
                scope,
                ..stored.clone()
            };
            doc.rotated_at = None;
            doc.keep_from(&stored);
            doc
        };

        let same = written(&stored.secret_key, None);
        assert_eq!(same.created_at, stored.created_at, "created once");
        assert_eq!(same.scope, stored.scope, "no scope given keeps the stored one");
        assert_eq!(same.rotated_at, stored.rotated_at, "the same secret rotated nothing");

        let before = now_unix();
        let rotated = written("another-secret", Some(vec![]));
        assert_eq!(rotated.created_at, stored.created_at);
        assert_eq!(rotated.scope, Some(vec![]), "a scope given is the one written");
        assert!(rotated.rotated_at.is_some_and(|at| at >= before), "{:?}", rotated.rotated_at);
    }

    #[test]
    fn a_browse_root_is_written_as_it_is_read_and_its_grants_by_name() {
        const ROOT: &str = r#"{"id":"scratch","name":"scratch","path":"/scratch","acl":[{"principal":{"type":"group_name","name":"physics"},"grant":"browse_register"}]}"#;
        let root: BrowseRootDoc = serde_json::from_str(ROOT).unwrap();
        assert_eq!(root.acl[0].grant, BrowseGrant::BrowseRegister);
        assert_eq!((root.created_at, root.acl[0].created_at), (None, None));
        assert_eq!(
            serde_json::to_string(&root).unwrap(),
            ROOT,
            "undated, and written back as it was"
        );
        assert!(
            BrowseGrant::Browse < BrowseGrant::BrowseRegister,
            "registering is the wider grant"
        );
    }

    const BEFORE_PUBLIC: &str = r#"{"id":"b1","name":"data","data_path":"/data/b1","acl":[],"owner_uid":1000,"created_at":1700000000}"#;

    #[test]
    fn a_bucket_from_before_the_public_field_is_private_and_written_back_so() {
        let doc: BucketDoc = serde_json::from_str(BEFORE_PUBLIC).unwrap();
        assert_eq!(doc.public, None);
        assert_eq!(
            serde_json::to_string(&doc).unwrap(),
            BEFORE_PUBLIC,
            "an old proxy reading the rewritten document is none the wiser"
        );
    }

    #[test]
    fn a_publication_round_trips() {
        let doc = BucketDoc {
            public: Some(PublicDoc {
                name:         "k3x9v2-data".into(),
                published_at: 1_700_000_100,
                published_by: "alice".into(),
                listable:     true,
                assigned_by:  None,
            }),
            ..serde_json::from_str(BEFORE_PUBLIC).unwrap()
        };
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["public"]["name"], "k3x9v2-data");
        assert_eq!(json["public"]["published_by"], "alice");
        assert_eq!(json["public"]["listable"], true);
        let back: BucketDoc = serde_json::from_value(json).unwrap();
        assert_eq!(back.public, doc.public);

        // A document written before `listable` existed reads as not listable.
        let old = r#"{"name":"k3x9v2-data","published_at":1,"published_by":"alice"}"#;
        let doc: PublicDoc = serde_json::from_str(old).unwrap();
        assert!(!doc.listable);
    }
}
