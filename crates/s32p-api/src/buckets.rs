//! `GET /v1/buckets` and `GET /v1/conflicts`.

use s32p_directory::{AccessLevel, NameSource, Resolved};
use serde::{Deserialize, Serialize};

/// A user, as a response names one.
///
/// The uid is the identity; `username` is what a page displays and is `None`
/// when the uid has no passwd entry — a synthetic owner, or an account that has
/// been removed. A client must not treat a missing username as an error: it is
/// the normal state for a group-managed or service-owned bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRef {
    pub uid:      u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// One bucket the caller can see, under the name they see it by.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketEntry {
    pub bucket_id: String,
    /// The name **this caller** addresses the bucket by. Not necessarily the
    /// bucket's canonical name: an alias or a `share_as` may have replaced it,
    /// and which one is `name_source`.
    pub name:      String,
    pub access:    AccessLevel,

    /// Whether the caller owns this bucket.
    ///
    /// Stated by the service rather than derived by each client from `owner`.
    /// The service is the only party that knows which uid the request
    /// authenticated as, and three clients re-deriving the same comparison is
    /// three chances to get it wrong. `owner` is for display.
    pub owned: bool,

    /// Who owns it, when anyone does — shown beside each shared entry on the
    /// *My buckets* page (web UI design §7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<UserRef>,

    /// Where the bucket lives on the filesystem — **only for buckets the caller
    /// owns.**
    ///
    /// An owner registered the path and needs to see it. A recipient of a share
    /// cannot use it (they reach the data over S3) and it describes somebody
    /// else's directory layout, so it is not sent. Least disclosure, and it
    /// costs the UI nothing it needs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_path: Option<String>,

    pub name_source: NameSource,
}

/// A bucket the caller cannot see, because another one already holds the name it
/// would have appeared under.
///
/// The *My buckets* page renders these as "needs a name" with an inline rename
/// (web UI design §7.3). Everything the sentence needs is a field here or one
/// join away inside the same response — no prose is composed server-side.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictEntry {
    pub bucket_id:   String,
    /// The contested name.
    pub name:        String,
    /// The bucket that kept it. Present in `buckets` of the same response, so
    /// "you already have a bucket called X" is a local join rather than a
    /// second request.
    pub kept_by:     String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner:       Option<UserRef>,
    /// Where the hidden name would have come from — what the user is told it is
    /// "from", e.g. a group.
    pub name_source: NameSource,
}

/// `GET /v1/buckets`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketsResponse {
    pub buckets:   Vec<BucketEntry>,
    /// The conflicts among them — the same list [`ConflictsResponse`] carries.
    pub conflicts: Vec<ConflictEntry>,
}

/// `GET /v1/conflicts`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictsResponse {
    pub conflicts: Vec<ConflictEntry>,
}

impl BucketsResponse {
    /// Build the response from one resolution.
    ///
    /// Here rather than in the service because the two disclosure rules —
    /// `owned` is decided against the authenticated uid, and `data_path` is sent
    /// only to an owner — are properties of the contract, and a second endpoint
    /// that built the response its own way would quietly differ. `username`
    /// resolution is passed in: it is an NSS lookup, which is the service's
    /// business and not this crate's.
    pub fn from_resolved(
        resolved: &Resolved,
        caller_uid: u32,
        username_of: impl Fn(u32) -> Option<String>,
    ) -> Self {
        let owner_ref = |owner_uid: Option<u32>| {
            owner_uid.map(|uid| UserRef { uid, username: username_of(uid) })
        };

        let buckets = resolved
            .views
            .iter()
            .map(|v| {
                let owned = v.owner_uid == Some(caller_uid);
                BucketEntry {
                    bucket_id: v.bucket_id.clone(),
                    name: v.bucket_name.clone(),
                    access: v.access,
                    owned,
                    owner: owner_ref(v.owner_uid),
                    data_path: owned.then(|| v.data_path.clone()),
                    name_source: v.name_source.clone(),
                }
            })
            .collect();

        let conflicts = resolved
            .shadowed
            .iter()
            .map(|s| ConflictEntry {
                bucket_id:   s.bucket_id.clone(),
                name:        s.name.clone(),
                kept_by:     s.shadowed_by.clone(),
                owner:       owner_ref(s.owner_uid),
                name_source: s.name_source.clone(),
            })
            .collect();

        Self { buckets, conflicts }
    }

    /// The `GET /v1/conflicts` projection of this response.
    pub fn conflicts_only(&self) -> ConflictsResponse {
        ConflictsResponse { conflicts: self.conflicts.clone() }
    }
}

#[cfg(test)]
mod tests {
    use s32p_directory::{BucketView, Principal, Shadowed};

    use super::*;

    const ME: u32 = 1000;
    const THEM: u32 = 1001;

    fn view(id: &str, name: &str, owner_uid: Option<u32>, source: NameSource) -> BucketView {
        BucketView {
            bucket_id: id.to_string(),
            bucket_name: name.to_string(),
            data_path: format!("/data/{id}"),
            access: AccessLevel::ReadWrite,
            owner_uid,
            name_source: source,
        }
    }

    fn names(uid: u32) -> Option<String> {
        match uid {
            ME => Some("alice".to_string()),
            THEM => Some("bob".to_string()),
            _ => None,
        }
    }

    #[test]
    fn an_owner_sees_the_path_and_a_recipient_does_not() {
        let resolved = Resolved {
            views:    vec![
                view("b-mine", "mine", Some(ME), NameSource::Owner),
                view(
                    "b-theirs",
                    "theirs",
                    Some(THEM),
                    NameSource::Grant { principal: Principal::Uid { uid: ME } },
                ),
            ],
            shadowed: vec![],
        };
        let r = BucketsResponse::from_resolved(&resolved, ME, names);

        let mine = &r.buckets[0];
        assert!(mine.owned);
        assert_eq!(mine.data_path.as_deref(), Some("/data/b-mine"));
        assert_eq!(mine.owner, Some(UserRef { uid: ME, username: Some("alice".into()) }));

        let theirs = &r.buckets[1];
        assert!(!theirs.owned);
        assert_eq!(theirs.data_path, None, "a recipient must not be told the path");
        assert_eq!(theirs.owner, Some(UserRef { uid: THEM, username: Some("bob".into()) }));
    }

    #[test]
    fn an_unowned_bucket_has_no_owner_and_no_path() {
        let resolved = Resolved {
            views:    vec![view(
                "b-op",
                "operator-made",
                None,
                NameSource::Grant { principal: Principal::GroupName { name: "physics".into() } },
            )],
            shadowed: vec![],
        };
        let r = BucketsResponse::from_resolved(&resolved, ME, names);
        assert!(!r.buckets[0].owned);
        assert_eq!(r.buckets[0].owner, None);
        assert_eq!(r.buckets[0].data_path, None);
    }

    #[test]
    fn an_owner_with_no_passwd_entry_is_still_reported() {
        // A synthetic or removed account: the uid is the identity, the username
        // is only for display, and its absence is not an error.
        let resolved = Resolved {
            views:    vec![view(
                "b-x",
                "x-bucket",
                Some(4242),
                NameSource::Grant { principal: Principal::Uid { uid: ME } },
            )],
            shadowed: vec![],
        };
        let r = BucketsResponse::from_resolved(&resolved, ME, names);
        assert_eq!(r.buckets[0].owner, Some(UserRef { uid: 4242, username: None }));
    }

    #[test]
    fn a_conflict_carries_what_the_sentence_needs() {
        // "`data` from group `physics` cannot appear because you already have a
        // bucket called `data`" — the name, the provenance, and the bucket that
        // kept it, which is in `buckets` of this same response.
        let resolved = Resolved {
            views:    vec![view("b-mine", "data", Some(ME), NameSource::Owner)],
            shadowed: vec![Shadowed {
                bucket_id:   "b-theirs".into(),
                name:        "data".into(),
                shadowed_by: "b-mine".into(),
                owner_uid:   Some(THEM),
                name_source: NameSource::Grant {
                    principal: Principal::GroupName { name: "physics".into() },
                },
            }],
        };
        let r = BucketsResponse::from_resolved(&resolved, ME, names);

        let c = &r.conflicts[0];
        assert_eq!(c.name, "data");
        assert_eq!(c.kept_by, "b-mine");
        assert_eq!(
            c.name_source,
            NameSource::Grant { principal: Principal::GroupName { name: "physics".into() } }
        );
        assert!(
            r.buckets.iter().any(|b| b.bucket_id == c.kept_by),
            "the bucket that kept the name must be joinable inside one response"
        );

        // And the narrower endpoint is the same list, not a second shape.
        assert_eq!(r.conflicts_only().conflicts, r.conflicts);
    }

    #[test]
    fn the_wire_shape_is_stable() {
        // The SPA and the CLI both parse these names; a rename is a breaking
        // change and should fail here first.
        let resolved = Resolved {
            views:    vec![view("b-mine", "mine", Some(ME), NameSource::Owner)],
            shadowed: vec![],
        };
        let r = BucketsResponse::from_resolved(&resolved, ME, names);
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(
            json,
            r#"{"buckets":[{"bucket_id":"b-mine","name":"mine","access":"read_write","owned":true,"owner":{"uid":1000,"username":"alice"},"data_path":"/data/b-mine","name_source":{"kind":"owner"}}],"conflicts":[]}"#
        );
        assert_eq!(serde_json::from_str::<BucketsResponse>(&json).unwrap(), r);
    }
}
