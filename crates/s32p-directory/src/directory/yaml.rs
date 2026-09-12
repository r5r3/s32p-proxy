use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;

use crate::directory::{
    BucketDoc, Directory, Principal, UserDoc,
    file::{DirectoryFileV1, parse_directory_yaml_str},
    layout::normalize_acl,
    posix_groups::groups_for_user,
    resolve::{Caller, Candidate, Resolved, effective_grant, resolve_visible},
};

#[derive(Clone)]
pub struct YamlDirectory {
    users:   HashMap<String, UserDoc>,   // access_key -> user
    buckets: HashMap<String, BucketDoc>, // bucket_id -> bucket

    index_access_key: HashMap<String, Vec<String>>, // access_key -> bucket_ids
    index_group:      HashMap<String, Vec<String>>, // group_name -> bucket_ids
    index_uid_grant:  HashMap<u32, Vec<String>>,    // uid -> bucket_ids

    aliases: HashMap<u32, BTreeMap<String, String>>, // uid -> (bucket_id -> name)
}

impl YamlDirectory {
    pub fn from_path(path: &str) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("read yaml directory: {path}"))?;
        Self::from_str(&text)
    }

    pub fn from_str(yaml: &str) -> Result<Self> {
        let doc: DirectoryFileV1 = parse_directory_yaml_str(yaml)?;
        Self::from_doc(doc)
    }

    pub fn from_doc(doc: DirectoryFileV1) -> Result<Self> {
        doc.validate()?;

        let mut users = HashMap::new();
        for u in doc.users {
            if u.access_key.trim().is_empty() {
                return Err(anyhow!("user access_key must not be empty"));
            }
            if users.insert(u.access_key.clone(), u).is_some() {
                return Err(anyhow!("duplicate user access_key in yaml"));
            }
        }

        let mut buckets = HashMap::new();
        for mut b in doc.buckets {
            if b.id.trim().is_empty() {
                return Err(anyhow!("bucket id must not be empty"));
            }
            if b.name.trim().is_empty() {
                return Err(anyhow!("bucket name must not be empty (id={})", b.id));
            }
            if b.data_path.trim().is_empty() {
                return Err(anyhow!("bucket data_path must not be empty (id={})", b.id));
            }

            b.acl = normalize_acl(b.acl);

            if buckets.insert(b.id.clone(), b).is_some() {
                return Err(anyhow!("duplicate bucket id in yaml"));
            }
        }

        // The OpenBao backend enforces per-owner name uniqueness with a
        // check-and-set claim (`layout::idx_name`). A YAML document is a single
        // file with no concurrent writers, so there is nothing to serialise —
        // but a duplicate is still worth saying out loud, because resolution
        // will silently shadow one of them. Reported, never fatal: failing the
        // load would take down access to every unrelated bucket.
        let mut seen_names: HashMap<(Option<u32>, &str), &str> = HashMap::new();
        for (bucket_id, bucket) in &buckets {
            if let Some(first) =
                seen_names.insert((bucket.owner_uid, bucket.name.as_str()), bucket_id.as_str())
            {
                tracing::warn!(
                    name = bucket.name.as_str(),
                    owner_uid = ?bucket.owner_uid,
                    bucket_id = bucket_id.as_str(),
                    also_held_by = first,
                    "two buckets share a canonical name in the same namespace; \
                     resolution will shadow one of them"
                );
            }
        }

        let mut index_access_key: HashMap<String, Vec<String>> = HashMap::new();
        let mut index_group: HashMap<String, Vec<String>> = HashMap::new();
        let mut index_uid_grant: HashMap<u32, Vec<String>> = HashMap::new();

        for (bucket_id, bucket) in &buckets {
            for entry in &bucket.acl {
                match &entry.principal {
                    Principal::AccessKey { access_key } => {
                        index_access_key
                            .entry(access_key.clone())
                            .or_default()
                            .push(bucket_id.clone());
                    }
                    Principal::Uid { uid } => {
                        index_uid_grant.entry(*uid).or_default().push(bucket_id.clone());
                    }
                    Principal::GroupName { name } => {
                        index_group.entry(name.clone()).or_default().push(bucket_id.clone());
                    }
                }
            }
        }

        for v in index_access_key.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in index_group.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in index_uid_grant.values_mut() {
            v.sort();
            v.dedup();
        }

        // An alias naming a bucket that is not in the document is inert rather
        // than fatal: `resolve` only consults the map for buckets the caller is
        // already granted on, so a stale entry cannot affect anything. It is
        // worth a line in the log, because the usual cause is a typo.
        let mut aliases: HashMap<u32, BTreeMap<String, String>> = HashMap::new();
        for (uid, doc) in doc.aliases {
            for (bucket_id, name) in doc.names {
                if !buckets.contains_key(&bucket_id) {
                    tracing::warn!(
                        uid,
                        bucket_id = bucket_id.as_str(),
                        alias = name.as_str(),
                        "alias names a bucket that is not in the directory; ignoring it"
                    );
                }
                aliases.entry(uid).or_default().insert(bucket_id, name);
            }
        }

        Ok(Self { users, buckets, index_access_key, index_group, index_uid_grant, aliases })
    }
}

#[async_trait]
impl Directory for YamlDirectory {
    async fn user_by_access_key(&self, access_key: &str) -> Result<Option<UserDoc>> {
        Ok(self.users.get(access_key).cloned())
    }

    async fn buckets_for_access_key(&self, access_key: &str) -> Result<Resolved> {
        let Some(user) = self.users.get(access_key) else {
            return Ok(Resolved::default());
        };

        let groups = groups_for_user(&user.username, user.gid)?;
        let group_set: HashSet<String> = groups.into_iter().collect();

        let mut ids: HashSet<String> = HashSet::new();
        if let Some(v) = self.index_access_key.get(access_key) {
            ids.extend(v.iter().cloned());
        }
        for g in &group_set {
            if let Some(v) = self.index_group.get(g) {
                ids.extend(v.iter().cloned());
            }
        }
        if let Some(v) = self.index_uid_grant.get(&user.uid) {
            ids.extend(v.iter().cloned());
        }

        let mut candidates: Vec<Candidate> = Vec::new();
        for id in ids {
            let Some(bucket) = self.buckets.get(&id) else { continue };
            let Some(grant) = effective_grant(bucket, access_key, user.uid, &group_set) else {
                continue;
            };
            candidates.push(Candidate { bucket: bucket.clone(), grant });
        }

        static NO_ALIASES: BTreeMap<String, String> = BTreeMap::new();
        let aliases = self.aliases.get(&user.uid).unwrap_or(&NO_ALIASES);
        let caller = Caller { access_key, uid: user.uid, aliases };

        // Name collisions hide the lower-priority claim instead of failing the
        // lookup; see `resolve` for the rules and the reasons.
        Ok(resolve_visible(&caller, candidates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::posix_users::username_for_uid;

    /// A directory whose single user is the process owner, so `getgrouplist`
    /// resolves for real. `buckets` is the YAML `buckets:` list body.
    fn dir_for_me(buckets: &str) -> (YamlDirectory, String) {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let me = username_for_uid(uid).expect("getpwuid_r").expect("own uid resolves");
        let yaml = format!(
            "version: 1\nusers:\n  - access_key: me\n    secret_key: s\n    username: {me}\n    uid: {uid}\n    gid: {gid}\nbuckets:\n{buckets}"
        );
        (YamlDirectory::from_str(&yaml).expect("parse"), me)
    }

    /// Like `dir_for_me`, plus a raw `aliases:` block for the running uid.
    fn dir_for_me_with_aliases(buckets: &str, aliases: &str) -> YamlDirectory {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let me = username_for_uid(uid).expect("getpwuid_r").expect("own uid resolves");
        let yaml = format!(
            "version: 1\nusers:\n  - access_key: me\n    secret_key: s\n    username: {me}\n    uid: {uid}\n    gid: {gid}\nbuckets:\n{buckets}aliases:\n  {uid}:\n    names:\n{aliases}"
        );
        YamlDirectory::from_str(&yaml).expect("parse")
    }

    fn my_uid() -> u32 {
        unsafe { libc::getuid() }
    }

    #[tokio::test]
    async fn an_alias_renames_a_shared_bucket() {
        let d = dir_for_me_with_aliases(
            "  - id: theirs\n    name: someone-elses-name\n    data_path: /t\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only}]\n",
            "      theirs: my-name\n",
        );
        let r = d.buckets_for_access_key("me").await.unwrap();
        assert_eq!(r.views.len(), 1);
        assert_eq!(r.views[0].bucket_name, "my-name");
        assert_eq!(r.views[0].bucket_id, "theirs");
    }

    #[tokio::test]
    async fn an_alias_beats_a_share_name_for_the_same_name() {
        // `near` is shared under the name "data" and is older by every phase-0
        // tie-break; `far` is aliased to "data". Rank 1 beats rank 2.
        let d = dir_for_me_with_aliases(
            "  - id: near\n    name: orig-near\n    data_path: /n\n    created_at: 1\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only, created_at: 1, share_as: data}]\n\
             \x20 - id: far\n    name: orig-far\n    data_path: /f\n    created_at: 900\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only, created_at: 900}]\n",
            "      far: data\n",
        );
        let r = d.buckets_for_access_key("me").await.unwrap();
        let named: Vec<(&str, &str)> =
            r.views.iter().map(|v| (v.bucket_name.as_str(), v.bucket_id.as_str())).collect();
        assert_eq!(named, vec![("data", "far")]);
        assert_eq!(r.shadowed[0].bucket_id, "near");
    }

    #[tokio::test]
    async fn an_alias_on_an_owned_bucket_is_ignored() {
        let uid = my_uid();
        let d = dir_for_me_with_aliases(
            &format!(
                "  - id: mine\n    name: canonical\n    data_path: /m\n    owner_uid: {uid}\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_write}}]\n"
            ),
            "      mine: nickname\n",
        );
        let r = d.buckets_for_access_key("me").await.unwrap();
        assert_eq!(r.views[0].bucket_name, "canonical");
    }

    #[tokio::test]
    async fn an_alias_for_an_unknown_bucket_is_inert_not_fatal() {
        let d = dir_for_me_with_aliases(
            "  - id: real\n    name: real-name\n    data_path: /r\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only}]\n",
            "      ghost: some-name\n",
        );
        let r = d.buckets_for_access_key("me").await.unwrap();
        assert_eq!(r.views.len(), 1);
        assert_eq!(r.views[0].bucket_name, "real-name");
    }

    #[tokio::test]
    async fn a_uid_grant_is_resolved_from_the_uid_index() {
        let uid = my_uid();
        let d = dir_for_me_with_aliases(
            &format!(
                "  - id: shared\n    name: proj\n    data_path: /s\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_only, share_as: from-bob}}]\n"
            ),
            "      unrelated: other-name\n",
        );
        // The access key holds no grant of its own; only the uid index finds it.
        let r = d.buckets_for_access_key("me").await.unwrap();
        assert_eq!(r.views.len(), 1);
        assert_eq!(r.views[0].bucket_name, "from-bob");
    }

    #[tokio::test]
    async fn colliding_names_hide_one_bucket_instead_of_failing_the_lookup() {
        let (d, _) = dir_for_me(
            "  - id: newer\n    name: data\n    data_path: /n\n    created_at: 200\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only, created_at: 200}]\n\
             \x20 - id: older\n    name: data\n    data_path: /o\n    created_at: 100\n    acl: [{principal: {type: access_key, access_key: me}, access: read_write, created_at: 100}]\n\
             \x20 - id: other\n    name: other\n    data_path: /x\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only}]\n",
        );
        let r = d.buckets_for_access_key("me").await.expect("must not be an Err");
        let ids: Vec<&str> = r.views.iter().map(|v| v.bucket_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["older", "other"],
            "incumbent keeps the name, unrelated bucket untouched"
        );
        // The loser is reported rather than silently dropped: this is the
        // value the admin API surfaces, out of the same lookup.
        let shadowed: Vec<&str> = r.shadowed.iter().map(|s| s.bucket_id.as_str()).collect();
        assert_eq!(shadowed, vec!["newer"]);
    }

    #[tokio::test]
    async fn undated_documents_round_trip_and_win_ties() {
        let (d, _) = dir_for_me(
            "  - id: legacy\n    name: data\n    data_path: /l\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only}]\n\
             \x20 - id: dated\n    name: data\n    data_path: /d\n    created_at: 1\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only, created_at: 1}]\n",
        );
        let r = d.buckets_for_access_key("me").await.unwrap();
        assert_eq!(r.views.len(), 1);
        assert_eq!(r.views[0].bucket_id, "legacy");
    }

    #[test]
    fn absent_optional_fields_are_omitted_from_yaml() {
        let doc = BucketDoc {
            id:         "b".into(),
            name:       "data".into(),
            data_path:  "/d".into(),
            acl:        vec![],
            owner_uid:  None,
            created_at: None,
        };
        let s = serde_yaml::to_string(&doc).unwrap();
        for field in ["created_at", "owner_uid"] {
            assert!(!s.contains(field), "unexpected field {field} in: {s}");
        }
    }
}
