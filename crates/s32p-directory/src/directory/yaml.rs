use std::{
    collections::{HashMap, HashSet},
    fs,
};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;

use crate::directory::{
    BucketDoc, BucketView, Directory, Principal, UserDoc,
    file::{DirectoryFileV1, parse_directory_yaml_str},
    layout::normalize_acl,
    posix_groups::groups_for_user,
    resolve::{Candidate, effective_grant, resolve_visible},
};

#[derive(Clone)]
pub struct YamlDirectory {
    users:   HashMap<String, UserDoc>,   // access_key -> user
    buckets: HashMap<String, BucketDoc>, // bucket_id -> bucket

    index_access_key: HashMap<String, Vec<String>>, // access_key -> bucket_ids
    index_group:      HashMap<String, Vec<String>>, // group_name -> bucket_ids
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

        let mut index_access_key: HashMap<String, Vec<String>> = HashMap::new();
        let mut index_group: HashMap<String, Vec<String>> = HashMap::new();

        for (bucket_id, bucket) in &buckets {
            for entry in &bucket.acl {
                match &entry.principal {
                    Principal::AccessKey { access_key } => {
                        index_access_key
                            .entry(access_key.clone())
                            .or_default()
                            .push(bucket_id.clone());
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

        Ok(Self { users, buckets, index_access_key, index_group })
    }
}

#[async_trait]
impl Directory for YamlDirectory {
    async fn user_by_access_key(&self, access_key: &str) -> Result<Option<UserDoc>> {
        Ok(self.users.get(access_key).cloned())
    }

    async fn buckets_for_access_key(&self, access_key: &str) -> Result<Vec<BucketView>> {
        let Some(user) = self.users.get(access_key) else {
            return Ok(vec![]);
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

        let mut candidates: Vec<Candidate> = Vec::new();
        for id in ids {
            let Some(bucket) = self.buckets.get(&id) else { continue };
            let Some((access, grant_created_at)) = effective_grant(bucket, access_key, &group_set)
            else {
                continue;
            };
            candidates.push(Candidate { bucket: bucket.clone(), access, grant_created_at });
        }

        // Name collisions hide the newer bucket instead of failing the lookup;
        // see `resolve` for the rule and the reason.
        Ok(resolve_visible(access_key, candidates).views)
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

    #[tokio::test]
    async fn colliding_names_hide_one_bucket_instead_of_failing_the_lookup() {
        let (d, _) = dir_for_me(
            "  - id: newer\n    name: data\n    data_path: /n\n    created_at: 200\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only, created_at: 200}]\n\
             \x20 - id: older\n    name: data\n    data_path: /o\n    created_at: 100\n    acl: [{principal: {type: access_key, access_key: me}, access: read_write, created_at: 100}]\n\
             \x20 - id: other\n    name: other\n    data_path: /x\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only}]\n",
        );
        let views = d.buckets_for_access_key("me").await.expect("must not be an Err");
        let ids: Vec<&str> = views.iter().map(|v| v.bucket_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["older", "other"],
            "incumbent keeps the name, unrelated bucket untouched"
        );
    }

    #[tokio::test]
    async fn undated_documents_round_trip_and_win_ties() {
        let (d, _) = dir_for_me(
            "  - id: legacy\n    name: data\n    data_path: /l\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only}]\n\
             \x20 - id: dated\n    name: data\n    data_path: /d\n    created_at: 1\n    acl: [{principal: {type: access_key, access_key: me}, access: read_only, created_at: 1}]\n",
        );
        let views = d.buckets_for_access_key("me").await.unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].bucket_id, "legacy");
    }

    #[test]
    fn created_at_is_omitted_from_yaml_when_absent() {
        let doc = BucketDoc {
            id:         "b".into(),
            name:       "data".into(),
            data_path:  "/d".into(),
            acl:        vec![],
            created_at: None,
        };
        let s = serde_yaml::to_string(&doc).unwrap();
        assert!(!s.contains("created_at"), "unexpected field in: {s}");
    }
}
