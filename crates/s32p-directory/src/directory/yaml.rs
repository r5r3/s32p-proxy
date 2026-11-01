use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;

use crate::directory::{
    BrowseRootDirectory, BrowseRootDoc, BrowseRootView, BucketDoc, Directory, PersonDirectory,
    Principal, PublicBucketView, UserDoc,
    browse::{browse_roots_visible, check_browse_names_unique, normalize_browse_acl},
    file::{DirectoryFileV1, parse_directory_yaml_str},
    layout::{normalize_acl, validate_bucket_name},
    nss,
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

    // Apart from the buckets and their indexes, which `resolve_for` reads.
    browse_roots:       HashMap<String, BrowseRootDoc>, // root_id -> root
    index_browse_group: HashMap<String, Vec<String>>,   // group_name -> root_ids
    index_browse_uid:   HashMap<u32, Vec<String>>,      // uid -> root_ids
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

        // Likewise a scope naming a bucket that is not in the document: a scope
        // only removes buckets from a key's view, so the id matches nothing.
        for user in users.values() {
            for bucket_id in user.scope.iter().flatten() {
                if !buckets.contains_key(bucket_id) {
                    tracing::warn!(
                        access_key = user.access_key.as_str(),
                        bucket_id = bucket_id.as_str(),
                        "a key's scope names a bucket that is not in the directory; it matches \
                         nothing"
                    );
                }
            }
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

        let mut browse_roots: HashMap<String, BrowseRootDoc> = HashMap::new();
        for mut root in doc.browse_roots {
            root.acl = normalize_browse_acl(root.acl);
            if let Some(duplicate) = browse_roots.insert(root.id.clone(), root) {
                return Err(anyhow!("duplicate browse root id in yaml: {}", duplicate.id));
            }
        }
        // Reported, never fatal, as for bucket names: each person is shown the
        // root with the smaller id (`browse_roots_visible`).
        if let Err(e) = check_browse_names_unique(browse_roots.values()) {
            tracing::warn!(error = %e, "the directory holds browse roots that share a name");
        }
        let mut index_browse_group: HashMap<String, Vec<String>> = HashMap::new();
        let mut index_browse_uid: HashMap<u32, Vec<String>> = HashMap::new();
        for (root_id, root) in &browse_roots {
            for entry in &root.acl {
                match &entry.principal {
                    Principal::GroupName { name } => {
                        index_browse_group.entry(name.clone()).or_default().push(root_id.clone());
                    }
                    Principal::Uid { uid } => {
                        index_browse_uid.entry(*uid).or_default().push(root_id.clone());
                    }
                    // Refused when the file was parsed (`validate_browse_acl`).
                    Principal::AccessKey { .. } => {}
                }
            }
        }

        Ok(Self {
            users,
            buckets,
            index_access_key,
            index_group,
            index_uid_grant,
            aliases,
            browse_roots,
            index_browse_group,
            index_browse_uid,
        })
    }
}

impl YamlDirectory {
    /// One resolution for either view: the key's when `access_key` is set, the
    /// person's when it is not. The only difference is whether the access-key
    /// index and access-key grants take part — which is what keeps the two views
    /// equal for a key no access-key grant names.
    ///
    /// `group_set` is the caller's group names, looked up by the caller.
    fn resolve_for(
        &self,
        access_key: Option<&str>,
        uid: u32,
        group_set: HashSet<String>,
    ) -> Resolved {
        let mut ids: HashSet<String> = HashSet::new();
        if let Some(v) = access_key.and_then(|ak| self.index_access_key.get(ak)) {
            ids.extend(v.iter().cloned());
        }
        for g in &group_set {
            if let Some(v) = self.index_group.get(g) {
                ids.extend(v.iter().cloned());
            }
        }
        if let Some(v) = self.index_uid_grant.get(&uid) {
            ids.extend(v.iter().cloned());
        }

        let mut candidates: Vec<Candidate> = Vec::new();
        for id in ids {
            let Some(bucket) = self.buckets.get(&id) else { continue };
            let Some(grant) = effective_grant(bucket, access_key, uid, &group_set) else {
                continue;
            };
            candidates.push(Candidate { bucket: bucket.clone(), grant });
        }

        static NO_ALIASES: BTreeMap<String, String> = BTreeMap::new();
        let aliases = self.aliases.get(&uid).unwrap_or(&NO_ALIASES);
        let caller = Caller { access_key, uid, aliases };

        // Name collisions hide the lower-priority claim instead of failing the
        // lookup; see `resolve` for the rules and the reasons.
        resolve_visible(&caller, candidates)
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
        let groups = nss::groups_for_user(&user.username, user.gid).await?;
        Ok(self
            .resolve_for(Some(access_key), user.uid, groups)
            .scoped(user.scope.as_deref()))
    }

    async fn public_bucket_by_name(&self, name: &str) -> Result<Option<PublicBucketView>> {
        // The YAML loader validates every public name, so a name that fails the
        // bucket-name rule cannot be here; this is the read-side guard for a
        // hand-built document.
        if validate_bucket_name(name).is_err() {
            return Ok(None);
        }
        Ok(self.buckets.values().find_map(|b| {
            let public = b.public.as_ref()?;
            (public.name == name).then(|| PublicBucketView {
                bucket_id:   b.id.clone(),
                public_name: public.name.clone(),
                owner_uid:   b.owner_uid,
                data_path:   b.data_path.clone(),
                listable:    public.listable,
            })
        }))
    }
}

#[async_trait]
impl PersonDirectory for YamlDirectory {
    async fn buckets_for_uid(&self, uid: u32) -> Result<Option<Resolved>> {
        let Some(groups) = nss::groups_for_uid(uid).await? else {
            return Ok(None);
        };
        Ok(Some(self.resolve_for(None, uid, groups)))
    }
}

#[async_trait]
impl BrowseRootDirectory for YamlDirectory {
    async fn browse_roots_for_uid(&self, uid: u32) -> Result<Option<Vec<BrowseRootView>>> {
        let Some(groups) = nss::groups_for_uid(uid).await? else {
            return Ok(None);
        };
        let mut ids: HashSet<&str> = self
            .index_browse_uid
            .get(&uid)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        for g in &groups {
            ids.extend(self.index_browse_group.get(g).into_iter().flatten().map(String::as_str));
        }
        let roots = ids.into_iter().filter_map(|id| self.browse_roots.get(id)).cloned();
        Ok(Some(browse_roots_visible(roots, uid, &groups)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::{posix_groups::groups_for_user, posix_users::username_for_uid};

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

    /// A group the running user belongs to whose name a grant can carry.
    fn a_grantable_group_of_mine() -> String {
        let me = username_for_uid(my_uid()).expect("getpwuid_r").expect("own uid resolves");
        groups_for_user(&me, unsafe { libc::getgid() })
            .expect("getgrouplist")
            .into_iter()
            .find(|g| crate::directory::layout::validate_group_name(g).is_ok())
            .expect("the test user is in at least one group a grant can name")
    }

    #[tokio::test]
    async fn a_scoped_key_sees_only_its_scope_and_the_person_everything() {
        let uid = my_uid();
        let gid = unsafe { libc::getgid() };
        let me = username_for_uid(uid).expect("getpwuid_r").expect("own uid resolves");
        let key = |access_key: &str, scope: &str| {
            format!(
                "  - access_key: {access_key}\n    secret_key: s\n    username: {me}\n    \
                 uid: {uid}\n    gid: {gid}\n{scope}"
            )
        };
        let bucket = |id: &str| {
            format!(
                "  - id: {id}\n    name: {id}\n    data_path: /{id}\n    acl: [{{principal: \
                 {{type: uid, uid: {uid}}}, access: read_write}}]\n"
            )
        };
        let yaml = format!(
            "version: 1\nusers:\n{}{}{}buckets:\n{}{}",
            key("all", ""),
            // One id that names nothing: inert, never an error.
            key("ci", "    scope: [b-one, b-gone]\n"),
            key("nothing", "    scope: []\n"),
            bucket("b-one"),
            bucket("b-two"),
        );
        let d = YamlDirectory::from_str(&yaml).expect("parse");
        let ids = |r: &Resolved| r.views.iter().map(|v| v.bucket_id.clone()).collect::<Vec<_>>();

        assert_eq!(ids(&d.buckets_for_access_key("all").await.unwrap()), ["b-one", "b-two"]);
        assert_eq!(ids(&d.buckets_for_access_key("ci").await.unwrap()), ["b-one"]);
        assert!(d.buckets_for_access_key("nothing").await.unwrap().views.is_empty());
        let person = d.buckets_for_uid(uid).await.unwrap().expect("passwd entry");
        assert_eq!(ids(&person), ["b-one", "b-two"], "a person is never scoped");
    }

    #[tokio::test]
    async fn the_person_view_equals_the_view_of_a_key_no_access_key_grant_names() {
        // Companion §6.1's invariant, over everything that decides a view: an
        // owned bucket, a uid share under a name of its own, a group share that
        // loses its name to the owned bucket, and an alias.
        let uid = my_uid();
        let group = a_grantable_group_of_mine();
        let d = dir_for_me_with_aliases(
            &format!(
                "  - id: mine\n    name: data\n    data_path: /m\n    owner_uid: {uid}\n    created_at: 5\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_write, created_at: 5}}]\n\
                 \x20 - id: shared\n    name: proj\n    data_path: /s\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_only, share_as: from-bob}}]\n\
                 \x20 - id: team\n    name: data\n    data_path: /t\n    created_at: 1\n    acl: [{{principal: {{type: group_name, name: \"{group}\"}}, access: read_only, created_at: 1}}]\n\
                 \x20 - id: renamed\n    name: orig\n    data_path: /r\n    acl: [{{principal: {{type: group_name, name: \"{group}\"}}, access: read_only}}]\n"
            ),
            "      renamed: my-name\n",
        );

        let key = d.buckets_for_access_key("me").await.unwrap();
        let person = d
            .buckets_for_uid(uid)
            .await
            .unwrap()
            .expect("the running uid has a passwd entry");

        assert_eq!(key.views.len(), 3, "the fixture must resolve three buckets: {key:?}");
        assert_eq!(key.shadowed.len(), 1, "the fixture must include a conflict: {key:?}");
        assert_eq!(person, key);

        // Resolving the whole document in memory, as `s32p-ctl` does to report
        // what a key-grant conversion changes, reaches the same answer.
        let me = username_for_uid(uid).unwrap().expect("own uid resolves");
        let groups: HashSet<String> =
            groups_for_user(&me, unsafe { libc::getgid() }).unwrap().into_iter().collect();
        let docs: Vec<BucketDoc> = d.buckets.values().cloned().collect();
        let caller = Caller { access_key: Some("me"), uid, aliases: &d.aliases[&uid] };
        assert_eq!(crate::directory::resolve::resolve_in_memory(&caller, &docs, &groups), key);
    }

    #[tokio::test]
    async fn an_access_key_grant_reaches_the_key_and_not_the_person() {
        // Retired, and honoured on the S3 path until converted (companion
        // §15 Q9). Two ways it could leak into the person's view, both covered:
        // `legacy` is reached only through the access-key index, and `both` is
        // reached by uid but also carries an access-key grant — which must add
        // neither its write access nor its name.
        let uid = my_uid();
        let (d, _) = dir_for_me(&format!(
            "  - id: legacy\n    name: old-grant\n    data_path: /l\n    acl: [{{principal: {{type: access_key, access_key: me}}, access: read_only}}]\n\
             \x20 - id: both\n    name: canonical\n    data_path: /b\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_only}}, {{principal: {{type: access_key, access_key: me}}, access: read_write, share_as: key-name}}]\n"
        ));

        let key = d.buckets_for_access_key("me").await.unwrap();
        assert_eq!(key.views.len(), 2, "the key sees both buckets: {key:?}");

        let person = d.buckets_for_uid(uid).await.unwrap().expect("passwd entry");
        assert!(person.shadowed.is_empty(), "{person:?}");
        assert_eq!(person.views.len(), 1, "only the uid grant reaches the person: {person:?}");
        let both = &person.views[0];
        assert_eq!(both.bucket_id, "both");
        assert_eq!(both.access, crate::directory::AccessLevel::ReadOnly);
        assert_eq!(both.bucket_name, "canonical");
    }

    #[tokio::test]
    async fn a_stale_primary_gid_is_where_the_two_views_part() {
        // `PersonDirectory`'s caveat, pinned: the data path serves a key whose
        // `UserDoc` carries a stale primary gid, and that key's groups come from
        // the stale gid, the person's from passwd. Gid 0 stands in for the stale
        // one, through a group it brings in that the runner is not otherwise in.
        let uid = my_uid();
        let me = username_for_uid(uid).unwrap().expect("own uid resolves");
        let mine = groups_for_user(&me, unsafe { libc::getgid() }).unwrap();
        let Some(stale_group) = groups_for_user(&me, 0).unwrap().into_iter().find(|g| {
            !mine.contains(g) && crate::directory::layout::validate_group_name(g).is_ok()
        }) else {
            return; // the runner is already in group 0: nothing tells the views apart
        };

        let yaml = format!(
            "version: 1\nusers:\n  - access_key: me\n    secret_key: s\n    username: {me}\n    uid: {uid}\n    gid: 0\nbuckets:\n\
             \x20 - id: via-stale\n    name: stale\n    data_path: /s\n    acl: [{{principal: {{type: group_name, name: \"{stale_group}\"}}, access: read_only}}]\n"
        );
        let d = YamlDirectory::from_str(&yaml).expect("parse");

        let key = d.buckets_for_access_key("me").await.unwrap();
        let person = d.buckets_for_uid(uid).await.unwrap().expect("passwd entry");
        assert_eq!(key.views.len(), 1, "the stale gid's group reaches the key: {key:?}");
        assert!(person.views.is_empty(), "and not the person: {person:?}");
    }

    #[tokio::test]
    async fn a_person_is_shown_the_roots_granted_to_them_or_their_groups_and_no_bucket_is_one() {
        let uid = my_uid();
        let group = a_grantable_group_of_mine();
        let yaml = format!(
            "version: 1\nbuckets:\n\
             \x20 - id: data\n    name: scratch\n    data_path: /scratch/data\n    acl: [{{principal: {{type: group_name, name: \"{group}\"}}, access: read_write}}]\n\
             browse_roots:\n\
             \x20 - id: r-scratch\n    name: scratch\n    path: /scratch\n    acl: [{{principal: {{type: group_name, name: \"{group}\"}}, grant: browse}}, {{principal: {{type: uid, uid: {uid}}}, grant: browse_register}}]\n\
             \x20 - id: r-home\n    name: home\n    path: /home\n    acl: [{{principal: {{type: uid, uid: {uid}}}, grant: browse}}]\n\
             \x20 - id: r-team\n    name: team\n    path: /team\n    acl: [{{principal: {{type: group_name, name: \"{group}\"}}, grant: browse}}]\n\
             \x20 - id: r-other\n    name: other\n    path: /other\n    acl: [{{principal: {{type: uid, uid: 3999999999}}, grant: browse_register}}]\n"
        );
        let d = YamlDirectory::from_str(&yaml).expect("parse");

        let roots = d.browse_roots_for_uid(uid).await.unwrap().expect("passwd entry");
        let shown: Vec<(&str, &str, crate::directory::BrowseGrant)> =
            roots.iter().map(|r| (r.name.as_str(), r.root_id.as_str(), r.grant)).collect();
        assert_eq!(
            shown,
            [
                ("home", "r-home", crate::directory::BrowseGrant::Browse),
                ("scratch", "r-scratch", crate::directory::BrowseGrant::BrowseRegister),
                // Through the group alone.
                ("team", "r-team", crate::directory::BrowseGrant::Browse),
            ]
        );

        let person = d.buckets_for_uid(uid).await.unwrap().expect("passwd entry");
        let ids: Vec<&str> = person.views.iter().map(|v| v.bucket_id.as_str()).collect();
        assert_eq!(ids, ["data"], "a root is never a bucket, whatever it is called");
        assert!(d.browse_roots_for_uid(3_999_999_999).await.unwrap().is_none(), "no passwd entry");
    }

    #[test]
    fn two_browse_roots_of_one_id_are_refused() {
        let root = "  - id: r\n    name: scratch\n    path: /scratch\n";
        let refused =
            YamlDirectory::from_str(&format!("version: 1\nbrowse_roots:\n{root}{root}")).err();
        let shown = format!("{:#}", refused.expect("refused"));
        assert!(shown.contains("duplicate browse root id"), "{shown}");
    }

    #[tokio::test]
    async fn a_uid_without_a_passwd_entry_has_no_view() {
        let (d, _) = dir_for_me("  []\n");
        assert!(d.buckets_for_uid(3_999_999_999).await.unwrap().is_none());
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
            public:     None,
        };
        let s = serde_yaml::to_string(&doc).unwrap();
        for field in ["created_at", "owner_uid"] {
            assert!(!s.contains(field), "unexpected field {field} in: {s}");
        }
    }
}
