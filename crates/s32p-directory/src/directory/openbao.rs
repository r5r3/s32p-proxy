use std::collections::HashSet;

use anyhow::Result;
use async_trait::async_trait;
use s32p_support::utils::trim_slashes;

use crate::{
    directory::{
        AliasDoc, BucketDoc, Directory, UserDoc,
        layout::{DirectoryLayout, IndexDoc},
        posix_groups::groups_for_user,
        resolve::{Caller, Candidate, Resolved, effective_grant, resolve_visible},
    },
    openbao_client::{OpenBaoClient, build_openbao_http_client},
};

#[derive(Clone)]
pub struct OpenBaoDirectory {
    kv_mount: String,
    layout:   DirectoryLayout,
    client:   OpenBaoClient,
}

impl OpenBaoDirectory {
    pub fn new(
        address: String,
        approle_mount: String,
        role_id: String,
        secret_id: String,
        kv_mount: String,
        prefix: String,
    ) -> Result<Self> {
        let http = build_openbao_http_client()?;
        Ok(Self {
            kv_mount: trim_slashes(&kv_mount),
            layout:   DirectoryLayout::new(prefix),
            client:   OpenBaoClient::new_approle(address, approle_mount, role_id, secret_id, http),
        })
    }
}

#[async_trait]
impl Directory for OpenBaoDirectory {
    async fn user_by_access_key(&self, access_key: &str) -> Result<Option<UserDoc>> {
        self.client
            .kv2_read_opt::<UserDoc>(&self.kv_mount, &self.layout.user(access_key))
            .await
    }

    async fn buckets_for_access_key(&self, access_key: &str) -> Result<Resolved> {
        let Some(user) = self.user_by_access_key(access_key).await? else {
            return Ok(Resolved::default());
        };

        let groups = groups_for_user(&user.username, user.gid)?;
        let group_set: HashSet<String> = groups.into_iter().collect();

        // Candidate bucket ids from indices
        let mut ids: HashSet<String> = HashSet::new();

        if let Some(idx) = self
            .client
            .kv2_read_opt::<IndexDoc>(&self.kv_mount, &self.layout.idx_access_key(access_key))
            .await?
        {
            ids.extend(idx.bucket_ids);
        }

        for g in &group_set {
            if let Some(idx) = self
                .client
                .kv2_read_opt::<IndexDoc>(&self.kv_mount, &self.layout.idx_group(g))
                .await?
            {
                ids.extend(idx.bucket_ids);
            }
        }

        // Grants addressed to the person rather than to this key.
        if let Some(idx) = self
            .client
            .kv2_read_opt::<IndexDoc>(&self.kv_mount, &self.layout.idx_uid_grant(user.uid))
            .await?
        {
            ids.extend(idx.bucket_ids);
        }

        // Fetch bucket docs + evaluate ACL
        let mut candidates: Vec<Candidate> = Vec::new();
        for id in ids {
            let Some(bucket) = self
                .client
                .kv2_read_opt::<BucketDoc>(&self.kv_mount, &self.layout.bucket(&id))
                .await?
            else {
                continue; // stale index
            };

            let Some(grant) = effective_grant(&bucket, access_key, user.uid, &group_set) else {
                continue; // stale provisioning
            };

            candidates.push(Candidate { bucket, grant });
        }

        // Read in this same fill, deliberately: the whole resolution is cached
        // as one value, so an alias fetched through a separate cache would miss
        // on its own schedule and put a round trip back on a path that has
        // none. A user with no aliases is the common case and costs one read of
        // a missing key.
        let aliases = self
            .client
            .kv2_read_opt::<AliasDoc>(&self.kv_mount, &self.layout.aliases(user.uid))
            .await?
            .map(|d| d.names)
            .unwrap_or_default();
        let caller = Caller { access_key, uid: user.uid, aliases: &aliases };

        // Name collisions hide the lower-priority claim instead of failing the
        // lookup; see `resolve` for the rules and the reasons.
        Ok(resolve_visible(&caller, candidates))
    }
}
