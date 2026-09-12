use std::collections::HashSet;

use anyhow::Result;
use async_trait::async_trait;
use futures_util::{StreamExt, TryStreamExt, stream};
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

        // Two stages, each fanned out concurrently, because a cold resolution
        // must not cost one network latency per group and per bucket.
        //
        // KV v2 has no multi-get, so the round trips cannot be eliminated —
        // only overlapped. Issued serially this is ~1 + groups + 2 + buckets
        // sequential latencies, which for a user in 15 groups with 50 buckets
        // is around 67. It is also not a one-off: `buckets_for_access_key`
        // runs at every worker spawn *and* once per running worker per
        // reconcile tick, so the cost repeats for as long as the worker lives.
        // Overlapped, a cold resolution is two sequential latencies whatever
        // the caller's group and bucket count.
        //
        // `MAX_INFLIGHT` is the point of `buffer_unordered`: a user with 200
        // buckets must not turn one cache miss into 200 simultaneous requests,
        // which would make the directory the next bottleneck (and, with the
        // single-flight cache in front, a thundering herd is already collapsed
        // to one of these fans rather than many).
        const MAX_INFLIGHT: usize = 16;

        // Stage 1: every index this caller could be named in, plus their
        // aliases. All independent of each other.
        let index_paths: Vec<String> = std::iter::once(self.layout.idx_access_key(access_key))
            .chain(group_set.iter().map(|g| self.layout.idx_group(g)))
            // Grants addressed to the person rather than to this key.
            .chain(std::iter::once(self.layout.idx_uid_grant(user.uid)))
            .collect();

        let indices = stream::iter(index_paths.into_iter().map(|path| async move {
            self.client.kv2_read_opt::<IndexDoc>(&self.kv_mount, &path).await
        }))
        .buffer_unordered(MAX_INFLIGHT)
        .try_collect::<Vec<_>>();

        // Read in this same fill, deliberately: the whole resolution is cached
        // as one value, so an alias fetched through a separate cache would miss
        // on its own schedule and put a round trip back on a path that has
        // none. A user with no aliases is the common case and costs one read of
        // a missing key.
        let alias_path = self.layout.aliases(user.uid);
        let aliases = self.client.kv2_read_opt::<AliasDoc>(&self.kv_mount, &alias_path);

        let (indices, aliases) = tokio::try_join!(indices, aliases)?;

        let mut ids: HashSet<String> = HashSet::new();
        for idx in indices.into_iter().flatten() {
            ids.extend(idx.bucket_ids);
        }

        // Stage 2: the candidate documents, which could only be named once the
        // indices were in hand.
        let doc_paths: Vec<String> = ids.iter().map(|id| self.layout.bucket(id)).collect();
        let docs = stream::iter(doc_paths.into_iter().map(|path| async move {
            self.client.kv2_read_opt::<BucketDoc>(&self.kv_mount, &path).await
        }))
        .buffer_unordered(MAX_INFLIGHT)
        .try_collect::<Vec<_>>()
        .await?;

        let mut candidates: Vec<Candidate> = Vec::new();
        for bucket in docs.into_iter().flatten() {
            // `flatten` already dropped the stale index entries (a bucket id
            // with no document).
            let Some(grant) = effective_grant(&bucket, access_key, user.uid, &group_set) else {
                continue; // stale provisioning
            };
            candidates.push(Candidate { bucket, grant });
        }

        let aliases = aliases.map(|d| d.names).unwrap_or_default();
        let caller = Caller { access_key, uid: user.uid, aliases: &aliases };

        // Name collisions hide the lower-priority claim instead of failing the
        // lookup; see `resolve` for the rules and the reasons.
        Ok(resolve_visible(&caller, candidates))
    }
}
