use std::collections::HashSet;

use anyhow::Result;
use async_trait::async_trait;
use futures_util::{StreamExt, TryStreamExt, stream};
use s32p_support::utils::trim_slashes;

use crate::{
    directory::{
        AliasDoc, BucketDoc, Directory, PersonDirectory, UserDoc,
        layout::{DirectoryLayout, IndexDoc, validate_access_key, validate_group_name},
        posix_groups::groups_for_user,
        posix_users::account_for_uid,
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
    /// `None` for a key that could not have been created, without a request.
    ///
    /// The key arrives from a client's `Authorization` header and becomes a KV
    /// path segment. Unchecked, `KEY?version=1` reads a superseded version of
    /// `KEY`'s document — a secret that has since been rotated away still
    /// authenticates. A key that fails the creation rule does not exist, so it
    /// is answered as one that does not exist, and a caller that hides unknown
    /// keys behind a decoy keeps doing so.
    async fn user_by_access_key(&self, access_key: &str) -> Result<Option<UserDoc>> {
        if validate_access_key(access_key).is_err() {
            return Ok(None);
        }
        self.client
            .kv2_read_opt::<UserDoc>(&self.kv_mount, &self.layout.user(access_key))
            .await
    }

    async fn buckets_for_access_key(&self, access_key: &str) -> Result<Resolved> {
        let Some(user) = self.user_by_access_key(access_key).await? else {
            return Ok(Resolved::default());
        };
        self.resolve_for(Some(access_key), user.uid, &user.username, user.gid).await
    }
}

#[async_trait]
impl PersonDirectory for OpenBaoDirectory {
    async fn buckets_for_uid(&self, uid: u32) -> Result<Option<Resolved>> {
        // Before any request: a uid the host does not know costs no directory
        // read at all.
        let Some(account) = account_for_uid(uid)? else {
            return Ok(None);
        };
        self.resolve_for(None, uid, &account.username, account.gid).await.map(Some)
    }
}

impl OpenBaoDirectory {
    /// One resolution for either view: the key's when `access_key` is set, the
    /// person's when it is not. The only difference is whether the access-key
    /// index and access-key grants take part — which is what keeps the two views
    /// equal for a key no access-key grant names.
    async fn resolve_for(
        &self,
        access_key: Option<&str>,
        uid: u32,
        username: &str,
        gid: u32,
    ) -> Result<Resolved> {
        let groups = groups_for_user(username, gid)?;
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
        let index_paths: Vec<String> = access_key
            .map(|ak| self.layout.idx_access_key(ak))
            .into_iter()
            // Only groups a grant could name. NSS may report others, such as
            // `DOMAIN\group`: they can hold no grant, so reading their index is a
            // round trip for nothing, on a path the KV client would refuse.
            .chain(
                group_set
                    .iter()
                    .filter(|g| validate_group_name(g).is_ok())
                    .map(|g| self.layout.idx_group(g)),
            )
            // Grants addressed to the person rather than to this key.
            .chain(std::iter::once(self.layout.idx_uid_grant(uid)))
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
        let alias_path = self.layout.aliases(uid);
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
            let Some(grant) = effective_grant(&bucket, access_key, uid, &group_set) else {
                continue; // stale provisioning
            };
            candidates.push(Candidate { bucket, grant });
        }

        let aliases = aliases.map(|d| d.names).unwrap_or_default();
        let caller = Caller { access_key, uid, aliases: &aliases };

        // Name collisions hide the lower-priority claim instead of failing the
        // lookup; see `resolve` for the rules and the reasons.
        Ok(resolve_visible(&caller, candidates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory whose server does not exist, so any request it makes fails.
    fn unreachable() -> OpenBaoDirectory {
        OpenBaoDirectory::new(
            "http://127.0.0.1:1".into(),
            "approle".into(),
            "role".into(),
            "secret".into(),
            "secret".into(),
            "s32p".into(),
        )
        .expect("client")
    }

    #[tokio::test]
    async fn a_key_that_cannot_exist_is_unknown_without_a_request() {
        let dir = unreachable();
        for spelled in ["KEY?version=1", "KEY#x", ".hidden", "KEY/../other", ""] {
            assert!(
                dir.user_by_access_key(spelled)
                    .await
                    .expect("no request, so no error")
                    .is_none(),
                "{spelled:?}"
            );
            let resolved = dir.buckets_for_access_key(spelled).await.expect("no request");
            assert!(resolved.views.is_empty() && resolved.shadowed.is_empty(), "{spelled:?}");
        }
        // The counterpart: a well-formed key does go to the server, so the
        // `None`s above are the check and not an unreachable server.
        assert!(dir.user_by_access_key("KEY").await.is_err());
    }

    #[tokio::test]
    async fn a_uid_without_a_passwd_entry_is_nobody_without_a_request() {
        // The server is unreachable, so a request would be an `Err`: `None`
        // proves the passwd check came first.
        let nobody = 3_999_999_999;
        assert!(crate::directory::posix_users::account_for_uid(nobody).unwrap().is_none());
        assert!(unreachable().buckets_for_uid(nobody).await.expect("no request").is_none());
    }
}
