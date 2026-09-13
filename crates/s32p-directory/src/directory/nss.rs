//! The passwd and group lookups resolution needs, run on tokio's blocking pool.
//!
//! `getpwuid_r` and `getgrouplist` go through NSS, which can stall while SSSD
//! waits on LDAP, for as long as that takes. On an async worker the stall holds
//! the worker and every task queued on it — in `s32p-admind`, other callers'
//! authentication and the timeouts meant to cut slow clients off. The proxy
//! dispatches its own NSS lookups the same way (`s32p_support::nss_lookup`).

use std::collections::HashSet;

use anyhow::{Context, Result};

use crate::directory::{posix_groups, posix_users};

/// The group names of `username`, whose primary group is `primary_gid`.
pub(crate) async fn groups_for_user(username: &str, primary_gid: u32) -> Result<HashSet<String>> {
    let username = username.to_owned();
    blocking(move || {
        Ok(posix_groups::groups_for_user(&username, primary_gid)?.into_iter().collect())
    })
    .await
}

/// The group names of the passwd entry for `uid`, or `None` if there is none.
pub(crate) async fn groups_for_uid(uid: u32) -> Result<Option<HashSet<String>>> {
    blocking(move || {
        let Some(account) = posix_users::account_for_uid(uid)? else {
            return Ok(None);
        };
        let groups = posix_groups::groups_for_user(&account.username, account.gid)?;
        Ok(Some(groups.into_iter().collect()))
    })
    .await
}

async fn blocking<T: Send + 'static>(
    lookup: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(lookup).await.context("NSS lookup task")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_lookups_answer_as_the_direct_calls_do() {
        let uid = unsafe { libc::getuid() };
        let account = posix_users::account_for_uid(uid).unwrap().expect("own uid resolves");
        let direct: HashSet<String> = posix_groups::groups_for_user(&account.username, account.gid)
            .unwrap()
            .into_iter()
            .collect();

        assert_eq!(groups_for_user(&account.username, account.gid).await.unwrap(), direct);
        assert_eq!(groups_for_uid(uid).await.unwrap(), Some(direct));
        assert_eq!(groups_for_uid(3_999_999_999).await.unwrap(), None, "no passwd entry");
    }
}
