use std::{
    ffi::{CStr, CString},
    ptr,
};

use anyhow::{Context, Result, anyhow};
use libc::{c_char, gid_t};

/// How often the group list is read when it grew between the size probe and
/// the read.
const GROUP_LIST_ATTEMPTS: usize = 4;

pub fn groups_for_user(username: &str, primary_gid: u32) -> Result<Vec<String>> {
    let c_user = CString::new(username).context("username contains NUL")?;

    // 1) First call with ngroups=0 to get required size
    let mut ngroups: i32 = 0;
    unsafe {
        libc::getgrouplist(c_user.as_ptr(), primary_gid as gid_t, ptr::null_mut(), &mut ngroups);
    }
    if ngroups <= 0 {
        // Still include primary group name (best effort).
        return Ok(vec![]);
    }

    // 2) Call again with an allocated buffer, and again if the set grew in
    // between — a cache refresh or a live `usermod` is not a reason to fail a
    // login or an ACL evaluation, which is what returning an error here did.
    let mut groups: Vec<gid_t> = Vec::new();
    let mut room = ngroups;
    let mut filled = 0;
    for _ in 0..GROUP_LIST_ATTEMPTS {
        groups = vec![0; room.max(1) as usize];
        let mut n = room;
        let rc = unsafe {
            libc::getgrouplist(c_user.as_ptr(), primary_gid as gid_t, groups.as_mut_ptr(), &mut n)
        };
        if rc >= 0 {
            filled = n;
            break;
        }
        // Too small: `n` is how many there are now.
        if n <= room {
            return Err(anyhow!("getgrouplist failed for user {}", username));
        }
        room = n;
    }
    if filled == 0 {
        return Err(anyhow!(
            "the groups of user {} kept growing while they were being read",
            username
        ));
    }
    groups.truncate(filled as usize);

    // 3) Map gids to group names
    let mut names = Vec::with_capacity(groups.len());
    for gid in groups {
        if let Some(name) = group_name_from_gid(gid)? {
            names.push(name);
        }
    }

    // Dedup
    names.sort();
    names.dedup();
    Ok(names)
}

/// The first buffer a group lookup is made with. A group's member list is
/// returned in the same buffer as its name, so a site-wide group needs far
/// more: on a real host, a 1 600-member group takes 20 KiB.
const GROUP_BUFFER: usize = 4096;

/// The largest buffer a group lookup grows to before it gives up.
const GROUP_BUFFER_MAX: usize = 1 << 24;

/// The name of the group `gid`, or `None` if NSS knows no such group.
///
/// **Retries with a larger buffer on `ERANGE`.** It used to treat every error
/// as "no such group" with a 4 KiB buffer, so a group with a long member list
/// — the site-wide groups most of all — vanished from every user's group set:
/// no grant to it applied, and a `required_group` of that size refused every
/// member at login. Any other error is an error now, not a missing group: a
/// group that silently drops out of an ACL evaluation is not an answer.
fn group_name_from_gid(gid: gid_t) -> Result<Option<String>> {
    group_name_from_gid_from(gid, GROUP_BUFFER)
}

fn group_name_from_gid_from(gid: gid_t, first: usize) -> Result<Option<String>> {
    let mut size = first;
    loop {
        let mut buf = vec![0u8; size];
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = ptr::null_mut();
        let rc = unsafe {
            libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr() as *mut c_char, buf.len(), &mut result)
        };
        match rc {
            0 if result.is_null() || grp.gr_name.is_null() => return Ok(None),
            0 => {
                let name = unsafe { CStr::from_ptr(grp.gr_name) };
                return Ok(Some(name.to_string_lossy().to_string()));
            }
            libc::ERANGE if size < GROUP_BUFFER_MAX => size *= 4,
            // "Not found" as some NSS modules report it.
            libc::ENOENT | libc::ESRCH | libc::EBADF | libc::EPERM => return Ok(None),
            _ => return Err(anyhow!("getgrgid_r({gid}) failed: errno {rc}")),
        }
    }
}

/// Whether NSS knows a group by this name. Blocking, since NSS may wait on
/// SSSD. Retries with a larger buffer on `ERANGE`, since a big group's member
/// list is in the same buffer as its name.
pub fn group_exists(name: &str) -> Result<bool> {
    let c_name = CString::new(name).context("group name contains NUL")?;
    let mut size = GROUP_BUFFER;
    loop {
        let mut buf = vec![0u8; size];
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = ptr::null_mut();
        let rc = unsafe {
            libc::getgrnam_r(
                c_name.as_ptr(),
                &mut grp,
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                &mut result,
            )
        };
        match rc {
            0 => return Ok(!result.is_null()),
            libc::ERANGE if size < GROUP_BUFFER_MAX => size *= 4,
            // "Not found" as some NSS modules report it.
            libc::ENOENT | libc::ESRCH | libc::EBADF | libc::EPERM => return Ok(false),
            _ => return Err(anyhow!("getgrnam_r({name}) failed: errno {rc}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_every_system_has_exists_and_an_invented_one_does_not() {
        // gid 0 is `root` on Linux, and its name is what the lookup is asked for.
        let root = group_name_from_gid(0).unwrap().expect("gid 0 has a name");
        assert!(group_exists(&root).unwrap());
        assert!(!group_exists("s32p-no-such-group-7f3a").unwrap());
    }

    #[test]
    fn a_group_too_big_for_the_first_buffer_is_still_named() {
        // Sixteen bytes holds no group entry at all, so this is the `ERANGE`
        // path a site-wide group takes with the real first buffer. It used to
        // answer "no such group".
        let root = group_name_from_gid(0).unwrap().expect("gid 0 has a name");
        assert_eq!(group_name_from_gid_from(0, 16).unwrap(), Some(root));
    }

    #[test]
    fn every_group_of_the_running_user_is_named() {
        // What the resolver asks, against glibc's own `getgrgid`, which sizes
        // its buffer itself: on a host with a large group this is the lookup
        // that dropped it.
        let uid = unsafe { libc::getuid() };
        let account = crate::directory::posix_users::account_for_uid(uid).unwrap().unwrap();
        let named = groups_for_user(&account.username, account.gid).unwrap();

        let mut gids: Vec<gid_t> = vec![0; 4096];
        let mut n = gids.len() as i32;
        let c_user = CString::new(account.username).unwrap();
        let rc =
            unsafe { libc::getgrouplist(c_user.as_ptr(), account.gid, gids.as_mut_ptr(), &mut n) };
        assert!(rc >= 0, "more than 4096 groups");
        gids.truncate(n as usize);
        let mut expected: Vec<String> = gids
            .iter()
            .filter_map(|gid| {
                let grp = unsafe { libc::getgrgid(*gid) };
                (!grp.is_null()).then(|| {
                    unsafe { CStr::from_ptr((*grp).gr_name) }.to_string_lossy().to_string()
                })
            })
            .collect();
        expected.sort();
        expected.dedup();
        assert_eq!(named, expected);
    }
}
