use std::{
    ffi::{CStr, CString},
    ptr,
};

use anyhow::{Context, Result, anyhow};
use libc::{c_char, gid_t};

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

    // 2) Call again with allocated buffer
    let mut groups: Vec<gid_t> = vec![0; ngroups as usize];
    let mut ngroups2 = ngroups;
    let rc = unsafe {
        libc::getgrouplist(
            c_user.as_ptr(),
            primary_gid as gid_t,
            groups.as_mut_ptr(),
            &mut ngroups2,
        )
    };
    if rc < 0 {
        return Err(anyhow!("getgrouplist failed for user {}", username));
    }
    groups.truncate(ngroups2 as usize);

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

fn group_name_from_gid(gid: gid_t) -> Result<Option<String>> {
    // Use getgrgid_r
    unsafe {
        let mut grp: libc::group = std::mem::zeroed();
        let mut result: *mut libc::group = ptr::null_mut();

        // buffer for strings
        let mut buf = vec![0u8; 4096];
        let rc = libc::getgrgid_r(
            gid,
            &mut grp,
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            &mut result,
        );

        if rc != 0 {
            // If buffer too small, you could retry with larger buffer; 4k is usually enough.
            return Ok(None);
        }
        if result.is_null() || grp.gr_name.is_null() {
            return Ok(None);
        }

        let cstr = CStr::from_ptr(grp.gr_name);
        Ok(Some(cstr.to_string_lossy().to_string()))
    }
}

/// Whether NSS knows a group by this name. Blocking, since NSS may wait on
/// SSSD. Retries with a larger buffer on `ERANGE`, since a big group's member
/// list is in the same buffer as its name.
pub fn group_exists(name: &str) -> Result<bool> {
    let c_name = CString::new(name).context("group name contains NUL")?;
    let mut size = 4096usize;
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
            libc::ERANGE if size < 1 << 24 => size *= 4,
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
}
