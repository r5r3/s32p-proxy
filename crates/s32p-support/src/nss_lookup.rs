//! Blocking `getpwuid_r` and `getgrgid_r` wrappers shared by the proxy's NSS
//! listener and the gateway's standalone fallback path.
//!
//! Used by:
//!   * [`crate::nss_proto`]'s server side (the proxy `nss_listener`), which
//!     calls this via `tokio::task::spawn_blocking` because glibc/SSSD can
//!     stall on the underlying NSS query.
//!   * the gateway's `NssClient` when no `S32P_NSS_PROXY_SOCK` env var is set
//!     (standalone runs without the proxy and without Landlock — dev/test).

use crate::nss_proto::NameKind;

/// Resolve whichever table [`NameKind`] names: the dispatcher both the listener
/// and the client's direct backend call, so one `match` decides it.
pub fn lookup_name_blocking(kind: NameKind, id: u32) -> Option<String> {
    match kind {
        NameKind::User => lookup_username_blocking(id),
        NameKind::Group => lookup_groupname_blocking(id),
    }
}

/// Resolve a Unix uid to a username via libc's `getpwuid_r`. Returns `None`
/// on any failure (unknown uid, NSS backend error, denied filesystem access
/// to `/etc/passwd` under Landlock, …) — callers are expected to fall back
/// to a numeric string in that case.
pub fn lookup_username_blocking(uid: u32) -> Option<String> {
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();

        let mut buf_len = 16 * 1024;
        for _ in 0..3 {
            let mut buf = vec![0u8; buf_len];
            let rc = libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            );
            if rc == 0 && !result.is_null() && !pwd.pw_name.is_null() {
                return Some(std::ffi::CStr::from_ptr(pwd.pw_name).to_string_lossy().to_string());
            }
            if rc == libc::ERANGE {
                buf_len *= 2;
                continue;
            }
            return None;
        }
        None
    }
}

/// Resolve a Unix gid to a group name via libc's `getgrgid_r`. `None` on any
/// failure, for the same reasons and with the same fallback as
/// [`lookup_username_blocking`].
///
/// A group with very many members can need a large buffer — every member name
/// is written into it — so the buffer grows on `ERANGE` like the passwd one,
/// and a group that still does not fit is reported as unknown rather than
/// retried forever.
pub fn lookup_groupname_blocking(gid: u32) -> Option<String> {
    unsafe {
        let mut grp: libc::group = std::mem::zeroed();
        let mut result: *mut libc::group = std::ptr::null_mut();

        let mut buf_len = 16 * 1024;
        for _ in 0..3 {
            let mut buf = vec![0u8; buf_len];
            let rc = libc::getgrgid_r(
                gid as libc::gid_t,
                &mut grp,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            );
            if rc == 0 && !result.is_null() && !grp.gr_name.is_null() {
                return Some(std::ffi::CStr::from_ptr(grp.gr_name).to_string_lossy().to_string());
            }
            if rc == libc::ERANGE {
                buf_len *= 2;
                continue;
            }
            return None;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_uid_returns_none() {
        // 4 billion is well outside any plausible passwd range and not
        // expected to resolve on any realistic test host.
        assert_eq!(lookup_username_blocking(4_000_000_000), None);
    }

    #[test]
    fn unknown_gid_returns_none() {
        assert_eq!(lookup_groupname_blocking(4_000_000_000), None);
    }

    #[test]
    fn the_processs_own_group_resolves() {
        let mine = unsafe { libc::getegid() } as u32;
        let name = lookup_name_blocking(NameKind::Group, mine);
        assert!(name.is_some() && !name.as_ref().unwrap().is_empty());
    }

    #[test]
    fn current_uid_resolves() {
        // The process's own uid should resolve to something non-empty
        // on any sane test environment.
        let me = unsafe { libc::geteuid() } as u32;
        let name = lookup_username_blocking(me);
        assert!(name.is_some() && !name.as_ref().unwrap().is_empty());
    }
}
