//! Wire protocol for the NSS lookup proxy.
//!
//! The proxy runs an NSS lookup listener (`getpwuid_r`, `getgrgid_r`) that
//! workers query over a Linux abstract-namespace Unix domain socket. Stripping
//! `--allow-nss` from the worker's Landlock policy means the worker cannot read
//! `/etc/passwd` or `/etc/group` directly; this protocol is the worker's only
//! path to a uid → username or gid → group name string.
//!
//! ```text
//! Request:  4 bytes — the id as u32 little-endian, the top bit set for a group
//! Response: 1 byte  — name length N (0 = unknown id)
//!           N bytes — UTF-8 name
//! ```
//!
//! The top bit carries the kind rather than a fifth byte so that the frame
//! length never moved: a worker and a proxy from different releases still speak
//! to each other, and the worst that happens is a group request reaching a
//! listener that reads it as a uid — which answers "unknown", so a name is
//! missing rather than a connection hanging on a byte that never arrives. No
//! POSIX id uses the bit: `(uid_t)-1` is the invalid marker and ids are
//! allocated from the bottom.
//!
//! `LOGIN_NAME_MAX` is 256 on Linux; usernames are in practice ≤32 chars, so a
//! 1-byte length field is sufficient. Each connection is a stream of
//! independent request/response pairs.
//!
//! This module is intentionally sync / tokio-free. Async wire I/O lives in
//! the proxy and gateway crates, which already depend on tokio.

/// Prefix that distinguishes a Linux abstract-namespace socket name from a
/// filesystem path in the `S32P_NSS_PROXY_SOCK` env var.
pub const ABSTRACT_PREFIX: char = '@';

/// Wire length of the request frame in bytes.
pub const REQUEST_LEN: usize = 4;

/// Maximum encodable username length (constrained by the 1-byte length field).
pub const MAX_NAME_LEN: usize = 255;

/// The bit that makes a request a group request.
const GROUP_FLAG: u32 = 1 << 31;

/// The largest id that can be asked about: above it the kind bit would be
/// ambiguous. No passwd or group entry is allocated up there.
pub const MAX_ID: u32 = GROUP_FLAG - 1;

/// Which table a request asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameKind {
    /// `passwd`: a uid's user name.
    User,
    /// `group`: a gid's group name.
    Group,
}

impl NameKind {
    /// For log fields, so a miss says which table it missed in.
    pub fn label(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
        }
    }
}

/// Encode a lookup as the wire request bytes. `None` for an id above
/// [`MAX_ID`], which cannot be asked about — the caller answers "no name",
/// as it does for an id with no entry.
pub fn encode_request(kind: NameKind, id: u32) -> Option<[u8; REQUEST_LEN]> {
    if id > MAX_ID {
        return None;
    }
    let raw = match kind {
        NameKind::User => id,
        NameKind::Group => id | GROUP_FLAG,
    };
    Some(raw.to_le_bytes())
}

/// Decode the request bytes back into the kind and the id.
pub fn decode_request(buf: [u8; REQUEST_LEN]) -> (NameKind, u32) {
    let raw = u32::from_le_bytes(buf);
    if raw & GROUP_FLAG == 0 { (NameKind::User, raw) } else { (NameKind::Group, raw & MAX_ID) }
}

/// Build the wire bytes for a response. `None` is the unknown-id marker
/// (single 0 byte). Returns `Err(())` if the name exceeds [`MAX_NAME_LEN`].
pub fn encode_response(name: Option<&str>) -> Result<Vec<u8>, NameTooLong> {
    let bytes = name.map(str::as_bytes).unwrap_or(&[]);
    if bytes.len() > MAX_NAME_LEN {
        return Err(NameTooLong);
    }
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
    Ok(out)
}

/// Returned by [`encode_response`] when the name exceeds the wire limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameTooLong;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        for kind in [NameKind::User, NameKind::Group] {
            let id: u32 = 1234567;
            let buf = encode_request(kind, id).unwrap();
            assert_eq!(decode_request(buf), (kind, id));
        }
    }

    #[test]
    fn a_plain_uid_frame_is_a_user_request() {
        // What a worker built before groups existed sent: the uid, nothing else.
        assert_eq!(decode_request(4242u32.to_le_bytes()), (NameKind::User, 4242));
    }

    #[test]
    fn an_id_that_would_collide_with_the_kind_bit_cannot_be_asked_about() {
        assert_eq!(encode_request(NameKind::User, MAX_ID + 1), None);
        assert_eq!(encode_request(NameKind::Group, u32::MAX), None);
        assert!(encode_request(NameKind::User, MAX_ID).is_some());
    }

    #[test]
    fn encode_response_some() {
        let bytes = encode_response(Some("alice")).unwrap();
        assert_eq!(bytes, vec![5, b'a', b'l', b'i', b'c', b'e']);
    }

    #[test]
    fn encode_response_none() {
        let bytes = encode_response(None).unwrap();
        assert_eq!(bytes, vec![0]);
    }

    #[test]
    fn encode_response_empty_string_is_none_on_wire() {
        // Length 0 with no bytes — same wire representation as None.
        let bytes = encode_response(Some("")).unwrap();
        assert_eq!(bytes, vec![0]);
    }

    #[test]
    fn encode_response_rejects_oversize() {
        let big = "x".repeat(MAX_NAME_LEN + 1);
        assert_eq!(encode_response(Some(&big)), Err(NameTooLong));
    }

    #[test]
    fn encode_response_accepts_max_size() {
        let big = "x".repeat(MAX_NAME_LEN);
        let bytes = encode_response(Some(&big)).unwrap();
        assert_eq!(bytes.len(), 1 + MAX_NAME_LEN);
        assert_eq!(bytes[0] as usize, MAX_NAME_LEN);
    }
}
