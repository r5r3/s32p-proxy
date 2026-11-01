//! Random key material for credentials.
//!
//! From `OsRng`, not the thread RNG: everything here ends up as a secret that
//! SigV4 verifies against.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};

/// Bytes in a long-term secret: 43 characters of URL-safe base64.
const SECRET_KEY_BYTES: usize = 32;

/// `bytes` CSPRNG bytes, as URL-safe base64 without padding.
pub fn random_url_safe(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// A fresh secret for a long-term key: what `s32p-ctl user add` generates, and
/// what `s32p-admind` issues when a key is created or its secret rotated.
pub fn secret_key() -> String {
    random_url_safe(SECRET_KEY_BYTES)
}

/// The alphabet a public-name prefix is drawn from: lowercase letters and
/// digits, the part of the bucket-name charset that cannot collide with the
/// name's structure (no `.` or `-`, which the separator uses).
const PREFIX_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// A fresh random prefix for a public bucket name (companion §17.2): `len`
/// characters of `[a-z0-9]`, from `OsRng` with rejection sampling so every
/// character is equally likely (256 is not a multiple of 36, so a plain
/// modulo would favour the first few). The prefix is a capability — the public
/// URL is unguessable because of it — so it comes from the CSPRNG, not the
/// thread RNG.
pub fn random_public_prefix(len: usize) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let mut buf = [0u8; 64];
        OsRng.fill_bytes(&mut buf);
        for b in buf {
            // 252 = 36 * 7: below it, modulo is unbiased.
            if b < 252 {
                out.push(PREFIX_ALPHABET[(b % 36) as usize] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_43_url_safe_characters() {
        let secret = secret_key();
        assert_eq!(secret.len(), 43, "32 bytes, URL-safe base64, no padding");
        assert!(secret.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }

    #[test]
    fn two_secrets_differ() {
        assert_ne!(secret_key(), secret_key());
    }

    #[test]
    fn the_length_follows_the_bytes() {
        assert_eq!(random_url_safe(30).len(), 40);
        assert_eq!(random_url_safe(0), "");
    }

    #[test]
    fn a_public_prefix_is_bucket_charset_and_the_right_length() {
        let prefix = random_public_prefix(12);
        assert_eq!(prefix.len(), 12);
        assert!(prefix.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()), "{prefix}");
        assert_ne!(random_public_prefix(12), random_public_prefix(12));
        assert_eq!(random_public_prefix(0), "");
    }
}
