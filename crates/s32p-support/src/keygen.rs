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
}
