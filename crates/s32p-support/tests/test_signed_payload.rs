//! `check_signed_payload_header` and `verify_payload_matches`: the two halves of
//! "the body is part of the signature", for listeners where it has to be.

use http::{HeaderMap, HeaderValue};
use s32p_support::{SignedPayloadError, check_signed_payload_header, verify_payload_matches};

/// SHA-256 of the empty string.
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// SHA-256 of `hello`.
const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const SIGNED: &str = "host;x-amz-content-sha256;x-amz-date";

fn with_payload_header(value: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("x-amz-content-sha256", HeaderValue::from_str(value).unwrap());
    h
}

#[test]
fn a_signed_hex_digest_is_accepted_and_returned() {
    let h = with_payload_header(HELLO);
    assert_eq!(check_signed_payload_header(&h, SIGNED), Ok(HELLO));
}

#[test]
fn an_absent_header_is_missing() {
    assert_eq!(
        check_signed_payload_header(&HeaderMap::new(), SIGNED),
        Err(SignedPayloadError::Missing)
    );
}

#[test]
fn unsigned_payload_and_streaming_modes_are_refused() {
    // Legitimate on the S3 data path; on a listener whose body is the operation
    // they mean the body is not authenticated at all.
    for mode in [
        "UNSIGNED-PAYLOAD",
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
    ] {
        assert_eq!(
            check_signed_payload_header(&with_payload_header(mode), SIGNED),
            Err(SignedPayloadError::Unsigned(mode.to_string())),
            "{mode} must be refused"
        );
    }
}

#[test]
fn anything_but_a_lowercase_hex_sha256_is_malformed() {
    for bad in [
        "abc",                       // too short
        &HELLO.to_ascii_uppercase(), // SigV4 specifies lowercase
        &"g".repeat(64),             // not hex
        &format!("{HELLO}0"),        // too long
    ] {
        assert_eq!(
            check_signed_payload_header(&with_payload_header(bad), SIGNED),
            Err(SignedPayloadError::Malformed),
            "{bad:?} must be refused"
        );
    }
}

#[test]
fn a_digest_outside_signed_headers_is_refused() {
    // Unsigned, the value is whatever the client wanted it to be, and a body
    // matching it proves nothing.
    assert_eq!(
        check_signed_payload_header(&with_payload_header(HELLO), "host;x-amz-date"),
        Err(SignedPayloadError::NotSigned)
    );
}

#[test]
fn the_body_is_compared_against_the_declared_digest() {
    assert_eq!(verify_payload_matches(EMPTY, b""), Ok(()));
    assert_eq!(verify_payload_matches(HELLO, b"hello"), Ok(()));
    assert_eq!(verify_payload_matches(HELLO, b"hello!"), Err(SignedPayloadError::Mismatch));
    assert_eq!(verify_payload_matches(EMPTY, b"hello"), Err(SignedPayloadError::Mismatch));
}
