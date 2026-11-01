// A request is anonymous only when it carries no credential at all: no
// `Authorization` header and no presign query parameters (companion §17.4).
// A malformed presign query is not anonymous — it must fall through to the
// ordinary credential-error path, not be served from a public bucket.

use http::{HeaderMap, HeaderValue, Uri};
use s32p_support::request_is_anonymous;

#[test]
fn no_authorization_and_no_query_is_anonymous() {
    let uri: Uri = "/bucket/key".parse().unwrap();
    assert!(request_is_anonymous(&uri, &HeaderMap::new()));
}

#[test]
fn an_authorization_header_makes_it_authenticated() {
    let uri: Uri = "/bucket/key".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=x"));
    assert!(!request_is_anonymous(&uri, &headers));
}

#[test]
fn presign_params_make_it_a_presigned_request_not_anonymous() {
    let uri: Uri = "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=abc"
        .parse()
        .unwrap();
    assert!(!request_is_anonymous(&uri, &HeaderMap::new()));
}

#[test]
fn a_malformed_presign_query_is_not_anonymous() {
    // `X-Amz-Algorithm` present but the rest missing: the parse fails, and a
    // parse failure must not be read as "no credentials".
    let uri: Uri = "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256".parse().unwrap();
    assert!(!request_is_anonymous(&uri, &HeaderMap::new()));
}

#[test]
fn an_unrelated_query_is_still_anonymous() {
    let uri: Uri = "/bucket/key?list-type=2".parse().unwrap();
    assert!(request_is_anonymous(&uri, &HeaderMap::new()));
}
