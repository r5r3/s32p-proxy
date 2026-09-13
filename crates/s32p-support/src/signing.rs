//! Signing a request the way the admin API verifies one.
//!
//! The client half of `s32p-admind`'s authentication (companion §8.1), kept next
//! to the verifier it has to agree with: header SigV4 with the caller's S3
//! credential, service `s3`, and the body's SHA-256 as a signed
//! `x-amz-content-sha256`. The tests sign a request and then run every check the
//! service makes, so the two halves cannot drift apart unnoticed.

use std::time::SystemTime;

use anyhow::{Context, Result, anyhow, bail};
use aws_credential_types::Credentials;
use aws_sigv4::{
    http_request::{
        PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningParams,
        SigningSettings, UriPathNormalizationMode, sign,
    },
    sign::v4,
};
use aws_smithy_runtime_api::client::identity::Identity;
use http::{
    HeaderName, HeaderValue, Request,
    header::{AUTHORIZATION, HOST},
};

/// Sign `request` in place: SigV4 in the `Authorization` header, for `service`
/// in `region`, at `time`.
///
/// Exactly three headers are signed — the ones [`crate::verify_sigv4_header_only`]
/// and [`crate::check_signed_payload_header`] require:
///
/// - `host`, set here from the URI's authority, so that what is sent is what was
///   signed;
/// - `x-amz-date`, from `time`;
/// - `x-amz-content-sha256`, the SHA-256 of the body. Never `UNSIGNED-PAYLOAD`:
///   on the admin API the body is the operation.
///
/// Any other header the request carries is sent unsigned. An HTTP client may add
/// or rewrite `accept` or `user-agent` on the way out, which would break a
/// signature over them for nothing: the method, path, query and body hash already
/// fix what the request does.
///
/// The settings are the verifier's S3 ones: single percent-encoding, no path
/// normalisation. The URI must be absolute, and one carrying user info is
/// refused rather than signed with a `host` the server would never see.
pub fn sign_request<B: AsRef<[u8]>>(
    request: &mut Request<B>,
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    time: SystemTime,
) -> Result<()> {
    let authority = request
        .uri()
        .authority()
        .ok_or_else(|| anyhow!("cannot sign a request whose URI has no host: {}", request.uri()))?
        .as_str()
        .to_string();
    if authority.contains('@') {
        bail!("cannot sign a request whose URI carries user info");
    }
    let path_and_query = request.uri().path_and_query().map_or("/", |pq| pq.as_str()).to_string();
    let method = request.method().as_str().to_string();

    let identity: Identity = Credentials::new(access_key, secret_key, None, None, "s32p").into();
    let mut settings = SigningSettings::default();
    settings.percent_encoding_mode = PercentEncodingMode::Single;
    settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
    let params: SigningParams = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(time)
        .settings(settings)
        .build()
        .context("SigV4 signing parameters")?
        .into();

    let signable = SignableRequest::new(
        &method,
        &path_and_query,
        std::iter::once((HOST.as_str(), authority.as_str())),
        SignableBody::Bytes(request.body().as_ref()),
    )
    .context("SigV4 request")?;
    let (instructions, _signature) = sign(signable, &params).context("SigV4 signing")?.into_parts();

    let headers = request.headers_mut();
    headers.insert(HOST, HeaderValue::from_str(&authority).context("host header")?);
    for (name, value) in instructions.headers() {
        let name = HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("signed header name {name}"))?;
        let mut value =
            HeaderValue::from_str(value).with_context(|| format!("signed header {name}"))?;
        value.set_sensitive(name == AUTHORIZATION);
        headers.insert(name, value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use http::Method;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        HEADER_SIGV4_MAX_SKEW, RequestTimeSkewed, SignedPayloadError, check_signed_payload_header,
        parse_authorization, verify_payload_matches, verify_sigv4_header_only,
    };

    const ACCESS_KEY: &str = "ALICEKEY";
    const SECRET_KEY: &str = "alice-secret"; // a test fixture, not a real secret
    const URL: &str = "https://admind.example:8443/v1/buckets";

    fn signed(method: Method, uri: &str, body: &[u8]) -> Request<Vec<u8>> {
        signed_at(method, uri, body, SystemTime::now())
    }

    fn signed_at(method: Method, uri: &str, body: &[u8], time: SystemTime) -> Request<Vec<u8>> {
        let mut request = Request::builder().method(method).uri(uri).body(body.to_vec()).unwrap();
        sign_request(&mut request, ACCESS_KEY, SECRET_KEY, "us-east-1", "s3", time).unwrap();
        request
    }

    /// Every check `s32p-admind` makes, in its order, short of the directory
    /// lookup. `Err` is the first check that refuses.
    fn admitted(request: &Request<Vec<u8>>, secret_key: &str) -> Result<()> {
        let headers = request.headers();
        let auth = parse_authorization(headers)?;
        let declared = check_signed_payload_header(headers, &auth.signed_headers)?;
        verify_sigv4_header_only(
            request.method().as_str(),
            request.uri(),
            headers,
            &auth,
            secret_key,
            Some(HEADER_SIGV4_MAX_SKEW),
        )?;
        verify_payload_matches(declared, request.body())?;
        Ok(())
    }

    /// `request`'s headers, signature included, on another method, URI or body.
    fn altered(
        request: &Request<Vec<u8>>,
        method: Method,
        uri: &str,
        body: &[u8],
    ) -> Request<Vec<u8>> {
        let mut out = Request::builder().method(method).uri(uri).body(body.to_vec()).unwrap();
        *out.headers_mut() = request.headers().clone();
        out
    }

    #[test]
    fn a_signed_request_passes_every_check_the_admin_api_makes() {
        for (method, body) in
            [(Method::GET, &b""[..]), (Method::POST, &br#"{"share_as":"data"}"#[..])]
        {
            let request = signed(method.clone(), URL, body);
            admitted(&request, SECRET_KEY).unwrap_or_else(|e| panic!("{method}: {e:#}"));

            let auth = parse_authorization(request.headers()).unwrap();
            assert_eq!((auth.access_key.as_str(), auth.service.as_str()), (ACCESS_KEY, "s3"));
            assert_eq!(auth.signed_headers, "host;x-amz-content-sha256;x-amz-date");
            let digest: String = Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(request.headers()["x-amz-content-sha256"], digest.as_str());
        }
    }

    #[test]
    fn the_host_sent_is_the_host_signed_and_the_signature_is_marked_sensitive() {
        let request = signed(Method::GET, URL, b"");
        assert_eq!(request.headers()[HOST], "admind.example:8443");
        let authorization = &request.headers()[AUTHORIZATION];
        assert!(authorization.is_sensitive(), "kept out of an HTTP library's debug output");
        assert!(!authorization.to_str().unwrap().contains(SECRET_KEY));
    }

    #[test]
    fn the_signature_covers_method_path_query_and_host() {
        let url = "https://admind.example:8443/v1/buckets?limit=10";
        let request = signed(Method::GET, url, b"");
        admitted(&request, SECRET_KEY).unwrap();

        for (what, changed) in [
            ("method", altered(&request, Method::DELETE, url, b"")),
            (
                "path",
                altered(
                    &request,
                    Method::GET,
                    "https://admind.example:8443/v1/conflicts?limit=10",
                    b"",
                ),
            ),
            (
                "query",
                altered(
                    &request,
                    Method::GET,
                    "https://admind.example:8443/v1/buckets?limit=11",
                    b"",
                ),
            ),
        ] {
            assert!(admitted(&changed, SECRET_KEY).is_err(), "a changed {what} still verified");
        }

        let mut elsewhere = altered(&request, Method::GET, url, b"");
        elsewhere
            .headers_mut()
            .insert(HOST, HeaderValue::from_static("elsewhere.example:8443"));
        assert!(admitted(&elsewhere, SECRET_KEY).is_err(), "a changed host still verified");
    }

    #[test]
    fn the_signature_covers_the_body() {
        let request = signed(Method::POST, URL, br#"{"access":"read_only"}"#);
        let swapped = altered(&request, Method::POST, URL, br#"{"access":"read_write"}"#);
        let refusal = admitted(&swapped, SECRET_KEY).unwrap_err();
        assert_eq!(
            refusal.downcast_ref::<SignedPayloadError>(),
            Some(&SignedPayloadError::Mismatch),
            "{refusal:#}"
        );
    }

    #[test]
    fn a_wrong_secret_does_not_verify() {
        let request = signed(Method::GET, URL, b"");
        assert!(admitted(&request, "not-the-secret").is_err());
    }

    #[test]
    fn a_query_with_an_encoded_reserved_character_verifies() {
        let request =
            signed(Method::GET, "https://admind.example:8443/v1/buckets?after=a%2Fb&limit=10", b"");
        admitted(&request, SECRET_KEY).unwrap();
    }

    #[test]
    fn the_time_signed_is_the_time_checked() {
        let stale = SystemTime::now() - Duration::from_secs(20 * 60);
        let refusal = admitted(&signed_at(Method::GET, URL, b"", stale), SECRET_KEY).unwrap_err();
        assert!(refusal.downcast_ref::<RequestTimeSkewed>().is_some(), "{refusal:#}");
    }

    #[test]
    fn a_uri_without_a_host_or_with_user_info_is_refused() {
        for uri in ["/v1/buckets", "https://alice:pw@admind.example/v1/buckets"] {
            let mut request = Request::builder().uri(uri).body(Vec::new()).unwrap();
            let signed = sign_request(
                &mut request,
                ACCESS_KEY,
                SECRET_KEY,
                "us-east-1",
                "s3",
                SystemTime::now(),
            );
            assert!(signed.is_err(), "{uri}");
        }
    }
}
