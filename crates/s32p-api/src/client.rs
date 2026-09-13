//! A thin client for the admin API: sign a request, send it, decode the answer.
//!
//! Behind the `client` feature, so the service serves the contract without
//! linking an HTTP client. Its consumers are the user CLI `s32p` and the web UI
//! backend (web UI design §5.2).
//!
//! **Certificate verification cannot be switched off.** Once login exists this
//! link carries passwords (companion §8.5), and an option to skip verification
//! is an option that ends up set (web UI design §9). What can be chosen is which
//! roots are trusted: the system's, or only a site CA ([`Trust`]).
//!
//! No rustls crypto provider has to be installed first: reqwest uses a
//! process-wide one if there is one, and its own aws-lc-rs otherwise.

use std::{
    fmt,
    time::{Duration, SystemTime},
};

use http::{Method, Request, StatusCode, Uri};
use serde::de::DeserializeOwned;

use crate::{ApiError, BucketsResponse, ConflictsResponse, paths};

/// The region in the SigV4 scope. `admind` does not check it, but a scope needs
/// one, and this is the value S3 signers default to.
const REGION: &str = "us-east-1";
/// The SigV4 service `admind` requires: a client signs with an S3 credential.
const SERVICE: &str = "s3";

/// An S3 credential, which signs a request until login exists (companion §8.1).
#[derive(Clone)]
pub struct Credentials {
    access_key: String,
    secret_key: String,
}

impl Credentials {
    pub fn new(access_key: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self { access_key: access_key.into(), secret_key: secret_key.into() }
    }

    pub fn access_key(&self) -> &str {
        &self.access_key
    }
}

// By hand: the secret is never printed, whoever formats this.
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

/// Which certificate roots the client trusts.
#[derive(Clone, Debug)]
pub enum Trust {
    /// The system's roots: for a certificate from a CA the host already trusts.
    SystemRoots,
    /// Only the CA certificates in this PEM bundle — a site CA — and none of the
    /// system's.
    OnlyCa(Vec<u8>),
}

/// Why a call did not return the response it asked for.
#[derive(Debug)]
pub enum ClientError {
    /// The service refused the request with a code from the contract.
    Api(ApiError),
    /// Something answered that does not speak this contract: another service at
    /// that address, a proxy's error page, or an `admind` that disagrees with this
    /// build about the status a code carries.
    UnexpectedResponse { status: StatusCode, reason: String },
    /// No answer arrived: the address, the connection, TLS — an untrusted
    /// certificate among the causes — or the timeout.
    Transport(reqwest::Error),
    /// The client could not be built, or a request signed, from what it was
    /// given.
    InvalidConfig(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(e) => write!(f, "the admin API refused the request: {e}"),
            Self::UnexpectedResponse { status, reason } => {
                write!(f, "unexpected response from the admin API ({status}): {reason}")
            }
            Self::Transport(e) => write!(f, "could not reach the admin API: {e}"),
            Self::InvalidConfig(reason) => write!(f, "invalid admin API client setup: {reason}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Api(e) => Some(e),
            Self::Transport(e) => Some(e),
            Self::UnexpectedResponse { .. } | Self::InvalidConfig(_) => None,
        }
    }
}

/// A client for one `admind`, signing as one credential.
pub struct Client {
    http:        reqwest::Client,
    /// `https://host[:port]`, without a trailing slash: a route from [`paths`] is
    /// appended as it is.
    base:        String,
    credentials: Credentials,
}

impl Client {
    /// A client for the `admind` at `base_url`, which is `https://host[:port]`
    /// and nothing after the authority.
    pub fn new(
        base_url: &str,
        trust: Trust,
        credentials: Credentials,
    ) -> Result<Self, ClientError> {
        let base = base_url_of(base_url)?;
        let mut builder = reqwest::Client::builder()
            // As well as `base_url_of`: nothing this client sends goes in the clear.
            .https_only(true)
            // The API never redirects, and following one would send a signed
            // request to an address nobody configured.
            .redirect(reqwest::redirect::Policy::none())
            // The service is site-internal: a login node's `HTTPS_PROXY` is there
            // for reaching the internet, not this.
            .no_proxy()
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30));
        if let Trust::OnlyCa(pem) = trust {
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| ClientError::InvalidConfig(format!("CA bundle: {e}")))?;
            if certs.is_empty() {
                return Err(ClientError::InvalidConfig("CA bundle holds no certificate".into()));
            }
            builder = builder.tls_certs_only(certs);
        }
        let http = builder.build().map_err(ClientError::Transport)?;
        Ok(Self { http, base, credentials })
    }

    /// `GET /v1/buckets`: the caller's buckets and the conflicts among them.
    pub async fn buckets(&self) -> Result<BucketsResponse, ClientError> {
        self.get(paths::BUCKETS).await
    }

    /// `GET /v1/conflicts`: the conflicts alone.
    pub async fn conflicts(&self) -> Result<ConflictsResponse, ClientError> {
        self.get(paths::CONFLICTS).await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        let request = self.signed(Method::GET, path, Vec::new())?;
        let response = self.http.execute(request).await.map_err(ClientError::Transport)?;
        let status = response.status();
        let body = response.bytes().await.map_err(ClientError::Transport)?;
        decode(status, &body)
    }

    /// A request for `path`, signed now with this client's credential.
    fn signed(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Request, ClientError> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .body(body)
            .map_err(|e| ClientError::InvalidConfig(format!("request for {path}: {e}")))?;
        s32p_support::sign_request(
            &mut request,
            &self.credentials.access_key,
            &self.credentials.secret_key,
            REGION,
            SERVICE,
            SystemTime::now(),
        )
        .map_err(|e| ClientError::InvalidConfig(format!("signing: {e:#}")))?;
        reqwest::Request::try_from(request).map_err(ClientError::Transport)
    }
}

/// `https://host[:port]` from the configured admin URL, or why it is not one.
///
/// Nothing may follow the authority. Every route this client calls comes from
/// [`paths`], and a prefix configured here would be a second place for a route
/// to be spelled.
fn base_url_of(configured: &str) -> Result<String, ClientError> {
    let invalid =
        |reason: &str| ClientError::InvalidConfig(format!("admin URL {configured:?} {reason}"));
    let uri: Uri = configured.parse().map_err(|_| invalid("is not a URL"))?;
    if uri.scheme_str() != Some("https") {
        return Err(invalid("must use https"));
    }
    let Some(authority) = uri.authority() else {
        return Err(invalid("has no host"));
    };
    if authority.as_str().contains('@') {
        return Err(invalid("must not carry user info"));
    }
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
        return Err(invalid("must not have a path or query"));
    }
    Ok(format!("https://{authority}"))
}

/// The response a call asked for, or the error the answer carries.
fn decode<T: DeserializeOwned>(status: StatusCode, body: &[u8]) -> Result<T, ClientError> {
    if status.is_success() {
        return serde_json::from_slice(body).map_err(|e| ClientError::UnexpectedResponse {
            status,
            reason: format!("the body is not the contract's response: {e}"),
        });
    }
    match serde_json::from_slice::<ApiError>(body) {
        Ok(error) if error.http_status() == status => Err(ClientError::Api(error)),
        Ok(error) => Err(ClientError::UnexpectedResponse {
            status,
            reason: format!(
                "code {} arrived with this status, but the contract maps it to {}",
                error.error,
                error.http_status()
            ),
        }),
        Err(_) => Err(ClientError::UnexpectedResponse {
            status,
            reason: "the body is not the contract's error".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    #[test]
    fn the_admin_url_is_https_and_an_authority_alone() {
        assert_eq!(
            base_url_of("https://admind.example:8443").unwrap(),
            "https://admind.example:8443"
        );
        assert_eq!(base_url_of("https://admind.example/").unwrap(), "https://admind.example");
        for refused in [
            "http://admind.example",
            "admind.example:8443",
            "https://admind.example/api",
            "https://admind.example/?x=1",
            "https://alice:pw@admind.example",
            "not a url",
        ] {
            assert!(
                matches!(base_url_of(refused), Err(ClientError::InvalidConfig(_))),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_success_decodes_into_the_contracts_type_or_is_unexpected() {
        let r: ConflictsResponse = decode(StatusCode::OK, br#"{"conflicts":[]}"#).unwrap();
        assert!(r.conflicts.is_empty());

        let page = decode::<ConflictsResponse>(StatusCode::OK, b"<html></html>");
        assert!(matches!(
            page,
            Err(ClientError::UnexpectedResponse { status: StatusCode::OK, .. })
        ));
    }

    #[test]
    fn an_error_body_is_the_code_only_when_its_status_agrees() {
        let refused =
            decode::<ConflictsResponse>(StatusCode::FORBIDDEN, br#"{"error":"not_entitled"}"#);
        assert!(
            matches!(
                refused,
                Err(ClientError::Api(ApiError { error: ErrorCode::NotEntitled, .. }))
            ),
            "{refused:?}"
        );

        // A code under a status the contract gives another code: drift.
        let drift =
            decode::<ConflictsResponse>(StatusCode::NOT_FOUND, br#"{"error":"not_entitled"}"#);
        assert!(matches!(drift, Err(ClientError::UnexpectedResponse { .. })), "{drift:?}");

        // A proxy's error page in front of the service.
        let page =
            decode::<ConflictsResponse>(StatusCode::BAD_GATEWAY, b"<html>bad gateway</html>");
        assert!(
            matches!(
                page,
                Err(ClientError::UnexpectedResponse { status: StatusCode::BAD_GATEWAY, .. })
            ),
            "{page:?}"
        );
    }

    #[test]
    fn the_secret_is_never_formatted() {
        let shown = format!("{:?}", Credentials::new("ALICEKEY", "alice-secret"));
        assert!(shown.contains("ALICEKEY") && !shown.contains("alice-secret"), "{shown}");
    }

    #[test]
    fn a_ca_bundle_without_a_certificate_is_refused() {
        let built = Client::new(
            "https://admind.example",
            Trust::OnlyCa(b"not a certificate".to_vec()),
            Credentials::new("ALICEKEY", "alice-secret"),
        );
        assert!(matches!(built, Err(ClientError::InvalidConfig(_))));
    }

    #[test]
    fn a_request_goes_to_the_configured_host_signed_for_it() {
        let client = Client::new(
            "https://admind.example:8443",
            Trust::SystemRoots,
            Credentials::new("ALICEKEY", "alice-secret"),
        )
        .unwrap();
        let request = client.signed(Method::GET, paths::BUCKETS, Vec::new()).unwrap();
        assert_eq!(request.url().as_str(), "https://admind.example:8443/v1/buckets");
        assert_eq!(request.headers()["host"], "admind.example:8443");
        let authorization = request.headers()["authorization"].to_str().unwrap();
        assert!(authorization.contains("Credential=ALICEKEY/"), "{authorization}");
    }
}
