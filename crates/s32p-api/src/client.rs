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

use http::{HeaderValue, Method, Request, StatusCode, Uri};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    ApiError, BrowseQuery, BrowseResponse, BucketsResponse, Confirmation, ConflictsResponse,
    LoginRequest, LoginResponse, RegisterRequest, RegisteredBucket, S3Facts, UnregisteredBucket,
    credentials::{
        CreateKeyRequest, IssuedKey, KeyView, KeysResponse, PasswordRequest, ScopeRequest,
    },
    paths,
    public::{PublicResult, PublicUpdateRequest, PublishRequest, RotateRequest, UnpublishedResult},
    shares::{
        AliasRequest, AliasResult, Recipient, RevokedShare, ShareCheckQuery, ShareCheckResponse,
        ShareRequest, ShareResult, SharesResponse,
    },
    suggest::{SuggestQuery, SuggestResponse},
};

/// The region in the SigV4 scope. `admind` does not check it, but a scope needs
/// one, and this is the value S3 signers default to.
const REGION: &str = "us-east-1";
/// The SigV4 service `admind` requires: a client signs with an S3 credential.
const SERVICE: &str = "s3";

/// How long a login may take, where every other call has 30 seconds.
///
/// A login for a username with recent failures waits out its delay on the
/// service before the password is checked — up to a minute, the ceiling on
/// `admind`'s `auth.rate_limit.per_username.max_delay_s` — and the directory's
/// check comes after that. A client that gave up sooner would turn a slowed
/// login into a failed one.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(90);

/// How long a registration may take: the password's check, as for a login, and
/// then the caller's own browse worker proving the directory is theirs — which
/// on a cold start is the proxy's whole allowance for starting and asking one
/// (`s32p_support::channel::BROWSE_WORKER_WORST_CASE`), plus the margin
/// `admind` keeps over it. A client that gave up sooner would turn a slow first
/// registration into a failed one (phase-3.6b note).
pub const REGISTER_TIMEOUT: Duration = Duration::from_secs(
    LOGIN_TIMEOUT.as_secs() + s32p_support::channel::BROWSE_WORKER_WORST_CASE.as_secs() + 15,
);

/// An S3-shaped credential that signs a request (companion §8.1): a long-term
/// key, or the portal token login returns.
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

impl From<&LoginResponse> for Credentials {
    fn from(token: &LoginResponse) -> Self {
        Self::new(token.access_key.clone(), token.secret_key.clone())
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

// A wrapped error is the source and not also part of the message, so a chain
// printed with its sources — anyhow's `{:#}` — names each cause once.
impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(_) => f.write_str("the admin API refused the request"),
            Self::UnexpectedResponse { status, reason } => {
                write!(f, "unexpected response from the admin API ({status}): {reason}")
            }
            Self::Transport(_) => f.write_str("could not reach the admin API"),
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

/// How long a connection may sit idle in the pool before this client drops it
/// rather than reuse it. See [`Client::new`].
///
/// Public so that the service can hold the two ends to their relationship: it
/// has to stay **below** `admind`'s own idle timeout, and that is a fact about
/// the pair, not about either one.
pub const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// A client for one `admind`.
///
/// The credential belongs to each call, not to the client. The web UI backend
/// signs for whichever user a request comes from, over one connection pool; and
/// a CLI can check its whole setup before it asks anyone for a secret.
pub struct Client {
    http: reqwest::Client,
    /// `https://host[:port]`, without a trailing slash: a route from [`paths`] is
    /// appended as it is.
    base: String,
}

impl Client {
    /// A client for the `admind` at `base_url`, which is `https://host[:port]`
    /// and nothing after the authority.
    pub fn new(base_url: &str, trust: Trust) -> Result<Self, ClientError> {
        let base = admin_base_url(base_url)?;
        let mut builder = reqwest::Client::builder()
            // As well as `admin_base_url`: nothing this client sends goes in the clear.
            .https_only(true)
            // The API never redirects, and following one would send a signed
            // request to an address nobody configured.
            .redirect(reqwest::redirect::Policy::none())
            // The service is site-internal: a login node's `HTTPS_PROXY` is there
            // for reaching the internet, not this.
            .no_proxy()
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            // Shorter than the service's own idle timeout (`admind`'s
            // `HEADER_READ_TIMEOUT`, ten seconds), so a connection it has
            // closed is never the one this client picks up again.
            //
            // The commands that carry a password read first and post
            // afterwards — `keys rotate` lists the caller's keys, then prompts
            // — and a person takes longer to type a password than the service
            // waits. Without this, the post reuses a connection the service
            // closed while they were typing, and reqwest does not retry a
            // request with a body: the person's own password prompt is what
            // breaks the request that follows it.
            .pool_idle_timeout(POOL_IDLE_TIMEOUT)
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
        Ok(Self { http, base })
    }

    /// The admin URL this client calls, spelled as [`admin_base_url`] spells it.
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// `GET /v1/buckets`: the caller's buckets and the conflicts among them.
    pub async fn buckets(&self, credentials: &Credentials) -> Result<BucketsResponse, ClientError> {
        self.get(credentials, paths::BUCKETS).await
    }

    /// `GET /v1/s3`: what this deployment looks like to an S3 client — the
    /// endpoint, the region, and how long a change takes to arrive.
    ///
    /// Every field is optional and an empty answer is ordinary: see
    /// [`S3Facts`].
    pub async fn s3_facts(&self, credentials: &Credentials) -> Result<S3Facts, ClientError> {
        self.get(credentials, paths::S3).await
    }

    /// `GET /v1/conflicts`: the conflicts alone.
    pub async fn conflicts(
        &self,
        credentials: &Credentials,
    ) -> Result<ConflictsResponse, ClientError> {
        self.get(credentials, paths::CONFLICTS).await
    }

    /// `POST /v1/buckets`: make a directory the caller owns a bucket. Signed
    /// with a portal token, no password; allowed [`REGISTER_TIMEOUT`]: the
    /// service asks the caller's own worker about the directory, which on a
    /// cold start takes a while.
    pub async fn register(
        &self,
        token: &Credentials,
        register: &RegisterRequest,
    ) -> Result<RegisteredBucket, ClientError> {
        let mut request = self.signed_json(token, Method::POST, paths::BUCKETS, register)?;
        *request.timeout_mut() = Some(REGISTER_TIMEOUT);
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `DELETE /v1/buckets/{id}`: one of the caller's buckets unregistered, and
    /// when its recipients stop being served. The filesystem is untouched.
    /// Signed with a portal token, no password: it only takes reach away.
    pub async fn unregister(
        &self,
        token: &Credentials,
        bucket_id: &str,
    ) -> Result<UnregisteredBucket, ClientError> {
        let path = paths::bucket(bucket_id);
        let request = self.signed(token, Method::DELETE, &path, Vec::new())?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `GET /v1/buckets/{id}/shares`: one of the caller's buckets' grants.
    pub async fn shares(
        &self,
        credentials: &Credentials,
        bucket_id: &str,
    ) -> Result<SharesResponse, ClientError> {
        self.get(credentials, &paths::bucket_shares(bucket_id)).await
    }

    /// `GET /v1/buckets/{id}/shares/check`: whether a share would reach its
    /// recipient under a name. Signed with a portal token; no password, so a
    /// client asks this before it asks for one.
    pub async fn check_share(
        &self,
        token: &Credentials,
        bucket_id: &str,
        query: &ShareCheckQuery,
    ) -> Result<ShareCheckResponse, ClientError> {
        let path = paths::bucket_shares_check(bucket_id, &query.to, query.name.as_deref());
        self.get(token, &path).await
    }

    /// `GET /v1/recipients?q=`: names a share could be made to.
    ///
    /// Suggestions only — nothing here decides who may be shared with, and an
    /// empty list is an ordinary answer, from a site that configured no
    /// directory search as much as from a query that matched nothing.
    pub async fn suggest(
        &self,
        token: &Credentials,
        query: &SuggestQuery,
    ) -> Result<SuggestResponse, ClientError> {
        self.get(token, &paths::recipients(query)).await
    }

    /// `POST /v1/buckets/{id}/shares`: share one of the caller's buckets, if the
    /// password is right. Like [`Self::create_key`].
    pub async fn share(
        &self,
        token: &Credentials,
        bucket_id: &str,
        share: &ShareRequest,
    ) -> Result<ShareResult, ClientError> {
        let path = paths::bucket_shares(bucket_id);
        let request = self.with_password(token, Method::POST, &path, share)?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `DELETE /v1/buckets/{id}/shares/{recipient}`: withdraw one grant. Signed
    /// with a portal token; no password — a withdrawal only narrows.
    pub async fn revoke_share(
        &self,
        token: &Credentials,
        bucket_id: &str,
        to: &Recipient,
    ) -> Result<RevokedShare, ClientError> {
        let path = paths::bucket_share(bucket_id, to);
        let request = self.signed(token, Method::DELETE, &path, Vec::new())?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `PUT /v1/aliases/{bucket_id}`: the caller's own name for a bucket shared
    /// with them. Signed with a portal token; no password.
    pub async fn set_alias(
        &self,
        token: &Credentials,
        bucket_id: &str,
        alias: &AliasRequest,
    ) -> Result<AliasResult, ClientError> {
        let request = self.signed_json(token, Method::PUT, &paths::alias(bucket_id), alias)?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `POST /v1/buckets/{id}/public`: publish one of the caller's buckets for
    /// anonymous read, if the password is right. Like [`Self::share`].
    pub async fn publish(
        &self,
        token: &Credentials,
        bucket_id: &str,
        publish: &PublishRequest,
    ) -> Result<PublicResult, ClientError> {
        let path = paths::bucket_public(bucket_id);
        let request = self.with_password(token, Method::POST, &path, publish)?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `PUT /v1/buckets/{id}/public`: change the suffix and/or the listing flag
    /// of a published bucket. Signed with a portal token; the password only
    /// for turning listing on (see [`PublicUpdateRequest`]), and with it the
    /// longer timeout its check needs.
    pub async fn update_public(
        &self,
        token: &Credentials,
        bucket_id: &str,
        update: &PublicUpdateRequest,
    ) -> Result<PublicResult, ClientError> {
        let path = paths::bucket_public(bucket_id);
        let request = if update.password.is_some() {
            self.with_password(token, Method::PUT, &path, update)?
        } else {
            self.signed_json(token, Method::PUT, &path, update)?
        };
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `POST /v1/buckets/{id}/public/rotate`: new random prefix; every URL under
    /// the old one stops resolving. Token only.
    pub async fn rotate_public(
        &self,
        token: &Credentials,
        bucket_id: &str,
    ) -> Result<PublicResult, ClientError> {
        let request = self.signed_json(
            token,
            Method::POST,
            &paths::bucket_public_rotate(bucket_id),
            &RotateRequest {},
        )?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `DELETE /v1/buckets/{id}/public`: unpublish. Token only — a withdrawal
    /// only narrows.
    pub async fn unpublish(
        &self,
        token: &Credentials,
        bucket_id: &str,
    ) -> Result<UnpublishedResult, ClientError> {
        let request =
            self.signed(token, Method::DELETE, &paths::bucket_public(bucket_id), Vec::new())?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `DELETE /v1/aliases/{bucket_id}`: drop it.
    pub async fn remove_alias(
        &self,
        token: &Credentials,
        bucket_id: &str,
    ) -> Result<AliasResult, ClientError> {
        let request = self.signed(token, Method::DELETE, &paths::alias(bucket_id), Vec::new())?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `POST /v1/auth/login`: a portal token, if the password is right.
    ///
    /// Unsigned: whoever logs in has no credential yet. Allowed
    /// [`LOGIN_TIMEOUT`].
    pub async fn login(&self, login: &LoginRequest) -> Result<LoginResponse, ClientError> {
        let (status, body) = self.send(self.login_request(login)?).await?;
        decode(status, &body)
    }

    /// `POST /v1/auth/login`, signed with `agent`'s own credential.
    ///
    /// The web UI backend relays a login on somebody else's behalf, and signs
    /// the relay with its service credential so the audit trail tells a portal
    /// login from a `s32p login` without resorting to source addresses (web UI
    /// design §4.1). The signature is descriptive only: it is the password
    /// that authorises, and [`Self::login`] — unsigned — is just as valid.
    pub async fn login_as(
        &self,
        login: &LoginRequest,
        agent: &Credentials,
    ) -> Result<LoginResponse, ClientError> {
        let request = self.with_password(agent, Method::POST, paths::LOGIN, login)?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `POST /v1/auth/logout`: end the portal token that signs the request.
    pub async fn logout(&self, token: &Credentials) -> Result<(), ClientError> {
        let request = self.signed(token, Method::POST, paths::LOGOUT, Vec::new())?;
        let (status, body) = self.send(request).await?;
        decode_no_content(status, &body)
    }

    /// `GET /v1/auth/confirmation`: whether the token's *recently confirmed*
    /// window is open, and until when.
    pub async fn confirmation(&self, token: &Credentials) -> Result<Confirmation, ClientError> {
        self.get(token, paths::CONFIRMATION).await
    }

    /// `DELETE /v1/auth/confirmation`: close the window now — the next change
    /// that needs the password asks for it again.
    pub async fn end_confirmation(&self, token: &Credentials) -> Result<Confirmation, ClientError> {
        let request = self.signed(token, Method::DELETE, paths::CONFIRMATION, Vec::new())?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `GET /v1/browse`: where the caller may look, and what is in the
    /// directory they asked for.
    ///
    /// One call answers both (web UI design §7.0): the roots are the page's
    /// picker and its breadcrumb, and a listing comes with them when the query
    /// named a directory. The absolute form of the query — *jump to path* — is
    /// resolved by the service, so no client repeats its prefix matching.
    pub async fn browse(
        &self,
        credentials: &Credentials,
        query: &BrowseQuery,
    ) -> Result<BrowseResponse, ClientError> {
        self.get(credentials, &paths::browse(query)).await
    }

    /// `GET /v1/credentials/self`: the caller's keys, never a secret.
    pub async fn keys(&self, credentials: &Credentials) -> Result<KeysResponse, ClientError> {
        self.get(credentials, paths::CREDENTIALS_SELF).await
    }

    /// `POST /v1/credentials`: a new key and its secret, if the password is
    /// right.
    ///
    /// Signed with a portal token. Allowed [`LOGIN_TIMEOUT`], as is every call
    /// carrying a password: it is checked as at login, after the same delay.
    pub async fn create_key(
        &self,
        token: &Credentials,
        create: &CreateKeyRequest,
    ) -> Result<IssuedKey, ClientError> {
        let request = self.with_password(token, Method::POST, paths::CREDENTIALS, create)?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `POST /v1/credentials/{access_key}/rotate`: a new secret for one of the
    /// caller's keys. Like [`Self::create_key`].
    pub async fn rotate_key(
        &self,
        token: &Credentials,
        access_key: &str,
        password: &PasswordRequest,
    ) -> Result<IssuedKey, ClientError> {
        let path = paths::credential_rotate(access_key);
        let request = self.with_password(token, Method::POST, &path, password)?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    /// `DELETE /v1/credentials/{access_key}`: one of the caller's keys gone.
    /// Signed with a portal token, no password: it only takes reach away.
    pub async fn delete_key(
        &self,
        token: &Credentials,
        access_key: &str,
    ) -> Result<(), ClientError> {
        let path = paths::credential(access_key);
        let request = self.signed(token, Method::DELETE, &path, Vec::new())?;
        let (status, body) = self.send(request).await?;
        decode_no_content(status, &body)
    }

    /// `PUT /v1/credentials/{access_key}/scope`: one of the caller's keys
    /// confined to some of their buckets, or given all of them back. Signed with
    /// a portal token; the password only for a widening (see [`ScopeRequest`]),
    /// and with it the longer timeout its check needs.
    pub async fn set_key_scope(
        &self,
        token: &Credentials,
        access_key: &str,
        scope: &ScopeRequest,
    ) -> Result<KeyView, ClientError> {
        let path = paths::credential_scope(access_key);
        let request = if scope.password.is_some() {
            self.with_password(token, Method::PUT, &path, scope)?
        } else {
            self.signed_json(token, Method::PUT, &path, scope)?
        };
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        credentials: &Credentials,
        path: &str,
    ) -> Result<T, ClientError> {
        let request = self.signed(credentials, Method::GET, path, Vec::new())?;
        let (status, body) = self.send(request).await?;
        decode(status, &body)
    }

    async fn send(&self, request: reqwest::Request) -> Result<(StatusCode, Vec<u8>), ClientError> {
        let response = self.http.execute(request).await.map_err(ClientError::Transport)?;
        let status = response.status();
        let body = response.bytes().await.map_err(ClientError::Transport)?;
        Ok((status, body.to_vec()))
    }

    /// The login request: JSON, unsigned, with the longer timeout.
    fn login_request(&self, login: &LoginRequest) -> Result<reqwest::Request, ClientError> {
        // Neither error can carry the password: serialising two strings does not
        // fail, and the builder's errors are about the URI and headers.
        let body = serde_json::to_vec(login)
            .map_err(|e| ClientError::InvalidConfig(format!("login request: {e}")))?;
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{}", self.base, paths::LOGIN))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(body)
            .map_err(|e| ClientError::InvalidConfig(format!("login request: {e}")))?;
        let mut request = reqwest::Request::try_from(request).map_err(ClientError::Transport)?;
        *request.timeout_mut() = Some(LOGIN_TIMEOUT);
        Ok(request)
    }

    /// [`Self::signed_json`] for a request carrying a password, with the longer
    /// timeout its check needs.
    fn with_password<T: Serialize>(
        &self,
        token: &Credentials,
        method: Method,
        path: &str,
        request: &T,
    ) -> Result<reqwest::Request, ClientError> {
        let mut request = self.signed_json(token, method, path, request)?;
        *request.timeout_mut() = Some(LOGIN_TIMEOUT);
        Ok(request)
    }

    /// A JSON request for `path`, signed now with `credentials`.
    fn signed_json<T: Serialize>(
        &self,
        credentials: &Credentials,
        method: Method,
        path: &str,
        request: &T,
    ) -> Result<reqwest::Request, ClientError> {
        // The error cannot carry a password: serialising strings does not fail.
        let body = serde_json::to_vec(request)
            .map_err(|e| ClientError::InvalidConfig(format!("request for {path}: {e}")))?;
        let mut request = self.signed(credentials, method, path, body)?;
        // Not a signed header, so it may follow the signature.
        request
            .headers_mut()
            .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(request)
    }

    /// A request for `path`, signed now with `credentials`.
    fn signed(
        &self,
        credentials: &Credentials,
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
            &credentials.access_key,
            &credentials.secret_key,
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
///
/// One service has one spelling: the host in lower case, and no port when it is
/// 443 — the name `admind` compares a request's address with, spelled once. So
/// two spellings of one service are equal, and a login kept under one is used
/// under the other. A hostname and an address it resolves to stay apart: only
/// what names the same service by definition is merged.
pub fn admin_base_url(configured: &str) -> Result<String, ClientError> {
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
    // `port_u16()` is `None` for an empty port or one past 16 bits, as for none.
    // Whatever follows the host is a port, since user info is refused above.
    if authority.as_str().len() > authority.host().len() && authority.port_u16().is_none() {
        return Err(invalid("has a port that is not a port"));
    }
    let host = authority.host().to_ascii_lowercase();
    Ok(match authority.port_u16() {
        None | Some(443) => format!("https://{host}"),
        Some(port) => format!("https://{host}:{port}"),
    })
}

/// The response a call asked for, or the error the answer carries.
fn decode<T: DeserializeOwned>(status: StatusCode, body: &[u8]) -> Result<T, ClientError> {
    if status.is_success() {
        return serde_json::from_slice(body).map_err(|e| ClientError::UnexpectedResponse {
            status,
            reason: format!("the body is not the contract's response: {e}"),
        });
    }
    Err(refusal(status, body))
}

/// `204 No Content`, or the error the answer carries.
fn decode_no_content(status: StatusCode, body: &[u8]) -> Result<(), ClientError> {
    match status {
        StatusCode::NO_CONTENT => Ok(()),
        status if status.is_success() => Err(ClientError::UnexpectedResponse {
            status,
            reason: "expected no content".to_string(),
        }),
        status => Err(refusal(status, body)),
    }
}

/// The error an unsuccessful answer carries: the contract's code when its status
/// agrees, and otherwise the drift.
fn refusal(status: StatusCode, body: &[u8]) -> ClientError {
    match serde_json::from_slice::<ApiError>(body) {
        Ok(error) if error.http_status() == status => ClientError::Api(error),
        Ok(error) => ClientError::UnexpectedResponse {
            status,
            reason: format!(
                "code {} arrived with this status, but the contract maps it to {}",
                error.error,
                error.http_status()
            ),
        },
        Err(_) => ClientError::UnexpectedResponse {
            status,
            reason: "the body is not the contract's error".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    #[test]
    fn the_admin_url_is_https_and_an_authority_alone() {
        assert_eq!(
            admin_base_url("https://admind.example:8443").unwrap(),
            "https://admind.example:8443"
        );
        assert_eq!(admin_base_url("https://admind.example/").unwrap(), "https://admind.example");
        for refused in [
            "http://admind.example",
            "admind.example:8443",
            "https://admind.example/api",
            "https://admind.example/?x=1",
            "https://alice:pw@admind.example",
            "https://admind.example:",
            "https://admind.example:65536",
            "not a url",
        ] {
            assert!(
                matches!(admin_base_url(refused), Err(ClientError::InvalidConfig(_))),
                "{refused}"
            );
        }
    }

    #[test]
    fn one_service_has_one_spelling() {
        for (spelled, canonical) in [
            ("https://ADMIND.Example:8443/", "https://admind.example:8443"),
            ("https://admind.example:443", "https://admind.example"),
            ("https://admind.example:0443", "https://admind.example"),
            ("https://[2001:DB8::1]:8443", "https://[2001:db8::1]:8443"),
            ("https://127.0.0.1:8443", "https://127.0.0.1:8443"),
        ] {
            assert_eq!(admin_base_url(spelled).unwrap(), canonical, "{spelled}");
        }
        assert_ne!(
            admin_base_url("https://admind.example").unwrap(),
            admin_base_url("https://admind.example.").unwrap(),
            "a trailing dot changes how the name resolves, and which certificate matches"
        );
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
    fn an_error_names_its_cause_once() {
        let error = ClientError::Api(ApiError::new(ErrorCode::NotFound));
        assert!(!error.to_string().contains("not_found"), "{error}");
        let cause = std::error::Error::source(&error).map(|e| e.to_string());
        assert_eq!(cause.as_deref(), Some("not_found"));
    }

    #[test]
    fn a_ca_bundle_without_a_certificate_is_refused() {
        let built =
            Client::new("https://admind.example", Trust::OnlyCa(b"not a certificate".to_vec()));
        assert!(matches!(built, Err(ClientError::InvalidConfig(_))));
    }

    #[test]
    fn a_login_is_unsigned_json_with_the_longer_timeout() {
        let client = Client::new("https://admind.example:8443", Trust::SystemRoots).unwrap();
        let login = LoginRequest { username: "alice".into(), password: "pw".into() };
        let request = client.login_request(&login).unwrap();

        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.url().as_str(), "https://admind.example:8443/v1/auth/login");
        assert!(
            request.headers().get("authorization").is_none(),
            "whoever logs in has nothing to sign with"
        );
        assert_eq!(request.headers()["content-type"], "application/json");
        assert_eq!(request.timeout(), Some(&LOGIN_TIMEOUT));
        let sent = request.body().and_then(|b| b.as_bytes()).expect("a buffered body");
        assert_eq!(serde_json::from_slice::<LoginRequest>(sent).unwrap(), login);
    }

    #[test]
    fn logout_answers_no_content_or_a_code() {
        assert!(decode_no_content(StatusCode::NO_CONTENT, b"").is_ok());
        assert!(matches!(
            decode_no_content(StatusCode::OK, b"{}"),
            Err(ClientError::UnexpectedResponse { .. })
        ));
        let gone =
            decode_no_content(StatusCode::UNAUTHORIZED, br#"{"error":"invalid_credentials"}"#);
        assert!(
            matches!(
                gone,
                Err(ClientError::Api(ApiError { error: ErrorCode::InvalidCredentials, .. }))
            ),
            "{gone:?}"
        );
    }

    #[test]
    fn a_key_change_is_signed_json_and_one_with_a_password_waits_as_long_as_a_login() {
        let client = Client::new("https://admind.example", Trust::SystemRoots).unwrap();
        let token = Credentials::new("ASIATOKEN", "token-secret");
        let sent = |request: &reqwest::Request| {
            request.body().and_then(|b| b.as_bytes()).expect("a buffered body").to_vec()
        };

        let password = PasswordRequest { password: "pw".into() };
        let rotate = client
            .with_password(&token, Method::POST, &paths::credential_rotate("alice-ci"), &password)
            .unwrap();
        assert_eq!(rotate.method(), Method::POST);
        assert_eq!(rotate.url().as_str(), "https://admind.example/v1/credentials/alice-ci/rotate");
        let authorization = rotate.headers()["authorization"].to_str().unwrap();
        assert!(authorization.contains("Credential=ASIATOKEN/"), "{authorization}");
        assert_eq!(rotate.headers()["content-type"], "application/json");
        assert_eq!(rotate.timeout(), Some(&LOGIN_TIMEOUT));
        assert_eq!(serde_json::from_slice::<PasswordRequest>(&sent(&rotate)).unwrap(), password);

        let unscope = ScopeRequest { bucket_ids: None, password: None };
        let path = paths::credential_scope("alice-ci");
        let scope = client.signed_json(&token, Method::PUT, &path, &unscope).unwrap();
        assert_eq!(scope.method(), Method::PUT);
        assert_eq!(scope.headers()["content-type"], "application/json");
        assert_eq!(scope.timeout(), None, "no password: the client's own 30 seconds");
        assert_eq!(sent(&scope), br#"{"bucket_ids":null}"#, "unscoping says so");
    }

    #[test]
    fn a_login_response_signs_as_its_token() {
        let token = LoginResponse {
            access_key:            "ASIATOKEN".into(),
            secret_key:            "token-secret".into(),
            username:              "alice".into(),
            idle_timeout_secs:     3600,
            expires_at_epoch_secs: 1,
        };
        let client = Client::new("https://admind.example", Trust::SystemRoots).unwrap();
        let request = client
            .signed(&Credentials::from(&token), Method::POST, paths::LOGOUT, Vec::new())
            .unwrap();
        let authorization = request.headers()["authorization"].to_str().unwrap();
        assert!(authorization.contains("Credential=ASIATOKEN/"), "{authorization}");
    }

    #[test]
    fn a_request_goes_to_the_configured_host_signed_for_it() {
        let client = Client::new("https://admind.example:8443", Trust::SystemRoots).unwrap();
        let alice = Credentials::new("ALICEKEY", "alice-secret");
        let request = client.signed(&alice, Method::GET, paths::BUCKETS, Vec::new()).unwrap();
        assert_eq!(request.url().as_str(), "https://admind.example:8443/v1/buckets");
        assert_eq!(request.headers()["host"], "admind.example:8443");
        let authorization = request.headers()["authorization"].to_str().unwrap();
        assert!(authorization.contains("Credential=ALICEKEY/"), "{authorization}");
    }
}
