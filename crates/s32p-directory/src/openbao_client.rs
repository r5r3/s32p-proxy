use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use reqwest::{Method, StatusCode};
use s32p_support::utils::trim_slashes;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::sync::Mutex;

/// Hardened `reqwest::Client` for OpenBao/Vault.
///
/// Sets:
/// - `min_tls_version(TLS 1.2)` — explicit floor (rustls already drops <1.2,
///   but explicit is documentation-in-code so a dep bump can't weaken it).
/// - `connect_timeout = 5s`, request `timeout = 10s` — bounds the DoS surface
///   where a wedged Vault would otherwise freeze every cache-miss request.
pub fn build_openbao_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .context("build OpenBao HTTP client")
}

/// Result of a check-and-set write: losing the race is an outcome, not an
/// error. See [`OpenBaoClient::kv2_write_cas`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasOutcome {
    Written,
    Conflict,
}

/// What the directory knows about a stored document besides its contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvMeta {
    /// KV v2 version of the value that was read, for a later compare-and-set
    /// update ([`OpenBaoClient::kv2_write_cas`]).
    pub version:    u64,
    /// When this version was written, in unix seconds, as reported by the
    /// *directory's* clock. `None` if it reported no time, or one this build
    /// could not parse.
    ///
    /// The directory's clock is the point. Two processes deciding whether a
    /// document is recent enough to leave alone have no shared clock of their
    /// own, and a name claim is written once and never updated, so this is
    /// exactly when the claim was made.
    pub created_at: Option<i64>,
}

#[derive(Clone, Debug)]
pub enum OpenBaoAuth {
    Token(String),
    AppRole { mount: String, role_id: String, secret_id: String },
}

#[derive(Clone)]
pub struct OpenBaoClient {
    address: String, // base, no trailing slash
    auth:    OpenBaoAuth,
    http:    reqwest::Client,
    state:   Arc<Mutex<TokenState>>,
}

#[derive(Debug)]
struct TokenState {
    token:      Option<String>,
    expires_at: Option<Instant>,
}

impl OpenBaoClient {
    /// Callers should build `http` via [`build_openbao_http_client`] so the
    /// TLS floor, timeouts, and optional CA pin are applied consistently.
    pub fn new_token(
        address: impl Into<String>,
        token: impl Into<String>,
        http: reqwest::Client,
    ) -> Self {
        let token = token.into();
        Self {
            address: address.into().trim_end_matches('/').to_string(),
            auth: OpenBaoAuth::Token(token.clone()),
            http,
            state: Arc::new(Mutex::new(TokenState { token: Some(token), expires_at: None })),
        }
    }

    /// Callers should build `http` via [`build_openbao_http_client`].
    pub fn new_approle(
        address: impl Into<String>,
        approle_mount: impl Into<String>,
        role_id: impl Into<String>,
        secret_id: impl Into<String>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            address: address.into().trim_end_matches('/').to_string(),
            auth: OpenBaoAuth::AppRole {
                mount:     trim_slashes(&approle_mount.into()),
                role_id:   role_id.into(),
                secret_id: secret_id.into(),
            },
            http,
            state: Arc::new(Mutex::new(TokenState { token: None, expires_at: None })),
        }
    }

    fn url(&self, api_path: &str) -> String {
        format!("{}/v1/{}", self.address, api_path.trim_start_matches('/'))
    }

    async fn approle_login(
        &self,
        mount: &str,
        role_id: &str,
        secret_id: &str,
    ) -> Result<(String, u64)> {
        #[derive(Debug, Serialize)]
        struct Req<'a> {
            role_id:   &'a str,
            secret_id: &'a str,
        }

        #[derive(Debug, Deserialize)]
        struct Resp {
            auth: Option<Auth>,
        }

        #[derive(Debug, Deserialize)]
        struct Auth {
            client_token:   String,
            lease_duration: u64,
        }

        let api_path = format!("auth/{}/login", trim_slashes(mount));

        let resp = self
            .http
            .post(self.url(&api_path))
            .json(&Req { role_id, secret_id })
            .send()
            .await
            .context("openbao approle login send")?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("openbao approle login failed: {status} {body}"));
        }

        let r: Resp = resp.json().await.context("openbao approle login json parse")?;
        let a = r
            .auth
            .ok_or_else(|| anyhow!("openbao approle login: missing auth in response"))?;

        Ok((a.client_token, a.lease_duration))
    }

    async fn ensure_token(&self) -> Result<String> {
        // Token auth is static
        if let OpenBaoAuth::Token(t) = &self.auth {
            return Ok(t.clone());
        }

        // AppRole: cached token, refreshed near expiry
        let mut st = self.state.lock().await;

        let needs_login = match (&st.token, &st.expires_at) {
            (Some(_), Some(exp)) => Instant::now() + Duration::from_secs(30) >= *exp,
            _ => true,
        };

        if !needs_login {
            return Ok(st.token.clone().unwrap());
        }

        let (mount, role_id, secret_id) = match &self.auth {
            OpenBaoAuth::AppRole { mount, role_id, secret_id } => {
                (mount.as_str(), role_id.as_str(), secret_id.as_str())
            }
            OpenBaoAuth::Token(_) => unreachable!(),
        };

        let (token, ttl) = self.approle_login(mount, role_id, secret_id).await?;
        st.token = Some(token.clone());
        st.expires_at = Some(Instant::now() + Duration::from_secs(ttl));
        Ok(token)
    }

    async fn request(&self, method: Method, api_path: &str) -> Result<reqwest::RequestBuilder> {
        let token = self.ensure_token().await?;
        Ok(self.http.request(method, self.url(api_path)).header("X-Vault-Token", token))
    }

    async fn send_ok(&self, rb: reqwest::RequestBuilder, ctx: &str) -> Result<reqwest::Response> {
        let resp = rb.send().await.with_context(|| format!("{ctx}: send"))?;
        let status = resp.status();
        if status.is_success() {
            Ok(resp)
        } else {
            let body = resp.text().await.unwrap_or_default();
            Err(anyhow!("{ctx}: {status} {body}"))
        }
    }

    /* ----------------------------- KV v2 ----------------------------- */

    /// The API path of a KV v2 document or listing, refusing a `rel_path` that
    /// would address something other than what it names.
    ///
    /// The path is spliced into a URL. `?` starts a query string, and KV v2
    /// reads honour `?version=N` — so `users/KEY?version=1` reads a superseded
    /// document, a rotated-away secret included. `#` cuts the path short, `\` is
    /// a separator to the URL parser, a control character is stripped by it, and
    /// `.`/`..` segments (also spelled `%2e`) are resolved before OpenBao sees
    /// the path. Callers validate their segments first (`validate_access_key`
    /// and friends); this is the check every KV request passes regardless, so a
    /// caller that forgot gets an error rather than a different document.
    fn kv_api_path(kv_mount: &str, kind: &str, rel_path: &str) -> Result<String> {
        let m = trim_slashes(kv_mount);
        let p = rel_path.trim().trim_start_matches('/');
        let plain = !p.contains(['?', '#', '%', '\\'])
            && !p.chars().any(char::is_control)
            && p.split('/').all(|seg| seg != "." && seg != "..");
        if !plain {
            return Err(anyhow!("refusing KV path {p:?}: it would address a different document"));
        }
        Ok(format!("{m}/{kind}/{p}"))
    }

    pub async fn kv2_read_opt<T>(&self, kv_mount: &str, rel_path: &str) -> Result<Option<T>>
    where
        T: DeserializeOwned + Send,
    {
        #[derive(Debug, Deserialize)]
        struct Resp<T> {
            data: Option<Data<T>>,
        }
        #[derive(Debug, Deserialize)]
        struct Data<T> {
            data: T,
        }

        let api_path = Self::kv_api_path(kv_mount, "data", rel_path)?;
        let resp = self
            .request(Method::GET, &api_path)
            .await?
            .send()
            .await
            .context("kv2 read send")?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("kv2 read failed: {status} {body}"));
        }

        let r: Resp<T> = resp.json().await.context("kv2 read json parse")?;
        Ok(r.data.map(|d| d.data))
    }

    pub async fn kv2_write<T>(&self, kv_mount: &str, rel_path: &str, doc: &T) -> Result<()>
    where
        T: Serialize,
    {
        let api_path = Self::kv_api_path(kv_mount, "data", rel_path)?;
        let data = serde_json::to_value(doc).context("kv2 write serialize doc")?;

        self.send_ok(
            self.request(Method::POST, &api_path).await?.json(&json!({ "data": data })),
            "kv2 write",
        )
        .await?;
        Ok(())
    }

    /// Write only if the stored version is exactly `cas`.
    ///
    /// `cas = 0` means **"must not exist"**, which is how a claim on a
    /// contested name is made: two concurrent writers both send `cas = 0`, the
    /// directory serialises them, and exactly one gets [`CasOutcome::Written`].
    /// A non-zero `cas` is the version the caller last read, so an update
    /// cannot silently clobber a change it did not see.
    ///
    /// A losing race is [`CasOutcome::Conflict`], not an `Err`: it is an
    /// expected outcome that the caller has to handle (re-read, or report the
    /// name as taken), and making it an error would push every caller into
    /// string-matching the body. Genuine failures — auth, transport, a mount
    /// that is not KV v2 — stay errors.
    pub async fn kv2_write_cas<T>(
        &self,
        kv_mount: &str,
        rel_path: &str,
        doc: &T,
        cas: u64,
    ) -> Result<CasOutcome>
    where
        T: Serialize,
    {
        let api_path = Self::kv_api_path(kv_mount, "data", rel_path)?;
        let data = serde_json::to_value(doc).context("kv2 cas write serialize doc")?;

        let resp = self
            .request(Method::POST, &api_path)
            .await?
            .json(&json!({ "options": { "cas": cas }, "data": data }))
            .send()
            .await
            .context("kv2 cas write send")?;

        if resp.status().is_success() {
            return Ok(CasOutcome::Written);
        }

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        // Vault and OpenBao both answer 400 with this phrase when the version
        // does not match. Matched on the phrase rather than the status alone
        // because a 400 also covers malformed requests, which are bugs and must
        // not be reported to the caller as a lost race.
        if status == StatusCode::BAD_REQUEST
            && body.to_ascii_lowercase().contains("check-and-set parameter did not match")
        {
            return Ok(CasOutcome::Conflict);
        }

        Err(anyhow!("kv2 cas write failed: {status} {body}"))
    }

    /// Read a document together with its [`KvMeta`], or `None` if it does not
    /// exist.
    ///
    /// One request returns both, so a caller that needs the age or the version
    /// of what it just read pays no extra round trip for it.
    pub async fn kv2_read_with_meta<T>(
        &self,
        kv_mount: &str,
        rel_path: &str,
    ) -> Result<Option<(T, KvMeta)>>
    where
        T: DeserializeOwned + Send,
    {
        #[derive(Debug, Deserialize)]
        struct Resp<T> {
            data: Option<Data<T>>,
        }
        #[derive(Debug, Deserialize)]
        struct Data<T> {
            data:     T,
            metadata: Option<Metadata>,
        }
        #[derive(Debug, Deserialize)]
        struct Metadata {
            version:      Option<u64>,
            created_time: Option<String>,
        }

        let api_path = Self::kv_api_path(kv_mount, "data", rel_path)?;

        let resp = self
            .request(Method::GET, &api_path)
            .await?
            .send()
            .await
            .context("kv2 read-with-meta send")?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("kv2 read-with-meta failed: {status} {body}"));
        }

        let r: Resp<T> = resp.json().await.context("kv2 read-with-meta json parse")?;
        Ok(r.data.map(|d| {
            let (version, created_at) = match d.metadata {
                Some(m) => {
                    (m.version.unwrap_or(0), m.created_time.as_deref().and_then(parse_rfc3339))
                }
                None => (0, None),
            };
            (d.data, KvMeta { version, created_at })
        }))
    }

    pub async fn kv2_delete_metadata(&self, kv_mount: &str, rel_path: &str) -> Result<()> {
        let api_path = Self::kv_api_path(kv_mount, "metadata", rel_path)?;

        let resp = self
            .request(Method::DELETE, &api_path)
            .await?
            .send()
            .await
            .context("kv2 delete metadata send")?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("kv2 delete metadata failed: {status} {body}"));
        }
        Ok(())
    }

    /// The newest version written at `rel_path`, deleted or not: `0` if nothing
    /// was ever written there, or its metadata was removed.
    ///
    /// What a check-and-set write to a path whose newest version is deleted has
    /// to name: `0` is refused there for as long as the metadata lives.
    pub async fn kv2_current_version(&self, kv_mount: &str, rel_path: &str) -> Result<u64> {
        #[derive(Debug, Deserialize)]
        struct Resp {
            data: Option<Data>,
        }
        #[derive(Debug, Deserialize)]
        struct Data {
            current_version: Option<u64>,
        }

        let api_path = Self::kv_api_path(kv_mount, "metadata", rel_path)?;
        let resp = self
            .request(Method::GET, &api_path)
            .await?
            .send()
            .await
            .context("kv2 read metadata send")?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(0);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("kv2 read metadata failed: {status} {body}"));
        }
        let r: Resp = resp.json().await.context("kv2 read metadata json parse")?;
        Ok(r.data.and_then(|d| d.current_version).unwrap_or(0))
    }

    /// Delete the newest version at `rel_path`, keeping the path's metadata and
    /// with it the count of versions: the next write there is a later version
    /// than every one before it, never version 1 again.
    pub async fn kv2_delete_latest(&self, kv_mount: &str, rel_path: &str) -> Result<()> {
        let api_path = Self::kv_api_path(kv_mount, "data", rel_path)?;

        let resp = self
            .request(Method::DELETE, &api_path)
            .await?
            .send()
            .await
            .context("kv2 delete send")?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("kv2 delete failed: {status} {body}"));
        }
        Ok(())
    }

    pub async fn kv2_list_opt(
        &self,
        kv_mount: &str,
        rel_path: &str,
    ) -> Result<Option<Vec<String>>> {
        #[derive(Debug, Deserialize)]
        struct Resp {
            data: Option<Data>,
        }
        #[derive(Debug, Deserialize)]
        struct Data {
            keys: Vec<String>,
        }

        let api_path = Self::kv_api_path(kv_mount, "metadata", rel_path)?;

        let list_method = Method::from_bytes(b"LIST").context("construct LIST method")?;
        let resp = self
            .request(list_method, &api_path)
            .await?
            .send()
            .await
            .context("kv2 list send")?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("kv2 list failed: {status} {body}"));
        }

        let r: Resp = resp.json().await.context("kv2 list json parse")?;
        Ok(Some(r.data.map(|d| d.keys).unwrap_or_default()))
    }

    /* ----------------------------- Setup helpers (admin-only usage) ----------------------------- */

    /// Idempotently mount KV v2 at `kv_mount/`.
    ///
    /// - missing → mount it (`type=kv`, `options.version=2`)
    /// - already mounted as KV v2 → no-op
    /// - mounted as something else → hard error (refuse to overwrite)
    pub async fn ensure_kv_v2_mount(&self, kv_mount: &str) -> Result<()> {
        let m = trim_slashes(kv_mount);
        if m.is_empty() {
            return Err(anyhow!("ensure_kv_v2_mount: empty mount path"));
        }

        if let Some((ty, ver)) = self.read_mount_info(&m).await? {
            return verify_kv_v2(&m, &ty, &ver);
        }

        let api_path = format!("sys/mounts/{m}");
        let resp = self
            .request(Method::POST, &api_path)
            .await?
            .json(&json!({
                "type": "kv",
                "options": { "version": "2" },
                "description": "s32p directory backend (KV v2)"
            }))
            .send()
            .await
            .context("mount kv-v2 send")?;

        if resp.status().is_success() {
            return Ok(());
        }

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        // Race: another client mounted between our list and create. Re-verify.
        if status == StatusCode::BAD_REQUEST
            && body.to_ascii_lowercase().contains("path is already in use")
        {
            if let Some((ty, ver)) = self.read_mount_info(&m).await? {
                return verify_kv_v2(&m, &ty, &ver);
            }
        }

        Err(anyhow!("mount kv-v2 at '{m}/' failed: {status} {body}"))
    }

    /// Look up a single mount by path. Returns `(type, options.version)`
    /// if the mount exists, or `None` otherwise. Handles both the modern
    /// (`{"data": {...}}`) and legacy (mount table at top level) shapes.
    async fn read_mount_info(&self, kv_mount: &str) -> Result<Option<(String, String)>> {
        let want = format!("{}/", trim_slashes(kv_mount));

        let resp = self
            .send_ok(self.request(Method::GET, "sys/mounts").await?, "list mounts")
            .await?;
        let v: Value = resp.json().await.context("list mounts json parse")?;

        let table = v.get("data").unwrap_or(&v);
        let Some(entry) = table.get(&want) else {
            return Ok(None);
        };

        let ty = entry.get("type").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let ver = entry
            .get("options")
            .and_then(|o| o.get("version"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();

        Ok(Some((ty, ver)))
    }

    pub async fn enable_auth_approle(&self, approle_mount: &str) -> Result<()> {
        let m = trim_slashes(approle_mount);
        let api_path = format!("sys/auth/{m}");

        let resp = self
            .request(Method::POST, &api_path)
            .await?
            .json(&json!({ "type": "approle" }))
            .send()
            .await
            .context("enable approle auth send")?;

        if resp.status().is_success() {
            return Ok(());
        }

        // treat "already enabled" as OK
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status == StatusCode::BAD_REQUEST
            && body.to_ascii_lowercase().contains("path is already in use")
        {
            return Ok(());
        }

        Err(anyhow!("enable approle auth failed: {status} {body}"))
    }

    pub async fn set_acl_policy(&self, policy_name: &str, policy_hcl: &str) -> Result<()> {
        let name = trim_slashes(policy_name);
        let api_path = format!("sys/policies/acl/{name}");

        self.send_ok(
            self.request(Method::PUT, &api_path)
                .await?
                .json(&json!({ "policy": policy_hcl })),
            "set policy",
        )
        .await?;
        Ok(())
    }

    pub async fn set_approle_role(
        &self,
        approle_mount: &str,
        role_name: &str,
        token_policies: &[String],
    ) -> Result<()> {
        let m = trim_slashes(approle_mount);
        let r = trim_slashes(role_name);
        let api_path = format!("auth/{m}/role/{r}");

        self.send_ok(
            self.request(Method::POST, &api_path).await?.json(&json!({
                "token_policies": token_policies,
                "token_no_default_policy": true
            })),
            "set approle role",
        )
        .await?;
        Ok(())
    }

    pub async fn read_approle_role_id(
        &self,
        approle_mount: &str,
        role_name: &str,
    ) -> Result<String> {
        #[derive(Debug, Deserialize)]
        struct Resp {
            data: Option<Data>,
        }
        #[derive(Debug, Deserialize)]
        struct Data {
            role_id: String,
        }

        let m = trim_slashes(approle_mount);
        let r = trim_slashes(role_name);
        let api_path = format!("auth/{m}/role/{r}/role-id");

        let resp = self
            .send_ok(self.request(Method::GET, &api_path).await?, "read role-id")
            .await?;
        let r: Resp = resp.json().await.context("read role-id json parse")?;

        Ok(r.data.ok_or_else(|| anyhow!("read role-id: missing data"))?.role_id)
    }

    pub async fn generate_approle_secret_id(
        &self,
        approle_mount: &str,
        role_name: &str,
    ) -> Result<String> {
        self.generate_approle_secret_id_with(approle_mount, role_name, &BTreeMap::new(), &[])
            .await
    }

    /// A new secret id carrying `metadata` (shown by every lookup, so it can
    /// say which host holds it) and bound to `cidrs`: a login with it, and the
    /// token that login returns, are accepted from those addresses only
    /// (`cidr_list`, `token_bound_cidrs`). OpenBao requires them to lie within
    /// the role's own binding. Empty: neither is set.
    pub async fn generate_approle_secret_id_with(
        &self,
        approle_mount: &str,
        role_name: &str,
        metadata: &BTreeMap<String, String>,
        cidrs: &[String],
    ) -> Result<String> {
        #[derive(Debug, Deserialize)]
        struct Resp {
            data: Option<Data>,
        }
        #[derive(Debug, Deserialize)]
        struct Data {
            secret_id: String,
        }

        let m = trim_slashes(approle_mount);
        let r = trim_slashes(role_name);
        let api_path = format!("auth/{m}/role/{r}/secret-id");

        let mut body = serde_json::Map::new();
        if !metadata.is_empty() {
            // OpenBao takes the metadata as a JSON-encoded string.
            body.insert("metadata".into(), Value::String(serde_json::to_string(metadata)?));
        }
        if !cidrs.is_empty() {
            body.insert("cidr_list".into(), json!(cidrs));
            body.insert("token_bound_cidrs".into(), json!(cidrs));
        }
        let resp = self
            .send_ok(
                self.request(Method::POST, &api_path).await?.json(&Value::Object(body)),
                "generate secret-id",
            )
            .await?;
        let r: Resp = resp.json().await.context("generate secret-id json parse")?;

        Ok(r.data.ok_or_else(|| anyhow!("generate secret-id: missing data"))?.secret_id)
    }

    /// Bind a role to source addresses: `secret_id_bound_cidrs` (where a login
    /// may come from) and `token_bound_cidrs` (where its token may be used
    /// from), both set to `cidrs`. Only these two fields are written; the
    /// role's policies stay as they are.
    ///
    /// The binding is the **role's**, and OpenBao checks it on every login, so
    /// it covers secret ids issued before it was set just as much as new ones.
    pub async fn set_approle_role_cidrs(
        &self,
        approle_mount: &str,
        role_name: &str,
        cidrs: &[String],
    ) -> Result<()> {
        let m = trim_slashes(approle_mount);
        let r = trim_slashes(role_name);
        let api_path = format!("auth/{m}/role/{r}");

        self.send_ok(
            self.request(Method::POST, &api_path).await?.json(&json!({
                "secret_id_bound_cidrs": cidrs,
                "token_bound_cidrs": cidrs,
            })),
            "bind approle role",
        )
        .await?;
        Ok(())
    }

    /// The accessors of a role's secret ids. Empty when it has none. A role
    /// that does not exist is an error, never an empty list: "nothing to
    /// remove" must not be what a misspelt role name looks like.
    pub async fn list_approle_secret_id_accessors(
        &self,
        approle_mount: &str,
        role_name: &str,
    ) -> Result<Vec<String>> {
        #[derive(Debug, Deserialize)]
        struct Resp {
            data: Option<Data>,
        }
        #[derive(Debug, Deserialize)]
        struct Data {
            keys: Vec<String>,
        }

        let m = trim_slashes(approle_mount);
        let r = trim_slashes(role_name);
        let api_path = format!("auth/{m}/role/{r}/secret-id");

        let list_method = Method::from_bytes(b"LIST").context("construct LIST method")?;
        let resp = self
            .request(list_method, &api_path)
            .await?
            .send()
            .await
            .context("list secret-ids send")?;

        // 404: the role exists and holds no secret id. (A missing role is a
        // 400, "role ... does not exist", and stays an error below.)
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("list secret-ids of role {r}: {status} {body}"));
        }
        let r: Resp = resp.json().await.context("list secret-ids json parse")?;
        Ok(r.data.map(|d| d.keys).unwrap_or_default())
    }

    /// What OpenBao holds about one secret id, by its accessor. `None` when
    /// the role has no secret id with that accessor.
    pub async fn lookup_approle_secret_id_accessor(
        &self,
        approle_mount: &str,
        role_name: &str,
        accessor: &str,
    ) -> Result<Option<SecretIdInfo>> {
        let m = trim_slashes(approle_mount);
        let r = trim_slashes(role_name);
        let api_path = format!("auth/{m}/role/{r}/secret-id-accessor/lookup");
        let resp = self
            .request(Method::POST, &api_path)
            .await?
            .json(&json!({ "secret_id_accessor": accessor }))
            .send()
            .await
            .context("lookup secret-id accessor send")?;
        Self::secret_id_info(resp, "lookup secret-id accessor").await
    }

    /// The same, by the secret id itself: how a secret id in a file is matched
    /// to an accessor. `None` when the role has no such secret id.
    pub async fn lookup_approle_secret_id(
        &self,
        approle_mount: &str,
        role_name: &str,
        secret_id: &str,
    ) -> Result<Option<SecretIdInfo>> {
        let m = trim_slashes(approle_mount);
        let r = trim_slashes(role_name);
        let api_path = format!("auth/{m}/role/{r}/secret-id/lookup");
        let resp = self
            .request(Method::POST, &api_path)
            .await?
            .json(&json!({ "secret_id": secret_id }))
            .send()
            .await
            .context("lookup secret-id send")?;
        Self::secret_id_info(resp, "lookup secret-id").await
    }

    async fn secret_id_info(resp: reqwest::Response, ctx: &str) -> Result<Option<SecretIdInfo>> {
        #[derive(Debug, Deserialize)]
        struct Resp {
            data: Option<Data>,
        }
        #[derive(Debug, Deserialize)]
        struct Data {
            secret_id_accessor: String,
            #[serde(default)]
            creation_time:      Option<String>,
            #[serde(default)]
            last_updated_time:  Option<String>,
            #[serde(default)]
            expiration_time:    Option<String>,
            #[serde(default)]
            secret_id_num_uses: i64,
            #[serde(default)]
            cidr_list:          Option<Vec<String>>,
            #[serde(default)]
            token_bound_cidrs:  Option<Vec<String>>,
            #[serde(default)]
            metadata:           Option<BTreeMap<String, String>>,
        }

        let status = resp.status();
        // 204 and 404 both mean "no such secret id" depending on the version;
        // a 500 is what an unknown accessor gets from some.
        if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("{ctx}: {status} {body}"));
        }
        let r: Resp = resp.json().await.with_context(|| format!("{ctx}: json parse"))?;
        let Some(d) = r.data else {
            return Ok(None);
        };
        Ok(Some(SecretIdInfo {
            accessor:          d.secret_id_accessor,
            created_at:        d.creation_time.as_deref().and_then(parse_rfc3339),
            created_at_nanos:  d.creation_time.as_deref().and_then(|t| {
                time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
                    .ok()
                    .map(|t| t.unix_timestamp_nanos())
            }),
            last_updated_at:   d.last_updated_time.as_deref().and_then(parse_rfc3339),
            // OpenBao reports "no expiry" as the zero time, 0001-01-01.
            expires_at:        d
                .expiration_time
                .as_deref()
                .and_then(parse_rfc3339)
                .filter(|t| *t > 0),
            num_uses:          d.secret_id_num_uses,
            cidr_list:         d.cidr_list.unwrap_or_default(),
            token_bound_cidrs: d.token_bound_cidrs.unwrap_or_default(),
            metadata:          d.metadata.unwrap_or_default(),
        }))
    }

    /// Revoke one secret id by its accessor. Idempotent only in the sense the
    /// caller makes it: OpenBao answers an unknown accessor with an error, so
    /// list first.
    pub async fn destroy_approle_secret_id_accessor(
        &self,
        approle_mount: &str,
        role_name: &str,
        accessor: &str,
    ) -> Result<()> {
        let m = trim_slashes(approle_mount);
        let r = trim_slashes(role_name);
        let api_path = format!("auth/{m}/role/{r}/secret-id-accessor/destroy");
        self.send_ok(
            self.request(Method::POST, &api_path)
                .await?
                .json(&json!({ "secret_id_accessor": accessor })),
            "destroy secret-id",
        )
        .await?;
        Ok(())
    }
}

/// One AppRole secret id as OpenBao describes it. The secret id itself is never
/// part of it: only its accessor, which can revoke it but not log in with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretIdInfo {
    pub accessor:          String,
    /// Unix seconds.
    pub created_at:        Option<i64>,
    /// The same to the nanosecond, as OpenBao records it: what tells apart
    /// secret ids issued within one second, as one `setup` run issues them.
    pub created_at_nanos:  Option<i128>,
    pub last_updated_at:   Option<i64>,
    /// `None`: it does not expire.
    pub expires_at:        Option<i64>,
    /// Logins left; 0 means unlimited.
    pub num_uses:          i64,
    /// Addresses bound to this secret id itself, on top of the role's binding.
    pub cidr_list:         Vec<String>,
    pub token_bound_cidrs: Vec<String>,
    /// What it was issued with, e.g. the host that holds it.
    pub metadata:          BTreeMap<String, String>,
}

fn verify_kv_v2(mount: &str, ty: &str, ver: &str) -> Result<()> {
    if ty == "kv" && ver == "2" {
        Ok(())
    } else {
        Err(anyhow!(
            "secrets engine at '{mount}/' exists but is not KV v2 (type='{ty}', options.version='{ver}'). Refusing to overwrite — fix the mount manually or pick a different --kv-mount."
        ))
    }
}

/// Parse the RFC 3339 stamp OpenBao reports for a stored version (for example
/// `2026-09-12T13:58:05.765043834Z`) into unix seconds. `None` rather than an
/// error: a stamp this build cannot read must not turn a working read into a
/// failure, and every caller has to handle a missing time anyway.
fn parse_rfc3339(s: &str) -> Option<i64> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|t| t.unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_returns_ok() {
        // Smoke check: the configured TLS floor + timeouts produce a
        // client that builds without panic on the current rustls backend.
        build_openbao_http_client().expect("builder should succeed");
    }

    #[test]
    fn a_kv_path_that_would_address_another_document_is_refused() {
        for bad in [
            "users/KEY?version=1",
            "users/KEY#frag",
            "users/..",
            "users/./KEY",
            "users/%2e%2e",
            "index/group/DOMAIN\\group",
            "users/K\tEY",
        ] {
            assert!(
                OpenBaoClient::kv_api_path("secret", "data", bad).is_err(),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn a_plain_kv_path_is_joined_as_before() {
        assert_eq!(
            OpenBaoClient::kv_api_path("secret", "data", "/s32p/users/KEY.1-a_b").unwrap(),
            "secret/data/s32p/users/KEY.1-a_b"
        );
        // A listing ends in a slash; an empty last segment is not a dot segment.
        assert_eq!(
            OpenBaoClient::kv_api_path("/secret/", "metadata", "s32p/index/name/").unwrap(),
            "secret/metadata/s32p/index/name/"
        );
    }
}
