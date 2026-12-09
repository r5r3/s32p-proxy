//! `s32p_api::Client` against this service over real TLS: the signer, the client
//! and the verifier in one round trip, with nothing in between that a test of one
//! half could stand in for.

use std::{
    fs::Permissions,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use s32p_api::{Client, ClientError, Credentials, ErrorCode, LoginRequest, Trust};
use s32p_directory::{posix_users::username_for_uid, yaml::YamlDirectory};
use tempfile::TempDir;

use crate::{
    api::ApiState,
    auth::AuthState,
    config::{PortalTokenConfig, RateLimitConfig, TlsConfig},
    login::LoginState,
    server,
    source_filter::SourceFilter,
    static_users::StaticUsers,
    tls,
    tokens::PortalTokens,
};

const ACCESS_KEY: &str = "ALICEKEY";
const SECRET_KEY: &str = "alice-secret"; // a test fixture, not a real secret

/// A CA, and a server certificate it signed for 127.0.0.1.
struct Pki {
    ca:   PathBuf,
    cert: PathBuf,
    key:  PathBuf,
    _dir: TempDir,
}

/// Made with the `openssl` command, as the integration suite makes its TLS
/// material — but two certificates rather than one self-signed, because rustls,
/// like any webpki verifier, refuses a CA certificate presented as the server's
/// own. `None` if there is no `openssl`.
fn pki() -> Option<Pki> {
    let dir = TempDir::new().unwrap();
    let path = dir.path();
    std::fs::write(
        path.join("leaf.ext"),
        "basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();

    let steps: [&[&str]; 3] = [
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "1",
            "-subj",
            "/CN=s32p-test-ca",
        ],
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
            "-subj",
            "/CN=127.0.0.1",
        ],
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "leaf.pem",
            "-days",
            "1",
            "-extfile",
            "leaf.ext",
        ],
    ];
    for args in steps {
        match Command::new("openssl").args(args).current_dir(path).output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => panic!("openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr)),
            Err(_) => {
                eprintln!("no openssl on PATH; skipping");
                return None;
            }
        }
    }
    // The service holds its key to the secret-file mode rule.
    std::fs::set_permissions(path.join("leaf.key"), Permissions::from_mode(0o600)).unwrap();

    Some(Pki {
        ca:   path.join("ca.pem"),
        cert: path.join("leaf.pem"),
        key:  path.join("leaf.key"),
        _dir: dir,
    })
}

/// The running user holds the key and owns one bucket.
fn directory() -> Arc<YamlDirectory> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let name = username_for_uid(uid).unwrap().expect("own uid resolves");
    let yaml = format!(
        "version: 1\nusers:\n  - access_key: {ACCESS_KEY}\n    secret_key: {SECRET_KEY}\n    username: {name}\n    uid: {uid}\n    gid: {gid}\nbuckets:\n\
         \x20 - id: mine\n    name: data\n    data_path: /m\n    owner_uid: {uid}\n    acl: [{{principal: {{type: uid, uid: {uid}}}, access: read_write}}]\n"
    );
    Arc::new(YamlDirectory::from_str(&yaml).expect("test directory"))
}

/// The running user's password, for the static login provider.
const PASSWORD: &str = "alice-password"; // a test fixture, not a real secret

/// The service as `main` runs it, on an ephemeral port, until the test's runtime
/// ends. Returns its base URL.
async fn serve(pki: &Pki) -> String {
    serve_with(pki, false).await
}

/// With `login`, the running user can also log in, with [`PASSWORD`].
async fn serve_with(pki: &Pki, login: bool) -> String {
    serve_all(pki, login, false).await
}

/// With `shares`, the share routes too, over a [`OneBucket`] store.
async fn serve_all(pki: &Pki, login: bool, shares: bool) -> String {
    crate::install_crypto_provider();
    let tls = tls::server_config(&TlsConfig { cert: pki.cert.clone(), key: pki.key.clone() })
        .expect("server TLS");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let directory = directory();
    let tokens = Arc::new(PortalTokens::new(&PortalTokenConfig::default()));
    let auth = AuthState::new(directory.clone(), tokens.clone(), &RateLimitConfig::default());
    let login = login.then(|| {
        let uid = unsafe { libc::getuid() };
        let name = username_for_uid(uid).unwrap().expect("own uid resolves");
        let users = format!(
            "users:\n  - username: {name}\n    password: {PASSWORD}\n    uid: {uid}\n    groups: [s3-users]\n"
        );
        LoginState {
            provider:       Arc::new(StaticUsers::from_yaml_str(&users).expect("users")),
            tokens:         tokens.clone(),
            limits:         auth.limits.clone(),
            auth:           auth.clone(),
            required_group: "s3-users".into(),
            never_login:    Arc::from(Vec::new()),
            accounts:       crate::login::account_of,
        }
    });
    let names = crate::host_pin::ServerNames::new(&["127.0.0.1".to_string()]).unwrap();
    let shares = shares.then(|| {
        crate::shares::SharesState::new(
            Arc::new(OneBucket::default()),
            Arc::new(NoAliases),
            directory.clone(),
            login.clone(),
            crate::config::SharingConfig::default(),
        )
    });
    let features = server::Features { shares, ..Default::default() };
    let app = server::router(auth, ApiState::new(directory), login, names, features);
    tokio::spawn(server::serve(
        listener,
        tls,
        SourceFilter::new(Vec::new()),
        app,
        std::future::pending(),
    ));
    base
}

fn client(base: &str, ca: &Path) -> Client {
    Client::new(base, Trust::OnlyCa(std::fs::read(ca).unwrap())).expect("client")
}

#[tokio::test]
async fn the_client_reads_the_callers_buckets_through_the_service() {
    let Some(pki) = pki() else { return };
    let base = serve(&pki).await;
    let client = client(&base, &pki.ca);
    let alice = Credentials::new(ACCESS_KEY, SECRET_KEY);

    let buckets = client.buckets(&alice).await.expect("GET /v1/buckets");
    let ids: Vec<&str> = buckets.buckets.iter().map(|b| b.bucket_id.as_str()).collect();
    assert_eq!(ids, ["mine"]);
    assert!(buckets.buckets[0].owned);

    let conflicts = client.conflicts(&alice).await.expect("GET /v1/conflicts");
    assert_eq!(conflicts, buckets.conflicts_only());
}

#[tokio::test]
async fn a_wrong_secret_comes_back_as_the_contracts_code() {
    let Some(pki) = pki() else { return };
    let base = serve(&pki).await;
    let wrong = Credentials::new(ACCESS_KEY, "not-the-secret");
    let refused = client(&base, &pki.ca).buckets(&wrong).await;
    assert!(
        matches!(refused, Err(ClientError::Api(ref e)) if e.error == ErrorCode::InvalidCredentials),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_token_from_login_reads_buckets_until_logout() {
    let Some(pki) = pki() else { return };
    let base = serve_with(&pki, true).await;
    let client = client(&base, &pki.ca);
    let name = username_for_uid(unsafe { libc::getuid() }).unwrap().expect("own uid resolves");

    let login = LoginRequest { username: name.clone(), password: PASSWORD.into() };
    let token = client.login(&login).await.expect("POST /v1/auth/login");
    assert_eq!(token.username, name);
    let signed_by_token = Credentials::from(&token);
    let buckets = client.buckets(&signed_by_token).await.expect("GET /v1/buckets with the token");
    let ids: Vec<&str> = buckets.buckets.iter().map(|b| b.bucket_id.as_str()).collect();
    assert_eq!(ids, ["mine"], "the token reads as the person it was issued to");

    client.logout(&signed_by_token).await.expect("POST /v1/auth/logout");
    let after = client.buckets(&signed_by_token).await;
    assert!(
        matches!(after, Err(ClientError::Api(ref e)) if e.error == ErrorCode::InvalidCredentials),
        "{after:?}"
    );

    let wrong = LoginRequest { username: name, password: "not-the-password".into() };
    let refused = client.login(&wrong).await;
    assert!(
        matches!(refused, Err(ClientError::Api(ref e)) if e.error == ErrorCode::InvalidCredentials),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_server_the_configured_ca_did_not_sign_is_refused() {
    let (Some(pki), Some(other)) = (pki(), pki()) else { return };
    let base = serve(&pki).await;
    let alice = Credentials::new(ACCESS_KEY, SECRET_KEY);
    let refused = client(&base, &other.ca).buckets(&alice).await;
    assert!(matches!(refused, Err(ClientError::Transport(_))), "{refused:?}");
}

/// The running user's bucket `mine`, as [`directory`] has it, in memory: enough
/// of a store for the share routes' round trips.
#[derive(Default)]
struct OneBucket(std::sync::Mutex<Vec<s32p_directory::AclEntry>>);

impl OneBucket {
    fn doc(&self) -> s32p_directory::BucketDoc {
        s32p_directory::BucketDoc {
            id:         "mine".into(),
            name:       "data".into(),
            data_path:  "/m".into(),
            acl:        self.0.lock().unwrap().clone(),
            owner_uid:  Some(unsafe { libc::getuid() }),
            created_at: None,
            public:     None,
        }
    }
}

#[async_trait::async_trait]
impl crate::buckets::BucketStore for OneBucket {
    async fn get(&self, bucket_id: &str) -> anyhow::Result<Option<s32p_directory::BucketDoc>> {
        Ok((bucket_id == "mine").then(|| self.doc()))
    }

    async fn create_owned(
        &self,
        _: u32,
        _: &str,
        _: &str,
        _: Vec<s32p_directory::AclEntry>,
    ) -> anyhow::Result<Option<String>> {
        unreachable!()
    }

    async fn owned_names(&self, _: u32) -> anyhow::Result<Vec<String>> {
        unreachable!()
    }

    async fn delete_owned(
        &self,
        _: &str,
        _: u32,
    ) -> anyhow::Result<Option<s32p_directory::BucketDoc>> {
        unreachable!()
    }

    async fn share(
        &self,
        _: &str,
        _: u32,
        principal: s32p_directory::Principal,
        access: s32p_directory::AccessLevel,
        share_as: Option<String>,
        _: usize,
    ) -> anyhow::Result<crate::buckets::ShareWrite> {
        let mut doc = self.doc();
        s32p_admin::put_grant(&mut doc, principal.clone(), access, share_as);
        let entry = doc.acl.iter().find(|e| e.principal == principal).cloned().unwrap();
        *self.0.lock().unwrap() = doc.acl;
        Ok(crate::buckets::ShareWrite::Written(entry))
    }

    async fn unshare(
        &self,
        _: &str,
        _: u32,
        principal: &s32p_directory::Principal,
    ) -> anyhow::Result<crate::buckets::Unshare> {
        let mut acl = self.0.lock().unwrap();
        let before = acl.len();
        acl.retain(|e| e.principal != *principal);
        Ok(if acl.len() == before {
            crate::buckets::Unshare::NoSuchGrant
        } else {
            crate::buckets::Unshare::Removed
        })
    }

    async fn group_share_names(&self, _: &str) -> anyhow::Result<Vec<(String, String)>> {
        Ok(Vec::new())
    }

    async fn set_public(
        &self,
        _: &str,
        _: u32,
        _: &str,
        _: bool,
        _: &str,
    ) -> anyhow::Result<s32p_admin::PublicWrite> {
        unreachable!("these tests do not publish")
    }

    async fn unpublish(&self, _: &str, _: u32) -> anyhow::Result<crate::buckets::Unpublish> {
        unreachable!("these tests do not publish")
    }
}

#[tokio::test]
async fn the_client_shares_checks_lists_and_withdraws_through_the_service() {
    // What the round trip is for: a recipient is `group:<name>`, so the check's
    // query carries an encoded colon and the withdrawal's path a bare one, and
    // the client's signature has to be the one the service computes for both.
    let Some(pki) = pki() else { return };
    let base = serve_all(&pki, true, true).await;
    let client = client(&base, &pki.ca);
    let name = username_for_uid(unsafe { libc::getuid() }).unwrap().expect("own uid resolves");
    let token = client
        .login(&LoginRequest { username: name, password: PASSWORD.into() })
        .await
        .expect("POST /v1/auth/login");
    let token = Credentials::from(&token);

    // The running user's primary group is one NSS knows, and not the login
    // group of this test service.
    let gid = unsafe { libc::getgid() };
    let group = s32p_directory::posix_groups::groups_for_user(
        &username_for_uid(unsafe { libc::getuid() }).unwrap().unwrap(),
        gid,
    )
    .unwrap()
    .into_iter()
    .find(|g| g != "s3-users" && s32p_directory::directory::layout::validate_group_name(g).is_ok())
    .expect("the running user is in a group");
    let to = s32p_api::Recipient::Group(group.clone());

    let checked = client
        .check_share(&token, "mine", &s32p_api::ShareCheckQuery { to: to.clone(), name: None })
        .await
        .expect("GET …/shares/check");
    assert!(checked.available, "{checked:?}");

    let request = s32p_api::ShareRequest {
        to:       to.clone(),
        access:   s32p_api::AccessLevel::ReadOnly,
        share_as: None,
        password: Some(PASSWORD.into()),
    };
    let result = client.share(&token, "mine", &request).await.expect("POST …/shares");
    // No proxy channel here: a group waits for the proxy's cache either way.
    assert_eq!(result.visible_within_secs, 120);
    let shared = result.share;
    assert_eq!((shared.to.clone(), shared.share_as.clone()), (to.clone(), Some(checked.name)));

    let listed = client.shares(&token, "mine").await.expect("GET …/shares");
    assert_eq!(listed.shares, [shared]);

    let revoked = client.revoke_share(&token, "mine", &to).await.expect("DELETE …/shares/{to}");
    assert_eq!(revoked.to, to);
    assert!(client.shares(&token, "mine").await.unwrap().shares.is_empty());
}

/// The alias routes are not what the client round trips here test.
struct NoAliases;

#[async_trait::async_trait]
impl crate::buckets::AliasStore for NoAliases {
    async fn set(&self, _: u32, _: &str, _: &str) -> anyhow::Result<()> {
        unreachable!()
    }

    async fn remove(&self, _: u32, _: &str) -> anyhow::Result<bool> {
        unreachable!()
    }
}
