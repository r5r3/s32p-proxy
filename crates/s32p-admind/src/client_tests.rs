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
    ratelimit::RateLimits,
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
    crate::install_crypto_provider();
    let tls = tls::server_config(&TlsConfig { cert: pki.cert.clone(), key: pki.key.clone() })
        .expect("server TLS");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let directory = directory();
    let tokens = Arc::new(PortalTokens::new(&PortalTokenConfig::default()));
    let auth = AuthState::new(directory.clone(), tokens.clone());
    let login = login.then(|| {
        let uid = unsafe { libc::getuid() };
        let name = username_for_uid(uid).unwrap().expect("own uid resolves");
        let users = format!(
            "users:\n  - username: {name}\n    password: {PASSWORD}\n    uid: {uid}\n    groups: [s3-users]\n"
        );
        LoginState {
            provider:       Arc::new(StaticUsers::from_yaml_str(&users).expect("users")),
            tokens:         tokens.clone(),
            limits:         Arc::new(RateLimits::new(&RateLimitConfig::default())),
            auth:           auth.clone(),
            required_group: "s3-users".into(),
            never_login:    Arc::from(Vec::new()),
            accounts:       crate::login::account_of,
        }
    });
    let names = crate::host_pin::ServerNames::new(&["127.0.0.1".to_string()]).unwrap();
    let app = server::router(auth, ApiState::new(directory), login, names, None);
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
