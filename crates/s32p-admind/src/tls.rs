//! The TLS listener's configuration.
//!
//! **TLS is not optional and there is no flag to disable it.** Passwords cross
//! this link (companion §8.5) and the web UI and login nodes are on other hosts,
//! so a plaintext listener has no legitimate use — and an option to turn
//! verification off is an option that ends up set in production. The same
//! reasoning the web UI design applies to the client side of this link (§9:
//! "provide no option to skip verification at all") applies to the server side.

use std::{fs::File, io::BufReader, path::Path, sync::Arc};

use anyhow::{Context, Result, anyhow, bail};
use rustls::{ServerConfig, pki_types::PrivateKeyDer};

use crate::config::TlsConfig;

/// Build the server's TLS configuration from the configured certificate and key.
///
/// The key is held to the project's secret-file mode rule before it is read: a
/// private key that group or other can read is a finding, and startup is where
/// it should be reported (`s32p_support::secret_file`).
pub fn server_config(cfg: &TlsConfig) -> Result<Arc<ServerConfig>> {
    s32p_support::secret_file::stat_or_reject(&cfg.key)
        .with_context(|| format!("tls.key ({})", cfg.key.display()))?;

    let certs = load_certs(&cfg.cert)?;
    let key = load_key(&cfg.key)?;

    // rustls speaks only TLS 1.2 and 1.3 — there is no SSLv3 or TLS 1.0/1.1 to
    // disable — and the provider comes from the workspace's `aws_lc_rs` feature.
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("tls: certificate and key do not form a usable pair")?;

    // HTTP/1.1 only for now: the API is small JSON request/response pairs, and
    // advertising h2 would add a protocol to test for no benefit the clients ask
    // for. `hyper-util`'s auto builder still detects what the peer sent.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(Arc::new(config))
}

fn load_certs(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let file = File::open(path).with_context(|| format!("open tls.cert {}", path.display()))?;
    let certs = rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parse tls.cert {}", path.display()))?;
    if certs.is_empty() {
        bail!("tls.cert {} contains no certificate", path.display());
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path).with_context(|| format!("open tls.key {}", path.display()))?;
    rustls_pemfile::private_key(&mut BufReader::new(file))
        .with_context(|| format!("parse tls.key {}", path.display()))?
        .ok_or_else(|| anyhow!("tls.key {} contains no private key", path.display()))
}
