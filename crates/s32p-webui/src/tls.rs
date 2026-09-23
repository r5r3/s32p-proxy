//! The listener's TLS configuration.
//!
//! **There is no plaintext listener and no flag to ask for one**, for the same
//! reason `s32p-admind` has none: the password crosses this link. A browser on
//! a login node and a service on another host is not a case where "just for
//! development" stays development.

use std::{fs::File, io::BufReader, path::Path, sync::Arc};

use anyhow::{Context, Result, anyhow, bail};
use rustls::{ServerConfig, pki_types::PrivateKeyDer};

use crate::config::Tls;

pub fn server_config(cfg: &Tls) -> Result<Arc<ServerConfig>> {
    // A private key group or other can read is a finding, and startup is where
    // it should be reported.
    s32p_support::secret_file::stat_or_reject(&cfg.key)
        .with_context(|| format!("server.tls.key ({})", cfg.key.display()))?;

    let certs = load_certs(&cfg.cert)?;
    let key = load_key(&cfg.key)?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("server.tls: certificate and key do not form a usable pair")?;
    // HTTP/1.1 only, as `admind` serves: the SPA and its assets are small, and
    // advertising h2 would add a protocol to test for nothing the browser
    // needs here.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn load_certs(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let file =
        File::open(path).with_context(|| format!("open server.tls.cert {}", path.display()))?;
    let certs = rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parse server.tls.cert {}", path.display()))?;
    if certs.is_empty() {
        bail!("server.tls.cert {} contains no certificate", path.display());
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file =
        File::open(path).with_context(|| format!("open server.tls.key {}", path.display()))?;
    rustls_pemfile::private_key(&mut BufReader::new(file))
        .with_context(|| format!("parse server.tls.key {}", path.display()))?
        .ok_or_else(|| anyhow!("server.tls.key {} contains no private key", path.display()))
}
