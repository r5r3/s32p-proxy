//! `server_names`: the names this service answers to, and a refusal for any
//! request addressed to another (companion §8.1).
//!
//! # Why
//!
//! `admind` and the proxy's S3 listener accept the same credentials, signed for
//! the same service `s3`, and a SigV4 signature covers `Host` but says nothing
//! about which listener was meant. Without this, a header-signed S3 request —
//! for an object key starting `v1/` in a virtual-hosted bucket — is a valid
//! request here for the length of the skew window, and the credential routes
//! are the first that act on one.
//!
//! Pinned, such a request carries the proxy's name and is refused before it is
//! authenticated. That holds as long as no name here is also a name the proxy
//! is addressed by; a `host:port` entry keeps holding when the two share a
//! hostname on different ports. The reverse direction — a request made for
//! this service, replayed to the proxy — is the proxy's to refuse, and still
//! rests on this service's name not ending in one of the proxy's
//! `virtual_hosted_suffixes`.
//!
//! # What is compared
//!
//! Every place a request names its target: the `Host` header, and the
//! authority of an absolute-form (HTTP/1.1) or HTTP/2 request URI. All of them
//! must be configured names; a request naming none, or two `Host` headers, is
//! refused. Hostnames compare without regard to case or to one trailing dot. A
//! configured name without a port matches any port; with one, only that port,
//! a request that names no port meaning 443.

use std::{net::Ipv6Addr, sync::Arc};

use anyhow::{Result, bail};
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use http::{HeaderMap, Uri, header::HOST, uri::Authority};
use s32p_api::ErrorCode;

/// The port a request that names none was sent to: this service is HTTPS only.
const DEFAULT_PORT: u16 = 443;

/// The configured names, parsed once.
#[derive(Clone, Debug)]
pub struct ServerNames {
    names: Arc<[Name]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Name {
    /// Lower case, without a trailing dot; an IPv6 literal keeps its brackets.
    host: String,
    port: Option<u16>,
}

impl ServerNames {
    /// From `server_names`: at least one, each `host` or `host:port`.
    pub fn new(configured: &[String]) -> Result<Self> {
        if configured.is_empty() {
            bail!("server_names must name at least one host this service is reached by");
        }
        let mut names = Vec::with_capacity(configured.len());
        for entry in configured {
            match Name::parse(entry) {
                Ok(name) if name.port == Some(0) => {
                    bail!("server_names entry {entry:?} has port 0")
                }
                Ok(name) => names.push(name),
                Err(why) => bail!("server_names entry {entry:?} is not host or host:port: {why}"),
            }
        }
        Ok(Self { names: names.into() })
    }

    /// Whether a request with this URI and these headers is addressed to a
    /// configured name; if not, why, for the log.
    fn check(&self, uri: &Uri, headers: &HeaderMap) -> Result<(), String> {
        let mut hosts = headers.get_all(HOST).iter();
        let header = match (hosts.next(), hosts.next()) {
            (_, Some(_)) => return Err("more than one Host header".into()),
            (Some(value), None) => {
                Some(value.to_str().map_err(|_| format!("Host {value:?} is not text"))?)
            }
            (None, None) => None,
        };
        let authority = uri.authority().map(Authority::as_str);
        if header.is_none() && authority.is_none() {
            return Err("no Host header".into());
        }
        for named in [header, authority].into_iter().flatten() {
            if !self.allows(named) {
                return Err(format!("addressed to {named:?}"));
            }
        }
        Ok(())
    }

    fn allows(&self, authority: &str) -> bool {
        let Ok(requested) = Name::parse(authority) else {
            return false;
        };
        self.names.iter().any(|name| {
            name.host == requested.host
                && name.port.is_none_or(|port| requested.port.unwrap_or(DEFAULT_PORT) == port)
        })
    }
}

impl Name {
    fn parse(text: &str) -> Result<Self, &'static str> {
        // `Authority` accepts userinfo and an empty port, and neither names a
        // server.
        if text.contains('@') {
            return Err("it has userinfo");
        }
        if text.ends_with(':') {
            return Err("its port is empty");
        }
        let authority: Authority = text.parse().map_err(|_| "it is not an authority")?;
        // `port()` is `None` for a port that does not fit in 16 bits, as for no
        // port at all: a name configured with one would then match every port.
        // Whatever follows the host is a port, since userinfo is refused above.
        if authority.as_str().len() > authority.host().len() && authority.port_u16().is_none() {
            return Err("its port is not a port");
        }
        let host = authority.host();
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let valid = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(literal) => literal.parse::<Ipv6Addr>().is_ok(),
            None => {
                !host.is_empty()
                    && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                    && !host.starts_with('.')
                    && !host.contains("..")
            }
        };
        if !valid {
            return Err("its host is not a hostname or an IP address");
        }
        Ok(Self { host, port: authority.port_u16() })
    }
}

/// The layer: a request addressed elsewhere is `misdirected_request`, before
/// anything else looks at it.
///
/// The reason is at `debug`, like authentication's: the request log already
/// has the refusal, and the name a client sent is the client's to choose.
pub async fn pin(State(names): State<ServerNames>, request: Request, next: Next) -> Response {
    match names.check(request.uri(), request.headers()) {
        Ok(()) => next.run(request).await,
        Err(reason) => {
            tracing::debug!(reason = %reason, "request refused: not addressed to a server name");
            crate::auth::reply(ErrorCode::MisdirectedRequest)
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, body::Body, routing::get};
    use http::{HeaderValue, StatusCode};
    use tower::ServiceExt;

    use super::*;

    fn names(configured: &[&str]) -> ServerNames {
        ServerNames::new(&configured.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .expect("valid names")
    }

    fn with_host(uri: &str, hosts: &[&str]) -> (Uri, HeaderMap) {
        let mut headers = HeaderMap::new();
        for host in hosts {
            headers.append(HOST, HeaderValue::from_str(host).unwrap());
        }
        (uri.parse().unwrap(), headers)
    }

    fn served(names: &ServerNames, uri: &str, hosts: &[&str]) -> bool {
        let (uri, headers) = with_host(uri, hosts);
        names.check(&uri, &headers).is_ok()
    }

    #[test]
    fn a_configured_name_is_served_in_any_case_and_with_a_trailing_dot() {
        let n = names(&["admind.example.org"]);
        for host in ["admind.example.org", "ADMIND.Example.org", "admind.example.org."] {
            assert!(served(&n, "/v1/buckets", &[host]), "{host}");
        }
        let n = names(&["Admind.Example.org."]);
        assert!(served(&n, "/v1/buckets", &["admind.example.org"]), "configured spellings too");
    }

    #[test]
    fn any_other_name_is_refused() {
        let n = names(&["admind.example.org", "10.0.0.5"]);
        for host in [
            "s3.example.org",
            "bucket.admind.example.org",
            "admind.example.org.evil",
            "admind-example.org",
            "10.0.0.6",
            "",
            "user@admind.example.org",
        ] {
            assert!(!served(&n, "/v1/buckets", &[host]), "{host:?}");
        }
        assert!(served(&n, "/v1/buckets", &["10.0.0.5:8081"]));
    }

    #[test]
    fn a_name_with_a_port_matches_only_that_port() {
        let n = names(&["admind.example.org:8081"]);
        assert!(served(&n, "/", &["admind.example.org:8081"]));
        assert!(!served(&n, "/", &["admind.example.org:443"]));
        assert!(!served(&n, "/", &["admind.example.org"]), "no port is 443");

        let n = names(&["admind.example.org:443"]);
        assert!(served(&n, "/", &["admind.example.org"]));

        let n = names(&["admind.example.org"]);
        for host in ["admind.example.org:8081", "admind.example.org:443", "admind.example.org"] {
            assert!(served(&n, "/", &[host]), "a name without a port matches any: {host}");
        }
    }

    #[test]
    fn an_ipv6_literal_is_a_name_like_any_other() {
        let n = names(&["[2001:db8::5]:8081"]);
        assert!(served(&n, "/", &["[2001:DB8::5]:8081"]));
        assert!(!served(&n, "/", &["[2001:db8::6]:8081"]));
    }

    #[test]
    fn a_request_naming_no_host_or_two_is_refused() {
        let n = names(&["admind.example.org"]);
        assert!(!served(&n, "/v1/buckets", &[]));
        assert!(!served(&n, "/v1/buckets", &["admind.example.org", "admind.example.org"]));
    }

    #[test]
    fn every_name_in_the_request_must_be_configured() {
        let n = names(&["admind.example.org"]);
        // Absolute-form, or HTTP/2: the URI names a target too.
        assert!(served(&n, "https://admind.example.org/v1/buckets", &["admind.example.org"]));
        assert!(served(&n, "https://admind.example.org/v1/buckets", &[]));
        assert!(!served(&n, "https://s3.example.org/v1/buckets", &["admind.example.org"]));
        assert!(!served(&n, "https://admind.example.org/v1/buckets", &["s3.example.org"]));
    }

    #[test]
    fn a_name_that_cannot_be_meant_is_refused_in_the_config() {
        for (entry, named) in [
            ("https://admind.example.org", "not host or host:port"),
            ("admind.example.org/v1", "not host or host:port"),
            ("admin@admind.example.org", "userinfo"),
            ("*.example.org", "not a hostname"),
            ("admind..example.org", "not a hostname"),
            ("admind.example.org:", "port is empty"),
            ("admind.example.org:99999", "not host or host:port"),
            ("admind.example.org:0", "port 0"),
            ("[::zz]", "not a hostname"),
            ("", "not host or host:port"),
        ] {
            let err = ServerNames::new(&[entry.to_string()]).expect_err(entry);
            assert!(format!("{err:#}").contains(named), "{entry:?}: {err:#}");
        }
        let err = ServerNames::new(&[]).expect_err("none");
        assert!(format!("{err:#}").contains("at least one"), "{err:#}");
    }

    #[tokio::test]
    async fn the_layer_answers_misdirected_request_and_passes_the_rest() {
        let router = Router::new()
            .route("/", get(|| async { "served" }))
            .layer(axum::middleware::from_fn_with_state(names(&["admind.example.org"]), pin));
        let request = |host: &str| {
            http::Request::builder()
                .uri("/")
                .header(HOST, host)
                .body(Body::empty())
                .unwrap()
        };

        let response = router.clone().oneshot(request("admind.example.org")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = router.oneshot(request("s3.example.org")).await.unwrap();
        assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], br#"{"error":"misdirected_request"}"#);
    }
}
