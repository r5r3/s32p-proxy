//! What this deployment looks like from an S3 client's side (web UI design
//! §7.4, §7.7, §12 Q13).
//!
//! Four facts that the **proxy** holds and nothing else in the system does:
//! where clients reach it, what they sign for, how long a change it was not
//! told about takes to arrive, and whether it serves published buckets
//! anonymously at all (§17.7). `s32p-admind` asks the proxy over its internal
//! channel and caches the answer; this is the shape it passes on.
//!
//! Every field is optional, and the reason is worth stating once here rather
//! than at each caller: a deployment that knows none of this is **ordinary**.
//! The channel to the proxy is optional, a proxy that has never answered has
//! said nothing, and `server.public_endpoint` is a thing an operator writes
//! down or does not. A page that gets `null` says it does not know and names
//! what to ask for — which is the one honest answer, and better than an
//! invented one that looks ready and fails.

use serde::{Deserialize, Serialize};

/// The answer of [`crate::paths::S3`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3Facts {
    /// The base URL an S3 client is pointed at, e.g. `https://s3.example.com`.
    ///
    /// Never the proxy's `server.listen`, which is a bind address: it is
    /// commonly `0.0.0.0:9000`, and behind TLS termination or a load balancer
    /// it resembles nothing a client should use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint:               Option<String>,
    /// What a client signs for — the proxy's `server.region`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region:                 Option<String>,
    /// An upper bound, in seconds, on how long a registration or a share takes
    /// to become visible to S3 clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation_secs:       Option<u32>,
    /// Whether the proxy serves published buckets anonymously
    /// (`public_sharing.enabled`, companion §17.7). When this is `false` the
    /// portal does not offer the publish controls at all: `admind` answers
    /// those routes as routes that do not exist, and the proxy enforces its
    /// own copy regardless.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_sharing_enabled: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deployment_that_knows_nothing_is_an_empty_object() {
        // Not three nulls: a client reading this cannot tell the difference,
        // and the shorter answer is the one that does not suggest the fields
        // were considered and found empty.
        assert_eq!(serde_json::to_string(&S3Facts::default()).unwrap(), "{}");
    }

    #[test]
    fn what_the_proxy_knows_survives_the_wire() {
        let facts = S3Facts {
            endpoint:               Some("https://s3.example.invalid".into()),
            region:                 Some("eu-central-1".into()),
            propagation_secs:       Some(120),
            public_sharing_enabled: Some(true),
        };
        let wire = serde_json::to_string(&facts).unwrap();
        assert_eq!(serde_json::from_str::<S3Facts>(&wire).unwrap(), facts);
        // … and the switch being off survives too, not just its absence.
        let facts = S3Facts { public_sharing_enabled: Some(false), ..Default::default() };
        let wire = serde_json::to_string(&facts).unwrap();
        assert!(wire.contains("\"public_sharing_enabled\":false"), "{wire}");
        assert_eq!(serde_json::from_str::<S3Facts>(&wire).unwrap(), facts);
    }

    #[test]
    fn a_missing_field_is_not_an_error() {
        // The portal is older or newer than the service it talks to more often
        // than either is replaced, and none of these is worth a failed page.
        let partial: S3Facts = serde_json::from_str(r#"{"region":"us-east-1"}"#).unwrap();
        assert_eq!(partial.region.as_deref(), Some("us-east-1"));
        assert_eq!(partial.endpoint, None);
    }
}
