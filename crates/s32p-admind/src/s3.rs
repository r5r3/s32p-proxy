//! `GET /v1/s3` — what this deployment looks like from an S3 client's side
//! (web UI design §7.4, §7.7, §12 Q13).
//!
//! Four facts the **proxy** holds and nothing else does: where clients reach
//! it, what they sign for, how long a change it was not told about takes to
//! arrive, and whether published buckets are served anonymously at all
//! (§17.7). They were written a second and third time by hand — in the portal's
//! `webui.yaml` and in this service's own `sharing.group_propagation_secs` —
//! until this route existed, and a hand-copied number is one that drifts
//! silently: a wrong region gives a SigV4 failure that names nothing.
//!
//! **Not portal-only**, unlike the recipient search. Nothing here is personal,
//! and somebody holding an S3 key already knows the endpoint — they are using
//! it. What it is not is *public*: `admind` authenticates every route, so a
//! caller must at least hold a credential of this deployment.
//!
//! **An unconfigured answer is an ordinary answer.** No channel to the proxy, a
//! proxy that has never replied, or an operator who never wrote
//! `server.public_endpoint` each leave a field out, and the portal says it does
//! not know rather than inventing something. A service that refused instead
//! would turn "your operator has not said" into "this is broken".

use std::sync::Arc;

use axum::{Json, Router, extract::State, response::IntoResponse, routing::get};
use s32p_api::{S3Facts, paths};

use crate::{api::not_found, proxy_channel::Facts};

#[derive(Clone)]
pub struct S3State {
    /// `None` where no proxy channel is configured: then this deployment knows
    /// none of its own facts, which is what the empty answer says.
    pub facts: Option<Arc<dyn Facts>>,
}

pub fn routes(state: S3State) -> Router {
    Router::new()
        .route(paths::S3, get(s3))
        .method_not_allowed_fallback(not_found)
        .with_state(state)
}

/// The facts, as far as they are known.
///
/// No `Event`: there is nothing here to audit. It reads no person's data,
/// changes nothing, and answers every authenticated caller the same thing —
/// the request log over the whole router is the record that it happened.
async fn s3(State(state): State<S3State>) -> impl IntoResponse {
    let known = match &state.facts {
        Some(facts) => facts.facts().await,
        None => None,
    };
    Json(match known {
        Some(facts) => S3Facts {
            endpoint:               facts.endpoint,
            region:                 Some(facts.region),
            propagation_secs:       Some(facts.propagation_secs),
            public_sharing_enabled: Some(facts.public_sharing_enabled),
        },
        None => S3Facts::default(),
    })
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use axum::body::Body;
    use http::{Request, StatusCode};
    use s32p_support::channel::ProxyFacts;
    use tower::ServiceExt;

    use super::*;

    struct Knows(Option<ProxyFacts>);

    #[async_trait]
    impl Facts for Knows {
        async fn facts(&self) -> Option<ProxyFacts> {
            self.0.clone()
        }
    }

    async fn answered(state: S3State) -> S3Facts {
        let response = routes(state)
            .oneshot(Request::builder().uri(paths::S3).body(Body::empty()).expect("a request"))
            .await
            .expect("an answer");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.expect("a body");
        serde_json::from_slice(&bytes).expect("the shape of this route")
    }

    fn knowing(facts: Option<ProxyFacts>) -> S3State {
        S3State { facts: Some(Arc::new(Knows(facts))) }
    }

    #[tokio::test]
    async fn the_proxys_answer_is_passed_on_whole() {
        let answer = answered(knowing(Some(ProxyFacts {
            endpoint:               Some("https://s3.example.invalid".into()),
            region:                 "eu-central-1".into(),
            propagation_secs:       120,
            public_sharing_enabled: true,
        })))
        .await;
        assert_eq!(answer.endpoint.as_deref(), Some("https://s3.example.invalid"));
        assert_eq!(answer.region.as_deref(), Some("eu-central-1"));
        assert_eq!(answer.propagation_secs, Some(120));
        assert_eq!(answer.public_sharing_enabled, Some(true));

        // … and the switch being off is passed on too — the portal hides the
        // publish controls on it, so an absent field must not stand in for it.
        let answer = answered(knowing(Some(ProxyFacts {
            endpoint:               None,
            region:                 "us-east-1".into(),
            propagation_secs:       90,
            public_sharing_enabled: false,
        })))
        .await;
        assert_eq!(answer.public_sharing_enabled, Some(false));
    }

    #[tokio::test]
    async fn a_proxy_that_was_never_told_its_address_still_answers_the_rest() {
        // The ordinary case for a site that has not written
        // `server.public_endpoint`: the region and the wait are still worth
        // having, and the page fills in what it can.
        let answer = answered(knowing(Some(ProxyFacts {
            endpoint:               None,
            region:                 "us-east-1".into(),
            propagation_secs:       90,
            public_sharing_enabled: false,
        })))
        .await;
        assert_eq!(answer.endpoint, None);
        assert_eq!(answer.region.as_deref(), Some("us-east-1"));
    }

    #[tokio::test]
    async fn no_channel_and_a_silent_proxy_answer_alike() {
        // Both are "this deployment has not said", and a page cannot act
        // differently on the difference — so neither is an error.
        for state in [S3State { facts: None }, knowing(None)] {
            assert_eq!(answered(state).await, S3Facts::default());
        }
    }
}
