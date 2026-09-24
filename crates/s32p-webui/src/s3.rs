//! `GET /api/s3` — what this deployment looks like to an S3 client
//! (design §7.4, §7.7, §12 Q13).
//!
//! A relay, and the shortest one here: `admind` asks the proxy over its
//! internal channel and holds the answer, so all this does is carry it across
//! with the session's portal token.
//!
//! **It used to be configuration.** `webui.yaml` had an `s3` section naming the
//! endpoint, the region and the propagation delay — three facts the proxy
//! already held, written a second time where they could drift from it silently.
//! A wrong region is the worst of the three: it produces a SigV4 failure that
//! names nothing.
//!
//! **Behind the login, and that is not a restriction.** Both pages that want it
//! are: §7.4's snippets appear after a key is issued, and §7.7's sentence after
//! a registration. Using the session's token rather than the service credential
//! is what keeps that credential optional, as phase 1 decided it should be.

use axum::{
    Json, Router,
    extract::State,
    response::{IntoResponse, Response},
    routing::get,
};
use http::HeaderMap;

use crate::api::{self, Intent, WebState, refuse};

pub fn routes() -> Router<WebState> {
    Router::new().route("/api/s3", get(facts))
}

/// The facts, as far as this deployment knows them.
///
/// An empty answer is ordinary and is **not** an error: no channel to the
/// proxy, a proxy that has never replied, or an operator who never wrote
/// `server.public_endpoint`. The page says what it does not know and names what
/// to ask an operator for, which is the one honest answer.
async fn facts(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    match state.client.s3_facts(&session.token).await {
        Ok(facts) => Json(facts).into_response(),
        Err(e) => api::relayed(&state, &session, e),
    }
}
