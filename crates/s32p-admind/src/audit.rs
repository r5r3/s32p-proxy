//! The audit trail: one structured event per login, logout and change to a key,
//! at `info` under the `audit` target (companion §8.3).
//!
//! An [`Event`] is filled in as a request reveals who is asking, and emitted
//! once, with its outcome. It has no field that could hold a password or a
//! secret.

use std::{net::SocketAddr, time::Duration};

use axum::response::Response;
use http::StatusCode;
use s32p_api::ErrorCode;

use crate::auth::{self, Authenticated};

pub struct Event {
    pub action:    &'static str,
    pub peer:      Option<SocketAddr>,
    /// A long-term key that signed: a login's relaying agent, or a caller not
    /// using a portal token.
    pub agent:     Option<String>,
    /// A login's username as typed, before anything checked it.
    pub typed:     Option<String>,
    /// The canonical username.
    pub username:  Option<String>,
    pub uid:       Option<u32>,
    /// The portal token issued, ended, or signing the request.
    pub token:     Option<String>,
    /// The key a change is for, as the caller named it.
    pub target:    Option<String>,
    /// How long the username's delay held the request.
    pub waited:    Option<Duration>,
    /// What authorised a change that needs the password: `password`, typed
    /// with it, or `window`, a password typed a moment before (design note
    /// 2026-12-09). Absent for everything else.
    pub confirmed: Option<&'static str>,
}

impl Event {
    pub fn new(action: &'static str, peer: Option<SocketAddr>) -> Self {
        Self {
            action,
            peer,
            agent: None,
            typed: None,
            username: None,
            uid: None,
            token: None,
            target: None,
            waited: None,
            confirmed: None,
        }
    }

    /// For a request authentication has verified: who is asking is known from
    /// the start.
    pub fn for_caller(action: &'static str, peer: Option<SocketAddr>, who: &Authenticated) -> Self {
        let signer = Some(who.access_key.clone());
        let (token, agent) = if who.portal_token { (signer, None) } else { (None, signer) };
        Self {
            username: Some(who.username.clone()),
            uid: Some(who.uid),
            token,
            agent,
            ..Self::new(action, peer)
        }
    }

    pub fn refuse(&self, code: ErrorCode, reason: &str) -> Response {
        self.emit("refused", code.http_status(), reason);
        auth::reply(code)
    }

    /// A refusal authentication has already answered.
    pub fn refused_by(&self, response: Response, reason: &str) -> Response {
        self.emit("refused", response.status(), reason);
        response
    }

    pub fn succeed(&self, status: StatusCode) {
        self.emit("success", status, "-");
    }

    fn emit(&self, outcome: &str, status: StatusCode, reason: &str) {
        let shown = |value: Option<String>| value.unwrap_or_else(|| "-".to_string());
        // The caller's own text is quoted, so it cannot pass for another field.
        let quoted = |value: &Option<String>| value.as_ref().map(|v| format!("{v:?}"));
        tracing::info!(
            target: "audit",
            action = %self.action,
            outcome = %outcome,
            status = status.as_u16(),
            reason = %reason,
            typed = %shown(quoted(&self.typed)),
            username = %shown(self.username.clone()),
            uid = %shown(self.uid.map(|u| u.to_string())),
            token = %shown(self.token.clone()),
            target = %shown(quoted(&self.target)),
            waited_ms = %shown(self.waited.map(|w| w.as_millis().to_string())),
            confirmed = %self.confirmed.unwrap_or("-"),
            agent = %shown(self.agent.clone()),
            peer = %shown(self.peer.map(|p| p.to_string())),
            "{}",
            self.action
        );
    }
}
