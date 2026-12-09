//! `POST /v1/auth/login` and `POST /v1/auth/logout`.
//!
//! Logout has neither a request nor a response body: it is signed with the
//! portal token it ends, and answers `204 No Content`.

use std::fmt;

use serde::{Deserialize, Serialize};

/// `POST /v1/auth/login`: a username, and the password that proves it.
///
/// The one request body on this API that carries a password. The service checks
/// it and drops it — never logged, never stored — and its `Debug` form does not
/// show it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A portal token (companion §10.3): an S3-shaped credential for this API and
/// nothing else. The proxy's S3 listener cannot resolve it.
///
/// Not a long-term key. Login never creates one, and this response never
/// carries a long-term key's secret (web UI design §7.5).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginResponse {
    pub access_key:            String,
    pub secret_key:            String,
    /// The username the service authenticated, as the system spells it — which
    /// may not be what was typed (`Alice` for `alice`). What a client shows.
    pub username:              String,
    /// Unused this long, the token expires. Every request it signs starts the
    /// count again.
    pub idle_timeout_secs:     u64,
    /// When the token expires however much it is used, in seconds since the Unix
    /// epoch.
    pub expires_at_epoch_secs: u64,
}

/// `GET` and `DELETE /v1/auth/confirmation`: the signing token's *recently
/// confirmed* window (design note 2026-12-09).
///
/// Within it, a change that needs the password but issues no secret — a share,
/// a publish, turning listing on, widening a key's scope — may leave the
/// password out. Only a login the web UI relayed ever has one; `s32p login`'s
/// token never does, and creating or rotating a key always wants the password.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    /// Until when it is open, in seconds since the Unix epoch. Absent while it
    /// is closed — never opened, run out, or ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_until_epoch_secs: Option<u64>,
    /// How long a password opens it for (`confirm_window_secs`); `0` when this
    /// token can never have one.
    pub window_secs:                u64,
}

impl fmt::Debug for LoginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResponse")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("username", &self.username)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_request_is_a_username_and_a_password_and_nothing_else() {
        let request: LoginRequest =
            serde_json::from_str(r#"{"username":"alice","password":"pw"}"#).unwrap();
        assert_eq!((request.username.as_str(), request.password.as_str()), ("alice", "pw"));

        let extra = r#"{"username":"alice","password":"pw","uid":0}"#;
        assert!(
            serde_json::from_str::<LoginRequest>(extra).is_err(),
            "an unknown field is refused"
        );
    }

    #[test]
    fn debug_output_never_shows_the_password_or_the_secret() {
        let request = LoginRequest { username: "alice".into(), password: "hunter2".into() };
        let shown = format!("{request:?}");
        assert!(!shown.contains("hunter2") && shown.contains("alice"), "{shown}");

        let response = LoginResponse {
            access_key:            "ASIAEXAMPLE".into(),
            secret_key:            "token-secret".into(),
            username:              "alice".into(),
            idle_timeout_secs:     3600,
            expires_at_epoch_secs: 1,
        };
        let shown = format!("{response:?}");
        assert!(!shown.contains("token-secret") && shown.contains("ASIAEXAMPLE"), "{shown}");
    }
}
