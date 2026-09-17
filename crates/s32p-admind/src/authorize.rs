//! What authorises a change: a **portal token**, and the **password** checked
//! again (companion §8.6 measure 4).
//!
//! Both halves are needed, and each answers something the other cannot. The
//! token says *who* — it was issued to a login and is short-lived, so a leaked
//! long-term key cannot sign a change with it. The password *authorises* — it is
//! the one thing a web UI holding its users' tokens does not have, so a
//! compromised relay cannot act for them.
//!
//! The password is checked the way login checks it: the same provider, the same
//! per-username delay, and a ceiling per caller ([`recheck`]). A wrong one is
//! `invalid_password`, never `invalid_credentials`, which a client reads as an
//! ended login.
//!
//! Two kinds of route are held to this:
//!
//! - **A change to a credential** (`crate::credentials`): creating, rotating or
//!   deleting a key mints or reveals a secret, so nothing that leaks may do it.
//! - **A registration** (companion §7.2, phase 4): registering a directory
//!   makes the caller the party who decides who else sees it, and it widens what
//!   the person's credentials can reach — a bucket is how data on the filesystem
//!   becomes readable over S3 at all. A credential that leaked must be able to
//!   widen neither its own reach nor its holder's exposure, which is the same
//!   reason it may not mint another credential.
//!
//! **Order.** A route calls [`provider`] before it reads a password and
//! [`recheck`] after everything it could refuse anyway — a malformed body, a
//! name that cannot exist, a path outside the caller's roots. So no refusal a
//! route would have made regardless costs a password attempt, and none of them
//! waits out a username's login delay. There is deliberately no helper that
//! does both in one call: it would invite that order to be lost.
//!
//! Setting a scope is the one change that carries no password: it can only
//! narrow a key, and the token alone stops a leaked key unscoping itself. See
//! `crate::credentials`.

use axum::response::Response;
use http::{HeaderValue, header::RETRY_AFTER};
use s32p_api::ErrorCode;

use crate::{
    audit::Event,
    auth::Authenticated,
    login::{self, LoginState},
    provider::Person,
    ratelimit::{Place, SourceKey, TooManyWaiting},
};

/// The first refusals of any change: nothing to check a password with, or a
/// caller not signing with a portal token.
///
/// A service with no login provider configured cannot check a password, so it
/// does not serve the routes that need one at all — `not_found`, the same answer
/// as a route that does not exist, since for this deployment it does not.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
pub fn provider<'a>(
    login: Option<&'a LoginState>,
    who: &Authenticated,
    event: &Event,
) -> Result<&'a LoginState, Response> {
    let Some(login) = login else {
        return Err(event.refuse(ErrorCode::NotFound, "no login provider"));
    };
    if !who.portal_token {
        return Err(event.refuse(ErrorCode::PortalTokenRequired, "signed with a long-term key"));
    }
    Ok(login)
}

/// The password, checked again, for the person the portal token names: login's
/// own check, with login's limits.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
pub async fn recheck(
    login: &LoginState,
    who: &Authenticated,
    password: &str,
    place: Option<&Place>,
    event: &mut Event,
) -> Result<Person, Response> {
    let source = SourceKey::Agent(who.uid);
    if let Err(retry) = login.limits.admit(&source) {
        let mut refused = event.refuse(ErrorCode::TooManyAttempts, "caller over its ceiling");
        refused
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(login::retry_after_secs(retry)));
        return Err(refused);
    }
    // Not held through a password delay: see `Place`.
    if let Some(place) = place {
        place.release();
    }
    let turn = match login.limits.wait_turn(&who.username, &source).await {
        Ok(turn) => {
            event.waited = Some(turn.waited);
            turn
        }
        Err(TooManyWaiting) => {
            return Err(event.refuse(ErrorCode::Overloaded, "too many password checks waiting"));
        }
    };

    match login::check(login, &who.username, password, event).await {
        Ok(person) => {
            turn.succeeded();
            if person.uid != who.uid {
                // The name is another account now than when the token was issued.
                return Err(event.refuse(ErrorCode::NotEntitled, "the username is another uid"));
            }
            Ok(person)
        }
        Err((ErrorCode::InvalidCredentials, reason)) => {
            turn.failed();
            Err(event.refuse(ErrorCode::InvalidPassword, reason))
        }
        Err((code, reason)) => {
            if code == ErrorCode::NotEntitled {
                turn.succeeded();
            }
            Err(event.refuse(code, reason))
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;

    use super::*;

    fn who(portal_token: bool) -> Authenticated {
        Authenticated {
            access_key: "alice".to_string(),
            username: "alice".to_string(),
            uid: 1000,
            portal_token,
        }
    }

    #[test]
    fn without_a_login_provider_there_is_nothing_to_authorise_a_change_with() {
        // Answered before the token is even looked at: this deployment cannot
        // check a password, so it does not serve a route that needs one — the
        // same answer as a route that does not exist.
        for signed_with_a_token in [true, false] {
            let who = who(signed_with_a_token);
            let event = Event::for_caller("test", None, &who);
            let Err(refused) = provider(None, &who, &event) else {
                panic!("a service with no provider must refuse a change");
            };
            assert_eq!(refused.status(), StatusCode::NOT_FOUND);
        }
    }
}
