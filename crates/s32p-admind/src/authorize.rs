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
//! **The rule (design note 2026-12-09): the password for every change that
//! widens reach, and only for those.** Every change still needs a portal
//! token, so a long-term key that leaked can make none of them.
//!
//! - **Issuing a secret** (`crate::credentials`): creating a key and giving one
//!   a new secret. A permanent credential is the one thing a session must
//!   never be able to turn itself into.
//! - **Giving someone else access**: a share, or a change to one
//!   (`crate::shares`), and publishing (`crate::public`).
//! - **Widening what already reaches**: turning a public bucket's anonymous
//!   listing on (`crate::public`), and widening a key's scope
//!   (`crate::credentials`). The same routes narrow without one, so the field
//!   is optional there and its absence on a widening is `password_required`.
//!
//! Not held to it, because they only take reach away or keep it with the
//! person: registering a directory (reachable by its owner's own keys alone),
//! unregistering, deleting a key, withdrawing a share, unpublishing, renaming
//! or rotating a public name, narrowing a scope. A stolen session can do
//! damage with these — cut collaborators off, break a pipeline — but it can
//! read nothing it could not read before.
//!
//! **Order.** A route calls [`provider`] before it reads a password and
//! [`recheck`] after everything it could refuse anyway — a malformed body, a
//! name that cannot exist, a path outside the caller's roots. So no refusal a
//! route would have made regardless costs a password attempt, and none of them
//! waits out a username's login delay. There is deliberately no helper that
//! does both in one call: it would invite that order to be lost.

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
            event.confirmed = Some("password");
            // A password that checked out opens the token's window — or does
            // nothing, for a token the web UI did not relay (`crate::tokens`).
            login.tokens.confirm(&who.access_key);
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

/// For a change that widens reach but issues no secret — a share, a publish,
/// turning listing on, widening a scope: the password if one came, and
/// otherwise a window a password opened a moment ago on this same token
/// (design note 2026-12-09). Neither is `password_required`, which costs no
/// attempt: nothing was checked.
///
/// **Not for issuing a secret.** Creating or rotating a key calls [`recheck`]
/// itself and always wants the password typed.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
pub async fn step_up(
    login: &LoginState,
    who: &Authenticated,
    password: Option<String>,
    place: Option<&Place>,
    event: &mut Event,
) -> Result<(), Response> {
    match password {
        Some(password) => recheck(login, who, &password, place, event).await.map(drop),
        None if login.tokens.confirmed(&who.access_key) => {
            event.confirmed = Some("window");
            Ok(())
        }
        None => Err(event.refuse(ErrorCode::PasswordRequired, "no password and no open window")),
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
            service: false,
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
