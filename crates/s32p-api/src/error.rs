//! The error contract: a closed set of codes, and the body that carries one.

use std::fmt;

use http::StatusCode;
use serde::{Deserialize, Serialize};

/// Every error the admin API can answer with.
///
/// **Closed on purpose.** The alternative — `#[non_exhaustive]`, so the service
/// can add a code without breaking a client's `match` — buys nothing here: all
/// the clients are in this workspace, so there is no version to negotiate, and
/// exhaustiveness is what makes the compiler point at every site that has to
/// decide what a new code means. It is also what lets the SPA's translation
/// catalogue be checked against [`ErrorCode::ALL`] rather than against a grep.
///
/// The wire form is `snake_case`, and it is the form the SPA keys its
/// translations on, so a variant is renamed only with the catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// SigV4 verification failed, or the access key is unknown.
    ///
    /// **One code for both, deliberately.** Distinguishing "no such key" from
    /// "wrong signature" would make the endpoint an oracle for which access keys
    /// exist, to anyone who can reach it — and once the CLI runs on login nodes,
    /// that is every user on the cluster (companion §8.1).
    InvalidCredentials,
    /// The signature is otherwise acceptable but its `x-amz-date` is more than
    /// 15 minutes from the server's clock.
    ///
    /// Distinct from [`Self::InvalidCredentials`] because it is the one
    /// authentication failure with a cause the user can act on — their clock —
    /// and it discloses nothing they did not send: the request carried its own
    /// timestamp. Folding it in would turn "fix your clock" into "your
    /// credentials are wrong", which sends people to rotate a key that works.
    RequestExpired,
    /// The request could not be understood: malformed JSON, a missing field, a
    /// path parameter that is not of the expected shape.
    MalformedRequest,
    /// The request was signed with `UNSIGNED-PAYLOAD`.
    ///
    /// Separate from [`Self::MalformedRequest`] because it is a *client
    /// configuration* error with one specific fix, and the S3 data path accepts
    /// what this endpoint must refuse: here the body is part of the signature,
    /// so an unsigned body means an unauthenticated body (companion §8.1).
    UnsignedPayload,
    /// The body did not hash to the value the signature covered.
    BodyHashMismatch,
    /// No such bucket, key, or other addressed object — or the caller may not
    /// see it. The two are not distinguished, for the same reason
    /// [`Self::InvalidCredentials`] does not distinguish its two causes.
    NotFound,
    /// The caller authenticated, but is not someone this service serves.
    ///
    /// On `POST /v1/auth/login`: the bind succeeded and `required_group` is not
    /// met (companion §8.5). On every other route: the signing key's uid has no
    /// passwd entry — an account removed after the key was issued (§6.1). Only
    /// ever returned once authentication has succeeded, so it tells nothing to
    /// anyone without the credential. The two cases call for different
    /// sentences, and a client picks by which call answered (web UI design
    /// §7.8).
    NotEntitled,
    /// Something failed on the server. The response says nothing more; the
    /// details are in the service's log and audit event.
    Internal,
    /// The service is at its limit for work that reaches the directory, and
    /// refused the request rather than queue it further.
    ///
    /// **Not about this client**: nothing it sent was wrong, and a retry after a
    /// moment may succeed. Distinct from [`Self::TooManyAttempts`], a throttle
    /// aimed at one caller — a client cannot act on "you are sending too much"
    /// and "everyone is" the same way (companion §8.3).
    Overloaded,
    /// The service holds as many sessions as it may, so it can sign nobody in.
    ///
    /// **Distinct from [`Self::Overloaded`], and the difference is the advice.**
    /// `Overloaded` is work queued at this instant: it clears in seconds and a
    /// retry is the right thing to do. This clears only when a session times
    /// out, which can be an hour — so telling somebody to try again in a moment
    /// would be false. It is an operator's condition, and the two stores that
    /// answer it say so in their own logs; nothing is asked of the person who
    /// met it.
    TooManySessions,
    /// This caller has spent its allowance of attempts — logins, and
    /// authentications that failed; the `Retry-After` header says, in seconds,
    /// when there is room for another.
    ///
    /// **About this caller**, unlike [`Self::Overloaded`]: others are served, and
    /// retrying at once fails the same way. Login answers it, and so does a key
    /// operation's password check; so does any route, to a request whose key
    /// would be looked up in the directory, from a source whose failed
    /// authentications have spent its allowance (companion §8.3). A username's
    /// failed logins are never answered with it — they slow the next attempt down
    /// instead, since a refusal keyed on a username would let anyone lock its
    /// owner out (§8.5).
    TooManyAttempts,
    /// The request was addressed to a host name the service is not configured
    /// to answer to (`server_names`).
    ///
    /// Refused before authentication: a request signed for another listener —
    /// the proxy's S3 one, which accepts the same credentials — must not be
    /// replayable here (companion §8.1). For an honest client it means one fix,
    /// the admin URL, which no other code would point at.
    MisdirectedRequest,
    /// The password a key operation carried is wrong.
    ///
    /// The changes that widen reach check the password again (companion §8.6
    /// measure 4): creating and rotating a key, sharing, publishing, turning
    /// anonymous listing on and widening a key's scope. Not [`Self::InvalidCredentials`]: that says the request's
    /// signature was refused, which a client reads as "the login has ended" —
    /// and a typo must not log anyone out. It counts towards the username's
    /// login delay all the same.
    InvalidPassword,
    /// The change widens what somebody can reach, and the request carried no
    /// password for it.
    ///
    /// For the routes where the password is needed only sometimes: enabling
    /// anonymous listing of a public bucket, and widening a key's scope. The
    /// narrowing direction of the same route needs none, so the field is
    /// optional on the wire and this says which case the request was —
    /// a client asks for the password and sends the request again. Never
    /// counts as a failed attempt: nothing was checked.
    PasswordRequired,
    /// A key operation was signed with a long-term key; it needs a portal token.
    ///
    /// Only a login can create, rotate or delete a key, so that a credential that
    /// leaks cannot mint more of itself.
    PortalTokenRequired,
    /// The key name is already a key, or `passwd` gives it to another account
    /// (companion §10.1: `alice-ci` may be a person).
    KeyNameTaken,
    /// The suffix cannot name a key: empty, or outside the access-key charset
    /// once appended to the username.
    InvalidKeyName,
    /// The caller already holds `max_keys_per_user` keys.
    TooManyKeys,
    /// The key changed between reading and writing it, as when two rotations
    /// race; nothing was written, and a retry reads it afresh.
    ConcurrentChange,
    /// A key's scope names a bucket the caller cannot see — one that does not
    /// exist, or is not shared with them. The two are not told apart.
    InvalidScope,
    /// The path addressed is not a directory, or passes something that is not
    /// one.
    ///
    /// Separate from [`Self::NotFound`] because it is the one navigation failure
    /// with an obvious next step — the browse view offers the enclosing
    /// directory, and *jump to path* says "that is a file" rather than "no such
    /// path", which sends people looking for a typo that is not there.
    NotADirectory,
    /// The directory holds more entries than the browse worker lists
    /// (`workers.browse.max_entries`).
    ///
    /// Its own code because the UI must answer it with the jump-to-path box and
    /// not an error toast (web UI design §7.1): nothing is wrong, the directory
    /// is simply too large to page through, and the person already knows where
    /// they are going.
    DirectoryTooLarge,
    /// The caller's own uid may not open or examine the path.
    ///
    /// Distinct from [`Self::NotEntitled`], which is about the caller not being
    /// somebody this service serves, and from [`Self::NotFound`], which would
    /// send them looking for a path that is there: the grant is theirs, the
    /// directory exists, and its mode is what refuses — which they can fix.
    /// Discloses nothing, since the answer is what their own shell would say.
    PermissionDenied,
    /// Browsing is unavailable: not configured, or the proxy could not be
    /// reached, could not start a worker, or did not answer.
    ///
    /// **Not about this caller and not about the path** — a retry in a moment
    /// may succeed, and their other pages still work, which is why it is not
    /// [`Self::Internal`]. The proxy being at its browse-worker cap answers
    /// [`Self::Overloaded`] instead: that one clears as soon as somebody's
    /// worker idles out.
    BrowseUnavailable,
    /// The directory may not be registered because the caller does not own it
    /// (`registration.require_owner`, companion §7.2).
    ///
    /// Its own code because it is the one registration failure with an
    /// explanation the person will otherwise not guess: they can *write* the
    /// directory, and are still refused. Registering it is what decides who
    /// else sees it, and that right belongs to its owner.
    NotTheOwner,
    /// No root the caller holds `browse_register` on contains the path, or the
    /// site's `deny_paths` excludes it (companion §7.2, §9.3).
    ///
    /// Distinct from [`Self::NotFound`], which would send them looking for a
    /// path that is there, and from [`Self::PermissionDenied`], which is the
    /// filesystem's answer: the directory exists and may well be browseable —
    /// registering *there* is what is not allowed, and only an operator can
    /// change that. A path under no root of theirs at all is `not_found`
    /// instead: that one says nothing about what exists.
    NotRegisterable,
    /// The caller already has a bucket of that name, or the name is taken in
    /// their own namespace.
    ///
    /// Only their own namespace, since a name is theirs to choose within it
    /// (companion §4.1): two people may each have a `data`.
    BucketNameTaken,
    /// The name cannot be a bucket's: outside the S3 bucket-name rules, which
    /// this service will not bend, since a name it accepted but a client could
    /// not address would be worse than a refusal.
    InvalidBucketName,
    /// The caller already owns `registration.max_buckets_per_user` buckets.
    ///
    /// Not [`Self::Overloaded`]: nothing is busy, and retrying will not help —
    /// the person unregisters something or asks an operator for more.
    TooManyBuckets,
    /// This caller's uid has sent more requests than its allowance, or has as
    /// many in flight as it may; `Retry-After` says, in seconds, when to try
    /// again.
    ///
    /// **About this caller**, like [`Self::TooManyAttempts`], but for requests
    /// that authenticated: every authenticated route answers it, the reads
    /// included (companion §8.3). Only the uid's own credentials spend the
    /// allowance, so a refusal is never someone else's doing.
    TooManyRequests,
    /// The recipient already has another bucket under the name a share would
    /// give them (companion §4.4). The check route
    /// (`GET …/shares/check`) says which name would do; this is only what a
    /// share answers when it is made anyway.
    ShareNameTaken,
    /// Not someone a bucket may be shared with: a person who cannot log in, a
    /// group that does not exist or that the site does not allow sharing with,
    /// or the caller themselves. **One code for all of them**, so a refusal does
    /// not say which — whether a username can log in is not the sharer's to
    /// learn one reason at a time.
    InvalidRecipient,
    /// The bucket carries `sharing.max_shares_per_bucket` grants already. A
    /// share to many people one by one is a group share waiting to happen.
    TooManyShares,
    /// An alias on a bucket the caller owns. Their own name always outranks an
    /// alias (companion §4.2), so it could never apply; they rename the bucket
    /// instead.
    OwnBucket,
    /// Another bucket is already published under the public name this
    /// publication generated (companion §17.2). Practically impossible with a
    /// random prefix, but the CAS claim says it happened; a retry mints a new
    /// one.
    PublicNameTaken,
    /// The bucket's public name was assigned by the operators (`s32p-ctl
    /// bucket publish --name`), so the owner cannot edit it as a suffix.
    /// Rotating to a random address, the listing switch and unpublishing
    /// still work (design note 2026-12-09, §17.2).
    PublicNameAssigned,
}

impl ErrorCode {
    /// Every variant, for the translation-catalogue check and for tests.
    ///
    /// Kept in sync by `all_is_complete` below, which stops compiling when a
    /// variant is added.
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::InvalidCredentials,
        ErrorCode::RequestExpired,
        ErrorCode::MalformedRequest,
        ErrorCode::UnsignedPayload,
        ErrorCode::BodyHashMismatch,
        ErrorCode::NotFound,
        ErrorCode::NotEntitled,
        ErrorCode::Internal,
        ErrorCode::Overloaded,
        ErrorCode::TooManySessions,
        ErrorCode::TooManyAttempts,
        ErrorCode::MisdirectedRequest,
        ErrorCode::InvalidPassword,
        ErrorCode::PasswordRequired,
        ErrorCode::PortalTokenRequired,
        ErrorCode::KeyNameTaken,
        ErrorCode::InvalidKeyName,
        ErrorCode::TooManyKeys,
        ErrorCode::ConcurrentChange,
        ErrorCode::InvalidScope,
        ErrorCode::NotADirectory,
        ErrorCode::DirectoryTooLarge,
        ErrorCode::PermissionDenied,
        ErrorCode::BrowseUnavailable,
        ErrorCode::NotTheOwner,
        ErrorCode::NotRegisterable,
        ErrorCode::BucketNameTaken,
        ErrorCode::InvalidBucketName,
        ErrorCode::TooManyBuckets,
        ErrorCode::TooManyRequests,
        ErrorCode::ShareNameTaken,
        ErrorCode::InvalidRecipient,
        ErrorCode::TooManyShares,
        ErrorCode::OwnBucket,
        ErrorCode::PublicNameTaken,
        ErrorCode::PublicNameAssigned,
    ];

    /// The wire form — the same string serde produces, and the key the SPA's
    /// translation catalogue uses. Available without serialising, for logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidCredentials => "invalid_credentials",
            ErrorCode::RequestExpired => "request_expired",
            ErrorCode::MalformedRequest => "malformed_request",
            ErrorCode::UnsignedPayload => "unsigned_payload",
            ErrorCode::BodyHashMismatch => "body_hash_mismatch",
            ErrorCode::NotFound => "not_found",
            ErrorCode::NotEntitled => "not_entitled",
            ErrorCode::Internal => "internal",
            ErrorCode::Overloaded => "overloaded",
            ErrorCode::TooManySessions => "too_many_sessions",
            ErrorCode::TooManyAttempts => "too_many_attempts",
            ErrorCode::MisdirectedRequest => "misdirected_request",
            ErrorCode::InvalidPassword => "invalid_password",
            ErrorCode::PasswordRequired => "password_required",
            ErrorCode::PortalTokenRequired => "portal_token_required",
            ErrorCode::KeyNameTaken => "key_name_taken",
            ErrorCode::InvalidKeyName => "invalid_key_name",
            ErrorCode::TooManyKeys => "too_many_keys",
            ErrorCode::ConcurrentChange => "concurrent_change",
            ErrorCode::InvalidScope => "invalid_scope",
            ErrorCode::NotADirectory => "not_a_directory",
            ErrorCode::DirectoryTooLarge => "directory_too_large",
            ErrorCode::PermissionDenied => "permission_denied",
            ErrorCode::BrowseUnavailable => "browse_unavailable",
            ErrorCode::NotTheOwner => "not_the_owner",
            ErrorCode::NotRegisterable => "not_registerable",
            ErrorCode::BucketNameTaken => "bucket_name_taken",
            ErrorCode::InvalidBucketName => "invalid_bucket_name",
            ErrorCode::TooManyBuckets => "too_many_buckets",
            ErrorCode::TooManyRequests => "too_many_requests",
            ErrorCode::ShareNameTaken => "share_name_taken",
            ErrorCode::InvalidRecipient => "invalid_recipient",
            ErrorCode::TooManyShares => "too_many_shares",
            ErrorCode::OwnBucket => "own_bucket",
            ErrorCode::PublicNameTaken => "public_name_taken",
            ErrorCode::PublicNameAssigned => "public_name_assigned",
        }
    }

    /// The status the service answers with, and the status a client may assume
    /// goes with this code.
    ///
    /// In the contract rather than in the service because a server that answers
    /// 404 and a client that reads it as a transport failure is precisely the
    /// drift this crate exists to prevent. The mapping is many-to-one: several
    /// codes share a status, and the code is the part clients branch on.
    pub const fn http_status(self) -> StatusCode {
        match self {
            ErrorCode::InvalidCredentials | ErrorCode::RequestExpired => StatusCode::UNAUTHORIZED,
            ErrorCode::MalformedRequest
            | ErrorCode::UnsignedPayload
            | ErrorCode::BodyHashMismatch => StatusCode::BAD_REQUEST,
            ErrorCode::NotFound => StatusCode::NOT_FOUND,
            ErrorCode::NotEntitled => StatusCode::FORBIDDEN,
            ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::Overloaded | ErrorCode::TooManySessions | ErrorCode::BrowseUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            ErrorCode::NotADirectory => StatusCode::CONFLICT,
            ErrorCode::DirectoryTooLarge => StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::PermissionDenied => StatusCode::FORBIDDEN,
            ErrorCode::TooManyAttempts | ErrorCode::TooManyRequests => {
                StatusCode::TOO_MANY_REQUESTS
            }
            ErrorCode::MisdirectedRequest => StatusCode::MISDIRECTED_REQUEST,
            ErrorCode::InvalidPassword
            | ErrorCode::PasswordRequired
            | ErrorCode::PortalTokenRequired => StatusCode::FORBIDDEN,
            ErrorCode::NotTheOwner | ErrorCode::NotRegisterable => StatusCode::FORBIDDEN,
            ErrorCode::InvalidBucketName => StatusCode::BAD_REQUEST,
            ErrorCode::BucketNameTaken | ErrorCode::TooManyBuckets => StatusCode::CONFLICT,
            ErrorCode::KeyNameTaken | ErrorCode::TooManyKeys | ErrorCode::ConcurrentChange => {
                StatusCode::CONFLICT
            }
            ErrorCode::InvalidKeyName | ErrorCode::InvalidScope => StatusCode::BAD_REQUEST,
            ErrorCode::ShareNameTaken | ErrorCode::TooManyShares => StatusCode::CONFLICT,
            ErrorCode::PublicNameTaken | ErrorCode::PublicNameAssigned => StatusCode::CONFLICT,
            ErrorCode::InvalidRecipient | ErrorCode::OwnBucket => StatusCode::UNPROCESSABLE_ENTITY,
        }
    }
}

impl fmt::Display for ErrorCode {
    /// The code itself. Not a sentence — see the crate docs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The body of every error response.
///
/// `{"error": "not_found"}`, and nothing that needs translating. A variable part
/// of a message belongs in a structured field on a response type, not in this
/// envelope: the moment the envelope can carry a sentence, one appears.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub error:      ErrorCode,
    /// Correlation handle for the service's audit event and log lines, echoed so
    /// a user reporting a failure can be tied to the record of it.
    ///
    /// Optional and omitted from the wire when absent, so it costs nothing where
    /// it is not set. **Beyond what the design specifies** — companion §8.3
    /// requires a structured audit event per mutation with its outcome, but says
    /// nothing about how a user's report reaches it, and without a handle it
    /// does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl ApiError {
    pub fn new(error: ErrorCode) -> Self {
        Self { error, request_id: None }
    }

    pub fn with_request_id(error: ErrorCode, request_id: impl Into<String>) -> Self {
        Self { error, request_id: Some(request_id.into()) }
    }

    pub fn http_status(&self) -> StatusCode {
        self.error.http_status()
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.request_id {
            Some(id) => write!(f, "{} (request {id})", self.error),
            None => write!(f, "{}", self.error),
        }
    }
}

impl std::error::Error for ApiError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wire_form_is_the_documented_one() {
        // Pinned because the SPA keys its translations on these strings and the
        // design quotes this exact body (web UI design §4.1).
        let body = serde_json::to_string(&ApiError::new(ErrorCode::InvalidCredentials)).unwrap();
        assert_eq!(body, r#"{"error":"invalid_credentials"}"#);
    }

    #[test]
    fn a_request_id_rides_along_when_set_and_is_absent_otherwise() {
        let with = ApiError::with_request_id(ErrorCode::Internal, "r-1");
        assert_eq!(
            serde_json::to_string(&with).unwrap(),
            r#"{"error":"internal","request_id":"r-1"}"#
        );

        let without = serde_json::to_string(&ApiError::new(ErrorCode::Internal)).unwrap();
        assert!(!without.contains("request_id"), "an unset id must not appear: {without}");

        // And a body written without the field still parses.
        let back: ApiError = serde_json::from_str(&without).unwrap();
        assert_eq!(back, ApiError::new(ErrorCode::Internal));
    }

    #[test]
    fn every_code_round_trips_through_its_wire_form() {
        for &code in ErrorCode::ALL {
            let json = serde_json::to_string(&code).unwrap();
            assert_eq!(json, format!("\"{}\"", code.as_str()), "as_str must match serde");
            let back: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, code);
        }
    }

    #[test]
    fn an_unknown_code_is_refused() {
        // The set is closed: a client that silently accepted a code it has no
        // translation for would render a blank space instead of failing.
        assert!(serde_json::from_str::<ErrorCode>(r#""teapot""#).is_err());
    }

    #[test]
    fn all_is_complete() {
        // The match below stops compiling when a variant is added, which is what
        // keeps `ALL` honest; the count then forces a look at the list itself.
        for &code in ErrorCode::ALL {
            match code {
                ErrorCode::InvalidCredentials
                | ErrorCode::RequestExpired
                | ErrorCode::MalformedRequest
                | ErrorCode::UnsignedPayload
                | ErrorCode::BodyHashMismatch
                | ErrorCode::NotFound
                | ErrorCode::NotEntitled
                | ErrorCode::Internal
                | ErrorCode::Overloaded
                | ErrorCode::TooManySessions
                | ErrorCode::TooManyAttempts
                | ErrorCode::MisdirectedRequest
                | ErrorCode::InvalidPassword
                | ErrorCode::PasswordRequired
                | ErrorCode::PortalTokenRequired
                | ErrorCode::KeyNameTaken
                | ErrorCode::InvalidKeyName
                | ErrorCode::TooManyKeys
                | ErrorCode::ConcurrentChange
                | ErrorCode::InvalidScope
                | ErrorCode::NotADirectory
                | ErrorCode::DirectoryTooLarge
                | ErrorCode::PermissionDenied
                | ErrorCode::BrowseUnavailable
                | ErrorCode::NotTheOwner
                | ErrorCode::NotRegisterable
                | ErrorCode::BucketNameTaken
                | ErrorCode::InvalidBucketName
                | ErrorCode::TooManyBuckets
                | ErrorCode::TooManyRequests
                | ErrorCode::ShareNameTaken
                | ErrorCode::InvalidRecipient
                | ErrorCode::TooManyShares
                | ErrorCode::OwnBucket
                | ErrorCode::PublicNameTaken
                | ErrorCode::PublicNameAssigned => {}
            }
        }
        assert_eq!(ErrorCode::ALL.len(), 36, "a new variant belongs in ALL too");

        // No duplicates, and no two variants sharing a wire form.
        let mut seen: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before, "two codes share a wire form");
    }

    #[test]
    fn no_error_code_maps_to_a_success_status() {
        for &code in ErrorCode::ALL {
            let status = code.http_status();
            assert!(
                status.is_client_error() || status.is_server_error(),
                "{code} maps to {status}, which is not an error"
            );
        }
    }

    /// The two "nothing is wrong with your request, come back later" codes are
    /// a pair, and the difference between them is the only reason both exist.
    #[test]
    fn a_busy_service_and_a_full_one_are_not_the_same_answer() {
        // Both are 503: a client retrying either is not doing anything wrong.
        assert_eq!(ErrorCode::Overloaded.http_status(), ErrorCode::TooManySessions.http_status());
        // But they are distinct on the wire, because the advice differs —
        // `overloaded` clears in seconds, a full store clears when a session
        // times out, which can be an hour.
        assert_ne!(ErrorCode::Overloaded.as_str(), ErrorCode::TooManySessions.as_str());
        assert_eq!(ErrorCode::TooManySessions.as_str(), "too_many_sessions");
    }
}
