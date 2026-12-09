//! The contract for the `s32p-admind` admin API: the request and response
//! types, the error codes, and — behind the `client` feature — a thin signing
//! client.
//!
//! # Why this is a crate of its own
//!
//! There are at least three compile-time consumers of this API — the service
//! (`s32p-admind`), the user CLI (`s32p`) and the web UI backend
//! (`s32p-webui`) — and the whole reason the backend is written in Rust is that
//! a breaking change to the API should be a **compile error in the same
//! commit**, not a runtime surprise found in staging. That property needs the
//! types to live somewhere all three can depend on, which means somewhere that
//! is *not* the service: a client must never depend on the service
//! implementation.
//!
//! The crate may depend on `s32p-directory` for the shared domain types
//! (`AccessLevel`, `Principal`, `BucketView`, …). Re-declaring them here to keep
//! the dependency list short would reintroduce exactly the drift this crate
//! exists to prevent.
//!
//! # Two rules every type here follows
//!
//! **No user-visible sentence is ever composed server-side.** The API answers
//! `{"error": "not_found"}`, never prose. Localisation is the SPA's job, and it
//! cannot do it if the server has already chosen a language — so an error is a
//! code from a closed set ([`ErrorCode`]) and any variable part of a message is
//! a *structured field*, never interpolated text. See the web UI design §6.3;
//! the practical consequence is that [`ErrorCode::ALL`] is the list the
//! translation catalogue is checked against, so a code with no translation fails
//! the build instead of rendering as a blank space.
//!
//! **One call per page, and never a call per row.** Response types are shaped by
//! what a page needs, not by what is convenient to serialise: a page that shows
//! buckets and the conflicts among them gets both in one response. See the web
//! UI design §7.0.
//!
//! # Scope
//!
//! This crate grows one phase at a time. It carries the types for endpoints that
//! exist, not the whole surface sketched in the companion design's §8.2 —
//! request types for endpoints whose semantics are still undecided would be
//! guesses with no server, no client and no test to keep them honest.

mod auth;
mod browse;
mod buckets;
#[cfg(feature = "client")]
mod client;
mod credentials;
mod error;
pub mod paths;
mod public;
mod shares;
mod site;
mod suggest;

pub use auth::{Confirmation, LoginRequest, LoginResponse};
pub use browse::{
    BrowseEntry, BrowseEntryMeta, BrowseListing, BrowseQuery, BrowseResponse, BrowseRoot, BrowseVia,
};
pub use buckets::{
    BucketEntry, BucketsResponse, ConflictEntry, ConflictsResponse, RegisterRequest,
    RegisteredBucket, UnregisteredBucket, UserRef,
};
#[cfg(feature = "client")]
pub use client::{Client, ClientError, Credentials, POOL_IDLE_TIMEOUT, Trust, admin_base_url};
pub use credentials::{
    CreateKeyRequest, IssuedKey, KeyView, KeysResponse, PasswordRequest, ScopeRequest,
};
pub use error::{ApiError, ErrorCode};
pub use public::{
    PUBLIC_PREFIX_LEN, PublicResult, PublicUpdateRequest, PublishRequest, RotateRequest,
    UnpublishedResult, compose_public_name, split_public_name,
};
/// The domain types the responses carry, so that a client can name them without
/// a dependency of its own on `s32p-directory` — and cannot pick a different
/// version of them than the contract's.
///
/// `validate_access_key` and `validate_bucket_id` are here for the same reason
/// and one more: a client that puts either in a path needs it.
/// [`paths::credential`], [`paths::bucket`] and their neighbours substitute the
/// value into the path and do not escape it, so one outside this character set
/// could aim a signed request at another route.
pub use s32p_directory::{
    AccessLevel, BrowseGrant, NameSource, Principal, validate_access_key, validate_bucket_id,
};
pub use shares::{
    AliasRequest, AliasResult, NotARecipient, Recipient, RevokedShare, ShareCheckQuery,
    ShareCheckResponse, ShareEntry, ShareRequest, ShareResult, SharesResponse,
};
pub use site::S3Facts;
pub use suggest::{MIN_QUERY_CHARS, SuggestQuery, SuggestResponse, Suggestion};
