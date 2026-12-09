pub mod cache;
pub mod directory;
pub mod openbao_client;

// TTL cache decorator over the Directory trait.
pub use cache::{CacheConfig, CachingDirectory};
// Existing re-exports
// Shared helpers / DTOs
// layout.rs API (so admin can import from s32p_directory::DirectoryLayout etc if you want)
pub use directory::{
    AdminDirectory, BrowseRootDirectory, Directory, PersonDirectory, ProxyDirectory, browse, file,
    file::{
        DirectoryFileV1, load_directory_yaml_file, parse_directory_yaml_str,
        render_directory_yaml_string, save_directory_yaml_file,
    },
    layout,
    layout::{
        DirectoryLayout, IndexDoc, KeyIndexDoc, PUBLIC_PREFIX_LEN, check_owned_names_unique,
        check_public_names_unique, inherit_acl_created_at, looks_like_random_public_name,
        normalize_acl, owned_name_conflicts, principal_key, public_name_conflicts,
        validate_access_key, validate_acl, validate_assigned_public_name, validate_bucket_id,
        validate_bucket_name, validate_principal, validate_public_doc,
    },
    openbao, posix_groups, posix_users, resolve,
    resolve::{
        Caller, Candidate, Grant, NameRank, NameSource, Resolved, Shadowed, effective_grant,
        resolve_in_memory, resolve_visible,
    },
    types,
    types::{
        AccessLevel, AclEntry, AliasDoc, BrowseAclEntry, BrowseGrant, BrowseRootDoc,
        BrowseRootView, BucketDoc, BucketView, KeyKind, Principal, PublicBucketView, PublicDoc,
        UserDoc, now_unix,
    },
    yaml,
};
// openbao client API
pub use openbao_client::{OpenBaoAuth, OpenBaoClient};
