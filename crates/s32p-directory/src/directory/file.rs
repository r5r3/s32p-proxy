use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions, Permissions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::directory::types::{AliasDoc, BrowseRootDoc, BucketDoc, UserDoc};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DirectoryFileV1 {
    pub version:      u32,
    #[serde(default)]
    pub users:        Vec<UserDoc>,
    #[serde(default)]
    pub buckets:      Vec<BucketDoc>,
    /// Where people may browse and register (companion §9), apart from
    /// `buckets`: a loader older than roots ignores the key, and none of them
    /// reaches bucket resolution.
    ///
    /// Skipped when empty, so rewriting an existing file adds no key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub browse_roots: Vec<BrowseRootDoc>,
    /// Local bucket names, per uid. Keyed by uid rather than username to match
    /// `aliases/<uid>` in the OpenBao layout and the uid the resolver works
    /// from; a YAML directory may also hold synthetic users with no passwd
    /// entry to resolve a name against.
    ///
    /// Skipped when empty so `s32p-ctl` rewriting the file does not add a key
    /// to every existing operator's directory.yaml.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases:      BTreeMap<u32, AliasDoc>,
}

impl DirectoryFileV1 {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(anyhow!(
                "unsupported directory file version {} (expected 1)",
                self.version
            ));
        }
        for u in &self.users {
            // Access key doubles as a KV path segment and must match the ACL
            // access-key principal allowlist so every user can be named by a
            // grant. Rejects empty too.
            crate::directory::layout::validate_access_key(&u.access_key)
                .with_context(|| format!("user {}", u.username))?;
            // A kind nobody knows is kept where a *newer build* wrote it
            // (`KeyKind`), but this file is written by hand: here it is a
            // misspelling, and one that would quietly take the key out of its
            // person's hands.
            if let crate::KeyKind::Other(kind) = &u.kind {
                return Err(anyhow!(
                    "user {}: {kind:?} is not a key kind; write long_term or service",
                    u.username
                ));
            }
        }
        for b in &self.buckets {
            crate::directory::layout::validate_bucket_id(&b.id)?;
            crate::directory::layout::validate_bucket_name(&b.name)
                .with_context(|| format!("bucket id {}", b.id))?;
            crate::directory::layout::validate_acl(&b.acl)
                .with_context(|| format!("bucket {} ({})", b.id, b.name))?;
            // The public name is staged as the public worker's directory name
            // and served to anonymous S3 clients, so it is held to exactly the
            // same rules as a canonical name (companion §17.2).
            if let Some(public) = &b.public {
                crate::directory::layout::validate_public_doc(public)
                    .with_context(|| format!("bucket {} ({})", b.id, b.name))?;
            }
        }
        for root in &self.browse_roots {
            crate::directory::browse::validate_browse_root(root)?;
        }
        // An alias becomes a `BucketView::bucket_name`, which is staged as a
        // directory name and served to S3 clients, so it is held to exactly the
        // same rules as a canonical name. An alias pointing at a bucket id that
        // does not exist is *not* an error here — see `yaml`: it is inert, and
        // failing the whole load over one stale entry would take down access to
        // every unrelated bucket.
        for (uid, doc) in &self.aliases {
            for (bucket_id, name) in &doc.names {
                crate::directory::layout::validate_bucket_name(name)
                    .with_context(|| format!("alias for uid {uid}, bucket {bucket_id}"))?;
            }
        }
        Ok(())
    }
}

pub fn parse_directory_yaml_str(s: &str) -> Result<DirectoryFileV1> {
    let doc: DirectoryFileV1 = serde_yaml::from_str(s).context("parse directory yaml")?;
    doc.validate()?;
    Ok(doc)
}

pub fn render_directory_yaml_string(doc: &DirectoryFileV1) -> Result<String> {
    doc.validate()?;
    serde_yaml::to_string(doc).context("render directory yaml")
}

pub fn load_directory_yaml_file(path: &str) -> Result<DirectoryFileV1> {
    let s =
        fs::read_to_string(path).with_context(|| format!("read directory yaml file: {path}"))?;
    parse_directory_yaml_str(&s)
}

/// Write the directory file at mode 0600. New files are created with the
/// strict mode from the outset (no transient world-readable window);
/// existing files have their mode tightened after write.
///
/// The proxy rejects directory files with group/other bits at startup
/// (see `s32p_support::secret_file::stat_or_reject`),
/// so any operator path that creates or updates the file must land here.
pub fn save_directory_yaml_file(path: &str, doc: &DirectoryFileV1) -> Result<()> {
    let s = render_directory_yaml_string(doc)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("open directory yaml file: {path}"))?;
    f.write_all(s.as_bytes())
        .with_context(|| format!("write directory yaml file: {path}"))?;
    fs::set_permissions(path, Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 directory yaml file: {path}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "version: 1\nusers: []\nbuckets: []\n";

    #[test]
    fn a_bucket_id_that_is_not_one_path_segment_is_refused() {
        // Stored, every route built from it was malformed, and a `..` in it
        // broke the request's signature (phase 5.8).
        for bad in ["a/b", "..", ".hidden", "a b"] {
            let yaml = format!(
                "version: 1\nusers: []\nbuckets:\n  - id: \"{bad}\"\n    name: data\n    \
                 data_path: /d\n    acl: []\n"
            );
            let err = parse_directory_yaml_str(&yaml)
                .expect_err(&format!("bucket id {bad:?} must be refused"));
            assert!(format!("{err:#}").contains("invalid bucket id"), "{bad:?}: {err:#}");
        }
    }

    #[test]
    fn a_misspelled_key_kind_is_refused_where_a_person_wrote_it() {
        // Kept where a newer build wrote it, so that the key keeps working; a
        // typo in a hand-written file is a key its person silently cannot
        // manage, and is said so here.
        let yaml = "version: 1\nusers:\n  - access_key: alice\n    secret_key: s\n    \
                    username: alice\n    uid: 1000\n    gid: 1000\n    kind: servcie\n\
                    buckets: []\n";
        let err = parse_directory_yaml_str(yaml).expect_err("a misspelled kind must be refused");
        assert!(format!("{err:#}").contains(r#""servcie" is not a key kind"#), "{err:#}");

        for good in ["long_term", "service"] {
            let yaml = yaml.replace("servcie", good);
            parse_directory_yaml_str(&yaml).unwrap_or_else(|e| panic!("{good}: {e:#}"));
        }
    }

    #[test]
    fn a_document_without_aliases_loads_and_renders_without_the_key() {
        let doc = parse_directory_yaml_str(MINIMAL).expect("parse");
        assert!(doc.aliases.is_empty());
        let out = render_directory_yaml_string(&doc).expect("render");
        assert!(
            !out.contains("aliases"),
            "an empty alias map must not appear in the rendered file, so that \
             rewriting an existing directory.yaml produces no spurious diff: {out}"
        );
    }

    #[test]
    fn aliases_round_trip() {
        let src = "version: 1\nusers: []\nbuckets: []\naliases:\n  1000:\n    names:\n      b-1: my-name\n";
        let doc = parse_directory_yaml_str(src).expect("parse");
        assert_eq!(doc.aliases[&1000].names["b-1"], "my-name");

        let out = render_directory_yaml_string(&doc).expect("render");
        let again = parse_directory_yaml_str(&out).expect("reparse");
        assert_eq!(
            again.aliases.keys().collect::<Vec<_>>(),
            doc.aliases.keys().collect::<Vec<_>>()
        );
        assert_eq!(again.aliases[&1000].names, doc.aliases[&1000].names);
    }

    #[test]
    fn a_share_as_in_a_hand_edited_document_is_rejected() {
        // The loader is the trust boundary for a hand-editable backend: a
        // `share_as` reaches the recipient as their `BucketView::bucket_name`,
        // and one the worker's staging step refuses costs them every bucket they
        // have. `validate_acl` enforces it; this pins the YAML path to it.
        const SRC: &str = r#"
version: 1
users: []
buckets:
  - id: b1
    name: real-name
    data_path: /d
    acl: [{principal: {type: uid, uid: 1000}, access: read_only, share_as: "../../UP PER"}]
"#;
        let err = parse_directory_yaml_str(SRC).expect_err("a bad share_as must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("share_as for uid:1000"),
            "the error should name the offending grant: {msg}"
        );
    }

    #[test]
    fn browse_roots_round_trip_and_a_file_without_them_gains_no_key() {
        const SRC: &str = "version: 1\nusers: []\nbuckets: []\nbrowse_roots:\n  - id: scratch\n    name: scratch\n    path: /scratch\n    acl: [{principal: {type: group_name, name: physics}, grant: browse_register}]\n";
        let doc = parse_directory_yaml_str(SRC).expect("parse");
        assert_eq!(
            doc.browse_roots[0].acl[0].grant,
            crate::directory::types::BrowseGrant::BrowseRegister
        );
        let again = parse_directory_yaml_str(&render_directory_yaml_string(&doc).unwrap()).unwrap();
        assert_eq!(again.browse_roots, doc.browse_roots);

        let rendered =
            render_directory_yaml_string(&parse_directory_yaml_str(MINIMAL).unwrap()).unwrap();
        assert!(!rendered.contains("browse_roots"), "{rendered}");
    }

    #[test]
    fn a_browse_root_granted_to_an_access_key_in_a_hand_edited_document_is_rejected() {
        const SRC: &str = "version: 1\nbrowse_roots:\n  - id: scratch\n    name: scratch\n    path: /scratch\n    acl: [{principal: {type: access_key, access_key: alice}, grant: browse}]\n";
        let shown = format!("{:#}", parse_directory_yaml_str(SRC).unwrap_err());
        assert!(shown.contains("browse root scratch") && shown.contains("access key"), "{shown}");
    }

    #[test]
    fn a_public_name_in_a_hand_edited_document_is_rejected_and_a_good_one_round_trips() {
        // The public name is the anonymous address and is staged as a
        // directory name; the loader is the trust boundary for a hand-editable
        // backend, so it enforces the bucket-name rules here (§17.2).
        const BAD: &str = r#"
version: 1
users: []
buckets:
  - id: b1
    name: data
    data_path: /d
    public: {name: "../UP PER", published_at: 1700000000, published_by: alice}
"#;
        let err = parse_directory_yaml_str(BAD).expect_err("a bad public name must be rejected");
        let msg = format!("{err:#}");
        assert!(msg.contains("bucket b1"), "the error should name the bucket: {msg}");
        assert!(msg.contains("public name"), "and the field: {msg}");

        const GOOD: &str = r#"
version: 1
users: []
buckets:
  - id: b1
    name: data
    data_path: /d
    public: {name: "k3x9v2-data", published_at: 1700000000, published_by: alice}
"#;
        let doc = parse_directory_yaml_str(GOOD).expect("a well-formed public name parses");
        let public = doc.buckets[0].public.as_ref().unwrap();
        assert_eq!((public.name.as_str(), public.published_by.as_str()), ("k3x9v2-data", "alice"));
        assert!(!public.listable, "listing is off unless the document says so");
        let again = parse_directory_yaml_str(&render_directory_yaml_string(&doc).unwrap()).unwrap();
        assert_eq!(again.buckets[0].public, doc.buckets[0].public, "and round-trips");

        // … and a document that says so gets it.
        let listable = GOOD.replace("published_by: alice}", "published_by: alice, listable: true}");
        let doc = parse_directory_yaml_str(&listable).unwrap();
        assert!(doc.buckets[0].public.as_ref().unwrap().listable);
    }

    #[test]
    fn an_alias_name_is_held_to_the_bucket_name_rules() {
        // An alias becomes a staged directory name and an S3 bucket name, so
        // anything a canonical name may not be, an alias may not be either.
        for bad in ["x", "UPPER", "has/slash", "..", "-leading", "trailing-"] {
            let src = format!(
                "version: 1\nusers: []\nbuckets: []\naliases:\n  1000:\n    names:\n      b-1: \"{bad}\"\n"
            );
            let err = parse_directory_yaml_str(&src)
                .expect_err(&format!("alias name {bad:?} must be rejected"));
            let msg = format!("{err:#}");
            assert!(
                msg.contains("alias for uid 1000"),
                "the error should say which alias is at fault: {msg}"
            );
        }
    }
}
