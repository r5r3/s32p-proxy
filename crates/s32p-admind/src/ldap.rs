//! The `ldap` login provider: a simple bind as the user, over TLS (companion
//! §8.5).
//!
//! Of §8.5's pitfalls, the ones closed here — login closes the others before a
//! provider is asked:
//!
//! - **TLS, always, and verified.** `ldaps://`, or `ldap://` with StartTLS;
//!   `admind` refuses a plain URL at startup (`crate::config`). The certificate
//!   is checked against `ldap.ca_file` or the system's roots, and no setting
//!   skips that. TLS 1.2 at least, by OpenSSL rather than rustls: rustls has no
//!   RSA key exchange, and some directories offer nothing else ([`connector`]).
//! - **The username in a DN** is escaped per RFC 4514 before it takes the
//!   template's `{username}`. Login has already refused any username outside the
//!   access-key charset, none of whose characters needs escaping: the escaping
//!   is the second line, not the first.
//! - **An accepted password is not an enabled account.** Every bind asks for the
//!   password-policy response control (draft-behera-ldap-password-policy), and a
//!   reply that the account is locked, or its password expired or due for a
//!   change, is a refusal. `ldap.account_filter`, when set, must match the
//!   user's own entry, searched right after the bind as that user — so no
//!   service account is needed, and none is held.
//! - **An empty password is refused here too**, though login refuses it first:
//!   an unauthenticated bind must never be one refactoring away.
//!
//! Case is login's to settle: this provider answers with the username as typed,
//! and login looks it up in passwd (`crate::provider::Identity`).
//!
//! # Several templates
//!
//! `ldap.user_dn_templates` are tried in order, on one connection, until a bind
//! succeeds. A DN that does not exist and a wrong password fail a bind alike, so
//! an unknown username is tried under every template while a known one stops at
//! its own: how long a refusal takes can say whether, and under which template,
//! a username exists. Put the branch most users are under first. A directory's
//! lockout policy counts a failed bind only against an entry that exists, so a
//! wrong password costs a user one failure for each template their name is
//! under.
//!
//! Several templates can also find one name in more than one place, and a bind
//! that fails under one may succeed under another — another person's entry of
//! that name, with a password that is not this person's. So the entry that
//! accepted the password is read right after the bind, as the user, for its uid
//! (`ldap.verify_uid_attribute`, `uidNumber` by default), and login requires it
//! to be the passwd account's. Only a single template may do without.
//!
//! # What the directory answers
//!
//! A bind refused as `invalidCredentials` — or as `noSuchObject`,
//! `invalidDNSyntax`, `inappropriateAuthentication`, `constraintViolation`,
//! `insufficientAccessRights` or `unwillingToPerform`, which directories use for
//! the same thing — means this DN does not authenticate, and the next template
//! is tried. Anything else, and any failure to connect, to complete the TLS
//! handshake or to answer in time, is an error: login reports it as `internal`,
//! never as a wrong password.

use std::{collections::HashMap, path::Path, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use ldap3::{
    Ldap as Connection, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchResult,
    controls::{Control, RawControl},
};
use native_tls::{Certificate, Protocol, TlsConnector};

use crate::{
    config::{LdapConfig, USERNAME_PLACEHOLDER},
    provider::{AuthProvider, Identity},
};

/// The password-policy control, draft-behera-ldap-password-policy.
const PASSWORD_POLICY_OID: &str = "1.3.6.1.4.1.42.2.27.8.5.1";

/// Result codes a directory refuses a bind with when the bind's DN does not
/// authenticate (RFC 4511): constraintViolation, noSuchObject, invalidDNSyntax,
/// inappropriateAuthentication, invalidCredentials, insufficientAccessRights,
/// unwillingToPerform.
const NOT_THIS_DN: [u32; 7] = [19, 32, 34, 48, 49, 50, 53];

pub struct Ldap {
    url:            String,
    starttls:       bool,
    templates:      Vec<String>,
    account_filter: Option<String>,
    uid_attribute:  Option<String>,
    timeout:        Duration,
    /// Trusting `ldap.ca_file` alone, or the system's roots without one.
    tls:            TlsConnector,
}

impl Ldap {
    /// Everything that can be checked before a login: the CA file above all.
    pub fn new(cfg: &LdapConfig) -> Result<Self> {
        let tls = connector(cfg.ca_file.as_deref(), "ldap.ca_file")?;
        Ok(Self {
            url: cfg.url.clone(),
            starttls: cfg.starttls,
            templates: cfg.user_dn_templates.clone(),
            account_filter: cfg.account_filter.clone(),
            uid_attribute: cfg.verify_uid_attribute.clone(),
            timeout: Duration::from_secs(cfg.timeout_secs),
            tls,
        })
    }

    /// Whether `password` binds as `username` under a template, to an account
    /// the directory calls usable: `None` if not, and otherwise the uid its entry
    /// carries, when `ldap.verify_uid_attribute` asks for one.
    async fn check(&self, username: &str, password: &str) -> Result<Option<Option<u32>>> {
        let settings = LdapConnSettings::new()
            .set_conn_timeout(self.timeout)
            .set_starttls(self.starttls)
            .set_connector(self.tls.clone());
        let (connection, mut ldap) = LdapConnAsync::with_settings(settings, &self.url)
            .await
            .with_context(|| format!("connect to {}", self.url))?;
        tokio::spawn(async move {
            if let Err(e) = connection.drive().await {
                tracing::debug!(error = %e, "the LDAP connection ended with an error");
            }
        });
        let checked = self.bind_as(&mut ldap, username, password).await;
        let _ = ldap.unbind().await;
        checked
    }

    async fn bind_as(
        &self,
        ldap: &mut Connection,
        username: &str,
        password: &str,
    ) -> Result<Option<Option<u32>>> {
        for template in &self.templates {
            let dn = dn_for(template, username);
            let result = ldap
                .with_controls(password_policy_request())
                .with_timeout(self.timeout)
                .simple_bind(&dn, password)
                .await
                .with_context(|| format!("bind to {} as {dn}", self.url))?;
            match result.rc {
                0 => {
                    if let Some(reason) = policy_refusal(&result.ctrls) {
                        tracing::info!(
                            dn = %dn,
                            reason,
                            "the directory accepted the password for an account it reports \
                             unusable; refusing"
                        );
                        return Ok(None);
                    }
                    return self.inspect_entry(ldap, &dn).await;
                }
                rc if another_template(rc) => continue,
                _ => bail!("the directory could not answer a bind as {dn}: {result}"),
            }
        }
        Ok(None)
    }

    /// What the bound user's own entry says, searched right after the bind as
    /// that user: whether it matches `ldap.account_filter`, and the uid in
    /// `ldap.verify_uid_attribute`. `None` refuses the login; `Some(None)` when no
    /// uid is read.
    async fn inspect_entry(&self, ldap: &mut Connection, dn: &str) -> Result<Option<Option<u32>>> {
        if self.account_filter.is_none() && self.uid_attribute.is_none() {
            return Ok(Some(None));
        }
        let filter = self.account_filter.as_deref().unwrap_or("(objectClass=*)");
        let attributes = match &self.uid_attribute {
            Some(attribute) => vec![attribute.as_str()],
            None => vec!["1.1"],
        };
        let SearchResult(entries, result) = ldap
            .with_timeout(self.timeout)
            .search(dn, Scope::Base, filter, attributes)
            .await
            .with_context(|| format!("search {dn}, the entry just bound as"))?;
        match result.rc {
            0 => {}
            // Nothing to decide from: the user cannot read their own entry.
            32 | 50 => {
                tracing::warn!(
                    dn = %dn,
                    %result,
                    "the user cannot read their own entry, so ldap.account_filter and \
                     ldap.verify_uid_attribute cannot be checked; refusing"
                );
                return Ok(None);
            }
            _ => bail!("the directory could not answer the search of {dn}: {result}"),
        }
        let Some(entry) = entries.into_iter().next() else {
            tracing::info!(dn = %dn, "the entry does not match ldap.account_filter; refusing");
            return Ok(None);
        };
        let Some(attribute) = &self.uid_attribute else {
            return Ok(Some(None));
        };
        match uid_in(&SearchEntry::construct(entry).attrs, attribute) {
            Some(uid) => Ok(Some(Some(uid))),
            None => {
                tracing::warn!(
                    dn = %dn,
                    attribute = %attribute,
                    "the entry has no single number in ldap.verify_uid_attribute; refusing"
                );
                Ok(None)
            }
        }
    }
}

#[async_trait]
impl AuthProvider for Ldap {
    fn name(&self) -> &'static str {
        "ldap"
    }

    async fn authenticate(&self, username: &str, password: &str) -> Result<Option<Identity>> {
        if password.trim().is_empty() {
            return Ok(None);
        }
        // Every step has a timeout of its own; this bounds them together.
        let steps = u32::try_from(self.templates.len()).unwrap_or(u32::MAX).saturating_add(3);
        let checked = tokio::time::timeout(
            self.timeout.saturating_mul(steps),
            self.check(username, password),
        )
        .await
        .map_err(|_| anyhow!("the directory at {} did not answer in time", self.url))??;
        Ok(checked.map(|uid| Identity::Username { name: username.to_string(), uid }))
    }
}

/// `template` with the username, escaped per RFC 4514, in place of
/// `{username}`.
fn dn_for(template: &str, username: &str) -> String {
    template.replace(USERNAME_PLACEHOLDER, &ldap3::dn_escape(username))
}

/// Whether a bind refused with `rc` means only that this DN did not
/// authenticate.
fn another_template(rc: u32) -> bool {
    NOT_THIS_DN.contains(&rc)
}

/// The uid in `attribute` of an entry: exactly one value, a number. Names are
/// compared without regard to case, as directories compare attribute names.
fn uid_in(attributes: &HashMap<String, Vec<String>>, attribute: &str) -> Option<u32> {
    let (_, values) = attributes.iter().find(|(name, _)| name.eq_ignore_ascii_case(attribute))?;
    match values.as_slice() {
        [value] => value.parse().ok(),
        _ => None,
    }
}

/// Not critical: a directory without password policies ignores it.
fn password_policy_request() -> RawControl {
    RawControl { ctype: PASSWORD_POLICY_OID.to_string(), crit: false, val: None }
}

/// Why a bind's password-policy control says the account may not log in, if it
/// does. An unreadable control is a refusal: when in doubt, not a token.
fn policy_refusal(controls: &[Control]) -> Option<&'static str> {
    let Control(_, raw) =
        controls.iter().find(|Control(_, raw)| raw.ctype == PASSWORD_POLICY_OID)?;
    match raw.val.as_deref().map(policy_error) {
        None | Some(Ok(None)) => None,
        Some(Ok(Some(0))) => Some("password expired"),
        Some(Ok(Some(1))) => Some("account locked"),
        Some(Ok(Some(2))) => Some("password must be changed after a reset"),
        // The rest are about changing a password, which a bind does not.
        Some(Ok(Some(_))) => None,
        Some(Err(_)) => Some("an unreadable password-policy control"),
    }
}

/// The `error` of a password-policy response value, if it carries one.
///
/// ```text
/// PasswordPolicyResponseValue ::= SEQUENCE {
///     warning [0] CHOICE {
///         timeBeforeExpiration [0] INTEGER,
///         graceAuthNsRemaining [1] INTEGER } OPTIONAL,
///     error   [1] ENUMERATED {
///         passwordExpired (0), accountLocked (1), changeAfterReset (2), ... } OPTIONAL }
/// ```
fn policy_error(value: &[u8]) -> Result<Option<u8>, &'static str> {
    let (tag, mut body, rest) = tlv(value)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("not a single sequence");
    }
    let mut error = None;
    while !body.is_empty() {
        let (tag, content, rest) = tlv(body)?;
        match (tag, content) {
            (0xa0, _) => {}
            (0x81, [code]) => error = Some(*code),
            (0x81, _) => return Err("an error that is not one byte"),
            _ => return Err("an element the control does not have"),
        }
        body = rest;
    }
    Ok(error)
}

/// One BER element: its tag, its content, and what follows it.
fn tlv(bytes: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    let (&tag, bytes) = bytes.split_first().ok_or("truncated")?;
    let (&first, bytes) = bytes.split_first().ok_or("truncated")?;
    let (length, bytes) = if first < 0x80 {
        (usize::from(first), bytes)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || bytes.len() < count {
            return Err("a length that cannot be read");
        }
        let length = bytes[..count].iter().fold(0usize, |acc, b| acc << 8 | usize::from(*b));
        (length, &bytes[count..])
    };
    if bytes.len() < length {
        return Err("truncated");
    }
    Ok((tag, &bytes[..length], &bytes[length..]))
}

/// What a connection to a directory is secured with: TLS 1.2 or newer, trusting
/// the CAs in `ca_file` and nothing else, or the system's roots without one. The
/// certificate and the name in it are always checked. `setting` names the file
/// in an error.
///
/// OpenSSL's, so that a directory which offers only the RSA key exchange can be
/// reached. That exchange has no forward secrecy; one that does is preferred
/// wherever the directory offers it.
pub(crate) fn connector(ca_file: Option<&Path>, setting: &str) -> Result<TlsConnector> {
    let mut builder = TlsConnector::builder();
    builder.min_protocol_version(Some(Protocol::Tlsv12));
    if let Some(path) = ca_file {
        let what = || format!("{setting} {}", path.display());
        let pem = std::fs::read(path).with_context(what)?;
        let mut any = false;
        for certificate in rustls_pemfile::certs(&mut pem.as_slice()) {
            let certificate = certificate.with_context(what)?;
            builder.add_root_certificate(Certificate::from_der(&certificate).with_context(what)?);
            any = true;
        }
        if !any {
            bail!("{} holds no certificate", what());
        }
        builder.disable_built_in_roots(true);
    }
    builder.build().context("setting up TLS for LDAP")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEOPLE: &str = "uid={username},ou=people,dc=example,dc=org";

    fn config(url: &str) -> LdapConfig {
        LdapConfig {
            url:                  url.into(),
            starttls:             false,
            user_dn_templates:    vec![PEOPLE.into()],
            ca_file:              None,
            account_filter:       None,
            verify_uid_attribute: Some("uidNumber".into()),
            timeout_secs:         2,
        }
    }

    #[test]
    fn the_uid_is_one_number_under_its_attribute_in_any_case() {
        let attributes = |name: &str, values: &[&str]| {
            HashMap::from([(name.to_string(), values.iter().map(|v| v.to_string()).collect())])
        };
        assert_eq!(uid_in(&attributes("uidNumber", &["4242"]), "uidNumber"), Some(4242));
        assert_eq!(uid_in(&attributes("UIDNUMBER", &["4242"]), "uidNumber"), Some(4242));
        let refused: [(&str, &[&str]); 4] = [
            ("uidNumber", &["4242", "4343"]),
            ("uidNumber", &[]),
            ("uidNumber", &["alice"]),
            ("gidNumber", &["4242"]),
        ];
        for (name, values) in refused {
            assert_eq!(uid_in(&attributes(name, values), "uidNumber"), None, "{name} {values:?}");
        }
    }

    #[test]
    fn a_username_takes_its_place_in_the_dn_escaped() {
        assert_eq!(dn_for(PEOPLE, "alice"), "uid=alice,ou=people,dc=example,dc=org");
        assert_eq!(
            dn_for(PEOPLE, "alice,ou=admins"),
            "uid=alice\\2cou\\3dadmins,ou=people,dc=example,dc=org"
        );
        assert_eq!(dn_for(PEOPLE, "#alice "), "uid=\\23alice\\20,ou=people,dc=example,dc=org");
        assert_eq!(dn_for(PEOPLE, "a\\b+c"), "uid=a\\5cb\\2bc,ou=people,dc=example,dc=org");
    }

    #[test]
    fn only_a_refusal_of_this_dn_moves_on_to_the_next_template() {
        for rc in NOT_THIS_DN {
            assert!(another_template(rc), "{rc}");
        }
        // busy, unavailable, other, and success itself.
        for rc in [0, 51, 52, 80] {
            assert!(!another_template(rc), "{rc}");
        }
    }

    #[test]
    fn the_password_policy_error_is_read_from_its_ber() {
        assert_eq!(policy_error(&[0x30, 0x03, 0x81, 0x01, 0x01]), Ok(Some(1)));
        assert_eq!(
            policy_error(&[0x30, 0x05, 0xa0, 0x03, 0x80, 0x01, 0x05]),
            Ok(None),
            "a warning"
        );
        assert_eq!(
            policy_error(&[0x30, 0x08, 0xa0, 0x03, 0x81, 0x01, 0x02, 0x81, 0x01, 0x00]),
            Ok(Some(0)),
            "a warning, then an error"
        );
        assert_eq!(policy_error(&[0x30, 0x00]), Ok(None));
        assert_eq!(policy_error(&[0x30, 0x81, 0x03, 0x81, 0x01, 0x02]), Ok(Some(2)), "long form");
        for broken in [
            &[][..],
            &[0x30, 0x05, 0x81, 0x01][..],
            &[0x04, 0x00][..],
            &[0x30, 0x03, 0x82, 0x01, 0x00][..],
            &[0x30, 0x04, 0x81, 0x02, 0x00, 0x01][..],
            &[0x30, 0x00, 0x00][..],
        ] {
            assert!(policy_error(broken).is_err(), "{broken:02x?}");
        }
    }

    fn control(oid: &str, val: &[u8]) -> Control {
        Control(None, RawControl { ctype: oid.into(), crit: false, val: Some(val.to_vec()) })
    }

    #[test]
    fn a_locked_expired_or_reset_account_is_refused_and_nothing_else_is() {
        let policy = |val: &[u8]| vec![control(PASSWORD_POLICY_OID, val)];
        assert_eq!(
            policy_refusal(&policy(&[0x30, 0x03, 0x81, 0x01, 0x01])),
            Some("account locked")
        );
        assert_eq!(
            policy_refusal(&policy(&[0x30, 0x03, 0x81, 0x01, 0x00])),
            Some("password expired")
        );
        assert_eq!(
            policy_refusal(&policy(&[0x30, 0x03, 0x81, 0x01, 0x02])),
            Some("password must be changed after a reset")
        );
        assert_eq!(policy_refusal(&policy(&[0x30, 0x05, 0xa0, 0x03, 0x80, 0x01, 0x05])), None);
        assert_eq!(
            policy_refusal(&policy(&[0x30, 0x01])),
            Some("an unreadable password-policy control"),
            "in doubt, no token"
        );
        assert_eq!(policy_refusal(&[]), None, "a directory without password policies");
        let other = [control("1.2.840.113556.1.4.319", &[0x30, 0x03, 0x81, 0x01, 0x01])];
        assert_eq!(policy_refusal(&other), None, "another control");
    }

    #[tokio::test]
    async fn a_blank_password_is_refused_without_connecting() {
        // Nothing listens there: had it connected, this would be an error.
        let ldap = Ldap::new(&config("ldaps://127.0.0.1:1")).unwrap();
        for password in ["", "  "] {
            assert_eq!(ldap.authenticate("alice", password).await.unwrap(), None, "{password:?}");
        }
    }

    #[tokio::test]
    async fn a_directory_that_cannot_be_reached_is_an_error_not_a_refusal() {
        let ldap = Ldap::new(&config("ldaps://127.0.0.1:1")).unwrap();
        assert!(ldap.authenticate("alice", "a-password").await.is_err());
    }

    #[test]
    fn a_ca_file_without_a_certificate_is_refused_at_startup() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("ca.pem");
        std::fs::write(&empty, b"").unwrap();
        let cfg = LdapConfig { ca_file: Some(empty), ..config("ldaps://ldap.example.org") };
        let refused = format!("{:#}", Ldap::new(&cfg).err().expect("refused"));
        assert!(refused.contains("holds no certificate"), "{refused}");

        let absent = dir.path().join("absent.pem");
        let cfg = LdapConfig { ca_file: Some(absent), ..config("ldaps://ldap.example.org") };
        assert!(Ldap::new(&cfg).is_err());
    }
}
