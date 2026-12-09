//! What `s32p` prints: a table for a person, the service's JSON for a script.
//!
//! The JSON is the contract's wire form, unchanged, so a script depends on the
//! API's stability rather than on this program's layout.

use std::path::Path;

use anyhow::Result;
use s32p_api::{
    AccessLevel, AliasResult, BucketsResponse, ConflictEntry, ConflictsResponse, IssuedKey,
    KeyView, KeysResponse, LoginResponse, NameSource, Principal, PublicResult, RegisteredBucket,
    RevokedShare, ShareResult, SharesResponse, UnpublishedResult, UnregisteredBucket, UserRef,
};
use serde::Serialize;

pub fn json<T: Serialize>(response: &T) -> Result<String> {
    Ok(serde_json::to_string_pretty(response)? + "\n")
}

/// Your buckets, then the ones a name conflict hides from you.
/// The public name, with an `(assigned)` marker when the operators chose it
/// (a guessable name, design note 2026-12-09) and a `(listable)` one when
/// anonymous listing is on (§17.10 Q8) — empty for buckets that are not
/// published (the fields are owner-only, so a share recipient never sees them).
fn public_cell(b: &s32p_api::BucketEntry) -> String {
    let Some(name) = &b.public else {
        return String::new();
    };
    let marks: Vec<&str> = [
        b.public_assigned.then_some("assigned"),
        (b.public_listable == Some(true)).then_some("listable"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if marks.is_empty() { name.clone() } else { format!("{name} ({})", marks.join(", ")) }
}

pub fn buckets(response: &BucketsResponse) -> String {
    let mut out = if response.buckets.is_empty() {
        "no buckets\n".to_string()
    } else {
        let rows: Vec<Vec<String>> = response
            .buckets
            .iter()
            .map(|b| {
                vec![
                    b.name.clone(),
                    access(b.access),
                    owner(b.owned, b.owner.as_ref()),
                    via(&b.name_source),
                    b.data_path.clone().unwrap_or_default(),
                    public_cell(b),
                ]
            })
            .collect();
        table(&["NAME", "ACCESS", "OWNER", "VIA", "PATH", "PUBLIC"], &rows)
    };
    if !response.conflicts.is_empty() {
        out.push('\n');
        out.push_str(&conflict_table(&response.conflicts));
    }
    out
}

pub fn conflicts(response: &ConflictsResponse) -> String {
    if response.conflicts.is_empty() {
        return "no name conflicts\n".to_string();
    }
    conflict_table(&response.conflicts)
}

/// What `s32p login` did: as whom, where the login is kept, and how long it
/// lasts.
pub fn logged_in(login: &LoginResponse, kept_in: &Path) -> String {
    format!(
        "Logged in as {}. The login is kept in {}; it ends after {} unused, and at {} at the \
         latest.\n",
        printable(&login.username),
        kept_in.display(),
        duration(login.idle_timeout_secs),
        utc(login.expires_at_epoch_secs),
    )
}

/// Your keys, as design §3.5 lists them: when each was made, last given a new
/// secret and last used, whether it still works, what it reaches, and how many
/// you may hold.
///
/// `USED` is the third date and reads as one — it is when a request last used
/// the key, and it is up to an hour behind, because the proxy reports usage to
/// `admind` and `admind` writes it at most hourly. It answers the question
/// that stops somebody deleting the wrong key during a migration.
///
/// `seen` gives a scope's buckets their names; without it a scope shows its
/// ids.
pub fn keys(response: &KeysResponse, seen: Option<&BucketsResponse>) -> String {
    if response.keys.is_empty() {
        return format!(
            "no keys; `s32p keys create` makes one (you may hold {})\n",
            response.max_keys
        );
    }
    let rows: Vec<Vec<String>> = response
        .keys
        .iter()
        .map(|k| {
            vec![
                k.access_key.clone(),
                date(k.created_at_epoch_secs),
                date(k.rotated_at_epoch_secs),
                date(k.last_used_at_epoch_secs),
                // A key the sweep or an operator disabled is refused on the S3
                // path. Saying "active" for every other key is a column of the
                // same word nearly always — and the one time it is not is the
                // time somebody is reading this to find out why their client
                // stopped working.
                if k.disabled_at_epoch_secs.is_some() { "disabled" } else { "active" }.to_string(),
                reaches(k.scope.as_deref(), seen),
            ]
        })
        .collect();
    format!(
        "{}\n{} of at most {} keys\n{}",
        table(&["KEY", "CREATED", "ROTATED", "USED", "STATUS", "SCOPE"], &rows),
        response.keys.len(),
        response.max_keys,
        disabled_note(response),
    )
}

/// What a disabled key needs said under the table.
///
/// Nothing its owner did, and nothing they can undo — so the line says who
/// did it and when, rather than offering them a button.
fn disabled_note(response: &KeysResponse) -> String {
    let which: Vec<String> = response
        .keys
        .iter()
        .filter(|k| k.disabled_at_epoch_secs.is_some())
        .map(|k| format!("{} ({})", printable(&k.access_key), date(k.disabled_at_epoch_secs)))
        .collect();
    if which.is_empty() {
        return String::new();
    }
    format!(
        "\ndisabled, and refused by S3: {}. A key is disabled by an operator, or by the sweep \
         that runs while an account is being closed; ask yours.\n",
        which.join(", ")
    )
}

/// What a creation or a rotation sent: the key and its secret, which nothing
/// shows again.
pub fn issued(key: &IssuedKey, rotated: bool) -> String {
    let (done, when) = if rotated {
        (
            "New secret for key",
            "S3 accepts it, and stops accepting the old one, within 30 seconds: update every \
             client that uses this key.",
        )
    } else {
        ("Created key", "S3 accepts it within a few seconds.")
    };
    let access_key = printable(&key.access_key);
    format!(
        "{done} {access_key}.\n\naccess key: {access_key}\nsecret key: {}\n\nThe secret is shown \
         only this once: keep it somewhere safe now. {when}\n",
        printable(&key.secret_key)
    )
}

pub fn deleted(access_key: &str) -> String {
    format!("Deleted key {}. S3 stops accepting it within 30 seconds.\n", printable(access_key))
}

/// A scope just set, by the names of what it reaches.
pub fn scoped(key: &KeyView, seen: &BucketsResponse) -> String {
    let reaches = match key.scope.as_deref() {
        None => "every bucket you can see".to_string(),
        Some(ids) => reaches(Some(ids), Some(seen)),
    };
    format!(
        "Key {} now reaches {}. S3 requests with it follow within about two minutes.\n",
        printable(&key.access_key),
        printable(&reaches)
    )
}

/// A scope as a person reads it: the names of its buckets, the id of one a name
/// conflict hides, and the id of one this person no longer sees, which the scope
/// still names but no longer reaches.
fn reaches(scope: Option<&[String]>, seen: Option<&BucketsResponse>) -> String {
    let Some(ids) = scope else {
        return "all buckets".to_string();
    };
    if ids.is_empty() {
        return "no buckets".to_string();
    }
    let named = |id: &String| {
        let Some(seen) = seen else {
            return id.clone();
        };
        if let Some(shown) = seen.buckets.iter().find(|b| &b.bucket_id == id) {
            shown.name.clone()
        } else if seen.conflicts.iter().any(|c| &c.bucket_id == id) {
            format!("{id} (hidden)")
        } else {
            format!("{id} (not visible)")
        }
    };
    ids.iter().map(named).collect::<Vec<_>>().join(", ")
}

/// Who one of your buckets is shared with.
pub fn shares(bucket: &str, response: &SharesResponse) -> String {
    if response.shares.is_empty() {
        return format!("{} is not shared with anyone\n", printable(bucket));
    }
    let rows: Vec<Vec<String>> = response
        .shares
        .iter()
        .map(|s| {
            vec![
                s.to.to_string(),
                access(s.access),
                s.share_as.clone().unwrap_or_else(|| "-".to_string()),
                date(s.created_at),
            ]
        })
        .collect();
    table(&["TO", "ACCESS", "SHARED AS", "SINCE"], &rows)
}

pub fn shared(bucket: &str, result: &ShareResult) -> String {
    let share = &result.share;
    let name = share.share_as.as_deref().unwrap_or(bucket);
    format!(
        "Shared {} with {}, {}, as {}. {}\n",
        printable(bucket),
        printable(&share.to.to_string()),
        access(share.access),
        printable(name),
        when(result.visible_within_secs, "They see it", "Its members see it within"),
    )
}

pub fn unshared(bucket: &str, revoked: &RevokedShare) -> String {
    format!(
        "Withdrew the share of {} from {}. {}\n",
        printable(bucket),
        printable(&revoked.to.to_string()),
        when(revoked.visible_within_secs, "It ends", "It ends for its members within"),
    )
}

pub fn registered(bucket: &RegisteredBucket) -> String {
    format!(
        "Registered {} as bucket {}, under the root {}. S3 serves it within about a minute.\n",
        printable(&bucket.data_path),
        printable(&bucket.name),
        printable(&bucket.root),
    )
}

pub fn unregistered(bucket: &UnregisteredBucket) -> String {
    format!(
        "Unregistered {}. {} The directory itself is untouched.\n",
        printable(&bucket.name),
        when(
            bucket.ends_within_secs,
            "Nobody it was shared with reaches it any more as of",
            "People it was shared with stop reaching it within",
        ),
    )
}

pub fn aliased(result: &AliasResult) -> String {
    let now = when(result.visible_within_secs, "Your keys see it", "Your keys see it within");
    match &result.name {
        Some(name) => format!("You now see that bucket as {}. {now}\n", printable(name)),
        None => format!("Removed your own name for it; it shows as shared again. {now}\n"),
    }
}

/// The public URL, when the deployment names its endpoint: path-style always
/// works (design §17.10 Q3), so that is the form printed.
fn public_url(endpoint: Option<&str>, public_name: &str) -> String {
    match endpoint {
        Some(endpoint) => format!("{}/{}/<key>", endpoint.trim_end_matches('/'), public_name),
        None => format!("<public endpoint>/{public_name}/<key>"),
    }
}

/// "allowed"/"forbidden" for anonymous listing, as the publication says.
fn listing(listable: bool) -> &'static str {
    if listable { "allowed" } else { "forbidden" }
}

pub fn published(bucket: &str, result: &PublicResult, endpoint: Option<&str>) -> String {
    format!(
        "Published {} for anonymous read as {}. Anyone on the internet can read it, \
         never write: {}. Anonymous listing of its keys: {}. {}\n",
        printable(bucket),
        printable(&result.public_name),
        public_url(endpoint, &result.public_name),
        listing(result.listable),
        when(result.visible_within_secs, "It is served", "It is served within"),
    )
}

pub fn public_updated(bucket: &str, result: &PublicResult) -> String {
    format!(
        "The publication of {} is now {} (anonymous listing: {}). {}\n",
        printable(bucket),
        printable(&result.public_name),
        listing(result.listable),
        when(result.visible_within_secs, "It is served", "It is served within"),
    )
}

pub fn public_rotated(bucket: &str, result: &PublicResult) -> String {
    format!(
        "Rotated the public prefix of {}: it is now {} (anonymous listing: {}). URLs under the old name stop working. {}\n",
        printable(bucket),
        printable(&result.public_name),
        listing(result.listable),
        when(result.visible_within_secs, "It is served", "It is served within"),
    )
}

pub fn unpublished(bucket: &str, gone: &UnpublishedResult) -> String {
    format!(
        "Unpublished {}. Anonymous reads stop. {}\n",
        printable(bucket),
        when(gone.visible_within_secs, "Now", "Within"),
    )
}

/// "… now", or "… within N" when the service could not make it so at once —
/// which it says itself; nothing here assumes it (5.6).
fn when(secs: u32, now: &str, later: &str) -> String {
    if secs == 0 {
        format!("{now} now.")
    } else {
        format!("{later} {}.", duration(u64::from(secs)))
    }
}

fn date(epoch_secs: Option<i64>) -> String {
    match epoch_secs.and_then(|secs| u64::try_from(secs).ok()) {
        Some(secs) => utc(secs),
        None => "-".to_string(),
    }
}

fn duration(secs: u64) -> String {
    let (n, unit) = match secs {
        s if s >= 3600 && s % 3600 == 0 => (s / 3600, "hour"),
        s if s >= 60 && s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    if n == 1 { format!("1 {unit}") } else { format!("{n} {unit}s") }
}

fn utc(epoch_secs: u64) -> String {
    i64::try_from(epoch_secs)
        .ok()
        .and_then(|secs| time::OffsetDateTime::from_unix_timestamp(secs).ok())
        .and_then(|t| {
            t.format(time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC"))
                .ok()
        })
        .unwrap_or_else(|| format!("{epoch_secs} seconds after the Unix epoch"))
}

fn conflict_table(conflicts: &[ConflictEntry]) -> String {
    let rows: Vec<Vec<String>> = conflicts
        .iter()
        .map(|c| {
            vec![
                c.name.clone(),
                c.bucket_id.clone(),
                c.kept_by.clone(),
                owner(false, c.owner.as_ref()),
                via(&c.name_source),
            ]
        })
        .collect();
    format!(
        "Hidden, because another bucket already has the name:\n{}",
        table(&["NAME", "BUCKET ID", "KEPT BY", "OWNER", "VIA"], &rows)
    )
}

fn access(access: AccessLevel) -> String {
    match access {
        AccessLevel::ReadOnly => "read-only",
        AccessLevel::ReadWrite => "read-write",
    }
    .to_string()
}

fn owner(owned: bool, owner: Option<&UserRef>) -> String {
    match owner {
        _ if owned => "you".to_string(),
        Some(UserRef { username: Some(name), .. }) => name.clone(),
        Some(UserRef { uid, username: None }) => format!("uid {uid}"),
        None => "-".to_string(),
    }
}

/// Where the name you see comes from.
fn via(source: &NameSource) -> String {
    match source {
        NameSource::Owner => "owner".to_string(),
        NameSource::Alias => "your alias".to_string(),
        NameSource::Public => "public".to_string(),
        NameSource::Grant { principal: Principal::Uid { .. } } => "shared with you".to_string(),
        NameSource::Grant { principal: Principal::GroupName { name } } => format!("group {name}"),
        NameSource::Grant { principal: Principal::AccessKey { access_key } } => {
            format!("key {access_key}")
        }
    }
}

/// Left-aligned columns, two spaces apart, with no trailing padding.
///
/// Every cell has its control characters replaced first. Names and paths come
/// from a directory that users will write to (a registered `data_path`), and an
/// escape sequence printed as it is would be run by the terminal of whoever
/// lists it.
fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let cells: Vec<Vec<String>> = std::iter::once(headers.iter().map(|h| h.to_string()).collect())
        .chain(rows.iter().map(|row| row.iter().map(|c| printable(c)).collect()))
        .collect();
    let mut widths = vec![0; headers.len()];
    for row in &cells {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }

    let mut out = String::new();
    for row in &cells {
        let mut line = String::new();
        for (i, cell) in row.iter().enumerate() {
            line.push_str(cell);
            if i + 1 < row.len() {
                line.push_str(&" ".repeat(widths[i] - cell.chars().count() + 2));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

fn printable(cell: &str) -> String {
    cell.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use s32p_api::BucketEntry;

    use super::*;

    fn entry(
        id: &str,
        name: &str,
        access: AccessLevel,
        owner: Option<UserRef>,
        source: NameSource,
    ) -> BucketEntry {
        BucketEntry {
            bucket_id: id.into(),
            name: name.into(),
            access,
            owned: false,
            owner,
            data_path: None,
            public: None,
            public_listable: None,
            public_assigned: false,
            name_source: source,
        }
    }

    fn user(uid: u32, username: Option<&str>) -> Option<UserRef> {
        Some(UserRef { uid, username: username.map(str::to_string) })
    }

    fn sample() -> BucketsResponse {
        let mine = BucketEntry {
            owned: true,
            data_path: Some("/srv/alice/data".into()),
            public: Some("k3x9v2abc012-data".into()),
            public_listable: Some(true),
            public_assigned: false,
            ..entry(
                "b-1",
                "data",
                AccessLevel::ReadWrite,
                user(1000, Some("alice")),
                NameSource::Owner,
            )
        };
        let shared = entry(
            "b-2",
            "from-bob",
            AccessLevel::ReadOnly,
            user(1001, Some("robert")),
            NameSource::Grant { principal: Principal::Uid { uid: 1000 } },
        );
        let group = entry(
            "b-3",
            "team",
            AccessLevel::ReadOnly,
            None,
            NameSource::Grant { principal: Principal::GroupName { name: "physics".into() } },
        );
        let hidden = ConflictEntry {
            bucket_id:   "b-4".into(),
            name:        "data".into(),
            kept_by:     "b-1".into(),
            owner:       user(525_252, None),
            name_source: NameSource::Grant { principal: Principal::Uid { uid: 1000 } },
        };
        BucketsResponse { buckets: vec![mine, shared, group], conflicts: vec![hidden] }
    }

    /// The column at which `text` starts in `line`.
    fn column(line: &str, text: &str) -> usize {
        line.find(text).unwrap_or_else(|| panic!("{text:?} not in {line:?}"))
    }

    #[test]
    fn an_assigned_public_name_is_marked_as_such() {
        let mut entry = sample().buckets.remove(0);
        entry.public = Some("climate-data".into());
        entry.public_assigned = true;
        assert_eq!(public_cell(&entry), "climate-data (assigned, listable)");
        entry.public_listable = Some(false);
        assert_eq!(public_cell(&entry), "climate-data (assigned)");
        entry.public_assigned = false;
        assert_eq!(public_cell(&entry), "climate-data");
    }

    #[test]
    fn the_bucket_table_says_whose_each_is_and_where_its_name_comes_from() {
        let text = buckets(&sample());
        let lines: Vec<&str> = text.lines().collect();

        assert_eq!(
            lines[0].split_whitespace().collect::<Vec<_>>(),
            ["NAME", "ACCESS", "OWNER", "VIA", "PATH", "PUBLIC"]
        );
        assert_eq!(column(lines[0], "ACCESS"), column(lines[1], "read-write"));
        assert_eq!(column(lines[0], "OWNER"), column(lines[1], "you"));
        assert_eq!(column(lines[0], "VIA"), column(lines[2], "shared with you"));
        assert_eq!(column(lines[0], "PATH"), column(lines[1], "/srv/alice/data"));
        assert_eq!(column(lines[0], "PUBLIC"), column(lines[1], "k3x9v2abc012-data (listable)"));
        assert_eq!(column(lines[0], "OWNER"), column(lines[2], "robert"));
        assert!(!lines[2].contains("k3x9v2"), "a share recipient is not told of the publication");
        // The owner cell, not the hyphen in `read-only` on the same line.
        assert_eq!(column(lines[0], "OWNER"), column(lines[3], " - ") + 1);
        assert!(
            lines[3].ends_with("group physics"),
            "no path, and no padding after: {:?}",
            lines[3]
        );

        assert_eq!(lines[4], "", "a blank line before the conflicts");
        assert_eq!(lines[5], "Hidden, because another bucket already has the name:");
        assert_eq!(column(lines[6], "KEPT BY"), column(lines[7], "b-1"));
        assert_eq!(column(lines[6], "OWNER"), column(lines[7], "uid 525252"));
        assert_eq!(lines.len(), 8, "{text}");
    }

    #[test]
    fn nothing_to_show_says_so() {
        assert_eq!(buckets(&BucketsResponse::default()), "no buckets\n");
        assert_eq!(conflicts(&ConflictsResponse::default()), "no name conflicts\n");
    }

    #[test]
    fn a_control_character_from_the_directory_never_reaches_the_terminal() {
        let mut response = sample();
        response.buckets[0].data_path = Some("/srv/\u{1b}]0;owned\u{7}".into());
        let text = buckets(&response);
        assert!(!text.contains('\u{1b}') && !text.contains('\u{7}'), "{text:?}");
        assert!(text.contains("/srv/?]0;owned?"), "{text:?}");
    }

    #[test]
    fn a_login_says_as_whom_where_and_until_when() {
        let login = LoginResponse {
            access_key:            "ASIAEXAMPLE".into(),
            secret_key:            "token-secret".into(),
            username:              "alice".into(),
            idle_timeout_secs:     3600,
            // 1971-01-01 12:00 UTC.
            expires_at_epoch_secs: 365 * 86_400 + 12 * 3600,
        };
        let text = logged_in(&login, Path::new("/home/alice/.s32p/token.json"));
        assert_eq!(
            text,
            "Logged in as alice. The login is kept in /home/alice/.s32p/token.json; it ends after \
             1 hour unused, and at 1971-01-01 12:00 UTC at the latest.\n"
        );
        assert!(!text.contains("token-secret"));
    }

    #[test]
    fn a_duration_is_said_in_its_largest_whole_unit() {
        assert_eq!(duration(90), "90 seconds");
        assert_eq!(duration(60), "1 minute");
        assert_eq!(duration(600), "10 minutes");
        assert_eq!(duration(7200), "2 hours");
    }

    fn key(access_key: &str, scope: Option<&[&str]>) -> KeyView {
        KeyView {
            last_used_at_epoch_secs: None,
            access_key:              access_key.into(),
            // 1971-01-01 12:00 UTC.
            created_at_epoch_secs:   Some(365 * 86_400 + 12 * 3600),
            rotated_at_epoch_secs:   None,
            scope:                   scope.map(|ids| ids.iter().map(|id| id.to_string()).collect()),
            disabled_at_epoch_secs:  None,
        }
    }

    #[test]
    fn the_key_table_shows_a_scope_by_the_names_you_see() {
        let response = KeysResponse {
            keys:     vec![
                key("alice", None),
                key("alice-ci", Some(&["b-2", "b-4", "b-gone"])),
                key("alice-off", Some(&[])),
            ],
            max_keys: 5,
        };
        let text = keys(&response, Some(&sample()));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0].split_whitespace().collect::<Vec<_>>(),
            ["KEY", "CREATED", "ROTATED", "USED", "STATUS", "SCOPE"]
        );
        assert_eq!(column(lines[0], "CREATED"), column(lines[1], "1971-01-01 12:00 UTC"));
        assert_eq!(column(lines[0], "ROTATED"), column(lines[1], "-  "));
        assert!(lines[1].ends_with("all buckets"), "{:?}", lines[1]);
        assert!(lines[2].ends_with("from-bob, b-4 (hidden), b-gone (not visible)"), "{text}");
        assert!(lines[3].ends_with("no buckets"), "{:?}", lines[3]);
        assert_eq!(&lines[4..], ["", "3 of at most 5 keys"]);

        // Nothing is disabled here, so the table says so in a word and adds
        // no line about it.
        assert_eq!(column(lines[0], "STATUS"), column(lines[1], "active"));
        assert!(!text.contains("refused by S3"), "{text}");

        // Without the buckets, the ids.
        assert!(keys(&response, None).contains("b-2, b-4, b-gone"));
        let none = KeysResponse { keys: vec![], max_keys: 5 };
        assert_eq!(keys(&none, None), "no keys; `s32p keys create` makes one (you may hold 5)\n");
    }

    #[test]
    fn a_disabled_key_says_so_in_the_table_and_underneath_it() {
        let disabled = KeyView {
            disabled_at_epoch_secs: Some(365 * 86_400 + 13 * 3600),
            // Something was using it until it was disabled, which is what
            // makes that worth reporting rather than silently dropping.
            last_used_at_epoch_secs: Some(365 * 86_400 + 14 * 3600),
            ..key("alice-ci", None)
        };
        let response = KeysResponse { keys: vec![key("alice", None), disabled], max_keys: 5 };
        let text = keys(&response, None);
        let lines: Vec<&str> = text.lines().collect();

        assert_eq!(column(lines[0], "STATUS"), column(lines[1], "active"));
        assert_eq!(column(lines[0], "STATUS"), column(lines[2], "disabled"));
        assert_eq!(column(lines[0], "USED"), column(lines[2], "1971-01-01 14:00 UTC"));
        // Nothing has used the other one, and that reads as a dash, not a gap.
        assert_eq!(lines[1].matches(" - ").count(), 2, "rotated and used: {:?}", lines[1]);
        // And the sentence, because the word alone does not say who did it or
        // that S3 is already refusing the key.
        assert!(
            text.contains("disabled, and refused by S3: alice-ci (1971-01-01 13:00 UTC)."),
            "{text}"
        );
    }

    #[test]
    fn a_secret_is_shown_once_with_what_to_do_about_it() {
        let issued_key = IssuedKey {
            access_key:            "alice-ci".into(),
            secret_key:            "the-secret".into(),
            created_at_epoch_secs: Some(1),
            rotated_at_epoch_secs: None,
        };
        let created = issued(&issued_key, false);
        assert!(created.starts_with("Created key alice-ci.\n"), "{created}");
        assert_eq!(created.matches("the-secret").count(), 1, "{created}");
        assert!(created.contains("\nsecret key: the-secret\n"), "{created}");
        let rotated = issued(&issued_key, true);
        assert!(rotated.starts_with("New secret for key alice-ci.\n"), "{rotated}");
        assert!(rotated.contains("update every client"), "{rotated}");
    }

    #[test]
    fn a_scope_just_set_says_what_it_reaches() {
        let unscoped = scoped(&key("alice-ci", None), &sample());
        assert!(unscoped.starts_with("Key alice-ci now reaches every bucket you can see."));
        let narrowed = scoped(&key("alice-ci", Some(&["b-1", "b-3"])), &sample());
        assert!(narrowed.starts_with("Key alice-ci now reaches data, team."), "{narrowed}");
    }

    #[test]
    fn the_json_is_the_contracts_wire_form() {
        let response = sample();
        let back: BucketsResponse = serde_json::from_str(&json(&response).unwrap()).unwrap();
        assert_eq!(back, response);
    }
}
