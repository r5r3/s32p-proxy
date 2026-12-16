//! `/theme/*` and `theme.toml` — the site's own look, loaded at runtime
//! (design §6.2).
//!
//! **The theme is a deployment artifact, like the TLS certificate**, not a
//! build variant: one binary, and a directory an operator fills. A licensed
//! corporate typeface may usually not be redistributed, which alone settles
//! it — those files cannot live in a public repository or in a binary built
//! from one.
//!
//! Serving is **per file**: what the directory provides overrides, what it
//! does not falls back to the built-in default, so a site that supplies only
//! `theme.css` and a logo still has a favicon. The theme is a patch, not a
//! replacement.
//!
//! And this is the one route that serves operator-supplied files from a
//! configured directory, before anybody has logged in, so it is written as a
//! trust boundary:
//!
//! - **An allow-list of extensions**, each with a fixed content type. `.html`
//!   in particular is never served: a document from this directory would be
//!   same-origin with the session cookie.
//! - **The path is confined.** Both sides are canonicalised and what is not
//!   genuinely beneath the directory is a 404 — `../../etc/shadow` and a
//!   symlink out of the tree alike.
//! - **SVGs are images, never inlined**, and the route answers
//!   `Content-Security-Policy: sandbox`, so script inside one never runs.
//! - **`theme.toml` is read at startup and never served.**

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use axum::{body::Body, response::Response};
use http::{HeaderValue, header};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};

use crate::{api, config::ProductName};

/// The complete default theme, in the binary.
#[derive(RustEmbed)]
#[folder = "theme-default"]
struct DefaultTheme;

/// The file that carries the site's strings. Read once, at startup, and never
/// served: it is configuration, not an asset.
const STRINGS_FILE: &str = "theme.toml";

/// What this route will serve, and as what. Anything else is a 404 — the set
/// is what a theme is made of, and guessing a type for the rest would make
/// this a general-purpose file server.
const SERVABLE: &[(&str, &str)] = &[
    ("css", "text/css; charset=utf-8"),
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("woff2", "font/woff2"),
];

/// How long a browser may keep a theme file. Long enough that a page load does
/// not refetch the logo; short enough that a rebranding takes effect within
/// five minutes of the file being copied into place.
const CACHE: &str = "public, max-age=300";

/// The languages the strings are resolved for. The same two the SPA has
/// (§6.3), and the fallback order below is what makes a half-translated
/// `theme.toml` better than an empty support hint.
const LOCALES: [&str; 2] = ["de", "en"];

#[derive(Clone, Debug)]
pub struct Theme {
    /// The configured directory, canonicalised at startup. `None` serves the
    /// built-in default and nothing else.
    dir:         Option<PathBuf>,
    /// The site's strings, per locale, with the fallbacks already applied — so
    /// the page can switch language without asking again.
    pub strings: BTreeMap<String, Site>,
}

/// The site-specific strings for one language. Every field is optional: a
/// theme that sets none is a theme that changes no words, and the SPA has a
/// sentence of its own for each (§6.2 — layout and meaning are not themeable).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Site {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name:     Option<String>,
    /// A short line in the footer's bottom row, beside the language choice —
    /// who runs this, or a copyright.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer:           Option<String>,
    /// The footer's heading: the institution, in bold. Line breaks are kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer_heading:   Option<String>,
    /// Under the heading: an address, or any few lines. Line breaks are kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer_address:   Option<String>,
    /// The footer's row of links — privacy, accessibility, a sitemap — in the
    /// order given, before the imprint and support links. A language that
    /// has its own list replaces the shared one; the two are not merged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer_links:     Option<Vec<Link>>,
    /// Where to ask for help. `https:` or `mailto:`, and nothing else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support_url:      Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support_label:    Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imprint_url:      Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imprint_label:    Option<String>,
    /// What this site requires of an account before it may use the service —
    /// the §7.8 page's second sentence, in the operator's own words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entitlement_hint: Option<String>,
}

/// A link the site puts in its footer. Plain text and a URL, as everything in
/// `theme.toml` is; the URL is `https:` or `mailto:` (see `check_links`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub label: String,
    pub url:   String,
}

/// `theme.toml` as it is written: language-neutral values at the top, and a
/// `[strings.<locale>]` table for the ones that are not.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StringsFile {
    #[serde(flatten)]
    shared:  Site,
    #[serde(default)]
    strings: BTreeMap<String, Site>,
}

impl Theme {
    /// Read the theme at `dir`, or take the built-in one.
    ///
    /// Everything that can be wrong with it is reported here rather than on
    /// the first page load: a directory that is not one, a `theme.toml` that
    /// does not parse, a link with a scheme that would be a script-injection
    /// path.
    pub fn load(dir: Option<&Path>) -> Result<Self> {
        let Some(dir) = dir else {
            return Ok(Self { dir: None, strings: resolve(&StringsFile::default()) });
        };
        let canonical =
            dir.canonicalize().with_context(|| format!("theme.dir {}", dir.display()))?;
        if !canonical.is_dir() {
            bail!("theme.dir {} is not a directory", dir.display());
        }
        let file = canonical.join(STRINGS_FILE);
        let strings = if file.is_file() {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("read {}", file.display()))?;
            let parsed: StringsFile =
                toml::from_str(&text).with_context(|| format!("parse {}", file.display()))?;
            check_links(&parsed).with_context(|| format!("{}", file.display()))?;
            resolve(&parsed)
        } else {
            resolve(&StringsFile::default())
        };
        Ok(Self { dir: Some(canonical), strings })
    }

    /// The same theme, called `name`: what the deployment's configuration says
    /// replaces `theme.toml`'s `product_name` in both languages.
    pub fn named(mut self, name: Option<&ProductName>) -> Self {
        if let Some(name) = name {
            for (locale, site) in &mut self.strings {
                site.product_name = name.in_locale(locale).map(str::to_string);
            }
        }
        self
    }

    /// Where this theme comes from, for the startup line: the configured
    /// directory, or the built-in one.
    pub fn source(&self) -> String {
        self.dir
            .as_ref()
            .map_or_else(|| "built-in".to_string(), |dir| dir.display().to_string())
    }

    /// Serve `path` under `/theme/`: the site's file if it has one, the
    /// built-in one otherwise.
    pub async fn serve(&self, path: &str) -> Response {
        let Some((relative, content_type)) = servable(path) else {
            return not_found();
        };
        if let Some(dir) = &self.dir
            && let Some(file) = confined(dir, &relative)
        {
            match tokio::fs::read(&file).await {
                Ok(bytes) => return respond(bytes, content_type),
                // It was there a moment ago, when `confined` stat-ed it.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    // Without this line, a theme file the service cannot read —
                    // copied in as root, or with the wrong mode — looks exactly
                    // like a theme that was never configured: the built-in file
                    // is served and nothing says why.
                    tracing::warn!(
                        file = %file.display(),
                        error = %e,
                        "the site's theme file could not be read; serving the built-in one"
                    );
                }
            }
        }
        match DefaultTheme::get(&relative) {
            Some(file) => respond(file.data.into_owned(), content_type),
            None => not_found(),
        }
    }
}

/// The request path, if it is one this route will answer at all.
///
/// Rejects anything but plain names in plain segments — no `..`, no absolute
/// path, no name outside the character set, nothing without an extension from
/// the allow-list. The confinement check below does not rely on this, but a
/// request that cannot be spelled is refused before any filesystem call.
fn servable(path: &str) -> Option<(String, &'static str)> {
    let path = path.trim_start_matches('/');
    if path.is_empty() || path.len() > 255 {
        return None;
    }
    let mut segments = 0;
    for segment in path.split('/') {
        segments += 1;
        if segment.is_empty() || segment == "." || segment == ".." || segment.starts_with('.') {
            return None;
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return None;
        }
    }
    // `fonts/Inter-Regular.woff2` is as deep as a theme goes.
    if segments > 2 {
        return None;
    }
    let extension = path.rsplit_once('.')?.1;
    let content_type = SERVABLE.iter().find(|(ext, _)| *ext == extension)?.1;
    Some((path.to_string(), content_type))
}

/// The file `relative` names inside `dir`, if it is genuinely beneath it.
///
/// Both sides canonicalised, so a symlink pointing out of the tree resolves to
/// where it points and is then refused — which is the case a string comparison
/// on the request path would miss.
fn confined(dir: &Path, relative: &str) -> Option<PathBuf> {
    let candidate = dir.join(relative).canonicalize().ok()?;
    if !candidate.starts_with(dir) || !candidate.is_file() {
        return None;
    }
    Some(candidate)
}

fn respond(body: Vec<u8>, content_type: &'static str) -> Response {
    let mut response = Response::new(Body::from(body));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(CACHE));
    // These files are the operator's, not ours: an SVG is served as an image
    // and never inlined, and a sandbox is what makes script inside one inert
    // even so.
    headers.insert("content-security-policy", HeaderValue::from_static("sandbox"));
    response
}

fn not_found() -> Response {
    // The same shape as the rest of the service, so a missing asset reads like
    // every other refusal and says nothing about what the directory holds.
    api::refuse(s32p_api::ErrorCode::NotFound)
}

/// The per-locale strings, with the fallbacks §6.2 specifies: the locale's own
/// value, then the language-neutral one, then the other locale's.
///
/// An operator who supplies only German gets German for German browsers and
/// German for English ones, which is a better failure than an empty support
/// hint.
fn resolve(file: &StringsFile) -> BTreeMap<String, Site> {
    let mut out = BTreeMap::new();
    for locale in LOCALES {
        let own = file.strings.get(locale).cloned().unwrap_or_default();
        let other: Vec<&Site> = LOCALES
            .iter()
            .filter(|l| **l != locale)
            .filter_map(|l| file.strings.get(*l))
            .collect();
        let pick = |get: fn(&Site) -> &Option<String>| fallback(&own, &file.shared, &other, get);
        out.insert(
            locale.to_string(),
            Site {
                product_name:     pick(|s| &s.product_name),
                footer:           pick(|s| &s.footer),
                footer_heading:   pick(|s| &s.footer_heading),
                footer_address:   pick(|s| &s.footer_address),
                footer_links:     fallback(&own, &file.shared, &other, |s| &s.footer_links),
                support_url:      pick(|s| &s.support_url),
                support_label:    pick(|s| &s.support_label),
                imprint_url:      pick(|s| &s.imprint_url),
                imprint_label:    pick(|s| &s.imprint_label),
                entitlement_hint: pick(|s| &s.entitlement_hint),
            },
        );
    }
    out
}

/// One value, by the rule `resolve` describes: the locale's own, the shared
/// one, then another locale's.
fn fallback<T: Clone>(
    own: &Site,
    shared: &Site,
    other: &[&Site],
    get: fn(&Site) -> &Option<T>,
) -> Option<T> {
    get(own)
        .clone()
        .or_else(|| get(shared).clone())
        .or_else(|| other.iter().find_map(|s| get(s).clone()))
}

/// A link value is `https:` or `mailto:`, or startup fails.
///
/// Operator-controlled or not, a configuration file should not be a
/// script-injection path, and `javascript:` in a link the portal renders is
/// exactly that.
fn check_links(file: &StringsFile) -> Result<()> {
    let everything = std::iter::once(&file.shared).chain(file.strings.values());
    for site in everything {
        let footer = site.footer_links.iter().flatten().map(|link| ("footer_links url", &link.url));
        let named = [("support_url", &site.support_url), ("imprint_url", &site.imprint_url)]
            .into_iter()
            .filter_map(|(what, value)| value.as_ref().map(|v| (what, v)));
        for (what, value) in named.chain(footer) {
            let ok = value.starts_with("https://") || value.starts_with("mailto:");
            if !ok {
                bail!("{what} {value:?} must start with https:// or mailto:");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use http::StatusCode;

    use super::*;

    fn fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/theme")
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("s32p-theme-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        dir
    }

    async fn body_of(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.expect("a body");
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn a_file_the_site_supplies_overrides_and_the_rest_falls_back() {
        let theme = Theme::load(Some(&fixture())).expect("the fixture theme loads");

        let css = theme.serve("theme.css").await;
        assert_eq!(css.status(), StatusCode::OK);
        assert!(body_of(css).await.contains("#ff00ff"), "the site's own file is served");

        // The fixture has no favicon, and a site without one still has a tab
        // icon: the default's.
        let favicon = theme.serve("favicon.svg").await;
        assert_eq!(favicon.status(), StatusCode::OK);
        assert!(body_of(favicon).await.contains("<svg"), "the built-in favicon");
    }

    #[tokio::test]
    async fn without_a_theme_directory_everything_is_the_built_in_one() {
        let theme = Theme::load(None).expect("no directory is a valid configuration");
        assert_eq!(theme.source(), "built-in");
        for name in ["theme.css", "logo.svg", "favicon.svg"] {
            assert_eq!(theme.serve(name).await.status(), StatusCode::OK, "{name}");
        }
    }

    #[tokio::test]
    async fn a_path_that_leaves_the_directory_is_not_served() {
        let dir = scratch("escape");
        std::fs::write(dir.join("theme.css"), ":root{}").expect("write");
        let outside = dir.parent().expect("a parent").join("s32p-theme-secret.css");
        std::fs::write(&outside, "secret").expect("write");
        symlink(&outside, dir.join("escape.css")).expect("symlink");

        let theme = Theme::load(Some(&dir)).expect("loads");
        for path in ["../s32p-theme-secret.css", "..%2ftheme.css", "/etc/shadow", "escape.css"] {
            let answer = theme.serve(path).await;
            assert_eq!(answer.status(), StatusCode::NOT_FOUND, "{path} must not be served");
        }
        std::fs::remove_file(outside).expect("clean up");
        std::fs::remove_dir_all(dir).expect("clean up");
    }

    #[tokio::test]
    async fn only_the_extensions_a_theme_is_made_of_are_served() {
        let dir = scratch("kinds");
        for name in ["index.html", "notes.txt", "run.sh"] {
            std::fs::write(dir.join(name), "x").expect("write");
        }
        // Valid, because this one is read at startup — and still never served.
        std::fs::write(dir.join("theme.toml"), "product_name = \"Example\"\n").expect("write");
        std::fs::write(dir.join("theme.css"), ":root{}").expect("write");
        let theme = Theme::load(Some(&dir)).expect("loads");

        for name in ["index.html", "theme.toml", "notes.txt", "run.sh"] {
            assert_eq!(
                theme.serve(name).await.status(),
                StatusCode::NOT_FOUND,
                "{name} is not part of a theme"
            );
        }
        assert_eq!(theme.serve("theme.css").await.status(), StatusCode::OK);
        std::fs::remove_dir_all(dir).expect("clean up");
    }

    #[tokio::test]
    async fn a_served_file_says_what_it_is_and_carries_a_sandbox() {
        let theme = Theme::load(Some(&fixture())).expect("loads");
        let logo = theme.serve("logo.svg").await;
        assert_eq!(logo.headers()[header::CONTENT_TYPE], "image/svg+xml");
        assert_eq!(logo.headers()["content-security-policy"], "sandbox");
        assert_eq!(logo.headers()[header::CACHE_CONTROL], CACHE);
    }

    #[test]
    fn the_strings_fall_back_language_by_language() {
        let theme = Theme::load(Some(&fixture())).expect("loads");
        let de = &theme.strings["de"];
        let en = &theme.strings["en"];

        // Language-neutral values reach both.
        assert_eq!(de.product_name.as_deref(), Some("Example Object Store"));
        assert_eq!(en.product_name, de.product_name);
        assert_eq!(de.support_url.as_deref(), Some("mailto:storage@example.org"));

        // …and the ones that are not are each their own.
        assert!(de.entitlement_hint.as_deref().expect("a hint").contains("Gruppenleitung"));
        assert!(en.entitlement_hint.as_deref().expect("a hint").contains("group leader"));
    }

    #[test]
    fn the_configured_name_replaces_the_themes_and_nothing_else() {
        let plain = Theme::load(Some(&fixture())).expect("loads");
        let name = ProductName { de: Some("Datenspeicher".into()), en: None };
        let named = plain.clone().named(Some(&name));
        for locale in LOCALES {
            let (before, after) = (&plain.strings[locale], &named.strings[locale]);
            assert_eq!(after.product_name.as_deref(), Some("Datenspeicher"), "{locale}");
            assert_eq!(
                Site { product_name: before.product_name.clone(), ..after.clone() },
                *before
            );
        }
        assert_eq!(plain.clone().named(None).strings, plain.strings);
    }

    #[test]
    fn a_language_the_site_did_not_write_borrows_the_other() {
        let dir = scratch("one-language");
        std::fs::write(
            dir.join(STRINGS_FILE),
            "[strings.de]\nentitlement_hint = \"Mitgliedschaft in s3-users\"\n",
        )
        .expect("write");
        let theme = Theme::load(Some(&dir)).expect("loads");

        assert_eq!(
            theme.strings["en"].entitlement_hint.as_deref(),
            Some("Mitgliedschaft in s3-users"),
            "German for an English browser beats no support hint at all"
        );
        std::fs::remove_dir_all(dir).expect("clean up");
    }

    #[test]
    fn a_link_that_is_not_https_or_mailto_stops_the_service_starting() {
        let dir = scratch("bad-link");
        std::fs::write(dir.join(STRINGS_FILE), "support_url = \"javascript:alert(1)\"\n")
            .expect("write");

        let why = Theme::load(Some(&dir)).expect_err("a config file is not a script");
        assert!(format!("{why:#}").contains("https://"), "{why:#}");
        std::fs::remove_dir_all(dir).expect("clean up");
    }

    #[test]
    fn the_footer_links_are_a_list_per_language_and_replace_rather_than_merge() {
        let theme = Theme::load(Some(&fixture())).expect("loads");
        let labels = |locale: &str| -> Vec<String> {
            theme.strings[locale]
                .footer_links
                .as_ref()
                .expect("links")
                .iter()
                .map(|l| l.label.clone())
                .collect()
        };
        assert_eq!(labels("de"), ["Datenschutz", "Barrierefreiheit"], "in the order written");
        // English has no list of its own: the shared one, whole — not German's.
        assert_eq!(labels("en"), ["Privacy"]);
        assert_eq!(
            theme.strings["de"].footer_heading.as_deref(),
            Some("Beispiel-Universität\nRechenzentrum"),
            "line breaks survive"
        );
    }

    #[test]
    fn a_footer_link_that_is_not_https_or_mailto_stops_the_service_starting() {
        let dir = scratch("bad-footer-link");
        std::fs::write(
            dir.join(STRINGS_FILE),
            "[[strings.de.footer_links]]\nlabel = \"x\"\nurl = \"javascript:alert(1)\"\n",
        )
        .expect("write");
        let why = Theme::load(Some(&dir)).expect_err("a footer link is not a script either");
        assert!(format!("{why:#}").contains("footer_links"), "{why:#}");
        std::fs::remove_dir_all(dir).expect("clean up");
    }

    #[test]
    fn a_misspelled_key_is_refused_rather_than_ignored() {
        let dir = scratch("typo");
        std::fs::write(dir.join(STRINGS_FILE), "produkt_name = \"Speicher\"\n").expect("write");
        let why = Theme::load(Some(&dir)).expect_err("a typo that silently does nothing is worse");
        assert!(format!("{why:#}").contains("produkt_name"), "{why:#}");
        std::fs::remove_dir_all(dir).expect("clean up");
    }
}
