//! The built frontend, compiled into this binary (design §5.3).
//!
//! `webui-frontend/dist/` is embedded at build time, so a deployment is one
//! file and there is no directory of assets to keep in step with it. The
//! directory is committed empty with a `.gitkeep`, so this crate always
//! compiles; when it holds no `index.html` the service says so in a sentence
//! rather than serving a blank page, and the release build refuses to ship
//! that state at all (`pixi run release`).

use axum::{
    body::Body,
    response::{IntoResponse, Response},
};
use http::{HeaderValue, StatusCode, Uri, header};
use rust_embed::RustEmbed;

use crate::api;

#[derive(RustEmbed)]
#[folder = "../../webui-frontend/dist"]
struct Frontend;

/// The page an operator gets when the binary was built without a frontend.
///
/// English only, and deliberately: §6.3 keeps every user-visible sentence in
/// the SPA's catalogues, and the few responses that exist *because* the SPA is
/// not there are for whoever is deploying it.
const NOT_BUILT: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>s32p</title></head>
<body style="font-family: system-ui; margin: 4rem auto; max-width: 40rem">
<h1>The frontend is not built</h1>
<p>This <code>s32p-webui</code> binary was built without the single-page app.
Run <code>pixi run webui-build</code> and build it again.</p>
</body></html>
"#;

/// Whether this binary carries a frontend at all.
pub fn is_built() -> bool {
    Frontend::get("index.html").is_some()
}

/// Everything the API does not answer: an embedded file, or the SPA itself.
///
/// Any path the backend does not own is the SPA, because the router lives in
/// the browser (§6.1) and `/not-entitled` is a real address somebody may
/// bookmark. `/api/…` is the exception: an unknown route there is a mistake in
/// a call, and answering it with an HTML page would hide that.
pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path == "api" || path.starts_with("api/") {
        return api::refuse(s32p_api::ErrorCode::NotFound);
    }
    match Frontend::get(path) {
        Some(file) => file_response(path, file.data.into_owned()),
        None => index(),
    }
}

/// The SPA's document, with the no-store that keeps a stale shell from
/// outliving a deployment. The hashed files under `/assets/` are the ones that
/// may be cached, and they are cached for a year because their names change.
pub fn index() -> Response {
    match Frontend::get("index.html") {
        Some(file) => file_response("index.html", file.data.into_owned()),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            NOT_BUILT,
        )
            .into_response(),
    }
}

fn file_response(path: &str, body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type(path)));
    let caching = if path.starts_with("assets/") {
        // Vite gives these content-hashed names, so a changed file is a
        // different URL and this can be as long as caching gets.
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static(caching));
    response
}

/// The type an embedded file is served as.
///
/// A fixed table rather than a guess from a database of media types: what is
/// in here is what this project's own build put there, and `nosniff` is set on
/// every response, so an unknown extension served as bytes is a download and
/// never a script.
fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_types_are_the_ones_the_build_produces() {
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("assets/index-abc123.js"), "text/javascript; charset=utf-8");
        assert_eq!(content_type("assets/index-abc123.css"), "text/css; charset=utf-8");
        // Not a guess, and not a script: whatever this is, it downloads.
        assert_eq!(content_type("odd.bin"), "application/octet-stream");
        assert_eq!(content_type("no-extension"), "application/octet-stream");
    }

    #[tokio::test]
    async fn an_unknown_api_route_is_json_and_not_the_page() {
        let answer = serve("/api/nothing".parse().expect("a uri")).await;
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            answer.headers().get(header::CONTENT_TYPE).expect("a type"),
            "application/json"
        );
    }

    #[tokio::test]
    async fn a_path_the_backend_does_not_own_is_the_page() {
        // Whether the page is the SPA or the "not built" notice depends on
        // whether this build has one; either way it is HTML, and either way
        // the address a bookmark holds does not 404.
        let answer = serve("/not-entitled".parse().expect("a uri")).await;
        let kind = answer.headers().get(header::CONTENT_TYPE).expect("a type").to_str().unwrap();
        assert!(kind.starts_with("text/html"), "{kind}");
        if is_built() {
            assert_eq!(answer.status(), StatusCode::OK);
        } else {
            assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }
}
