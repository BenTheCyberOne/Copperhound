//! The web UI: built into the binary (see build.rs) or served from a directory.

use axum::body::Body;
use axum::extract::Request;
use axum::http::header::{ALLOW, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use std::path::PathBuf;

mod assets {
    include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));
}

/// Where the UI comes from.
#[derive(Clone, Debug)]
pub enum WebUi {
    /// `--web-dir` / `COPPERHOUND_WEB_DIR`.
    Dir(PathBuf),
    /// The UI compiled into this binary.
    BuiltIn,
}

/// Number of files of the built-in UI (0: this build has none).
pub fn builtin_files() -> usize {
    assets::FILES.len()
}

/// Pick the UI to serve: an explicit directory with an `index.html`, else the
/// built-in UI, else `./web/dist` (development builds made before the UI was).
pub fn resolve(dir: Option<PathBuf>) -> Option<WebUi> {
    let builtin = builtin_files() > 0;
    match dir {
        Some(d) if d.join("index.html").is_file() => {
            tracing::info!("web UI: {}", d.display());
            return Some(WebUi::Dir(d));
        }
        Some(d) => tracing::warn!("no web UI in {} (no index.html)", d.display()),
        None => {}
    }
    if builtin {
        tracing::info!("web UI: built in");
        return Some(WebUi::BuiltIn);
    }
    let dev = PathBuf::from("web/dist");
    if dev.join("index.html").is_file() {
        tracing::info!("web UI: {}", dev.display());
        return Some(WebUi::Dir(dev));
    }
    tracing::warn!("web UI not found; serving the API only");
    None
}

/// Fallback handler for the built-in UI.
pub async fn builtin(req: Request) -> Response {
    respond(assets::FILES, req.method(), req.uri().path(), req.headers().get(IF_NONE_MATCH))
}

/// Files are looked up by exact path, so nothing outside the table is reachable.
/// Unknown paths get `index.html` (client-side routes), except under `/assets/`,
/// where a missing file is a real 404.
type Files = &'static [(&'static str, &'static [u8], &'static str)];

fn respond(files: Files, method: &Method, path: &str, if_none_match: Option<&HeaderValue>) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, [(ALLOW, "GET, HEAD")]).into_response();
    }
    let find = |p: &str| files.binary_search_by(|f| f.0.cmp(p)).ok().map(|i| files[i]);
    let key = if path == "/" { "/index.html" } else { path };
    let file = find(key).or_else(|| if path.starts_with("/assets/") { None } else { find("/index.html") });
    let Some((name, body, etag)) = file else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let etag_value = HeaderValue::from_static(etag);
    let fresh = if_none_match
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim().trim_start_matches("W/") == etag || t.trim() == "*"));
    if fresh {
        return (StatusCode::NOT_MODIFIED, [(ETAG, etag_value)]).into_response();
    }
    let mime = mime_guess::from_path(name).first_raw().unwrap_or("application/octet-stream");
    (StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static(mime)), (ETAG, etag_value)], Body::from(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILES: &[(&str, &[u8], &str)] = &[
        ("/assets/app-1234.js", b"console.log(1)", "\"js\""),
        ("/favicon.svg", b"<svg/>", "\"svg\""),
        ("/index.html", b"<!doctype html>", "\"html\""),
    ];

    async fn get(path: &str, inm: Option<&str>) -> (StatusCode, String, String, String) {
        let inm = inm.map(|v| HeaderValue::from_str(v).unwrap());
        let r = respond(FILES, &Method::GET, path, inm.as_ref());
        let h = |n| r.headers().get(n).map(|v: &HeaderValue| v.to_str().unwrap().to_string()).unwrap_or_default();
        let (ct, etag) = (h(CONTENT_TYPE), h(ETAG));
        let status = r.status();
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        (status, ct, etag, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn serves_files_routes_and_404s() {
        assert_eq!(get("/", None).await, (StatusCode::OK, "text/html".into(), "\"html\"".into(), "<!doctype html>".into()));
        let js = get("/assets/app-1234.js", None).await;
        assert_eq!((js.0, js.1.as_str(), js.3.as_str()), (StatusCode::OK, "text/javascript", "console.log(1)"));
        assert_eq!(get("/favicon.svg", None).await.1, "image/svg+xml");
        // Client-side routes get the app; missing build assets do not.
        assert_eq!(get("/explore", None).await.3, "<!doctype html>");
        assert_eq!(get("/assets/gone-9999.js", None).await.0, StatusCode::NOT_FOUND);
        // Only exact table entries are reachable.
        for p in ["/../index.html", "/assets/../index.html", "/%2e%2e/Cargo.toml"] {
            let r = get(p, None).await;
            assert!(r.3 == "<!doctype html>" || r.0 == StatusCode::NOT_FOUND, "{p}");
        }
    }

    #[tokio::test]
    async fn revalidates_with_etag() {
        assert_eq!(get("/", Some("\"html\"")).await.0, StatusCode::NOT_MODIFIED);
        assert_eq!(get("/", Some("W/\"html\", \"other\"")).await.0, StatusCode::NOT_MODIFIED);
        assert_eq!(get("/", Some("\"stale\"")).await.0, StatusCode::OK);
    }

    #[test]
    fn other_methods_are_refused() {
        let r = respond(FILES, &Method::POST, "/", None);
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(r.headers()[ALLOW], "GET, HEAD");
    }

    #[test]
    fn built_in_table_is_sorted_and_has_an_index() {
        let f = assets::FILES;
        assert!(f.windows(2).all(|w| w[0].0 < w[1].0));
        if !f.is_empty() {
            assert!(f.iter().any(|x| x.0 == "/index.html"));
        }
    }
}
