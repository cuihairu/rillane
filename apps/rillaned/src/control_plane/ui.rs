// Embedded web panel hosting (RIL-045): the two MIT-licensed panel dists under
// ui-assets/ are baked into the binary at compile time and served under GET /ui —
// deployment is "run rillaned, open /ui" with no external files, no CDN and no
// filesystem path for a traversal surface to live in. metacubexd is the default
// mode; /ui/yacd/ selects the alternate. Provenance and pinned commits live in
// ui-assets/README.md — the dists themselves are vendored byte-exact and must not
// be hand-edited (the tests pin served bytes against these constants).
use bytes::Bytes;
use hyper::header::{CONTENT_TYPE, LOCATION};
use hyper::{Response, StatusCode};
use include_dir::{include_dir, Dir, File};

use super::*;

pub(crate) const PANEL_METACUBEXD: Dir<'_> =
    include_dir!("$CARGO_MANIFEST_DIR/ui-assets/metacubexd");
pub(crate) const PANEL_YACD: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/ui-assets/yacd");

const METACUBEXD_ROOT: &str = "/ui/metacubexd/";
const YACD_ROOT: &str = "/ui/yacd/";

impl ControlPlane {
    /// GET /ui and GET /ui/{mode}/... — static hosting for the embedded panels.
    /// Assets are read-only (not in the sensitive-read surface): the panels are
    /// public code, the data they render stays behind the existing endpoint auth.
    pub(crate) async fn handle_ui(&self, path: &str) -> Response<RespBody> {
        let rest = path.strip_prefix("/ui").unwrap_or("");
        let rest = rest.strip_prefix('/').unwrap_or(rest);

        if rest.is_empty() {
            // No mode requested — the default panel wins.
            return redirect(METACUBEXD_ROOT);
        }

        let (dir, root, rel) = if let Some(rel) = rest.strip_prefix("metacubexd") {
            (&PANEL_METACUBEXD, METACUBEXD_ROOT, rel)
        } else if let Some(rel) = rest.strip_prefix("yacd") {
            (&PANEL_YACD, YACD_ROOT, rel)
        } else {
            return text(
                StatusCode::NOT_FOUND,
                "unknown panel mode (metacubexd, yacd)",
            );
        };

        // "/ui/metacubexd" without the slash: relative asset URLs in index.html
        // ("./_nuxt/…") would resolve against /ui/ instead of the mode root.
        if rel.is_empty() {
            return redirect(root);
        }

        let rel = rel.strip_prefix('/').unwrap_or(rel);
        if rel.is_empty() {
            return serve(dir.get_file("index.html"));
        }

        match dir.get_file(rel) {
            file @ Some(_) => serve(file),
            // History-routed SPAs (metacubexd) deep-link extension-less paths; the
            // dist carries no routing server, so the index is the fallback. Real
            // asset misses (anything with an extension) stay 404.
            None if !has_extension(rel) => serve(dir.get_file("index.html")),
            None => text(StatusCode::NOT_FOUND, "no such panel asset"),
        }
    }
}

/// Serve one embedded file as 200. A missing file (the caller resolved against a
/// dist that lost its index) degrades to 404 rather than panicking. The bytes are
/// copied per request: include_dir ties file contents to the borrowed dir
/// lifetime, which does not surface as 'static through `get_file`.
fn serve(file: Option<&File<'_>>) -> Response<RespBody> {
    let Some(file) = file else {
        return text(
            StatusCode::NOT_FOUND,
            "panel asset missing from vendor tree",
        );
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(
            CONTENT_TYPE,
            mime_for(file.path().to_string_lossy().as_ref()),
        )
        .body(RespBody::new(Bytes::copy_from_slice(file.contents())))
        .unwrap_or_else(|_| Response::new(RespBody::new(Bytes::from("internal error"))))
}

fn redirect(location: &str) -> Response<RespBody> {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, location)
        .body(RespBody::new(Bytes::new()))
        .unwrap_or_else(|_| Response::new(RespBody::new(Bytes::from("internal error"))))
}

fn has_extension(path: &str) -> bool {
    match path.rsplit_once('/') {
        Some((_, last)) => last.contains('.'),
        None => path.contains('.'),
    }
}

/// Minimal extension→content-type map covering exactly the vendored dists
/// (js/woff2/css/png/html/webmanifest/ico/svg/woff/ttf); anything else is
/// octet-stream. Deliberately not a mime crate: the surface is fixed by the
/// vendored trees.
fn mime_for(path: &str) -> &'static str {
    let ext = path.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "png" => "image/png",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_vendor_trees_carry_license_and_index() {
        for (name, dir) in [("metacubexd", &PANEL_METACUBEXD), ("yacd", &PANEL_YACD)] {
            let index = dir
                .get_file("index.html")
                .unwrap_or_else(|| panic!("{name}: index.html missing from vendored dist"));
            assert!(!index.contents().is_empty(), "{name}: empty index.html");
            let license = dir
                .get_file("LICENSE")
                .unwrap_or_else(|| panic!("{name}: MIT LICENSE not vendored"));
            assert!(
                license.contents().starts_with(b"MIT License"),
                "{name}: LICENSE is not the MIT text"
            );
        }
    }

    #[test]
    fn mime_map_covers_vendored_extensions() {
        assert_eq!(mime_for("index.html"), "text/html; charset=utf-8");
        assert_eq!(mime_for("_nuxt/entry.js"), "text/javascript; charset=utf-8");
        assert_eq!(mime_for("assets/i.css"), "text/css; charset=utf-8");
        assert_eq!(
            mime_for("manifest.webmanifest"),
            "application/manifest+json"
        );
        assert_eq!(mime_for("favicon.svg"), "image/svg+xml");
        assert_eq!(mime_for("yacd.ico"), "image/x-icon");
        assert_eq!(mime_for("pwa-192x192.png"), "image/png");
        assert_eq!(mime_for("roboto.woff2"), "font/woff2");
        assert_eq!(mime_for("twemoji.woff"), "font/woff");
        assert_eq!(mime_for("font.ttf"), "font/ttf");
        assert_eq!(mime_for("blob.bin"), "application/octet-stream");
        assert_eq!(mime_for("noext"), "application/octet-stream");
    }

    #[test]
    fn extension_detection_matches_router_segments() {
        assert!(has_extension("assets/index-BAwIzQmm.js"));
        assert!(has_extension("config.js"));
        assert!(!has_extension("proxies"));
        assert!(!has_extension("deep/route/path"));
        assert!(has_extension("deep/route/file.txt"));
    }
}
