use super::*;

/// RIL-045 web panel hosting: /ui serves the embedded metacubexd (default) and
/// yacd dists byte-exact. The vendoring contract is pinned here — served bytes
/// must equal the embedded constants, so a stale or hand-edited vendor tree
/// cannot silently diverge from what the binary actually serves.
struct UiResp {
    status: StatusCode,
    location: Option<String>,
    content_type: Option<String>,
    body: bytes::Bytes,
}

async fn ui_get(cp: &ControlPlane, path: &str) -> UiResp {
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(RespBody::new(Bytes::new()))
        .unwrap();
    let resp = cp.handle(req).await;
    let status = resp.status();
    let location = resp
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_string());
    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_string());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    UiResp {
        status,
        location,
        content_type,
        body,
    }
}

fn embedded_index(dir: &include_dir::Dir<'static>) -> &'static [u8] {
    dir.get_file("index.html")
        .unwrap_or_else(|| panic!("index.html missing from vendored dist"))
        .contents()
}

/// Default mode: bare /ui redirects to metacubexd (RIL-045 acceptance: the
/// default panel wins when the URL names no mode).
#[tokio::test]
async fn ui_root_redirects_to_default_mode() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let r = ui_get(&cp, "/ui").await;
    assert_eq!(r.status, StatusCode::FOUND, "bare /ui must redirect");
    assert_eq!(r.location.as_deref(), Some("/ui/metacubexd/"));

    // /ui/ is the same surface with a trailing slash
    let r = ui_get(&cp, "/ui/").await;
    assert_eq!(r.status, StatusCode::FOUND);
    assert_eq!(r.location.as_deref(), Some("/ui/metacubexd/"));
}

/// Mode root without the trailing slash redirects too — index.html references
/// its assets relatively ("./_nuxt/…"), which would resolve against /ui/
/// without the canonical slash form.
#[tokio::test]
async fn mode_root_without_slash_redirects() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let r = ui_get(&cp, "/ui/metacubexd").await;
    assert_eq!(r.status, StatusCode::FOUND);
    assert_eq!(r.location.as_deref(), Some("/ui/metacubexd/"));

    let r = ui_get(&cp, "/ui/yacd").await;
    assert_eq!(r.status, StatusCode::FOUND);
    assert_eq!(r.location.as_deref(), Some("/ui/yacd/"));
}

/// Both mode roots serve their dist index byte-exact, as text/html.
#[tokio::test]
async fn mode_roots_serve_index_byte_exact() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let r = ui_get(&cp, "/ui/metacubexd/").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.content_type.as_deref(), Some("text/html; charset=utf-8"));
    assert_eq!(r.body.as_ref(), embedded_index(&PANEL_METACUBEXD));

    let r = ui_get(&cp, "/ui/yacd/").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.content_type.as_deref(), Some("text/html; charset=utf-8"));
    assert_eq!(r.body.as_ref(), embedded_index(&PANEL_YACD));
}

/// A real dist asset (picked from the embedded tree so a dist refresh does not
/// break the test) serves byte-exact with the mapped javascript content type.
#[tokio::test]
async fn dist_asset_serves_byte_exact_with_mime() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let asset = PANEL_METACUBEXD
        .files()
        .find(|f| {
            f.path()
                .extension()
                .map(|e| e.to_string_lossy() == "js")
                .unwrap_or(false)
        })
        .expect("vendored metacubexd dist must carry .js assets");
    let path = format!("/ui/metacubexd/{}", asset.path().to_string_lossy());

    let r = ui_get(&cp, &path).await;
    assert_eq!(r.status, StatusCode::OK, "asset {path} must serve");
    assert_eq!(
        r.content_type.as_deref(),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(r.body.as_ref(), asset.contents());
}

/// History-routed SPAs deep-link extension-less paths; the index is the SPA
/// fallback. Paths with an extension are real assets — those stay 404.
#[tokio::test]
async fn extensionless_miss_falls_back_index_and_asset_miss_is_404() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let r = ui_get(&cp, "/ui/metacubexd/proxies").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body.as_ref(), embedded_index(&PANEL_METACUBEXD));

    let r = ui_get(&cp, "/ui/metacubexd/no-such-chunk.js").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

/// Unknown modes and bogus asset shapes must not fall into the panel surface.
#[tokio::test]
async fn unknown_mode_is_404() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let r = ui_get(&cp, "/ui/not-a-panel/").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
