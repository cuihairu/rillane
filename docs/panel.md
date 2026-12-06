# Web panel

The daemon ships with two [Clash-compatible](https://github.com/MetaCubeX/metacubexd)
web panels embedded in the binary: **metacubexd** (default) and **yacd**. When the
[control plane](architecture/control.md) is enabled, both are served under `GET /ui`
on the same port — no separate download, no `external-ui` directory, no CDN.

## Quick start

1. Start the daemon with the control plane enabled (see
   [configuration](config.md) — `control.listen`, default `127.0.0.1:9090`).
2. Open `http://127.0.0.1:9090/ui` in a browser. You land on metacubexd.
3. In the panel's backend/API setup, point it at the control plane address
   (same origin when hosted from the daemon: `http://127.0.0.1:9090`).
   The Clash-compatible read endpoints (`/proxies`, `/connections`, `/traffic`,
   `/logs`) power the panel; other rillane surfaces (`/flows`, `/metrics`,
   `/trace/*`, …) stay available as plain HTTP APIs.

## URLs

| Path | Behavior |
| --- | --- |
| `/ui` | 302 → `/ui/metacubexd/` (default mode) |
| `/ui/metacubexd/` | metacubexd dist (index + all assets) |
| `/ui/yacd/` | yacd dist (index + all assets) |
| `/ui/metacubexd`, `/ui/yacd` | 302 to the trailing-slash form (assets are relative URLs) |
| extension-less deep link inside a mode | falls back to that mode's `index.html` (SPA history routing) |
| unknown mode (`/ui/other/…`) | 404 |
| missing asset with extension | 404 |

Panel assets are read-only static files; they are **not** part of the sensitive-read
surface and are served regardless of `admin_token` — the data they render still goes
through the normal endpoint rules (mutating endpoints and sensitive reads require the
token when one is configured; the panels have token fields for that).

## Deployment form: embedded, by design

Two forms exist for serving a panel with a Clash-like daemon; rillane embeds:

- **Embedded (rillane's choice)** — both dists are vendored byte-exact from the
  upstream `gh-pages` branches and baked into the binary at compile time
  (`apps/rillaned/ui-assets/`, provenance and pinned commits in its README).
  Deployment is "run the daemon, open `/ui`": nothing to download, nothing to
  provision, and no user-supplied path is ever read from disk (no traversal
  surface). The cost is binary size (~11 MB of assets, uncompressed).
- **Static directory hosting (not implemented)** — the mihomo `external-ui` model:
  the daemon serves whatever directory the user configures. It keeps the binary
  small and lets users swap panel versions freely, at the cost of a required
  download step, a config surface (`external-ui` equivalent), and a filesystem
  read path. If a future need justifies it, it would be additive (`control.ui_dir`
  overriding the embedded tree), not a replacement.

Vendored dists are not hand-editable: they are refreshed with the pinned fetch
commands in `apps/rillaned/ui-assets/README.md`, and tests pin the served bytes to
the embedded constants.

Size re-check (2026-12-06, RIL-045): x86_64 ipk with both panels embedded —
small profile (no WASM/JIT) 35.0 MiB vs full 38.8 MiB; the ≈3.8 MiB delta is
the wasmtime face, not the panels. Against the pre-panel 2026-12-05 full build
(~32 MB) the vendored dists plus tree growth add ≈6.8 MB compressed — the
panels are embedded in both profiles unconditionally.

## Versions and licenses

- metacubexd — `gh-pages` @ `6bdc7e7` — MIT.
- yacd (Yacd-meta fork, `MetaCubeX/yacd`) — `gh-pages` @ `b25bb07` — MIT (upstream
  `haishanh/yacd`; the fork ships no license file, the upstream MIT text governs and
  is vendored alongside the dist).

Both license texts ship inside the vendored trees (`apps/rillaned/ui-assets/*/LICENSE`).
