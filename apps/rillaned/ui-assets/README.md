# Vendored web panel distributions (RIL-045)

These directories are byte-exact copies of the prebuilt `gh-pages` branches of two
MIT-licensed web panels, embedded into the `rillaned` binary by
`src/control_plane/ui.rs` and served under `GET /ui`. Do not edit the dist contents —
refresh them with the pinned fetch commands below instead.

| Directory | Panel | Source | Branch | Pinned commit | License |
| --- | --- | --- | --- | --- | --- |
| `metacubexd/` | metacubexd (default mode) | https://github.com/MetaCubeX/metacubexd | `gh-pages` | `6bdc7e7ea193bdea0c20fcb93855076b7c40377a` | MIT (`LICENSE` in this directory, from the `main` branch) |
| `yacd/` | yacd (Yacd-meta fork) | https://github.com/MetaCubeX/yacd | `gh-pages` | `b25bb07f9dfb992c091b860a7a922bee237c54f9` | MIT, upstream https://github.com/haishanh/yacd (`LICENSE` in this directory; the fork ships no license file of its own, the upstream MIT text governs) |

## Refresh commands

```sh
curl -sL -o /tmp/mxd.tar.gz https://codeload.github.com/MetaCubeX/metacubexd/tar.gz/refs/heads/gh-pages
curl -sL -o /tmp/yacd.tar.gz https://codeload.github.com/MetaCubeX/yacd/tar.gz/refs/heads/gh-pages
# extract with --strip-components=1 into metacubexd/ and yacd/, then:
#   drop hosting-platform artifacts (.nojekyll, CNAME, _headers — gh-pages/Pages metadata,
#   not panel content) and add the LICENSE files noted above
```

Update the pinned commits in this README in the same change.

## Why embedded (not on-disk static hosting)

The control plane serves these files from `include_dir!` blobs baked in at compile
time: `rillaned -c config.yaml` plus a browser is the whole deployment — no separate
download step, no `external-ui`-style directory to provision, and no runtime path
traversal surface. The cost is binary size (~11 MB of vendored assets, uncompressed);
the alternative (serving a user-provided directory, like mihomo's `external-ui`) was
rejected for this task's out-of-the-box goal. See `docs/panel.md` for the full
deployment story.
