# Evidence: j1796234088seep — CI failure on d1cc7c4 (run 46933202340) is already fixed

## Verdict

Dispatch is stale. Run 46933202340 (d1cc7c4, 2026-12-02T17:28Z) predates fix rounds
2–7 already landed on main by seat seep (job j1796109350seep). No code change or push
needed for this dispatch; verified no regression remains on current main.

## Failure-class → fix mapping (dispatched run 46933202340)

| Failing job in 46933202340 | Root cause | Fix commit | Green proof |
|---|---|---|---|
| Cross compile armv7-gnueabihf / armv7-musleabihf | mlua/LuaJIT host tool needs `cc -m32`; cross 0.2.5 image lacks 32-bit host headers | d1cc7c4 job-level `continue-on-error` allow_fail (by design: job shows X, run stays green) | 46972446952 / 46983251414 success, run conclusion success |
| Test (stable/nightly/beta) clippy | i18n line-wise translation moved markdown metachars to doc-comment line starts → rustc 1.100 `doc_lazy_continuation` under `-D warnings` | round-2 mechanical fix across 29 files | 46972446952 / 46983251414 success |
| Cross compile x86_64-pc-windows-gnu | cross-rs v0.2.5 silent exit 1 on ubuntu-26.04 (cross-rs#1819) | pin `cargo install cross --git --rev a9301e91` | round-4 first green, green in 46972446952 / 46983251414 |
| Code coverage | usage_bridge ENOENT: `cargo test --tests` produces no plain binary + llvm-cov separate target dir + tracked-contract listed untracked 223MB APK | 74c6ae6 contract-bins dir + 3d8d96a prebuild | round-7: coverage ✓ in 46972446952 |

## Current main state (verified 2026-12-03T07:45+0800)

- Latest completed main CI run: 46983251414 @ 430e0e1 = **success**
  https://github.com/cuihairu/rillane/actions/runs/46983251414
- Full green reference with all above fixes: 46972446952 @ 8d27ce0 = success
  https://github.com/cuihairu/rillane/actions/runs/46972446952
- Dispatched run: 46933202340 @ d1cc7c4 = failure (predates fixes)
  https://github.com/cuihairu/rillane/actions/runs/46933202340
- In-flight (another session's nightly-upload fix db66f82, pushed 23:11Z):
  46992218725 trending green; only red X = armv7 allow_fail (by design, does not redden run).

## Side note (not this dispatch's cargo)

Local main holds 2 unpushed commits from seat job j1795992022seep (i18n batch 1:
903ed5d + bf2f978 docs). Deliberately held during the CI window per
lessons/nightly-gate-ci-linkage.md (push mid-gate-window fouls the gate).
Left for the owning i18n round / next clear window.
