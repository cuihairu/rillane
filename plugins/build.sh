#!/usr/bin/env bash
# P3-2 example plugin build (docs/design/plugin-loader.md §4.2/§7 P-load):
# artifacts land in plugins/output/*.wasm (not a workspace member; an independent wasm32 cross build).
set -euo pipefail
cd "$(dirname "$0")"

rustup target list --installed | grep -q wasm32-unknown-unknown || {
  echo "wasm32-unknown-unknown target missing: rustup target add wasm32-unknown-unknown" >&2
  exit 1
}

mkdir -p output
# The cdylib artifact name follows the package name (rillane_plugin_<name>.wasm) — copied to the public name <name>.wasm
build_one() {
  local dir="$1" out="$2"
  (cd "$dir" && cargo build --release --target wasm32-unknown-unknown)
  cp "$dir/target/wasm32-unknown-unknown/release/rillane_plugin_${dir//-/_}.wasm" "output/${out}.wasm"
  echo "built output/${out}.wasm"
}
build_one rate-limit rate_limit
build_one content-filter content_filter

echo "host-side acceptance run: cargo run -p rillane-plugins --example plugins_smoke"
