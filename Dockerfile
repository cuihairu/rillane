# Multi-stage build (two-layer layout crates/ + apps/):
# - dependency warm-up layer = root manifest + all member manifests + virtual
#   source stubs (no BuildKit cache mount needed, legacy builders work too;
#   the member manifest list is cross-checked against the root Cargo.toml
#   members - keep this in sync when adding a member)
# - base image rust:1-bookworm rolling stable (aligned with the stable used by
#   the other CI jobs; MSRV verification is covered separately by the msrv job
#   in ci.yml - the image build target is an artifact, not MSRV verification)
# - artifacts: rillaned (daemon, ENTRYPOINT) + rillanectl (ops/troubleshooting in-container)
FROM rust:1-bookworm AS builder

# Build deps (ring/aws-lc need perl/make/cc, bundled with the base image; add pkg-config + openssl headers here)
RUN apt-get update && apt-get install -y --no-install-recommends \
        pkg-config \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ---- dependency warm-up: copy manifests and lockfile only, virtual source stubs as placeholders (14 lib stubs + 5 bin stubs) ----
COPY Cargo.toml Cargo.lock ./
COPY crates/rillane-config/Cargo.toml      crates/rillane-config/Cargo.toml
COPY crates/rillane-core/Cargo.toml        crates/rillane-core/Cargo.toml
COPY crates/rillane-routing/Cargo.toml     crates/rillane-routing/Cargo.toml
COPY crates/rillane-protocols/Cargo.toml   crates/rillane-protocols/Cargo.toml
COPY crates/rillane-telemetry/Cargo.toml   crates/rillane-telemetry/Cargo.toml
COPY crates/rillane-platform/Cargo.toml    crates/rillane-platform/Cargo.toml
COPY crates/rillane-net/Cargo.toml         crates/rillane-net/Cargo.toml
COPY crates/rillane-runtime/Cargo.toml     crates/rillane-runtime/Cargo.toml
COPY crates/rillane-mesh/Cargo.toml        crates/rillane-mesh/Cargo.toml
COPY crates/rillane-subscription/Cargo.toml crates/rillane-subscription/Cargo.toml
COPY crates/rillane-traffic/Cargo.toml     crates/rillane-traffic/Cargo.toml
COPY crates/rillane-plugins/Cargo.toml      crates/rillane-plugins/Cargo.toml
COPY crates/rillane-ffi/Cargo.toml          crates/rillane-ffi/Cargo.toml
COPY apps/rillaned/Cargo.toml              apps/rillaned/Cargo.toml
COPY apps/rillanectl/Cargo.toml            apps/rillanectl/Cargo.toml
COPY crates/rillane-app/Cargo.toml         crates/rillane-app/Cargo.toml
COPY apps/rillane-mcp/Cargo.toml           apps/rillane-mcp/Cargo.toml
COPY apps/gateway-switcher/Cargo.toml      apps/gateway-switcher/Cargo.toml
COPY apps/traffic-analyzer/Cargo.toml      apps/traffic-analyzer/Cargo.toml

RUN for c in rillane-config rillane-core rillane-routing rillane-protocols rillane-telemetry \
             rillane-platform rillane-net rillane-runtime rillane-mesh rillane-subscription \
             rillane-traffic rillane-plugins rillane-ffi rillane-app; do \
        mkdir -p "crates/$c/src" && touch "crates/$c/src/lib.rs"; \
    done \
    && mkdir -p crates/rillane-core/benches \
    && touch crates/rillane-core/benches/relay_throughput.rs crates/rillane-core/benches/write_frame.rs \
    && mkdir -p apps/rillaned/src apps/rillanectl/src apps/rillane-mcp/src \
             apps/gateway-switcher/src apps/traffic-analyzer/src \
    && echo 'fn main() {}' > apps/rillaned/src/main.rs \
    && echo 'fn main() {}' > apps/rillanectl/src/main.rs \
    && echo 'fn main() {}' > apps/rillane-mcp/src/main.rs \
    && echo 'fn main() {}' > apps/gateway-switcher/src/main.rs \
    && echo 'fn main() {}' > apps/traffic-analyzer/src/main.rs \
    && cargo build --release \
    && rm -rf crates/*/src crates/*/benches apps/*/src

# ---- real build: copy all sources, only the workspace layer recompiles ----
COPY . .
RUN touch crates/rillane-config/src/lib.rs crates/rillane-core/src/lib.rs \
      crates/rillane-routing/src/lib.rs crates/rillane-protocols/src/lib.rs \
      crates/rillane-telemetry/src/lib.rs crates/rillane-platform/src/lib.rs \
      crates/rillane-net/src/lib.rs crates/rillane-runtime/src/lib.rs \
      crates/rillane-mesh/src/lib.rs crates/rillane-subscription/src/lib.rs \
      crates/rillane-traffic/src/lib.rs crates/rillane-plugins/src/lib.rs \
      crates/rillane-ffi/src/lib.rs \
      apps/rillaned/src/main.rs apps/rillanectl/src/main.rs \
      apps/gateway-switcher/src/main.rs apps/traffic-analyzer/src/main.rs \
    && cargo build --release --bin rillaned --bin rillanectl \
    && cp target/release/rillaned target/release/rillanectl /usr/local/bin/

# Runtime image: minimal + iproute2 (rillane-platform TUN/routing shell-out depends on the `ip` command)
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        tzdata \
        iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -s /bin/false rillane \
    && mkdir -p /etc/rillane /var/log/rillane \
    && chown -R rillane:rillane /etc/rillane /var/log/rillane

COPY --from=builder /usr/local/bin/rillaned /usr/local/bin/rillaned
COPY --from=builder /usr/local/bin/rillanectl /usr/local/bin/rillanectl
# Example config: api_bind 127.0.0.1:9090 / ingress 0.0.0.0:7890, override by mounting in the container
COPY config/rillane.yaml /etc/rillane/config.yaml

# rillaned has no --config argument surface, the config path is injected via RILLANE_CONFIG (apps/rillaned/src/main.rs)
ENV RILLANE_CONFIG=/etc/rillane/config.yaml

USER rillane
EXPOSE 7890 9090
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD rillaned --version || exit 1

ENTRYPOINT ["rillaned"]
