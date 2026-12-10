[English](README.md) | [中文](README.zh.md)

<p align="center"><img src="docs/public/logo.svg" width="64" alt="Rillane logo" /></p>

<p align="center"><a href="https://github.com/cuihairu/rillane/releases"><img src="https://img.shields.io/badge/status-in%20development-orange" alt="Status: in development"></a></p>

# Rillane

Rillane is a Rust networking project. Its proxy engine supports Clash/Mihomo subscriptions and per-connection diagnostics, with separate acceptance across six platforms. The architecture also defines independently distributable libraries, a gateway switcher, and a traffic analyzer.

## Documentation

- [Architecture and module responsibilities](docs/architecture.md)
- [Host networking and gateway switching](docs/architecture/host-network.md)
- [Traffic analysis library and tool](docs/architecture/traffic.md)
- [Platform support and acceptance](docs/platform-support.md)
- [164 atomic tasks and evidence](todo.md)

## Implementation and usage

Existing protocols, Linux TUN, presets, subscriptions and aggregates are reusable. Clash/Mihomo compatibility is partial; full platform integration and concurrent scenario policies remain targets. The optional MCP adapter and the Explain/Trace/Probe commands are implemented, with their own honest acceptance boundaries.

[Configuration](docs/config.md) · [CLI](docs/cli.md) · [Install, recover and debug](docs/usage-bridge.md) · [Protocols](docs/PROTOCOLS.md) · [Subscriptions](docs/subscription.md) · [Capture](docs/networking.md) · [Optional Mesh](docs/mesh.md)

```bash
cargo run -p rillaned
cargo run -p rillanectl -- --help
cargo run -p rillanectl -- stats
cargo run -p rillanectl -- route status
```

`rillaned` reads `RILLANE_CONFIG`, defaulting to `config/rillane.yaml`, without a `--config` flag. Configure outbounds/routes before running. `rillaned --help` and `rillanectl <command> --help` print the current options; inspect potentially sensitive diagnose bundles before sharing.

## Layout

```text
apps/        rillaned / rillanectl
crates/      reusable core, routing, protocols, runtime and adapters
docs/        architecture, module contracts and usage references
platforms/   hosts, packaging and installation templates
plugins/     optional WASM examples
```
