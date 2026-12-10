[English](README.md) | [中文](README.zh.md)

<p align="center"><img src="docs/public/logo.svg" width="64" alt="Rillane logo" /></p>

<p align="center"><a href="https://github.com/cuihairu/rillane/releases"><img src="https://img.shields.io/badge/status-%E5%BC%80%E5%8F%91%E4%B8%AD-orange" alt="状态：开发中"></a></p>

# Rillane

Rillane 是 Rust 网络工具项目。完整代理引擎支持 Clash/Mihomo 订阅和逐连接诊断，六个平台分别验收。架构同时规划可独立分发的基础库、网关切换和流量分析工具。

## 当前文档

- [分层架构与模块职责](docs/zh/architecture.md)
- [主机网络和网关切换](docs/zh/architecture/host-network.md)
- [流量分析库和独立工具](docs/zh/architecture/traffic.md)
- [平台支持和验收状态](docs/zh/platform-support.md)
- [164 项原子实施任务与验收索引](todo.md)

## 当前实现与使用

现有代理协议、Linux TUN、配置预设、订阅和统计接口可以复用。Clash/Mihomo 目前部分兼容；跨平台完整代理和并列场景策略仍是目标。可选 MCP 适配器与 Explain/Trace/Probe 命令已实现，并带有各自的诚实验收边界。

[配置](docs/zh/config.md) · [CLI](docs/zh/cli.md) · [安装、恢复与 Debug](docs/zh/usage-bridge.md) · [协议](docs/zh/PROTOCOLS.md) · [订阅](docs/zh/subscription.md) · [网络接管](docs/zh/networking.md) · [可选 Mesh](docs/zh/mesh.md)

```bash
cargo run -p rillaned
cargo run -p rillanectl -- --help
cargo run -p rillanectl -- stats
cargo run -p rillanectl -- route status
```

`rillaned` 从 `RILLANE_CONFIG` 读取配置，缺省 `config/rillane.yaml`，没有 `--config` 旗标。启动前配置合适的出站/路由。当前可用选项以 `rillaned --help` / `rillanectl <命令> --help` 为准；`diagnose` 包含敏感运行信息，分享前检查。

## 目录

```text
apps/        rillaned / rillanectl
crates/      reusable core, routing, protocols, runtime and adapters
docs/        architecture, module contracts and usage references
platforms/   hosts, packaging and installation templates
plugins/     optional WASM examples
```
