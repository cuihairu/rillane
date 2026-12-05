---
layout: home

hero:
  name: Rillane
  text: 一个代理内核，六平台设计
  tagline: v1 目标：Clash/Mihomo 订阅、三桌面本机进程分流、游戏与网页并行，以及可选 Debug/MCP。当前实现和目标分别标注。
  image:
    src: /logo.svg
    alt: Rillane logo
  actions:
    - theme: brand
      text: 分层架构
      link: /zh/architecture
    - theme: alt
      text: 流量分析
      link: /zh/architecture/traffic
    - theme: alt
      text: 平台支持
      link: /zh/platform-support

features:
  - title: 单核心与平台端口
    details: Linux、OpenWrt、Windows、macOS、Android、iOS 共用核心；接管、身份与生命周期分别验收。
  - title: 并行游戏与网页
    details: 按证据分类、会话绑定出口、有界资源与质量目标；收益需要同线路测量。
  - title: 诊断与可选 AI
    details: 纯 Explain、真实 Trace、主动 Probe 分离；MCP 默认关闭，先只读后受控配置。
---

现有连接诊断包含规则推演、真实连接轨迹和主动探测。独立库与分析工具的范围见[流量分析](architecture/traffic.md)，现有命令见 [CLI 参考](cli.md)。
