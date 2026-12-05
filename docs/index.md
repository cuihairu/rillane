---
layout: home

hero:
  name: Rillane
  text: One proxy core, six-platform design
  tagline: v1 targets Clash/Mihomo subscriptions, local process routing on three desktops, concurrent game/web policies and optional Debug/MCP. Implementation and targets are labelled separately.
  image:
    src: /logo.svg
    alt: Rillane logo
  actions:
    - theme: brand
      text: Architecture
      link: /architecture
    - theme: alt
      text: Traffic analysis
      link: /architecture/traffic
    - theme: alt
      text: Platform support
      link: /platform-support

features:
  - title: Shared core and platform ports
    details: Linux, OpenWrt, Windows, macOS, Android and iOS share contracts, with separate capture, identity and lifecycle gates.
  - title: Concurrent game and web
    details: Evidence-based classification, pinned sessions, bounded resources and measured objectives.
  - title: Diagnostics and optional AI
    details: Separate Explain, Trace and Probe; MCP disabled by default, reads before controlled writes.
---

Current diagnostics cover rule explanation, observed connection traces, and active probes. See [traffic analysis](architecture/traffic.md) for the standalone library and tool, and the [CLI reference](cli.md) for existing commands.
