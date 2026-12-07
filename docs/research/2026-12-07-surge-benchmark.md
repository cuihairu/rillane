# Surge 对标调研（2026-12-07）

语言选择：本仓 `docs/` 主体为英文并带 `docs/zh/` 中文孪生。本调研是内部对标材料，对标对象（Surge、Quantumult X、Stash 等生态）与用户指令均在中文语境，先以中文单语落盘；若后续要进 docs 站点，再补英文孪生页。

性质：调研落盘，只记录事实与建议，不做设计决策、不含实现承诺。rillane 现状一栏全部取自仓库内文档（引用路径随行给出），仓内未找到的能力如实写「无」，查证不到的事实标「待核」。

## 1. 对标范围与产品定位核对

README 对自己的定义是「Rust 网络工具项目。完整代理引擎支持 Clash/Mihomo 订阅和逐连接诊断，六个平台分别验收。架构同时规划可独立分发的基础库、网关切换和流量分析工具」（[README.zh.md](../../README.zh.md)）。据此核对品类：rillane 同时占住代理与流量分析两面，与 Surge 同类（规则代理 + 抓包分析 + 平台接管），而不是纯内核（mihomo/sing-box）或纯抓包器（mitmproxy/Charles）。对标集合据此分两组：代理侧取 Surge（基准）、mihomo、sing-box、Quantumult X、Stash、Loon、Shadowrocket 七个；分析侧取 mitmproxy、Charles、Proxyman、HTTP Toolkit 四个，用来说明「分析半边」业界做到什么深度。闭源产品无法拿到源码或官方全量手册的，逐项标待核。

## 2. Surge 功能全景表

来源以 manual.nssurge.com（官方手册）为主，授权与版本信息取 nssurge.com 与官方知识库。表内 28 行覆盖调研范围内用到的全部事实。

| # | 能力域 | Surge 形态 | 来源 |
|---|---|---|---|
| 1 | 产品定位 | 「network toolbox for macOS and iOS」：接管设备流量、按规则路由、经代理转发、自定义 DNS、解密 HTTPS 调试、JavaScript 自动化，全部由纯文本 profile 驱动 | [manual.nssurge.com](https://manual.nssurge.com/) |
| 2 | 平台与版本 | Surge Mac（原生 app）与 Surge iOS（Network Extension VPN）共享同一内核与 profile 格式；tvOS 版随 iOS 版附带；两平台差异单列对照页 | [manual.nssurge.com](https://manual.nssurge.com/) |
| 3 | 授权与定价 | Mac：US$49.99/1 台（含 12 个月维护更新订阅），3 台 $69.99、5 台 $99.99；iOS：US$49.99 买断含一年 Feature Subscription，续费 $14.99/年解锁新功能，过期后可继续用最后版本 | [buy_now](https://nssurge.com/buy_now)、[mac-fus](https://kb.nssurge.com/surge-knowledge-base/license/mac-fus)、[ios-fus](https://kb.nssurge.com/surge-knowledge-base/license/ios-fus) |
| 4 | 闭源属性 | 闭源商业软件，无公开源码；官方手册与知识库公开可引用 | 同上 |
| 5 | 出站协议面 | HTTP(S)/HTTPS、SOCKS5(-TLS)、Shadowsocks、Snell、VMess、Trojan、TUIC、Hysteria 2、AnyTLS、SSH、WireGuard、Tailscale、VLESS（含 REALITY 与 XTLS Vision）、MASQUE（HTTP/3 CONNECT 与 CONNECT-UDP）、Trust Tunnel、external（Mac 外部代理程序） | [policies/overview](https://manual.nssurge.com/policies/overview.md)、[llms.txt 目录](https://manual.nssurge.com/llms.txt) |
| 6 | 内置服务端 | 内置 Snell 服务器与 MTProto 代理服务器（设备侧可对外提供服务） | [llms.txt](https://manual.nssurge.com/llms.txt)（features/snell-server.md、features/mtproto.md） |
| 7 | 策略组类型 | 6 种：select / url-test / fallback / load-balance / smart（按连接质量与站点历史动态选择）/ subnet（按网络环境，legacy 名 ssid）；组可嵌套，禁环 | [policy-groups/overview](https://manual.nssurge.com/policy-groups/overview.html) |
| 8 | 组成员外挂 | policy-path（外部文件/URL，含 update-interval）、include-all-proxies、include-other-group、policy-regex-filter、external-policy-modifier、external-policy-name-prefix | [policy-groups/policy-including](https://manual.nssurge.com/policy-groups/policy-including.html) |
| 9 | 代理链 | 组级与策略级 underlying-proxy，把整组成员套进前置链并派生 `Name (via Relay)` 派生策略独立测速 | [policy-groups/parameters](https://manual.nssurge.com/policy-groups/parameters.html) |
| 10 | url-test 细节 | 双回合测分（第二回合走 keep-alive 连接，只计纯 RTT）、tolerance 防抖、timeout 可用性过滤、evaluate-before-use、手动临时覆盖 | [policy-groups/url-test](https://manual.nssurge.com/policy-groups/url-test.html) |
| 11 | 规则引擎 | 约 27 种规则类型：DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-WILDCARD/DOMAIN-SET、IP-CIDR/IP-CIDR6/GEOIP/IP-ASN、USER-AGENT/URL-REGEX、PROCESS-NAME、DEST-PORT/SRC-PORT/IN-PORT/SRC-IP/DEVICE-NAME/MAC-ADDRESS、PROTOCOL/HOSTNAME-TYPE/SUBNET/CELLULAR-RADIO/CELLULAR-CARRIER、AND/OR/NOT、SCRIPT、RULE-SET、FINAL | [rules/overview](https://manual.nssurge.com/rules/overview.html) |
| 12 | 规则参数 | no-resolve、dns-failed（FINAL）、extended-matching（补测 TLS SNI 与 HTTP Host）、pre-matching（REJECT 族在 DNS 查询/TCP 握手阶段提前拒绝）、include-children（进程规则） | [rules/overview](https://manual.nssurge.com/rules/overview.html) |
| 13 | 规则集 | RULE-SET 引用内置集合（SYSTEM/LAN）、profile 内联集合、文件或 URL；DOMAIN-SET 纯域名列表走专用高速匹配；>50 条 IP-CIDR 编译成二进制 IP 库，IP-ASN 常时查表 | [rules/ruleset](https://manual.nssurge.com/rules/ruleset.html) |
| 14 | DNS 伪造应答 | VIF 激活时内置 DNS 应答器直接回 fake-ip（198.18.0.0/15 池），映射持久保存，TTL 5s(iOS)/30s(Mac)；非 A/AAAA 查询转发上游；TCP/UDP 分族发假地址 | [dns/advanced](https://manual.nssurge.com/dns/advanced.md) |
| 15 | DNS 劫持与例外 | hijack-dns（按目标地址劫持硬编码 DNS）、always-real-ip（域名豁免回真 IP）、SVCB/HTTPS type 65 默认拒答防绕过 fake-ip | [dns/advanced](https://manual.nssurge.com/dns/advanced.md) |
| 16 | 加密 DNS 上游 | DoH、DoH3、DoQ、DoT 与 DNS over TCP | [llms.txt](https://manual.nssurge.com/llms.txt)（dns/encrypted-dns.md）、[manual 首页](https://manual.nssurge.com/) |
| 17 | 本地 DNS 映射 | [Host] 段域名→IP/域名映射，键支持 RULE-SET:/DOMAIN-SET: 前缀，可挂自定义 DNS 解析脚本 | [rules/ruleset](https://manual.nssurge.com/rules/ruleset.html)、[llms.txt](https://manual.nssurge.com/llms.txt)（dns/local-dns-mapping.md） |
| 18 | 接管面 | Enhanced Mode（VIF 虚拟网卡注册默认路由）+ tun-included/excluded-routes + ipv6-vif + VIF Lockdown（退出/崩溃时系统路由表落 reject 路由堵直连漏流） | [features/enhanced-mode](https://manual.nssurge.com/features/enhanced-mode.md) |
| 19 | Mac 网络功能 | 网关模式、DHCP 服务器、按网络 sub-net 设置、端口转发、Surge Ponte 设备间互访 | [llms.txt](https://manual.nssurge.com/llms.txt)（features/gateway.md、dhcp.md、port-forwarding.md、ponte.md） |
| 20 | MITM 解密 | 本地生成 CA（RSA/ECDSA），hostname 通配 + `-` 排除 + 端口限定，可为指定主机挂真实证书，证书 pinning 应用给出提示日志 | [http/mitm](https://manual.nssurge.com/http/mitm.md) |
| 21 | HTTP 处理 | URL rewrite、header rewrite、body rewrite、Map Local（本地应答映射），作用于明文与已解密流量 | [llms.txt](https://manual.nssurge.com/llms.txt)（http/overview.md、url-rewrite.md、header-rewrite.md、body-rewrite.md、map-local.md） |
| 22 | HTTP 抓包 | 近期请求常驻内存 + 落盘会话（含请求/响应体），in-memory/on-disk 双过滤器，时长/条数/体积限额，规则级 always-capture 定向入会话；可经 surge-cli、HTTP API、MCP 全自动操作 | [tools/http-capture](https://manual.nssurge.com/tools/http-capture.md) |
| 23 | 脚本系统 | 7 类 JavaScript 钩子：http-request / http-response / rule / dns / event / cron / generic；JSC 与 WebView 双引擎，timeout 硬限，requires-body 带体积上限 | [scripting/overview](https://manual.nssurge.com/scripting/overview.md) |
| 24 | 模块系统 | .sgmodule 对当前 profile 打补丁：key 覆写、%APPEND%/%INSERT% 追加插入、规则只能插队首、不可改 [Proxy]/[Proxy Group] 与 MITM CA；内置/本地/URL 安装三类 | [profile/module](https://manual.nssurge.com/profile/module.md) |
| 25 | REST API | http-api 监听（X-Key 头或 Bearer，可选 TLS、可选 web dashboard）：能力开关（MITM/capture/rewrite/scripting/系统代理/增强模式）、抓包过滤器与会话读取、策略与连接控制、Prometheus 指标端点、面向 AI 代理的 MCP 端点 | [tools/http-api](https://manual.nssurge.com/tools/http-api.md)、[llms.txt](https://manual.nssurge.com/llms.txt) |
| 26 | 测试与度量 | internet-test-url / proxy-test-url 全局与逐策略覆盖、双回合延迟测分、[Testing] 段自定义上传/下载吞吐测试（并发/时长/体积上限） | [tools/testing](https://manual.nssurge.com/tools/testing.md) |
| 27 | 配置运维 | 托管配置（远程 profile 更新）、在线 profile 校验服务（beta）、surge-cli 命令行、URL scheme、iOS/Mac 信息面板 | [llms.txt](https://manual.nssurge.com/llms.txt)（profile/managed-profile.md、tools/profile-validation.md、tools/cli.md、tools/url-scheme.md、tools/panel.md） |
| 28 | 流量记录界面 | Dashboard（连接/策略/请求查看）、Logbook（日志）、请求查看器展示明文化与脚本 console 输出 | [llms.txt](https://manual.nssurge.com/llms.txt)（tools/dashboard.md、tools/logbook.md） |

## 3. 同类工具逐产品功能表

每产品按八个维度固定列。闭源产品无法核实处标待核并注明依据类型。

### 3.1 mihomo（Clash.Meta）

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | Go 规则代理内核，延续 Clash 路线；纯内核不自带 GUI，靠 external-controller + 外部面板 | [wiki 首页](https://wiki.metacubex.one/)、[GitHub](https://github.com/MetaCubeX/mihomo) |
| 协议面 | SS（含 SS2022）、VMess、VLESS（REALITY/Vision）、Trojan、Hysteria/Hysteria2、TUIC、AnyTLS、WireGuard、Snell、SSH、Mieru、SSR 等（清单以仓库为准，逐版演进） | [GitHub](https://github.com/MetaCubeX/mihomo)、[wiki](https://wiki.metacubex.one/) |
| 规则与策略 | Clash 规则域（DOMAIN 族/GEOIP/GEOSITE/IP-CIDR/端口/进程/规则集）；组类型 select/url-test/fallback/load-balance（round-robin、consistent-hashing、sticky-sessions）/relay；smart 组只在 vernesong 分支（LightGBM），非上游 | [load-balance](https://wiki.metacubex.one/en/config/proxy-groups/load-balance)、[vernesong releases](https://github.com/vernesong/mihomo/releases) |
| DNS | fake-ip/redir-host 双模式、fake-ip-filter 三模式（blacklist/whitelist/rule）、nameserver-policy 按 geosite/ruleset 分流、proxy-server-nameserver、fallback-filter 防污染、DoH 优先 H3 | [config/dns](https://wiki.metacubex.one/config/dns/) |
| 抓包分析 | 无 HTTP 抓包/解密面；观察面止于连接列表与流量统计 API | [config/general](https://wiki.metacubex.one/config/general/)（external-controller 面） |
| UI 与控制面 | external-controller（TCP/Unix socket/named pipe/TLS）+ secret + external-ui 挂 metacubexd/yacd；unified-delay、tcp-concurrent 等调优键 | [config/general](https://wiki.metacubex.one/config/general/) |
| 平台 | 全平台内核二进制 + 各 GUI 客户端分发（OpenClash/Clash Verge 等生态集成） | [GitHub](https://github.com/MetaCubeX/mihomo) |
| 开源协议与商业模式 | GPL-3.0；附加条款：非 MetaCubeX 关联的下游项目名不得含「mihomo」；免费开源，无商业授权 | [GitHub v1.19.4](https://github.com/MetaCubeX/mihomo/tree/v1.19.4) |

### 3.2 sing-box

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | 「universal proxy platform」：JSON 配置的内核，inbounds/outbounds/route/dns/services/experimental 分块 | [configuration](https://sing-box.sagernet.org/configuration/) |
| 协议面 | 出站覆盖面广（含 WireGuard 多 peer、Tailscale、OpenConnect、OpenVPN endpoint 形态）；入站含 TUN（stack system/gvisor/mixed、auto_redirect nftables 加速） | [outbound/wireguard](https://sing-box.sagernet.org/configuration/outbound/wireguard/)、[inbound/tun](https://sing-box.sagernet.org/configuration/inbound/tun/) |
| 规则与策略 | route.rules + rule_set（1.8.0+ 二进制/远程规则集）、find_process、selector/urltest 组（组类型较 mihomo 少）、clash_mode 规则项 | [route](https://sing-box.sagernet.org/configuration/route/) |
| DNS | DNS 服务器类型表：本地/hosts/TCP/UDP/TLS/QUIC/HTTPS/H3/DHCP/mDNS/fakeip/Tailscale/Resolved 等；DNS 规则分流 | [dns/server](https://sing-box.sagernet.org/configuration/dns/server/) |
| 抓包分析 | 无抓包/解密面 | 同上 |
| UI 与控制面 | experimental.clash-api 提供 Clash 兼容 REST（external_controller/external_ui/secret/store_selected/store_fakeip），挂 Clash 面板 | [experimental/clash-api](https://sing-box.sagernet.org/configuration/experimental/clash-api/) |
| 平台 | Linux/Windows/macOS/Android/iOS 全覆盖（官方 SFA/SFI 系 GUI 客户端，清单见仓库 README） | [GitHub](https://github.com/sagernet/sing-box) |
| 开源协议与商业模式 | GPL-3.0 or later；附加：衍生作品不得使用其名称或暗示关联（须经同意）；免费开源 | [GitHub](https://github.com/sagernet/sing-box)、[站点首页](https://sing-box.sagernet.org/) |

### 3.3 Quantumult X

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | iOS 侧配置文件驱动的规则代理工具，面向 web 开发者与深度自定义用户 | [App Store](https://apps.apple.com/us/app/quantumult-x/id1443988620) |
| 协议面 | Shadowsocks（含 obfs-tls/http 插件）、SS over websocket(+tls)、UDP relay（服务端支持时）；其余协议覆盖随版本演进，完整官方清单未公开（待核） | [App Store 描述](https://apps.apple.com/us/app/quantumult-x/id1443988620) |
| 规则与策略 | filter（host/host-suffix/host-keyword/IP、UA 过滤作用于 TUN 流量）；策略组 static/available/url-latency-benchmark/round-robin/ssid | [App Store + TestFlight 更新说明](https://testflight.apple.com/join/VCIvwk2g)、[社区配置教程（三方）](https://tudong.cc/guide/quantumult-x-guide/) |
| DNS | 按域名指定解析（IPv4/IPv6/端口）、DoH/DoQ、过期应答与并发重查 | [TestFlight 更新说明](https://testflight.apple.com/join/VCIvwk2g)、[社区教程（三方）](https://tudong.cc/guide/quantumult-x-guide/) |
| 抓包分析 | HTTP activity 记录完整请求/响应含 body（需开 HTTP debug）；MitM 解密作用于 TUN 流量 | [App Store 描述](https://apps.apple.com/us/app/quantumult-x/id1443988620) |
| UI 与控制面 | 无外部 REST API（待核）；rewrite/脚本/定时任务全在配置文件与 UI 内 | [官方示例仓库](https://github.com/crossutility/Quantumult-X) |
| 平台 | iOS/iPadOS，Apple Silicon Mac 与 Apple TV 经 App Store 共享购买运行 | [App Store 兼容性栏](https://apps.apple.com/us/app/quantumult-x/id1443988620) |
| 开源协议与商业模式 | 闭源；US$9.99 买断；GitHub crossutility/Quantumult-X 只放示例配置与脚本，非源码；大陆区商店不可得 | [App Store](https://apps.apple.com/us/app/quantumult-x/id1443988620)、[官方仓库](https://github.com/crossutility/Quantumult-X) |

### 3.4 Stash

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | 兼容 Clash 配置的独立引擎规则代理客户端（官方口径「完整适配 Clash Premium 配置」） | [App Store](https://apps.apple.com/us/app/stash-rule-based-proxy/id1596063349) |
| 协议面 | 多协议支持；官方文档列有 Hysteria、VLESS、TUIC、WireGuard（经三方转述官方文档，待核全清单） | [App Store](https://apps.apple.com/us/app/stash-rule-based-proxy/id1596063349)、[三方核引](https://jichangboke.org/clients/stash) |
| 规则与策略 | Rule Set、SSID 策略组、按域名/IP-CIDR/User-Agent 路由、按需连接 | [App Store 描述](https://apps.apple.com/us/app/stash-rule-based-proxy/id1596063349) |
| DNS | DoT/DoH + 内置 DNS 服务器与 hostname 映射 | [App Store 描述](https://apps.apple.com/us/app/stash-rule-based-proxy/id1596063349) |
| 抓包分析 | 原生 UI 仪表盘展示 HTTP/HTTPS/TCP 请求；MitM 解密 HTTPS | [App Store 描述](https://apps.apple.com/us/app/stash-rule-based-proxy/id1596063349) |
| UI 与控制面 | 原生 UI；Override 机制覆写当前配置的部分设定（对标 Surge 模块） | [App Store 描述](https://apps.apple.com/us/app/stash-rule-based-proxy/id1596063349) |
| 平台 | iOS/macOS（独立 Mac 版另购），Windows/Android 早期产品 | [stash.ws/macos](https://stash.ws/macos) |
| 开源协议与商业模式 | 闭源；iOS 美区 US$5.99（三方核价，待核），Mac 独立版 £12/年/3 台起（官网页，待核当前价） | [App Store](https://apps.apple.com/us/app/stash-rule-based-proxy/id1596063349)、[stash.ws](https://stash.ws/macos) |

### 3.5 Loon

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | iOS 规则代理工具，官方定位：按域名/IP/URL/SSID 分流、策略组选节点、查看保存修改 HTTP/HTTPS 流量、JS 脚本处理复杂需求 | [三方教程引官方文档（三方）](https://tudong.cc/guide/loon-guide) |
| 协议面 | SS/SSR/VMess/VLESS/Trojan/Hysteria2/ShadowTLS/WireGuard/AnyTLS（三方核引，官方无集中清单，待核） | [三方核引（三方）](https://tizilab.cc/ruanjian/loon) |
| 规则与策略 | 策略组类型全；规则条件含域名/IP/URL/SSID | [三方教程引官方文档（三方）](https://tudong.cc/guide/loon-guide) |
| DNS | DoH 支持（三方核引，细节待核） | [三方核引（三方）](https://tizidao.com/kehuduan/loon) |
| 抓包分析 | 抓取并改写 HTTP/HTTPS（Rewrite 只对明文与 MitM 解密后的流量生效，且先于规则匹配） | [三方教程引官方文档（三方）](https://tudong.cc/guide/loon-guide) |
| UI 与控制面 | 插件系统（规则+Rewrite+脚本+Host+MitM 打包为可订阅插件）是其差异化能力 | 同上 |
| 平台 | iOS/tvOS；macOS 支持情况三方说法不一（待核） | [App Store 相关三方核价页（三方）](https://tizidao.com/kehuduan/loon) |
| 开源协议与商业模式 | 闭源；美区 US$7.99 买断（三方核价，待核）；开发者 Loon Lab Limited | 同上 |

### 3.6 Shadowrocket

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | iOS 规则代理工具，捕获设备上应用的 HTTP/HTTPS/TCP 流量转发到代理 | [App Store](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| 协议面 | SS/SSR、VMess/VLESS（含 Vision/XHTTP）、Trojan、AnyTLS、TUIC、Hysteria/Hysteria2、WireGuard/AmneziaWG、OpenConnect、MASQUE、Tailscale、SSH、Mieru、Sudoku、TrustTunnel、kcptun/cloak/gost/v2ray 插件（商店更新记录逐版可查） | [App Store 更新记录](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| 规则与策略 | domain/suffix/keyword/CIDR/GeoIP 规则，规则文件可从 URL 或 iCloud Drive 导入，UA 规则去广告，脚本过滤 | [App Store 描述](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| DNS | DoH/DoT/DoQ、Local DNS Mapping、直连域名专用 DNS 路由 | [App Store 描述 + 更新记录](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| 抓包分析 | 记录并展示 HTTP/HTTPS/DNS 请求；HTTPS 解密（MITM）；URL rewrite | [App Store 描述](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| UI 与控制面 | 原生 UI；macOS 菜单栏路由控制（2.2.93）；无公开 REST API（待核） | [App Store 更新记录](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| 平台 | iPhone/iPad/Mac（Apple 芯片）/Apple TV/Apple Vision，iOS 13+ | [App Store 兼容性栏](https://apps.apple.com/us/app/shadowrocket/id932747118) |
| 开源协议与商业模式 | 闭源；美区 US$2.99 买断；无官方手册，协议支持以商店描述与更新记录为准 | [App Store](https://apps.apple.com/us/app/shadowrocket/id932747118) |

### 3.7 mitmproxy（分析侧基准）

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | 开源 HTTP(S) 拦截代理：mitmproxy TUI / mitmweb / mitmdump 三形态，Python addon 脚本化一切 | [GitHub](https://github.com/mitmproxy/mitmproxy)、[官网](https://mitmproxy.org/) |
| 协议面 | HTTP/1、HTTP/2、HTTP/3（v11 起在 reverse/local/WireGuard 模式解码）；无代理协议出站（SS/Trojan 等不涉及） | [modes 文档](https://docs.mitmproxy.org/stable/concepts/modes/)、[三方对比核引（三方）](https://subcloak.com/blog/proxyman-vs-charles-vs-http-toolkit-vs-mitmproxy) |
| 规则与策略 | 无路由规则面（不是它的职责）；拦截/改写靠 addon 钩子与 filter 表达式 | [features 文档](https://github.com/mitmproxy/mitmproxy/blob/main/docs/src/content/overview/features.md) |
| DNS | 无 | 同上 |
| 抓包分析 | 全量请求/响应体捕获、anticache、blocklist、Map Local/Remote、header/body 改写、客户端/服务端重放、断点；捕获模式含 regular/upstream/reverse/transparent/socks5/WireGuard/local | [modes](https://docs.mitmproxy.org/stable/concepts/modes/)、[features](https://github.com/mitmproxy/mitmproxy/blob/main/docs/src/content/overview/features.md) |
| UI 与控制面 | TUI + web UI + 命令行脚本；无原生 GUI | [官网](https://mitmproxy.org/) |
| 平台 | macOS/Windows/Linux | [GitHub](https://github.com/mitmproxy/mitmproxy) |
| 开源协议与商业模式 | MIT，免费 | [GitHub](https://github.com/mitmproxy/mitmproxy) |

### 3.8 Charles（分析侧）

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | 商业 MITM 调试代理，GUI 生态最成熟（SSL Proxying、断点、重写、节流、Repeat 重放） | [官网](https://www.charlesproxy.com/) |
| 协议面 | HTTP/1/HTTP/2；不代理 HTTP/3（仅 HAR 导入层面提及） | [三方对比核引（三方）](https://subcloak.com/blog/proxyman-vs-charles-vs-http-toolkit-vs-mitmproxy) |
| 规则与策略 | 无代理路由规则面 | [官方工具文档](https://www.charlesproxy.com/documentation/tools/) |
| DNS | DNS Spoofing（抓包用途） | [官方工具文档](https://www.charlesproxy.com/documentation/tools/) |
| 抓包分析 | SSL Proxying、Map Local/Remote、Rewrite、Block List、No Caching、Repeat、Throttling | [官方工具文档](https://www.charlesproxy.com/documentation/tools/) |
| UI 与控制面 | 原生 GUI（macOS/Windows/Linux）+ iOS 查看端 app | [官网](https://www.charlesproxy.com/) |
| 平台 | macOS/Windows/Linux + iOS 查看端 | [官网](https://www.charlesproxy.com/) |
| 开源协议与商业模式 | 闭源；US$50/席位买断（三方核价，30 天试用，大版本升级收费） | [官网](https://www.charlesproxy.com/)、[三方核价（三方）](https://apidog.com/blog/best-charles-proxy-alternative) |

### 3.9 Proxyman（分析侧）

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | macOS 原生抓包调试 app，iOS 模拟器证书自动配置是招牌 | [官网](https://proxyman.com/) |
| 协议面 | HTTP/1/HTTP/2（v26 起，默认关）；HTTP/3 官方文档未见（待核） | [三方对比核引（三方）](https://subcloak.com/blog/proxyman-vs-charles-vs-http-toolkit-vs-mitmproxy) |
| 规则与策略 | 无代理路由规则面 | 同上 |
| DNS | 无独立面 | 同上 |
| 抓包分析 | 断点（付费）、Map Local、JS/Python 脚本（付费）、过滤与结构化请求视图 | [三方对比核引（三方）](https://subcloak.com/blog/proxyman-vs-charles-vs-http-toolkit-vs-mitmproxy) |
| UI 与控制面 | 原生 GUI + MCP server（付费档，响应内脱敏） | 同上 |
| 平台 | macOS/Windows/Linux + iOS/Android 端 | 同上 |
| 开源协议与商业模式 | 闭源 freemium；三方核价 $69/年~$89 起不等（待核，以官网当前价为准） | [官网](https://proxyman.com/)、[三方核价（三方）](https://rockxy.io/blog/charles-proxy-alternatives) |

### 3.10 HTTP Toolkit（分析侧）

| 维度 | 事实 | 来源 |
|---|---|---|
| 核心能力 | 开源抓包工具，一键接管浏览器/终端/Android 是差异化入口；引擎 Mockttp 可独立用作 Node.js 库 | [官网](https://httptoolkit.com/)、[三方对比核引（三方）](https://subcloak.com/blog/proxyman-vs-charles-vs-http-toolkit-vs-mitmproxy) |
| 协议面 | HTTP/1/HTTP/2；HTTP/3 文档未见（待核） | [三方对比核引（三方）](https://subcloak.com/blog/proxyman-vs-charles-vs-http-toolkit-vs-mitmproxy) |
| 规则与策略 | 无代理路由规则面；mock/改写规则属 Pro 档 | 同上 |
| DNS | 无 | 同上 |
| 抓包分析 | 拦截、断点（免费档手动）、HAR 导入导出（Pro）、mock 注入（Pro） | 同上 |
| UI 与控制面 | Electron GUI + MCP server（免费档限读，Pro 全量） | 同上 |
| 平台 | macOS/Windows/Linux + Android 一键接管 | 同上 |
| 开源协议与商业模式 | app 代码 AGPL-3.0，引擎 Mockttp Apache-2.0；Hobbyist 免费 + Pro/Team 订阅 | 同上 |

## 4. 跨产品功能矩阵

图例：✅ 完整 ｜ 🟡 部分（附一句话）｜ ❌ 无 ｜ 待核。rillane 现状列以仓库文档为据（引用见第 5 节），「mitmproxy系」含 mitmproxy/Charles/Proxyman/HTTP Toolkit 四工具的共性面。

| 能力 | Surge | mihomo | sing-box | Quantumult X | Stash | Loon | Shadowrocket | mitmproxy系 | rillane 现状 |
|---|---|---|---|---|---|---|---|---|---|
| **代理协议面** | | | | | | | | | |
| 出站协议覆盖（主流协议+新形态） | ✅ | ✅ | ✅ | 🟡（SS 系为主，官方清单未公开） | 🟡（官方全清单待核） | 🟡（三方核引清单） | ✅ | ❌（非其职责） | 🟡（27 个出站装配面，含 REALITY/XHTTP/Vision；WireGuard 承载有拒绝桩等具名缺口，[PROTOCOLS](../PROTOCOLS.md)） |
| 入站/服务端面 | ✅（含内置 Snell/MTProto 服务端） | 🟡（mixed/socks/tproxy/TUN + SS/Trojan/VMess listeners） | ✅ | 🟡（本地 HTTP 监听，覆盖面待核） | 🟡（待核） | 🟡（待核） | 🟡（本地代理监听） | ✅（HTTP(S)/SOCKS 捕获入口即产品本体） | 🟡（SOCKS5/HTTP/mixed + SS/Trojan/VLESS/VMess/Hysteria(2)/ShadowTLS 入站；SIP003 服务端缺，[PROTOCOLS](../PROTOCOLS.md)） |
| UDP 承载 | ✅ | ✅ | ✅ | 🟡（服务端支持为前提） | ✅ | 🟡（逐协议待核） | ✅ | ❌ | 🟡（SS/Trojan/VLESS/TUIC/Hy2 UDP 面；多数出站 UDP 是具名缺口） |
| WireGuard 原生承载 | ✅ | ✅ | ✅ | 待核 | ✅ | ✅ | ✅ | 🟡（仅作捕获隧道模式） | 🟡（节点装配面在库，承载有拒绝桩、非运行时证明，[PROTOCOLS](../PROTOCOLS.md)） |
| 传输与伪装传输（ws/grpc/h2/XHTTP/ShadowTLS） | 🟡（ws/Shadow-TLS；gRPC 未见） | ✅ | ✅ | 🟡（SS over ws+tls） | 🟡（待核） | 🟡（ShadowTLS 在列） | ✅ | ❌ | ✅（ws/gRPC gun 复用/h2/XHTTP/ShadowTLS v2，feature-matrix F-05） |
| **规则策略面** | | | | | | | | | |
| 基础规则类型（域名/IP/端口/进程/协议） | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅（14 种条件含 geoip/geosite/process/process-path，feature-matrix F-06） |
| 逻辑规则 AND/OR/NOT | ✅ | ✅ | ✅ | 待核 | ✅（Clash 兼容） | 待核 | 待核 | ❌ | ❌（F-06 十四条件不含逻辑组合） |
| 远程规则集（RULE-SET/DOMAIN-SET/远程列表） | ✅ | ✅ | ✅ | ✅（filter_remote） | ✅ | ✅ | ✅ | ❌ | ✅（rule-set 引用 + 订阅规则转换，F-06/RIL-087） |
| HTTP 层规则（URL-REGEX/USER-AGENT/Header） | ✅ | ❌ | ❌ | 🟡（UA 过滤） | ✅（UA 规则） | ✅（URL 规则） | 🟡（UA 去广告规则） | ✅（请求级拦截是其本体） | ❌（无 HTTP 层规则；HTTP 入站明示无 MITM，[PROTOCOLS](../PROTOCOLS.md)） |
| 策略组类型（select/url-test/fallback/lb/smart/subnet） | ✅（6 种+组员外挂+代理链） | ✅（+relay；smart 在分支） | 🟡（selector/urltest） | ✅（5 种） | ✅（Clash 全型） | ✅ | 🟡（类型少） | ❌ | 🟡（select/url-test/fallback/load-balance；relay 显式拒绝、无 smart/subnet，[subscription-support](../subscription-support.md)） |
| **DNS 面** | | | | | | | | | |
| 加密上游（DoH/DoT/DoQ） | ✅（DoH/DoH3/DoQ/DoT） | ✅ | ✅ | ✅（DoH/DoQ） | ✅（DoT/DoH） | 🟡（DoH，细节待核） | ✅ | ❌ | 🟡（DoH/DoT 上游在库；DoH bootstrap 走系统栈、DoQ 未证实，[config](../config.md) DNS 段） |
| fake-ip | ✅ | ✅ | ✅ | 待核 | ✅ | 待核 | ✅ | ❌ | ✅（fake_ip/redir-host 双模式 RIL-142；TUN 模式启用被具名拒绝） |
| hosts/本地映射 | ✅（[Host]+规则集键） | ✅ | ✅ | ✅（按域名指定解析） | ✅（hostname mapping） | ✅（Host 段） | ✅（Local DNS Mapping） | ❌ | ✅（hosts 表 + fake-ip 例外 + bootstrap 面组，[config](../config.md)） |
| DNS 分流与劫持 | ✅（hijack-dns/always-real-ip/SVCB 拒答） | ✅（nameserver-policy/fallback-filter） | ✅（DNS 规则） | 🟡（DNS 排除列表/指定解析） | ✅ | 🟡（待核） | 🟡（直连域名专用路由 2.2.93） | ❌ | 🟡（DNS 分块+OpenWrt DNS 分区；上游经代理组未实现、DoH 不可 fwmark，[config](../config.md) bootstrap 段） |
| **流量分析面** | | | | | | | | | |
| 连接视图（列表/详情/聚合） | ✅ | ✅ | 🟡（Clash API 连接端点） | ✅（请求历史含全链路 A→B→C→D） | ✅ | ✅ | ✅ | ✅ | ✅（/flows、/connections 聚合 + trace list/flow/svg/events，[traffic](../architecture/traffic.md)） |
| HTTP 抓包与请求体 | ✅（落盘会话+过滤器+限额） | ❌ | ❌ | ✅（含 body） | ✅ | ✅ | ✅ | ✅ | ❌（trace 是流级；无请求/响应体捕获面） |
| MITM 解密 | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌（PROTOCOLS 明示无 MITM；rcgen 已在依赖树） |
| 重写与回放（URL/Header/Body rewrite、Map Local、重放） | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ | ✅（URL rewrite） | ✅ | ❌ |
| 请求记录导出（HAR/会话文件） | ✅（会话落盘可外部读） | ❌ | ❌ | 待核 | 待核 | ✅（保存流量） | 待核 | ✅（HAR/mitmdump 流） | 🟡（trace_json/svg 导出已交付，pcap/pcapng 是目标、HAR 无，[traffic](../architecture/traffic.md)） |
| **控制与UI面** | | | | | | | | | |
| REST/外部控制器 | ✅（/v1/*+Prometheus+MCP） | ✅ | ✅（Clash API） | 待核 | 🟡（待核） | 待核 | 待核 | ✅（Python API/mitmweb） | ✅（控制面 REST + Clash 兼容只读子集 + MCP 16 工具，[cli](../cli.md)、feature-matrix F-11） |
| Web/原生面板 | ✅（Dashboard+web dashboard） | ✅（external-ui） | ✅（external_ui） | ❌（纯配置文件+内置 UI） | ✅（原生） | ✅（原生） | ✅（原生） | ✅（mitmweb） | ✅（内嵌 metacubexd/yacd 于 /ui，[panel](../panel.md)——复用 Clash 面板形态） |
| 脚本与事件钩子 | ✅（7 类 JS+双引擎） | ❌ | ❌ | ✅（JS rewrite/定时任务） | ✅（JS） | ✅（JS 5 入口） | ✅（script filter） | ✅（Python addon） | 🟡（WASM 插件面 + MCP 写工具带审批；无请求级用户脚本钩子，feature-matrix F-14） |
| 模块/配置覆写（补丁语义） | ✅（.sgmodule %APPEND%/%INSERT%） | 🟡（providers 合并） | 🟡（merge 命令） | ✅（rewrite/filter 远程片段） | ✅（Override） | ✅（插件包） | ✅（模块） | ❌ | 🟡（订阅多源合并+本地兜底；无对已生效配置的补丁形态，F-07） |
| **平台与分发面** | | | | | | | | | |
| 平台覆盖 | ✅（macOS/iOS/tvOS） | ✅（内核全平台+GUI 生态） | ✅ | ✅（iOS/tvOS/AS Mac） | ✅（iOS/macOS；Win/Android 早期） | 🟡（iOS/tvOS；Mac 待核） | ✅（苹果五端） | ✅（桌面三平台） | 🟡（Linux/OpenWrt/Windows 已验收；macOS 脚手架、Android FFI 无完整转发、iOS 零，[platform-support](../platform-support.md)） |
| 订阅格式与托管配置 | ✅（托管 profile/policy-path/Surge conf） | ✅（Clash YAML+providers） | 🟡（JSON 配置；订阅转换靠外部工具） | 🟡（自家格式+社区解析器） | ✅（Clash YAML） | 🟡（URI/Base64，Clash 需解析器） | ✅（URI/Base64/Clash 部分） | ❌ | 🟡（Clash/Mihomo YAML 转换带诚实分级；URI/Base64/Surge conf 未覆盖，[subscription-support](../subscription-support.md)） |
| 测速与性能面（url-test/吞吐） | ✅（双回合测分+[Testing] 吞吐） | ✅（url-test/unified-delay） | 🟡（urltest 组） | ✅（延迟测试） | ✅ | ✅ | ✅（ping 排序） | ❌ | 🟡（url-test 探测组 + F-15 并行负载账本（debug 级）；无用户级吞吐测试） |

## 5. rillane 缺口清单

矩阵里 rillane 为 ❌ 或 🟡 的 17 行逐条列出。「难度初判」只区分自建与基于开源构建两条路，不构成选型决定。

| # | 缺口 | 矩阵行 | 证明该模式的同类产品 | 依据 | 难度初判 |
|---|---|---|---|---|---|
| 1 | WireGuard 真实承载（现为装配面+拒绝桩） | 代理协议面 | Surge/mihomo/sing-box/Loon/Stash/Shadowrocket 全部原生 | [PROTOCOLS](../PROTOCOLS.md) WireGuard 行 | 基于开源构建更省（boringtun/cloudflare 或内核态 wireguard-go 系 Rust 移植，候选待核） |
| 2 | 多数出站 UDP 面缺失（逐协议具名） | 代理协议面 | Surge（udp-relay 键）与 mihomo 全量 UDP | [PROTOCOLS](../PROTOCOLS.md) 逐协议「no UDP face」 | 自建；协议面已自研，补 UDP 承载是逐协议工程 |
| 3 | 逻辑规则 AND/OR/NOT | 规则策略面 | Surge（嵌套至 10 层）/mihomo/sing-box | feature-matrix F-06；[Surge rules/logical](https://manual.nssurge.com/rules/logical.html) | 自建，评估器已有 first-match 语义，组合子是纯路由库扩展（rillane-routing） |
| 4 | HTTP 层规则（URL-REGEX/USER-AGENT） | 规则策略面 | Surge/QX/Loon/Stash | F-06；[Surge rules/http](https://manual.nssurge.com/rules/http.md)（目录） | 自建，但依赖 HTTP 观察面先行（见 #9） |
| 5 | 策略组缺 smart/subnet 类型；relay 显式拒绝 | 规则策略面 | Surge（smart+subnet）、mihomo（smart 在分支） | [subscription-support](../subscription-support.md) L2 | smart 的 ML 型可缓（vernesong 是分支非上游）；subnet 按网络切换自建可行 |
| 6 | DoQ 上游、DoH bootstrap 直连落地、DNS 上游经代理出口 | DNS 面 | Surge（DoH3/DoQ+dns-follow-interface）、mihomo（respect-rules） | [config](../config.md) bootstrap 段具名缺口 | 自建；reqwest 无 socket 级入口是已知卡点（config.md 已记录） |
| 7 | DNS 劫持面（hijack-dns 类）与 always-real-ip 例外 | DNS 面 | Surge/mihomo（dns-hijack） | [config](../config.md)；[Surge dns/advanced](https://manual.nssurge.com/dns/advanced.md) | 自建，挂在 TUN/透明接管入站 |
| 8 | HTTP 抓包（请求/响应体捕获、会话、过滤器） | 流量分析面 | Surge（HTTP Capture）/QX/Charles/mitmproxy | [PROTOCOLS](../PROTOCOLS.md) HTTP 入站行；[traffic](../architecture/traffic.md) | 自建（rillane-traffic 扩请求级单元），MITM 解密是其后置件 |
| 9 | MITM 解密 | 流量分析面 | Surge/QX/Loon/Stash/Shadowrocket/mitmproxy 系全部 | [PROTOCOLS](../PROTOCOLS.md)「No … MITM」 | 基于开源构建可行：rcgen 已在依赖树（Cargo.toml），参考 mitmproxy 的证书/拦截语义（MIT 许可允许参考实现） |
| 10 | 重写面（URL/Header/Body rewrite、Map Local、重放） | 流量分析面 | Surge/QX/Loon/Charles 全线标配 | 同上 | 自建，属 HTTP 观察面之上的规则应用 |
| 11 | HAR 导出 | 流量分析面 | mitmproxy/Charles/HTTP Toolkit 互通标准格式 | [traffic](../architecture/traffic.md) pcap/pcapng 是目标、HAR 未列 | 自建，trace_json 之后的序列化层 |
| 12 | 请求级用户脚本钩子（JS/事件） | 控制与UI面 | Surge（7 类）/QX/Loon/Stash/mitmproxy（Python） | feature-matrix F-14（WASM 面） | 两条路：扩 WASM 插件事件面（自建，架构已在）或嵌 JS 引擎（基于开源构建，候选待核） |
| 13 | 配置补丁/模块形态（%APPEND%/%INSERT% 语义） | 控制与UI面 | Surge（modules）/Stash（Override）/Loon（插件） | F-07 无此形态；[Surge profile/module](https://manual.nssurge.com/profile/module.md) | 自建，rillane-config 的代际模型上加覆写层 |
| 14 | 平台覆盖收尾（macOS 接管、Android 完整转发、iOS 从零） | 平台与分发面 | Surge/sing-box 生态全端覆盖 | [platform-support](../platform-support.md) 六平台表 | macOS/Android 偏自建（repo 已有探针与 FFI 面）；iOS 需签名设备（todo.md RIL-094 已列门槛） |
| 15 | 订阅格式扩到 URI/Base64/Surge conf 等裸格式 | 平台与分发面 | Shadowrocket/Loon/QX 生态吃裸 URI 订阅 | [subscription-support](../subscription-support.md) 仅 Clash/Mihomo | 自建解析器，工作量大但无技术风险 |
| 16 | 用户级吞吐测试（上传/下载测速面） | 平台与分发面 | Surge（[Testing] 段）/mihomo 生态工具 | F-15 是 debug 级账本；[Surge tools/testing](https://manual.nssurge.com/tools/testing.md) | 自建，rillanectl 新命令 + 探测基础设施复用 |
| 17 | GUI 客户端形态（桌面/移动原生 app） | 平台与分发面 | 全部同类都有终端用户 GUI | README（CLI 守护形态）；platform-support Android demo | 基于开源构建可行（FFI 面 RIL-043/044 已在，Android demo 已有）；iOS 受签名门槛 |

## 6. 「应抄做法」清单

只记录机制与放置提示，不承诺落点。crate 提示均为候选位置。

| 来源产品 | 机制 | 来源 | 对 rillane 的意味 |
|---|---|---|---|
| Surge | pre-matching：REJECT 族规则提前到 DNS 查询/TCP 握手阶段执行 | [rules/overview](https://manual.nssurge.com/rules/overview.html) | 路由决策面增加「早拒」阶段；提示落点 rillane-routing + 接管入站 |
| Surge | 规则集编译优化（>50 条 IP-CIDR 编译二进制库、IP-ASN 常时） | [rules/ruleset](https://manual.nssurge.com/rules/ruleset.html) | 规则集大表匹配的数据结构优化；rillane-routing |
| Surge | url-test 双回合测分 + tolerance 防抖 + 手动临时覆盖 | [policy-groups/url-test](https://manual.nssurge.com/policy-groups/url-test.html) | 现有 url-test 组的测分与切换语义细化；rillane-routing 探测门 |
| Surge | HTTP Capture：内存近期请求 + 落盘会话 + 双过滤器 + 限额 + 规则级 always-capture | [tools/http-capture](https://manual.nssurge.com/tools/http-capture.md) | 若补 HTTP 抓包面（缺口 #8），会话/过滤器模型可直接对标；rillane-traffic |
| Surge | .sgmodule 补丁语义（%APPEND%/%INSERT%、规则只许插队首） | [profile/module](https://manual.nssurge.com/profile/module.md) | 配置覆写层形态参考（缺口 #13）；rillane-config |
| Surge | VIF Lockdown：崩溃时系统路由表 reject 路由堵漏流 | [features/enhanced-mode](https://manual.nssurge.com/features/enhanced-mode.md) | 平台接管崩溃保护参照；rillane-platform 各平台网络面 |
| Surge | DNS 细节三件：hijack-dns、always-real-ip、SVCB type65 默认拒答 | [dns/advanced](https://manual.nssurge.com/dns/advanced.md) | fake-ip 兜底细节补齐；rillane-platform dns_engine |
| Surge | HTTP API 三面：能力开关、Prometheus 端点、MCP 端点 | [tools/http-api](https://manual.nssurge.com/llms.txt)（tools/http-api.md） | rillane 已有 /metrics 与 MCP 16 工具——方向印证；差异在「能力开关」面（运行时启停 MITM/capture 等），rillaned 控制面 |
| mihomo | fake-ip-filter-mode: rule（fake-ip 过滤走规则语法） | [config/dns](https://wiki.metacubex.one/config/dns/) | rillane fake_ip exceptions 是后缀表；规则化过滤更通用，rillane-platform dns_engine |
| mihomo | unified-delay（统一延迟去握手差）与 tcp-concurrent（全 IP 并发拨号） | [config/general](https://wiki.metacubex.one/config/general/) | 拨号与测分优化；rillane-runtime 出站连接器 |
| mihomo | GEO 数据自动更新（geo-auto-update/geox-url） | [config/general](https://wiki.metacubex.one/config/general/) | geoip/geosite 数据运维面；rillane-config/routing |
| sing-box | rule-set 二进制格式（srs）与 auto_redirect（nftables 加速 TUN 路由） | [route](https://sing-box.sagernet.org/configuration/route/)、[inbound/tun](https://sing-box.sagernet.org/configuration/inbound/tun/) | 规则集格式与透明接管性能两条线；rillane-routing 与 rillane-platform/network |
| sing-box | clash-api 的 store_selected/store_fakeip 持久化键 | [experimental/clash-api](https://sing-box.sagernet.org/configuration/experimental/clash-api/) | rillane 已有 selections 持久（RIL-011），fake-ip 映射持久化是差异点（Surge 也持久）；dns_engine |
| Quantumult X | 节点/分流/重写三类远程资源分离（server_remote/filter_remote/rewrite_remote）+ 社区资源解析器生态 | [官方示例仓库](https://github.com/crossutility/Quantumult-X)、[三方教程（三方）](https://tudong.cc/guide/quantumult-x-guide/) | 订阅、规则集、（未来）重写各自独立远程源的配置形态；rillane-subscription |
| Loon | 插件 = 规则+重写+脚本+MitM 域名打包、一键启停 | [三方教程引官方文档（三方）](https://tudong.cc/guide/loon-guide) | 模块形态的另一种打包粒度（缺口 #13 的参照系）；rillane-config/plugins |
| mitmproxy | WireGuard 捕获模式与 local capture（免系统代理设置的进程级接管） | [modes](https://docs.mitmproxy.org/stable/concepts/modes/) | 接管面的补充入口形态（尤其 macOS/移动端绕过系统代理的应用）；rillane-platform/network |
| mitmproxy | mitmdump 无头形态 + addon 钩子 API（CI 可用） | [GitHub](https://github.com/mitmproxy/mitmproxy) | traffic-analyzer 的无头/自动化形态对标；apps/traffic-analyzer |
| Charles | Map Local/Map Remote、Repeat 重放、Throttling 弱网模拟 | [官方工具文档](https://www.charlesproxy.com/documentation/tools/) | 分析工具的高价值四件套（缺口 #10 的功能清单参照）；apps/traffic-analyzer |
| HTTP Toolkit | 一键接管（按浏览器/终端/设备定向起捕） | [官网](https://httptoolkit.com/) | 诊断 UX：rillanectl 起「定向接管会话」的入口形态；apps/rillanectl |
| Stash | Override（不改原配置的覆写层）+ 原生请求仪表盘 | [App Store 描述](https://apps.apple.com/us/app/stash-rule-based-proxy/id1596063349) | 同 Surge 模块（缺口 #13）；UI 面参照已有内嵌面板路线 |

## 7. 授权与「基于构建」红线事实

本节只记录许可证文本与仓库现行约束，不构成法律意见；采用决策属设计阶段。措辞红线来自 [文档写作风格规范](../../../workspaces/standards/文档写作风格规范.md)（仓外标准文件）：凡基于开源的东西一律如实写「基于 X 构建」，禁「自研/从零」。

| 产品 | 许可证事实 | 来源 |
|---|---|---|
| mihomo | GPL-3.0；附加条款：非 MetaCubeX 关联下游项目名不得含「mihomo」 | [GitHub v1.19.4](https://github.com/MetaCubeX/mihomo/tree/v1.19.4) |
| sing-box | GPL-3.0 or later；附加条款：衍生作品不得使用其名称或暗示关联（须经同意） | [GitHub](https://github.com/sagernet/sing-box)、[站点首页](https://sing-box.sagernet.org/) |
| vernesong/mihomo（smart 分支） | 上游 GPL 代码的衍生分支，smart 功能声明与上游无关 | [releases 页声明](https://github.com/vernesong/mihomo/releases) |
| mitmproxy | MIT | [GitHub](https://github.com/mitmproxy/mitmproxy) |
| HTTP Toolkit | app 代码 AGPL-3.0；引擎 Mockttp Apache-2.0（三方核引，待核官方 LICENSE 文本） | [三方对比核引（三方）](https://subcloak.com/blog/proxyman-vs-charles-vs-http-toolkit-vs-mitmproxy) |
| Surge / Quantumult X / Stash / Loon / Shadowrocket | 闭源商业软件，无可用源码；各自定价见第 2、3 节 | 对应官方渠道（见前表） |
| Charles / Proxyman | 闭源商业软件 | 官网（见前表） |

GPL 传染事实（就文本而论）：把 mihomo/sing-box 源码并入或与本仓代码链接成单一程序，衍生整体须按 GPL-3.0 分发；本仓 workspace 许可证为 Apache-2.0（[Cargo.toml](../../Cargo.toml) `workspace.package.license`），且仓库有记录在案的 permissive-only 立场先例——transparent 接管自建时明确以 AGPL 的 cproxy 不兼容为由拒绝引入（[networking.md](../networking.md) 库证据节）。外部二进制编排（把 GPL 内核当独立进程跑）不触发合并著作物问题的结论在此不记录——该边界的判定属设计阶段，需要时另做事实核查。

红线执行口径：若后续任何能力基于开源核心落地，文档措辞写「基于 X 构建/改造/适配」并在 README 写明底座来源；参照实现（如 mitmproxy 的 MIT 代码）允许读、允许抄思路，合入代码则须带许可证与来源标注。

## 8. 分期路线建议（V1/V2/排除）与决策项

### 8.1 分期建议

依据：用户价值 × 现有基建复用度 × 第 5 节难度初判。分期是建议，不是排期承诺。

**V1（用户价值最高、复用现有面可落地）**

1. UDP 承载逐协议补齐（缺口 #2）——订阅节点可用的前提，协议面已自研。
2. WireGuard 真实承载（缺口 #1）——基于开源构建候选。
3. 订阅格式扩到裸 URI/Base64（缺口 #15）——Shadowrocket/Loon 生态的事实标准，解析器工作量大但零架构风险。
4. 逻辑规则 AND/OR/NOT（缺口 #3）——纯路由库扩展。
5. 明文 HTTP 请求级观察起步（缺口 #8 的前半：显式入站的请求/响应元数据与 body 捕获），HAR 导出（缺口 #11）随之。
6. DNS 上游经代理出口 + DoH bootstrap 直连落地（缺口 #6）——config.md 已具名的两个残留缺口。
7. 策略组 subnet 型（按网络切换）（缺口 #5 的一半）。

**V2（候选，依赖 V1 产出或需决策）**

1. MITM 解密 + HTTP 层规则（URL-REGEX/USER-AGENT）+ 重写面（缺口 #4/#9/#10）——依赖 V1 的 HTTP 观察面；MITM 启用与否见决策项 D-2。
2. 请求级脚本钩子（缺口 #12）——形态取决于决策项 D-4。
3. 配置补丁/模块形态（缺口 #13）。
4. smart 型策略组（缺口 #5 另一半）——先做启发式版，ML 版看 vernesong 分支的验证情况。
5. 用户级吞吐测试（缺口 #16）。
6. fake-ip 映射持久化、fake-ip-filter 规则化（第 6 节 mihomo/sing-box 两条应抄做法）。
7. GUI 客户端形态推进（缺口 #17）——依赖平台面收尾进度。

**排除（现阶段不做，附理由）**

1. iOS Network Extension 完整产品化——签名设备 + 开发者账号门槛未解（todo.md RIL-094），排除到门槛解除后重启。
2. 与 Surge/QX 的 .sgmodule/.conf 生态格式兼容——闭源生态的格式锚定会反向约束配置模型，且社区解析器生态（KOP-XIAO 等）已承担转换；rillane 保持 Clash/Mihomo 兼容主线即可。
3. HTTP/3 抓包解码——mitmproxy 也只覆盖部分模式，工程量大、用户面窄；QUIC 载荷继续按不透明处理（现状已如实声明）。
4. 全量 MitM（默认解密所有主机）——Surge/QX 生态的通行做法是窄主机名 + 排除表；全量解密的风险与收益不成立。

### 8.2 决策项

#### D-1 代理内核策略：自研协议面持续补课 vs 基于 mihomo/sing-box 内核封装 vs 双轨

卡在哪：缺口 #1/#2（WireGuard/UDP）自建成本可观，而 mihomo/sing-box 开箱即有；但本仓是 Apache-2.0 + permissive-only 立场，GPL 内核并入即改变整个分发许可。

| 方案 | 许可影响 | 维护成本 | 功能差距 | 架构契合 |
|---|---|---|---|---|
| A. 自研持续补课（现状） | 无影响，Apache-2.0 保持 | 每协议自担（现 27 面 + 镜像对端验收体系在运转） | WG/UDP 逐个补 | 完全契合；逐连接诊断/trace/FFI 均建在自研栈上 |
| B. 基于 mihomo/sing-box 内核封装 | 并入或链接 = 整体 GPL-3.0；外部二进制编排的边界判定未做 | 升级跟随上游（Go 工具链、破坏性配置变更） | 功能最全 | 诊断/FFI/MCP 面需跨内核适配；现有协议验收体系重置 |
| C. 双轨：自研主线 + 可选 GPL 外核编排 | 主仓保持 Apache；外核为独立可选组件，分发需隔离 | 两套配置模型 | 兼得但复杂 | 边界与打包形态要先设计 |

**推荐（代决-candidate）**：方案 A，自研协议面持续补课；WG 承载走「基于开源构建」候选（Rust 生态库，许可证先核），UDP 逐协议排期。理由：许可红线、已有 27 面 + 镜像对端验收的沉没资产、诊断/FFI 面与自研栈强耦合。B/C 在此仅记录不推荐，不代表终局。

#### D-2 分析面深度与 MITM 时机

卡在哪：rillane 定位含「流量分析工具」（README），但没有 MITM 就没有加密流量分析价值；而 MITM 是隐私敏感面，做了就要面对证书、范围控制、审计。

| 方案 | 用户价值 | 风险 | 依赖 |
|---|---|---|---|
| A. 不做 MITM，止于明文/元数据观察 | 低（现代流量九成加密） | 无 | 无 |
| B. V2 做 MITM，窄主机名 + 排除表 + 会话级开关（对标 Surge 形态） | 高 | 需要证书面、redaction 纪律（diagnose 已有脱敏先例可循） | V1 HTTP 观察面 + rcgen（已在依赖树） |
| C. V1 就做 MITM | 高但早 | 与接管面稳定化争抢人力 | 接管面收尾 |

**推荐（代决-candidate）**：方案 B。V1 只做明文 HTTP 与 CONNECT 元数据捕获；MITM 进 V2 首位，形态抄 Surge 的 hostname 白名单 + 例外 + 默认关。

#### D-3 平台优先序

卡在哪：六平台现状不均（Linux 最完整、iOS 为零），补哪端先行影响 V1 人力分布。

| 方案 | 依据 | 代价 |
|---|---|---|
| A. Linux/OpenWrt 收尾 + Windows 补批（桌面网关场景闭环） | platform-support 显示这三端验收面已最深 | 移动端继续滞后 |
| B. Android 完整转发优先（FFI 面已 18 符号在库） | 移动是同类产品的主战场 | Linux/Windows 具名缺口保持 |
| C. macOS 攻坚（真机已在 fleet，RIL-036 解阻） | 单平台从脚手架到验收跨距大 | 摊薄其他平台 |

**推荐（代决-candidate）**：方案 A 为主轴，Android 完整转发（B）作 V1 并行次优先——它复用 FFI 面，是移动端价值/成本比最高的一步；macOS（C）维持探针节奏不提速。

#### D-4 请求级脚本钩子的执行面

卡在哪：同类产品的生态黏性大半来自用户脚本（Surge 7 类 JS、QX/Loon/Stash 生态），rillane 现有扩展面是 WASM 插件（F-14）+ MCP 写工具；要不要 JS、走哪个引擎未决。

| 方案 | 生态兼容 | 安全边界 | 维护成本 |
|---|---|---|---|
| A. 扩展现有 WASM 插件面加事件钩子 | 无 JS 生态兼容，但能力等价 | 沿用现有隔离模型（策略隔离已在 F-14） | 低（架构已在） |
| B. 嵌 JS 引擎（QuickJS 系 Rust 绑定，候选待核） | 直接吃 Surge/QX 脚本生态形态 | 需新建沙箱与超时纪律（Surge 用 JSC+timeout 硬限，可对标） | 中（新依赖 + API 面设计） |
| C. 不做用户脚本 | 无 | 无 | 无，但放弃同类产品的核心黏性来源 |

**推荐（代决-candidate）**：方案 A 进 V2（先给插件加 http-request/response 事件类钩子，验证模型），JS 引擎（B）留观察位——若 A 落地后生态需求仍指向 JS 再启动。

---

来源核对口径：Surge 各行以 manual.nssurge.com 对应页为准；闭源 iOS 产品的协议清单只有 App Store 描述与更新记录可依，三方教程转述处均已标（三方）并带待核；mihomo/sing-box 逐页引用官方 wiki 与站点。rillane 现状全部来自仓内文档路径引用，未做代码级核验——文档与代码的偏差由仓库既有的契约测试体系兜底，本文档不重复背书。
