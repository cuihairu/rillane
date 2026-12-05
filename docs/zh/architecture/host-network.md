# 主机网络

主机网络模块拥有操作系统网络状态的查询、变更与恢复。它接收接口、地址、路由和作用范围，返回观测、能力状态与回执。代理策略、产品授权、DNS 应用层解析由对应模块负责。

| 能力 | 职责和范围 | 现状 |
|---|---|---|
| 网卡与路由 | 接口、地址族、系统路由、网关和指定目标的有效下一跳 | `rillane-net` 已提供 Linux 只读网关和实际选路。接管快照与事务由平台实现 |
| 网络事件 | 观测出口、接口、DNS 与连通性变化，通知调用方重验 | 已有 `NetworkEvents` 和平台恢复接线 |
| 接管与归因 | 交付 IP 包或 socket 流、恢复原始目标、查询连接身份 | 已有 `CapturePort`、`OwnerResolver`，覆盖随平台与权限变化 |
| Socket 约束 | 打开 socket 时施加绑定、标记或 VPN 旁路 | 已有 `SocketBypass`、`net_mark` 和拨号接线 |
| 系统变更 | 按范围调整路由、系统 DNS、接管与防火墙，发出冲突和恢复信息 | 已有 `RouteTransaction`、Linux/Windows 实现及崩溃日志 |
| 系统防火墙 | 规划、应用、核验和撤销本工具所有的规则 | Linux 有透明接管规则与两种后端；通用跨平台接口是目标 |

## 网关查询与切换

系统路由查询需报告地址族、接口、下一跳及查询条件。主路由和旁路由可共用同一接口，堆叠在同一接口名下的变化仍须被发现。现有 Linux 接管快照主要记录默认接口与 DNS，`RouteManager::lookup_route` 匹配已应用记录。`rillane-net` 可直接查询操作系统对指定目标的实际选路。Rillane 代理出口规则由[策略模块](policy-config.md)解释。

`apps/gateway-switcher` 首期面向本机默认网关。流程为读取候选、预览 IPv4/IPv6 的影响、授权应用、验证下一跳和连通性、按回执恢复。按地址族报告结果，对正在发生的 DHCP、VPN 和并发变更给出冲突状态。按应用指定原生下一跳是单独能力，Windows/macOS 需独立真机验证。网关切换应用无需代理、订阅、Mesh 或协议工厂。

系统变更应在写入前持久化意图，应用后对账，恢复时核对当前状态与所有权。现有 Linux 崩溃日志包装器先应用再追加日志，默认网关写入前需补这个故障窗口。RIL-029/RIL-041 的打标规则固定优先级，确保幂等和精确撤销，并保留旧记录读取。Linux REDIRECT 使用出口标记防环，TPROXY 按自身路径工作。OpenWrt 使用独立 nft 表与 fw4 共存。 [Linux 接管操作](../networking.md) · [OpenWrt 策略证据](../../acceptance-evidence/ril-041-transparent-policy.zh.md)

## 防火墙抽象

现有抽象集中在接管和变更。Linux 透明入口将接管意图编译为 iptables 或 nftables 的 REDIRECT/TPROXY 规则。OpenWrt 使用独立表处理与 fw4 的共存。`SideEffectJournal` 已能记录防火墙变更的所有权与撤销动作，平台仍分别负责执行。当前仓库没有可管理通用系统规则的跨平台防火墙接口。仓库另有 `PacketFilter` Trait，现有工厂会拒绝启用内核过滤。代理策略的 REJECT 只作用于引擎处理的流。

目标是在 `rillane-net` 中提供可选的防火墙能力，由后端声明具体可用的匹配与动作。第一阶段覆盖 Rillane 已需要的接管、标记和重定向，以及规则的预览、应用、验证和精确撤销。规则保存接口、地址族、链路作用点和稳定身份，明确优先级、权限与所有权。已存在的系统表和第三方规则只供观测，应用及恢复仅修改本事务拥有的规则。通用 allow/drop、NAT 或按应用规则按平台单独验证。Windows WFP 和 macOS PF 当前属于候选适配范围。

网关工具的普通下一跳切换只需系统路由模块。流量分析工具依据采集来源读取证据。需要把流量引到代理时，由代理引擎显式请求防火墙接管能力。

## 平台适配决策

| 决策 | 责任边界 |
|---|---|
| D-PA-1 | 平台接口倒置。桌面可由特权服务创建 TUN，移动由宿主创建并交付输入。 |
| D-PA-2 | 用户态栈采用 smoltcp，性能与资源预算以项目实测验收。 |
| D-PA-3 | 统一设备接口承接 Linux TUN、Windows Wintun 和 macOS utun。既有 ioctl 与 Windows 原生实现按实际接线维护，共享设备库是选型方向。 |
| D-PA-4 | Android 由 VpnService 持有 TUN，fd 交付及 outbound protect 分别验证。iOS 生产桥接以公开 packetFlow 为目标，现有私有 fd 仅属脚手架。 |
| D-PA-5 | macOS 验证 utun 命名、路由/MTU、受限 helper、权限与退出恢复。 |
| D-PA-6 | iOS 的 RIL-094 需要可签名真机及开发者授权，模拟器构建不能满足此门槛。 |

包输入与 socket 输入分开建模，平台原生句柄留在适配器。身份记录保留连接键、进程身份和来源，处理 PID/端口复用、权限不足与超时。三桌面本机归因和 OpenWrt LAN 设备归因分别验收，移动以宿主可提供的证据为准。能力区分已确认、缺权限/驱动/授权、未知和不支持。 [平台支持](../platform-support.md)

## 可分发库

`rillane-net` 已提供 Linux `default_routes` 和 `lookup_route`，使用系统自带或安装的 iproute2 `ip` 命令。查询可区分同网卡的候选下一跳；目标查找使用调用进程所在网络命名空间的内核选路，无需发送探测包。调用方无需代理运行时或配置，写入与恢复属于后续任务。现有平台 crate 里的 DNS 引擎、流媒体探测和服务管理逐步归位。抽离 `core::net_mark` 时须先明确拨号接口和 Socket 实现的所有权，保证依赖单向。

选型吸收 sing-box 的宿主接口倒置和 Rust TUN 项目的设备/栈分层。上游基准可辅助选型，运行能力以本项目验收为准。 [sing-box TUN](https://sing-box.sagernet.org/configuration/inbound/tun/) · [Apple Network Extension](https://developer.apple.com/documentation/networkextension) · [sing-box 概念图](/architecture/sing-box.svg)
