# 配置参考

本页描述当前代码的配置 schema，不代表 v1 目标字段已经实现。定义以 `crates/rillane-config/src/lib.rs` 与各块校验为准，示例见仓库 `config/rillane.yaml`。[协议支持](PROTOCOLS.md)、[网络接管](networking.md)描述现有边界；[v1 设计](architecture/host-network.md)描述下一阶段。必填表示没有 serde 缺省。

## 格式与加载

- 路径：`RILLANE_CONFIG` 环境变量（缺省 `config/rillane.yaml`）；rillaned 无 `--config` 旗标。
- 格式：按扩展名 hint 解析（`.yaml`/`.yml`/`.json`/`.toml`）；无 hint 依次尝试 YAML → JSON → TOML。
- `profile:` 场景预设**仅在文件加载入口展开**（缺省填充语义，见下节）；订阅转换等程序化构造不触发。
- 严格块（`network:`/`obfuscation:`/`egress_pool:`/`performance:`/`udp:`）均为 `deny_unknown_fields`：拼错子字段立刻报错；块缺席 = 整块关闭、行为零差异。唯一例外：`network.dns` 块在场即缺省启用。

## 顶层块

| 块 | 类型 | 说明 |
|----|------|------|
| `control` | 必填 | 控制面 |
| `telemetry` | 必填 | 日志/指标/追踪 |
| `ingress` | 必填（可为空表） | 入站列表 |
| `egress` | 必填（可为空表） | 出站列表 |
| `routing` | 必填 | 默认节点/组/规则 |
| `udp` | 可选 | UDP 数据面（缺省关） |
| `network` | 可选 | TUN/系统路由/DNS 分流（缺省关） |
| `obfuscation` | 可选 | 混淆横切层（缺省关） |
| `egress_pool` | 可选 | 出站连接池（缺省关） |
| `probe` | 可选 | 主动探测授权（缺省 None = 整面关） |
| `streaming` | 可选 | 流媒体可用性探测（缺省 None = 整面关） |
| `profile` | 可选 | 场景预设 `proxy\|game\|web` |
| `performance` | 可选 | relay 缓冲参数 |

## control / telemetry

| 字段 | 必填 | 说明 |
|------|------|------|
| `control.api_bind` | ✓ | 控制面监听地址（如 `127.0.0.1:9090`）；rillanectl 缺省从它推导取数 URL |
| `control.uds_path` |  | Unix domain socket 路径（可选） |
| `control.admin_token` |  | 非空时控制面要求 `x-admin-token` 头；rillanectl 读取配置后自动附带 |
| `telemetry.log_level` | ✓ | 日志级别（如 `info`） |
| `telemetry.enable_metrics` | ✓ | `true` 时暴露 `GET /metrics`（Prometheus 文本） |
| `telemetry.enable_tracing` | ✓ | `true` 且环境 `RILLANE_CAPTURE_LOGS=1` 时提供 `GET /logs` |

## ingress[]（`type` 标签）

| type | 字段 |
|------|------|
| `socks5` | `bind`（必填）、`auth`?、`udp_enabled`? |
| `http` | `bind`（必填）、`auth`?、`bearer_tokens`? |
| `mixed` | `bind`（必填）、`auth`?、`udp_enabled`?、`bearer_tokens`?（仅 http 分支） |
| `shadowsocks` | `bind`（必填）、`method`（必填）、`password`（必填）、`udp_enabled`? |
| `trojan` | `bind`（必填）、`password`（必填）、`cert`（必填）、`cert_key`（必填）、`udp_enabled`? |
| `vless` | `bind`（必填）、`uuid`（必填）、`cert`（必填）、`cert_key`（必填）、`udp_enabled`? |
| `vmess` | `bind`（必填）、`uuid`（必填）、`udp_enabled`? |
| `hysteria2` | `bind`（必填）、`password`（必填）、`cert`（必填）、`cert_key`（必填）、`udp_enabled`? |
| `hysteria` | `bind`（必填）、`password`（必填）、`cert`（必填）、`cert_key`（必填）、`up_mbps`?、`down_mbps`?、`udp_enabled`? |
| `shadow_tls` | `bind`（必填）、`password`（必填）、`handshake_addr`（必填）、`target_addr`（必填） |

- `auth`：`[{username, password}]` 凭据表**非空即强制**（socks5 走 RFC 1929、http 走 `Proxy-Authorization: Basic` 407 挑战）；缺省/空表 = 匿名放行。
- `bearer_tokens`：`[token]` 明文比对（`Proxy-Authorization: Bearer`），与 `auth` 并列任一通过即放行；缺省不启用。
- `udp_enabled`：入口级 UDP 覆盖（SOCKS5 ASSOCIATE / mixed socks5 分支 / Shadowsocks 数据报面 / Trojan、VLESS、VMess、Hysteria2 UDP 关联）；缺省继承 `udp.enabled`，显式 `true/false` 覆盖该入口（显式 true 且全局关时构建期 WARN）。
- `trojan` `cert`/`cert_key`：证书与私钥为内联 PEM 字符串，装配期解析（垃圾材料在监听前报错）；口令为明文字符串，线上以 SHA224 十六进制哈希呈现。
- `vless` `uuid`：标准形 UUID，装配期解析（垃圾在监听前报错），线上以 16 字节恒时比对认证；`cert`/`cert_key` 同 trojan（内联 PEM 装配期解析）。服务端面仅普通 TLS + UUID 认证——Vision/REALITY 服务端组合另验，不设配置字段。
- `vmess` `uuid`：标准形 UUID，装配期解析（垃圾在监听前报错）；线上认证键为 `cmdKey = MD5(uuid ‖ 常量)` 派生，AEAD 封头即认证面——服务端不设 TLS 字段（裸 TCP 承载）也不设 security 旋钮（客户端逐连接自选 AES-128-GCM / ChaCha20-Poly1305；仅 AEAD 口径，`alter_id: 0`）。
- `hysteria2` `password`：HTTP/3 `/auth` 认证门恒时比对（233 放行 + `Hysteria-UDP` 声明）；QUIC 端点即监听面——`cert`/`cert_key` 为内联 PEM 装配期解析，ALPN 恒 `h3`。obfs/masquerade/ACME/Brutal 不交付不留字段。
- `hysteria`（v1）`password`/`up_mbps`/`down_mbps`：口令在控制流上恒时比对（版本字节 `0x03` 握手）；QUIC 端点即监听面——`cert`/`cert_key` 为内联 PEM 装配期解析，ALPN 恒 `hysteria`、TLS 最低 1.3。`up_mbps`/`down_mbps` 为服务端速率上限（分别封客户端下行/上行向；`None` = 不设上限——官方「>0 才施加」口径；`0` 装配期具名拒绝，不设上限用 `None` 表达）。obfs/wechat/faketcp 包层传输、ACL 路由、ACME、流量统计 API 不交付不留字段。
- `shadow_tls`（v2 载具，RIL-110）：`handshake_addr` 为伪装/握手站点（纯 TLS 中继 + 挑战应答），`target_addr` 为切换后流原样交付的内层协议入口 bind（通常 Shadowsocks 入口）。无 `udp_enabled` 字段——载具无 UDP 面。空口令与畸形地址装配期报错。

## egress[]（`type` 标签；接受 27 种，下表记 13 种）

解析器接受 27 个 `type` 标签（`crates/rillane-config/src/lib.rs`，`EgressConfig`）。下表记录字段面已交付的 13 种。其余 14 种如今也能解析但尚无字段文档——其中多数为拨号期点名拒绝（能力有意不交付），其余为在建载具：`reject`（路由命中即断流的硬拒绝出口）、`snell`、`shadowquic`、`mieru`、`shadowsocksr`、`trusttunnel`、`masque`、`openconnect`、`openvpn`、`ssh`、`tailscale`、`tailcat`、`cloudflared`、`tor`。

| type | 字段（✓=必填） | 缺省 |
|------|----------------|------|
| `direct` | — | — |
| `socks5` | `server`✓ `port`✓ `username`? `password`? | — |
| `http` | `server`✓ `port`✓ `username`? `password`? `tls` `skip_cert_verify` `sni`? `tls_fingerprint`? | `tls: false` |
| `shadowsocks` | `server`✓ `port`✓ `method`✓ `password`✓ `plugin`? `plugin_opts`? | — |
| `shadowsocks-shadow-tls` | `server`✓ `port`✓ `method`✓ `password`✓ `shadow_tls`✓（`host`✓ `password`✓ `version`? `skip_cert_verify`?） | `shadow_tls.version`: 2 |
| `vmess` | `server`✓ `port`✓ `uuid`✓ `alter_id` `security` `network` `path`? `host`? `grpc_service_name`? `grpc_reuse`? `tls` `skip_cert_verify` `sni`? `alpn`? `tls_fingerprint`? | `alter_id: 0`、`security: auto`、`network: tcp`、`tls: false` |
| `vless` | 同 vmess 基础 + `flow`? `reality`?（`public_key`/`short_id`）`xhttp_mode`? `packet_encoding`? | `network: tcp`、`tls: false` |
| `trojan` | `server`✓ `port`✓ `password`✓ `network` `path`? `host`? `grpc_service_name`? `grpc_reuse`? `tls` `skip_cert_verify` `sni`? `alpn`? `tls_fingerprint`? | `network: tcp`、**`tls: true`** |
| `hysteria` | `server`✓ `port`✓ `password`✓ `protocol` `up_mbps`? `down_mbps`? `auth`? `auth_str`? `obfs`? `obfs_param`? `server_name`? `skip_cert_verify` `alpn`? | `protocol: udp` |
| `hysteria2` | `server`✓ `port`✓ `password`✓ `mport`? `obfs`? `obfs_param`? `server_name`? `skip_cert_verify` `alpn`? | — |
| `anytls` | `server`✓ `port`✓ `password`✓ `sni`? `skip_cert_verify` | — |
| `tuic` | `server`✓ `port`✓ `uuid`✓ `password`✓ `congestion_controller`? `server_name`? `skip_cert_verify` `alpn`? | `congestion_controller`：cubic |
| `wireguard` | `endpoint`✓ `private_key`✓ `public_key`✓ `address`✓ `allowed_ips`? `preshared_key`? `persistent_keepalive`? `listen_port`? `mtu`? `dns`? | — |

### 传输与构建期约束

- `network` 取值：vless = `tcp | ws | httpupgrade | grpc | h2 | xhttp`，vmess = `tcp | ws | httpupgrade | grpc | h2`；trojan = `tcp | ws | grpc`（**无 h2/httpupgrade 口径**，白名单外构建期报错）。`grpc` 须配 `grpc_service_name`（线上路径 `/{name}/Tun`），grpc/h2 恒叠 TLS（`tls: false` 构建期拒绝）；`ws`/`httpupgrade`/`h2` 用 `path`/`host`（host 为字符串数组；订阅侧 `httpupgrade` 读 `httpupgrade-opts` 块，与 `ws-opts` 同形）；`xhttp`（仅 vless，RIL-129）恒叠 TLS（`tls: false` 构建期拒绝），`path`/`host` 同 ws 口径，`xhttp_mode` 限 `auto | packet-up | stream-one`（缺省 auto；白名单外构建期拒绝，未交付载具拨号期点名拒绝）。
- `grpc_reuse`（vmess/vless/trojan，RIL-130）：gRPC gun 流复用旋钮，仅 `network: grpc` 可携带——其余传输面携带构建期点名拒绝。字段 `max_connections`/`min_streams`/`max_streams`（均可选）对应订阅键 `grpc-opts.max-connections/min-streams/max-streams`；三键全缺 = 单连接全流复用（mihomo 客户端缺省）。`max_streams` 限单连接并发现役流数；多路复用连接租借随连接全生命周期持有（共享资源——不还池），对端死连接在下次获取时逐出并重拨。
- `packet_encoding`（仅 vless，RIL-130）：UDP 包编码 `raw | xudp | packetaddr`，缺省 `raw`；白名单外构建期拒绝。订阅侧平铺 `packet-encoding` 键双向转换。VMess 接受订阅键但仅 `raw` 可交付（xudp/packetaddr 载具未交付——转换期点名拒绝）。
- `security`（vmess）：`auto | aes-128-gcm | chacha20-poly1305`；`alter_id > 0` 与非 AEAD security 构建期拒绝。
- `flow`（vless）：拨号期校验——精确接受 `xtls-rprx-vision`（Vision 分帧；须 `network: tcp` + `tls: true`/REALITY，UDP 拒绝），其余取值拨号期拒绝（报错含节点名）。
- `reality`（vless）：配置解析并保留（`public_key` + 可空 `short_id`；订阅别名 `public-key`/`short-id`），但**拨号期点名拒绝**——rustls 无 ClientHello 字节级控制，REALITY 不做静默降级；该字段只为无损承载订阅数据。
- `method`（shadowsocks）：自由字符串，非法值构建期报错（以 shadowsocks crate 1.25 AEAD 方法集为准）；`plugin` 走 SIP003 桥（TCP 面经插件进程，UDP 面 plugin 模式判负）。
- `shadowsocks-shadow-tls`（RIL-110）：SS TCP 面架于 ShadowTLS v2 载具——SS `password` 与载具 `shadow_tls.password` 两侧独立；`shadow_tls.version` 仅接受缺席/2（v1/v3 构建期点名拒绝，不静默降级）；`skip_cert_verify` 与 vless/vmess 的 TLS 语义一致。载具无 UDP 面——组合节点在 `udp.enabled` 下被构建期能力扫描判负。订阅侧按 mihomo 插件形（`plugin: shadow-tls` + `plugin-opts`）双向转换。
- `hysteria`（v1）：TCP 请求流与 UDP 数据报面可用（自写面，RIL-109；官方 v1.3.5 core/cs 线镜像）——`protocol: udp` 以外的载具（wechat/faketcp）与 `obfs` 包层传输拨号期点名拒绝；节点在 UDP 可达集内时 UDP 面构建期同样判负；`up_mbps`/`down_mbps` 为 `0` 拨号期点名拒绝。`hysteria2` TCP 与 UDP 数据报面可用（UDP 限无 obfs 组合，服务端未声明 UDP 支持时点名拒绝）。
- `tuic`（v5）：TCP 流与 UDP 数据报面可用——仅 v5（v4 无代码路径，v4 线格式按名拒绝）；`congestion_controller` 非 `cubic` 拨号期点名拒绝（不静默降级）；认证无响应面——拒绝以流/QUIC 收束呈现。
- `tls_fingerprint`：`none | chrome | ios | safari`（对照表：`rillanectl tls-fingerprint`）；缺省不模拟。
- `address`（wireguard）：逗号分隔多 CIDR（如 `10.0.0.2/32,fd00::2/128`）；`listen_port: 0` = 自动。

## routing

```yaml
routing:
  default_node: direct-main        # 必填
  mode: rule                       # rule（缺省）| global | direct
  global_node: proxy-group         # mode: global 时必填；已声明组或出口名
  direct_node: direct-main         # mode: direct 时必填；须为 Direct 类型出口节点
  groups:                          # 必填（可为空表）
    - name: auto
      strategy: latency
      members:                     # 字符串简写 = 节点引用
        - direct-main
        - type: weighted_node      # 或 node | group | weighted_group
          name: trojan-node
          weight: 3
      slo:                        # 可选；质量值需核查来源
        p95_ms: 80
        loss_ratio: 0.02
        loss_penalty_ms: 1000     # 缺省 1000.0（ratio 增加 0.01 ≈ +10ms 罚分）
  rules:                           # 必填（可为空表）；先到先得
    - name: cn
      target: auto
      matches:                     # 同规则内多条件 = AND
        - type: geoip
          country: CN
  region_preset:                   # 可选（RIL-141）；块在场即展开版本化区域规则
    kind: mainland_direct          # mainland_direct | mainland_proxy（反向）
    direct: direct-main            # 直连侧目标（组或 Direct 出口节点）；LAN 绕过恒用它
    proxy: proxy-group             # 代理侧目标（反向预设的 CN 面走向它）
  git_preset:                      # 可选（RIL-146）；块在场即展开版本化 Git 路由规则
    target: proxy-group            # Git HTTPS/API/release/LFS/下载面走向目标（组或出口名）
    ssh: direct                    # 可选；Git over SSH 面走向目标，缺席 = 同 target
```

### 策略与预设语义

- `strategy` 八种：`fixed | latency | random | bandwidth | weighted | consistent_hash | round_robin | fallback`。
- `mode`（统一选路模式，RIL-140）：决定**已接管**业务流量如何选出口——与流量接管正交。`rule`（缺省）= 场景 → 规则 → 默认按声明求值；`global` / `direct` 编译为同一决策路径的模式入口，**短路**场景/规则面（暂停求值，不是静默忽略）。模式入口不触碰身份认证、资源限制、硬性安全拒绝与防环（均在路由之前），也不改变 DNS 应答。普通订阅 REJECT 规则**不是**硬性安全拒绝——切到 `global`/`direct` 会暂停它们；`mode::mode_override_preview` 显式点名被暂停的场景/规则与 REJECT 子集，`mode::mode_receipt` 回执已请求/已生效模式、代际与冲突。校验/装配门：`global` 须给 `global_node`（已声明组或出口，含 reject 出口），`direct` 须给 `direct_node` 且指向 **Direct 类型**出口节点——引用不存在或类型不符装配期点名拒绝，不留到建连期。全局/直连出口不可用按显式失败上抛（组无健康成员即报错）——**绝不静默落直连**。新流按当下代际的模式求值，既有流钉在原代际。
- `region_preset`（区域绕过预设，RIL-141）：in-tree 版本化预设——`mainland_direct`（CN 域名/IP + LAN → `direct`，其余流量走 `default_node`，期望指向代理组）与 `mainland_proxy`（反向：CN 域名/IP → `proxy`，LAN 恒 `direct`）。展开在用户规则**之后**追加三条规则（`region-lan`/`region-cn-domain`/`region-cn-ip`）——用户优先级不被重排/覆盖；用户同名声明优先，模板退让；重复展开幂等。CN 域名/IP 规则组合数据库面（`geo_site` `cn` / `geoip` `CN`）与 in-tree 版本化样例规则集（`region-cn-domain-sample`/`region-cn-ip-sample`，外加 RFC-1918/4193 完整 LAN 集 `region-lan`）——样例种子如实标注非全量；geo 数据库缺席时对应条件恒不命中、流量落 `default_node`（不猜测归属）。`region_preset_preview` 给出求值序样例、逐规则集来源卡片（名/语义域/版本/来源/条数）与固定说明（点名当前 `default_node` 的方向提示、未知地理兜底、LAN 独立、全局/直连模式暂停预设规则——预设规则即普通规则，出现在模式覆盖暂停清单里）。`direct`/`proxy` 为空校验期拒绝；目标存在性与普通规则 target 同口径。
- AI/LLM 分流预设（RIL-153）：**不是配置块**——in-tree 版本化模板（`AI_PRESET_VERSION = 1`），经配置事务面管理：`rillanectl ai on --proxy <组|出口>` / `ai off`，或 `POST`/`DELETE /routing/ai`。daemon 计算 `routing.rules` merge patch 并登记普通提案（批准与版本/内容前置检查不被绕过）；四条纯域名规则（`ai-openai` / `ai-anthropic` / `ai-gemini` / `ai-other`，仅 suffix/keyword/full 域名面——无 DPI、不猜内容、无 UDP 面）插入用户规则之后、**泛化区域规则之前**。规则面零差异为显式 no-op（不登记提案、不动代际）；重复 `on` 天然幂等，目标切换整体换指向。**`ai-` 规则名前缀命名空间归模板所有**——占用该前缀的用户规则随 on/off 被替换/摘除（文档明示所有权）；其余名字零触碰。生效面只在**内存现役代际**——apply 不回写配置文件；重启或按文件热加载即回到文件规则面（要持久化请把模板规则作为普通规则写进文件）。目标在提案期对已声明组/出口校验（稳定码 `ai.target.empty` / `ai.target.unknown`）。预设规则即普通规则：全局/直连模式同样暂停它们（出现在 `mode_override_preview` 清单中），且 `ai on` 不中断既有 SSE/WebSocket 流（会话钉住；仅新连接按新代际选路）。
- `git_preset`（Git/SSH/GitHub 路由预设，RIL-146）：in-tree 版本化预设，展开在用户规则之后、**泛化区域规则之前**追加四条规则（`git-ssh`（SSH 主机 + port 22 AND 限定——不泛化劫持所有 22 端口流量）、`git-ssh-alt`（ssh.github.com 等官方 443 备用入口 + port 443）、`git-https`（Git HTTPS/API 主域——API 均为主域子域，suffix 一并覆盖）、`git-assets`（release/LFS/下载 CDN 重定向域样例，如实标注非全量））；同名规则/规则集用户声明优先、模板退让、重复展开幂等。`ssh` 缺席回落 `target`；`target` 空与 `ssh` 显式空校验期拒绝。`git_preset_preview` 给出求值序样例、四张规则集来源卡片（重定向域名/规则来源可查）与固定说明：**连通不等于加速**（预设只改写路由走向，速度取决于所选出口链路质量）、**SSH 主机密钥与认证保持**（只做域名能力路由，known_hosts/主机密钥/端到端认证不受影响，不把 SSH 面混同成 HTTPS 出口协议）、样例非全量可扩展、全局/直连模式暂停预设规则。
- 路由条件 `type` 标签：`any{conditions}` / `not{condition}` / `domain_suffix{values}` / `domain_keyword{values}` / `domain_regex{patterns}` / `domain_full{values}` / `geoip{country}` / `geo_site{category}` / `ip_cidr{cidrs}` / `network{cidrs}` / `port{values}` / `process{values}`。进程名口径 `/proc/<pid>/comm` 截断 15 字节；**仅 TUN 入口有该注解**，其它 ingress 恒不命中。`geoip` 读 `routing.geoip_db`（MaxMind DB Country `.mmdb`，仅目标 IP 字面量）；`geo_site` 读 `routing.geosite_db`（v2fly `.dat`）。数据库路径缺席或加载失败时对应条件恒不命中。数据库相对路径按配置文件所在目录解析。
- `slo` 校验：`loss_ratio ∈ [0,1]`、`loss_penalty_ms ≥ 0`；`latency` 策略在 `slo:` 门内取最低分，chain 侧 `slo_watch` 劣化自动切换。

注意：现有 `loss_ratio` 字段保留兼容名称，部分链路来源实际为连接错误率；配置目标不能当成真实游戏丢包测量。需要连同来源/样本解释，v1 将区分指标类型。

## udp（缺省整块关；变更重启生效——会话状态不可热迁移）

| 字段 | 缺省 | 约束 |
|------|------|------|
| `enabled` | `false` | false 时入口对 ASSOCIATE 回 0x07 |
| `strict_udp_source` | `true` | 数据报源 IP 校验（防中继借用） |
| `session_idle_secs` | `180` | 会话空闲上限（秒） |
| `mapping_idle_secs` | `60` | 目标映射空闲上限（秒） |
| `max_sessions` | `4096` | 全局并发会话上界（满员拒新） |
| `sweep_interval_secs` | `15` | 回收扫描间隔（秒） |
| `max_mappings` | `256` | 会话内映射上界（溢出逐最久空闲） |
| `session_lifetime_secs` | 不限 | 设值须 ≥ `session_idle_secs` |
| `downlink_queue_depth` | `64` | 下行队列深度（满即丢 + 计数） |
| `max_associates` | `256` | 并发 ASSOCIATE 上限（超限回 0x01） |

`sweep_interval_secs`/`max_mappings`/`downlink_queue_depth`/`max_associates` 须 ≥ 1（构建期报错）。

## network（缺省 None = 整块关）

```yaml
network:
  mode: tun                      # tun | transparent（tap/hybrid 构建期拒）
  tun:
    name: rillane0                  # 缺省自动命名（tun%d）
    mtu: 1500                    # 须 ≥ 68
    ipv4: 10.255.0.1/24          # CIDR；进 auto-bypass
    ipv6: fd00::1/128            # 可选
    dns_servers: [1.1.1.1]       # 可选；network.dns.domestic 缺省回落此列表 +53
  transparent:                   # mode = transparent 时必填；其它 mode 下出现 = 具名拒绝
    mode: redirect               # redirect | tproxy（RIL-139；见 networking.md）
    listen: 0.0.0.0:12345        # SocketAddr；接管监听地址
    target: edge-1               # 固定目标出口节点名（须为已声明出口）
    intercept_ports: [80, 443]   # 可选；空 = 全端口接管
    rule_table: 100              # 可选；tproxy ip rule/route 表号（缺省 100）
    rule_backend: nft            # 可选；iptables | nft（缺省 iptables；OpenWrt fw4 世代选 nft，RIL-041）
    route_by_rules: false        # 可选；缺省 false = 钉死目标契约（RIL-139）：被接管流量永远走 target 出口，不经路由
                                 # 引擎重选。true = 按规则路由（RIL-041，透明面规则面）：每条连接携带证据交路由引擎
                                 # 评估 —— 设备/IP/端口/域名级（client.cidr、net.src_port、原目的 IP-CIDR/Port、
                                 # dns.fakeip 反查、共享 network.sniff 策略的 sniff.domain）；引擎报错回落 target
                                 # （具名 warn，不静默）。两种取值下 DNS 应答均不变。
    udp: false                   # 可选；UDP/QUIC 应用面（RIL-041，缺省关）。仅 tproxy 模式——redirect 下配
                                 # udp: true 按名拒绝（conntrack NAT REDIRECT 无 UDP 原目标恢复面）。流的路由
                                 # 与 TCP 面一致：缺省钉死 target，可选 route_by_rules；QUIC 不透明解析（无 SNI 嗅探）。
  routing:
    include: ["10.111.0.0/16"]   # 纳入 tun 的前缀（include 语义；负向即 bypass）
  dns:                           # 见下表；字段见本节
    enabled: true                # 块在场缺省 true
    domestic: ["223.5.5.5:53"]   # 空 = 回落 tun.dns_servers +53
    trusted: ["8.8.8.8:53"]      # ip:port；可信性由部署者保证
    rules:                       # 前导点 = suffix（.cn 收 x.cn 不收 cn），先到先得；pattern 重复报错
      - pattern: ".cn"
        group: domestic          # domestic | trusted
    default_group: domestic      # 未命中兜底
    anti_poison: off             # off | cross_check（须 trusted 非空）
    timeout_ms: 5000             # ≥1
    retries: 2
    cache:                       # 可选；None = 不缓存
      max_entries: 10000
      min_ttl: 60                # ≤ max_ttl
      max_ttl: 86400
      enable_negative_cache: true
      negative_ttl: 300          # ≥1
    listen_address: 127.0.0.1
    listen_port: 15353           # ≠0
    fake_ip:                     # 可选（RIL-142）；缺席 = redir-host（真实应答，存量零差异）
      enabled: true              # 块在场缺省 true
      range: 198.18.0.0/15       # IPv4 池段 CIDR（前缀 1..=30；与保留段重叠拒绝）
      range6: fc00::/64          # 可选 IPv6 池；缺席 = AAAA 照常真实解析（存量零差异）
      exceptions: [example.com]  # 全标签后缀；命中的 A/AAAA 跳过池照常真实解析
    bootstrap:                   # 可选（RIL-144）；落地 DoT 域名 host 的 IP 字面量专用上游组
      - "223.5.5.5:53"           # udp ip:port
      - "tls://1.1.1.1:853"      # 或 tls://ip:port——域名形式 / DoH 条目具名拒绝（引导自身需解析即回环向量）
  sniff:                         # 可选（RIL-143）；块缺席 = 按需缺省（既有行为零差异）
    mode: on_demand              # off | on_demand | scope
    ports: [443, 80]             # scope 模式显式覆盖端口表（覆盖目标需显式配置）
    max_bytes: 16389             # 首包字节界（1..=65535；缺省容纳最大 TLS 记录 16384+5）
    timeout_ms: 120              # 首包等待界毫秒（1..=1000）
  egress_fwmark: 0               # 0/缺省 = 不打 SO_MARK；非 0 须 root/CAP_NET_ADMIN（降级直连 WARN）
                                 # transparent redirect 模式：缺省时自动把 escape mark 接线到 rillaned 自身出站 socket（防 OUTPUT 自环）
```

- `routing.include` CIDR 须显式 `addr/prefix` 形式（裸 IP 不收，主机路由写 `/32`）。
- 出站 fwmark 逃逸面（`egress_fwmark` ≠ 0）：planner 追加 `ip rule fwmark` + escape 表 100 默认路由，`rillanectl route apply/clear` 账目内管理。
- `sniff`（有界域名嗅探策略，RIL-143）：TUN 面首包域名嗅探三态门——`off`（不嗅探）、`on_demand`（缺省：目标为 IP 字面量即路由面缺域名证据时才嗅探）、`scope`（仅显式声明的端口表；空表 = 不嗅探任何流，覆盖目标需显式配置）。首包字节/时间双界可配且有硬上限（`max_bytes` 1..=65535、`timeout_ms` 1..=1000）；peek 不消费数据、forward 首包照常可读（有界且不吞数据）。命中以来源契约注记交付——`sniff.source`（`tls_sni` | `http_host`）+ `sniff.domain`；ECH（加密 ClientHello 无 server_name）与不支持版本（SSLv2 式记录 / QUIC draft）返回未知，不猜测域名。不解密 HTTPS、不推断 PID、不越认证边界。
- `fake_ip`（fake-ip / redir-host 应答模式，RIL-142）：块在场且启用 = DNS 监听对 A（`range6` 在场后含 AAAA）以池内虚拟地址应答；入站面反查还原原域名，路由按域名规则命中。块缺席或 `enabled: false` = redir-host 语义——一切查询照常真实解析（既有行为，零差异）。校验：`range` 前缀 1..=30 且主机位清零；与回环 / 链路本地(APIPA) / RFC 1918 / RFC 5737 文档段任一重叠即加载期拒绝——假地址落进真实可达段，映射丢失时会送出真实流量（RFC 2544 基准段是规范池空间）；`range6` 前缀 1..=126、主机位清零，回环 / 链路本地 / 文档段重叠拒绝，ULA（`fc00::/7`）允许作规范 fake-v6 空间。`exceptions` 全标签后缀匹配（`example.com` 命中本域与子域，不命中 `notexample.com`）。明确行为：映射仅存内存、按存活代际保留——在用（钉住）地址绝不转手，池满且全在用回 SERVFAIL 而非抢占；映射丢失不送真实网络——入站回落到假 IP 字面量本身，该地址构造上不可路由（段冲突拒绝正是为守住这一点）；重启重建空池——无持久化，客户端持有的过期假地址停止解析直至重查（请清缓存）；块的启停与段变更须重启生效（与 `network` 其余字段同口径）；`cache` 块只缓存真实应答（hosts / 例外 / 上游），假应答以 TTL 1 出门；两域名映射同活期间不共享地址（回绕只回收未在用条目）；绕过本监听的查询（写死上游）拿到真实应答、永不收到假映射——该面只覆盖走本地监听的查询；hosts 表命中优先以真实映射地址直答、不进池；`mode: tun` 时构建期拒绝 fake-ip（TUN 入站回填本版本未接线）。
- `bootstrap`（DNS 上游防环，RIL-144）：专用于落地 DoT 域名形式 `host` 的 IP 字面量上游组。声明后引导面排他——DoT 域名 host 只走此组落地，落地失败即该查询失败且报错点名 `bootstrap`（绝不静默回落系统解析器——静默回落即重开解析依赖循环）。校验只收 `ip:port`（UDP）与 `tls://ip[:port]`；域名形式 DoT、DoH、裸域名具名拒绝（引导自身需要解析即回环向量）。缺席 = 既有口径：域名形式 DoT host 连接期经系统解析器落地（构建期 WARN 点名回环/泄漏风险）。两类残余缺口如实具名，不冒充零泄漏：DoH 上游 URL host 本版本恒经系统栈落地（reqwest 无 socket 级入口——引导面不覆盖；需要引导落地请改用 UDP/DoT 上游）；DNS 上游查询恒直连出站（UDP/DoT 可经 `egress_fwmark` 打 SO_MARK 旁路，DoH 不可打标）——经代理组出站 / 节点 DNS 本版本未实现。控制面 `GET /dns/resolvers` 展示实际解析器形状：上游组、引导模式（`declared-exclusive` / `system-fallback` 具名区分）、规则数、防污染与各传输旁路态（`doh_egress_marked` 恒 `false`——具名缺口，不伪造零泄漏声明）。

## obfuscation（缺省 None = 整块关、零开销）

| 字段 | 缺省 | 说明 |
|------|------|------|
| `enabled` | `false` | false 容忍半成品配置 |
| `default_padding` / `default_timing` / `default_shaping` | — | 引用 `profiles` 中的名字；与同名内联**互斥** |
| `apply_to` | `chain` | `chain \| single \| all \| "egress:<name>"` |
| `middleware` | `[padding]` | 声明链顺序；可用名 `padding \| latency_probe \| timing \| shaping` |
| `profiles` | `{}` | 命名策略集 `{padding?, timing?, shaping?}`（未选中的坏 profile 也构建期拦） |
| `padding` / `timing` / `shaping` | — | 内联策略 |
| `plugins` | `[]` | WASM 插件 `{path, fuel?}`（fuel 缺省 1e8；enabled 时 path 必须存在） |

策略块校验：

- `padding`：`mode: fixed|bucket|range`——fixed 须 `target ≠ 0`；bucket 须 `buckets` 严格升序非空；range 须 `min ≤ max`；`max_overhead_ratio` 缺省 0.5、须 ≥ 0。
- `timing`：`mode: fixed|uniform`——fixed 须 `fixed_ms ≥ 1`；uniform 须 `min_ms ≤ max_ms ≤ max_delay_ms`；`max_delay_ms ≥ 1` 必填。
- `shaping`：`mode: interval`（唯一值）——`interval_ms ≥ 1`、`jitter_ms ≤ interval_ms`、`max_delay_ms ≥ interval_ms`。

`enabled: true` 时至少配一维策略（default_*/内联/plugins 任选），否则构建期报错。

## egress_pool（缺省 None = 整块关；`tls_resumption` 块存在即生效、独立于 enabled）

| 字段 | 缺省 | 约束 |
|------|------|------|
| `enabled` | `false` | 池总开关 |
| `tls_resumption` | `true` | 共享 ClientConfig + 会话缓存 |
| `max_idle_per_key` | `2` | ≥ 1 |
| `max_idle_global` | 取 runtime `connection_pool_size` | — |
| `low_watermark` | `1` | ≤ `max_idle_per_key` |
| `idle_timeout_secs` | `30` | 自入池起算 |
| `dial_timeout_secs` | `5` | TCP+TLS 全程 |
| `session_cache_size` | `256` | TLS 恢复开启时 ≥ 1 |
| `pre_dial_direct` | `false` | 须搭配 `enabled: true` |

快照观测：`GET /egress/pool/stats` 或 `rillanectl pool status`。

## probe（缺省 None = 整面关；targets 是闭合登记表，本版无 handshake 种类）

| 字段 | 缺省 | 约束 |
|------|------|------|
| `targets` | `[]` | 闭合目标登记表（空 = 无目标可探测）；逐条 `kind: dns`（`host`）、`kind: connect`（`addr`）、`kind: udp_echo`（`addr`）；`addr` 为 `ip:port`，装载期校验 |
| `limits.max_active` | `4` | ≥ 1；超额作业排队不丢弃 |
| `limits.job_timeout_ms` | `5000` | ≥ 1，单作业 deadline |
| `limits.udp_payload_max_bytes` | `512` | ≥ 1；超上限提交被拒 |
| `limits.byte_budget` | `65536` | ≥ 1；提交预留、完成按实发字节双向结算（退还 + 超耗） |

本块只存在于操作员本地配置：来源合并面是对象登记（`SourceSnapshot.objects`），顶层 `probe` 块结构上进不了合并面——不可信订阅文本永远无法扩探测范围。无 `probe` 块 = 探测面整体关闭：端点答 `503 probe.disabled`，无网络副作用。测量只含执行器实际观测（`failure` / `rtt_ms` / UDP 回显 `sent`/`replies`/`loss_ratio`/`payload_len`），不含任何机场内部路径推断（debug-and-mcp.md §3）。代理握手目标本版刻意不在配置面——egress connector 是流级 forward 面，无「拨号并测握手」形态。

端点/CLI 面：`GET /probe`、`POST /probe`、`GET /probe/result?id=`、`POST /probe/cancel?id=` 与 `rillanectl probe submit|cancel|result|list`（见 [cli.md](cli.md) § probe）。

## streaming（缺省 None = 整面关；服务登记表闭合、无凭据、HTTP 200 ≠ 可播放）

| 字段 | 缺省 | 约束 |
|------|------|------|
| `services` | `[]` | 闭合登记表（空 = 无服务可探测）；逐条 `name`（唯一、非空）、`check_urls`（`http(s)://host[:port]/path`，按序拨号——首个取得可解析 HTTP 响应者为准；传输失败顺延下一条）、`expect_markers`（子串、大小写不敏感；空 = 该服务 200 恒 `Unknown`） |
| `max_active` | `8` | ≥ 1；并发作业上限——超额 `submit` 以 `streaming.limit.quota` 拒绝 |
| `ttl_secs` | `3600` | ≥ 1；结果新鲜窗口；过期 = 单独状态（`Expired`），非失败 |
| `probe_timeout_secs` | `10` | ≥ 1；单次探测全程 deadline（拨号 + HTTP 往返）；超时判 `Failed`，非取消 |
| `auto_switch.enabled` | `false` | 显式启用门；`false` = 门关死，决策恒 `Stay` |
| `auto_switch.confirmations_needed` | `2` | ≥ 1；连续 N 次「可用」确认才建议切换 |
| `auto_switch.failures_needed` | `2` | ≥ 1；连续 M 次不可用（受限/未知/失败）才建议切走 |

本块是操作员本地（与 `probe` 同合并面：订阅转换器硬编码 `streaming = None`），不可信订阅文本无法扩服务登记表。无 `streaming` 块或 `services` 空 = 整面关（`Runtime::get_streaming()` 为 `None`），零开销。

结论语义（RIL-145 决策层，执行器向其回报）：
- **状态分开**：未检测/检测中/可用/受限/未知/失败/过期——互不冒充；取消保留既有缓存条目（取消不是失败）。
- **HTTP 200 ≠ 播放**：200 无播放判据标记且无阻断证据 = `Unknown`——分类器结构上不允许「200 即可用」。
- **阻断证据优先于判据**：200 带判据但带阻断指标 = `Restricted` 非 `Available`；403/451 无任何判据亦 `Restricted`；5xx 与无响应 = `Failed`（非服务侧不可用证据）。
- **不收密码/不装证书/不承诺解锁**：登记表只含检测端点与判据标记——结构上不存在可携账号证据的字段。
- **探测流量单计**：`probe_bytes` 按 (服务, 出口) 独立入账，与业务计量分账（快照面分字段展示）。
- **自动选组是建议面**：逐 (服务, 出口) 迟滞，仅建议——只影响新流路由选择，不断言存量流无逢迁移。

执行器机械：先向决策服务提交作业，再按序经「选定出口」的已装配 `FlowOutput`（构建期快照，与 url-test 探测处理器同先例）以合成 duplex 流走既有 forward 路径拨 `check_urls`——真实 HTTP/1.1 GET（**非握手 RTT 探测**；egress connector 无「拨号并测」形态，RIL-059）。解析响应状态行、`expect_markers` 大小写不敏感子串匹配（头部 + 正文）、计探测字节、进分类。出口侧连接失败经 EOF（无响应字节）显形并顺延下一条 `check_url`；全部端点失败 = `http_status=None` 证据 → `Failed`。响应体读取上限 256 KiB（防内存放大）。

边界（诚实注记）：地区与阻断证据抽取用缺省规则（`region = None`、`block = []`——不虚构证据）；真服务规则（Netflix/Disney 地区线索、DRM/地区文案）归后续批次，经 `StreamingEvidenceRules` 注入。控制面端点与 CLI 归后续批次（运行态已经 `Runtime::get_streaming()` 暴露；本版 `streaming` 块不热重载）。

## profile / performance

- `profile: proxy|game|web`：**缺省填充**展开——groups 空则建组（proxy=`auto`、game=`game-auto`(slo p95 80ms/loss 2%)、web=`web-auto`），rules 空则填模板（game=8 个游戏平台域 suffix、proxy/web=geoip CN），game 补 padding(bucket)+timing(10ms) 混淆、web 补 `egress_pool.enabled=true`；显式配置恒优先、再展开幂等。三选一即运行见 `examples/profile-*.yaml`。
- `performance.relay_buffer`：TCP relay 双向缓冲字节数，`1..=1048576`（缺省 8192）；进程级启动期一次，变更需重启。

## 环境变量

| 变量 | 缺省 | 说明 |
|------|------|------|
| `RILLANE_CONFIG` | `config/rillane.yaml` | rillaned 配置路径 |
| `RILLANE_CAPTURE_LOGS` | 关 | 配合 `telemetry.enable_tracing=true` 捕获进程日志供 `GET /logs`（`rillanectl diagnose`） |
| `RILLANE_MESH_ALLOW_PLAINTEXT` | 关 | TCP mesh 数据面明文放行（仅开发） |
| `RILLANE_MESH_UDP_ALLOW_PLAINTEXT` | 关 | UDP mesh 数据面明文放行（仅开发；与上门独立取或） |
| `RILLANE_MESH_MTLS` | `false` | mTLS 环境配置总开关（false/缺省 = 不从环境装配 mTLS） |
| `RILLANE_MESH_MTLS_CA/_CERT/_KEY` | — | 证书三件套路径 |
| `RILLANE_MESH_MTLS_SERVER_NAME` | `rillane` | rustls 验证 server_name |
| `RILLANE_MESH_MTLS_REQUIRE_CLIENT_AUTH` | `true` | 强制客户端证书校验（生产保持开启；绕过须 `RILLANE_MESH_ALLOW_NO_CLIENT_AUTH=1`） |
| `RILLANE_MESH_ALLOW_NO_CLIENT_AUTH` | 关 | 开发环境绕过客户端证书校验（与上门互斥的逃生门） |
| `RILLANE_MESH_MTLS_VERIFY_PEER_NODE_ID` | `true` | 校验对端证书 CN 与节点 ID 一致 |
| `RILLANE_MESH_MTLS_ALLOW_UNKNOWN_PEERS` | `false` | 允许未知节点证书 |
| `RILLANE_MESH_MTLS_REVOKED_NODES` | — | 内联撤销清单（CSV） |
| `RILLANE_MESH_MTLS_REVOKED_NODES_FILE` | — | 撤销清单文件路径（mtime 热加载；`GET /mtls/revoked` 可查生效面） |

SIP003 插件桥内部约定（`SS_LOCAL_*`/`SS_REMOTE_*`）不属配置面。mesh 证书工具链见 [mesh.md](mesh.md) 与 `rillanectl mtls --help`。
