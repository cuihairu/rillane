# 协议目录与选库证据记录（RIL-104）

本页是出口协议的编目事实源：每个协议要么「已评审准入」（带选库结论与
证据），要么「明确未准入」（装配期拒绝）。机器口径在
`crates/rillane-config/src/protocol_catalog.rs`（`CATALOG`）；本页小节
（`## <kind>`）是其证据锚点，由该模块的契约测试逐字段校验。用户面承诺
边界见 [PROTOCOLS](PROTOCOLS.md)；UDP 能力口径见构建期扫描
（`scan_udp_capability`，runtime）。

## 注册规范（Factory 注册阶梯）

一个出口协议从「有想法」到「进热路径」必须整梯走完，缺级即拒绝：

1. **选库评估记录**：在本页对应小节记录候选库版本、许可、平台、公开
   API、旁路/取消/统计与复用结论。「无可选库」的结论本身也要留证——
   无实现证据是自写前置，不是自写许可。
2. **目录条目**：`protocol_catalog.rs` 增加条目（状态、UDP 能力列、
   `Backend` 结论）；目录条目数 = IR 出口变体数，契约测试强制同步。
3. **IR 变体**：`EgressConfig` 增加变体（封闭枚举——未编目类型无法进
   入配置面）。
4. **连接器接线**：`rillane-protocols`/runtime 装配工厂，注册进构建
   match；未准入类型在装配期以稳定原因码拒绝——
   `config.egress.not_admitted`（已编目未准入）/
   `config.egress.unknown`（目录外类型）。
5. **验收**：真实对端验证、不支持组合明确拒绝、订阅字段双向转换样本
   （各协议接入项的统一验收，见根目录 `todo.md` RIL-105..134）。

**feature 裁剪**（RIL-040 档位延伸）：协议后端如需按档位裁剪（如
`proto-<name>` feature），未编入的构建在配置校验期以稳定原因码
`config.combo.unsupported` 点名拒绝——不进热路径，不做隐藏降级。当前
全部后端为主体档位默认编入；平台例外（如 WireGuard 的 android/
armv7-ohos 桩）在对应小节如实记录。

## 评估记录模板

每个已准入小节必含以下字段（契约测试逐项校验，缺字段即测试失败）：

- **结论**：选库 / 自写（自写必须以「无可选库」留证为前提）
- **版本**：版本要求（Cargo.toml）+ lock 实测版本
- **许可**：SPDX 表达式
- **平台**：支持面与例外（桩不静默）
- **公开 API**：使用的库/模块公开面
- **旁路**：能否旁路库内部 IO（自带拨号/加密不接受外部流时，池与拨号
  策略无法组合——如实记录）
- **取消**：建立期取消/截止是否可达库内（库不可中断要写明）
- **统计**：可观测点（失败以什么形态透出；无观测点如实记 unknown）
- **复用**：连接复用/预热/多路复用组合结论

## reject

- **结论**：自写（一行拒绝面——不需要也不存在第三方库选项）
- **版本**：仓库内实现（无第三方依赖）
- **许可**：本仓库许可（自写）
- **平台**：全平台（纯逻辑，无网络 IO）
- **公开 API**：`rillane_core::udp::RejectUdpConnector`、runtime
  `RejectFlowOutput`（crates/rillane-core/src/udp）
- **旁路**：不适用（命中即断流，无传输可旁路）
- **取消**：不适用（不建立任何连接，无建立期）
- **统计**：命中以 forward 层错误口径上报，不做网络观测
- **复用**：不适用
- UDP 面注册为静默丢弃连接器——广告/黑名单可拦 UDP 流而不阻塞整机构
  建（G0-5 同口径）。

## direct

- **结论**：自写（直连面无可选库）
- **版本**：仓库内实现（无第三方依赖）
- **许可**：本仓库许可（自写）
- **平台**：六平台（tokio TcpStream/UdpSocket 基础面）
- **公开 API**：`DirectConnector`（crates/rillane-protocols/src/outbound/direct.rs）、
  `rillane_core::udp::DirectUdpConnector`
- **旁路**：系统旁路由 rillane-platform 拨号策略承担（接口绑定/fwmark）；
  连接器自身不改系统路由——TCP socket 的 fwmark 不代表所有 UDP 拨号
  已防环（PROTOCOLS.md 同口径）
- **取消**：遵守建立期检查（OpenContext 取消/截止）
- **统计**：建立/失败经 EgressConnector 统一面，可观测
- **复用**：支持 pre_dial_direct 预热池（`DirectConnector::with_pool`，
  §2.5/D-6——投机预拨默认关）
- UDP 面：direct 直连数据报。

## socks5

- **结论**：选库 `tokio-socks`（TCP 面）；UDP 面自写——0.5.2 源码仅
  error/io/lib/tcp，无 udp 模块，无可选库（结论留证后自写，RIL-132）
- **版本**：要求 `0.5`，lock 实测 0.5.2
- **许可**：MIT
- **平台**：全平台（tokio 兼容面，纯 Rust；UDP 面同栈）
- **公开 API**：`tokio_socks::TcpStream`（CONNECT + 用户名/密码认证）；
  包装为 `Socks5Connector`；UDP 面自写 `Socks5UdpConnector`/`Socks5UdpRelay`
  （RFC 1928 §6 ASSOCIATE + §7 数据报帧头，同文件 outbound/socks5.rs）
- **旁路**：TCP 面库自带拨号——不能旁路其内部 socket 建立；传输池/拨号
  策略与库内建连不可组合（如实记录）；UDP 面自写——控制流与数据报
  socket 全在本仓，可组合
- **取消**：库 `connect` 无取消参数——取消面在超时与任务丢弃层，库内
  建连不可中断（如实记录）；UDP 面控制流随 relay 生命周期持有，drop
  即关闭 ASSOCIATE（RFC 1928 §7：控制流关闭即中继失效，对端可观测 EOF）
- **统计**：库无观测点——失败以 io::Error 形态透出（observed 口径）；
  UDP 面带来源校验/分片丢弃计数（foreign_dropped/frag_dropped）与丢弃日志
- **复用**：无连接池组合——每次 CONNECT 独立建连，不支持预热；UDP 面经
  `from_connector` 复用 TCP 连接器同节点配置（地址/凭据一致）
- UDP：出站 UDP ASSOCIATE 自写面已交付（目录 udp=true）——tokio-socks
  0.5.2 无 UDP 模块，无可选库结论留证后自写；来源验证（只接受中继端点
  数据报）、FRAG≠0 丢弃、控制流生命周期绑定均有真实对端契约测试。

## http

- **结论**：自写（CONNECT 隧道逻辑量小、传输组合需求高——库绑定反而受限）
- **版本**：仓库内实现；头解析用 httparse（公共件，非协议库）
- **许可**：本仓库许可（自写）；httparse MIT/Apache-2.0
- **平台**：全平台
- **公开 API**：`HttpConnector`（crates/rillane-protocols/src/outbound/http.rs；
  CONNECT 隧道、Basic 认证、可叠 TLS）
- **旁路**：自写面——TLS/传输组合经 TlsConnectorFactory，可组合
- **取消**：建立期检查
- **统计**：连接错误经统一面
- **复用**：无预热组合
- UDP：无（目录 udp=false）。

## shadowsocks

- **结论**：选库 `shadowsocks`（shadowsocks-rust 内核）
- **版本**：要求 `1.25`（default-features=false + aead-cipher + aead-cipher-2022），lock
  实测 1.25.0（shadowsocks-crypto 0.8.0）
- **许可**：MIT
- **平台**：全平台（纯 Rust，aead-cipher 特性集）
- **公开 API**：`ShadowsocksConnector::new` + shadowsocks crate 客户端层
  （ServerConfig 加密解析、TCP/UDP 数据面；
  crates/rillane-protocols/src/outbound/shadowsocks.rs）
- **旁路**：复用库的加密状态机但不让库自拨号——连接器在自有流上做协议
  包装，可与传输池组合
- **取消**：建立期检查；数据面随流取消（无独立阻塞段）
- **统计**：加密方法解析失败构建期点名；SIP003 插件模式为进程桥接——
  插件自身 IO 不在本仓观测点内（如实记录）
- **复用**：UDP 面复用 TCP 面同一份 server_config（`from_connector`）；
  插件（SIP003）模式 UDP 判负（SIP003 仅定义 TCP 数据面）
- **算法矩阵（RIL-131）**：承载算法随依赖编译面——v1 AEAD `aes-128-gcm` /
  `aes-256-gcm` / `chacha20-ietf-poly1305`；SS2022 `2022-blake3-aes-128-gcm` /
  `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`（特性
  `aead-cipher-2022`）。构建期点名拒绝：`none`（无加密不进数据面）、stream
  时代方法名如 `rc4-md5`（特性未编译）。SS2022 的 password 语义是 base64
  密钥，长度须与算法密钥长精确一致（aes-128 为 16 字节，aes-256/chacha20
  为 32 字节），构建期校验。六算法全部对真实 crate 服务端对端验收通过
  （TCP 往返+统计、UDP 往返+协议头解码地址、错密码静默、取消/资源释放），
  见 `crates/rillane-protocols/tests/shadowsocks_matrix_contract.rs`。
- **服务端面（RIL-134）**：复用同库 server 面——`ProxyListener`（TCP accept +
  handshake 解出目标 `Address`，解密流即 Flow io）与 `ProxySocket`
  （`UdpSocketType::Server` 数据报解包/封包）。自写无增益：密码学状态机
  正确性归库（客户端/服务端同一加密核，RIL-131 六算法已在该 server 面真
  实对端验收双向）。入库角色：`ShadowsocksIngress`（TCP 面全量 + UDP 面
  随 `udp.enabled`/`udp_enabled` 门），SIP003 插件服务端面未交付（点名）；
  method/password 校验与 egress 同口径（none/未编译面点名拒绝、SS2022
  base64 密钥形状）；UDP 会话生命周期归 `UdpSessionTable`（与 socks5
  ASSOCIATE 同机制：粘滞路由、空闲回收、链路失败吊销）。

## shadowsocks-shadow-tls

- **结论**：自写载具（RIL-110）——无可用后端。评估扫描（2026-11-17，crates.io API + GitHub 源码核对）：官方 `shadow-tls` crate（ihciah/shadow-tls，
  registry 最高 0.2.20，MIT，最后发布 2023-04-18——三年半未更新）是唯一 registry 发布的 ShadowTLS 工件，且不可嵌入本仓：(1) lib 根带
  `#![feature(impl_trait_in_assoc_type)]`——仅 nightly 可编译，本仓门禁跑在 stable 工具链上；(2) 底座是 monoio（thread-per-core io_uring）而非
  tokio——本仓数据面端到端 tokio，且其公开 API 是监听转发二进制面（`ShadowTlsClient::new(listen_addr, target_addr, …)` + `serve()`），没有可包成
  EgressConnector/IngressEndpoint 的流级 connect/accept API；(3) v3 另需 rustls 0.20 fork（`rustls-fork-shadow-tls
  0.20.9-mod.2`）签 session_id——为载具引入第二套陈旧 TLS 栈与共享 rustls 0.23.46 面并存，代价失当。registry 检索其余命中的只是同一项目的 rustls/monoio fork——无
  其他 ShadowTLS 协议库。结论=自写，以官方协议文档与源码为线格式基准（ihciah/shadow-tls tag `v0.2.20` 浅读 2026-11-17：`docs/protocol-en.md`（v2 规格）+
  `src/helper_v2.rs` + `src/server.rs` `relay_v2`/`copy_until_handshake_finished` + `src/client.rs`
  `relay_v2`/`connect_v2` + `src/util.rs` 封帧常量）。
- **版本**：仓内实现（无第三方协议依赖）；ShadowTLS **仅 v2**。v1 点名拒绝——官方最后实现停在 v0.1.4，其握手后流量为无帧裸内层数据、无主动探测防御（官方设计文档以 v2 为其替代）。v3 点名拒绝——抗劫持
  机制不交付：4 字节 session_id HMAC、ServerRandom 提取 + 对每个握手服务器帧的 XOR SHA256(PreSharedKey+ServerRandom) 变换、双向 4 字节流 HMAC、
  muddled-request 回退、strict 模式仅 TLS1.3 握手中继。载具 rustls fork 0.23.46 / tokio 全仓已钉；客户端 v2 无需 TLS 库 fork（挑战经后握手写侧流包装注入，不改
  rustls）。
- **许可**：仓库许可（自写）
- **平台**：随目标平台 TCP 支持（纯 TCP 载具——无 QUIC/io_uring 面）
- **公开 API**：`ShadowsocksShadowTlsConnector`（crates/rillane-protocols/src/outbound/shadowtls.rs——SS TCP 面承载于 v2 载具，经
  `ProxyClientStream::from_stream`（shadowsocks crate 流注入构造器）组合）+ `ShadowTlsIngress`（
  crates/rillane-protocols/src/inbound/shadowtls.rs——向所配握手站点中继握手、按 v2 挑战应答切换、切换后流交给所配内层数据服务器）。无任何 UDP 面：ShadowTLS 不承载
  UDP（mihomo 仅在 SS TCP 面建模 shadow-tls 插件），SS 节点经 shadow-tls 承载不配 UDP 连接器。
- **旁路**：载具自有 TCP 连接（普通拨号）——无底层 socket 旁路。载具本身无寻址面；目标寻址归内层协议——这就是组合边界（Shadowsocks 在内，其路由/fake-ip 语义不变）。
- **取消**：开局段检查（拨号 + TLS 握手 deadline）；切换后中继为两个双向 copy 半程——任一端丢弃即收束连接（对端可观测释放）
- **统计**：经统一 EgressConnector 面的中继字节计数（FlowReport）；切换结局具名（switched / 无辜中继 / 畸形记录）——协议无逐包观测点
- **复用**：每条内层 SS 流一条载具连接（官方 v2 无多路复用）；无预热组合
- **交付边界（线格式忠实 v2，点名拒绝）**：挑战 = HMAC-SHA1 以 password 为键、对握手站点发往客户端的每个字节计算、截断 8 字节、握手完成后前置进首条伪 application-data 记录（0x17，版本
  字节 0x03 0x03）；服务端保留最近 10 个哈希窗口（容忍在途竞态），3 条不匹配 app-data 记录或任一畸形记录形（首记录须 0x16、记录主版本 0x03、次版本 ∈ {0x01, 0x03}）后永久回退无辜中继；切换
  后数据双向伪记录封帧，记录以官方 4096 字节 copy 缓冲定尺寸（内容 ≤4091 字节；首条客户端记录在内层数据前携 8 字节挑战）。通配 SNI / 多 SNI 分流不交付（单一所配握手站点）；v3 strict 模式不交付；
  无辜访客须到达真实握手站点（这是主动探测防御——验收覆盖）。

## vmess

- **结论**：自写（本仓现状；如出现维护良好且许可兼容的第三方库，按
  注册规范重走评估阶梯）
- **版本**：仓库内实现（无第三方协议库）
- **许可**：本仓库许可（自写）
- **平台**：全平台
- **公开 API**：`VmessConnector`（crates/rillane-protocols/src/outbound/vmess.rs；
  限 AEAD、alter_id=0——legacy MD5 拒绝，构建期点名）
- **旁路**：自写面与 TLS/WS/gRPC/H2 传输工厂组合
- **取消**：建立期检查
- **统计**：security/network 白名单构建期校验；握手错误经统一面
- **复用**：无预热组合；UDP 面（仅 network=tcp）复用同一节点配置
- UDP：仅 network=tcp（ws/grpc/h2 的 UDP 面未实现，构建期扫描判负）。
- **服务端面（RIL-137）**：评估扫查（2026-11-16，crates.io API 检索 `vmess` + 元数据/tarball 核验）——不存在轻量 VMess 服务端库 crate。vmess-rs 0.0.0（
  MIT，2026-07-17 发布）自称「lightweight VMess inbound proxy server」，但整个 crate 仅 869 字节、**零依赖**（无 AES/HMAC/crc32/tokio）且无仓库——是
  占位桩不是实现；下载量 26。tobira 0.4.0（2026-06-22）为 VMess relay，但 **AGPL-3.0-or-later**（与本仓 Apache-2.0 许可不兼容，与 trojan 族 GPL 判定同口径
  ）且仅二进制（`path = "src/main.rs"`，无 lib target），拖整个应用内核（clap/toml/notify/reqwest/hyper/h2/tokio-tfo）。既有留证判定原样沿用：xray-rs
  1.0.3 单包无特性门 1192 文件内核移植（RIL-136 已拒）；shoes 0.3.2 应用面模块私有；corduit 0.3.8 许可非标；jets 0.4.3 无 VMess 入站；meow-proxy 仅出站。结论=自
  写，与仓内经真实对端互验的客户端面（outbound/vmess.rs，仅 AEAD/alter_id=0）镜像互源：封头 `authID(16) ‖ 长度块 AEAD-GCM(18, AAD=authID) ‖
  connNonce(8) ‖ 头块 AEAD-GCM(AAD=authID)`（KDF 盐序同 xray kdf.go，cmdKey = MD5(uuid ‖ 盐)）；authID 校验走 AES-128-ECB 单块解密 →
  `[8B unix BE][4B rand][CRC32-IEEE 4B]`，CRC 校验 + ±120 秒时间窗 + 已见 authID 防重放缓存；明文头 `[0x01][reqIV 16][reqKey
  16][V][option][(pad<<4)|security][0x00][CMD][port BE][ATYP addr][padding][FNV1a32]` 带校验和；响应头 = 两段 AES-128-GCM（密钥自
  `SHA256(reqKey/reqIV)[:16]` 派生，resp len/resp pay 盐），载荷首字节回声 V；数据块 `[掩码后 2B BE 长度][AEAD(明文)][明文 padding]`，SHAKE128(iv)
  流（先抽 padding `%64` 再抽掩码，逐块次序固定），nonce `[2B BE 计数器 ‖ iv[2..12]]`，空块 = 半关闭；UDP CMD 0x02 = 单连接单目标 raw 面，每数据报一块双向。服务端两种
  AEAD security（0x03/0x04）均接受——客户端自选，无配置旋钮；option 固定为客户端面的 `0x0D`（chunk+mask+global padding），其余点名拒绝。服务端 ws/grpc/h2 载体未交
  付（RIL-137 口径为 tcp 面）。入库角色：`VmessIngress`（无 TLS——VMess AEAD 头即认证面）；UDP 会话归 `UdpSessionTable`。

## vless

- **结论**：VLESS 协议面自写；REALITY 传输面选库 `rustls` 的
  cfal/rustls fork——上游 049d39b9（0.23.46）+ 5 个 REALITY 提交
  （client hooks / server hello 构造 / 隔离加固 / rebase 验证），
  以 `[patch.crates-io]` 固定 rev `d17d0fc304c03fe6e2c96ade6cd39c33b951c3af`
  全仓换用。fork 的 REALITY 面显式不认证对端（认证与证书策略留给调用
  方）——认证（x25519 + HKDF + AES-GCM session-id seal/open，格式同
  xray REALITY 规范）与证书绑定由 rillane-protocols 自写装配（RIL-107）。
  备选评估在案：xray-rs（abc15018045126）1.0.3 仅 279 行加密原语
  （derive_auth_key/seal_session_id），无 TLS 传输与 ClientHello 构造
  ——不可作传输后端（其 MIT 认证格式作参考）；shoes（cfal）0.3.x
  REALITY 完整（2940 行）但 `mod reality` 私有、无库面——不可作后端；
  xray-rust（aimalygin）0.10.0 有客户端面 + Go oracle 向量严谨，但
  MPL-2.0 许可、不在 crates.io、无服务端面、重依赖（quinn/h3/ml-dsa）
  ——备选在案不取；reality-rs（YC-Lammy）为死占位。
- **版本**：要求 `rustls = "0.23"` + `[patch.crates-io]` git pin
  `d17d0fc3`（fork 内版本保持 0.23.46）；lock 实测 rustls 0.23.46
  （fork 源）、aws-lc-rs 1.18.1
- **许可**：Apache-2.0 OR ISC OR MIT（上游 rustls 同许可，fork 未改许可）
- **平台**：全平台；REALITY 记录层填充依赖 aws-lc-rs 后端（见下
  提供者约束），需 C 工具链——本机与 CI 实测构建+测试通过
- **公开 API**：VLESS 面 `VlessConnector`
  （crates/rillane-protocols/src/outbound/vless.rs）；REALITY 面 fork 的
  `ClientHooks`（start_key_exchange/session_id/server_hello）+
  `ClientConnection::new_reality`（拒绝 TLS1.2 配置）、
  `PreparedServerHello::new`（校验目标形 ServerHello——仅 TLS1.3、
  session_id 32 字节回显相等、禁 HRR/PSK/early-data/未知扩展、套件白
  名单三件、只替换目标 key-share 字节）+ `ServerConnection::new_reality`
  （拒绝 ALPN/客户端认证/early-data/分片设置非零）
- **旁路**：无旁路——fork 拥有 ClientHello 字节级构造与记录层填充
  （REALITY 本体所在）；拨号与目标连接仍由 rillane 组合（与既有 TLS
  面同构）
- **取消**：fork 连接面是标准 tokio AsyncRead/AsyncWrite——建连取消
  在任务丢弃层（与既有 TLS 面同口径，如实记录）
- **统计**：VLESS 面同前；REALITY 握手失败以 rustls `Error` 命名错误
  透出（如 `PeerIncompatible::RealityUnsupported`——session_id 回显
  不等/短 id 不匹配即此形态），不静默降级
- **复用**：无预热组合；REALITY 连接禁 resumption/early-data/压缩
  （fork 显式禁用——每连接一次完整握手），如实记录；UDP 面（仅
  network=tcp）同节点配置
- **提供者约束**：REALITY 双面的握手指令流（finish_reality →
  send_reality_record → encrypt_with_padding）按目标真实记录长度做
  记录层填充；`encrypt_with_padding` 默认实现拒绝非零填充，仅
  aws_lc_rs 后端实现——REALITY 连接显式传入 aws_lc_rs provider，
  与全局 ring 默认 provider 共存（按配置显式传入，不影响既有 TLS 面）
- **指纹诚实声明**：fork 用 rustls 自身编码构造 ClientHello——是
  rustls 形指纹，非 uTLS 浏览器克隆；防探测强度弱于 uTLS 面；订阅
  client-fingerprint 不入 IR（转换报告点名损失，宁缺毋滥）
- **角色边界**：仅出站客户端（`Vless { reality }` 装配）；fork 的
  服务端面（PreparedServerHello/ServerConnection::new_reality）用于
  测试真实对端；rillane 入站面不编目 REALITY 监听。合法组合：
  reality 必带 public_key，short_id 可选；flow 精确接受
  `xtls-rprx-vision`（RIL-108 已交付——仅 tcp + TLS/REALITY，UDP 拒绝；
  其余 flow 取值照旧拨号期点名拒绝，防静默降级）
- UDP：仅 network=tcp（ws/grpc/h2 的 UDP 面未实现，构建期扫描判负）；
  vless+reality 的 UDP 面走 VLESS UDP 面（RIL-107 放开 gate）。
- **服务端面（RIL-136）**：评估扫查（2026-11-16，crates.io API 检索 `vless`/`xtls` + 仓库/tarball 核验）——不存在轻量 VLESS 服务端库 crate。xray-rs（
  abc15018045126）1.0.3（2026-10-05 发布；MIT）实为完整 1:1 Xray-core 移植——RIL-107 记录的「仅加密原语」只描述其 REALITY 传输面——且其
  `proxy/vless/inbound` Handler 确有可组合形状的面（`handle_connection(BoxStream, SocketAddr) -> InboundResult{stream, session}`：
  请求头解码 + UUID 校验 + 响应头写出；CMD 0x02 原样交回流，长度前缀数据报中继留在调用侧）。不采纳：该 crate 为单包无特性门（无 `[features]` 段，已发布 1192 文件）——引入即拖整个内核进工作区
  （两套 TUN 栈 `tun`+`tun-rs`、`ipstack`、Windows `wintun`、`tokio-tungstenite`、prost/pb 机器、clap），只为换一副本仓客户端面已逐字节实现、并经真实 Xray
  对端校验（RIL-107，含 ATYP=3=IPv6 纠偏）的线格式镜像。备选留证：meow-proxy 0.29.0（MIT）仅出口面（「Outbound proxy protocol implementations ... for
  the meow-rs kernel」）；jets 0.4.3（Apache-2.0，clash-rs 族）只有 `inbound-http`/`inbound-tun`——无 VLESS 入站；corduit 0.3.8 许可为非标
  准；shoes 0.3.2（MIT）为应用面且模块私有。结论=自写，与仓内已验收客户端面（outbound/vless.rs）镜像互源：请求 `[0x00][UUID 16B][OptLen][addons][CMD 0x01 TCP
  / 0x02 UDP][Port BE][ATYP addr]`（ATYP 1=v4 / 2=域名 / 3=v6，xray 口径），UUID 16 字节等值认证（恒时比对），中继前写响应头
  `[Version][OptLen][Opt]`，UDP 单连接单目标、双向 `[2B BE len][payload]` 帧；Vision/REALITY 服务端组合另验（RIL-136 另验口径）。入库角色：
  `VlessIngress`；UDP 会话归 `UdpSessionTable`。

## vless-xtls-vision

- **结论**：分帧自写（RIL-108）——无可用后端。评估清扫（2026-11-16，
  crates.io API 查询 `xtls`/`vision`/`xray` + GitHub 核实）：crates.io
  无任何 crate 以可复用库面交付 XTLS Vision（xtls-rprx-vision）分帧；
  XTLS-Fork/Rust 为死占位（1 commit、0 star、仅 README）；xray-wasm
  （xrayTun）以纯 Rust 重写 VLESS+Vision+REALITY 但交付形为 wasm32-wasip2
  组件（wasmtime 下运行），非进程内原生库面；xray-rust（aimalygin）有
  Vision 但 MPL-2.0 且不在 crates.io（与 RIL-107 评估同款阻碍——记为参考
  不取）；xray-rs（abc15018045126）1.0.3 仅密码原语无分帧（RIL-107 已在
  案）；jets 为 Java 实现。分帧因此在 rillane-protocols 自写，语义以
  Xray-core 源码为准（2026-11-16 浅克隆精读：`proxy/proxy.go`
  TrafficState/VisionReader/VisionWriter/XtlsFilterTls/XtlsPadding/
  XtlsUnpadding，`proxy/vless/encoding/{encoding,addons}.go`，
  `proxy/vless/outbound/outbound.go`），符合"无可用后端结论留证后才
  允许自写"；cfal/rustls fork 不动（Vision 在 TLS 之上，无需 TLS 层
  配合——direct 直传切换只要求持有外层 TLS 之下的裸 TCP socket，
  rillane 本就持有）。
- **线规格**（源码核实）：请求 addons 以 protobuf `Addons{Flow=1}`
  携带 flow 串（`0x0A 0x10 "xtls-rprx-vision"`，OptLen=18；其余 flow
  维持 OptLen=0）。填充帧：每方向首帧前置一次 16 字节用户 UUID，随后
  `[command(1) contentLen(2 BE) paddingLen(2 BE)] + content + padding`。
  命令：Continue=0x00（后续还有帧）、End=0x01（填充结束，流量留在
  外层 TLS 之内）、Direct=0x02（双侧停帧并切到外层 TLS 之下的裸 TCP
  socket）。填充预算（testseed 缺省 `[900, 500, 900, 256]`）：content
  < 900 且长填充 → `rand(0..500) + 900 - content`，否则 `rand(0..256)`；
  上限 `2048 - 21 - content`。
- **状态机**：上行写侧在过滤窗（8 包）内边填充边嗅探应用流量的内层
  TLS 记录；ServerHello 携带 TLS1.3 supported_versions 扩展即置位
  EnableXtls；首个完整内层 ApplicationData 记录（`17 03 03`、长度
  自洽）随后发出 Direct 并切到裸 TCP 直写。内层非 TLS 或 TLS1.2 的
  流量在过滤窗后以 End 收束填充，全程留在外层 TLS 之内。下行读侧
  镜像：UUID 门控逐帧解析，Continue 继续，End 回归普通 TLS 读，
  Direct 切裸读。
- **角色边界**：仅出站客户端，flow 精确等于 `xtls-rprx-vision`
  （其余取值照旧点名拒绝）；须 network=tcp 且叠加 TLS/REALITY 面
  （外层 TLS 须 TLS1.3——握手后校验，与 xray 同口径）；vision 下
  UDP 命令拒绝；不入池（仅 inline 路径——直传切换与池借出语义不
  相容）。

## xhttp

- **结论**：自写传输面（RIL-129）——无可用后端。评估扫查（2026-11-16，
  crates.io API 查询 `xhttp`：6 项无一承载 XHTTP 传输——代理安装器、
  Web SDK、面板 API 客户端、HTTP/1.1 客户端/服务端库、两个占位；
  GitHub 核验：jacek4yang/rust-xhttp 是线格式兼容的 XHTTP **服务端
  守护进程**（`src/main.rs` 入口 + 安装器 + systemd 生命周期，无库面、
  未发布 crates.io、单作者 pre-1.0、无安全审计）——仅服务端，不能充当
  出站客户端；jets 是规则隧道二进制）。故按 Xray-core 源码真源自写
  （浅克隆读 2026-11-16：`transport/internet/splithttp/{config,dialer,
  client}.go`——请求/URL 塑形、模式判定、POST 语义对照 dialer 与 client
  实现逐项核验）。
- **版本**：仓内实现；载具 h2 0.4.19 + rustls fork 0.23.46 全仓已 pin
  （无新依赖）
- **许可**：仓库许可（自写）
- **平台**：随既有 TLS+H2 面（全平台）
- **公开 API**：`xhttp_tunnel`（crates/rillane-protocols/src/outbound/
  xhttp.rs）——TLS+H2 io 入、AsyncRead+AsyncWrite 双工出；以
  `network: "xhttp"` 接入 VLESS
- **旁路**：连接器自持 TLS+H2 会话（与 h2 传输同形）；请求目标携带节点
  path/host，无底层 socket 旁路
- **取消**：开工期校验；下行 EOF / 上行 POST 失败毒化隧道（具名错误），
  中继在统一面收束；传输租约在中继结束时归还弃置（h2 连接归隧道驱动
  任务所有——与 h2 同一「不入池」边界）
- **统计**：字节量经统一 FlowReport；POST 失败按状态行具名；session/seq
  面貌由镜像对端在验收中逐项断言
- **复用**：stream-one 整条中继单 H2 请求；packet-up 单 H2 连接同时承载
  GET 下载流与全部 POST 上行（无预热组合）
- **模式与参数**（对照 dialer.go/client.go 核验）：承载 `auto`/
  `packet-up`/`stream-one`；TLS+H2 且无 REALITY、无 download settings 时
  auto 判为 packet-up（xray 自身判定）。已交付线形状——下载
  `GET {path}{session}` → 200，响应体流即下行；packet-up 上行
  `POST {path}{session}/{seq}`（seq 自 0，body=分块，Content-Length 置位，
  每个 POST 期望 200；非 200 按状态具名毒化隧道）；stream-one 单条
  `POST {path}`（无 session 段）+ `Content-Type: application/grpc`，
  上行体开放（关闭即 EOS），响应体即下行。session id 为不透明随机串
  （path 放置，xray 缺省放置）。不承载——点名拒绝：`stream-up`（须
  download settings 第二连接）、HTTP/3 与 HTTP/1.1 载具（TLS 拨号强制
  ALPN h2）、xmux、browser dialer、填充 obfs（XPaddingObfsMode；零填充
  服务端合法，客户端不发送）、session/seq 的 cookie/header 放置（仅
  path 放置——xray 缺省）。
- **角色边界**：仅 VLESS 载体（vmess+xhttp 由 vmess network 白名单构建期
  拒绝；reality/vision + xhttp 由既有 tcp-only 门拒绝）；恒叠 TLS
  （h2-over-TLS 语义，与 grpc/h2 同规则）。订阅面：vless 节点
  `network: xhttp` + `xhttp-opts: {mode, path, host}`，双向转换逐字段。

## trojan

- **结论**：自写（协议面小、传输组合需求高）
- **版本**：仓库内实现
- **许可**：本仓库许可（自写）
- **平台**：全平台
- **公开 API**：`TrojanConnector`（crates/rillane-protocols/src/outbound/trojan.rs；
  恒叠 TLS，TCP/WS/gRPC/H2 组合）
- **旁路**：TLS 经 TlsConnectorFactory（rustls）
- **取消**：建立期检查
- **统计**：tls=false 构建期点名拒绝；握手错误经统一面
- **复用**：无预热组合；UDP 面（TLS + network=tcp）同节点配置
- UDP：仅 TLS + network=tcp。
- **服务端面（RIL-135）**：无可选可接线后端——crates.io 全部 Trojan 协议 crate 均 GPL-3.0-only（`trojan`/`trojan-rs` 0.6/0.18 全家族含
  `trojan-server`/`trojan-proto`/`trojan-auth`、`nsproxy-trojan-proto` 0.4），与本仓 Apache-2.0 不兼容；且 `trojan-server` 面为整装
  `run(config)` 监听循环，不可组合进 `IngressEndpoint`。「无可用库」结论留证于此，作为自写前置：TLS 走 tokio-rustls（测试 rcgen 自签夹具），口令 = SHA224 hex 恒时比对
  （core `constant_time_eq`），TCP 请求帧 `[56-hex][CRLF][CMD][ATYP addr port][CRLF]`（CMD 0x01 CONNECT / 0x03 UDP ASSOCIATE——无
  应答，镜像参考实现直进 UDP_FORWARD 循环的口径；UDP 数据报走同一条 TLS 流，帧形 `[ATYP addr port][len][CRLF][payload]`），帧原语与仓内客户端面（
  outbound/trojan.rs）镜像互源。入库角色：`TrojanIngress`；UDP 会话归 `UdpSessionTable`（与 socks5 ASSOCIATE 同机制）。

## anytls

- **结论**：选库 `anytls`（ssrlive/anytls-rs）——客户端/服务端双面库；
  备选 anytls-rs（jxo-me，同名不同仓）评估在案：0.5.4 后自 2025-11 未再
  发版，维护弱于前者——取活跃维护者。角色边界：出口客户端本项装配（RIL-106）；
  服务端面库内可用（Session::new_server + run + accept_stream + read_auth），
  rillane 入站面未编目 AnyTLS 监听——真实对端验收即以库自带服务端面承载
- **版本**：要求 `0.5`，lock 实测 0.5.4（2026-11-11 发版；2026-04 首版
  以来 36 个版本，活跃维护）
- **许可**：MIT
- **平台**：全平台（纯 Rust，tokio/rustls 栈，edition 2024）
- **公开 API**：`Client::new(dialer, padding, idle_timeout, max_session_age)`
  + `create_stream()`（内建 idle 会话池）；`StreamIo`（AsyncRead/AsyncWrite
  适配）；`write_auth_with_client_id`（会话认证）；UoT 面
  `uot_sentinel_destination`/`UotRequest`/`uot_encode_packet`/
  `uot_get_packet_from_stream`；包装为 `AnytlsConnector`/`AnytlsUdpConnector`
  （crates/rillane-protocols/src/outbound/anytls.rs）；测试对端用服务端面
  `Session::new_server`/`run`/`accept_stream` + `read_auth_with_client_id`
- **旁路**：库不拥有拨号与 TLS——`Dialer` 闭包由调用方供给，本仓经
  TlsConnectorFactory 组合（skip_cert_verify/sni 可控）；会话帧/多路复用/
  填充在库内（不旁路，如实记录）
- **取消**：`Client::shutdown`；库导出 tokio-util CancellationToken；流
  drop → FIN 关闭；会话认证读写无超时参数——建连取消在任务丢弃层
  （如实记录）
- **统计**：库面无统计观测点（traffic_status 是库自带 CLI 应用面，不入
  库 API）——失败以 io::Error 形态透出（observed 口径）；流量统计沿用
  FlowReport 上/下行字节（copy_bidirectional 口径）
- **复用**：会话复用是协议本体——Client 内建 idle 会话池（idle_timeout/
  max_session_age 参数化），`create_stream` 优先复用空闲会话开新流，
  无需外接连接池
- UDP：库 uot 特性（UDP-over-TCP，按库实际能力交付）——上行
  `uot_encode_packet(UotMode::Datagram, dest, payload)`、下行
  `uot_get_packet_from_stream`，会话流首写 sentinel destination +
  UotRequest 声明数据报模式；目录 udp=true。订阅侧 alpn/
  client-fingerprint 不入 IR（转换报告点名损失，宁缺毋滥）。

## hysteria

- **结论**：自写（RIL-109）——无可用后端。评估扫查（2026-11-17，crates.io
  API + GitHub 源核验）：crates.io 不存在名为 `hysteria` 的 crate（404），
  注册表 "hysteria" 查询只出 Hysteria **2** 产物（仓内在用 `hysteria2`
  0.1.6 v2 客户端、`rsteria2` 0.1.1 v2 客户端与无关工具）——无任何 v1。
  GitHub 扫查同样全为 v2：协议相关命中皆是 Hysteria2 客户端/服务端重写
  （`xray-rust` MPL-2.0 且不在 crates.io——按 VLESS 评估口径以许可证 +
  供应链判负；`rusteria` v2 服务端、无 license 字段；`crapthings/hysteria-rust`
  v2 已在 RIL-138 判负；`differs/RUST-HYSTERIA`、`Ashrafty/miro`——0-1 star、
  无 license 字段、无发布已死、不在 crates.io）。维护中的上游
  （apernet/hysteria）为 Go、MIT——无任何可从 Rust 链接之物。结论=自写，
  以官方 v1 源码为线格式地面真值（apernet/hysteria tag `v1.3.5` 浅读
  2026-11-17：`core/cs/protocol.go` + `core/cs/client.go`/`server.go` +
  `core/pktconns/obfs/obfs.go` + `app/cmd/client.go`）。
- **版本**：仓内实现（零第三方协议依赖）；线版本字节 `0x03`（v1.3.5
  `protocolVersion`，控制流首字节）；载具 quinn 0.11.9 / rustls fork
  0.23.46 已由 RIL-133/RIL-107 全工作区钉版
- **许可**：仓库许可（自写）
- **平台**：以目标平台 QUIC（quinn 生态）支持为准——与 hysteria2 同面
- **公开 API**：`HysteriaConnector`/`HysteriaUdpConnector` +
  `HysteriaIngress`（路径 crates/rillane-protocols/src/outbound/hysteria.rs +
  inbound/hysteria.rs，已交付）——认证握手走控制流（版本字节 + 官方 `struc` 形状的
  大端结构（该库默认大端打包，v1 线结构不带端序标签）：clientHello{Rate SendBPS/RecvBPS u64, AuthLen u16, Auth} →
  serverHello{OK, Rate, Message}；`OK=false` → QUIC 应用错误码 2 auth
  error）；TCP = 逐流 clientRequest{UDP=false, HostLen u16, Host, Port u16}
  → serverResponse{OK, UDPSessionID u32, Message}；UDP =
  `udpMessage{SessionID u32, HostLen u16, Host, Port u16, MsgID u16,
  FragID u8, FragCount u8, DataLen u16, Data}` 走 QUIC 不可靠数据报，
  按 MsgID 重装配（v1 `defragger` 语义）；QUIC 应用错误码 0 generic /
  1 protocol / 2 auth
- **旁路**：连接器自持 QUIC 会话（quinn）——不做底 socket 旁路；UDP
  数据报按包在协议头携带真源地址（与 hysteria2 同面）
- **取消**：开启前检查 + 显式拨号超时（15s，single-flight 持锁与
  hysteria2 同口径）；v1 协议无具名会话收束——TCP 收搬运流、UDP 收
  QUIC 连接即释放面
- **统计**：官方 v1 无逐包观测点——仅会话计数（外来会话丢弃/分片丢弃），
  与 hysteria2 同口径
- **复用**：单条 QUIC 连接承载控制流 + 全部 TCP 请求流 + 全部 UDP 数据报
  （single-flight 建连 + 复用、出错失效重连——与 hysteria2/TUIC 同形）；
  无预热组合
- **交付边界（构建/拨号期点名拒绝）**：传输面 = 原生 UDP 上的 QUIC——
  v1 的可插拔包传输（`obfs` XPlus sha256(key‖salt) XOR 载荷、`wechat`、
  `faketcp`）不交付（换整个 QUIC 载荷——与 hysteria2 salamander 同判负
  族）；Brutal 拥塞控制不交付（用 QUIC 缺省 CC；hello Rate 字段如实
  携带，不伪装带宽协商）；端口跳跃接受不消费（与 hysteria2 mport 同）；
  ACL 路由、ACME、流量统计 API 不交付。ALPN 在 v1 是配置旋钮（客户端
  `NextProtos: []string{config.ALPN}`，TLS 最低 1.3，`app/cmd/client.go`）
  ——仓内面钉缺省 `hysteria` 且要求 TLS 1.3。

## hysteria2

- **结论**：两面皆自写（RIL-138 起）——`hysteria2` crate 已出依赖树。
  沿革：RIL-133 曾选库 `hysteria2` 0.1.6（MulanPSL-2.0）承载 TCP 面、
  官方 UDPMessage 数据报面自写（crate 无数据报公开 API，评估留证见 UDP
  行）。出库理由：crate 的 `connect()` 只回 `Connection`——`quinn`
  Endpoint 句柄是局部变量、随 connect 返回 Drop（Endpoint 收束连带全部
  连接，TCP 面端到端即死，连接复用无从谈起）；自写面以 `RetainedConn`
  保活端点句柄规避，线格式与已互验面镜像互源。QUIC 载具单版本入锁
  （quinn 0.11.9 / h3 0.0.8 / h3-quinn 0.0.10）。
- **版本**：仓内载具版本（quinn 0.11.9、h3 0.0.8、h3-quinn 0.0.10，lock
  实测）；已出库的 `hysteria2` crate 曾为要求 `0.1.6`、lock 实测 0.1.6
- **许可**：仓内代码（随仓库许可）；已出库 crate 曾为 MulanPSL-2.0
- **平台**：以目标平台 QUIC（quinn 生态）支持为准
- **公开 API**：`Hysteria2Connector`/`Hysteria2UdpConnector`
  （crates/rillane-protocols/src/outbound/hysteria2.rs；TCP stream over
  QUIC + 官方 UDPMessage 数据报面——RIL-138 起两面皆自写）
- **旁路**：自写面自持 QUIC 会话——连接器不做底层 socket 旁路；UDP 面
  协议头逐包携带真实源地址（平台旁路语义由 UDPMessage 头承载，验收面
  逐字段断言）
- **取消**：建立期检查 + 连接器会话关闭面；UDP 面 relay drop 即 QUIC
  连接 close（对端可观收束，验收面计数）
- **统计**：无逐包观测点——loss 类统计不可用（不伪装游戏丢包率，
  mesh.md 观测口径同源）；UDP 面会话统计（外来会话丢弃/分片丢弃计数）
- **复用**：无预热组合
- UDP（RIL-133）：数据报面已交付。前置评估：hysteria2 crate 0.1.6 无
  数据报公开 API（网络帧格式模块全部私有，仅 connect/DuplexStream TCP
  面）——「无可选数据报 API」留证后按官方 PROTOCOL.md 自写：UDPMessage
  over QUIC 不可靠数据报（session/packet/frag 定界头 + varint 地址），
  认证复用官方 HTTP/3 /auth 面（状态码 233 + Hysteria-UDP 声明，未声明
  即点名拒绝）；分片/重装配与外来会话过滤，丢弃/中继计数可观测；载具
  quinn/h3/h3-quinn 与 crate 同源单版本入锁。obfs（salamander）换整个
  QUIC 载荷，UDP 面判负；mport 为 TCP 面重连策略不适用。验收：镜像对端
  契约测试（成功往返/双向分片/认证拒绝/无 UDP 拒绝/取消释放/统计/协议头
  源地址）。
- **服务端面（RIL-138）**：评估扫查（2026-11-17，crates.io API + GitHub 源核验）——不存在注册表发布的 Hysteria2 服务端库。hysteria2 0.1.6（RIL-133 时曾仓内承载
  TCP 客户端面的 crate，现已出库）按其自述即纯客户端库，且 RIL-133 已证其网络帧模块全部私有；rsteria2 0.1.1（2026-06-10，592 下载）同为客户端（"A clean async Rust
  client for the Hysteria2 proxy protocol"），crates.io 元数据无 license 字段（仓库 MIT）。crapthings/hysteria-rust v0.1.0-rc.7（MIT，
  活跃——2026-11-14 推送）是唯一真候选：`hysteria-transport` 确有可组合服务端面（`HysteriaServer` bind/from_endpoint、`ServerHandshake`、
  `AuthenticatedConnection` accept_bi/quinn()），CI 跑真实 Go 客户端/Rust 服务端互操作（对上游 v2.13.0）。四项判负：(1) 全工作区 `publish =
  false`——crates.io 无此 crate，采纳即 git-only 依赖、无注册表审计面（本仓唯一在先 git 依赖是 cfal/rustls fork，其来源为上游 + 5 个有记录的 REALITY 提交）；(2) 传
  递拖带 `hysteria-realm`（STUN/打洞/UPnP/NAT-PMP 栈）与 `hysteria-obfs` 入 protocols 包只为一个服务端面；(3) 成熟度——rc 级、首次发布不足半年、4 star，却要承载
  带认证的入口面；(4) 工具链耦合——edition 2024 / rust-version 1.91 把本仓门禁绑上外部仓库的 MSRV 政策。载具卫生已核验、**不是**判负项：本仓 `[patch.crates-io]` 的
  rustls 钉把他们的 crates.io rustls 0.23.46 重定向到 fork，quinn（0.11.9→0.11.12 搬升）、h3 0.0.8、h3-quinn 0.0.10 语义版本可统一——判负依据是供应链、拖
  带与成熟度。结论=自写，与仓内已互验的客户端线格式（outbound/hysteria2.rs，RIL-133）镜像互源：服务端 = quinn Endpoint 接受环 + HTTP/3 /auth 处理（校验 base64
  userpass → 状态码 233 + Hysteria-UDP 声明头回写；未启用 UDP 即不带声明——客户端面点名拒绝语义的服务端镜像）；TCP = accept_bi → TCPRequest（varint 地址）→ 拨目标
  → 双向搬运（响应/错误面同源镜像）；UDP = UDPMessage over QUIC 不可靠数据报（session/packet/frag 定界头 + varint 地址）→ 会话表 → 回程 UDPMessage。obfs（
  salamander）服务端面不交付（换整个 QUIC 载荷，与 RIL-133 客户端判负同口径）；masquerade/ACME/Brutal 带宽协商/流量统计 API 不交付（认证后裸拨号面为交付口径）。入库角色：
  `Hysteria2Ingress`；UDP 会话归 `UdpSessionTable`。

## tuic

- **结论**：自写（RIL-105）——无可用后端。评估扫描（2026-11-16，
  crates.io API + GitHub 源码核验）：EAimTY `tuic` 家族（`tuic`、
  `tuic-quinn`、`tuic-client`、`tuic-server`）**全部已发布版本均被
  yanked**（最高 5.0.0；crates.io max_version 回落 0.0.0 占位——作者已
  弃管该族），且整族 **GPL-3.0-or-later**——与本仓 Apache-2.0 工作区
  链接不兼容，无论维护状态如何都不可选。crates.io 上无其它以库形态提供
  TUIC 协议的 crate（"tuic" 查询 48 项，其余均为无关工具/占位）。维护中
  的 MetaCubeX/tuic fork 同为 GPL 且交付的是 client/server 二进制而非
  库。自写因此按官方 wire 规范进行（EAimTY/tuic master `SPEC.md`，与
  MetaCubeX fork `tuic/src/marshal.rs`/`protocol/*.rs` 源码交叉核对）。
- **版本**：仓库自写实现（无第三方协议依赖）；载具 quinn 0.11.9 /
  rustls fork 0.23.46 已由 RIL-133/RIL-107 全仓锁定
- **许可**：仓库许可（自写）
- **平台**：以目标平台 QUIC（quinn 生态）支持为准——与 hysteria2 同面
- **公开 API**：`TuicConnector`/`TuicUdpConnector`
  （crates/rillane-protocols/src/outbound/tuic.rs；TCP Connect 流面 +
  UDP Packet 数据报面，精确 TUIC v5）
- **旁路**：连接器自持 QUIC 会话（quinn）——无底层 socket 旁路；UDP 面
  协议头逐包携带真实源地址
- **取消**：建立期检查 + 显式拨号超时（15s，single-flight 持锁与
  hysteria2 同口径）；relay drop 发送 Dissociate（具名会话收束），会话
  关闭即 QUIC 连接收束（对端可观释放，验收面计数）
- **统计**：认证/流/数据报失败经统一 EgressConnector 面具名浮出；UDP 面
  会话统计（外来会话丢弃/分片丢弃计数）；协议无错误响应面——Connect 目标
  不可达由流收束形态承载（本仓镜像对端以流重置点名；对真实对端，干净
  零字节收束如实报告为空隧道，绝不伪装成功）
- **复用**：TUIC v5 天然多路复用——单条 QUIC 连接承载该节点全部
  Connect/Packet 面（single-flight 连接 + 复用，出错失效重连与 hysteria2
  同口径）；中继存续期 Heartbeat 数据报保活；无预热组合
- 版本边界（v4/v5）：仅 v5。TUIC v4（EAimTY/tuic 的 impl-0.6..1.0 分支
  线）是不同的 wire 协议——Authenticate 仅 32 字节 digest（无 UUID）、
  assoc_id 为 u32、Packet 无 pkt_id/frag_total/frag_id 字段、存在
  Response 命令；v5 帧为 UUID+TOKEN、u16 assoc_id、可分片 Packet、无
  响应命令。两者绝不静默互换：客户端只发 VER=0x05，镜像对端对 VER≠0x05
  具名拒绝，不存在 v4 代码路径。`congestion-controller` 非 `cubic`
  （bbr/new_reno）拨号期具名拒绝——自写面乘 quinn 缺省 cubic，不静默
  降级。
- UDP（RIL-105）：数据报面随客户端交付——官方 v5 Packet 命令 over QUIC
  不可靠数据报（native 模式；quic-stream 中继模式不承载），服务端按
  assoc_id 建 socket（full-cone 回包回卷），客户端侧分片/重装配（首片
  携带地址、后续片仅单字节 0xff None——经 marshal.rs 核验），Dissociate
  收束、Heartbeat 保活。验收：镜像对端契约测试（认证成功/错误 token 具名
  拒绝/v4 具名拒绝/TCP 往返/拨号失败收束/UDP 往返/分片/Dissociate 资源
  释放/统计/取消）。

## wireguard

- **结论**：选库 `defguard_wireguard_rs`（boringtun 内核）
- **版本**：要求 `0.11`，lock 实测 0.11.2
- **许可**：Apache-2.0
- **平台**：六平台主体；例外——android 与 armv7-ohos 为拒绝桩
  （defguard_boringtun 无平台支撑 / ohos 32 位 libc 字段冲突，见
  platforms/ohos/README.md），交叉编译不能证明可用
- **公开 API**：`WireguardConnector`/`WireguardUdpConnector`
  （crates/rillane-protocols/src/outbound/wireguard.rs；用户态承载）
- **旁路**：用户态 WireGuard 帧面按 allowed_ips 自管路由，不做系统
  接口接管
- **取消**：建立期检查
- **统计**：握手失败经统一面
- **复用**：会话保持 + persistent_keepalive
- UDP：数据报面（目录 udp=true）。

## snell

- **结论**：自写（RIL-111）——无可用 Rust 后端。评估扫查（2026-11-18，
  crates.io 注册表 + GitHub 真源核验）：注册表 “snell” 查询唯一命中
  `snells` 0.1.0（2021-11-26 发版、12.9KB、7 个版本全弃于 0.1.0、无
  license 字段、累计下载约 500）——占位符，不含任何协议 API。活跃的
  实现是 Go：sagernet/sing-snell（Apache-2.0/MIT，活跃维护）与闭源
  上游 Surge——Rust 侧无可链接物。结论 = 自写，线格式以真源
  sagernet/sing-snell master 为基准（2026-11-18 浅读：`snell.go` 常量、
  `crypto.go` Argon2id/AES-128-GCM、`snellv4/record.go` 记录封帧、
  `snellv4/client.go` 请求/应答面、`request.go` 负载布局、`address.go`
  目标握手数据、`internal/reuse/reuse.go` 应答分发），并与 sing-box
  `protocol/snell/outbound.go`（v4/v6 分派、UDP 走 TCP 连接）交叉核对
- **版本**：仓库内实现（无第三方协议依赖）；加密载体 `argon2` 0.6.0
  （要求 `0.6`，关默认特性只留 `alloc`——本面只用 KDF，PHC 口令串面
  是死重）+ `aes-gcm` 0.10.3（工作区既有 pin）
- **许可**：仓库许可（自写）；载体 argon2 MIT OR Apache-2.0，
  aes-gcm MIT OR Apache-2.0
- **平台**：全平台（纯 Rust；`argon2` 0.6.0 为 edition 2024 /
  rust-version 1.85，本仓工具链 1.100.0，六平台面沿用 tokio
  TcpStream 基座）
- **公开 API**：`SnellConnector`
  （crates/rillane-protocols/src/outbound/snell.rs）——线格式同文件：
  记录封帧（`SnellStream`，7 字节明文头 + 16 字节 tag，首记录携
  16 字节 salt 与初始填充，填充与负载密文按偶数下标互换）、请求负载
  `{0x01, 0x05, len(userkey), userkey, 1 字节长(host), host, port u16 大端}`、
  应答码 `0x00` 隧道 / `0x02` 错误（`{code u8, SockString 消息}`，
  不得有尾随数据）；镜像对端按 `address.go` 的目标握手数据读请求
  （CONNECT 目标是 host 串，字面 IP 亦然）
- **旁路**：连接器同时拥有 TCP 拨号与记录加密——无底层 socket 旁路；
  snell 是裸 TCP 承载、无传输组合面，故传输池/拨号策略组合不适用
  （如实记录，口径同 wireguard 用户态承载）
- **取消**：建立期检查 + 显式拨号超时；snell 会话无具名拆除——丢弃
  TCP 连接即释放（对端在其记录读取面看到 EOF）
- **统计**：协议无逐记录观测点；失败以 io::Error 经统一
  EgressConnector 面透出（observed 口径）；流量统计沿用 FlowReport
  上/下行字节（copy_bidirectional 口径）
- **复用**：官方实现的连接器复用是协议本体（`CommandConnectV2`、
  `snellv4/reuse.go`）——本段不交付（具名）；首段为一流程一 TCP 记录
  上下文，无预热组合
- UDP：本段不交付（目录 udp=false）——官方 UDP 面是
  `snellv4/packet.go` 的 UDP-over-TCP 数据报面（`CommandUDP` 0x06 +
  `UDPCommandForward` 0x01 + 字面 IP 的 `0x00` 族帧），列为后续阶段；
  sing-box 的 snell 出口声明 UDP 走 TCP 连接，故本列是交付边界而非
  协议缺失
- 服务端面：不交付（具名）——rillane 入站面未编目 snell 监听；验收对
  镜像对端，非真实 snell 服务器
- 版本边界：仅 v4 + obfs=none。v5/v6 是另一握手族（sing-box 的 snell
  出口只接受 version 4 与 6；`snellv6/{handshake,salt,profile,mixing}.go`
  未镜像）——配置期具名拒绝，绝不静默降级。obfs `http`/`tls` 不交付
  （它替换 TLS/HTTP 握手段，判负家族同 hysteria 的 salamander obfs）。
  v4 UDP、连接器复用、填充 one-ratio 整形皆为具名边界：填充内容由
  接收方不作校验（读取侧换回即丢弃），本客户端出均匀随机填充——官方
  `fillPadding` 的 one-ratio 整形是指纹启发式而非线结构，具名判负。
  镜像对端以 Rust 镜像官方 reader/writer 记录代码（验证席无 Go 工具
  链）；Go 源码为线格式基准。

## ssh

- **结论**：库承载（RIL-113）——存在可嵌入的维护中后端，不触发自写阶梯。评估排查（2026-11-18，crates.io registry + 探针实证）：`russh` 0.65.2（Apache-2.0，活跃维护，
  thrussh 血统的延续；edition 2024 / rust-version 1.89 对照本仓工具链 1.100.0）是唯一纯 Rust 异步 SSH-2 流库且带可嵌入客户端面（`client::connect` +
  `Handler` + `channel_open_direct_tcpip().into_stream()` 产出 AsyncRead/AsyncWrite）。落选备选如实留证：`thrussh` 0.35（前身，2022 起无维护
  ）；`ssh2`/`async-ssh2-lite`（libssh2 **C 绑定**——引入原生 C 工具链依赖，且 `ssh2` 仅同步 API）；`openssh`（包一层系统 `ssh` **二进制**起进程——非可嵌入流面）。
  探针实证（`/tmp/sshprobe`，russh 0.65.2）：连接、host key 指纹采集、公钥认证（含带口令的 OpenSSH 私钥）、direct-tcpip 回环——全部打在本机真实 OpenSSH sshd 上。
- **版本**：载具 `russh` 0.65.2（requirement `0.65`）+ `ssh-key` 0.7.0-rc.12（requirement 钉死 `=0.7.0-rc.12`——rc 线漂移，不钉死会在不兼容的 rc
  API 间静默浮动；russh 以 `russh::keys` 再导出同一 crate）
- **许可**：russh Apache-2.0；ssh-key Apache-2.0 OR MIT——均与本仓许可兼容
- **平台**：russh 协议层纯 Rust，但其加密提供者树牵入 `ring`/`aws-lc-rs`（aws-lc-rs 部分目标构建需 cmake——本机 linux-amd64 实证，交叉编译不证可用，口径同 wireguard
  ）
- **公开 API**：`SshConnector`（crates/rillane-protocols/src/outbound/ssh.rs）——`client::connect_stream` 携 `Handler`，其
  `check_server_key` 以 SHA256 指纹（`SHA256:` base64，`ssh_key::HashAlg::Sha256`）对照配置 `host_key` 钉扎服务器主机钥；认证恰一选一 `password`
  / `private_key`（`authenticate_password` 或 `authenticate_publickey` 携 `PrivateKeyWithHashAlg`，OpenSSH 格式私钥可带口令解码）；数据面
  `channel_open_direct_tcpip(host, port, originator_ip, originator_port)` → `into_stream()`——通道流按统一 EgressConnector 面作流
  IO
- **旁路**：交付并行使（RIL-113 验收「平台旁路」项）——`SshConnector::forward_over(flow, bottom)` 以调用方既建底层流跑整个 SSH 会话（钉扎/认证/通道/中继，
  `russh::client::connect_stream`）；`forward`（trait 面）自拨普通 TCP 后复用同一会话逻辑，两路行为一致。契约测试骑本机真实 sshd 过本地 TCP 前置跳板——会话跑在连接器从未拨过的
  传输上，FlowReport 对账在旁路面同样成立
- **取消**：拨号超时（15s 族）包连接相；认证与开通道失败具名呈现；流随连接 drop 一并收束（对端 sshd 观测到连接关闭）
- **统计**：SSH 通道无逐包观测点；流量对账复用 FlowReport 上下行字节数（copy_bidirectional 语义）；认证失败经统一 EgressConnector 面具名呈现
- **keepalive**（连接生命周期）：`keepalive_interval` 30s + `keepalive_max` 3 注入客户端配置（russh 缺省 None——长空闲流原依服务端 sshd 策略；配置后客户端主动探测
  ，连续 3 次无回应即收束）。长空闲探测行为未在套件内行使（需 >90s 空闲窗口）——配置值有密闭断言，具名边界
- **复用**：SSH 本体即在单条传输连接上多路复用通道（每流 `channel_open`）——协议内建复用不交付（每流一条 SSH 连接，具名；属本项「出站隧道」交付口径外的优化面）；无预热组合
- UDP：本段不交付（catalog udp=false）——direct-tcpip 仅 TCP；SSH 无通用部署中的标准化 UDP 转发面
- 服务端面：不交付（具名）——rillane 入口面不编目 SSH 监听；验收打在本机真实 OpenSSH sshd（独立配置，端口 23411，探针钥料）
- 版本边界：仅 SSH-2（russh 说 SSH-2，无 SSH-1 路径）。主机钥钉扎**必填**——无 `host_key` 节点构造期拒绝（不钉扎的 SSH 客户端默认首用即信，是本面按名拒绝的降级面）；指纹比对先剥可选
  `SHA256:` 前缀。认证面：password / private-key 恰一选一，双带或缺一均构造期拒绝。direct-tcpip 目标寻址用 host 字符串原样（由 sshd 解析）——本面不查 fake-ip 池。

## shadowsocksr

- **结论**：**受阻——无许可兼容后端**（RIL-115，评估留证 2026-11-18；未交付任何东西，无目录条目、无 IR 变体）。评估扫查，全部载具带证据拒绝：
  - `ssr-client-rs` 0.1.1（crates.io，创建 2026-09-26，44 下载，MSRV 1.82，tarball 已核验）是全部生态中唯一真正的 SSR 客户端库：自称 ssr-n C 实现的字节兼容移植（
    28 种密码实现 21、14 protocol、6 obfs、TCP+UDP 中继），自报对自家 C 参考服务端的 e2e 矩阵——但 **GPL-3.0-or-later**。链入本 Apache-2.0 工作区是许可错配，无论维
    护状态如何都不可选（与 GPL trojan 族、yanked GPL tuic 族同一判定）。
  - `ssr-native-rs`（同作者，GitHub，客户端+服务端）为 **GPL-3.0**——同理由拒绝。
  - crates.io 扫查（2026-11-18，查询 `shadowsocksr`）：其余匹配无关——Clash API TUI 工具、eggress 应用的出口链 crate（**crates.io 许可字段全空**，非标许可族，
    与 corduit 同姿态）、引擎占位。GitHub 扫查（`shadowsocksr language:rust`）返回 MIT 桌面客户端应用（二进制应用，非可嵌入库 crate）、SSPanel manyuser 服务端后端（
    角色错位）、GPL 订阅转换器。主流维护的 Shadowsocks 族（shadowsocks/shadowsocks-rust 1.25.0）只实现 Shadowsocks 线格式——README 零 SSR 字样（
    2026-11-18 核验）；SSR 线（EVP_BytesToKey-MD5 KDF 派钥的传统流密码 + protocol/obfs 插件层）明确不在其范围。
  - 自写梯子的真实对端景观：唯一库自身的验收锚（`ssr-n` C 服务端）不公开——crate 仓库 2026-09-25 移除了 vendored 上游源码（68 MB），GitHub 检索无该名的公开仓库（2026-11-18）。
    python 参考实现是 python2 时代（Debian 13 无 python2）。C 实现（shadowsocksr-native，GPL-3.0）可作外部对端**二进制**——GPL 对端进程是仓内合法的（ssh 项就是对
    系统 OpenSSH sshd 验收），可构建或预构建的 SSR 对端二进制原则上仍是可行的验收锚；本席本次未尝试此类构建，也未闻有维护中的 linux-amd64 构建。
  - 自写梯子：**触发**（无可用后端），且原语层许可干净（RustCrypto `rc4`/`cfb-mode`/`aes` 加 EVP_BytesToKey(MD5) KDF 均 MIT/Apache）——代码量不是绑定约束，验收锚
    才是。线横跨三层插件（crypto；protocol——部署面是 auth_aes128_md5/sha1 与 auth_chain 族；obfs——http_simple 与 tls1.2_ticket_auth）加 UDP 面，
    逐项验收要求对真实对端的成功/失败/取消/统计；两边都自写就是「从未运行的自己对自己」交付族，本仓拒绝（与 naive 的指纹拒绝同判定族：交付了传输却静默丢掉协议存在的理由——此处即与部署中的旧服务端的兼容）。
- 版本/许可/平台/公开 API/旁路/取消/统计/复用/UDP/服务端面：**不钉**——无后端交付；无载具 crate、无线镜像、无连接器面。
- 复开条件：crates.io 出现维护中的许可兼容（MIT/Apache/BSD）SSR 客户端库，或验收席出现可运行的真实 SSR 服务端对端（预构建二进制，或 GPL 对端的干净构建——外部进程合法），届时自写梯子按实际可部署的
  cipher/protocol/obfs 组合推进并补订阅往返字段样本。
- 复开依据实测达成（2026-11-23，收窄后条件的两臂同时解除，留证于 RIL-115 进展行）：「字节级真源只在 GPL C 源内」的既判**被推翻**——真源完整存在于 **breakwa11 本人的 Apache-2.0 实现
  **内。`shadowsocksr-backup/shadowsocksr`（breakwa11 原始 SSR manyuser 仓的备份组织，6.1k star）`manyuser` 分支（本席浅克隆 /tmp/ssrpy）是**完整
  SSR 参考实现**，许可 = **Apache-2.0**（根 LICENSE 全文 Apache-2.0；全部 SSR 专用文件头「Copyright 2015-2015 breakwa11 / Licensed under
  the Apache License, Version 2.0」——auth.py 787 行 / auth_chain.py 692 / http_simple.py 314 / obfs_tls.py 305 / obfs.py
  / encrypt.py；base 文件 clowwindy Apache-2.0；无 GPL COPYING）。字节级完备性实测：全部署 protocol 插件（auth_sha1_v4、auth_aes128_md5、
  auth_aes128_sha1、auth_chain_a、auth_chain_b + compatible 变体）+ obfs 插件（plain、http_simple、http_post、random_head、
  tls1.2_ticket_auth）+ cipher 层（EVP_BytesToKey-MD5 KDF + openssl/sodium/rc4-md5/table）均具精确字节操作——auth_chain_a
  `pack_client_data`：`[len(buf) ^ last_hash[14:16] 的 u16 LE][rnd_data 填充][载荷][HMAC[:2]]`、mac_key = user_key + pack_id
  u32 LE、rnd_data 经 xorshift128plus PRNG（trapezoid 分布）、auth 头 = 时间戳 u32 LE + client_id 4B + connection_id u32 LE、
  check_head 4B 随机 + HMAC[:8]、uid XOR last_hash[8:12]、头部 aes-128-cbc（派钥 = base64(user_key)+salt）、头后 rc4 流、http_simple 行「
  `GET /<head> HTTP/1.1\r\nHost: <host>:<port>\r\n`」；SSR head（`pack_addr`/`get_head_size`）在 common.py。**判定**：此即
  breakwa11 正本（作者本人实现——较已删 wiki 文档更强，代码即上线字节的规范定义），且为 authored 字节级非 GPL（Apache-2.0）——条件两臂皆满足；「真源只在 GPL C 源内」的既判因该实现存在而不
  再成立（非 GPL 派生：Apache-2.0 读源派生合法且工作区许可兼容，与 GPL 衍生姿态相反）。**交付真源与验收锚分立且均在场**：实现真源 = Apache-2.0 Python 参考（非 GPL，可读可派生）；验收锚 =
  GPL C native `ssr-server` 二进制（本席 /tmp/ssrprobe/build/src/ Release 构建，外部进程仓内合法——ssh/OpenSSH、mieru/mita 同例，config.json
  示例即 auth_aes128_md5 + tls1.2_ticket_auth + aes-128-ctr）。两边互操成立（同实现 SSR 协议族）。**复开达成**：自写从 Apache-2.0 参考出发、对 GPL
  ssr-server 实机验收，两向皆非 GPL 派生（参考非 GPL、对端仅作外部进程）；首段范围拟具名（TCP 客户端面，protocol 部署面 auth_aes128_md5/sha1 + obfs
  plain/http_simple + 核心流密码，UDP/服务端面/其余插件后段）。勾选仍关闭：交付未发生。

- **交付（2026-11-25，TCP 客户端面）**：`ShadowsocksrConnector`（crates/rillane-protocols/src/outbound/shadowsocksr.rs）——自写仅从
  Apache-2.0 Python 参考出发（GPL C 源未读未派生）；验收 = 本席 GPL ssr-native `ssr-server` 回环。交付面：目录条目（`kind: "shadowsocksr"`，udp=false
  ）+ IR 变体 + runtime TCP 工厂面 + clash 双向面（ss:// SSR 参数 obfs/obfsparam/protocol/protocolparam 双向转换留样本）+ 加密法集
  aes-128/192/256-cfb|ctr + chacha20-ietf + rc4-md5、协议 auth_aes128_md5/sha1、混淆 plain/http_simple（GET /%HH… 头伪装）。**验收锚迁持
  久盘**：/tmp tmpfs 两次被清（工作两次丢失），锚现居 /home/cui/ssrrefs/ssrnative/build-debug/src/ssr-server（子模块 vendor 的 GPL C，Debug 构建）；
  Release 构建在本席被 `-O3` 误编译（`init_obfs` 段启动即 SIGSEGV，随机源指针损坏；Debug 构建正常启动监听——2026-11-23 实机核验），故 Debug 为可用锚。**验收期捕获两处真线缺陷
  **（均由 C 对端静默断连路径追出——服务端 `ss_decrypt` 失败时无日志丢隧道；Python 线格式重放器随后证明构造线被逐字节接受，把缺陷钉到客户端读侧）：（1）响应解密消费对端 16 字节 IV 前缀后，把整个原始数据
  块重拼回已剥 IV 的残余之后——首段响应解成乱码、隧道无诊断中止；修复为首调只解剥 IV 后的残余；（2）客户端发射 EVP 派生（固定）cipher_iv——C 对端保有进程级 IV 回放缓存（encrypt.c
  `iv_cache`），固定 iv 的第二条连接被静默丢弃（参考实现每连接 `random_string(iv_len)`）；修复为每连接随机 iv 且认证帧 mac_key 以实际发射的 iv 为键（参考
  `server_info.iv` 语义）。合同测试修复：错密码断言原本写反（`Ok(Err(early eof))`——对端终止的读——正是预期结果），对端 config/log 文件按端口命名（并行测试互写共享 config 致同端
  口冲突）。验收绿：合同测试 3/3 对真实对端（4KB 二进制逐字节还原往返；错密码无回声且对端日志可见认证阶段拒绝；未交付 method/protocol/obfs 名连接器构建期拒绝）、294 单元测试绿、fmt/clippy 干净
  、全 workspace 门禁绿。边界不变：UDP 面/服务端面/tls1.2_ticket_auth、auth_chain、auth_sha1_v4 族未交付（构建期具名拒绝）；公网真实节点未及（本席无原始出网）。

## naive（NaiveProxy）

- **结论**：**受阻——无可嵌入后端**（RIL-112，评估留证 2026-11-18；未交付任何面，无目录条目、无 IR 变体）。评估排查，全部载具落选并留证：
  - crates.io（2026-11-18）：不存在 NaiveProxy 客户端 crate——`naive` 检索仅命中字符串查找 / 朴素贝叶斯 / 定时器类 crate，无一与代理相关。
  - 官方 `naiveproxy`（klzgrad/naiveproxy，BSD-3-Clause，活跃——2026-11-01 有推送）是 **Chromium overlay**：其 `src/` 树即 Chromium 网络栈加构
    建脚本，客户端本体就是 Chromium 二进制。无法嵌入 Rust 工作区——C++ Chromium 网络栈构建（重型原生工具链 + 平台矩阵），与 libssh2 C 绑定、openssh 二进制同族落选理由，但重量远超。
  - 维护中的 Go 生态同样不复刻协议：sing-box 的 naive 出站经 `cronet-go`（"Go bindings for naiveproxy"，CGo，非标准许可）内嵌 Chromium——`client
    *cronet.NaiveClient`。Go 侧也是扛着 C++ 栈走而非镜像线格式——线格式并非 sing-snell 那类小型自包含 spec 的有力旁证。
  - 自写阶梯：**触发**（无可用后端）但**以具名伪装判定婉拒**。NaiveProxy 的首要目的是经 Chrome 同形 TLS/HTTP-2 指纹（ClientHello、ALPN、SETTINGS/HEADERS 顺序、
    C116123 填充）抗探测。纯 Rust TLS + h2 CONNECT 客户端对 forwardproxy 服务器线功能可用但指纹发散——交付了传输却静默丢掉协议存在的理由，与「relay 组映射成一致性哈希」同族（伪装成功即
    拒绝）。填充组件（C116123）是挂在 Chrome 栈上的指纹启发式，不是 sing-snell 记录那种自包含线 spec。
  - 复开第一臂候选复探（2026-11-23，crates.io 浏览器指纹 HTTP 客户端三候选逐一核验，**全数落选**）：`courierust` 1.1.3（2026-11-12 发布，2776 下载，crates.io 仅此
    一 crate 无子包——`courierust_http`/`courierust_h2`/`courierust_fingerprint` 等皆其模块）表面正是第一臂要的载具：纯 Rust 零依赖、自研 TLS 1.2/1.3、
    `courierust_fingerprint` 模块带 JA3/JA4、`chrome_tls_profile()` 与 Chrome H2 SETTINGS/头序指纹——但**许可 = PolyForm Perimeter
    1.0.1**（Cargo.toml 走 `license-file`，crates.io license 字段 None；README §License 自述「Not an OSI-approved open-source
    license. It is a source-available license」，仓内无 MIT/Apache 双许可文件）——非宽松许可载具族拒收（与 libzt BSL 1.1、easytier LGPL-3.0 同判定，
    且 PolyForm 无 BSL 的到期转宽条款）；且其 **Noncompete/Competition 条款**明文禁止「providing to others any product that competes with
    the software」、覆盖「even if it is ported to a different platform or programming language」——courierust 本体即
    HTTP/1.1+2+3+WebSocket+gRPC 协议栈，本仓 rillane 为自带 H2/H3/WS/TLS 面的同类协议隧道栈，以其为载具即「用它提供与它竞争的产品」，落在条款禁止面内。`warpsock` 4.3.2
    （2026-10-27 更新，jaredboynton/warpsock）：HTTP/1.1+2 为自研纯 Rust（README 明言不用 hyper/h2），但 **TLS 靠 BoringSSL**——Cargo.toml 依
    赖 `boring`/`boring-sys`/`tokio-boring` 4.x、vendored `lib/boringssl/`，README 自述「TLS uses BoringSSL - Chrome's actual
    TLS library」——非纯 Rust（C++ 原生 TLS 栈），且 crates.io license 字段 None（非标许可族）。`crawlex` 1.0.6（2026-06-28 更新，
    forattini-dev/crawlex）：「Chrome-perfect TLS/H2」同样**靠 BoringSSL**——Cargo.toml 依赖 `boring`/`boring-sys`/`tokio-boring`
    5.x（reqwest 系 optional 依赖，`default-features = false`，非指纹路径），Chrome 同形 ClientHello 非 BoringSSL 不可得（rustls 无 GREASE、密
    码套件序不同形）——非纯 Rust，且 license 字段 None。**判定：Chrome 指纹在 Rust 生态的现成来源就是 BoringSSL（C++）本体；唯一纯 Rust 实现（courierust）许可不兼容且禁竞争
    ——第一臂（维护中纯 Rust 可嵌入 Chrome 指纹流面载具）现状无合格候选。**
  - 复开第二臂可行性核（2026-11-23，自写降级路径的对端与增量核）：**对端可得**——naiveproxy 服务端 = caddy + `klzgrad/forwardproxy` 插件（Apache-2.0，`xcaddy
    build --with` 可构，Caddyfile `probe_resistance` + `basic_auth`，HTTP/1.1+2+3 均支持）；构建块在册（rustls / h2 / httparse）。**但交付面
    与既有 `http` 后端重叠**——`HttpConnector`（crates/rillane-protocols/src/outbound/http.rs，CONNECT 隧道 + TLS stackable + Basic
    auth，TLS 指纹面 P2-5 可配但缺省 rustls 形态非 Chrome）已是「HTTPS CONNECT 代理客户端」，naiveproxy 线格式即 HTTPS CONNECT（H1/H2 皆可，
    forwardproxy 接受 H1），故 arm-2 的 naive 降级相对既有能力仅剩 H2-CONNECT 增量、且丢掉 Chrome 指纹与 C116123 填充——正是「交付传输却静默丢掉协议存在的理由」判定族（伪装成功
    即拒绝）。**边际价值薄：RIL-112 若经第二臂交付，与在册 `http` 后端近乎重复，而 naive 协议存在的理由（Chrome 指纹抗探测）恰恰是第二臂明示放弃的。**
- 版本 / 许可 / 平台 / 公共 API / 旁路 / 取消 / 统计 / 复用 / UDP / 服务端面：**不钉载**——无后端交付；无载具 crate、无线镜像、无连接器面。
- 重开条件：crates.io 出现维护中的纯 Rust NaiveProxy 客户端且带可嵌入流面，或显式姿态决策接受指纹发散客户端作为留证降级（本仓现行姿态拒绝该类静默降级）。

## tor

- **结论**：库载具承接（RIL-114，评估 + 探针留证 2026-11-18；载具钉定 `arti-client`）。评估排查（2026-11-18，crates.io 仓库 + 缓存源码核读 + 真实网络探针）：Rust 的
  Tor 生态就是 arti 栈本体——`arti-client` 0.48.0（MIT OR Apache-2.0，活跃，rust-version 1.92，本座工具链 1.100.0）暴露真正的可嵌入客户端面（
  `TorClient::create_bootstrapped` → `client.connect((host, port))` → `TorTcpStream`，AsyncRead/AsyncWrite）——这是所有语言里唯一的可嵌
  入 Tor 客户端库。落选姿态留证：sing-box 的 tor 出站是**托管 tor 进程**（github.com/cretz/bine 控制端口：torrc + DataDir + ProcessCreator，监护外部
  `tor` 守护二进制）——与 `openssh` 二进制包装同族落选理由：是进程监护，不是库载具。C tor 本体是 C 工程（无法作为 Rust 库链接）。
- 探针留证（本座，真实 Tor 网络，`/tmp/torprobe` 临时 crate，arti-client 0.48.0）：冷引导 25.6s，热（磁盘缓存）2.4s；真实电路连 `example.com:80` 完整
  HTTP/1.0 GET → `HTTP/1.1 200 OK`（488 字节）往返；`isolated_client()` 每流隔离面已验证。引导经**通道级代理前置**完成，因为本座原始出网被防火墙拦截（全部直连 TCP 不通；仅
  局域网 HTTP 代理可达外网）：arti 0.48 原生支持每条通道经出站代理前置（`tor-chanmgr` `ProxyProtocol`：`socks5://`/`socks4a://`/`http://` CONNECT，仅
  IP 主机，按 curl 代理 URI 语法解析，空串视为未设置）。这让 Tor 在前置网络上无需任何 bridge/PT 机械即可用——交付面将携带为可选 `proxy` 字段。
- 探针验证过的坑（交付相关）：`TorTcpStream` 写后必须显式 `flush().await`——未 flush 的写只在本地缓冲、永不离开客户端（tor_proto 层追踪：BEGIN 已发、CONNECTED 已收、零
  DATA 单元出站、出口约 15s 后关闭闲置流、读得 EOF）。`tokio::io::copy_bidirectional` 从不调 flush，在该流上**不可用**；交付的连接器必须每个方向跑显式的读→写→flush 泵。
- **版本**：`arti-client` 0.48.0（requirement `0.48`），features `tokio` + `rustls` + `compression`，默认 features 关闭（默认拉
  `native-tls`/OpenSSL——本仓纯 rustls）。本仓 rustls fork 缺省无 process 级 crypto provider（与仓内其余 TLS 面一致）——连接器在引导前安装
  `rustls::crypto::ring::default_provider()`，已装则尊重既有（仓内 `let _ =` 同款；mesh_transport/dns_engine 同姿态）。同线钉定的类型级伴随依赖：
  `tor-chanmgr` 0.48（`ProxyProtocol`，arti 自家的通道前置代理 URI 解析器，用于构造期校验）、`tor-rtcompat` 0.48（`PreferredRuntime` 类型）、`toml`
  0.8（配置面——连接器以 toml 字符串构建 `TorClientConfig`，即探针验证过的形状）
- **许可**：MIT OR Apache-2.0——与本仓许可兼容
- **平台**：纯 Rust；63 个直接依赖 crate 为第一方 tor-* 为主；rust-version 1.92，本座工具链 1.100.0；仅在本座 linux-amd64 验证（交叉构建不作运行时证明，与
  wireguard/russh 同措辞）
- **公开 API**：`TorConnector`（crates/rillane-protocols/src/outbound/tor.rs）——每连接器一枚共享 `TorClient`，首次流经 `OnceCell` 惰性引导（
  `create_bootstrapped`，冷 25.6s / 热 2.4s 探针实测，180s 闸；引导失败不清槽，下一流重试）；每流 `isolated_client()` 派生隔离客户端（共享目录信息、不共享电路）；`proxy`
  构造期经 arti 自家 `ProxyProtocol` 解析器校验（坏方案/域名主机/缺端口均具名拒绝）；数据面 = `connect((host, port))` → `DataStream`，统一 EgressConnector
  面下的流 IO。`forward_over_client(flow, client)` 是平台旁路拨号面：整个会话（隔离派生 + 出口流 + 中继泵）跑在调用方既建客户端上，对运行时 `R:
  tor_rtcompat::Runtime` 泛型（`isolated_client` 与 `connect` 均为 `impl<R: Runtime>`）——调用方自定运行时/通道工厂即生效；`forward` 自引导后复用同一
  `relay_flow` 会话体，两面跑同一会话逻辑
- **旁路**：已交付并行使（RIL-114 验收「平台旁路」项）——`forward_over_client` 接受调用方自建 `Arc<TorClient<R>>`（调用方经
  `TorClient::with_runtime(runtime).config(cfg).create_bootstrapped()` 建立，即调用方是运行时与通道工厂的主人）；该面连接器从不引导（`client_cell` 恒空，
  有断言）。契约测试自行引导真实客户端、经 `forward_over_client` 对真实 Tor 网络 HTTP 200 往返——会话跑在连接器从未创建的运行时上（2026-11-23）。契约用调用方选定的具体运行时
  `tor_rtcompat::tokio::TokioRustlsRuntime`（`current()`），与连接器缺省 `PreferredRuntime` 是不同类型——泛型 `R: Runtime` 面以真实第二运行时类型行使
- **取消**：引导闸 180s、出口流建立闸 30s（电路搭建 + 出口 BEGIN/CONNECTED）；流拆线走中继泵：任一方向 EOF → flush 排空 → 半关闭（出口收到 END 单元）——流丢弃触发 arti 的尽力异步
  通道收束；另一方向给 5s 排空宽限，残余按 0 记（具名）。专门的取消/资源释放契约（2026-11-23）：中继在途撤销转发任务——客户侧 duplex 即刻收束（`flow.io` 随任务撤销丢弃）、同连接器次流照常 HTTP
  200 往返（共享引导槽不中毒、无泄漏电路状态阻塞后续流）；出口侧 END 单元是尽力而为、此处不可直接观测（具名边界——连接器级可观测面即次流健康度）
- **统计**：Tor 流无逐单元观测点；流量核算来自显式泵计数进 FlowReport up/down（15s 闲置 EOF 失效面是静默无数据而非报错——验收断言非零计数，flush 回归不可能蒙混过关）；失败经统一
  EgressConnector 面具名透出
- **复用**：每流 `isolated_client()` 是已交付的隔离姿态——流间不共享电路（与 ssh 每流一连接同族）；arti 缺省的跨流电路共享未交付（具名）；无预热组合。多 tor 节点各自引导（同一缺省存储路径，并发由
  sqlite 锁面承载；跨节点客户端共享池未交付）
- UDP：不交付（catalog udp=false）——arti 客户端流仅 TCP；常见部署中 Tor 数据报面不存在（tor-spec UDP 为实验性，不在 arti 客户端面内）
- 服务端面：不交付（具名）——onion service 是 arti 的独立特性（`onion-service-service`）；本仓入口面不编目 tor 监听
- 版本边界：交付面仅 arti 客户端面——首段无 bridge/可插拔传输（可选 `proxy` 是经普通代理的通道级前置，与 bridge 是不同机制；在封锁 Tor 的网络上它未必够用）。前置面经测试自建本地 CONNECT 前置对
  真实 Tor 网络行使（与 ssh 前置流跳板同族）：本席现存代理（2026-11-23）对 CONNECT 一律答 405 Method Not Allowed——只收绝对式 GET 转发、不可作通道前置——故 2026-11-18
  探针走的局域网 CONNECT 代理已不在场；契约测试现自托管 CONNECT 前置并驱动引导 + 真实 HTTP 200 往返（14.3s），`RILLANE_TOR_FRONT` 保留供真实外部前置。本座原始出网
  2026-11-23 已恢复（探针 example.com → 200/0.05s、无代理 env——取代 2026-11-18 被防火墙拦截姿态），直连臂同样行使：`TorConnector::new(None)` 直入 Tor 网
  络往返（环境门 `RILLANE_TOR_DIRECT=1`，CI 安全缺省跳过）。目标寻址 host 字符串原样（出口侧 DNS——本面不查 fake-ip 池，与 ssh 同措辞）。存储用 arti 缺省路径（
  `~/.cache/arti`、`~/.local/share/arti`）——探针验证的配置形状钉定 `[storage] permissions.denied = []`。flush 坑是承重的：未来任何把显式 flush 泵换成
  `copy_bidirectional` 的重构都会重新引入探针追踪到的静默无数据失效面。

## sudoku（Sudoku/ASCII）

- **结论**：**无后端——自写受限于混淆层线格式规范缺失**（RIL-117，评估留证 2026-11-18，边界更新 2026-11-23；未交付任何东西，无目录条目、无 IR 变体）。评估扫查：
  - crates.io（2026-11-18）：**零**协议 crate——`sudoku` 全部匹配都是数独游戏（解题器/生成器）；协议与游戏同名，注册表里只有游戏。
  - 参考实现是 **SUDOKU-ASCII/sudoku**（GPL-3.0，Go，437 星，推送 2026-10-31，发行 v0.5.2-1）：协议自家 README 宣告「已完成最后一次大更新」并转入慢速维护模式。代理**应用
    **——包二进制属 openssh/Chromium 拒绝族，且无论许可如何都无库面可链。
  - 生态是单实现：据 README，官方支持仅存在于 Mihomo（其本身 GPL）；Xray 携带同名协议但明确**不兼容**真实 Sudoku 协议；sing-box 支持仅限非官方分支。不存在可交叉核对线格式的第二独立实现。
  - 线格式状态（2026-11-23 探针，上游 raw 出网已恢复——`raw.githubusercontent.com` 复返 200，2026-11-18 的损坏 404 姿态已除）：**内层帧格式现已字节级规范
    **——`doc/README.md` §「Protocol (Wire Formats)」（GPL 仓内的 authored 文档；按 mieru 先例可作实现真源——GPL 源未读、未派生）给出精确布局：record 层（
    `body_len` uint16 大端 + 12 字节明文头 = `epoch` uint32 大端 + `seq` uint64 大端，兼作 nonce 与 AAD，`body_len` ≤ 65535，密文 =
    AEAD.Seal(nonce=header, plaintext, aad=header)）；KIP 控制帧（`kip` 3 ASCII + `type` uint8 + `payload_len` uint16 大端 + 载荷
    ；ClientHello 0x01 / ServerHello 0x02 / OpenTCP 0x10 / StartMux 0x11 / StartUoT 0x12 / StartRev 0x13 / KeepAlive 0x14
    ）；ClientHello 载荷（时间戳 uint64 大端 + user_hash 8 字节 = SHA256(client_private_key)[:8] + nonce 16 字节 + X25519 client_pub
    32 字节 + features uint32 大端）；ServerHello 载荷（nonce 16 字节，须与客户端一致 + X25519 server_pub 32 字节 + selected_features uint32
    大端）；SOCKS5 式地址（atyp 0x01 IPv4 / 0x03 域名 / 0x04 IPv6 + addr + port uint16 大端）；mux 流帧（frame_type uint8 Open 0x01 /
    Data 0x02 / Close 0x03 / Reset 0x04 + stream_id uint32 大端 + payload_len uint32 大端 + 载荷）；UoT 数据报帧（addr_len uint16 大端
    + payload_len uint16 大端 + addr + 载荷，自定界且可合并——接收端必须流式解析，绝不假设一帧一 record）。README 流程仍是概念层（共享钥映射表；握手 = 加密时间戳 + nonce；数据
    → AEAD（AES-128-GCM / ChaCha20-Poly1305）→ 切片 → 4x4 线索映射 → 任意填充；两种下行模式；畸形输入转发诱饵站）。
  - **但产出实际上线字节的那层仍只有 high-level**：同一文档「How the Sudoku layer hides bytes」段明确标 high-level——由 `key`（+
    `custom_table`/`custom_tables` 轮换，`xpxvvpvv` 布局 420 排列）确定性构造映射表、字节→4x4 数独线索编码、以唯一可解性校验插入/滤除任意填充、
    `prefer_ascii`/`prefer_entropy`/自定义 XVP 布局、packed 6-bit 下行——无表、线索编码、填充的任何字节级布局；文档明言真实网络上字节仍经 Sudoku 混淆层变换。PFS 会话钥派生同
    样未规范（README 声称 X25519 交换逐连接派生并长传输轮换，interop 套件跨过 KeyUpdateAfterBytes = 32 MiB，但无派生公式）。HTTP mask 的
    stream/poll/auto/ws 会话机械除模式名外亦未文档化。
  - **混淆层 wire 字节是实现耦合的**（changelog v0.5.2.0 证据）：「编码器随机数的抽取顺序有调整，wire 字节序列不同但解码等价（wire_compat 摘要重新生成）」——同载荷在参考版本间产出不同
    wire 字节而解码等价，且设计本身给每字节多个合法编码（288 个非同构 4x4 数独）。故黑盒探测无法钉定确定性 wire 编码供自写核对——无规范可核对的基础在种类上未变且更强（目标 wire 是设计性非确定，而非仅未规范）
    。
  - 对端锚可得（2026-11-23 姿态）：官方 Go 二进制发行（`sudoku-linux-amd64.tar.gz`，v0.5.2-1）、本席已持 go1.26.11（masque 对端时下载）、GPL 对端进程仓内合法（
    ssh/OpenSSH、mieru/mita 同例）；`sudoku-desktop`（官方桌面客户端）亦存在。参考互操套件（`tests/interop_test.go`，
    `SUDOKU_REF_BIN=sudoku-v0.5.1`，另有 v0.5.1 golden 向量固定解码行为）是上游真值——但那些向量在 GPL Go 测试源内，不可作自写基础。
  - crates.io 复探（2026-11-23）：仍零协议 crate——100 条命中全是数独游戏（解题器/生成器）；协议与游戏同名，注册表里只有游戏。无非 GPL 公开参考：mihomo 是 GPL；「Anywhere」仅作为
    changelog 中的互通伙伴被点名，无公开的宽松许可参考或规范；Xray 同名协议明确不兼容；sing-box 仅非官方分支。
  - 自写梯子：**原则开启、缺混淆层基础受阻**——帧基础现已存在（2026-11-23）但线编码基础不存在；混淆层规范出现前不钉范围。
- 版本/许可/平台/公开 API/旁路/取消/统计/复用/UDP/服务端面：**不钉**——无后端交付；无载具 crate、无线镜像、无连接器面。
- 复开条件（2026-11-23 收窄）：出现混淆层（映射表构造 + 线索编码 + 填充编码）与 PFS 会话钥派生的 authored 字节级规范、且非源码派生形式——帧格式已规范，这是剩余线基础——或非 GPL 参考实现、或维护中的许
  可兼容 Rust sudoku 协议库。

## shadowquic

- **结论**：**库承载——`shadowquic` 0.4.12 连接器交付（RIL-118，交付 2026-11-18）**。评估扫查（2026-11-18，crates.io + 缓存源码核验 + 进程内探针）：
  `shadowquic`（MIT，crates.io 创建 2026-02-09，约 4 万下载，隔数日一发版，最新 2026-11-16）是该协议自身的 Rust 实现，也是唯一实现——客户端（`ShadowQuicClient`）与
  服务端（`ShadowQuicServer`）皆为可嵌入库面，且直连连接器路径无需该 crate 的应用机械（`Manager`/SOCKS 挂具）：`ShadowQuicClient::new(cfg, resolver)` →
  `get_conn()`（地址解析 → QUIC 连接——直连路径逐流新建 QUIC 连接，zero_rtt 启用时握手 0-RTT 复用（探针实测二次 `get_conn()` 0.64ms）；客户端内 `prepare_conn`
  的连接缓存属应用机械面，直连路径不经）→ `squic::outbound::connect_tcp(&conn, SocksAddr) -> Unsplit`（打开双向流并预编码 `SQConnect(dst)` 请求，
  AsyncRead/AsyncWrite）。伴生 crate `shadowquic-macros`（同版本，线格式 derive 支持）随行。crates.io 无其他实现该协议的 crate；README 具名的客户端生态（
  nekobox、v2rayN）经同一线格式互操。
- **版本**：要求 `0.4.12`，缺省特性（`shadowquic-quinn` + `sunnyquic-noq` + `ring` + `statistics`）——探针实测面
- **许可**：MIT——与本仓许可兼容
- **平台**：未声明 MSRV；工作区工具链 1.100.0 缺省特性编译干净；仅在本席 linux-amd64 验证（交叉编译不是运行时证明，与 wireguard/russh/arti 同措辞）
- **公开 API**：`ShadowQuicConnector`（crates/rillane-protocols/src/outbound/shadowquic.rs）——构建期具名校验：username/password 非空；
  ALPN 空表拒绝（无公共 ALPN 握手必败）；拥塞控制在支持集内归一（`bbr` 缺省 / `new-reno`（mihomo 键形 `new_reno` 同收）/ `cubic`；`brutal` 需 mihomo 私有
  up/down 参数面、`bbr3` 在 crate 文档支持集外——均具名拒绝）；SNI 缺省回落 server（crate 文档具名须与服务器 `jls_upstream` 域一致）；ALPN 缺省 `["h3"]`；
  `zero_rtt` 缺省 **false**（mihomo 文档缺省——官方服务器 ≤v0.3.11 有具名 zero-rtt 断连 bug；crate 自身缺省 true 不迁移）。探针钉定载具值：`initial_mtu =
  1200`（crate 下界）、`over_stream = true`。forward = `get_conn`（15s 拨号超时）→ `connect_tcp`（15s 流打开超时）→
  `copy_bidirectional_with_sizes` → FlowReport 字节计数
- **旁路**：无——载具自持 UDP 套接字与整个 QUIC/TLS 栈（JLS 伪装），无底层套接字接缝可供传输池组合（anytls/tuic 同姿态）
- **取消**：分阶段拨号超时（连接 15s、流打开 15s）；流中取消即丢弃该流 duplex/stream——QUIC 连接由 QUIC 空闲语义收口；端点持于连接器（`Arc<ShadowQuicClient>`），流存活期间绝不丢
  弃
- **统计**：FlowReport 上/下行字节（copy_bidirectional 语义）；crate 的逐用户统计 API 未交付（具名）
- **复用**：直连路径 QUIC 连接逐流新建（zero_rtt 启用时握手 0-RTT 软化）；无连接器级预热/复用组合——具名边界
- 探针留证（本席，`/tmp/sqprobe` 临时 crate，进程内客户端对库自身服务端面——anytls 验收姿态）：QUIC 握手冷 3.1ms（127.0.0.1），双向流打开 96µs，TCP 回声全栈字节精确往返 4.7ms
  （SQConnect 请求 → 服务端 accept → 中继到真实 TCP 回声对端），写半关闭被对端尊重。探针实证的收尾毛刺（交付成形）：后台任务仍在轮询时丢弃 QUIC 端点会在 crate 内 panic（"Quic
  endpoint closed"，`quinn_wrapper/wrapper.rs:486`）——交付的连接器把客户端整体 `Arc` 持于连接器生命周期
- 认证面（crate 源码核验）：username/password 走 JLS 伪装 TLS 握手层承载——服务端在连接受理时经 `authed_user()` 取用户、无此用户即拒接；凭据错误在 QUIC 握手期暴露（测试钉定：错密码
  在拨号超时内 forward 失败，绝不静默成功）。直连 TCP 路径不另发 `SQAuthenticate` 流（那是 sunnyquic/UDP 面）
- UDP：未交付（catalog udp=false）——库自带两种 UDP 面（over-datagram 与 over-stream），均具名未交付；mihomo `udp-over-stream` 键导入容忍读取、落 IR 不落行为
  （无 UDP 面可切）
- 服务端面：未交付（具名）——库的 `ShadowQuicServer` 仅作进程内验收镜像对端（anytls 同姿态）
- 版本边界：QUIC 版本族仅 v1——mihomo `quic-versions` 键缺省 `[v1]`；显式非 v1（v2 为不同线格式族）导入期具名拒绝。mihomo 私有调参键（`up`/`down` brutal、`cwnd`、
  `bbr-profile`、`recv-window` 族、`max-datagram-frame-size`、`max-open-streams`、`disable-mtu-discovery`）不入 IR——具名边界

## mieru

- **结论**：自写（RIL-116，交付 2026-11-18）——仅以官方 protocol.md 文档面为实现真源，**GPL 源码未读未派生**（ssh/snell 先例口径：官方 GPL 参考二进制作外部黑盒对端合法，源码不进仓
  ）。crates.io 无该协议的 Rust 实现（评估扫查 2026-11-18：`mieru`/`mita`/相关查询零命中协议 crate）。线格式全部经官方参考二进制 **mieru/mita v3.39.0 的 wire 捕获
  逐字节 AEAD 验证钉定**（本席常驻对端 `/tmp/mierupeer`：mita 服务端 127.0.0.1:23420 + mieru 客户端 daemon（socks5 11080）+ 被动字节日志中继，捕获留证
  `cap2/`；两段干净探针会话，c2s/s2c 双向）——密钥排程、盐取整、nonce 形、计数方向、段框架、负载段省略规则、SOCKS5 隧道内载荷、关闭握手次序皆为捕获实证，非文档推断
- **版本**：仓库内实现（无第三方协议依赖）；加密载体 `chacha20poly1305` 0.10（XChaCha20Poly1305 无条件导出——24 字节 nonce AEAD，官方 protocol.md 口径）+ 工作区既
  有 `hmac`/`sha2`（PBKDF2-SHA256 手写单块面）
- **许可**：仓库许可（自写）；载体 chacha20poly1305/hmac/sha2 MIT OR Apache-2.0——官方实现 GPL-3.0 仅作黑盒对端，不进依赖树
- **平台**：全平台（纯 Rust，tokio TcpStream 基座，六平台面无平台门）
- **公开 API**：`MieruConnector`（crates/rillane-protocols/src/outbound/mieru.rs）——线格式同文件。密钥 = PBKDF2-SHA256(hashedPassword,
  timeSalt, 64, 32)，hashedPassword = SHA-256(password ‖ 0x00 ‖ username)（官方 `mieru describe config` 回显钉定向量），timeSalt =
  SHA-256(be64(round_2min(unix)))，round_2min 半分钟向上取整；接收侧 3 盐候选 [R−120, R, R+120]（跨分钟会话容忍 ±4 分钟窗口）逐试钉定。nonce 24B = 随机
  20B + SHA-256(username ‖ nonce[0..16])[0..4] 用户定位标记（双向捕获偏移 0 命中）；计数器随每次加密大端 +1（payload tag 于 meta nonce +1 命中、小端失配——捕
  获钉定），实现取尾 8 字节口径（捕获的计数范围区分不了全 24 位与尾 64 位，真实计数永不达 2^64，两种宽度逐字节同形）。段框架 = [nonce 仅每方向首段][meta 密文 32][tag 16][padding1 仅数
  据段][payload 密文][tag 仅 plen>0][padding2]——**plen=0 时 payload 段整个不存在**（捕获实证：openSessionResponse 134B = 24+48+62 padding2
  ）。openSessionRequest 载荷 = 原样 SOCKS5 请求字节（捕获向量 `05 01 00 03 0e "api.github.com" 01bb` / `05 01 00 01 7f000001 46a0`）；
  **mita 把 SOCKS5 回复以首个 dataS2C 载荷原样注入隧道**（BND.ADDR/BND.PORT = 目标连接结果）——连接器消化该回复（VER/REP/ATYP 解析，REP≠0 具名拒绝——目标不可达浮出，绝不漏
  回复字节进隧道）后即纯目标字节面。关闭握手：双侧各发 closeSessionRequest(4) + 回 closeSessionResponse(5)，顺序容忍（conn1 服务端先关、conn2 客户端先关捕获均实证）；连接器
  poll_shutdown 发 4（协议半关，**不发 TCP FIN**——回程 5/4 还要写回）+ 读侧见对端 4 即回 5 并 EOF
- **旁路**：连接器同时拥有 TCP 拨号与段加密——无底层 socket 旁路；mieru 是裸 TCP 承载（无传输组合面），传输池/拨号策略组合不适用（snell 同口径如实记录）
- **取消**：分阶段拨号超时（连接 15s、openSessionResponse 15s）；凭据错误在首段钉钥期具名失败（盐候选逐试 + nonce 标记校验）；关闭握手为协议具名拆除（双向 4/5），wire TCP 随流 drop
  收口
- **统计**：FlowReport 上/下行字节（copy_bidirectional 语义）；协议无逐段观测点，失败以 io::Error 经统一 EgressConnector 面透出（observed 口径）
- **复用**：官方默认即 MULTIPLEXING_OFF 同形——每流一条 wire 连接、每连接新 nonce（捕获两连接 nonce 相异实证）；协议内建多路复用面未交付（具名）；无预热组合。mihomo
  `multiplexing` 键导入容忍读取不落行为
- 验收（本席实机）：`connector_roundtrip_via_in_process_echo`（进程内镜像服务器回环——镜像侧实现同一捕获钉定线格式的服务端面：盐候选钉钥 + SOCKS5 隧道内回复 + 双向关闭握手；文本 +
  10KB 越段界逐字节还原 + FlowReport 对账）、`tunnel_socks5_rep_nonzero_fail_named`（REP≠0 具名拒绝）、`wrong_credentials_fail_named`（错凭据快
  速具名失败不悬挂）、`real_official_mita_server_roundtrip`（**官方 mita v3.39.0 实机对端**——缺席记名跳过；用户 ril116，allowLoopbackIP，回声上游，
  "official hello" + 10KB 逐字节还原）。向量测试钉定密钥排程（官方 describe config 回显）、段元数据线格式（捕获 hex 逐字段解码 + 重编码等值）、socks5 请求构造（捕获向量）、盐取整边界
  （半分钟向上）
- UDP：未交付（catalog udp=false）——官方 UDP 载具（QUIC 上的 mieru 数据报面）未实现；mihomo `transport: udp` 导入具名拒绝（防静默按 TCP 误连致隧道必败），`udp` 键容
  忍读取
- 服务端面：未交付（具名）——mita 仅作外部验收对端，rillane 入站面未编目 mieru 监听
- 版本边界：仅 TCP 载具 + 标准握手（HANDSHAKE_STANDARD）；multiplexing 复用面、UDP 载具、端口区间键形（`port-range` 导入具名拒绝）、协议内建 ACK/窗口流控（连接器声明
  win=u16::MAX、不回 ACK——小流捕获未出现 ACK 段，读取侧容忍跳过）皆为具名边界；元数据时间戳字段服务端不严格校验（容忍面，捕获实证）——连接器发分钟精度当前值

## trusttunnel

- **结论**：自写（RIL-119，交付 2026-11-18）——以官方规范 TrustTunnel/TrustTunnel `PROTOCOL.md` v1.0（2025-12-24，端点仓自述「使独立实现可与现有
  TrustTunnel 客户端/端点互操作」）为唯一实现真源，TCP + UDP 两面交付。评估扫查（2026-11-18）：crates.io `trusttunnel` 查询零匹配；参考实现家族 TrustTunnel org（
  AdGuard VPN 开源，活跃——端点仓推送 2026-11-18）三仓皆 Apache-2.0（许可兼容——与 mieru GPL 拒绝族相反）：端点仓是 Rust VPN **服务端应用**（`lib` crate 0.1.0
  path-dep 未发行，端点侧终结面 only——**无客户端拨号 API**；依赖栈 boring BoringSSL + quiche boringssl 载具 + cc/net_utils.c，`http 0.2`/`h2
  0.3` 与工作区 semver 冲突——嵌入不可行）；客户端仓是 **C++**（CMake/conan）——库承载无 Rust 面可链，自写从官方规范出发（tuic/mieru 同姿态）。**验收对官方端点
  linux-x86_64 预构建二进制实机回环通过**（trusttunnel_endpoint v1.1.0 stable，Apache-2.0 黑盒对端，本席常驻 `/tmp/trusttunnelpeer`：
  127.0.0.1:23430，自签证书 SNI=localhost + Basic 凭据 + allow_private_network_connections 回环回声面——snell/mita 口径）。
- **版本**：仓库内实现（无第三方协议依赖）；TLS 载体工作区既有 `rustls` 0.23 + `tokio-rustls` 0.26（ALPN h2 + 证书校验 + 可选 uTLS 指纹面），HTTP/2 载具工作区既有
  `h2` 0.4——零新依赖
- **许可**：仓库许可（自写）；规范与验收对端 Apache-2.0（端点二进制仅作外部黑盒对端，不进依赖树）
- **平台**：全平台（纯 Rust，tokio TcpStream + rustls 基座，六平台面无平台门）
- **公开 API**：`TrustTunnelConnector` / `TrustTunnelUdpConnector`（crates/rillane-protocols/src/outbound/trusttunnel.rs）——线
  格式同文件。TCP 面：authority 形 CONNECT（`:authority` = host:port，IPv6 加方括号——注入字符具名拒绝，spec §11.3 向量钉定）+ 必发 `user-agent:
  <platform> rillane` 与 `proxy-authorization: Basic`（§9.1 向量钉定）——200 即双向字节流（`h2::H2Stream` 承载 + copy_bidirectional）、407
  具名认证失败族、其余非 200 连接失败；分阶段拨号超时（连接 15s、TLS+h2+CONNECT 应答 15s）。UDP 面：每关联一条 `_udp2` CONNECT 流（spec §6），上行组帧 `[len u32
  BE][src 16B][sport][dst 16B][dport][appname-len u8][appname][payload]`（v4 零填充 16B——首 12B 全零且非 ::1 判 v4，§11.2 向量钉定；
  appname = "rillane"）、下行解帧无 appname 形（半包容忍 + 粘包逐帧消费，§6.4 向量钉定）；demux 任务按 dst == 进程伪源（127.0.0.1 + 逐关联递增端口）回拼（异元组残留帧丢弃族——
  端点 4 元组跟踪/复用流容忍面），relay drop 发 END_STREAM 收流（端点闲置 120s 释放 4 元组）。构建期校验：空用户名/密码/服务器具名拒绝。凭据错误在 CONNECT 应答期暴露（407 具名失败，绝不静
  默成功）
- **旁路**：连接器自持 TCP+TLS+h2 拨号——无底层 socket 旁路；带工厂时经 TlsConnectorFactory 组合 TLS 拨号（与既有 TLS 协议族同形），裸 TCP 载具无传输组合面
- **取消**：分阶段拨号超时（连接 15s、隧道握手 15s）；407/非 200 即期具名失败；流关闭即连接拆除（END_STREAM 优雅半关 / RST abrupt——spec §5.2 口径）；UDP relay drop 即
  发 EOS 收流
- **统计**：FlowReport 上/下行字节（copy_bidirectional 语义）；端点 metrics API（`[metrics]` 监听面）非连接器消费面——不交付（具名）
- **复用**：TCP 面每流一条 CONNECT——协议无连接级复用交付面（mihomo 复用旋钮 max-connections/min-streams/max-streams 导入容忍读取不落行为——每流单连接 = 复用关闭缺省同形
  ）；UDP 面协议内建 `_udp2` 单流复用（多数据报共用一条 CONNECT 流）；HTTP/2 连接面 h2 自持（无连接器级预热组合）
- 验收（本席实机）：`real_official_endpoint_roundtrip`（**官方 trusttunnel_endpoint v1.1.0 实机对端**——缺席记名跳过；TCP "official hello" +
  10KB 越帧界逐字节还原 + FlowReport 对账；UDP `_udp2` 关联 + 4 元组回拼）、`connector_roundtrip_via_tls_mirror`（进程内 TLS h2 镜像——全产线路径
  TLS+ALPN h2+CONNECT+双向中继：文本 + 10KB 越帧界逐字节还原 + FlowReport 对账）、`udp_relay_roundtrip_via_tls_mirror`（`_udp2` 全链：异元组残留帧丢弃
  + 真应答回拼 src=应答方/proto=Udp）、`connect_407_fail_named`（407 具名失败族）、向量组（authority §11.3 / Basic §9.1 / 上行组帧 §6.3 逐字节 / 下行解
  帧 §6.4 半包+粘包 / v6 判定 §11.2 / 构建期具名拒绝）。**h2 镜像面注记**：h2 0.4 的 `send_response` 仅入队——HEADERS/DATA 冲刷依赖连接被并发 poll（外圈 accept
  循环保推进；grpc/xhttp 镜像同经验）——镜像对端与测试对端都循此形
- UDP 伪源语义：官方客户端发 TUN 接口地址作 src，代理出口场景无 TUN——连接器伪造进程内稳定伪源（127.0.0.1 + 递增端口），端点仅以 4 元组回拼不路由 src（语义等价，模块头注具名）
- 导入边界：`quic: true`（H3/QUIC 载具）导入具名拒绝（防静默按 TCP 误连）；`name-cert-verify: false` 具名拒绝（降级不校验语义——spec 证书校验必须）；alpn 携带但不含 h2 具名
  拒绝（spec 钉死 h2）；`udp` 键容忍读取（UDP 面已交付，按路由需求注册）；复用三键 / health-check / congestion-controller / bbr-profile 容忍读取不落行为
- 服务端面：未交付（具名）——trusttunnel_endpoint 仅作外部验收对端；`_icmp`（VPN 概念，非代理出口面）与 `_check`（端点策略面）保留伪主机不交付
- 版本边界：HTTP/2 初始窗口取 h2 crate 缺省（spec 131072 是官方客户端取值非线格式约束——流控自协商）；H3/QUIC 载具（spec 有完整规范）不交付；ICMP 面不交付

## masque

MASQUE / CONNECT-UDP（RFC 9298 / 9297）——HTTP/3 数据报能力代理客户端面。

- **结论**：**已交付**（RIL-120；在仓内 HTTP/3 载具上自写客户端面，零新增依赖；两面均通过仓内 h3 镜像对端验收，UDP 面另通过本席自构的真实 `quic-go/masque-go` `cmd/proxy` 对端
  验收）。下述评估钉定（规范、载具、对端）贯穿交付全程——无需重新评估。交付范围：`crates/rillane-protocols/src/outbound/masque.rs`（`MasqueConfig` /
  `MasqueConnector` TCP 面 / `MasqueUdpConnector` + `MasqueUdpRelay` + `MasqueUdpStats` UDP 面）；配置 IR
  `EgressConfig::Masque { server, port, sni, skip_cert_verify, uri_template }`；目录条目（RFC 9298 CONNECT-UDP 代理客户端面，`udp:
  true`）；runtime_builder 接线（UDP 关联臂 + TCP 转发臂）；订阅边界（mihomo `type: masque` 为密钥隧道——异协议族——导入=具名拒绝，导出=具名跳过）。
- 规范钉定（RFC 9298 / 9297 逐节口径，交付面直接照此实现）：
  - 请求（§3.4，HTTP/2 与 HTTP/3 同形）：HTTP Extended CONNECT——`:method = CONNECT`、`:protocol = connect-udp`、`:authority` = UDP
    代理 authority、`:scheme`/`:path` 取 URI 模板展开结果，并带 `capsule-protocol = ?1`。缺省 URI 模板
    `https://$PROXY_HOST:$PROXY_PORT/.well-known/masque/udp/{target_host}/{target_port}/`（§2；Well-Known URI 见 §8.2）。
  - 目标地址形态（§2/§3）：`target_host` = DNS 名 / IPv4 字面 / IPv6 字面（**冒号必须百分号编码**，如 `2001%3Adb8%3A%3A42`）；IPv6 scoped zone id **
    不支持**；`target_port` = 1..65535；两者均不得为空。DNS 名由**代理**解析，解析失败须以 4xx + `Proxy-Status`（`dns_error`）拒绝（§3.1）。
  - 应答（§3.5）：2xx 且满足 Capsule Protocol 应答要求即成功；**其余任一应答即失败，客户端 MUST 中止请求**。
  - 载荷（§5 + RFC 9297 §2.1）：HTTP/3 上 HTTP Datagrams 直接承载于 **QUIC DATAGRAM 帧**（非 capsule 包装）——帧体 = `Quarter Stream
    ID`(varint) + `HTTP Datagram Payload`；MASQUE 的 payload = `Context ID`(varint，**0 保留给 UDP 载荷**) + **未改动的原始 UDP 字节**（
    无地址头——目标地址在 URI 里）。`Context ID` 为 62 位变量长整数；非零值动态分配（偶数=客户端、奇数=代理），同一 HTTP 命名空间内不得重复分配；未知 Context ID 静默丢弃或按 RTT 量级短时缓
    冲。
  - 上限与失败（§5/§3.1/§6.1）：Context ID 0 的 UDP 载荷 **>65527 字节 MUST 中止该流**；代理在 IP 层 MUST NOT 引入分片（IPv4 可设 DF 则 MUST 设），过大报静默丢
    弃；MUST NOT 为批处理而排队；因不活动关闭 socket 的空闲期 SHOULD NOT 低于 2 分钟；UDP 数据报的 socket 存活期与请求流绑定，socket 不可用 MUST 关闭请求流。
  - HTTP/3 特化：数据报与请求以 Quarter Stream ID（请求流 ID ÷ 4）关联；HTTP/3 数据报仅在对应流发送侧开放时可发；在 HTTP/3 上收到与无语义请求关联的数据报 → 以
    `H3_DATAGRAM_ERROR (0x33)` 中止请求流（RFC 9297 §2）；启用需交换 `SETTINGS_H3_DATAGRAM`（RFC 9297 §2.1.1）。
  - TCP 隧道面不属 RFC 9298（该 RFC 仅规范 UDP）——CONNECT-IP 面由同族 draft 级规范覆盖；本项 CONNECT-UDP/IP 分离口径即此。
- 载具核验（2026-11-19，本仓源码核读）：h3 0.0.8 **已支持 Extended CONNECT**——`:protocol` 伪头发射点 `src/proto/headers.rs:185`、解析点 `:306`（
  `Field::Protocol`）；quinn 0.11.9 / quinn-proto 0.11.19 提供 QUIC DATAGRAM 帧面；`[patch.crates-io]` 的 rustls fork 与上述版本共存已在
  Hysteria2 面实证。**结论：零新增依赖即可承载**（与 RIL-119 trusttunnel 的 h2 路线相比，此处新增的是 QUIC/H3 流控面）。
- 验收对端定位（2026-11-19，本席取证，**对端可得**）：
  - 权威实现 = **`quic-go/masque-go`**（MIT，266 star，2026-11-15 推送即活跃，最新 tag v0.6.0）：「MASQUE: Proxying UDP in HTTP/3, RFC
    9298」，同时提供客户端与代理实现，基于 quic-go。服务端入口 `cmd/proxy/main.go`——`flag` 参数 `-t <URI 模板>` `-b <bind ip:port>` `-k <key>` `-c
    <cert>`，`http3.Server{ EnableDatagrams: true }`（数据报面已启用），模板路径经 `uritemplate` 展开后注册 `http.HandleFunc`，
    `masque.Proxy{}.Proxy(w, req)` 拨目标并中继。
  - 本席取该对端的通路取证：GitHub REST API 经本席**代理**出口 IP（共享代理 13.230.254.187）未认证限额已耗尽（全 403），但**直连** `api.github.com` 可用（
    `/rate_limit` 200、59/60 余量、1.3s）；`raw.githubusercontent.com` 无论直连还是经代理都返回损坏的 404（对照组
    `tokio-rs/tokio/main/LICENSE-MIT` 确定存在亦 404），故**文件内容须经 API `contents` 端点（base64）取**——本段引用的 go.mod / README /
    cmd/proxy/main.go 即该口径取回。
  - crates.io sparse index：`masque` / `masque-quic` / `masque-proxy` / `masque-client` / `quic-masque` / `h3-masque` /
    `masque-connector` 全 404——**Rust 侧无 MASQUE 库落点**，故载具只能自写（h3 + quinn 已在仓）。注意：先前记忆的 `miekg/masque-quic` 经 API 核实**不存在
    **（404），真实名是 `quic-go/masque-go`。
  - 工具链：本席原无 Go（`go version` 不存在），Go module proxy 可达（`golang.org/x/net` 200、`github.com/quic-go/quic-go` 正常返回版本列表）；已下载
    **go1.26.11.linux-amd64.tar.gz**（64M，sha256 `9849f4e0…710ec` 与 go.dev 公布值逐字一致）满足 `go.mod` 的 `go 1.26.0` 要求——**对端可本席
    构建**（无预构建发布资产，须自构）。
  - 已交付面：TCP = HTTP/3 无 `:protocol` 的 CONNECT（RFC 9298 不覆盖 TCP，该面由同族 draft 规范；masque-go 代理侧只注册 URI 模板路径处理器，**未注册通用
    CONNECT 处理器**——故 TCP 面以仓内镜像对端验收 + 具名边界记录）；UDP = `:protocol = connect-udp` + QUIC DATAGRAM 帧（`Quarter Stream ID` +
    `Context ID` 0 + 原始 UDP 字节）+ `capsule-protocol: ?1`，经仓内 h3 镜像对端与真实 `quic-go/masque-go` `cmd/proxy` 对端双重验收。
- **版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用 / UDP / 服务端面**：按下述钉定交付——**公开 API** = `MasqueConnector` /
  `MasqueUdpConnector` / `MasqueUdpRelay` / `MasqueUdpStats`（crates/rillane-protocols/src/outbound/masque.rs，自
  `rillane_protocols` 再导出）；**旁路** = 客户端不解析目标主机（由代理解析——`target_host` `.invalid` 保留域往返实证平台旁路）；**取消** = 关联丢弃/转发任务中止即释放对端连接
  （镜像 `closed` 计数）；**统计** = `MasqueUdpStats` datagrams_sent / datagrams_recv / datagrams_dropped；**复用** = 每关联一条 QUIC 连接（
  无连接复用池交付）；**UDP** = 已交付（`udp: true`，RFC 9298 CONNECT-UDP）；**服务端面** = 未交付（具名——入口侧不在本项范围，RIL-120 为客户端面）。**版本 / 许可 / 平台**
  ：无外部库——载具为仓内 h3 0.0.8 + h3-quinn 0.0.10 + quinn 0.11.9 / quinn-proto 0.11.19（零新增依赖）；对照 RFC 自写；真实对端（`quic-go/masque-go`
  v0.6.0，MIT，本席自构）仅作进程内验收对端。
- 复开条件：**已交付——无复开待办**。上述评估钉定（规范、载具、对端）贯穿交付全程；剩余具名边界（服务端面、连接复用池、mihomo 密钥隧道等价性）为独立事项，不构成本项复开。

## openconnect

OpenConnect / Cisco AnyConnect（Cisco Secure Tunnel Protocol，CSTP）——三层 VPN 客户端面（出口）。

- **结论**：**无可用库后端**——crates.io 各选项均为 C 绑定或无许可；无一符合工作区纯 Rust + rustls 姿态（调查见下）。自写**获准**（无后端结论在此留证，满足本项门禁）且架构可行：CSTP 隧道经
  TLS（仓内 rustls）上的 HTTPS + HTTP CONNECT 承载，cstp 帧编解码小，三层→TCP 桥有仓内先例。**已交付**（RIL-121，
  `crates/rillane-protocols/src/outbound/openconnect.rs`）：控制通道（两步 webvpn 表单认证 + `CONNECT /CSCOSSLC/tunnel`）、CSTP 帧编解码（
  `STF\x01` 头，魔术/版本/保留字节校验）、用户态 smoltcp 三层桥（出口拨号器 + 隧道侧 DNS 经 CSTP DATA 帧）。**仅交付 TCP 应用面**；验收对端为本席真实 `ocserv` 服务（见下）——真实
  对端成功/失败/取消/拆除/统计已验。
- 后端调查（2026-11-22，本席取证）：
  - crates.io：`openconnect-core` / `openconnect-sys`——对 C 库的 C 绑定；`anyconnect` / `anyconnect-sys`——**自带 OpenConnect 9.20
    C 源码**（仅 LGPL-2.1，openssl + libxml2，autotools 构建，0 star，74-128 下载，v0.1.1，edition 2024 / rust-version 1.85）——C 构建链 +
    openssl 将进入仓库，破坏纯 Rust + rustls 姿态；`reopenconnect`——无许可、无仓库（2021），不可用。
  - GitHub：仅 `ctaggart/openconnect-rust`（1 star，c2rust 实验，非维护绑定）。**无纯 Rust OpenConnect 实现。**
- 线上形态（以 OpenConnect 源码为实现真源，自 gitlab.com/openconnect/openconnect `cstp.c` / `auth.c` / `openconnect-internal.h` 核读）：
  - **控制通道**：HTTPS POST 至 `/+webvpn+/index.html`（表单认证：用户名/密码/组）→ XML 应答携带会话令牌 + `webvpn` cookie；隧道复用该 cookie。
  - **隧道建立**：HTTP CONNECT `/CSCOSSLC/tunnel HTTP/1.1`，带 `webvpn` Cookie 与 `X-CSTP-Version: 1`、`X-CSTP-Hostname`、
    `X-CSTP-Protocol: Copyright (c) <年> <用户>`、`X-CSTP-Base-MTU`、`X-CSTP-MTU`（可选）、`X-CSTP-Address-Type: IPv4|IPv6`、
    `X-CSTP-Address`（可选）、`X-CSTP-Full-IPv6-Capability: true`（可选）。2xx → 该连接即成为 CSTP 隧道。
  - **CSTP 帧**：8 字节头 `S T F 0x01` + `payload_len`（大端 u16）+ `packet_type`（u8）+ `0x00`；接收侧拒绝任何不匹配魔术/版本的头及任何非零第 7 字节。包类型（
    `openconnect-internal.h`）：`AC_PKT_DATA=0`（未压缩 IP 包）、`AC_PKT_DPD_OUT=3`、`AC_PKT_DPD_RESP=4`、`AC_PKT_DISCONN=5`、
    `AC_PKT_KEEPALIVE=7`、`AC_PKT_COMPRESSED=8`、`AC_PKT_TERM_SERVER=9`。
  - **数据载荷 = 原始 IP 包**（三层——CSTP 隧道是 IP 隧道，非字节流）。此为关键架构事实：OpenConnect 是**三层 VPN 客户端**（WireGuard 族），非面向地址的代理。
  - **DTLS 数据通道可选**（`www/anyconnect.xml`：「DTLS is optional and not required for basic connectivity」；客户端尝试 UDP 数据报但「will
    only actually pass traffic over the HTTPS connection if that fails」）——基线隧道骑 HTTPS CONNECT 连接，故基线无需 DTLS（DTLS 面为具名增强
    ，非基线）。
- 在 rillane 的架构（三层→TCP 桥，仓内先例）：
  - WireGuard 出口（`crates/rillane-protocols/src/outbound/wireguard.rs`）为三层 VPN 先例：系统级（创建 TUN 接口、注入 wg-quick 风格路由 + DNS），经
    `net_mark::connect_tcp` 拨号使内核 TCP 栈路由进接口；Windows 为拒绝桩。
  - TUN 入口（`crates/rillane-runtime/src/tun_tcp.rs`）为用户态 smoltcp 先例：单个 smoltcp 0.14 `Interface`（仓内依赖）经 `TunPhy`（包队列适配器）承载
    ，逐流 socket 句柄 + waker。
  - 对 OpenConnect 出口，可移植选择为**用户态 smoltcp 拨号器**骑 CSTP IP 隧道（免 root、跨平台、无系统接口接管）；系统 TUN 路线（WireGuard 式）为 unix/root 替代。cstp
    帧编解码位于隧道边界；DTLS 为具名未来面。
- **版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用**：已交付——**版本** = 无选中库（自写于仓内 rustls + smoltcp 0.14；依赖仅变更 = 对既有 smoltcp 工作区依赖
  启用 `socket-udp`/`socket-dns`，无新增 crate）；**许可** = 自写、仓库许可；**平台** = 用户态 smoltcp 路径跨平台（系统 TUN 路径仅 unix）；**公开 API** =
  `OpenConnectConnector`（已入库，`crates/rillane-protocols/src/outbound/openconnect.rs`）+ 配置 IR `EgressConfig::OpenConnect`
  ；**旁路** = 三层——目标 IP 经 VPN 隧道路由（smoltcp 栈默认路由经 ocserv 网关）、DNS 经隧道 X-CSTP-DNS 服务器解析；**取消** = 开放阶段（TLS 握手 / webvpn POST /
  CONNECT）超时 + 流丢弃 socket 拆除；**统计** = 逐流 `FlowReport { upstream, downstream }` 经统一 EgressConnector 面；**复用** = 每节点一条隧道（
  CSTP 为单一隧道流；无复用），隧道断链后惰性重建。
- 验收对端：**`ocserv`**（C；权威在 gitlab.com/openconnect/ocserv——GitHub 镜像 2021 已归档；最新版 1.6.0）。Ubuntu 25.10 经 `apt` 提供 `ocserv
  1.3.0`——**本席对端已装并运行**（`/home/cui/ocpeer`，`sudo ocserv -c /home/cui/ocpeer/ocserv.conf -f`，监听 `127.0.0.1:4433`；配置：
  `listen-host = 127.0.0.1`、`tcp-port = 4433`、`auth = "plain[/home/cui/ocpeer/passwd]"`、`device = ocpeer0`、`ipv4-network
  = 10.200.0.0/24`、`dns = 8.8.8.8`、`mtu = 1400`）。线格式已实证（认证 POST、`Set-Cookie: webvpncontext`/`webvpn`、`CONNECT
  /CSCOSSLC/tunnel` → `200 CONNECTED` 携 `X-CSTP-Address: 10.200.0.x` / `X-CSTP-MTU`、CSTP 帧 `STF\x01`+be16 len+type+0x00
  ）。**真机互通门**：`real_peer_openconnect_reaches_tunnel`（`#[ignore]`，本地手动——CI 不跑）以 `demo/demo` 走通认证、建起 CONNECT 隧道并把首个 TCP
  SYN 拨入隧道（失败点为隧道内无主目标 `10.200.0.99:9` → 「目标连接建立失败」，绝非认证错误）——真 ocserv 互通已验。**完整契约**（成功回环 + 每流 `FlowReport` 统计 + 两流共一隧道的
  会话复用 + 错密码具名失败 + UDP 流具名拒绝 + 流中途取消拆除对端可见）以仓内 **CSTP 镜像对端**（
  `crates/rillane-protocols/tests/openconnect_contract.rs`——rustls 自签 TLS + webvpn 两步认证 + `CONNECT` + 用户态 smoltcp 回显栈上的
  CSTP 帧）验收——CI 可跑、无需 sudo。
- 交付边界（留证，不复审）：**仅 TCP 应用面**——UDP/QUIC 应用流具名拒绝（三层栈原理可承载，但 UDP 应用面未交付；catalog `udp=false`）；**无 DTLS**（基线骑 HTTPS CONNECT 连
  接；DTLS 为增强）；**无系统 TUN 路线**（选用户态 smoltcp 路径；系统 TUN/root 路径为 unix 替代，未交付）。订阅边界：mihomo/Clash 无 `openconnect` 出站类型——导入按既有类
  型级不支持口径报损失（无同名类型可拒）、导出具名跳过。
- 复开条件：已交付（RIL-121）；上述具名边界为增强，非基线要求。

## openvpn

- **结论**：**库承载——载具钉定 `corevpn-protocol` 0.6.0**，交付为 `OpenVpnConnector`（RIL-122，2026-11-22；目录条目、IR 变体、连接器面、runtime 接线与
  clash 导入导出均就位）。自写**未触发**（存在可用纯 Rust 后端）。调查证据（crates.io 2026-11-22 + 载具仓源码核读）：
  - OpenVPN 3 Core 绑定拒绝——与 OpenConnect C 绑定调查同族：`openvpn-connect` / `openvpn-connect-sys` 0.1.2（"Safe/Raw Rust bindings
    to the OpenVPN 3 Core client API"）与 `openvpn-rust-bindings` 0.1.0——均为 OpenVPN 3 Core 原生库（gnutls/openltp）的 C 绑定，破坏工作
    区纯 Rust + rustls 姿态。
  - `openvpn-parser` 0.6.0（rusticata，MIT/Apache-2.0，约 4.8 万下载）仅为**配置解析器**（2021-09 后未更，约 5 年陈旧）——无会话/协议/通道面。
  - 其余命中均非可嵌入客户端：`nm-openvpn-sso`（NetworkManager 插件）、`openvpn-manager` / `openvpn-mgmt-codec` / `openvpn-mgmt-frame`（管理接
    口工具族）、`vortix` / `vopono` / `tunsmith` / `product-os-vpn` / `vpn-shroud` / `openvpn3-indicator-rs`（均驱动**系统 `openvpn`
    二进制**）、`openaws-vpn-client` 0.1.8 / `fvpnc` 0.1.3（特定商业供应商 CLI 客户端）。
  - **载具 = `corevpn-protocol` 0.6.0**（pegasusheavy/corevpn；**MIT OR Apache-2.0**；2026-03-05 更新；依赖 `rustls 0.23` +
    `tokio-rustls 0.26` + `tokio` + `bytes` + `socket2` + 同仓 `corevpn-core`/`corevpn-crypto`——工作区相容 TLS/工具链姿态，无 C、无非标许可
    ）。完整 Rust OpenVPN 实现、**双角色**：会话面 `ProtocolSession::{new_client, new_server, create_hard_reset_client,
    create_hard_reset_response, create_control_packets, create_control_packet, create_ack_packet,
    install_keys(is_server), encrypt_data, get_retransmits, should_send_ack, next_timeout, is_established, rotate_key,
    set_tls_auth, set_cipher_suite}`；TLS 面 `TlsHandler` / `TlsClientHandler` + `create_client_config` /
    `create_server_config` + `load_certs_from_pem` / `load_key_from_pem`；通道模块 `control`（`ControlPacket` /
    `ControlMessage` / **`KeyMethodV2`** / `PushReply` / `PushRoute` / `Topology`）、`data`（`DataChannel` / `DataPacket`）
    、`reliable`（`ReliableTransport` / `ReliableConfig` / `TlsRecordReassembler`）、`opcode` / `packet`。
  - 实机驱动 = **`corevpn-cli` 0.6.0**——真实 VPN **客户端**二进制：**标准 `.ovpn` 解析器**（`remote` / `protocol` / `cipher` /
    `data_ciphers`（NCP）/ `auth` / `verb` / CA + 客户端证书 + 私钥 PEM / `tls-auth` 键 + `key-direction` / `remote-cert-tls` /
    `dev tun|tap`）与文档化流程「含 tls-auth、TLS 1.3、KeyMethodV2 交换、TUN 转发」——发标准控制报文 `V4,dev-type tun,link-mtu 1560,tun-mtu
    1500,proto UDPv4,cipher {},auth [null-digest],keysize 256,key-method 2,tls-client`，再候服务端 KeyMethodV2 +
    **PUSH_REPLY**（路由/DNS）。`corevpn-server` 声明「Standard OpenVPN certificate authentication works out of the box」。
- 版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用 / UDP / 服务端面：**已交付**（RIL-122）——**版本** = 载具钉定 `corevpn-protocol` 0.6.0（连同兄弟
  crate `corevpn-core`/`corevpn-crypto`，与 rustls patch 一并在工作区钉定）；**许可** = 载具 **MIT OR Apache-2.0**；**平台** = 用户态 smoltcp
  路径跨平台（无 root、无 TUN）；**公开 API** = `OpenVpnConnector`（树内，`crates/rillane-protocols/src/outbound/openvpn.rs`），配置 IR 为
  `EgressConfig::OpenVpn`（字段：`server` / `port` / `ca_pem`（必填非空——载具根库非空硬要求）/ `cert_pem` / `key_pem` / `cipher`（白名单
  `AES-256-GCM` | `CHACHA20-POLY1305`，白名单外汇名拒绝）/ `tls_auth_key` + `key_direction`（可选 tls-auth）/ `sni`）；**旁路** = 三层——目标
  IP 经隧道路由（smoltcp 栈经下推 `route-gateway` 的默认路由，DNS 由下推 `dns` 服务器），`tun-mtu` 取自服务端 KeyMethodV2 options；**取消** = 握手 /
  KeyMethodV2 / PUSH_REPLY 超时 + 流丢弃即拆套接字；**统计** = 统一 EgressConnector 面的逐流 `FlowReport { upstream, downstream }`；**复用**
  = 一节点一条隧道（单个 OpenVPN 会话，无多路复用），隧道破损后惰性重建；**UDP** = 未交付（目录 `udp=false`，UDP/QUIC 应用面汇名拒绝）；**服务端面** = 未交付（仅客户端角色）。
- **真实对端验收——2026-11-22 已核验通过**（本席标准对端互通）：对端 = 标准 **`openvpn` 2.7.0**（apt）服务端 @ 127.0.0.1:21194/udp，配 **`disable-dco`**（见
  下文载具边界）；客户端 = rillane `OpenVpnConnector`。结果：控制面全链（TLS 1.3 + KeyMethodV2 + 含 `ifconfig`/`route-gateway`/`dns`/`ping` 的
  **PUSH_REPLY**，两侧安装 PRF 数据通道密钥），随后**完整数据面回环**——客户端栈（10.8.0.2/24）上的 TCP 流经隧道抵达服务端 tun0（10.8.0.1）的本地回显监听，逐字节核对回显并校验
  `FlowReport` 计量。由 `real_peer_openvpn_2_7_roundtrip` 驱动（`#[ignore]`，本席手动验收——CI 不跑；需 sudo 服务端 + `/home/cui/ovpnsrv` PKI
  ）。
- **完整契约**（成功回环 + 逐流 `FlowReport` 统计 + 一节点隧道跨两流会话复用 + CA 缺失汇名失败 + UDP 流汇名拒绝 + 中途取消拆链且对端可观测）对**树内 corevpn 服务端角色镜像**（载具
  `ProtocolSession::new_server` + TLS 1.3 服务端 + KeyMethodV2 服务端格式 + PUSH_REPLY + PRF `install_keys(true)`，骑用户态 smoltcp
  回显栈）在 `crates/rillane-protocols/tests/openvpn_contract.rs` 中验证——CI 可跑，无需 sudo。
- 交付边界（记录在案，不再重议）：**仅 TCP 应用面**（UDP/QUIC 应用流汇名拒绝，目录 `udp=false`）；**无服务端角色**（仅客户端）；**无系统 TUN 路线**（选用户态 smoltcp 路径；系统
  TUN/root 路径为 unix 备选，未交付）。**载具边界**：载具**只用经典 OpenVPN PRF** 派生数据通道密钥（其 TLS 面有 `export_keying_material`，但从未接入密钥派生路径），且客户
  端只发 **P_DATA_V1**——故连接器广告 `IV_PROTO=20`（剥掉未实现的 `data-v2` 0x02 与 `tls-ekm` 0x08 位），使标准服务端协商出 `key-derivation prf` 且不给
  `peer-id`；标准服务端的 **DCO**（内核数据通道卸载，2.7 默认开启）要求 P_DATA_V2，否则丢弃客户端——验收服务端跑 `disable-dco`，用户态数据通道随后接受 P_DATA_V1 + PRF。无
  `skip_cert_verify` 字段：载具核验器除「根库非空」外什么都不查，故 `ca_pem` 必填非空，证书链由 rustls 对该根库校验。订阅边界：mihomo/Clash 无 `openvpn` 出站类型——导入走既有
  类型不支持亏损通道汇名上报（无同名类型可拒），导出具名跳过。
- 复开条件：已交付（RIL-122）；上述命名边界为增强项，非基线要求（若需对启用 DCO 的标准服务端跑数据面，再开 `tls-ekm`/P_DATA_V2 支持）。
- **验收对端**：**`openvpn` 2.7.0**——本席 apt 已装并用作上述决定性核验的真实对端（`openvpn: 2.7.0-1ubuntu1.4`）。
- **决定性子验点——2026-11-22 已核验通过**（本席标准对端互通）：对端 = 标准 **`openvpn` 2.7.0**（apt）服务端 @ 127.0.0.1:21194/udp（openssl CA+服务端+客户端证书，
  `data-ciphers AES-256-GCM`，`auth SHA256`，`topology subnet`，`server 10.8.0.0/24`）；客户端 = 载具仓构建的 `corevpn-cli` 0.6.0，以**标
  准** `client.ovpn` 驱动（内联 CA/证书/私钥，`remote-cert-tls server`，`cipher AES-256-GCM`，`auth SHA256`）。结果：TLS 1.3 握手完成（
  `TLS13_AES_256_GCM_SHA384`）；服务端 KeyMethodV2 解析成功（`V4,dev-type tun,link-mtu 1553,tun-mtu 1500,proto UDPv4,auth
  SHA256,keysize 128,key-method 2,tls-server`）；**PUSH_REPLY 收到并解析**（`route-gateway 10.8.0.1,topology subnet,ping
  10,ping-restart 120,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM,key-derivation tls-ekm`）；数据通道密钥派生并安装
  ；`VPN session established!`。唯一失败为 TUN 设备创建（非 root 下 EPERM）——操作系统边界而非协议失败（rillane 为用户态三层连接器，从不创建 TUN）。**载具据此确认，降级条款关闭**
  。
## tailscale

- **结论**：**库承载——载具钉定 `tailscale` 0.7.1**（RIL-123，2026-11-22 交付；目录条目/IR 变体/连接器面/runtime 接线/clash 导入导出俱在）。自写**未触发**（存在维护中的
  纯 Rust 实现）。调查证据（crates.io 2026-11-22 + 载具仓 README/源码核读）：
  - **`libtailscale` / `libtailscale-sys` 0.2.2**（下载 1.26 万/1.29 万，2026-02）及镜像 `esper-libtailscale(-sys)` 0.2.3、`rsnet`
    0.2.0——均为对 Tailscale `libtailscale` **C 库的 FFI**（原生链接 Go 控制面 + netstack）。与 OpenVPN 3 Core / OpenConnect C 绑定拒收同族：破坏
    工作区纯 Rust + rustls 姿态。
  - **`tsnet` 0.1.0**（下载 2.3 千，**2023-03-12**——3.5 年未更，无后续发布）——「把 Tailscale 编进你的程序」crate；无人维护。
  - **`tailscale-client` 0.1.5**（下载 4.8 千，2025-03，无 repository/homepage）——**控制面管理 API 客户端**（auth key / tailnet 管理），非数据面隧
    道。
  - **`rscale` 0.1.0**（下载 31，2026-04-16）——**自托管控制面服务端**（「运维单 tailnet」），即协调服务端一侧，非客户端。
  - **`geiserx_tailscale` 0.58.9**（下载 4.9 千，2026-11-19）——上游仓的 fork，其自 README 带常设 `CAUTION`：「This software is unstable
    and insecure... **do not** build production software using these libraries or rely on it for data privacy until
    I've had a chance to batten down some hatches and complete a third-party audit.」据此拒收；取上游 crate 为载具。
  - **`ts_derp` 0.7.1**（下载 31.9 万）——非客户端，乃载具的 DERP 模块；记录在案因数据面可回退其上。
  - **载具 = `tailscale` 0.7.1**（tailscale/tailscale-rs；**BSD-3-Clause**；2026-11-06 发布，近 30 日下载 1.2 万；依赖
    `ts_control`/`ts_keys`/`ts_netstack_smoltcp`/`ts_runtime` 0.7.1 + `tokio` + `rand 0.10` + `serde`/`serde_json` +
    `thiserror 2` + `tracing` + `url`——**纯 Rust、无 C**；可选 `axum`/`ratatui`/`russh` 特性在 tailnet-SSH 面，我们不启用）。「A
    work-in-progress Tailscale library written in Rust」，C/Elixir/Python 绑定为**独立** crate（`ts_ffi` 等）发布，核心 crate 本身保持纯
    Rust。
  - 已实现（自述，README *Status*）：**tailnet 上创建 TCP 与 UDP 套接字**；**经公共 DERP 中继与对端通信**；**多情况下经直连与对端通信**；**与 Tailscale Go 客户端、
    `tsnet`、`libtailscale` 互通**；Rust API。即将到来：DNS 转发、按主机名查对端、端口映射。不支持：出口节点（任一角色）、MagicDNS、私有 DERP、子网路由器、taildrop、
    serve/funnel/SSH、节点共享、应用能力、自动密钥轮换；平台 AIX/Android/BSD/iOS/Plan9/QNAP/Synology。
  - TLS 姿态工作区相容：载具 `ts_tls_util` 骑 **`tokio-rustls 0.26`**（→ rustls 0.23——与本工作区钉定同对；`ts_http_util`/`ts_transport` 在其下）+
    `webpki-roots` 校验协调服务端证书链；用户态数据路径为 `ts_netstack_smoltcp`——**「opinionated wrapper around smoltcp」**，即与树内
    OpenConnect/OpenVPN 同构的用户态三层桥模式。
- 版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用 / UDP / 服务端面：**已交付**（RIL-123）——**版本** = 载具钉定 `tailscale` 0.7.1（工作区
  `tailscale = "0.7"`，锁内 0.7.1；伴生 `ts_control`/`ts_keys`/`ts_netstack_smoltcp`/`ts_runtime` 0.7.1）；**许可** = 载具
  **BSD-3-Clause**；**平台** = 用户态 smoltcp 路径跨平台（无 root、无 TUN）；**公开 API** = `TailscaleConnector`（树内
  `crates/rillane-protocols/src/outbound/tailscale.rs`）配 IR `EgressConfig::Tailscale`（字段：`control_url`（必填非空——绝不静默指官方协调端
  点）/ `auth_key`（必填，preauth key）/ `hostname`（可选）/ `ephemeral` / `key_file`（节点身份持久化；载具 `load_or_init` 缺失即新建身份））；**旁路** =
  三层——目标解析为 tailnet 地址（IP 字面量或对端主机名经 `peer_by_name` → `tailnet_address.ipv4`），载具用户态 WireGuard 数据面（直连或 DERP 中继）交付；**取消**
  = 连接期限 + 授权超时 + 流弃套接字拆除 + `Device::shutdown`；**统计** = 逐流 `FlowReport { upstream, downstream }` 经统一 EgressConnector 面；
  **复用** = 一节点一 `Device`（一条 tailnet 身份），全部流多路复用同一控制 + 数据通道；**UDP** = 未交付（catalog `udp=false`，UDP/QUIC 应用流具名拒绝）；**服务端面**
  = 未交付（仅客户端角色）。
- **完整契约**（建期具名拒绝——control_url 空 / 控制面 URL 非法 / auth_key 空 / key_file 空——+ UDP 流具名拒绝）在
  `crates/rillane-protocols/tests/tailscale_contract.rs`（CI 可跑，无需 tailnet）与树内模块单测中验证。
- **控制面 key 获取**：载具 `ts_control::fetch_control_key` 在未启用 `ts_control` 的 `insecure-keyfetch` 特性时会把 key URL **强制改写为
  https**。本工作区启用该特性（工作区 `ts_control = { version = "0.7", features = ["insecure-keyfetch"] }`，feature 统一挂到
  `rillane-protocols` 上——不直接调用），使 key URL 沿用用户给定的 `control_url` scheme：**https** 官方控制面仍校验证书链，**纯 http** 自托管 `headscale`
  控制面可用。此为载具文档明示的集成测试开关，且由 IR 中显式具名的 `control_url` 选择把守（绝不静默）。
- **验收对端**：**自托管 `headscale` + 标准 Go `tailscaled`**——决定性门为真实 tailnet（载具 README 自称与 Go 客户端 / `tsnet` / `libtailscale` 互通）
  。本席钉定：**`headscale` v0.29.7**（2026-10-30，commit c9cf210b8）+ **`tailscaled` 1.104.4**（commit 938213198），静态二进制在
  `/home/cui/tsrs_acceptance/bin`（两者 apt 均无候选；对端基础设施在 `/home/cui` 下，非 `/tmp`）。由 `real_peer_tailnet_roundtrip`（
  `#[ignore]`，本地手动验收——CI 不跑）驱动。**真机对端互通已验证**（2026-11-22）：该测试在本席实机通过——连接器经 preauth key 注册自托管 `headscale`、解析对端（字面量
  `100.64.0.1`）、对 `tailscaled-peer`（标准 Go 客户端的 tailnet 地址）完成**字节精确 TCP 回显回环**，约 5 秒，经**纯 HTTP** 控制面（
  `http://127.0.0.1:9880`）。
- **具名风险**（记录在案，不再重议）：载具 pre-1.0 且自述「There are no compatibility guarantees at the moment」；其 NAT 穿透仍在进展中，数据面**可能回退 DERP 中
  继**（相应延迟/吞吐损失）——经 DERP 通过的验收仍是真实回环，但须如此标注。
- 复开条件：出现带标准 tailnet 验收记录、可取代本次的维护中纯 Rust Tailscale 客户端。

## zerotier

ZeroTier——层 2 覆盖组网（本项为组网 endpoint：授权、虚拟网络与退出恢复）。

- **结论**：**无可用库后端（数据面）**——crates.io 上唯一的纯 Rust ZeroTier crate 是加密/协议**原语**，非 mesh 节点；唯一真实的数据面载具是官方的 **C++** `libzt`（
  C/C++ 绑定，破坏纯 Rust + rustls 姿态，上游 **BSL 1.1**，且 crates.io 侧**未声明许可**——三条理由全拒收）。自写**不相称**：一个可用的节点是完整的层 2 覆盖协议栈（VL1 身份/加密
  信道/对等发现/NAT 穿透/根服务器中继 + VL2 以太网帧/网络配置 + 控制器交互），比仓内自写先例（点对点隧道/代理协议：OpenConnect CSTP、MASQUE、XHTTP）高一个量级。**未交付**——评估留证于下；
  复开条件见末条。
- 后端调查（2026-11-22，本席留证）：
  - crates.io `zerotier` 0.1.0（2020-04-22，transumption/zerotier-rust；下载 1749，近期 4）——**6 年未更**，纯 Rust 加密/协议原语（
    ed25519-dalek / salsa20 / x25519-dalek 依赖族，无网络栈、无异步运行时）。
  - crates.io `zerotier-api` 0.2.0（2024-07-30，zo-el/zerotier-rs；下载 4008，近期 21）——`lukateras/rust-zerotier-crypto` 的 fork；
    **仅加密原语**（1 star、0 fork、19 次提交、无 release）；非 mesh 节点。
  - crates.io `libzt` 0.1.2（2021-05-31，zerotier/libzt；下载 5372）——**C/C++ 核心**（构建依赖 `bindgen` + `cmake` + `libc`；构建须 C 工具链
    与 CMake）；上游许可 **BSL 1.1**（商业用途受限）；crates.io 侧**许可字段为 `None`**——三条理由全拒收（C 绑定、上游许可受限、未声明许可）。
  - crates.io `zerotier-client` 1.0.1 / `zerotier-central-api` 1.2.1 / `zerotier-one-api` 1.2.1 / `ikit-net` 0.1.1——**控制
    面管理 API 客户端**（ZeroTier Central / ZeroTierOne JSON API），非数据面隧道。
  - crates.io `zeronsd` 0.5.0（官方）——DNS 解析器工具，非节点；`zt` 0.1.1——命名空间占位；`ztui` / `ztui-core` / `ztnet` / `ztcli`——骑
    `zerotier-cli` / Central API 的 CLI/UI 包装。
  - GitHub（官方 `zerotier` org，50 仓，两页皆查）：**整族 Rust 重写已 archived**——`zssp`（ZeroTier Secure Sessions Protocol，
    **2024-10-04** archived，MPL-2.0，一个 **Noise XK 会话协议原语**——NIST/FIPS 加密 + Kyber1024 后量子，载荷无关，自述「has not yet completed
    peer review or code audit」），以及 `crypto-glue`、`identity`、`common-utils`、`udwee`、`sequential-exchange`、
    `nat-emulation`——全 archived。活跃 Rust 仓仅 `zerotier-rust-api`（Central + ZeroTierOne API 客户端）与 `zeronsd`（DNS）。**数据面节点仅
    C++**：`ZeroTierOne`（核心，**MPL-2.0**）与 `libzt`（内嵌）。
- **控制器（验收阻点）**：入网须由**控制器**授权成员并下发网络配置。但**无开源控制器**——ZeroTierOne 的控制器位于仓库 `nonfree/` 目录（source-available、非自由许可；README 的「
  Network Controller」链到 `nonfree/controller/README.md`），公共的 zerotier.com 控制器为专有托管服务。社区对「自托管 ZeroTier 控制面」的答案是**换协议**（
  Tailscale/headscale、NetBird、EasyTier、Netmaker、n2n），而非 ZeroTier 控制器。对照 RIL-123：Tailscale 自带开源 `headscale`，正是它使自托管
  tailnet 验收成为可能。
- **版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用**：不适用——未交付（无目录条目、无 IR 变体、无连接器面）。唯一数据面选项（`libzt`）为 C++ / BSL-1.1 / 未声明许可；纯
  Rust crate 根本不暴露节点或数据面 API。
- 复开条件：出现**维护中的完整纯 Rust ZeroTier 节点**（官方 Rust 重写复活、社区实现、或 `zssp` 成熟并扩展为完整节点）**且**存在自由/开源的自托管控制器可作验收对端。在两者皆成立前，交付被「无载具 +
  无对端基础设施」双阻——本仓拒绝的「自己对自己」族（无真实对端即无验收证据，为常设规则；与 MASQUE 待对端前、OpenConnect 待 ocserv 前的阻塞同族）。

## easytier

EasyTier——层 3 覆盖组网 VPN（本项为组网 endpoint：节点生命周期与路由所有权）。

- **结论**：**载具候选存在但不可作流面嵌入承载**——`easytier` 为纯 Rust、TLS 相容、去中心化 mesh VPN，但许可为 **LGPL-3.0（仅此）**、公开 API 为**节点守护 + TUN** 形态（无
  `tcp_connect` 型嵌入流原语）、唯一实用集成是**驱动 `easytier-core` CLI 二进制**（系统 TUN + 路由注入）——本仓 OpenVPN 评估已拒收的同族。**未交付**——评估留证于下；复开条件见
  末条。
- 载具调查（2026-11-22，本席留证）：
  - **载具候选 = `easytier`**（EasyTier/EasyTier，GitHub **14.9k star**，活跃——提交至 2026-11-20（PR #2859）；最新 stable **v2.6.4（
    2026-05-12）**、最新 **v2.7.1 预发布（2026-11-16）**）。纯 Rust + Tokio；**去中心化**（无控制器——对等节点互相发现，mesh 直通承载；对照 ZeroTier 的控制器硬依赖）。数
    据面 = **`boringtun-easytier` 0.6.1**（纯 Rust WireGuard）+ **`tun-easytier`**（TUN）+ **`smoltcp 0.11`**（用户态栈）；对等链路 `quinn
    0.11` / `tokio-websockets`；NAT 穿透 `stun_codec`。**TLS 姿态工作区相容**：`rustls ^0.23` + `tokio-rustls ^0.26`（本仓钉定同对）+
    `rcgen`（mesh 自签证书）+ `ring ^0.17`——无 C、无 C 工具链。
  - **许可 = LGPL-3.0（仅此）**——GitHub 许可指示、README（「EasyTier is released under the LGPL-3.0」）、LICENSE 文件（标准 LGPL-3.0，v3
    2007-06-29）三处一致确认；**无双重许可、无商业选项**。crates.io 标记 `non-standard`。
  - **API 形态**：crate 公开面（docs.rs 最后成功构建 1.2.3）为 `launcher::{EasyTierLauncher, MyNodeInfo, NetworkInstance,
    NetworkInstanceRunningInfo}` + `rpc`（管理 gRPC，tonic/tarpc）+ `common`/`tunnel`/`utils`——**节点守护启动器**，非逐流连接器。**无
    `tcp_connect(peer) -> stream` 原语**（对照 `tailscale` 0.7.1 的 `Device::tcp_connect -> netstack::TcpStream`）：数据面经 mesh
    **TUN 虚拟 IP** 出口，非可借用的套接字流。文档覆盖率 **11.81%**；**docs.rs 构建 `easytier` 2.0.3 失败**（最后成功构建 1.2.3）；0.1.0–1.0.0 版本曾标「is
    not a library」。
  - **版本滞后**：crates.io 停在 **2.0.3（2024-10-13）**，GitHub 项目已 **2.6.4 / 2.7.1（2025–2026）**——项目在 GitHub 发版，不发 crates.io。
  - 相关 crate（均 EasyTier 自家，LGPL-3.0）：`easytier-rpc-build` 0.1.0（protobuf RPC 生成器）、`boringtun-easytier` 0.6.1（纯 Rust
    WireGuard）、`tun-easytier` 1.1.1（TUN 设备）。无宽松许可 fork。
- **为何不交付**：
  - **许可**：LGPL-3.0 载具入 **Apache-2.0** 宿主（本仓许可）且**二进制分发**（nightly 构建）触发 LGPL §4 静态链接义务——组合作品须交付 Minimal Corresponding
    Source 使用户可改库后重链接。Rust 静态链接、无共享库机制。本仓迄今全部载具均为宽松许可（MIT / Apache-2.0 / BSD）：rustls、tokio-rustls、h2、quinn、smoltcp、
    corevpn（MIT/Apache-2.0）、tailscale（BSD-3-Clause）、boringtun、defguard_wireguard_rs。此前唯一考虑过的非宽松载具（`libzt`，BSL 1.1）已拒收——「
    受限许可载具」族。
  - **API 形态**：无嵌入流原语；数据面唯一出口是 mesh TUN。rillane 连接器须自持 TUN + 路由（RIL-104 WireGuard 系统 TUN 路径，root/unix）或以 `easytier-core`
    sidecar 运行并注入路由。
  - **集成族**：驱动 `easytier-core` CLI 二进制属本仓**已拒收族**——RIL-122 拒
    `openvpn-manager`/`vortix`/`vopono`/`tunsmith`/`vpn-shroud`/`openvpn3-indicator-rs` 正因其「驱动系统 `openvpn` 二进制」。
  - **API 成熟度**：文档覆盖率 11.81%，钉定 crates.io 版本的 docs.rs 构建失败。
- **验收对端**：**去中心化——对端节点本席可构**（共享网络密钥跑 `easytier-core`；无控制器、无外部账号）——mesh 族后端中最易得的真实对端。对端不是阻点；载具许可/API 才是。
- **版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用**：不适用——未交付（无目录条目、无 IR 变体、无连接器面）。
- 复开条件：（1）出现**宽松许可、可嵌入流面**的 EasyTier 库 API（库方重新许可或出现兼容 fork）；或（2）上游重新许可为 MIT/Apache/BSD；或（3）本仓正式接受 **sidecar /
  binary-driving** 集成（以独立进程跑 `easytier-core` 即免除 LGPL 义务；注意 RIL-126 Gost 的评估**未**立此先例——结论为不交付）。

## gost-relay

Gost Relay——go-gost 自有 relay/链协议（本项为出站传输：gost 专属中继，区别于策略组 relay）。

- **结论**：**无可用后端——评估留证，未交付**。relay 协议为 **GOST 专属专有协议**（仅 go-gost 可解析、实现在 Go 中、无 RFC/规范），而本仓为 Rust。**无 Rust 载具**（
  crates.io 无 go-gost crate；其全部 `gost*` 命中均为无关的俄罗斯 GOST 密码学标准），Go 库**不经巨量 cgo/Go 运行时工作不可 FFI 嵌入**，唯一实用集成是**驱动 `gost` CLI
  二进制**——本仓 OpenVPN 评估已拒收的同族。自写（把 gost relay 协议移植到 Rust）依任务验收条款仅在本「无可用后端」留证后才允许，且属后续大工程，本次不交付。复开条件见末条。
- 载具调查（2026-11-22，本席留证）：
  - **无 Rust 载具。** crates.io **零** go-gost crate：`gost-rs`/`go-gost`/`gostx`/`gost-relay` 均 0 结果；103 个 `gost*` 命中全为**俄罗斯
    GOST 密码学标准**（`gost-crypto`、`gost94`、`gost-modes`、`gost-56042`…）——无关。无 crate 实现 gost relay 线上协议（
    `gost-relay-protocol` = 0；泛化 `relay-protocol` 命中均为他域——manabrew / hns-dns / iridium / ap-relay / mpc / dig——非 gost）。标
    准 SOCKS5 crate（`socks5`、`socks5-impl`、`resocks5-net`…）说的是 RFC 1928，**不是** gost relay。
  - **上游 = go-gost/gost**（GitHub，**MIT**，**7.9k star**，858 fork，活跃：最新 stable **v3.3.3（2026-11-02）**、最新
    **v3.3.4-nightly.20261111（2026-11-11）**；v3.3.3 含 CVE-2026-98432 的默认关闭 MPTCP 修复、`go-gost/x` 升 **v0.28.1**）。其形态为 **Go
    CLI/服务二进制**：`go build cmd/gost` → 独立可执行；以 DEB/RPM、安装脚本、Docker 镜像（`gogost/gost`）分发；库面是 Go 服务框架（`go-gost/core` +
    `go-gost/x`），**非** C-ABI 库。
  - **协议性质**：文档明言「The Relay protocol is a GOST-specific protocol that has both proxy and forwarding functions」——**专有，非
    SOCKS5/HTTP；无 RFC 或外部规范**；线上格式只存在于 Go 源码。支持 TCP+UDP、用户名/密码、包裹传输（`relay+tls`/`+ws`/`+wss`/`+kcp`）、SOCKS5 式 BIND 模式（
    `bind=true`，默认关）、`nodelay` 客户端选项。行为随版本耦合，无稳定契约。
  - **库 vs 二进制**：无对宿主（非 Go）的文档化嵌入；服务框架面向 Go 内嵌设计。FFI 需把整个 gost 运行时做成 Go `c-shared`（goroutine 调度器 + GC + cgo 调用开销 +
    panic/exit 语义进入 Rust 宿主）——不成比例且脆弱。
- **为何不交付**：
  - **无 Rust 载具**：无 crate 实现 go-gost 或其 relay 协议；Rust 宿主无法链接 Go 服务框架。
  - **协议实现在 Go 中**：无规范/RFC；Rust 自写意味着逆向 gost 的 relay 帧 + 握手 + TLS/WS/KCP 包裹 + BIND + nodelay 语义，再追踪其版本化行为——不成比例且脆弱，且按任务验
    收条款（「无可用后端结论留证后才允许自写」）本就应先留证。
  - **集成族**：驱动 `gost` CLI 二进制属本仓**已拒收族**——RIL-122 拒
    `openvpn-manager`/`vortix`/`vopono`/`tunsmith`/`vpn-shroud`/`openvpn3-indicator-rs` 正因其「驱动系统 `openvpn` 二进制」。gost 亦无
    嵌入流原语。
- **验收对端**：**本席可构 gost 对端（go-gost v3.3.x）**——跑 `gost -L relay://:port`，客户端指向即可。对端可得；阻点是载具，非对端。
- **版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用**：不适用——未交付（无目录条目、无 IR 变体、无连接器面）。
- 复开条件：（1）出现**宽松许可的 Rust crate** 实现 gost relay 协议，或 go-gost 发布可干净移植的稳定协议规范；或（2）本仓正式接受 **sidecar / binary-driving** 集成（届时
  gost relay 以进程边界驱动；gost 为 MIT，无许可障碍）；或（3）本任务自写闸门作为独立大工程、针对已发布规范启动。

## tailcat

Tailcat——无控制面 TCP over WireGuard + DERP（本项为 mesh 传输：`tc` 紧凑地址即端点身份）。

- **结论**：**库承载——载具钉定 `tailcat-client` 0.1.1**，交付为 `TailcatConnector`（RIL-127，2026-11-22；目录条目、IR 变体、连接器面、runtime 接线、clash
  导入/导出齐备）。**无自写**（存在维护中的纯 Rust 客户端）。**出口/客户端面已交付**；**入口/服务端面未交付**（载具 client-only，双面 Rust 载具被依赖冲突阻断——见下）。调查留证（crates.io
  2026-11-22 + 载具仓库 README/源码实读）：
  - **上游 = tailscale/tailcat**（GitHub，**BSD-3-Clause**，**10.1k star**，Go；2026-08 TailscaleUp 开源，前身 2023-09 的 derpcat）。「
    Tailscale 开源部件的重组——像 netcat，但走 Tailscale 数据面，不用 Tailscale 控制面」。**无控制面**：`tc` 地址（`tc` 前缀 + base64 CBOR，内含服务端
    WireGuard 公钥、发现密钥、可选预共享密钥、DERP 区域信息）以带外方式承载全部连接元数据；经 DERP 中继引导，「Meow/Meowed」发现握手把对端加入 WireGuard 对端表；NAT 穿透（disco）在可
    能时升级直连 UDP，DERP 为保底。**用户态栈**（用户态 WireGuard、magicsock、gVisor/Netstack TCP/IP、DERP）——无 TUN、无路由、无 DNS、无 root、无
    Tailscale 账号。附 CLI（`cmd/tailcat`）、C 绑定（`cmd/libtailcat`）、Swift 包与 WASM demo。**无公开线格式规范**，且明言「无 API 或 CLI 稳定性承诺」——线格
    式可能变更。
  - **载具 = `tailcat-client` 0.1.1**（kosumic/whip——Whip 移动 SSH 应用的传输层；发布于 **2026-11-01**，dl 72；**MIT**；注意 0.1.0 为
    BSD-3-Clause）。**仅客户端**传输（「无 server、CLI、TUN 接口或系统路由」），建于 BoringTun（WireGuard，`default_features=false`）+ smoltcp（用户态
    TCP）+ Tokio + DERP/发现实现；**无 SSH、无 React Native、无 UniFFI、无 Go、无 cgo、无 C ABI**。依赖**特性门控**（`transport` 默认）：非可选者仅
    `anyhow`/`base64`/`ciborium`/`hex`/`serde`；启用 `transport` 后拉入 `boringtun ^0.7.1`、`smoltcp ^0.14`、`tokio`、`rustls
    ^0.23`/`tokio-rustls ^0.26`（**default_features=false**，经本仓 `[patch.crates-io]` rustls fork 解析）、`x25519-dalek ^2`、
    `crypto_box ^0.9`、`reqwest ^0.12`（rustls）、`hmac`/`sha2`/`rand 0.8`、`if-addrs`/`socket2`、`webpki-roots`、`zeroize`、
    `tracing`。API = `Identity::generate` / `from_private_key` / `from_saved_keys`（导入失败**绝不**静默生成替代密钥）/ `private_key` /
    `public_key`（`nodekey:` 前缀）；`Client::connect(address, &Identity, ClientOptions)`（解析 + 展开 DERP map + 启动 runtime + **
    中继认证 ping**）；`Client::dial_tcp(port) -> Stream`（**AsyncRead + AsyncWrite**，有界双向流，双向独立 FIN，`Drop` 即取消）；`ping` /
    `disco_ping` / `status -> RuntimeStatus` / `network_changed` / `close`；`ClientCache::connect`（按身份+服务端去重并发连接，拒绝配置冲突的
    活跃连接）；`validate_address`（离线 CBOR/密钥/中继校验，错误永不回显地址内容）；`ClientOptions { connect_timeout (30s) / dial_timeout (20s) /
    relay_only / max_streams (32，1..=256) / derp_map_url / allow_insecure_relays (生产保持 false) }`。
  - **双面载具 `tailcat` 0.1.0**（spullara/tailcat-rs；**BSD-3-Clause**，发布于 2026-09-03，dl 63）——独立 Rust 移植，具 `Server`/`Client`
    双面与**对官方 Go 实现的互通测试套件**（基线 `tailscale/tailcat @ 83921d7`），模块含 `runtime`/`derp`（原生 DERP v2）/`protocol`（密钥、紧凑地址、meow
    与 disco）/`services`（SSH/SFTP/文件）/`webdemo`/`cli`；文档覆盖率 **11.8%**；早期形态（5 次提交、14 个开放 PR、「experimental…API、CLI 与线格式兼容性
    可能变更」）。**本仓以依赖冲突拒作载具**：它要求 `russh ^0.63.1`，后者钉 `ssh-key = "=0.7.0-rc.11"`，而本仓为 RIL-113 SSH-2 面（`russh 0.65`）有意钉
    `ssh-key = "=0.7.0-rc.12"`（「rc 线漂移，钉死 rc.12」）——两 russh major 各自要求自己的精确预发布 rc，Cargo 无法统一，且 rc 线不是语义兼容区间。故**入口/服务端面无可
    集成 Rust 载具**（唯一双面载具被依赖阻断；官方 Go 二进制属本仓为 OpenVPN 已拒的二进制驱动族）。
- **版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用 / UDP / 服务端面**：已交付（RIL-127）——**版本** = 载具钉定 `tailcat-client` 0.1.1（工作区
  `tailcat-client = "0.1"`，锁解析 0.1.1）；**许可** = 载具 **MIT**；**平台** = 用户态 WireGuard + smoltcp 路径，跨平台（无 root、无 TUN、无路由）；**公
  开 API** = `TailcatConnector`（树内，`crates/rillane-protocols/src/outbound/tailcat.rs`）+ 配置 IR 的 `EgressConfig::Tailcat`（字
  段：`server_address`（必填非空——不静默指默认 DERP/端点；建期经载具 `validate_address` 离线校验，错误永不回显地址内容，因地址含凭证）/ `private_key`（可选；缺省新建临时身份；非法
  密钥在建期具名拒绝——载具绝不静默替换密钥）/ `relay_only`（缺省 false）/ `derp_map_url`（可选））；**旁路** = 用户态 WireGuard 数据面（disco 后直连 UDP，或 DERP 中继
  ），`tc` 地址**即**端点身份，flow 目标端口选择服务端所伺服端口，flow 目标主机名**不参预**寻址（载具无主机寻址面；具名于模块注释）；**取消** = 载具 connect/dial 超时 + 流丢弃取消 +
  `Client::close`；**统计** = 经统一 EgressConnector 面的逐流 `FlowReport { upstream, downstream }`；**复用** = 一个服务端地址一个 `Client`（惰
  性 `OnceCell`），在单一 runtime 上多路复用流（载具 `max_streams` 32）；**UDP** = 未交付（catalog `udp=false`，UDP/QUIC 应用面流具名拒绝）；**服务端面** =
  未交付（载具 client-only；双面载具 `tailcat` 0.1.0 被依赖冲突阻断——见上）。
- **完整契约**（建期具名拒绝——空 `server_address` / 非法 `tc` 地址（离线校验，永不回显地址内容）/ 非法 `private_key` / 空与非法 `derp_map_url`——加 UDP 流具名拒绝）由
  `crates/rillane-protocols/tests/tailcat_contract.rs`（CI 可跑，不触网）连同树内模块单测验证。
- **验收对端**：**官方 `tailscale/tailcat` Go 服务端**（BSD-3-Clause；无控制面——无账号、无控制器、无配置服务器；`tailcat serve <port>` 打印 `tc` 地址）。由
  `real_peer_tailcat_roundtrip`（`#[ignore]`，本地手动验收——CI 不跑）驱动。对端基础设施在 `/home/cui` 下（非 `/tmp`）；验收门需 Go 二进制 + 可达 DERP 中继（默
  认 DERP map 属上游项目；隔离本席运行用本地 `derper` + `RIL_TAILCAT_ADDRESS`/`RIL_TAILCAT_PORT`）。**2026-11-22：通过**——官方 Go `tailcat
  serve 39301`（go1.27.4，自 `tailscale/tailcat @ 7dda987` 构建）选定 DERP region 304（Tokyo）；连接器解析 Go 当前地址（`tc` + base64url
  CBOR `{p,i,q}`——`wire.go` 字段名 `p/k/q/i/r/c/m/N/h/t/4/6/s/d/x` 与载具逐一相同，缺省 `--hybrid false` 不发射载具忽略的 `y` 字段）、经共用
  `tailcat.dev` 地图解析 region 304、经 DERP 中继注册、完成 WireGuard 握手（地址 `q` 字段 PSK 参与）、对伺服端口拨出——**8.37s 字节精确回环**，`FlowReport`
  upstream 计数断言。
- **具名风险**（留证，不再重议）：载具 pre-1.0 且警示「API、CLI 与线格式兼容性可能变更」——本仓钉 0.1.1 使线格式按构建冻结，但升版可能不再互通；许可在 0.1.0→0.1.1 间由 **BSD-3-Clause
  改 MIT**（两者均宽松；重新许可本身是项目年轻的信号）。DERP 中继是**可达性保底**——先尝试直连发现、失败回退中继，故经 DERP 通过的验收仍是真实回环，但须如此标注。client-only 载具意味着无服务端面；
  `tc` 地址是持有即凭证（当作秘密对待；连接器拒绝回显它）。
- 复开条件：出现**带入口/服务端面的宽松许可 Rust 载具**且可集成（如 `ssh-key` rc 冲突在上游解决后启用 `tailcat` 0.1.0 的 `Server` 面，或出现瘦身服务端载具），或本仓正式接受
  **sidecar / binary-driving** 集成以交付入口面（驱动 Go `tailcat` 二进制——其 BSD-3-Clause，无许可障碍）。

## cloudflared

Cloudflared——Cloudflare Tunnel 客户端面（WS-over-TLS 至公共隧道主机名、承载裸 TCP 字节；主机名即端点身份）。

- **结论**：**树内自写客户端面**，交付为 `CloudflaredConnector`（RIL-128，2026-11-23；目录条目、IR 变体、连接器面、runtime 接线、clash 导出齐备）。生产**不依赖载具**——
  本仓角色即客户端面（WS-over-TLS 升级至隧道公共主机名、承载裸 TCP 字节，与 `cloudflared access tcp` 同义：Cloudflare 将 `tcp://` 路由以承载裸字节的 WS 连接暴露）。参考对
  端载具 `libcfd` 仅作 **dev-dependency**（验收门；resolver v2 下不泄漏进生产构建）。调查留证（crates.io 2026-11-22 + 载具仓库 HEAD/源码实读）：
  - **载具 = `libcfd` 0.2.0**（apersomany/libcfd，GitHub **47 star**；发布于 **2026-09-23**，dl 2402；**Apache-2.0**——202 行 Apache
    LICENSE 在 crate 内；edition 2024）。Cloudflare Tunnel 客户端库：**quick tunnel**（`trycloudflare.com`，匿名）+ **命名隧道**；edge 走
    **QUIC**（quinn ^0.11.11，rustls 0.23 ring）与 **HTTP/2**；origin 面 TCP/WS/HTTP（`axum-origin` 可选、缺省关）；重连/退避。仓库 HEAD 描述未发
    布的 **0.3.0** 且重构为 workspace（`crates/`、`.gitmodules`、AGENTS.md、flake.nix、`research/`）——crates.io 仍发布 0.2.0。**伴生
    `libcfd-rpc` 0.2.0**（dl 199）：其 build.rs 调 `capnp --version`，缺编译器时回退 committed `pregenerated/*.rs`（「消费者无需安装
    capnproto」）——**零安装面**。
  - **载具 API（0.2.0）**：`EdgeConnector::new(EdgeOptions).run(tunnel, origin, shutdown)`；
    `create_quick_tunnel(&QuickTunnelOptions)` → `QuickTunnel` 带 `.url()`；
    `Origin::http(O).with_websocket(StreamOrigin<WebSocketResponder>).with_tcp(...)`；
    `respond.upgrade(WebSocketConnection { response, origin: Stream })`；`Stream::from_io` 桥接 futures-io 流。`pump()` 在
    origin 双工与 edge 流间搬运裸（帧终结后）字节——**origin 侧收到非掩码载荷字节**（CF edge 终结 WS 帧）。
- **版本 / 许可 / 平台 / 公开 API / 旁路 / 取消 / 统计 / 复用 / UDP / 服务端面**：已交付（RIL-128）——**版本** = 无生产载具版本（树内；参考对端载具钉 `libcfd = "0.2"`
  作 dev-dependency，锁解析 0.2.0）；**许可** = 树内（构建无第三方载具；dev-dependency 载具为 **Apache-2.0**）；**平台** = WS-over-TLS 至 CF edge，跨平
  台（仅需出向 443 至 edge）；**公开 API** = `CloudflaredConnector`（树内，`crates/rillane-protocols/src/outbound/cloudflared.rs`）+ 配置
  IR 的 `EgressConfig::Cloudflared`（字段：`hostname`（必填非空、裸主机名——无 scheme、无端口；公共隧道主机名即端点身份）/ `path`（可选，缺省 `/`，须以 `/` 起首）/
  `access_client_id` + `access_client_secret`（可选，须成对——命名隧道受 Access 保护时的 CF Access 服务令牌；半对在建期具名拒绝，绝不静默降级为匿名））；**旁路** = 裸
  TCP 字节经 TLS 上的 WS 帧至隧道公共主机名（CF edge 终结 WS 帧故 origin 侧见非掩码载荷）；主机名即端点身份、flow 目标主机名不参预寻址（连接器拨主机名而非 flow 目标——具名于模块注释）；**取
  消** = 15s 拨号/升级超时 + WS close 半关传播；**统计** = 经统一 EgressConnector 面的逐流 `FlowReport { upstream, downstream }`；**复用** = 一个公
  共主机名一个连接器；逐流独立 TLS+WS 拨号（CF edge 按连接独立处理——无共享隧道会话，与 tailscale 共享 Device 不同口径）；**UDP** = 未交付（catalog `udp=false`；
  UDP/QUIC 应用面流具名拒绝）；**服务端面** = 未交付（本仓为客户端；隧道客户端/守护面——`cloudflared tunnel run`——不在此构建）。
- **DNS 解析是真实故障面**：本验收箱本地解析器解不出 `*.trycloudflare.com`，故连接器**先试系统解析器、失败回退 Cloudflare DoH**（字面 `1.1.1.1:443` 过 TLS，`GET
  /dns-query?name=<主机名>&type=A`，`Accept: application/dns-json`，解析 `Answer[].data`，A 后 AAAA）——与参考载具 `resolve_host` 同口径回退
  。具名于 `forward`。
- **完整契约**（建期具名拒绝——空 hostname / 带 scheme 的 hostname / 带端口的 hostname / 不以 `/` 起首的 path / CF Access 令牌半对——加 UDP 流具名拒绝）由
  `crates/rillane-protocols/tests/cloudflared_contract.rs`（CI 可跑，不触网）连同树内模块单测验证。
- **验收对端**：**真实 Cloudflare edge**（生产）→ QUIC/H2 隧道 → 隧道客户端（参考载具 `libcfd` 0.2.0，quick tunnel 自预配——`trycloudflare.com`，匿名）→
  本机回显桥。由 `real_peer_cloudflared_roundtrip`（`#[ignore]`，本地手动验收——CI 不跑）驱动。命名隧道可经 `RIL_CLOUDFLARED_HOSTNAME` /
  `RIL_CLOUDFLARED_PATH` / `RIL_CLOUDFLARED_ACCESS_ID` / `RIL_CLOUDFLARED_ACCESS_SECRET` 外配（隧道客户端由运维运行；libcfd 不入该验收门）。
  **2026-11-23：通过**——quick tunnel 自预配，**15.15s** 字节精确回环（`FlowReport { upstream: 26, downstream: 26 }`，upstream 计数断言 ≥ 消息
  长）。
- **具名风险**（留证，不再重议）：参考载具 pre-1.0 且仓库 HEAD 描述未发布的 0.3.0 重构——但它仅作 **dev-dependency**，无生产暴露；交付面为针对 CF edge 稳定 WS-over-TLS 语
  义的自写。edge 仅经出向 443 可达；本地解析器过滤/解析失败隧道主机名时需 DoH 回退。命名隧道需成对 CF Access 服务令牌（admin 预配）；验收门用 quick tunnel（匿名，无令牌）。
- 复开条件：出现对**隧道客户端/守护面**（`cloudflared tunnel run` 语义——如入口面）、或 UDP/QUIC 应用面、或需以生产载具替换自写客户端面的需求。

## 公共传输面（跨协议共享）

| 库 | 版本（要求 / lock 实测） | 许可 | 角色 |
|---|---|---|---|
| rustls | 0.23 / 0.23.46 | Apache-2.0 OR ISC OR MIT | TLS 传输 |
| tokio-rustls | 0.26 / 0.26.4 | MIT OR Apache-2.0 | TLS 异步桥 |
| h2 | 0.4 / 0.4.19 | MIT | HTTP/2 传输 |

传输组合（TLS/WS/gRPC/H2/HTTPUpgrade）是协议字段的正交面，单独验收；
本页不逐协议重复其结论。

## 公共传输与复用矩阵（RIL-130）

- **结论**：盘点 + 三处实际缺口补齐——httpupgrade 订阅导出面、vless UDP 包编码
  （raw/xudp/packetaddr）、gRPC gun 流复用；不引入新外部后端（新增全部自写，
  真源对照逐字节核验）。评估扫查（2026-11-16）。
- **现状矩阵（代码面，构建期白名单 + 拨号期具名拒绝已覆盖）**：vless =
  tcp/ws/grpc/h2/httpupgrade/xhttp（RIL-129）；vmess = tcp/ws/grpc/h2/httpupgrade；
  trojan = tcp/ws/grpc（恒叠 TLS）；shadowsocks = tcp（SIP003 插件桥）；
  anytls/tuic/hysteria2 = 原生面（TLS/QUIC 内建，无 network 字段）。
- **UoT（UDP-over-TCP）**：已交付，无缺口——anytls 出站 UDP 面（RIL-106）由
  anytls crate UoT 模块承载（uot_sentinel_destination/UotRequest/
  uot_encode_packet/uot_get_packet_from_stream，仓内已 pin）；mihomo 出站 schema
  中 vless/vmess 无 uot 传输字段（其 SupportUOT() 是 UDP 面能力声明而非配置面）。
- **XUDP / packetaddr（vless UDP 包编码）**：无库后端——crates.io 无
  xudp/packetaddr 独立库；Xray-core 内嵌非库面；sing-vmess 为 Go 库。按真源自写：
  - 编码判定 = mihomo adapter/outbound/vless.go（2026-11-16 读源）：`packet-encoding:
    packetaddr|packet` → packetaddr，其余缺省 xudp（`packet-addr`/`xudp` 遗留布尔
    兼容）。仓内语义取：缺省 raw（Xray 原生 UDP 面，既有验收在测）、显式
    `xudp`/`packetaddr` 启用对应编码——mihomo「缺省 xudp」不镜像（文档记边界）。
  - xudp 帧 = sing-vmess v0.2.4 xudp.go 逐行（mihomo go.mod pin v0.2.5 同构）：
    首报 `[2B BE 元长][0x00 0x00][0x01 New][0x01 opt-data][0x02 NetworkUDP][地址]
    [8B GlobalID（零则省）][2B BE 载荷长][载荷]`；后续报 `[2B BE 元长][0x00 0x00]
    [0x02 Keep][0x01][0x02][地址][2B][载荷]`；下行同构（元长==4 时目标即会话目标；
    3=End→EOF、4=KeepAlive 忽略——sing 与 xray 在 3/4 语义上互换，客户端按
    「2=数据、3/4=会话收束」容忍面收束；opt 位 0x01 有载荷、0x02 对端故障）。
  - 地址序列化 = sing-vmess protocol.go AddressSerializer（port-first：
    `[2B BE port][0x01 v4 | 0x02 域名(1B 长+串) | 0x03 v6][地址]`，与 Xray
    PortThenAddress 同）。
  - vless 载具头 = mihomo transport/vless/conn.go：Mux 分支写命令 0x03 且**不带
    目标地址**（版本+uuid+addons 长+addons+0x03），目标只在首帧 New 里。
  - packetaddr 帧 = sing-vmess packetaddr/conn.go：报文 =
    `[0x01 v4 | 0x02 v6][地址][2B BE port][载荷]`（family-first、无域名面——
    ErrFqdnUnsupported）；vless 载具头 = 命令 0x02 + magic 地址
    `sp.packet-addr.v2fly.arpa`:443（packetaddr.SeqPacketMagicAddress）；上下行同构。
  - vmess 载具不自写：sing-vmess mux/chunk 流（AEAD 面）与仓内 vmess UDP 面
    （raw 单目标）不同构——vmess 非 raw 包编码构建期具名拒绝。
- **多路复用**：mihomo 出站复用面 = gRPC gun 流复用（grpc-opts
  `{max-connections, min-streams, max-streams}`——连接数上限 × 每连接流上下限）；
  smux/yamux **不在 mihomo 出站 schema**（vless/vmess/trojan 三个 Option 结构体均
  无 smux 字段；wiki 样例页残留 `smux:` 键位为无效装饰）。Rust smux 候选评估
  （2026-11-16 crates.io）：`smux` 0.2.0（iberryful，MIT，2025-07，edition 2024，
  「compatible with the Go smux protocol」）、`tokio_smux` 0.2.0（oyyd，MIT，
  2024-01）、`async_smux` 0.4.0（black-binary，MIT，2026-09）——均不引入：schema
  无 smux 面，引入即无对端。gun 流复用按 gun 语义自写（h2 0.4.19 已在仓，
  pool.rs `TransportReuse::Multiplexed` 契约位已留迄今仅测试引用），订阅
  grpc-opts 补 max-connections/min-streams/max-streams 三键位。
- **httpupgrade**：已自写交付（vless/vmess，G2-15/G3-16 回环在测）——缺口在
  订阅导出面：clash_export 无 httpupgrade 分支（network=httpupgrade 节点导出既无
  network 键也无 httpupgrade-opts，回读退化为 tcp），且 config.md/PROTOCOLS.md
  未记载。本项补齐导出分支与两语文档。
- **交付边界（点名拒绝）**：vmess 非 raw 包编码（载具未交付）；vless
  packet-encoding 白名单外取值；grpc-opts 流键位出现在非 grpc 传输（构建期拒绝）。
