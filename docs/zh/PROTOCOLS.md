# 协议支持（当前实现）

本页记录现有协议边界。未来协议与兼容工作以 [v1 设计](design/architecture-v1.md)和根目录 `todo.md` 为准；未列为可用的能力不能由配置模型或脚手架推断。

## 入站

| 类型 | 当前支持 | 限制 |
|---|---|---|
| SOCKS5 | CONNECT、用户名/密码、UDP ASSOCIATE | UDP 需启用 `udp.enabled`；入口还可单独关闭 UDP |
| HTTP | CONNECT、Basic / Bearer 认证 | 普通非 CONNECT 请求不提供完整 HTTP 转发；不是缓存或 MITM |
| mixed | 同端口识别 SOCKS5 / HTTP | 继承对应协议的限制 |
| Shadowsocks | TCP 流 + 同端口 UDP 数据报；method/password 构建期校验（与出站同口径） | SIP003 插件服务端面未交付；UDP 需启用 `udp.enabled`；入口还可单独关闭 UDP |
| Trojan | TLS 上的 TCP 流，SHA224 恒时口令哈希认证；UDP 关联复用同一 TLS 流（无独立 UDP socket） | 证书/私钥内联 PEM 装配期解析；UDP 需启用 `udp.enabled`；入口还可单独关闭 UDP |
| VLESS | TLS 上的 TCP 流，16 字节 UUID 恒时比对认证；UDP 关联为 raw 编码单目标帧，复用同一 TLS 流（无独立 UDP socket） | 证书/私钥内联 PEM 装配期解析；UDP 需启用 `udp.enabled`；入口还可单独关闭 UDP；Vision/REALITY 服务端组合另验（客户端携 Vision flow addons 即点名拒绝）；packetaddr/xudp 服务端面未交付 |
| VMess | 裸 TCP 上的 TCP 流，AEAD 封头即认证面（cmdKey 由 UUID 派生；authID CRC + ±120s 窗 + 防重放缓存）；UDP 关联为同一连接上逐数据报一块的单目标帧（无独立 UDP socket，无终止块语义） | UUID 装配期解析；security 由客户端逐连接自选（AES-128-GCM / ChaCha20-Poly1305，仅 AEAD 口径，alter_id=0）；服务端无 TLS 字段；UDP 需启用 `udp.enabled`；入口还可单独关闭 UDP；ws/grpc/h2 服务端载具未交付 |
| Hysteria2 | QUIC 流承载 TCP（accept_bi）+ QUIC 不可靠数据报承载 UDP，皆在 HTTP/3 `/auth` 认证门之后（状态码 233，口令恒时比对；`Hysteria-UDP: true` 声明 UDP 面）；UDP 会话走会话表（按 QUIC 连接粘滞，连接收束即吊销） | 证书/私钥内联 PEM 装配期解析；ALPN 恒 `h3`；UDP 需启用 `udp.enabled` 且入口放行（服务端未声明时客户端自拒）；obfs/Salamander、masquerade、ACME、Brutal 拥塞控制与流量统计 API 未交付 |
| Hysteria（v1） | QUIC 上的 TCP 请求流 + UDP 数据报会话，皆在控制流认证门之后（版本字节 `0x03`、速率申报非零硬校验、授权 min 交换、口令恒时比对）；UDP 会话走会话表（会话号按连接计数，流 EOF 即删除） | 证书/私钥内联 PEM 装配期解析；ALPN 恒 `hysteria`、TLS 最低 1.3；`up_mbps`/`down_mbps` 为服务端速率上限（`None` 不设上限，`0` 装配期拒绝）；UDP 需启用 `udp.enabled` 且入口放行；obfs/wechat/faketcp 包层传输、ACL 路由、ACME、Brutal 拥塞控制与流量统计 API 未交付 |
| ShadowTLS | v2 载具入口：向握手站点纯 TLS 中继 + HMAC-SHA1 挑战应答切换；切换后流原样交内层数据服务器（通常 Shadowsocks 入口 bind），切换后双向伪记录封帧（内容 ≤ 4091） | 载具面——无寻址/UDP 面（router/output 不经手）；仅 v2（v1/v3 装配期点名拒绝）；挑战未命中 >3 条或任一畸形记录形即永久回退无辜中继（握手站点全量 TLS 面——主动探测防御） |
| TUN | Linux TCP/UDP 共享数据面 | 其他平台完整接管仍需实现/验收 |

## 出站

| 类型 | 当前承载 | 重要限制 |
|---|---|---|
| direct | TCP、UDP | 需正确设置旁路；TCP socket 的 fwmark 不代表所有 UDP 拨号都已防环 |
| SOCKS5 | TCP 隧道 + 出站 UDP ASSOCIATE（RFC 1928 §6/§7，来源验证 + FRAG≠0 丢弃） | HTTP CONNECT 仅 TCP 隧道 |
| AnyTLS | TCP（TLS 承载，会话复用）；UDP-over-TCP（UoT） | 订阅 alpn/client-fingerprint 不入 IR（转换报告点名） |
| Shadowsocks | TCP、UDP；TCP 可用 SIP003 插件桥 | 插件模式不承载 UDP；算法以实际依赖/校验为准 |
| shadowsocks-shadow-tls | SS TCP 面架于 ShadowTLS v2 载具（自写面；官方 ihciah/shadow-tls v0.2.20 线镜像，契约验收） | 仅 v2——v1/v3 点名拒绝（不静默降级）；载具无寻址面——目标寻址归内层 SS 协议；全组合无 UDP 面——组合节点不配 UDP 连接器（udp.enabled 下构建期扫描判负）；SIP003 插件与本组合不并存 |
| Trojan | TCP/TLS，可叠加支持的传输；gRPC gun 连接复用（复用旋钮） | 不据此承诺 UDP 或所有上游扩展 |
| VLESS / VMess | TCP、WebSocket、HTTPUpgrade、gRPC（gun 连接复用，镜像对端验收）、HTTP/2 传输；XHTTP 传输（**仅 VLESS**，TLS1.3/H2 承载，packet-up/stream-one 两模式，镜像对端验收）；REALITY（TCP 承载，客户端面）；XTLS Vision 分帧（tcp+TLS/REALITY 承载，镜像对端验收）；UDP（**VLESS**：raw/xudp/packetaddr 包编码，镜像对端验收；**VMess**：raw 单目标面） | 传输/加密配置需通过构建校验；XHTTP 须 `network: xhttp` 且恒叠 TLS，`xhttp_mode` 限 `auto | packet-up | stream-one`（其余拨号期点名拒绝，stream-up/H3/H1.1 载具未交付）；REALITY 须 `network: tcp` 并按其口径处置 TLS；Vision 须 `flow: xtls-rprx-vision`、`network: tcp` 且外层为 TLS1.3，其余 flow 取值拨号期点名拒绝；`grpc_reuse` gun 旋钮仅 `network: grpc` 可携带（其余传输面构建期拒绝；三键全缺 = 单连接全流复用）；`packet_encoding`（仅 VLESS）限 `raw | xudp | packetaddr`（缺省 raw，构建期白名单），VMess 订阅 `packet-encoding` 仅 `raw` 可交付（xudp/packetaddr 点名拒绝）；VMess 限 AEAD/alter_id=0 |
| Hysteria2 | QUIC 上的 TCP stream；UDP 数据报面（官方 UDPMessage over QUIC 不可靠数据报，镜像对端验收） | obfs（salamander）不支持——TCP/UDP 面均判负；服务端未声明 UDP 支持时点名拒绝（Hysteria-UDP 声明校验）；不等价于网页 QUIC 透传 |
| Hysteria（v1） | QUIC 上的 TCP 请求流 + UDP 数据报中继（自写面；官方 v1.3.5 线镜像，契约验收） | 载具限 `protocol: udp`（原生 UDP QUIC）——wechat/faketcp 与 obfs 包层传输拨号期点名拒绝，节点在 UDP 可达集时 UDP 面构建期同样判负；`up_mbps`/`down_mbps` 为 `0` 拨号期点名拒绝；Brutal 拥塞控制不交付（QUIC 缺省 CC，速率如实申报）；端口跳跃接受但不消费；ACL 路由、ACME、流量统计 API 不交付 |
| TUIC | QUIC 上的 TCP stream（v5 Connect 走双向流，token 认证经 TLS keying-material exporter）；UDP 数据报面（v5 Packet over QUIC 不可靠数据报，按 assoc 独立服务端 socket，客户端分片/重组，镜像对端验收） | 仅 v5——v4 线格式无代码路径，按名拒绝；`congestion-controller` 非 `cubic` 拨号期点名拒绝（不静默降级）；无错误响应面——拒绝以流/QUIC 收束呈现 |
| WireGuard | TCP、UDP 的用户态承载 | 部分平台目标是拒绝桩，交叉编译不能证明可用 |
| Snell | Snell v4 TCP 记录流（AES-128-GCM 记录，钥 = Argon2id(psk, salt, t=3, m=8KiB, p=1)[:16]；首记录携 salt + 随机初始填充，填充/负载偶下标互换，零块 = 干净 EOF；客户端请求写出后即流上行，应答于下行首读惰性分发——官方二进制应答惰性（先等应答即死锁）；官方零块 = 双向收口（半关回读面不可用）；客户端先收口路径官方即裸 FIN 不发自身零块（仅在我方零块已发后按干净 EOF 容忍）；自写面，官方 sing-snell 线镜像，镜像对端契约验收 + 官方 snell-server v4.1.1 实机对端验收：本席回环全链 UP/DOWN 10014/10014 逐字节还原、错误应答具名路径同验） | 仅 v4 + obfs=none——显式非 4 版本（v3 为不同帧格式）导入面点名拒绝；obfs http/tls 点名拒绝（携带节点不得静默按明记录误连）；无 UDP 面（catalog udp=false）；无服务端面；协议内建连接复用未交付；实机验收 = 本席官方二进制回环（更远真机未及） |
| SSH | SSH-2 direct-tcpip 通道流（russh 0.65.2 库承载；主机钥钉扎必填——握手回调内 SHA256 指纹比对，不符具名透出期望/实际；password / private-key 认证恰一选一，加密 OpenSSH 键携口令解码；每流一条 SSH 连接；**平台旁路拨号面已交付**——`forward_over(flow, bottom)` 以调用方既建底层流跑整个会话（`client::connect_stream`），`forward` 自拨 TCP 后复用同一会话逻辑；keepalive 30s 探测 / 3 次无回应收束） | 无钉扎构建期拒绝（首用即信是具名拒绝的降级面，绝不静默）；认证双带/双缺构建期具名拒绝；无 UDP 面（direct-tcpip 仅 TCP，catalog udp=false）；通道跨流复用不交付（出站隧道口径外，具名）；无服务端面；keepalive 长空闲探测行为未在套件内行使（需 >90s 空闲窗口——配置值有密闭断言）；公网对端面已行使（github.com:22——公开 ed25519 指纹钉扎命中 + 未注册钥被真服务器具名拒绝；环境门控测试，CI 默认跳过）；公网跳板转发面未行使（需自有公网跳板账号凭据，本席无——第三方端点只行使握手/钉扎/拒绝面）；验收对真实 OpenSSH sshd 对端（握手/钉扎/认证/中继/取消/资源释放契约测试 + 前置流旁路面） |
| Tor | arti-client 0.48.0 嵌入式客户端（每节点一枚共享 TorClient，首次流惰性引导 + 磁盘缓存；每流 `isolated_client()`——流间不共享电路；可选通道前置代理 `http://IP:port` / `socks5://IP:port` 供原始出网被拦的网络；显式读→写→flush 中继泵——TorTcpStream 写后不 flush 不出站；**平台旁路拨号面已交付**——`forward_over_client(flow, client)` 整个会话跑在调用方自建 `Arc<TorClient<R>>` 上（调用方经 `TorClient::with_runtime` 自任运行时/通道工厂，对 `R: Runtime` 泛型），`forward` 自引导后复用同一会话体） | 无 UDP 面（客户端流仅 TCP，catalog udp=false）；无服务端面（onion service 未交付）；无 bridge/可插拔传输（通道前置是另一机制，对封锁 Tor 的网络未必够用）；host 字符串原样——出口侧 DNS，不查 fake-ip 池；多 tor 节点各自引导；无 clash 导入/导出面（mihomo 无 tor 类型——外来 `type: tor` 解析期具名拒绝，IR tor 节点导出按具名跳过记载）；验收对真实 Tor 网络——直连引导（`new(None)`，本席出网 2026-11-23 已恢复）、双隔离流 + HTTP 200 往返经测试自建本地 CONNECT 前置（本席现存代理对 CONNECT 一律 405——只收绝对式 GET、不可作通道前置；`RILLANE_TOR_FRONT` 保留供真实外部前置）、平台旁路经调用方自建客户端往返、取消/资源释放契约（中继在途撤销客户侧即刻收束、同连接器次流照常往返——出口侧 END 单元尽力而为不可直接观测，具名边界；全部环境门控，CI 安全缺省跳过） |
| ShadowQUIC | QUIC 上的 TCP 流（库承载：shadowquic 0.4.12，协议自身 Rust 实现；直连路径 `get_conn` → `connect_tcp`——逐流新建 QUIC 连接，zero_rtt 启用时握手 0-RTT 复用；username/password 走 JLS 伪装 TLS 握手层——凭据错误在 QUIC 握手期暴露；SNI 缺省回落 server，ALPN 缺省 [h3]；拥塞控制 bbr 缺省，new-reno（mihomo 键形 new_reno）/cubic 接受，brutal/bbr3 具名拒绝；探针钉定 initial_mtu=1200/over_stream=true；端点持于连接器生命周期——探针实证 drop-panic 毛刺；进程内库服务端面验收：两轮逐字节还原回环（含 10KB 越帧界大块）FlowReport 上/下行计数对账（每轮各向 10007/10007）、第二条流复用同连接器、错误凭据具名拒绝） | zero_rtt 缺省 false（mihomo 文档缺省——官方服务器 ≤v0.3.11 有具名 zero-rtt 断连 bug）；无 UDP 面——库的两种 UDP 面（over-datagram/over-stream）均未交付，`udp-over-stream` 导入容忍读取不落行为（catalog udp=false）；`quic-versions` 显式非 v1（v2 为不同线格式族）导入期具名拒绝；mihomo 私有调参键（up/down、cwnd、bbr-profile、recv-window 族）不入 IR；无服务端面；公网真实节点验收未及（本席无原始出网） |
| Mieru | TCP 载具段流（自写面——仅以官方 protocol.md 为实现真源，GPL 源未读；官方参考二进制 mieru/mita v3.39.0 黑盒对端，线格式捕获 AEAD 逐字节钉定：PBKDF2-SHA256 2 分钟时间盐钥（接收侧 3 候选跨分钟容忍）、XChaCha20Poly1305 24 字节 nonce 段加密（用户定位标记 + 大端计数器）、openSessionRequest 载原样 SOCKS5 请求、SOCKS5 回复以首个 dataS2C 载荷原样入隧道——连接器消化（REP≠0 具名拒绝）后即纯目标字节、双向 4/5 关闭握手次序容忍；每流一条 wire 连接（官方 MULTIPLEXING_OFF 同形）；镜像服务器回环 + 官方 mita v3.39.0 实机对端验收：文本 + 10KB 越段界逐字节还原、REP≠0/错凭据具名拒绝） | 仅 TCP 载具 + 标准握手——`transport: udp` 导入具名拒绝、`port-range` 具名拒绝；无 UDP 面（catalog udp=false）；multiplexing 复用面未交付（键容忍读取不落行为）；协议内建 ACK/窗口流控未交付（连接器声明 win=u16::MAX 不回 ACK，读取侧容忍跳过）；无服务端面；实机验收 = 本席官方 mita v3.39.0 回环（公网真实节点未及） |
| TrustTunnel | TLS（ALPN h2，证书校验必开）上的 HTTP/2 CONNECT（自写——官方 PROTOCOL.md v1.0 为唯一实现真源；官方端点 trusttunnel_endpoint v1.1.0 二进制实机黑盒对端：TCP「official hello」+ 10KB 越帧界逐字节还原 + FlowReport 对账； authority 形 CONNECT + 必发 user-agent/proxy-authorization: Basic——200 即双向字节流、407 具名认证失败族；UDP 面 = CONNECT 伪主机 `_udp2` 单流复用——上行 [len][src16][sport][dst16][dport][appname][payload]、下行无 appname、按 4 元组回拼，异元组残留帧丢弃族；进程内 TLS h2 镜像全产线路径回环 + 向量组钉定 §11.3/§9.1/§6.3/§6.4/§11.2） | `quic: true`（H3/QUIC 载具）在 **Clash 导入面**具名拒绝；`name-cert-verify: false` 具名拒绝**仅在导入面**（降级不校验的门在订阅转换）——手写 `egress` 节点携带 `skip_cert_verify`，拨号连接器照实执行，拨号面可跳过校验；alpn 缺 h2 具名拒绝；复用三键/health-check/congestion-controller/bbr-profile 容忍读取不落行为（每流单连接 = 复用关闭缺省同形）；HTTP/2 初始窗口取 h2 缺省（流控自协商）；`_icmp`/`_check` 保留伪主机不交付；无服务端面 |
| MASQUE | HTTP/3 CONNECT-UDP over QUIC（RFC 9298/9297；自写面——仓内 h3 0.0.8 + h3-quinn 0.0.10 + quinn 0.11.9 载具，零新增依赖；UDP 面 = `:protocol=connect-udp` + `capsule-protocol: ?1` + QUIC DATAGRAM 帧（varint Quarter Stream ID + varint Context ID 0 + 原始 UDP 字节），每关联一条 QUIC 连接，目标主机由代理侧解析；TCP 面 = 不带 `:protocol` 的 HTTP/3 CONNECT；仓内 h3 镜像对端验收 10 项（线格式逐字节、IPv6 百分号编码路径、403/capsule 不匹配/无数据报对端/目标不匹配/超限具名拒绝、取消释放对端连接、TCP 隧道回环 + FlowReport、TCP 407 具名）+ 真实 `quic-go/masque-go` v0.6.0 `cmd/proxy` UDP 往返） | `uri_template` 必须为 https 且含 `{target_host}`/`{target_port}`（构建期校验；含 `%`（zone id）的主机具名拒绝）；数据报 >65527 B 发送期具名拒绝；`server` 必填、`port` 非 0；无连接复用池（每关联一条 QUIC 连接）；无服务端面；mihomo `type: masque` 是密钥隧道（不同协议族）——导入具名拒绝、导出具名跳过 |
| ShadowsocksR | TCP 隧道（自写客户端面——实现真源为 breakwa11 本人 Apache-2.0 manyuser 参考实现：EVP_BytesToKey-MD5 派钥、流密码 aes-128/192/256-cfb|ctr + chacha20-ietf + rc4-md5、认证协议 auth_aes128_md5/sha1（Encrypt-then-MAC 认证帧 + 以 user_key+pack_id 为 mac_key 的打包数据帧）、混淆 plain/http_simple（GET /%HH… HTTP/1.1 头伪装）；真实 GPL ssr-native ssr-server 实机对端验收：4KB 逐字节还原往返 + 错密码无回声） | 认证协议族仅 auth_aes128_md5/sha1——origin（无认证面）与 auth_chain/auth_sha1_v4 族构建期具名拒绝（携带者不得静默按无认证误连致隧道必败）；混淆仅 plain/http_simple——tls1.2_ticket_auth 等具名拒绝；加密法限交付集（如 chacha20-ietf-poly1305 是 Shadowsocks 方法而非 SSR 方法，具名拒绝）；无 UDP 面（catalog udp=false）；无服务端面；无插件/SIP003 面；无连接复用（每流一条 TCP 连接）；验收对端 = 本席 GPL ssr-server 回环（公网真实节点未及） |
| 其他（NaiveProxy 等） | 不列为当前可用 | 存在 schema、订阅字段或研究方向不代表已有连接器 |

## 可选扩展与边界

Mesh 是自己管理的节点网，普通订阅节点不理解其封装。Mesh TCP 使用版本化 envelope 和逐跳 mTLS；没有完整安全承载的 UDP Mesh 路径仍拒绝运行。防重放序号不替代完整性或来源认证。参见 [Mesh 使用参考](mesh.md)。

现有连接池、TLS 恢复、包长/timing/shaping 中间件、WASM 插件是独立配置能力。代理连接预热不等于缓存网站；TLS shape 预设不证明与某浏览器指纹完全一致；给游戏增加等待也不证明加速收益。配置见 [config](config.md)，测量与资源约束见 [v1 设计](design/architecture-v1.md)。

Clash/Mihomo 导入为部分兼容。节点、组、规则和传输字段分别验收；当前 fallback/relay/interval 与规则跳过问题见[研究证据](research/proxy-architectures-2026-11-14.md#verified-gaps)。不能把导入成功当成语义完整保留。
