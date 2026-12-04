# RIL-041 透明面规则路由（设备/IP/域名/端口级策略）—— 真机验收批次（2026-12-05）

设备：iStoreOS 24.10.8 x86_64，192.168.5.11（fleetd host `istoreos`），
本席宿主机（192.168.5.188）的 LAN 网关。被测包：
`rillane_0.1.0-1_x86_64.ipk`，由 commit
`feat: opt-in rule face for transparent ingress (ril-041)` 重新构建（musl
static，cross 0.2.5 docker），`opkg install --force-reinstall` 安装
（conffile 保留：安装全程 `/etc/rillane.yaml` sha256 未变；包内示例落在
`/etc/rillane.yaml-opkg`，批次结束已删）。

代码面（本批同 commit）：`network.transparent.route_by_rules`（选装，缺省
false 保持 RIL-139 钉死目标契约逐字节不变）；置 true 时每条被接管连接携带
证据注解交路由引擎评估（`client.cidr`、`net.src_port`、`dns.fakeip` 反查、
共享 `network.sniff` 策略下的 `sniff.domain`/`sniff.source`）；引擎报错时
钉死 `target` 作为具名回落。15 项单测绿（`cargo test -p rillane-runtime
--lib transparent_ingress`）、clippy stable+nightly `-D warnings` 干净、
workspace 全测绿（一条与本次无关的负载抖动假红复跑净）、fmt 净。

## 验收配置

与钉死批次同形（control :19090、redirect :12456、intercept_ports
[18080, 18443]、rule_backend nft、egress_fwmark 24133、DNS :15353），加
`route_by_rules: true` 与四条可区分规则——所有 target 都是 `direct` 节点，
因此 `/flows` 的出口命名直接证明命中了哪条策略（先到先得）：

| # | 规则 | 条件 | target |
|---|---|---|---|
| 1 | device-seat | `network` cidrs `192.168.5.188/32`（client.cidr） | `policy-device` |
| 2 | port-18443 | `port` values `[18443]`（目的端口） | `policy-port` |
| 3 | ip-dest-seat | `ip_cidr` cidrs `192.168.5.188/32`（目的地址） | `policy-ip` |
| 4 | domain-host-test | `domain_suffix` `["host.test"]`（嗅探 Host） | `policy-domain` |

缺省面：`direct-main`（routing.default_node，即未命中面）。测试服务端：
本席 `python3 -m http.server` 于 18080/18443（载荷 `ril041-seat-ok`），
路由器 uhttpd 第二实例于 18080（载荷 `ril041-router-ok`）。为给规则 4 一个
可解析的嗅探域名，临时在 `/etc/hosts` 加了 `192.168.5.188
ril041-seathost.test`（还原时已删，批次后 `grep` 为净）。

## 真机已验

- **设备级（PREROUTING 面）**：本席 `curl http://192.168.5.11:18080/` →
  `ril041-router-ok`；`/flows` 记 `transparent → policy-device`
  （2 flows，164/478 字节）。PREROUTING 的本席客户端（192.168.5.188）产生
  `client.cidr = 192.168.5.188/32`，规则 1 命中。
- **端口级（OUTPUT 面）**：路由器 `curl http://192.168.5.188:18443/` →
  `ril041-seat-ok`；`/flows` 记 `transparent → policy-port`
  （1 flow，83/200 字节）。
- **目的 IP 级（OUTPUT 面）**：路由器 `curl http://192.168.5.188:18080/`
  （端口 18080 刻意避开端口规则）→ `policy-ip`（1 flow，83/200 字节）。
- **域名级·有界嗅探（OUTPUT 面）**：路由器
  `curl -H 'Host: ril041-seathost.test' http://127.0.0.1:18080/` →
  `policy-domain`（1 flow，84/200 字节），且载荷来自**本席**服务端——
  完整链路：OUTPUT REDIRECT → 原目的 127.0.0.1:18080 → 首包 Host 嗅探 →
  域名规则命中 → `policy-domain` → direct 出口解析嗅探域名
  （192.168.5.188）→ 真实响应。被嗅探字节经 `PrependIo` 前插回传，载荷
  完好——真机路径字节等同转发。
- **未命中面**：不匹配 Host 的探针路由到 `direct-main`
  （routing.default_node），flow target 为嗅探域名（`/flows`：
  `transparent → direct-main, 1 flow`）——未命中流量走的是引擎裁决而非
  钉死 target；钉死 `target` 只在引擎报错时回落（单测钉住，真机无法注入
  引擎错误）。
- **重启幂等（新二进制）**：批次内两次配置变更重启；每次启动恰好重放
  4 条 redirect 规则（`nft list table inet rillane` 稳定），`/flows` 归零，
  探针持续绿。
- **DNS 应答不受影响**：`route_by_rules: true` 全程 `:15353/udp` 正常应答
  （baidu → wshifen.com CNAME 应答，google → trusted 应答）——规则面只改
  连接路由，不触 DNS 分流。
- **OpenClash 主动拦截态共存（todo 缺口）**：批次中段启动 OpenClash
  （clash pid 起，redir 端口 :7890-7895/:9090 监听，主动拦截中）。该状态下：
  `nft list table inet rillane` md5 前后一致（`e61ccfa6…`，即钉死批次
  canonical 值）、`nft list table inet fw4` 含 **零** `rillane` 引用、
  一条 policy-ip 活流 1→2 前进（166/400 字节）穿过透明规则面、DNS 面持续
  应答。验证后已停 OpenClash。
- **新二进制下钉死契约保持**：还原原配置（无 `route_by_rules` 键 →
  false）后，同一二进制按 `transparent → direct-main` 路由且载荷原样——
  旗标缺席时 RIL-139 钉死目标契约逐字节成立。
- **还原红线**：`/etc/rillane.yaml` 还原后 sha256 等于批次起点值
  （`4bfe111d…`）；`/etc/hosts` 测试条目已删；uhttpd 测试实例已杀；
  `/tmp` 产物已清；OpenClash 已停；rillane 运行中（pid 4393），
  nft 表 canonical。

## 具名缺口（本批不变）

- IPv6 数据面 e2e：LAN 无 IPv6 上游——「待 v6 窗口」。
- UDP 应用面（RIL-139 catalog 边界）——另批。
- 非 x86_64 重编包——「待 cross 窗口」。
- 引擎报错回落路径仅单测（FailingRouter）；真机不注错无法触达。
- DNS fake-ip 反查（`dns.fakeip`）有单测；验收配置按真 IP 透明面未开
  fake-ip，故真机设备/IP/域名/端口四面覆盖的是无 fake-ip 的注解漏斗。
