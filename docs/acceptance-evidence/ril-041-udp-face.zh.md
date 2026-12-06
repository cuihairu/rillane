# RIL-041 透明 UDP 应用面 —— 真机路由器验收（2026-12-06）

交付：TPROXY 机制 UDP/QUIC 接管泵（`rillane-runtime/src/transparent_udp.rs`）、
builder 接线与 `network.transparent.udp` 配置字段。缺省关；`redirect` 模式下
按名拒绝该面（conntrack NAT REDIRECT 没有 UDP 原目标恢复面）。该面持有私有
流表（DashMap），从不复用共享 `UdpSessionTable`；缺省钉死 `target`，可选
`route_by_rules`（引擎出错回落钉死目标，具名不静默）。

## 验证环境

真机路由器在 LAN 路径上，不是命名空间：网关 iStoreOS（OpenWrt 24.10，
x86_64）192.168.5.11，运行 ipk 构建 `rillane_0.1.0-1_x86_64`（static-pie，
cross musl）。客户端 = 该网关后面的席位主机 192.168.5.188，向 echo 目标
192.168.5.200:18080 发 UDP；该目标是席位主机上 netns `udp-echo-ns` 内的
macvlan（ens18 桥模式）。netns 经网关 MAC 路由（`/32` 地址 + 默认路由
via 192.168.5.11），让应答路径像普通 LAN 对端一样经过路由器（同主机
macvlan 回环被 PVE 网桥 split-horizon 阻断；强制走网关一跳才是真实拓扑）。
路由器需在 br-lan 两个桥端口上临时开 `hairpin_mode=1`，转发帧才能从同一
端口转回——测试期打开，结束后已回 0。

受测配置：`mode: tproxy`、`udp: true`、`target: direct-main`、
`rule_backend: nft`、`intercept_ports` 空（全端口接管；配置注释里的
「no 53」是有意的——DNS 不在本批范围）。

## 内核面实机验证

守护进程持有接管 socket 时在路由器上核实：

- `nft`：rillane 表 PREROUTING 链 `udp dport 18080 meta mark set
  0x00005e46 tproxy to :12456`；四条 proto-major 计划含 udp 规则（共 18 条）。
- `ip rule`：`fwmark 0x5e46 lookup 100`，表 100 内 `local default dev lo`。
- `netstat -ulnp`：`0.0.0.0:12456` udp，属主 = rillaned pid（busybox 的
  `ss` 无输出，netstat 是可用探针）。

## 包级拦截证据（双流）

一条客户端报文（`dual-stream-proof`，17 B）期间在路由器 br-lan 上
tcpdump，可见完整中继回合与两条独立流——客户端流在 tproxy 被截，
守护进程自己的出口流发往同一服务器：

```
22:58:47.929770 IP 192.168.5.188.36879 > 192.168.5.200.18080: UDP, length 17
22:58:47.930835 IP 192.168.5.11.43499  > 192.168.5.200.18080: UDP, length 17
22:58:47.931360 IP 192.168.5.200.18080 > 192.168.5.11.43499:  UDP, length 22
22:58:47.931577 IP 192.168.5.200.18080 > 192.168.5.188.36879: UDP, length 22
```

客户端报文 → 截获 → 从路由器中继 socket（5.11:43499，+1 ms）再发出 →
服务器应答到中继 → 以伪装源 192.168.5.200:18080 写回客户端（客户端看到
`from ('192.168.5.200', 18080)`——透明契约）。echo netns 侧同一报文恰好
到达一次，内容完整。

## 客户端测试组（经拦截路径）

| 载荷 | 应答 | 匹配 |
|---|---|---|
| 11 B | `ECHO:` + 载荷，来自 192.168.5.200:18080 | 通过 |
| 1041 B（QUIC-initial 形状） | 1046 B，伪装源 | 通过 |
| 4096 B | 4101 B，伪装源 | 通过 |
| 单流 5 连发 | 5/5 回显，伪装源 | 通过 |

两种启动方式均 `ALL-OK`：手动守护进程（env `RILLANE_CONFIG`、
`RILLANE_MESH_*_ALLOW_PLAINTEXT`、`RILLANE_CAPTURE_LOGS`）与 procd 服务
（`/etc/init.d/rillane restart`，无特殊 env）。守护进程侧日志捕获另录得
面启动行（`transparent udp application face started face="udp"
target=direct-main route_by_rules=false`）与空闲回收
（`transparent udp flow expired (idle reclaim)`）。

## 真机发现、同批修复的缺陷

首次真机探测以 10 字节 NUL 报文顶替了 10 字节载荷；下一次探测直接 EFAULT
丄件（`transparent udp receive failed; backing off error=Bad address
(os error 14)`）。根因：`recv_with_origdst` 给 `msg.msg_iov` 赋了一个在
分号处析构的 `&mut` 临时量，`recvmsg` 读到悬垂栈指针——有时内核把载荷
写进陈旧栈内存（接管缓冲保持全零 → 线上 NUL 报文），有时指针落在未映射
页（EFAULT → 丢件）。上文包捕获全部来自修复后的构建；缺陷、修复
（iovec 绑定为活得比调用久的局部量，附契约注释）与实机复验都在
commit 700c767。

## 恢复红线（批次后路由器状态）

配置从批前备份恢复（`4bfe111d…` sha 精确），服务重启后按哈希复验基线：

- `nft list table inet rillane` md5 `e61ccfa6d035562b49ef943ffe4ebb6e` —
  与基线精确一致（TCP redirect 规则 18080/18443 → :12456，mark 0x5e45）。
- `nft list table ip rillane` / `ip6 rillane` — 空（`d41d8cd9…`）：
  无 tproxy 表残留。
- `ip rule show` md5 `9d807060ca898e4703a7d824c1a22863` — 精确一致。
- `iptables-save -t mangle`：零条 rillane/0x5e46/18080/12456 引用
  （整 ruleset md5 随 OpenClash 计数器漂移，与上一批相同）。
- `/etc/config/firewall` `acbf8422…`、`/etc/config/network` `2ce40773…`、
  `/etc/config/dhcp` `c4e7a53c…` — sha256 精确。
- br-lan 两桥端口 `hairpin_mode` 回 0；netns、192.168.5.200/32 主机路由
  与工件 HTTP 服务已移除；路由器上的测试 ipk 与抓包文件已清理。

## 第八段（同日 2026-12-06）：真机 route_by_rules + redirect+udp 实弹

上一节遗留的两个具名缺口当日用重建的 ipk 收口（`e0f4ee3` 逐流路由调试行，
后续 `2dcc7d0`，见下文缺陷）。

### 真机 `route_by_rules = true`

受测配置：`udp: true`、`route_by_rules: true`、单规则
`port 18080 → policy-port`、缺省节点 `direct-main`、
`intercept_ports: [18080, 18443]`（18080 udp+tcp 双面、18443 tcp 对照），
18081/udp 作绕过对照（不在 `intercept_ports`——永不接管，echo 应答携带
真实服务器地址而非伪装源）。守护进程日志捕获的逐流路由证据（UDP 面没有
`/flows` 条目——泵的流表私有——该调试行是唯一的节点级记录；TCP 面保留
`/flows` 可见性）：

- 规则命中：`transparent udp flow routed original_dst=192.168.5.200:18080
  decision=Direct { node: "policy-port" } reason=Some("port-18080")`
- 规则未命中（被截获的 18443/tcp 流）：`decision=Direct {
  node: "direct-main" } reason=Some("default")`

双流包证据同构建重抓（`188.47933 → 5.11:44887 → 伪装写回`），四行形态
与第七段一致。

### `redirect` + `udp: true` 实弹——发现并修复两个缺陷

首轮（`e0f4ee3` 构建）：坏配置**没有**拒绝。守护进程干净加载、应用 9 条
redirect 规则、随后沉默——无 ingress 行、无错误行、进程存活。事后对活态
取证（规则已消失、:12456 无监听、控制面仍在服务）：

1. **network 块从未在加载路径上被校验。** `from_str_with_diagnostics`
   只校验 probe/streaming；更广的 `validate_whole`
   （routing/udp/network/performance/…）只跑在 preview 与 contract 面，
   不在守护进程真实加载处。守护路径上唯一的闸门是 `spawn_udp_pump`
   内的装配点拒绝——发生在规则应用之后，且其错误随后蒸发（见 2）。
   redirect 规则有一瞬指向无监听的 :12456（客户端黑洞窗口）；错误路径
   随即静默撤掉规则（undo 仅失败才打日志），守护进程带着透明契约静默
   缺失继续运行。
2. **任务监视让失败饿死在长命句柄后面。** rillaned 的 `rt_task` 与
   `Runtime::run` 按句柄顺序串行 await；ingress 任务 ~40 ms 内带具名错误
   完成，但监视器卡在长命的控制面句柄上（vec 中位置更靠前），永远轮不到
   它——错误只在优雅停机后才浮现，即永远不会浮现。

修复（commit `2dcc7d0`，重建 ipk，实弹复跑）：

- `from_str_with_diagnostics` 现在校验 network 块（与 probe/streaming
  同一构建期闸门）。
- `watch_runtime_tasks`（rillaned）与 `Runtime::run` 按完成顺序监视句柄
  （JoinSet）；首个错误中止其余句柄、守护进程按名退出。两处均有回归
  测试钉住。

修复后实弹，配置 `mode: redirect` + `udp: true`：

```
Error: network.transparent block validation failed

Caused by:
    network.transparent.udp = true requires mode = tproxy (REDIRECT has no
    UDP original-destination recovery surface: SO_ORIGINAL_DST is TCP-only;
    TPROXY is the only UDP takeover mechanism)
```

进程启动即退出、零副作用——四项内核探针全 0：无 `inet rillane`、无
`ip rillane`、:12456 无监听、无 0x5e46 ip rule。同二进制对照臂：合法的
`tproxy + udp` 配置干净加载、面完整起来（`rules applied rules=18`、
`transparent udp application face started … route_by_rules=true`），
并经重建守护进程跑通端到端 echo 回合（24 B → 25 B 伪装源应答，2 ms）。

### 恢复红线（第八段）

段末复验全部精确：`/etc/rillane.yaml` 还原 `4bfe111d…`（sha256）、
`/etc/rillane.env` 从批前备份还原、服务重启且 `running`；`inet rillane`
md5 `e61ccfa6…`、`ip rule` md5 `9d807060…`、`ip`/`ip6 rillane` 空、
mangle 零 rillane 引用、firewall/network/dhcp sha 精确、br-lan 两桥端口
hairpin 0/0；netns、192.168.5.200/32 主机路由、工件 HTTP 服务与路由器上
全部 tmp 工件已清除（含 2026-11-29 TCP 批残留）。

## 第九段（同日 2026-12-06）：引擎错回落实弹

余下的 `route_by_rules` 缺口——活守护进程上路由引擎出错——当日收口，
并抓到且修复一个真实缺陷。

### 错误臂设计

`url_test` 策略组的唯一成员引用不存在的 egress（`ghost-node`），探测目标
TEST-NET-1（`192.0.2.1:80`）：探测构造性失败、成员转不健康、组必须报
`no healthy members`——正是钉死回落契约所指的引擎错误。途中顺带演练两个
启动闸门（均按名拒绝、零副作用）：`mode: global` 缺
`routing.global_node`（"selection mode global requires an explicit
routing.global_node"）；组成员写成裸映射（`- name: ghost-node`）不匹配
任何 `GroupMemberRepr` 变体——untagged enum 要字符串简式
（`- ghost-node`）或带 `type:` 的映射。

### 首轮实弹抓到第二个缺陷：健康裁决复活

守护进程启动约 3 分钟后发的探测**没有**走回落：引擎答
`ThroughGroup { group: "dead-group", selected_node: "ghost-node" }`
（健康缺省=健康），ghost 的 egress 关联失败，报文按具名 warn 丢弃——
客户端只见超时，钉死回落从未执行。

本地带插桩构建复现钉死机理：

- 健康任务每 10s 一跳，且**每跳都重烤组描述符**
  （`perform_health_checks` 末尾的重建在组级 interval 门跳过时也执行）；
- url-test 轮次按 `interval_secs` 落地（本配置 60s）；
- `get_node_health` 套固定 30s 新鲜窗，陈旧条目**落回缺省健康**。

于是每个探测周期都有约 30s 的尾巴，期间描述符重烤把死成员复活
（连续重烤实测 `DOWN → DOWN → UP → UP`；落进该窗的流被路由进无 egress
的成员）。首轮两发探测恰好落在这样一个窗里。

### 修复（本批）

`get_node_health` 改为最后一次探测裁决保持权威、直到下一次探测改写；
从未探测过的节点保持缺省健康。`set_node_health` 手动 drain 同义——
保持到显式恢复，而非被定时器遗忘（doc 注释同步改写）。回归测试
`stale_down_verdict_stays_down_across_rebakes`（模块内、时间戳回拨越过
旧窗）钉住语义。

### 修复后实弹

约 125s 内七发（2.5 个完整探测周期，覆盖旧代码复活成员的两个窗口）：
**七发全部经钉死回落应答**——客户端应答来自伪装源 192.168.5.200:18080，
零丢弃。守护进程日志：七条具名 warn（`rule-face routing failed; falling
back to the pinned target (named, not silent)`，`error=group dead-group
has no healthy members`）、七条回落路径裁决 `Direct { node: "direct-main" }`、
零 `transparent udp flow establishment failed` 行。

记档不改的具名行为：若引擎**应答**的成员本无 egress（无 `url_test`
的组配错成员名——没有探测会标它 down），关联失败按具名 warn 丢报文。
钉死回落按契约只限引擎错误；成员配错留在日志里可见，不被静默直连
掩盖。

门禁：rillane-routing 全套绿（含新回归），clippy stable+nightly
`-D warnings` 净，fmt 净；ipk 重编并重部署后实弹。

### 恢复红线（第九段）

全部精确：`/etc/rillane.yaml` sha `4bfe111d…`、服务重启后 `running`；
`inet rillane` md5 `e61ccfa6…`、`ip rule` md5 `9d807060…`、`ip`/`ip6
rillane` 空、mangle 零 rillane 引用、firewall/network/dhcp sha 精确
（`acbf8422…`/`2ce40773…`/`c4e7a53c…`）、br-lan 两桥端口 hairpin 0/0；
路由器 `/tmp` 工件清除；席位实验台拆除（netns、echo 进程、
`192.168.5.200/32` 路由、mvlan0、脚本）。

## 第十段（同日 2026-12-06）：长时流搅动——max_flows 驱逐实弹

UDP 面最后一个具名缺口在真路由器上收口：持续客户端搅动打泵的流表容量
（`max_flows: 4096`、`idle_secs: 60`，TUN parity，接线处硬编码）与空闲
回收扫描。首轮抓到真缺陷（见下）；修复版随后跑满两个完整搅动周期到
验证过的稳态。

### 实验台

- netns macvlan echo 目标挪到专用子网 `192.168.77.2/24`，br-lan 之后作
  普通 L3 跳（路由器加 `192.168.77.0/24 dev br-lan`，席位侧经网关路由）。
  两个原因：前几批用的 `192.168.5.200` 在 LAN 上已被人抢占（另一个本地
  管理 MAC 抢答 ARP 且赢得席位解析）；同子网回程（seat→macvlan 单播）
  死在 PVE 网桥「不同端口才转发」的规则上——L3 跳拓扑两个都避开，不再
  依赖 hairpin。
- 配置：`tproxy` + `udp: true`、钉死 target（`route_by_rules` 缺省）、
  `intercept_ports: [18080]`；手动守护 `ulimit -n 32768`（4096 流持
  ~8.2k fd；登录缺省 1024 会把搅动测成 EMFILE 研究）；telemetry
  `debug` 供逐流行。搅动发生器：互异临时端口客户端 socket、每 socket
  一报文、按波次打（见下）。

### 容量语义（具名，非缺陷）

- 泵建立速率 ≈1600 流/s；1.4s 内 5500 报文的突发跑赢它，超出部分在
  tproxy 接管 socket 队列静默丢弃（首轮突发 5500 只建立 2029）。突发
  节流是运维侧的杠杆；队列丢弃是 UDP 的诚实行为。
- 1500 一波、波间等排空，能可靠堆起并发流。

### 封顶执行——精确代数（修复版）

6514 次建流（`flow routed` 行）：守护 fd **8207 = 15 + 2×4096**、守护
UDP socket **8192 = 2×4096**——表钉死在 `max_flows`，2418 条早期流被
驱逐（驱逐按设计静默：最早-expiry 移除 + 任务取消）。表满员且驱逐活跃
时，新鲜 20/20 探针全应答。

### 首轮抓到真缺陷：被回收的流泄漏 session 任务

修复前同一搅动：表排空正确（建流 5505 = 驱逐 1409 + 清扫 4096，封顶
从未被突破）**但**所有流清完之后仍有 5252 个 writeback socket 和 5252
个 relay socket 开着——fd 停在 10663 而非 8207，RSS 133 MB。约 95% 被
回收的流把它的每流任务对泄漏到了进程 lifetime。

机理：writeback reader 与 session 任务等在**同一个** `Notify` 上，而
`Notify::notify_one` 只携带**一枚** permit。清扫/驱逐路径只发一次；
reader（先注册 `notified()`）抢走 permit、退出循环、退出时无任何动作。
session 任务永远停在 `relay.recv_from` 上收不到 permit，攥着 writeback
socket + relay 不放。（session→reader 方向能收尾只因 session 任务显式
abort reader；反向缺失。）

修法：reader 整个去掉 `cancel.notified()` 分支——session 任务成为唯一
permit 消费者、退出时 abort reader——reader 任何自主退出（流被回收 /
socket 错误）经循环后置的 `cancel.notify_one()` 回唤醒 session。既有
`idle_sweep_removes_expired_flow` 测试只覆盖表移除、无活任务挂载——
泄漏对它不可见。新回归
`idle_reclaim_releases_the_relay_and_session_task` 经注入面走真实建流、
回收、断言 relay Arc 计数落到测试 + connector 克隆（旧代码必红）。

### 修复后稳态

两个完整搅动周期（突发 + 波次，建流 7060、驱逐 2435、空闲回收 4625）：
搅动期间 fd 与 socket 数精确贴着 2×min(alive, 4096)；每次空闲清扫后
**fd = 15（精确基线）、守护 socket = 0、RSS 回 ~20 MB**；
`establishment failed` 0、panic 0、全程同一守护 pid。具名观察：
4096 任务拆除风暴后的头 ~1s 丢了 20 发新鲜探针中的 3 发；之后全绿——
是拆除窗口，不是路由缺陷。

### 恢复红线（第十段）

全部精确：`/etc/rillane.yaml` sha `4bfe111d…`、服务重启后 `running`；
`inet rillane` md5 `e61ccfa6…`、`ip`/`ip6 rillane` 空、`ip rule` md5
`9d807060…`、mangle 零 rillane 引用、firewall/network/dhcp sha 精确、
br-lan 两桥端口 hairpin 回 0/0；路由器与席位的临时 `192.168.77.0/24`
路由均移除；路由器 `/tmp` 工件（配置、日志、ipk、抓包转储）清除；席位
实验台拆除（netns、echo 进程按显式 pid 补杀、主机路由、脚本）。

## 第十一段（2026-12-06，代码级）：v6 UDP 面与按族规则门控

代码变更，本地验证（非真机批次）。此前证据把 v6 记为「规则按存在 + `nft
-c` 解析验过，未做 v6 数据面 e2e」；重扫该缺口时暴露真缺陷：nft 计划无
条件出 ip6 tproxy 规则（把 v6 导向 `[::]:port`），而守护半边拒绝一切 v6
bind——双栈宿主上 v6 报文被导向**没有监听者的族而被丢弃**，本可 direct 的
v6 流量被黑洞化。

修法（一条契约：规则族绝不应用在守护半边服务不了的族上）：

- `set_transparent_opt` 按族选 `IP_TRANSPARENT`（SOL_IP）vs
  `IPV6_TRANSPARENT`（SOL_IPV6）——内核 sock 上两个独立字段
  （`inet->transparent` vs `np->transparent`），v6 tproxy socket 查找查的是
  v6 那个。
- `make_transparent_udp_socket` / `make_udp_writeback` / `recv_with_origdst`
  增 v6 臂（`IPV6_RECVORIGDSTADDR`、AF_INET6 源地址解析）；混合族回写对
  按名拒绝。
- `DualFamilyUdpFace`：v4 监听恒起、v6 `[::]:port` 尽力起；两面
  readiness-select 进同一流表（`max_flows` 仍是单帽）。
- `plan_nft_tproxy_rules(listen, ports, table, udp, v6_tcp, v6_udp)` 按被服务
  族门控 ip6 半边；两 v6 面都不服务时整个 ip6 半边（表/链/flush/策略规则/
  本地路由）全关。`v6_udp_served` 额外要求 `intercept_ports` 非空（无过滤的
  ip6 规则会把未服务的 v6 TCP 也截走）。
- v6 TCP 接管监听（`IPV6_TRANSPARENT` + 双 accept）仍延期；调用点
  `v6_tcp = false` 使 ip6 tcp 规则在它落地前保持不应用。

本地门禁：`rillane-platform` lib 222/0、`rillane-runtime` lib 220/0（含 v6
回环往返：下行伪装源 `[::1]:39447`、上行导流再注入、全量撤销；另加 v6 源
地址解析、v6 回写伪装源、混合族拒绝、v6 bind 拒绝臂），clippy
stable+nightly `-D warnings` 净、`cargo fmt --check` 净。

## 第十二段（2026-12-07，代码级）：v6 TCP 接管监听 + 双族共存修复

代码变更，本地验证（非真机批次）。第十一段落地了 v6 UDP 面、延期了 v6 TCP
监听。本段落地 v6 TCP 面——RIL-041 最后一个代码级具名缺口——并在过程中修复
了第十一段引入的一个**潜在共存缺陷**。

缺陷：双族面在同一端口绑 v4 `0.0.0.0:port` 监听与 v6 `[::]:port` 孪生。
双栈宿主（`net.ipv6.bindv6only=0`，Linux 缺省）上，v6 通配 bind 本会对
抗已占用 v4-mapped v6 空间的 v4 socket 而 `EADDRINUSE` 失败；v6 孪生的
`.ok()` 把该失败吞成 `None`，v6 面静默永不起来——而规则面按配置门控（非按
bind 成功与否门控），ip6 规则照样应用，v6 流量遂被**黑洞化**。这正是第十
一段想关闭的缺陷，在下一层重新引入。本席实证（`bindv6only=0`）：先绑
`0.0.0.0:port` 再绑 `[::]:port` 报 `EADDRINUSE`；钉 `IPV6_V6ONLY` 后成功。

修法：

- `set_v6only`（`IPV6_V6ONLY`，SOL_IPV6，bind 前置）把 v6 socket 钉为
  v6-only，使 `[::]:port` 孪生与同端口 v4 通配监听共存；`make_transparent_udp_socket`
  （v6 臂，第十一段）与 `make_transparent_listener` 均设置。
- `make_transparent_listener` 现按族感知：v6 地址构造
  `AF_INET6`/`IPV6_TRANSPARENT` 监听，不再按名拒绝。
- `DualFamilyTcpFace` 镜像 `DualFamilyUdpFace`：v4 监听恒起、v6 `[::]:port`
  孪生尽力起；`accept()` 对两族 `select!`（被取消的 accept 把连接留在内核
   backlog，任一族都不丢连接）。原始目的 = 被接受 socket `local_addr()`
  （TPROXY，无 cmsg），族无关。
- nft 计划调用点把 `v6_tcp` 翻为 `true`：ip6 tcp 规则现与 v4 族完全同构
  （第十一段保持关闭的无过滤规则现应用，因 v6 TCP 监听已服务、v6 UDP
  孪生与之并列绑定）。
- v6 孪生绑不上的宿主（无 IPv6 / 无 v6 透明权限）保留规则：无 v6 路由时它们
  惰性，bind 失败在启动日志具名（`v6 = false`）。与 UDP 面同纪律。

本地门禁：`rillane-platform` lib 225/0、`rillane-runtime` lib 222/0（加
`dual_family_tcp_face_accepts_both_families` 与
`dual_family_tcp_face_v4_only_serves_v4`——两族均经 `local_addr()` 恢复原始
目的；平台加 `transparent_listener_v6_*`、
`dual_family_listeners_share_port_via_v6only`、UDP socket 的 root 分支）。
特权 root 分支（v6 透明 bind、同端口共存）在本席 sudo 下实跑绿。clippy
stable+nightly `-D warnings` 净、`cargo fmt --check` 净、`cargo build
--workspace` 退出 0。

## 具名未覆盖项（本批不含）

- IPv6：两个接管面现已均服务 v6（尽力 `[::]` 监听 + 按族透明旗标 +
  `IPV6_V6ONLY` 钉住使孪生与 v4 通配 bind 共存 + ip6 规则只给被服务面——
  第十一、十二段见上）。仍开放：路由器级 v6 数据面 e2e（本实验台 LAN 无
  v6 上游），故 v6 规则与监听路径由本地回环与单测门禁验证，未在真路由器上
  验。
- QUIC SNI 嗅探：设计范围外（载荷不透明解析）。
