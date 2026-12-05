# macOS 接管与 helper 边界

状态：**设计 + 代码先行工件**（RIL-036/037，2026-12-05 批次）。macOS 真机尚未
接入 fleet；本文全部内容按「首台真机照单执行」写成（用户令 2026-12-05：先写
代码不需要验证，等有设备了再验证）。平台决策锚点：
[D-PA-1..6](host-network.md#platform-adapter-decisions)。

## helper/extension 边界

macOS 特权接管面的三个候选载体与 v1 裁决：

| 载体 | 特权 | 数据面 | v1 裁决 |
|---|---|---|---|
| `rillaned` 以 root **LaunchDaemon** 运行 | root、开机态 | Rust 核心进程内运行；守护进程直接开 utun | **v1 选定**——现有 `platforms/launchd` 面（plist、install.sh、universal2 构建）已交付此形态 |
| **SMAppService helper**（GUI app 注册的 launchd 守护） | root、按需 | helper 持有 utun/路由，app 经 XPC 驱动 | 升级路径——`platforms/macos/rillane-helper/` 已铺动词/退出码面；GUI app 出现时接入 |
| **NE SystemExtension**（`NEPacketTunnelProvider`） | 扩展沙箱 | 数据面迁入 Swift 扩展 | v1 否决——数据面是 Rust 核心；扩展生命周期 + 公证成本在桌面端换不来任何东西，且与单进程设计冲突。保持为 **iOS** 形态（[D-PA-4](host-network.md#platform-adapter-decisions)） |

边界不变式（两条载体路径通用）：

- 特权侧拥有全部 utun/路由/DNS 系统变更；非特权侧只请求动词；
- 授权失败不得半接管：事务按逆序补偿已应用的步骤（RIL-018 纪律，
  `MacRouteTransaction` 镜像）；
- 每个已应用步骤入账本，崩溃/切网恢复可重放或撤销（RIL-031 账本，
  macOS 形状族）。

## 接管策略：split-default 捕获

物理缺省路由**保留不动**。隧道用两条覆盖路由经 utun 接口捕获流量（长前缀
优先）：

| 面 | split 路由 |
|---|---|
| IPv4 | `0.0.0.0/1`、`128.0.0.0/2` |
| IPv6（仅宿主有 v6 缺省时） | `::/1`、`8000::/1` |

推论：

- 撤除（或崩溃恢复）删掉 split 路由后流量结构性地落回未动的物理缺省——
  回落路径是结构性的，不是额外的恢复步骤；
- 路由仍在时隧道死亡由恢复面兜底（下次启动逆序撤销；切网事件重断言）；
- QUIC/UDP 与 TCP 走同一批 IP 路由；隧道内协议由用户态栈（smoltcp，
  D-PA-2）处理。

## 旁路路由表

在 split 步骤**之前**规划，使最长前缀匹配选中它们而非隧道路由：

| 序 | 旁路 | 路由 | 缘由 |
|---|---|---|---|
| 1 | 物理网关地址 | `route -n add -host <gw> -interface <phys>` | 网关自身必须不经隧道可达 |
| 2 | LAN 子网 | `route -n add -net <lan/p> -interface <phys>` | 本地流量保持本地 |
| 3 | 用户声明旁路 CIDR | 同形（v4 `-net`、v6 `-inet6`） | 配置声明逃逸；会在计划期拒绝影子化 split 面的项（缺省路由、`/1` 超网、split 目的地本身） |
| 4 | split 捕获 | `route -n add -net <split> -interface <utun>` | 接管面 |
| 5 | DNS 劫持 | `networksetup -setdnsservers <service> <listener>` | 见下 |

socket 级逃逸（逐流、不走路由）镜像 Linux/RIL-032 逃逸原语，macOS 机制换成
接口域绑定：`IP_BOUND_IF`/`IPV6_BOUND_IF`——同名具命名逃逸通道契约，机制
不同。决策层共享；macOS 执行面归设备批次。

## DNS 补偿

macOS 的 DNS 按网络**服务**（`networksetup`）配置，不按接口：

- 劫持：`networksetup -setdnsservers <service> <listener>`；
- 撤销：`networksetup -setdnsservers <service> Empty`（恢复 DHCP 供给的
  解析器；接管前的逐字静态解析器归文件快照面）；
- 切网重放**跳过** DNS 形状（监听地址可能随接口移动；DNS 跟随 DNS 服务
  面）——与 Linux/Windows 恢复映射同一纪律。

## MTU 与系统代理共存

- utun MTU 在数据面打开接口时设置；计划面从隧道配置携带该值（真机可用
  区间 1280–1500 由设备批次确认）。
- macOS 系统代理（PAC/手动）在路由层之上运行：物理服务上已配置的代理继续
  工作；接管不改写代理设置。真机共存（系统代理 + TUN 同时激活）是设备
  批次 checklist 项，不是假设。

## 本机身份（RIL-038）

macOS 归属面是 `lsof -nP -Fpn` 输出上的表驱动层（`macos_owner.rs`，OS-free
决策层；lsof/ps 执行面归设备批次）。设计吸收的 macOS 真实约束：

- **UDP 行无远端端点**——UDP 流仅按本地端点匹配；TCP 按 local+remote 对
  匹配。
- **非特权 lsof 静默省略其他用户的行**——表层面「我看不见」与「不存在」
  不可区分，两者都报 `NotFound`；`PermissionDenied` 只留给 lsof 硬失败。
  这一歧义就是把归属放进特权层（root LaunchDaemon，上文 v1 边界）的发布
  约束——`probe_identity.sh` 的 sudo 差分在真机上确认。
- **表无起始时间列**——命中再校验只比 pid；TTL 窗口内同 pid 端口复用会
  滞留到过期（短 TTL 权衡，具名不掩盖）。身份源（`ps -o pid=,lstart=`）
  携带 PID 复用守卫。
- 验收语义 OS-free 钉死：同目标两本机应用分别归属（本地端口判别）、身份
  变化与权限失败有明确结果——「不能用仅能接管证明可归因」成立，因为
  resolver 是独立契约（`OwnerResolver`，RIL-005），证据自有。

## 宿主生命周期与恢复（RIL-039）

宿主面复用 RIL-031 的 OS-neutral 恢复面（`recovery.rs`：同一 `CrashJournal`
JSONL 账本、同一 `plan_for_event` 映射、同一 `RecoveryReport` 形状）——变化的
只有 payload 解析器（`macos_takeover.rs` 的 macOS route/networksetup 形状族）
和 missing/EEXIST 措辞（`macos_recovery.rs`）。生命周期映射：

| 生命周期事件 | 面 | 机制 |
|---|---|---|
| 退出（干净退出） | rollback | 全部已入账步骤逆序撤销（路由删除、DNS 服务重置 `Empty`、文件快照回写） |
| 崩溃 / kill -9 | 下次启动 recover | `recover_macos` 重放账本：逆序撤销、目标已消失=幂等已撤销、失败项保留账本重试 |
| 睡眠/唤醒、切网 | 事件重断言 | `handle_network_event_macos`：路由形状幂等重加（EEXIST=在位）、**跳过 DNS 劫持形状**——networksetup 监听地址可能随接口移动；DNS 跟随 DNS 服务面 |
| apply 中途授权拒绝 | 事务补偿 | RIL-037 纪律：已应用步骤逆序补偿；绝无半应用面 |
| 升级 | 二进制替换 + `launchctl kickstart -k` | LaunchDaemon plist（既有 `platforms/launchd` 面）不动；新二进制起来后读账本、恢复或重断言 |
| 卸载 | `launchctl bootout` + 终局 recover | bootout 停守护，随后一次账本重放撤销全部残留；干净卸载留下空账本 |

事件**源**（睡眠/唤醒、接口变化 → `NetworkEvent`）是设备批次缺口：launchd
不投递这些事件，守护进程在设备批次接入
`SCNetworkReachability`/路由变化通知。**SMAppService helper 升级路径**保持
同一账本契约——helper 向同一账本格式追加，恢复跨两种载体成立。

## 真机 checklist（首台 Mac 上执行）

1. 跑 `platforms/macos/` 四个探针——逐项对照 `expected:` 注释；原始输出
   归档进验收证据。
2. `probe_route_takeover.sh` 取证：EEXIST 措辞、missing 措辞、
   `route -n get default`/`ifconfig` 形状 → 与 `macos_takeover.rs` 的谓词
   和解析器夹具对账。
3. 在临时网络配置上用解析出的快照搭 split-default 面；验证：v4+v6 split
   在 `netstat -rn` 可见、旁路可达、kill -9 → 下次启动账本重放 → 表干净。
4. 走验收行：双栈 TCP/UDP/QUIC 过隧道、DNS 由本地监听应答、MTU 摸底、
   系统代理共存、**apply 中途授权失败零半应用面**。
5. 缺口逐条如实记入 RIL-036/037 证据文件；机批次跑完前 todo 行保持未勾。

## 设备批次待决问题

- route(8) 错误措辞原文（代码内钉了候选，探针确认）；
- 非特权 lsof 归属是否有任何可用面（预期：无——归属归特权层，RIL-038）；
- 多 VPN 并存下 utun 单元分配行为（内核发下一个空闲单元；记录与系统
  守护的碰撞）；
- smoltcp 经 utun 在 Intel 硬件上的吞吐（反哺 RIL-043 定容）。
