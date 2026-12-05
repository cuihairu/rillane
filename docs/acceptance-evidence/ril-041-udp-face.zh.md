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

## 具名未覆盖项（本批不含）

- IPv6：整个透明面仅 IPv4，UDP 面继承该边界。
- `redirect` + `udp: true` 实弹：拒绝由单元测试钉住；真机批次只跑 tproxy。
- QUIC SNI 嗅探：设计范围外（载荷不透明解析）。
- 真机 `route_by_rules = true`：引擎路径与具名回落由单元组覆盖；
  实弹批次跑的是缺省钉死目标契约。
- 长时流搅动（max_flows 驱逐压测）：仅单元测试覆盖。
