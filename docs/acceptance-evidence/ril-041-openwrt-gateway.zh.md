# RIL-041 OpenWrt 网关接线——真机验收批次（2026-11-29）

设备：iStoreOS 24.10.8 x86_64，192.168.5.11（fleetd host `istoreos`，root
ssh），即本席位宿主机（192.168.5.188）的 LAN 网关。路由器装有 OpenClash
但本批次期间未在主动拦截 LAN 流量（redir 端口在听、无 nat 链；其 TUN 抓走
了 rillane trusted-DNS 上游出站——见环境备注）。被测包：
`rillane_0.1.0-1_x86_64.ipk`（musl static-pie，cross 0.2.5 docker + 宿主
rustup 1.99.0），init.d 来自 `platforms/openwrt/init.d/rillane`。

验收配置：控制面 127.0.0.1:19090，socks5 :17890，透明入口 :12456、
intercept_ports [18080, 18443]，rule_backend nft，DNS 块 :15353/udp
（domestic 223.5.5.5，trusted 1.1.1.1，.cn→domestic，.google.com→trusted，
anti_poison cross_check），出站 direct。mesh 明文豁免
（`RILLANE_MESH_ALLOW_PLAINTEXT=1`、`RILLANE_MESH_UDP_ALLOW_PLAINTEXT=1`）
经 `/etc/rillane.env`（init.d source）注入。

## 真机已验

- **fw4/nftables 共存（红线）**：`/etc/init.d/firewall reload` 干净跑完；
  `nft list table inet rillane` 前后 md5 一致（`e61ccfa6…`）；fw4 表 diff
  零 `rillane` 引用（仅 set 排序位移与 OpenClash 计数器增长）；
  `/etc/config/firewall` 与 `/etc/config/network` sha256 与批次前基线一致
  （收尾 `sha256sum -c` OK）。
- **redirect 双面 e2e**：OUTPUT 面——路由器本机 `curl
  http://192.168.5.188:18080` 经 rillaned 拿到载荷（`/flows` 记
  `transparent→direct-main`，92/208 字节）；PREROUTING 面——座位机 curl
  经网关 hairpin 到非本机目标，HTTPD 日志可见 rillaned 出站源
  （192.168.5.11）。抓包证实 PREROUTING REDIRECT 与原始 dst 还原
  （出站 SYN 打向原目标）。
- **规则 apply/revoke 幂等**：restart ×2 后 nft 表逐字节一致
  （apply 前 flush 纪律）；干净 stop 后表整个消失（此后 `No such
  table`）；double-stop 安全（ubus "Not found"、exit 0）；配置更新增删
  拦截端口落 6 条/4 条规则，试验端口撤得干净。
- **tproxy 模式（缺陷修复后）**：`ip rillane` + `ip6 rillane` 双表带
  `meta mark set 0x5e46 tproxy to …` 规则，`ip rule fwmark 0x5e46
  lookup 100`（v4+v6），表 100 `local default dev lo`（v4+v6），监听
  :12456 起，PREROUTING e2e 同 hairpin 全绿。正常 restart 对 `ip rule`
  步净幂等（stop −1，start +1）。
- **DNS 分流面**：:15353/udp 在听；抓包见查询进入、按规则分流且
  `cross_check` 并发双上游、客户端拿到应答（google.com→trusted+交叉；
  baidu.cn→domestic+交叉）。
- **procd 服务面**：kill -9 → 9 秒窗口内新 pid respawn、规则重放、e2e
  绿；稳态 RSS 19,216 kB、4 线程、空闲 CPU tick 1。
- **IPv6 规则面**：ip6 rillane 表 + v6 策略路由按计划在场（数据面 e2e
  不可用——见未覆盖）。

## 本批次抓到并已修复的缺陷

1. **tproxy v6 地址形态整体阻断该模式**：`plan_nft_tproxy_rules` 把 v4
   监听硬套进 v6 规则（`tproxy ip6 to [0.0.0.0]:12456`——nft 语法错、
   exit 1，真机 nftables 1.1.6），tproxy 永远落不全且泄漏半套表。修复：
   v4 监听用裸 `[::]:port` any 形（内核按原目标查 socket，与 v4
   `0.0.0.0` 同特例），回归测试
   `tproxy_v4_listen_uses_bare_any_form_on_v6_face`。
2. **apply 失败泄漏半套规则面**：规则步失败后退出不撤销（undo 只挂在
   run_loop 成功之后的路径）。修复：传播 apply 错误前尽力 undo。
3. **build.sh 产出 ar 格式 ipk**：OpenWrt 24.10 opkg 要求 gzip-tar 格式
   （三 `./` 成员 + gzip magic——以路由器上官方 zlib 包实证）；ar 格式被
   "Malformed package file" 拒装。`platforms/openwrt/build.sh` 改为
   gzip-tar 组装并核验 gzip magic + 成员清单。
4. **init.d 在无 UCI 文件时启用门失效**（config_get 返回 "" 而非缺省
   值）：显式 enabled 回退 + `/etc/rillane.env` source 以承载 mesh 明文
   豁免（本批次早期修复）。

## 未覆盖清单（如实具名）

- **IPv6 数据面 e2e**：LAN 无 IPv6 上游（仅链路本地）；v6 规则以在场 +
  `nft -c` 解析验证，未经 v6 连接验证。
- **UDP 应用面**：设计不交付（RIL-139 catalog 同族边界）；UDP 面仅限
  DNS 监听。
- **经透明面的设备/IP/域名级策略**：验收配置用端口拦截 + 固定 target；
  网关侧路由规则驱动的按设备/按域名行为未行使。
- **OpenClash 主动拦截下的共存**：本次在 OpenClash 空闲态下验证。其
  TUN 确实抓走了 rillane trusted-DNS 上游出站（环境备注）；主动拦截态
  未测。
- **其余架构**：本批次仅重编/重部署 x86_64；aarch64/armv7 产线未动，
  mips 维持不支持（Rust std + aws-lc-sys，见 build.sh 头注）。
- **崩溃路径 `ip rule` 叠加**：硬杀周期会重加 tproxy 策略规则不去重
  （正常 restart 净零；语义不变——仅表污染）。记为后续发现，本批次不修。
- **`network.egress_fwmark` 未自动接线**：redirect OUTPUT 规则排除
  mark 0x5E45，但除非配置 `network.egress_fwmark`，没有任何地方把该
  mark 设到 rillaned 自身 socket——缺配置时守护进程在 OUTPUT 面自环
  （tcpdump 取证定位；验收配置以 `egress_fwmark: 24133` 绕过）。透明面
  应自动从逃逸 mark 派生出站 mark——记为后续发现，本批次不修。

## 本批次使用的测试脚手架（全部已撤）

座位侧：策略路由（表 500）+ 一次性 nft DNAT shim，给非本机目标一条回程；
路由器侧：一条 permanent 邻居表项把测试 IP 指向座位 MAC。均不触碰 fw4
配置/LAN/WAN；路由器侧属瞬态邻居状态而非配置表。全部移除；路由器终态 =
redirect 模式、rillane 表回到基线 md5、无残留 `ip rule`。

## 补记（2026-12-05）：非 x86_64 重编（第五段缺口收口）

- **aarch64（full 档）产物落地**：`dist/openwrt/rillane_0.1.0-1_aarch64_generic.ipk`
  （29 MB），`platforms/openwrt/build.sh aarch64-unknown-linux-musl` 产出（cross 0.2.5
  docker，镜像直连 ghcr 拉取成功——限速窗已过）。静态核验
  （`dist/openwrt/.build-log.txt`）：`ELF 64-bit LSB executable, ARM aarch64, statically
  linked, stripped`，无 dynamic section（musl 静态面）；ipk 为 gzip-tar 三成员、gzip
  magic 核验通过。装配一致性：拆包核验 `etc/init.d/rillane` 与
  `usr/share/rillane/rillane.yaml.example` 与仓内源逐字节一致（diff 净）。二进制与
  第五段 x86_64 部署同源编译（期间变更仅 docs/注释/测试文件），`route_by_rules` 面
  在内。无真机运行面：`istoreos` 为 x86_64，本产物只到静态 ELF 元数据 + ipk 结构 +
  装配一致性核验级（README 验证边界不变）。
- **x86_64 同树刷新**：`rillane_0.1.0-1_x86_64.ipk`（32 MB，static-pie，stripped）重编，
  刷新 ipk 契约测试消费的装配一致性面——`openwrt_ipk_contract` 对新产物 5/5 绿。
- **armv7：blocked，根因更准**。full 与 `RILLANE_SMALL=1` 双档都在 `mlua-sys` 的
  LuaJIT `minilua` 宿主构建处失败：cross 0.2.5 armv7 musl 镜像无 32 位宿主头
  （镜像内 `cc -m32` 探针失败：`cannot find -lgcc`、`bits/libc-header-start.h: No such
  file or directory`）。比 CI 记录更准的一层：LuaJIT 依赖经 **shadowquic 缺省 features**
  进入（`shadowquic/plugin` → `plugin-vendored` → mlua，`cargo tree -i mlua` 经
  rillane-protocols 实证），即**每个档位**都编译它——small 裁的是 wasmtime，裁不掉
  LuaJIT。与 CI armv7 双目标 `allow_fail` 同根因。记为后续批次候选修法
  （shadowquic plugin 面 feature-gate / cross 自定义镜像装 multilib 宿主头 / 上游
  plugin-vendored 解耦三选一）。mips 维持不支持（Rust std + aws-lc-sys，build.sh 头注）。

## 补记二（2026-12-05 续）：armv7 解阻——shadowquic Lua 面剔除（51893bb）

- **根因坐实为 shadowquic 缺省 features，与档位无关**：shadowquic 缺省 features 里链 `plugin`
  面的是**四个**（`plugin-vendored`、`router-db`、`router-dhcp-lease`、`sniffer`——对 0.4.13
  的 feature 定义逐一核对所得，不止 plugin-vendored），`plugin` 再拉 mlua → LuaJIT。rillane
  只用客户端/服务端传输 API，嗅探/路由/DNS 全部自理，Lua 路由面是死重。
- **修法（51893bb）**：workspace 依赖根部 `shadowquic` 改 `default-features = false`（成员包
  对 workspace 依赖缺省特性的覆盖在 cargo 里是无效操作）+ rillane-protocols 显式列余下十个缺省
  features（shadowquic-quinn, sunnyquic-noq, ring, statistics, tproxy, mixed, dns-server, tun,
  jemalloc, restful-api——逐个核对定义无 `plugin` 元素；dns-server/restful-api 带 `rustls_jls`
  纯 Rust TLS 库，无 mlua）。Cargo.lock 剔除 lua-src, luajit-src, mlua, mlua-sys, redb, which
  （−74 行零新增）；`cargo tree -p rillaned -e features -i mlua` 双档均 no match。
- **契约面完好**：shadowquic 契约测试在精简集下全绿——`wrong_credentials_fail_named`
  （真回环握手）与 `connector_roundtrip_via_library_server_face`；294 lib + 27 契约套件
  0 failed，在隔离 worktree 的精确提交树（父提交+本改动）复验，clippy stable+nightly
  `-D warnings` 与 fmt 净。
- **armv7 full 档 ipk 产出**（首个 armv7 产物）：`rillane_0.1.0-1_arm_cortex-a7_neon-vfpv4.ipk`
  （28 MB），cross 0.2.5 armv7 musl 镜像（其 glibc 可跑 build script）。构建 11m16s。
  wasmtime 49 支持 arm32（build.rs 架构白名单含 `arm`），full 档 wasm 插件面保留；二进制
  strings 抽检 luajit/minilua/mlua 0 处。静态核验（`dist/openwrt/.build-log.txt`）：
  `ELF 32-bit LSB executable, ARM, EABI5, statically linked, stripped`，无 dynamic section；
  gzip-tar 三成员 + gzip magic 通过。无真机运行面（边界同上）。
- **aarch64/x86_64 同树（无 LuaJIT）刷新**（29 MB / 32 MB，静态核验面同前）；`openwrt_ipk_contract`
  对新 x86_64 产物 5/5 绿。cross 镜像注记：0.2.5 的 aarch64/x86_64 musl 镜像是 Ubuntu 18.04
  （glibc 2.27），crate 的 feature 集一变 build script 就重跑，新脚本在镜像内死于
  `gettid version GLIBC_2.30 not defined`（CI 的 cross 腿此前靠变更前缓存未暴露此雷）；两腿经
  Cross.toml 换 `:main` 镜像（Ubuntu 24.04，glibc 2.39，linker 名不变）；armv7 维持 0.2.5。
  mips 维持不支持（build.sh 头注）。
