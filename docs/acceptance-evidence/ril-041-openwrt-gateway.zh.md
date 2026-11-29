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
