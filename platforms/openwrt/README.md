# RILLANE OpenWrt 包

musl 静态交叉编译 + ipk 组装。目标形态：路由器上 `opkg install rillane_*.ipk`，
`/etc/init.d/rillane start` 即起 daemon（procd 托管，配置 `/etc/rillane.yaml`）。

## 构建矩阵

| rust triple | OpenWrt DISTRIB_ARCH（代表值） | 说明 |
|---|---|---|
| `aarch64-unknown-linux-musl` | `aarch64_generic` | MT7622/IPQ807x/ Filogic 等新平台 |
| `armv7-unknown-linux-musleabihf` | `arm_cortex-a7_neon-vfpv4` | MT7623/sunxi 等老 armv7 |
| `x86_64-unknown-linux-musl` | `x86_64` | x86 软路由 |

实际设备的架构名按 `/etc/openwrt_release` 的 `DISTRIB_ARCH` 用环境变量覆盖
（映射表见 `build.sh::openwrt_arch`，如 `ROUTER_ARCH_AARCH64_UNKNOWN_LINUX_MUSL=aarch64_cortex-a76`）。
ipk 的 `Architecture` 字段不符时 opkg 拒装，覆盖后重打包即可。

**mips / mipsel（32 位 MIPS，MT7621/ath79 一代经典）不在当前矩阵**
（`build.sh::openwrt_arch` 表中的 mipsel 分支为**占位映射**——预编译 std 缺失，
`build.sh mipsel-unknown-linux-musl` 实际挂在 `rustup target add` 一步）：
1. rust 已不再分发 mips/mipsel musl 预编译 `rust-std`（两端序皆弃，
   `rustup target add` 即报 no prebuilt artifacts）；
2. rustls 默认密码学后端 aws-lc-sys 不支持 mips（AWS-LC 无该架构汇编/构建面），
   需切 ring 供给（`tls_crypto_provider()` 运行时已支持 ring，构建期特征
   仍默认拉 aws-lc-rs）。

落地路径：nightly `-Z build-std` + workspace rustls 特征集 ring 化，另行
提交；登记为边界而非承诺。

## 用法

```sh
# 全量三目标（需 docker + cross + rustup）
platforms/openwrt/build.sh
# 单目标
platforms/openwrt/build.sh aarch64-unknown-linux-musl
# 产物与核验记录
ls dist/openwrt/
cat dist/openwrt/.build-log.txt   # file/readelf 静态核验 + ipk gzip-tar 结构
```

装机：

```sh
scp dist/openwrt/rillane_*_<arch>.ipk root@router:/tmp/
ssh root@router opkg install /tmp/rillane_*.ipk
# postinst 已自动：模板落地 /etc/rillane.yaml（conffile 语义——升级保留本地改动）
# 并 /etc/init.d/rillane enable；按需编辑后直接 start：
/etc/init.d/rillane start
```

ipk 内容：`/usr/bin/rillaned`、`/usr/bin/rillanectl`、`/etc/init.d/rillane`（procd，
respawn + UCI `rillane.@general[0].enabled` 预留开关）、`/usr/share/rillane/rillane.yaml.example`。
init.d 运行时 source `/etc/rillane.env`（该文件不随包发布——由管理员自建），
mesh 明文豁免经它注入：`RILLANE_MESH_ALLOW_PLAINTEXT=1`、
`RILLANE_MESH_UDP_ALLOW_PLAINTEXT=1`。
Depends：`libc, kmod-tun`（TUN 虚拟化面；仅 socks 入口 + DNS 监听可不装 kmod-tun，
`network` 块缺席即可）。LuCI 页面后置（见下方「验证边界」）。

透明接管（RIL-041）：fw4/nftables 世代（OpenWrt 22.03+ 默认无 iptables/nft 兼容层
未必装）须在 `network.transparent` 配 `rule_backend: nft`——规则落专用表
（`inet rillane` / `ip rillane` / `ip6 rillane`），fw4 只管自己的 `inet fw4` 表、
reload 不触碰外来表，规则随 rillaned 启停自动应用/撤销（模板见
`rillane.yaml.example` 顶部注释块）。语法面经 nftables 1.1.6 `nft -c` 解析
仲裁；规则真机生效/撤销验收归 OpenWrt 机批次（见 验证边界）。

## 验证边界（如实说明）

本仓产线能验的与不能验的：

**记录性核验（`build.sh` 内建，输出落日志不判失败）**
- 三目标 `cross build --release` 零失败（构建失败本身会中断脚本）；二进制
  `file` 与 `readelf -d` 输出记入 `.build-log.txt`——musl 面无 interpreter/
  NEEDED 即为静态，但 grep 命中 NEEDED 也不判失败，无 static 断言分支；
- ipk 结构（gzip-tar，RIL-041 真机取证后修正——OpenWrt 24.10 opkg 要求
  gzip-tar 格式，ar 格式被 "Malformed package file" 拒装）：gzip magic
  判定（不中即缺一行 `ipk: gzip magic ok` 日志）+ `tar tf` 成员清单
  （兼证外层 tar 可解）；无内层 tar 解包检查、无 control 字段/齐件断言
  （deb 产线的 `dpkg-deb -I/-c` + 齐件循环在 `systemd/build.sh`，
  openwrt 侧未做）；
- 包内结构另由 RIL-042 契约门
  `crates/rillane-platform/tests/openwrt_ipk_contract.rs` 对已产 ipk 做真包
  拆解断言（gzip-tar 三成员 + 两个 tar 可解、control 字段/conffiles/postinst、
  二进制与 init.d 齐件、procd 要素、仓内脚本与包内同形），并把 postinst/
  init.d 的运维语义**真 shell 执行**一遍：首装落配置、二次执行不覆盖
  运维改动（升级保留）、`enabled=0` 拒绝起服务、缺配置具名拒绝、
  `reload_service` 先停后起——桩替代平台专有命令，分支逻辑跑的是包内
  脚本本体。该门仅在本机有 `dist/openwrt/*.ipk` 时实测，缺包跳过不冒充实测。

**已验（x86_64 真机，iStoreOS 24.10.8，RIL-041 批次——证据
`docs/acceptance-evidence/ril-041-openwrt-gateway.md`）**
- 真机 opkg 安装路径（gzip-tar 格式命中 24.10 opkg；DISTRIB_ARCH=x86_64）；
- procd 托管下的起停/kill -9 respawn/配置更新恢复；
- 透明接管 nft 后端真机生效/撤销（redirect 与 tproxy 双模式 e2e、专用表
  与 fw4 共存、fw4 reload 不清除 `rillane` 表）。

**未验（需要对应架构真机或仿真环境）**
- 非 x86_64 的真机安装/升级路径（aarch64/armv7 产线未上真机；
  conffile 升级保留语义未走升级批次）；
- TUN 数据面在 MIPS/ARM 内核上的吞吐与 kmod-tun 交互。

宿主机有 qemu-user 时可加跑冒烟（`qemu-aarch64-static target/aarch64-.../release/rillaned --version`）；
CI/真机到位后在上方「构建矩阵」与本节回填。
