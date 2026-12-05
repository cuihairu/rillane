# platforms/macOS —— RIL-036 技术探针（代码先行）

本目录是 RIL-036 的**代码先行**交付：探针脚本与 entitlement 需求清单全部落仓，
每个探针项带「预期输出」注释，**真机执行即比对**。本仓开发环境为 Linux，
探针在本席只能跑 `bash -n` 语法门（已跑净）；全部真机输出**未采集**，
不冒充已验证——验证口径：`代码先行，验证待设备（mac 真机接入后执行）`。

背景：fleet host `imac` 当前启动的是 Windows（KB 坑 4），macOS 真机未接入
fleet；接入后按「真机 checklist」一节照单执行。

## 探针清单

| 脚本 | 探针面 | 对应验收 |
|---|---|---|
| `probe_system_extensions.sh` | macOS 版本档位、`systemextensionsctl list`/developer 状态、SIP、NetworkExtension.framework 在场、utun 在册清单、架构 | SystemExtension/NetworkExtension 可用性 |
| `probe_identity.sh` | `lsof -Fpn` 机器可读连接表、sudo/非 sudo 可见性差分、UDP 面、自归属健全性（临时监听进程 PID 归属）、`ps` lstart 起始身份源、launchctl gui 域 | 本机身份可得性（RIL-038 OwnerResolver 前提） |
| `probe_signing_entitlements.sh` | codesigning 身份清单、team ID、`xcrun` codesign/notarytool 在位、NE system extension / iOS extension / SMAppService helper 三路 entitlement 需求清单 | 签名与发布约束 |
| `probe_route_takeover.sh`（RIL-037 批次补） | TEST-NET 隔离面上 `route` add/delete 幂等措辞取证（EEXIST / missing 谓词真机口径）+ `route -n get default`/`ifconfig` 快照形状 | 接管事务谓词与解析器夹具口径 |

## 执行方式（真机）

```bash
# 逐件执行（只读探针为主；probe_route_takeover.sh 会短暂加删一条
# TEST-NET-2 保留网段主机路由并立即删除，见脚本头注）
bash platforms/macos/probe_system_extensions.sh
bash platforms/macos/probe_identity.sh
bash platforms/macos/probe_signing_entitlements.sh
bash platforms/macos/probe_route_takeover.sh
```

退出码约定：`0` = 全部探针项执行完成（个别项与预期不符时脚本会点名 `MISMATCH`
行，仍算执行完成——比对工作由人完成）；`2` = 非 macOS 拒绝执行（不伪造输出）；
`1` = 有探针项自身执行失败（命令不存在/权限拒绝到跑不起来）。

非 root 也能跑全部探针；`probe_identity.sh` 内部会自行做 sudo 差分
（sudo 失败时该项记 `SKIP(sudo)` 不中断）。

## 真机 checklist（设备接入后照单执行）

1. 跑四个探针，逐项与脚本内 `expected:` 注释比对，偏差记入 RIL-036 缺口清单。
2. 重点裁决三件：
   - **非特权 lsof 可见性**：非 root 能否看到其他用户的连接归属（决定
     rillaned 的 macOS 归属面必须跑在哪个特权层级——设计前提是 root
     LaunchDaemon，见 `docs/architecture/macos-takeover.md`）；
   - **route 幂等措辞**：EEXIST 与 missing 的真机原文（`macos_takeover.rs`
     的 `is_eexist_mac`/`is_missing_mac` 谓词按实测收口）；
   - **entitlement 三路清单**：与本机现有证书/账号能力比对，缺什么记什么
     （ Developer ID / notarization / NE profile 能力）。
3. 探针输出原样归档进 `docs/acceptance-evidence/`（RIL-036 验收批次），
   「预期输出」与实测两列并排，缺口逐条具名。

## 验证边界

| 层 | 内容 | 状态 |
|---|---|---|
| L1 | 探针脚本 `bash -n` 语法门（本席 Linux） | ✅ 已过（本目录落仓时） |
| L2 | 探针在真 macOS 上执行 + 输出比对 | ⬜ 待设备 |
| L3 | entitlement/签名约束与现有证书能力的缺口清单 | ⬜ 待设备 |
| L4 | helper/extension 边界真机验证（RIL-037 设计 + checklist） | ⬜ 待设备 |

## 关联

- 设计：`docs/architecture/macos-takeover.md`（en）/ `docs/zh/architecture/macos-takeover.md`（zh）
- 平台决策锚点：`docs/architecture/host-network.md` D-PA-1..6
- Windows 代码先行先例：`platforms/windows/`（RIL-033/034/035 同口径）
