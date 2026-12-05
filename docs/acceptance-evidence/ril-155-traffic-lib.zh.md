# RIL-155 独立流量分析库验收（2026-12-05）

## 交付面

`crates/rillane-traffic`——std-only 新 crate，承载记录、采集、查询、脱敏四面，
自 `rillane-core` **逐字搬出**（git 判定为 rename：trace.rs 94%、collector.rs 99%、
query.rs 99%、redact.rs 100% 相似；搬出文件内的 diff 恰好只是 import 行调整与
`EvidenceKind` 定义的随迁，commit `04d0d03`）：

| 面 | 模块 | 内容 |
| --- | --- | --- |
| 记录 | `rillane_traffic::trace` | `FlowTrace` / `TraceEvent` / `FlowId` / `AttemptId` / schema 版本与兼容规则 + `EvidenceKind`（自代理 outbound 面随迁至此） |
| 采集 | `rillane_traffic::collector` | `FlowCollector`：准入控制（active 上限 / 采样 / TTL sweep / 单流事件帽 / drain 与 purge），禁用即全无操作 |
| 查询 | `rillane_traffic::query` | `FlowQueryService` id/list/events 查询，缺席应答逐码显式（未见 / 采样落选 / 驱逐 / 过期 / 已被订阅抽干 / 采集关闭） |
| 脱敏 | `rillane_traffic::redact` | `sanitize_untrusted` 与密敏信息脱敏助手，记录与查询两面共用 |

### REST/FFI 事件语义在旧路径冻结

`rillane-core` 对四模块整体 re-export
（`pub use rillane_traffic::{collector, query, redact, trace};`），并把
`EvidenceKind` 经原位置再出口（`rillane_core::outbound::EvidenceKind`，crate 根
re-export 亦由此供出）。既有消费者路径全部原样编译、原样行为：
`apps/rillaned/src/control_plane.rs`（`/flows` REST）、`crates/rillane-ffi/src/lib.rs`、
`rillane-runtime`、`rillane-app`、`rillanectl`——零改动。冻结 FFI 线上契约测试
`ffi_query_faces_match_frozen_contract`（crates/rillane-ffi，4/4 绿）即语义锚点。

刻意仍留 `rillane-core`（不在 RIL-155 范围）：`meter` / `observer`（指标面）、
`trace_json` / `trace_svg`（记录的呈现面）、`session_trace`（代理侧发事件的插装面）、
以及 reason code 词汇常量（`outbound.*`、`session.*` 字符串——线上就是普通
`&'static str`，工作区外读者无需代理树）。

## 依赖纪律（验收条款）

`rillane-traffic/Cargo.toml` **完全没有 `[dependencies]` 段**——依赖树不可能包含
代理运行时（`rillane-core` / `rillane-runtime`）、协议栈（`rillane-protocols`）
或平台接管（`rillane-platform`）。下述两腿各以 `cargo tree` 实证。

## 验收：工作区外项目 × 发布形态包 × 离线查询

发布形态 = `cargo package -p rillane-traffic` 产出的 `.crate`（9 文件 95.3KiB；
打包过程对解包后的包做独立 verify 构建——任何泄漏 workspace 内部 path 依赖都会
在此失败）。档案逐字节解包到工作区外 scratch 项目的 `vendor/` 下，scratch 项目
按 path 依赖它并以 `cargo run --offline` 运行（无 registry、无网络）。探针写入
一条记录（takeover → 拨 node-a 观察失败 → 回退拨 node-b → 出口建立 → 关闭），
随后把**同一记录**查回：

- 出口：恰一条 `Egress` 段 `outbound.established` 事件，落在回退尝试
  （`AttemptId(1)`）上；
- 回退：两条 `outbound.dialed` 事件分属不同 attempt，第二条带 fallback 明细；
- 失败：主尝试上一条 `outbound.open.timeout` 事件，证据类为 `Observed`
  （四类证据绝不混淆）；
- 冻结记录过 `FlowTrace::validate()`；list 面报告 `Closed` 态与 generation。

**Linux 腿**（开发机，rustc stable）：探针 PASS
`egress=1 fallback_dials=2 failure=1 closed=true`；`cargo tree` =
`ril155-traffic-probe → rillane-traffic`，再无其他。

**Windows 腿**（fleetd host `imac`，Windows 11 Pro，原生 rustc/cargo 1.99.1
MSVC，经 scoop）：04d0d03 worktree——`cargo test -p rillane-traffic`
**29/29 绿**；同一发布形态探针重建并离线运行——PASS
`egress=1 fallback_dials=2 failure=1 closed=true`；`cargo tree` = 探针 →
`rillane-traffic`，零传递依赖。全程 PowerShell/cmd 原生通道（scoop 注记：该机
`scoop\apps\rust\current` junction 已断，版本化路径
`scoop\apps\rust\1.99.1\bin` 可用）。

## commit 04d0d03 本地门禁汇总

- `cargo build --workspace` 绿（14 核高载机器上 12m34s）；
- `cargo test -p rillane-traffic` 29/29；
- `cargo test -p rillane-core` 164 单测绿；集成契约 `query_contract` 4/4、
  `contract_trace_face` 3/3、`flow_plan_contract` 5/5、`session_contract` 11/11；
  `collector_overhead` 首跑在 load average 32（14 核、多会话并行）下失败，
  复跑 3/3 绿——计时抖动，非搬移回归；
- `cargo test -p rillane-ffi --test contract_query_face` 4/4（冻结线上契约）；
  `cargo test -p rillane-app --test app_contract` 8/8；
- `cargo fmt --check` 净；`cargo clippy -p rillane-traffic -p rillane-core
  --all-targets -- -D warnings` 净；
- 全量 `cargo test --workspace` 结果记于 todo RIL-155 行。

## 边界（如实）

- 此处「发布形态」指 `cargo package` 产物解包后离线消费——未发布 registry、
  未打 tag、未建 release（发版门控保留给用户）。
- 工作区外探针使用线上码字面量（`outbound.established` 等），因码词汇常量
  暂留 `rillane-core`；若 RIL-156（离线分析工具）需要可导入，把一个小
  code-vocabulary 面提入 `rillane-traffic` 是后手候选。
- 本库的采集是进程内记录面（`FlowCollector`）；实时事件流 / pcap 面属 RIL-156，
  不在本库。
