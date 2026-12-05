# RIL-158 独立网关切换工具 —— netns 真内核验收批次（2026-12-06）

交付：`apps/gateway-switcher` —— 独立 CLI：列出默认路由候选、预览切换、经
显式 `--yes` 授权应用、验证胜者、按回执恢复切换前状态。无守护进程、无
rillane 配置、依赖树不含代理引擎：主机路由读取走 `rillane-net`（RIL-157），
对内核的全部写入走 iproute2 `ip`。回执在任何变更**之前**落盘（默认路径
`/run/gateway-switcher/receipt.json`，tmpfs），此后任意时刻崩溃都可用
`restore` 收敛。

## 验证环境

真实 Linux 内核 + 隔离网络命名空间：测试在 `sudo unshare -n` 下重执行自身，
构建双接口fabric（`gsw0` 10.77.0.2/24、`gsw1` 10.78.0.2/24、`gsw0` 上
`fd00:7700::2/64`）。内核 7.0.0-44，iproute2 带 JSON 支持（与 rillane-net
要求同族）。被测对象是真实 `gateway-switcher` CLI 二进制，定位方式与
rillane-mcp usage bridge 相同（经典 `target/debug` 路径 + cargo 1.100
`build/<pkg>/<hash>/out` 布局兜底）。

如实口径：这是命名空间里的内核契约验证——没有真路由器、没有活 DHCP
守护进程、没有 RA 源。验收条款中的「DHCP/VPN 冲突」按其实际安装形态建模：
不同接口上不同 metric 的竞争默认路由（`gsw0` metric 100 vs `gsw1`
metric 50）；守护进程重 assert 行为另以「恢复时覆盖已被重新加回的行」建模。

## 五面与测试

| 命令 | 面 |
|---|---|
| `candidates` | 双族默认路由，最优 metric 标 `*`，并列具名 ambiguous |
| `preview --to <gw> [--interface <dev>]` | apply 将写入的回执 JSON 原样 + `ip` 命令行；不变更、免 root |
| `apply --to <gw> [--interface <dev>] --yes` | 无 `--yes` 拒绝（非零退出、路由与回执零触碰）；有则：快照 → 计划 → 回执 → 加目标行 → 记录内核实际形态 → 删除仍存在的冲突行 |
| `verify --to <gw> [--probe <ip>]` | 主平面唯一最优默认指向目标，且探测目的地址经策略规则解析后仍走目标 |
| `restore --receipt <path>` | 删掉切换所加（精确记录行 → 目标清扫 → 规范形态兜底），re-assert 缺失的被删行，仅在成功后消费回执 |

15 项单测钉死纯核心（`plan.rs`、`main.rs`）：行解析（纯设备默认、multipath
首 nexthop、链路本地 `via`）、目标匹配（网关 AND 接口双要素）、计划构建
（冲突删除、目标预存在、noop）、双族规范行形态、argv 形状、回执 JSON
往返、restore 各分支、最优默认选择（并列拒绝、旁表排除）、UTC 时间戳形态。

netns 契约（`tests/netns_contract.rs`，1 测 4 场景）以真实二进制驱动真内核：

- **A —— 同接口切换**：`gsw0` 上两个网关（metric 100 vs 200）；preview 报
  `target_preexisting: true`；无 `--yes` 的 apply 被拒且路由/回执零触碰；
  带 `--yes` 后 metric-0 规范行获胜、冲突行被删、目标预存在行保留；verify
  过；restore 回到逐字节等值的切换前行集。
- **B —— DHCP/VPN 冲突、接口派生**：`gsw0`（metric 100，「DHCP」面）与
  `gsw1`（metric 50，「VPN」面）各一条默认。B1 切到 VPN 自己的网关且
  **不带 `--interface`**——出口接口由内核派生（`ip route get`）；守护进程
  管理的 metric-50 行原样保留，规范行按 metric 获胜。B2 切到一个无预存在
  行的新网关——全部默认被删、仅剩规范行，restore 逐字节还原两个面。
- **C —— 崩溃窗口**：回执已写但未变更（restore 为消费回执的 no-op）；加行
  后、删行前崩溃且目标行非预存在（清扫分支删除新增行，无论内核记成什么
  形态）；同窗口但目标行预存在（规范形态兜底精确删、预存在行不动）；删行
  全完成后崩溃（restore 按记录的 applied 行精确删 + re-assert）。四窗全部
  收敛并消费回执。
- **D —— IPv6**：`gsw0` 上两条默认（metric 1024 vs 2048）；无 metric 的
  IPv6 add 落在内核 1024 优先级；胜者行、保留的目标行、verify 与逐字节
  restore 全部对照切换前快照断言。

## 本批钉死的内核事实

- IPv4 `ip route replace default via <gw> dev <if>`（无 metric）打印为
  `default via <gw> dev <if>`——metric 0 不带 token。
- IPv6 无 metric 默认落在 **metric 1024**，且打印路由偏好：
  `default via <gw> dev <if> metric 1024 pref medium`（`plan.rs` 规范形态与
  之一致；D 的断言按前缀钉，未来 iproute2 后缀变化会红在本地测试而不是
  静默失配）。
- IPv6 默认路由不能共享 metric：已有 1024 行时再 add 1024 报
  `File exists`，而 `replace` 会静默顶掉同 metric 行。因此 apply 对加行后
  快照复查，只删仍然存在的冲突行（「already gone」路径）；被顶掉的行无论
  如何都在回执 `removed` 里，restore 会 re-assert。

## 门禁

- `cargo test -p gateway-switcher --bin gateway-switcher`：15 passed / 0 failed。
- `cargo test -p gateway-switcher --test netns_contract`：1 passed / 0 failed
  （sudo 或命名空间不可用时自跳过；上文日志来自内核 7.0.0-44 的真实运行）。
- `cargo clippy -p gateway-switcher --all-targets --all-features` 与
  `cargo +nightly clippy ... -- -D warnings`：净。
- `cargo +nightly fmt -p gateway-switcher -- --check`：净。
- 新成员加入后 `cargo build --workspace`：绿。
- 根 `Cargo.lock` 增量逐行审计：仅新增 `gateway-switcher` 包条目及对应依赖
  侧链接；无任何无关 pin 移动。

## 具名缺口

- 无活 DHCP 守护进程 / RA 源：守护进程重 assert 是建模的，不是从真实
  守护进程观测的；真实 RA 守护进程可能在 v6 切换后重新加行，restore 的
  缺席检查能处理，但未做端到端观测。
- 策略表交互仅经 `ip route get`（探测面）覆盖；切换操作本身作用于主平面，
  `verify` 有意把旁表行排除在「胜者」之外。
- IPv6 同键改写：目标行恰以 metric 1024 预存在（典型 RA 行）时，add 的
  `replace` 原地改写该行并丢掉 `proto`/`pref` 元数据（转发行为不变）。
  已在工具 README 记载；未做规避。
- 工具仅限 Linux（iproute2 + `rillane-net` 平台支持）。
