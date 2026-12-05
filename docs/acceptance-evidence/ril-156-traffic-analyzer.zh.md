# RIL-156 独立流量分析工具 —— 离线验收批次（2026-12-06）

交付：`apps/traffic-analyzer` —— 独立 CLI：对已保存的 rillane 流量来源做
列表、详情、聚合与导出。来源覆盖三类：REST/FFI 响应 dump（单文档、JSON
数组、JSONL）、pcap/pcapng 抓包、stdin 上的实时 JSONL 事件流。无守护进程、
无 rillane 配置、无代理引擎：契约合法的迹线只经 `rillane-traffic`
（RIL-155）的 replay 面解码，其余一切变为具名 finding，而非静默猜测。

验收口径映射——「各种来源的字段缺口、丢失和截断均可辨认」：

| 缺陷类别 | 在哪里被指名 |
|---|---|
| 字段缺口 | 冻结 wire 形状承诺的字段缺失（list item、trace、event）；Attempt 阶段事件无 attempt id；未知链路类型；非 IP/非 TCP-UDP 包；absence 信封缺 collector 计数器 |
| 丢失 | list 页短于 `total_matching`（「N flows are in other pages」）；collector 丢弃计数器；迹线 seq 跳号与非零起始 seq；dump 中未闭合迹线；pcapng ISB drop/received 计数器；events 页 `from_seq` 错位 |
| 截断 | serde EOF 带行列号；JSONL 末行被切断；pretty 文档中途截断；pcap record 头/包字节被切；snaplen 短包（`captured < original`，全捕面计数）；pcapng 块被切；stdin 流末行无换行 |
| 不支持 | 陌生 schema 大版本（停止分析）；非法 pcapng 块长；既非抓包也非 UTF-8 的文件；不匹配任何已知形状的 JSON 行 |

## 六个面

`list`（每记录一行）、`show --flow`（单 flow 全详情）、`aggregate`
（stage/evidence/reason code/origin 计数）、`export --format csv`（仅结构
字段）、`export --format redacted-json`（库别名导出，仅受信 reason code
透传）、`live`（stdin JSONL 流 + EOF 聚合）。每个面都以 `findings:` 头
行开头；`--fail-on-findings`（全局）把 finding 变为退出码 3，供管道使用。

导出安全：契约合法迹线走 `rillane_traffic::trace_json::redacted_trace_json`；
未通过契约校验的记录被具名并**跳过——绝不裸导出**，因其内容未经任何校验。

## 验证

两层，均落在交付的二进制与库上：

1. **单元测试 40 绿**（`cargo test -p traffic-analyzer --bin
   traffic-analyzer`）：全部 ingest 路径（rest 分发、pcap 头/记录游走、
   pcapng 块游走含端序与 `if_tsresol`）、L2 剥离器（null、Ethernet + 双层
   VLAN、raw、SLL、SLL2）、Hinnant UTC 格式化对已知时刻（纪元、2026-12-06、
   闰日）、全部渲染面（findings 头计数、分组诊断、干净运行的 "(none)"、
   CSV 转义）。
2. **契约测试 16 绿**（`cargo test -p traffic-analyzer --test
   analyzer_contract`）：驱动真实二进制端到端，fixture 全部手工构建——
   list 页缺口、截断 JSONL（含 `--fail-on-findings` 退出码 3）、pretty 文
   档截断（指名行号）、schema 大版本拒绝、absence 信封（同时含丢弃计数器
   与缺失计数器）、stats 溢出、events 页 seq 跳号、pcap snaplen 短包 +
   文件在 record 头中断 + 未知链路类型、pcapng ISB 丢弃 + 收到-vs-存储差
   + 尾部截断块、多源混合单次调用、`show` 命中与未命中、redacted 导出
   （flow id 与 generation 必须不出现、受信 code 透传、partial 具名跳过）、
   CSV 每记录一行、live stdin 末行截断。

本树门禁：`cargo +nightly fmt` 干净；`cargo clippy -p traffic-analyzer
--all-targets --all-features -- -D warnings` 在 stable 与 nightly 均干净；
`cargo build --workspace` 退出 0；`cargo test --workspace` 退出 0，
146 套件 **2238 通过 0 失败**（日志：`/tmp/ril156-workspace-test.log`）。

如实口径：这是对合成 fixture 与 `control_plane/observe.rs` 冻结 wire 形状
（RIL-045/RIL-155 谱系）的离线验收。未回放真实采集语料，输入也不是活
守护进程产出；live 面经管道 stdin 演练；现场抓包按条目自身条款仍是本工具
之外的平台权限问题。
