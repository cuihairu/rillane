# Rillane 分层架构

Rillane 在同一工作区维护可嵌入的基础库、完整代理引擎和独立应用。代理引擎负责接入、策略与转发。网关切换可以单独运行，流量分析也可以在另一台机器离线完成。

**现状**指仓库已有的接口或实现，运行范围和设备证据见[平台支持](platform-support.md)。**目标**指模块拆分、新应用或待验证的契约。实施任务与历史索引统一维护在 [todo.md](https://github.com/cuihairu/rillane/blob/main/todo.md)。

| 模块 | 职责 | 代码落点 |
|---|---|---|
| [主机网络](architecture/host-network.md) | 网卡、网关、路由、接管、归因、Socket 旁路与系统变更恢复 | 现有 `rillane-platform` 与 `core::net_mark` 的相关部分；目标 `rillane-net` |
| [策略与配置](architecture/policy-config.md) | 来源隔离、配置编译、规则、策略组、代际与决策解释 | `rillane-config`、`rillane-subscription`、`rillane-routing` |
| [代理引擎](architecture/engine.md) | 接入、通道建立、会话、协议、DNS 解析、转发和计量 | `rillane-core`、`rillane-runtime`、`rillane-protocols`、Mesh 和插件 |
| [流量分析](architecture/traffic.md) | 包、连接和请求的分析，事件、统计、查询与回放 | 现有 `rillane-core` 和运行时接线；目标 `rillane-traffic` |
| [应用控制](architecture/control.md) | 产品装配、权限、REST、CLI、MCP、桌面与移动宿主 | `rillane-app`、`rillane-ffi`、`apps/`、`platforms/` |
| [交付与验收](architecture/delivery.md) | 库与应用发布、六平台验证、性能证据和实施顺序 | Cargo 发布面、`contracts/`、平台脚本与验收证据 |

## 运行形态

| 应用 | 职责与范围 | 状态 |
|---|---|---|
| `rillaned` | 装配代理、策略、网络接管、诊断与控制面，接受 CLI、GUI 或 MCP 调用 | 已有，平台能力逐项验收 |
| `apps/gateway-switcher` | 查看和切换本机默认网关，显示实际下一跳，验证和恢复变更 | 目标，直接使用主机网络库 |
| `apps/traffic-analyzer` | 分析抓包、连接记录和实时事件，过滤、聚合、关联证据并导出 | 目标，离线入口独立运行 |

## 依赖方向

- 应用组装库。网关工具的依赖图排除代理引擎与协议栈。分析工具离线时只使用分析、文件和呈现模块，现场采集时才接入平台适配器。
- 规则引擎接收规范化输入和配置代际。宿主取证、修改路由及拨号由平台或执行侧负责。
- 引擎把流、规则、拨号和计量结果报告给分析层。外部程序可独立构造分析模型，慢消费者不得阻塞转发。
- Linux、OpenWrt、Windows、macOS、Android、iOS 共用核心契约。特权、身份与接管能力由宿主提供。构建、行为契约和真机验收分别取证。

[配置参考](config.md) · [CLI 参考](cli.md) · [功能矩阵](feature-matrix.md) · [验收证据](acceptance-evidence/README.md)
