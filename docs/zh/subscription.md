# 订阅指南（当前实现）

Clash/Mihomo 为**部分兼容**。已实现拉取、转换、缓存、刷新与来源归属。各字段保真与 provider 接线范围见[策略与配置](architecture/policy-config.md#subscription-compatibility)和[转换矩阵](subscription-support.md)。

## 输入和转换

支持 Clash YAML、分享链接列表及其 base64 表达，以及 Rillane 自有 DSL。具体类型与协议字段以 `crates/rillane-subscription` 的转换器和运行时校验为准。当前 ClashConfig 要求的结构不能被理解为已支持任意 provider-only 输入。

| 输入 | 当前映射 | 限制 |
|---|---|---|
| proxies | egress | 导入字段存在不代表对应平台/协议可运行 |
| proxy-groups | routing.groups | `fallback` 忠实转换（声明序首健康成员，RIL-012）；`relay` 两种导入模式都点名拒绝（RIL-013——无同语义配置面）；`load-balance` 按 `strategy` 子键分派（`consistent-hashing`/`round-robin`；`sticky-sessions` 以具名报告条目近似） |
| rules | routing.rules | 进程条件依赖 TUN 归因并报告降级；未声明的 RULE-SET 引用具名拒绝 |
| url-test interval | 探活秒数 | 已按秒读取（RIL-092 修复）；0 与缺省都按 300 秒处理 |

检查导入报告中的拒绝、降级与单位换算。具体支持范围见[转换矩阵](subscription-support.md)。

## 拉取、缓存与更新

拉取器支持超时、请求头、代理和条件请求；缓存提供 TTL/LRU。Subscription 已有 SHA-256 内容摘要和变更检测。摘要不是签名，也不证明来源可信。

运行时按来源更新所属对象、跳过外部同名对象，并把刷新中缺席的对象标记为 stale。缺席对象暂时保留，避免撤回导致引用悬空。刷新后可检查有效配置，发布及恢复边界见[配置来源与代际](architecture/policy-config.md)。

## 命令与接口

```bash
rillanectl subscription --help
rillanectl import-clash --help
rillanectl export-clash --help
rillanectl import-rules --help
```

`import-rules` 是 geosite/chnroutes 文本规则到配置片段的离线转换，不等于订阅 RULE-SET 运行时支持。具体参数见 [CLI](cli.md)。

| 接口 | 操作 |
|---|---|
| GET /subscriptions | 状态列表 |
| POST /subscriptions | 添加 |
| POST /subscriptions/refresh | 刷新全部 |
| POST /subscriptions/{name}/refresh | 刷新单个 |
| DELETE /subscriptions/{name} | 删除来源 |

管理鉴权见 [配置](config.md)的 `control.admin_token`；当前普通只读与敏感读/写端点的门控不同，不等于 v1 的细粒度 MCP 权限。配置文件本身没有通用 watch 或 SIGHUP 重载，修改后需要按当前支持方式生效。

订阅 URL、头、节点秘密及原始运行配置不应发送给模型；现有 diagnose 不自动满足 v1 DiagnosticView 的脱敏契约。参见 [Debug 与 MCP](architecture/control.md)。
