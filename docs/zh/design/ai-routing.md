# AI/LLM 应用流量识别分流

状态：**域名面 v1 已交付（RIL-153，2026-11-17 完成）**。规则模板、`rillanectl ai on/off` 与 `POST`/`DELETE /routing/ai` 端点已在运行（`apps/rillaned/src/config_tx.rs`、`crates/rillane-config/src/ai_preset.rs`）。本页保留设计口径；已交付面与未实现的订阅转换合入面在正文内标注。

用户问题：「是不是可以对 AI 模型识别然后单独走」。答案口径：可以，但**只按域名/CDN/SNI 前缀识别，不猜流量内容**——本立项把「识别 AI 提供商流量」收敛为一组可查、可版本化的路由规则模板，命中即把该流路由到用户指定的节点/分组。

## 口径

### 识别面：域名前缀规则模板，不猜流量内容

- 覆盖常见 AI 提供商域（`openai.com` / `anthropic.com` / `claude.ai` / `gemini.google.com` / `api.kaipulse` 等）与 CDN 前缀（`domain_keyword`，如第三方承载域中的 `openai`/`anthropic` 字样）。
- **首批模板只用域名面条件**（`domain_suffix` / `domain_full` / `domain_keyword`）——现有 `MatchCondition` 匹配面即可表达，无需新引擎。
- **SNI/HTTP Host 识别依托有界嗅探（RIL-143，已交付——`off | on_demand | scope` 三态，缺省 `on_demand`）**：纯 IP 目标流仅在嗅探证据面产出域名时识别（首包时间/字节有界；不做 IP 段表猜测，不靠猜 IP 归属冒充识别）。模板首版仍只含域名面条件。
- **「openai/anthropic HTTP 头特征」为新增条件面**：现有 `MatchCondition` 没有 header 条件类型；即使将来交付，也只在 RIL-143 有界证据面内取材（不解密 HTTPS、不越认证边界、首包时间/字节有界）。排实现批次，模板首版不含。

### 走向：命中 → 用户指定 node/group

- 命中模板规则的流路由到 `target`——组名或直连节点名，与现有规则 `target` 同口径；用户自选代理组（走代理）或直连节点（走直连）。
- **不新增执行引擎**：模板落点为普通 `routing.rules` 规则面（first match wins），合入位置在泛化区域/场景规则之前（先命中先决策——AI 流量不被后面的「国内直连」类规则截走）。

### 配置面：订阅转换规则模板 + CLI 快捷命令

1. **订阅转换规则模板（已设计、未实现）**：模板为 in-tree 常量（`AI_PRESET_VERSION = 1`，域名表来源可查、版本化）——订阅导入/转换时按用户选择合入 `routing.rules` **尚未实现**（`rillane-subscription` 无 ai-preset 钩子）。当前交付面为下方配置事务模板。**模板不远程拉取**——无供应链面。
2. **CLI 快捷命令（已交付）**：`rillanectl ai on --proxy <group>` / `ai off`——经 `POST`/`DELETE /routing/ai` 生成/摘除模板规则。落点为**配置事务面**（RIL-073～077 提案/批准/回执链），不旁路配置代际；模板规则带可识别名前缀（`ai-`），`off` 按前缀寻址摘除，不碰用户手写规则。生效面仅为内存中的现行代际——apply 不回写配置文件；重启或文件驱动重载即回退为文件内规则。

### 特殊情况（如实标注）

- **流式 SSE 长连接不中断**：路由决策在建连期一次判定，既有连接不因规则/模式热更改道（SessionPin/配置代际既有口径）。模板不引入逐包重识别——无中断面。
- **websocket 面兼容**：ws 升级承载在 TCP 流内，路由面不感知应用协议；域名命中即整流（含 ws、SSE）走指定出口，无协议特判。
- **模型 API 走 UDP 的场景不存在**：主流 AI 提供商 API 均为 HTTPS/TCP。模板不涉及 UDP 面（不预留、不宣称 UDP 识别）；未来若出现 UDP 端点另行评估。

## 规则模板（YAML 样例，现有条件面表达）

```yaml
routing:
  rules:
    # RIL-153 AI/LLM 提供商识别模板（域名面首版；target 由用户指定）
    # 规则名带 ai- 前缀：CLI on/off 按前缀寻址合入/摘除。
    - name: ai-openai
      target: ai-proxy                # 用户自选：代理组名或直连节点名
      matches:
        - type: any
          conditions:
            - type: domain_suffix
              values: [openai.com, oaistatic.com, oaiusercontent.com]
            - type: domain_keyword
              values: [openai]        # CDN 前缀面（第三方承载域含 openai 字样）
    - name: ai-anthropic
      target: ai-proxy
      matches:
        - type: any
          conditions:
            - type: domain_suffix
              values: [anthropic.com, claude.ai]
            - type: domain_keyword
              values: [anthropic]
    - name: ai-gemini
      target: ai-proxy
      matches:
        - type: any
          conditions:
            - type: domain_full
              values: [gemini.google.com, aistudio.google.com]
    - name: ai-other
      target: ai-proxy
      matches:
        - type: any
          conditions:
            - type: domain_full
              values: [api.kaipulse.com]   # 示例：自有/小众端点按需补 full/suffix
```

规则内多条件为 AND，`any` 内为 OR——四条规则按 first-match-wins 依次评估，命中的 `reason` 即规则名（诊断面可读，逐提供商可分辨）。

## 实现边界（RIL-153 后现状）

- 已交付（RIL-153）：模板常量、配置事务面上的合入/摘除、`rillanectl ai on/off` + `POST`/`DELETE /routing/ai`；合入位置（用户规则之后、泛化区域规则之前）、重复 `on` 幂等、target 在提案期即校验（`ai.target.empty` / `ai.target.unknown`）。
- 已交付（RIL-143）：有界嗅探（`off | on_demand | scope`）——SNI 识别依托的证据面已在；模板本身仍只含域名面条件。
- 未实现：订阅转换合入面（`rillane-subscription` 无 ai-preset 钩子）；HTTP 头特征条件类型（`MatchCondition` 无 header 条件——若交付走同一条立项纪律：先落口径再实现）。
- 验收锚点：零规则差异即显式 no-op、`off` 只寻址 `ai-` 前缀命名空间、SSE/ws 长连接在规则热更下不断流（会话钉扎）、生效面仅限内存现行代际。
