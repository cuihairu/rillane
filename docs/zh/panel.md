# Web 面板

守护进程二进制内嵌两个 Clash 兼容 Web 面板：**metacubexd**（默认）与 **yacd**。
[控制面](zh/architecture/control.md)开启后，两者都挂在同一端口的 `GET /ui` 下——
无需单独下载、无 `external-ui` 目录、不依赖 CDN。

## 快速开始

1. 开启控制面启动守护进程（见[配置参考](zh/config.md)——`control.listen`，
   默认 `127.0.0.1:9090`）。
2. 浏览器打开 `http://127.0.0.1:9090/ui`，落在 metacubexd。
3. 在面板的后端/API 设置里把地址指到控制面（从守护进程自身托管时即同源：
   `http://127.0.0.1:9090`）。面板数据由 Clash 兼容只读端点（`/proxies`、
   `/connections`、`/traffic`、`/logs`）驱动；其余 rillane 面（`/flows`、
   `/metrics`、`/trace/*` 等）照常作为纯 HTTP API 提供。

## 路径表

| 路径 | 行为 |
| --- | --- |
| `/ui` | 302 → `/ui/metacubexd/`（默认模式） |
| `/ui/metacubexd/` | metacubexd dist（index + 全部资源） |
| `/ui/yacd/` | yacd dist（index + 全部资源） |
| `/ui/metacubexd`、`/ui/yacd` | 302 到带斜杠形态（资源是相对 URL） |
| 模式内无扩展名深链 | 回退到该模式的 `index.html`（SPA history 路由） |
| 未知模式（`/ui/other/…`） | 404 |
| 带扩展名的缺失资源 | 404 |

面板资源是只读静态文件，**不属于**敏感读面：无论是否配置 `admin_token` 都会
照常服务——面板渲染的数据仍走各端点自身规则（配置了 token 时，变更面与敏感读
需要 token；面板自带 token 输入框）。

## 部署形态：选择内嵌

Clash 类守护进程托管面板有两种形态，rillane 选择内嵌：

- **内嵌（rillane 采用）**——两份 dist 从上游 `gh-pages` 分支逐字节 vendored，
  编译期打进二进制（`apps/rillaned/ui-assets/`，出处与钉定 commit 见其 README）。
  部署 =「跑起守护进程，打开 `/ui`」：零下载、零预置，且运行期从不读用户提供的
  路径（无目录穿越面）。代价是二进制体积（约 11 MB 资源，未压缩）。
- **静态目录托管（未实现）**——即 mihomo `external-ui` 模式：守护进程服务用户
  配置的任意目录。二进制更小、用户可自由换面板版本，代价是必须先下载 dist、
  多一个配置面（`external-ui` 等价物）和一条文件系统读取路径。若未来确有需要，
  正确做法是增量式（`control.ui_dir` 覆盖内嵌树），而非替换。

vendored dist 不可手改：用 `apps/rillaned/ui-assets/README.md` 里的钉定 fetch
命令整树刷新；测试把服务字节钉死在内嵌常量上。

体积复核（2026-12-06，RIL-045）：双面板内嵌的 x86_64 ipk——small 档（无
WASM/JIT）35.0 MiB 对 full 档 38.8 MiB；≈3.8 MiB 差值是 wasmtime 面，不是
面板。对照无面板的 2026-12-05 full 构建（约 32 MB），vendored dist 加树面
增长合计 ≈6.8 MB（压缩后）——面板对双档无条件内嵌。

## 版本与许可

- metacubexd —— `gh-pages` @ `6bdc7e7` —— MIT。
- yacd（Yacd-meta fork，`MetaCubeX/yacd`）—— `gh-pages` @ `b25bb07` —— MIT
  （上游 `haishanh/yacd`；该 fork 未随附许可文件，按上游 MIT 文本治理并随 dist
  一同 vendored）。

两份许可文本都在 vendored 树内（`apps/rillaned/ui-assets/*/LICENSE`）。
