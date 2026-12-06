# I18N-DRAIN 后置批（seep 席，2026-12-05）验收证据

派单：dispatch id=144 seat=seep tag=hermes tasks/seep-sweep.md（todo 存量推进通用单）
基线：bf2f978 → head 2fda63f（三个 commit 均已 push origin/main）

## 三项交付

| 后置批 | 文件 | commit | 验证 |
|---|---|---|---|
| A scripts/*.py(4) | scripts/obfs_padding_dist.py, scripts/pool_reuse_stats.py, scripts/render_architecture_diagrams.py, scripts/render_ui_prototype_gallery.py | `d695eb7` | 见下 A |
| B sdk-acceptance(3) | apps/rillane-mcp/sdk-acceptance/{accept.cjs,README.md,EVIDENCE.md} | `1bd9ad9` | 见下 B |
| C 根配置三件 | Dockerfile, .gitignore, codecov.yml | `2fda63f` | 见下 C |

### A — scripts/*.py
- 全仓 needle 反查（`帧数|判定失败|帧长分布|直方图`）零命中 → 无契约耦合。
- `python3 -m py_compile` 4 文件全过。
- 两个 CLI 脚本 `--help` 烟测输出英文 help。
- **重生成等价性实证**：实跑两个 render 生成器产出 6 SVG + 10 图图库 +
  双语交付页后 `git status --short docs/public docs/design` **空**（逐字节无漂移）。
- `grep -cP '[一-龥]'` 两个纯脚本 = 0；两个 render 生成器中文保留并已打
  `# i18n-keep`（3 处）——中文是写入 docs/public 产物的交付文案，非源码注释。

### B — sdk-acceptance
- `node --check accept.cjs` 过。
- 失速路径烟测：`node accept.cjs` → 新英文 missing-binary 文案 + exit 2
  （本 checkout 无 server 二进制，target 已被 2026-11-30 深清；未做真跑）。
- 12 场景标签 vs EVIDENCE.md `grep -F` **12/12 全中**（证据文件与驱动自洽）。
- 契约耦合面反查：feature_matrix_contract.rs:194 / usage_bridge_contract.rs:306
  两处只 `exists()` 断言路径存在，不断言内容 → 翻译安全。
- 三文件中文扫描 = 0。

### C — Dockerfile/.gitignore/codecov.yml
- `docker build --check .` → `Check complete, no warnings found.`（BuildKit 仅 lint，不执行构建）。
- codecov.yml `yaml.safe_load` 过；三文件中文扫描 = 0；diff 全为注释行，指令行零改动。
- 顺带订正 Dockerfile 注释桩计数 11 lib + 2 bin → **12 lib + 3 bin**（与实 COPY 清单/stub 循环一致）。

## 未勾面（如实）
openwrt init.d/rillane、platforms/openwrt/rillane.yaml.example、
platforms/systemd/rillane.yaml.example、crates/rillane-platform/tests/openwkrt_ipk_contract.rs、
.github/workflows/{ci,nightly}.yml 五项属他会话在途工作树
（mtime 2026-12-04 23:03–23:15 实证），本席未动未提交。

## CI
d695eb7 run 47371597691 = completed/success；
1bd9ad9 run 47372036489、2fda63f run 47372790283 = 本记录写入时仍在跑
（todo.md 勾行推送前已等其结论，避开 nightly gate 读数窗口）。
