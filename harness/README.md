# CTX-Audit Public Harness

`harness/` 是 CTX-Audit 的**公共框架本体**：审计 skill、DSH 插件（控制台 + 审计预设 + MCP 行）、
launcher、跨面契约检查与通用编排脚本。它不包含任何私有路径、密钥、测试机信息或审计方法论细节。

私有用法 = 把个人配置/文件放到本地 overlay（例如 `~/.ctx-audit/private/`），再通过环境变量或 Pipeline 指向它们。

三部分如何分工：

| 部分 | 入口 | 职责 |
|---|---|---|
| 引擎 | `ctx-audit` CLI / `ctx-audit mcp`（默认 31 工具，只读 29） | 确定性事实：路由/覆盖、候选链/链档、载荷档位、证据面（模板、越权、漂移） |
| 判定层 | `ctx-audit-auditor` skill + 审计预设 `ctx-audit` 的 persona | 让 Agent 按证据流程取证、判定、输出结构化 JSON（引擎不判定） |
| 控制台 | DSH 插件 `@local/ctx-audit-web` | 侧边栏 `CTX-Audit` 中心页（内嵌构建好的 SPA）+ 只读 host 端点；控制台 API 与动作 |

## 安装

先构建引擎与控制台 SPA，再把插件装进一个已存在的 DSH profile（默认 `web`）：

```bash
cargo build --release                      # 产物 target/release/ctx-audit
cd console && npm install && npm run build  # 产物 console/dist（插件 dist 缺失时安装脚本会自动复制）
cd .. && ./harness/bin/install-dsh-plugin.sh
```

`install-dsh-plugin.sh` 会：备份并修改 profile 的 `package.json`（把 `@local/ctx-audit-web` 加进 `dsh.profile.bundles`、
依赖指向 profile 内 `node_modules`）、把插件复制进 profile、同步 skill、把预设里的 MCP 命令写成绝对路径，
最后用 `dsh --profile <name> --dump-config` 校验 `preset-ctx-audit` / `ctx-audit-mcp` / `ctx-audit-web` 三行都在组合树里，
失败自动回滚。

> 说明：`harness/install.sh` 只装 `audit` / `audit-scout` / `audit-sniper` 三个模板 profile、skill 与 `settings.yaml`；
> **不装控制台插件**。控制台插件请看 `harness/bin/install-dsh-plugin.sh`。

只跑引擎（CI / 脚本）不需要任何 agent 环境：把 `ctx-audit` 二进制放进 PATH 或设 `CTX_AUDIT_MCP_CMD` 即可。

## 使用

```bash
# 一轮完整审计（引擎流水线；产物在 <REPO>/.ctx-audit/pipeline）
CTX_AUDIT_BIN=./target/release/ctx-audit bash harness/bin/pipeline.sh ./project

# 侦察兵 + 狙击手
./bin/run-scout.sh ./project
./bin/run-sniper.sh ./project scout-output.json
```

审计 Agent 在当前 DSH 里直接用：新建会话 → 预设选择 **CTX-Audit Auditor**（`ctx-audit`，随插件注册，默认预设）→
侧栏 **CTX-Audit** 打开控制台，会话里 `mcp__ctxaudit__*` 调用渲染专用工具卡。

## 控制台（DSH 插件 `ctx-audit-web`）

细节与全部用法见 [plugins/ctx-audit-web/README.md](./plugins/ctx-audit-web/README.md)。

```bash
# 启动（已有 web profile 装好插件后）
CTX_AUDIT_MCP_CMD=<abs>/ctx-audit dsh web --no-open
# 独立起控制台服务器（不经 DSH）
cd console && CTX_AUDIT_BIN=<abs>/ctx-audit node server/index.mjs   # 默认 http://127.0.0.1:4317
```

**中心面板**（`/ctx-audit-console/`）：内嵌构建好的 Vue SPA（与独立控制台同一构建），
页头状态胶囊 + 四个 KPI；卡片含 **MCP 配置**、**MCP 引擎**（实时 stdio 握手：服务端/协议版本 + 当前工具面及描述）、
**日志**（工作区 `.ctx-audit/*.log` 尾部）、**证据产物**（有界清单）、**路线图**、**Agent 预设名册**；
页头有**目标选择器**（候选由 `/targets` 自动发现；产物 / 日志 / 项目体检跟随所选目标，越界 400）。

**项目体检**（`/ctx-audit/api/project`）：以所选目标为 cwd 真跑 MCP `coverage_summary`，
显示 扫描文件数 / 端点 / 未覆盖 / 置信 / 覆盖盲区 / 索引截断（默认工具面不注册遗留 `get_project_index`，所以不能再调它）。

**工具卡**：为当前默认面 **31 个** `mcp__ctxaudit__*` 工具各注册一张 `tool.call.toolview` 卡（按工具名 keyed，注册失败只告警）。

**审计专用 agent 预设 `ctx-audit`**（`plugins/ctx-audit-web/presets/ctx-audit.patch.yml`）：内置 `standard` 能力面的超集，
差异在 persona（审计身份 + 硬规则 + "用整台机器"的打法）与三处刻意不做（不设 `complete: true`、`ralph` 保持 disabled、
不含写文件的编辑器）；随 bundle 注册并被设为部署默认（也可在 profile 层覆写 `agent-preset-registry.default`）。
预设内的 MCP 行挂的是 `ctx-audit mcp --read-only`（29 工具，剔除 `report_finding` / `finish_analysis`）。

**校验**（预设的行在启动时不校验，坏预设只在会话挂载时报）：

```bash
node harness/scripts/verify-ctx-audit-web.mjs --dsh <path to @deepseek-ai/dsh>
# 期望：34 rows checked: 26 ok, 8 skipped, 0 failed（含 cordis 两行；把 persona 的 prefix 换成旧字段 text 会立刻 FAIL）
node harness/scripts/probe-ctx-audit-web.mjs     # 组件树探针：32 slots · 2 components · no component threw
```

## 跨面契约检查（三面耦合）

引擎 / 控制台 / 插件 / skill / 文档任何一面新增、改名或删除能力而其余没跟上时，用一条命令暴露：

```bash
# CLI/MCP 契约 + 控制台动作/设置/API + 插件工具卡/体检 + skill/preset/SKILLS/README 口径（242 项）
CTX_AUDIT_BIN=/abs/ctx-audit bash harness/bin/check-surfaces.sh

# 只跑契约部分（本机无二进制时 engine 段会显式失败）
node harness/scripts/check-surface-parity.mjs --bin /abs/ctx-audit
```

它检查：22 个 CLI 子命令、默认 MCP 面 31 / 只读 29（且只读恰好少两个写工具、遗留工具不在默认面）、
16 个控制台动作的样例参数与 argv 首 token、`audit` 动作写状态目录而非项目、设置默认对齐引擎 `MAX_FILES=20000`、
`console/server/*` 与插件 `server/*` 逐文件哈希、工具卡列表 = 完整工具面、`/project` 调 `coverage_summary`、
skill/preset/SKILLS/SKILL-CN/VERSIONING 与 README 的工具名和 29/31 口径。

## 审计 skill（`ctx-audit-auditor`）

`skills/ctx-audit-auditor/SKILL.md` 是 agent 的**执行手册**（v3，2026-12-17），按当前 **31 工具面（只读 29）**重写：

- **引擎能力边界**：两条轴（候选轴弱 / 证据轴强）、三种"引擎失明"判据、语言能力分档；
- **成本表**：每个工具的实测响应大小（20 文件 Java / 285 文件 Go / 658 文件 Spring 三档），
  与可操作规则（`coverage_summary` 永远第一步、`get_project_routes` 必须带过滤、
  `candidate_chains` 成本只跟 `limit` 有关、`detail=code` 是 `full` 的 1/3）；
- **证据面**：`template_sinks` / `authz_candidates` / `drift_signals` 是默认 MCP 工具（CLI 对应 `ui` / `authz` / `drift-signals`）；
- **四档主流程**：排面 / 定向取证 / 全链深审 / 一键 SOP；
- **判读纪律**：verdict 词表（含 `permitted_by_global_config` 是放行不是保护）、
  `coverage_caveat` 五值、载荷档位六级、三个最容易读错的字段；
- **反模式表**：六条实测有害的做法。

安装时随 `install-dsh-plugin.sh`（或 `install.sh`）复制到 `$DSH_HOME/skills/ctx-audit-auditor/`；
`bin/run-*.sh` 会在任务里显式要求加载它。

## 已验证

- 真实引擎冒烟（Spring/Thymeleaf 项目副本）：控制台 `/surfaces` 返回 `ui` 19 条（含 `th:utext` 命中的非转义插值）与 `authz` 0 条；
  `audit` 动作写入控制台状态目录，被审计项目无 `report/`。
- `harness/bin/check-surfaces.sh` 全过（契约 242 项 + 控制台单测 20/20 + 插件探针 32 slots / no throw）。
- 7-CVE 回放（`cve-replay.sh`）：log4j2 localized、fastjson/Nutch near_change、Shiro/SCF/Struts2 config_change、Spring4Shell present_both。
- LongCat scout 通路：公共 `harness/` + 全新 DSH_HOME + LongCat-2.0，成功调用 MCP 工具并输出 `human_gate` JSON。

## 公共 / 私有边界

- **公开**：本目录下所有文件。
- **私有**：本地 `harness-private/`、`~/.ctx-audit/private/`、`secrets.env`、方法论、台账。
- 私有内容通过环境变量 / Pipeline 配置 / DSH_HOME overlay 注入，不进入公开仓库。
- 详细接入方式见 [PRIVATE-USE.md](./PRIVATE-USE.md)。

## 流水线脚本（pipeline.sh）

把引擎能力串成一次可重复的审计流水线：

```bash
CTX_AUDIT_BIN=/path/to/ctx-audit bash harness/bin/pipeline.sh <REPO> \
  [--base REF --head REF] [--out DIR] [--min-tier structural] \
  [--with-history] [--skip-scan] [--skip-ui] [--skip-authz] [--no-fail-on-block]
```

- 不传 refs：coverage / chains（分层）/ ui / authz / scan；
- 传 `--base/--head`：额外跑 `gate --git` 与 `drift-signals`；`--with-history` 再跑历史窗口；
- 产物在 `--out`（默认 `.ctx-audit/pipeline`）：各阶段原始输出 + `report.json` / `report.md`；
- 退出码：`0` 完成；`2` gate 阻断；`3` 前置条件失败（如 ref 不存在）。

同目录其他脚本：`cve-replay.sh`（7-CVE 回放记分卡）、`audit-history.sh` + `history-digest.mjs`（历史窗口）、
`audit-metric.sh`（修复回放基线）、`check-surfaces.sh`（三面契约回归）、`build-fast.sh`（本地快速构建，见下）。

## 本地快速构建（build-fast.sh）

`harness/bin/build-fast.sh` 是 `cargo` 的薄包装：从仓库任意目录调用都会先切到仓库根，参数原样透传给 `cargo`；检测到系统 sqlite3 开发库时跳过 bundled SQLite 的 C 编译。

```bash
# 本地快速验证：无 LTO，产物在 target/fast/（不用于发布）
harness/bin/build-fast.sh build --profile fast

# 常规 release 构建（thin LTO）
harness/bin/build-fast.sh build --release

# 运行全部测试
harness/bin/build-fast.sh test --workspace

# 发布/最终产物（fat LTO）
harness/bin/build-fast.sh build --profile dist
```

- **检测逻辑**：`pkg-config --exists sqlite3` 成功（已安装 `pkg-config` 与系统 sqlite3 开发库，如 Debian/Ubuntu 的 `libsqlite3-dev`）时导出 `LIBSQLITE3_SYS_USE_PKG_CONFIG=1`，让 `libsqlite3-sys` 链接系统 SQLite、跳过 bundled SQLite 的 C 编译（即使 bundled feature 开启也优先走 pkg-config）；否则不设置该变量，回落 bundled 编译，保持可移植。
- **profile 分工**：`[profile.fast]` 继承 `release` 但关闭 LTO，仅用于本地验证；`--release`（thin LTO）用于日常构建与分发前的 smoke 验证；`--profile dist`（fat LTO）用于发布/最终产物。Cargo 中 `--release` 与 `--profile` 互斥，`--profile fast` 已继承 `release`，不要叠加 `--release`。
