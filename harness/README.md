# CTX-Audit Public Harness

`harness/` 是 DSH 审计流水线的**公共框架本体**。它包含可安装的 profile/skill、launcher、通用编排脚本，但不包含任何私有路径、密钥、测试机信息或审计方法论细节。

私有用法=把个人配置/文件放到本地 overlay（例如 `~/.ctx-audit/private/`），再通过环境变量或 Pipeline 指向它们。

## 安装

```bash
# 将公共 profile/skill/settings 安装到 DSH_HOME
DSH_HOME="$HOME/.dsh" ./install.sh

# 或直接使用 launcher，首次使用会自动安装
CTX_AUDIT_MCP_CMD=ctx-audit ./bin/ctx-audit-dsh "对 ./project 做安全审计"
```

## 最小运行时（`ctxh`）

审计 agent 只需要最小组合（不含 Web 前端、Office 渲染、语音等）：

```bash
./bin/ctxh-install.sh          # 装到 ~/.ctxh，实测约 254 MB
export COMMANDCODE_API_KEY=...
./bin/ctxh "把 /path/to/target 审一遍"
```

对比：`npm i -g @deepseek-ai/dsh` 是 **1,165 MB**（含 LibreOffice 339 MB、Web 前端 25 MB、
语音/图像/实验性包），而最小组合只装 base + headless + 我们自己的四个部件：

| 组成 | 体积 |
|---|---|
| `@deepseek-ai/*`（DSH 代码，245 个包） | 30.6 MB |
| 第三方依赖 | 197.5 MB |
| ├─ 其中 `@img/sharp`（图片） | 27.9 MB |
| ├─ `node-pty`（终端） | 26.8 MB |
| ├─ `openai`+`@google/genai`+`@anthropic-ai/sdk`（pi-ai 多 provider） | 45.0 MB |
| └─ `@opentelemetry/*`（遥测） | 16.3 MB |
| 瘦 CLI（复制自全局 `dsh` 的 `lib/`，不含其 91 个依赖） | 66 KB |
| skill | 25 KB |
| `ctx-audit` 引擎二进制 | 25.6 MB |
| **合计** | **253.7 MB** |

**宿主不需要装全局 `dsh`**——`ctxh` 用 profile 内的瘦 CLI 启动。

### 人格注入（补齐 headless 的 preset 缺口）

headless 组合**不会选择 agent preset**：`dsh-headless` 创建会话时只传
`{ sessionId, meta, agentOptions }`，`agent-preset-registry.default` 那条配置根本没有读者
（读它的是 Web 应用）。结果是 preset 声明的审计人格不会被应用，模型只看得到 skill 目录，
没有理由主动加载。

启动器因此把人格作为任务的前置指令带进去：

```
<审计人格：You are the verdict layer of a CTX-Audit security audit…>
---
Task:
<任务原文>
```

- **文本来源**：`scripts/extract-persona.mjs` 从 `plugins/ctx-audit-web/presets/ctx-audit.patch.yml`
  的 `prefix: |` 块抽取并去缩进——不在第二个地方手抄，preset 改了自动跟着变
- **控制台走同一条路**：`console/server/agent.mjs` 也用这个人格，Web 与命令行行为一致
- **关闭**：`CTXH_NO_PERSONA=1`；任务里已含 `ctx-audit-auditor` 时不重复注入

实测效果：以前问“这个项目有几个 HTTP 端点”会凭常识答；现在开场先调 `skill` 加载
`ctx-audit-auditor`，再调 `mcp__ctxaudit__*` 取证，答案带 `file:line`。
### 安装脚本处理掉的四个坑（都实测踩过）

1. **先普通 `npm install` base+headless**，让 npm 自动装 peer。用 `--legacy-peer-deps`
   会跳过 peer，直到运行时 import 才报 `ERR_MODULE_NOT_FOUND`。
2. **`commandcode` provider 必须用 `--force` 单独补装**：它的 peer 写 `^0.2.0-rc.1`，
   而 semver 对 prerelease 要求同 patch，`0.2.2-rc.5` 不满足 → 普通 install 会 ERESOLVE。
3. **我们的 bundle 声明的三个插件要显式装**（`agent-preset` / `agent-preset-registry` /
   `mcp-client`），它们不是 base 的依赖。不装的话组合树能 dump，但运行时
   `3 entries did not activate`。
4. **`@local/*` bundle 必须在最后一次 npm 之后复制**——每次 npm install 都会删掉手工
   放进去的目录。

### 凭据

实测把 `.credentials.yaml` 复制到新 home **不被识别**，只有环境变量生效：

```bash
export COMMANDCODE_API_KEY=...   # 首选
```

### 边界

- 这是 **headless** 组合，没有 Web UI。要界面用仓库根下的 `console/`（独立控制台），
  它把 `ctxh` 当 Agent 启动器调用。
- 版本组合是钉死的（`0.2.2-rc.5` + provider `0.12.0`）；升级时改
  `profiles/ctxh/package.json` 里的版本号并重跑安装脚本。

## 使用

```bash
# 一轮完整审计
./bin/run-round.sh ./project

# 侦察兵 + 狙击手
./bin/run-scout.sh ./project
./bin/run-sniper.sh ./project scout-output.json

# 一次性串联
./scripts/dsh-audit-run.sh ./project R001
```

## Web 定制面（`ctx-audit-web`）

一键安装 + 启动（细节与全部用法见插件自己的 README）：

```bash
# 安装（非破坏性；FORCE=1 覆盖本仓库自带的 profile 与 web bundle）
DSH_HOME="$HOME/.dsh" bash harness/install.sh

# 安装后自检（无需浏览器）
node harness/scripts/verify-ctx-audit-web.mjs --dsh <DSH 包目录>   # patch 逐行校验
node harness/scripts/probe-ctx-audit-web.mjs                      # 组件树探针

# 启动（也可用 launcher：DSH_PROFILE=ctx-audit-web bash harness/bin/ctx-audit-dsh）
dsh --profile ctx-audit-web --port 3081 --no-open
```

完整步骤（前置条件 / 文件布局 / 面板用法 / 换项目根 / 预设 / 工具卡 / 卸载）见
`harness/plugins/ctx-audit-web/README.md` 的「快速开始：安装与使用」。

把 CTX-Audit 接进 DSH 的 Web GUI：插件注册的中心页面 + 侧边栏入口 + MCP 服务器行；页面数据来自该插件
host 半区自己的只读 JSON 端点。**不需要 fork DSH，也不需要改前端**——这是"profile（有序 bundle 列表）"
与"外挂客户端插件（`dsh.client` + `./client` 导出）"两个官方扩展点的组合。

```bash
DSH_HOME="$HOME/.dsh" ./install.sh        # 安装 profile 与 bundle（幂等；装完自动校验组合树）
CTX_AUDIT_MCP_CMD=<abs>/ctx-audit dsh --profile ctx-audit-web --port 3081 --no-open
```

细节见 [plugins/ctx-audit-web/README.md](./plugins/ctx-audit-web/README.md)，其中记录了本次实测踩到的
**静默失败陷阱**：bundle 的 patch 必须为自己插一行，否则客户端半区永远不进 boot graph 且没有任何报错。

**控制面板**（插件注册的 `main` 页面）：顶部状态胶囊（MCP 就绪 / 引擎版本 / 工具数）+ 四个 KPI；
卡片含 **MCP 配置**、**MCP 引擎（实时 stdio 握手：服务端与协议版本、29 个只读工具及描述）**、
**日志**（从工作区 `.ctx-audit/*.log` 尾部读，可选文件与行数）、**证据产物**（有界清单 + 体积 + 相对时间）、
**路线图**（随仓库提交的 `roadmap.json`）。数据全部来自插件 host 半区的只读端点。
页头还有**目标选择器**：候选由 `/targets` 自动发现（带 `.ctx-audit/` 证据或看起来是项目的目录），选中后产物 / 日志 / **项目体检**（以该目标为 cwd 实时调用 MCP `get_project_index`）都跟随它；目标路径受允许根约束（越权返回 400）。

另有 **Agent 预设**只读名册卡（走宿主自己的 remote 面 `ctx.remote.agentPresets`，显示 id / 默认 / `broken`），
并为 `mcp__ctxaudit__*` 工具各注册一张 `tool.call.toolview` 卡片（按工具名 keyed，注册失败只告警）。

**审计专用 agent 预设 `ctx-audit`**（`plugins/ctx-audit-web/presets/ctx-audit.patch.yml`）：**内置 `standard` 能力面的超集**（19 个顶层行 / 展开 32 个插件 / 启用 26 个 = jobs / goal / plan mode / workflow-PTC / 委派 / 压缩 / skill / web 全都在），差异只在 persona（审计身份 + 硬规则 + "用整台机器"的打法）、三处刻意不做（不设 `complete: true`、`ralph` 保持 disabled、不含写文件的编辑器）；随 bundle 注册并被设为部署默认（也可在 profile 层覆写 `agent-preset-registry.default`）。

**校验**（预设的行不会在启动时校验，坏预设只在会话挂载时才报）：

```bash
node harness/scripts/verify-ctx-audit-web.mjs --dsh <path to @deepseek-ai/dsh>
# 33 行 = 25 OK / 8 SKIP / 0 FAIL；把 persona 的 prefix 换成旧字段 text 会立刻 FAIL
```

## Agent Preset / 默认模式

- 公共 `harness/` **默认使用 DSH 自带极简/默认模式**，不默认加载自定义 agent preset。
- `bin/run-*.sh` 会在任务中显式要求加载 `ctx-audit-auditor` skill，因此即使没有自定义 preset，审计流程仍会加载 skill。
- 如果你需要审计专用 persona（`ctx-audit-auditor` preset），请通过私有 overlay 提供，不应放入公共框架。
- 做法见 [PRIVATE-USE.md](./PRIVATE-USE.md)。

## 审计 skill（`ctx-audit-auditor`）

`skills/ctx-audit-auditor/SKILL.md` 是 agent 的**执行手册**，v2 版按当前 26 工具面重写：

- **引擎能力边界**：两条轴（候选轴弱 / 证据轴强）、三种"引擎失明"判据、语言能力分档；
- **成本表**：每个工具的实测响应大小（20 文件 Java / 285 文件 Go / 658 文件 Spring 三档），
  与四条可操作规则（`coverage_summary` 永远第一步、`get_project_routes` 必须带过滤、
  `candidate_chains` 成本只跟 `limit` 有关、`detail=code` 是 `full` 的 1/3）；
- **四档主流程**：排面 / 定向取证 / 全链深审 / 一键 SOP；
- **判读纪律**：verdict 词表（含 `permitted_by_global_config` 是放行不是保护）、
  `coverage_caveat` 五值、载荷档位六级、三个最容易读错的字段；
- **反模式表**：六条实测有害的做法。

安装时随 `install.sh` 复制到 `$DSH_HOME/skills/ctx-audit-auditor/`；
`bin/run-*.sh` 会在任务里显式要求加载它。

## 已验证

- LongCat scout 通路：公共 `harness/` + 全新 DSH_HOME + LongCat-2.0，成功调用 MCP 工具并输出 `human_gate` JSON。
- 极简默认模式下仍会加载 `ctx-audit-auditor` skill。
- 无 LLM 自定义 Pipeline 整轮可跑通。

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

同目录其他脚本：`cve-replay.sh`（CVE 回放记分卡）、`audit-history.sh` + `history-digest.mjs`（历史窗口）、`audit-metric.sh`（修复回放基线）、`build-fast.sh`（本地快速构建，见下）。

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
