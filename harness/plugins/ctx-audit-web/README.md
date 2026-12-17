# CTX-Audit web surface（DSH 客户端插件）

把 CTX-Audit 接进 DSH 的 Web GUI。当前架构由三块组成：**引擎**（`ctx-audit` CLI / MCP）、
**判定层**（`ctx-audit-auditor` skill 与随本插件注册的审计预设 `ctx-audit`）、以及本插件
**控制台** `@local/ctx-audit-web`。

本插件做四件事：

1. 注册侧边栏入口 **CTX-Audit**，并在布局 `main` 插槽里挂一个中心页面，页面内嵌构建好的控制台 SPA
   （`/ctx-audit-console/`，同一份构建也供 `console/` 独立服务使用）；
2. host 半区提供只读的 `/ctx-audit/api/*` 端点（MCP 配置、引擎握手、日志、证据产物、路线图、Agent 预设名册、目标探测与项目体检）；
3. 通过 `/ctx-audit-console/api` 提供共享 console API（工作区、会话、动作、设置等）；
4. 在 bundle 的 patch 里注册审计预设 `ctx-audit`（`CTX-Audit Auditor`，部署默认）与 `ctx-audit` 的 MCP 服务器行（`ctx-audit mcp --read-only`，29 工具）。

> 没有独立的 Agent 运行时：控制台页面里不再有 Agent 运行或 LLM 路由页面，Agent 本身由 DSH 承载。

## 快速开始：安装与使用

### 0. 前置条件

- **DSH 可用**（`dsh --version`）。本插件**不修改 DSH 本体**：它只装进一个已存在的 profile，因此与你日常使用的 profile 并存、互不影响。
- **已构建 CTX-Audit 引擎二进制**：`cargo build --release`。面板的"引擎体检 / 工具清单"会真跑它；可以用 release 或 debug 版，把 `CTX_AUDIT_MCP_CMD` 指过去即可。
- **已构建控制台 SPA**：控制台是构建产物（被 git 忽略），干净 checkout 必须先构建：

  ```bash
  cd console && npm install && npm run build    # 写出 console/dist
  ```

  `install-dsh-plugin.sh` 在插件自己的 `dist/` 缺失时会自动把 `console/dist` 复制进 bundle；两者都没有时安装会以「控制台未构建」失败。也可以直接从 `console/` 以 `vite build --outDir ../harness/plugins/ctx-audit-web/dist` 构建到插件目录。
- **profiles 已存在**：安装脚本只往**已有** profile 安装。默认 profile 是 `web`（即 `dsh web` 使用的那个），可用 `DSH_PROFILE=<name>` 指定其它 profile。
- **Windows 上用 Git Bash 跑脚本**：PATH 上的 `bash` 可能是 WSL 占位程序，会报 `execvpe(/bin/bash) failed`。

### 1. 安装

```bash
# 先构建引擎与控制台 SPA（见上）
./harness/bin/install-dsh-plugin.sh                    # 装进默认 profile web
DSH_PROFILE=web ./harness/bin/install-dsh-plugin.sh    # 显式指定 profile
CTX_AUDIT_MCP_CMD=/abs/path/to/ctx-audit ./harness/bin/install-dsh-plugin.sh
```

脚本做的事（幂等，改动前会先备份 profile 的 `package.json`）：

- 把插件复制到 `$DSH_HOME/profiles/$PROFILE/node_modules/@local/ctx-audit-web`；
- 把 `@local/ctx-audit-web` 加进该 profile 的 `dsh.profile.bundles`，并在 `dependencies` 里指向 profile 内的 `node_modules`；
- 把预设里的 MCP 命令替换成引擎绝对路径（裸名 `ctx-audit` 不在 PATH 时，报错会被 `failOnStartupError` 吞掉，所以写绝对路径）；
- 把 `ctx-audit-auditor` skill 复制到 `$DSH_HOME/skills/`；
- 用 `dsh --profile <name> --dump-config` 校验 `preset-ctx-audit` / `ctx-audit-mcp` / `ctx-audit-web` 三行都进入组合树，失败时回滚 `package.json` 并删除插件副本。

> `harness/install.sh` **不安装本插件**：它只装 `audit` / `audit-scout` / `audit-sniper` 三个模板 profile、skill 与 `settings.yaml`，并在结尾提示改用 `install-dsh-plugin.sh`。

装完的布局：

```
$DSH_HOME/profiles/$PROFILE/
├── package.json                     # dsh.profile.bundles 含 @local/ctx-audit-web；dependencies 指向 node_modules
├── cordis.patch.yml                 # 空（组合树由 bundles 决定）
├── cordis.yml                       # []
└── node_modules/@local/ctx-audit-web/
    ├── package.json                 # dsh.bundle.patch（有序两项）+ dsh.client + exports["./client"] + files
    ├── index.js                     # host 半区：/ctx-audit/api/* 只读端点 + /ctx-audit-console/*（SPA + console API）
    ├── client.js                    # 浏览器半区：侧边栏 CTX-Audit + 中心页 iframe + 31 张工具卡
    ├── cordis.patch.yml             # 本包一行（必需，见下文）+ ctx-audit mcp 行
    ├── presets/ctx-audit.patch.yml  # 审计预设 + 默认预设指向
    ├── server/*.mjs                 # 共享 console API（与 console/server/* 逐文件一致）
    ├── dist/                        # 构建好的 SPA（index.html + assets）
    └── roadmap.json / locale/*.json
```

> bundle 必须落在 **profile 目录自己的 `node_modules`** 下：`@local/*` 只能从 profile 目录解析。`~/.dsh/node_modules` 或仓库根都解析不到。

### 2. 安装后自检（都不需要浏览器）

```bash
# a) patch 逐行校验：用已安装包的真实 Config schema 校验我们的每一行
node harness/scripts/verify-ctx-audit-web.mjs --dsh <DSH 包目录>
#    当前实测：34 rows checked: 26 ok, 8 skipped, 0 failed（含 cordis 两行）

# b) 组件树探针：递归调用 client 半区整棵组件树（并像 React 一样校验元素类型）
node harness/scripts/probe-ctx-audit-web.mjs
#    当前实测：slots exercised: 32 · components visited: 2 · no component threw
```

### 3. 启动

```bash
export CTX_AUDIT_MCP_CMD=/abs/path/to/ctx-audit    # 可选；安装后预设里已是绝对路径
dsh web --no-open                                  # 打开打印出的 http://127.0.0.1:<port>/?token=...
# 其它 profile 用 dsh --profile <name> --no-open
```

插件只监听 `127.0.0.1`，`/ctx-audit/api/*` 端点是只读的；控制台的动作只通过服务端白名单的 argv 调用引擎。

### 4. 使用

| 想做什么 | 怎么做 |
|---|---|
| 打开审计控制台 | 左侧栏点 **CTX-Audit**：中心页内嵌控制台 SPA（`/ctx-audit-console/`）；页内用「工作区」选择/添加项目 |
| 用审计预设 | 新建会话 → 预设选择器选 **CTX-Audit Auditor**（`ctx-audit`，默认预设）；会话里 `mcp__ctxaudit__*` 调用渲染专用工具卡 |
| 看工具调用 | 会话里调用任意当前默认面的 `mcp__ctxaudit__*` 工具，调用处渲染 CTX-Audit 卡片（徽标 + 工具名 + 完成/失败 + 行数 + 可展开） |
| 看主机面板 | 控制台里通过 /ctx-audit/api 读取 MCP 配置、引擎握手、日志、证据产物、路线图、Agent 预设名册 |
| 选目标 / 看项目体检 | 面板页头 **工作目录** 选择项目根与目标；**项目体检** 卡以所选目标为 cwd 实时调用 MCP `coverage_summary`（文件数、端点/未覆盖、置信、覆盖盲区、索引截断） |
| 证据面 | 控制台「证据面」视图：模板/前端 sink（`ui`）与越权/IDOR 线索（`authz`），以及 `pipeline.sh` 报告中的阶段摘要 |
| 刷新数据 | 页头「刷新」重拉全部端点；日志卡内可单独「重新读取」 |

独立运行（不经 DSH）：

```bash
cd console && CTX_AUDIT_BIN=/abs/path/to/ctx-audit node server/index.mjs   # 默认 http://127.0.0.1:4317
```

### 5. 卸载

```bash
rm -rf "$DSH_HOME/profiles/$PROFILE/node_modules/@local/ctx-audit-web"     # 删插件副本
# 再从 $DSH_HOME/profiles/$PROFILE/package.json 的 dsh.profile.bundles 与 dependencies 里移除 @local/ctx-audit-web
```

若 profile 是专门为本插件建的，也可以直接删整个 profile（`rm -rf "$DSH_HOME/profiles/$PROFILE"`），不动 DSH 本体。

## 文件

| 文件 | 作用 |
|---|---|
| `package.json` | bundle 与 client 两半的声明（`dsh.bundle.patch` 两项 + `dsh.client` + `exports["./client"]` + `files`） |
| `cordis.patch.yml` | 两行：指向本包的条目（必需，见下文）+ `dsh-mcp-client` 接 `ctx-audit mcp`（stdio） |
| `index.js` | host 半区：`inject: ['webServer']`；`/ctx-audit/api/*` 只读端点 + `/ctx-audit-console/*`（静态 SPA 与 `/ctx-audit-console/api`） |
| `client.js` | 浏览器半区：`main` 页面（iframe 到 `/ctx-audit-console/`）+ `sidebar.panellist` 入口 + `tool.call.toolview` 工具卡，纯 ESM、零构建 |
| `presets/ctx-audit.patch.yml` | 审计预设 `ctx-audit`（`CTX-Audit Auditor`）+ 部署默认预设 |
| `server/{api,sessions,actions,settings}.mjs` | 共享 console API；与 `console/server/*` 逐文件一致（跨面契约检查会校验哈希） |
| `dist/` | 构建产物（git 忽略）；由 `console npm run build` 或安装脚本从 `console/dist` 复制 |
| `locale/{en,zh}.json` | 插件管理页/设置里显示的标题与描述（不激活插件即可读） |

## 数据端点

### `/ctx-audit/api/*`（面板数据层）

前缀 `/ctx-audit/api` 由本插件独占；全部 **GET/HEAD**，其它方法 405，未知子路径 404。

| 端点 | 内容 |
|---|---|
| `/status` | MCP 行回显（serverName / transport / command / **二进制是否存在** / 工具名前缀）、工作区、目标、证据目录、**有界（≤30 项）的 `.ctx-audit/` 清单 + 计数**、可用 `.log` 文件列表 |
| `/engine` | **真实 MCP 握手**（stdio：`initialize` → `initialized` → `tools/list`）：服务端名与版本、协议版本、当前默认工具面的**工具清单与描述**（只读会话为 29 个；完整面为 31 个）。带 6s 超时、5 分钟缓存；`?refresh=1` 强制重探 |
| `/logs?file=<name>&lines=N` | 指定 `.log` 的**末尾 N 行**（≤500 行、只读文件尾 ≤256KB）；`file` 只能是枚举出来的名字，构造值拿不到目录外的文件 |
| `/roadmap` | **实时推导 + 可编辑计划**：`derived` 每请求从本仓记录重算（缺陷登记已修/待修、台账在跑项、CHANGELOG 未发布条数），`items` 来自计划文档（优先 `<workspace>/harness-private/roadmap.json`，回退 bundle 副本），并附 `source`/`ageDays` |
| `/targets?root=` | **探测一个项目根**：`root` 为任意已存在的目录（默认 = 工作目录的父目录）。返回 `root`/`parent`/`defaults.root`、`targets`（有 `.ctx-audit/` 证据或像项目的目录，带文件数/体积/日志/最近时间）与 `children`（**直接子目录**，供逐级进入） |
| `/project?root=&target=` | **真实引擎体检**：以目标为 cwd spawn `ctx-audit mcp` 并调用 **`coverage_summary`**（文件数、端点/未覆盖、覆盖置信、覆盖盲区 `blindness`、索引截断；默认工具面不注册遗留 `get_project_index`，所以不再调用它） |
| `/presets` | **Agent 预设名册**：host 侧用可选的 `ctx.get('agentPresets')` 读取（两个方法都是 `Promise`，已 await），返回 `{available, presets:[{id,name,description,isDefault,broken}]}` |

只读、有界、**除日志尾读外不返回任何文件内容**；Web server 默认只绑回环（启动器拒绝 `--host 0.0.0.0`）。
`commandFound` 为 `null` 表示命令是裸名（经 PATH 解析，此处无法判定），面板据此显示"经 PATH 解析"而不是猜。
日志与产物清单都是**运行时从工作区读取**，不会写进仓库。

### `/ctx-audit-console/*`（控制台 SPA 与 console API）

- `GET /ctx-audit-console/`：返回构建好的 SPA（`dist/index.html`）；`/ctx-audit-console/<asset>` 返回静态资源；hash 路由下任意深链回落到 `index.html`。
- `/ctx-audit-console/api/*`：与 `console/server/api.mjs` 相同的共享 API（工作区、会话、动作、设置、证据面、报告），独立服务时挂载在 `/api/*`。前端按页面所在前缀自动选择 `API_BASE`。
- 控制台 API 的能力：`/health`、`/workspaces`（增删查）、`/fs/dirs`、`/settings`、每个工作区的 `overview` / `worklist` / `chains` / `chain` / `surfaces` / `gate` / `actions` / `action/<id>` / `audit-run` / `sessions` / `evidence` / `ledger`。
- 控制台动作（16 个）：`audit` / `chains` / `chain-dossier` / `explain-route` / `payload` / `baseline` / `probe-reach` / `probe-slice` / `analyze` / `ui` / `authz` / `drift-signals` / `diff-routes` / `gate` / `scan` / `report`；参数按形状校验，非法值 400，命令以 argv 直接 spawn（无 shell）。

## 工具卡与 `/project` 体检

- **工具卡**：`client.js` 的 `MCP_TOOL_NAMES` 与引擎当前默认 MCP 工具面一致（**31 个** = 28 个高阶 + `read_file` / `list_files` / `finish_analysis`），为每个 `mcp__ctxaudit__<name>` 各注册一张 `tool.call.toolview` 卡；只读会话实际可见 29 个。跨面契约检查 `harness/scripts/check-surface-parity.mjs` 会在工具卡列表与 `ctx-audit mcp` 不一致时失败；旧 13 个遗留工具名（`get_project_index` 等）不在默认面，已不再注册卡片。
- **`/project` 项目体检**：改为调用默认工具面的第一个审计工具 `coverage_summary`（遗留 `get_project_index` 不在默认面），返回 `files_indexed`、`coverage.method_routes` / `uncovered` / `confidence` / `index_truncated_at_limit` 与 `blindness` 数组；卡片显示 扫描文件 / 端点·未覆盖 / 覆盖置信 / 覆盖盲区 / 索引截断。

## Agent 预设 `ctx-audit`（随本 bundle 一起发布）

`presets/ctx-audit.patch.yml` 是本 bundle 的**第二个 patch 层**（见 `package.json` 的 `dsh.bundle.patch` 数组），做两件事：

1. **把预设 `ctx-audit` 注册进名单**：一行 `@deepseek-ai/dsh-agent-preset`（`config.id / name / description / order / plugins`）；
2. **把它设为部署默认**：覆写 `agent-preset-registry` 的 `default`（该行由 `dsh-web-app` 插入，本层在其之后应用，因此生效）。

> 预设不再是目录：`$DSH_HOME/.agent-presets/<id>/{preset.yml,agent.cordis.yml}` 这条路在 0.2.0-rc.2 已**无人读取**；
> `settings.yaml` 里的默认值键名也不是 `agent-presets: default:`，而是**设置命名空间 = profile 条目 id**：
> `agent-preset-registry: { selectedDefault: ctx-audit }`（只导入一次，随后文件被改名为 `settings.yaml.imported`）。

**设计原则：本预设是内置 `standard` 能力面的超集，不是它的子集。** 审计恰好是最需要"整台机器"的负载——
广度（对大量候选做便宜的分头取证）、深度（对幸存者做链式深审）、长时无人值守、以及不能靠"一次一个工具调用"完成的
批处理。

**预设内容**（33 个能力行，含 persona、工具、工作区约定、计划/压缩/委派与 MCP 行）：

| 部分 | 行 | 对审计的作用 |
|---|---|---|
| 身份 | `persona`（`prefix` 必需字段 + `suffix`） | 审计身份 + 硬规则；并明确"用整台机器"的打法（MCP 取证、jobs 跑长任务、plan mode 先定审计形状、delegation/workflow 做广度、goal 跨轮次、compaction 控上下文） |
| 工作区约定 | `agent-instructions` | 先读目标仓库自己的 AGENTS.md/CLAUDE.md 再判定 |
| 执行面 | `tool-pwsh`｜`tool-bash`（平台互斥）、`tool-fs`、`tool-fs-search`、**`tool-jobs`** | 跑引擎/模糊测试/目标自带测试；长扫描放后台不占住对话 |
| 方法论 | `skill-filesystem` + `tool-skill` | **必需**：Web 面禁用了宿主那两行，不挂就没有 `skill` 工具，而 persona 第一条动作就是加载 skill |
| 长时无人值守 | **`command-goal` + `tool-goal`** | 目标持久化并驱动多轮审计，跨轮次不中断 |
| 先想后做 | **`planning` 组（`isolate.planMode`）→ `plan-mode`** | 先定目标/阶段/验收口径，再执行 |
| 上下文预算 | **`compaction` 组 → `compaction-basic`/`command-compact`/`tool-result-pruner`** | 审计读的原始输出远多于它推理的量；这层决定长审计是否可负担 |
| 广度与深度 | **`delegation` 组**：`tool-subagent-control`、`list-agents`、`tool-subagent`（**`modelSelectionSettings: true`**）、`tool-subagent-fork`、`workflow-ptc`、`tool-workflow`、`tool-ralph`(disabled)、`tool-subagent-codex/claude-code`(disabled) | **便宜模型并行做逐候选取证，本上下文负责判定**；workflow + PTC runtime 是批处理路径（脚本化 fan-out，而不是每条候选一次工具调用） |
| 人机闸门与交付 | `tool-ask-user`、`tool-todo`、`tool-web`、`present` | 外网查公告/修复历史（可达性判定必需）；`present` 出报告 |
| 引擎工具面 | **`ctx-audit-mcp`**（`dsh-mcp-client`） | 以 `ctx-audit mcp --read-only` 挂载：只读 **29 个**工具（完整 31 个剔除写工具 `report_finding` / `finish_analysis`），与 CLI 命名的 `ctx-audit` 子命令对应 |
| 刻意禁用 | `tool-plugin-manager`(disabled) | 预设行对插件管理本就只读，且审计员不该在运行中改自己的组成 |

**三处刻意的不做（都有理由，不是遗漏）**

1. **不设 `complete: true`**：那会把 persona 变成**唯一**提示词段，"no tool guidance … can append"，工具指引全被丢掉；对必须驱动整面工具的 agent 是错的取舍。方法论交给 `ctx-audit-auditor` skill。
2. **`tool-ralph` 保持 disabled**：它以"worker 自报"作为完成判据而非独立核验，且这种规模的无人值守迭代正是本项目此前 token 预算失控的形态；要开就按部署显式开。
3. **不含 str-replace 编辑器**（standard 也没有）：审计纪律要求对目标项目只读，**能力干脆不授予**，而不是授予后用提示词禁止。同理 `tool-subagent-codex/claude-code` 保持 `disabled`（其 provider 不在本部署里），保留行是为了让工具目录形状与内置预设一致。

**模型不在预设里选**：`dsh-agent-default-model` 属部署层（宿主行），留在 profile patch；预设能给的是**给子代理挑模型**的能力（`modelSelectionSettings`）。

**预设行对插件管理只读**：落地后要改组成，只能重新发 bundle patch。

## 校验（`harness/scripts/verify-ctx-audit-web.mjs`）

另有**组件树探针**（无第三方依赖，React 以最小桩替代）：

```bash
node harness/scripts/probe-ctx-audit-web.mjs            # 默认探测本插件的 client.js
node harness/scripts/probe-ctx-audit-web.mjs --client <path>
```

它递归调用整棵组件树（空 props 的 loading 分支 + 已就绪数据分支），并且**桩会校验元素类型**：
`h('某个中文字符串')` 这类"标签名非法"错误在真实 React 里是 `InvalidCharacterError`，桩同样会抛。
退出码 1 = 有组件抛错并逐条打印。当前实测：**32 slots exercised · 2 components visited · no component threw**。
为什么必须有它：插槽的 error boundary 在**面板之上**，面板内部任何一处抛错都会让整页空白、且没有定位信息——探针把这类错误变成命令行里的一行。

预设的行**在启动时不校验**：坏预设照样能起来，只会在**会话挂载**时报 `agent preset <id>: <原因>`（并标 `broken`、从选择器里消失）。所以"启动无报错"**不能**当判活依据（我们做过反向对照证实：把 persona 的 `prefix` 换成 `text`，启动日志依然干净）。

正确做法是用**运行时同一套 schema** 逐个校验本 bundle 的所有行：

```bash
node harness/scripts/verify-ctx-audit-web.mjs --dsh <path to @deepseek-ai/dsh>
# 或 DSH_PACKAGE_DIR=<path> node harness/scripts/verify-ctx-audit-web.mjs
```

它会：解析两个 patch 文件的每一行（含 `@deepseek-ai/dsh-agent-preset` 声明**内部**的嵌套行、`cordis:group` 递归）→ 载入目标包的真实 `Config` schema → 用该行的 `config` 调一次；`!!js` 与子路径导出如实标 `SKIP`，失败行打 `FAIL` 并以退出码 1 结束。

当前实测：**34 rows checked: 26 ok, 8 skipped, 0 failed**（含 `cordis.patch.yml` 两行）；把 `prefix` 改成 `text` 后立刻 `FAIL ./presets/ctx-audit.patch.yml#preset-ctx-audit/plugins[0]  $.prefix missing required value`。

## 目标选择：项目根 + 目标

起初面板所有路径都相对**进程工作目录**（也就是引擎自己那个仓库），对"审计别的项目"完全无用。现在是两级作用域：

- **项目根（右上角「工作目录」控件）**：显示当前目录名（悬停见完整路径），**点击弹出选择面板**。根可换成**任意已存在目录**（如 `D:\` 或 `C:\Users\me`）→「切换根」；也可用「上一级」沿父目录回溯，或点「子目录」列表里的任意一项**逐级进入**；「默认根」回到配置的扫描根。点背景或按 Esc 关闭。
- **目标**：弹层里点候选（● 有证据 / ○ 无证据 + 文件数·体积·日志·最近时间，当前项高亮），或输入绝对路径「只看它」；「回到根」清掉目标。目标必须在**当前根之内**（根本身也是合法目标），或等于引擎的工作目录——面板始终能回头看引擎自己的仓库，但不会变成任意目录列举器。
- **跟随目标**：`/status`、`/logs`、`/project` 都接受 `?root=` 与 `?target=<绝对路径>`，产物与日志都读该目标的 `.ctx-audit/`。
- **项目体检卡（实时 MCP）**：`/project` 以**该目标的目录为 cwd** 真的 spawn `ctx-audit mcp` 并调用 `coverage_summary`（文件数、端点/未覆盖、覆盖置信、覆盖盲区、索引截断）。
- **边界判定用 `path.relative`，不要用字符串前缀**：根以分隔符结尾时（`D:\`）`根 + 分隔符` 会变成双分隔符，前缀比较会把合法目标误判为"越界"。根不存在 / 非目录 / 目标是根的祖先或跨盘 → **400**。
- 该端点仅监听 `127.0.0.1`、只读、**不返回任何 CORS 头**（其他来源的网页读不到响应内容）。

## 主题一致性（与宿主同一套表面）

- 此前样式引用的 `--dsw-alias-bg-primary` / `bg-secondary` / `bg-tertiary` / `border-secondary` / `font-size-body` / `state-danger` / `font-family-mono` **在宿主里并不存在**（从 `dsh-web-frontend` 的 CSS 逐个查证：0 命中），于是每一处都落到硬编 fallback 色，表现为**背景不统一**。现全部改用真实 token：`--dsw-alias-bg-base` / `bg-layer-1..3`、`--dsw-alias-border-l1..l3`、`--dsw-alias-label-{primary,secondary,tertiary,error}`、`--dsw-alias-state-{success,error,warn}-primary`、`--dsw-alias-interactive-bg-hover`、`--dsw-alias-scrollbar-bg-l2`、`--dsw-radius-{xs,sm,lg}`、`--dsw-font-markdown-code-font-family`。
- 去掉了 sticky 头部及其背景（那是滚动时压出的一道色带）；卡片与统计块统一使用宿主同一层表面色。

## 路线图（实时 + 可编辑）

上半部分是**实时推导**：每次刷新都从本仓的私有记录重算（缺陷登记已修/待修、台账在跑项、CHANGELOG 未发布条数）。下半部分是**计划文档**，并显示来源与"几天前更新"。编辑计划文件（默认 `harness-private/roadmap.json`，可用配置 `roadmapPath` 指定）即更新下半部分——不再是冻在 bundle 里的静态快照。

## 两种挂载（机制）

- 控制台 SPA 挂载在本插件拥有的前缀 `/ctx-audit-console/` 下；独立 `console/` 服务把它挂在根路径 `/`。同一份 `dist`，前端按 `window.location.pathname` 自动选择 API 前缀（`/ctx-audit-console/api` 或 `/api`）。
- 插件中心页 `main` slot 里渲染一个 `<iframe src="/ctx-audit-console/">`，而不是把视图搬进 slot 组件——这样 DSH 内嵌与独立服务共用同一份实现；DOM/主题隔离在 iframe 内，跨域资源仍受同一 host 约束。
- `/ctx-audit/api/*` 是页头卡片（MCP 状态 / 引擎握手 / 日志 / 产物 / 路线图 / 预设名册 / 目标与体检）的数据层；控制台页内的业务数据走 `/ctx-audit-console/api`。

## ⚠️ 必须记住的一条（实测踩到）

bundle 的 `cordis.patch.yml` **必须为自己的包插一行**：

```yaml
- insert:
    - id: ctx-audit-web
      name: '@local/ctx-audit-web'
```

`dsh-client-modules` 是**扫描"已启用的 Loader 条目"**里的 `dsh.client` 来组成浏览器 boot graph 的——
`package.json` 里写了 `dsh.client` 但**没有对应行**时，客户端半区**永远不会被提供**：页面不出现，
**且日志里没有任何报错**。官方模板隐式包含这一行，很容易漏。

`cordis.patch.yml` 同时挂 `ctx-audit-mcp`（`dsh-mcp-client`，stdio，`args: ['mcp']`）。预设内的同 id 行以 `args: ['mcp', '--read-only']` 挂载只读面；两者不要同时在同一会话里冲突（预设行是会话级 MCP 绑定，profile 行服务于面板自检）。

## 已验证 / 未验证（实测口径）

| 项 | 结果 |
|---|---|
| patch 逐行 schema 校验（本机 Windows 2026-12） | **34 rows checked: 26 ok, 8 skipped, 0 failed**（含 `cordis.patch.yml` 两行；`!!js` 与子路径导出标 SKIP） |
| 组件树探针 | **32 slots exercised · 2 components · no component threw**（`node harness/scripts/probe-ctx-audit-web.mjs`，exit 0） |
| 语法/清单 | `node --check client.js` / `index.js` 通过；`package.json` 与 `locale/*.json` 合法 UTF-8 JSON（无 BOM） |
| `/project` 项目体检 | host 代码已改为 MCP `coverage_summary`（`name: 'coverage_summary'`）；跨面契约检查校验无遗留 `get_project_index` 调用。真实 MCP 端到端体检的旧数据（`get_project_index` 时代）不再作为当前口径 |
| 工具卡接线 | bundle 内含 `tool.call.toolview` × **31**（当前完整 MCP 面）与对应样式；跨面契约检查校验 `MCP_TOOL_NAMES` = 引擎默认工具面。**实际渲染仍需会话内目视确认** |
| 浏览器冒烟 | `console/scripts/browser-smoke.mjs`（无头 Chrome，CDP）随仓库提供；未记录新的通过数。旧版"11/11、独立与内嵌两入口"数据已作废 |
| 数据端点 | 旧的少量工具 / 61 文件等快照来自 `get_project_index` 时代，已不作当前口径；端点契约与边界（`/logs` 只接受枚举名、`file=../../package.json` → `unknown_log_file`、只读文件尾 ≤256KB、未知子路径 404、POST 405）仍由代码与跨面检查覆盖 |
| 预设名册（机器可验证） | `GET /ctx-audit/api/presets` 读 host 的 `agentPresets` 注册表；预设 `ctx-audit` 随 bundle 注册并被设为部署默认（`broken` 空表示挂载未失败） |
| 卡片健壮性 | 每张卡各自包 `CardBoundary`；已用真实崩溃（`cannot get property "remote" without inject`）反证过"单卡崩溃不再带走整页" |
| 主题一致性 | bundle 内**虚构 token 0 处**；`bg-layer-1`/`border-l2`/`label-tertiary`/`interactive-bg-hover`/`radius-sm` 等真 token 均有命中 |
| 换项目根 / 根的边界 | 由代码与 `/targets` 的 `path.relative` 判定覆盖：不存在的根、非目录、目标越界或跨盘 → 400（旧实测数字不再作为当前口径） |
| `/roadmap` 实时性 | `derived` 每次请求从本仓记录重算；`items` 来自计划文档并带 `ageDays`（当前部署的计数随文档变化，不固定为旧值） |

## 已知边界与下一步

- **工具卡渲染效果待会话内目视确认**：`tool.call.toolview` 插槽在 `dsh-client-ui-tool` 的 `SlotMap` 里声明为 **keyed / key = 工具名 / scope = session**，owner props 是 `{phase: 'preparing'|'start'|'result', block}`；settled 阶段的 `block` 就是 `ToolResultNode`（`content: ContentBlock[]`、`isError`、`error`、`call.argsRaw`）。本插件为 `mcp__ctxaudit__<工具名>` 各注册一个 key，渲染"CTX-Audit 徽标 + 工具短名 + 完成/失败 + 行数 + 可展开结果"的卡片。注册包在 `try/catch` 内、失败只 `console.warn`：宿主自己的工具卡片不会被带崩（未知 key 本来就不渲染）。
- **"Agent 预设"只读名册卡（走我们自己的 `/presets` 端点，不碰 `ctx.remote`）**：客户端内核**拒绝把未在 `inject` 里声明的服务交给插件，且属性访问本身就抛**（`cannot get property "remote" without inject`）——"防御性守卫"在 Cordis 作用域代理下不成立，第一版因此把**整个面板打成空白**。故改为：host 侧用**可选**的 `ctx.get('agentPresets')` 读注册表（`remoteExportList()`/`list()` 都是 async，必须 await），客户端走与其它卡片同一条 HTTP 路径。
- **逐卡 error boundary（`CardBoundary`）**：插槽的边界在**面板之上**，单卡渲染异常会带走整页（上面那次空白就是这样来的）。现在每张卡各自包裹，单卡失败只显示"（渲染失败）+ 原因"，其余照常。
- 页面数据目前**不经会话**：`main` 的非 `conversation` 键没有 Session binding。要更深的引擎证据联动，应走 host 投影（`wire.view`）或经 `dsh-api-remotes`，属独立一步。
- 可见文案暂未走 Client locale 服务；主题 token 用 `var(--dsw-alias-*, <fallback>)` 写法。
- 插槽注册只能用**已挂载组合声明过的键**；发明全新插槽键需要由 owner 包声明（那是唯一需要 fork 的场景）。
- `dsh.client.external` 目前为空：本插件没有非基线运行时依赖。

## 卸载

```bash
# 推荐：删插件副本并从 profile 的 package.json 里移除 bundles/dependencies 条目
rm -rf "$DSH_HOME/profiles/$PROFILE/node_modules/@local/ctx-audit-web"
# 若 profile 是专为本插件创建的，可直接删除整个 profile：
rm -rf "$DSH_HOME/profiles/$PROFILE"
```
