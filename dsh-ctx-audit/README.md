# @local/dsh-ctx-audit

CTX-Audit 的 **DSH 深度适配插件**（独立包，版本 `0.2.1`，兼容 DSH `0.3.0-rc.4`，Node ≥22）。它不再是 MCP 行的包装层，而是宿主插件：自己发现、启动并持有本机 `ctx-audit` 引擎进程，把其工具原生注册到 DSH，按**对话**约束审计目录，并通过 DSH 原生插槽提供界面。

## 能力清单

| 层 | 提供的能力 |
|---|---|
| 宿主入口 `lib/index.js` | `name='ctx-audit'`、`inject=['tools']`、`Config`（schemastery）、`apply(ctx, config)`；引擎发现 / autoStart / 握手 / 发布 / `/ctx-audit` 命令 / 随包 skill / system-prompt section / 写策略挂钩 / owner-only HTTP API / 可重入清理 |
| 引擎 `lib/engine.js` | 发现优先级 `enginePath → CTX_AUDIT_MCP_CMD → CTX_AUDIT_BIN → <workspace>/target/{release,fast,debug}/ctx-audit(.exe) → PATH`；`MCPEngineSession` 以 stdio NDJSON 发 `initialize`、`notifications/initialized`、`tools/list`、`tools/call`；AbortSignal/超时；按二进制+参数+cwd 缓存且有上限的 `EnginePool` |
| 工具桥 `lib/tool-bridge.js` | `tools/list` 的 JSON Schema → DSH `defineTool` 参数 DSL（`oneOf`、`enum`、`const`、嵌套对象、数组；不支持节点回落 `json`）；统一输出 schema；`isConcurrencySafe` 只读=true/写=false；展示标题、`presentationMeta`、`maxResultChars` 裁剪；引擎 `isError` 抛给模型 |
| 作用域 `lib/scope.js` | `<DSH_HOME>/ctx-audit/scopes.json` 持久化 `{version:1,sessions:{...}}`；`normalizeTarget` 只接受现存目录并 realpath；按会话隔离；串行写入与损坏文件容错 |
| 策略 `lib/tool-policy.js`, `lib/tool-filter.js` | `readOnly` 隐藏+预执行拒绝 `report_finding`/`finish_analysis`；`writeApproval: off|dangerous|all` 的 `ask`；`disabledTools` 支持公开名/原始名与 `*`；`maxTools` |
| 命令 `lib/command.js` | `/ctx-audit status|reload|tools [query]|target [path|auto]|call <tool> [jsonArgs]|help` |
| Skill `lib/skill.js` + `skills/` | 解析 bundled SKILL.md frontmatter，注册到 `ctx.skills`（`source:'bundled'`，`resourceBase.kind:'opaque'`，模块 disposer 可撤回） |
| 浏览器半区 `lib/client.js` | 纯 JS、无构建、`window.__ModuleLoader__.load({id:'@local/dsh-ctx-audit', factory})`，返回 `inject=['slots','locale']` 与 `apply`。仅注册三个原生槽位：`tool.call.toolview` 31 张 keyed 工具卡、`settings.section`（Settings → CTX-Audit）、`conversation.input.left`（目标控件）。**无 main 页面、无 sidebar.panellist、无 iframe、无 SPA、无旧 console API** |
| 预设 `presets/ctx-audit.patch.yml` | 新增可选审计预设 `ctx-audit`（CTX-Audit Auditor）；保留 persona、全工具能力（jobs、plan、subagent/workflow、goal、web、present、ask-user、todo 等）；**不改写**宿主 `agent-preset-registry` 的默认预设；**不含**第二个 MCP 行、不含写文件 str-replace 工具 |
| 随包文件 | `lib/`, `locale/`, `presets/`, `skills/`, `icon.svg`, `cordis.patch.yml`, `package.json`, `README.md`；`node_modules`、`tests/`、`.git` 不进入 profile 副本 |

## 安装与配置

```bash
# 在仓库根，构建本机引擎后安装到已存在的 profile（默认 web，使用当前的 DSH_HOME）
cargo build --release
./harness/bin/install-dsh-plugin.sh
# 明确指定：DSH_HOME=/some/home DSH_PROFILE=web DSH_BIN=/path/to/dsh ./harness/bin/install-dsh-plugin.sh
```

安装脚本把仓库根独立包 `dsh-ctx-audit/` 复制到 `$DSH_HOME/profiles/$PROFILE/node_modules/@local/dsh-ctx-audit`，在 profile 的 `package.json` 将 `@local/dsh-ctx-audit` 放到 `dsh.profile.bundles`（优先紧跟 `@deepseek-ai/dsh-web-app`）并写 `dependencies["@local/dsh-ctx-audit"]="link:./node_modules/@local/dsh-ctx-audit"`，然后用 `dsh --profile <name> --dump-config` 验证 `ctx-audit` 行、`preset-ctx-audit` 与 `agent-preset-registry` 已组合，并拒绝残留 `ctx-audit-mcp` 行；任一步失败恢复 `package.json` 与原有副本。**不会**重启 DSH、覆盖宿主的默认预设或修改任何其他 profile。安装后在新会话的预设菜单中选择 **CTX-Audit Auditor**；已有会话保留原本的预设和工具。安装或启用插件可能触发热重载；避免在运行 PTC 长会话的进程中热装/热启用。若旧 PTC 会话仍报 `TOOL_REGISTRY_UNAVAILABLE`，请先正常重启 Host 后再试或新建会话。

插件没有运行时 npm 依赖、无需构建。依赖的 DSH 服务为 `tools`（必需），并可选用 `commands` / `systemPrompt` / `skills` / `webServer`（通过 `ctx.inject`，缺失时仍发布工具）：DSH 0.3.0-rc.4 的 Web 侧服务名是 `webServer`（无 0.2.x `connection` 依赖）。`package.json` 的 peers 只是类型/运行时版本对齐；profile 侧由 DSH runtime 解析，本地测试才需 `npm run link-runtime`。

### 配置字段（`cordis.patch.yml` 的 `ctx-audit.config`，schema 已验证）

| 字段 | 默认 | 说明 |
|---|---|---|
| `enginePath` | `""` | 明确 `ctx-audit` 可执行文件路径；空=自动发现（`CTX_AUDIT_MCP_CMD` / `CTX_AUDIT_BIN` → 工作区 Cargo 输出 → PATH） |
| `workspace` | `""` | 插件基础工作区（发现 Cargo 产物、相对路径/候选解析）；空=apply 时的 `process.cwd()` |
| `defaultTarget` | `""` | 会话无 cwd 时回退目录（相对 `workspace`） |
| `targets` | `[]` | 目标控件快速候选目录（相对 `workspace` 已存在目录）；任意其他现存目录也可在控件/命令里输入 |
| `serverName` | `ctxaudit` | 公开名前缀 `mcp__<serverName>__<raw>`，必须匹配 `^[a-z][a-z0-9_]*$` |
| `readOnly` | `true` | 引擎参数加 `--read-only`；隐藏+拒绝写工具；默认工具数 **29** |
| `writeApproval` | `off` | 仅 `readOnly:false` 时生效：`off` / `dangerous` / `all`（须带 agent 的写调用返回 `ask`，无 agent 命令调用不弹审批） |
| `disabledTools` | `[]` | 隐藏工具名模式（公开/原始名，`*` 通配） |
| `maxTools` | `64` | 发布上限；`0`=不限制；默认面 29/31 均小于 64 |
| `legacyTools` | `false` | 引擎追加 `--legacy-tools`（+7 遗留细粒度工具；只读 36 / 完整 38，受 `maxTools` 约束） |
| `autoStart` | `true` | apply 时发现、握手并发布；`false` 时仅 `/ctx-audit reload` 或 Settings 按钮连接 |
| `failOnStartupError` | `false` | 默认失败不抛出激活；`true` 时启动失败让插件激活失败（hint） |
| `toolCallTimeoutMs` | `600000` | 每次工具调用超时（≥1000），传到 `defineTool` 并作 AbortSignal 超时 |
| `maxResultChars` | `0` | 返回给模型的文本渲染上限；0=不裁剪；裁剪保留首尾并注明省略字符数；完整 JSON blocks 仍是返回值 |
| `maxEngineProcesses` | `4` | 按目标 cwd 热缓存的 MCP 引擎会话上限；全忙时拒绝新目标，不会无限 fork |
| `deferToolLoading` | `false` | 所有工具 `deferLoading:true`，依赖宿主是否支持延迟加载 |
| `promptSection` | `true` | 注入简短系统提示段落（引擎不可用时诚实说明；不把 skill 全文塞入） |
| `publishSkills` | `true` | 注册随包 `ctx-audit-auditor` skill 到 `ctx.skills` |
| `stateDir` | `""` | 会话目标持久化目录；空=`<DSH_HOME>/ctx-audit` |

## 工作方式（关键契约）

- **引擎生命周期**：`apply` 时（`autoStart=true`）发现引擎、启动 `ctx-audit mcp --read-only`、发 MCP `initialize`/`notifications/initialized`，再 `tools/list`。工具名带 `mcp__ctxaudit__*` 前缀，但**没有** `dsh-mcp-client` 行；避免一条原生、一条 MCP 两份重复。`/ctx-audit reload` 或 Settings 的“重新发现并连接”重新发现、重连并替换工具代际；引擎消失时清空旧工具，不显示陈旧面。卸载/重载/HMR 时销毁工具注册、命令、prompt section、skill、监听器并 `closeAll()` 引擎池。
- **目标选择（按会话）**：工具执行时由 `exec.agent.id` 找会话，再从 `agent.session.header.cwd` 默认目录或 `scopes.json` 中本会话覆盖；引擎池按二进制/参数/cwd 复用 MCP 子进程，`project_path` 由桥接层传给引擎并**从参数 schema 中隐藏**（模型不能指定或绕过）。`/ctx-audit target <path>` 与控件只接受已存在目录并 realpath；其他会话不变；`target auto`/“跟随 cwd”清除覆盖。`ScopeStore` 串行化写入以防并发读改写丢值，损坏状态文件容错并可用后续有效保存修复。
- **只读与写入策略**：默认 `readOnly=true` 时引擎只给只读面，宿主过滤掉 `report_finding`/`finish_analysis` 且 `tools/pre-execute` 对这两个原始名无论如何返回 `deny`（`CTX_AUDIT_READ_ONLY`）；`readOnly=false` 隐藏取消、写工具发布，`writeApproval` 为 `dangerous`/`all` 时对带 agent 的写调用返回 `ask`（`CtxAuditWritePolicy`/`CTX_AUDIT_WRITE_APPROVAL`，中英文 `displayReason`）；不误伤非 CTX 工具。
- **结果**：CTX 响应成功时通常有两个 text block（人类可读摘要 + 完整 JSON 证据包）。`execute` 返回 `{text,blocks,isError:false}`；DSH `output.render` 渲染文本、`presentationMeta` 生成有界的 `{v:1,tool,ok,headline?,level?,tier?,files?,total?,count?,sources?}` 给浏览器工具卡；引擎 `isError` 抛成 DSH 失败。`text` 和原始 `blocks` 均保留证据，不用渲染裁剪抹掉结构化内容。
- **命令**：`/ctx-audit` 是 `ctx.commands.register({name:'ctx-audit',...})`（连字符），不是模型工具；`call` 走与原生工具同一 `executePublished` 和策略。是用户主动的人工命令，因此不弹写审批但仍拒绝只读模式写工具。
- **HTTP API（仅 owner）**：`ctx.inject(['webServer'])` 注册精确路径；每条 `{kind:'exact', path, auth:'required', handler(req,res,peer)}`。peer 未定义→401；`peer.principal.kind !== 'owner'`→403；错误方法→405；JSON 响应 `cache-control:no-store`。路由：
  
  | 方法 | 路径 | 行为 |
  |---|---|---|
  | GET | `/ctx-audit/api/status` | 插件/版本、引擎路径/来源/版本/协议/serverInfo、connected、workspace、配置策略、工具清单摘要（公开名/原始名/描述/只读）、lastSync/lastError、skills、command、stateDir；**无密钥、无文件内容** |
  | POST | `/ctx-audit/api/reload` | 重新发现、握手、重发布并返回新状态 |
  | GET | `/ctx-audit/api/scope?sessionId=…` | 该会话已选目录、快速候选、有效默认提示 |
  | POST | `/ctx-audit/api/scope/set` | 体 `{sessionId,target}`；现存目录校验（相对插件工作区解析）；存为该会话覆盖 |
  | POST | `/ctx-audit/api/scope/clear` | 体 `{sessionId}`；恢复跟随 cwd |

  不注册任何 `/ctx-audit-console/*`、`main` 页面、静态资源、任意文件读取或 console 业务 API。
- **浏览器模块**：`lib/client.js` 不需要打包，直接是 DSH shell 的 `window.__ModuleLoader__` 工厂格式：`require('react')`，无额外 runtime 依赖；`apply(ctx)` 用 `ctx.locale.bind/register` 注册词典、`ctx.effect` 管理各 `ctx.slots.inject + ctx.slots.register` 生命周期；卸载时所有 slot 贡献撤回。Settings 页面调 `/ctx-audit/api/status` 与 `/reload`；目标控件在输入框左下显示当前目录，列出快速候选，也接受新的已存在绝对/相对路径，并支持恢复 cwd；31 张工具卡按精确 `mcp__ctxaudit__<tool>` key 注册，显示 `preparing/start` 状态和 `result` 摘要、可展开/收起的原始文本、错误与 uncertainty 标签。
- **随包 skill**：`skills/ctx-audit-auditor/SKILL.md` 完整自带（v3 方法论，审计正文不因这次架构迁移改写），只将运行时相关段更新为新插件/会话目标/无 console/无重复 MCP 行/`/ctx-audit` 口径；skill 由 `loadBundledSkills` 读取并以 `source:'bundled'`、`resourceBase.kind:'opaque'` 注册，重复名/窗口不可用只记日志，不拖垮引擎工具。

## 验证与限制

```bash
cd dsh-ctx-audit
npm run link-runtime     # 仅在本地测试：把已安装 DSH 的 peers 以 junction 链接进本包 node_modules（gitignored）
npm test                 # node --test tests/*.test.js
node scripts/verify-schema.mjs --dsh <path to @deepseek-ai/dsh>
```

2026-12-27 本机（Windows Node v24.14.0，DSH 0.3.0-rc.4）结果：**44 tests / 44 pass / 0 fail / 0 skipped**（`tests/preset.test.js` 校验审计预设只新增自身声明、不覆盖 Host 的 `agent-preset-registry`、不引用已移除的子导出）。覆盖 `discoverEngine` 优先级、真实 stdio MCP 握手/列表/调用/错误/Abort/超时/退出、EnginePool 复用/上限/清理、schema 转换与真实 `defineTool` 校验、readOnly 过滤/maxResultChars/presentationMeta、ScopeStore 并发/隔离/损坏恢复、命令解析、策略、`apply` 工具发布/target 绑定/guard/HTTP 401-403-405/卸载、随包 skill，以及浏览器客户端 31 槽位/设置页/目标控件/工具卡/错误处理。`tests/e2e.test.js` 在 Windows 编译一个临时 .NET shim 作为可执行 `ctx-audit`，真实 `spawn` Node 假 MCP 引擎并走完整 `apply` 流程（autoStart→29 工具→切换 session 目标后引擎子进程 cwd 改变→reload→清理）；没有真实 Rust 引擎在本次环境被测试。`scripts/verify-schema.mjs` 用已安装 DSH 的真实 Config schema 校验根行与 preset 所有行：**30 rows checked: 26 ok / 4 skipped / 0 failed**（skip 均为无 Config 的包/子路径）。安装脚本已在**临时隔离的 `DSH_HOME`**执行并 `dsh --profile web --dump-config` 成功；又以同一隔离 profile 真正启动 `dsh web --host 127.0.0.1 --port 0 --no-open`：启动成功、DSH 加载 `@local/dsh-ctx-audit/client.js` 到浏览器 boot 清单，经 token 建立 owner 会话后 `GET /ctx-audit/api/status` 返回 `connected:false`（该临时环境无 `ctx-audit` 二进制）、`skills:['ctx-audit-auditor']`、`toolCount:0` 并如实带 lastError；无凭据请求为 401，跨源请求为 403。临时进程与目录已清理。**没有**安装进用户正在运行的 `%USERPROFILE%\.dsh\profiles\web`，也没有重启任何 live DSH 进程。 无 `node_modules` 的干净 checkout 下，先 `npm run link-runtime`（本地开发测试仅需）；真实 profile 的 DSH runtime 会解析 peers，无需该目录进入安装副本。

### 0.3.0-rc.4 热重载与预设兼容性

- 在隔离的临时 `DSH_HOME` 中复现：先挂载 `ptc` Agent → 用 Plugin Manager 安装修复前的包 → 返回 `application: applied`，但**旧** PTC Agent 的 `ctx.tools.getAll(agent)` 抛出 `TOOL_REGISTRY_UNAVAILABLE`；同时新建并绑定 `ptc` 或 `standard` 的 Agent 则正常。修复后（包不再写入 `agent-preset-registry` 行），同样热安装后**旧 PTC 与新 PTC 的 `getAll` 都正常**，`ctx-audit` 预设能挂载并发布工具。已确认「第三方包覆盖 Host 的注册表行」是触发条件之一；未继续追踪 DSH 内部的服务替换机制，也没有修改或热补丁 DSH 安装本身。升级或重启 Host 前，应避免在运行 PTC 长会话的进程中直接热装/热启用第三方插件。
- 旧版本包把 `tool-subagent-list-agents` 子导出写入声明，但当前 `0.3.0-rc.4` 的 `dsh-tool-subagent-control` 只导出 `.`。已移除该失效行；`tool-subagent-control` 主包本身已提供 `list_agents`，隔离启动后的审计预设工具表可确认仍保留它。保留失效声明会让 `ctx-audit` 预设报 `never started`，新会话无法挂载。默认预设不再由本包覆盖：`agent-preset-registry.default` 保持宿主产品值，审计预设作为可选名单项出现；要默认进入审计，请在 DSH 预设设置中选择 **CTX-Audit Auditor**，或由 profile 自身配置决定。
- 本轮只修改插件声明、测试和文档，**不会**热重载用户正在运行的 **web** Host、修改其真实 profile 或伪造会话日志。已在隔离的临时 `DSH_HOME` 验证 Plugin Manager 热安装（`application: applied` → 旧 PTC 正常 → 审计预设可见）；隔离验证不代表当前 live 进程已经恢复。要恢复当前运行的 DSH，需要先通过正常方式停止旧进程再重启；如仍有旧 PTC 会话报错，请重启后新建会话。此前从未成功挂载的 `ctx-audit` 预设现在才会进入可用名单。
