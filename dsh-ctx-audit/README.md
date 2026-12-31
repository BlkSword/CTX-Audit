# @local/dsh-ctx-audit

CTX-Audit 的 **DSH 深度适配插件**（独立包，版本 `0.2.1`，兼容 DSH `0.3.0-rc.4`，Node ≥22）。它不再是 MCP 行的包装层，也不再使用独立 console：宿主半区发现并持有本机 `ctx-audit` 引擎，**审计预设内的 scoped companion** 才把工具、`/ctx-audit` 命令、随包 skill 和系统提示注册到自己的预设作用域。普通会话与其他预设完全看不到 CTX 工具。目标按会话选择，子会话继承父会话目标，设置与目标选择器都是 DSH 原生插槽，双语。

## 能力清单

| 层 | 提供的能力 |
|---|---|
| 宿主入口 `lib/index.js` | `name='ctx-audit'`、`Config`（schemastery）、`apply(ctx, config)`；引擎发现 / autoStart / 握手 / 工具代际管理 / 写策略失效保护 / owner-only HTTP API / 可重入清理。通过 `ctx.provide('ctxAuditHost', …)` 暴露只读工具代际、命令处理器与状态，**宿主根作用域不注册任何工具、命令、skill 或 prompt** |
| 预设 scoped companion `lib/audit-tools.js`（导出 `./audit-tools`） | `preset-ctx-audit` 的子行：在自己的 preset-scoped `ctx.tools` 注册 29/31 个工具，订阅宿主的工具代际替换；同一作用域注册 `/ctx-audit` 命令、`ctx-audit-auditor` skill、简短系统提示 section（均可配置）。随预设卸载自动撤回；子代理继承预设时继承此工具层 |
| 共享 hub / 目标继承 `lib/hub.js`, `lib/target.js`, `lib/picker.js` | `createToolGeneration()` 不可变发布/断开清空/只在代际变化时通知；`resolveAuditTarget()` 按 own override → `parentSession` 祖先最近 override → 本会话 cwd → defaultTarget/workspace/allowedRoots 解析，带循环保护与来源；`TargetPickerPrefs` 持久化本机收藏/最近（大小有界、损坏容错、串行原子写） |
| 引擎 `lib/engine.js` | 发现优先级 `enginePath → CTX_AUDIT_MCP_CMD → CTX_AUDIT_BIN → <workspace>/target/{release,fast,debug}/ctx-audit(.exe) → PATH`；`MCPEngineSession` 以 stdio NDJSON 发 `initialize`、`notifications/initialized`、`tools/list`、`tools/call`；AbortSignal/超时；按二进制+参数+cwd 缓存且有上限的 `EnginePool` |
| 工具桥 `lib/tool-bridge.js` | `tools/list` 的 JSON Schema → DSH `defineTool` 参数 DSL（`oneOf`、`enum`、`const`、嵌套对象、数组；不支持节点回落 `json`）；统一输出 schema；`isConcurrencySafe` 只读=true/写=false；展示标题、`presentationMeta` v2（有界 ≤2200 字符，按 coverage/triage/routes/chains/dossier/gate/scan/slice/file/files/payload/write/generic 分类提炼计数与最多 5 行短事实、永不复制证据正文）、`maxResultChars` 裁剪；引擎 `isError` 抛给模型 |
| 作用域 `lib/scope.js` | `<DSH_HOME>/ctx-audit/scopes.json` 持久化 `{version:1,sessions:{...}}`；`normalizeTarget` 只接受现存目录并 realpath；按会话隔离；串行写入与损坏文件容错 |
| 策略 `lib/tool-policy.js`, `lib/tool-filter.js` | `readOnly` 隐藏+预执行拒绝 `report_finding`/`finish_analysis`；`writeApproval: off|dangerous|all` 的 `ask`；`disabledTools` 支持公开名/原始名与 `*`；`maxTools` |
| 命令 `lib/command.js` | `/ctx-audit status|reload|tools [query]|target [path|auto]|call <tool> [jsonArgs]|help` |
| Skill `lib/skill.js` + `skills/` | 解析 bundled SKILL.md frontmatter，注册到 `ctx.skills`（`source:'bundled'`，`resourceBase.kind:'opaque'`，模块 disposer 可撤回） |
| 浏览器半区 `lib/client.js` | 纯 JS、无构建、`window.__ModuleLoader__.load({id:'@local/dsh-ctx-audit', factory})`，返回 `inject=['slots','locale']` 与 `apply`。仅注册三个原生槽位：`tool.call.toolview` 31 张 keyed 工具卡、`settings.section`（Settings → CTX-Audit）、`conversation.input.left`（目标控件）。**按 meta v2 分类渲染专用工具卡**（覆盖/路由/链/闸门判决/扫描/切片/文件等）；完整英文+中文词典（`en`/`zh` key 集合相同，经 `ctx.locale` 注册）；目标控件只对 `available` 的审计预设会话显示，支持显式/继承状态、快速候选、收藏、最近、目录浏览、实时路径校验、恢复 cwd。**无 main 页面、无 sidebar.panellist、无 iframe、无 SPA、无旧 console API** |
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

插件没有运行时 npm 依赖、无需构建。宿主 `inject=[]`：`tools` 不再是宿主全局注册依赖，只由预设内 companion 的 `inject=['ctxAuditHost','tools']` 使用；宿主经 `ctx.inject(['webServer'])` 注册 API，经 `ctx.get('agentPresets')`/`ctx.get('agents')` 有界读取预设归属与父会话 header，并用 `ctx.on('tools/pre-execute')` 保留只读写调用硬拒绝。DSH 0.3.0-rc.4 的 Web 侧服务名是 `webServer`（无 0.2.x `connection` 依赖）。`package.json` 的 peers 只是类型/运行时版本对齐；profile 侧由 DSH runtime 解析，本地测试才需 `npm run link-runtime`。

### 配置字段（`cordis.patch.yml` 的 `ctx-audit.config`，schema 已验证）

| 字段 | 默认 | 说明 |
|---|---|---|
| `enginePath` | `""` | 明确 `ctx-audit` 可执行文件路径；空=自动发现（`CTX_AUDIT_MCP_CMD` / `CTX_AUDIT_BIN` → 工作区 Cargo 输出 → PATH） |
| `workspace` | `""` | 插件基础工作区（发现 Cargo 产物、相对路径/候选解析）；空=apply 时的 `process.cwd()` |
| `defaultTarget` | `""` | 会话无 cwd 时回退目录（相对 `workspace`） |
| `targets` | `[]` | 目标控件快速候选目录（相对 `workspace` 已存在目录） |
| `allowedRoots` | `[]` | 可选限制：非空时目标必须位于其中一个现存目录根内（realpath 前缀边界校验）。默认空=任意现存目录。范围外目标 `/ctx-audit/api/scope/set` 返回 403、命令与桥接拒绝；浏览接口也 403，验证 API `valid:false`；列表里 `allowed:false` 的目录不能选择。`cwd`/父会话/默认回退同样只取允许目录，不会静默逃逸。 |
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
| `promptSection` | `true` | 在审计预设作用域注册简短系统提示 section（不可用/断连时诚实说明；不把 skill 全文塞入） |
| `publishSkills` | `true` | 在审计预设作用域注册随包 `ctx-audit-auditor` skill（不在全局注册） |
| `stateDir` | `""` | 会话目标持久化目录；空=`<DSH_HOME>/ctx-audit` |

## 工作方式（关键契约）

- **引擎生命周期**：`apply` 时（`autoStart=true`）发现引擎、启动 `ctx-audit mcp --read-only`、发 MCP `initialize`/`notifications/initialized`，再 `tools/list`。工具名带 `mcp__ctxaudit__*` 前缀，但**没有** `dsh-mcp-client` 行；避免一条原生、一条 MCP 两份重复。DSH 0.3.0-rc.4 的 `ctx.tools.register` 按调用上下文 fiber 的 scope 隔离：工具由 `@local/dsh-ctx-audit/audit-tools` 子行在 `preset-ctx-audit` 的 scoped ctx 注册，普通/其他预设会话看不到；审计预设里的子代理通过 `composeFrom` 继承同一预设 revision。`/ctx-audit reload` 或 Settings 的“重新发现并连接”重新发现、重连并发布新工具代际，companion 的 `subscribeTools` 撤回旧定义再注册新定义；引擎消失时发布空代际清空旧工具。卸载/重载时宿主清空工具代际并 `closeAll()` 引擎池，companion 的 `ctx.effect` 撤回它自己的所有注册。
- **目标选择（按会话）**：工具执行时由 `exec.agent.id` 找会话；目标解析顺序为**本会话显式覆盖 → `parentSession` 祖先最接近的显式覆盖（来源 `inherited`，返回 `viaSessionId`/`parentChain`）→ 本会话 cwd → `defaultTarget`/`workspace`/allowedRoot**；覆盖值/回退都必须通过 `allowedRoots`。PTC 程序调用也携带当前 `exec.agent`，按同一链解析。引擎池按二进制/参数/cwd 复用 MCP 子进程，`project_path` 由桥接层传给引擎并**从参数 schema 中隐藏**（模型不能指定或绕过）。`/ctx-audit target <path>` 与控件只接受已存在目录并 realpath；单修改本会话不影响其他会话，清除本会话覆盖后重新继承父会话；`target auto`/“跟随 cwd”清除覆盖。`ScopeStore` 串行化写入以防并发读改写丢值，损坏状态文件容错并可用后续有效保存修复。
- **只读与写入策略**：默认 `readOnly=true` 时引擎只给只读面，宿主过滤掉 `report_finding`/`finish_analysis` 且 `tools/pre-execute` 对这两个原始名无论如何返回 `deny`（`CTX_AUDIT_READ_ONLY`）；`readOnly=false` 隐藏取消、写工具发布，`writeApproval` 为 `dangerous`/`all` 时对带 agent 的写调用返回 `ask`（`CtxAuditWritePolicy`/`CTX_AUDIT_WRITE_APPROVAL`，中英文 `displayReason`）；不误伤非 CTX 工具。
- **结果**：CTX 响应成功时通常有两个 text block（人类可读摘要 + 完整 JSON 证据包）。`execute` 返回 `{text,blocks,isError:false}`；DSH `output.render` 渲染文本、`presentationMeta` 生成有界 v2 `{v:2,tool,kind,ok,headline?,level?,tier?,files?,total?,count?,sources?,metrics?,rows?,verdicts?,tiers?,severities?,types?,blind?,decision?,blocks?,exitCode?,path?,lines?}` 给浏览器工具卡。`kind` 按工具名分为 coverage/triage/routes/route/assert/chains/dossier/gate/scan/drift/slice/payload/file/files/write/generic；counts/rows 最多 8 指标与 6 行（每行仅短字段），原始 `text`/`blocks` 保留全部证据，摘要与原始输出分离。`v1` 仍可被客户端归一化；引擎 `isError` 抛成 DSH 失败。
- **命令**：`/ctx-audit` 是 `ctx.commands.register({name:'ctx-audit',...})`（连字符），不是模型工具；`call` 走与原生工具同一 `executePublished` 和策略。是用户主动的人工命令，因此不弹写审批但仍拒绝只读模式写工具。
- **HTTP API（仅 owner）**：`ctx.inject(['webServer'])` 注册精确路径；每条 `{kind:'exact', path, auth:'required', handler(req,res,peer)}`。peer 未定义→401；`peer.principal.kind !== 'owner'`→403；错误方法→405；JSON 响应 `cache-control:no-store`。路由：
  
  | 方法 | 路径 | 行为 |
  |---|---|---|
  | GET | `/ctx-audit/api/status` | 插件/版本、引擎路径/来源/版本/协议/serverInfo、connected、workspace、配置策略、工具清单摘要（公开名/原始名/描述/只读）、lastSync/lastError、skills、command、stateDir；**无密钥、无文件内容** |
  | POST | `/ctx-audit/api/reload` | 重新发现、握手、重发布并返回新状态 |
  | GET | `/ctx-audit/api/scope?sessionId=…` | 该会话 `selected` 显式覆盖、`available`/`presetId`（审计预设归属）、`effective`/`effectiveSource`（session/inherited/cwd/defaultTarget/workspace/allowedRoot）、`inheritedFrom`/`inherited`、`defaultCwd`/`defaultCwdRaw`、`allowedRoots`/`restriction`、候选与有效默认提示 |
  | POST | `/ctx-audit/api/scope/set` | 体 `{sessionId,target}`；现存目录校验（相对插件工作区解析）；超出 allowedRoots→403；存为该会话覆盖并记入最近目录 |
  | POST | `/ctx-audit/api/scope/clear` | 体 `{sessionId}`；清除显式覆盖，回到父会话继承或 cwd |
  | GET | `/ctx-audit/api/fs/list?path=…` | 目录浏览器：只返回目录元数据（`name,path,allowed,anchor,favorite,recent`），最多 120 个子目录、`parent`（越界时为 null），不读文件内容；无效/不存在目录 400，越界 403 |
  | GET | `/ctx-audit/api/picker/prefs` | 快速候选 anchors、收藏 `favorites`、最近 `recent` 的路径/名称；仅 owner |
  | POST | `/ctx-audit/api/picker/toggle` | 体 `{kind:'favorite'|'recent',target}`；收藏/最近切换，路径须已存在；本机 owner 私有状态（`<stateDir>/targets.json`，收藏 ≤100、最近 ≤12） |
  | POST | `/ctx-audit/api/target/validate` | 体 `{target,base?}`；实时校验路径（相对 base，默认 workspace）→ `{ok:true,valid,normalized,allowed,error?}`；不存在→valid:false，越界→valid:false allowed:false；selected 用 set 时仍二次校验 |

  不注册任何 `/ctx-audit-console/*`、`main` 页面、静态资源、任意文件读取或 console 业务 API；`fs/list` 仅列目录名/路径元数据且受 `allowedRoots` 约束，不存在读文件内容接口。
- **浏览器模块**：`lib/client.js` 不需要打包，直接是 DSH shell 的 `window.__ModuleLoader__` 工厂格式：`require('react')`，无额外 runtime 依赖；`apply(ctx)` 用 `ctx.locale.bind/register` 注册词典、`ctx.effect` 管理各 `ctx.slots.inject + ctx.slots.register` 生命周期；卸载时所有 slot 贡献撤回。Settings 页面调 `/ctx-audit/api/status` 与 `/reload`；目标控件在输入框左下显示当前目录，列出快速候选，也接受新的已存在绝对/相对路径，并支持恢复 cwd；31 张工具卡按精确 `mcp__ctxaudit__<tool>` key 注册，显示 `preparing/start` 状态；成功后按 `meta.kind` 画**专用摘要**：覆盖率/失明指标、路由表、候选项/链档分级、PR gate BLOCK/PASS 与 exit code、扫描严重度/确认标记、文件行范围/符号、链/通用流式行；原始文本在“原始输出”区域可按需展开、显示最多 4 行摘要或全部，错误也保留错误消息。目标控件只对 scope 回应 `available:true` 的审计预设会话渲染（未响应前和普通会话返回 null，不闪烁）；含继承/显式状态、快速候选、收藏/最近、目录浏览（向上/选目录/加星）、手动路径实时校验（防抖 220ms）、跟随 cwd/清除覆盖，并遵守 allowedRoots。**设置页、控件与卡片文案都在 en/zh 两套完整词典中**。
- **随包 skill**：`skills/ctx-audit-auditor/SKILL.md` 完整自带（v3 方法论，审计正文不因这次架构迁移改写），只将运行时相关段更新为新插件/会话目标/无 console/无重复 MCP 行/`/ctx-audit` 口径；skill 由 `loadBundledSkills` 读取并以 `source:'bundled'`、`resourceBase.kind:'opaque'` 注册，重复名/窗口不可用只记日志，不拖垮引擎工具。

## 验证与限制

```bash
cd dsh-ctx-audit
npm run link-runtime     # 仅在本地测试：把已安装 DSH 的 peers 以 junction 链接进本包 node_modules（gitignored）
npm test                 # node --test tests/*.test.js
node scripts/verify-schema.mjs --dsh <path to @deepseek-ai/dsh>
```

2026-12-29 本机（Windows Node v24.14.0，DSH 0.3.0-rc.4）结果：**57 tests / 57 pass / 0 fail / 0 skipped**（`tests/preset.test.js` 校验审计预设只新增自身和 scoped companion、不覆盖 Host 的 `agent-preset-registry`、不引用已移除的子导出；`tests/adaptation.test.js` 覆盖工具代际不可变/断开/退订、companion 只在 scoped ctx.tools 注册并撤回、父会话继承/显式覆盖/循环/allowedRoots/符号链接（realpath）边界、收藏/最近持久化与损坏恢复、按 family 的 meta v2 有界性/无证据正文泄漏；`tests/client.test.js` 覆盖 en/zh 词典 key 完整一致、专用卡片渲染、收藏/最近懒加载、目录浏览器、实时校验与普通会话不显示控件。`tests/host.test.js`/`tests/e2e.test.js` 强制宿主不得触碰全局 tools/commands/prompts/skills，然后 在单独 scoped fake ctx 挂 companion 并验证 29 tools/命令/提示/skill/代际替换/清理；`e2e` 仍用临时 .NET shim 驱动假 MCP 引擎（无真实 Rust 二进制）。`scripts/verify-schema.mjs` 用已安装 DSH 的真实 Config schema 校验根行与 preset 所有行：**31 rows checked: 26 ok / 5 skipped / 0 failed**（skip 含无 Config 的包/子路径，含 scoped companion 子路径）。

**真实 DSH 0.3.0-rc.4 隔离验证（临时 `DSH_HOME`，不触碰 live profile/PID）**：将更新后的包复制到临时 `DSH_HOME/profiles/web` 并 `--dump-config`，确认 `ctx-audit`、`preset-ctx-audit` 及 `ctx-audit-tools`（`@local/dsh-ctx-audit/audit-tools`）进入组合；以 `CTX_AUDIT_MCP_CMD=<临时 shim>` 启动 `dsh web --host 127.0.0.1 --port 0 --no-open`。owner 会话 `GET /ctx-audit/api/status` 返回 `connected:true,toolCount:29,skills:['ctx-audit-auditor']`；boot HTML 包含 `@local/dsh-ctx-audit/client.js`；`/api/reload` 后仍 29；无凭据 401、跨源 403、错误方法 405、无效目录 400、范围外 403。临时验证 probe 以真实 `AgentRegistry.create` + `AgentPresetRegistry.mount` 创建两个实时 Agent 并读取真实工具层：**standard 预设 33 个工具全不含 `mcp__ctxaudit__*`；ctx-audit 预设 56 个工具其中 29 个 `mcp__ctxaudit__*` 全为只读（无 report_finding/finish_analysis）**；根 `ctx.tools.getAll()` 仅 4 个内置 `team_task_*`，没有任何 CTX 工具；scope API 对 standard 回 `available:false,presetId:'standard'`，对 ctx-audit 回 `available:true,presetId:'ctx-audit'`；实时 scope/set 与 prefs favorite/recent 持久化成功。probe 仅在临时隔离目录中，不入仓；临时进程已停止，临时 `DSH_HOME` 最后清理。**2026-12-31 追加真实 Linux 测试机端到端（临时 `/tmp/ctx-audit-dsh-verify`，真实 `ctx-audit 0.2.1` 与真实 DSH 0.3.0-rc.4）**：通过 SSH 在测试机 `/tmp` 使用临时 portable Node 24 + 本地 npm 安装 DSH 0.3.0-rc.4（未改系统 Node 22、未改测试机已有仓库与 live profile），将提交后的包复制到临时 DSH_HOME 独立 profile 并 `--dump-config` 确认组合。以 `CTX_AUDIT_BIN=/root/c10-work/target/release/ctx-audit` 实际启动 DSH web 与插件：`connected:true,toolCount:29,lastError:null,engine.version:"ctx-audit 0.2.1",serverInfo:{name:"ctx-audit",version:"0.2.1"},protocol:"2024-11-05"`；29 个只读工具与真实 `ctx-audit mcp --read-only` 一致、无写工具；boot HTML 含客户端模块；无凭据 401、跨源 403。真实 `AgentRegistry.create` + `AgentPresetRegistry.mount` + `composeFrom` 创建 standard、ctx-audit 及审计子代理：**standard 32 工具中 0 个 CTX；ctx-audit 与子代理各 55 工具中 29 个 `mcp__ctxaudit__*`、`/ctx-audit` 命令与 `ctx-audit-auditor` skill 仅审计预设/子代理可见**，根工具无 CTX。通过真实 `ToolsService.execute`：standard 调 CTX 工具返回 `unknown tool`；审计会话 `report_finding` 被只读模式拒绝；真实 `read_file` 在父会话设为 `targetA` 后子代理读到 `TARGET_MARKER_A`，子代理覆盖 `targetB` 后读到 `TARGET_MARKER_B` 而父会话仍是 A，清除子覆盖后又回到继承的 A（验证引擎实际工作目录，不只是解析函数）。真实 `coverage_summary` 返回 `method_routes:2, uncovered:2, files_indexed:2, blindness:["auth_chain_missing"]`；真实 `pr_drift_gate` 返回 block 判决；`scan_code --mode deep` 返回真实高危 Command Injection 候选；真实 `coverage_summary/coverage_triage/get_project_routes/candidate_chains/chain_dossier/pr_drift_gate/scan_code/template_sinks/authz_candidates/drift_signals/slice_backward/read_file/list_files/explain_route/assert_verdict/get_framework_context/audit_brief` 逐一经 DSH executor 得到合法 meta v2（无异常时 400 字符内错误如实变为 isError，如缺少 chain_id/entry 参数属于引擎校验，不是插件错）。**真实引擎实测发现并已修复两处插件缺陷**：① DSH 的 `presentationMeta` 要求 lossless JSON，原来 `read_file` 无行范围时 `lineStart/lineEnd:undefined` 导致真实 DSH tool output 校验失败；现递归清理 undefined/非有限值并加回归测试。② 原来把 `template_sinks`/`authz_candidates` 标为 `scan` 与 `scan_code` 混淆，现改为独立 `surface` 家族并去掉 drift 的 `null tiers`，真实输出验证通过。真实 `hub.commandHandler reload` 后，real agent scope 仍能列出 29 个 CTX 工具，随后真实 `coverage_summary`（走 `tools.execute`）返回 meta 成功。真实引擎验证使用测试机上已有且可执行的 `ctx-audit 0.2.1` 构建（`/root/c10-work/target/release/ctx-audit`）— 验证的是插件与该版本真实引擎的协议/结果兼容性，不等于 `d647500` 中任何 Rust 源码改动（其他并发工作）已被重新编译。Windows 本机 live `web` profile 的插件 bundle 仍保持 disabled（不在 `dsh.profile.bundles`），live PID `3772` 仍为原进程，未重装/启用/重启；测试机仅使用 `/tmp/ctx-audit-dsh-verify` 临时目录并已停止该临时 DSH 进程与清理临时目录。
### 0.3.0-rc.4 热重载与预设兼容性

- 在隔离的临时 `DSH_HOME` 中复现：先挂载 `ptc` Agent → 用 Plugin Manager 安装修复前的包 → 返回 `application: applied`，但**旧** PTC Agent 的 `ctx.tools.getAll(agent)` 抛出 `TOOL_REGISTRY_UNAVAILABLE`；同时新建并绑定 `ptc` 或 `standard` 的 Agent 则正常。修复后（包不再写入 `agent-preset-registry` 行），同样热安装后**旧 PTC 与新 PTC 的 `getAll` 都正常**，`ctx-audit` 预设能挂载并发布工具。已确认「第三方包覆盖 Host 的注册表行」是触发条件之一；未继续追踪 DSH 内部的服务替换机制，也没有修改或热补丁 DSH 安装本身。升级或重启 Host 前，应避免在运行 PTC 长会话的进程中直接热装/热启用第三方插件。
- 旧版本包把 `tool-subagent-list-agents` 子导出写入声明，但当前 `0.3.0-rc.4` 的 `dsh-tool-subagent-control` 只导出 `.`。已移除该失效行；`tool-subagent-control` 主包本身已提供 `list_agents`，隔离启动后的审计预设工具表可确认仍保留它。保留失效声明会让 `ctx-audit` 预设报 `never started`，新会话无法挂载。默认预设不再由本包覆盖：`agent-preset-registry.default` 保持宿主产品值，审计预设作为可选名单项出现；要默认进入审计，请在 DSH 预设设置中选择 **CTX-Audit Auditor**，或由 profile 自身配置决定。
- 本轮只修改插件声明、测试和文档，**不会**热重载用户正在运行的 **web** Host、修改其真实 profile 或伪造会话日志。已在隔离的临时 `DSH_HOME` 验证 Plugin Manager 热安装（`application: applied` → 旧 PTC 正常 → 审计预设可见）；隔离验证不代表当前 live 进程已经恢复。要恢复当前运行的 DSH，需要先通过正常方式停止旧进程再重启；如仍有旧 PTC 会话报错，请重启后新建会话。此前从未成功挂载的 `ctx-audit` 预设现在才会进入可用名单。
