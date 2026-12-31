# CTX-Audit Public Harness

`harness/` 是 CTX-Audit 的**公共引擎编排脚本**：审计流水线、扫描 / 复核脚本与 CVE 回放。
目前的 **DSH 适配层是独立包 [dsh-ctx-audit](../dsh-ctx-audit/README.md)**（`@local/dsh-ctx-audit`），已不再是 `harness/plugins/` 下的旧 `ctx-audit-web` 包；没有独立 `console/` 应用，也没有 DSH 控制台页面 / 侧栏入口 / iframe / 控制台业务 API。

## 目录

| 路径 | 职责 |
|---|---|
| `dsh-ctx-audit/`（仓库根） | 独立的 DSH 深度适配插件包：宿主发现并启动本机 `ctx-audit`；只有可选审计预设内的 scoped companion 才在预设作用域注册工具、/ctx-audit 命令、skill、system prompt；双语 Settings 页、仅审计预设会话显示的目录控件（继承/浏览/收藏/最近/校验）与 31 张专用工具卡 |
| `harness/bin/pipeline.sh` | 一键流水线（coverage→chains→ui→authz→scan→gate→history→drift→report） |
| `harness/bin/audit-metric.sh`, `history-digest.mjs`, `build-fast.sh` | 历史指标、摘要、本地快速构建 |
| `harness/bin/cve-replay.sh` | 7-CVE 回放基准 |
| `harness/bin/install-dsh-plugin.sh` | 把 `@local/dsh-ctx-audit` 装入指定 DSH profile（不改 home-wide patch） |
| `harness/benchmarks/`, `harness/prompts/` | 回放清单 / 提示词例子 |

模板 profiles、旧 launcher `ctx-audit-dsh`、旧 `run-*.sh`、旧三面契约脚本与截图都已随独立控制台一起**删除**；不由 DSH 的纯 CLI 用法直接使用 `ctx-audit`。

## 安装 DSH 原生适配插件

先构建引擎，再把**仓库根的独立插件包**装进一个已存在的 DSH profile（默认 `web`）。无需构建任何前端资源或 console：

```bash
cargo build --release
./harness/bin/install-dsh-plugin.sh
# 可指定：DSH_PROFILE=web DSH_HOME=${DSH_HOME:-$HOME/.dsh} CTX_AUDIT_MCP_CMD=/abs/path/ctx-audit
```

脚本只修改目标 profile 的 `package.json`（把 `@local/dsh-ctx-audit` 放入 `dsh.profile.bundles` 并写 `dependencies`）、复制插件到该 profile 的 `node_modules`，并运行 `dsh --profile <name> --dump-config` 确认 `ctx-audit` 行、`preset-ctx-audit` 预设与 `agent-preset-registry` 已进入组合树；失败恢复备份。**不**修改 `%USERPROFILE%\.dsh\profiles\web` 的 live 用户 profile（除非用户自己以默认参数运行安装脚本），也**不**重启 DSH。插件包本身没有运行时 npm 依赖、没有构建步骤；本地 `dsh-ctx-audit/node_modules` 只是开发时通过 `scripts/link-runtime-packages.mjs` 指向已安装 DSH runtime 的 peer 链接，安装脚本不会复制它。

## 插件行为（一步了解）

- **自动发现引擎**：`enginePath` → `CTX_AUDIT_MCP_CMD` / `CTX_AUDIT_BIN` → 工作区 Cargo 输出 `target/{release,fast,debug}/ctx-audit(.exe)` → PATH。默认自动启动 `ctx-audit mcp --read-only`（stdio JSON-RPC MCP），通过 `ctxAuditHost` 服务发布不可变工具代际；由 `presets/ctx-audit.patch.yml` 里的 **scoped companion `ctx-audit-tools` (`@local/dsh-ctx-audit/audit-tools`)** 在审计预设自己的 `ctx.tools` 作用域注册（`mcp__ctxaudit__<raw>`，普通/其他预设会话无 CTX 工具，子代理继承预设）；不再挂任何 `dsh-mcp-client` 行，避免重复工具。
- **按会话选目标并沿父会话继承**：解析顺序是本会话显式覆盖 → `parentSession` 链上最近显式覆盖 → 本会话 `cwd` → `defaultTarget`/`workspace`/allowedRoot；可选 `allowedRoots` 限制所有来源（realpath 前缀边界），越界返回 403/命令拒绝。输入框左侧 **CTX-Audit 目标控件只在审计预设会话显示**（scope API `available:true`）；支持显式/继承状态、快速候选、收藏/最近（`<stateDir>/targets.json`，本机 owner 私有、有界）、目录元数据浏览（只列目录名/路径，不含文件内容）、实时路径校验（防抖）、跟随 cwd。选择保存在 `<DSH_HOME>/ctx-audit/scopes.json`；桥接层用有效目录作为引擎进程 cwd，并把 `project_path` 固定在宿主侧（不向模型暴露该参数）；子代理/PTC 沿用 `exec.agent` 解析；单会话覆盖不影响其他会话。
- **原生专用工具卡与双语**：浏览器插件只注册 `tool.call.toolview`（31 张 keyed：coverage/triage、routes、candidate chains/dossier、PR gate、scan、slice、file/files、write、payload/generic 专用摘要，从 ≤2200 字符的 meta v2 画计数/表格/判决徽标，可展开原始输出）、`settings.section`（**Settings → CTX-Audit** 状态/重连、工具清单、预设内可见与 allowedRoots 提示）与 `conversation.input.left`（仅审计预设显示的目标控件）。全部英文+中文词典。**没有** `main` 页面、**没有** `sidebar.panellist`、**没有** SPA/iframe/静态资源。
- **默认只读**：`readOnly: true` 时引擎以 `mcp --read-only` 运行且宿主不发布 `report_finding` / `finish_analysis`，共 **29 个只读原生工具**；`tools/pre-execute` 还有只读硬拒绝兜底。`readOnly: false` 时才发布 31 个，`writeApproval` 支持 `off | dangerous | all`（`ask` 走宿主审批）。
- **`/ctx-audit` 命令**：`status` / `reload` / `tools [query]` / `target [path|auto]` / `call <tool> [jsonArgs]` / `help`。`/ctx-audit reload` 重新发现引擎并重连、重扫工具面。
- **随包审计 skill**：`ctx-audit-auditor` 在 `dsh-ctx-audit/skills/` 随包分发，由 scoped companion 在审计预设作用域注册（不在全局注册）；`/ctx-audit status` 的 `skills` 字段确认。长方法论文档不塞进系统提示。
- **系统提示**：companion 在审计预设作用域通过 `ctx.systemPrompt.section` 注册一个简短 section（工具用法/目标绑定/只读策略），不把整个 skill 塞入提示词。
- **仅 owner HTTP API**：`/ctx-audit/api/status`（GET）、`/ctx-audit/api/reload`（POST）、`/ctx-audit/api/scope?sessionId=…`（GET）、`/ctx-audit/api/scope/set` 与 `/ctx-audit/api/scope/clear`（POST）、`/ctx-audit/api/fs/list?path=…`（GET，目录元数据，受 allowedRoots 约束）、`/ctx-audit/api/picker/prefs`（GET）、`/ctx-audit/api/picker/toggle`（POST，收藏/最近）、`/ctx-audit/api/target/validate`（POST，实时校验）。路由 `auth:'required'`，peer 必须 `principal.kind==='owner'`（缺失 401，非 owner 403）。只返回状态/目录元数据与路径校验，**不读文件内容**，没有 `/api/*`、`/ctx-audit-console/*` 或任何业务控制台接口。

完整配置字段、工具面与卸载说明：[dsh-ctx-audit/README.md](../dsh-ctx-audit/README.md)。

## 验证插件

```bash
cd dsh-ctx-audit
npm run link-runtime          # 仅首次/本地测试：把 DSH 安装的 peer 包链接到 dsh-ctx-audit/node_modules（gitignored）
npm test                      # node --test tests/*.test.js：54 项测试
node scripts/verify-schema.mjs --dsh <path to @deepseek-ai/dsh>  # 用真实 DSH Config schema 验证两份 patch 与根 Config
```

2026-12-29 本机（Windows、Node v24.14.0、DSH 0.3.0-rc.4）验证：**57/57 tests pass，0 fail，0 skipped**；真实 DSH schema 检查 **31 rows checked: 26 ok, 5 skipped, 0 failed**（子路径 scoped companion 跳过）；在临时隔离 `DSH_HOME` 复制插件并真实启动 `dsh web --host 127.0.0.1 --port 0 --no-open` + 临时编译假 MCP shim：`--dump-config` 含 `ctx-audit`、`preset-ctx-audit` 及其插件子行 `ctx-audit-tools`（`@local/dsh-ctx-audit/audit-tools`）；owner `GET /ctx-audit/api/status` 返回 connected:true / toolCount:29 / skills:['ctx-audit-auditor']；boot HTML 包含 `@local/dsh-ctx-audit/client.js`；`/api/reload` 后仍 29；无凭据 401、跨源 403、错误方法 405、无效目录 400；`/api/fs/list`、`/api/picker/prefs`、`/api/picker/toggle`、`/api/target/validate` 均已在隔离环境走通。**真实 AgentPresetRegistry 隔离作用域实测**（临时 probe 不入仓）：用真实 `agents.create` + `agentPresets.mount` 创建 standard 与 ctx-audit 两个实时 Agent，读取各自真实工具层：standard 33 个工具无任何 CTX；ctx-audit 56 个工具含 29 个只读 `mcp__ctxaudit__*`；根 `ctx.tools` 仅 4 个内置 `team_task_*`；scope API 对 standard 返回 `available:false,presetId:'standard'`，对 ctx-audit 返回 `available:true,presetId:'ctx-audit'`；修改 scope/set 与收藏/最近在真实 DSH 成功。临时隔离进程已停止，未安装进用户当前运行的 live `web` profile（其插件仍 disabled），未启用/重装/重启 live DSH。真实 Rust 引擎二进制在本机仍不可用；端到端是编译的临时 Windows shim 驱动假 `ctx-audit` MCP 服务器，不是真实 Rust 引擎测量。

2026-12-31 真实 Rust 引擎（测试机临时 `/tmp/ctx-audit-dsh-verify`，DSH 0.3.0-rc.4 + `ctx-audit 0.2.1`）：DSH 实际连接并读取 29 个只读 CTX 工具（无写工具），标准预设 32 工具 0 CTX、审计预设与子代理各 55 工具含 29 个 CTX 且命令/skill 仅审计作用域；真实 `ToolsService.execute` 执行 `read_file`/`coverage_summary`/`slice_backward`/`scan_code`/`pr_drift_gate` 等，父会话 targetA → 子代理继承 → 子覆盖 targetB → 清除恢复继承通过真实文件标记验证。实测暴露并修复两处真实兼容性问题：`presentationMeta` 曾有 `undefined` 非 lossless JSON（DSH `tools.execute` 拒为 invalid output，已修复 + 回归）；`template_sinks/authz_candidates` 误归 `scan` 族，现为 `surface`。补丁后单元测试 **57/57 pass**。临时 Node24/DSH/隔离目录已停止清理，不影响测试机其他仓库和 Windows live DSH。

## 审计 skill

`dsh-ctx-audit/skills/ctx-audit-auditor/SKILL.md` 是 agent 的执行手册（v3，31 工具面 / 只读 29）：
引擎能力边界、每工具成本与用法、四档主流程、判读纪律、判定标准、输出契约、反模式、协作契约。随插件运行时注册；`/ctx-audit status` 查看 `skills`。旧 `harness/skills/` 副本已移除。

## 公共 / 私有边界

- **公开**：本目录下脚本与 benchmark/prompt 文件。
- **私有**：本地 `harness-private/`、`~/.ctx-audit/private/`、`secrets.env`、方法论台账，不进入公开仓库。
- 私有内容通过环境变量 / Pipeline 配置 / DSH_HOME overlay 注入；原始私有用法文档已随旧 launcher/template 一并移除，`harness/bin/pipeline.sh` 环境变量说明留在脚本头部。

---

用法与前版差异以本文件和 [dsh-ctx-audit/README.md](../dsh-ctx-audit/README.md) 为准；根 [README.md](../README.md) / [README_EN.md](../README_EN.md) 给出总览。
