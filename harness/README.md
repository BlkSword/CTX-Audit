# CTX-Audit Public Harness

`harness/` 是 CTX-Audit 的**公共引擎编排脚本**：审计流水线、扫描 / 复核脚本与 CVE 回放。
目前的 **DSH 适配层是独立包 [dsh-ctx-audit](../dsh-ctx-audit/README.md)**（`@local/dsh-ctx-audit`），已不再是 `harness/plugins/` 下的旧 `ctx-audit-web` 包；没有独立 `console/` 应用，也没有 DSH 控制台页面 / 侧栏入口 / iframe / 控制台业务 API。

## 目录

| 路径 | 职责 |
|---|---|
| `dsh-ctx-audit/`（仓库根） | 独立的 DSH 深度适配插件包：发现并启动本机 `ctx-audit`，原生注册工具、/ctx-audit 命令、skill、system prompt、Settings 页会话目标控件与 31 张工具卡 |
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

- **自动发现引擎**：`enginePath` → `CTX_AUDIT_MCP_CMD` / `CTX_AUDIT_BIN` → 工作区 Cargo 输出 `target/{release,fast,debug}/ctx-audit(.exe)` → PATH。默认自动启动 `ctx-audit mcp --read-only`（stdio JSON-RPC MCP），把工具列表转换为 **DSH 原生 `ctx.tools` 定义**（`mcp__ctxaudit__<raw>`）；不再挂任何 `dsh-mcp-client` 行，避免出现重复工具。
- **按会话选目标**：默认用当前会话的 `cwd`；用户可在输入框左侧的 **CTX-Audit 目标控件**选择任一已存在目录，或 `/ctx-audit target <path>`。选择保存在 `<DSH_HOME>/ctx-audit/scopes.json`；桥接层用该目录作为引擎进程 cwd，并把 `project_path` 固定在宿主侧（不向模型暴露该参数）。会话之间相互隔离。
- **原生工具卡**：浏览器插件只注册 `tool.call.toolview`（默认面 31 张：28 高阶 + `read_file` / `list_files` / `finish_analysis`）、`settings.section`（**Settings → CTX-Audit** 状态/重连与工具清单）与 `conversation.input.left`（目标控件）。**没有** `main` 页面、**没有** `sidebar.panellist`、**没有** SPA/iframe/静态资源。
- **默认只读**：`readOnly: true` 时引擎以 `mcp --read-only` 运行且宿主不发布 `report_finding` / `finish_analysis`，共 **29 个只读原生工具**；`tools/pre-execute` 还有只读硬拒绝兜底。`readOnly: false` 时才发布 31 个，`writeApproval` 支持 `off | dangerous | all`（`ask` 走宿主审批）。
- **`/ctx-audit` 命令**：`status` / `reload` / `tools [query]` / `target [path|auto]` / `call <tool> [jsonArgs]` / `help`。`/ctx-audit reload` 重新发现引擎并重连、重扫工具面。
- **随包审计 skill**：`ctx-audit-auditor` 在 `dsh-ctx-audit/skills/` 随包分发并由 `ctx.skills` 运行时注册；`/ctx-audit status` 的 `skills` 字段确认。长方法论文档不塞进系统提示。
- **系统提示**：通过 `ctx.systemPrompt` 注册一个简短 section（工具用法/目标绑定/只读策略），不把整个 skill 塞入提示词。
- **仅 owner HTTP API**：`/ctx-audit/api/status`（GET）、`/ctx-audit/api/reload`（POST）、`/ctx-audit/api/scope?sessionId=…`（GET）、`/ctx-audit/api/scope/set` 与 `/ctx-audit/api/scope/clear`（POST）。路由 `auth:'required'`，peer 必须 `principal.kind==='owner'`（缺失 401，非 owner 403）。只返回状态/目录元数据，**不读文件内容**，没有 `/api/*`、`/ctx-audit-console/*` 或任何业务控制台接口。

完整配置字段、工具面与卸载说明：[dsh-ctx-audit/README.md](../dsh-ctx-audit/README.md)。

## 验证插件

```bash
cd dsh-ctx-audit
npm run link-runtime          # 仅首次/本地测试：把 DSH 安装的 peer 包链接到 dsh-ctx-audit/node_modules（gitignored）
npm test                      # node --test tests/*.test.js：43 项测试
node scripts/verify-schema.mjs --dsh <path to @deepseek-ai/dsh>  # 用真实 DSH Config schema 验证两份 patch 与根 Config
```

2026-12-27 本机（Windows、Node v24.14.0、DSH 0.3.0-rc.4）验证：**43/43 tests pass，0 fail，0 skipped**；真实 DSH schema 检查 **32 rows checked: 27 ok, 5 skipped, 0 failed**；临时 `DSH_HOME` 隔离执行安装脚本，`dsh --profile web --dump-config` 组合成功并确认 `ctx-audit` / `preset-ctx-audit` / `agent-preset-registry`（且无 `ctx-audit-mcp`）；随后在临时隔离 profile 真正启动一次 `dsh web --host 127.0.0.1 --port 0 --no-open`，DSH 启动成功、浏览器 module 清单包含 `@local/dsh-ctx-audit/client.js`，owner 会话的 `GET /ctx-audit/api/status` 返回如实未连接快照（临时环境无引擎二进制，`skills:['ctx-audit-auditor']`），无凭据 401 / 跨源 403；临时进程与目录已清理。未把插件装进用户当前运行的 web profile，也未重启 live DSH。未把插件装进用户当前运行的 web profile，也未重启 DSH。真实引擎二进制在当前环境不可用，端到端测试用编译的临时 Windows shim 驱动假 `ctx-audit` MCP 服务器，**不是**真实 Rust 引擎测量。

## 审计 skill

`dsh-ctx-audit/skills/ctx-audit-auditor/SKILL.md` 是 agent 的执行手册（v3，31 工具面 / 只读 29）：
引擎能力边界、每工具成本与用法、四档主流程、判读纪律、判定标准、输出契约、反模式、协作契约。随插件运行时注册；`/ctx-audit status` 查看 `skills`。旧 `harness/skills/` 副本已移除。

## 公共 / 私有边界

- **公开**：本目录下脚本与 benchmark/prompt 文件。
- **私有**：本地 `harness-private/`、`~/.ctx-audit/private/`、`secrets.env`、方法论台账，不进入公开仓库。
- 私有内容通过环境变量 / Pipeline 配置 / DSH_HOME overlay 注入；原始私有用法文档已随旧 launcher/template 一并移除，`harness/bin/pipeline.sh` 环境变量说明留在脚本头部。

---

用法与前版差异以本文件和 [dsh-ctx-audit/README.md](../dsh-ctx-audit/README.md) 为准；根 [README.md](../README.md) / [README_EN.md](../README_EN.md) 给出总览。
