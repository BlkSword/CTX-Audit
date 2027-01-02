# @local/dsh-ctx-audit

CTX-Audit 的 DSH 深度适配插件（独立包，版本 0.3.0，兼容 DSH 0.3.0-rc.4，Node ≥22）。宿主半区仅在显式手动操作时连接本机 ctx-audit。审计预设内的 scoped companion 只在 CTX-Audit Auditor 预设作用域注册工具、/ctx-audit 命令、随包 skill 与系统提示。输入框里没有目标选择控件；Settings → CTX-Audit 提供可更换、持久化的唯一全局审计工作区与可执行文件路径。

## 当前行为

- 无自动连接：apply 只建立服务、状态与 Settings API，不发现引擎、不 spawn ctx-audit mcp、不握手，工具代际为空。只有 Settings → CTX-Audit 的“连接”按钮（POST /ctx-audit/api/connect）或 /ctx-audit connect 才手动连接。
- 断开连接：Settings 按钮、POST /ctx-audit/api/disconnect 或 /ctx-audit disconnect 清空 scoped 工具并关闭引擎池。
- 唯一全局工作区：所有审计会话/子代理共用一个 owner 管理的 workspace。Settings → CTX-Audit 可编辑并保存；目录浏览器只列目录元数据（名称/路径/是否允许/是否当前），不读文件内容。保存会原子写入 <stateDir>/host-settings.json 并断开旧引擎连接；需用户再点“连接”才生效。审计预设会话也可 /ctx-audit workspace 或 /ctx-audit workspace <path>，保存同样不自动重连。
- 可编辑引擎路径：Settings 可保存现存可执行文件路径，或留空恢复手动连接时的自动发现；更改后断开旧连接，等用户手动连接。
- allowedRoots：静态配置（相对配置时 workspace 解析）；非空时新工作区必须位于某个允许根的现存子目录内。保存越界返回 403；命令与目录浏览都拒绝；旧工作区保存值不满足当前 allowedRoots 时回退到配置工作区。空数组表示任意现存目录。
- 工具与预设隔离：preset-ctx-audit 的 scoped companion (@local/dsh-ctx-audit/audit-tools) 在 preset 自己的 ctx.tools 注册 29/31 个工具（默认 readOnly=true 隐藏/拒绝写工具 report_finding、finish_analysis）；命令、skill、systemPrompt section 也仅在该预设作用域。standard 或其他预设看不到 CTX 工具；审计预设子代理继承该作用域。连接前或断开后工具代际为空。
- Settings API 仅 owner：peer 未定义 401，非 owner 403，错误方法 405，JSON 响应 cache-control:no-store。无 main 页面、sidebar、iframe、SPA、静态资源或 console API。

## HTTP API

| 方法 | 路径 | 行为 |
|---|---|---|
| GET | /ctx-audit/api/status | 连接/连接中、引擎路径/来源/版本、workspace、settings、allowedRoots、policy、tools 摘要、skills、lastError/lastSync；不触发连接 |
| POST | /ctx-audit/api/connect | 仅此 HTTP 入口手动发现、握手并发布工具代际 |
| POST | /ctx-audit/api/disconnect | 清空工具代际、关闭引擎池 |
| POST | /ctx-audit/api/settings | body {workspace?} 与/或 {enginePath?}：现存目录/文件校验、allowedRoots 403；原子保存；workspace/enginePath 变化会断开并清空工具（不自动重连） |
| GET | /ctx-audit/api/fs/list?path=… | Settings 工作区目录选择器元数据：name,path,allowed,selected；最多 120 个子目录，parent；现存且 allowedRoots 内（400/403） |

已整体移除：conversation.input.left 槽位与 CtxTargetPicker、/scope、/scope/set、/scope/clear、/picker/prefs、/picker/toggle、/target/validate API；旧的按会话 scope、favorites、recent、quick picks、父会话目标继承、defaultTarget/targets 配置。设置页不自动轮询连接；点击“连接”才会 POST。

## 配置默认（cordis.patch.yml）

- enginePath: "" — 静态起始路径；空则手动连接时自动发现 CTX_AUDIT_MCP_CMD / CTX_AUDIT_BIN → workspace Cargo 输出 → PATH（Settings 保存的路径优先）
- workspace: "" — 初始全局工作区；空=apply 时 process.cwd()；保存过的运行时设置重启时优先
- allowedRoots: [] — 现存目录根；相对初始 workspace 解析
- serverName: ctxaudit、readOnly: true、writeApproval: "off"、disabledTools: []、maxTools: 64、legacyTools: false
- toolCallTimeoutMs: 600000、maxResultChars: 0、maxEngineProcesses: 4、deferToolLoading: false、promptSection: true、publishSkills: true、stateDir: ""
- 不再有 autoStart / failOnStartupError / defaultTarget / targets；连接无自动路径（只剩手动入口）。

## 命令与 skill

/ctx-audit [status|connect|disconnect|workspace [path]|tools [query]|call <tool> [jsonArgs]|help]。connect 的别名 reload/refresh；已移除 target/use。skill ctx-audit-auditor 随包注册在审计预设作用域；其环境段已更新为手动连接、唯一全局工作区和无输入框选择。

## 结果与专用卡片

引擎响应通常是人类可读摘要 + 完整 JSON envelope（data/provenance/uncertainty）。DSH output.render 渲染文本，presentationMeta v2 给浏览器专用卡片（≤2200 字符，最多 5 条短预览行）：coverage/triage/routes/route/assert/chains/dossier/gate/scan/surface/drift/slice/payload/file/files/write/generic。真实 read_file 无 range 时原本出现 undefined 的 lineStart/lineEnd，真实 DSH 0.3 以 lossless JSON 校验拒收；losslessPresentationMeta 递归清理 undefined/非有限值。template_sinks/authz_candidates 是独立 surface 家族，不与 scan_code 混淆。原始完整输出保留可展开。英文和中文词典 key 集合完全一致且无硬编码 CJK 标签。浏览器仅注册 settings.section 与 31 个 tool.call.toolview key。

## 验证记录

2026-12-31 本轮（Windows Node v24.14.0，DSH 0.3.0-rc.4）：单元测试 **47/47 pass，0 fail，0 skipped**；真实 DSH schema 检查 31 rows: 26 ok / 5 skipped / 0 failed。含默认 manual-only（不发现/不建 pool/不注册工具，GET status 不连接）；POST connect 才连接；disconnect 清空；Settings 保存全局 workspace/enginePath 并断开、重启优先、损坏容错、allowedRoots 校验；客户端不含目标选择器/旧 scope API；假 MCP 引擎经临时 .NET shim 的 Windows e2e 通过：默认零工具，手动 connect 后 29 个只读工具，保存新工作区后断开，重新手动连接后实际工具调用使用新工作区 cwd，其他会话共享同一全局工作区，/ctx-audit connect 与 disconnect 生效。当前 Windows 环境仍没有真实 Rust 引擎二进制，假引擎仅验证协议/路由/UI。

### 2027-01-01 真实测试机复验（cd446d2 手动连接/全局工作区版本，真实 ctx-audit 0.2.1 + 真实 DSH 0.3.0-rc.4）

在测试机临时目录 /tmp/ctx-audit-manual-verify 用 portable Node 24.22.3 + 隔离 DSH_HOME + 临时 npm 安装 DSH 0.3.0-rc.4，将 cd446d2 提交的插件包（git archive 只含 dsh-ctx-audit）解包进隔离 profile。真实引擎使用测试机上可执行的 /root/c10-work/target/release/ctx-audit（ctx-audit 0.2.1），没有重新编译该机器的 Cargo 源码，也没有改它的其他仓库/进程；一个无关的并发 triage 进程从未被操作。临时目录与临时进程在验证完后清理（上一轮曾遗留的隔离 DSH 进程也经 /proc cmdline/cwd/environ 确认为旧测试后终止）。

验证结果：
- **默认不连接（真实引擎已有且 CTX_AUDIT_BIN 指向它时）**：启动后第一次 owner GET /ctx-audit/api/status 为 connected:false, connecting:false, toolCount:0, tools:[], engine.path:null, lastError:null, manualConnect:true；DSH 主进程下没有 ctx-audit mcp 子进程，进程表也没有我们的 ctx-audit mcp。无凭据 401、跨源 403、错误方法 405、POST /api/reload 返回 405、旧 /api/scope 与 /api/picker/prefs 返回 404；boot HTML 含本地 client 模块。
- **连接前的真实 Agent 作用域**：真实 AgentRegistry.create + AgentPresetRegistry.mount + composeFrom 创建 standard、ctx-audit 与审计子代理。standard 32 个内置工具 0 个 CTX；ctx-audit 与子代理各 26 个内置工具、0 个 mcp__ctxaudit__*（工具代数 seq=0 且未连接），但 ctx-audit/子代理的 scope 已有 /ctx-audit 命令和 ctx-audit-auditor skill；standard 没有这二者。真实 ToolsService.execute 对 CTX 工具返回 unknown tool（skill/命令在作用域内是设计行为）。
- **POST /ctx-audit/api/connect 手动连接真实引擎**：返回 connected:true, toolCount:29, engine.version:"ctx-audit 0.2.1", protocol:"2024-11-05", lastError:null；DSH 主进程下出现真实 /root/c10-work/target/release/ctx-audit mcp --read-only。连接后下一轮真实工具层观测：ctx-audit Agent 与继承同一预设的子代理各 **55 个工具中 29 个 mcp__ctxaudit__***；standard 仍 32 个 0 CTX；根工具只有内置 team_task_*。
- **真实 ToolsService.execute 经插件运行真引擎**（在特意准备的 fixture 工作区）：read_file 父代理与子代理均成功并返回含 MANUAL_FIXTURE_MAIN 的真实文件内容 + 严格可序列化 file meta v2；coverage_summary 返回真实 method_routes:2/uncovered:2/files_indexed:2/blindness:["auth_chain_missing"]；slice_backward 返回真实代码窗口与 meta；scan_code --mode deep 返回真实高危 Command Injection（AstTaintScanner）候选；pr_drift_gate 返回真实 block 决定（exitCode:2, new_unauthenticated_route GET /b）；template_sinks 返回 surface v2 meta。只读模式下 report_finding 被真实错误拒绝；standard 调 CTX 工具 unknown tool；真实引擎的验证失败/缺少文件提示如实作为 isError 反馈（不伪造结论）。
- **真实工作区更换、自动断开、持久化与手动重连**：在 fixture 连接时状态 connected:true, tools:29；调用 owner POST /ctx-audit/api/settings {"workspace":".../targetA"} 返回 changed:true→旧连接自动断开（connected:false, toolCount:0）、host-settings.json 写入 targetA、真实 tool layer 从 29 个 CTX 降为 0 个；等待后仍 disconnected/0（不会自动重连）。显式 POST connect 后 API workspace=targetA、29 个工具恢复，真实 read_file 父与子代理内容以 // MANUAL_TARGET_A 开头。随后 POST disconnect 清空工具（aud/child/std 的 CTX 工具为 0），再 POST settings workspace=targetB → 等待保持 disconnected、工具 0；仅显式 POST connect 后才恢复 29 个工具，真实 read_file 父与子代理以 // MANUAL_TARGET_B 开头（5 行 vs targetA 4 行，meta.lines 同步变化），证明引擎实际 cwd/project_path 随全局工作区改变；子代理共用同一全局工作区，没有按会话目标。非法/不存在工作区返回 400 且不改设置。
- **重启持久化**：停止临时 DSH 后重新启动（不加载 probe），owner status 显示 workspace=/tmp/.../targetB、connected:false、toolCount:0、engine.path:null，同样没有真实 ctx-audit 子进程；等待后仍不自动连接；此时显式 POST connect 才出现真实 ctx-audit mcp --read-only 子进程并返回 connected:true/toolCount:29，workspace targetB。证明保存的 workspace 跨 host 启动持久化，且启动仍纯手动。
- 清理：验证结束显式 POST disconnect 后子进程消失；停止并确认所有由本临时 DSH_HOME/目录启动的进程退出，删除 /tmp/ctx-audit-manual-verify（含临时 DSH/node24/probe）；临时 SSH helper 与凭据辅助文件已从本机临时目录删除。**没有在 Windows live web profile 启用/重装/重启插件，也没有动测试机上的其他 Cargo/triage 进程与仓库。**

本轮真实测试机端到端使用上一轮同样的真实可执行文件；没有新的 Rust 源码提交参与验证（cd446d2 只改插件与文档/测试）。Windows 本机测试 **47/47**、真实 DSH schema **31 rows: 26 ok / 5 skip / 0 fail**，Windows live DSH 仍保持 disabled。
