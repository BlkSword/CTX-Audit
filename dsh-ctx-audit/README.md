# @local/dsh-ctx-audit

CTX-Audit 的 DSH 深度适配插件（独立包，版本 0.2.1，兼容 DSH 0.3.0-rc.4，Node ≥22）。宿主半区仅在显式手动操作时连接本机 ctx-audit。审计预设内的 scoped companion 只在 CTX-Audit Auditor 预设作用域注册工具、/ctx-audit 命令、随包 skill 与系统提示。输入框里没有目标选择控件；Settings → CTX-Audit 提供可更换、持久化的唯一全局审计工作区与可执行文件路径。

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

2026-12-31 上一轮真实 Linux 测试机验证（真实 ctx-audit 0.2.1 + 真实 DSH 0.3.0-rc.4，在临时 /tmp/ctx-audit-dsh-verify，与当前 Windows live 无关）：真实 MCP 握手/29 个只读工具/env、真实 ToolsService.execute 执行 read_file/coverage_summary/slice_backward/scan_code --mode deep/pr_drift_gate、standard 预设 0 CTX 工具而 audit 与子代理各 29 个 CTX 工具及命令/skill、真实文件 marker 验证目标 cwd、reload 后 scoped 工具仍 29；发现并修复 lossless meta 与 surface 分类问题。**本轮手动连接/可编辑全局工作区改动尚未重新在测试机上跑真实引擎端到端**；只完成 Windows 单元与假 spawn 引擎验证。测试机临时进程/目录在上一轮已停止清理。Windows live web profile 的插件 bundle 仍 disabled，live PID 未变，本轮未重装/启用/重启 live DSH。
