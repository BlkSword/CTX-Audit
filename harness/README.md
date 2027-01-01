# CTX-Audit Public Harness

`harness/` 是 CTX-Audit 的公共引擎编排脚本。DSH 适配层是独立的 [dsh-ctx-audit](../dsh-ctx-audit/README.md) 插件包；无独立 console，无 DSH 控制台页面/侧栏/iframe。

## 当前 DSH 插件行为

- **启动不连接引擎**：apply 阶段不发现、不 spawn、不握手；工具代际为空。只有 Settings → CTX-Audit 的“连接”按钮（POST /ctx-audit/api/connect）或审计预设中的 /ctx-audit connect 才手动发现并启动本机 ctx-audit mcp --read-only。断开按钮/POST /ctx-audit/api/disconnect 清空工具代际并关闭引擎池。
- **唯一可更换的全局工作区**：所有审计会话/子代理共用。Settings → CTX-Audit 输入现存目录，或用只列目录元数据的目录浏览（allowedRoots 约束）选择后保存；也可 /ctx-audit workspace <path>。保存原子写入 <stateDir>/host-settings.json 并断开旧连接，需要用户再点“连接”才生效，不自动重连。工具桥将当前工作区作为 project_path（不在模型 schema）并用它作为引擎 cwd。
- **可编辑引擎路径**：Settings 可保存现存可执行文件路径（也可留空恢复手动自动发现 CTX_AUDIT_MCP_CMD/CTX_AUDIT_BIN → workspace Cargo 输出 → PATH）；变更后断开旧连接，等待手动连接。
- **已移除输入框目标选择器及旧按会话体系**：conversation.input.left/CtxTargetPicker、按会话 scope、父会话继承、快速候选、收藏/最近、/scope*、/picker/*、/target/validate API 全部不存在。浏览器只注册 settings.section 与 31 张 tool.call.toolview 卡。
- **预设隔离**：只有可选审计预设 CTX-Audit Auditor 内的 scoped companion (@local/dsh-ctx-audit/audit-tools) 才在预设自己的 ctx.tools 注册 29/31 个工具、/ctx-audit 命令、ctx-audit-auditor skill、提示；默认 readOnly 29 个，写工具硬拒绝；standard/其他预设无 CTX。根工具无 CTX。工具面只有在手动 connect 后才出现，disconnect 后撤回。
- **命令**：/ctx-audit [status|connect|disconnect|workspace [path]|tools [query]|call <tool> [jsonArgs]|help]；reload/refresh 为 connect 别名，已移除 target/use。
- **仅 owner API**：status(GET)、connect(POST)、disconnect(POST)、settings(POST，workspace?/enginePath?)、fs/list(GET，仅目录元数据且 allowedRoots 限制)。缺 peer→401、非 owner→403、错误方法→405、cache-control:no-store；无文件内容读取，无 console 业务 API。
- **专用卡片/双语**：meta v2 lossless JSON、扫描/surface 分类、覆盖/路由/链/闸门等专用卡；en/zh 词典 key 完整一致。设置页和卡片不自动轮询或连接；点击“连接”才发 POST connect。

配置默认、接口、完整验证边界见 [插件 README](../dsh-ctx-audit/README.md)。

## 安装

```bash
cargo build --release
./harness/bin/install-dsh-plugin.sh
# 指定：DSH_PROFILE=web DSH_HOME=... CTX_AUDIT_MCP_CMD=/abs/path/ctx-audit
```

脚本只改目标 profile 的 package.json（注册 bundle）并复制插件到其 node_modules，--dump-config 校验组合；不会改 home-wide patch 或重启 DSH。安装后**手动**打开 Settings → CTX-Audit 点击“连接”；可在同页更换工作区与可执行路径。

## 验证状态

- Windows 本轮（2026-12-31，Node v24.14.0，DSH 0.3.0-rc.4）：单元 **47/47 pass，0 fail，0 skipped**；schema **31 rows: 26 ok / 5 skipped / 0 failed**；假 MCP shim 的真实 spawn e2e 验证默认零工具、手动 connect 后 29、保存 workspace 后断开并持久化、再手动 connect 使用新 cwd、/ctx-audit connect 与 disconnect；暂无 Windows 真实 Rust 引擎二进制。
- 2027-01-01 真实 Linux 测试机复验 cd446d2（真实 ctx-audit 0.2.1 + 隔离 DSH 0.3.0-rc.4）：启动默认 disconnected/0 工具且无真实 ctx-audit mcp 子进程；连接前 standard 32 工具 0 CTX、audit 与子代理 26 内置/0 CTX 但 audit skill+命令已在 scope；POST /ctx-audit/api/connect 后 audit+child 各 55 个工具含 29 CTX，真实 ToolsService.execute 在 fixture 跑 read_file/coverage_summary/slice_backward/scan_code --mode deep/pr_drift_gate 等得到真实内容/证据并带严格 JSON meta；read_only 拒绝 report_finding。Settings workspace fixture→targetA→targetB：保存即断开至 0 工具、不自动重连；手动 POST connect 后才恢复 29 工具，read_file 父与子代理分别读到 MANUAL_TARGET_A / MANUAL_TARGET_B marker 且 meta.lines 对应变化，证明真实引擎 cwd/project_path 是唯一全局工作区；重启后持久化 targetB、connected:false/toolCount:0/无子进程，手动 connect 才恢复。旧 /scope、/picker 404，/reload 405。临时 /tmp/ctx-audit-manual-verify 与临时进程清理，SSH helper 删除，Windows live profile 插件仍 disabled。

skill dsh-ctx-audit-auditor 只在审计预设作用域注册；规则已同步为手动连接、唯一全局工作区和无输入框控件。
