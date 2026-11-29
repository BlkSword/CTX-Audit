# CTX-Audit 0.2.0 Release Notes

## Overview

本版本把「引擎」和「跑引擎的 agent」之间那段空档补上了，并把控制台从「能看」推进到「能配、能追、能判断」。

三条主线：

- **最小运行时 `ctxh`**：审计只需要 base + headless，实测 **254 MB**（对比完整 DSH 的 1,165 MB），宿主不必装全局 DSH；
- **控制台可配可追**：新增 Agent 运行时页（模型路由 / API key / 发起一轮 / 会话过程），并给 CLI 结果加了缓存——切页从秒级降到毫秒级；
- **工具面修复**：符号定位与注解归属两个会指错代码位置的缺陷已修，`audit_brief` 直接给出可填空的报告骨架。

自 v0.1.0 以来共 20 个提交。

## Highlights

- **`ctxh` 最小运行时**：`harness/bin/ctxh-install.sh` 装 `@deepseek-ai/dsh-base` + `dsh-headless` + 本仓库的 preset / MCP 行 / skill，约 254 MB，自带瘦 CLI，无 Web 面
- **Agent 运行时页**：provider / model / reasoningEffort / 启动器 / DSH home / API key 可视配置；模型经环境变量交给运行时，切换模型不需要改 profile
- **会话过程可视化**：直接解析 agent 自身的会话日志（zstd JSONL），逐条展示推理、工具调用、工具结果与注入上下文
- **控制台结果缓存**：同一 (工作区, argv) 在 TTL 内复用；`overview` 从 16.3s 降到 8ms（慢工作区），229ms 降到 3ms（普通项目）
- **不再写入被审项目**：`audit` 的产物改落控制台状态目录，读取一个项目不会在它里面留下任何东西
- **导航按使用者分组**：审计 / CI·PR / 运行时三组，载荷档位与报告降为页内分页
- **`audit_brief` 返回 `report_skeleton`**：契约字段与引擎已知事实同源，`engine_blindness` 由引擎预填

## Bug Fixes

### 符号定位

`slice_backward` 只给 `symbol` 而不给 `line` 时，`target_line` 为 `null`，函数归属会落到文件末尾的最后一个定义上（实测落到类名）。

原因有二：缺省时定位点退到文件末尾；且 Java/JS 方法没有 `def` 关键字，**根本不进符号索引**，查不到就只能取最后一条。

现在先查索引，查不到再用切片自己的函数头解析器逐行扫描；新增 `target_line_source`（`line` / `symbol` / `file_end`）如实说明来源，并按解析出的符号确定归属。

### 注解行归属

`trace_params` 取「不大于目标行的最近定义」，会把方法的注解与文档注释判给**上一个**方法（实测 `@RequestMapping` 行被解析成上一個方法，后续参数流结论全跟着错）。

现在：目标行到下一个定义之间若只有空白、注解或注释（窗口有上界），就归下一个定义。

### 工具响应载荷

- 只截 `data` 里的数组，不截 `provenance`（实测占载荷 71%）；
- 数组截断对单个超长字符串无效（`detail=code` 的 `code` 是整段代码）；
- 度量用紧凑序列化，而线上走 `to_string_pretty`。

三者叠加导致响应标着 `truncated_by_budget` 却仍然超预算（67,169 字符 vs 65,536）。现在按上线口径度量，逐级截断同时作用于数组、`provenance` 与超长字符串，并上报 `provenance_total` / `provenance_kept` / `string_cap_chars`。

## New Features

### 最小运行时

- `harness/profiles/ctxh/`：只依赖 base + headless 的 profile，provider / model / effort 全部可用环境变量覆盖
- `harness/bin/ctxh`：启动器，解析 `CTXH_HOME` 并优先使用 profile 内的瘦 CLI
- `harness/bin/ctxh.cmd`：Windows 外壳，优先 Git Bash（PATH 上的 `bash` 常常是 WSL）
- `harness/bin/ctxh-install.sh`：安装脚本，处理 peer 依赖与 `@local/*` bundle 复制的顺序问题

### 控制台

- Agent 运行时页：LLM 路由配置、会话过程时间线、发起一轮
- 结果缓存与 `refresh=1` 穿透；`/health` 上报缓存状态
- 导航分组与页内分页
- 顶栏把「引擎证据」与「判定」拆成两个计数器
- 一键审计的分析产物改落控制台状态目录

### 工具面

- `audit_brief` 新增 `report_skeleton`，字段与审计 skill 的输出契约一一对应
- `slice_backward` 新增 `target_line_source`

## Compatibility

- **CLI 命令无增删**，参数无破坏性变化；
- **MCP 工具面不变**（25 高阶 + 3 基础；只读 26）；
- 新增字段均为**向后兼容的附加字段**（`report_skeleton`、`target_line_source`、`provenance_total` 等）；
- `audit` 的产物默认位置不变，但控制台调用时改用绝对路径指向自身状态目录。

## Upgrade notes

- 控制台新增的 Agent 运行时页需要一个可用的 agent 启动器（`ctxh` 或 `dsh`）与 API key；
- Windows 上若没有 Git Bash，`ctxh.cmd` 会退回到 PATH 上的 `bash`；
- 缓存默认 TTL 120 秒，可用 `CTX_CONSOLE_CACHE_TTL_MS` 调整。
