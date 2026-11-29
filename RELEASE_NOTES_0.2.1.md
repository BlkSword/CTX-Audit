# CTX-Audit 0.2.1 Release Notes

## Overview

本版本修的是**「能跑起来，但跑得不对」**的那一类问题：agent 的工作目录、配置的层次、会话的连续性，以及一个被配置了却从未生效的审计人格。

自 v0.2.0 以来共 3 个提交。

## Highlights

- **Agent 的工作目录改由服务端按工作区解析**，不再信任客户端传入的路径——审计的永远是选中的项目；
- **配置分两级**：全局默认 + 工作区覆盖，界面明确标出当前是「继承全局」还是「本工作区覆盖（哪些字段）」；
- **支持续聊**：单次任务新建会话，勾选「继续所选会话」带 `--session-id` 续上一轮，模型能看到之前的推理与工具结果；
- **审计人格真正生效**：headless 组合不会选择 agent preset，启动器改为把人格作为任务的前置指令注入，文本从 preset 自身抽取。

## Fixes

### agent 工作目录

控制台此前把 cwd 交给客户端决定，一次运行可能审计控制台自己所在的仓库。现在由服务端按 `workspaceId` 解析工作区路径；会话列表也按同一工作区过滤（依据 DSH 用 cwd 命名会话目录的规则反推归属）。

### 审计人格从未应用

headless 组合创建会话时只传 `{ sessionId, meta, agentOptions }`，`agent-preset-registry.default` 那条配置**没有读者**（读它的是 Web 应用）。结果是 preset 声明的审计人格从未生效：模型只看得到 skill 目录，没有理由主动加载。

现在两个启动器都把人格作为任务的前置指令带进去：

```
<审计人格>
---

Task:
<任务原文>
```

文本由 `harness/scripts/extract-persona.mjs` 从 preset 的 `prefix: |` 块抽取，不在第二个地方手抄。任务里已含 `ctx-audit-auditor` 时不重复注入；`CTXH_NO_PERSONA=1` 可关闭。

实测：此前问「这个项目有几个 HTTP 端点」会凭常识作答；现在开场先调 `skill` 加载 `ctx-audit-auditor`，再调 `mcp__ctxaudit__*` 取证，答案带 `file:line`。

### 启动脚本

- 每次启动都跑类型检查与单测（1–2 分钟）——移到 `-Check`，普通启动约 2 秒；
- Windows 上默认启动器是 bash 脚本，会命中 WSL——按平台改选 `ctxh.cmd`；
- 类型检查用 `tsc` 不读 `.vue` 文件——改为 `vue-tsc`。

## Removed

- **`harness/bin/ctxa`（完整 Web 运行时启动器）及其 profile `harness/profiles/ctx-audit-web` 已移除。**

  理由：补齐人格注入后，它不再有独有能力；它存在的价值（让 preset 生效）现在的 headless 路径也具备了。界面由仓库根下的 `console/` 提供，Agent 运行时是 `ctxh`。

  **迁移**：如果你用过 `./harness/bin/ctxa`，改用 `console/scripts/start-console.ps1`（或在 `console/` 下 `node server/index.mjs`）。`.ctxa/` 运行时目录可删除。

## Compatibility

- **CLI 命令无变化**；**MCP 工具面不变**（25 高阶 + 3 基础；只读 26）；
- 控制台的 agent 配置由单一扁平对象变为 `{ global, workspaces }`，**旧格式自动迁移**，无需手工处理；
- 新增字段均为附加字段（`scope` / `overrides` / `continued`）。

## Upgrade notes

- 若自定义过 agent 配置，首次读取时会迁移到 `global`；
- 若脚本里调用过 `ctxa`，按上面的迁移说明替换。
