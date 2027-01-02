# 版本策略

## 版本线重置（2026-11-21）

**v0.1.0 是版本线的重置起点。**

在此之前发布过 v2.1.0 / v2.2.0 / v3.0.0 / v3.1.0 / v3.1.1（2026-07 ~ 2026-10）。
那条线的公开 API 与当前线**不兼容**，标签与发布产物已从仓库移除，记录保留在 `CHANGELOG.md` 的「重置前历史」段。

### 为什么重置

重置前那条线的号段（2.x / 3.x）承诺了本不存在的成熟度：

| 维度 | 重置前的实际变化 |
|---|---|
| 顶层 CLI 命令 | 一次移除 7 个（`agent` / `run` / `sessions` / `round` / `pipeline` / `cron` / `feedback`） |
| MCP 默认工具面 | 10 → 25 → 28 个高阶工具（2026-12）；完整面 = 28 个高阶 + 3 个基础工具（共 31 个），只读 29 个。2026-12 起 3 个证据工具 `template_sinks` / `authz_candidates` / `drift_signals` 纳入默认面（CLI 保留 `ui` / `authz` / `drift-signals` 子命令与 `harness/bin/pipeline.sh`） |
| DSH 集成 | 旧版独立 Web 控制台 / `@local/ctx-audit-web` 已移除，改由独立 DSH 原生适配插件 `@local/dsh-ctx-audit` 承担 |

SemVer 对 `0.y.z` 的定义正是这件事：

> Major version zero (0.y.z) is for initial development. **Anything MAY change at any time.**
> The public API SHOULD NOT be considered stable.

所以按 `0.x` 发版，比继续在 `3.x` / `4.x` 上叠加破坏性变更更诚实。

### 重置的边界

- **不重写 git 历史。** 历史提交里的 `Cargo.toml` 版本号仍是 2.1.0 → 3.1.1 → 0.1.0，
  这是真实演进记录，不做伪造。
- **旧标签与旧发布产物已删除。** 旧二进制不再提供下载。
- **`CHANGELOG.md` 保留全部旧条目**，置于「重置前历史」段。

## 0.x 发版纪律

| 号段 | 适用变更 |
|---|---|
| `0.MINOR.0` | 破坏性变更：CLI 命令增删/改名、MCP 工具面变动、输出 schema 变更、配置格式变更 |
| `0.MINOR.PATCH` | 修复与向后兼容的新增 |

**不因为「改动很多」就跳大版本。** 破坏性变更只涨 minor，修复只涨 patch。

## 何时进入 1.0.0

同时满足以下两条再宣布 1.0.0：

1. **CLI 命令集稳定** —— 连续若干个小版本没有命令增删或改名；
2. **MCP 工具面稳定** —— 工具名与参数 schema 不再变动，只做向后兼容扩展。

在此之前，任何「按 v3.x 用过本项目」的历史都不适用——那些版本号不再具有承诺意义。

## 当前状态（0.3.0，2027-01-02）

- 公开 API **未稳定**：CLI 命令、MCP 工具面、DSH 插件结构均可能在小版本内变动；
- `0.3.0` 是自 `0.2.1` 以来的功能 minor：MCP 默认工具面加入 3 个证据工具、移除独立控制台改由 `@local/dsh-ctx-audit` 原生插件承担，并加入可选 `reviewed_profile`、`first_screen`、`chain --assert-step` 等向后兼容扩展；详见 `RELEASE_NOTES_0.3.0.md`；
- 引擎能力本身已有实测数据（见 `README.md` 的「实测数据与验证方法」章节），但**能力稳定 ≠ API 稳定**；
- 依赖本项目的脚本请在调用处固定版本，并预期 minor 升级需要适配。
