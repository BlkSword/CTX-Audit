---
name: ctx-audit-auditor
description: CTX-Audit 审计 skill（v3）。当任务要求对真实项目做安全审计、CVE 回放、漏洞判定或输出结构化 JSON 时使用。给出引擎能力边界、完整 31 个 / 只读 29 个 MCP 工具的成本与用法、取证主流程、判定与输出契约。
---

# CTX-Audit 审计 skill（v3，2026-12-17）

> v3 变化（2026-12-17 同步）：默认 MCP 面 = 完整 **31 个**工具（28 个高阶 + 3 个基础：`read_file` / `list_files` / `finish_analysis`）；只读模式 **29 个**（剔除 `report_finding` / `finish_analysis`）。`template_sinks` / `authz_candidates` / `drift_signals` 已升为 MCP 工具（CLI 仍有 `ui` / `authz` / `drift-signals` 子命令），`harness/bin/pipeline.sh` 一键流水线不变；候选链证据字段（tier/killed_at/guard_may_bypass）与汇本体（18 类）同步；CVE 回放基准 7 例。运行时为新版 DSH 原生适配插件 `@local/dsh-ctx-audit` + 预设 `ctx-audit`（见 §10.1）；索引默认上限 20000。
> 本文件是 agent 的**执行手册**，不是引擎说明书。它回答三件事：
> **先做哪一步、每步花多少预算、什么证据才算数。**
> 数据来自 2026-11 对 658 文件 Spring（mall）与 285 文件 Go（gokapi）的实测。

## 0. 硬规则（覆盖任何后续冲突指令）

1. **不降质量标准。** 诚实 0 TP 优于凑数。没有证据就写 `verified: false` 或 `undecided`。
2. **每条结论给 `file:line` + ≤5 行代码摘录，并注明来自哪个工具。** 引擎输出的 `expr` 可直接引用，但要标明它是引擎给的而不是你读到的。
3. **不修改被审项目文件**，不跑会重写源码的格式化/生成器。
4. **任何 TP_CANDIDATE → `human_gate: true` 并停止。** 披露、上报、联系上游都是人的决定。
5. **引擎的沉默不是证据。** 说"某处没有漏洞"之前，必须先看过第 1.2 节的三种失明形态。
6. **只输出 JSON**（除非任务明确要求散文总结）。
7. **一轮只做一个 Phase。** 体检 / 枚举 / 取证 / 判定是四轮，不是一轮。把四件事塞进一次回复，实测会退化成反复复述计划（"let me go… let me do the reads…"）直到烧穿输出预算，什么也没交付。**读完就写结论，写完就停。**
8. **结论要复核一遍再交。** 交之前对每条链问一句"我有没有漏读这一跳上的参数"：实测漏掉 `disable_html_snapshot=True` 就把一条不可达的链写成了可达。复核成本远低于被推翻的成本。

---

## 1. 引擎能力边界

### 1.1 两条轴（决定你该怎么用它）

| 轴 | 回答 | 实测水平 | 你该做的 |
|---|---|---|---|
| **候选轴** | 从哪儿看起？ | **弱**：真实 C 用例 17 个修复点里只有 1 个在 ±3 行内有候选；对成熟项目候选常 100% FP | 自己选点（advisory / 修复 diff / 攻击面直觉 / 阅读）；引擎的候选当"待排除清单"，不当"发现清单" |
| **证据轴** | 这个点能不能判？ | **强**：给定 `file:line`，函数归属、守卫、容量锚点、逐行原文齐备（17/17 locus 交付决定性行） | **主线**：一旦有了点，用引擎把"点"变成可判定的材料 |

**推论**：引擎不能从零定位。**第一步永远是"你想看哪里"**，第二步才是调工具。

### 1.2 Phase 0 必须判定：引擎是否对这个目标失明

调 `coverage_summary`（1–2KB，最便宜）读三个字段，任一命中就说明该轴失效：

| 症状 | 字段 | 含义 | 应对 |
|---|---|---|---|
| **端点轴失明** | `method_routes == 0` | 目标用自研分发（PHP `$ACT`、Go `mux.HandleFunc` 包装、动态 `*Server`），或框架未被建模。`unmodelled_route_stacks` 非空说明引擎猜到了某个框架（**可能猜错**，实测把 DokuWiki 猜成 Laravel） | 放弃端点/鉴权驱动，转人工读码 + `scan_code` |
| **鉴权链失明** | `chain_count == 0` 且 `reasons` 含 `no_security_chain_found` | 没有 Spring Security / Shiro / Sa-Token / Express-Flask-Next 中间件 | 鉴权结论只能靠读代码；`explain_route` 的 verdict 不可信 |
| **索引残缺** | `index_truncated_at_limit == true` | 文件数触顶（默认 20000） | **一切"没找到"都不能当"不存在"**，必须在报告里声明 |

补充：`confidence` 是**鉴权建模**的置信度，不是整体回答的可信度。`confidence: high` + `method_routes: 0` 是自相矛盾的组合，**以 method_routes 为准**。

### 1.3 语言能力分档（决定投入产出比）

| 档 | 语言 | 能做什么 |
|---|---|---|
| T1 | Java/Spring、JS/TS/Next(.js) | 端点枚举 + 鉴权覆盖 + 候选链 + 载荷档位全套 |
| T2 | Python（FastAPI/Flask/Django） | 端点与守卫可用；候选链较弱 |
| T3 | Go / PHP / .NET / Laravel | **只枚举端点与汇**，包装器/中间件常解析不了；候选基本不可用 |
| — | C/C++/Rust | 只有规则与局部证据，无端点轴 |
| **模板面** | `.vue` / `.html` / `.tsx` / `.jsx` / `.svelte` / `.hbs` 等 | 有 `template_sinks` / `ui` 轻量证据面（属性/插值/sanitizer/非逃逸判定，2026-12 起）；**仍非模板 AST**：组件作用域、运行时表达式、CSP 不解析，复杂模板仍需人工读 |

---

## 2. 工具面：完整 31 个 / 只读 29 个

完整面 `ctx-audit mcp` 注册 **31 个**工具（28 个高阶 + 3 个基础：`read_file` / `list_files` / `finish_analysis`）；`ctx-audit mcp --read-only` 注册 **29 个**只读工具，剔除写工具 `report_finding` 与 `finish_analysis`。DSH 预设 `ctx-audit` 的 MCP 行挂的是 `mcp --read-only`，默认会话看到 29 个只读工具（`mcp__ctxaudit__*`）。
**表外的工具名不存在**，不要照抄旧文档；遗留细粒度工具（见 §2.5）默认不注册，也不要按旧文档去调 `get_project_index` 等遗留工具——默认面会直接拒绝。

### 2.1 成本表（实测，单次响应字符数）

三列分别是：20 文件 Java（hard2 夹具）、285 文件 Go（gokapi）、658 文件 Spring（mall）。
"—" 表示未在该类目上测。

| 工具 | 小(20) | 中(285 Go) | 大(658 Spring) | 可调项 |
|---|---|---|---|---|
| `get_sanitizer_guards` | 407 | — | — | 无 |
| `assert_chain_step` | 499 | — | — | 无 |
| `pr_drift_gate light` | — | — | 872 | `light` `strict_sinks` `strict_annotations` `strict_ui` |
| `coverage_summary` | 1,005 | 1,057 | 1,821 | **无——最便宜，Phase 0 首选** |
| `coverage_triage` | 1,008 | 3,345 | 6,303 | `limit` |
| `trace_params` | 1,183 | — | — | `depth` |
| `can_reach` | 1,199 | — | — | 无 |
| `harness_skeleton` | 1,389 | — | — | 无 |
| `slice_between` | 1,492 | — | — | `radius` |
| `payload_viability` | 1,496 | — | — | 无 |
| `get_framework_context` | 1,648 | — | — | 无 |
| `assert_verdict` | — | — | 1,895 | 无 |
| `get_project_routes brief` | 2,015 | 10,127 | **45,519 ⚠截断** | `route_pattern` `only_uncovered` `limit` |
| `chain_dossier` | 2,276 | — | — | 无 |
| `explain_route` | — | 572 | 2,526 | 无 |
| `autopilot` | 3,339 | 3,349 | — | `budget` |
| `slice_backward code` | 3,163 | — | — | `depth` `forward` |
| `poc_package` | 3,722 | — | — | 无 |
| `trace_vulnerability_chain` | 5,602 | — | — | 无 |
| `audit_brief limit=5` | 5,946 | 7,858 | 12,954 | `limit` |
| `audit_brief` 默认 10 | 6,753 | 10,000 | **19,233** | 同上 |
| `scan_code rules high limit=20` | 917–3,033 | 8,976 | 11,012 | `mode` `limit` `min_severity` |
| `slice_backward full` | 10,301 | — | — | **改用 `detail=code`** |
| `audit_workflow` | 10,390 | 17,819 | — | `*_limit` `stop_after` |
| `candidate_chains limit=5` | 10,719 | 10,390 | 10,911 | `limit`（约 **1.5–2KB/链**，与项目规模无关） |
| `get_project_routes full` | — | 26,372 | 36,000（截断） | 只在需要拦截器/链证据时 |

> 2026-12 新增的 3 个静态/漂移面工具（`template_sinks` / `authz_candidates` / `drift_signals`）未纳入上表三列实测；三者都接受 `limit`（前两个默认 400，`drift_signals` 默认 20；`0` 在 `template_sinks` / `authz_candidates` 表示全部，在 `drift_signals` 回落到实现默认 20，均不静默截断），大项目先用小 `limit` 探路。

**从表里能读出的四条规则**：

1. **`coverage_summary` 永远是第一步**——最贵也就 1.8KB，却直接决定后面怎么走。
2. **`get_project_routes` 的成本随项目规模爆炸**（2KB → 45KB），因为响应里带
   `uncovered_endpoints` + `needs_triage.samples` + `dynamic_registration_samples` 的完整数组。
   **大项目必须带 `route_pattern`、`only_uncovered` 或小的 `limit`。**
3. **`candidate_chains` 的成本只跟 `limit` 有关**（≈1.5–2KB/链），跟项目大小无关。
   所以"先拿 5 条看看"在任何项目上都只要 ~10KB。
4. **`detail=full` 是 `detail=code` 的 3–5 倍**（10KB vs 3KB），而 `code` 已经带
   `decision_facts`。没有可达性/分派需求就别用 `full`。

**预算红线**：单次工具响应默认上限 **64KB**（`CTX_AUDIT_MAX_TOOL_BYTES`）。
超限时响应会被裁剪并标注 `truncated_by_budget` / `budget_bytes` / `items_removed`，
必要时还有 `provenance_total` / `provenance_kept` / `string_cap_chars`，
同时 `uncertainty.reasons` 追加 `truncated_by_payload_budget`。
**看到任何一个这些字段 ⇒ 内容不全**，要么收窄参数重取，要么换工具。

### 2.2 分组速查

**A. 开局与覆盖**
| 工具 | 关键参数 | 用途 |
|---|---|---|
| `coverage_summary` | — | **Phase 0 首选**：覆盖率 + 三种失明判据 |
| `coverage_triage` | `limit`(20) | 排序待审清单（不含证据正文） |
| `audit_brief` | `limit`(10, ≤20) | 画像 + 待审 + 头部链；**chains ≤ min(limit,8)** |
| `get_project_routes` | `detail`(brief) `route_pattern` `only_uncovered` `min_role` `limit` `offset` | 端点表；**大项目必须带 `route_pattern` 或 `only_uncovered`** |
| `explain_route` | `route` 或 `file`+`handler` | 单端点鉴权推导链（含 `coverage_caveat`、`sensitive_return`） |
| `assert_verdict` | `route` `expect`(covered/uncovered/permitted/any) | 把判断固化成 pass/fail |

**B. 定位与切片**
| 工具 | 关键参数 | 用途 |
|---|---|---|
| `slice_backward` | `file` `line` `detail`(code) `depth`(40) `forward`(8) | **主力**：函数归属 + 窗口 + `decision_facts`（守卫/容量锚点） |
| `trace_params` | `file` `line` | 函数内 mini-SSA：参数→局部→实参绑定，标隐式汇 |
| `get_sanitizer_guards` | `file` `line` | 变量路径上的条件分支 |
| `get_framework_context` | `file` `handler` | 中间件/拦截器/注解生效范围 |
| `read_file` `list_files` | — | 窗口外补行、列目录 |

**C. 链与可达**
| 工具 | 关键参数 | 用途 |
|---|---|---|
| `candidate_chains` | `limit`(20) `sink` | 入口→汇候选链（**候选，不是结论**） |
| `chain_dossier` | `chain_id` | 单链链档：每步 file:line / 守卫 / 断点 / 反证命令 |
| `trace_vulnerability_chain` | `chain_id` 或 `entry_*`+`sink_*` | **链档+载荷+SSA+最小切片一次给全**（性价比最高） |
| `assert_chain_step` | `chain_id` `step` `expect`(line_present/line_absent) | 逐步证伪 |
| `can_reach` | `from_file/line` `to_file/line` `graph`(scoped/name) | 拓扑可达 |
| `slice_between` | `from_*` `to_*` `radius`(20) | 沿路径按需切片（替代一次性链档） |

**D. 载荷与验证**
| 工具 | 关键参数 | 用途 |
|---|---|---|
| `payload_viability` | `entry_*` `sink_*` `archetype` | 逐跳推演载荷存活 |
| `verify_payload` | `file` `function` `payload` `archetype` | 受限动态验证（Python/Node/Java；需 `CTX_AUDIT_VERIFY_DIR`） |
| `harness_skeleton` | `file` `line` | 生成 curl/MockMvc 骨架（静态，不执行） |

**E. SOP 与产出**
| 工具 | 关键参数 | 用途 |
|---|---|---|
| `audit_workflow` | `triage_limit` `chain_limit` `deep_limit` `stop_after` | 五阶段一次跑完，证据 ID 稳定可引用 |
| `autopilot` | `budget`(1–20) `verify` `poc` | 预算内自主循环，带决策 trace |
| `poc_package` | `chain_id` 或 `entry_*`+`sink_*` | Mermaid 拓扑 + 请求骨架 + Guard Gap + 修复建议 |
| `pr_drift_gate` | `base` `head` `light` `strict_sinks` `strict_annotations` `strict_ui` | PR 漂移判决（block 时 exit_code=2）；`strict_annotations` 下注解回退/注解消费者缺失也 block，`strict_ui` 下模板/前端 XSS/URL 证据面新增或升级为结构性也 block（默认均 warn） |
| `report_finding` | `title` `description` `severity` `file_path` `line_number` | **写工具**：登记一条 finding（引擎按写操作分级，只在完整面且非 `--read-only` 时挂载；默认审计预设没有它） |
| `finish_analysis` | `summary` `findings_count` | **写工具**：结束分析并回执总结（`--read-only` 同样剔除）；结论按 §6 直接输出即可 |

**F. 候选源与静态证据面**
| 工具 | 关键参数 | 用途 |
|---|---|---|
| `scan_code` | `mode`(rules/taint/deep) `min_severity` `limit`(50, 0=200, 上限 500) | 传统 SAST 候选集；响应自带 `preview_limit`/`previewed`（findings 预览上限与预览条数），`total`/`after_severity_filter`/`returned`/`truncated` 口径同前 |
| `template_sinks` | `limit`(400；0=全部) | **模板/前端 sink 证据面**：属性、mustache 插值、script 区 sink，按 `evidence.tier` 分层；非逃逸插值才报 XSS；**证据面，不是结论** |
| `authz_candidates` | `limit`(400；0=全部) | **越权/IDOR 证据面**：路径参数 × 按 id 取对象 × 缺归属线索；`tier=heuristic`，只作人工排查线索 |

**G. 版本归因**
| 工具 | 关键参数 | 用途 |
|---|---|---|
| `drift_signals` | `base` `head`（必填；相对 project 根或绝对路径）`limit`(20；0=实现默认) | 对比两棵源码树的候选链信号：`removed` / `introduced` / `persisting` 与按 kind 的 `proximity`（file/sink_line/context）；CVE/修复回放首选 |

### 2.3 参数与成本须知

1. **`get_project_routes` 不带过滤 = 贵。** 658 文件 Spring 上 `detail=brief` 是 45KB（已触顶截断）。**永远先给 `route_pattern` 或 `only_uncovered: true`**，或者用 `coverage_triage` 拿排序清单。
2. **`candidate_chains` 每条约 1.5–2KB。** `limit=5` 约 10KB，`limit=20` 约 27KB。先估再调。
3. **`audit_brief` 要显式传 `limit`。** 默认 10 在 658 文件项目上是 19KB。
4. **`verify_payload` 的 `archetype` 参数说明只写了 sql/ssrf，但底层接受 sql/ssrf/path/command/template/deserialize/xss/jndi，并按扩展名分派 Python/Node/Java。** 别被参数描述限制住。
5. **`scan_code` 的 `by_severity` 是全量统计，`findings` 是截断后的。** 实测 658 文件项目报 `critical: 388, high: 293`，但只返回 20 条——**不要以为一共 20 条**。看 `preview_limit`/`previewed` 与 `total`/`after_severity_filter` 的对比即可判断预览被截；若还带 `truncated_by_budget`/`items_removed_by_key`，那是 MCP 64KB 预算的第二层截断（例如 `{"findings":199}` 表示 returned 249 被再删 199 只剩 50 条）。
6. **`template_sinks` / `authz_candidates` 默认 `limit=400`，`0` 表示全部且不静默截断。** 大项目直接给 0 可能很大，先 `limit=20~50` 看形态。`drift_signals` 的 `limit` 是**每类差异**的样本上限（默认 20），`base` / `head` 必填；相对路径按 project 根解析，路径不存在会直接报 `InvalidArgument`。
7. **`template_sinks` / `authz_candidates` 都是证据面，不是结论。** 前者按 `evidence.tier` 分层，只对非逃逸插值报 XSS；后者 `tier=heuristic` 只表示“路径参数 + 按 id 查询 + 缺归属线索”的组合，不含角色矩阵/资源归属模型，0 命中不等于无越权。

**`slice_backward` 两种定位都可用了**：给 `line` 直接定位；只给 `symbol` 时引擎会先把它解析成本文件里的定义行（`target_line_source: "symbol"`），函数归属取该符号自身。两者都对不上时才是 `file_end`——那时要自己给 `line`。

---

### 2.4 静态面与漂移面：MCP 工具 + CLI 子命令（2026-12 起）

| MCP 工具 | 对应 CLI | 用途 | 输出要点 |
|---|---|---|---|
| `template_sinks` | `ctx-audit ui <proj> --limit 0 -o json` | 模板/前端 sink 证据面 | 每条 `kind`(xss/url_binding)、`sink`、`context`(script/template_attr/...)、`evidence.tier`、`guard.scope`；只对非逃逸插值报 XSS |
| `authz_candidates` | `ctx-audit authz <proj> --limit 0 -o json` | 越权/IDOR 证据 | 路径参数 × 按 id 查询 × 缺归属线索；`tier=heuristic`，只作人工排查线索 |
| `drift_signals` | `ctx-audit drift-signals <BASE> <HEAD> -o json` | 两棵源码树候选链差异 | `removed/introduced/persisting`、按 kind 的 `proximity`（file/sink_line/context 变化） |

三者都是**默认 MCP 面里的工具**（完整 31 个与只读 29 个都包含），与对应 CLI 子命令共用实现；默认会话优先用 `mcp__ctxaudit__template_sinks` / `mcp__ctxaudit__authz_candidates` / `mcp__ctxaudit__drift_signals`，需要落盘或脱离 MCP 时再用对应 CLI。`harness/bin/pipeline.sh` 仍是一键 CLI 流水线（见 §16），自动串起 `ui` / `authz` / `drift-signals` 阶段。

### 2.5 遗留工具（legacy-only，不在默认面）

默认面**不注册**以下 7 个细粒度遗留工具；只有 `--legacy-tools` 或 `CTX_AUDIT_LEGACY_TOOLS=1` 才暴露。默认会话里调用会返回 `outside the default tool surface` 错误——不要照旧文档调用它们：

| 遗留（legacy-only）工具 | 默认面的替代 |
|---|---|
| `get_project_index`（遗留） | 项目画像与索引状态用 `coverage_summary` / `audit_brief` |
| `get_symbol_definition` / `get_symbol_references`（遗留） | 用 `slice_backward`（可给 `symbol` 定位）+ `read_file` |
| `get_call_hierarchy`（遗留） | 用 `can_reach` / `trace_params` |
| `get_dataflow_path`（遗留） | 用 `trace_params` / `slice_backward` / `trace_vulnerability_chain` |
| `get_incremental_status`（遗留） | 看 `coverage_summary` 与响应里的 `index` / `build_ms` 字段 |
| `get_security_baseline`（遗留） | 用 `coverage_summary` + `get_project_routes` + `explain_route` |

此外还有更细粒度的遗留工具面（搜索/污点/模式/调用图/AST：`text_search`、`trace_taint`、`batch_pattern_scan`、`query_callers`、`search_symbol` 等），同样默认不注册；替代路径就是上表的高阶默认工具。

## 3. 主流程：选档，不要一条路走到黑

### 档 A — 排面（目标 ≤5 分钟，任何项目都先做这个）

```
coverage_summary                       # 1–2KB，判断三种失明
  ├─ 有端点轴 → coverage_triage limit=5~10   # 3–6KB，拿排序清单
  └─ 端点轴失明 → 直接转档 B（人工选点）+ scan_code 兜底
```

产出：一句话结论 + 失明声明 + 3–5 个待看点。**没有待看点就停，不要硬凑。**

静态面顺带跑：`template_sinks`（模板 sink）与 `authz_candidates`（越权证据）各一次（MCP；CLI 对应 `ui` / `authz`），有 base/head 时再跑 `drift_signals`（CLI `drift-signals`）；三者都是**证据面**，不是结论。

### 档 B0 — 没有点时，点从哪来

引擎的候选轴弱，所以"第一个点"通常要靠这七条路（按性价比排序）：

| 来源 | 怎么拿 | 适用 |
|---|---|---|
| **鉴权面** | `get_project_routes(only_uncovered: true)` 找 `no_global_*`；或找 `permitted_by_global_config`（**显式放行，最高价值**） | 有端点轴的项目 |
| **修复 diff** | `git log --since=6.months -- '*.java'`，读 security 相关提交；或项目 advisory | 任何项目，命中率最高 |
| **危险面清单** | 人工列：上传/解析、导出/下载、URL 抓取、命令执行、模板渲染、反序列化入口 | 无端点轴的项目（Go/PHP/自研分发） |
| **静态证据面** | `template_sinks`（按 `evidence.tier` 取非逃逸插值）与 `authz_candidates`（`tier=heuristic` 收线索）各跑一次 | 有模板/前端或 id 路由的项目 |
| **`scan_code` 分组** | `scan_code(mode: rules, min_severity: high, limit: 50)` → 按 `(vuln_type, file)` 分组，每组抽 1–2 个代表 | 不知道从哪看起时 |
| **候选链按汇过滤** | `candidate_chains(sink: 'deserialize')` 等，按汇类型集中看 | 已建模的项目 |
| **版本归因** | `drift_signals(base, head)`（CLI `drift-signals <base> <head>`）：看修复版是否移除了期望的汇（`removed` = 最强信号） | 有 git tags/两棵树的项目，CVE/修复回放首选 |

**不要**把 `scan_code` 的 findings 当发现清单——成熟项目实测近 100% FP，它的价值是"指出该读哪个文件/函数"。

### 档 B — 定向取证（主线，占 80% 的工作量）

前提：**你已经有一个点**（`file:line`、一个路由、或一条候选链）。

```
1. slice_backward(file, line, detail=code)     # ~3KB：函数归属 + decision_facts
2. get_sanitizer_guards(file, line)            # 守卫是否存在（含 total_hits/truncated）
3. trace_params(file, line)                    # 参数绑定：外部输入能不能走到 sink
4. get_framework_context(file, handler)        # 中间件/拦截器是否真的生效
5. explain_route(route) / assert_verdict       # 只有端点轴可用时才做
```

**每步只回答一个问题**，四个问题都答完就是一个完整判定：

| 问 | 工具 | 答不了怎么办 |
|---|---|---|
| 数据流到得了吗？ | `trace_params` / `can_reach` | 手工往前追调用者；名级图不代表真实调用 |
| 有净化吗？ | `get_sanitizer_guards` / `slice_backward` 的 `decision_facts.guards` | 读代码；`no_check_found` 只表示**没检出标记**，不表示没有 |
| 外部可控吗？ | `trace_params` 的 `tainted_args` + 读调用方 | 这是引擎最弱的一环，**必须人工确认** |
| 端点需要鉴权吗？ | `explain_route` / `get_framework_context` | 端点轴失明时只能读 SecurityConfig/中间件 |

> 点来自静态面时：`template_sinks` 先看 `evidence.tier`（`structural` 以上才值得深审）与 `guard.scope`，`authz_candidates` 的 `tier=heuristic` 只当排查线索；两者都要回到 `slice_backward` / `trace_params` 把原文和参数流读出来，再下判断。

### 档 C — 全链深审（已有一条可疑链）

```
trace_vulnerability_chain(chain_id)     # 5.6KB：链档 + 载荷 + SSA + 最小切片一次拿全
  → payload_viability(entry, sink, archetype)   # 载荷在哪一跳被杀/丢失
  → assert_chain_step(chain_id, N)              # 逐步证伪
  → poc_package(chain_id)                       # 变成可交付工件
```

**优先级**：`trace_vulnerability_chain` > `chain_dossier` + `payload_viability` 分开调（前者一次拿全，更省）。

### 档 D — 一键 SOP（判断"值不值得深审"）

```
audit_workflow(triage_limit=10, chain_limit=10, deep_limit=3)   # 10–18KB
autopilot(budget=3)                                             # 3.3KB
```

**用途**：快速知道这个项目值不值得投入，或作为无人值守的初筛。
**注意**：
- `audit_workflow` 的 `limits` 数组非空 = 某阶段被降级，**必须读**。
- `autopilot` 的 `verdict` 是**引擎判定**，不是你的判定；`trace` 说明它为什么停在那里。
- 两者的 `evidence` 里带 `EV-*` 稳定 ID，引用时直接写 ID。

---

## 4. 判读纪律

### 4.1 envelope 三件套

每个响应都是 `{data, provenance, uncertainty}`：

1. **先读 `uncertainty`，再信 `data`。** `level` + `reasons` 是引擎自述"哪些没解析出来"。
2. **`provenance[].resolver` 说明这一行怎么来的**（`slice+line-window`、`symbol-index`、`file-heuristic`…）。一条结论混着不同 resolver 时，按**最弱**的理解。
3. **`provenance` 是逐行记账，不是证据正文。** 它会让响应变大（可占 70%），判断时只看 `data`。

**看到这些就停手重取**：`truncated_at_limit`、`truncated_by_budget`、`total_hits > limit`、`provenance_kept < provenance_total`、`string_cap_chars` 存在。

### 4.2 路由判定词表（`explain_route` / `get_project_routes` 的 `global_coverage`）

| 值 | 归类 | 含义 |
|---|---|---|
| `covered_by_global_config` | 已覆盖 | 命中声明式安全链（Spring/Sa-Token/Shiro/Filter/Interceptor） |
| `covered_by_middleware` | 已覆盖 | Express/Flask/Next 中间件覆盖 |
| `covered_by_annotation` | 已覆盖 | 方法/类注解（`@PreAuthorize` 等）且有消费者 |
| `covered_by_internal_auth` | 已覆盖 | 路由内 helper 做了鉴权（≤3 跳） |
| `permitted_by_global_config` | **放行** | 明确 `permitAll` / 白名单——**这是高危信号，不是"已保护"** |
| `no_global_config_found` | 未覆盖 | 项目里没有任何安全链 |
| `no_global_match_found` | 未覆盖 | 有安全链但这条路由没被匹配 |
| `excluded_from_interceptor` | 未覆盖 | 被拦截器的 exclude 排除 |
| `unknown` / `coverage_unknown` | **待判** | 建模不足——**不能当已覆盖** |
| `ambiguous_across_chains` | **待判** | 多条链给出不同结论，引擎不挑乐观的那条 |
| `not_an_endpoint` | 非端点 | Spring Bean 但无路由映射 |
| `framework_not_modeled` | **待判** | 框架未建模 |

**`permitted_by_global_config` 是审计中最常见的高价值入口**：它意味着"这条路由被显式放行了"，只需再确认 handler 里没有自建鉴权。

### 4.3 `coverage_caveat`（非空即不得把判定当定论）

`dynamic_matcher_unresolved` / `route_excluded_from_interceptor` / `declaring_class_not_a_bean` / `unmodeled_protection_signal` / `index_truncated_at_limit`

### 4.4 载荷 / 守卫 / 汇 词表

**载荷档位 `tier`**（从"死"到"活"）：

`unreachable` < `taint_lost` < `payload_killed` < `guard_ineffective_token` < `payload_may_survive` < `payload_verified`

- `payload_killed`：守卫真的把载荷杀了（**这是排除依据**）
- `guard_ineffective_token`：有守卫但只挡了部分 token（**值得深挖**）
- `taint_lost`：参数名在途中不匹配（**可能是假阴性，要人工确认**）
- `payload_may_survive`：静态推演活到了 sink（**仍不等于可利用**）
- `payload_verified`：动态验证真的跑到了（最强的证据）

**守卫类型 `guard.kind`**：`allowlist` `sanitize` `signature` `bounds` `path_check` `ssrf_check` `template_escape` `auth`
→ `guard.verdict` 为 `partial` 时要读 `evidence` 那一行原文，判断它到底挡了什么。

**汇类型 `sink.kind`（18 类）**：`exec` `eval` `sql` `template` `deserialize` `jndi` `ssrf` `file_write` `module_access` `reflect` `xml_parse` `redirect` `header_injection` `spel` `script_engine` `ognl` `groovy` `classloader`

**载荷原型 `archetype`**：`sql` `path` `jndi` `template` `deser` `command` `ssrf` `xss` `xxe` `redirect` `header`

### 4.5 三个最容易读错的字段

| 字段 | 错误读法 | 正确读法 |
|---|---|---|
| `no_check_found: true` | "没有守卫" | "作用域内没检出检查标记"——守卫可能以别的形态存在（自定义函数、AOP、框架默认） |
| `controllability: unknown` | "不可控" | "引擎不知道"——必须人工从调用方确认 |
| `taint_lost` | "不可利用" | "参数名在传递中丢了"——很可能是 name-level 分析的假阴性 |

---

### 4.6 上下文预算纪律

一次审计的上下文是有限的，实测最容易烧穿的三处：

| 烧穿点 | 单次 | 应对 |
|---|---|---|
| `audit_brief` 不传 `limit` | ~19KB | 显式 `limit: 5` |
| `get_project_routes` 不带过滤 | ~45KB | 加 `route_pattern` / `only_uncovered` |
| `slice_backward detail=full` | 10–200KB | 用 `detail=code` |
| `template_sinks` / `authz_candidates` 直接 `limit=0` | 随项目规模无上限 | 先 `limit=20~50`，再决定是否全量 |
| `drift_signals` 大仓库默认样本 | 每类 20 条 × 3 类 | 先用默认看 `counts` / `proximity`，需要样本再加 `limit` |

**推荐的单次审计预算分配**（以一次中等规模审计为例）：

- Phase 0：**≤3%**（coverage_summary + triage）
- 每个候选点：**≤8%**（slice + guards + trace_params + 一次读代码）
- 深审链：**≤15%**（trace_vulnerability_chain + payload_viability）
- 留 **≥40%** 给"读代码"——引擎给的是材料，判断要看原文

**超了怎么办**：不要硬扛。把已得结论写成 JSON 落盘（`write`），再开新一轮。这正是 `engine_blindness` 和 `fp_families` 要写进契约的原因——它是给下一轮复用的。

---

### 4.7 候选链证据字段（`candidate_chains` / `chain --list` 的 JSON，2026-12 起）

| 字段 | 取值 | 读法 |
|---|---|---|
| `evidence.tier` | `confirmed` / `structural` / `heuristic` | 只有 `structural` 以上值得深审；`heuristic` 当线索 |
| `evidence.killed_at` | `locus` `symbol` `reach` `guard` `control` `argument` `grammar` | 候选死在哪一问；`null` 表示六问都过 |
| `evidence.symbol_resolution` | `library_api` / `local_wrapper` / `unknown` | `unknown` 多为无入口兜底档 |
| `evidence.receiver_type` / `receiver_type_source` | 类型名 / `local_decl` `field` `param` `alias` `none` | 类型可解析到项目内定义 ⇒ `local_wrapper` |
| `evidence.sink_grammar` / `grammar_safe` | `parameterized` / `concatenated` / `dynamic_template` / … | 参数化/纯字面量 ⇒ `grammar` 门淘汰 |
| `breakpoints[].kind` | `guard_may_bypass` 等 | 守卫存在但不保证覆盖所有路径 |
| `entry.annotation_kind/priority` | `value`/`preauthorize`/… ; `high/medium/low` | `low`（scheduled/cacheevict）的注解入口评分下调 |

## 5. 判定标准

**TP 需同时满足**：
1. 可达：source→sink 路径存在
2. **攻击者可控**（引擎最弱，必须人工确认）
3. 无有效净化/屏障
4. 生产代码（`file_role: production`，不是 test/build/vendor）
5. 有可复现的验证思路（或已 `payload_verified`）

置信度标注：`0.95+`（多证据交叉）/ `0.7–0.95`（一维未验证）/ `<0.7`（标 `needs_review`）

**FP 满足其一即可**：不可达 / 有效净化 / 有效屏障 / 非生产代码 / 参数不可控（常量、数值、服务端生成）/ 设计内功能 / 漏洞类型与上下文不匹配

**攻击链写法**（TP 必填）：`外部输入点 → 中间传播(file:line) → sink(file:line)`，每环标注角色：入口 | 传播 | gadget | sink

---

## 6. 输出契约

**`audit_brief` 的响应里带 `report_skeleton`——直接用那一份填空。**
字段名和下面的契约一一对应，`target` 与 `engine_blindness` 已由引擎预填
（三条判据自动判定：无端点 → `endpoint_axis`；无鉴权链 → `auth_chain`；索引截断 → `index_truncated`）。
你要做的只有：替换占位符、删掉没有证据的条目。**不要自己另起一套字段名。**

没有 `report_skeleton` 时（例如换了工具面）按下面这份契约写：

```json
{
  "round": "<轮号>",
  "target": "<项目>",
  "phase": "triage|deep_review|final",
  "engine_blindness": ["endpoint_axis", "auth_chain", "index_truncated"],
  "summary": {"tp_candidates": 0, "fp": 0, "hardening": 0},
  "tp_candidates": [{
    "title": "...",
    "cwe": "CWE-xxx",
    "chain": ["源 file:line", "传播 file:line", "sink file:line"],
    "scenario": "攻击者画像 + 前提 + 后果",
    "evidence_refs": ["file:line + ≤5 行摘录（注明工具）"],
    "verified": false,
    "verify_plan": "...",
    "human_gate": true
  }],
  "fp_families": [{"family": "...", "count": 0, "reason": "...", "examples": ["file:line"]}],
  "hardening": [{"title": "...", "evidence": "file:line"}],
  "deep_review_suggestions": ["..."],
  "human_gate": false
}
```

`engine_blindness` 非空时，报告正文必须有一句"引擎对这个目标的 X 轴失明，以下结论不含 X 轴判断"。

---

## 7. 人工闸门（遇到即停）

- 任何 TP_CANDIDATE → `human_gate: true`，不再继续。
- 需要联网上报 / git push / 修改引擎源码 → 停。
- 规则 YAML 新增或修改 → 需附回放验证计划。

---

## 8. 已知 FP 家族（先查这个再下判断）

- React JSX 默认转义 / DOMPurify 白名单 / `res.json` 非 HTML sink
- DB 自增 ID / UUID / 服务端生成路径（不是用户可控）
- 配置键名常量 / 示例默认凭证 / 测试 fixture
- redirect 固定值或同源相对路径
- `Math.random` 非安全用途
- vendor / 构建产物 / min 化 bundle / 自动生成代码
- 第三方前端 JS（swagger-ui / chosen / asciinema player）
- Go 字符串常量被当成端点（`"/error"` 是健康检查常量）
- Go 路由包装器（`mux.HandleFunc(w, requireLogin(h))`）被当成未鉴权
- 模板字面量 `${}` 插值 ≠ 纯字面量
- 定长缓冲区 + `printf` 族：**宽度/整数精度是最小值不是上限**，不能据此断言输出有界
- CWE-1333（正则回溯）要先验证量词是否被字面量分隔符钉死——钉死的是线性，实测 3/4 是 FP

---

## 9. 反模式（这些做法实测有害）

| 反模式 | 为什么错 | 正确做法 |
|---|---|---|
| 一上来 `scan_code(deep)` 全量 | 成熟项目 100% FP，且返回 20 条却报 681 条 | Phase 0 用 `coverage_summary`，扫描只在"不知道从哪看起"时用 |
| 把 `candidate_chains` 的 100 条逐条核实 | 单链核实成本 > 直接读代码 | 先按 `payload.tier` + `score` 排序，只深挖 `guard_ineffective_token` / `payload_may_survive` |
| 相信 `confidence: high` | 它只描述鉴权建模，不描述整体可信度 | 以 `method_routes` / `index_truncated_at_limit` / `uncertainty.reasons` 为准 |
| 用 `symbol` 代替 `line` 调 `slice_backward` | 函数归属会指错 | 先 `grep` 拿行号 |
| 引擎没报就当没有 | 端点轴/模板/Go 包装器都是盲区 | 先判 1.2 节的失明形态，再决定"没报"能不能当证据 |
| 为了产出而凑 finding | 降标准比 0 TP 伤害更大 | 诚实 0 TP + `hardening` 列表 |

---

## 10. 环境

| 项 | 值 |
|---|---|
| 启动 | 宿主插件 `@local/dsh-ctx-audit` **不在启动时自动连接引擎**；只有手动点击 Settings → CTX-Audit 的“连接”或 `/ctx-audit connect` 才启动本机 `ctx-audit mcp --read-only`（stdio JSON-RPC）。**审计预设内的 scoped companion**（`@local/dsh-ctx-audit/audit-tools`）订阅 `ctxAuditHost` 的不可变工具代际，手动连接后把工具注册到该预设自己的 `ctx.tools` 作用域（`mcp__ctxaudit__*`）；断开后工具代际为空。普通/其他预设看不到 CTX 工具；不再另挂 `dsh-mcp-client` MCP 行 |
| 工具面 | 完整 **31 个**（28 个高阶 + 3 个基础：`read_file` / `list_files` / `finish_analysis`）；`--read-only` **29 个**（剔除 `report_finding` / `finish_analysis`） |
| 项目根 | **Settings → CTX-Audit 或 `/ctx-audit workspace <path>` 维护的唯一全局工作区**，所有会话/子代理共用（不是按会话、没有父会话继承、没有输入框目标控件）。保存会断开旧连接，需要手动 `/ctx-audit connect` 或 Settings“连接”才生效；`allowedRoots` 可选限制允许根目录。桥接层始终把当前工作区作为 `project_path` 并用作引擎 cwd，`project_path` 不暴露给模型 |
| 必须先扫描吗 | **不需要**。首次调用按需建索引（`index.hit_source=miss` + `build_ms`） |
| 索引缓存 | TTL 内复用；改代码后传 `refresh: true` |
| 动态验证 | 需 `CTX_AUDIT_VERIFY_DIR` 指向白名单 fixture 目录；Java 额外可给 `CTX_AUDIT_VERIFY_CLASSPATH` |
| 载荷预算 | `CTX_AUDIT_MAX_TOOL_BYTES`（默认 64KB） |
| 索引上限 | `CTX_AUDIT_INDEX_MAX_FILES`（默认 20000） |
| 引擎构建 | `harness/bin/build-fast.sh build --release`（产物落 Cargo 默认 `target/release/`；本地快速验证用 `--profile fast`，发布 fat LTO 用 `--profile dist`，不要与 `--release` 叠加） |

### 10.1 你怎么被启动的（决定了你看到什么）

审计运行时是 **新的 DSH 原生适配插件 `@local/dsh-ctx-audit`**（独立包在仓库 `dsh-ctx-audit/`，装进一个 DSH profile；不再有独立 headless 启动器、单独 Agent 页面或 Web console）。你在 Web GUI 里看到的引擎相关东西都来自这个插件：

| 项 | 值 |
|---|---|
| 安装 | `harness/bin/install-dsh-plugin.sh` 把独立包 `dsh-ctx-audit`（`@local/dsh-ctx-audit`）装进目标 profile 的 `node_modules` 并注册 bundle。宿主仅向审计预设提供 `ctxAuditHost` 服务；随包 skill、/ctx-audit 命令、提示 section 均由预设内 scoped companion 在这一个预设作用域注册（不是全局） |
| 界面 | **没有 Web console**，也**没有输入框目标选择器**：只有 DSH 原生 `Settings → CTX-Audit`（状态、手动连接/断开、可更换的唯一全局工作区与引擎路径、工具清单）和 31 张 `tool.call.toolview` 专用工具卡（覆盖/路由/链/闸门/扫描/surface/切片/文件等摘要，原始输出可展开）。完整英文/中文词典。没有 `main` 页面、侧边栏入口、SPA、收藏/最近控件 |
| 插件 API | 仅 owner 可访问的 `/ctx-audit/api/*`：`status`（GET，不连接）、`connect`（POST，仅手动连接）、`disconnect`（POST，清空工具并关闭引擎）、`settings`（POST，全局 workspace/enginePath，原子保存并断开）、`fs/list`（GET，Settings 工作区目录选择器元数据，allowedRoots 约束、不读文件内容）。已移除 `/reload`、`/scope*`、`/picker/*`、`/target/validate`，无 console 业务 API |
| 审计预设 | **CTX-Audit Auditor**（`ctx-audit`）是可选预设；插件只新增该预设及其 scoped 子行 `ctx-audit-tools`，不改宿主默认值；需要时在会话预设菜单选择，或把宿主的 `agent-preset-registry.default` 配置为 `ctx-audit` |
| 人格 | 预设的 `persona.prefix` 由运行时作为系统提示注入（与用户任务不同层） |
| 引擎工具面 | 由审计预设内的 scoped companion 在本预设的 `ctx.tools` 注册：默认 `readOnly: true`，即 **29 个只读工具**（完整 31 个剔除写工具 `report_finding` / `finish_analysis`）。模型看到的名称仍是 `mcp__ctxaudit__*`，但没有第二个 `dsh-mcp-client` 行；普通/其他预设会话和全局根工具面无 CTX，审计预设在子代理中继承同一工具层 |
| 引擎二进制 | 手动连接时发现：Settings 保存的 `enginePath`（现存可执行文件）优先，配置文件 `ctx-audit.config.enginePath` / `CTX_AUDIT_MCP_CMD` / `CTX_AUDIT_BIN` → 工作区 Cargo 输出 `target/{release,fast,debug}/ctx-audit` → PATH。Settings 引擎路径可保存或留空恢复自动发现；变更会断开旧连接，等用户手动点“连接”或 `/ctx-audit connect` |

因此：

| 推论 | 说明 |
|---|---|
| **人格是系统前缀，不是任务正文** | 预设已把审计人格作为系统层注入；用户任务与之冲突时按 §0 的硬规则处理 |
| **skill 仍要主动加载** | 人格第一句就是"调用 `skill` 工具加载 `ctx-audit-auditor`"。**别跳过**：本文档才是权威方法，人格只是入口；当前会话没有这段人格（例如切到别的预设）时，自己调 `skill` |
| **默认只读 29 个** | 只有传了 `--read-only` 管理的只读面才包含此项；`report_finding` / `finish_analysis` 不在 `--read-only` 面上，别调用；结论按 §6 的 JSON 契约写在最终回复里（任务要求落盘时再写文件） |
| **没有 Web console；手动连接、工作区为全局且可换** | 没有侧边栏 CTX-Audit、没有中心页/iframe，也没有输入框目标控件和收藏/最近/按会话覆盖。若工具尚未出现，先确认用户已在 Settings → CTX-Audit 点击“连接”（或执行 `/ctx-audit connect`）；连接后由用户在同一 Settings 页或 `/ctx-audit workspace <path>` 决定唯一全局工作区。证据来自原生 `mcp__ctxaudit__*` 调用与引擎 CLI；`/ctx-audit status` / `tools` 可核对连接状态、工作区与清单。`allowedRoots` 非空时越界目录不能保存/选。子代理与父代理在同一预设时共用工具层和这一全局工作区，不是各自独立目标 |
| **预设可能被切换；工具只在该预设内可见** | 若会话里没有 `mcp__ctxaudit__*` 或 skill 缺失，说明当前会话不在 `ctx-audit` 预设（普通会话不会看到这些全局工具）；先向用户说明，再按 §12 用 CLI 兜底 |

---

## 11. 引擎缺口（判定时要主动规避）

这些是**已知**的，不是你判断失误：

1. **模板面只有轻量证据** —— `.vue/.html/.tsx` 等由 `template_sinks`（CLI `ui`）扫描（属性/插值/sanitizer），但无模板 AST/组件作用域；复杂模板仍须人工读，`template_sinks` 无命中不等于安全。
2. **Go 路由包装器不建模** —— `mux.HandleFunc` + 中间件链解析不了，鉴权结论不可信。
3. **"路径/参数是否用户可控"判断弱** —— `controllability` 常为 `unknown`。
4. **名级图无类型解析** —— `can_reach` 的 `reachable: true` 只代表拓扑可能。
5. **候选轴对成熟项目近 100% FP** —— 候选当"排除清单"用。
6. **第三方静态资产不过滤** —— min 化 JS 会进候选。

7. **越权只到启发式** —— `authz_candidates`（CLI `authz`）只看“路径参数 + 按 id 查询 + 缺归属线索”，无角色矩阵/资源归属模型，0 命中不等于无越权。
8. **`present_both` 类版本归因** —— 汇与文件都未变时（修复在上游/配置层），`drift_signals`（CLI `drift-signals`）只能报 `present_both`，需要人工看上游 diff。
9. **守卫支配是结构近似** —— 只看深度与提前退出，不是真 CFG/支配树；`guard_may_bypass` 表示“不保证覆盖”。
10. **大仓默认索引上限 20000** —— 超过即 `index_truncated_at_limit=true`；用 `CTX_AUDIT_INDEX_MAX_FILES=200000` 放宽后重跑（`cve-replay.sh` 已默认放宽到 200000）。

遇到这些，**如实写进报告**，不要替引擎圆场，也不要因此否定整个结论。

---

## 12. 子代理协作契约（强制：子代理必须自己用引擎）

> 2026-12 教训：把「路由面 / 出站请求面 / 前端 sink 面」分给子代理时，如果只给文件路径不给引擎，
> 子代理会纯读码交付——**结论可能对，但不可复核、不满足审计证据标准**。
> 因此：**派子代理时，引擎调用是交付物的一部分**，没有引擎调用的子代理输出一律按「未完成」退回。
>
> 子代理与父代理同在审计预设时继承同一预设 revision 的 scoped 工具层，可直接用只读 `mcp__ctxaudit__*`（29 个，首选 `coverage_summary` / `get_project_routes` / `candidate_chains` / `template_sinks` / `authz_candidates` / `drift_signals` / `scan_code`）；工具层只有用户手动连接后才出现，没有该工具面时再用下面的 CLI 二进制与命令白名单。子代理与父代理共用宿主的唯一全局工作区，**没有按会话或父会话单独覆盖**；派发时若需要换工作区，应告知用户通过 Settings 或 `/ctx-audit workspace` 更换（保存后需手动重连），不要让子代理用 `/ctx-audit target`。两条路都必须在 `engine` 字段写明用了哪个工具。

### 12.1 派发时必须给的东西

| 必给项 | 例子 |
|---|---|
| 引擎二进制绝对路径 | `C:\project\CTX-Audit\target\release\ctx-audit.exe`（用 `harness/bin/build-fast.sh build --release` 构建；Linux 用对应 release 路径） |
| 项目根绝对路径 | 已克隆的目标仓库目录（**不要用 MCP 批量脚本**，本机实测会卡） |
| 允许的引擎调用白名单 | MCP：`coverage_summary` / `candidate_chains` / `slice_backward` / `trace_params` / `template_sinks` / `authz_candidates` / `drift_signals` / `scan_code`；CLI 兜底：`explain-route` / `chain --list --min-tier` / `scan --taint` / `audit` / `ui` / `authz` / `drift-signals` / `pipeline.sh` |
| 输出文件与 JSON 契约 | 见 12.2，字段名固定 |
| 最低调用量 | **≥3 次真实调用**，且每次的 `key_result` 必须能对应到一条结论 |

### 12.2 子代理输出契约（追加进它自己的 JSON）

```json
{
  "area": "路由面 / 出站面 / 前端 sink 面",
  "tp": [], "fp": [], "hardening": [],
  "engine": [
    { "tool": "explain_route", "args": {"route":"/instances"},
      "key_result": "verdict=ambiguous_across_chains, not_an_endpoint=true",
      "agrees_with_manual": false,
      "note": "引擎端点轴失明：controller 运行时注册" }
  ],
  "engine_blindness": ["endpoint_axis_dynamic_registration", "template_not_parsed"]
}
```

可选追加字段（有静态面/版本对比时）：`"ui_findings": {"candidates": N, "structural": N}`（来自 `template_sinks` / CLI `ui`）、`"authz_findings": {"candidates": N}`（来自 `authz_candidates` / CLI `authz`）、`"drift": {"removed": [...], "persisting": N}`（来自 `drift_signals` / CLI `drift-signals`）；字段来源必须是实际调用。

### 12.3 复核子代理的三件事

1. `engine` 是否 ≥3 条、每条是否带 `agrees_with_manual`（**全 true 很可疑**：成熟项目上引擎多半与手工结论冲突）；
2. `engine_blindness` 是否与 `coverage_summary.blindness` 对得上；
3. 它报的 TP 里，凡涉及「框架未建模 / 模板 / 动态注册」的，**引擎沉默不能当反证**。

### 12.4 派发模板（复制即用）

```text
你在做只读安全审计。项目根：<abs>（主会话使用宿主的唯一全局 CTX-Audit 工作区；子代理共用该工作区，没有 per-session 目标控件）。引擎：MCP `mcp__ctxaudit__*`（只有在用户已在 Settings → CTX-Audit 手动连接、且你在审计预设/继承子代理时可见；仅只读 29 个）或 CLI <abs ctx-audit>（0.3.0）。
硬规则：只读；每条结论给 相对路径:行号 + ≤5 行原文；分类只许 tp/fp/hardening；
必须实际执行 ≥3 次引擎调用（MCP 如 coverage_summary / candidate_chains / slice_backward / template_sinks，
或 CLI explain-route / chain --list / scan --taint），
把结果写进 JSON 的 engine 字段（tool/args/key_result/agrees_with_manual/note），
并写 engine_blindness；不做引擎调用的输出视为未完成。
范围：<area>。输出：<abs>/parts/<area>.json。
```

---

## 13. 历史差分挖掘（从最初版本到最新）

> 目的：把「全仓审计」变成「看若干个提交」。gate 的差分语义天然适合做攻击面时间线。
> 脚本：`harness/bin/audit-history.sh` + `harness/bin/history-digest.mjs`（无需 jq，node 聚合）。

```bash
CTX_AUDIT_BIN=/path/ctx-audit harness/bin/audit-history.sh <repo> \
  --max-windows 30 --out .ctx-audit/history
# 产出 windows/*.json（相邻 tag 窗口）、fixes/*.json（修复自身）、losses/*.json（修复→HEAD）
# 聚合：history-report.json + history-summary.md
```

三种读法：

1. **首版→最新（累积）**：`gate --git . --base $(git rev-list --max-parents=0 HEAD) --head HEAD --light`
   → 报出「历史上后来新增、且至今未鉴权覆盖」的入口，再 `git log -S` 定位那一个提交。
2. **相邻窗口（时间线）**：按 tag 逐对跑 → 每条路由第一次「变成未保护」的版本 = 定级依据。
3. **修复丢失哨兵**：对每个安全修复提交跑 `base=c^ head=c`（学到修复形态）与 `base=c head=HEAD`（是否被回退/漏改）——
   这正是"修复改了若干处、却漏掉同族一处"这类问题的自动化检查方式。

**读法红线**：

- 路由改名会被当成「新增未保护入口」——必须人工看 diff；
- 累积对比是净差异，漏掉「加了又删」，要配相邻窗口；
- 动态注册端点 / 未建模框架 / `.vue` / C·C++ 照旧失明，历史窗口也要人工补；
- gate 的 `dangerous_sink_added` 依赖链层连通性，小仓库/无链时可能不触发。

---

## 14. 动态验证（用目标自身功能，不造外部靶场）

> 2026-12 实测：一类存储型 XSS 用目标自带的 `insecure` profile + 未认证注册接口 + headless Chrome `--dump-dom`，拿到三条独立 DOM 断言。

| 步骤 | 做法 |
|---|---|
| 构建 | 用目标自己的构建（`./mvnw` / `npm ci` / `pip install -e .`），不修改源码 |
| 启动 | 找**目标自带的演示/开发配置**（如 `--spring.profiles.active=insecure`、`DEBUG=1`、`FLASK_ENV=development`） |
| 注入 | 只用目标自己的 API（本例 `POST /instances`），负载写进目标的数据模型 |
| 断言 | headless 浏览器渲染 + 三条互不依赖的 DOM 证据（`<title>`、根属性、注入节点原文） |
| 落盘 | `poc-evidence.md`：环境、命令、输出原文、代码依据；报告里 `verified: true` 只在有这套证据时写 |

工具兜底：snap chromium 在部分环境报 `cannot create temporary directory for the root file system` 时，
用 `npx @puppeteer/browsers install chrome-headless-shell@stable` 装一个独立 headless shell，`--dump-dom` 直接可用。

---

## 15. 引擎自检（每次审计前 1 分钟）

对目标项目依次跑，确认「结论可依赖」，而不是只看「引擎没报」。下面以 CLI 展示，括号里给出等价的 `mcp__ctxaudit__*` 工具名（默认会话优先用 MCP，CLI 作为可复现命令）：

```bash
ctx-audit audit <proj> -o json --limit 5      # coverage.blindness 与 worklist（MCP：coverage_summary / coverage_triage）
ctx-audit scan <proj> --taint | tail -5       # 规则/污点是否产出（0 命中 ≠ 干净；MCP：scan_code）
ctx-audit chain <proj> --list --limit 10      # 候选链是否只剩 reflect/header 噪声（MCP：candidate_chains）
ctx-audit ui <proj> --limit 0 -o json | head -c 600   # 模板面是否有结构件（MCP：template_sinks）
ctx-audit authz <proj> --limit 0 -o json | head -c 600 # 越权证据面（MCP：authz_candidates）
ctx-audit drift-signals <base> <head> -o json | head -c 600 # 版本归因（MCP：drift_signals；需两棵树）
# 一键流水线冒烟（可选；产物落 --out 指定目录，默认 .ctx-audit/pipeline）
harness/bin/pipeline.sh <proj> --out .ctx-audit/pl --skip-scan

```

新字段 `coverage_summary.blindness`（2026-12 起）：`endpoint_axis_no_routes` / `endpoint_axis_dynamic_registration` /
`auth_chain_missing` / `index_truncated`。**任一非空 ⇒ 对应轴不能做「没找到=不存在」的推理。**

索引上限默认 20000：`index_truncated_at_limit=true` 时，用 `CTX_AUDIT_INDEX_MAX_FILES=200000` 放宽后重跑（`cve-replay.sh` 已默认放宽）。MCP 只读面是 29 个（完整 31 个剔除 `report_finding` / `finish_analysis`），自检不要依赖写工具。


---

## 16. 一键流水线与 CVE 回放（2026-12 起）

### 16.1 `harness/bin/pipeline.sh`

```bash
CTX_AUDIT_BIN=/path/to/ctx-audit bash harness/bin/pipeline.sh <REPO> \
  [--base REF --head REF] [--out DIR] [--min-tier structural] \
  [--with-history] [--skip-scan] [--skip-ui] [--skip-authz] [--no-fail-on-block]
```

- 阶段：coverage（`audit`）→ chains（`chain --list --min-tier`）→ ui（模板面，MCP `template_sinks`）→ authz（越权面，MCP `authz_candidates`）→ scan → gate（`--git` refs）→ history（需 `--with-history` 且给 base/head）→ drift-signals（MCP `drift_signals`）→ report；
- 产物：`<out>/report.json` / `report.md` + 各阶段原始输出（`coverage.out`、`chains.out`、`gate.json`、`drift.json`…）；
- 退出码：`0` 完成；`2` gate 阻断；`3` 前置条件失败（如 ref 不存在）；
- 实测基线：同一 Spring 项目干净窗口 exit 0（1427 文件/28 路由/4 structural 链/ui 63/scan 91/gate 0 block/drift 3-2-24）；阻断窗口 exit 2（1 block `new_unauthenticated_route` + 7 条 sink 提示）。

### 16.2 `harness/bin/cve-replay.sh`

- 输入：`harness/benchmarks/cve-replay/manifest.json`（repo + vuln/fixed ref）；
- 每案跑 `audit/chain/scan/ui` + `drift-signals`（MCP 对应 `coverage_summary` / `candidate_chains` / `scan_code` / `template_sinks` + `drift_signals`），输出记分卡（单命令 600s 超时，大仓库不挂死）；
- 判定档位（从强到弱）：`localized(kind)`（汇只出现在漏洞版）> `near_change(kind)`（汇 ±20 行被改）> `upstream_change(kind)`（调用链上游步骤文件改动）> `config_change(kind)`（配置类文件改动）> `file_change(kind)` > `present_both(kind)`；
- 2026-12 基线 7 例：log4j2 `localized`、fastjson/Nutch XXE `near_change`、Shiro/SCF/Struts2 `config_change`、Spring4Shell `present_both`；
- 注意：`present_both` 说明修复不在汇附近，**不能**据此说“引擎没找到漏洞”。