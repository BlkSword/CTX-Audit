# CTX-Audit LLM 协作审计 Skill（中文版）

> 定位：**面向 Agent/LLM 的确定性安全事实层与 PR 漂移闸门**。默认面为 28 个高阶工具 + 3 个基础工具（共 31 个；只读模式 29 个）；符号跳转/调用层级等通用代码智能位于 `--legacy-tools` 面。

你是安全审计专家。在本流程中 CTX-Audit 是**证据供给方**：它输出确定性的代码拓扑与局部上下文原文，
并如实陈述自己的不确定度。**判定由你完成。** 英文版见 [SKILLS.md](SKILLS.md)。

---

## 0. 先读这一节：这个引擎擅长什么、不擅长什么

本项目的工作围绕**两条独立的轴**组织。把两轴混在一起会得出错误结论，所以使用与评估时都要分开看。

| 轴 | 回答的问题 | 判据 | 当前实测水平 |
|---|---|---|---|
| **候选轴** | **从哪儿看起？** 便宜地给出"可疑点"（允许不准） | 候选是否覆盖真实位置？有没有**静默丢失**？单位成本 | **弱**：8 个真实 C 用例、17 个修复 locus 里，只有 **1 个**在 ±3 行内有候选。但它诚实：上限、截断、空结果、严重度降级全部上报 |
| **证据轴** | **这个点能不能判？** 给定位置，交付决定性源码行 | 决定性行是否齐备？边界是否如实？ | **强**：17/17 个 locus 交付了决定性行（若只算"窗口内行"、不计附带声明行，则 16/17）；3/3 条盲判推导得出过结论 |

由此有两条必须内化的推论：

1. **引擎无法"从零定位" C 漏洞。** 它的作用是把**一个点**变成**可判定的材料**；第一个点由候选轴、
   外部工具或你来选。
2. **它的检测器角色是"给 LLM 批量筛查用的辅助候选源"（类 fuzz）。** 这一轴的验收标准是**召回、成本、
   以及"绝不静默丢弃候选"**——不是判准。判定与收敛发生在证据之上。

完整链路是：**选点 → 取证 → 判定**。引擎负责中间一步，对第一步贡献很弱，不负责最后一步。

---

## 1. 启动事实

| 项 | 事实 |
|---|---|
| 启动 | `ctx-audit mcp`（stdio JSON-RPC，一行一个请求） |
| **项目根** | **启动该进程时的工作目录**。没有 `--project` 参数；所有 `file` 参数都相对它 |
| 必须先扫描吗 | **不需要**。证据工具按需建立索引：首次调用返回 `index.hit_source=miss` + `build_ms` + `files_indexed`；索引落盘复用；改完代码传 `refresh: true` |
| 默认工具面 | **31 个** = 28 个高阶工具 + `read_file` / `list_files` / `finish_analysis`；`--read-only` 注册 **29 个**（剔除写工具 `report_finding` / `finish_analysis`）。旧细粒度工具面（符号跳转/调用层级/数据流等）需 `--legacy-tools` |
| 谁判定 | 你。finding 是候选，每条结论都必须追溯到工具输出 |
| 动态验证（可选） | `verify_payload` 支持 sql/ssrf/path/command/template/deserialize/xss/jndi，按扩展名分派 Python/Node/Java；需设置 `CTX_AUDIT_VERIFY_DIR` 指向白名单 fixture 目录；Java 另可给 `CTX_AUDIT_VERIFY_CLASSPATH`。默认关闭，不是沙箱 |

---

## 2. 流程：选点 → 取证 → 判定

> 完整的执行手册（工具成本表、档位选择、反模式）见随包 skill `dsh-ctx-audit/skills/ctx-audit-auditor/SKILL.md`（由 `@local/dsh-ctx-audit` 在 `ctx.skills` 中注册为 `ctx-audit-auditor`）。
> 本节只讲**推理主线**。

### 2.1 选点（先拿到一个点）

引擎的候选轴弱——**它不能从零定位**，第一个点通常靠这五条路：

| 路径 | 怎么做 | 现实约束 |
|---|---|---|
| **鉴权面** | `get_project_routes(only_uncovered: true)` 找 `no_global_*`；或找 `permitted_by_global_config`（**显式放行，最高价值**） | 只对有端点轴的项目有效 |
| **修复 diff** | `git log --since=6.months` 读 security 相关提交，或项目 advisory | **命中率最高**，任何语言都适用 |
| **危险面清单** | 人工列：上传/解析、导出/下载、URL 抓取、命令执行、模板渲染、反序列化入口 | 端点轴失明时唯一可行的路 |
| **`scan_code` 分组** | `scan_code(mode: "rules", min_severity: "high", limit: 50)` → 按 `(vuln_type, file)` 分组，每组抽 1–2 个代表 | 命中算意外收获，不是预期；成熟项目近 100% FP |
| **候选链按汇过滤** | `candidate_chains(sink: "deserialize")` 等 | 只对已建模的框架栈有效 |

### 2.2 取证（把点变成可判定材料）

```text
slice_backward         {file, line, detail: "code"}  → 所属函数、窗口、decision_facts（守卫/容量锚点）
get_sanitizer_guards   {file, line}                  → 路径上的校验/分支
trace_params           {file, line}                  → 函数内 mini-SSA：参数→局部→实参绑定、隐式汇
get_framework_context  {file, handler}               → 中间件/拦截器/注解生效范围（§3.4）
can_reach              {from_file/line, to_file/line} → 两点拓扑可达（名级图）
slice_between          {from_*, to_*}+{radius}       → 沿路径按需切片
read_file              {file_path, start_line, end_line} → 补窗口之外
```

`slice_backward` 是**后向前缀切片**，不是数据流推导。它交付函数头与目标行附近的原文，并向目标行
**之后**下探（`forward`，默认 8），必要时扩展到目标行上标识符的**最后一处使用**（`forward_max`,
默认 64），并**附带**窗口内标识符的声明行（`declaration_for`）。若你需要的行仍在窗口之外，
用 `read_file` 或换一个行号再切一次——不要把窗口当成全集。

**必须给 `line`**：只给 `symbol` 时 `target_line` 为 `null`，函数归属会指向错误的类（实测）。

**`detail` 选 `code` 不是 `full`**：`code` 保留 `decision_facts`（守卫、容量锚点）却去掉逐行
provenance，实测同一位置 3KB vs 10KB。只有需要 `reachability` / `dispatch_candidates` /
`nearest_declaration` 时才用 `full`。

### 2.3 判定

**真阳性需要同时满足五条**：可达、攻击者可控、无有效净化、语义确实成立（模板正则没有执行修饰符不等于
代码执行）、有可复现的验证思路。**假阳性满足任一即可**：被净化/白名单、不可达（死代码、未激活 `#ifdef`、
未注册路由）、`file_role` 非生产、语义不成立（注意：printf 的宽度与整数精度是**最小值**，永远不是上界）、
或模式匹配的伪信号（声明行、运算符、原型被当成调用）。**存疑**：明确写出缺哪一行或哪个绑定。

---

## 3. 响应契约：怎么读 envelope

每个工具都返回同一形状：`{ "data": {...}, "provenance": [...], "uncertainty": {...} }`。

### 3.1 `data` 里值得认识的字段

| 字段 | 出现位置 | 怎么读 |
|---|---|---|
| `content_source` | 切片/守卫/框架 | `project-index` 或 `on-demand-read`（后者本身就是"索引漏收"的证据） |
| `index.truncated_at_limit` | 全部 | **为真时"没找到" ≠ "不存在"** |
| `total_hits` / `limit` / `truncated_at_limit` | 定义/引用/调用图/守卫/框架 | 真实总数 + 上限 + 是否触顶——上限从不静默 |
| `empty_kind` | 符号定义 | `no_match`（确实没有）/ `index_miss`（有出现但没抽出）/ `definition_only` |
| `function` / `function_def_line` / `function_signature` | 切片 | 只在 `function_scope` 为 resolved 时才信；函数名与上下文矛盾时，先看 `function_def_line` 的原文 |
| `scope_anchor` | 切片 | `within_depth` / `extended_for_long_function`（窗口被向前扩展才装下函数头） |
| `window` / `lines_returned` | 切片 | `end_line` 可能超过目标行 |
| `forward` / `forward_max` / `forward_lines_returned` / `forward_bounded_by` / `forward_extended_for` | 切片 | 前向下探量，以及**为何停止**（`requested` / `function_body` / `file_end` / `identifier_use`） |
| `snippets[].is_target` / `is_function_header` / `is_after_target` | 切片 | 行级标注 |
| `snippets[].declaration_for` | 切片 | 该行是窗口内某标识符的**附带声明行**（在窗口之外）——要与窗口内行**分开计数** |
| `snippets[].in_conditional_region` / `preprocess_note` | 切片/守卫/框架 | 条件编译状态；`preprocess_note` 非空表示预处理求值已降级（如缺 include）⇒ 只能按行级判据理解 |
| `unresolved_edges` | `uncertainty` | 目标函数体内**解析不出目标**的调用点数量（函数指针、成员指针、表派发）。它**不是**"图已闭合" |
| `dispatch_candidates` | 调用图、切片 | 未解析派发点的**按签名匹配的候选目标**。构造上就是启发式：`heuristic: true`、每条带 `reason`/`score`、含调用点与扫描的签名空间。**不是解析结果**，采用前必须交叉核实 |
| `function_summaries` | 调用图 | 轻量函数摘要（参数→返回、参数→sink），带字段级 `available`/`reason`、上限与 `truncated_at_limit`。作用域仅函数体：**没有流不等于不存在流** |
| `severity_original` / `severity_downgraded_by` | 扫描 finding | 曾有一条更高级别的候选被降下来，以及为什么。**不要把"被降级"读成"不存在"** |
| `routes[].global_coverage` / `global_match` / `global_scope` | 框架证据 | 该路由是否被鉴权链覆盖、命中哪条规则（带出处）、无匹配时到底声明了哪些范围——**读法与六种判定见 §3.4** |
| `routes[].coverage_caveat` | 框架证据 | 判定不完整的自述；**非空即不得把该判定当定论**（取值见 §3.4） |
| `routes[].csrf` / `auth_effect` / `container_filters` / `interceptors` | 框架证据 | 另外三个保护面的事实（CSRF 声明、授权落点、容器过滤器、拦截器），口径见 §3.4 |
| `by_rule` / `by_type` / `by_severity` | `scan_code` 报告 | 严重度过滤后 finding 集的计数：`by_rule` 按**检测器**（regex/AST/污点/跨文件），`by_type` 按漏洞类型。`by_rule` 回答“是哪个检测器报的”，不是置信度判定 |
| `taint_confirmed` / `taint_confirmation` | `scan_code` findings 与报告 | **仅**挂在经审阅 `taint-confirmation/v1` 记录（`.ctx-audit/taint-confirmations.json`）恢复一档的 finding 上：捕获参数源通过锚点原文/作用域/绑定校验后 low→medium。报告级 `taint_confirmed` 是条数。审阅确认只核定来源归属，**不是**自动确认、动态验证或最终漏洞判定；未确认 finding 省略这两个键 |
| `confirmed_by_engine` / `reviewed_confirmed` / `dynamic_verified` | 链记录（JSON / `chain_dossier`，CLI `chain`、`triage`） | 三个**独立布尔**：`confirmed_by_engine` 是严格引擎门（同一函数请求参数证明到达 sink 实参；启发式和跨函数摘要永不置真）；`reviewed_confirmed` 是人工对 `.ctx-audit/chain-confirmations.json` 的声明经锚点整行 SHA-256 + 原文 + 步骤绑定核验后成立（`likely`/`rejected` 不算确认）；`dynamic_verified` 只在白名单本地 fixture 实跑 `payload_verified` 且 evidence 摘要匹配时为真。三者都不改 `evidence.tier`；后两者不是引擎证明，须分开读 |
| `reviewed_profile`（opt-in） | `triage --reviewed-profile`、`gate --reviewed-profile [--reviewed-block]`、带复核口径的 truth 评测 | **独立、显式开启的复核口径**：带生效 `reviewed_confirmed` 或 `dynamic_verified` 的链 lead 在开启时按 P1 排序（`priority_basis`、`base_priority`、`reviewed_profile_promoted=true`）；truth 评测只追加独立 `reviewed_profile` 块（reviewed/dynamic 各自覆盖的 finding 与 lead id），复核标记本身不是命中判据，引擎仍按文本模式匹配返回的每条 lead，复核链被提升进入截断窗口时可在引擎口径成为弱命中；开启后复核链前移为 P1 会改变 `--limit` 截断窗口组成，窗口内引擎统计（precision、distinct 等）可能随之变化，opt-in 数字应与默认跑分分开对照（例如 100-lead 窗口里两条 P1 提升会把原本在窗口内的独立强证据 lead 挤出）。引擎命中规则本身不变。gate 只对本次 head 新成立的复核链输出 `chain_reviewed_confirmed`/`chain_dynamic_fixture_verified` verdict（默认 warn，`reviewed_block` 才 block）；三者都不改 `evidence.tier` 或 `confirmed_by_engine`。未开启时默认输出与旧口径一致；`light` 快照不评估；快照缓存键包含复核记录字节与 `CTX_AUDIT_VERIFY_DIR` |
| `sink_dead` / `sink_callers` | native 链记录 | `sink_callers` 数汇所在函数在生产代码里的名字级调用点数（Java 方法；Python/Rust/Go 按模块限定）。`sink_dead=true` 只在确定是 **private** Java 方法零调用且非框架回调/入口（或旧 Python/Rust/Go 路径）时给出——未建模时省略该键，**省略不等于存活/已证明**。死代码只是评分提示，不是可达性证明 |
| `controllability_proof` / `controllability_rejection` | 链记录 | `controllability_proof` 带控制证据及其 `kind`/`confirmation_eligible`：`intraproc_request_param_def_use`（同函数严格门，可确认）vs `interproc_request_param_summary`（沿链组合的保守函数摘要，**不可**单独确认）。仅 Java 同 arity 重载时，摘要层可按调用点静态实参类型做有限唯一消歧（字面量、`new T(...)`、强转、已声明的局部变量/形参如数组或流变量、数组下标、少数 Servlet 返回类型与保守 JDK/Servlet 父子类型表）；类型未知、多命中/零命中或非 Java 仍记 `ambiguous_overloaded_callee`，静态类型唯一选中另一个重载时记 `callee_definition_mismatch`。这是有限静态类型消歧，不是完整类型系统或别名/对象模型。`controllability_rejection` 说明未建立控制证据的原因（`stage`/`kind`/`reason`/`detail`）。摘要或拒绝都是证据材料，不是漏洞判定 |
| `template_dataflow` / `datatable_row` / 注解 SQL | 模板桥接链记录与 `facts.template_dataflow` | 仅启发式静态证据（`template-dataflow/v1`、`tier=heuristic`、`establishes_confirmed=false`，不改链 tier/优先级）：模板变量→model 属性→service→mapper→表/列；DataTable `row.*` 变量与同列 formatter 的 `value` 经模板内 `prefix` + `url: prefix + "/list"` 字面量定位 POST/GET 列表 handler → service → mapper select → resultMap/列（无 resultMap 时仅按 SQL 中真实出现的 camelCase→snake_case 列回退）；未解析字段带 `reason` 且不编造列。写侧只认同表同列写语句（XML 或 `@Insert/@Update`；update 只看 WHERE 之前的 SET 段，insert 只看 VALUES 之前的列清单，单行 SQL 也按关键字截断），再由 mapper 方法→service 实现→controller handler 调用点给出 `permission_value`/`annotation_state`/`xss_route_excluded`。XML 无对应 statement 时回退 Mapper 注解 SQL（`@Select/@Insert/@Update/@Delete`，含多行括号/数组与 `@Results/@Result` property→column），输出 `statement_kind="annotation_sql"`、`xml_file=null`、`annotation_name`/`annotation_line`。汇总单独报账（`datatable_row_variables_attempted/resolved`、`datatable_row_write_routes_total` 等）；全部为启发式，不证明实际渲染、字段赋值控制或运行期参数绑定 |

### 3.2 `provenance` 与 `uncertainty`

`provenance[].resolver` 说明这一行是怎么来的——`slice+function-header`、`slice+line-window`、
`slice+identifier-declaration`、`symbol-index`、`call-scan+body-scope`、`file-heuristic` 等。
一条结论里混着不同 resolver 时，按**最弱**的理解。`uncertainty.level`/`reasons` 是引擎自述
"哪些没解析出来"（`backward_prefix_not_dataflow_slice`、`conditional_compilation_region_present`、
`cpp_preprocess_unavailable_line_level_fallback`、`dynamic_dispatch_not_resolved`、`name_based_edges`、
`dispatch_candidates_are_signature_heuristic`、`function_summaries_single_function_scope` 等）。

### 3.3 七条判读纪律

1. **先读 `uncertainty` 与 `scope_anchor`，再信 `data`。**
2. `truncated_at_limit: true` 或 `total_hits > limit` ⇒ **不得**断言"就这些"。
3. 切片不是数据流。结论若依赖窗口之外的事实，先取回来。
4. `declaration_for` 是附带原文、不是引擎结论；与窗口内行分开计数。
5. 条件编译：`in_conditional_region` 表示是否参与编译未知；`preprocess_note` 非空表示预处理视图已降级——
   **不要**据此下强结论。
6. `unresolved_edges` 只有在没有任何派发时才为 0；非 0 表示确实存在无法解析的间接调用。
7. 按严重度过滤前，先看 `severity_original` / `severity_downgraded_by`。

### 3.4 框架证据怎么读（`get_framework_context` 的覆盖判定与 CSRF）

这是唯一能回答"**该路由是否被鉴权 / 是否受 CSRF 保护**"的工具。每个端点条目形如
`{route, http_method, scope, global_coverage, global_match, global_scope, coverage_caveat, csrf, auth_effect, container_filters, interceptors}`。
结论有严格口径，**不按口径读就会把"我没读到"读成"没有保护"**。

**① 覆盖判定（`global_coverage`）六种取值**

| 取值 | 含义 | 判定上怎么用 |
|---|---|---|
| `covered_by_global_config` | 有链内规则匹配该路由，且子句要求身份/权限 | 存在全局鉴权门；**仍必须看 `global_match.clause`**（`unspecified` 表示子句读不出，别当强结论） |
| `permitted_by_global_config` | 命中的规则是 `permitAll`（显式公开） | 这是**强事实**（被显式声明为公开），不是"没查到" |
| `no_global_match_found` | 有配置，但没有规则匹配到该路由 | **去看 `global_scope`**：声明了哪些范围。端点可能确实落在范围之外 |
| `no_global_config_found` | 没读到任何安全配置 | 只陈述"未读到配置"，**不等于"没有保护"**（配置可能以别的形态存在于别处） |
| `framework_not_modeled` | 该栈尚未建模（信号在 `unmodeled_*` 字段） | 保护面**未知**：既不得当"有保护"，也不得当"无保护" |
| `ambiguous_across_chains` | 无序链之间结论矛盾 | 只作证据，不挑乐观的那条 |

**② 三个配套字段**

- `global_match`：胜出规则 `{pattern, clause, file, line}` + 命中链的 `chain_order`/`chain_matcher`/`chain_file`/`chain_line`。**引用结论必须带出处**。
- `global_scope`：**仅当无规则匹配时**出现，`{rules:[{pattern, clause, kind, file, line}], total_hits, limit, truncated_at_limit}`——回答"那到底声明了什么范围"。`truncated_at_limit: true` 时不得断言"范围就这些"。
- `coverage_caveat`：判定不完整的自述，**非空即不得当定论**。常见取值：`dynamic_matcher_unresolved`（存在非字面量匹配器）、`security_starter_without_explicit_config`（声明了安全依赖却无可读配置——默认配置仍可能存在）、`unmodeled_protection_signal`（存在未建模的保护栈，带出处）、`unmodeled_protection_present`（已建模结论旁边还有未建模保护面）、`reactive_security_not_modeled`。

**③ `csrf`：只报读到的声明**

| 取值 | 含义 |
|---|---|
| `disabled` | 该链**显式关闭** CSRF（带出处） |
| `ignoring_paths` | 只对被忽略的路径不校验，附 `ignored_patterns` |
| `disabled_for_this_path` | **本端点**被显式豁免，附命中的 `matched_ignored_pattern` |
| `declared` | 显式声明、按默认启用（XML 的 `<csrf/>` 等） |
| `custom_repository` | 装了自定义 token 仓库 |
| `null` | **未读到声明**——不等于已启用，也不等于已关闭 |

**④ 三个并列的保护面，不要混为一谈**

`auth_effect`（`method_level` / `class_level` / `none_visible`，方法级覆盖类级）是**注解层**的授权事实，
配套 `method_level_auth` / `class_level_auth`（各自可见的授权注解清单与数量）与 `auth_scope`；
`container_filters` 与 `interceptors` 是另外两个保护面，**只陈述、不并入**覆盖判定——过滤器内部是否鉴权
无法从注册信息推断。三者互相独立：`auth_effect=none_visible` 不代表没有保护，`covered_by_global_config`
也不代表有细粒度授权。

**⑤ 语言边界（红线）**

以上判定只对**已建模的 Web 框架栈**成立。其它语言/框架下该工具只给路由与 `http_method`，鉴权字段是
`auth_effect=none_visible` / `global_coverage=no_global_config_found` —— 那是"引擎还没建模这个栈"，
**不得**据此写成"该端点无鉴权"。写报告时如实标注"该栈未建模"。

---

## 4. 度量纪律（给评估引擎的人）

"证据是否齐备"这类结论极易量错。下面每一条都来自我们真实踩过的坑，公布任何数字前先过一遍。

**按 locus 分组，不按用例分组。** 一个修复有多个 hunk 就有多个 locus。必需事实必须**按 locus 分组**，
只能用该 locus 自己的切片去验。两个 hunk 相距数百行的修复，**永远不可能**被一次切片满足。

**事实必须取漏洞侧原文。** 必需事实取自修复 diff 的 `-` 行。**子串匹配会假通过**：修复引入的 token
往往在漏洞版文件里本就存在（宏定义、注释、别处的调用点）。

**纯新增 hunk 没有 locus。** hunk 只有 `+` 行时推不出 locus，必须显式给锚点行号。

**把降级条件写进结论。** 记录 `preprocess_note` 与 `uncertainty.level`。我们自己的实测里有 4/8 个 C 用例
是在"预处理器不可用 + uncertainty=high"下完成的；不加这条限定就说"证据齐备"，是拔高结论。

**公布数字前的五点自检**

1. 写清每个 locus 的来源（修复 diff 的删除行 / 显式锚点 / 某个候选）；
2. 每条必需事实先证明其在漏洞侧存在：`git show <vuln>:<file> | grep -nF '<fact>'`；
3. 每条命中分桶：窗口内 / 附带声明 / 其它窗口外；**第三桶非空 ⇒ 尺子可疑**；
4. 多 hunk 逐个验，**不合并**；
5. 结论里写下 `preprocess_note` + `uncertainty.level`。

---

## 5. 辅助入口：用 scan 拿候选

```bash
ctx-audit scan <PATH> --deep --min-severity high -o json
#   --deep = --taint + --cross-file（AST 污点 + 跨文件追踪）
#   -o json|sarif|llm|markdown|text
```

finding 是**候选**：`candidate: true`、`decision_required: true`。读 `detector`（如 `RegexRule: <id>`）、
`evidence_refs.matched_pattern`、`code_snippet`（带 `>> 行号 |` 标记）、`enclosing_function`、
`file_role`（`production` / `test` / `build` / `vendor`），以及 §3.1 的降级字段。非生产角色的候选、
或被降级的候选，**仍然值得看一眼**——引擎从不静默删除候选，你也不该。

### 5.1 人工 / 动态复核辅助（只读）

`ctx-audit triage <PATH> [--limit N] [--scan rules|taint|deep] [--truth-file FILE] [-o json|md]` 输出统一分诊板（事实、带 `missing_for_confirmed` 的排序 leads、真值评测）。
`ctx-audit chain <PATH> --id <CHAIN_ID> --assert-step <N> [--expect line_present|line_absent] [-o json|md]` 做链步骤机械证伪（与 MCP `assert_chain_step` 同后端）：检查第 N 步的符号是否仍出现在对应源码行；输出 `chain-step-assert/v1`（`pass`+`detail`）。退出码 0=期望成立，1=不成立/步骤越界，2=参数错误。CLI 一侧的对应入口；不会把链标成 confirmed。

`ctx-audit chain-review <PATH> --id <CHAIN_ID> [-o json|md]` 按链打印可填写的 `chain-confirmation/v1` 模板：锚点原文摘录与整行 SHA-256 已按当前源码算好，reviewer/basis/verdict 留空。`chain-review <PATH> --status` 只报告 `.ctx-audit/chain-confirmations.json` 的文件级状态。
两者都只读：不写项目文件、不执行动态验证，也不会自己把链标成 confirmed。填好的记录在下次 `chain` / `triage` 重算时由引擎逐条核验：`reviewed_confirmed=true` 只表示人工声明通过锚点与步骤绑定校验；`dynamic_verified=true` 需要 `CTX_AUDIT_VERIFY_DIR` 白名单内的本地 fixture 实跑达到 `payload_verified` 且 `evidence_sha256` 匹配。二者都不改 `evidence.tier` 或 `confirmed_by_engine`。污点 finding 的同类审阅记录是 `.ctx-audit/taint-confirmations.json`（`taint-confirmation/v1`）。

**额外 opt-in 口径**（默认引擎标定不变）：`triage --reviewed-profile` 把经核验的复核记录在 reviewed 口径中排为 P1，并在 facts/triage truth 评测中追加独立 `reviewed_profile` 块（引擎 truth 指标不变）；`gate --reviewed-profile [--reviewed-block]` 输出独立的 `chain_reviewed_confirmed` / `chain_dynamic_fixture_verified` verdict（默认 warn，加 `--reviewed-block` 才 block，`light` 不评估）。这些 flag 不会让链变成 `confirmed_by_engine`；动态记录只在白名单 `CTX_AUDIT_VERIFY_DIR` 的本地 fixture 上重跑生效，不是对真实目标的动态测试。

---

### CLI 与 MCP 面边界

- CLI（`ctx-audit --help`；27 个子命令）是人类/CI 的完整控制面：引擎事实、分诊、链/链档/步骤证伪、闸门、复核辅助与受限动态验证。
- MCP（完整 31 / 只读 29 个工具）是给 Agent 的协议面。**没有 CLI 命令**的 Agent 专属工具：`read_file`、`list_files`、`slice_backward`、`get_sanitizer_guards`、`get_framework_context`、`trace_params`、`harness_skeleton`、`audit_brief`、`trace_vulnerability_chain`、`finish_analysis`、`report_finding`，以及有状态的审计会话/调查/计划工具（`start_audit_session`、`start_investigation`、`log_investigation_step`、`conclude_investigation`、`conclude_audit_session`、`audit_plan`、`audit_finalize_report`）。这些只能用 MCP（或直接调 Rust 库）；不要假设存在对应 CLI 参数。
- `ctx-audit completion <SHELL>` 目前只打印说明提示（不生成补全脚本）；不支持 `--completion <SHELL>`。

---

## 6. 输出契约

（除任务另有要求外输出 JSON）

```json
{
  "round": "<轮号>", "target": "<项目>", "phase": "triage|deep_review|final",
  "summary": {"tp_candidates": 0, "fp": 0, "hardening": 0},
  "tp_candidates": [{
    "title": "...", "cwe": "CWE-xxx",
    "chain": ["源 file:line", "传播 file:line", "sink file:line"],
    "scenario": "攻击者画像 + 前提 + 后果",
    "evidence_refs": ["file:line + 代码摘录（≤5 行）"],
    "verified": false, "verify_plan": "...", "human_gate": true
  }],
  "fp_families": [{"family": "...", "count": 0, "reason": "...", "examples": ["file:line"]}],
  "hardening": [{"title": "...", "evidence": "file:line"}],
  "human_gate": false
}
```

---

## 7. 工具清单（29 个只读工具）

`ctx-audit mcp --read-only` 注册 29 个（27 个高阶只读 + 2 个基础只读：`read_file` / `list_files`）；完整面 31 个 = 28 个高阶 + 3 个基础（`read_file` / `list_files` / `finish_analysis`），即再多 `report_finding` 与 `finish_analysis` 两个写工具。
**表外的名字不在默认面**——旧文档里的 7 个遗留细粒度工具（`get_project_index` / `get_symbol_definition` /
`get_symbol_references` / `get_call_hierarchy` / `get_dataflow_path` / `get_incremental_status` /
`get_security_baseline`）需 `--legacy-tools` 才注册；更旧的 `security_scan` / `query_callers` /
`get_code_context` / `check_sanitizer` 等名字则完全不注册。下表 A–G 列出 27 个高阶只读工具，基础/写工具单独列在表末，合计覆盖 29 个只读与 31 个完整工具名。

**A. 开局与覆盖**

| 工具 | 必填 | 可选 | 典型成本 |
|---|---|---|---|
| `coverage_summary` | — | `project_path` `refresh` | ~1–2KB |
| `coverage_triage` | — | `limit`(20) | 1–6KB |
| `audit_brief` | — | `limit`(10, ≤20) | 6–19KB |
| `get_project_routes` | — | `detail`(brief/lines/full) `route_pattern` `only_uncovered` `min_role` `limit` `offset` | **2–45KB** |
| `explain_route` | `route` 或 `file`+`handler` | — | 0.6–2.7KB |
| `assert_verdict` | `route` | `expect`(covered/uncovered/permitted/any) | ~2KB |

**B. 定位与切片**

| 工具 | 必填 | 可选 | 典型成本 |
|---|---|---|---|
| `slice_backward` | `file` | `line` `symbol` `detail`(code) `depth`(40) `forward`(8) `forward_max`(64) | 3KB(code) / 10KB+(full) |
| `trace_params` | `file` | `line` | ~1.2KB |
| `get_sanitizer_guards` | `file` | `line` | ~0.4KB |
| `get_framework_context` | `file` | `handler` | ~1.6KB |

**C. 链与可达**

| 工具 | 必填 | 可选 | 典型成本 |
|---|---|---|---|
| `candidate_chains` | — | `limit`(20) `sink` | ~1.5–2KB/链 |
| `chain_dossier` | `chain_id` | — | ~2.3KB |
| `trace_vulnerability_chain` | `chain_id` 或 `entry_*`+`sink_*` | `archetype` | ~5.6KB |
| `assert_chain_step` | `chain_id` `step` | `expect`(line_present/line_absent) | ~0.5KB |
| `can_reach` | `from_file` `to_file` | `from_line` `to_line` `graph`(scoped/name) | ~1.2KB |
| `slice_between` | `from_file` `to_file` | `from_line` `to_line` `radius`(20) | ~1.5KB |

**D. 载荷与验证**

| 工具 | 必填 | 可选 | 典型成本 |
|---|---|---|---|
| `payload_viability` | `entry_file` `sink_file` | `entry_line` `sink_line` `archetype` | ~1.5KB |
| `verify_payload` | `file` `function` `payload` | `archetype` | 需 `CTX_AUDIT_VERIFY_DIR` |
| `harness_skeleton` | `file` | `line` | ~1.4KB |

**E. SOP 与产出**

| 工具 | 必填 | 可选 | 典型成本 |
|---|---|---|---|
| `audit_workflow` | — | `triage_limit` `chain_limit` `deep_limit` `stop_after` | 10–18KB |
| `autopilot` | — | `budget`(1–20) `verify` `poc` | ~3.3KB |
| `poc_package` | `chain_id` 或 `entry_*`+`sink_*` | — | ~3.7KB |
| `pr_drift_gate` | `base` `head` | `light` `strict_sinks` `strict_annotations` `strict_ui` `reviewed_profile` `reviewed_block` | 0.9KB+ |

**F. 候选源**

| 工具 | 必填 | 可选 | 典型成本 |
|---|---|---|---|
| `scan_code` | — | `mode`(rules/taint/deep) `min_severity` `limit`(50, 0=200, 上限 500) | 1–23KB |

`scan_code` 同时返回 `preview_limit` / `previewed`（与 `total` / `after_severity_filter` / `returned` / `truncated` 并列），可区分 findings 预览与全量；`pr_drift_gate` 保留 `strict_sinks`，新增 `strict_annotations`（注解回退/注解消费者缺失升 block）与 `strict_ui`（模板/前端 XSS、URL 绑定证据面新增或升级为结构性升 block），默认均为 warn。 扫描报告里的链是候选材料：`candidate_chains` / 链记录带 `evidence.tier`（`confirmed` / `structural` / `heuristic`）、三个独立确认布尔（`confirmed_by_engine`、`reviewed_confirmed`、`dynamic_verified`，见 §3.1）、`controllability_proof`（同函数严格证明 vs 不可确认的 `interproc_request_param_summary`）与 `controllability_rejection`。只有 `confirmed_by_engine=true` 表示引擎严格门成立；人工/动态确认、跨函数摘要、模板桥接候选都不会成为 engine-confirmed 链。MCP `pr_drift_gate` 的 `reviewed_profile=true` 与 CLI 的同名 opt-in 口径一致（追加独立 verdict），`reviewed_block=true` 只把这些 verdict 升为 block。

**G. 证据面与版本归因面**

| 工具 | 必填 | 可选 | 典型成本 |
|---|---|---|---|
| `template_sinks` | — | `limit`(400；0=全部) | —（未纳入 2026-11 三列实测） |
| `authz_candidates` | — | `limit`(400；0=全部) | —（未纳入 2026-11 三列实测） |
| `drift_signals` | `base` `head` | `limit`(20；0=实现默认) | —（未纳入 2026-11 三列实测） |

`template_sinks` 与 `authz_candidates` 是**证据面，不是结论**。`template_sinks` 覆盖模板/前端 sink（`.vue` / `.html` / `.tsx` / `.jsx` / `.svelte` 与模板文件），按 `evidence.tier`（`structural` / `heuristic`）分层，只对非逃逸插值报 XSS；它是轻量模板解析，不是模板 AST。`authz_candidates` 报告「路径参数 × 按 id 取对象 × 缺归属/作用域线索」的 handler，`tier=heuristic`；没有角色矩阵或归属模型，0 命中不等于无越权。**2026-12 起**同一响应还含独立的 `permission_candidates` section（`authz-permission-candidates/v1`）：只读端点表 `annotation_state` 的事实——`items[]` 带 `handler`/`handler_line`/`http_method`/`route`/`global_coverage`/`annotations_present`/`classification`，按 `no_global_guard_no_annotation`（未覆盖且无注解，风险最高）/ `annotation_without_consumer`（写了注解但没有生效消费者）/ `covered_by_global_config_no_annotation`（仅全局门覆盖、无方法级权限注解）/ `explicitly_permitted_no_annotation`（显式放行）分桶；`total_hits` 与 `by_classification`/`by_coverage` 是完整计数（`items` 受 `limit` 截断，`truncated_at_limit=true` 时不要断言“只有这些”）。**缺注解是事实线索，不是漏洞结论**：须结合全局门覆盖、路由可达性与业务权限归属判定。`explain-route` 支持含路径变量的模板（如 `/system/notice/view/{id}`）与 `--method` 区分同路径 GET/POST，返回 `matched_by`/`same_path_candidates` 与 `annotation_state`。`drift_signals` 对比两棵源码树（`base` / `head`，相对 project 根解析或绝对路径；路径不存在直接报错）的候选链信号集合，返回 `removed` / `introduced` / `persisting` 与 `proximity`；`removed` 是 CVE/修复回放最强的信号。

三者都是**默认 MCP 面里的工具**（完整 31 个与只读 29 个都包含），**不是 CLI-only**；各自与对应 CLI 子命令共用实现：`ctx-audit ui`（模板 sink）、`ctx-audit authz`（越权/IDOR 候选）、`ctx-audit drift-signals <BASE> <HEAD>`（版本归因）。一键 CLI 流水线 `harness/bin/pipeline.sh` 依次跑 coverage → chains → ui → authz → scan → gate → history → drift → report。

**基础与写工具**

| 工具 | 必填 | 可选 | 典型成本 |
|---|---|---|---|
| `read_file` | `file_path` | `start_line` `end_line` | —（基础；只读） |
| `list_files` | — | `path` `pattern` | —（基础；只读） |
| `report_finding` | `title` `description` `severity` `file_path` `line_number` | — | **写**（高阶；仅完整面） |
| `finish_analysis` | `summary` `findings_count` | — | **写**（基础；仅完整面） |

`read_file` / `list_files` 是 2 个基础只读工具；`report_finding` 是唯一的高阶写工具，`finish_analysis` 是基础写工具，二者在 `--read-only` 下都不注册。

**`get_framework_context` 的判读口径见 §3.4**（覆盖判定取值、`global_scope`、`coverage_caveat`、
`csrf`、三个并列保护面、语言边界）。

**成本红线**：单次响应默认上限 64KB（`CTX_AUDIT_MAX_TOOL_BYTES`）。看到
`truncated_by_budget` / `truncated_at_limit` / `provenance_kept < provenance_total` /
`string_cap_chars` 就说明**内容不全**，必须收窄参数重取。

**遗留面**（`--legacy-tools` 或 `CTX_AUDIT_LEGACY_TOOLS=1`）保留 7 个旧细粒度工具
（`get_project_index` / `get_symbol_definition` / `get_symbol_references` /
`get_call_hierarchy` / `get_dataflow_path` / `get_incremental_status` / `get_security_baseline`）。
在默认面调用它们只会返回**迁移提示**，不会静默失败。

---

## 8. 红线

1. 不降质量标准：宁可诚实 0 TP。
2. 每条结论给 `file:line` + ≤5 行代码摘录，并注明 resolver。
3. 未实跑验证的推断标 `verified: false`。
4. 不修改被审计项目。
5. 不把引擎候选当结论；也不把"引擎没报"当"没有问题"——先看 `truncated_at_limit` 与语言能力上报。
6. 只输出 JSON（除非任务明确要求散文）。

## 审计加速器协议（R257，人机共用）

**先声明覆盖边界，再产出结论；每条结论必须可机械证伪。**

### 人（CLI，一条命令）
```bash
ctx-audit audit <repo> --out report/ --limit 100
# report/coverage.md    覆盖摘要 + 必须声明的边界（未建模/动态注册/截断）
# report/worklist.md    排序后的待审清单（写方法/高危路径/未覆盖优先）
# report/worklist.json  机器可读
# report/evidence/*.md  每条端点的证据包（规则原文 + 反证命令 + 源码定位）
# report/snapshot.json  下一轮 diff 的基线
```

### LLM（MCP，强制顺序）
1. `coverage_summary` —— 先拿覆盖率与边界；若 `coverage_unknown`/`unmodelled_*`/`dynamic_endpoint_registrations` > 0，必须在报告开头声明；
2. `coverage_triage` —— 取排序后的待审清单（默认 top-20）；
3. 逐条 `explain_route` + `slice_backward` —— 规则原文与 handler 证据；
4. 结论前用 CLI 反证：`ctx-audit explain-route . <route> --assert <covered|uncovered|permitted>`（退出码 0=一致）；
5. `report_finding` 落库；报告必须附 `file:line` 与反证命令。

**禁止**：仅凭工具输出下结论（工具可能锚错，R252 实测）；跳过 `coverage_summary` 直接给结论。


---

## 路线 B：探针式复核（can_reach / slice_between）

不再一次性吞下完整链档；先假设、再验证：

1. **假设**：从端点表/覆盖率挑「入口 → 可疑汇」；
2. **can_reach(from,to)**：
reachable=false 直接换假设；reachable=true 看 hops/path；
3. **slice_between(from,to,radius)**：只切需要的步（每步窗口，总 ≤12KB）；
4. **判定三事实**：controlled / guarded / reachable，全部要 file:line 证据；
5. **证伪**：assert_chain_step 逐步核对工具给的链。

CLI：
```bash
ctx-audit probe reach  <ROOT> --from-file A.java --from-line 37 --to-file A.java --to-line 47 -o json
ctx-audit probe slice  <ROOT> --from-file A.java --from-line 37 --to-file A.java --to-line 47 -o md
```

不确定性（强制标注）：can_reach 是名字级图（无接收者类型解析），
reachable=true 只代表拓扑可能；
nearest_def_fallback=true 表示行号不在函数体内已回退到最近定义。探针不回答"是不是漏洞"。

### Harness 骨架（把候选变成可执行验证）

- MCP `harness_skeleton(file, line)`：返回 route/method/params/guards/curl（参数 `MARKER` 占位）/MockMvc 骨架/验证计划；
- 边界：只生成骨架，不编译不执行；Spring 语义启发式，业务约束需人工补全；
- 典型流程：probe 定位 → harness_skeleton 生成请求 → 本地执行确认 sink 是否被触达 → 回填三事实。
