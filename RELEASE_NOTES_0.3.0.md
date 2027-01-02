# CTX-Audit 0.3.0 Release Notes

**发布日期**：2027-01-02　|　**版本**：`0.3.0`　|　**许可证**：Apache-2.0

## 概览

CTX-Audit 0.3.0 是自 `0.2.1`（2026-11-29）以来的首个功能版本，定位进一步明确为**面向人工审计取证与 Agent 协作的确定性安全事实层**：引擎只输出可复核的事实、证据、门禁与可证伪的拒绝理由；`confirmed` 判据保持严格（`heuristic`/`candidate`/模板桥接链绝不称 confirmed），最终判定仍由人或经授权的 Agent 作出。

本版本带来四类能力：

1. **证据面与链层加深**：模板文件进入链层（模板桥接链）、启发式模板数据流/写侧来源（`template-dataflow/v1`，含 DataTable `row.*`/同列 formatter、Mapper 注解 SQL 回退与写侧边界修正）、跨函数参数摘要（只给非确认级控制证据/拒绝原因）、Java 同 arity 重载的有限静态类型唯一消歧；
2. **人工/动态复核通道**：`chain-confirmation/v1`（只读 `chain-review` 模板 + 锚点摘录/整行 SHA-256/步骤绑定只读核验；`reviewed_confirmed` 与白名单本地 fixture 的 `dynamic_verified` 为独立布尔）、`taint-confirmation/v1` 捕获参数源审阅；以及独立 opt-in 的 `reviewed_profile`（triage/truth/gate）；
3. **统一分诊板与默认首屏可读性**：`triage` 统一事实/线索/优先级/真值文本覆盖校准；新增附加展示层 `first_screen`（同源同 kind 归并、`focus/next/rest` 分层、`evidence_strength` 与 `heuristic_risk` 排序）与少量保守静态假阳性过滤；**默认 legacy `leads` 排序/ID/priority/tier/truth 输入不变**；
4. **DSH 原生插件替代独立控制台**：`dsh-ctx-audit/`（`@local/dsh-ctx-audit`，插件版本 0.3.0）在审计预设内提供手动连接、可编辑全局工作区/引擎路径、29 个只读原生工具与 31 张专用工具卡；CLI 补齐 `chain --assert-step` 并修正帮助/文档口径。

本版本同时包含明确的删除项（独立 `console/` 应用与旧 `harness/plugins` 契约面）——见“移除与不兼容变更”。

## 重点亮点（Highlights）

- **严格确认判据不放松**：`confirmed_by_engine` 仍只在同一 handler 函数体的请求参数污点严格证明且通过漏斗时为真；真实目标上该值可为 0。`reviewed_confirmed`、`dynamic_verified`、AI 初审均是独立事实，**不会**被改写成引擎 confirmed。
- **模板数据流 → 表列 → 写路由**：`template-dataflow/v1` 将模板非转义变量经 model → service → mapper 追到 MyBatis XML/注解 SQL 的 resultMap/列，并映射同表同列写侧语句到 controller 路由的注解状态/权限值/`xss_route_excluded`；仍为 `tier=heuristic`、`establishes_confirmed=false`。
- **DataTable `row.*` 与注解 SQL**：行字段与同列 formatter `value` 通过模板内 `prefix`/`url` 字面量定位列表 handler → service → mapper 列；XML 无匹配时回退 `@Select/@Insert/@Update/@Delete`（含 `@Results/@Result` 与 snake_case）；未解析字段带 `reason`，不发明列/路由。
- **跨函数摘要与拒绝理由**：`interproc_request_param_summary` 沿既有名字级 steps 保守组合（`confirmation_eligible=false`），输出非确认级控制证据或 `controllability_rejection`（reason/detail 说明卡在哪条不传播规则/实参）；Java 重载只按调用点静态实参类型做有限唯一消歧，未知仍拒。
- **人工/动态复核通道**：`chain-review` 只读生成可填写的 `chain-confirmation/v1` 模板；`reviewed_confirmed` 需锚点/哈希/坐标/步骤绑定全部核验，`dynamic_verified` 仅在 `CTX_AUDIT_VERIFY_DIR` 白名单本地 fixture 实跑达到 `payload_verified` 且 `evidence_sha256` 匹配时生效。
- **独立 `reviewed_profile`（opt-in）**：`triage --reviewed-profile`、`gate --reviewed-profile [--reviewed-block]`、`--truth-file` 评测可分别消费复核结果；默认输出不含这些键。
- **`first_screen` 展示层**：按 `source+file+kind` 折簇、分层、层内证据强度/风险排序；Markdown 首屏先显示归并视图并保留可展开的 legacy 表；**未切换默认 legacy leads 顺序**。
- **新 CLI 能力**：`chain --id <ID> --assert-step <N> [--expect line_present|line_absent] [-o json|md]` 为链步骤机械证伪，退出码 0/1/2 可进 CI；27 个子命令均有帮助说明，根帮助中文化并说明 CLI/MCP 边界；`completion` 诚实占位。
- **DSH 原生插件**：手动连接（启动不自动发现/连接）、一个全局可编辑审计工作区与引擎路径、owner-only API、31 张专用卡片、双语；支持放在 nginx Basic Auth 之后对外提供 DSH Web（仍需 DSH 自带 token 登录）。

## 新增（Added）

### 证据面与链层
- 模板/前端 sink 证据面（`ui` / MCP `template_sinks`）、越权/IDOR 证据面（`authz` / MCP `authz_candidates`）、版本差异信号（`drift-signals` / MCP `drift_signals`）纳入默认 MCP 工具面（28 高阶 + 3 基础 = 31；只读 29）。
- 模板 XSS 桥接链：`.html/.ftl/.jsp` 的 ui structural XSS 候选经控制器视图字面量启发式链接入链层（`template_chain=true`，全部 heuristic/candidate/killed_at=reach）。
- `template-dataflow/v1`、MCP/汇总字段 `template_dataflow`、`datatable_row` 与 `statement_kind="annotation_sql"` 回退路径；写侧 WHERE/VALUES 边界修正与 `datatable_row_*` 独立计数。
- 跨函数摘要 `interproc_request_param_summary`、`controllability_rejection.stage/kind/reason/detail/confirmation_eligible:false`；Java 重载的静态类型唯一消歧（`callee_definition_mismatch`、`no_tainted_return_value` 等拒绝原因）。
- Java `sink_dead_hint` 修正：被同文件其他方法调用的 helper 不再误标死代码，仅 private 零调用非入口判死。
### 复核与独立口径
- `chain-confirmation/v1`（`.ctx-audit/chain-confirmations.json`）、只读 `chain-review`（`--id` 模板、`--status` 状态）、`chain_confirmation_status` / `chain_review_template_report` 等公开导出；`taint-confirmation/v1`（`.ctx-audit/taint-confirmations.json`）。
- `audit_triage_report_with_profile` / `audit_triage_report`；`evaluate_triage_truth_with_profile` / `evaluate_triage_truth`；`GateOptions.reviewed_profile` / `reviewed_block`。
- `triage --reviewed-profile`、`gate --reviewed-profile` / `--reviewed-block`；MCP `pr_drift_gate` 新增 `reviewed_profile`、`reviewed_block` 可选参数。
- gate 快照缓存盐升级为 **v8 / light-v5**，缓存键混入审阅记录字节与 `CTX_AUDIT_VERIFY_DIR`；`Snapshot.reviewed_chains` 投影与独立复核 verdict（`chain_reviewed_confirmed` / `chain_dynamic_fixture_verified`，默认 warn，reviewed_block 才 block）。
### 分诊与首屏
- 统一 `triage` 板（`audit-triage/v1`）：事实/线索分栏、P1–P3、`missing_for_confirmed`、拒绝原因、模板渲染链接互指、缺权限注解事实与配置互指、Markdown 摘要与首屏表。
- `first_screen` 展示层（`triage-first-screen/v1`）：`source+file+kind` 折簇、`focus/next/rest` 分层、`evidence_strength`/`heuristic_risk`、模板桥接镜像行折入同文件 UI 簇；`scripts/triage_first_screen_bench.cjs`、`triage_first_screen_golden_guard.cjs`、`triage_phase0_annotation.cjs`；版本化机械 golden 快照。
- `ui_sinks` 保守去除明确静态假阳性（静态 `.html("...")` 字面量、静态-only `onerror` 回退、纯字面量 Vue `v-html="$t('literal')"`）。
### CLI 与文档
- `chain --assert-step/--expect`（退出码 0/1/2；`-o json|md`）。
- help 修补：根 `about/long_about` 中文化与定位/MCP 边界说明；`analyze` 顶层描述；`verify --archetype` 与 `triage --limit` 说明校正；`completion` 改为诚实占位提示；README/README_EN 与 SKILLS/SKILL-CN 补充 `first_screen`、`reviewed_profile`、`template_dataflow`、`assert_chain_step`、CLI/MCP 边界与远程部署说明。
### DSH 原生插件与部署
- 独立 `dsh-ctx-audit/` 包 `@local/dsh-ctx-audit` 0.3.0（DSH 0.3.0-rc.4 / Node 24.22.3+）：手动连接、全局 workspace/enginePath（Settings 持久化）、29/31 scoped 工具、31 张工具卡、双语、`/ctx-audit` 命令与随包 skill；`harness/bin/install-dsh-plugin.sh` 安装并校验组合。
- 可选远程部署：DSH web 仅绑定回环，前置 nginx Basic Auth 反代并保留 DSH token 登录（README 提供最小片段；`--public-url`/`--trusted-host`；WebSocket/长超时）。

## 变更（Changed）

- 定位表述统一为「人工审计取证辅助 / 确定性证据层」，README/README_EN 明确证据等级表（confirmed/structural/heuristic/reviewed_confirmed/dynamic_verified）与“不自动判定漏洞”。
- MCP 默认工具面为 **28 高阶 + 3 基础（31；只读 29）**：新增 `template_sinks`、`authz_candidates`、`drift_signals`；`pr_drift_gate` 增加 `reviewed_profile`/`reviewed_block` 参数；`assert_chain_step` 的 CLI 对应入口为 `chain --assert-step`。
- `gate` 严格模式补充 `--strict-annotations`、`--strict-ui`，新增 `--reviewed-profile`/`--reviewed-block`；`triage --scan` 上限 800（无 scan 400），`scan_report` 预览口径 `preview_limit/previewed`，MCP 负载预算按 pretty 口径、截断同时作用于数组/`provenance`/长字符串并报账 `items_removed_by_key`。
- triage 模板/前端/权限/配置事实互指、`facts` 在截断前统计全量、`scan` 低严重度与 scan lead 上限修复（这些改动保持默认降噪与证据口径一致）。
- `triage --truth-file` 评测：`match_strong_all`（AND 组）、`evidence_expected` 分母与独立强证据 lead 去重；`--reviewed-profile` 追加独立 block。
- 插件与包版本统一 **0.3.0**（`Cargo.toml`/`Cargo.lock`、`dsh-ctx-audit/package.json`、`lib/engine.js` clientInfo、`VERSIONING.md` 等）；DSH 适配由旧版控制台改为原生插件。

## 修复（Fixed）

- 严格 confirmed 口径下修 Java 建图/伪 callback/跨语言同名/data.length 数值派生/URL 编码与响应对象等假确认风险，confirmed 仍由严格门唯一决定。
- `scan` 与 triage 的降档/截断口径（facts 全量计数、scan 预览上限、lead 上限、降档原因保留）、模板 XSS 的 JS 字符串拼接/属性/`sprintf` 检测与 `template_dataflow` 启发式引导；`sink_dead` 假死修复。
- gate 快照缓存键/盐（v8 / light-v5）防止审阅记录或 `CTX_AUDIT_VERIFY_DIR` 变化时误用旧快照；`reviewed_profile` 只读消费核验过的三个独立布尔。
- Java 重载消歧只做静态类型唯一命中，未知/多命中仍拒绝；`callee_definition_mismatch` 替换原来的粗粒度 ambiguous 说明。
- `verify --archetype`、`triage --limit` 说明；`completion` 原提示了不存在的 `--completion` 全局参数（已改为诚实占位，不误导）。
- DSH 插件：手动连接/断开、全局 workspace/enginePath 持久化与重启优先、allowedRoots 边界、损坏容错、工具面只在预设 scope 且 connect 后出现；`/ctx-audit workspace` 保存后断开旧连接、不自动重连。

## 移除与不兼容变更（Removed / Breaking）

- **独立 `console/` Web 应用及 `@local/ctx-audit-web` / `harness/plugins/ctx-audit-web` 已移除**。界面由 DSH 原生插件 `@local/dsh-ctx-audit` 的 **Settings → CTX-Audit** 与会话工具卡承担；旧的 `/ctx-audit-console` 静态 SPA/API、输入框目标选择器、`/ctx-audit/api/scope*`、`/picker/*`、`/target/validate`、全局 `/reload` 不再存在。使用旧控制台/旧插件接口的集成需迁移。
- **DSH 插件要求 DSH `0.3.0-rc.4` 与 Node `24.22.3+`（或 ≥26.13.1）**；旧 DSH 0.1 无法直接加载；旧 `harness/skills/ctx-audit-auditor/SKILL.md` 路径已迁移到 `dsh-ctx-audit/skills/ctx-audit-auditor/SKILL.md`。
- **默认 MCP 工具面新增 3 个证据工具（`template_sinks`/`authz_candidates`/`drift_signals`）**：工具数从 0.2.1 的旧面变为 **31（只读 29）**；若你的 MCP 客户端写死旧工具表/旧数量，请按新表更新（依 `VERSIONING.md`，MCP 工具面变动属于 minor 变更）。
- `chain` 的旧 `--format md` 文案改为 `-o md` 一致（以当前 `--help` 为准）；`completion <SHELL>` 不再声称生成补全脚本。
- 默认行为保持不变的部分（下节“兼容性”）；新 `reviewed_profile`/`first_screen` 不替换旧输出字段顺序/内容，默认 CLI/truth 结果保持旧口径。

## 验证（Verification）

- **Rust workspace**：`cargo test --workspace --release --offline --locked` → **797 passed / 0 failed / 1 ignored**（doc-test example ignored；在 2027-01-01 最终源码上；`ctx-audit-tools --lib` **323 passed**）。
- **Release build**：`cargo build --release --offline --locked` → **BUILD_EXIT=0**（4m02s，版本号同步后的最终复跑）；`ctx-audit --version` 输出 **`ctx-audit 0.3.0`**。
- **CLI 冒烟**：`ctx-audit --help` 列出 27 个子命令；`chain --assert-step` 在真实链上实测 pass=true rc0、line_absent rc1、越界 rc1、md rc0、非法参数 rc2；不改变 tier/confirmed。
- **首屏与护栏**：`first_screen` 变体/不变量/确定性测试通过；机械 golden p2g guard **225 checks / 0 failed**（仅字节/结构快照，不是人工黄金集）；默认 `leads` 排序/tier/truth 不变。
- **复核通道**：本地验证环境（不写入本仓库）的审阅记录在 chain/triage/gate/truth 上验证了接受/拒绝/未记录/冷热缓存与 opt-in verdict 行为；`dynamic_verified` 仅在白名单本地 fixture 实跑达到 `payload_verified` 且摘要匹配时为 true；未对任何真实目标做新的动态测试。
- **DSH 插件**：`dsh-ctx-audit` 单元/集成 **47/47 pass**；真实 DSH 0.3.0-rc.4 + 真实 `ctx-audit 0.3.0` 在 Linux 上经 nginx Basic Auth + DSH token 反代验证：无/错凭据 401、正确凭据+token 页面 200、手动连接后 `connected:true/toolCount:29` 与真实 `ctx-audit mcp --read-only` 子进程、换工作区/持久化/重启行为符合设计。
- **clippy（咨询性）**：`cargo clippy --workspace --all-targets --release --offline --locked` 仍会被 `deepaudit-core` 既有 `clippy::eq_op` 阻断，未在本版本清理存量 warning；`cargo fmt` 未作为门禁运行。

## 兼容性与升级（Compatibility & Upgrade Notes）

### 从 0.2.1 升级
1. `cargo build --release` 重新构建；CLI 现有子命令/参数保持向后兼容，新增 `chain --assert-step/--expect` 与 `triage/gate --reviewed-profile` 等可选参数。
2. **移除独立控制台后**：删除对 `console/`、`@local/ctx-audit-web`、`/ctx-audit-console*` 的启动/调用；改用 `harness/bin/install-dsh-plugin.sh` 安装 `dsh-ctx-audit` 到 DSH `web` profile，并确保 DSH 0.3.0-rc.4 + Node 24.22.3+；重启 DSH 后在 Settings → CTX-Audit 保存 workspace/enginePath 并点击「连接」（或 `/ctx-audit connect`）。
3. **MCP 客户端**：默认工具表新增 `template_sinks`、`authz_candidates`、`drift_signals`；只读模式 29 个。若写死旧列表请更新；`pr_drift_gate` 新增可选 `reviewed_profile`/`reviewed_block`（默认均 false，不影响旧判决）。
4. **gate 缓存**：盐升至 v8 / light-v5，旧缓存自动失效（首次重建）；审阅记录或 `CTX_AUDIT_VERIFY_DIR` 变化时缓存键不同，不会误用旧快照。
5. **默认输出**：`triage --limit 0` 新增 `first_screen` 字段（legacy `leads` 不变）；默认 truth 评测与默认 gate 判决保持旧口径。使用 `--reviewed-profile` 时的 truth 窗口组成变化需与默认跑分分开解读。
6. **插件版本**：`@local/dsh-ctx-audit` 0.3.0；旧的 DSH profile bundle 列表若仍含 `@deepseek-ai/dsh-web-app`/旧插件，请按 `install-dsh-plugin.sh` 的校验结果更新 profile `package.json`。

### 已知限制（Known Limitations / Honest Boundaries）
- `confirmed_by_engine` 仍可能为 **0**；引擎不是自动漏洞判定器，不保证发现率；`structural`/`heuristic`/模板桥接链不是 confirmed。
- `reviewed_confirmed` 是声明式人工记录（reviewer 非身份认证），`dynamic_verified` 仅限白名单本地 fixture；二者不是引擎证明，也不等于漏洞成立或真实目标动态验证。
- `template-dataflow/v1`、`template_dataflow.datatable_row` 与注解 SQL 是启发式静态材料，不证明渲染归属/赋值控制/运行期参数绑定；注解 SQL 仅有单测 fixture 证明，真实样本未命中。
- `first_screen` 是附加展示视图，未切换 legacy `leads` 默认顺序；没有真人双盲标注/独立 holdout truth，AI 初审非人工、非盲，不宣称人工精度或泛化精度。
- Agent 专属 MCP 原语/会话状态工具没有 CLI 入口；`completion <SHELL>` 只是占位提示。
- clippy 存量阻断、`cargo fmt` 未作为门禁；不同目标/限制下性能需自行测量，本版本未以性能为优化目标。

## 引用与文档

- 完整使用说明：[README.md](README.md) / [README_EN.md](README_EN.md)
- 版本策略：[VERSIONING.md](VERSIONING.md)；插件文档：[dsh-ctx-audit/README.md](dsh-ctx-audit/README.md)；审计 skill：[dsh-ctx-audit/skills/ctx-audit-auditor/SKILL.md](dsh-ctx-audit/skills/ctx-audit-auditor/SKILL.md)
- 变更日志：`CHANGELOG.md`（本地维护）
- 版本标签：`v0.3.0`（发布工作流在推送 `v*` 标签时使用 `RELEASE_NOTES_0.3.0.md` 作为 GitHub Release 正文；本文件为正式发布说明定稿）。
