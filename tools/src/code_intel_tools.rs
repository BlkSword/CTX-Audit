// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 高阶代码智能工具面
//!
//! 目标：把面向 LLM 的工具从细粒度几十个收敛到 9+1 个高阶语义能力，
//! 每个响应携带 `provenance`（来源）与 `uncertainty`（不确定度）。
//!
//! 本实现是**文件级确定性 fallback**（不依赖引擎内部 API）：
//! `resolver` 字段预留了接入 LSP/SCIP 或引擎调用图/污点的位置，
//! 调用方接口（工具名/参数/响应 envelope）保持不变。

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::bridge::{
    ToolCategory, ToolDefinition, ToolError, ToolParameter, ToolParameterType, ToolResult,
};
use crate::registry::{Tool, ToolRegistry};

mod locus;
pub(crate) use locus::*;
mod framework;
pub(crate) use framework::*;
mod routes_syntax;
pub(crate) use routes_syntax::*;
mod index;
pub use index::*;
mod symbols;
pub use symbols::*;
mod dispatch;
pub use dispatch::*;
mod routes;
pub(crate) use routes::*;
mod chain;
mod chain_scan;
mod interproc;
mod template_chain;
pub mod chain_confirmation;
mod template_dataflow;
pub mod ant;
pub mod di;
mod chain_vocab;
pub(crate) mod file_cache;
pub mod gate;
pub mod ui_sinks;
pub mod authz;
pub mod drift;
pub mod triage;
/// 分诊首屏展示层。
pub(crate) mod triage_first_screen;
pub mod config_facts;
pub mod harness;
pub mod probe;
pub mod ssa;
pub mod verify;
pub mod verify_java;
pub mod workflow;
pub mod poc;
pub mod autopilot;
pub mod scan_tool;
pub use chain_vocab::learn_vocab;
pub(crate) use chain::*;
pub(crate) use chain_scan::*;
pub use chain_confirmation::{chain_confirmation_fields, chain_confirmation_status, chain_confirmed_by_engine, chain_review_template_report};
pub(crate) use chain_vocab::load_vocab;
mod baseline;
#[allow(unused_imports)]
pub(crate) use baseline::*;

const MAX_FILES: usize = 20_000;
const MAX_FILE_BYTES: usize = 512 * 1024;
const MAX_HITS: usize = 40;
/// 引用/定义结果上限（40 条在真实仓库上会按文件顺序截断，导致 recall 虚低且用户看不到截断）
const MAX_REFERENCE_HITS: usize = 200;
/// 定义结果上限（同引用：`index` 这类符号在真实仓库里可有上百处定义）
const MAX_DEFINITION_HITS: usize = 200;
/// 调用图结果上限（与定义/引用同一量级：真实 Go 仓库里 `Set`/`String` 这类方法可有数百个调用点，
/// 40 条上限会把 callers 的实测召回从 0.92 压到 0.12）
const MAX_CALL_GRAPH_HITS: usize = 200;
/// 派发候选目标上限（C 的能力面 C3）：按签名近似匹配的候选最多交付这么多条
const MAX_DISPATCH_CANDIDATES: usize = 8;
/// 参与候选匹配的间接调用点上限（只在**目标函数体内**取，成本有界且可预期）
const MAX_DISPATCH_SITES: usize = 16;
/// 候选匹配时枚举的已索引 C/C++ 定义上限（超出即如实上报被截断）
const MAX_DISPATCH_SIGNATURE_SPACE: usize = 20000;
/// 跨行签名续行的最大行数（C 的 80 列风格：形参表多数在 2–6 行内闭合）
const MAX_SIGNATURE_JOIN_LINES: usize = 12;
/// 函数摘要上限（C 的能力面 C2）：一次响应最多给这么多函数出摘要
const MAX_FUNCTION_SUMMARIES: usize = 8;
/// **项目级**（全项目汇总，非单函数）候选派发采集的间接调用点上限。
///
/// 单函数口径用 `MAX_DISPATCH_SITES`；项目级口径的站点来源是"所有已索引 C 类函数的体"，
/// 数量不可预估，因此必须另设上限并如实上报截断（`sites_truncated_at_limit`）。
const MAX_PROJECT_DISPATCH_SITES: usize = 64;
/// 策略来源包：生产文件、被排除的策略文件、模块图。按索引 build_id 缓存，
/// 避免每次工具调用都克隆全项目内容（否则逐文件扫描会退化回 O(N²)）。
pub(crate) struct PolicyBundle {
    pub(crate) files: Vec<(String, String)>,
    pub(crate) excluded: Vec<(String, String)>,
    pub(crate) graph: ModuleGraph,
}

static POLICY_BUNDLE_CACHE: std::sync::OnceLock<
    std::sync::Mutex<Option<(String, std::sync::Arc<PolicyBundle>)>>,
> = std::sync::OnceLock::new();

/// 取当前项目的策略包（首次调用构建，之后按 build_id 命中）。
pub(crate) fn policy_bundle(
    root: &Path,
    files: &[(String, String)],
    build_id: &str,
) -> std::sync::Arc<PolicyBundle> {
    let key = format!(
        "{}::{}",
        root.to_string_lossy(),
        build_id
    );
    let cache = POLICY_BUNDLE_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((id, bundle)) = guard.as_ref() {
            if id == &key {
                return bundle.clone();
            }
        }
    }
    let (used, excluded) = policy_sources(files);
    let graph = ModuleGraph::from_files(&used);
    let bundle = std::sync::Arc::new(PolicyBundle {
        files: used,
        excluded,
        graph,
    });
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((key, bundle.clone()));
    }
    bundle
}

/// 项目级端点表一次调用返回的条数上限（超限必须上报 `total_hits`/`truncated_at_limit`）。
const MAX_PROJECT_ROUTE_HITS: usize = 400;

/// 项目级端点表的条数上限：`CTX_AUDIT_MAX_PROJECT_ROUTES` 可覆盖（0/非法值回落默认）。
///
/// 大仓库（数千端点）必须放大，否则端点表会在 400 条处截断——此时 `truncated_at_limit`
/// 会如实置位、`uncertainty` 升到 high，但下游拿不到完整清单。
pub fn max_project_route_hits() -> usize {
    std::env::var("CTX_AUDIT_MAX_PROJECT_ROUTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(MAX_PROJECT_ROUTE_HITS)
}
const SKIP_DIRS: [&str; 8] = [
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "vendor",
    "__pycache__",
    ".venv",
];

/// 证据来源。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Provenance {
    pub file: Option<String>,
    pub line: Option<u32>,
    /// tree-sitter / file-heuristic / symbol-index / ...
    pub resolver: String,
    pub build_id: String,
    /// 该条证据的置信度（0–1）。按解析方式给固定档位，
    /// 供上层对照 ground truth 度量"标注准确率"（校准），而非拍脑袋写不确定度。
    #[serde(default = "default_evidence_confidence")]
    pub confidence: f64,
}

/// 置信度默认档（未知解析方式）
pub fn default_evidence_confidence() -> f64 {
    0.5
}

/// 解析方式 → 置信度档位（唯一事实源，改动需同步 ground truth 校准结果）
pub fn resolver_confidence(resolver: &str) -> f64 {
    match resolver {
        // 索引里的"被声明标识符"：标识符精确匹配声明行
        // （实测：真实仓库 ground truth 上 accuracy = 1.00）
        "symbol-index" => 0.95,
        // 索引 + 标识符边界（引用）：同名不同符号仍未消歧
        "symbol-index+identifier-boundary" => 0.9,
        // 函数体作用域内的调用名扫描（callees）/ 别名感知的调用点扫描（callers）
        "call-scan+body-scope" => 0.9,
        "call-scan+alias-aware" => 0.9,
        // 索引剪枝 + 旧逐行启发式（历史值；实测真实仓库 accuracy 0.48，已不再是引用主路径）
        "symbol-index+line-heuristic" => 0.5,
        // 纯文件/行启发式
        "file-heuristic" => 0.5,
        _ => default_evidence_confidence(),
    }
}

/// 不确定度：显式暴露"猜"和"未解析"。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Uncertainty {
    pub level: String,
    pub reasons: Vec<String>,
    pub unresolved_edges: u32,
}

impl Uncertainty {
    pub fn new(level: &str, reasons: &[&str], unresolved: u32) -> Self {
        Self {
            level: level.to_string(),
            reasons: reasons.iter().map(|s| s.to_string()).collect(),
            unresolved_edges: unresolved,
        }
    }
}

/// 工具响应 envelope。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelEnvelope {
    pub data: Value,
    pub provenance: Vec<Provenance>,
    pub uncertainty: Uncertainty,
}

/// 高阶能力枚举（每个对应一个工具名）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntelKind {
    ProjectIndex,
    SymbolDefinition,
    SymbolReferences,
    CallHierarchy,
    SliceBackward,
    DataflowPath,
    SanitizerGuards,
    FrameworkContext,
    IncrementalStatus,
    /// 项目级端点表（一次调用返回全项目路由 + 覆盖判定）
    ProjectRoutes,
    AuditWorkflow,
    Autopilot,
    PocPackage,
    Scan,
    /// 鉴权基线卡：链/规则/过滤器/注解消费者/被关闭的钩子（一屏可复核）
    SecurityBaseline,
    /// 单条路由判定 + 可机械证伪命令 + 敏感返回面
    ExplainRoute,
    /// 覆盖率摘要（审计协议第一步：先声明覆盖边界）
    CoverageSummary,
    /// 排序后的待审清单（不含证据正文）
    CoverageTriage,
    /// 机械证伪：断言某条路由的覆盖判定，返回 pass/fail
    AssertVerdict,
    /// 候选链：入口→危险汇的可达链（法医台）
    CandidateChains,
    /// 单条链档（步骤/守卫/断点/不确定性/反证）
    ChainDossier,
    /// 链步骤证伪
    AssertChainStep,
    /// PR 安全漂移闸门：对比 base/head 两棵源码树（四类阻断判决）
    PrDriftGate,
    /// 拓扑可达查询：两点之间是否存在调用路径（路线 B 原语）
    CanReach,
    /// 路径切片：沿可达路径按需切代码窗口（路线 B 原语）
    SliceBetween,
    /// Harness 骨架：为 route handler 生成最小验证骨架（curl/MockMvc）
    HarnessSkeleton,
    /// 函数内 mini-SSA：参数 def-use → 调用实参绑定 + 隐式汇基因库命中
    TraceParams,
    /// 载荷存活推演：沿可达路径逐跳推演 payload 状态，输出证据分级
    PayloadViability,
    /// 受限本地动态验证（Python fixture；需显式开启允许目录）
    VerifyPayload,
    /// 一次性审计简报：待审队列 + 头部链档 + 载荷档位（有界）
    AuditBrief,
    /// SOP 级链路追踪：链档 + 载荷档位 + SSA + 最小切片 + 下一步动作
    TraceVulnerabilityChain,
    /// 模板/前端 sink 证据面（.vue/.html/.tsx 等；模板感知轻量解析）
    TemplateSinks,
    /// 越权/IDOR 证据面（路径参数 + 按 id 取对象 + 未见归属/作用域线索）
    AuthzCandidates,
    /// 版本差异信号归因：对比 base/head 两棵源码树的候选链信号集合
    DriftSignals,
}

impl IntelKind {
    pub fn all() -> [IntelKind; 34] {
        [
            IntelKind::ProjectIndex,
            IntelKind::SymbolDefinition,
            IntelKind::SymbolReferences,
            IntelKind::CallHierarchy,
            IntelKind::SliceBackward,
            IntelKind::DataflowPath,
            IntelKind::SanitizerGuards,
            IntelKind::FrameworkContext,
            IntelKind::IncrementalStatus,
            IntelKind::ProjectRoutes,
            IntelKind::AuditWorkflow,
            IntelKind::Autopilot,
            IntelKind::PocPackage,
            IntelKind::Scan,
            IntelKind::SecurityBaseline,
            IntelKind::ExplainRoute,
            IntelKind::CoverageSummary,
            IntelKind::CoverageTriage,
            IntelKind::AssertVerdict,
            IntelKind::CandidateChains,
            IntelKind::ChainDossier,
            IntelKind::AssertChainStep,
            IntelKind::PrDriftGate,
            IntelKind::CanReach,
            IntelKind::SliceBetween,
            IntelKind::HarnessSkeleton,
            IntelKind::TraceParams,
            IntelKind::PayloadViability,
            IntelKind::VerifyPayload,
            IntelKind::AuditBrief,
            IntelKind::TraceVulnerabilityChain,
            IntelKind::TemplateSinks,
            IntelKind::AuthzCandidates,
            IntelKind::DriftSignals,
        ]
    }

    pub fn name(&self) -> &'static str {
        match self {
            IntelKind::ProjectIndex => "get_project_index",
            IntelKind::SymbolDefinition => "get_symbol_definition",
            IntelKind::SymbolReferences => "get_symbol_references",
            IntelKind::CallHierarchy => "get_call_hierarchy",
            IntelKind::SliceBackward => "slice_backward",
            IntelKind::DataflowPath => "get_dataflow_path",
            IntelKind::SanitizerGuards => "get_sanitizer_guards",
            IntelKind::FrameworkContext => "get_framework_context",
            IntelKind::IncrementalStatus => "get_incremental_status",
            IntelKind::ProjectRoutes => "get_project_routes",
            IntelKind::SecurityBaseline => "get_security_baseline",
            IntelKind::ExplainRoute => "explain_route",
            IntelKind::CoverageSummary => "coverage_summary",
            IntelKind::CoverageTriage => "coverage_triage",
            IntelKind::AssertVerdict => "assert_verdict",
            IntelKind::CandidateChains => "candidate_chains",
            IntelKind::ChainDossier => "chain_dossier",
            IntelKind::AssertChainStep => "assert_chain_step",
            IntelKind::PrDriftGate => "pr_drift_gate",
            IntelKind::CanReach => "can_reach",
            IntelKind::SliceBetween => "slice_between",
            IntelKind::HarnessSkeleton => "harness_skeleton",
            IntelKind::TraceParams => "trace_params",
            IntelKind::PayloadViability => "payload_viability",
            IntelKind::VerifyPayload => "verify_payload",
            IntelKind::AuditBrief => "audit_brief",
            IntelKind::TraceVulnerabilityChain => "trace_vulnerability_chain",
            IntelKind::AuditWorkflow => "audit_workflow",
            IntelKind::Autopilot => "autopilot",
            IntelKind::PocPackage => "poc_package",
            IntelKind::Scan => "scan_code",
            IntelKind::TemplateSinks => "template_sinks",
            IntelKind::AuthzCandidates => "authz_candidates",
            IntelKind::DriftSignals => "drift_signals",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            IntelKind::ProjectIndex => "项目索引状态：文件数/语言分布/索引指纹",
            IntelKind::SymbolDefinition => "跨文件符号定义（启发式；未接 LSP/SCIP）",
            IntelKind::SymbolReferences => "跨文件符号引用（含 import alias 未解析提示）",
            IntelKind::CallHierarchy => "函数上下游调用拓扑（callers/callees，未解析边入 uncertainty）",
            IntelKind::SliceBackward => "从 file:line 向前切出相关代码片段",
            IntelKind::DataflowPath => "source→sink **行区间**（按行序，非 def-use/污点链）；响应会标注该语言是否受分析管线支持，可达性请配合调用层次/引用",
            IntelKind::SanitizerGuards => "变量路径上的条件分支/校验逻辑",
            IntelKind::FrameworkContext => "路由 handler 的前置中间件/拦截器链",
            IntelKind::IncrementalStatus => "增量索引状态：冷启动/缓存命中/待重编译清单（stat 指纹 + TTL 缓存）",
            IntelKind::ProjectRoutes => "项目级端点表：一次调用返回全项目路由与覆盖判定（含证据出处与提取形态，有界上报）",
            IntelKind::SecurityBaseline => "鉴权基线卡：链/规则/过滤器/注解消费者/被关闭的钩子（一屏可复核，≤3KB）",
            IntelKind::CoverageSummary => "审计协议第一步：覆盖率摘要（按 verdict 分布 + 边界：未建模/动态注册/截断，≤2KB）",
            IntelKind::AssertVerdict => "机械证伪：断言路由覆盖判定（covered/uncovered/permitted/any），返回 pass/fail + 证据",
            IntelKind::CoverageTriage => "排序后的待审清单（写方法/高危路径/未覆盖优先，不含证据正文，≤8KB）",
            IntelKind::CandidateChains => "候选链：入口→危险汇的可达链（法医台起点）",
            IntelKind::ChainDossier => "链档：步骤/守卫/断点/不确定性/反证（≤12KB）",
            IntelKind::AssertChainStep => "链步骤证伪：检查第 N 步符号是否仍在源码中",
            IntelKind::PrDriftGate => "PR 安全漂移闸门：对比 base/head，输出新增未鉴权路由/鉴权配置回退/守卫丢失/新增危险汇（block 时 exit_code=2）",
            IntelKind::CanReach => "拓扑可达查询：从 file:line 到 file:line 是否存在调用路径（名字级图，返回路径与不确定性）",
            IntelKind::SliceBetween => "路径切片：沿 can_reach 路径按需切出每步代码窗口（≤12KB，替代一次性链档）",
            IntelKind::HarnessSkeleton => "Harness 骨架：为 handler 生成路由/参数/守卫/curl/MockMvc 最小验证骨架（静态，不执行）",
            IntelKind::TraceParams => "函数内 mini-SSA：参数→局部变量→调用实参绑定，并标注反射/属性/表达式/JNDI/反序列化等隐式汇命中",
            IntelKind::PayloadViability => "载荷存活推演：沿可达路径逐跳推演 archetype 载荷状态（守卫=杀伤、decode/parse=变异），输出 payload_killed/payload_may_survive 分级",
            IntelKind::VerifyPayload => "受限本地动态验证：在允许目录内的 Python fixture 上执行入口并观察 sink 实参，返回 payload_verified/verified_killed（需 CTX_AUDIT_VERIFY_DIR）",
            IntelKind::AuditBrief => "一次性审计简报：覆盖待审队列 + 头部链档 + 载荷档位，便于 agent 用单次调用建立工作集",
            IntelKind::TraceVulnerabilityChain => "SOP 级链路追踪：给定 chain_id 或 entry/sink，一次返回链档、载荷档位、SSA 参数流、最小证伪切片与下一步动作",
            IntelKind::ExplainRoute => "单条路由判定：verdict + 逐项检查证据 + 可机械证伪命令 + 敏感返回面",
            IntelKind::AuditWorkflow => "一键审计工作流：覆盖率→待审→候选链→链档→载荷判定，每步产出稳定证据 ID",
            IntelKind::Autopilot => "自动驾驶：按预算自主循环（工作流→排序→动态验证→PoC→结论），决策轨迹可查",
            IntelKind::PocPackage => "PoC 工件打包：Mermaid 拓扑 + 请求骨架 + Guard Gap + 修复建议 + 复现步骤",
            IntelKind::Scan => "规则/污点/跨文件扫描：产出传统 SAST 候选集（文件/行/规则/严重度/置信度），供后续链档与载荷判定收敛",
            IntelKind::TemplateSinks => "模板/前端 sink 证据面：.vue/.html/.tsx 等的属性、mustache 插值与 script 区 sink，按证据分层输出（轻量模板解析，非完整 AST）",
            IntelKind::AuthzCandidates => "越权/IDOR 证据面：路径参数 + 按 id 取对象 + 未见归属/作用域线索的 handler（启发式，只给证据不判决）",
            IntelKind::DriftSignals => "版本差异信号归因：对比 base/head 两棵源码树，输出 removed/introduced/persisting 三类候选链信号差异与汇邻近性",
        }
    }
}

/// "语言冻结"的一等公民表达：只有这些语言有针对性分析路线（跨文件/守卫/框架 resolver）。
/// 其余语言只做文本级启发式索引——必须在响应里如实标注，而不是假装所有语言一视同仁。
const PRIMARY_ANALYSIS_LANGUAGES: [&str; 6] = [
    "python",
    "go",
    "javascript",
    "typescript",
    "php",
    "rust",
];

/// 通用的高阶代码智能工具（按 kind 分派）。
pub struct CodeIntelTool {
    project_path: String,
    kind: IntelKind,
}

impl CodeIntelTool {
    pub fn new(project_path: String, kind: IntelKind) -> Self {
        Self { project_path, kind }
    }

    fn params(&self) -> Vec<ToolParameter> {
        let mut params = match self.kind {
            IntelKind::ProjectIndex | IntelKind::IncrementalStatus => vec![],
            IntelKind::SecurityBaseline => vec![],
            IntelKind::CoverageSummary => vec![],
            IntelKind::CanReach => vec![
                str_param("from_file", "源文件（相对 project 根）", true),
                int_param("from_line", "源行号", 1),
                str_param("to_file", "目标文件（相对 project 根）", true),
                int_param("to_line", "目标行号", 1),
                str_param("graph", "scoped（默认，含 DI/作用域剪枝）| name（纯名字级诊断）", false),
            ],
            IntelKind::SliceBetween => vec![
                str_param("from_file", "源文件（相对 project 根）", true),
                int_param("from_line", "源行号", 1),
                str_param("to_file", "目标文件（相对 project 根）", true),
                int_param("to_line", "目标行号", 1),
                int_param("radius", "每步代码窗口行数（默认 20）", 20),
            ],
            IntelKind::HarnessSkeleton => vec![
                str_param("file", "handler 所在文件（相对 project 根）", true),
                int_param("line", "handler 定义行或函数体内任意行", 1),
            ],
            IntelKind::TraceParams => vec![
                str_param("file", "目标函数所在文件（相对 project 根）", true),
                int_param("line", "函数体内任意行（自动定位最近定义）", 1),
            ],
            IntelKind::PayloadViability => vec![
                str_param("entry_file", "入口函数文件（相对 project 根）", true),
                int_param("entry_line", "入口函数定义行或函数体内行", 1),
                str_param("sink_file", "汇所在文件", true),
                int_param("sink_line", "汇行", 1),
                str_param("archetype", "载荷类型：sql/path/jndi/template/deser/command/ssrf/xss/xxe/redirect/header", false),
            ],
            IntelKind::VerifyPayload => vec![
                str_param("file", "Python fixture 文件（相对 project 根）", true),
                str_param("function", "入口函数名", true),
                str_param("payload", "标记载荷（如 x' OR '1'='1）", true),
                str_param("archetype", "载荷类型：sql | ssrf", false),
            ],
            IntelKind::AuditBrief => vec![int_param("limit", "待审条目/链档上限（默认 10，最大 20）", 10)],
            IntelKind::TraceVulnerabilityChain => vec![
                str_param("chain_id", "链 ID（与 entry+sink 二选一）", false),
                str_param("entry_file", "入口文件（相对项目根）", false),
                int_param("entry_line", "入口行号", 1),
                str_param("sink_file", "汇文件（相对项目根）", false),
                int_param("sink_line", "汇行号", 1),
                str_param("archetype", "载荷类型（缺省按 sink 推断）", false),
            ],
            IntelKind::PrDriftGate => vec![
                str_param("base", "基线源码目录或 git ref（相对 project 根）", true),
                str_param("head", "变更后源码目录或 git ref（相对 project 根）", true),
                bool_param("strict_sinks", "受保护接口新增危险汇也阻断"),
        bool_param("strict_annotations", "方法级权限注解回退（covered→absent）也阻断（默认仅 warn）"),
                bool_param("strict_ui", "模板/前端证据面（XSS 强汇或 URL 绑定）新增/升级也阻断（默认仅 warn）"),
                bool_param("reviewed_profile", "独立复核口径（opt-in）：人工复核/白名单本地 fixture 动态验证的链输出独立 verdict（默认 warn，不改 tier）"),
                bool_param("reviewed_block", "与 reviewed_profile 合用：复核确认链 verdict 升级为 block（默认 false=warn）"),
                bool_param("light", "轻量快照（只做路由/守卫/汇，不做反向可达 BFS）"),
            ],
            IntelKind::CandidateChains => vec![
                ToolParameter {
                    name: "limit".to_string(),
                    param_type: ToolParameterType::Integer,
                    description: "返回条数上限（默认 20，0=全部）".to_string(),
                    required: false,
                    default: Some(serde_json::json!(20)),
                    enum_values: None,
                    format: None,
                    items: None,
                    properties: None,
                },
                ToolParameter {
                    name: "sink".to_string(),
                    param_type: ToolParameterType::String,
                    description: "只保留某类危险汇：exec|eval|deserialize|reflect|file_write|sql|template|ssrf".to_string(),
                    required: false,
                    default: None,
                    enum_values: None,
                    format: None,
                    items: None,
                    properties: None,
                },
            ],
            IntelKind::ChainDossier => vec![ToolParameter {
                name: "chain_id".to_string(),
                param_type: ToolParameterType::String,
                description: "链 ID（来自 candidate_chains）".to_string(),
                required: true,
                default: None,
                enum_values: None,
                format: None,
                items: None,
                properties: None,
            }],
            IntelKind::AssertChainStep => vec![
                ToolParameter {
                    name: "chain_id".to_string(),
                    param_type: ToolParameterType::String,
                    description: "链 ID".to_string(),
                    required: true,
                    default: None,
                    enum_values: None,
                    format: None,
                    items: None,
                    properties: None,
                },
                ToolParameter {
                    name: "step".to_string(),
                    param_type: ToolParameterType::Integer,
                    description: "第几步（1-based）".to_string(),
                    required: true,
                    default: None,
                    enum_values: None,
                    format: None,
                    items: None,
                    properties: None,
                },
                ToolParameter {
                    name: "expect".to_string(),
                    param_type: ToolParameterType::String,
                    description: "line_present | line_absent".to_string(),
                    required: false,
                    default: Some(serde_json::json!("line_present")),
                    enum_values: None,
                    format: None,
                    items: None,
                    properties: None,
                },
            ],
            IntelKind::AssertVerdict => vec![
                ToolParameter {
                    name: "route".to_string(),
                    param_type: ToolParameterType::String,
                    description: "路由（含类级前缀）".to_string(),
                    required: true,
                    default: None,
                    enum_values: None,
                    format: None,
                    items: None,
                    properties: None,
                },
                ToolParameter {
                    name: "expect".to_string(),
                    param_type: ToolParameterType::String,
                    description: "期望判定：covered | uncovered | permitted | any".to_string(),
                    required: false,
                    default: Some(json!("uncovered")),
                    enum_values: None,
                    format: None,
                    items: None,
                    properties: None,
                },
            ],
            IntelKind::CoverageTriage => vec![ToolParameter {
                name: "limit".to_string(),
                param_type: ToolParameterType::Integer,
                description: "返回条数上限（默认 20，0=全部）".to_string(),
                required: false,
                default: None,
                enum_values: None,
                format: None,
                items: None,
                properties: None,
            }],
            IntelKind::ExplainRoute => vec![
                str_param("route", "路由（含类级前缀；与 file/handler 至少给一个；支持 /x/{id} 与具体值互配）", false),
                str_param("file", "相对路径（可选；配合 handler 可精确定位）", false),
                str_param("handler", "handler 方法名（可选，需配合 file）", false),
                str_param("method", "HTTP 方法过滤（可选，GET/POST/PUT/DELETE/PATCH；区分同路径不同方法）", false),
            ],
            IntelKind::ProjectRoutes => vec![
                str_param("min_role", "只保留该文件角色（默认 production；any=不过滤）", false),
                str_param("route_pattern", "只保留路径包含该子串的端点", false),
                bool_param("only_uncovered", "只返回未被声明规则覆盖的端点"),
                str_param(
                    "detail",
                    "brief（默认，结构化判定字段）| lines（纯文本行，最小成本）| full（含拦截器/过滤器/链证据）",
                    false,
                ),
                int_param("limit", "brief 模式分页大小（0=全部）", 0),
                int_param("offset", "brief 模式分页起点（默认 0）", 0),
            ],
            IntelKind::AuditWorkflow => vec![
                int_param("triage_limit", "待审条数上限（0=全部，上限 200）", 20),
                int_param("chain_limit", "候选链条数上限", 20),
                int_param("deep_limit", "做链档与载荷判定的链数上限", 3),
                str_param(
                    "stop_after",
                    "只跑到该阶段：coverage|triage|chains|dossier|payload（缺省全跑）",
                    false,
                ),
            ],
            IntelKind::Autopilot => vec![
                int_param("budget", "深挖预算（最多处理多少条链，1..20）", 3),
                bool_param("verify", "是否尝试动态验证（需 CTX_AUDIT_VERIFY_DIR）"),
                bool_param("poc", "是否打包 PoC 工件"),
                int_param("triage_limit", "待审条数上限", 20),
                int_param("chain_limit", "候选链条数上限", 20),
            ],
            IntelKind::PocPackage => vec![
                str_param("chain_id", "链 ID（来自 candidate_chains）", false),
                str_param("entry_file", "入口文件（配合 entry_line）", false),
                int_param("entry_line", "入口行号", 0),
                str_param("sink_file", "汇文件（配合 sink_line）", false),
                int_param("sink_line", "汇行号", 0),
            ],
            IntelKind::Scan => vec![
                str_param("mode", "扫描档位：rules（最快）| taint（+单文件污点）| deep（+跨文件）", false),
                str_param("min_severity", "最低严重度：critical|high|medium|low|info（默认 medium）", false),
                int_param("limit", "返回条数上限（默认 50，0=200，上限 500）", 50),
            ],
            IntelKind::TemplateSinks => vec![int_param(
                "limit",
                "返回条数上限（默认 400，0=全部，不静默截断）",
                400,
            )],
            IntelKind::AuthzCandidates => vec![int_param(
                "limit",
                "返回条数上限（默认 400，0=全部，不静默截断）",
                400,
            )],
            IntelKind::DriftSignals => vec![
                str_param("base", "基线源码目录或 git ref（相对 project 根）", true),
                str_param("head", "变更后源码目录或 git ref（相对 project 根）", true),
                int_param(
                    "limit",
                    "每类差异（removed/introduced/persisting）样本条数上限（默认 20，0=用实现默认）",
                    20,
                ),
            ],
            IntelKind::SymbolDefinition | IntelKind::SymbolReferences => {
                vec![str_param("symbol", "符号名", true)]
            }
            IntelKind::CallHierarchy => vec![
                str_param("function", "函数名", true),
                str_param("direction", "callers|callees|both（默认 both）", false),
            ],
            IntelKind::SliceBackward => vec![
                str_param("file", "相对路径", true),
                int_param("line", "目标行号（可选）", 0),
                str_param("symbol", "目标符号（可选）", false),
                int_param("depth", "向前行数窗口（默认 40）", 40),
                str_param(
                    "detail",
                    "full（默认，含逐行 provenance）| code（纯文本窗口，~6KB，成本降约 10×）",
                    false,
                ),
            ],
            IntelKind::DataflowPath => vec![
                str_param("source", "源符号/变量", true),
                str_param("sink", "汇符号/调用（可选）", false),
                str_param("file", "限定文件（可选）", false),
            ],
            IntelKind::SanitizerGuards => vec![
                str_param("file", "相对路径", true),
                int_param("line", "目标行号（可选）", 0),
            ],
            IntelKind::FrameworkContext => vec![
                str_param("file", "相对路径", true),
                str_param("handler", "handler 名（可选）", false),
            ],
        };
        // 索引缓存开关：所有能力都允许强制重建（索引底座）
        params.push(bool_param(
            "refresh",
            "强制重建索引缓存（默认 false；TTL 由 CTX_AUDIT_INDEX_TTL_MS 控制）",
        ));
        // 目标项目覆盖：MCP 进程的 cwd 是启动目录，一个会话要审计多个仓库时
        // 必须能按调用指定目标；缺省仍用注册时的 project_path。
        params.push(str_param(
            "project_path",
            "目标项目根目录（可选；缺省用 MCP 启动目录）",
            false,
        ));
        params
    }
}

#[async_trait]
impl Tool for CodeIntelTool {
    fn name(&self) -> &str {
        self.kind.name()
    }

    fn description(&self) -> &str {
        self.kind.description()
    }

    fn category(&self) -> ToolCategory {
        ToolCategory::Analysis
    }

    fn definition(&self) -> ToolDefinition {
        let mut def = ToolDefinition::new(self.name(), self.description(), ToolCategory::Analysis);
        for p in self.params() {
            def = def.add_parameter(p);
        }
        def
    }

    async fn execute(&self, input: Value) -> Result<ToolResult, ToolError> {
        // 调用级项目覆盖：显式 project_path 优先，其次注册时的启动目录。
        let override_path = input
            .get("project_path")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let root_buf;
        let root: &Path = match override_path {
            Some(p) => {
                root_buf = std::path::PathBuf::from(p);
                if !root_buf.exists() {
                    return Err(ToolError::InvalidArgument(format!(
                        "project_path 不存在: {p}"
                    )));
                }
                root_buf.as_path()
            }
            None => Path::new(&self.project_path),
        };
        let refresh = input
            .get("refresh")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let ttl = crate::index_cache::default_ttl();
        // 索引缓存：TTL 内复用同一份索引，避免每次调用重新遍历项目
        let (index, hit) = crate::index_cache::get_or_build(root, refresh, ttl, || {
            let loaded = load_files(root);
            let build_id = build_id(&loaded.files);
            crate::index_cache::ProjectIndex {
                root: root.to_string_lossy().to_string(),
                files: loaded.files,
                build_id,
                skipped_large: loaded.skipped_large,
                truncated_at_limit: loaded.truncated_at_limit,
                file_stamps: loaded.file_stamps,
                dir_stamps: loaded.dir_stamps,
                built_at: std::time::Instant::now(),
            }
        });
        let cache_hit = hit.is_hit();
        let files: &[(String, String)] = &index.files;
        let id = index.build_id.clone();
        let env: IntelEnvelope = match self.kind {
            IntelKind::ProjectIndex => {
                let mut langs: std::collections::BTreeMap<&'static str, usize> =
                    std::collections::BTreeMap::new();
                for (path, _) in files {
                    *langs.entry(language_of(path)).or_insert(0) += 1;
                }
                let freshness = if crate::index_cache::probe_enabled() {
                    "stat+mtime-probe + TTL cache (dir stamps cover add/remove)"
                } else {
                    "stat + TTL cache (probe disabled by CTX_AUDIT_INDEX_PROBE)"
                };
                let caps = language_capabilities(&langs);
                // 本构建启用的宏/后端：只读解析构建产物（CMakeCache.txt / config.h），
                // 拿不到就如实报 unknown——用于让 C 的条件编译可判（此前只能人工读构建目录）。
                let build_context = probe_build_context(root);
                let analysis_backed = caps["analysis_backed"].as_bool().unwrap_or(false);
                let mut cap_reasons: Vec<&str> = vec!["index_is_stat_based"];
                if !analysis_backed {
                    cap_reasons.push("project_language_outside_primary_set");
                }
                if build_context["confidence"] == json!("unknown") {
                    cap_reasons.push("build_context_unavailable");
                }
                IntelEnvelope {
                    data: json!({
                        "files": files.len(),
                        "languages": langs,
                        "build_id": id,
                        "index_freshness": freshness,
                        "capabilities": caps,
                        "build_context": build_context,
                        // 索引期上报的源码侧条件编译宏（与 build_context 互补：后者读构建产物，
                        // 裸克隆时是 unknown；本字段只报源码事实）。
                        "source_conditionals": collect_source_conditionals(files),
                        "limits": {
                            "max_files": max_index_files(),
                            "max_file_bytes": MAX_FILE_BYTES,
                            "skipped_large_files": index.skipped_large,
                            "truncated_at_limit": index.truncated_at_limit,
                        },
                        "cache": {
                            "hit": cache_hit,
                            "hit_source": hit.as_str(),
                            "age_ms": index.age().as_millis() as u64,
                            "ttl_ms": ttl.as_millis() as u64,
                            "refresh": refresh,
                        },
                    }),
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(
                        if analysis_backed { "low" } else { "high" },
                        &cap_reasons,
                        0,
                    ),
                }
            }
            IntelKind::SymbolDefinition => {
                let symbol = input["symbol"]
                    .as_str()
                    .ok_or_else(|| ToolError::InvalidArgument("缺少 symbol 参数".to_string()))?;
                // 走符号索引（反向表哈希查找），不再逐文件读盘 + 全量扫描
                let (sindex, s_hit, s_build_ms) =
                    crate::symbol_index::get_or_build(root, refresh, None);
                // 先取全量再截断：如实上报"总共多少处 / 是否被截断"（`index` 这类符号可上百处定义）
                let all_hits = sindex.definitions(symbol, usize::MAX);
                let total_hits = all_hits.len();
                let truncated_at_limit = total_hits > MAX_DEFINITION_HITS;
                let hits: Vec<_> = all_hits.into_iter().take(MAX_DEFINITION_HITS).collect();
                let provenance: Vec<Provenance> = hits
                    .iter()
                    .map(|h| prov_with(sindex.file_path(h.file), h.line, &id, "symbol-index"))
                    .collect();
                let defs: Vec<Value> = hits
                    .iter()
                    .map(|h| {
                        json!({
                            "file": sindex.file_path(h.file),
                            "line": h.line,
                            "text": h.text,
                        })
                    })
                    .collect();
                let level = if defs.is_empty() { "high" } else { "low" };
                let mut reasons: Vec<&str> = vec![
                    "definitions_are_identifier_exact",
                    "import_alias_not_resolved",
                    "not_lsp_resolved",
                    "index_covers_code_files_only",
                ];
                if defs.is_empty() {
                    reasons.push("no_definition_in_index");
                }
                // 空结果分类：`total_hits = 0` 曾同时表示"符号不存在"（正常答案）与
                // "定义抽取漏收"（覆盖缺口）。后者正是全项目联动实验的仪器读数。
                let identifier_lines = sindex.identifier_occurrence_count(symbol);
                let empty_kind: Option<&str> = if !defs.is_empty() {
                    None
                } else if identifier_lines == 0 {
                    reasons.push("symbol_absent_from_index");
                    Some("no_match")
                } else {
                    reasons.push("definition_missing_but_identifier_present");
                    Some("index_miss")
                };
                IntelEnvelope {
                    data: json!({
                        "symbol": symbol,
                        "definitions": defs,
                        "total_hits": total_hits,
                        "limit": MAX_DEFINITION_HITS,
                        "truncated_at_limit": truncated_at_limit,
                        "empty_kind": empty_kind,
                        "identifier_lines": identifier_lines,
                        "index": symbol_index_stats(&sindex, s_hit, s_build_ms),
                    }),
                    provenance,
                    uncertainty: Uncertainty::new(level, &reasons, 0),
                }
            }
            IntelKind::SymbolReferences => {
                let symbol = input["symbol"]
                    .as_str()
                    .ok_or_else(|| ToolError::InvalidArgument("缺少 symbol 参数".to_string()))?;
                // 引用：布隆过滤器先剪掉"不可能含该子串"的文件；命中的候选文件里
                // 再按**标识符边界**判定，并用符号索引给出的**真实定义行**精确排除定义行。
                // （真实仓库实测：旧子串+启发式排除的 F1 只有 0.58——`App` 命中 `_AppCtxGlobals`。）
                let (sindex, s_hit, s_build_ms) =
                    crate::symbol_index::get_or_build(root, refresh, None);

                // 该符号在各文件里的**真实定义行**（用于精确排除，替代"看起来像定义"的启发式）
                let mut def_lines_by_file: std::collections::HashMap<
                    String,
                    std::collections::HashSet<u32>,
                > = std::collections::HashMap::new();
                for hit in sindex.definitions(symbol, usize::MAX) {
                    def_lines_by_file
                        .entry(sindex.file_path(hit.file).to_string())
                        .or_default()
                        .insert(hit.line);
                }

                // 引用改为**倒排表查询**（不再逐文件扫描）：命中位置取自代码段
                // （注释/字符串已剥离），因此"字符串里的同名 token"天然不进结果。
                let mut by_file: std::collections::BTreeMap<usize, Vec<u32>> =
                    std::collections::BTreeMap::new();
                for (file_idx, line) in sindex.identifier_hits(symbol) {
                    let rel = sindex.file_path(file_idx);
                    if def_lines_by_file
                        .get(rel)
                        .map(|s| s.contains(&line))
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    by_file.entry(file_idx).or_default().push(line);
                }
                let candidate_count = by_file.len();

                let mut collected: Vec<(String, u32, String)> = Vec::new();
                let mut scanned_files = 0usize;
                for (file_idx, mut lines) in by_file {
                    let rel = sindex.file_path(file_idx);
                    let content = match std::fs::read_to_string(root.join(rel)) {
                        Ok(c) => c,
                        Err(_) => continue,
                    };
                    scanned_files += 1;
                    lines.sort_unstable();
                    let originals: Vec<&str> = content.lines().collect();
                    for line in lines {
                        let text = originals
                            .get((line as usize).saturating_sub(1))
                            .map(|l| l.trim().chars().take(200).collect::<String>())
                            .unwrap_or_default();
                        collected.push((rel.to_string(), line, text));
                    }
                }

                // 确定性：先排序再截断（旧实现按文件枚举顺序边扫边截，40 条上限会偏袒靠前文件）
                collected.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
                let total_hits = collected.len();
                let truncated_at_limit = total_hits > MAX_REFERENCE_HITS;
                collected.truncate(MAX_REFERENCE_HITS);

                let provenance: Vec<Provenance> = collected
                    .iter()
                    .map(|(file, line, _)| {
                        prov_with(file, *line, &id, "symbol-index+identifier-boundary")
                    })
                    .collect();
                let refs: Vec<Value> = collected
                    .iter()
                    .map(|(file, line, text)| json!({"file": file, "line": line, "text": text}))
                    .collect();
                // 空结果分类（与 get_symbol_definition 同口径）。
                let identifier_lines = sindex.identifier_occurrence_count(symbol);
                let empty_kind: Option<&str> = if refs.is_empty() {
                    Some(empty_reference_kind(&sindex, symbol))
                } else {
                    None
                };
                let mut reference_reasons: Vec<&str> = vec![
                    "same_name_not_disambiguated",
                    "not_lsp_resolved",
                    "index_covers_code_files_only",
                    "identifier_boundary_matching",
                    "strings_and_comments_excluded",
                ];
                if let Some(kind) = empty_kind {
                    reference_reasons.push(match kind {
                        "no_match" => "symbol_absent_from_index",
                        "index_miss" => "definition_missing_but_identifier_present",
                        _ => "symbol_defined_but_never_referenced",
                    });
                }
                IntelEnvelope {
                    data: json!({
                        "symbol": symbol,
                        "references": refs,
                        "total_hits": total_hits,
                        "limit": MAX_REFERENCE_HITS,
                        "truncated_at_limit": truncated_at_limit,
                        "empty_kind": empty_kind,
                        "identifier_lines": identifier_lines,
                        "index": symbol_index_stats(&sindex, s_hit, s_build_ms),
                        "candidate_files": candidate_count,
                        "scanned_files": scanned_files,
                    }),
                    provenance,
                    uncertainty: Uncertainty::new("medium", &reference_reasons, 0),
                }
            }
            IntelKind::CallHierarchy => {
                let function = input["function"]
                    .as_str()
                    .ok_or_else(|| ToolError::InvalidArgument("缺少 function 参数".to_string()))?;
                let direction = input["direction"].as_str().unwrap_or("both");
                let mut callers: Vec<Value> = Vec::new();
                let mut callees: Vec<Value> = Vec::new();
                let mut provenance: Vec<Provenance> = Vec::new();
                let mut unresolved = 0u32;
                // C3：目标函数体内"解析不出目标"的调用点（与 `unresolved` 同一次扫描收集，
                // 站点数上限 MAX_DISPATCH_SITES，成本有界）
                let mut dispatch_sites: Vec<IndirectCallSite> = Vec::new();
                // 脚本语言的动态派发标记：**只作为非 C 类文件的兜底**。
                // C 类文件改走"逐调用点计数"（`count_indirect_call_sites`），见下方注释。
                let dynamic_markers =
                    ["getattr", "eval(", "apply(", "invoke(", "call_user_func", "Reflect."];
                // 符号索引：callees 必须用**标识符精确**的定义——子串式 `find_definitions` 会把
                // `TestConfig_ValidateAndSetDefaults(` 当成 `Validate` 的定义，再把它整个函数体
                // 当成 `Validate` 的体，收集出成批假 callee（真实 Go 仓库上 callees 精度≈0）。
                let (sindex, _s_hit, _s_build) =
                    crate::symbol_index::get_or_build(root, refresh, None);
                let mut matched_callers = 0usize;
                let mut matched_callees = 0usize;
                // 扫描上限比返回上限宽：用于如实统计"总共有多少"（上限纪律）
                let scan_cap = MAX_CALL_GRAPH_HITS * 4;
                for (path, content) in files {
                    // 调用图只在代码文件上做：内容索引包含 markdown/yaml/json，
                    // 其中的代码片段会伪装成调用点（真实 Go 仓库的 AGENTS.md 曾混进 callees）
                    if !crate::symbol_index::is_code_file(path) {
                        continue;
                    }
                    if direction != "callees" {
                        // 调用点匹配要覆盖**导入别名**（`import { put as save }` / `Loader as Ldr`），
                        // 否则真实调用点用本地名就没有（ground truth 上 recall=0）。
                        let lines: Vec<&str> = content.lines().collect();
                        // 调用点也在**代码段**上判定：字符串/注释里的 `name(` 不算调用
                        let code = code_lines(content, hash_comment_language(path));
                        let mut needles: Vec<String> = vec![function.to_string()];
                        for (imported, local) in import_aliases(content) {
                            if imported == function && !needles.contains(&local) {
                                needles.push(local);
                            }
                        }
                        let mut seen_callers: std::collections::HashSet<(String, u32)> =
                            std::collections::HashSet::new();
                        // C：调用点必须落在**某个函数体内部**——原型/声明行与**函数定义行本身**
                        // 都不是调用点。实测把它们算进 callers 使精确率只有 0.839
                        // （cscope 真值 172 条 / 引擎报 205 条）。
                        // 注意：**不能**用"顶格 + `;` 结尾"近似替代——那条规则会误杀 5 条真调用
                        // （实测召回 1.000 → 0.971 而精确率只到 0.865，已否决回退）。
                        // 显式条件编译过滤：此前 callers 侧**只**靠 `c_bodies` 间接生效
                        //（死函数没有体 ⇒ 死分支里的调用点被体过滤挡掉），非 C 语言没有这层兜底。
                        let (caller_pp, _caller_note) = preproc_view(path, content, true);
                        let c_bodies: Vec<(usize, usize)> = if is_c_like_path(path) {
                            sindex
                                .file_index(path)
                                .map(|fi| {
                                    sindex
                                        .definitions_in_file(fi)
                                        .into_iter()
                                        .map(|(_, def_line, _)| {
                                            let def_idx = (def_line as usize).saturating_sub(1);
                                            let (_, end) = body_span(&lines, def_idx, is_brace_language(path));
                                            (def_idx, end)
                                        })
                                        .collect()
                                })
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        // 目标函数**自己的定义行**不是调用点。C 由 `c_bodies`（调用点必须落在
                        // 某个函数体内）挡住；非 C 没有体过滤，于是 Java 的
                        // `public int handle(String s) {` 被当成 caller（实测 FP；Go/Rust/Python
                        // 无此问题——它们的定义行带 `func`/`fn`/`def` 关键字，已被调用点判据排除）。
                        // 这里统一用索引里的定义行下手，不去推广 C 的体过滤。
                        let own_def_lines: Vec<u32> = sindex
                            .file_index(path)
                            .map(|fi| {
                                sindex
                                    .definitions_in_file(fi)
                                    .into_iter()
                                    .filter(|(n, _, _)| n == function)
                                    .map(|(_, l, _)| l)
                                    .collect()
                            })
                            .unwrap_or_default();
                        for needle in &needles {
                            for (line, text) in find_call_sites_in_code(&lines, &code, needle, scan_cap) {
                                let idx = (line as usize).saturating_sub(1);
                                // 接口/抽象方法**声明**不是调用点（Go/Java/TS 接口体）
                                if in_interface_block(&lines, idx) {
                                    continue;
                                }
                                if caller_pp.get(idx).map(|s| s.dead).unwrap_or(false) {
                                    continue; // 未激活分支里的调用点不是一条边
                                }
                                if own_def_lines.contains(&line) {
                                    continue; // 定义行本身（索引里认得出来时）
                                }
                                // 索引认不出该定义时（实测：Java 的 `public int handle(String s) {`
                                // 不在符号索引里）用形态判据兜底：整行只有"修饰/类型 + name(参数) {"
                                let next_is_brace = code
                                    .iter()
                                    .skip(idx + 1)
                                    .map(|s| s.trim())
                                    .find(|s| !s.is_empty())
                                    .map(|s| s.starts_with('{'))
                                    .unwrap_or(false);
                                if looks_like_definition_header(&text, function, next_is_brace) {
                                    continue;
                                }
                                if !c_bodies.is_empty()
                                    && !c_bodies.iter().any(|(s, e)| idx > *s && idx <= *e)
                                {
                                    continue; // 不在任何函数体内 ⇒ 原型/定义行
                                }
                                if !seen_callers.insert((path.clone(), line)) {
                                    continue;
                                }
                                matched_callers += 1;
                                if callers.len() < scan_cap {
                                    provenance.push(prov_with(
                                        path,
                                        line,
                                        &id,
                                        "call-scan+alias-aware",
                                    ));
                                    callers.push(json!({"file": path, "line": line, "text": text}));
                                }
                            }
                        }
                    }
                    if direction != "callers" {
                        // callees 必须限定在**目标函数的函数体内**：
                        // 早先的实现把"文件里出现过的所有调用"都算成 callee，
                        // ground truth 基线上精度只有 0.53（把同文件无关函数也算进来）。
                        let lines: Vec<&str> = content.lines().collect();
                        // 体范围判定用**代码段**：函数体内的多行字符串若含顶格行，
                        // 用原始行做缩进判定会把函数提前截断。
                        let code = code_lines(content, hash_comment_language(path));
                        let code_refs: Vec<&str> = code.iter().map(|s| s.as_str()).collect();
                        let brace = is_brace_language(path);
                        let mut seen: std::collections::HashSet<(String, String)> =
                            std::collections::HashSet::new();
                        let def_lines: Vec<u32> = sindex
                            .file_index(path)
                            .map(|fi| {
                                sindex
                                    .definitions_in_file(fi)
                                    .into_iter()
                                    .filter(|(n, _, _)| n == function)
                                    .map(|(_, l, _)| l)
                                    .collect()
                            })
                            .unwrap_or_default();
                        for def_line in def_lines {
                            let def_idx = (def_line as usize).saturating_sub(1);
                            let (start, end) = body_span(&code_refs, def_idx, brace);
                            for idx in start..=end.min(code_refs.len().saturating_sub(1)) {
                                // 用**代码段**提取调用名：字符串/注释里的 `name(` 不算调用
                                let text = code_refs.get(idx).copied().unwrap_or("");
                                for name in callee_names(text) {
                                    if name.as_str() == function {
                                        continue;
                                    }
                                    if !seen.insert((name.clone(), path.clone())) {
                                        continue;
                                    }
                                    matched_callees += 1;
                                    if callees.len() < scan_cap {
                                        provenance.push(prov_with(
                                            path,
                                            (idx + 1) as u32,
                                            &id,
                                            "call-scan+body-scope",
                                        ));
                                        callees.push(json!({
                                            "name": name,
                                            "file": path,
                                            "line": idx + 1,
                                        }));
                                    }
                                }
                            }
                        }
                    }
                    // ── 未解析边：从"每文件一次的子串探测"改为"逐调用点计数" ──
                    // 旧判据是"整个文件里出现过脚本语言的动态派发关键字就 +1"，于是 C 的
                    // `p->handler(...)` / `(*fp)(...)` / `table[i](...)` **一条都不计**，
                    // `unresolved_edges` 在 C 上结构性恒 0 —— 那等于向判定者宣称"调用图已闭合"。
                    // 口径与查询方向无关（它描述"这张图有多少条边解析不出来"）：始终统计
                    // **目标函数体内**的间接调用点。
                    if is_c_like_path(path) {
                        let code_u = code_lines(content, hash_comment_language(path));
                        let code_refs_u: Vec<&str> = code_u.iter().map(|s| s.as_str()).collect();
                        let brace_u = is_brace_language(path);
                        let def_lines_u: Vec<u32> = sindex
                            .file_index(path)
                            .map(|fi| {
                                sindex
                                    .definitions_in_file(fi)
                                    .into_iter()
                                    .filter(|(n, _, _)| n == function)
                                    .map(|(_, l, _)| l)
                                    .collect()
                            })
                            .unwrap_or_default();
                        for def_line in def_lines_u {
                            let def_idx = (def_line as usize).saturating_sub(1);
                            let (s0, e0) = body_span(&code_refs_u, def_idx, brace_u);
                            // 数值语义不变：`unresolved_edges` 仍由这个已冻结的计数函数给出
                            unresolved += count_indirect_call_sites(&code_refs_u, s0, e0);
                            if dispatch_sites.len() < MAX_DISPATCH_SITES {
                                let mut found = indirect_call_sites(&code_refs_u, s0, e0);
                                let room = MAX_DISPATCH_SITES - dispatch_sites.len();
                                found.truncate(room);
                                dispatch_sites.extend(found);
                            }
                        }
                    } else if dynamic_markers.iter().any(|m| content.contains(*m)) {
                        unresolved += 1;
                    }
                    if callers.len() + callees.len() >= scan_cap {
                        break;
                    }
                }
                // 上限纪律：如实上报总数与是否被截断（调用图与定义/引用同一套约定）
                let truncated_at_limit = matched_callers > MAX_CALL_GRAPH_HITS || matched_callees > MAX_CALL_GRAPH_HITS;
                callers.truncate(MAX_CALL_GRAPH_HITS);
                callees.truncate(MAX_CALL_GRAPH_HITS);
                let level = if unresolved > 0 { "high" } else { "medium" };
                // C2 证据字段：对本次返回的函数（目标 + 去重后的 callee 名）给出**有界**摘要
                let mut summary_names: Vec<String> = vec![function.to_string()];
                for c in &callees {
                    if let Some(n) = c["name"].as_str() {
                        if !summary_names.iter().any(|s| s == n) {
                            summary_names.push(n.to_string());
                        }
                    }
                }
                let function_summaries =
                    function_summaries_evidence(root, &sindex, &summary_names);
                let summaries_available = function_summaries
                    .get("available_summaries")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                // C3 证据字段：解析不出目标的调用点 → 按签名匹配的候选目标集合。
                // 只加证据：不进 findings、不改 `unresolved_edges` 的数值语义。
                let dispatch_candidates = dispatch_candidates_evidence(
                    &sindex,
                    &dispatch_sites,
                    Some(function),
                    files,
                );
                let dispatch_has_candidates = dispatch_candidates
                    .get("candidates")
                    .and_then(|c| c.as_array())
                    .map(|a| !a.is_empty())
                    .unwrap_or(false);
                let mut ch_reasons: Vec<&str> = vec![
                    "name_based_edges",
                    "dynamic_dispatch_not_resolved",
                    "callees_scoped_to_function_body",
                ];
                if dispatch_has_candidates {
                    // 字段级如实标注：这些候选是**签名启发式**，不是解析结果
                    ch_reasons.push("dispatch_candidates_are_signature_heuristic");
                } else if !dispatch_sites.is_empty() {
                    ch_reasons.push("dispatch_targets_unresolved_no_signature_match");
                }
                if summaries_available > 0 {
                    // 摘要是**单函数**范围内的（单文件污点流），不是完整过程间结论
                    ch_reasons.push("function_summaries_single_function_scope");
                }
                IntelEnvelope {
                    data: json!({
                        "function": function,
                        "callers": callers,
                        "callees": callees,
                        "total_hits": {
                            "callers": matched_callers,
                            "callees": matched_callees,
                        },
                        "limit": MAX_CALL_GRAPH_HITS,
                        "truncated_at_limit": truncated_at_limit,
                        "dispatch_candidates": dispatch_candidates,
                        "function_summaries": function_summaries,
                    }),
                    provenance,
                    uncertainty: Uncertainty::new(level, &ch_reasons, unresolved),
                }
            }
            IntelKind::SliceBackward => {
                let file = input["file"]
                    .as_str()
                    .ok_or_else(|| ToolError::InvalidArgument("缺少 file 参数".to_string()))?;
                let line = input["line"].as_i64().unwrap_or(0).max(0) as usize;
                let depth = input["depth"].as_i64().unwrap_or(40).clamp(1, 200) as usize;
                // 前向窗口：危险点**之后**的谓词/危险操作常常才是决定性证据。
                // 默认 8 行、上限 40；`forward: 0` 可退回纯后向（用于与旧二进制做 A/B 对照）。
                let forward = input["forward"].as_i64().unwrap_or(8).clamp(0, 40) as usize;
                // 标识符驱动的前向扩展上限（默认 64）：目标行上的标识符（如 `len`）在标称窗口
                // 之外还有使用时，把窗口扩到**最后一处**使用——真实 CVE 的决定性使用常在
                // +20…+50 行（旧的 40 行上限够不着）。
                let forward_max = input["forward_max"].as_i64().unwrap_or(64).clamp(0, 200) as usize;
                let symbol = input["symbol"].as_str().unwrap_or("");
                let mut snippets: Vec<Value> = Vec::new();
                let mut provenance: Vec<Provenance> = Vec::new();
                // 语义升级：定位目标行所在的**函数**，窗口必须覆盖函数头（否则切片读者看不到上下文）
                let (sindex, s_hit, s_build_ms) =
                    crate::symbol_index::get_or_build(root, refresh, None);
                // `symbol` 单独使用时的解析结果（在 match 外读取，故在此声明）
                let mut symbol_resolved_line: Option<u32> = None;
                let mut function_name: Option<String> = None;
                let mut function_def_line: Option<u32> = None;
                // 根因定向证据：函数头原文（可引用），以及无法解析时的最近声明锚点
                let mut function_signature: Option<String> = None;
                let mut nearest_declaration: Option<Value> = None;
                let mut includes_function_header = false;
                let mut saw_conditional = false;
                let mut preproc_states: Vec<crate::text_scan::PreprocLine> = Vec::new();
                let mut preproc_note: Option<String> = None;
                let mut cpp_fallback = false;
                let mut forward_extended_for: Vec<String> = Vec::new();
                let mut decl_added = false;
                let mut window_start = 0usize;
                let mut window_end = 0usize;
                let mut forward_used = 0usize;
                let mut forward_bounded_by: &str = "requested";
                // 作用域锚点位置（在 match 之外读取，故在此声明）
                let mut scope_anchor: Value = Value::Null;
                // C3：所在函数体内"解析不出目标"的调用点 → 签名候选集合（同样在 match 之外读取）
                let mut dispatch_candidates: Value =
                    dispatch_candidates_evidence(&sindex, &[], None, files);
                // 点名文件解析：索引未收录时**按需从磁盘读取**（见 read_requested_file）。
                // 与批量索引的文件数/单文件大小上限解耦——否则"我没索引它"会被回答成
                // "文件不存在"，对 LLM 消费者就是在陈述一个错误的世界。
                let on_demand: Vec<(String, String)> =
                    match files.iter().find(|entry| entry.0.as_str() == file) {
                        Some(_) => Vec::new(),
                        None => vec![(file.to_string(), read_requested_file(root, file)?)],
                    };
                let content_source =
                    if on_demand.is_empty() { "project-index" } else { "on-demand-read" };
                let files: &[(String, String)] =
                    if on_demand.is_empty() { files } else { &on_demand };
                match files.iter().find(|entry| entry.0.as_str() == file) {
                    Some((path, content)) => {
                        let lines: Vec<&str> = content.lines().collect();
                        // 条件编译状态：`#if 0` 里的行**可证死**（不进切片）；`#ifdef` 一类无法
                        // 判定的，先由行级判据标 `conditional`，能起 `cpp -E` 时再按真实分支求值
                        // 升级为 dead；`cpp` 不可用则**如实降级并记录原因**。
                        let (pp_states, pp_note) = preproc_view(path, content, false);
                        preproc_states = pp_states;
                        cpp_fallback = pp_note.is_some();
                        preproc_note = pp_note;
                        // 体范围判定用代码段（多行字符串里的顶格行不应被当成 dedent）
                        let code = code_lines(content, hash_comment_language(path));
                        let code_refs: Vec<&str> = code.iter().map(|s| s.as_str()).collect();
                        // `symbol` 单独使用（不给 line）时，先把这个名字用符号索引解析成本文件里的
                        // 定义行。不解析的话 center 会退到文件末尾，函数归属落到**最后一个**定义上，
                        // 与调用方想看的符号毫无关系（实测 symbol=process 被解析成 Dao）。
                        let brace = is_brace_language(path);
                        // K&R 容忍只在 C 类文件生效（跨语言误召回的入口，必须门控）
                        let c_like = is_c_like_path(path);
                        symbol_resolved_line = if line == 0 && !symbol.is_empty() {
                            let via_index = sindex.file_index(path).and_then(|fi| {
                                sindex
                                    .definitions_in_file(fi)
                                    .into_iter()
                                    .find(|(name, _, _)| name == symbol)
                                    .map(|(_, l, _)| l)
                            });
                            // 索引只收"带 def 关键字"的定义；Java/JS 等方法没有关键字，
                            // 索引里查不到 ⇒ 退回按函数头解析逐行扫描。
                            via_index.or_else(|| {
                                code_refs.iter().enumerate().find_map(|(idx, code_line)| {
                                    let following: Vec<&str> = code_refs
                                        .iter()
                                        .skip(idx + 1)
                                        .filter(|s| !s.trim().is_empty())
                                        .take(6)
                                        .copied()
                                        .collect();
                                    match function_header_name_multi(code_line, &following, c_like) {
                                        Some(name) if name == symbol => Some((idx + 1) as u32),
                                        _ => None,
                                    }
                                })
                            })
                        } else {
                            None
                        };
                        let center = match symbol_resolved_line {
                            Some(l) => (l as usize).min(lines.len()),
                            None if line > 0 => line.min(lines.len()),
                            None => lines.len(),
                        };
                        // 目标行之前最后一条声明，且其函数体覆盖目标行 ⇒ 它就是所在函数。
                        //
                        // 归属选择**优先**取"自身能解析为函数头"的定义：函数体内的局部声明
                        // （`struct X *p = NULL;`）一旦进入索引，就会因 `body_span` 探到后续
                        // `{`（`} else if (…) {`）而通过覆盖测试，并靠"取最近"盖过真正的函数头
                        // ⇒ `function` 变成类型名/变量名。
                        //
                        // 兜底顺序保证不整片丢失归属：解析不出函数头的定义形态（无法用 C/JS
                        // 头部规则识别的定义）在没有可解析候选时仍按旧口径取最近一条。
                        let mut defs: Vec<(String, u32, String)> = sindex
                            .file_index(path)
                            .map(|fi| {
                                sindex
                                    .definitions_in_file(fi)
                                    .into_iter()
                                    .filter(|(_, def_line, _)| (*def_line as usize) <= center)
                                    .filter(|(_, def_line, _)| {
                                        let (_, end) = body_span(
                                            &code_refs,
                                            (*def_line as usize).saturating_sub(1),
                                            brace,
                                        );
                                        end + 1 >= center
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        defs.sort_by_key(|(_, def_line, _)| *def_line);
                        let parses_as_header = |def_line: u32| -> bool {
                            let idx = (def_line as usize).saturating_sub(1);
                            let code_line = code_refs.get(idx).copied().unwrap_or("");
                            let following: Vec<&str> = code_refs
                                .iter()
                                .skip(idx + 1)
                                .filter(|s| !s.trim().is_empty())
                                .take(6)
                                .copied()
                                .collect();
                            function_header_name_multi(code_line, &following, c_like).is_some()
                        };
                        // 由 `symbol` 解析出来的行：它的"所属函数"就是这个符号本身。
                        // 索引里可能没有这条定义（Java/JS 方法没有 def 关键字），
                        // 那样 `defs` 只会剩下外层类，归属就会错成类名。
                        let symbol_def = symbol_resolved_line.and_then(|l| {
                            defs.iter()
                                .find(|(_, def_line, _)| *def_line == l)
                                .cloned()
                                .or_else(|| {
                                    let idx = (l as usize).saturating_sub(1);
                                    let code_line = code_refs.get(idx).copied().unwrap_or("");
                                    let following: Vec<&str> = code_refs
                                        .iter()
                                        .skip(idx + 1)
                                        .filter(|s| !s.trim().is_empty())
                                        .take(6)
                                        .copied()
                                        .collect();
                                    function_header_name_multi(code_line, &following, c_like)
                                        .map(|name| (name, l, String::new()))
                                })
                        });
                        let enclosing = symbol_def.or_else(|| {
                            defs.iter()
                                .filter(|(_, def_line, _)| parses_as_header(*def_line))
                                .next_back()
                                .or_else(|| defs.last())
                                .cloned()
                        });
                        if let Some((name, def_line, _)) = &enclosing {
                            function_name = Some(name.clone());
                            function_def_line = Some(*def_line);
                            function_signature = lines
                                .get((*def_line as usize).saturating_sub(1))
                                .map(|s| s.trim().chars().take(200).collect::<String>());
                        } else {
                            // 两趟上溯：先找**体覆盖目标行**的函数头（含匿名函数表达式与箭头函数
                            // ——它们在符号索引里没有声明），找不到再退化为"最近声明锚点"。
                            //
                            // 两个坑（实测）：
                            // ① 必须校验函数体覆盖目标行，否则会把目标行上方"已经闭合的函数"当作用域
                            //    （某 JS 库里位于字符串数组中的一行：上方最近的函数已闭合
                            //     ⇒ 应保持 unresolved）；
                            // ② 不能与"最近声明"合并成一趟，否则中途遇到 `var indexEnd = …` 这类普通声明
                            //    会提前 break，反而漏掉更上面的真正函数头。
                            // 目标行本身可能就是函数头：ES6 类方法 `name() {`、对象字面量方法、
                            // 多行签名的匿名回调（实测 `addParseToken([...], function (`）。
                            // 上溯循环从目标行**上方**开始，结构上永远找不到目标行自己。
                            let self_idx = center.saturating_sub(1);
                            let self_code = code_refs.get(self_idx).copied().unwrap_or("");
                            let self_following: Vec<&str> = code_refs
                                .iter()
                                .skip(self_idx + 1)
                                .filter(|s| !s.trim().is_empty())
                                .take(6)
                                .copied()
                                .collect();
                            if let Some(name) =
                                function_header_name_multi(self_code, &self_following, c_like)
                            {
                                if !name.is_empty() {
                                    function_name = Some(name);
                                }
                                function_def_line = Some(center as u32);
                                function_signature = Some(
                                    lines
                                        .get(self_idx)
                                        .copied()
                                        .unwrap_or("")
                                        .trim()
                                        .chars()
                                        .take(200)
                                        .collect::<String>(),
                                );
                            }
                            // 上溯范围 = **整个文件**。旧实现只上溯 120 行，于是 C/Java/Go 的千行
                            // 长函数一律报 unresolved（实测：包含函数在目标行上方 60 行、933 行两例），
                            // 并退化成"最近声明"这种非函数锚点。每轮只做一次廉价的形态判定，
                            // 命中覆盖目标行的函数头即 break。
                            let upto = center.saturating_sub(1);
                            for back in 1..=upto {
                                if function_def_line.is_some() {
                                    break; // 目标行自身已判定为函数头（见上）
                                }
                                let idx = center.saturating_sub(back + 1);
                                let t = lines.get(idx).copied().unwrap_or("").trim();
                                if t.is_empty() {
                                    continue;
                                }
                                let code_line = code_refs.get(idx).copied().unwrap_or("");
                                // 之后最多 6 条非空代码行：C/C++ 签名常跨 3 行以上
                                let following: Vec<&str> = code_refs
                                    .iter()
                                    .skip(idx + 1)
                                    .filter(|s| !s.trim().is_empty())
                                    .take(6)
                                    .copied()
                                    .collect();
                                if let Some(name) = function_header_name_multi(code_line, &following, c_like) {
                                    let (_, end) = body_span(&code_refs, idx, brace);
                                    if end + 1 < center {
                                        continue; // 该函数体不覆盖目标行：继续上溯
                                    }
                                    if !name.is_empty() {
                                        function_name = Some(name);
                                    }
                                    function_def_line = Some((idx + 1) as u32);
                                    function_signature =
                                        Some(t.chars().take(200).collect::<String>());
                                    nearest_declaration = Some(json!({
                                        "line": idx + 1,
                                        "text": t.chars().take(160).collect::<String>(),
                                    }));
                                    break;
                                }
                            }
                            if function_def_line.is_none() {
                                for back in 1..=upto {
                                    let idx = center.saturating_sub(back + 1);
                                    let t = lines.get(idx).copied().unwrap_or("").trim();
                                    if t.is_empty() {
                                        continue;
                                    }
                                    let looks_decl = t.starts_with("class ")
                                        || t.starts_with("impl ")
                                        || t.starts_with("public ")
                                        || t.starts_with("private ")
                                        || t.starts_with("protected ")
                                        || t.starts_with("static ")
                                        || t.starts_with("var ")
                                        || t.starts_with("const ")
                                        || t.starts_with("let ");
                                    if looks_decl {
                                        nearest_declaration = Some(json!({
                                            "line": idx + 1,
                                            "text": t.chars().take(160).collect::<String>(),
                                        }));
                                        break;
                                    }
                                }
                            }
                        }
                        // 窗口起点：解析到函数头则锚定函数头（保证切片含函数头）
                        let start = match function_def_line {
                            Some(l) => center
                                .saturating_sub(depth)
                                .min((l as usize).saturating_sub(1)),
                            None => center.saturating_sub(depth),
                        };
                        window_start = start;
                        // 前向上界取三者最小：目标行 + forward、所在函数体末行、文件末行。
                        // 不越过函数体，避免把下一个函数的代码当成"后文证据"。
                        let body_end = function_def_line
                            .and_then(|l| {
                                let idx = (l as usize).saturating_sub(1);
                                code_refs.get(idx).map(|_| {
                                    let (_, end) = body_span(&code_refs, idx, brace);
                                    end + 1 // 0-based 闭区间 → 1-based 行号
                                })
                            })
                            .unwrap_or(lines.len());
                        let requested_end = center.saturating_add(forward);
                        let end_cap = body_end.min(lines.len());
                        window_end = requested_end.min(end_cap);
                        forward_used = window_end.saturating_sub(center);
                        forward_bounded_by = if window_end < requested_end {
                            if end_cap == body_end {
                                "function_body"
                            } else {
                                "file_end"
                            }
                        } else {
                            "requested"
                        };
                        // ── 标识符驱动扩展：目标行上的标识符在窗口之外还有使用时，扩到**最后一处** ──
                        // `forward: 0` 保持纯后向（A/B 对照口径），此时不做扩展。
                        if forward > 0 && forward_max > 0 {
                            let target_text =
                                lines.get(center.saturating_sub(1)).copied().unwrap_or("");
                            let hard_end = center.saturating_add(forward_max).min(end_cap);
                            let mut drivers: Vec<String> = Vec::new();
                            let mut last_use: Option<usize> = None;
                            for ident in crate::text_scan::identifiers_in_line(target_text) {
                                if ident.len() < 3 || is_stop_ident(&ident) {
                                    continue;
                                }
                                let mut hit = false;
                                for j in window_end..hard_end {
                                    if crate::text_scan::contains_identifier(
                                        lines.get(j).copied().unwrap_or(""),
                                        &ident,
                                    ) {
                                        hit = true;
                                        last_use = Some(last_use.map_or(j, |m: usize| m.max(j)));
                                    }
                                }
                                if hit {
                                    drivers.push(ident);
                                }
                            }
                            if let Some(j) = last_use {
                                window_end = (j + 1).min(end_cap);
                                forward_extended_for = drivers;
                                forward_bounded_by = "identifier_use";
                            }
                        }
                        // 作用域锚点的**位置事实**：函数头落在标称深度窗口内，还是因为函数太长
                        // 而必须把窗口向前扩展才装得下。注意窗口起点是 `min(center-depth, 头行-1)`
                        //（见上），所以解析成功时头**一定**在返回窗口里——这里区分的是"窗口被扩展过"，
                        // 消费者据此知道本次窗口比 `depth` 更宽。
                        scope_anchor = match function_def_line {
                            None => Value::Null,
                            Some(l) if (l as usize) + depth > center => json!("within_depth"),
                            Some(_) => json!("extended_for_long_function"),
                        };
                        for i in start..window_end {
                            let text = lines.get(i).copied().unwrap_or("");
                            let st = preproc_states.get(i).copied().unwrap_or_default();
                            if st.dead {
                                continue; // `#if 0` 里的行不进切片（活代码视图）
                            }
                            let is_header = function_def_line.map(|l| l as usize == i + 1).unwrap_or(false);
                            let is_target = i + 1 == center;
                            let is_after_target = i + 1 > center;
                            if is_after_target
                                || symbol.is_empty()
                                || is_header
                                || is_target
                                || text.contains(symbol)
                            {
                                if is_header {
                                    includes_function_header = true;
                                }
                                if st.conditional {
                                    saw_conditional = true;
                                }
                                provenance.push(prov_with(
                                    path,
                                    (i + 1) as u32,
                                    &id,
                                    if is_header { "slice+function-header" } else { "slice+line-window" },
                                ));
                                snippets.push(json!({
                                    "line": i + 1,
                                    "text": text.trim().chars().take(200).collect::<String>(),
                                    "is_function_header": is_header,
                                    "is_target": is_target,
                                    "is_after_target": is_after_target,
                                    "in_conditional_region": st.conditional,
                                }));
                            }
                        }
                        // ── 窗口内标识符的**声明行**：判定常要看类型/容量，而声明可能远在窗口
                        // 上方（真实 CVE：`uint16_t n_columns;` 在目标行上方约 170 行）。只交付
                        // 原文行并标注来源（`declaration_for`），**不做任何推断**。
                        {
                            let target_text =
                                lines.get(center.saturating_sub(1)).copied().unwrap_or("");
                            let mut seen: std::collections::HashMap<String, usize> =
                                std::collections::HashMap::new();
                            let mut order: Vec<String> = Vec::new();
                            for s in &snippets {
                                if let Some(t) = s.get("text").and_then(|v| v.as_str()) {
                                    for ident in crate::text_scan::identifiers_in_line(t) {
                                        if ident.len() < 3 || is_stop_ident(&ident) {
                                            continue;
                                        }
                                        *seen.entry(ident.clone()).or_insert(0) += 1;
                                        if !order.contains(&ident) {
                                            order.push(ident);
                                        }
                                    }
                                }
                            }
                            // 优先级：① **目标行上**的标识符（判定几乎总要它的类型/容量）；
                            // ② 在窗口里出现 ≥2 次的（一次性类型名多半与判定无关，先不取）。
                            let mut prio: Vec<String> = Vec::new();
                            for ident in crate::text_scan::identifiers_in_line(target_text) {
                                if ident.len() >= 3
                                    && !is_stop_ident(&ident)
                                    && !prio.contains(&ident)
                                {
                                    prio.push(ident);
                                }
                            }
                            for ident in &order {
                                if !prio.contains(ident)
                                    && seen.get(ident).copied().unwrap_or(0) >= 2
                                {
                                    prio.push(ident.clone());
                                }
                            }
                            let mut added = 0usize;
                            for ident in &prio {
                                for idx in find_declaration_lines(&lines, ident, 2) {
                                    if added >= 6 {
                                        break;
                                    }
                                    let in_window = idx >= window_start && idx < window_end;
                                    if in_window {
                                        continue;
                                    }
                                    let text = lines.get(idx).copied().unwrap_or("");
                                    provenance.push(prov_with(
                                        path,
                                        (idx + 1) as u32,
                                        &id,
                                        "slice+identifier-declaration",
                                    ));
                                    snippets.push(json!({
                                        "line": idx + 1,
                                        "text": text.trim().chars().take(200).collect::<String>(),
                                        "is_function_header": false,
                                        "is_target": false,
                                        "is_after_target": false,
                                        "in_conditional_region": preproc_states.get(idx).map(|s| s.conditional).unwrap_or(false),
                                        "declaration_for": ident,
                                    }));
                                    added += 1;
                                }
                            }
                            decl_added = added > 0;
                        }
                        // C3：所在函数体内解析不出目标的调用点（函数指针 / 成员指针 / 表下标派发）
                        // → 按签名匹配的候选目标集合。只对 C/C++ 生效（候选来源也是已索引的 C/C++ 定义），
                        // 且只在作用域解析成功时做（否则"函数体内"没有确定的边界）。
                        if c_like {
                            if let Some(def_line) = function_def_line {
                                let def_idx = (def_line as usize).saturating_sub(1);
                                let (b0, b1) = body_span(&code_refs, def_idx, brace);
                                let mut sites = indirect_call_sites(&code_refs, b0, b1);
                                sites.truncate(MAX_DISPATCH_SITES);
                                dispatch_candidates = dispatch_candidates_evidence(
                                    &sindex,
                                    &sites,
                                    function_name.as_deref(),
                                    files,
                                );
                            }
                        }
                    }
                    None => {
                        return Err(ToolError::InvalidArgument(format!("文件不存在: {}", file)))
                    }
                }
                // 判定要素：检查行 / 容量锚点 / 最小窗口；缺席即 no_check_found。
                // 可达性视图：签名字面参数 + 调用者（倒排索引），并明确不是污点证明。
                // 内容在这里自包含取回（Some 分支内的 lines/center/code_refs 已出作用域）。
                let fact_content: String = files
                    .iter()
                    .find(|(p, _)| p == file)
                    .map(|(_, c)| c.clone())
                    .or_else(|| std::fs::read_to_string(root.join(file)).ok())
                    .unwrap_or_default();
                let fact_code = code_lines(&fact_content, hash_comment_language(file));
                let fact_refs: Vec<&str> = fact_code.iter().map(|s| s.as_str()).collect();
                let fact_total = fact_content.lines().count().max(1);
                let fact_center = if line > 0 { line.min(fact_total) } else { fact_total };
                let fact_brace = is_brace_language(file);
                let fact_lines: Vec<&str> = fact_content.lines().collect();
                let fact_fn_idx = function_def_line
                    .map(|l| (l as usize).saturating_sub(1))
                    .unwrap_or(fact_center.saturating_sub(1));
                let (fn_start, fn_end) = body_span(&fact_refs, fact_fn_idx, fact_brace);
                let (decision_facts, reachability) = locus_facts(
                    root,
                    files,
                    &fact_refs,
                    &fact_lines,
                    fn_start,
                    fn_end,
                    fact_center.saturating_sub(1),
                    function_name.as_deref(),
                    function_signature.as_deref(),
                    PRIMARY_ANALYSIS_LANGUAGES.contains(&language_of(file)),
                    &sindex,
                );
                // 归属优先走 AST（core 的 tree-sitter，语言无关）；失败则保留启发式结果并如实标注来源。
                let (function_name, function_def_line, function_signature, scope_source) = {
                    let mut source = "index_heuristic";
                    let mut fname = function_name;
                    let mut fdef = function_def_line;
                    let mut fsig = function_signature;
                    if let Some((name, start_line, _end, body_start)) =
                        ast_enclosing_function(root, file, &fact_content, line as u32)
                    {
                        // 只有 AST 给出**实名**时才接管：匿名/占位名（`<anonymous@N>`）不得把
                        // 启发式得来的可用名字换掉（实测：JS 对象属性函数表达式上会退化）。
                        let named = !name.is_empty() && !name.starts_with('<');
                        if named {
                            source = "ast";
                            // `function_def_line` 语义 = **函数头（名字所在）行**：在
                            // [start_line, body_start] 内取首个含该名字的行（语言中立搜索，非语法正则）。
                            let header = (start_line..=body_start.max(start_line))
                                .find(|l| {
                                    fact_lines
                                        .get(l.saturating_sub(1))
                                        .map(|s| s.contains(&name))
                                        .unwrap_or(false)
                                })
                                .unwrap_or(start_line);
                            fname = Some(name.clone());
                            fdef = Some(header as u32);
                            fsig = fact_lines
                                .get(header.saturating_sub(1))
                                .map(|s| s.trim().chars().take(200).collect::<String>());
                        }
                    }
                    (fname, fdef, fsig, source)
                };

                IntelEnvelope {
                    data: json!({
                        "file": file,
                        // 证据来源：索引收录 / 索引未收录时的按需读盘。后者本身即"索引漏收"的证据
                        "content_source": content_source,
                        "slice_kind": "function_scoped_prefix",
                        "function": function_name,
                        "function_def_line": function_def_line,
                        "function_signature": function_signature,
                        "function_scope": if function_def_line.is_some() { "resolved" } else { "unresolved" },
                    // 归属来源：ast = core 的 tree-sitter 命中；index_heuristic = 索引/文本启发式
                    "scope_source": scope_source,
                        // `within_depth`：函数头落在标称深度窗口内；`extended_for_long_function`：
                        // 函数太长，窗口被向前扩展才装下头（此时 `window.start_line` 会明显早于
                        // `target_line - depth`）；`null`：未解析到作用域
                        "scope_anchor": scope_anchor,
                        "nearest_declaration": nearest_declaration,
                        "includes_function_header": includes_function_header,
                        "target_line": if line > 0 {
                json!(line)
            } else {
                symbol_resolved_line.map(|l| json!(l)).unwrap_or(Value::Null)
            },
            "target_line_source": if line > 0 {
                json!("line")
            } else if symbol_resolved_line.is_some() {
                json!("symbol")
            } else {
                json!("file_end")
            },
                        "window": {"start_line": window_start + 1, "end_line": window_end},
                        "depth": depth,
                        "forward": forward,
                        "forward_max": forward_max,
                        "forward_lines_returned": forward_used,
                        "forward_extended_for": forward_extended_for.clone(),
                        "forward_bounded_by": forward_bounded_by,
                        "lines_returned": snippets.len(),
                        "index": symbol_index_stats(&sindex, s_hit, s_build_ms),
                        "preprocess_note": preproc_note,
                        "dispatch_candidates": dispatch_candidates,
                        "snippets": snippets,
                        "decision_facts": decision_facts,
                        "reachability": reachability,
                    }),
                    provenance,
                    uncertainty: Uncertainty::new(
                        "high",
                        &{
                            let mut reasons = vec![
                                "backward_prefix_not_dataflow_slice",
                                "function_header_included_when_found",
                            ];
                            if forward_used > 0 {
                                // 如实说明：目标行之后的这段是**固定下探**，不是数据流推导
                                reasons.push("forward_window_is_heuristic_lookahead");
                            }
                            if saw_conditional {
                                // 窗口里有**无法判定**的条件编译区（`#ifdef X` 之类）：
                                // 我们不知道编译配置，只能如实标注，不能假装这段一定参与编译
                                reasons.push("conditional_compilation_region_present");
                            }
                            if cpp_fallback {
                                // 想用 `cpp -E` 求真实分支但起不来（缺 cpp / 缺 include）：
                                // 如实说明"此刻只有行级判据，未激活分支可能仍被当成活代码"
                                reasons.push("cpp_preprocess_unavailable_line_level_fallback");
                            }
                            if !forward_extended_for.is_empty() {
                                // 窗口因"目标行上的标识符在更下面还有使用"而被扩展：
                                // 如实说明它比标称深度更宽，以及**为什么**宽
                                reasons.push("forward_window_extended_for_identifier_use");
                            }
                            if decl_added {
                                // 窗口内标识符的声明行（可能远在窗口上方）也被交付：
                                // 这些是**原文附加证据**，不是推断出来的结论
                                reasons.push("window_identifier_declarations_included");
                            }
                            if dispatch_candidates
                                .get("candidates")
                                .and_then(|c| c.as_array())
                                .map(|a| !a.is_empty())
                                .unwrap_or(false)
                            {
                                // 与 get_call_hierarchy 同一口径：这些候选是**签名启发式**，不是解析结果
                                reasons.push("dispatch_candidates_are_signature_heuristic");
                            }
                            reasons
                        },
                        0,
                    ),
                }
            }
            IntelKind::DataflowPath => {
                let source = input["source"]
                    .as_str()
                    .ok_or_else(|| ToolError::InvalidArgument("缺少 source 参数".to_string()))?;
                let sink = input["sink"].as_str().unwrap_or("");
                let only_file = input["file"].as_str();
                let mut steps: Vec<Value> = Vec::new();
                let mut provenance: Vec<Provenance> = Vec::new();
                let mut df_note: Option<String> = None;
                let mut df_fallback = false;
                // source 侧命中的源码行（用于"来源是否像本地配置/命令行"的噪声标注）
                let mut df_source_line: Option<String> = None;
                for (path, content) in files {
                    // 数据流判定同样只在代码文件上做（文档里的示例代码不是数据流）
                    if !crate::symbol_index::is_code_file(path) {
                        continue;
                    }
                    if let Some(f) = only_file {
                        if path.as_str() != f {
                            continue;
                        }
                    }
                    let lines: Vec<&str> = content.lines().collect();
                    let src_line = lines.iter().position(|l| l.contains(source));
                    let Some(src_idx) = src_line else { continue };
                    let (pp_states, pp_note) = preproc_view(path, content, true);
                    if pp_note.is_some() {
                        df_fallback = true;
                        if df_note.is_none() {
                            df_note = pp_note;
                        }
                    }
                    // 源点落在**未激活分支**里 ⇒ 这条"路径"在当前配置下不存在，不是证据
                    if pp_states.get(src_idx).map(|s| s.dead).unwrap_or(false) {
                        continue;
                    }
                    // 只有**真的会交付路径**的源点才参与来源噪声标注（未激活分支里的不算）
                    if df_source_line.is_none() {
                        df_source_line =
                            Some(lines[src_idx].trim().chars().take(200).collect::<String>());
                    }
                    let sink_idx = if sink.is_empty() {
                        None
                    } else {
                        lines.iter().position(|l| l.contains(sink))
                    };
                    let end = sink_idx.unwrap_or(src_idx + 10).min(lines.len().saturating_sub(1));
                    let (lo, hi) = if src_idx <= end { (src_idx, end) } else { (end, src_idx) };
                    for i in lo..=hi {
                        if pp_states.get(i).map(|s| s.dead).unwrap_or(false) {
                            continue; // 未激活分支里的行不进"路径"
                        }
                        provenance.push(prov(path, (i + 1) as u32, &id));
                        steps.push(json!({"file": path, "line": i + 1, "text": lines[i].trim().chars().take(200).collect::<String>()}));
                    }
                    if steps.len() >= MAX_HITS * 4 {
                        break;
                    }
                }
                // ── source 模型去噪（只加标注，不改路径）──
                // 来源若是本进程的 argv/getenv/配置文件/选项结构体，判定者不应把它当远端输入。
                // 标注口径：命中信号才追加 uncertainty 理由；未命中只报 `not_observed`。
                let origin_signals = local_configuration_signals(source, df_source_line.as_deref());
                let source_origin = json!({
                    "classification": if origin_signals.is_empty() {
                        "not_observed"
                    } else {
                        "local_configuration_like"
                    },
                    "signals": origin_signals,
                    "observed_source_line": df_source_line,
                    "note": "标注不等于结论：命中只表示该来源**可能**来自本地配置/命令行\
                             （argv/getenv/配置文件/选项结构体），需人工确认它是否真的可由远端输入控制；\
                             未命中也不代表一定是远端可控输入。",
                });
                // ── 如实标注"这不是数据流链" ──
                // `path` 的生成方式是"source 首次出现行 → sink 首次出现行之间的**行区间**（按行序）"，
                // 不是 def-use / 污点链。真实 C 文件里这段区间常被原型声明、无关语句填满
                // （实测：某解析器上 10 行里 9 行是函数原型）。字段名若被当作"路径"读，
                // 会把噪声当证据 ⇒ 这里显式给出 `path_kind` / `dataflow_verified`
                // 与"声明样行"计数，并追加 uncertainty 理由。
                let declaration_like = steps
                    .iter()
                    .filter(|s| {
                        let t = s["text"].as_str().unwrap_or("").trim();
                        t.ends_with(';')
                            && t.contains('(')
                            && !t.contains('=')
                            && !t.starts_with("if")
                            && !t.starts_with("for")
                            && !t.starts_with("while")
                            && !t.starts_with("return")
                            && !t.starts_with("switch")
                    })
                    .count();
                // **按语言区分**：本工具的实现对所有语言都是"行区间"，但只有**分析受支持的语言**
                // （见 PRIMARY_ANALYSIS_LANGUAGES）才有语义管线兜底；其余语言（如 C/C++）必须明确
                // 告知消费者"不要用它判可达性，请改用调用层次/引用"。
                let df_backed = only_file
                    .map(|f| PRIMARY_ANALYSIS_LANGUAGES.contains(&language_of(f)))
                    .unwrap_or(false);
                let df_scope = only_file.unwrap_or("<all indexed files>").to_string();
                IntelEnvelope {
                    data: json!({"source": source, "sink": sink, "path": steps,
                                 "path_kind": "source_sink_line_span",
                                 "dataflow_verified": false,
                                 "language_analysis_backed": df_backed,
                                 "language_scope": df_scope,
                                 "recommended_for_reachability": false,
                                 "recommendation": if df_backed {
                                     "本语言有分析管线：可达性请用引擎的污点/跨文件分析（CLI `--taint` / `--cross-file`）或 get_call_hierarchy；本工具只给行区间"
                                 } else {
                                     "本语言**不受分析管线支持**：可达性请用 get_call_hierarchy / get_symbol_references，不要依赖本工具"
                                 },
                                 "span_statistics": {
                                     "lines": steps.len(),
                                     "declaration_like_lines": declaration_like,
                                 },
                                 "path_note": "path 是 source 首次出现行到 sink 首次出现行之间的**行区间**（按行序），\
                                               不是 def-use / 污点链：区间内可能包含大量无关行（原型声明、无关语句）。\
                                               要判可达性请配合 get_call_hierarchy / get_symbol_references。",
                                 "preprocess_note": df_note,
                                 "source_origin": source_origin}),
                    provenance,
                    uncertainty: Uncertainty::new(
                        "high",
                        &{
                            let mut reasons = vec![
                                "statement_level_heuristic",
                                "path_is_line_span_not_dataflow_chain",
                            ];
                            if !df_backed {
                                reasons.push("language_not_analysis_backed_use_topology_tools");
                            }
                            if df_fallback {
                                reasons.push("cpp_preprocess_unavailable_line_level_fallback");
                            }
                            if !origin_signals.is_empty() {
                                reasons.push("source_may_be_local_configuration");
                            }
                            reasons
                        },
                        0,
                    ),
                }
            }
            IntelKind::SanitizerGuards => {
                let file = input["file"]
                    .as_str()
                    .ok_or_else(|| ToolError::InvalidArgument("缺少 file 参数".to_string()))?;
                let line = input["line"].as_i64().unwrap_or(0).max(0);
                let markers = [
                    "if ", "guard", "match ", "switch ", "check", "validate", "sanitize",
                    "allow", "deny", "is_private", "is_loopback", "is_safe",
                    "allowlist", "whitelist", "blocked", "forbid", "throw ", "reject",
                    "unauthorized", "forbidden", "permission", "hasRole", "isAuthenticated",
                ];
                let mut guards: Vec<Value> = Vec::new();
                let mut guards_total = 0usize;
                let mut guard_scope = "line_window";
                let mut preproc_note: Option<String> = None;
                let mut cpp_fallback = false;
                let mut provenance: Vec<Provenance> = Vec::new();
                // 点名文件解析：索引未收录时按需读盘（见 read_requested_file）
                let on_demand: Vec<(String, String)> =
                    match files.iter().find(|entry| entry.0.as_str() == file) {
                        Some(_) => Vec::new(),
                        None => vec![(file.to_string(), read_requested_file(root, file)?)],
                    };
                let content_source =
                    if on_demand.is_empty() { "project-index" } else { "on-demand-read" };
                let files: &[(String, String)] =
                    if on_demand.is_empty() { files } else { &on_demand };
                match files.iter().find(|entry| entry.0.as_str() == file) {
                    Some((path, content)) => {
                        // 标记匹配走**代码段**：字符串/行内注释里的 "if "/"guard" 不算守卫
                        //（此前只跳过"以注释开头的行"，行尾注释与字符串内容仍会命中）
                        let code = code_lines(content, hash_comment_language(path));
                        let code_refs: Vec<&str> = code.iter().map(|s| s.as_str()).collect();
                        let brace = is_brace_language(path);
                        let originals: Vec<&str> = content.lines().collect();
                        // 守卫也是"证据"：**未激活分支**里的条件分支不算守卫——
                        // 否则会把 `#if 0` 里的 `if` 交付给判定者（实测过）。
                        let (pp_states, pp_note) = preproc_view(path, content, false);
                        cpp_fallback = pp_note.is_some();
                        preproc_note = pp_note;
                        // ── 守卫的作用域必须限定在**目标行所在函数**内 ──
                        // 此前只用"目标行 ±60 行"窗口，会跨越函数边界，把**上一个函数**的守卫
                        // 交付给判定者（实测：某文件第 613 行返回了 555/557/562 行的守卫；
                        // 对 zip.c 的第 2313 行返回了 2257/2258/2270 行——都早于函数定义行）。
                        // 判定者据此会误以为"本处已被净化"，是**假阴性**的来源。复用切片同款
                        // `body_span` 做包含性判定，不引入新的解析口径；取不到函数边界时保持
                        // 原窗口并在 data 里如实标注 `guard_scope=line_window`。
                        let enclosing_span: Option<(usize, usize)> = {
                            let target_idx = (line.max(1) as usize).saturating_sub(1);
                            if brace && line > 0 && target_idx < code_refs.len() {
                                let mut d = target_idx;
                                let mut found = None;
                                while d > 0 {
                                    d -= 1;
                                    let l = code_refs.get(d).copied().unwrap_or("");
                                    if !l.contains('(') || l.trim_end().ends_with(';') {
                                        continue;
                                    }
                                    let (_, end) = body_span(&code_refs, d, brace);
                                    if end >= target_idx && end > d {
                                        found = Some((d, end));
                                        break;
                                    }
                                }
                                found
                            } else {
                                None
                            }
                        };
                        guard_scope = if enclosing_span.is_some() {
                            "enclosing_function"
                        } else {
                            "line_window"
                        };
                        for (idx, code_line) in code.iter().enumerate() {
                            let ln = (idx + 1) as i64;
                            if line > 0 && (ln - line).abs() > 60 {
                                continue;
                            }
                            let text = originals.get(idx).copied().unwrap_or("");
                            let trimmed = text.trim();
                            let code_trimmed = code_line.trim();
                            if code_trimmed.is_empty() {
                                continue;
                            }
                            if is_import_or_package_line(code_trimmed) {
                                continue;
                            }
                            if code_trimmed.starts_with('#') {
                                continue; // 预处理器指令行（`#if 0` 本身含 "if "）不是守卫
                            }
                            if pp_states.get(idx).map(|s| s.dead).unwrap_or(false) {
                                continue; // 未激活分支里的"守卫"不是证据
                            }
                            if let Some((fs, fe)) = enclosing_span {
                                if idx < fs || idx > fe {
                                    continue; // 跨函数的守卫不是本处的净化证据
                                }
                            }
                            if markers.iter().any(|m| code_trimmed.contains(*m)) {
                                // 全量计数、只在超限时不入列表：让 `truncated_at_limit` 可信
                                //（此前在 40 条处 `break`，且 data 里没有任何上限字段——
                                //  与 README 承诺的"任何上限都显式上报、不静默截断"冲突）
                                guards_total += 1;
                                if guards.len() < MAX_HITS {
                                    provenance.push(prov(path, ln as u32, &id));
                                    guards.push(json!({"line": ln, "text": trimmed.chars().take(200).collect::<String>()}));
                                }
                            }
                        }
                    }
                    None => {
                        return Err(ToolError::InvalidArgument(format!("文件不存在: {}", file)))
                    }
                }
                IntelEnvelope {
                    data: json!({
                        "file": file,
                        "content_source": content_source,
                        "guard_scope": guard_scope,
                        "guards": guards,
                        "total_hits": guards_total,
                        "limit": MAX_HITS,
                        "truncated_at_limit": guards_total > MAX_HITS,
                        "preprocess_note": preproc_note,
                    }),
                    provenance,
                    uncertainty: Uncertainty::new(
                        "medium",
                        &{
                            let mut reasons = vec!["guard_semantics_not_validated"];
                            if guard_scope == "line_window" {
                                // 取不到函数边界 ⇒ 交付的守卫可能来自**别的函数**，如实标注
                                reasons.push("guard_scope_is_line_window");
                            }
                            if cpp_fallback {
                                reasons.push("cpp_preprocess_unavailable_line_level_fallback");
                            }
                            reasons
                        },
                        0,
                    ),
                }
            }
            IntelKind::FrameworkContext => {
                // 跨文件安全配置证据：此刻 `files` 仍是项目全量索引（下面会被按需单文件遮蔽）。
                let module_root = module_root_of(files, input["file"].as_str().unwrap_or(""));
                let scoped_evidence: Vec<(String, String)> = match &module_root {
                    Some(r) => files
                        .iter()
                        .filter(|(p, _)| p.replace('\\', "/").starts_with(r.as_str()))
                        .cloned()
                        .collect(),
                    None => Vec::new(),
                };
                let evidence_files: &[(String, String)] = if scoped_evidence.is_empty() {
                    files
                } else {
                    &scoped_evidence
                };
                // 策略来源只取**生产源码/配置**：文档示例、测试夹具与示例工程不得充当"项目策略"。
                // 实测：文档里的示例会被读成"已保护"，对消费者就是假安全（私有台账 R247）。
                // 被排除的文件有界上报，不静默。
                let bundle = policy_bundle(root, evidence_files, &id);
                let policy_files: &[(String, String)] = &bundle.files;
                let excluded_policy_sources = bundle.excluded.clone();
                let mut all_chains = security_config_chains(policy_files);
                    all_chains.extend(reactive_security_chains(policy_files));
                    all_chains.extend(spring_xml_security_chains(policy_files));
all_chains.extend(sa_token_security_chains(policy_files));
                // 跨文件证据面必须在 `files` 被"按需单文件"遮蔽**之前**预取：
                // 否则只会扫描被请求的那个文件（实测：容器过滤器与拦截器注册因此整批漏掉）
                let container_filters = container_filter_registrations(policy_files);
                let interceptor_regs = interceptor_registrations(policy_files);
                // 反应式配置未建模：需要被发现才能如实标注（同样在"按需单文件"遮蔽之前取）
                let reactive_cfg = reactive_security_config(policy_files);
                // 未建模保护栈信号（Sa-Token 等）：必须能在遮蔽前取到，才能如实标注
                let unmodeled_signals = unmodeled_protection_signals(policy_files);
                all_chains.extend(shiro_filter_chains(policy_files));
                let security_config_decls = security_config_declarations(policy_files);
                let file = input["file"]
                    .as_str()
                    .ok_or_else(|| ToolError::InvalidArgument("缺少 file 参数".to_string()))?;
                let handler = input["handler"].as_str().unwrap_or("");
                let mut routes: Vec<Value>;
                let mut middleware: Vec<Value>;
                let mut routes_total: usize;
                let mut middleware_total: usize;
                let mut frame_cpp_fallback: bool;
                let mut frame_preproc_note: Option<String>;
                let mut provenance: Vec<Provenance>;
                // 点名文件解析：索引未收录时按需读盘（见 read_requested_file）
                let on_demand: Vec<(String, String)> =
                    match files.iter().find(|entry| entry.0.as_str() == file) {
                        Some(_) => Vec::new(),
                        None => vec![(file.to_string(), read_requested_file(root, file)?)],
                    };
                let content_source =
                    if on_demand.is_empty() { "project-index" } else { "on-demand-read" };
                let files: &[(String, String)] =
                    if on_demand.is_empty() { files } else { &on_demand };
                let scan = match files.iter().find(|entry| entry.0.as_str() == file) {
                    Some((path, content)) => scan_routes_in_file(path, content, handler, &id),
                    None => {
                        return Err(ToolError::InvalidArgument(format!("文件不存在: {}", file)))
                    }
                };
                routes = scan.routes;
                middleware = scan.middleware;
                routes_total = scan.routes_total;
                middleware_total = scan.middleware_total;
                frame_cpp_fallback = scan.cpp_fallback;
                frame_preproc_note = scan.preproc_note;
                provenance = scan.provenance;
                // 端点的全局覆盖判定（与安全配置的路径匹配器比对）。
                // 多模块：只保留**作用于本文件**的链（同模块 / 依赖方向）；无依据时回退全量并标注。
                let (scoped_chains, coverage_scope) =
                    bundle.graph.scoped_chains(&all_chains, &file);
                annotate_route_coverage(&mut routes, &scoped_chains);
                // 安全配置声明并入中间件链：**只上报与本文件相关者**——本文件自身（若它是配置）
                // 以及实际为端点提供覆盖判定的配置（来自 global_match.chain_file），
                // 按文件去重并封顶，避免把整个项目里所有配置都当成这个文件的证据。
                let mut relevant_cfg: Vec<String> = Vec::new();
                if security_config_decls.iter().any(|(f, _, _)| f == file) {
                    relevant_cfg.push(file.to_string());
                }
                for entry in routes.iter() {
                    if let Some(cf) = entry
                        .get("global_match")
                        .and_then(|m| m.get("chain_file"))
                        .and_then(|v| v.as_str())
                    {
                        if !relevant_cfg.iter().any(|x| x == cf) {
                            relevant_cfg.push(cf.to_string());
                        }
                    }
                }
                for cfg_file in relevant_cfg.iter().take(3) {
                    if let Some((_, cfg_line, cfg_text)) =
                        security_config_decls.iter().find(|(f, _, _)| f == cfg_file)
                    {
                        if middleware.len() >= MAX_HITS {
                            break;
                        }
                        provenance.push(prov_with(cfg_file, *cfg_line, &id, "security-config"));
                        middleware.push(json!({
                            "line": cfg_line,
                            "text": cfg_text,
                            "kind": "security_config",
                            "file": cfg_file,
                        }));
                    }
                }
                // 容器级过滤器注册（注解 / 注册 Bean / web.xml）：另一条保护证据面，独立陈述
                annotate_container_filters(&mut routes, &container_filters);
                // 拦截器注册（第三条保护面）：作为证据交付，不参与鉴权判定
                annotate_interceptors(&mut routes, &interceptor_regs);
                // 检测到但**未建模**的保护面：宁可如实说"未建模"，也绝不给出会被读成"没有保护"的结论。
                // 已被建模的栈不再算"未建模信号"（否则已建模项目的每个端点都会被贴上提示）。
                let unmodeled_signals: Vec<(String, String, u32)> = unmodeled_signals
                    .into_iter()
                    .filter(|(fw, _, _)| {
                        !all_chains.iter().any(|c| c.rules.iter().any(|r| r.kind == *fw))
                    })
                    .collect();
                let mut unmodeled: Vec<(String, String, u32)> = Vec::new();
                // 反应式规则若已读到，则同样不再算"未建模"
                let reactive_modelled = all_chains
                    .iter()
                    .any(|c| c.rules.iter().any(|r| r.kind == "spring_webflux"));
                if let Some((rf, rline)) = reactive_cfg.as_ref() {
                    if !reactive_modelled {
                        unmodeled.push(("spring_webflux".to_string(), rf.clone(), *rline));
                    }
                }
                unmodeled.extend(unmodeled_signals.iter().cloned());
                // 自动配置保护：声明了安全 starter 却无可读配置 ⇒ 如实提示（结论本身不改写）
                let starter = if unmodeled.is_empty() && all_chains.is_empty() {
                    security_starter_without_config(evidence_files)
                } else {
                    None
                };
                let signals_json = json!(unmodeled
                    .iter()
                    .map(|(fw, f, l)| json!({"framework": fw, "file": f, "line": l}))
                    .collect::<Vec<Value>>());
                for entry in routes.iter_mut() {
                    if entry.get("scope").and_then(|v| v.as_str()) == Some("class") {
                        continue;
                    }
                    let verdict = entry
                        .get("global_coverage")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !unmodeled.is_empty() {
                        let (first_fw, first_file, first_line) = unmodeled[0].clone();
                        let caveat = if first_fw == "spring_webflux" {
                            "reactive_security_not_modeled"
                        } else {
                            "unmodeled_protection_signal"
                        };
                        if verdict == "no_global_config_found" {
                            if let Some(obj) = entry.as_object_mut() {
                                obj.insert("global_coverage".to_string(), json!("framework_not_modeled"));
                                obj.insert("coverage_caveat".to_string(), json!(caveat));
                                obj.insert("unmodeled_framework".to_string(), json!(first_fw));
                                obj.insert(
                                    "unmodeled_source".to_string(),
                                    json!({"file": first_file, "line": first_line}),
                                );
                                obj.insert("unmodeled_signals".to_string(), signals_json.clone());
                            }
                        } else if verdict != "framework_not_modeled" {
                            let has_caveat = entry
                                .get("coverage_caveat")
                                .map(|v| !v.is_null())
                                .unwrap_or(false);
                            if let Some(obj) = entry.as_object_mut() {
                                obj.insert("unmodeled_signals".to_string(), signals_json.clone());
                                if !has_caveat {
                                    obj.insert(
                                        "coverage_caveat".to_string(),
                                        json!("unmodeled_protection_present"),
                                    );
                                }
                            }
                        }
                    } else if verdict == "no_global_config_found" {
                        if let Some((sf, sl)) = starter.as_ref() {
                            let no_caveat = entry
                                .get("coverage_caveat")
                                .map(|v| v.is_null())
                                .unwrap_or(true);
                            if no_caveat {
                                if let Some(obj) = entry.as_object_mut() {
                                    obj.insert(
                                        "coverage_caveat".to_string(),
                                        json!("security_starter_without_explicit_config"),
                                    );
                                    obj.insert(
                                        "starter_source".to_string(),
                                        json!({"file": sf, "line": sl}),
                                    );
                                }
                            }
                        }
                    }
                }
                // 如实标注跨文件证据的范围：module（按模块根收敛）/ project（保持全项目）
                for entry in routes.iter_mut() {
                    if let Some(obj) = entry.as_object_mut() {
                        obj.insert(
                            "evidence_scope".to_string(),
                            json!(evidence_scope_label(&module_root)),
                        );
                        obj.insert("evidence_root".to_string(), json!(module_root));
                    }
                }
                // 类级授权注解（打在类声明正上方，对整批方法生效）
                let class_auth = files
                    .iter()
                    .find(|(p, _)| p == file)
                    .map(|(_, c)| class_level_auth_annotations(c))
                    .unwrap_or_default();
                annotate_class_level_auth(&mut routes, &class_auth);
                // 方法级授权：用 AST 定位包含映射注解的方法起始行，再向上取连续注解 ⇒ 方法级覆盖类级
                let auth_src = files
                    .iter()
                    .find(|(p, _)| p == file)
                    .map(|(_, c)| c.clone())
                    .unwrap_or_default();
                if !auth_src.is_empty() {
                    for entry in routes.iter_mut() {
                        if entry.get("scope").and_then(|v| v.as_str()) == Some("class") {
                            continue;
                        }
                        let route_line = entry
                            .get("line")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as u32;
                        let method_auth = ast_enclosing_function(root, file, &auth_src, route_line)
                            .map(|(_, start, _, body_start)| {
                                method_level_auth_annotations(
                                    &auth_src,
                                    start as u32,
                                    body_start as u32,
                                    type_declaration_line(&auth_src),
                                )
                            })
                            .unwrap_or_default();
                        let class_count = entry
                            .get("class_level_auth_count")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as usize;
                        let effect = auth_effect(class_count, method_auth.len());
                        let items: Vec<Value> = method_auth
                            .iter()
                            .map(|(l, x)| json!({"line": l, "text": x}))
                            .collect();
                        if let Some(obj) = entry.as_object_mut() {
                            obj.insert("method_level_auth".to_string(), json!(items));
                            obj.insert(
                                "method_level_auth_count".to_string(),
                                json!(method_auth.len()),
                            );
                            obj.insert("auth_effect".to_string(), json!(effect));
                        }
                    }
                }

                // 路由 → handler 绑定：用符号索引把 handler **标识符精确**解析到定义位置。
                // 这是"框架 resolver"的起点——先给出 route 与 handler 定义之间**可验证**的关联，
                // 而不是只报"这行看起来像路由"。
                let (sindex, s_hit, s_build_ms) =
                    crate::symbol_index::get_or_build(root, refresh, None);
                let mut handler_definitions: Vec<Value> = Vec::new();
                let mut handler_decorators: Vec<Value> = Vec::new();
                // 鉴权类装饰器标记：用于给出"链上是否有鉴权"这一可度量判据
                let auth_markers = [
                    "login_required",
                    "requires_auth",
                    "authenticated",
                    "permission_required",
                    "jwt_required",
                    "auth_required",
                    "authorize",
                    "is_admin",
                    "staff_member_required",
                    "user_passes_test",
                    // Java：Spring Security 的方法级授权与 SpEL 表达式
                    "@PreAuthorize",
                    "@PostAuthorize",
                    "@Secured",
                    "@RolesAllowed",
                    "isAuthenticated(",
                    "hasRole(",
                    "hasAuthority(",
                    // Shiro 注解式授权
                    "@RequiresPermissions",
                    "@RequiresRoles",
                    "@RequiresAuthentication",
                ];
                let mut auth_present = false;
                if !handler.is_empty() {
                    for hit in sindex.definitions(handler, 10) {
                        let hf = sindex.file_path(hit.file).to_string();
                        // 只接受**本次请求文件**里的同名定义：否则会把全仓库同名 handler 的
                        // 装饰器链混成一条（真实项目实测：`index` 的链里混进 11 个不同文件的装饰器行，
                        // 顺序正确率因此被压到 0.33）
                        if hf != file {
                            continue;
                        }
                        provenance.push(prov_with(&hf, hit.line, &id, "handler-definition"));
                        // 装饰器/中间件链：从定义行向上收集连续的 `@...` 行（保持自顶向下的顺序），
                        // 并按语义归类——auth / route / middleware / other。
                        let mut chain: Vec<Value> = Vec::new();
                        if let Ok(content) = std::fs::read_to_string(root.join(&hf)) {
                            let lines: Vec<&str> = content.lines().collect();
                            let mut cursor = (hit.line as usize).saturating_sub(1);
                            let mut steps = 0usize;
                            while cursor > 0 && steps < 10 && cursor <= lines.len() {
                                let prev = lines[cursor - 1].trim();
                                if !prev.starts_with('@') {
                                    break;
                                }
                                let kind = if auth_markers.iter().any(|m| prev.contains(*m)) {
                                    "auth"
                                } else if ROUTE_MARKERS.iter().any(|m| prev.contains(*m)) {
                                    "route"
                                } else if MIDDLEWARE_MARKERS.iter().any(|m| prev.contains(*m)) {
                                    "middleware"
                                } else {
                                    "other"
                                };
                                chain.push(json!({
                                    "file": hf,
                                    "line": cursor,
                                    "text": prev.chars().take(200).collect::<String>(),
                                    "kind": kind,
                                }));
                                cursor -= 1;
                                steps += 1;
                            }
                            chain.reverse();
                        }
                        if !chain.is_empty() {
                            for item in &chain {
                                if let (Some(f), Some(l)) =
                                    (item["file"].as_str(), item["line"].as_u64())
                                {
                                    provenance.push(prov_with(f, l as u32, &id, "handler-decorator"));
                                }
                            }
                            let chain_has_auth = chain.iter().any(|c| c["kind"] == "auth");
                            if chain_has_auth {
                                auth_present = true;
                            }
                            handler_decorators.push(json!({
                                "handler_line": hit.line,
                                "has_auth_decorator": chain_has_auth,
                                "chain": chain,
                            }));
                        }
                        handler_definitions.push(json!({
                            "file": hf,
                            "line": hit.line,
                            "text": hit.text,
                        }));
                    }
                }
                let resolved = !handler.is_empty() && !handler_definitions.is_empty();
                let mut reasons: Vec<&str> = vec!["framework_graph_not_resolved"];
                if frame_cpp_fallback {
                    // 想用 `cpp -E` 求真实分支但起不来 ⇒ 如实说明此刻只有行级判据
                    reasons.push("cpp_preprocess_unavailable_line_level_fallback");
                }
                if !handler.is_empty() && !resolved {
                    reasons.push("handler_not_resolved");
                }
                // 有效顺序链：文件级中间件（全局注册）在前，handler 装饰器在后，各自按源码行序。
                // 这是"中间件实际生效顺序"的第一步近似——只表达**源码注册顺序**，
                // 不表达框架运行时语义（Django MIDDLEWARE 列表顺序相反、Express app.use 先注册先执行）。
                let mut effective_chain: Vec<Value> = Vec::new();
                // handler 自己的装饰器行号：文件级扫描会重复命中它们（如 `login_required`
                // 既在 middleware 标记里、又是 handler 装饰器），必须去重
                let handler_decor_lines: std::collections::HashSet<u64> = handler_decorators
                    .iter()
                    .filter_map(|hd| hd["chain"].as_array())
                    .flatten()
                    .filter_map(|c| c["line"].as_u64())
                    .collect();
                for m in &middleware {
                    if let (Some(l), Some(t)) = (m["line"].as_u64(), m["text"].as_str()) {
                        if handler_decor_lines.contains(&l) {
                            continue;
                        }
                        effective_chain.push(json!({
                            "scope": "file",
                            "line": l,
                            "text": t,
                            "kind": "middleware",
                        }));
                    }
                }
                for hd in &handler_decorators {
                    if let Some(chain) = hd["chain"].as_array() {
                        for c in chain {
                            effective_chain.push(json!({
                                "scope": "handler",
                                "line": c["line"],
                                "text": c["text"],
                                "kind": c["kind"],
                            }));
                        }
                    }
                }
                effective_chain.sort_by_key(|v| v["line"].as_u64().unwrap_or(0));
                // 每框架的**运行时**顺序（源码顺序 ≠ 运行时顺序）：
                // - 装饰器：`@outer` + `@inner` 等价于 `outer(inner(f))` ⇒ **前置执行顺序是自顶向下
                //   （最外层先）**；反序只描述"包裹应用顺序"，不是执行顺序；
                // - 文件级钩子/中间件（before_request、MIDDLEWARE、app.use）在 handler 之前；
                // - Express：`app.use` 先注册先执行 ⇒ 保持源码顺序。
                // Django 的 `MIDDLEWARE` 是**字符串列表**：代码段扫描会把字符串剥掉，
                // 因此这里对**原文**做一次列表字面量解析，按声明顺序给出中间件链。
                let mut django_middleware: Vec<Value> = Vec::new();
                if let Ok(raw) = std::fs::read_to_string(root.join(&file)) {
                    let mut in_list = false;
                    let mut order = 0usize;
                    for (idx, line) in raw.lines().enumerate() {
                        let t = line.trim();
                        if !in_list {
                            if t.starts_with("MIDDLEWARE") && t.contains('[') {
                                in_list = !t.contains(']');
                            }
                            continue;
                        }
                        if t.starts_with(']') {
                            break;
                        }
                        // 取该行**第一个字符串字面量**的内容：丢弃其后的逗号与行内注释
                        // （真实项目里条目常写成 `"a.b.M",  # 说明`，按 trim 处理会连带注释）
                        let entry = if let Some(start) = t.find(['"', '\'']) {
                            let quote = t.as_bytes()[start] as char;
                            let rest = &t[start + 1..];
                            match rest.find(quote) {
                                Some(end) => rest[..end].to_string(),
                                None => String::new(),
                            }
                        } else {
                            String::new()
                        };
                        if !entry.is_empty() {
                            order += 1;
                            django_middleware.push(json!({
                                "order": order,
                                "entry": entry,
                                "line": idx + 1,
                            }));
                        }
                    }
                }
                let is_django_settings = !django_middleware.is_empty();
                let fw: &str = if is_django_settings {
                    "django"
                } else if file.ends_with(".py") {
                    if file.ends_with("urls.py")
                        || middleware.iter().any(|m| {
                            m["text"].as_str().unwrap_or("").contains("MIDDLEWARE")
                        })
                    {
                        "django"
                    } else {
                        "flask"
                    }
                } else if file.ends_with(".js") || file.ends_with(".mjs") || file.ends_with(".ts") {
                    "express"
                } else {
                    "unknown"
                };
                // 运行时链 = 文件级钩子（按源码序）在前，handler 装饰器（自顶向下）在后
                let runtime_chain = effective_chain.clone();
                let ordering_rule = match fw {
                    "flask" => "file_scope_hooks_first_then_handler_decorators_top_down",
                    "django" => "middleware_list_source_order_then_handler_decorators_top_down",
                    _ => "source_registration_order",
                };
                // 诚实标注：顺序规则已由独立 oracle 验证过的框架不加警示——
                // Flask 12/12、Express 3/3（19 处 app.use 完全一致）、Django 1/1（真实项目 10 条 MIDDLEWARE 逐项一致）；
                // Django 与未知框架仍只是"按语义声明的规则"。
                if fw != "flask" && fw != "express" && fw != "django" {
                    reasons.push("ordering_rule_not_ground_truth_verified");
                }
                // ── 端点提取形态与可信度（消费者必须能分清：声明式 / 仅标记 / 框架未建模）──
                let marker_only = !(file.ends_with(".java")
                    || file.ends_with(".kt")
                    || file.ends_with(".xml"));
                // 声明式路由但语法未建模的文件（如 Django 的 urls.py）：必须显式标注，
                // 不能让"0 条路由"被读成"没有攻击面"。
                let unmodelled_framework = std::fs::read_to_string(root.join(&file))
                    .ok()
                    .and_then(|c| unmodelled_route_declaration(&file, &c));
                let route_extraction = if fw == "django" || unmodelled_framework.is_some() {
                    "framework_not_modeled"
                } else if routes.is_empty() {
                    "none_detected"
                } else if marker_only {
                    "marker_only"
                } else {
                    "declared_annotations"
                };
                // 路径没解析出来的条目数：非 Java 栈常见（无组前缀/非常规字面量），必须如实报
                let route_paths_unresolved = routes
                    .iter()
                    .filter(|r| r.get("route").map(|v| v.is_null()).unwrap_or(true))
                    .count();
                let mut route_roles: std::collections::BTreeMap<String, usize> =
                    std::collections::BTreeMap::new();
                for r in routes.iter() {
                    let role = r
                        .get("file_role")
                        .and_then(|v| v.as_str())
                        .unwrap_or("production");
                    *route_roles.entry(role.to_string()).or_insert(0) += 1;
                }
                let excluded_policy_json: Vec<Value> = excluded_policy_sources
                    .iter()
                    .map(|(p, role)| json!({"file": p, "role": role}))
                    .collect();
                if route_extraction == "framework_not_modeled" {
                    reasons.push("route_extraction_framework_not_modeled");
                }
                if route_extraction == "marker_only" {
                    reasons.push("route_extraction_marker_only");
                }
                if route_paths_unresolved > 0 {
                    reasons.push("route_paths_unresolved");
                }
                if !excluded_policy_json.is_empty() {
                    reasons.push("policy_sources_excluded_nonproduction");
                }
                IntelEnvelope {
                    data: json!({
                        "file": file,
                        "content_source": content_source,
                        "handler": handler,
                        "handler_resolved": resolved,
                        "handler_definitions": handler_definitions,
                        "handler_decorators": handler_decorators,
                        "auth_decorators_present": auth_present,
                        "effective_chain": effective_chain,
                        "effective_chain_semantics": "source_registration_order_only",
                        "framework": fw,
                        "effective_chain_runtime": runtime_chain,
                        "ordering_rule": ordering_rule,
                        "django_middleware_order": django_middleware,
                        "decorator_application_order": "bottom_up_wrapping",
                        "routes": routes,
                        "route_extraction": route_extraction,
                        "unmodelled_framework": unmodelled_framework,
                        "route_paths_unresolved": route_paths_unresolved,
                        "route_roles": route_roles,
                        "policy_sources": {
                            "used": policy_files.len(),
                            "excluded_total": excluded_policy_json.len(),
                            "excluded": excluded_policy_json,
                        },
                        "middleware": middleware,
                        "coverage_scope": coverage_scope,
                        "total_hits": {
                            "routes": routes_total,
                            // 端点计数与类级声明分开：类级 @RequestMapping/@Path 只是前缀，不是端点
                            "method_routes": routes.iter().filter(|r| r.get("scope").and_then(|v| v.as_str()) != Some("class")).count(),
                            "class_declarations": routes.iter().filter(|r| r.get("scope").and_then(|v| v.as_str()) == Some("class")).count(),
                            "counts_scope": if routes_total + middleware_total > MAX_HITS { "returned" } else { "all" },
                            "middleware": middleware_total,
                        },
                        "limit": MAX_HITS,
                        "truncated_at_limit": routes_total + middleware_total > MAX_HITS,
                        "index": symbol_index_stats(&sindex, s_hit, s_build_ms),
                        "preprocess_note": frame_preproc_note,
                    }),
                    provenance,
                    uncertainty: Uncertainty::new(
                        if resolved { "medium" } else { "high" },
                        &reasons,
                        0,
                    ),
                }
            }
            IntelKind::IncrementalStatus => {
                let bytes = index.total_bytes();
                let probe_on = crate::index_cache::probe_enabled();
                let timing = crate::index_cache::cache_timing(root);
                // 待局部重编译口径 = 相对上次构建已变化的文件/目录（stat 级，不重新遍历）
                let pending = crate::index_cache::changed_since_build(root).unwrap_or_default();
                let mut reasons: Vec<&str> = vec!["daemon_incremental_index_not_wired"];
                if probe_on {
                    reasons.push("new_directories_need_ttl_or_refresh");
                } else {
                    reasons.push("probe_disabled_by_env");
                }
                let mode = if probe_on {
                    "stat+mtime-probe+ttl-cache"
                } else {
                    "stat+ttl-cache"
                };
                IntelEnvelope {
                    data: json!({
                        "build_id": id,
                        "files_indexed": files.len(),
                        "bytes_indexed": bytes,
                        "mode": mode,
                        "pending_recompile": pending.len(),
                        "pending_sample": pending.iter().take(20).collect::<Vec<_>>(),
                        "fingerprint": {
                            "files": index.file_stamps.len(),
                            "dirs": index.dir_stamps.len(),
                            "probe_enabled": probe_on,
                        },
                        "skipped_large_files": index.skipped_large,
                        "truncated_at_limit": index.truncated_at_limit,
                        "cache": {
                            "hit": cache_hit,
                            "hit_source": hit.as_str(),
                            "age_ms": index.age().as_millis() as u64,
                            "ttl_ms": ttl.as_millis() as u64,
                            "refresh": refresh,
                            "entries": crate::index_cache::stats().0,
                            "ttl_hits": timing.map(|t| t.ttl_hits),
                            "probe_hits": timing.map(|t| t.probe_hits),
                        },
                        "slo": {
                            "symbol_jump_ms": null,
                            "slice_ms": null,
                            "index_build_ms": timing.map(|t| t.last_build_ms),
                            "validated_age_ms": timing.map(|t| t.validated_age_ms),
                        },
                    }),
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("medium", &reasons, 0),
                }
            }
            IntelKind::ProjectRoutes => {
                let filter = routes::RouteFilter {
                    min_role: input["min_role"].as_str().unwrap_or("production").to_string(),
                    route_pattern: input["route_pattern"].as_str().unwrap_or("").to_string(),
                    only_uncovered: input["only_uncovered"].as_bool().unwrap_or(false),
                };
                // 默认 brief：完整信封 2.9KB/路由（154 路由 ≈ 451KB）无法进任何上下文。
                let detail = input["detail"].as_str().unwrap_or("brief").to_ascii_lowercase();
                let limit = input["limit"].as_i64().unwrap_or(0).max(0) as usize;
                let offset = input["offset"].as_i64().unwrap_or(0).max(0) as usize;
                let table = routes::compute_routes(
                    root,
                    files,
                    &id,
                    refresh,
                    &filter,
                    index.truncated_at_limit,
                );
                let route_truncated = table
                    .data
                    .get("truncated_at_limit")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let (data, provenance) = if detail == "full" {
                    (table.data, table.provenance)
                } else if detail == "lines" {
                    (routes::lines_data(&table.data), Vec::new())
                } else {
                    (routes::brief_data(&table.data, limit, offset), Vec::new())
                };
                IntelEnvelope {
                    data,
                    provenance,
                    uncertainty: Uncertainty::new(
                        if table.index_truncated || route_truncated {
                            "high"
                        } else {
                            "medium"
                        },
                        &table.reasons,
                        0,
                    ),
                }
            }
            IntelKind::SecurityBaseline => {
                let (data, level, reasons) =
                    baseline::security_baseline(files, index.truncated_at_limit);
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(level, &reasons, 0),
                }
            }
            IntelKind::CoverageSummary => {
                let (data, level, reasons) = match audit_bundle(root) {
                    Ok(bundle) => {
                        let cov = &bundle["coverage"];
                        let mut blindness: Vec<&str> = Vec::new();
                        if cov["method_routes"].as_u64().unwrap_or(0) == 0 {
                            blindness.push("endpoint_axis_no_routes");
                        }
                        if cov["dynamic_endpoint_registrations"].as_u64().unwrap_or(0) > 0 {
                            blindness.push("endpoint_axis_dynamic_registration");
                        }
                        if cov["chain_count"].as_u64().unwrap_or(0) == 0 {
                            blindness.push("auth_chain_missing");
                        }
                        if cov["index_truncated_at_limit"].as_bool().unwrap_or(false) {
                            blindness.push("index_truncated");
                        }
                        (
                            json!({
                                "project": bundle["project"].clone(),
                                "files_indexed": bundle["files_indexed"].clone(),
                                "coverage": bundle["coverage"].clone(),
                                "worklist_size": bundle["worklist"].as_array().map(|a| a.len()).unwrap_or(0),
                                "blindness": blindness,
                                "blindness_meaning": "任一非空 ⇒ 对应轴不能用于『没找到=不存在』；endpoint_axis_dynamic_registration 表示存在运行时注册的 controller，端点表不完整",
                            }),
                            "medium",
                            Vec::new(),
                        )
                    }
                    Err(e) => (
                        json!({"error": e}),
                        "high",
                        vec!["coverage_summary_failed".to_string()],
                    ),
                };
                let refs: Vec<&str> = reasons.iter().map(|s| s.as_str()).collect();
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(level, &refs, 0),
                }
            }
            IntelKind::CoverageTriage => {
                let limit = input["limit"].as_u64().unwrap_or(20) as usize;
                let (data, level, reasons) = match audit_bundle(root) {
                    Ok(bundle) => {
                        let items = bundle["worklist"].as_array().cloned().unwrap_or_default();
                        let take = if limit == 0 {
                            items.len()
                        } else {
                            limit.min(items.len())
                        };
                        (
                            json!({
                                "project": bundle["project"].clone(),
                                "coverage": bundle["coverage"].clone(),
                                "total": items.len(),
                                "returned": take,
                                "items": items[..take].to_vec(),
                            }),
                            "medium",
                            Vec::new(),
                        )
                    }
                    Err(e) => (
                        json!({"error": e}),
                        "high",
                        vec!["coverage_triage_failed".to_string()],
                    ),
                };
                let refs: Vec<&str> = reasons.iter().map(|s| s.as_str()).collect();
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(level, &refs, 0),
                }
            }
            IntelKind::CandidateChains => {
                let limit = input["limit"].as_u64().unwrap_or(20) as usize;
                let sink = input["sink"].as_str();
                let entry = input["entry"].as_str();
                // 证据漏斗 P1：调用方可按 tier 直接过滤（confirmed > structural > heuristic）。
                // 默认返回全部，但 data 里带 funnel 计数，便于 CI/agent 判断"这批候选值不值得读"。
                let min_tier = input["min_tier"].as_str().unwrap_or("");
                let auth = chain::auth_map(root, files, &id);
                let entries = chain::collect_entries(files, &id);
                let (mut chains, stats) = chain_scan::candidates(files, &entries, &auth, sink, entry, None, true, limit, Some(root));
                let rank = |t: &str| match t {
                    "confirmed" => 3,
                    "structural" => 2,
                    "heuristic" => 1,
                    _ => 0,
                };
                if !min_tier.is_empty() {
                    let want = rank(min_tier);
                    chains.retain(|c| {
                        rank(
                            c["evidence"]["tier"]
                                .as_str()
                                .unwrap_or("heuristic"),
                        ) >= want
                    });
                }
                let confirmation_summary = chain_confirmation::annotate_chains_with_reviews(root, &mut chains);
                let funnel = json!({
                    "returned": chains.len(),
                    "by_tier": {
                        "confirmed": chains.iter().filter(|c| c["evidence"]["tier"] == "confirmed").count(),
                        "structural": chains.iter().filter(|c| c["evidence"]["tier"] == "structural").count(),
                        "heuristic": chains.iter().filter(|c| c["evidence"]["tier"] == "heuristic").count(),
                    },
                    "killed_at": {
                        "locus": stats.get("funnel_killed_locus").copied().unwrap_or(0),
                        "symbol": stats.get("funnel_killed_symbol").copied().unwrap_or(0),
                        "reach": stats.get("funnel_killed_reach").copied().unwrap_or(0),
                        "guard": stats.get("funnel_killed_guard").copied().unwrap_or(0),
                        "control": stats.get("funnel_killed_control").copied().unwrap_or(0),
                        "argument": stats.get("funnel_killed_argument").copied().unwrap_or(0),
                        "grammar": stats.get("funnel_killed_grammar").copied().unwrap_or(0),
                    },
                    "passed": {
                        "locus": stats.get("funnel_passed_locus").copied().unwrap_or(0),
                        "symbol": stats.get("funnel_passed_symbol").copied().unwrap_or(0),
                        "reach": stats.get("funnel_passed_reach").copied().unwrap_or(0),
                        "guard": stats.get("funnel_passed_guard").copied().unwrap_or(0),
                        "control": stats.get("funnel_passed_control").copied().unwrap_or(0),
                    },
                });
                IntelEnvelope {
                    data: json!({"schema": "chain-candidates/v1", "funnel": funnel, "stats": stats, "confirmation_summary": confirmation_summary, "chains": chains}),
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("medium", &["call_graph_reachability"], 0),
                }
            }
            IntelKind::ChainDossier => {
                let chain_id = input["chain_id"].as_str().unwrap_or("");
                let auth = chain::auth_map(root, files, &id);
                let entries = chain::collect_entries(files, &id);
                let (chains, _stats) = chain_scan::candidates(files, &entries, &auth, None, None, None, true, 0, Some(root));
                let mut chains = chains;
                let confirmation_summary = chain_confirmation::annotate_chains_with_reviews(root, &mut chains);
                let found = chains
                    .into_iter()
                    .find(|c| c.get("chain_id").and_then(|v| v.as_str()) == Some(chain_id));
                match found {
                    Some(d) => {
                        let mut out = attach_payload_verdict(root, d);
                        if let Some(o) = out.as_object_mut() {
                            o.insert("confirmation_summary".to_string(), confirmation_summary);
                        }
                        IntelEnvelope {
                        data: out,
                        provenance: vec![prov(".", 0, &id)],
                        uncertainty: Uncertainty::new("medium", &["call_graph_reachability"], 0),
                        }
                    }
                    None => IntelEnvelope {
                        data: json!({"error": format!("chain not found: {chain_id}")}),
                        provenance: vec![prov(".", 0, &id)],
                        uncertainty: Uncertainty::new("high", &["chain_not_found"], 0),
                    },
                }
            }
            IntelKind::AssertChainStep => {
                let chain_id = input["chain_id"].as_str().unwrap_or("");
                let step = input["step"].as_u64().unwrap_or(0) as usize;
                let expect = input["expect"].as_str().unwrap_or("line_present");
                let auth = chain::auth_map(root, files, &id);
                let entries = chain::collect_entries(files, &id);
                let (chains, _stats) = chain_scan::candidates(files, &entries, &auth, None, None, None, true, 0, Some(root));
                let detail = chains
                    .into_iter()
                    .find(|c| c.get("chain_id").and_then(|v| v.as_str()) == Some(chain_id));
                let (pass, data) = match detail {
                    None => (false, json!({"error": format!("chain not found: {chain_id}")})),
                    Some(d) => {
                        let steps = d.get("steps").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                        let idx = step.saturating_sub(1);
                        if idx >= steps.len() {
                            (false, json!({"error": "step_out_of_range", "steps": steps.len()}))
                        } else {
                            let st = &steps[idx];
                            let file = st.get("file").and_then(|v| v.as_str()).unwrap_or("");
                            let line = st.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
                            let symbol = st.get("symbol").and_then(|v| v.as_str()).unwrap_or("");
                            let mut present = false;
                            if let Some((_, content)) = files.iter().find(|(p, _)| p == file) {
                                let text = content.lines().nth(line.saturating_sub(1) as usize).unwrap_or("");
                                present = !symbol.is_empty() && text.contains(symbol);
                            }
                            let want = expect != "line_absent";
                            (present == want, json!({"file": file, "line": line, "symbol": symbol, "present": present, "expect": expect}))
                        }
                    }
                };
                IntelEnvelope {
                    data: json!({"chain_id": chain_id, "step": step, "pass": pass, "detail": data}),
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("low", &[], 0),
                }
            }
            IntelKind::CanReach => {
                let from_file = input["from_file"].as_str().unwrap_or("");
                let to_file = input["to_file"].as_str().unwrap_or("");
                let from_line = input["from_line"].as_u64().unwrap_or(1) as u32;
                let to_line = input["to_line"].as_u64().unwrap_or(1) as u32;
                if from_file.is_empty() || to_file.is_empty() {
                    return Err(ToolError::InvalidArgument(
                        "can_reach 需要 from_file 与 to_file".to_string(),
                    ));
                }
                let scope = input["graph"].as_str() != Some("name");
                let data = probe::can_reach_report_with(
                    root, from_file, from_line, to_file, to_line, scope,
                )
                .map_err(|e| ToolError::ExecutionFailed(format!("can_reach: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("medium", &["name_level_graph"], 0),
                }
            }
            IntelKind::SliceBetween => {
                let from_file = input["from_file"].as_str().unwrap_or("");
                let to_file = input["to_file"].as_str().unwrap_or("");
                let from_line = input["from_line"].as_u64().unwrap_or(1) as u32;
                let to_line = input["to_line"].as_u64().unwrap_or(1) as u32;
                let radius = input["radius"].as_u64().unwrap_or(20) as u32;
                if from_file.is_empty() || to_file.is_empty() {
                    return Err(ToolError::InvalidArgument(
                        "slice_between 需要 from_file 与 to_file".to_string(),
                    ));
                }
                let data = probe::slice_between_report(
                    root, from_file, from_line, to_file, to_line, radius,
                )
                .map_err(|e| ToolError::ExecutionFailed(format!("slice_between: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("medium", &["name_level_graph"], 0),
                }
            }
            IntelKind::HarnessSkeleton => {
                let file = input["file"].as_str().unwrap_or("");
                let line = input["line"].as_u64().unwrap_or(1) as u32;
                if file.is_empty() {
                    return Err(ToolError::InvalidArgument(
                        "harness_skeleton 需要 file".to_string(),
                    ));
                }
                let data = harness::harness_skeleton_report(root, file, line)
                    .map_err(|e| ToolError::ExecutionFailed(format!("harness_skeleton: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(file, line, &id)],
                    uncertainty: Uncertainty::new("medium", &["static_skeleton"], 0),
                }
            }
            IntelKind::TraceParams => {
                let file = input["file"].as_str().unwrap_or("");
                let line = input["line"].as_u64().unwrap_or(1) as u32;
                if file.is_empty() {
                    return Err(ToolError::InvalidArgument(
                        "trace_params 需要 file".to_string(),
                    ));
                }
                let data = ssa::param_flow_report(root, file, line)
                    .map_err(|e| ToolError::ExecutionFailed(format!("trace_params: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(file, line, &id)],
                    uncertainty: Uncertainty::new("medium", &["name_level_dataflow"], 0),
                }
            }
            IntelKind::PayloadViability => {
                let entry_file = input["entry_file"].as_str().unwrap_or("");
                let sink_file = input["sink_file"].as_str().unwrap_or("");
                let entry_line = input["entry_line"].as_u64().unwrap_or(1) as u32;
                let sink_line = input["sink_line"].as_u64().unwrap_or(1) as u32;
                let archetype = input["archetype"].as_str().unwrap_or("generic");
                if entry_file.is_empty() || sink_file.is_empty() {
                    return Err(ToolError::InvalidArgument(
                        "payload_viability 需要 entry_file 与 sink_file".to_string(),
                    ));
                }
                let data = ant::payload_viability_report(
                    root, entry_file, entry_line, sink_file, sink_line, archetype,
                )
                .map_err(|e| ToolError::ExecutionFailed(format!("payload_viability: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(entry_file, entry_line, &id)],
                    uncertainty: Uncertainty::new("medium", &["name_level_dataflow", "no_dynamic_verification"], 0),
                }
            }
            IntelKind::VerifyPayload => {
                let file = input["file"].as_str().unwrap_or("");
                let function = input["function"].as_str().unwrap_or("");
                let payload = input["payload"].as_str().unwrap_or("");
                let archetype = input["archetype"].as_str().unwrap_or("sql");
                if file.is_empty() || function.is_empty() || payload.is_empty() {
                    return Err(ToolError::InvalidArgument(
                        "verify_payload 需要 file/function/payload".to_string(),
                    ));
                }
                let data = verify::verify_payload_report(root, file, function, payload, archetype)
                    .map_err(|e| ToolError::ExecutionFailed(format!("verify_payload: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(file, 0, &id)],
                    uncertainty: Uncertainty::new("low", &["dynamic_fixture_only"], 0),
                }
            }
            IntelKind::AuditBrief => {
                let limit = input["limit"].as_u64().unwrap_or(10) as usize;
                let data = audit_brief_report(root, limit)
                    .map_err(|e| ToolError::ExecutionFailed(format!("audit_brief: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("medium", &["name_level_graph", "heuristic_guards"], 0),
                }
            }
            IntelKind::TraceVulnerabilityChain => {
                let chain_id = input["chain_id"].as_str();
                let entry_file = input["entry_file"].as_str();
                let entry_line = input["entry_line"].as_u64().map(|v| v as u32);
                let sink_file = input["sink_file"].as_str();
                let sink_line = input["sink_line"].as_u64().map(|v| v as u32);
                let archetype = input["archetype"].as_str();
                let data = trace_vulnerability_chain_report(
                    root, chain_id, entry_file, entry_line, sink_file, sink_line, archetype,
                )
                .map_err(|e| ToolError::ExecutionFailed(format!("trace_vulnerability_chain: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(entry_file.unwrap_or("."), entry_line.unwrap_or(0), &id)],
                    uncertainty: Uncertainty::new(
                        "medium",
                        &["name_level_graph", "heuristic_guards", "static_only"],
                        0,
                    ),
                }
            }
            IntelKind::AuditWorkflow => {
                let opts = workflow::WorkflowOptions {
                    triage_limit: input["triage_limit"].as_u64().unwrap_or(20) as usize,
                    chain_limit: input["chain_limit"].as_u64().unwrap_or(20) as usize,
                    deep_limit: input["deep_limit"].as_u64().unwrap_or(3) as usize,
                    stop_after: input["stop_after"].as_str().map(|v| v.to_string()),
                    verify: false,
                };
                let data = workflow::audit_workflow_report(root, &opts)
                    .map_err(|e| ToolError::ExecutionFailed(format!("audit_workflow: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(
                        "medium",
                        &["name_level_graph", "heuristic_guards", "static_only"],
                        0,
                    ),
                }
            }
            IntelKind::Autopilot => {
                let opts = autopilot::AutopilotOptions {
                    budget: input["budget"].as_u64().unwrap_or(3) as usize,
                    verify: input["verify"].as_bool().unwrap_or(false),
                    poc: input["poc"].as_bool().unwrap_or(true),
                    triage_limit: input["triage_limit"].as_u64().unwrap_or(20) as usize,
                    chain_limit: input["chain_limit"].as_u64().unwrap_or(20) as usize,
                };
                let data = autopilot::autopilot_report(root, &opts)
                    .map_err(|e| ToolError::ExecutionFailed(format!("autopilot: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(
                        "medium",
                        &["name_level_graph", "heuristic_guards", "static_only"],
                        0,
                    ),
                }
            }
            IntelKind::PocPackage => {
                let data = poc::poc_package_report(
                    root,
                    input["chain_id"].as_str(),
                    input["entry_file"].as_str(),
                    input["entry_line"].as_u64().map(|v| v as u32),
                    input["sink_file"].as_str(),
                    input["sink_line"].as_u64().map(|v| v as u32),
                )
                .map_err(|e| ToolError::ExecutionFailed(format!("poc_package: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("medium", &["heuristic_param_binding"], 0),
                }
            }
            IntelKind::Scan => {
                let mode = input["mode"]
                    .as_str()
                    .and_then(super::code_intel_tools::scan_tool::ScanMode::parse)
                    .unwrap_or(super::code_intel_tools::scan_tool::ScanMode::Rules);
                let min_severity = input["min_severity"].as_str().unwrap_or("medium");
                let limit = input["limit"].as_u64().unwrap_or(50) as usize;
                let data = scan_tool::scan_report(root, mode, min_severity, limit)
                    .map_err(|e| ToolError::ExecutionFailed(format!("scan_code: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(
                        "medium",
                        &["pattern_rules", "heuristic_confidence"],
                        0,
                    ),
                }
            }
            IntelKind::TemplateSinks => {
                let limit = input["limit"].as_u64().unwrap_or(400) as usize;
                let data = ui_sinks::ui_candidates_report(root, limit)
                    .map_err(|e| ToolError::ExecutionFailed(format!("template_sinks: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(
                        "medium",
                        &["template_light_parse", "heuristic_guard_detection"],
                        0,
                    ),
                }
            }
            IntelKind::AuthzCandidates => {
                let limit = input["limit"].as_u64().unwrap_or(400) as usize;
                let data = authz::authz_candidates_report(root, limit)
                    .map_err(|e| ToolError::ExecutionFailed(format!("authz_candidates: {e}")))?;
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(
                        "medium",
                        &["ownership_not_modeled", "heuristic_candidates"],
                        0,
                    ),
                }
            }
            IntelKind::DriftSignals => {
                let base_in = input["base"].as_str().unwrap_or("");
                let head_in = input["head"].as_str().unwrap_or("");
                if base_in.is_empty() || head_in.is_empty() {
                    return Err(ToolError::InvalidArgument(
                        "drift_signals 需要 base 与 head 参数".to_string(),
                    ));
                }
                // 与 pr_drift_gate 同口径：相对路径按 project 根解析，绝对路径原样使用
                let resolve = |raw: &str| -> std::path::PathBuf {
                    let p = std::path::PathBuf::from(raw);
                    if p.is_absolute() {
                        p
                    } else {
                        root.join(p)
                    }
                };
                let base = resolve(base_in);
                let head = resolve(head_in);
                if !base.exists() || !head.exists() {
                    return Err(ToolError::InvalidArgument(format!(
                        "drift_signals base/head 不存在: {} / {}",
                        base.display(),
                        head.display()
                    )));
                }
                let limit = input["limit"].as_u64().unwrap_or(20) as usize;
                let data = drift::drift_signals_report(&base, &head, limit)
                    .map_err(|e| ToolError::ExecutionFailed(format!("drift_signals: {e}")))?;
                let base_disp = base.display().to_string();
                let head_disp = head.display().to_string();
                IntelEnvelope {
                    data,
                    // 差异归因依赖两棵树的来源，两侧路径都记账
                    provenance: vec![prov(&base_disp, 0, &id), prov(&head_disp, 0, &id)],
                    uncertainty: Uncertainty::new(
                        "medium",
                        &["name_level_chain_keys", "heuristic_guards", "static_only"],
                        0,
                    ),
                }
            }
            IntelKind::PrDriftGate => {
                let base_in = input["base"].as_str().unwrap_or("");
                let head_in = input["head"].as_str().unwrap_or("");
                if base_in.is_empty() || head_in.is_empty() {
                    return Err(ToolError::InvalidArgument(
                        "pr_drift_gate 需要 base 与 head 参数".to_string(),
                    ));
                }
                let resolve = |raw: &str| -> std::path::PathBuf {
                    let p = std::path::PathBuf::from(raw);
                    if p.is_absolute() {
                        p
                    } else {
                        root.join(p)
                    }
                };
                let opts = gate::GateOptions {
                    strict_sinks: input["strict_sinks"].as_bool().unwrap_or(false),
        strict_annotations: input["strict_annotations"].as_bool().unwrap_or(false),
                    strict_ui: input["strict_ui"].as_bool().unwrap_or(false),
                    reviewed_profile: input["reviewed_profile"].as_bool().unwrap_or(false),
                    reviewed_block: input["reviewed_block"].as_bool().unwrap_or(false),
                    allow_path: None,
                    cache_dir: None,
                    cache_keys: None,
                    light: input["light"].as_bool().unwrap_or(false),
                };
                let report =
                    gate::gate_report_with_options(&resolve(base_in), &resolve(head_in), &opts)
                        .map_err(|e| ToolError::ExecutionFailed(format!("gate: {e}")))?;
                IntelEnvelope {
                    data: report,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("medium", &["gate_heuristic_guards"], 0),
                }
            }
            IntelKind::AssertVerdict => {
                let expect = input["expect"].as_str().unwrap_or("uncovered").to_string();
                let detail = routes::explain_route(
                    root,
                    files,
                    &id,
                    refresh,
                    input["file"].as_str(),
                    input["route"].as_str(),
                    input["handler"].as_str(),
                    input["method"].as_str(),
                    index.truncated_at_limit,
                )?;
                let asserted = detail["asserted_verdict"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string();
                let pass = asserted == expect || expect == "any";
                IntelEnvelope {
                    data: json!({
                        "route": input["route"].clone(),
                        "expected": expect,
                        "asserted_verdict": asserted,
                        "pass": pass,
                        "matched": detail.get("matched").cloned().unwrap_or(Value::Null),
                        "decided_by": detail.get("decided_by").cloned().unwrap_or(Value::Null),
                        "falsify": detail.get("falsify").cloned().unwrap_or(Value::Null),
                    }),
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new("low", &[], 0),
                }
            }
            IntelKind::ExplainRoute => {
                let data = routes::explain_route(
                    root,
                    files,
                    &id,
                    refresh,
                    input["file"].as_str(),
                    input["route"].as_str(),
                    input["handler"].as_str(),
                    input["method"].as_str(),
                    index.truncated_at_limit,
                )?;
                let matched = data
                    .get("matched")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                IntelEnvelope {
                    data,
                    provenance: vec![prov(".", 0, &id)],
                    uncertainty: Uncertainty::new(
                        if matched { "medium" } else { "high" },
                        &["route_table_lookup", "syntax_scan"],
                        0,
                    ),
                }
            }
        };
        // `slice_backward detail=code`：把逐行 provenance 与 JSON 化 snippets 压成纯文本窗口。
        // R249 实测：真实项目单次切片 27–74KB（provenance 每行一条），而裸读同区域仅 5.8KB
        // ⇒ 默认成本吃掉全部收益，所以给一个 ~6KB 的判定视图。
        let env = if matches!(self.kind, IntelKind::SliceBackward)
            && input["detail"]
                .as_str()
                .unwrap_or("full")
                .eq_ignore_ascii_case("code")
        {
            slim_slice_envelope(env)
        } else {
            env
        };
        let text = format!("{}: {} files scanned", self.kind.name(), files.len());
        let env = apply_payload_budget(env);
        Ok(ToolResult::json(
            serde_json::to_value(env).unwrap_or(Value::Null),
            Some(text),
        ))
    }
}

/// 切片压缩视图：纯文本窗口 + 决策事实，去掉逐行 provenance 与拓扑附加字段。
///
/// 判定需要的是"哪几行代码 + 有哪些守卫"，不需要 134 条 provenance 记账。
fn slim_slice_envelope(mut env: IntelEnvelope) -> IntelEnvelope {
    let mut code = String::new();
    if let Some(snips) = env.data.get("snippets").and_then(|v| v.as_array()).cloned() {
        for s in snips {
            let line = s.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
            let text = s.get("text").and_then(|v| v.as_str()).unwrap_or("");
            code.push_str(&format!("{line:>5}| {text}\n"));
        }
    }
    if let Some(obj) = env.data.as_object_mut() {
        obj.insert("code".to_string(), json!(code));
        obj.remove("snippets");
        obj.remove("reachability");
        obj.remove("dispatch_candidates");
        obj.remove("nearest_declaration");
        obj.insert("detail".to_string(), json!("code"));
        obj.insert("provenance_omitted".to_string(), json!(true));
    }
    env.provenance = Vec::new();
    env
}

/// 审计加速器协议工具面（28 个）：LLM 默认只看到这一组，其余走 `--legacy-tools`。
///
/// 依据 R257 方案：一个意图一个工具，先声明覆盖边界（coverage_summary）→ 取清单
/// （coverage_triage）→ 单条判定（explain_route）→ 机械证伪（assert_verdict）→ 证据
/// （slice_backward / get_sanitizer_guards / get_framework_context）→ 落库（report_finding）。
pub const PROTOCOL_TOOL_SURFACE: [&str; 28] = CODE_INTEL_TOOL_SURFACE;

/// 单次工具响应的载荷预算（`CTX_AUDIT_MAX_TOOL_BYTES` 可覆盖；默认 64KB）。
fn max_tool_bytes() -> usize {
    std::env::var("CTX_AUDIT_MAX_TOOL_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v >= 1024)
        .unwrap_or(64 * 1024)
}

/// 把超长字符串字段截断到 `max_chars`，返回被截掉的字符数。
///
/// 切片响应的主项常常是**单个字符串**（`detail=code` 的 `code` 字段整段代码），
/// 数组截断对它无效——不处理就会出现"标了 truncated_by_budget 却仍然超预算"。
fn truncate_long_strings(v: &mut Value, max_chars: usize) -> usize {
    let mut removed = 0usize;
    match v {
        Value::String(s) => {
            let total = s.chars().count();
            if total > max_chars {
                let kept: String = s.chars().take(max_chars).collect();
                removed += total - max_chars;
                *s = format!("{kept}\n…[truncated {removed} chars by payload budget]");
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                removed += truncate_long_strings(item, max_chars);
            }
        }
        Value::Object(map) => {
            for (_k, val) in map.iter_mut() {
                removed += truncate_long_strings(val, max_chars);
            }
        }
        _ => {}
    }
    removed
}

/// 把超预算的响应数组截断到保留 `keep` 条，返回移除条数。
fn truncate_arrays(v: &mut Value, keep: usize) -> (usize, BTreeMap<String, usize>) {
    let mut removed = 0usize;
    let mut by_key: BTreeMap<String, usize> = BTreeMap::new();
    match v {
        Value::Array(items) => {
            let over = items.len().saturating_sub(keep);
            if over > 0 {
                removed += over;
                items.truncate(keep);
            }
            for item in items.iter_mut() {
                let (r2, m2) = truncate_arrays(item, keep);
                removed += r2;
                for (k, n) in m2 {
                    *by_key.entry(k).or_default() += n;
                }
            }
        }
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                // 数组在拥有它的字段名处截断：截断数记到该字段（如 findings / candidates / leads），
                // 这样调用方知道“哪个数组被砍了多少”，而不是只有一个总数 items_removed。
                if let Value::Array(items) = val {
                    let over = items.len().saturating_sub(keep);
                    if over > 0 {
                        removed += over;
                        *by_key.entry(k.clone()).or_default() += over;
                        items.truncate(keep);
                    }
                    for item in items.iter_mut() {
                        let (r2, m2) = truncate_arrays(item, keep);
                        removed += r2;
                        for (k2, n2) in m2 {
                            *by_key.entry(k2).or_default() += n2;
                        }
                    }
                } else {
                    let (r2, m2) = truncate_arrays(val, keep);
                    removed += r2;
                    for (k2, n2) in m2 {
                        *by_key.entry(k2).or_default() += n2;
                    }
                }
            }
        }
        _ => {}
    }
    (removed, by_key)
}

/// 载荷预算：超过预算时逐级截断并显式标注（不静默丢数据）。
///
/// 截断必须覆盖 **`provenance`**：它是逐行记账，条目数随切片窗口线性增长，往往是
/// 超预算的主项。只截 `data` 里的数组会让响应仍然远超预算，却已经标了
/// `truncated_by_budget`——那是在陈述一件没有发生的事。
fn apply_payload_budget(env: IntelEnvelope) -> IntelEnvelope {
    apply_payload_budget_with(env, max_tool_bytes())
}

/// 预算裁剪的纯函数形式：预算显式传入，便于单测（环境变量是进程级的，测试里改它会串扰）。
///
/// 度量口径必须与**上线口径**一致：MCP 响应走 `to_string_pretty`（见
/// `ToolResult::to_mcp_response`），缩进让同一份数据大出约 1.5 倍。按紧凑序列化
/// 度量会得出"已压到 64 KB"的结论，而线上实际是 67 KB。
fn apply_payload_budget_with(mut env: IntelEnvelope, budget: usize) -> IntelEnvelope {
    let size_of = |env: &IntelEnvelope| {
        serde_json::to_string_pretty(env)
            .map(|s| s.len())
            .unwrap_or(0)
    };
    if size_of(&env) <= budget {
        return env;
    }
    let mut removed_total = 0usize;
    let mut removed_by_key: BTreeMap<String, usize> = BTreeMap::new();
    let provenance_total = env.provenance.len();
    for keep in [200usize, 100, 50, 20, 10, 5, 3] {
        let (r_budget, mut m_budget) = truncate_arrays(&mut env.data, keep);
        removed_total += r_budget;
        for (k, n) in m_budget {
            *removed_by_key.entry(k).or_default() += n;
        }
        if env.provenance.len() > keep {
            env.provenance.truncate(keep);
        }
        if size_of(&env) <= budget {
            break;
        }
    }
    // 数组截断对**单个超长字符串**无效（`detail=code` 的 `code` 字段就是整段代码）。
    // 逐级收紧字符串上限，直到落进预算或到下限。
    let mut string_cap = 0usize;
    for cap in [32_768usize, 16_384, 8_192, 4_096, 2_048, 1_024] {
        if size_of(&env) <= budget {
            break;
        }
        string_cap = cap;
        removed_total += truncate_long_strings(&mut env.data, cap);
    }
    let provenance_kept = env.provenance.len();
    if let Some(obj) = env.data.as_object_mut() {
        obj.insert("truncated_by_budget".to_string(), json!(true));
        obj.insert(
            "budget_bytes".to_string(),
            json!(budget),
        );
        obj.insert("items_removed".to_string(), json!(removed_total));
        // 被裁掉的数组按字段名记账（如 {"findings": 199}）：调用方据此知道哪个列表被砍了多少，
        // 而不是只看到“findings 只有 50 条”却误以为扫描只产出 50 条。
        obj.insert("items_removed_by_key".to_string(), json!(removed_by_key));
        if provenance_kept < provenance_total {
            obj.insert("provenance_total".to_string(), json!(provenance_total));
            obj.insert("provenance_kept".to_string(), json!(provenance_kept));
        }
        if string_cap > 0 {
            obj.insert("string_cap_chars".to_string(), json!(string_cap));
        }
    }
    env.uncertainty
        .reasons
        .push("truncated_by_payload_budget".to_string());
    // 记账字段本身也占预算：上面那轮是在**加字段之前**判定的，加完可能又超了。
    // 这里再收一轮，保证"标了 truncated_by_budget"的响应真的落在预算内。
    // 先砍 provenance（它是记账，不是判定材料），再收紧字符串，最后才动数组。
    let mut guard = 0;
    while size_of(&env) > budget && guard < 12 {
        guard += 1;
        if !env.provenance.is_empty() {
            let keep = env.provenance.len() / 2;
            env.provenance.truncate(keep);
            if let Some(obj) = env.data.as_object_mut() {
                obj.insert("provenance_kept".to_string(), json!(keep));
            }
            continue;
        }
        let next_cap = string_cap.max(1) / 2;
        if next_cap == 0 {
            break;
        }
        string_cap = next_cap;
        truncate_long_strings(&mut env.data, string_cap);
        if let Some(obj) = env.data.as_object_mut() {
            obj.insert("string_cap_chars".to_string(), json!(string_cap));
        }
    }
    env
}

/// 注册高阶代码智能工具（默认只注册协议工具面；`legacy_tools_enabled()` 时注册全部）。

pub async fn register_code_intel_tools(registry: &Arc<ToolRegistry>, project_path: String) {
    register_code_intel_tools_with_legacy(registry, project_path, crate::bridge::legacy_tools_enabled())
        .await;
}

/// 带显式 legacy 开关的注册入口（MCP server 的 `--legacy-tools` 据此展开细粒度工具）。
pub async fn register_code_intel_tools_with_legacy(
    registry: &Arc<ToolRegistry>,
    project_path: String,
    legacy: bool,
) {
    register_code_intel_tools_scoped(registry, project_path, legacy, false).await;
}

/// 带只读开关的注册入口：`read_only` 为真时不注册写操作工具。
pub async fn register_code_intel_tools_scoped(
    registry: &Arc<ToolRegistry>,
    project_path: String,
    legacy: bool,
    read_only: bool,
) {
    for kind in IntelKind::all() {
        let name = kind.name();
        let allowed = if legacy {
            CODE_INTEL_TOOL_SURFACE.contains(&name) || CODE_INTEL_LEGACY_SURFACE.contains(&name)
        } else {
            CODE_INTEL_TOOL_SURFACE.contains(&name)
        };
        if !allowed {
            continue;
        }
        if read_only && is_write_tool(name) {
            continue;
        }
        let tool: Arc<dyn Tool> = Arc::new(CodeIntelTool::new(project_path.clone(), kind));
        if let Err(e) = registry.register(tool).await {
            tracing::warn!("Failed to register code-intel tool: {}", e);
        }
    }
}

/// 工具面判定：MCP server 可据此只暴露高阶能力（legacy 工具另行 gate）。
pub fn is_code_intel_tool(name: &str) -> bool {
    CODE_INTEL_TOOL_SURFACE.contains(&name)
}

/// CLI/工具共用：项目端点报告（`brief` 默认 / `full`）。
///
/// 与 MCP `get_project_routes` 走**同一份** `routes::compute_routes`，避免两条口径漂移。
pub fn project_route_report(project: &Path, detail: &str) -> Result<Value, String> {
    let loaded = index::load_files(project);
    let id = index::build_id(&loaded.files);
    let table = routes::compute_routes(
        project,
        &loaded.files,
        &id,
        false,
        &routes::RouteFilter::default(),
        loaded.truncated_at_limit,
    );
    Ok(if detail.eq_ignore_ascii_case("full") {
        table.data
    } else {
        routes::brief_data(&table.data, 0, 0)
    })
}

/// CLI `explain-route`：单条路由判定（与 MCP `explain_route` 同一实现）。
pub fn explain_route_report(
    project: &Path,
    route: Option<&str>,
    file: Option<&str>,
    handler: Option<&str>,
    method: Option<&str>,
) -> Result<Value, String> {
    let loaded = index::load_files(project);
    let id = index::build_id(&loaded.files);
    routes::explain_route(
        project,
        &loaded.files,
        &id,
        false,
        file,
        route,
        handler,
        method,
        loaded.truncated_at_limit,
    )
    .map_err(|e| e.to_string())
}

/// CLI `baseline`：鉴权基线卡（与 MCP `get_security_baseline` 同一实现）。
pub fn security_baseline_report(project: &Path) -> Result<Value, String> {
    let loaded = index::load_files(project);
    let (data, _level, _reasons) =
        baseline::security_baseline(&loaded.files, loaded.truncated_at_limit);
    Ok(data)
}


/// 一条未覆盖/放行端点的风险打分：把"先看哪条"变成确定性排序。
///
/// 依据：写方法 > 读方法；高危路径词；覆盖状态（uncovered > excluded > permitted > unknown）；
/// 带路径参数（更可能是对象级访问）。
fn route_risk_score(route: &Value) -> (u32, Vec<&'static str>) {
    let method = route
        .get("http_method")
        .and_then(|v| v.as_str())
        .unwrap_or("ANY")
        .to_ascii_uppercase();
    let path = route
        .get("route")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let verdict = route
        .get("global_coverage")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let mut score = 0u32;
    let mut signals: Vec<&'static str> = Vec::new();
    if matches!(method.as_str(), "POST" | "PUT" | "DELETE" | "PATCH") {
        score += 30;
        signals.push("state_changing");
    } else if method == "GET" {
        score += 10;
    }
    const RISKY: [&str; 14] = [
        "admin", "user", "token", "upload", "export", "reset", "delete", "exec", "backup",
        "download", "install", "share", "proxy", "callback",
    ];
    if RISKY.iter().any(|k| path.contains(k)) {
        score += 8;
        signals.push("high_risk_path");
    }
    match verdict {
        "no_global_config_found" | "no_global_match_found" => {
            score += 40;
            signals.push("uncovered");
        }
        "excluded_from_interceptor" => {
            score += 35;
            signals.push("excluded_from_interceptor");
        }
        "permitted_by_global_config" => {
            score += 15;
            signals.push("explicitly_permitted");
        }
        "coverage_unknown" | "ambiguous_across_chains" | "framework_not_modeled" => {
            score += 5;
            signals.push("unknown");
        }
        _ => {}
    }
    if path.contains('{') {
        score += 5;
        signals.push("has_path_param");
    }
    (score, signals)
}

/// 审计驾驶舱数据：覆盖率摘要 + 排序后的待审清单（人用 CLI 与 MCP 共用）。
pub fn audit_bundle(project: &Path) -> Result<Value, String> {
    let loaded = index::load_files(project);
    let id = index::build_id(&loaded.files);
    let table = routes::compute_routes(
        project,
        &loaded.files,
        &id,
        false,
        &routes::RouteFilter::default(),
        loaded.truncated_at_limit,
    );
    let (baseline, level, reasons) =
        baseline::security_baseline(&loaded.files, loaded.truncated_at_limit);
    let data = &table.data;
    let empty: Vec<Value> = Vec::new();
    let all_routes = data["routes"].as_array().unwrap_or(&empty);
    let baseline_summary = &baseline["summary"];

    let mut by_verdict: std::collections::BTreeMap<String, usize> = Default::default();
    let mut method_routes = 0usize;
    for r in all_routes {
        if r.get("scope").and_then(|v| v.as_str()) != Some("method") {
            continue;
        }
        method_routes += 1;
        let v = r
            .get("global_coverage")
            .and_then(|x| x.as_str())
            .unwrap_or("unknown");
        *by_verdict.entry(v.to_string()).or_default() += 1;
    }

    let mut items: Vec<Value> = Vec::new();
    for r in all_routes {
        if r.get("scope").and_then(|v| v.as_str()) != Some("method") {
            continue;
        }
        if r.get("not_an_endpoint").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        if r.get("annotation_covered").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let verdict = r
            .get("global_coverage")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let relevant = matches!(
            verdict,
            "no_global_config_found"
                | "no_global_match_found"
                | "excluded_from_interceptor"
                | "permitted_by_global_config"
                | "coverage_unknown"
                | "ambiguous_across_chains"
                | "framework_not_modeled"
        );
        if !relevant {
            continue;
        }
        let (score, signals) = route_risk_score(r);
        items.push(json!({
            "score": score,
            "signals": signals,
            "method": r.get("http_method").cloned().unwrap_or(Value::Null),
            "route": r.get("route").cloned().unwrap_or(Value::Null),
            "file": r.get("file").cloned().unwrap_or(Value::Null),
            "line": r.get("line").cloned().unwrap_or(Value::Null),
            "verdict": verdict,
            "global_match": r.get("global_match").cloned().unwrap_or(Value::Null),
            "coverage_caveat": r.get("coverage_caveat").cloned().unwrap_or(Value::Null),
            "annotation_covered_by": r.get("annotation_covered_by").cloned().unwrap_or(Value::Null),
            "unmodelled_stack": r.get("unmodelled_stack").cloned().unwrap_or(Value::Null),
        }));
    }
    items.sort_by(|a, b| {
        let sa = a["score"].as_u64().unwrap_or(0);
        let sb = b["score"].as_u64().unwrap_or(0);
        sb.cmp(&sa)
            .then_with(|| {
                a["file"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["file"].as_str().unwrap_or(""))
            })
            .then_with(|| a["line"].as_u64().unwrap_or(0).cmp(&b["line"].as_u64().unwrap_or(0)))
    });
    for (i, item) in items.iter_mut().enumerate() {
        if let Some(obj) = item.as_object_mut() {
            obj.insert("id".to_string(), json!(format!("F{:03}", i + 1)));
        }
    }

    Ok(json!({
        "project": project.to_string_lossy(),
        "coverage": {
            "method_routes": method_routes,
            "by_verdict": by_verdict,
            "uncovered": data.get("uncovered_endpoints").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
            "annotation_covered": data.get("annotation_covered_routes").cloned().unwrap_or(json!(0)),
            "not_an_endpoint": data.get("not_an_endpoint_routes").cloned().unwrap_or(json!(0)),
            "unmodelled_route_files": data.get("unmodelled_route_files").cloned().unwrap_or(json!(0)),
            "unmodelled_route_stacks": data.get("unmodelled_route_stacks").cloned().unwrap_or(Value::Null),
            "dynamic_endpoint_registrations": data.get("dynamic_endpoint_registrations").cloned().unwrap_or(json!(0)),
            "dynamic_registration_samples": data.get("dynamic_registration_samples").cloned().unwrap_or(Value::Null),
            "index_truncated_at_limit": data.get("index_truncated_at_limit").cloned().unwrap_or(Value::Bool(false)),
            "chain_count": baseline_summary.get("chains").cloned().unwrap_or(json!(0)),
            "rule_count": baseline_summary.get("rules").cloned().unwrap_or(json!(0)),
            "container_filters": baseline_summary.get("container_filters").cloned().unwrap_or(json!(0)),
            "has_path_level_policy": baseline_summary.get("has_path_level_policy").cloned().unwrap_or(Value::Bool(false)),
            "unmodelled_protection_frameworks": baseline_summary.get("unmodeled_protection_frameworks").cloned().unwrap_or(Value::Null),
            "confidence": level,
            "reasons": reasons,
        },
        "worklist": items,
        "files_indexed": loaded.files.len(),
    }))
}

/// `coverage_summary`（MCP/CLI 共用）：只给覆盖率摘要，强制作为审计流程第一步。
pub fn coverage_summary_report(project: &Path) -> Result<Value, String> {
    let bundle = audit_bundle(project)?;
    let cov = &bundle["coverage"];
    let mut blindness: Vec<&str> = Vec::new();
    if cov["method_routes"].as_u64().unwrap_or(0) == 0 {
        blindness.push("endpoint_axis_no_routes");
    }
    if cov["dynamic_endpoint_registrations"].as_u64().unwrap_or(0) > 0 {
        blindness.push("endpoint_axis_dynamic_registration");
    }
    if cov["chain_count"].as_u64().unwrap_or(0) == 0 {
        blindness.push("auth_chain_missing");
    }
    if cov["index_truncated_at_limit"].as_bool().unwrap_or(false) {
        blindness.push("index_truncated");
    }
    Ok(json!({
        "project": bundle["project"].clone(),
        "files_indexed": bundle["files_indexed"].clone(),
        "coverage": bundle["coverage"].clone(),
        "worklist_size": bundle["worklist"].as_array().map(|a| a.len()).unwrap_or(0),
        "blindness": blindness,
        "blindness_meaning": "任一非空 ⇒ 对应轴不能用于『没找到=不存在』；endpoint_axis_dynamic_registration 表示存在运行时注册的 controller，端点表不完整",
    }))
}

/// `coverage_triage`（MCP/CLI 共用）：只给排序后的待审清单（不含证据正文）。
pub fn coverage_triage_report(project: &Path, limit: usize) -> Result<Value, String> {
    let bundle = audit_bundle(project)?;
    let items = bundle["worklist"].as_array().cloned().unwrap_or_default();
    let take = if limit == 0 { items.len() } else { limit.min(items.len()) };
    Ok(json!({
        "project": bundle["project"].clone(),
        "coverage": bundle["coverage"].clone(),
        "total": items.len(),
        "returned": take,
        "items": items[..take].to_vec(),
    }))
}

fn audit_evidence_markdown(project: &Path, item: &Value) -> String {
    let method = item["method"].as_str().unwrap_or("ANY");
    let route = item["route"].as_str().unwrap_or("");
    let file = item["file"].as_str().unwrap_or("");
    let line = item["line"].as_u64().unwrap_or(0);
    let verdict = item["verdict"].as_str().unwrap_or("unknown");
    let signals = item["signals"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "))
        .unwrap_or_default();
    let mut out = String::new();
    out.push_str(&format!(
        "## {} {}  ({}, score {})\n\n",
        method,
        route,
        verdict,
        item["score"].as_u64().unwrap_or(0)
    ));
    out.push_str(&format!("- 位置: `{}:{}`\n", file, line));
    out.push_str(&format!("- 信号: {}\n", signals));
    if let Some(m) = item.get("global_match").filter(|m| m.is_object()) {
        out.push_str(&format!(
            "- 最接近的规则: `{}`（{}:{}，clause={}）\n",
            m["pattern"].as_str().unwrap_or(""),
            m["chain_file"].as_str().unwrap_or(""),
            m["chain_line"].as_u64().unwrap_or(0),
            m["clause"].as_str().unwrap_or(""),
        ));
    } else {
        out.push_str("- 最接近的规则: 无（没有任何声明式规则匹配）\n");
    }
    if let Some(c) = item.get("coverage_caveat").and_then(|v| v.as_str()) {
        out.push_str(&format!("- 覆盖告警: `{}`\n", c));
    }
    if let Some(s) = item.get("unmodelled_stack").and_then(|v| v.as_str()) {
        out.push_str(&format!("- 未建模栈: `{}`（结论不可当作完整）\n", s));
    }
    out.push_str(&format!(
        "- 反证: `ctx-audit explain-route . {} --assert {}`\n",
        route,
        match verdict {
            "permitted_by_global_config" => "permitted",
            "coverage_unknown" | "ambiguous_across_chains" | "framework_not_modeled" => "any",
            _ => "uncovered",
        }
    ));
    out.push_str(&format!(
        "- 源码: `sed -n '{},{}p' {}`\n",
        line.saturating_sub(2).max(1),
        line + 20,
        file
    ));
    let _ = project;
    out
}

/// 写审计驾驶舱产物（worklist/coverage/证据包/快照），返回写出的文件列表。
pub fn audit_write(project: &Path, out_dir: &Path, limit: usize) -> Result<Vec<String>, String> {
    let bundle = audit_bundle(project)?;
    audit_write_from_bundle(project, out_dir, limit, &bundle)
}

/// 写盘入口（复用已构建的 bundle）：CLI 一次扫描同时打印摘要与写产物，避免重复全量扫描。
pub fn audit_write_from_bundle(
    project: &Path,
    out_dir: &Path,
    limit: usize,
    bundle: &Value,
) -> Result<Vec<String>, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let evidence_dir = out_dir.join("evidence");
    std::fs::create_dir_all(&evidence_dir).map_err(|e| e.to_string())?;
    let mut written: Vec<String> = Vec::new();

    let cov = &bundle["coverage"];
    let mut cov_md = String::new();
    cov_md.push_str("# 覆盖摘要（Coverage）\n\n");
    cov_md.push_str(&format!("- 项目: `{}`\n", bundle["project"].as_str().unwrap_or("")));
    cov_md.push_str(&format!(
        "- method 级端点: **{}**\n- 索引文件: {}\n- 置信: {}\n",
        cov["method_routes"].as_u64().unwrap_or(0),
        bundle["files_indexed"].as_u64().unwrap_or(0),
        cov["confidence"].as_str().unwrap_or("unknown"),
    ));
    cov_md.push_str(&format!("\n## 覆盖分布\n\n| verdict | 数量 |\n|---|---|\n"));
    if let Some(m) = cov["by_verdict"].as_object() {
        for (k, v) in m {
            cov_md.push_str(&format!("| `{}` | {} |\n", k, v.as_u64().unwrap_or(0)));
        }
    }
    cov_md.push_str(&format!(
        "\n## 必须声明的边界\n\n- 未覆盖端点: **{}**\n- 注解覆盖: {}\n- 非端点(非 Bean): {}\n- 动态注册端点: {}\n- 未建模路由文件: {}（栈: {}）\n- 未建模保护框架: {}\n- 索引截断: {}\n",
        cov["uncovered"].as_u64().unwrap_or(0),
        cov["annotation_covered"].as_u64().unwrap_or(0),
        cov["not_an_endpoint"].as_u64().unwrap_or(0),
        cov["dynamic_endpoint_registrations"].as_u64().unwrap_or(0),
        cov["unmodelled_route_files"].as_u64().unwrap_or(0),
        cov["unmodelled_route_stacks"],
        cov["unmodelled_protection_frameworks"],
        cov["index_truncated_at_limit"].as_bool().unwrap_or(false),
    ));
    if let Some(reasons) = cov["reasons"].as_array() {
        if !reasons.is_empty() {
            let list: Vec<String> = reasons.iter().map(|r| format!("`{}`", r)).collect();
            cov_md.push_str(&format!("\n- 不确定原因: {}\n", list.join(", ")));
        }
    }
    let p = out_dir.join("coverage.md");
    std::fs::write(&p, cov_md).map_err(|e| e.to_string())?;
    written.push(p.to_string_lossy().to_string());

    let items = bundle["worklist"].as_array().cloned().unwrap_or_default();
    let take = if limit == 0 { items.len() } else { limit.min(items.len()) };
    let mut wl = String::new();
    wl.push_str("# 待审清单（Worklist）\n\n");
    wl.push_str(&format!("共 {} 条，按风险分排序（写方法/高危路径/未覆盖优先）。\n\n", items.len()));
    wl.push_str("| # | score | METHOD | 路径 | verdict | 位置 | 证据 |\n|---|---|---|---|---|---|---|\n");
    for (i, item) in items[..take].iter().enumerate() {
        let id = item["id"].as_str().unwrap_or("");
        wl.push_str(&format!(
            "| {} | {} | {} | `{}` | `{}` | {}:{} | [{}](evidence/{}.md) |\n",
            i + 1,
            item["score"].as_u64().unwrap_or(0),
            item["method"].as_str().unwrap_or("ANY"),
            item["route"].as_str().unwrap_or(""),
            item["verdict"].as_str().unwrap_or(""),
            item["file"].as_str().unwrap_or(""),
            item["line"].as_u64().unwrap_or(0),
            id,
            id,
        ));
    }
    let p = out_dir.join("worklist.md");
    std::fs::write(&p, wl).map_err(|e| e.to_string())?;
    written.push(p.to_string_lossy().to_string());

    let p = out_dir.join("worklist.json");
    std::fs::write(
        &p,
        serde_json::to_string_pretty(&json!({
            "coverage": bundle["coverage"].clone(),
            "items": items,
        }))
        .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    written.push(p.to_string_lossy().to_string());

    for item in items[..take].iter() {
        let id = item["id"].as_str().unwrap_or("F000");
        let md = audit_evidence_markdown(project, item);
        let p = evidence_dir.join(format!("{}.md", id));
        std::fs::write(&p, md).map_err(|e| e.to_string())?;
        written.push(p.to_string_lossy().to_string());
    }

    // 快照：用于下一轮 diff（与 diff-routes 的 snapshot 同口径：method + route + verdict）
    let snapshot: Vec<Value> = items
        .iter()
        .map(|i| json!({
            "method": i["method"].clone(),
            "route": i["route"].clone(),
            "verdict": i["verdict"].clone(),
            "file": i["file"].clone(),
            "line": i["line"].clone(),
        }))
        .collect();
    let p = out_dir.join("snapshot.json");
    std::fs::write(
        &p,
        serde_json::to_string_pretty(&json!({
            "generated_by": "ctx-audit audit",
            "routes": snapshot,
        }))
        .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    written.push(p.to_string_lossy().to_string());

    Ok(written)
}

/// 候选链清单（CLI/MCP 共用）：入口→危险汇的可达链。
pub fn chain_candidates_report(
    project: &Path,
    limit: usize,
    sink: Option<&str>,
    entry: Option<&str>,
    vocab_path: Option<&str>,
    include_builtin_sinks: bool,
    min_tier: Option<&str>,
) -> Result<Value, String> {
    let loaded = index::load_files(project);
    let id = index::build_id(&loaded.files);
    let skip_routes = std::env::var("CTX_AUDIT_CHAIN_SKIP_ROUTES").is_ok();
    let auth = if skip_routes {
        std::collections::BTreeMap::new()
    } else {
        chain::auth_map(project, &loaded.files, &id)
    };
    let entries = chain::collect_entries(&loaded.files, &id);
    let vocab_owned = match vocab_path {
        Some(p) => std::fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok()),
        None => chain_vocab::load_vocab(project),
    };
    let vocab = vocab_owned.as_ref();
    let (mut chains, stats) = chain_scan::candidates(
        &loaded.files,
        &entries,
        &auth,
        sink,
        entry,
        vocab,
        include_builtin_sinks,
        limit,
        Some(project),
    );
    // 证据分层过滤（confirmed > structural > heuristic）；默认返回全部但附带 funnel 计数
    let rank = |t: &str| match t {
        "confirmed" => 3,
        "structural" => 2,
        "heuristic" => 1,
        _ => 0,
    };
    if let Some(mt) = min_tier {
        if !mt.is_empty() {
            let want = rank(mt);
            chains.retain(|c| rank(c["evidence"]["tier"].as_str().unwrap_or("heuristic")) >= want);
        }
    }
    // 人工/动态复核通道（chain-confirmation/v1）：只做逐条核验并挂独立字段，
    // 不改 evidence.tier / controllability_proof / 排序 / funnel 计数。
    let confirmation_summary = chain_confirmation::annotate_chains_with_reviews(project, &mut chains);
    let funnel = json!({
        "returned": chains.len(),
        "by_tier": {
            "confirmed": chains.iter().filter(|c| c["evidence"]["tier"] == "confirmed").count(),
            "structural": chains.iter().filter(|c| c["evidence"]["tier"] == "structural").count(),
            "heuristic": chains.iter().filter(|c| c["evidence"]["tier"] == "heuristic").count(),
        },
        "killed_at": {
            "locus": stats.get("funnel_killed_locus").copied().unwrap_or(0),
            "symbol": stats.get("funnel_killed_symbol").copied().unwrap_or(0),
            "reach": stats.get("funnel_killed_reach").copied().unwrap_or(0),
            "guard": stats.get("funnel_killed_guard").copied().unwrap_or(0),
            "control": stats.get("funnel_killed_control").copied().unwrap_or(0),
            "argument": stats.get("funnel_killed_argument").copied().unwrap_or(0),
            "grammar": stats.get("funnel_killed_grammar").copied().unwrap_or(0),
        },
        "passed": {
            "locus": stats.get("funnel_passed_locus").copied().unwrap_or(0),
            "symbol": stats.get("funnel_passed_symbol").copied().unwrap_or(0),
            "reach": stats.get("funnel_passed_reach").copied().unwrap_or(0),
            "guard": stats.get("funnel_passed_guard").copied().unwrap_or(0),
            "control": stats.get("funnel_passed_control").copied().unwrap_or(0),
        },
    });
    // 入口优先视图：审计通常从"入口"出发（先看未覆盖入口，再沿链看汇），
    // 这里把候选按入口聚合，未覆盖/放行的入口排在前面。
    let auth_rank = |a: &str| match a {
        "permitted_by_global_config" | "no_global_config_found" | "no_global_match_found" => 0,
        "excluded_from_interceptor" | "unknown" | "coverage_unknown" | "ambiguous_across_chains" => 1,
        _ => 2,
    };
    let mut grouped: std::collections::BTreeMap<String, (String, String, Vec<String>)> =
        std::collections::BTreeMap::new();
    let mut no_entry = 0usize;
    for c in chains.iter() {
        let route = c["entry"]["route"].as_str().unwrap_or("");
        if route.is_empty() {
            no_entry += 1;
            continue;
        }
        let method = c["entry"]["method"].as_str().unwrap_or("ANY");
        let auth = c["entry"]["auth"].as_str().unwrap_or("unknown");
        // 部分入口的 route 字段本身已带方法（如 "GET /page"），避免出现 "GET GET /page"
        let key = if route.starts_with(method) {
            route.to_string()
        } else {
            format!("{method} {route}")
        };
        grouped
            .entry(key.clone())
            .or_insert_with(|| (auth.to_string(), key.clone(), Vec::new()))
            .2
            .push(c["chain_id"].as_str().unwrap_or("").to_string());
    }
    let mut entry_first: Vec<Value> = grouped
        .into_values()
        .map(|(auth, key, ids)| json!({
            "entry": key,
            "auth": auth,
            "chains": ids.len(),
            "chain_ids": ids,
        }))
        .collect();
    entry_first.sort_by(|a, b| {
        let ra = auth_rank(a["auth"].as_str().unwrap_or("unknown"));
        let rb = auth_rank(b["auth"].as_str().unwrap_or("unknown"));
        ra.cmp(&rb).then_with(|| {
            b["chains"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["chains"].as_u64().unwrap_or(0))
        })
    });
    Ok(json!({
        "schema": "chain-candidates/v1",
        "files_indexed": loaded.files.len(),
        "funnel": funnel,
        "entry_first": {
            "entries": entry_first,
            "no_entry_chains": no_entry,
            "note": "按入口聚合的候选视图；auth 为 permitted/no_global/unknown 的入口排在最前（优先人工看）",
        },
        "stats": stats,
        "confirmation_summary": confirmation_summary,
        "chains": chains,
    }))
}

/// 修复闸门增量：对比"漏洞版 vs 修复版"链上守卫，找出修复新增/删除的闸门。
/// 解决"修复在函数内部硬化"（两版都有同名守卫、但新增保护行）无法用存在性区分的问题。
pub fn chain_guard_delta_report(project: &Path, fixed: &Path) -> Result<Value, String> {
    // 用"从这一对 diff 学到的词汇"分别扫描两侧，保证修复引入的汇形态被纳入
    let learned = chain_vocab::learn_vocab(project, fixed).ok();
    fn guard_set(root: &Path, vocab: Option<&Value>) -> Result<(Value, std::collections::BTreeSet<String>), String> {
        let loaded = index::load_files(root);
        let id = index::build_id(&loaded.files);
        let auth = chain::auth_map(root, &loaded.files, &id);
        let entries = chain::collect_entries(&loaded.files, &id);
        let (chains, stats) = chain_scan::candidates(
            &loaded.files,
            &entries,
            &auth,
            None,
            None,
            vocab,
            true,
            0,
            Some(root),
        );
        let mut set = std::collections::BTreeSet::new();
        for c in chains.iter() {
            if let Some(guards) = c.get("guards").and_then(|v| v.as_array()) {
                for g in guards {
                    let kind = g.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    let ev = g.get("evidence").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if !ev.is_empty() {
                        set.insert(format!("{kind}|{ev}"));
                    }
                }
            }
        }
        let report = json!({
            "files_indexed": loaded.files.len(),
            "chains_raw": chains.len(),
            "chains_shown": chains.iter().filter(|c| c["tier"] == "shown").count(),
            "stats": stats,
        });
        Ok((report, set))
    }
    let (vuln_report, vuln_guards) = guard_set(project, learned.as_ref())?;
    let (fixed_report, fixed_guards) = guard_set(fixed, learned.as_ref())?;

    // 另一种修复形态：删除硬编码密钥/危险默认值，改为安全生成（如 Shiro rememberMe）
    let vuln_files = index::load_files(project);
    let fixed_files = index::load_files(fixed);
    let fixed_map: std::collections::BTreeMap<&str, &str> = fixed_files
        .files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let risk_tokens = [
        "CipherKey", "cipherKey", "SecretKey", "privateKey", "aesKey", "hardcoded",
        "password =", "DEFAULT_CIPHER", "DEFAULT_SECRET",
    ];
    let hardening_tokens = [
        "generateNewKey", "SecureRandom", "randomUUID", "KeyGenerator", "secureRandom",
        "addPermission", "allowTypeHierarchy", "NoTypePermission", "denyTypes", "allowTypes",
        "autoTypeSupport", "checkAutoType", "expectClassFlag", "addDeny", "addAccept",
        "isJndiLookupAllowed", "noFormatMsgLookup", "jndiEnabled", "JndiManager",
    ];
    let mut removed_risky: Vec<Value> = Vec::new();
    let mut added_hardening: Vec<Value> = Vec::new();
    for (path, vcontent) in vuln_files.files.iter() {
        let Some(fcontent) = fixed_map.get(path.as_str()) else { continue };
        if vcontent == *fcontent {
            continue;
        }
        // removed = 反向 added
        for (line, text) in chain_vocab::added_lines(fcontent, vcontent) {
            if risk_tokens.iter().any(|t| text.contains(t)) {
                removed_risky.push(json!({"file": path, "line": line, "evidence": text.trim().chars().take(120).collect::<String>()}));
            }
        }
        for (line, text) in chain_vocab::added_lines(vcontent, fcontent) {
            if hardening_tokens.iter().any(|t| text.contains(t)) {
                added_hardening.push(json!({"file": path, "line": line, "evidence": text.trim().chars().take(120).collect::<String>()}));
            }
        }
    }
    removed_risky.truncate(20);
    added_hardening.truncate(20);
    let new_guards: Vec<Value> = fixed_guards
        .difference(&vuln_guards)
        .map(|g| {
            let mut parts = g.splitn(2, '|');
            json!({
                "kind": parts.next().unwrap_or(""),
                "evidence": parts.next().unwrap_or(""),
                "source": "fixed_only",
            })
        })
        .collect();
    let removed_guards: Vec<Value> = vuln_guards
        .difference(&fixed_guards)
        .map(|g| {
            let mut parts = g.splitn(2, '|');
            json!({
                "kind": parts.next().unwrap_or(""),
                "evidence": parts.next().unwrap_or(""),
                "source": "vuln_only",
            })
        })
        .collect();
    Ok(json!({
        "schema": "chain-guard-delta/v1",
        "vuln": vuln_report,
        "fixed": fixed_report,
        "learned_stats": learned.as_ref().and_then(|v| v.get("stats")).cloned().unwrap_or(Value::Null),
        "new_guards": new_guards,
        "removed_guards": removed_guards,
        "removed_risky": removed_risky,
        "added_hardening": added_hardening,
        "summary": {
            "new_guard_count": new_guards.len(),
            "removed_guard_count": removed_guards.len(),
            "removed_risky_count": removed_risky.len(),
            "added_hardening_count": added_hardening.len(),
            "fix_gate_detected": !new_guards.is_empty() || !removed_risky.is_empty() || !added_hardening.is_empty(),
        }
    }))
}

/// 单条链档（按 chain_id）。
pub fn chain_dossier_report(project: &Path, chain_id: &str) -> Result<Value, String> {
    let loaded = index::load_files(project);
    let id = index::build_id(&loaded.files);
    let auth = chain::auth_map(project, &loaded.files, &id);
    let entries = chain::collect_entries(&loaded.files, &id);
    let (chains, _stats) = chain_scan::candidates(&loaded.files, &entries, &auth, None, None, chain_vocab::load_vocab(project).as_ref(), true, 0, Some(project));
    let mut chains = chains;
    let confirmation_summary = chain_confirmation::annotate_chains_with_reviews(project, &mut chains);
    let found = chains
        .into_iter()
        .find(|c| c.get("chain_id").and_then(|v| v.as_str()) == Some(chain_id))
        .ok_or_else(|| format!("chain not found: {chain_id}"))?;
    let mut out = attach_payload_verdict(project, found);
    if let Some(o) = out.as_object_mut() {
        o.insert("confirmation_summary".to_string(), confirmation_summary);
    }
    Ok(out)
}

/// 给链档附加载荷存活判定（装配层；失败时返回 unavailable，不影响链档本身）。
/// 一次性审计简报：覆盖待审队列 + 头部链档 + 载荷档位（有界输出）。
pub fn audit_brief_report(project: &Path, limit: usize) -> Result<Value, String> {
    let limit = limit.clamp(1, 20);
    let bundle = audit_bundle(project)?;
    let worklist = bundle["worklist"].as_array().cloned().unwrap_or_default();
    let take = limit.min(worklist.len());
    let items: Vec<Value> = worklist[..take].to_vec();

    let loaded = index::load_files(project);
    let id = index::build_id(&loaded.files);
    let auth = chain::auth_map(project, &loaded.files, &id);
    let entries = chain::collect_entries(&loaded.files, &id);
    let (chains, _stats) = chain_scan::candidates(
        &loaded.files,
        &entries,
        &auth,
        None,
        None,
        chain_vocab::load_vocab(project).as_ref(),
        true,
        0,
        Some(project),
    );
    let top: Vec<Value> = chains
        .iter()
        .take(limit.min(8))
        .map(|c| {
            let with_payload = attach_payload_verdict(project, c.clone());
            json!({
                "chain_id": with_payload["chain_id"].clone(),
                "entry": with_payload["entry"].clone(),
                "sink": with_payload["sink"].clone(),
                "score": with_payload["score"].clone(),
                "payload": with_payload["payload"].clone(),
            })
        })
        .collect();

    let cov = &bundle["coverage"];
    // 引擎自己知道的三条"失明"判据：预填进报告骨架，省得调用方漏写或写错。
    let mut blindness: Vec<&str> = Vec::new();
    if cov["method_routes"].as_u64().unwrap_or(0) == 0 {
        blindness.push("endpoint_axis");
    }
    if cov["chain_count"].as_u64().unwrap_or(0) == 0 {
        blindness.push("auth_chain");
    }
    if cov["index_truncated_at_limit"].as_bool().unwrap_or(false) {
        blindness.push("index_truncated");
    }

    Ok(json!({
        "schema": "audit-brief/v1",
        "project": bundle["project"].clone(),
        "coverage": cov.clone(),
        "worklist": items,
        "total_worklist": worklist.len(),
        "chains": top,
        "limits": {"worklist": limit, "chains": limit.min(8)},
        // 可直接填空的报告骨架：字段名与审计 skill 的输出契约一一对应，
        // 已由引擎确定的项（project / engine_blindness）预填好。
        // 调用方只需替换占位符、删掉没有证据的条目——契约不再靠散文描述。
        "report_skeleton": {
            "_how_to_use": "把每个尖括号占位符换成证据；没有证据的条目整条删掉，不要编。engine_blindness 已由引擎预填。",
            "round": "<round>",
            "target": bundle["project"].clone(),
            "phase": "triage|deep_review|final",
            "engine_blindness": blindness,
            "summary": {"tp_candidates": 0, "fp": 0, "hardening": 0},
            "tp_candidates": [{
                "title": "<一句话>",
                "cwe": "CWE-xxx",
                "chain": ["<入口 file:line>", "<传播 file:line>", "<sink file:line>"],
                "scenario": "<攻击者画像 + 前提 + 后果>",
                "evidence_refs": ["<file:line + 不超过 5 行摘录（注明工具）>"],
                "verified": false,
                "verify_plan": "<实机验证步骤>",
                "human_gate": true
            }],
            "fp_families": [{
                "family": "<家族>",
                "count": 0,
                "reason": "<为什么是 FP>",
                "examples": ["<file:line>"]
            }],
            "hardening": [{"title": "<加固建议>", "evidence": "<file:line>"}],
            "deep_review_suggestions": ["<下一轮该看什么>"],
            "human_gate": false
        },
        "uncertainty": {"level": "medium", "reasons": ["name_level_graph", "heuristic_guards"]},
    }))
}

/// 按 sink kind 推断载荷类型。
pub(crate) fn archetype_for_sink(kind: &str) -> &'static str {
    match kind {
        "deserialize" => "deser",
        "exec" | "exec_command" => "command",
        "ssrf_http" | "ssrf" => "ssrf",
        "jndi" | "lookup" => "jndi",
        "template_eval" | "expression_eval" => "template",
        "file_write" | "file_read" | "file" => "path",
        "sql_execute" | "sql" => "sql",
        "xss_output" | "html_write" => "xss",
        "module_access" => "deser",
        "xml_parse" => "xxe",
        "redirect" => "redirect",
        "header_injection" => "header",
        "xss" => "xss",
        _ => "generic",
    }
}

fn cap_array(v: &mut Value, max: usize) {
    if let Some(arr) = v.as_array_mut() {
        if arr.len() > max {
            let extra = arr.len() - max;
            arr.truncate(max);
            arr.push(json!({"truncated": extra}));
        }
    }
}

/// SOP 级链路追踪：一次调用返回链档、载荷档位、SSA 参数流、最小切片与下一步动作。
pub fn trace_vulnerability_chain_report(
    project: &Path,
    chain_id: Option<&str>,
    entry_file: Option<&str>,
    entry_line: Option<u32>,
    sink_file: Option<&str>,
    sink_line: Option<u32>,
    archetype: Option<&str>,
) -> Result<Value, String> {
    let mut chain_obj: Option<Value> = None;
    let (ef, el, sf, sl, sink_kind, cid) = match (entry_file, entry_line, sink_file, sink_line) {
        (Some(ef), Some(el), Some(sf), Some(sl)) => (
            ef.to_string(),
            el,
            sf.to_string(),
            sl,
            String::new(),
            chain_id.map(|s| s.to_string()),
        ),
        _ => {
            let cid = chain_id.ok_or_else(|| {
                "需要 chain_id，或同时提供 entry_file/entry_line/sink_file/sink_line".to_string()
            })?;
            let loaded = index::load_files(project);
            let id = index::build_id(&loaded.files);
            let auth = chain::auth_map(project, &loaded.files, &id);
            let entries = chain::collect_entries(&loaded.files, &id);
            let (chains, _stats) = chain_scan::candidates(
                &loaded.files,
                &entries,
                &auth,
                None,
                None,
                chain_vocab::load_vocab(project).as_ref(),
                true,
                0,
                Some(project),
            );
            let found = chains
                .iter()
                .find(|c| c.get("chain_id").and_then(|v| v.as_str()) == Some(cid))
                .cloned()
                .ok_or_else(|| format!("未找到链 {cid}（当前候选 {} 条）", chains.len()))?;
            let entry = found.get("entry").cloned().unwrap_or(Value::Null);
            let sink = found.get("sink").cloned().unwrap_or(Value::Null);
            let ef = entry.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let el = entry
                .get("handler_line")
                .or_else(|| entry.get("line"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let sf = sink.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let sl = sink.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let sk = sink.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
            chain_obj = Some(found);
            (ef, el, sf, sl, sk, Some(cid.to_string()))
        }
    };
    if ef.is_empty() || sf.is_empty() || el == 0 || sl == 0 {
        return Err("入口/汇坐标不完整，无法追踪".to_string());
    }
    let arch = archetype
        .map(|s| s.to_string())
        .unwrap_or_else(|| archetype_for_sink(&sink_kind).to_string());

    let template_bridge = chain_obj.as_ref().map(|c| c["evidence"]["template_chain"].as_bool() == Some(true)).unwrap_or(false);
    // 模板桥接链的渲染关系是启发式；模板侧数据流只到启发式静态证据，载荷/可控性仍未证明；SSA/ant 的“找不到路径”不能报告为不可达。
    let payload = if template_bridge {
        json!({"tier": "unavailable", "reason": "template_render_link_is_heuristic_and_template_payload_not_proven"})
    } else {
        ant::payload_viability_report(project, &ef, el, &sf, sl, &arch)
            .unwrap_or_else(|e| json!({"tier": "error", "error": e }))
    };
    let mut ssa = ssa::param_flow_report(project, &ef, el).unwrap_or_else(|_| json!({}));
    for key in ["calls", "assignments", "params"] {
        if let Some(v) = ssa.get_mut(key) {
            cap_array(v, 12);
        }
    }
    let slice = probe::slice_between_report(project, &ef, el, &sf, sl, 2)
        .unwrap_or_else(|e| json!({"reachable": false, "error": e}));
    // A4：过程间函数摘要（入口 + 载荷步骤所在函数，一次构图批量计算）
    let mut targets: Vec<(String, u32)> = vec![(ef.clone(), el)];
    if let Some(ps) = payload.get("steps").and_then(|v| v.as_array()) {
        for st in ps.iter().take(6) {
            if let (Some(f), Some(l)) = (
                st.get("file").and_then(|v| v.as_str()),
                st.get("def_line").and_then(|v| v.as_u64()),
            ) {
                targets.push((f.to_string(), l as u32));
            }
        }
    }
    let summaries = ssa::summaries_for(project, &targets, 5);
    let mut steps = chain_obj
        .as_ref()
        .and_then(|c| c.get("steps").cloned())
        .unwrap_or_else(|| payload.get("steps").cloned().unwrap_or(json!([])));
    cap_array(&mut steps, 8);
    let tier = payload.get("tier").and_then(|v| v.as_str()).unwrap_or("unknown");
    let mut next_actions: Vec<Value> = Vec::new();
    if matches!(tier, "payload_may_survive" | "guard_ineffective_token" | "taint_lost") {
        if ef.ends_with(".py") {
            next_actions.push(json!({
                "kind": "dynamic_verify",
                "tool": "verify_payload",
                "hint": format!("--file {ef} --payload <PAYLOAD> --archetype {arch}（需 CTX_AUDIT_VERIFY_DIR）"),
            }));
        } else {
            next_actions.push(json!({
                "kind": "harness",
                "tool": "harness_skeleton",
                "hint": "生成 route/params/guards/curl(MARKER)/MockMvc 骨架后人工验证",
            }));
        }
    }
    if let Some(id) = cid.as_deref() {
        next_actions.push(json!({"kind": "falsify", "tool": "assert_chain_step", "hint": format!("chain_id {id}")}));
    }
    let mut slice_small = slice;
    if let Some(slices) = slice_small.get_mut("slices") {
        cap_array(slices, 3);
    }
    Ok(json!({
        "schema": "trace-vuln-chain/v1",
        "chain": {
            "chain_id": cid,
            "entry": {"file": ef, "line": el},
            "sink": {"file": sf, "line": sl, "kind": sink_kind},
            "steps": steps,
        },
        "verdict": {
            "reachable": if template_bridge { Value::Null } else { payload.get("reachable").cloned().unwrap_or(json!(false)) },
            "payload_tier": tier,
            "viability": payload.get("viability").cloned().unwrap_or(Value::Null),
            "killed_at": payload.get("killed_at").cloned().unwrap_or(Value::Null),
            "taint_lost_at": payload.get("taint_lost_at").cloned().unwrap_or(Value::Null),
            "context": payload.get("context").cloned().unwrap_or(json!([])),
        },
        "ssa": ssa,
        "summaries": summaries,
        "slice": slice_small,
        "next_actions": next_actions,
        "limits": {"steps": 8, "slices": 3, "ssa_arrays": 12},
        "uncertainty": {
            "level": "medium",
            "reasons": ["name_level_graph", "heuristic_guards", "static_only"],
        },
    }))
}

fn attach_payload_verdict(project: &Path, mut chain: Value) -> Value {
    let entry = chain.get("entry").cloned().unwrap_or(Value::Null);
    let sink = chain.get("sink").cloned().unwrap_or(Value::Null);
    let entry_file = entry.get("file").and_then(|v| v.as_str()).unwrap_or("");
    let entry_line = entry
        .get("handler_line")
        .or_else(|| entry.get("line"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let sink_file = sink.get("file").and_then(|v| v.as_str()).unwrap_or("");
    let sink_line = sink.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let sink_kind = sink.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let archetype = match sink_kind {
        "deserialize" => "deser",
        "exec" => "command",
        "ssrf_http" => "ssrf",
        "jndi" => "jndi",
        "template_eval" | "expression_eval" => "template",
        "file_write" | "file_read" => "path",
        "sql_execute" => "sql",
        "xml_parse" => "xxe",
        "redirect" => "redirect",
        "header_injection" => "header",
        "xss" => "xss",
        other => other,
    };
    let payload = if chain["evidence"]["template_chain"].as_bool() == Some(true) {
        // 模板桥接链的渲染归属只是启发式，模板数据流只是启发式静态证据，接收者可控性/载荷存活未建模；
        // 不能把 SSA 调用图里的"找不到路径"当作不可利用（那样会误报 unreachable）。
        json!({"tier": "unavailable", "reason": "template_render_link_is_heuristic_and_template_payload_not_proven"})
    } else if entry_file.is_empty() || sink_file.is_empty() || entry_line == 0 || sink_line == 0 {
        json!({"tier": "unavailable", "reason": "entry_or_sink_coordinates_missing"})
    } else {
        match ant::payload_viability_report(project, entry_file, entry_line, sink_file, sink_line, archetype) {
            Ok(v) => json!({
                "tier": v["tier"],
                "viability": v["viability"],
                "killed_at": v["killed_at"],
                "taint_lost_at": v["taint_lost_at"],
                "method": v["method"],
                "uncertainty": v["uncertainty"],
            }),
            Err(e) => json!({"tier": "unavailable", "reason": e}),
        }
    };
    if let Some(obj) = chain.as_object_mut() {
        obj.insert("payload".to_string(), payload);
    }
    chain
}

/// 链步骤证伪：检查第 `step`（1-based）步仍能在源码里找到对应符号。
pub fn chain_assert_step_report(
    project: &Path,
    chain_id: &str,
    step: usize,
    expect: &str,
) -> Result<Value, String> {
    let dossier = chain_dossier_report(project, chain_id)?;
    let steps = dossier
        .get("steps")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let idx = step.saturating_sub(1);
    let (pass, detail) = if idx >= steps.len() {
        (false, json!({"reason": "step_out_of_range", "steps": steps.len()}))
    } else {
        let st = &steps[idx];
        let file = st.get("file").and_then(|v| v.as_str()).unwrap_or("");
        let line = st.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
        let symbol = st.get("symbol").and_then(|v| v.as_str()).unwrap_or("");
        let path = project.join(file);
        let content = std::fs::read_to_string(&path).unwrap_or_default();
        let text = content
            .lines()
            .nth(line.saturating_sub(1) as usize)
            .unwrap_or("")
            .to_string();
        let present = !symbol.is_empty() && text.contains(symbol);
        let want_present = expect != "line_absent";
        (
            present == want_present,
            json!({"file": file, "line": line, "symbol": symbol, "line_text": text.chars().take(160).collect::<String>(), "expect": expect, "present": present}),
        )
    };
    Ok(json!({
        "chain_id": chain_id,
        "step": step,
        "pass": pass,
        "detail": detail,
    }))
}

/// 链档 Markdown（CLI `chain --format md`）。
pub fn chain_dossier_markdown(project: &Path, chain_id: &str) -> Result<String, String> {
    let d = chain_dossier_report(project, chain_id)?;
    Ok(chain::dossier_markdown(&d))
}

/// LLM 默认工具面（28 个）：审计协议所需的最小集合。
///
/// 依据 R257：一个意图一个工具；未在名单内的高阶工具走 `--legacy-tools` / `CTX_AUDIT_LEGACY_TOOLS=1`。
pub const CODE_INTEL_TOOL_SURFACE: [&str; 28] = [
    "coverage_summary",
    "coverage_triage",
    "get_project_routes",
    "explain_route",
    "assert_verdict",
    "slice_backward",
    "get_sanitizer_guards",
    "get_framework_context",
    "candidate_chains",
    "chain_dossier",
    "assert_chain_step",
    "report_finding",
    "pr_drift_gate",
    "can_reach",
    "slice_between",
    "harness_skeleton",
    "trace_params",
    "payload_viability",
    "verify_payload",
    "audit_brief",
    "trace_vulnerability_chain",
    "audit_workflow",
    "autopilot",
    "poc_package",
    "scan_code",
    // 证据面补齐：模板/前端 sink、越权/IDOR 候选、版本差异信号（复用 ui_sinks/authz/drift 实现）
    "template_sinks",
    "authz_candidates",
    "drift_signals",
];

/// 会改变外部状态的工具（写操作）。MCP 侧据此做只读/读写分级：
/// 只读模式（默认）不注册这些工具，避免 Agent 在无人值守时写文件或落库。
pub const CODE_INTEL_WRITE_TOOLS: [&str; 2] = ["report_finding", "finish_analysis"];

/// 判断某工具是否属于写操作。
pub fn is_write_tool(name: &str) -> bool {
    CODE_INTEL_WRITE_TOOLS.contains(&name)
}

/// 默认面之外的细粒度高阶工具（legacy 模式下注册，避免上下文被工具定义占满）。
pub const CODE_INTEL_LEGACY_SURFACE: [&str; 7] = [
    "get_project_index",
    "get_symbol_definition",
    "get_symbol_references",
    "get_call_hierarchy",
    "get_dataflow_path",
    "get_incremental_status",
    "get_security_baseline",
];

#[cfg(test)]
mod tests;
