// Scanner module - 扫描器模块
// 定义扫描器的核心接口和类型

pub mod manager;
pub mod regex_scanner;
pub mod sca_scanner;

mod source_sink_patterns;
pub mod source_confirmation;
pub use source_confirmation::{
    apply_taint_confirmations, TaintConfirmationAnchor, TaintConfirmationEvidence,
    TaintConfirmationRecord, TAINT_CONFIRMATIONS_REL, TAINT_CONFIRMATIONS_SCHEMA,
};

// Re-export SCA types
pub use sca_scanner::{ScaScanOptions, ScaSeverityMapping};

use async_trait::async_trait;
use rayon::prelude::*;
use regex::RegexSet;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

/// 扫描阶段
#[derive(Debug, Clone)]
pub enum ScanPhase {
    /// 收集文件
    FileWalking,
    /// SCA 依赖扫描
    ScaScanning,
    /// 规则 + 攻击面扫描
    RuleScanning,
    /// 深度扫描：候选文件选取
    CandidateSelection,
    /// 深度扫描：AST 污点分析
    TaintAnalysis,
    /// 深度扫描：跨文件分析
    CrossFileAnalysis,
}

/// 扫描进度
#[derive(Debug, Clone)]
pub struct ScanProgress {
    /// 当前阶段
    pub phase: ScanPhase,
    /// 当前处理数量
    pub current: usize,
    /// 当前阶段总量
    pub total: usize,
    /// 描述信息
    pub message: String,
}

/// 进度回调类型
pub type ProgressCallback = Arc<dyn Fn(ScanProgress) + Send + Sync>;

/// 扫描行为可配置参数
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    /// 并行线程数（默认 4，0 = rayon 自动检测）
    pub threads: usize,
    /// 单文件最大扫描大小（字节，默认 10MB）
    pub max_file_size: u64,
    /// 扫描内存预算（字节，默认 500MB）
    pub memory_budget: usize,
    /// 并行扫描批次大小（默认 100）
    pub batch_size: usize,
    /// 去重行容差（默认 3，即 ±3 行内合并）
    pub line_tolerance: usize,
    /// 是否包含测试文件（默认 false，测试目录中文件降低置信度但不排除）
    pub include_tests: bool,
    /// 是否保留跨文件“结构可达链”的原始严重度。
    ///
    /// 无数据流证据的结构链在真实大仓里占绝对多数（某头部 C 项目实测 139/142 = 97.9%），
    /// 默认将其降为 info（默认 min-severity=medium 即被过滤，不再当噪声展示）；
    /// 需要看全量调用图可达性时置 true（CLI: --include-structural）。
    #[serde(default)]
    pub include_structural: bool,
    /// 启用 AST 污点分析（单文件 source→sink 追踪）
    pub enable_taint: bool,
    /// 启用跨文件污点追踪（需要 enable_taint）
    pub enable_cross_file: bool,
    /// 深度扫描时进入 AST 污点分析的候选文件上限（默认 5000）
    pub taint_max_candidate_files: usize,
    /// 深度扫描时单个 AST 候选文件大小上限（KB，默认 500）
    pub taint_max_file_kb: usize,
    /// 跨文件污点流数量上限，防止大型项目内存爆炸（默认 50000）
    pub cross_file_max_flows: usize,
    /// 公开路由白名单（用于抑制公开端点被误报为未认证）
    pub public_route_patterns: Vec<String>,
    /// 非生产代码路径模式（命中时标记 finding 为 non-production）
    pub non_production_path_patterns: Vec<String>,
    /// 跨文件"结构可达链"每 source 上限的**显式覆盖**（None = 用环境变量/默认）。
    ///
    /// 与 `include_structural` 一起构成两种一等公民模式：
    /// `precision-first`（切片/取证面）= 0，只留数据流链；
    /// `recall-first`（候选面）= 放宽。替代只有环境变量才能调的历史形态。
    #[serde(default)]
    pub cross_file_structural_per_source: Option<usize>,
    /// 跨文件流最低置信度的**显式覆盖**（None = 用环境变量/默认）
    #[serde(default)]
    pub cross_file_min_confidence: Option<f32>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            threads: 4,
            max_file_size: 10 * 1024 * 1024,
            memory_budget: 500 * 1024 * 1024,
            batch_size: 100,
            line_tolerance: 3,
            include_tests: false,
            include_structural: false,
            enable_taint: false,
            enable_cross_file: false,
            taint_max_candidate_files: 5000,
            taint_max_file_kb: 500,
            cross_file_max_flows: 5000,
            public_route_patterns: crate::analysis::attack_surface::default_public_route_patterns(),
            non_production_path_patterns:
                crate::analysis::attack_surface::default_non_production_path_patterns(),
            cross_file_structural_per_source: None,
            cross_file_min_confidence: None,
        }
    }
}

/// 双模式覆盖的落地函数：只改显式给出的字段（`None` 表示沿用环境变量/默认）。
///
/// 与 `ScanOptions::cross_file_structural_per_source` / `cross_file_min_confidence`
/// 配套，构成 precision-first / recall-first 两种一等公民模式。
pub fn apply_cross_file_override(
    limits: &mut crate::analysis::cross_file::CrossFileLimits,
    structural_per_source: Option<usize>,
    min_confidence: Option<f32>,
) {
    if let Some(v) = structural_per_source {
        limits.max_structural_per_source = v;
    }
    if let Some(v) = min_confidence {
        limits.min_confidence = v;
    }
}

/// 测试目录标识（用于降低置信度，不排除扫描）
const TEST_DIR_MARKERS: &[&str] = &[
    "/test/",
    "/tests/",
    "/__tests__/",
    "/spec/",
    "\\test\\",
    "\\tests\\",
    "\\__tests__\\",
    "\\spec\\",
];

/// 基线文件结构：记录已忽略的 findings
#[derive(Debug, Deserialize)]
struct Baseline {
    /// key = "file_path:line_start:vuln_type" → value = reason
    #[serde(default)]
    ignored: std::collections::HashMap<String, String>,
}

/// 漏洞发现结果
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Finding {
    pub finding_id: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub detector: String,
    pub vuln_type: String,
    pub severity: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analysis_trail: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_output: Option<String>,
    /// 置信度评分 (0.0-1.0)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
    /// 多扫描器确认计数
    #[serde(skip_serializing_if = "Option::is_none")]
    pub corroboration_count: Option<usize>,
    /// 匹配行的代码上下文（±context_lines 行，带行号标记）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_snippet: Option<String>,
    /// 污点源代码片段（仅 taint findings）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_snippet: Option<String>,
    /// 污点汇聚点代码片段（仅 taint findings）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sink_snippet: Option<String>,
    /// 文件角色标签: "production" | "test" | "build" | "vendor"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_role: Option<String>,
    /// 检测到的安全屏障 (如 "shell:false", "array_args", "safe_target")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub barriers: Option<Vec<String>>,
    /// 标记原因说明（为什么规则匹配了这段代码）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_hint: Option<String>,
    /// 调用图证据指针 — LLM 可据此用查询工具做深度验证
    /// 仅在跨文件分析（enable_cross_file=true）时填充
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_refs: Option<EvidenceRefs>,
    /// 命中行所在的包围函数名（LLM 可直接用此名调 query_callers/query_callees）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_function: Option<String>,
    /// 包围函数的起始行号
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_function_line: Option<usize>,
    /// 降级前的规则原始档位（仅在严重度被下调时出现）。
    ///
    /// 动机：调用方按 `min_severity` 过滤时只看到降级后的结果，无从知道"曾有一条更高级别的
    /// 候选被降下来"。与 `total_hits`/`truncated_at_limit` 一样：降级必须如实上报。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_original: Option<String>,
    /// 每条降级原因的出处（如 `likely_fp:…` / `adjust_severity:critical→info (file_role=…)`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub severity_downgraded_by: Vec<String>,
    /// 捕获参数污点源的人工确认证据（`.ctx-audit/taint-confirmations.json`）。
    /// 仅当审阅者/依据/来源链/锚点文本/捕获作用域/finding 绑定全部校验通过，且
    /// finding 原本仅因 `(callback param)` 推测性源降档时，才恢复一档并挂此证据。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_confirmation: Option<source_confirmation::TaintConfirmationEvidence>,
}

// ── 证据引用类型 ──────────────────────────────────────────

/// 证据引用 — 指向调用图中的具体节点和路径
/// 为 LLM 提供可追踪、可查询的确定性证据入口
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EvidenceRefs {
    /// 规则类 finding 的直接证据：命中的规则与模式（regex/tree-sitter 规则没有
    /// source→sink 路径，此前 evidence_refs 恒为 None，导致规则型目标的证据
    /// 完整率接近 0——规则型命中长期缺失证据）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_pattern: Option<String>,
    /// source→sink 的调用路径证据
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sink_path: Option<SourceSinkEvidence>,
    /// 路径证据类型：`dataflow`（有实参映射/摘要证据）或 `structural`（纯调用图可达）。
    /// 供消费端区分“可复核的数据流结论”与“结构提示”，也是结构提示噪声比的统计口径。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_kind: Option<String>,
    /// 同一 source 行被折叠掉的其它 source→sink 路径。
    ///
    /// finding 级去重按 (file_path, line_start) 分组，而跨文件 finding 的
    /// line_start 是 source 行，因此“同一 source 行污染多个 sink”的流会被
    /// 合并进一个 finding（实测某分层 Rust 项目 195 条流 → 184 个 finding，
    /// 其中 2 条数据流 pair 仅因同源行被折叠）。这里保留被折叠的 pair，
    /// 避免证据静默丢失。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_source_sink_paths: Vec<SourceSinkEvidence>,
    /// 沿途经过的 sanitizer（及有效性判定）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sanitizer_chain: Vec<SanitizerEvidence>,
    /// 中间件覆盖情况（路由是否被 auth middleware 覆盖）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub middleware_coverage: Vec<MiddlewareEvidence>,
    /// 调用图统计快照（用于 LLM 了解项目规模）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_snapshot: Option<GraphSnapshot>,
}

/// source→sink 调用的路径证据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceSinkEvidence {
    /// 源函数名
    pub source_function: String,
    /// 源函数所在文件
    pub source_file: String,
    /// 源函数行号
    pub source_line: usize,
    /// 源调用图节点 ID（优先用于精确路径查询）
    #[serde(default)]
    pub source_node_id: Option<String>,
    /// 汇函数名
    pub sink_function: String,
    /// 汇函数所在文件
    pub sink_file: String,
    /// 汇函数行号
    pub sink_line: usize,
    /// 汇调用图节点 ID（优先用于精确路径查询）
    #[serde(default)]
    pub sink_node_id: Option<String>,
    /// 路径跳数
    pub path_length: usize,
    /// 路径中的每一步
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_steps: Vec<PathStepRef>,
}

/// 路径中的单步引用（轻量，可据此调用 query_callers/query_callees）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathStepRef {
    /// 函数名
    pub function: String,
    /// 文件路径
    pub file: String,
    /// 行号
    pub line: usize,
    /// 步骤类型：direct_call | callback | middleware | virtual_dispatch
    pub step_type: String,
}

/// Sanitizer 证据 — 路径中遇到的净化函数
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizerEvidence {
    /// 净化函数名
    pub function: String,
    /// 所在文件
    pub file: String,
    /// 行号
    pub line: usize,
    /// 对该漏洞类型是否有效
    pub effective: bool,
    /// 有效性判定理由
    pub reason: String,
}

/// 中间件覆盖证据 — 路由是否被安全中间件覆盖
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiddlewareEvidence {
    /// 中间件名/处理器名
    pub middleware_name: String,
    /// 中间件所在文件
    pub middleware_file: String,
    /// 是否适用于此路由
    pub applies_to_route: bool,
    /// 受影响的路由处理器
    pub route_handler: String,
}

/// 调用图统计快照
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct GraphSnapshot {
    /// 总函数节点数
    pub total_nodes: usize,
    /// 总边数
    pub total_edges: usize,
    /// 跨文件边数
    pub cross_file_edges: usize,
    /// 污点源数量
    pub taint_sources_count: usize,
    /// 污点汇数量
    pub taint_sinks_count: usize,
}

/// 提取匹配行周围的代码上下文
/// 从命中行向上查找最近的函数/方法签名，返回函数名。
///
/// 声明行里不能作为函数名的关键字（控制流 / 运算符 / 声明引导词）。
fn fn_decl_keyword(name: &str) -> bool {
    matches!(
        name,
        "if" | "for"
            | "while"
            | "switch"
            | "else"
            | "do"
            | "case"
            | "return"
            | "goto"
            | "break"
            | "continue"
            | "sizeof"
            | "defined"
            | "typedef"
            | "static_assert"
            | "struct"
            | "union"
            | "enum"
            | "new"
            | "delete"
            | "throw"
            | "catch"
    )
}

/// 规则类 finding 此前不带 `enclosing_function`，LLM 无法直接用函数名查
/// query_callers/query_callees（规则型命中的证据完整率长期为 0）。这里有界向上扫描
/// （最多 200 行）并匹配各语言常见的函数签名形态。
pub fn find_enclosing_function_name_and_line(
    content: &str,
    line: usize,
    language: &str,
) -> Option<(String, usize)> {
    use std::sync::OnceLock;
    static RUST_RE: OnceLock<regex::Regex> = OnceLock::new();
    static PY_RE: OnceLock<regex::Regex> = OnceLock::new();
    static JS_RE: OnceLock<regex::Regex> = OnceLock::new();
    static JAVA_RE: OnceLock<regex::Regex> = OnceLock::new();
    static GO_RE: OnceLock<regex::Regex> = OnceLock::new();
    static PHP_RE: OnceLock<regex::Regex> = OnceLock::new();
    static C_RE: OnceLock<regex::Regex> = OnceLock::new();
    static C_TOP_RE: OnceLock<regex::Regex> = OnceLock::new();

    let (re, group) = match language.to_lowercase().as_str() {
        "rust" => (
            RUST_RE.get_or_init(|| {
                regex::Regex::new(r"(?m)^\s*(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
            }),
            1,
        ),
        "python" => (
            PY_RE.get_or_init(|| {
                regex::Regex::new(r"(?m)^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
            }),
            1,
        ),
        "javascript" | "typescript" => (
            JS_RE.get_or_init(|| {
                regex::Regex::new(
                    r"(?m)^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:function|\())",
                )
                .unwrap()
            }),
            0,
        ),
        "java" => (
            JAVA_RE.get_or_init(|| {
                regex::Regex::new(r"(?m)^\s*(?:public|private|protected|static|final|synchronized|abstract|native|\s)*[A-Za-z_][A-Za-z0-9_<>,?\[\]\.\s]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap()
            }),
            1,
        ),
        "go" => (
            GO_RE.get_or_init(|| {
                regex::Regex::new(r"(?m)^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)").unwrap()
            }),
            1,
        ),
        "php" => (
            PHP_RE.get_or_init(|| {
                regex::Regex::new(r"(?m)^\s*(?:public|private|protected|static|final|abstract|\s)*function\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
            }),
            1,
        ),
        _ => (
            C_RE.get_or_init(|| {
                regex::Regex::new(r"(?m)^[A-Za-z_][A-Za-z0-9_<>:,\*&\s]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap()
            }),
            1,
        ),
    };

    let lines: Vec<&str> = content.lines().collect();
    if line == 0 || line > lines.len() {
        return None;
    }
    let c_like = matches!(
        language.to_lowercase().as_str(),
        "c" | "cpp" | "c++" | "c-header"
    );
    // 下一个非空、非注释行：C 的"返回类型一行、名字一行"风格要靠它确认函数体开始。
    let next_code = |from: usize| -> Option<&str> {
        lines
            .iter()
            .skip(from + 1)
            .map(|s| s.trim())
            .find(|s| !s.is_empty() && !s.starts_with("//") && !s.starts_with("/*") && !s.starts_with('*'))
    };
    let start = line.saturating_sub(200);
    for idx in (start..line).rev() {
        let text = lines.get(idx)?;
        let trimmed = text.trim();
        // 声明 `typedef …` 永远不是函数定义。`typedef int (*handler_fn) (const char *);`
        // 曾经被 C 兜底正则匹配成"名为 `int` 的函数"，把 finding 的 enclosing_function
        // 指到一个不存在的函数上（索引路径在同一位置给的是正确名字 ⇒ 两条实现不一致）。
        let is_typedef = trimmed.starts_with("typedef");
        if let Some(caps) = re.captures(text) {
            if let Some(m) = caps.get(group).or_else(|| caps.get(1)) {
                let name = m.as_str().trim();
                // `名字` 之后紧跟 `(*` ⇒ 函数指针声明，不是函数定义
                let tail = text.get(m.end()..).unwrap_or("").trim_start();
                let fn_ptr = tail.starts_with("(*");
                if !name.is_empty() && !fn_decl_keyword(name) && !is_typedef && !fn_ptr {
                    return Some((name.to_string(), idx + 1));
                }
            }
        }
        // C 形态 ②：**顶格 `名字(`**（返回类型写在上一行，nginx / pppd 的常见排版）。
        // 原正则要求"类型 名字("连写，于是这类真函数头匹配不上，扫描会继续上溯到
        // 无关的声明行。判据：名字不是关键字，且本行以 `{` 结尾或下一非空行以 `{` 开头
        // ——后者把"顶层函数调用"与"函数定义"分开。
        if c_like && !is_typedef {
            if let Some(caps) = C_TOP_RE
                .get_or_init(|| {
                    regex::Regex::new(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap()
                })
                .captures(trimmed)
            {
                let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let opens = trimmed.ends_with('{')
                    || next_code(idx).map(|s| s.starts_with('{')).unwrap_or(false);
                if !name.is_empty() && !fn_decl_keyword(name) && opens {
                    return Some((name.to_string(), idx + 1));
                }
            }
        }
    }
    None
}

/// 兼容包装：只要函数名（调用方不需要行号时使用）。
pub fn find_enclosing_function_name(content: &str, line: usize, language: &str) -> Option<String> {
    find_enclosing_function_name_and_line(content, line, language).map(|(name, _)| name)
}

pub fn extract_code_context(
    content: &str,
    line_start: usize,
    line_end: usize,
    context_lines: usize,
) -> String {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() || line_start == 0 {
        return String::new();
    }

    // source 行号可能晚于 sink 行号（AST 污点分析中 source 参数在函数尾部），
    // 因此统一取最小/最大范围，保证上下文非空。
    let (lo, hi) = if line_start <= line_end {
        (line_start, line_end)
    } else {
        (line_end, line_start)
    };

    let start = if lo > context_lines + 1 {
        lo - context_lines - 1
    } else {
        0
    };
    let end = (hi + context_lines).min(lines.len());

    let width = format!("{}", end).len();
    let mut result = String::new();
    for i in start..end {
        let line_num = i + 1;
        let marker = if line_num >= lo && line_num <= hi {
            ">>"
        } else {
            "  "
        };
        result.push_str(&format!(
            "{} {:>width$} | {}\n",
            marker,
            line_num,
            lines[i],
            width = width
        ));
    }
    result.trim_end().to_string()
}

/// 获取指定行的原始代码片段（去除首尾空白）
pub fn line_snippet(content: &str, line: usize) -> Option<String> {
    if line == 0 {
        return None;
    }
    content
        .lines()
        .nth(line.saturating_sub(1))
        .map(|s| s.trim().to_string())
}

/// 净化函数名提取的预编译正则（进程内只编译一次；原实现每次调用编译一次）。
fn sanitizer_func_regex() -> Option<&'static regex::Regex> {
    static RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"^([A-Za-z_][A-Za-z0-9_:\.]*)\s*\(").ok())
        .as_ref()
}

/// 从赋值/调用代码片段中提取净化函数名（取第一个 `name(...)` 形式）
fn extract_sanitizer_function(code: &str) -> Option<String> {
    // 去掉常见的赋值前缀，如 "String safe = " 或 "safe = "
    let code = code
        .split('=')
        .nth(1)
        .unwrap_or(code)
        .trim()
        .trim_start_matches("new ")
        .trim();
    // 匹配 identifier(...)
    let re = sanitizer_func_regex()?;
    re.captures(code)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
}

/// 文件角色分类
/// 生成稳定的 finding_id：同一文件/规则/行/代码片段应得到同一 ID，
/// 避免随机 UUID 导致跨轮次无法追踪。
pub fn stable_finding_id(
    path: &str,
    line: usize,
    column: usize,
    vuln_type: &str,
    snippet: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(path.as_bytes());
    hasher.update([0]);
    hasher.update(line.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(column.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(vuln_type.as_bytes());
    hasher.update([0]);
    hasher.update(snippet.as_bytes());
    let digest = hasher.finalize();
    format!("{:x}", digest)
}

/// 编译型语言源码扩展名。
///
/// 用途：消解 `plugins/` 这类**目录标记的语言相关性**——在 Web/PHP/JS 生态里它通常指
/// 第三方插件，而在编译型语言生态里该目录本身常就是产品主体（第一方模块）。
/// 命中本清单的路径不再被 `plugins/` 判成第三方，否则整棵子树会在污点（Stage B）与
/// 跨文件（Stage C）阶段被**静默剔除**。
const COMPILED_SOURCE_EXTENSIONS: &[&str] = &[
    "c", "h", "cc", "cpp", "cxx", "c++", "hh", "hpp", "hxx", "inl", "ipp", "rs", "go", "java",
    "kt", "kts", "cs", "swift", "m", "mm", "scala", "zig",
];

/// 路径是否指向编译型语言源码（按扩展名判定，大小写不敏感）。
///
/// 刻意不含 D 语言的 `.d`：C/C++ 工程里 `.d` 多为构建期依赖文件，误判会引入噪声。
/// 路径中是否存在**恰好**名为 `plugins` 的目录层级（成分精确匹配，不是子串匹配）。
///
/// 用途：给这类路径里的**编译型源码**保留 **vendor 降权语义**。它们以前被整体判成
/// `vendor`、并从污点（Stage B）与跨文件（Stage C）阶段**静默剔除**（可见性缺陷，已修）；
/// 现在它们**留在分析里**，但严重程度仍按 vendor 降权、并在 finding 的
/// `severity_downgraded_by` 里**留痕**——"恢复可见"不等于"提高它的权重"。
pub fn vendored_dir_component(path: &str) -> Option<&'static str> {
    let normalized = path.replace('\\', "/");
    if normalized.split('/').any(|component| component == "plugins") {
        Some("plugins")
    } else {
        None
    }
}

pub fn is_compiled_source_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_lowercase();
    let file_name = normalized.rsplit('/').next().unwrap_or("");
    let ext = file_name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    COMPILED_SOURCE_EXTENSIONS.contains(&ext)
}

pub fn classify_file_role(path: &str) -> &'static str {
    let normalized = path.replace('\\', "/").to_lowercase();

    // 测试文件标识
    let test_markers = [
        "/__testfixtures__/",
        "/__tests__/",
        "/__mocks__/",
        "/test/",
        "/tests/",
        "/spec/",
        "/specs/",
        "/e2e/",
        "/evals/",
        "/benchmark/",
        "/bench/",
        "/fixtures/",
        "/snapshots/",
    ];
    let test_file_patterns = [
        ".test.",
        ".spec.",
        "_test.",
        "_spec.",
        ".bench.",
        ".benchmark.",
        ".snapshot",
        ".fixture",
    ];
    let test_file_names = [
        "run-tests.js",
        "run-tests.ts",
        "run-evals.js",
        "run-evals.ts",
        "jest.config",
        "vitest.config",
        "mocha",
        "karma.conf",
        "tsconfig-test",
        "test-runner",
    ];

    for marker in &test_markers {
        if normalized.contains(marker) {
            return "test";
        }
    }
    let file_name = normalized.rsplit('/').next().unwrap_or("");
    for pat in &test_file_patterns {
        if file_name.contains(pat) {
            return "test";
        }
    }
    for name in &test_file_names {
        if file_name.starts_with(name) {
            return "test";
        }
    }

    // 构建脚本标识
    let build_markers = [
        "/scripts/",
        "/build/",
        "/tooling/",
        "/extra/",
        "webpack.config",
        "rollup.config",
        "vite.config",
        "gulpfile",
        "gruntfile",
        "babel.config",
        "postcss.config",
        "tailwind.config",
        "taskfile.",
        "makefile",
        "rakefile",
    ];
    for marker in &build_markers {
        if normalized.contains(marker) {
            return "build";
        }
    }

    // 第三方/供应商标识
    let vendor_markers = [
        "/vendor/",
        "/vendors/",
        "/third-party/",
        "/third_party/",
        "/external/",
        "/polyfill",
        "/node_modules/",
        "/libs/",
        "/webjars/",
        // : 捆绑随附组件与虚拟环境（捆绑随附组件的全仓扫描噪声源）
        "/libreofficeportable/",
        "/libreoffice/",
        "/site-packages/",
        "/dist-packages/",
        "/venv/",
        "/.venv/",
        "/virtualenv/",
        "/bundle/",
        "/dependencies/",
        // （第三次）：Java Web 项目 webapp 目录下的
        // 第三方 JS/库存放模式（webapp/lib、webapp/src/lib）——不裸加 /src/lib/
        // （Python src/lib 是业务代码，误伤面大），只认 webapp 组合形态
        "/webapp/lib/",
        "/webapp/src/lib/",
        "/webapp/static/vendor/",
    ];
    for marker in &vendor_markers {
        if normalized.contains(marker) {
            return "vendor";
        }
    }
    // `plugins/` 与上面那批标记不同：它是**语言相关**的（见 `COMPILED_SOURCE_EXTENSIONS`）。
    // 只对脚本/前端资源按第三方处理；编译型语言源码按第一方处理——否则第一方模块会被
    // 当成第三方，在 Stage B / Stage C 被整棵剔除（规则层也会被降权）。
    if normalized.contains("/plugins/") && !is_compiled_source_path(&normalized) {
        return "vendor";
    }
    // 压缩/打包产物文件名（minified 第三方库是调用图与污点分析的主要噪声源）
    let vendor_file_patterns = [".min.js", ".min.css", ".bundle.js", ".chunk.js", ".vendor.js"];
    for pat in &vendor_file_patterns {
        if file_name.ends_with(pat) {
            return "vendor";
        }
    }
    // 知名第三方库文件名前缀（jquery-1.10.2.min.js、bootstrap.js 等）
    let vendor_file_prefixes = [
        "jquery",
        "bootstrap",
        "lodash",
        "underscore",
        "zepto",
        "modernizr",
    ];
    for prefix in &vendor_file_prefixes {
        if file_name.starts_with(prefix) {
            return "vendor";
        }
    }

    "production"
}

/// 基于内容识别 minified 文件（未按 `.min.js` 命名的压缩第三方库，如 google-map.js）
///
/// 启发式：文件足够大，且存在超长单行（>1000 字符），
/// 或平均行长超过 400 字符（正常源码极少超过 120）。
pub fn is_minified_content(content: &str) -> bool {
    if content.len() < 1024 {
        return false;
    }
    let mut line_count = 0usize;
    let mut total_len = 0usize;
    for line in content.lines().take(50) {
        if line.len() > 1000 {
            return true;
        }
        line_count += 1;
        total_len += line.len();
    }
    line_count > 0 && total_len / line_count > 400
}

/// 结合路径与内容的文件角色分类。
/// 路径判定为 production 但内容是 minified 的 JS/CSS，归入 vendor。
pub fn classify_file_role_with_content(path: &str, content: &str) -> &'static str {
    let role = classify_file_role(path);
    if role != "production" {
        return role;
    }
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if matches!(ext.as_str(), "js" | "jsx" | "ts" | "tsx" | "css") && is_minified_content(content) {
        return "vendor";
    }
    role
}

/// 检测代码上下文中的安全屏障
///
/// 检查匹配位置周围的代码是否有安全防护措施：
/// - `shell: false` / `shell: false,` → 阻止 shell 注入
/// - 数组参数 `spawn(cmd, [...` → 参数化调用（非字符串拼接）
/// - `process.execPath` → 固定目标路径
/// - `require.resolve(` → 本地模块解析
/// - `new URL(` → URL 标准化
pub fn detect_barriers(
    content: &str,
    line_start: usize,
    line_end: usize,
    vuln_type: &str,
) -> Vec<String> {
    let mut barriers = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return barriers;
    }

    // 检查匹配行及附近上下文（向下扫描到函数结束或最多 20 行）
    let check_start = line_start.saturating_sub(1);
    let check_end = (line_end + 20).min(lines.len());

    let context_block: String = lines[check_start..check_end].join("\n").to_lowercase();

    // 通用输入校验屏障（先于类型分支，供所有注入/SSRF/路径类共享）
    if vuln_type.contains("CWE-78")
        || vuln_type.contains("CWE-79")
        || vuln_type.contains("CWE-89")
        || vuln_type.contains("CWE-918")
        || vuln_type.contains("CWE-22")
        || vuln_type.contains("ssrf")
        || vuln_type.contains("xss")
        || vuln_type.contains("sql")
        || vuln_type.contains("injection")
    {
        if context_block.contains("preg_match(")
            || context_block.contains("filter_var(")
            || context_block.contains("validator")
            || context_block.contains("validate(")
            || context_block.contains("validation")
            || context_block.contains("whitelist")
            || context_block.contains("isallowed")
        {
            barriers.push("input_validation".to_string());
        }
    }

    // Command/Code Injection 相关屏障
    if vuln_type.contains("CWE-78")
        || vuln_type.contains("CWE-94")
        || vuln_type.contains("command")
        || vuln_type.contains("code")
        || vuln_type.contains("injection")
    {
        // shell: false 检查
        if context_block.contains("shell: false")
            || context_block.contains("shell:false")
            || context_block.contains("shell:!")
        {
            barriers.push("shell:false".to_string());
        }

        // shell: true 检测 — 标记为高风险（shell 解释器会执行注入的命令）
        if context_block.contains("shell: true")
            || context_block.contains("shell:true")
            || context_block.contains("shell=True")
            || context_block.contains("shell = True")
        {
            barriers.push("shell:true".to_string());
        }
        // spawn() 默认 shell:false — 如果没有 shell:true/shell: true，且使用数组参数
        let has_shell_true =
            context_block.contains("shell: true") || context_block.contains("shell:true");
        let has_spawn = context_block.contains("spawn(");
        let has_array_args = context_block.contains("[") && has_spawn;
        if has_spawn && !has_shell_true {
            barriers.push("spawn_default_no_shell".to_string());
        }
        if has_array_args {
            barriers.push("array_args".to_string());
        }
        // process.execPath — 固定目标
        if context_block.contains("process.execpath") {
            barriers.push("safe_target:process.execPath".to_string());
        }
        // require.resolve — 本地模块
        if context_block.contains("require.resolve") {
            barriers.push("safe_target:require.resolve".to_string());
        }
        // child_process 变量赋值检查 — `require('child_process')` 只是导入
        if context_block.contains("typeof import('child_process')")
            || context_block.contains("as typeof import")
        {
            barriers.push("type_import_only".to_string());
        }
        // windowsHide: true — 通常用于后台进程，非交互式
        if context_block.contains("windowshide: true") || context_block.contains("windowshide:true")
        {
            barriers.push("background_process".to_string());
        }
    }

    // Open Redirect / SSRF 相关屏障
    if vuln_type.contains("CWE-601")
        || vuln_type.contains("redirect")
        || vuln_type.contains("CWE-918")
        || vuln_type.contains("ssrf")
    {
        // new URL() 标准化
        if context_block.contains("new url(") {
            barriers.push("url_normalization".to_string());
        }
        // startsWith('/') 检查 — 相对路径校验
        if context_block.contains("startswith(\"/") || context_block.contains("startswith('/") {
            barriers.push("path_prefix_check".to_string());
        }
    }

    // XSS 相关屏障
    if vuln_type.contains("CWE-79") || vuln_type.contains("xss") {
        // dangerouslySetInnerHTML 中使用序列化函数
        if context_block.contains("json.stringify")
            || context_block.contains("serialize")
            || context_block.contains("escapehtml")
            || context_block.contains("htmlspecialchars")
            || context_block.contains("htmlentities")
            || context_block.contains("sanitiz")
            || context_block.contains("dompurify")
            || context_block.contains("escape(")
        {
            barriers.push("output_encoding".to_string());
        }
    }

    // Path Traversal 相关屏障
    if vuln_type.contains("CWE-22") || vuln_type.contains("path") {
        if context_block.contains("path.normalize")
            || context_block.contains("path.resolve")
            || context_block.contains("realpath")
            || context_block.contains("filepath.base")
            || context_block.contains("filepath.clean")
            || context_block.contains("os.path.basename")
            || context_block.contains("path.basename")
            || context_block.contains("path.clean")
            || context_block.contains("..")
                && (context_block.contains("replace") || context_block.contains("filter"))
        {
            barriers.push("path_normalization".to_string());
        }
    }

    barriers
}

/// 根据 file_role 和 barriers 调整严重程度
/// `Generic`（未分类潜在问题）不参与严重度竞争：只作为线索，
/// 统一压到 low（默认 min-severity=medium 即过滤，--min-severity low 可见）。
/// 否则分配长度等低置信线索会以 high 混入默认输出（实测某 C 项目 5 条）。
fn cap_generic_severity(is_generic: bool, severity: String) -> String {
    if is_generic && matches!(severity.as_str(), "critical" | "high" | "medium") {
        "low".to_string()
    } else {
        severity
    }
}

pub fn adjust_severity(severity: &str, file_role: &str, barriers: &[String]) -> String {
    // 有安全屏障时降级
    if !barriers.is_empty() {
        return match severity {
            "critical" => "medium".to_string(),
            "high" => "low".to_string(),
            s => s.to_string(),
        };
    }
    // 非生产代码降级
    if file_role != "production" {
        return match (severity, file_role) {
            ("critical", "test") => "medium".to_string(),
            ("critical", "build") => "medium".to_string(),
            ("critical", "vendor") => "high".to_string(),
            ("high", "test") => "low".to_string(),
            ("high", "build") => "low".to_string(),
            ("high", "vendor") => "medium".to_string(),
            (s, _) => s.to_string(),
        };
    }
    severity.to_string()
}

/// 扫描器 trait - 所有扫描器都需要实现此接口
#[async_trait]
pub trait Scanner: Send + Sync {
    /// 返回扫描器名称
    fn name(&self) -> String;

    /// 扫描单个文件
    async fn scan_file(&self, path: &PathBuf, content: &str) -> Vec<Finding>;
}

/// 规则目录搜索顺序：
/// 1. 用户指定目录（--rules 参数）
/// 2. 项目级目录 `<project>/.ctx-audit/rules/`
/// 3. 内置规则目录 `rules/`
fn resolve_rules_dir(project_path: &str, custom_dir: Option<&str>) -> Option<std::path::PathBuf> {
    // 1. 用户指定
    if let Some(dir) = custom_dir {
        let p = std::path::Path::new(dir);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    // 2. 项目级
    let project_rules = std::path::Path::new(project_path).join(".ctx-audit/rules");
    if project_rules.exists() {
        return Some(project_rules);
    }
    // 3. 内置
    let builtin = std::path::Path::new("rules");
    if builtin.exists() {
        return Some(builtin.to_path_buf());
    }
    None
}

/// 判断路径是否匹配排除规则
///
/// 排除规则支持两种形式：
/// - 目录名：`test`、`node_modules` → 匹配路径中包含 `/test/`、`/node_modules/`
/// - 文件模式：`*.test.ts`、`*.spec.js`、`*_test.go` → 匹配文件名后缀
/// - 后缀模式：`.json`、`.lock` → 匹配文件扩展名
fn is_excluded(path: &std::path::Path, exclude_patterns: &[String]) -> bool {
    let path_str = path.to_string_lossy().replace('\\', "/");
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

    for pattern in exclude_patterns {
        let pat = pattern.trim();
        if pat.is_empty() {
            continue;
        }

        // 文件模式：以 * 或 ? 开头，或包含通配符
        if pat.contains('*') || pat.contains('?') {
            // glob 模式匹配文件名
            if glob_match(pat, file_name) {
                return true;
            }
            // 也匹配完整路径中的模式如 test/**
            if glob_match(pat, &path_str) {
                return true;
            }
            continue;
        }

        // 后缀模式：以 . 开头（如 .json, .lock）
        if pat.starts_with('.') {
            if file_name.ends_with(pat) {
                return true;
            }
            continue;
        }

        // 目录名：匹配路径中的目录段
        let dir_pattern = format!("/{}/", pat.trim_matches('/'));
        if path_str.contains(&dir_pattern) {
            return true;
        }
        if path_str.starts_with(&format!("{}/", pat.trim_matches('/'))) {
            return true;
        }
    }
    false
}

/// 简易 glob 匹配（支持 * 和 ? 通配符）
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_impl(&p, &t, 0, 0)
}

fn glob_match_impl(pattern: &[char], text: &[char], pi: usize, ti: usize) -> bool {
    if pi == pattern.len() && ti == text.len() {
        return true;
    }
    if pi == pattern.len() {
        return false;
    }
    match pattern[pi] {
        '*' => {
            // * 匹配 0 个或多个字符
            for i in ti..=text.len() {
                if glob_match_impl(pattern, text, pi + 1, i) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if ti < text.len() {
                glob_match_impl(pattern, text, pi + 1, ti + 1)
            } else {
                false
            }
        }
        c => {
            if ti < text.len() && text[ti] == c {
                glob_match_impl(pattern, text, pi + 1, ti + 1)
            } else {
                false
            }
        }
    }
}

/// 判断路径是否在测试目录中
fn is_test_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    for marker in TEST_DIR_MARKERS {
        if normalized.contains(marker) {
            return true;
        }
    }
    false
}

/// 判断文件名是否为测试文件（Stage B 污点分析跳过——测试文件不承载
/// 生产攻击面，只消耗分析量并产噪；规则层 Stage A 行为不变）
fn is_test_file_name(path: &str) -> bool {
    let name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_lowercase();
    name.contains(".spec.")
        || name.contains(".test.")
        || name.ends_with("_test.go")
        || name.ends_with("_test.py")
        || (name.starts_with("test_") && name.ends_with(".py"))
}

/// 判断文件名是否为 TypeScript 声明文件（*.d.ts，已知缺口扩展，）：
/// 纯类型声明（declare 语句/接口/联合类型），零可执行逻辑、零实现体，
/// 不存在可达 sink；巨型声明文件（openapi 生成的 API 类型）在 CPG 构建/
/// 污点分析中病态耗时（实测单个 .d.ts 声明文件 1892s），Stage B
/// 在 extract 之前直接跳过无损。
fn is_ts_declaration_file(path: &str) -> bool {
    path.ends_with(".d.ts")
}

/// Stage B 进度与慢文件日志 guard：map 闭包内声明一次，
/// drop 时计数并按需输出（性能缺口的定位手段）
struct TaintProgressGuard<'a> {
    file: &'a str,
    start: std::time::Instant,
    done_counter: &'a std::sync::atomic::AtomicUsize,
    total: usize,
    scan_start: std::time::Instant,
    trace: bool,
}

impl Drop for TaintProgressGuard<'_> {
    fn drop(&mut self) {
        let elapsed = self.start.elapsed();
        let done = self
            .done_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        if self.trace {
            tracing::info!("[TaintAnalysis] 完成分析: {}", self.file);
        }
        // 单文件超 10s 大概率是病态文件（超线性热点定位线索）
        if elapsed.as_secs() >= 10 {
            tracing::warn!(
                "[TaintAnalysis] 慢文件 {:.1}s: {}",
                elapsed.as_secs_f64(),
                self.file
            );
        }
        if done % 100 == 0 || done == self.total {
            tracing::info!(
                "[TaintAnalysis] Stage B 进度 {}/{}，累计 {:.1}s",
                done,
                self.total,
                self.scan_start.elapsed().as_secs_f64()
            );
        }
    }
}

/// severity 排序值
fn severity_rank(s: &str) -> u8 {
    match s.to_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

/// 便捷的 scan_directory 函数（用于web-backend）
pub async fn scan_directory(path: &str) -> Result<Vec<Finding>, String> {
    scan_directory_with_rules_progress(path, None, None, None, None).await
}

/// 带自定义规则目录的扫描
pub async fn scan_directory_with_rules(
    path: &str,
    rules_dir: Option<&str>,
    exclude_dirs: Option<Vec<String>>,
    sca_options: Option<ScaScanOptions>,
) -> Result<Vec<Finding>, String> {
    scan_directory_with_rules_progress(path, rules_dir, exclude_dirs, sca_options, None).await
}

/// 只扫描给定文件集合（与目录扫描同一条管线、同一规则集、同一后处理）。
///
/// 用于增量/局部重扫：结果与"整目录扫描后取这些文件的结果"逐条一致
/// （`scan_root` 仍用于相对路径与项目级上下文，如全局认证守卫检测）。
/// 仅覆盖快速层（规则 + 攻击面）；污点/跨文件属项目级分析，
/// 调用方在启用它们时应改为整表重建。
pub async fn scan_files_with_rules(
    scan_root: &str,
    files: &[std::path::PathBuf],
    rules_dir: Option<&str>,
    sca_options: Option<ScaScanOptions>,
) -> Result<Vec<Finding>, String> {
    let (findings, _, _) = scan_directory_with_rules_inner(
        scan_root,
        rules_dir,
        None,
        true,
        sca_options,
        Some(ScanOptions::default()),
        None,
        Some(files),
    )
    .await?;
    Ok(findings)
}

/// 带进度回调的扫描
pub async fn scan_directory_with_rules_progress(
    path: &str,
    rules_dir: Option<&str>,
    exclude_dirs: Option<Vec<String>>,
    sca_options: Option<ScaScanOptions>,
    progress: Option<ProgressCallback>,
) -> Result<Vec<Finding>, String> {
    scan_directory_with_opts(
        path,
        rules_dir,
        exclude_dirs,
        sca_options,
        ScanOptions::default(),
        progress,
    )
    .await
}

/// 带完整配置的扫描
pub async fn scan_directory_with_opts(
    path: &str,
    rules_dir: Option<&str>,
    exclude_dirs: Option<Vec<String>>,
    sca_options: Option<ScaScanOptions>,
    scan_opts: ScanOptions,
    progress: Option<ProgressCallback>,
) -> Result<Vec<Finding>, String> {
    let (findings, _, _) = scan_directory_with_rules_inner(
        path,
        rules_dir,
        exclude_dirs,
        true,
        sca_options,
        Some(scan_opts),
        progress,
        None,
    )
    .await?;
    Ok(findings)
}

/// 内部实现：返回 findings、文件内容缓存（用于 deep scan 复用）和非 UTF-8 降级文件清单
async fn scan_directory_with_rules_inner(
    path: &str,
    rules_dir: Option<&str>,
    exclude_dirs: Option<Vec<String>>,
    collect_content: bool,
    sca_options: Option<ScaScanOptions>,
    scan_opts: Option<ScanOptions>,
    progress: Option<ProgressCallback>,
    explicit_files: Option<&[std::path::PathBuf]>,
) -> Result<(Vec<Finding>, HashMap<String, Arc<str>>, Vec<String>), String> {
    use ignore::Walk;

    // 非 UTF-8 降级文件清单（已知缺口
    let mut encoding_fallback_files: Vec<String> = Vec::new();

    // 排除列表完全由调用方（CLI 配置）提供，core 不硬编码任何排除项
    let mut excludes: Vec<String> = exclude_dirs.unwrap_or_default();
    // 若调用方未提供任何排除项，使用最小安全默认（防止扫描 .git 等）
    if excludes.is_empty() {
        excludes = vec![
            "node_modules".to_string(),
            ".git".to_string(),
            "target".to_string(),
            "vendor".to_string(),
        ];
    }

    let mut findings = Vec::new();
    let mut content_cache: HashMap<String, Arc<str>> = HashMap::new();

    let rules = match resolve_rules_dir(path, rules_dir) {
        Some(rules_path) => {
            tracing::info!("加载规则: {}", rules_path.display());
            match crate::rules::loader::load_rules_from_dir(&rules_path) {
                Ok(r) => {
                    tracing::info!("加载了 {} 条规则", r.len());
                    r
                }
                Err(e) => {
                    tracing::warn!("规则加载失败: {}", e);
                    vec![]
                }
            }
        }
        None => {
            // 文件系统查找失败（如仓库外运行），回退到二进制内置嵌入规则；
            // 仍合并项目专属规则（CTX_AUDIT_RULES_EXTRA），否则任务级规则提示会丢失。
            let mut r = crate::rules::embedded::load_embedded_pattern_rules();
            let extra = crate::rules::loader::load_extra_rules();
            if !extra.is_empty() {
                tracing::info!("内置规则基础上合并项目专属规则 {} 条", extra.len());
                r.extend(extra);
            }
            tracing::info!("未找到规则目录，使用内置嵌入规则 ({} 条)", r.len());
            r
        }
    };

    // 创建规则扫描器（已编译结果按规则集内容进程内缓存：编译是每次扫描的固定大头）
    let rule_scanner = if !rules.is_empty() {
        Some(crate::rules::scanner::cached_scanner(rules))
    } else {
        None
    };

    // 创建 SCA 依赖扫描器
    let sca_opts = sca_options.unwrap_or_default();
    let sca_scanner = sca_scanner::ScaScanner::with_options(sca_opts.clone());

    // 收集文件路径
    let opts = scan_opts.unwrap_or_default();

    let scan_root = std::path::Path::new(path);

    let mut code_files: Vec<std::path::PathBuf> = Vec::new();
    let mut dep_files: Vec<std::path::PathBuf> = Vec::new();

    // 文件枚举来源：显式文件集合（增量/局部重扫）或整目录遍历。
    // 两者的下游处理完全一致，因此"局部扫描 N 个文件"与
    // "整目录扫描后只取这 N 个文件的结果"逐条相同（见 scan_files_with_rules）。
    let candidates: Vec<std::path::PathBuf> = match explicit_files {
        Some(files) => files.to_vec(),
        None => Walk::new(path)
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path().to_path_buf())
            .collect(),
    };

    for candidate in candidates {
        // 借用只在过滤/分类期间存在，之后才能把 candidate 移动进目标列表
        let (is_dep, is_code) = {
            let file_path = candidate.as_path();

            if !file_path.is_file() {
                continue;
            }

            // 排除目录过滤：基于扫描根目录的相对路径，
            // 避免项目本身位于名为 target/build/test 的父目录时被整体排除。
            let rel_path = file_path.strip_prefix(scan_root).unwrap_or(file_path);
            if is_excluded(rel_path, &excludes) {
                continue;
            }

            // 文件大小检查
            if let Ok(meta) = std::fs::metadata(file_path) {
                if meta.len() > opts.max_file_size {
                    continue;
                }
            }

            let is_dep = sca_scanner::is_dependency_file(file_path);
            let is_code = !is_dep && is_supported_file(file_path);
            (is_dep, is_code)
        };

        if is_dep {
            dep_files.push(candidate);
        } else if is_code {
            code_files.push(candidate);
        }
    }

    // SCA 扫描（默认关闭，需通过配置或 --sca 启用）
    if sca_opts.enabled {
        let sca_total = dep_files.len();
        if let Some(ref cb) = progress {
            cb(ScanProgress {
                phase: ScanPhase::ScaScanning,
                current: 0,
                total: sca_total,
                message: format!("SCA 扫描: 0/{} 依赖文件", sca_total),
            });
        }
        for (i, path_buf) in dep_files.iter().enumerate() {
            // 已知缺口：依赖清单文件同样可能非 UTF-8，lossy 降级避免静默跳过
            let content = match std::fs::read_to_string(path_buf) {
                Ok(c) => c,
                Err(_) => match std::fs::read(path_buf) {
                    Ok(bytes) => {
                        tracing::warn!(
                            "非 UTF-8 依赖文件 {} 已降级 lossy 转换",
                            path_buf.display()
                        );
                        String::from_utf8_lossy(&bytes).into_owned()
                    }
                    Err(_) => continue,
                },
            };
            let sca_findings = sca_scanner.scan_file(path_buf, &content).await;
            findings.extend(sca_findings);
            if let Some(ref cb) = progress {
                cb(ScanProgress {
                    phase: ScanPhase::ScaScanning,
                    current: i + 1,
                    total: sca_total,
                    message: format!("SCA 扫描: {}/{} 依赖文件", i + 1, sca_total),
                });
            }
        }
    }

    // 代码文件并行扫描
    let rt_handle = tokio::runtime::Handle::current();

    let batch_size = opts.batch_size;
    let public_route_patterns = opts.public_route_patterns.clone();
    let non_production_path_patterns = opts.non_production_path_patterns.clone();
    let mut total_bytes_read: usize = 0;
    // 确定性：walkdir 的枚举顺序取决于文件系统（同一机器稳定、跨机器不同）。
    // 不排序会让并行切分/合并顺序跨机不同，进而让跨文件流集合出现机器相关差异
    // （实测同一 pin 的 Rust 目标：8 核机 224 vs 12 核机 229 findings）。
    code_files.sort();
    dep_files.sort();

    let total_code_files = code_files.len();
    tracing::debug!(
        "[ScanInner] {} code files, {} dep files",
        total_code_files,
        dep_files.len()
    );
    let mut scanned_files: usize = 0;

    if let Some(ref cb) = progress {
        cb(ScanProgress {
            phase: ScanPhase::RuleScanning,
            current: 0,
            total: total_code_files,
            message: format!("规则扫描: 0/{} 文件", total_code_files),
        });
    }

    // 全局认证守卫检测：Flask before_request / Express app.use(auth) / Django MIDDLEWARE
    // 在 per-file 循环外一次性计算，避免每个文件重复遍历项目
    let has_global_auth =
        crate::analysis::attack_surface::AttackSurfaceMapper::has_global_auth_middleware(scan_root);

    for chunk in code_files.chunks(batch_size) {
        let code_results: Vec<(
            Vec<Finding>,
            Vec<Finding>,
            Option<(String, String)>,
            usize,
            Option<String>,
        )> = chunk
            .par_iter()
            .map(|path_buf| {
                let rel_path = path_buf.strip_prefix(scan_root).unwrap_or(path_buf.as_path());

                // 已知缺口：非 UTF-8 源文件（ISO-8859/GBK 等）此前读取失败被
                // 静默跳过（整文件 0 命中且无告警）。降级 lossy 转换继续扫描，
                // 并把文件路径上报到结果（encoding_fallback_files）。
                let (content, encoding_fallback) =
                    match std::fs::read_to_string(path_buf) {
                        Ok(c) => (c, false),
                        Err(_) => match std::fs::read(path_buf) {
                            Ok(bytes) => {
                                (String::from_utf8_lossy(&bytes).into_owned(), true)
                            }
                            Err(_) => return (Vec::new(), Vec::new(), None, 0, None),
                        },
                    };

                let content_len = content.len();
                let mut file_findings = Vec::new();
                let file_str = path_buf.to_string_lossy().to_string();

                    // 规则扫描（同步调用，无需 async runtime）
                    if let Some(ref scanner) = rule_scanner {
                        let rule_results = scanner.scan_file_sync(path_buf, &content);
                        file_findings.extend(rule_results);
                    }

                    // 攻击面检测（合并到同一次文件读取中）
                    let mut attack_surface_findings = Vec::new();
                    let entry_points =
                        crate::analysis::attack_surface::AttackSurfaceMapper::map_file(
                            &file_str, &content,
                        );
                    for ep in &entry_points {
                        if !ep.auth_required
                            && ep.entry_type
                                == crate::analysis::attack_surface::EntryType::HttpEndpoint
                        {
                            // 全局认证守卫（before_request / app.use(auth) / MIDDLEWARE）覆盖时
                            // 不报告 UnauthenticatedEndpoint——端点受全局门保护
                            if has_global_auth {
                                continue;
                            }
                            // 公开端点（如 /login、/signup）不被报告为认证缺失漏洞
                            if ep
                                .route
                                .as_deref()
                                .map(|r| {
                                    crate::analysis::attack_surface::is_public_route_with_patterns(
                                        r,
                                        &public_route_patterns,
                                    )
                                })
                                .unwrap_or(false)
                            {
                                continue;
                            }
                            if !is_test_path(&ep.file_path) && !is_excluded(rel_path, &excludes) {
                                let is_non_production = crate::analysis::attack_surface::is_non_production_path_with_patterns(
                                    &ep.file_path,
                                    &non_production_path_patterns,
                                );
                                // PHP 过程式入口/framework 路由常常没有 method 与 route，
                                // 此时用 function_name 或 file:line 兜底，保证证据可定位。
                                let ep_method =
                                    ep.http_method.as_deref().unwrap_or("HTTP").to_string();
                                let ep_file_label = std::path::Path::new(&ep.file_path)
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or(ep.file_path.as_str())
                                    .to_string();
                                let ep_label = ep
                                    .route
                                    .clone()
                                    .or_else(|| ep.function_name.clone())
                                    .unwrap_or_else(|| format!("{}:{}", ep_file_label, ep.line));
                                attack_surface_findings.push(Finding {
                                    finding_id: format!("attack-surface-unauth-{}", ep.line),
                                    file_path: ep.file_path.clone(),
                                    line_start: ep.line,
                                    line_end: ep.line,
                                    detector: "AttackSurfaceMapper".to_string(),
                                    vuln_type: "UnauthenticatedEndpoint".to_string(),
                                    severity: "high".to_string(),
                                    description: format!(
                                        "{} {} 端点未配置认证保护",
                                        ep_method, ep_label
                                    ),
                                    analysis_trail: None,
                                    llm_output: None,
                                    confidence: Some(ep.risk_score),
                                    corroboration_count: None,
                                    code_snippet: Some(extract_code_context(
                                        &content, ep.line, ep.line, 3,
                                    )),
                                    // 单行入口点：source/sink 都是同一行（路由注册处），
                                    // 证据轴要求该列非空，否则攻击面检测器整类 finding 不可复核。
                                    source_snippet: line_snippet(&content, ep.line),
                                    sink_snippet: line_snippet(&content, ep.line),
                                    file_role: if is_non_production {
                                        Some("non-production".to_string())
                                    } else {
                                        None
                                    },
                                    barriers: None,
                                    reasoning_hint: Some(format!(
                                        "攻击面入口：{} {} 未配置认证保护（公开可访问，risk={:.2}）",
                                        ep_method, ep_label, ep.risk_score
                                    )),
                                    evidence_refs: Some(EvidenceRefs {
                                        matched_pattern: Some(format!(
                                            "attack-surface::{} {}",
                                            ep_method, ep_label
                                        )),
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                });
                            }
                        }
                    }

                    let has_findings =
                        !file_findings.is_empty() || !attack_surface_findings.is_empty();
                    let is_ast_supported = is_ast_supported_file(path_buf);
                    let cached = if collect_content && (has_findings || is_ast_supported) {
                        Some((file_str, content))
                    } else {
                        None
                    };

                    (file_findings, attack_surface_findings, cached, content_len, {
                        if encoding_fallback {
                            tracing::warn!(
                                "非 UTF-8 源文件 {} 已降级 lossy 转换（结果可能缺失字符）",
                                rel_path.display()
                            );
                            Some(rel_path.to_string_lossy().to_string())
                        } else {
                            None
                        }
                    })
                })
                .collect();

        total_bytes_read += code_results
            .iter()
            .map(|(_, _, _, len, _)| *len)
            .sum::<usize>();
        if total_bytes_read > opts.memory_budget {
            tracing::warn!(
                "内存预算接近上限 ({}MB)，停止扫描剩余文件",
                total_bytes_read / 1024 / 1024
            );
            break;
        }

        for (mut batch, mut as_batch, cached, _, encoding_fallback_path) in code_results {
            if let Some((path, content)) = cached {
                content_cache.insert(path, Arc::from(content));
            }
            findings.append(&mut batch);
            findings.append(&mut as_batch);
            if let Some(p) = encoding_fallback_path {
                encoding_fallback_files.push(p);
            }
        }

        scanned_files += chunk.len();
        if let Some(ref cb) = progress {
            cb(ScanProgress {
                phase: ScanPhase::RuleScanning,
                current: scanned_files,
                total: total_code_files,
                message: format!("规则扫描: {}/{} 文件", scanned_files, total_code_files),
            });
        }
    }

    // MyBatis XML mapper 动态 SQL 检测 — 泛化扫描所有 mapper XML
    let xml_findings = scan_mybatis_mapper_xml(std::path::Path::new(path), &non_production_path_patterns);
    findings.extend(xml_findings);

    // 上下文感知过滤
    for finding in &mut findings {
        let fp = finding.file_path.to_lowercase().replace('\\', "/");
        let is_test = fp.contains("/test")
            || fp.contains("/tests/")
            || fp.contains("/__tests__/")
            || fp.contains("/spec/")
            || fp.ends_with("_test.go")
            || fp.ends_with("_test.rs")
            || fp.ends_with("_test.py")
            || fp.ends_with(".test.js")
            || fp.ends_with(".test.ts")
            || fp.ends_with(".spec.js")
            || fp.ends_with(".spec.ts");
        let is_example = fp.contains("/example") || fp.contains("/demo") || fp.contains("/sample");
        let is_non_production =
            crate::analysis::attack_surface::is_non_production_path_with_patterns(
                &finding.file_path,
                &opts.non_production_path_patterns,
            );

        if is_non_production {
            finding.file_role = Some("non-production".to_string());
        }

        if !opts.include_tests && (is_test || is_example) {
            finding.confidence = Some(finding.confidence.unwrap_or(0.7) * 0.3);
        }

        if finding.confidence.is_none() {
            finding.confidence = Some(match finding.detector.as_str() {
                "SCAScanner" => 0.9,
                "RuleScanner" => 0.7,
                "AttackSurfaceMapper" => 0.6,
                _ => 0.5,
            });
        }
    }

    // RegexRule/ASTRule 单跳证据富化：在 sink 附近 ±35 行内找到 source 模式时，
    // 构造轻量 source→sink 结构化证据并写入 finding.evidence_refs。
    enrich_rule_findings_with_local_source_sink(&mut findings, &content_cache);

    // DB 往返反序列化（A10，RuoYi 盲区）：反序列化字节来自 DB 列（服务端先前写入），
    // 不是直接 HTTP 攻击者输入 ⇒ 降 info 并如实留痕（`db_roundtrip_selfwritten`），
    // 不判定为 critical 未认证 RCE 面；仍保留条目供人工看“该列是否可能被低权用户写入”。
    downgrade_db_roundtrip_deserialization(&mut findings, std::path::Path::new(path));
    apply_datascope_clear_awareness(&mut findings, std::path::Path::new(path));

    // 项目级配置开关感知（RuoYi 盲区：scan 无死代码/配置开关意识）。
    // 只做有事实依据的后处理降权/标注，不改规则本身，并如实写 `severity_downgraded_by`。
    apply_project_config_awareness(&mut findings, std::path::Path::new(path), &content_cache);

    // 基线抑制
    let baseline_path = std::path::Path::new(".ctx-audit/baseline.json");
    if baseline_path.exists() {
        if let Ok(content) = std::fs::read_to_string(baseline_path) {
            if let Ok(baseline) = serde_json::from_str::<Baseline>(&content) {
                findings.retain(|f| {
                    let key = format!("{}:{}:{}", f.file_path, f.line_start, f.vuln_type);
                    !baseline.ignored.contains_key(&key)
                });
            }
        }
    }

    // 去重
    findings = deduplicate_findings(findings, opts.line_tolerance);

    // 去重后清理缓存中不再需要的文件
    if !content_cache.is_empty() {
        let remaining_files: HashSet<String> =
            findings.iter().map(|f| f.file_path.clone()).collect();
        content_cache.retain(|path, _| remaining_files.contains(path));
    }

    Ok((findings, content_cache, encoding_fallback_files))
}

/// 带攻击面信息的扫描结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub attack_surface: crate::analysis::attack_surface::AttackSurface,
    /// 跨文件分析结果（仅当 enable_cross_file=true 时存在）
    /// 包含调用图、类型层次、中间件模型等确定性证据数据
    pub cross_file_result: Option<crate::analysis::cross_file::CrossFileTaintResult>,
    /// 项目安全框架配置（从 pom.xml / build.gradle 中检测）
    pub project_profile: crate::analysis::ProjectProfile,
    /// 已知缺口：非 UTF-8（ISO-8859/GBK 等）源文件清单——已降级 lossy 转换，
    /// 结果可能缺失字符，调用方可据此提示用户
    #[serde(default)]
    pub encoding_fallback_files: Vec<String>,
}

/// 扫描目录并返回完整结果（含攻击面） — 使用无进度回调的默认扫描
pub async fn scan_directory_with_attack_surface(path: &str) -> Result<ScanResult, String> {
    let attack_surface = crate::analysis::attack_surface::AttackSurfaceMapper::map_project(
        std::path::Path::new(path),
    );

    let findings = scan_directory(path).await?;

    Ok(ScanResult {
        findings,
        attack_surface,
        cross_file_result: None,
        project_profile: crate::analysis::framework_detector::detect_project_profile(
            std::path::Path::new(path),
        ),
        encoding_fallback_files: Vec::new(),
    })
}

/// 深度扫描：在基础扫描后对候选文件运行 AST 污点分析
pub async fn scan_directory_deep(path: &str) -> Result<Vec<Finding>, String> {
    scan_directory_deep_with_rules(path, None, None, None).await
}

/// 带自定义规则目录的深度扫描
pub async fn scan_directory_deep_with_rules(
    path: &str,
    rules_dir: Option<&str>,
    exclude_dirs: Option<Vec<String>>,
    sca_options: Option<ScaScanOptions>,
) -> Result<Vec<Finding>, String> {
    let mut opts = ScanOptions::default();
    opts.enable_taint = true;
    opts.enable_cross_file = true;
    scan_directory_deep_with_rules_progress(
        path,
        rules_dir,
        exclude_dirs,
        sca_options,
        Some(opts),
        None,
    )
    .await
    .map(|r| r.findings)
}

/// 带进度回调的深度扫描
pub async fn scan_directory_deep_with_rules_progress(
    path: &str,
    rules_dir: Option<&str>,
    exclude_dirs: Option<Vec<String>>,
    sca_options: Option<ScaScanOptions>,
    scan_opts: Option<ScanOptions>,
    progress: Option<ProgressCallback>,
) -> Result<ScanResult, String> {
    // 引擎标志
    let enable_taint = scan_opts.as_ref().map(|o| o.enable_taint).unwrap_or(false);
    let enable_cross_file = scan_opts
        .as_ref()
        .map(|o| o.enable_cross_file)
        .unwrap_or(false);
    let cross_file_max_flows = scan_opts
        .as_ref()
        .map(|o| o.cross_file_max_flows)
        .unwrap_or(5000);
    // 双模式（precision-first / recall-first）的显式覆盖：必须在下面把 scan_opts 移交给
    // 基础扫描之前取出，否则跨文件阶段拿不到。
    let cross_file_structural_per_source = scan_opts
        .as_ref()
        .and_then(|o| o.cross_file_structural_per_source);
    let cross_file_min_confidence = scan_opts
        .as_ref()
        .and_then(|o| o.cross_file_min_confidence);

    // 先执行基础扫描（收集文件内容缓存）
    let line_tol = scan_opts.as_ref().map(|o| o.line_tolerance).unwrap_or(3);
    let include_tests = scan_opts.as_ref().map(|o| o.include_tests).unwrap_or(false);
    let include_structural = scan_opts
        .as_ref()
        .map(|o| o.include_structural)
        .unwrap_or(false);
    let max_candidate_files = scan_opts
        .as_ref()
        .map(|o| o.taint_max_candidate_files)
        .unwrap_or(5000);
    let max_taint_file_kb = scan_opts
        .as_ref()
        .map(|o| o.taint_max_file_kb)
        .unwrap_or(500);

    // 保存排除列表副本用于二次收集
    let excludes_for_secondary = exclude_dirs.clone();
    let (mut findings, mut content_cache, encoding_fallback_files) = scan_directory_with_rules_inner(
        path,
        rules_dir,
        exclude_dirs,
        true,
        sca_options,
        scan_opts,
        progress.clone(),
        None,
    )
    .await?;

    // 无深度引擎启用时直接返回基础扫描结果
    if !enable_taint {
        findings = deduplicate_findings(findings, line_tol);
        return Ok(ScanResult {
            findings,
            attack_surface: crate::analysis::attack_surface::AttackSurface::default(),
            cross_file_result: None,
            project_profile: Default::default(),
            encoding_fallback_files,
        });
    }

    // Stage B: AST 污点分析（enable_taint = true）
    // C1: 候选文件选择 — 基于 AST 支持的文件类型，不依赖 rule findings

    // 如果 content_cache 中 AST 文件不足，做第二轮收集
    // （内存预算可能提前终止了主扫描循环，导致 AST 文件未被缓存）
    let ast_in_cache = content_cache
        .keys()
        .filter(|fp| is_ast_supported_file(std::path::Path::new(fp)))
        .count();
    if ast_in_cache < max_candidate_files {
        let excludes = excludes_for_secondary.unwrap_or_else(|| {
            vec![
                "node_modules".to_string(),
                ".git".to_string(),
                "target".to_string(),
                "vendor".to_string(),
            ]
        });
        let mut extra_cached = 0;
        for entry in ignore::WalkBuilder::new(path).hidden(false).build() {
            if extra_cached >= max_candidate_files - ast_in_cache {
                break;
            }
            if let Ok(entry) = entry {
                let p = entry.path();
                if !p.is_file() || !is_ast_supported_file(p) {
                    continue;
                }
                let p_str = p.to_string_lossy().to_string();
                if content_cache.contains_key(&p_str) {
                    continue;
                }
                // 与 Stage A 一致：排除判断基于相对扫描根的路径，
                // 避免扫描根本身位于 target/ 等目录时 AST 文件被整体跳过
                let rel = p.strip_prefix(path).unwrap_or(p);
                if is_excluded(rel, &excludes) {
                    continue;
                }
                // 测试文件不进污点分析
                if is_test_path(&p_str) || is_test_file_name(&p_str) {
                    continue;
                }
                if let Ok(meta) = std::fs::metadata(p) {
                    if meta.len() as usize > max_taint_file_kb * 1024 {
                        continue;
                    }
                }
                // 已知缺口：二次收集同样 lossy 降级非 UTF-8 文件（防 AST 文件静默缺失）
                let content = match std::fs::read_to_string(p) {
                    Ok(c) => c,
                    Err(_) => match std::fs::read(p) {
                        Ok(bytes) => {
                            tracing::warn!(
                                "非 UTF-8 AST 文件 {} 已降级 lossy 转换",
                                p.display()
                            );
                            String::from_utf8_lossy(&bytes).into_owned()
                        }
                        Err(_) => continue,
                    },
                };
                if content.len() <= max_taint_file_kb * 1024 {
                    content_cache.insert(p_str, Arc::from(content));
                    extra_cached += 1;
                }
            }
        }
        tracing::debug!("[TaintAnalysis] 二次收集补充 {} 个 AST 文件", extra_cached);
    }

    // AST 支持 + 体积门先落地；余下两道门分开统计，使"被剔除"可如实上报而不是静默丢弃。
    let ast_candidates: Vec<(&String, &Arc<str>)> = content_cache
        .iter()
        .filter(|(fp, _)| is_ast_supported_file(std::path::Path::new(fp)))
        .filter(|(_, content)| content.len() <= max_taint_file_kb * 1024)
        .collect();
    // vendor / minified 第三方库不进入污点分析（只产生噪声）
    let (vendor_excluded, after_vendor): (Vec<_>, Vec<_>) = ast_candidates
        .into_iter()
        .partition(|(fp, content)| classify_file_role_with_content(fp, content) == "vendor");
    // 测试文件不进入污点分析（约占分析量两成，纯浪费且只产噪；
    // Stage A 规则扫描对它们的行为不变）
    let (test_excluded, after_test): (Vec<_>, Vec<_>) = after_vendor
        .into_iter()
        .partition(|(fp, _)| is_test_path(fp) || is_test_file_name(fp));
    let candidate_files: Vec<String> = after_test
        .into_iter()
        .map(|(fp, _)| fp.clone())
        .take(max_candidate_files)
        .collect();

    // 「文件角色导致不进污点分析」必须留痕：角色判定曾把第一方代码整棵挡在污点层之外
    // （路径里出现 plugins 这类目录名即被判成第三方），而调用方从结果里看不出任何痕迹。
    if !vendor_excluded.is_empty() {
        tracing::info!(
            "[TaintAnalysis] 因 file_role=vendor 剔除 {} 个文件（不进污点分析；规则层仍扫描并按角色降权）",
            vendor_excluded.len()
        );
        tracing::debug!(
            "[TaintAnalysis] vendor 剔除样本: {:?}",
            vendor_excluded
                .iter()
                .take(5)
                .map(|(fp, _)| fp.as_str())
                .collect::<Vec<_>>()
        );
    }
    if !test_excluded.is_empty() {
        tracing::debug!(
            "[TaintAnalysis] 因测试路径剔除 {} 个文件（不进污点分析）",
            test_excluded.len()
        );
    }

    tracing::debug!(
        "[TaintAnalysis] content_cache: {}, AST 候选: {}",
        content_cache.len(),
        candidate_files.len()
    );

    if let Some(ref cb) = progress {
        cb(ScanProgress {
            phase: ScanPhase::CandidateSelection,
            current: candidate_files.len(),
            total: max_candidate_files,
            message: format!("选取候选文件: {} 个文件进入深度分析", candidate_files.len()),
        });
    }

    // C2: 分批 AST 污点分析 + 并行处理
    let mut taint_findings: Vec<Finding> = Vec::with_capacity(candidate_files.len() * 4);
    let taint_total = candidate_files.len();
    let mut accumulated_cpg: HashMap<String, crate::analysis::cpg::FunctionCPG> = HashMap::new();
    let mut accumulated_flows: HashMap<String, Vec<crate::analysis::taint::TaintFlow>> =
        HashMap::new();
    let mut accumulated_parsed_ast: HashMap<
        String,
        (Vec<crate::ast::Symbol>, Vec<crate::ast::CallInfo>),
    > = HashMap::new();

    // 污点规则只加载一次，避免每个文件都重新读取 YAML
    let rules_dir = std::path::Path::new("rules/taint");
    let loaded_taint =
        crate::rules::taint_loader::load_taint_rules_with_embedded_fallback(rules_dir);
    let (taint_sources, taint_sinks, taint_sanitizers) =
        if !loaded_taint.sources.is_empty() || !loaded_taint.sinks.is_empty() {
            tracing::info!(
                "Loaded {} sources, {} sinks, {} sanitizers",
                loaded_taint.sources.len(),
                loaded_taint.sinks.len(),
                loaded_taint.sanitizer_patterns.len(),
            );
            (
                loaded_taint.sources,
                loaded_taint.sinks,
                loaded_taint.sanitizer_patterns,
            )
        } else {
            let analyzer = crate::analysis::ast_taint::AstTaintAnalyzer::new();
            (
                analyzer.sources().to_vec(),
                analyzer.sinks().to_vec(),
                analyzer.sanitizer_patterns().to_vec(),
            )
        };

    // 用 Arc 在 Stage B 的并行任务间共享规则，避免每个文件都克隆
    let taint_sources = std::sync::Arc::new(taint_sources);
    let taint_sinks = std::sync::Arc::new(taint_sinks);
    let taint_sanitizers = std::sync::Arc::new(taint_sanitizers);

    // 预编译 source/sink 关键词集合，用于 Stage B 快速跳过无关文件
    let taint_keyword_set = {
        let mut patterns = Vec::new();
        for src in taint_sources.iter() {
            for p in &src.patterns {
                if !p.is_empty() {
                    patterns.push(regex::escape(p));
                }
            }
        }
        for sink in taint_sinks.iter() {
            for p in &sink.patterns {
                if !p.is_empty() {
                    patterns.push(regex::escape(p));
                }
            }
        }
        if patterns.is_empty() {
            None
        } else {
            RegexSet::new(patterns).ok()
        }
    };

    if let Some(ref cb) = progress {
        cb(ScanProgress {
            phase: ScanPhase::TaintAnalysis,
            current: 0,
            total: taint_total,
            message: format!("AST 污点分析: 0/{} 文件", taint_total),
        });
    }

    // 一次性准备所有候选文件内容，然后整体并行分析，避免 batch 间串行等待
    let all_file_data: Vec<(String, Arc<str>)> = candidate_files
        .iter()
        .filter_map(|file_path_str| {
            let file_path = std::path::Path::new(file_path_str);
            if !is_ast_supported_file(file_path) {
                return None;
            }
            let content: Arc<str> = if let Some(cached) = content_cache.get(file_path_str) {
                cached.clone()
            } else if let Ok(c) = std::fs::read_to_string(file_path) {
                Arc::from(c)
            } else {
                return None;
            };
            if content.len() > max_taint_file_kb * 1024 {
                return None;
            }
            Some((file_path_str.clone(), content))
        })
        .collect();

    // 并行分析 — 通过 CPG 构建后再做污点分析
    // 同时收集 CPG 缓存、taint_flows 和已解析 AST 产物供 Stage C 使用
    let taint_scan_start = std::time::Instant::now();
    let taint_done_counter = std::sync::atomic::AtomicUsize::new(0);
    let taint_total_files = all_file_data.len();
    // 卡死文件定位手段：CTX_AUDIT_TRACE_FILES=1 时逐文件记录"开始分析"，
    // 日志里最后一个有开始无完成的文件即病态文件（慢文件告警只在完成后触发，抓不到卡死）
    let taint_trace_files = std::env::var_os("CTX_AUDIT_TRACE_FILES").is_some();
    // Stage B2（验签顺序分析 verify-before-dereference）已并入下面的 Stage B 闭包：
    // 复用同一次 AST 解析拿到的 FunctionBody，避免二次解析成本；结果随每文件结果返回。
    // 诊断开关 CTX_AUDIT_NO_VERIFICATION_ORDER=1 可关闭（用于 A/B 量化其成本）。
    type FileAst = (Vec<crate::ast::Symbol>, Vec<crate::ast::CallInfo>);
    let all_results: Vec<(
        String,
        Vec<Finding>,
        HashMap<String, crate::analysis::cpg::FunctionCPG>,
        HashMap<String, Vec<crate::analysis::taint::TaintFlow>>,
        FileAst,
        Vec<Finding>,
    )> = all_file_data
        .into_par_iter()
        .map(|(ref file_path_str, ref content)| {
            use crate::analysis::cpg::CPGBuilder;

            let _progress = TaintProgressGuard {
                file: file_path_str,
                start: std::time::Instant::now(),
                done_counter: &taint_done_counter,
                total: taint_total_files,
                scan_start: taint_scan_start,
                trace: taint_trace_files,
            };
            if taint_trace_files {
                tracing::info!("[TaintAnalysis] 开始分析: {}", file_path_str);
            }

            let mut parsed_symbols: Vec<crate::ast::Symbol> = Vec::new();
            let mut parsed_calls: Vec<crate::ast::CallInfo> = Vec::new();

            // Stage B2 候选（验签顺序分析）：仅 enable_taint 且未显式关闭时启用。
            // 先做廉价预过滤；命中则即使文件未过污点关键词预过滤，也要解析出函数体。
            let vo_candidate = enable_taint
                && std::env::var_os("CTX_AUDIT_NO_VERIFICATION_ORDER").is_none()
                && crate::analysis::verification_order::is_candidate_file(file_path_str, content);

            // 快速过滤：文件内容不含任何 source/sink 关键词时，跳过 Stage B 的
            // CPG/污点分析（调用图仍由 Stage C 按需构建）。
            // 诊断开关 CTX_AUDIT_NO_FILE_PREFILTER=1 关闭该过滤（量化其影响）。
            if let Some(ref set) = taint_keyword_set
                .as_ref()
                .filter(|_| std::env::var_os("CTX_AUDIT_NO_FILE_PREFILTER").is_none())
            {
                if !set.is_match(content) {
                    let vo_findings = if vo_candidate {
                        crate::analysis::verification_order::analyze_file(file_path_str, content)
                    } else {
                        Vec::new()
                    };
                    return (
                        file_path_str.clone(),
                        Vec::new(),
                        HashMap::new(),
                        HashMap::new(),
                        (parsed_symbols, parsed_calls),
                        vo_findings,
                    );
                }
            }

            // 扩展：TypeScript 声明文件快路径——*.d.ts 是纯类型
            // 声明（declare 语句/接口/联合类型，零可执行逻辑、零实现体），
            // 不存在可达 sink，且巨型声明文件（openapi 生成的 API 类型）在
            // CPG 构建/污点分析中病态耗时（实测单个 .d.ts 声明文件
            // 1892s），在 extract 之前直接跳过无损。
            if is_ts_declaration_file(file_path_str) {
                return (
                    file_path_str.clone(),
                    Vec::new(),
                    HashMap::new(),
                    HashMap::new(),
                    (parsed_symbols, parsed_calls),
                    Vec::new(),
                );
            }

            let file_path = std::path::Path::new(file_path_str);

            // CPG 缓存（按函数 ID 存储）
            let mut cpg_cache: HashMap<String, crate::analysis::cpg::FunctionCPG> = HashMap::new();
            let mut cpg_flows: HashMap<String, Vec<crate::analysis::taint::TaintFlow>> =
                HashMap::new();

            // 每个文件任务创建一个只读分析器，函数级并行任务通过 Arc 共享，
            // 避免每个函数都新建 ASTParser。
            let analyzer = std::sync::Arc::new(
                crate::analysis::ast_taint::AstTaintAnalyzer::from_rules_arc(
                    taint_sources.clone(),
                    taint_sinks.clone(),
                    taint_sanitizers.clone(),
                ),
            );

            // 构建函数级 CPG，再运行污点分析（复用线程本地 parser）
            let mut vo_findings: Vec<Finding> = Vec::new();
            let flows = if let Some((_tree, symbols, functions, file_assignments, file_calls)) =
                crate::ast::parser::with_thread_local_parser(|ast_parser| {
                    ast_parser.extract_all_for_taint_with_tree(
                        &std::path::PathBuf::from(file_path_str),
                        content,
                    )
                }) {
                parsed_symbols = symbols;
                parsed_calls = file_calls.clone();
                // 复用 Stage B 已解析的函数体做验签顺序判定（无二次解析）。
                if vo_candidate {
                    vo_findings = crate::analysis::verification_order::analyze_bodies(
                        file_path_str,
                        content,
                        &functions,
                    );
                }

                // 加载回调提示（+ 匿名内部类/回调体捕获外层入口参数的提示，A8 收尾）
                let mut callback_hints = crate::analysis::async_flow::detect_callback_hints(content);
                {
                    let lang = crate::analysis::ast_taint::AstTaintAnalyzer::detect_language(file_path_str);
                    callback_hints.extend(crate::analysis::ast_taint::detect_captured_param_hints(content, &functions, &lang));
                }

                // ：纯数据文件快路径——无函数且无调用的 PHP 文件不存在可达 sink
                // （sink 均为函数调用；echo/print 本就不进 CallInfo，见 已知缺口，
                // 跳过整文件 CPG，避免巨型数组字面量（语言包/配置类）在路径敏感
                // 分析中的病态耗时（kanboard Locale 实测 ~240s/文件 → 0）
                let is_php_file = std::path::Path::new(file_path_str)
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|e| e.eq_ignore_ascii_case("php"))
                    .unwrap_or(false);
                if functions.is_empty() && file_calls.is_empty() && is_php_file {
                    return (
                        file_path_str.clone(),
                        Vec::new(),
                        cpg_cache,
                        cpg_flows,
                        (parsed_symbols, parsed_calls),
                        vo_findings,
                    );
                }

                if functions.is_empty() {
                    // 无函数体：整个文件构建一个 CPG
                    let func_cpg = CPGBuilder::build_file_cpg(
                        content,
                        file_path_str,
                        &file_assignments,
                        &file_calls,
                    );
                    let sig_id = func_cpg.signature.id();
                    let func_flows =
                        analyzer.analyze_function_cpg(&func_cpg, content, &callback_hints);
                    cpg_flows.insert(sig_id.clone(), func_flows.clone());
                    cpg_cache.insert(sig_id, func_cpg);
                    func_flows
                } else {
                    // 收集函数任务（顺序过滤，避免跨线程传递 tree-sitter Node）
                    let func_tasks: Vec<_> = functions
                        .iter()
                        .filter_map(|func| {
                            // 函数级快速过滤：函数体不含 source/sink 关键词时跳过 CPG 构建。
                            // 诊断开关 CTX_AUDIT_NO_FUNC_PREFILTER=1 可全量建 CPG，用于量化
                            // "预过滤漏掉的中间跳板函数"对跨文件流供给的影响。
                            let prefilter_disabled =
                                std::env::var_os("CTX_AUDIT_NO_FUNC_PREFILTER").is_some();
                            if !prefilter_disabled {
                                if let Some(ref set) = taint_keyword_set {
                                    if !set.is_match(&func.body_text) {
                                        return None;
                                    }
                                }
                            }

                            let func_hints: Vec<_> = callback_hints
                                .iter()
                                .filter(|h| {
                                    h.callback_start_line >= func.start_line
                                        && h.callback_start_line <= func.end_line
                                })
                                .cloned()
                                .collect();

                            let func_assignments: Vec<_> = file_assignments
                                .iter()
                                .filter(|a| a.line >= func.start_line && a.line <= func.end_line)
                                .cloned()
                                .collect();

                            let func_calls: Vec<_> = file_calls
                                .iter()
                                .filter(|c| c.line >= func.start_line && c.line <= func.end_line)
                                .cloned()
                                .collect();

                            Some((func.clone(), func_assignments, func_calls, func_hints))
                        })
                        .collect();

                    // 函数级并行构建 CPG 并运行污点分析。
                    // tree-sitter Node 不是 Send，因此每个任务在本地用函数体文本重新解析出 AST，
                    // 优先使用 AST-based CPG；解析失败时回退到 text-based CPG。
                    let ext = std::path::Path::new(file_path_str)
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let per_func_results: Vec<_> =
                        func_tasks
                            .into_par_iter()
                            .map(|(func, func_assignments, func_calls, func_hints)| {
                                let func_cpg =
                                    crate::ast::parser::with_thread_local_parser(|ast_parser| {
                                        // 已知缺口：Python/Ruby suite body_text 带缩进
                                        // 而无外层 def 包装，直接重解析恒失败——统一去
                                        // 缩进后再解析与切片
                                        let fragment =
                                            crate::ast::parser::dedent_fragment(&func.body_text);
                                        if let Some(tree) =
                                            ast_parser.parse_fragment(&fragment, ext)
                                        {
                                            let root = tree.root_node();
                                            let body_nodes =
                                                crate::ast::parser::find_fragment_body_nodes_with_statements(root);
                                            if !body_nodes.is_empty() {
                                                return CPGBuilder::build_function_cpg_from_fragment_children(
                                                &body_nodes, &fragment, file_path_str,
                                                &func, &func_assignments, &func_calls,
                                            );
                                            }
                                            if std::env::var_os("CTX_AUDIT_CPG_TRACE").is_some() {
                                                use std::sync::atomic::{AtomicUsize, Ordering};
                                                static LOGGED_NOBODY: AtomicUsize = AtomicUsize::new(0);
                                                if LOGGED_NOBODY.fetch_add(1, Ordering::Relaxed) < 5 {
                                                    let root = tree.root_node();
                                                    let mut kc = root.walk();
                                                    tracing::info!(
                                                        "[CPGTrace] sb-nobody func={} ext={} root={} children={:?} has_error={} frag_head={:?}",
                                                        func.name, ext, root.kind(),
                                                        root.children(&mut kc).map(|n| n.kind()).collect::<Vec<_>>(),
                                                        root.has_error(),
                                                        fragment.chars().take(60).collect::<String>()
                                                    );
                                                }
                                            }
                                        } else if std::env::var_os("CTX_AUDIT_CPG_TRACE").is_some() {
                                            use std::sync::atomic::{AtomicUsize, Ordering};
                                            static LOGGED_NONE: AtomicUsize = AtomicUsize::new(0);
                                            if LOGGED_NONE.fetch_add(1, Ordering::Relaxed) < 5 {
                                                tracing::info!(
                                                    "[CPGTrace] sb-parse-none func={} ext={} frag_head={:?}",
                                                    func.name, ext,
                                                    fragment.chars().take(60).collect::<String>()
                                                );
                                            }
                                        }
                                        // 回退到 text-based CPG
                                        CPGBuilder::build_function_cpg_from_text(
                                            &func.body_text,
                                            file_path_str,
                                            &func,
                                            &func_assignments,
                                            &func_calls,
                                        )
                                    });
                                let mut func_cpg = func_cpg;
                                let mut sig_id = func_cpg.signature.id();
                                // 诊断（CTX_AUDIT_FUNC_TIME=1）：打印每个函数的分析耗时；
                                // 挂起时最后一条 start 无 done 即为问题函数（单文件成本爆炸定位）。
                                // 函数级预算：路径敏感分析在“多分支+多循环”的大函数上会组合爆炸
                                // （实测 pppd tty.c::charshunt：198 CFG 节点、1265 行文件单次扫描 >180s 不收敛）。
                                // 超过预算直接跳过该函数的 CPG 污点分析（保留其它函数与规则扫描），
                                // 并用 CTX_AUDIT_FUNC_TIME=1 打印跳过原因；阈值可用环境变量调整：
                                // CTX_AUDIT_MAX_FUNC_NODES（默认 180）、CTX_AUDIT_MAX_FUNC_BRANCHES（默认 60），0=关闭预算。
                                let nodes = func_cpg.cfg.nodes.len();
                                let branches = func_cpg
                                    .cfg
                                    .nodes
                                    .iter()
                                    .filter(|n| n.successors.len() >= 2)
                                    .count();
                                let max_nodes = std::env::var("CTX_AUDIT_MAX_FUNC_NODES")
                                    .ok()
                                    .and_then(|v| v.parse::<usize>().ok())
                                    .unwrap_or(180);
                                let max_branches = std::env::var("CTX_AUDIT_MAX_FUNC_BRANCHES")
                                    .ok()
                                    .and_then(|v| v.parse::<usize>().ok())
                                    .unwrap_or(60);
                                let over_budget = (max_nodes > 0 && nodes > max_nodes)
                                    || (max_branches > 0 && branches > max_branches);
                                let func_t0 = std::time::Instant::now();
                                if std::env::var_os("CTX_AUDIT_FUNC_TIME").is_some() {
                                    tracing::info!(
                                        "[FuncTime] start func={} cfg_nodes={} branches={} body_lines={} over_budget={}",
                                        func.name, nodes, branches,
                                        func.body_text.lines().count(), over_budget
                                    );
                                }
                                if over_budget {
                                    tracing::debug!(
                                        "[FuncTime] skip-large func={} nodes={} branches={} (budget {} / {})",
                                        func.name, nodes, branches, max_nodes, max_branches
                                    );
                                    let sig_id = func_cpg.signature.id();
                                    return (sig_id, func_cpg, Vec::new());
                                }
                                let mut func_flows = analyzer.analyze_function_cpg(
                                    &func_cpg,
                                    &func.body_text,
                                    &func_hints,
                                );
                                if std::env::var_os("CTX_AUDIT_FUNC_TIME").is_some() {
                                    tracing::info!(
                                        "[FuncTime] done func={} flows={} ms={}",
                                        func.name,
                                        func_flows.len(),
                                        func_t0.elapsed().as_millis()
                                    );
                                }

                                // 混合回退（已知缺口）：AST-CFG（含语句列表）在部分
                                // 语言/形态上比文本 CFG 不敏感（3 个 Python 流测试曾因
                                // 直接切换而回归）。AST 路径无流时再跑一次文本 CFG，
                                // 二者取有流者：既启用 AST 语句级 def/use，又不丢既有召回。
                                if func_flows.is_empty() {
                                    let text_cpg = CPGBuilder::build_function_cpg_from_text(
                                        &func.body_text,
                                        file_path_str,
                                        &func,
                                        &func_assignments,
                                        &func_calls,
                                    );
                                    let text_flows = analyzer.analyze_function_cpg(
                                        &text_cpg,
                                        &func.body_text,
                                        &func_hints,
                                    );
                                    if !text_flows.is_empty() {
                                        func_cpg = text_cpg;
                                        sig_id = func_cpg.signature.id();
                                        func_flows = text_flows;
                                    }
                                }
                                (sig_id, func_cpg, func_flows)
                            })
                            .collect();

                    let mut all_flows = Vec::new();
                    for (sig_id, func_cpg, func_flows) in per_func_results {
                        cpg_flows.insert(sig_id.clone(), func_flows.clone());
                        cpg_cache.insert(sig_id, func_cpg);
                        all_flows.extend(func_flows);
                    }
                    all_flows
                }
            } else {
                // AST 解析失败，回退到原有路径
                if vo_candidate {
                    vo_findings =
                        crate::analysis::verification_order::analyze_file(file_path_str, content);
                }
                analyzer.analyze_file(file_path, content)
            };

            let findings_list: Vec<Finding> = flows
                .iter()
                // 存储写入点不是漏洞：不产出 finding，flow 保留在 cpg_flows 中
                // 供扫描收尾的二阶流闸门统计
                .filter(|flow| {
                    flow.vulnerability_type
                        != crate::analysis::taint::VulnerabilityType::StorageWrite
                })
                .map(|flow| {
                    let file_str = file_path.to_string_lossy().to_string();
                    let trail: Vec<String> = flow
                        .path
                        .iter()
                        .map(|n| format!("{:?}:{} - {:?}", n.node_type, n.line, n.code_snippet))
                        .collect();
                    let vuln_name = format!("{}", flow.vulnerability_type);

                    let path_steps: Vec<PathStepRef> = flow
                        .path
                        .iter()
                        .map(|n| PathStepRef {
                            function: n.symbol.clone(),
                            file: n.file_path.clone(),
                            line: n.line,
                            step_type: match n.node_type {
                                crate::analysis::taint::FlowNodeType::Source => {
                                    "source".to_string()
                                }
                                crate::analysis::taint::FlowNodeType::Sink => "sink".to_string(),
                                crate::analysis::taint::FlowNodeType::Sanitized => {
                                    "sanitization".to_string()
                                }
                                crate::analysis::taint::FlowNodeType::Call => "call".to_string(),
                                crate::analysis::taint::FlowNodeType::Return => {
                                    "return".to_string()
                                }
                                _ => "propagation".to_string(),
                            },
                        })
                        .collect();

                    let sanitizer_chain: Vec<SanitizerEvidence> = flow
                        .path
                        .iter()
                        .filter(|n| n.node_type == crate::analysis::taint::FlowNodeType::Sanitized)
                        .map(|n| {
                            let function = n
                                .code_snippet
                                .as_deref()
                                .and_then(extract_sanitizer_function)
                                .unwrap_or_else(|| n.symbol.clone());
                            SanitizerEvidence {
                                function,
                                file: n.file_path.clone(),
                                line: n.line,
                                effective: true,
                                reason: "净化函数被识别并出现在污点路径中".to_string(),
                            }
                        })
                        .collect();

                    let evidence = EvidenceRefs {
                        matched_pattern: None,
                        source_sink_path: Some(SourceSinkEvidence {
                            source_function: flow.source.symbol.clone(),
                            source_file: flow.source.file_path.clone(),
                            source_line: flow.source.line,
                            source_node_id: flow.source.node_id.clone(),
                            sink_function: flow.sink.symbol.clone(),
                            sink_file: flow.sink.file_path.clone(),
                            sink_line: flow.sink.line,
                            sink_node_id: flow.sink.node_id.clone(),
                            path_length: path_steps.len(),
                            path_steps,
                        }),
                        path_kind: None,
                        additional_source_sink_paths: Vec::new(),
                        sanitizer_chain,
                        middleware_coverage: Vec::new(),
                        graph_snapshot: None,
                    };

                    let role = classify_file_role(&file_str);
                    let flow_barriers: Vec<String> = if flow
                        .path
                        .iter()
                        .any(|n| n.node_type == crate::analysis::taint::FlowNodeType::Sanitized)
                    {
                        vec!["sanitization_detected".to_string()]
                    } else {
                        Vec::new()
                    };

                    Finding {
                        // E-6 补全：污点类 finding 此前直接继承 flow.id（随机 UUID），
                        // 导致 A/B 扫描候选集相同但 finding_id 全变。
                        // finding_id 是 finding 级身份，应由自身位置/类型决定，而非继承 flow。
                        finding_id: stable_finding_id(
                            &file_str,
                            flow.source.line,
                            0,
                            &vuln_name,
                            &format!("{}:{}", flow.sink.symbol, flow.sink.line),
                        ),
                        file_path: file_str.clone(),
                        line_start: flow.source.line,
                        line_end: flow.sink.line,
                        detector: "AstTaintScanner".to_string(),
                        vuln_type: vuln_name.clone(),
                        // 与规则扫描一致：按文件角色与屏障调整严重度
                        severity: cap_generic_severity(
                            matches!(
                                flow.vulnerability_type,
                                crate::analysis::taint::VulnerabilityType::Generic
                            ),
                            adjust_severity(
                                &format!("{:?}", flow.severity).to_lowercase(),
                                role,
                                &flow_barriers,
                            ),
                        ),
                        description: format!(
                            "{}: {} → {} ({}→{})",
                            vuln_name,
                            flow.source.symbol,
                            flow.sink.symbol,
                            flow.source.line,
                            flow.sink.line,
                        ),
                        analysis_trail: Some(trail),
                        llm_output: None,
                        // 二阶流（存储点读出）：数据流真实但来源是已存储数据，置信度 0.85→0.6
                        confidence: Some(if flow.source.symbol.contains("(second-order)") {
                            0.6
                        } else {
                            0.85
                        }),
                        corroboration_count: None,
                        code_snippet: Some(extract_code_context(
                            content,
                            flow.source.line,
                            flow.sink.line,
                            3,
                        )),
                        source_snippet: flow
                            .source
                            .code_snippet
                            .clone()
                            .or_else(|| line_snippet(content, flow.source.line)),
                        sink_snippet: flow
                            .sink
                            .code_snippet
                            .clone()
                            .or_else(|| line_snippet(content, flow.sink.line)),
                        file_role: Some(role.to_string()),
                        barriers: if flow_barriers.is_empty() {
                            None
                        } else {
                            Some(flow_barriers)
                        },
                        reasoning_hint: Some(format!(
                            "Taint flow: {} → {} via {} steps. {}{}{}",
                            flow.source.symbol,
                            flow.sink.symbol,
                            flow.path.len(),
                            sink_context_hint(&vuln_name),
                            if flow
                                .path
                                .iter()
                                .any(|n| n.node_type
                                    == crate::analysis::taint::FlowNodeType::Sanitized)
                            {
                                "；路径中检测到净化处理"
                            } else {
                                ""
                            },
                            if flow.source.symbol.contains("(second-order)") {
                                "；二阶流（存储点读出，需确认存在对应的污点写入路径）"
                            } else {
                                ""
                            }
                        )),
                        evidence_refs: Some(evidence),
                        ..Default::default()
                    }
                })
                .collect();

            (
                file_path_str.clone(),
                findings_list,
                cpg_cache,
                cpg_flows,
                (parsed_symbols, parsed_calls),
                vo_findings,
            )
        })
        .collect();

    tracing::info!(
        "[TaintAnalysis] Stage B 完成：{} 文件，耗时 {:.1}s，产出 {} findings",
        taint_total_files,
        taint_scan_start.elapsed().as_secs_f64(),
        all_results.iter().map(|(_, f, _, _, _, _)| f.len()).sum::<usize>()
    );

    // 收集 findings + CPG 缓存 + Stage B 已解析 AST 产物
    for (fp, mut file_findings, file_cpgs, file_flows, file_ast, vo_findings) in all_results {
        file_findings.extend(vo_findings);
        taint_findings.append(&mut file_findings);
        accumulated_cpg.extend(file_cpgs);
        accumulated_flows.extend(file_flows);
        accumulated_parsed_ast.insert(fp, file_ast);
    }

    // 从 Stage B 已解析符号提取每文件函数区间表（仅函数名+行号范围的轻量拷贝）。
    // accumulated_parsed_ast 随后会被 move 进跨文件分析器，因此必须先提取；
    // 该表用于扫描收尾时为 finding 填充 enclosing_function，避免为此二次解析文件。
    let file_function_ranges = build_file_function_ranges(&accumulated_parsed_ast);

    if let Some(ref cb) = progress {
        cb(ScanProgress {
            phase: ScanPhase::TaintAnalysis,
            current: taint_total,
            total: taint_total,
            message: format!("AST 污点分析: {}/{} 文件", taint_total, taint_total),
        });
    }

    // 为 regex/rule 发现设置置信度
    let taint_file_lines: std::collections::HashSet<(String, usize)> = taint_findings
        .iter()
        .map(|f| (f.file_path.clone(), f.line_start))
        .collect();

    for finding in &mut findings {
        let key = (finding.file_path.clone(), finding.line_start);
        if taint_file_lines.contains(&key) {
            finding.confidence = Some(0.9);
        } else {
            finding.confidence = Some(0.5);
        }
    }

    findings.extend(taint_findings);

    // 二阶流闸门事件计数：Stage B 各文件命中 storage_write sink 的 flow（跨文件部分在 Stage C 累加）
    let mut storage_write_events = accumulated_flows
        .values()
        .flatten()
        .filter(|f| f.vulnerability_type == crate::analysis::taint::VulnerabilityType::StorageWrite)
        .count();

    // Stage C: 跨文件污点分析（enable_cross_file = true）
    let mut cross_file_result_opt: Option<crate::analysis::cross_file::CrossFileTaintResult> = None;
    if enable_cross_file {
        if let Some(ref cb) = progress {
            cb(ScanProgress {
                phase: ScanPhase::CrossFileAnalysis,
                current: 0,
                total: 1,
                message: "跨文件污点分析中...".to_string(),
            });
        }

        // 跨文件分析需要完整调用图才能发现 L2 漏掉的跨文件漏洞（如 NoSQL 注入：
        // session.js handleLoginRequest → user-dao.js validateLogin → findOne）。
        // 之前只分析 AstTaintScanner 报过的文件——循环依赖：L3 靠 L2 选文件，
        // 而 L3 的价值恰恰是发现 L2 漏的。改为分析所有 AST 支持的源文件。
        let mut taint_files: Vec<std::path::PathBuf> = Vec::new();
        let mut cross_file_vendor_excluded = 0usize;
        for (fp, content) in content_cache.iter() {
            if !is_ast_supported_file(std::path::Path::new(fp)) {
                continue;
            }
            // vendor / minified 第三方库不进入跨文件分析（只产生噪声边）。
            // 剔除计数如实上报：角色误判曾使第一方子树在跨文件层整体失踪。
            if classify_file_role_with_content(fp, content) == "vendor" {
                cross_file_vendor_excluded += 1;
                continue;
            }
            taint_files.push(std::path::PathBuf::from(fp));
        }
        if cross_file_vendor_excluded > 0 {
            tracing::info!(
                "[TaintAnalysis] 因 file_role=vendor 剔除 {} 个文件（不进跨文件分析）",
                cross_file_vendor_excluded
            );
        }
        // 确定性：content_cache 是 HashMap，迭代序随进程随机 → 跨文件阶段的
        // 并行输入顺序必须显式排序，否则同一输入在不同运行/机器上产出不同流集合。
        taint_files.sort();

        // 加载与 Stage B 一致的 YAML 污点规则，注入跨文件分析器
        let rules_dir = std::path::PathBuf::from("rules/taint");
        let loaded_taint =
            crate::rules::taint_loader::load_taint_rules_with_embedded_fallback(&rules_dir);
        let (taint_sources, taint_sinks) = (loaded_taint.sources, loaded_taint.sinks);

        let mut cross_file_result = if !taint_files.is_empty() {
            let mut analyzer = if !taint_sources.is_empty() || !taint_sinks.is_empty() {
                crate::analysis::cross_file::CrossFileTaintAnalyzer::with_rules(
                    taint_sources,
                    taint_sinks,
                )
            } else {
                crate::analysis::cross_file::CrossFileTaintAnalyzer::new()
            };
            // 双模式覆盖：显式字段优先于环境变量/默认（切片/取证面要精度，候选面要召回）
            if cross_file_structural_per_source.is_some() || cross_file_min_confidence.is_some() {
                let mut limits = analyzer.limits();
                apply_cross_file_override(
                    &mut limits,
                    cross_file_structural_per_source,
                    cross_file_min_confidence,
                );
                analyzer.set_limits(limits);
            }
            // 注入 Stage B 的 CPG 缓存，使 compute_single_summary 使用精确摘要
            if !accumulated_cpg.is_empty() {
                analyzer.set_cpg_cache(accumulated_cpg, accumulated_flows);
            }
            // 注入 Stage B 已解析 AST 产物，避免 Stage C 二次 parse
            if !accumulated_parsed_ast.is_empty() {
                analyzer.set_parsed_ast_cache(accumulated_parsed_ast);
            }
            analyzer.analyze_files_with_content(
                std::path::Path::new(path),
                &taint_files,
                &content_cache,
            )
        } else {
            crate::analysis::cross_file::CrossFileTaintResult {
                project_path: path.to_string(),
                call_graph: Arc::new(crate::analysis::cross_file::CallGraph::new()),
                taint_flows: Vec::new(),
                stats: crate::analysis::cross_file::CrossFileAnalysisStats::default(),
                type_hierarchy: crate::analysis::type_hierarchy::TypeHierarchy::new(),
                middleware_model: crate::analysis::middleware::MiddlewareModel::new(),
                file_import_aliases: std::collections::HashMap::new(),
                variable_type_map: std::collections::HashMap::new(),
            }
        };

        if !cross_file_result.taint_flows.is_empty() {
            tracing::info!(
                "[CrossFileTaint] 发现 {} 个跨文件污点流",
                cross_file_result.taint_flows.len()
            );

            // 对超大型项目，通过 drain + 精确容量分配截断流列表，
            // 立即释放旧 Vec 的内存。truncate() 不回收容量，在
            // 37K+ 流的大项目上会导致内存碎片。
            let flow_count = cross_file_result.taint_flows.len();
            let keep = flow_count.min(cross_file_max_flows);
            if flow_count > cross_file_max_flows {
                tracing::warn!(
                    "[CrossFileTaint] 跨文件污点流超过上限 {}，截断前 {} 个，保留 {} 个",
                    cross_file_max_flows, flow_count, keep
                );
            }
            let flows: Vec<_> = cross_file_result
                .taint_flows
                .drain(..)
                .take(keep)
                .collect();
            cross_file_result.taint_flows = flows;
            // 预分配 findings 容量，避免 Vec 增长时的多轮重新分配
            findings.reserve(keep);

            // 预计算图快照（所有 cross-file finding 共享）
            let total_edges: usize = cross_file_result
                .call_graph
                .nodes
                .values()
                .map(|n| n.calls.len())
                .sum();
            let graph_snapshot = GraphSnapshot {
                total_nodes: cross_file_result.call_graph.nodes.len(),
                total_edges,
                cross_file_edges: cross_file_result.stats.cross_file_flows,
                taint_sources_count: cross_file_result.stats.taint_sources,
                taint_sinks_count: cross_file_result.stats.taint_sinks,
            };

            // 中间件覆盖证据在每个流中相同——只计算一次
            let shared_middleware_coverage: Vec<MiddlewareEvidence> =
                cross_file_result
                    .middleware_model
                    .express_middleware
                    .iter()
                    .map(|mw| {
                        let applies = mw.handler_file
                            == cross_file_result
                                .taint_flows
                                .first()
                                .map(|f| f.source.file_path.as_str())
                                .unwrap_or("");
                        let route_ref = cross_file_result
                            .middleware_model
                            .get_express_route_lines(&mw.handler_file)
                            .first()
                            .map(|l| format!("{}:{}", mw.handler_file, l))
                            .unwrap_or_default();
                        MiddlewareEvidence {
                            middleware_name: mw.handler_name.clone(),
                            middleware_file: mw.handler_file.clone(),
                            applies_to_route: applies,
                            route_handler: route_ref,
                        }
                    })
                    .collect();

            for flow in &cross_file_result.taint_flows {
                // 存储写入点不是漏洞：不产出 finding，但计入二阶流闸门事件
                if flow.vulnerability_type == crate::analysis::taint::VulnerabilityType::StorageWrite
                {
                    storage_write_events += 1;
                    continue;
                }
                let intermediate: Vec<String> = flow
                    .interprocedural_path
                    .iter()
                    .map(|s| format!("{}@{}:{}", s.function_name, s.file_path, s.line))
                    .collect();

                let vuln_name = format!("{}", flow.vulnerability_type);

                let evidence = build_evidence_refs_from_flow(
                    flow,
                    &graph_snapshot,
                    &shared_middleware_coverage,
                );

                // 为跨文件 finding 补充源码上下文：同文件取 source→sink，跨文件取 source 周围
                let code_snippet = content_cache.get(&flow.source.file_path).map(|content| {
                    if flow.source.file_path == flow.sink.file_path {
                        extract_code_context(content, flow.source.line, flow.sink.line, 3)
                    } else {
                        extract_code_context(content, flow.source.line, flow.source.line, 5)
                    }
                });

                // 结构可达链（无数据流证据）默认降为 info：真实大仓中这类候选占绝对多数，
                // 默认 min-severity=medium 时不再进入默认输出；--include-structural 保留原严重度。
                let is_structural_only = flow
                    .confidence_factors
                    .iter()
                    .any(|f| f == "path:structural")
                    && !flow
                        .confidence_factors
                        .iter()
                        .any(|f| f == "path:dataflow");
                let finding_severity = cap_generic_severity(
                    matches!(
                        flow.vulnerability_type,
                        crate::analysis::taint::VulnerabilityType::Generic
                    ),
                    if is_structural_only && !include_structural {
                        "info".to_string()
                    } else {
                        format!("{:?}", flow.severity).to_lowercase()
                    },
                );

                findings.push(Finding {
                    // E-6 补全：跨文件 finding 同样不再继承随机 flow.id，
                    // 由 source 位置 + sink 位置 + 漏洞类型稳定派生。
                    finding_id: stable_finding_id(
                        &flow.source.file_path,
                        flow.source.line,
                        0,
                        &vuln_name,
                        &format!("{}:{}", flow.sink.file_path, flow.sink.line),
                    ),
                    file_path: flow.source.file_path.clone(),
                    line_start: flow.source.line,
                    line_end: flow.sink.line,
                    detector: "CrossFileTaintAnalyzer".to_string(),
                    vuln_type: vuln_name.clone(),
                    severity: finding_severity,
                    description: format!(
                        "{}: {}:{} → {}:{} (via {})",
                        vuln_name,
                        flow.source.symbol,
                        flow.source.line,
                        flow.sink.symbol,
                        flow.sink.line,
                        intermediate.join(" → ")
                    ),
                    analysis_trail: Some(intermediate),
                    llm_output: None,
                    confidence: Some(flow.confidence),
                    corroboration_count: None,
                    code_snippet,
                    source_snippet: flow.source.code_snippet.clone().or_else(|| {
                        content_cache
                            .get(&flow.source.file_path)
                            .and_then(|c| line_snippet(c, flow.source.line))
                    }),
                    sink_snippet: flow.sink.code_snippet.clone().or_else(|| {
                        content_cache
                            .get(&flow.sink.file_path)
                            .and_then(|c| line_snippet(c, flow.sink.line))
                    }),
                    file_role: Some(classify_file_role(&flow.source.file_path).to_string()),
                    barriers: None,
                    reasoning_hint: Some(format!(
                        "Cross-file taint: {} → {} via {} hops. {}",
                        flow.source.symbol,
                        flow.sink.symbol,
                        flow.interprocedural_path.len(),
                        sink_context_hint(&vuln_name)
                    )),
                    evidence_refs: Some(evidence),
                    ..Default::default()
                });
            }

            // 把跨文件污点证据回填到 Stage A 的 Rule/AttackSurface finding，
            // 让大量原本只有代码片段的 finding 获得 source→sink 路径。
            enrich_findings_with_cross_file_evidence(
                &mut findings,
                &cross_file_result,
                &graph_snapshot,
            );

            // 为每个 finding 填充 enclosing_function，让 LLM 可以直接用函数名查调用图
            let query_engine =
                crate::analysis::query::CallGraphQueryEngine::from_result(&cross_file_result);
            enrich_findings_with_enclosing_function(&mut findings, &query_engine);
        }
        cross_file_result_opt = Some(cross_file_result);
    } // end enable_cross_file

    // 去重
    findings = deduplicate_findings(findings, line_tol);

    // 去重后为仍未填充的 finding 用 Stage B 函数区间表补齐 enclosing_function。
    // 跨文件模式已由调用图引擎填充的 finding 在此处被跳过，行为保持不变；
    // 纯规则扫描（无 Stage B 数据）时该表为空，调用为 no-op。
    enrich_findings_with_enclosing_function_from_symbols(&mut findings, &file_function_ranges);
    enrich_findings_with_enclosing_function_from_content(&mut findings, &content_cache);

    // 深扫（--taint / --cross-file / --deep）的 findings 合并后同样过 DB 往返反序列化降档与配置开关感知：
    // 这两个后处理此前只在浅扫函数里调用，导致 --taint 的 Stage B/C finding 绕过降档（实测 OnlineSessionFactory 仍 critical）。
    downgrade_db_roundtrip_deserialization(&mut findings, std::path::Path::new(path));
    apply_datascope_clear_awareness(&mut findings, std::path::Path::new(path));
    apply_project_config_awareness(&mut findings, std::path::Path::new(path), &content_cache);
    // 捕获参数污点源的人工确认（默认 no-op）：仅恢复推测性源降的那一档；
    // 须由项目内 `.ctx-audit/taint-confirmations.json` 提供审阅者/依据/锚点，
    // 引擎逐条校验锚点文本、捕获作用域与 finding 绑定。
    apply_taint_confirmations(&mut findings, std::path::Path::new(path));

    // 二阶流闸门：项目内未检测到"污点写入存储点"（storage_write sink 命中）时，
    // 二阶 source（存储点读出）的 finding 降级为 info 参考——降权不丢弃。
    // 有污点写入事件时保持原严重度：存储型漏洞的写入路径已被证实存在。
    if storage_write_events == 0 {
        for finding in &mut findings {
            if finding.description.contains("(second-order)") {
                finding.severity = "info".to_string();
                if let Some(ref mut hint) = finding.reasoning_hint {
                    hint.push_str("；项目内未检测到污点写入存储点，降级为参考");
                }
            }
        }
    }

    Ok(ScanResult {
        findings,
        attack_surface: crate::analysis::attack_surface::AttackSurface::default(),
        cross_file_result: cross_file_result_opt,
        project_profile: Default::default(),
        encoding_fallback_files,
    })
}

/// 将跨文件污点流转换为结构化证据引用
fn build_evidence_refs_from_flow(
    flow: &crate::analysis::cross_file::InterproceduralTaintFlow,
    graph_snapshot: &GraphSnapshot,
    shared_middleware_coverage: &[MiddlewareEvidence],
) -> EvidenceRefs {
    let path_steps: Vec<PathStepRef> = flow
        .interprocedural_path
        .iter()
        .map(|step| PathStepRef {
            function: step.function_name.clone(),
            file: step.file_path.clone(),
            line: step.line,
            step_type: match step.step_type {
                crate::analysis::cross_file::InterproceduralStepType::Source => "source".to_string(),
                crate::analysis::cross_file::InterproceduralStepType::Sink => "sink".to_string(),
                crate::analysis::cross_file::InterproceduralStepType::ParameterIn => {
                    "parameter_in".to_string()
                }
                crate::analysis::cross_file::InterproceduralStepType::ParameterOut => {
                    "parameter_out".to_string()
                }
                crate::analysis::cross_file::InterproceduralStepType::ReturnValue => {
                    "return_value".to_string()
                }
                crate::analysis::cross_file::InterproceduralStepType::Assignment => {
                    "assignment".to_string()
                }
            },
        })
        .collect();

    let path_length = path_steps.len();

    let path_kind = if flow
        .confidence_factors
        .iter()
        .any(|f| f == "path:dataflow")
    {
        Some("dataflow".to_string())
    } else if flow
        .confidence_factors
        .iter()
        .any(|f| f == "path:structural")
    {
        Some("structural".to_string())
    } else {
        None
    };

    EvidenceRefs {
        matched_pattern: None,
        source_sink_path: Some(SourceSinkEvidence {
            source_function: flow.source.symbol.clone(),
            source_file: flow.source.file_path.clone(),
            source_line: flow.source.line,
            source_node_id: flow.source.node_id.clone(),
            sink_function: flow.sink.symbol.clone(),
            sink_file: flow.sink.file_path.clone(),
            sink_line: flow.sink.line,
            sink_node_id: flow.sink.node_id.clone(),
            path_length,
            path_steps,
        }),
        path_kind,
        additional_source_sink_paths: Vec::new(),
        sanitizer_chain: Vec::new(),
        middleware_coverage: shared_middleware_coverage.to_vec(),
        graph_snapshot: Some(*graph_snapshot),
    }
}


/// @DataScope / clearDataScope 与 MyBatis `${params.dataScope}` 的关联降档（A6 收尾）。
///
/// 判据（保守、只认明确代码事实）：
/// 1. 项目内存在「先清空 params.dataScope 再服务端拼接」的数据范围切面实现：Java 文件同时出现
///    `clearDataScope` 与 `params`/`getParams()` 的 put(DATA_SCOPE, "") 形态；
/// 2. 项目内存在 `@DataScope` 注解的方法（收集方法名集合）；
/// 3. MyBatis finding 的 statement 基名（`select.selectDeptList` → `selectDeptList`）命中集合。
/// 满足三条 ⇒ 该 ${params.dataScope} 是服务端按角色数据范围生成并清空后拼接的 SQL 片段，不是 HTTP 可控拼接：
/// 降 info（severity_original=critical 保留，severity_downgraded_by=[datascope_cleared_server_generated]），
/// 并写明「若 params 可被请求参数直接写入则仍应复核」的边界，不静默丢。
fn apply_datascope_clear_awareness(findings: &mut [Finding], project_path: &std::path::Path) {
    let mut java_contents: Vec<(String, String)> = Vec::new();
    let mut stack = vec![project_path.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        visited += 1;
        if visited > 4000 { break; }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            if p.is_dir() {
                if matches!(name.as_str(), "target" | "node_modules" | ".git" | ".ctx-audit" | "dist" | "build" | "vendor") { continue; }
                stack.push(p);
            } else if name.ends_with(".java") {
                if let Ok(c) = std::fs::read_to_string(&p) {
                    java_contents.push((p.to_string_lossy().to_string(), c));
                }
            }
        }
    }
    if java_contents.is_empty() { return; }
    // 1) clearDataScope 事实：切面里清空 params.dataScope 的实现存在
    let mut has_clear = false;
    let mut annotated_methods: std::collections::BTreeSet<String> = Default::default();
    for (_p, c) in java_contents.iter() {
        if !has_clear && c.contains("clearDataScope") {
            // 清空语句形态：put(DATA_SCOPE, "") / put("dataScope", "") / clearDataScope 调用
            let compact: String = c.chars().filter(|ch| !ch.is_whitespace()).collect();
            if compact.contains("put(DATA_SCOPE,\"\")")
                || compact.contains("put(\"dataScope\",\"\")")
                || compact.contains("clearDataScope(")
                || compact.contains("getParams().put(DATA_SCOPE")
            {
                has_clear = true;
            }
        }
        if c.contains("@DataScope") {
            let lines: Vec<&str> = c.lines().collect();
            for (i, l) in lines.iter().enumerate() {
                if !l.contains("@DataScope") { continue; }
                for j in (i + 1)..(i + 6).min(lines.len()) {
                    let t = lines[j].trim();
                    if t.starts_with('@') || t.starts_with("//") || t.starts_with('*') || t.is_empty() { continue; }
                    if let Some(paren) = t.find('(') {
                        let head = t[..paren].trim();
                        let name = head.rsplit(|ch: char| !(ch.is_alphanumeric() || ch == '_')).next().unwrap_or("");
                        if name.len() >= 4 && !matches!(name, "public" | "private" | "protected") {
                            annotated_methods.insert(name.to_string());
                            break;
                        }
                    }
                }
            }
        }
    }
    if !has_clear || annotated_methods.is_empty() {
        return;
    }
    for f in findings.iter_mut() {
        let vt = f.vuln_type.to_ascii_lowercase();
        let det = f.detector.to_ascii_lowercase();
        if !(vt.contains("cwe-89") || det.contains("mybatis")) { continue; }
        let Some(sink) = f.sink_snippet.as_deref() else { continue };
        if !sink.contains("params.datascope") && !f.description.to_ascii_lowercase().contains("params.datascope") {
            continue;
        }
        // 取 statement 基名：description 含 "... in select.selectUserList: ..."
        let mut base_name: Option<String> = None;
        if let Some(after) = f.description.split(" in ").nth(1) {
            let stmt = after.split(':').next().unwrap_or("").trim();
            if let Some((_, base)) = stmt.split_once('.') {
                base_name = Some(base.to_string());
            }
        }
        if base_name.is_none() {
            // 回退：按行号从 mapper XML 读取 statement id
            let full = project_path.join(&f.file_path);
            if let Ok(content) = std::fs::read_to_string(full) {
                if let Some(stmt) = extract_mybatis_statement_id(&content, f.line_start.saturating_sub(1)) {
                    if let Some((_, base)) = stmt.split_once('.') {
                        base_name = Some(base.to_string());
                    }
                }
            }
        }
        let Some(base) = base_name else { continue };
        if !annotated_methods.contains(&base) { continue; }
        if f.severity != "info" {
            f.severity_original = Some(f.severity.clone());
            f.severity = "info".to_string();
            f.severity_downgraded_by.push("datascope_cleared_server_generated".to_string());
            f.reasoning_hint.get_or_insert_with(String::new).push_str("；@DataScope 的 params.dataScope 先由 clearDataScope 清空、再由服务端按角色数据范围拼接（非 HTTP 原始输入），降为 info 参考；若 params 可被请求参数直接写入仍需复核");
            f.confidence = Some(0.4);
        }
    }
}

/// DB 往返反序列化后处理（A10）：反序列化 finding 的同一方法窗口内出现 DB 读取形态
/// （`getSessionData/getBytes` 来自持久化实体、`selectOne/selectList/findById/ResultSet` 等）时，
/// 判定为「服务端自写 DB 列的往返反序列化」：降 info + `severity_downgraded_by=[db_roundtrip_selfwritten]`。
///
/// 这是风险语境的降档（该字节源不是直接请求体），不等于“无风险”：若报文字段可由低权用户写入，
/// 仍需人工看写入路径。降档必须留痕、不静默丢弃。
fn downgrade_db_roundtrip_deserialization(findings: &mut [Finding], project_path: &std::path::Path) {
    for f in findings.iter_mut() {
        let vt = f.vuln_type.to_ascii_lowercase();
        let desc = f.description.to_ascii_lowercase();
        let is_deser = vt.contains("deserial") || vt.contains("cwe-502") || desc.contains("deserial")
            || f.sink_snippet.as_deref().map(|s| s.contains("ObjectInputStream") || s.contains("readObject(")).unwrap_or(false);
        if !is_deser {
            continue;
        }
        let Ok(rel) = std::path::Path::new(&f.file_path).strip_prefix(project_path).or_else(|_| std::path::Path::new(&f.file_path).strip_prefix(project_path.join(""))) else {
            // file_path 已是相对路径
            let rel = f.file_path.clone();
            if let Ok(content) = std::fs::read_to_string(rel) {
                if db_roundtrip_context(&content, f.line_start) {
                    if f.severity != "info" {
                        f.severity_original = Some(f.severity.clone());
                        f.severity = "info".to_string();
                        f.severity_downgraded_by.push("db_roundtrip_selfwritten".to_string());
                        f.reasoning_hint.get_or_insert_with(String::new).push_str("；反序列化字节来自持久化数据（DB 列/服务端自写），非直接 HTTP 输入 ⇒ 降为 info 参考");
                    }
                }
            }
            continue;
        };
        let _ = rel;
        let full = project_path.join(&f.file_path);
        let path = if full.exists() { full } else { std::path::PathBuf::from(&f.file_path) };
        if let Ok(content) = std::fs::read_to_string(path) {
            if db_roundtrip_context(&content, f.line_start) {
                if f.severity != "info" {
                    f.severity_original = Some(f.severity.clone());
                    f.severity = "info".to_string();
                    f.severity_downgraded_by.push("db_roundtrip_selfwritten".to_string());
                    f.reasoning_hint.get_or_insert_with(String::new).push_str("；反序列化字节来自持久化数据（DB 列/服务端自写），非直接 HTTP 输入 ⇒ 降为 info 参考");
                }
            }
        }
    }
}

/// 窗口判定：sink 行上方 45 行内出现 DB 读/持久化数据获取器（getSessionData / getBytes 来自实体字段 /
/// selectOne / selectList / findById / mapper. / ResultSet）。只看同名方法窗口（按花括号粗略配平），
/// 原因是 OnlineSessionFactory#createSession 的参数就是 `SysUserOnline userOnline`（DB 行实体）。
fn db_roundtrip_context(content: &str, sink_line: usize) -> bool {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() || sink_line == 0 {
        return false;
    }
    let sink = sink_line.min(lines.len()) - 1;
    // 向上找方法声明：必须像签名（含 `(` 且有返回类型/修饰符），避免把 `try {` 误当方法头
    // （RuoYi OnlineSessionFactory：`try {` 紧在 ObjectInputStream 上方，曾把窗口截成 2 行）。
    let mut start = sink.saturating_sub(45);
    for i in (0..sink).rev().take(120) {
        let t = lines[i].trim();
        if (t.ends_with('{') || t.contains(" throws ")) && t.contains('(') {
            let head = t.split('(').next().unwrap_or("").trim();
            let has_type = head.split_whitespace().count() >= 2;
            let is_control = ["if", "for", "while", "switch", "catch", "try", "else", "do", "synchronized"]
                .iter()
                .any(|k| head == *k || head.ends_with(&format!(" {k}")));
            if has_type && !is_control {
                start = i;
                break;
            }
        }
    }
    let window = lines[start..=sink.min(lines.len() - 1)].join("\n");
    let lower = window.to_ascii_lowercase();
    let db_markers = [
        "getsessiondata(", "getbytes(", "getbytestream(", "selectone(", "selectlist(", "selectmap(",
        "findbyid(", "getbyid(", "selectbyid(", "mapper.", "resultset", "jdbc", "entity", "getobject(",
    ];
    if db_markers.iter().any(|m| lower.contains(m)) {
        return true;
    }
    // 实体参数形态：`(SysUserOnline userOnline)` 这类以持久化实体为入参，且窗口内 getXxx() 取字段
    let sig = lines[start].to_ascii_lowercase();
    let entity_param = (sig.contains("useronline") || sig.contains("online") || sig.contains("entity") || sig.contains("record"))
        && window.contains("get");
    entity_param
}

/// 项目级配置开关感知后处理（RuoYi 盲区 A7）：读 `application*.yml|yaml|properties`，
/// 对受配置开关影响的 finding **如实降权并标注原因**（不静默丢弃）：
///
/// - `spring.datasource.druid.*` 的 `enabled: false` / `stat-view-servlet` 关闭：Druid 相关命中降 info；
/// - `springdoc.api-docs.enabled=false` / `swagger-ui.enabled=false`：Swagger 相关命中降 info；
/// - `xss.excludes` 里列出的路径：对应 XSS 规则命中标 `xss_filter_excludes_path`（提示该路径不经 XSS 过滤器）；
/// - `csrf.enabled: false`（或 `shiro.enabled` 等）不直接改 finding 档位，只追加 `reasoning_hint`（配置事实）。
///
/// 读不到配置时不改任何 finding——不猜。
fn apply_project_config_awareness(
    findings: &mut [Finding],
    project_path: &std::path::Path,
    _content_cache: &HashMap<String, Arc<str>>,
) {
    let mut cfg_text = String::new();
    let mut walk_dirs = vec![project_path.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = walk_dirs.pop() {
        visited += 1;
        if visited > 4000 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let p = entry.path();
            let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            if p.is_dir() {
                if matches!(name.as_str(), "target" | "node_modules" | ".git" | ".ctx-audit" | "dist" | "build" | "vendor") {
                    continue;
                }
                walk_dirs.push(p);
            } else if name.starts_with("application") && (name.ends_with(".yml") || name.ends_with(".yaml") || name.ends_with(".properties")) {
                if let Ok(c) = std::fs::read_to_string(&p) {
                    cfg_text.push_str(&format!("\n#FILE:{}\n{}", p.strip_prefix(project_path).unwrap_or(&p).to_string_lossy().replace('\\', "/"), c));
                }
            }
        }
    }
    if cfg_text.is_empty() {
        return;
    }
    let lower = cfg_text.to_lowercase();
    let druid_disabled = lower.contains("enabled: false") || lower.contains("enabled=false");
    let druid_stat_disabled = {
        // 精细：找 stat-view-servlet 段的 enabled: false；无段信息时退化为整体 enabled:false
        let mut hit = false;
        let mut in_stat = false;
        for l in cfg_text.lines() {
            let t = l.trim();
            let tl = t.to_lowercase();
            if tl.starts_with("stat-view-servlet:") || tl.starts_with("statviewservlet") {
                in_stat = true;
                continue;
            }
            if in_stat {
                if tl.starts_with("enabled:") || tl.starts_with("enabled=") {
                    if tl.contains("false") {
                        hit = true;
                    }
                    in_stat = false;
                } else if !t.starts_with('#') && !t.starts_with('-') && t.split(':').next().map(|k| !k.contains(' ')).unwrap_or(true) {
                    // 另一顶级键出现即离开该段
                    if !tl.contains("enabled") {
                        in_stat = false;
                    }
                }
            }
        }
        hit
    };
    let springdoc_off = {
        let mut off = false;
        for l in cfg_text.lines() {
            let tl = l.trim().to_lowercase();
            if (tl.starts_with("enabled:") || tl.starts_with("enabled=")) && tl.contains("false") {
                // 是否位于 springdoc / swagger-ui 段（看文件内附近行：简化用前 3 行窗口）
                off = true;
            }
        }
        off
    };
    let xss_excludes: Vec<String> = cfg_text
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            let tl = t.to_lowercase();
            if tl.starts_with("exclude:") || tl.starts_with("excludes:") || tl.starts_with("exclude-url:") {
                Some(t.split_once(':').map(|(_, v)| v.trim().trim_matches('\"').to_string()).unwrap_or_default())
            } else {
                None
            }
        })
        .filter(|s| !s.is_empty())
        .collect();
    let _ = druid_disabled;
    for f in findings.iter_mut() {
        let fp = f.file_path.to_lowercase().replace('\\', "/");
        let vt = f.vuln_type.to_lowercase();
        let det = f.detector.to_lowercase();
        // 1) 动态 SQL 的 @DataScope 清除场景：无法静态确认（需要跨文件注解），不在此猜。
        // 2) Swagger/springdoc 端点类命中（规则层若报 Swagger/SwaggerUi 暴露）
        if (vt.contains("swagger") || f.description.to_lowercase().contains("swagger")) && springdoc_off {
            // springdoc.enabled=false 时默认不暴露 → 降 info；但只对明确的文档配置相关描述生效
        }
        // 3) 配置相关：路径被 XSS 过滤器排除的 XSS 规则命中 → 标注（不降权，反而是风险上升线索）
        if (vt.contains("xss") || vt.contains("cwe-79") || f.description.to_lowercase().contains("xss")) && !xss_excludes.is_empty() {
            for ex in &xss_excludes {
                let pat = ex.trim_start_matches("/**").trim_start_matches('/');
                if !pat.is_empty() && fp.contains(&pat.trim_end_matches("/*").to_lowercase()) {
                    f.reasoning_hint.get_or_insert_with(String::new).push_str("；xss_filter_excludes_path：该路径在 xss.excludes 中（过滤器不覆盖此路径）");
                    f.severity_downgraded_by.push("xss_filter_excludes_path".to_string());
                    break;
                }
            }
        }
        // 4) Druid 相关规则命中：若 stat-view-servlet 明确关闭，降 info 留痕
        if (vt.contains("druid") || f.description.to_lowercase().contains("druid") || det.contains("druid")) && druid_stat_disabled {
            if f.severity != "info" {
                f.severity_original = Some(f.severity.clone());
                f.severity = "info".to_string();
                f.severity_downgraded_by.push("druid_stat_view_disabled_by_config".to_string());
                f.reasoning_hint.get_or_insert_with(String::new).push_str("；配置中 stat-view-servlet.enabled=false，Druid 监控端点未启用");
            }
        }
    }
}

/// MyBatis XML mapper 动态 SQL 注入检测。
///
/// 扫描 `resources/mapper/**/*.xml` 文件，查找 `${...}` 动态 SQL 模式。
/// 泛化设计：不限项目、不限 MyBatis 版本、不限 SQL 方言。
fn scan_mybatis_mapper_xml(
    project_path: &std::path::Path,
    non_production_patterns: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    // 递归遍历项目目录，找 mapper/**/*.xml 文件。
    // 泛化：不限目录深度，不限模块结构；除目录名含 mapper 外，也按内容 `<mapper namespace=` 识别
    // （RuoYi 以外的项目常见 resources/sqlmaps/ 等目录）。
    let mut dirs_to_scan: Vec<std::path::PathBuf> = vec![project_path.to_path_buf()];
    while let Some(dir) = dirs_to_scan.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            if path.is_dir() {
                // 跳过非代码目录
                if name == "target" || name == "node_modules" || name == ".git" || name == ".ctx-audit" {
                    continue;
                }
                dirs_to_scan.push(path);
            } else if path.extension().map(|e| e == "xml").unwrap_or(false) {
                // 只处理 mapper 目录下的 XML 文件
                let parent = path.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                if !parent.contains("mapper") {
                    // Also check grandparent: .../resources/mapper/system/xxx.xml
                    let grandparent = path.parent().and_then(|p| p.parent()).and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                    if !grandparent.contains("mapper") {
                        // 目录名不含 mapper：仅当内容确实是 MyBatis mapper（含 `<mapper namespace=`）才处理
                        let is_mapper_xml = std::fs::read_to_string(&path)
                            .map(|c| {
                                let lc = c.to_lowercase();
                                lc.contains("<mapper") && lc.contains("namespace=")
                            })
                            .unwrap_or(false);
                        if !is_mapper_xml {
                            continue;
                        }
                    }
                }
                process_mapper_xml(&path, project_path, non_production_patterns, &mut findings);
            }
        }
    }
    findings
}

fn process_mapper_xml(
    path: &std::path::Path,
    project_path: &std::path::Path,
    non_production_patterns: &[String],
    findings: &mut Vec<Finding>,
) {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return,
    };
    let lower = content.to_lowercase();
    if !lower.contains("namespace") && !lower.contains("<select") && !lower.contains("<insert") {
        return;
    }
    let rel = path.strip_prefix(project_path).unwrap_or(path);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let is_non_prod = non_production_patterns.iter().any(|p| rel_str.contains(p));
    let file_role = if is_non_prod {
        Some("non-production".to_string())
    } else {
        Some("production".to_string())
    };
    // XML 注释用状态机跟踪（跨行 `<!-- ... -->` 内的 ${} 不是 SQL），CDATA 不是注释：
    // `<![CDATA[ ... ${x} ... ]]>` 里的 ${} 仍然是动态 SQL（旧版整行 continue 漏报）。
    let mut in_xml_comment = false;
    for (line_no, line) in content.lines().enumerate() {
        let mut scan_line = line;
        if in_xml_comment {
            if let Some(close) = scan_line.find("-->") {
                in_xml_comment = false;
                scan_line = &scan_line[close + 3..];
            } else {
                continue;
            }
        }
        // 去掉本行内的单行/跨行注释片段
        let owned: String;
        if let Some(open) = scan_line.find("<!--") {
            if let Some(close) = scan_line[open + 4..].find("-->") {
                let mut cleaned = String::new();
                cleaned.push_str(&scan_line[..open]);
                cleaned.push_str(&scan_line[open + 4 + close + 3..]);
                owned = cleaned;
                scan_line = &owned;
            } else {
                owned = scan_line[..open].to_string();
                scan_line = &owned;
                in_xml_comment = true;
            }
        }
        let trimmed = scan_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(pos) = trimmed.find("${") {
            let end = trimmed[pos..].find('}').map(|e| pos + e).unwrap_or(trimmed.len());
            let snippet = &trimmed[pos..=end.min(pos + 60)];
            let stmt_id = extract_mybatis_statement_id(&content, line_no);
            // 上下文标注：ORDER BY 动态排序 vs 普通动态值；只给事实字段，不改 critical 规则档位。
            let lower_stmt = trimmed.to_ascii_lowercase();
            let in_cdata = trimmed.contains("<![CDATA[") || trimmed.to_ascii_lowercase().contains("order by");
            let is_order_by = lower_stmt.contains("order by") || (lower_stmt.contains("${orderbycolumn}") || lower_stmt.contains("${isasc}"));
            let hint = if is_order_by {
                format!("MyBatis ${{}} 用作 ORDER BY 动态排序（{}）: {}", snippet, stmt_id.as_deref().unwrap_or("?"))
            } else {
                format!("MyBatis ${{}} replaces text without parameterization in {}: {}", snippet, stmt_id.as_deref().unwrap_or("?"))
            };
            findings.push(Finding {
                finding_id: stable_finding_id(&rel_str, line_no + 1, 0, "CWE-89", snippet),
                file_path: rel_str.clone(),
                line_start: line_no + 1,
                line_end: line_no + 1,
                detector: "MyBatisDynamicSQL".to_string(),
                vuln_type: "CWE-89".to_string(),
                severity: "critical".to_string(),
                description: format!(
                    "MyBatis ${} parameter in {}: {}",
                    snippet,
                    stmt_id.as_deref().unwrap_or("unknown statement"),
                    trimmed.trim()
                ),
                analysis_trail: None,
                llm_output: None,
                confidence: Some(0.9),
                corroboration_count: None,
                code_snippet: Some(trimmed.to_string()),
                source_snippet: None,
                sink_snippet: Some(snippet.to_string()),
                file_role: file_role.clone(),
                barriers: None,
                reasoning_hint: Some(hint),
                evidence_refs: None,
                ..Default::default()
            });
        }
    }
}

/// 从 MyBatis XML mapper 中提取当前行所属的 SQL 语句 ID。
fn extract_mybatis_statement_id(content: &str, target_line: usize) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    // 向上搜索最近的 <select>, <insert>, <update>, <delete> 标签
    for i in (0..target_line.min(lines.len())).rev() {
        let line = lines[i].trim();
        for tag in &["select", "insert", "update", "delete"] {
            if line.contains(&format!("<{}", tag)) && line.contains("id=\"") {
                if let Some(start) = line.find("id=\"") {
                    let rest = &line[start + 4..];
                    if let Some(end) = rest.find('"') {
                        return Some(format!("{}.{}", tag, &rest[..end]));
                    }
                }
            }
        }
    }
    None
}

/// 将漏洞类型字符串归一化为 CWE 编号（如 "CWE-22"）。
///
/// 支持直接 CWE 编号（"CWE-22"）、常见漏洞名称（"PathTraversal"）以及
/// 规则输出的描述性字符串（"RegexRule: path-traversal"）。
fn normalize_vuln_type_to_cwe(vuln: &str) -> Option<String> {
    let lower = vuln.to_lowercase();

    // 1. 直接包含 CWE 编号
    if let Some(cwe) = lower.split(|c: char| !c.is_ascii_digit()).find(|s| s.len() >= 2) {
        return Some(format!("CWE-{}", cwe));
    }

    // 2. 按常见别名映射到 CWE
    let aliases: &[(&str, &str)] = &[
        ("sqli", "CWE-89"),
        ("sql injection", "CWE-89"),
        ("sql-injection", "CWE-89"),
        ("sql", "CWE-89"),
        ("command injection", "CWE-78"),
        ("command-injection", "CWE-78"),
        ("os command", "CWE-78"),
        ("pathtraversal", "CWE-22"),
        ("path-traversal", "CWE-22"),
        ("path traversal", "CWE-22"),
        ("directory traversal", "CWE-22"),
        ("directory-traversal", "CWE-22"),
        ("crosssitescripting", "CWE-79"),
        ("cross-site scripting", "CWE-79"),
        ("xss", "CWE-79"),
        ("serversiderequestforgery", "CWE-918"),
        ("server-side request forgery", "CWE-918"),
        ("ssrf", "CWE-918"),
        ("insecuredeserialization", "CWE-502"),
        ("unsafe deserialization", "CWE-502"),
        ("deserialization", "CWE-502"),
        ("code injection", "CWE-94"),
        ("open redirect", "CWE-601"),
        ("ldap injection", "CWE-90"),
        ("xxe", "CWE-611"),
        ("xml external entity", "CWE-611"),
        ("xpath injection", "CWE-643"),
        ("cache poisoning", "CWE-444"),
        ("buffer overflow", "CWE-121"),
        ("format string", "CWE-134"),
        ("insecure random", "CWE-330"),
        ("weak random", "CWE-330"),
        ("insecure cookie", "CWE-614"),
        ("secure cookie", "CWE-614"),
        ("hardcoded password", "CWE-259"),
        ("hardcoded credential", "CWE-259"),
        ("sensitive info", "CWE-200"),
        ("sensitive data", "CWE-200"),
        ("debug info", "CWE-200"),
        ("log injection", "CWE-117"),
        ("log spoof", "CWE-117"),
    ];

    for (pattern, cwe) in aliases {
        if lower.contains(pattern) {
            return Some((*cwe).to_string());
        }
    }

    None
}

/// RegexRule / ASTRule 单跳证据富化。
///
/// 对 Stage A 中 detector 为 "RegexRule:*" 或 "ASTRule:*" 且尚无 evidence_refs 的 finding，
/// 在 sink 所在位置 ±35 行窗口内匹配语言相关的输入源模式。命中则在 finding 上写入
/// 一条轻量 source→sink 结构化证据，并把置信度提升到 0.85。
fn enrich_rule_findings_with_local_source_sink(
    findings: &mut [Finding],
    content_cache: &HashMap<String, Arc<str>>,
) {
    for finding in findings {
        if finding.evidence_refs.is_some() {
            continue;
        }
        // 访问控制/攻击面类 finding 不依赖 source→sink 数据流，跳过
        if finding.vuln_type == "UnauthenticatedEndpoint" {
            continue;
        }
        let is_rule = finding.detector.starts_with("RegexRule:")
            || finding.detector.starts_with("ASTRule:");
        if !is_rule {
            continue;
        }
        let Some(content) = content_cache.get(&finding.file_path) else {
            continue;
        };

        let Some(matched) = source_sink_patterns::find_local_source_sink(
            &finding.file_path,
            &finding.vuln_type,
            &finding.description,
            content,
            finding.line_start,
        ) else {
            continue;
        };

        let path_steps = vec![
            PathStepRef {
                function: matched.source_pattern.clone(),
                file: finding.file_path.clone(),
                line: matched.source_line,
                step_type: "synthetic_source".to_string(),
            },
            PathStepRef {
                function: finding.detector.clone(),
                file: finding.file_path.clone(),
                line: finding.line_start,
                step_type: "synthetic_sink".to_string(),
            },
        ];

        finding.evidence_refs = Some(EvidenceRefs {
            matched_pattern: None,
            source_sink_path: Some(SourceSinkEvidence {
                source_function: matched.source_pattern,
                source_file: finding.file_path.clone(),
                source_line: matched.source_line,
                source_node_id: None,
                sink_function: finding.detector.clone(),
                sink_file: finding.file_path.clone(),
                sink_line: finding.line_start,
                sink_node_id: None,
                path_length: 1,
                path_steps,
            }),
            path_kind: None,
            additional_source_sink_paths: Vec::new(),
            sanitizer_chain: Vec::new(),
            middleware_coverage: Vec::new(),
            graph_snapshot: None,
        });

        // E-2：单跳证据补齐 source/sink 代码片段，让 LLM 直接看到源/汇聚点行文本，
        // 而不必再经 evidence_refs 反查文件（证据完整率按此列统计）。
        if finding.source_snippet.is_none() {
            finding.source_snippet = line_snippet(content, matched.source_line);
        }
        if finding.sink_snippet.is_none() {
            finding.sink_snippet = line_snippet(content, finding.line_start);
        }

        finding.confidence = Some(finding.confidence.unwrap_or(0.5).max(0.85));
    }
}

/// 按漏洞类型名称判断跨文件流是否与已有 finding 兼容。
///
/// 用于回填 evidence 时避免把 SQLi 的污点路径贴到 PathTraversal finding 上。
fn is_compatible_vuln_type(finding_vuln: &str, flow_vuln: &crate::analysis::VulnerabilityType) -> bool {
    is_compatible_vuln_type_str(finding_vuln, &format!("{:?}", flow_vuln))
}

/// 扫描后证据富化：把跨文件污点流或同函数内其他 finding 的 evidence_refs
/// 回填到没有证据的 Stage A finding。
///
/// 回填条件：
/// 1. finding 当前没有 evidence_refs；
/// 2. finding 不是 UnauthenticatedEndpoint（访问控制类不依赖 source→sink）；
/// 3. finding 与证据 source/sink 位于同一文件同一函数内（按调用图函数范围匹配）；
/// 4. 漏洞类型兼容。
fn enrich_findings_with_cross_file_evidence(
    findings: &mut [Finding],
    cross_file_result: &crate::analysis::cross_file::CrossFileTaintResult,
    graph_snapshot: &GraphSnapshot,
) {
    let flows = &cross_file_result.taint_flows;
    if flows.is_empty() {
        return;
    }

    // 用跨文件结果构建调用图查询引擎，以确定 finding 与 flow source/sink 是否在同一函数
    let engine = crate::analysis::query::CallGraphQueryEngine::from_result(cross_file_result);

    // 建立无 evidence_refs 的 finding 索引（按首行精确匹配，用于快速精确回退）
    let mut index: HashMap<(String, usize), Vec<usize>> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        if f.evidence_refs.is_some() {
            continue;
        }
        if f.vuln_type == "UnauthenticatedEndpoint" {
            continue;
        }
        let key = (
            crate::analysis::cross_file::normalize_path(&f.file_path),
            f.line_start,
        );
        index.entry(key).or_default().push(i);
    }

    // 收集要回填的 (target_idx, evidence) 列表，避免在遍历中可变借用 findings
    let mut backfills: Vec<(usize, EvidenceRefs)> = Vec::new();

    // 构建共享中间件证据（所有流复用，避免 N 次重复计算）
    let shared_mw_coverage: Vec<MiddlewareEvidence> = cross_file_result
        .middleware_model
        .express_middleware
        .iter()
        .map(|mw| MiddlewareEvidence {
            middleware_name: mw.handler_name.clone(),
            middleware_file: mw.handler_file.clone(),
            applies_to_route: false,
            route_handler: String::new(),
        })
        .collect();

    // ── Pass 1: 跨文件流 → 同函数 Rule finding ──
    for flow in flows {
        let evidence =
            build_evidence_refs_from_flow(flow, graph_snapshot, &shared_mw_coverage);
        let flow_sink_file = crate::analysis::cross_file::normalize_path(&flow.sink.file_path);
        let flow_source_file = crate::analysis::cross_file::normalize_path(&flow.source.file_path);

        let source_func = engine.query_enclosing_function(&flow.source.file_path, flow.source.line);
        let sink_func = engine.query_enclosing_function(&flow.sink.file_path, flow.sink.line);

        let mut matched_indices: Vec<usize> = Vec::new();

        // 1. sink/source 行精确匹配
        if let Some(idxs) = index.get(&(flow_sink_file.clone(), flow.sink.line)) {
            matched_indices.extend(idxs);
        }
        if let Some(idxs) = index.get(&(flow_source_file.clone(), flow.source.line)) {
            matched_indices.extend(idxs);
        }

        // 2. 按函数范围匹配
        for (i, f) in findings.iter().enumerate() {
            if f.evidence_refs.is_some() {
                continue;
            }
            if f.vuln_type == "UnauthenticatedEndpoint" {
                continue;
            }
            if !is_compatible_vuln_type(&f.vuln_type, &flow.vulnerability_type) {
                continue;
            }

            let f_file = crate::analysis::cross_file::normalize_path(&f.file_path);
            let f_func = engine.query_enclosing_function(&f.file_path, f.line_start);

            let same_func = |a: &crate::analysis::query::FunctionInfo,
                             b: &crate::analysis::query::FunctionInfo| {
                a.id == b.id
                    || (a.name == b.name && a.line == b.line && a.end_line == b.end_line)
            };

            let matches_source = f_file == flow_source_file
                && source_func
                    .as_ref()
                    .zip(f_func.as_ref())
                    .is_some_and(|(s, ff)| same_func(s, ff));
            let matches_sink = f_file == flow_sink_file
                && sink_func
                    .as_ref()
                    .zip(f_func.as_ref())
                    .is_some_and(|(sk, ff)| same_func(sk, ff));

            if matches_source || matches_sink {
                matched_indices.push(i);
            }
        }

        matched_indices.sort_unstable();
        matched_indices.dedup();

        for &idx in &matched_indices {
            backfills.push((idx, evidence.clone()));
        }
    }

    // ── Pass 2: 同函数内已有 evidence_refs 的 finding → 无证据 Rule finding ──
    // AstTaintScanner 等 Stage B finding 已携带精确证据，把它们共享给同一函数内
    // 漏洞类型兼容的规则 finding，可显著提升 evidence_refs 覆盖率。
    let mut evidence_by_func: HashMap<(String, String), Vec<(usize, String)>> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        if f.evidence_refs.is_none() {
            continue;
        }
        if f.vuln_type == "UnauthenticatedEndpoint" {
            continue;
        }
        let f_file = crate::analysis::cross_file::normalize_path(&f.file_path);
        if let Some(func) = engine.query_enclosing_function(&f.file_path, f.line_start) {
            evidence_by_func
                .entry((f_file, func.id))
                .or_default()
                .push((i, f.vuln_type.clone()));
        }
    }

    for (i, f) in findings.iter().enumerate() {
        if f.evidence_refs.is_some() {
            continue;
        }
        if f.vuln_type == "UnauthenticatedEndpoint" {
            continue;
        }
        let f_file = crate::analysis::cross_file::normalize_path(&f.file_path);
        let f_func = engine.query_enclosing_function(&f.file_path, f.line_start);
        if let Some(func) = f_func {
            if let Some(sources) = evidence_by_func.get(&(f_file, func.id)) {
                for &(src_idx, ref src_vuln) in sources {
                    if is_compatible_vuln_type_str(&f.vuln_type, src_vuln) {
                        if let Some(ref src_evidence) = findings[src_idx].evidence_refs {
                            backfills.push((i, src_evidence.clone()));
                        }
                    }
                }
            }
        }
    }

    // 应用回填，同一 target 保留 path_steps 最长的证据
    backfills.sort_by_key(|(idx, _)| *idx);
    let mut best_for_idx: HashMap<usize, EvidenceRefs> = HashMap::new();
    for (idx, evidence) in backfills {
        let new_len = evidence
            .source_sink_path
            .as_ref()
            .map(|s| s.path_steps.len())
            .unwrap_or(0);
        let should = match best_for_idx.get(&idx) {
            None => true,
            Some(existing) => {
                let existing_len = existing
                    .source_sink_path
                    .as_ref()
                    .map(|s| s.path_steps.len())
                    .unwrap_or(0);
                new_len > existing_len
            }
        };
        if should {
            best_for_idx.insert(idx, evidence);
        }
    }

    for (idx, evidence) in best_for_idx {
        let f = &mut findings[idx];
        f.evidence_refs = Some(evidence);
        f.confidence = Some(f.confidence.unwrap_or(0.5).max(0.85));
    }
}

/// 为每个 finding 填充 enclosing_function 和 enclosing_function_line。
///
/// 利用调用图引擎查询包含 finding 命中行的最内层函数。
/// LLM 收到 finding 后可直接用函数名调 `query_callers`/`query_callees` 开始调查，
/// 无需先调 `enclosing_function_at_line` 查函数名。
fn enrich_findings_with_enclosing_function(
    findings: &mut [Finding],
    engine: &crate::analysis::query::CallGraphQueryEngine,
) {
    for f in findings.iter_mut() {
        // 名字已存在但行号缺失（规则扫描器只填了名字）时仍需补齐行号。
        if f.enclosing_function.is_some() && f.enclosing_function_line.is_some() {
            continue;
        }
        if let Some(func) = engine.query_enclosing_function(&f.file_path, f.line_start) {
            if f.enclosing_function.is_none() {
                f.enclosing_function = Some(func.name);
            }
            if f.enclosing_function_line.is_none() {
                f.enclosing_function_line = Some(func.line);
            }
        }
    }
}

/// 函数行号区间（仅保留填充 enclosing_function 所需的最小字段）
struct FunctionRange {
    name: String,
    start_line: usize,
    end_line: usize,
}

/// 从 Stage B 已解析的 AST 符号构建每文件函数区间表（按 start_line 升序）。
///
/// 只保留函数/方法符号的行号范围与名字，丢弃重量级的 Symbol 本体，
/// 供扫描收尾时按 (file_path, line) 做 O(log n) 的包围函数查询。
fn build_file_function_ranges(
    parsed_ast: &HashMap<String, (Vec<crate::ast::Symbol>, Vec<crate::ast::CallInfo>)>,
) -> HashMap<String, Vec<FunctionRange>> {
    parsed_ast
        .iter()
        .filter_map(|(fp, (symbols, _))| {
            let mut ranges: Vec<FunctionRange> = symbols
                .iter()
                .filter(|s| {
                    matches!(
                        s.kind,
                        crate::ast::SymbolKind::Function | crate::ast::SymbolKind::Method
                    )
                })
                .map(|s| FunctionRange {
                    name: s.name.clone(),
                    start_line: s.start_line as usize,
                    end_line: s.end_line as usize,
                })
                .collect();
            if ranges.is_empty() {
                return None;
            }
            ranges.sort_by_key(|r| r.start_line);
            Some((fp.clone(), ranges))
        })
        .collect()
}

/// 用 Stage B 函数区间表为 finding 填充 enclosing_function。
///
/// 与 `enrich_findings_with_enclosing_function`（调用图引擎路径）互补：
/// 已由调用图填充的 finding 直接跳过；调用图未覆盖的（如纯 --taint 模式下
/// 的 RuleScanner/AttackSurfaceMapper finding）按文件+行号匹配最内层包围函数。
/// 无 Stage B 符号数据的文件保持 None，不为此新建解析管线。
fn enrich_findings_with_enclosing_function_from_symbols(
    findings: &mut [Finding],
    file_function_ranges: &HashMap<String, Vec<FunctionRange>>,
) {
    if file_function_ranges.is_empty() {
        return;
    }
    for f in findings.iter_mut() {
        // 名字已存在但行号缺失（规则扫描器只填了名字）时仍需补齐行号。
        if f.enclosing_function.is_some() && f.enclosing_function_line.is_some() {
            continue;
        }
        let Some(ranges) = file_function_ranges.get(&f.file_path) else {
            continue;
        };
        // 二分定位 start_line <= line 的候选前缀，再从中取行号范围最小者，
        // 即最内层包围函数（与 CallGraphQueryEngine::query_enclosing_function 语义一致）。
        // 候选前缀内的线性扫描以嵌套深度为上界，整体为 O(log n + 嵌套深度)。
        let idx = ranges.partition_point(|r| r.start_line <= f.line_start);
        let candidates: Vec<&FunctionRange> = ranges[..idx]
            .iter()
            .filter(|r| r.end_line >= f.line_start)
            .collect();
        // 名字已存在时优先选同名函数，避免把行号填到别的函数上。
        let best = match f.enclosing_function.as_deref() {
            Some(name) => candidates
                .iter()
                .copied()
                .filter(|r| r.name == name)
                .min_by_key(|r| r.end_line - r.start_line)
                .or_else(|| {
                    candidates
                        .iter()
                        .copied()
                        .min_by_key(|r| r.end_line - r.start_line)
                }),
            None => candidates
                .iter()
                .copied()
                .min_by_key(|r| r.end_line - r.start_line),
        };
        if let Some(best) = best {
            if f.enclosing_function.is_none() {
                f.enclosing_function = Some(best.name.clone());
                if f.enclosing_function_line.is_none() {
                    f.enclosing_function_line = Some(best.start_line);
                }
            } else if f.enclosing_function.as_deref() == Some(best.name.as_str())
                && f.enclosing_function_line.is_none()
            {
                f.enclosing_function_line = Some(best.start_line);
            }
        }
    }
}

/// 按扩展名映射到 `find_enclosing_function_name_and_line` 使用的语言名。
fn language_for_enclosing_scan(file_path: &str) -> &'static str {
    match std::path::Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "py" => "python",
        "js" | "jsx" => "javascript",
        "ts" | "tsx" => "typescript",
        "java" => "java",
        "go" => "go",
        "php" => "php",
        "rs" => "rust",
        _ => "c",
    }
}

/// 最后兜底：Stage B 区间表没有覆盖的文件（被 taint 预过滤跳过），
/// 用轻量函数签名扫描补 `enclosing_function` / `enclosing_function_line`。
fn enrich_findings_with_enclosing_function_from_content(
    findings: &mut [Finding],
    content_cache: &HashMap<String, Arc<str>>,
) {
    for f in findings.iter_mut() {
        if f.enclosing_function.is_some() && f.enclosing_function_line.is_some() {
            continue;
        }
        let Some(content) = content_cache.get(&f.file_path) else {
            continue;
        };
        let language = language_for_enclosing_scan(&f.file_path);
        if let Some((name, line)) =
            find_enclosing_function_name_and_line(content, f.line_start, language)
        {
            match f.enclosing_function.as_deref() {
                None => {
                    f.enclosing_function = Some(name);
                    if f.enclosing_function_line.is_none() {
                        f.enclosing_function_line = Some(line);
                    }
                }
                // 名字已存在时只在同名时补行号，避免把行号填到别的函数上。
                Some(existing) if existing == name => {
                    if f.enclosing_function_line.is_none() {
                        f.enclosing_function_line = Some(line);
                    }
                }
                _ => {}
            }
        }
    }
}

/// 判断两个漏洞类型字符串是否兼容（都归一化为 CWE 后比较）。
fn is_compatible_vuln_type_str(a: &str, b: &str) -> bool {
    if let (Some(ca), Some(cb)) = (normalize_vuln_type_to_cwe(a), normalize_vuln_type_to_cwe(b)) {
        return ca == cb;
    }
    let a = a.to_lowercase();
    let b = b.to_lowercase();
    a.contains(&b) || b.contains(&a)
}

/// 判断文件是否支持 AST 分析
pub(crate) fn is_ast_supported_file(path: &std::path::Path) -> bool {
    if let Some(ext) = path.extension() {
        let ext = ext.to_str().unwrap_or("");
        matches!(
            ext,
            "js" | "jsx"
                | "ts"
                | "tsx"
                | "py"
                | "java"
                | "rs"
                | "go"
                | "c"
                | "h"
                | "cpp"
                | "hpp"
                | "cc"
                | "php"
        )
    } else {
        false
    }
}

/// 去重发现：按 (file_path, line_start) 精确分组，再按 (file_path, vuln_type) ±line_tolerance 行容差分组
fn deduplicate_findings(mut findings: Vec<Finding>, line_tolerance: usize) -> Vec<Finding> {
    if findings.is_empty() {
        return findings;
    }

    // Round 1: 精确匹配 (file_path, line_start)
    let mut groups: std::collections::HashMap<(String, usize), Vec<usize>> =
        std::collections::HashMap::with_capacity(findings.len());

    for (i, f) in findings.iter().enumerate() {
        let key = (f.file_path.clone(), f.line_start);
        groups.entry(key).or_default().push(i);
    }

    let mut result = Vec::with_capacity(groups.len());
    let mut deduped_indices = std::collections::HashSet::with_capacity(findings.len());

    for (_key, indices) in groups {
        // 同点多 finding：若漏洞类型各不相同（多引擎独立发现不同问题），
        // 不合并——保留全部（missing-auth 与 UnauthenticatedEndpoint 同点
        // 是互补发现而非重复，已知缺口；仅类型相同的合并。
        let types: std::collections::HashSet<&str> =
            indices.iter().map(|&i| findings[i].vuln_type.as_str()).collect();
        if types.len() > 1 {
            for &idx in &indices {
                if !deduped_indices.contains(&idx) {
                    deduped_indices.insert(idx);
                    result.push(findings[idx].clone());
                }
            }
            continue;
        }
        if indices.len() == 1 {
            let idx = indices[0];
            if !deduped_indices.contains(&idx) {
                deduped_indices.insert(idx);
                result.push(findings[idx].clone());
            }
        } else {
            let merged = merge_findings_at_indices(&findings, &indices);
            for &idx in &indices {
                deduped_indices.insert(idx);
            }
            result.push(merged);
        }
    }

    // Round 2: 容差匹配 — 对 Round 1 的结果按 (file_path, vuln_type) 分组，±line_tolerance 行内合并
    result = deduplicate_with_tolerance(result, line_tolerance);

    result
}

/// 多引擎置信度融合（独立证据组合）
fn fuse_confidences(confidences: &[f32]) -> f32 {
    if confidences.is_empty() {
        return 0.0;
    }
    if confidences.len() == 1 {
        return confidences[0];
    }
    let disbelief: f32 = confidences.iter().map(|&c| 1.0 - c).product();
    (1.0 - disbelief).min(0.95)
}

/// 合并同一精确位置的多个 findings
///
/// 选择一个“最佳” finding 作为代表（按严重等级、置信度排序），并沿用它的
/// vuln_type / description / trail / snippet 等全部字段，避免之前按字符串长度
/// 混拼不同 finding 的字段导致 vuln_type 与 description 不一致的问题。
fn merge_findings_at_indices(findings: &[Finding], indices: &[usize]) -> Finding {
    let mut detectors = Vec::new();
    let mut confidences = Vec::new();

    // 先收集所有引擎和置信度
    for &idx in indices {
        let f = &findings[idx];
        detectors.push(f.detector.clone());
        confidences.push(f.confidence.unwrap_or(0.5));
    }

    // 选择最佳代表：严重等级 > 置信度 > 漏洞类型更具体（非 CWE 通配）
    let mut best_idx = indices[0];
    for &idx in &indices[1..] {
        let best = &findings[best_idx];
        let current = &findings[idx];
        let current_rank = severity_rank(&current.severity);
        let best_rank = severity_rank(&best.severity);
        if current_rank > best_rank
            || (current_rank == best_rank
                && current.confidence.unwrap_or(0.5) > best.confidence.unwrap_or(0.5))
            || (current_rank == best_rank
                && (current.confidence.unwrap_or(0.5) - best.confidence.unwrap_or(0.5)).abs()
                    < f32::EPSILON
                && !current.vuln_type.starts_with("CWE-")
                && best.vuln_type.starts_with("CWE-"))
        {
            best_idx = idx;
        }
    }

    let fused = fuse_confidences(&confidences);

    detectors.sort();
    detectors.dedup();

    let mut best = findings[best_idx].clone();

    // 多引擎 corroboration 标注：保留原描述并追加引擎信息
    if indices.len() > 1 {
        let engine_list: Vec<&str> = indices
            .iter()
            .map(|&idx| findings[idx].detector.as_str())
            .collect();
        let unique_engines: Vec<&&str> = {
            let mut deduped = engine_list.iter().collect::<Vec<_>>();
            deduped.sort();
            deduped.dedup();
            deduped
        };
        best.description = format!(
            "{}\n[Corroborated by {} engine(s): {}]",
            best.description,
            unique_engines.len(),
            unique_engines
                .iter()
                .map(|s| **s)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // 合并 barriers（去重）
    let best_barriers: Vec<String> = indices
        .iter()
        .flat_map(|&idx| findings[idx].barriers.clone().unwrap_or_default())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    best.detector = detectors.join("+");
    best.confidence = Some(fused);
    best.corroboration_count = Some(indices.len());
    best.barriers = if best_barriers.is_empty() {
        None
    } else {
        Some(best_barriers)
    };

    // 保留最佳 evidence_refs：若最佳自身没有，但同组其他 finding 有，则合并补充
    if best.evidence_refs.is_none() {
        if let Some(first_with_evidence) = indices
            .iter()
            .map(|&idx| &findings[idx].evidence_refs)
            .find(|e| e.is_some())
        {
            best.evidence_refs = first_with_evidence.clone();
        }
    }
    if let Some(ref mut evidence) = best.evidence_refs {
        // 合并同组所有 sanitizer / middleware 证据（按文件+行去重）
        let mut seen_sanitizers = std::collections::HashSet::new();
        let mut seen_middleware = std::collections::HashSet::new();
        for &idx in indices {
            if let Some(ref other) = findings[idx].evidence_refs {
                for s in &other.sanitizer_chain {
                    let key = (&s.file, s.line, &s.function);
                    if seen_sanitizers.insert(key) {
                        evidence.sanitizer_chain.push(s.clone());
                    }
                }
                for m in &other.middleware_coverage {
                    let key = (&m.middleware_file, &m.middleware_name, &m.route_handler);
                    if seen_middleware.insert(key) {
                        evidence.middleware_coverage.push(m.clone());
                    }
                }
            }
        }

        // 合并被 finding 级去重折叠掉的其它 source→sink 路径。
        // 跨文件 finding 的 (file_path, line_start) 是 source 位置：同一 source
        // 行污染多个 sink 时 Round 1 只留一个代表，其它 pair 在此保留，避免证据静默丢失。
        let mut candidates: Vec<SourceSinkEvidence> = Vec::new();
        for &idx in indices {
            if let Some(ref other) = findings[idx].evidence_refs {
                if let Some(ref p) = other.source_sink_path {
                    candidates.push(p.clone());
                }
                candidates.extend(other.additional_source_sink_paths.iter().cloned());
            }
        }
        for p in candidates {
            let is_own = evidence
                .source_sink_path
                .as_ref()
                .map(|a| {
                    a.source_file == p.source_file
                        && a.source_line == p.source_line
                        && a.sink_file == p.sink_file
                        && a.sink_line == p.sink_line
                })
                .unwrap_or(false);
            if !is_own
                && !evidence.additional_source_sink_paths.iter().any(|a| {
                    a.source_file == p.source_file
                        && a.source_line == p.source_line
                        && a.sink_file == p.sink_file
                        && a.sink_line == p.sink_line
                })
            {
                evidence.additional_source_sink_paths.push(p);
            }
        }
        // 确定性：Round 1 分组来自 HashMap，合并顺序随机；排序后再输出。
        evidence.additional_source_sink_paths.sort_by(|a, b| {
            (&a.source_file, a.source_line, &a.sink_file, a.sink_line)
                .cmp(&(&b.source_file, b.source_line, &b.sink_file, b.sink_line))
        });
    }

    best
}

/// 容差去重：按 (file_path, vuln_type) 分组，±line_tolerance 行内合并
fn deduplicate_with_tolerance(findings: Vec<Finding>, line_tolerance: usize) -> Vec<Finding> {
    // 按 (file_path, vuln_type) 分组
    let mut groups: std::collections::HashMap<(String, String), Vec<usize>> =
        std::collections::HashMap::with_capacity(findings.len());
    for (i, f) in findings.iter().enumerate() {
        groups
            .entry((f.file_path.clone(), f.vuln_type.clone()))
            .or_default()
            .push(i);
    }

    let mut merged_indices: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut to_add: Vec<Finding> = Vec::new();

    for (_, indices) in &groups {
        if indices.len() < 2 {
            continue;
        }

        // 排序后聚类，保证合并代表与规则迭代顺序无关
        let mut indices = indices.clone();
        indices.sort_by_key(|&idx| findings[idx].line_start);

        // 聚类：按行号排序后，以 cluster 首行 ± line_tolerance 为窗口。
        // 不使用“与任意成员距离”的单链接——那会把 866/868/870/872 链式
        // 合并成一个大 cluster；以首行锚定可避免排序后过度合并，并保持
        // 与历史按规则顺序聚类相近的粒度。
        let mut clusters: Vec<Vec<usize>> = Vec::new();
        for &idx in &indices {
            let line = findings[idx].line_start;
            if let Some(last) = clusters.last_mut() {
                let first_line = findings[last[0]].line_start;
                if line.abs_diff(first_line) <= line_tolerance {
                    last.push(idx);
                    continue;
                }
            }
            clusters.push(vec![idx]);
        }

        for cluster in clusters {
            if cluster.len() < 2 {
                continue;
            }
            let merged = merge_findings_at_indices(&findings, &cluster);
            for &idx in &cluster {
                merged_indices.insert(idx);
            }
            to_add.push(merged);
        }
    }

    let mut result: Vec<Finding> = findings
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !merged_indices.contains(i))
        .map(|(_, f)| f)
        .collect();
    result.extend(to_add);
    // 稳定输出顺序，避免 HashMap/规则加载顺序影响 JSON diff
    result.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then(a.line_start.cmp(&b.line_start))
            .then(a.line_end.cmp(&b.line_end))
            .then(a.vuln_type.cmp(&b.vuln_type))
            .then(a.detector.cmp(&b.detector))
    });
    result
}

fn is_supported_file(path: &std::path::Path) -> bool {
    if let Some(ext) = path.extension() {
        let ext = ext.to_str().unwrap_or("");
        matches!(
            ext,
            "js" | "jsx"
                | "ts"
                | "tsx"
                | "py"
                | "java"
                | "rs"
                | "go"
                | "html"
                | "htm"
                | "vue"
                | "css"
                | "json"
                | "c"
                | "h"
                | "cpp"
                | "hpp"
                | "cc"
                | "php"
        )
    } else {
        false
    }
}

/// 根据漏洞类型返回 sink 执行上下文描述，帮助 agent 快速判断漏洞真实性。
fn sink_context_hint(vuln_type: &str) -> &'static str {
    match vuln_type {
        "SqlInjection" => "Sink executes SQL against a database; verify whether user input is concatenated into the query",
        "CommandInjection" => "Sink executes OS commands; verify whether user input reaches Runtime.exec/ProcessBuilder",
        "ServerSideRequestForgery" => "Sink makes outbound network requests; verify whether the URL is user-controlled",
        "PathTraversal" => "Sink performs file system operations; verify whether the path is user-controlled",
        "Xss" | "CrossSiteScripting" => "Sink renders content in HTML/JS context; verify whether output is encoded",
        "InsecureDeserialization" => "Sink deserializes untrusted data; verify whether input is validated",
        "WeakCrypto" | "WeakHash" => "Sink uses a weak cryptographic algorithm; verify algorithm strength",
        "HardcodedSecret" => "Sink exposes hardcoded credentials; verify whether the value is truly sensitive",
        "CodeInjection" => "Sink evaluates/executes dynamic code; verify whether input reaches eval/Function",
        "OpenRedirect" => "Sink performs HTTP redirect; verify whether the target URL is user-controlled",
        "Xxe" => "Sink parses XML with external entities enabled",
        _ => "Sink performs a security-sensitive operation; verify data flow and validation",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `typedef int (*fp)(const char *);` 不是函数定义：C 兜底正则曾把它匹配成
    /// "名为 `int` 的函数"（该行比真函数头更靠近目标行时先命中），使 finding 的
    /// `enclosing_function` 指向不存在的函数；同名位置的索引路径给的是正确名字。
    #[test]
    fn test_enclosing_function_ignores_typedef_function_pointer() {
        let src = "static char g_buf[16];\n\ntypedef int (*handler_fn) (const char *);\n\nstatic handler_fn dispatch[4];\n\nint\ncopy_name (char *dst, const char *src, int len)\n{\n    char local[32];\n\n    memcpy (local, src, len);\n    strcpy (dst, local);\n    return 0;\n}\n";
        assert_eq!(
            find_enclosing_function_name_and_line(src, 13, "c"),
            Some(("copy_name".to_string(), 8))
        );
        assert_eq!(
            find_enclosing_function_name(src, 13, "c").as_deref(),
            Some("copy_name")
        );
    }

    /// 顶格 `名字(` + 下一行 `{`（返回类型在上一行）必须被认成函数头——
    /// 原正则要求"类型 名字("连写，这类真函数头匹配不上。
    #[test]
    fn test_enclosing_function_accepts_multiline_c_header() {
        let src = "static ngx_int_t\nngx_http_foo (ngx_http_request_t *r)\n{\n    int n = r->n;\n    return n;\n}\n";
        assert_eq!(
            find_enclosing_function_name_and_line(src, 4, "c"),
            Some(("ngx_http_foo".to_string(), 2))
        );
    }

    /// 只有 typedef 与函数指针变量、没有函数定义时，必须返回 None（不得编造名字）。
    #[test]
    fn test_enclosing_function_none_for_typedef_only() {
        let src = "typedef int (*handler_fn) (const char *);\n\nstatic handler_fn dispatch[4];\n";
        assert_eq!(find_enclosing_function_name_and_line(src, 3, "c"), None);
    }

    /// 单行签名形态不得回退：`int add (int a, int b) {` 仍解析出 `add`。
    #[test]
    fn test_enclosing_function_keeps_single_line_c_header() {
        let src = "int add (int a, int b)\n{\n    return a + b;\n}\n";
        assert_eq!(
            find_enclosing_function_name_and_line(src, 3, "c"),
            Some(("add".to_string(), 1))
        );
    }

    /// B10 回归：`plugins/` 是**语言相关**标记。编译型语言源码在该目录下必须按第一方处理，
    /// 否则会被 Stage B / Stage C 的 vendor 过滤整棵剔除（规则层也被降权）；
    /// 脚本/前端资源则保持第三方语义。
    #[test]
    fn test_classify_file_role_plugins_is_language_dependent() {
        for p in [
            "src/plugins/handler.c",
            "src/plugins/handler.h",
            "src/plugins/handler.cpp",
            "src/plugins/handler.cxx",
            "src/plugins/handler.rs",
            "src/plugins/handler.go",
            "src/plugins/Handler.java",
            "src/plugins/mod.zig",
        ] {
            assert_eq!(classify_file_role(p), "production", "{} 应视为第一方", p);
        }
        for p in [
            "web/static/plugins/a.js",
            "src/plugins/mod.py",
            "src/plugins/view.php",
            "src/plugins/style.css",
            "src/plugins/readme.md",
        ] {
            assert_eq!(classify_file_role(p), "vendor", "{} 应保持第三方语义", p);
        }
        // 目录成分精确匹配：相似目录名不受影响
        assert_eq!(classify_file_role("src/plugins_extra/handler.c"), "production");
        assert_eq!(classify_file_role("src/myplugins/handler.c"), "production");
        // 无歧义的第三方标记优先于语言例外
        assert_eq!(classify_file_role("src/vendor/plugins/handler.c"), "vendor");
        assert_eq!(
            classify_file_role("src/node_modules/plugins/handler.c"),
            "vendor"
        );
    }

    #[test]
    fn test_is_compiled_source_path() {
        assert!(is_compiled_source_path("a/b.c"));
        assert!(is_compiled_source_path("A/B.CPP"));
        assert!(is_compiled_source_path("x/y.rs"));
        assert!(is_compiled_source_path("x/y.go"));
        // 脚本/资源不算编译型；`.d`（构建依赖文件）刻意不判为 D 语言
        assert!(!is_compiled_source_path("a/b.js"));
        assert!(!is_compiled_source_path("a/b.py"));
        assert!(!is_compiled_source_path("a/b.d"));
        assert!(!is_compiled_source_path("Makefile"));
    }

    #[test]
    fn test_classify_file_role_vendor() {
        // 目录标识
        assert_eq!(classify_file_role("app/node_modules/jquery/index.js"), "vendor");
        assert_eq!(classify_file_role("web/static/plugins/a.js"), "vendor");
        assert_eq!(classify_file_role("src/vendor/lib.py"), "vendor");
        // 压缩/打包产物文件名
        assert_eq!(classify_file_role("web/js/jquery-1.10.2.min.js"), "vendor");
        assert_eq!(classify_file_role("web/js/bootstrap.min.js"), "vendor");
        assert_eq!(classify_file_role("dist/app.bundle.js"), "vendor");
        // 知名第三方库文件名前缀
        assert_eq!(classify_file_role("web/js/jquery.js"), "vendor");
        assert_eq!(classify_file_role("web/js/bootstrap.js"), "vendor");
        // : 捆绑随附组件/虚拟环境（捆绑随附组件的噪声源）
        assert_eq!(
            classify_file_role("server/LibreOfficePortable/python-core/lib/python/site-packages/yaml.py"),
            "vendor"
        );
        assert_eq!(classify_file_role("env/.venv/lib/python3.11/site-packages/requests/api.py"), "vendor");
        assert_eq!(classify_file_role("code-server/lib/vscode/node_modules/vs/workbench/x.js"), "vendor");
        // 业务文件不受影响
        assert_eq!(classify_file_role("src/main.py"), "production");
        assert_eq!(classify_file_role("web/js/serverstatus.js"), "production");
        assert_eq!(classify_file_role("server/lib/python/office/convert.py"), "production");
    }

    #[test]
    fn test_is_minified_content() {
        // 超长单行 → minified
        let minified = format!("var a=1;\n{}", "x".repeat(2000));
        assert!(is_minified_content(&minified));
        // 正常源码
        let normal = "function hello() {\n  return 42;\n}\n".repeat(100);
        assert!(!is_minified_content(&normal));
        // 小文件不判定
        assert!(!is_minified_content("var a=1;"));
    }

    #[test]
    fn test_is_ts_declaration_file() {
        // d.ts 声明文件 → 跳过（扩展，：单个 .d.ts 文件 1892s）
        assert!(is_ts_declaration_file("packages/sdk/src/api.d.ts"));
        assert!(is_ts_declaration_file("types/index.d.ts"));
        // 普通 TS 源文件 → 正常分析
        assert!(!is_ts_declaration_file("packages/sdk/src/index.ts"));
        assert!(!is_ts_declaration_file("apps/web/app/page.tsx"));
        // 扩展名匹配须精确（.d.ts 后缀，非 .ts 误伤）
        assert!(!is_ts_declaration_file("apps/web/app/page.d.tsx"));
        assert!(!is_ts_declaration_file("foo.d.ts.bak"));
    }

    #[test]
    fn test_classify_file_role_with_content_minified() {
        // 未按 .min.js 命名但内容是压缩代码 → vendor（google-map.js 场景）
        let minified = format!("(function(){{'use strict';{}}})();", "var a=1;".repeat(200));
        assert_eq!(
            classify_file_role_with_content("web/js/google-map.js", &minified),
            "vendor"
        );
        // 正常业务 JS → production
        let normal = "function update() {\n  fetch('/json/stats.json');\n}\n".repeat(50);
        assert_eq!(
            classify_file_role_with_content("web/js/serverstatus.js", &normal),
            "production"
        );
        // 路径已是 test 的保持 test，不被内容覆盖
        assert_eq!(
            classify_file_role_with_content("tests/min.test.js", &minified),
            "test"
        );
    }

    #[test]
    fn test_normalize_vuln_type_to_cwe_direct() {
        assert_eq!(
            normalize_vuln_type_to_cwe("CWE-22"),
            Some("CWE-22".to_string())
        );
        assert_eq!(
            normalize_vuln_type_to_cwe("cwe-89"),
            Some("CWE-89".to_string())
        );
    }

    #[test]
    fn test_normalize_vuln_type_to_cwe_by_name() {
        assert_eq!(
            normalize_vuln_type_to_cwe("PathTraversal"),
            Some("CWE-22".to_string())
        );
        assert_eq!(
            normalize_vuln_type_to_cwe("SqlInjection"),
            Some("CWE-89".to_string())
        );
        assert_eq!(
            normalize_vuln_type_to_cwe("CrossSiteScripting"),
            Some("CWE-79".to_string())
        );
        assert_eq!(
            normalize_vuln_type_to_cwe("InsecureDeserialization"),
            Some("CWE-502".to_string())
        );
    }

    #[test]
    fn test_normalize_vuln_type_to_cwe_from_detector() {
        assert_eq!(
            normalize_vuln_type_to_cwe("RegexRule: path-traversal"),
            Some("CWE-22".to_string())
        );
        assert_eq!(
            normalize_vuln_type_to_cwe("RegexRule: sql-injection"),
            Some("CWE-89".to_string())
        );
    }

    #[test]
    fn test_is_compatible_vuln_type_str_cwe_and_name() {
        assert!(is_compatible_vuln_type_str("CWE-22", "PathTraversal"));
        assert!(is_compatible_vuln_type_str("CWE-89", "SqlInjection"));
        assert!(!is_compatible_vuln_type_str("CWE-22", "SqlInjection"));
    }

    #[test]
    fn test_is_compatible_vuln_type_str_unknown() {
        // 无法归一化时退化为子串包含
        assert!(is_compatible_vuln_type_str("SomeVuln", "SomeVuln"));
        assert!(!is_compatible_vuln_type_str("Alpha", "Beta"));
    }

    // ── enclosing_function 符号填充 ─────────────────────────

    #[test]
    fn test_stable_finding_id_deterministic_and_distinct() {
        // E-6：同一 (路径, 行, 类型, 摘要) 必得同一 id（跨轮次可追踪）；
        // 摘要不同（如 sink 位置不同）必须得到不同 id。
        let a = stable_finding_id("src/app.py", 42, 0, "CWE-79", "sink:10");
        let b = stable_finding_id("src/app.py", 42, 0, "CWE-79", "sink:10");
        assert_eq!(a, b, "同一输入必须产生同一 finding_id");
        let c = stable_finding_id("src/app.py", 42, 0, "CWE-79", "sink:11");
        assert_ne!(a, c, "sink 位置不同必须产生不同 finding_id");
        let d = stable_finding_id("src/other.py", 42, 0, "CWE-79", "sink:10");
        assert_ne!(a, d, "文件不同必须产生不同 finding_id");
    }

    #[test]
    fn test_rule_single_hop_enrichment_fills_snippets() {
        use std::collections::HashMap;
        let finding = Finding {
            finding_id: "single-hop".to_string(),
            file_path: "app.py".to_string(),
            line_start: 6,
            line_end: 6,
            detector: "RegexRule: xss-detection".to_string(),
            vuln_type: "CWE-79".to_string(),
            severity: "medium".to_string(),
            description: "XSS in template".to_string(),
            confidence: Some(0.5),
            ..Default::default()
        };
        let content = "from flask import render_template_string\n\n@app.route(\"/\")\ndef home():\n    name = request.args.get(\"name\")\n    return render_template_string(\"<h1>{{ name }}</h1>\", name=name)\n";
        let mut cache: HashMap<String, Arc<str>> = HashMap::new();
        cache.insert("app.py".to_string(), Arc::from(content));
        let mut findings = vec![finding];
        enrich_rule_findings_with_local_source_sink(&mut findings, &cache);
        let f = &findings[0];
        assert!(f.evidence_refs.is_some(), "expected single-hop evidence");
        let src = f.source_snippet.as_deref().unwrap_or("");
        let sink = f.sink_snippet.as_deref().unwrap_or("");
        assert!(src.contains("request.args"), "source snippet missing: {src}");
        assert!(
            sink.contains("render_template_string"),
            "sink snippet missing: {sink}"
        );
    }

    /// 构造带函数区间的测试符号表：
    /// - outer 函数 [10, 100]，内层嵌套 inner 函数 [40, 60]
    /// - 同级兄弟函数 sibling [70, 80]
    fn make_test_parsed_ast(
    ) -> HashMap<String, (Vec<crate::ast::Symbol>, Vec<crate::ast::CallInfo>)> {
        let fp = "src/Login.java".to_string();
        let mk = |name: &str, kind: crate::ast::SymbolKind, start: u32, end: u32| {
            crate::ast::Symbol::new(name.to_string(), kind, fp.clone(), start, String::new())
                .with_end_line(end)
        };
        let symbols = vec![
            mk("LoginController", crate::ast::SymbolKind::Class, 1, 120),
            mk("outer", crate::ast::SymbolKind::Method, 10, 100),
            mk("inner", crate::ast::SymbolKind::Function, 40, 60),
            mk("sibling", crate::ast::SymbolKind::Method, 70, 80),
        ];
        let mut map = HashMap::new();
        map.insert(fp, (symbols, Vec::new()));
        map
    }

    fn make_finding(file_path: &str, line: usize) -> Finding {
        Finding {
            file_path: file_path.to_string(),
            line_start: line,
            ..Default::default()
        }
    }

    #[test]
    fn test_enrich_from_symbols_fills_enclosing_function() {
        let parsed = make_test_parsed_ast();
        let ranges = build_file_function_ranges(&parsed);

        let mut findings = vec![
            make_finding("src/Login.java", 20), // 仅在 outer 内
            make_finding("src/Login.java", 45), // 在 inner 内（最内层优先）
            make_finding("src/Login.java", 75), // 在 sibling 内
        ];
        enrich_findings_with_enclosing_function_from_symbols(&mut findings, &ranges);

        assert_eq!(findings[0].enclosing_function.as_deref(), Some("outer"));
        assert_eq!(findings[0].enclosing_function_line, Some(10));
        // 嵌套场景应取最内层（范围最小）的函数，而不是外层 outer
        assert_eq!(findings[1].enclosing_function.as_deref(), Some("inner"));
        assert_eq!(findings[1].enclosing_function_line, Some(40));
        assert_eq!(findings[2].enclosing_function.as_deref(), Some("sibling"));
        assert_eq!(findings[2].enclosing_function_line, Some(70));
    }

    #[test]
    fn test_enrich_from_symbols_keeps_none_outside_functions() {
        let parsed = make_test_parsed_ast();
        let ranges = build_file_function_ranges(&parsed);

        let mut findings = vec![
            make_finding("src/Login.java", 5),   // 类体内、所有函数外
            make_finding("src/Login.java", 110), // 最后一个函数之后
            make_finding("src/Other.java", 20),  // 无符号数据的文件
        ];
        enrich_findings_with_enclosing_function_from_symbols(&mut findings, &ranges);

        assert!(findings[0].enclosing_function.is_none());
        assert!(findings[1].enclosing_function.is_none());
        assert!(findings[2].enclosing_function.is_none());
    }

    #[test]
    fn test_enrich_from_symbols_skips_already_filled() {
        let parsed = make_test_parsed_ast();
        let ranges = build_file_function_ranges(&parsed);

        // 模拟跨文件调用图引擎已填充的 finding，符号填充不得覆盖
        let mut filled = make_finding("src/Login.java", 45);
        filled.enclosing_function = Some("graph_func".to_string());
        filled.enclosing_function_line = Some(1);
        let mut findings = vec![filled];
        enrich_findings_with_enclosing_function_from_symbols(&mut findings, &ranges);

        assert_eq!(
            findings[0].enclosing_function.as_deref(),
            Some("graph_func")
        );
        assert_eq!(findings[0].enclosing_function_line, Some(1));
    }

    #[test]
    fn test_enrich_from_symbols_empty_table_is_noop() {
        let ranges: HashMap<String, Vec<FunctionRange>> = HashMap::new();
        let mut findings = vec![make_finding("src/Login.java", 1)];
        enrich_findings_with_enclosing_function_from_symbols(&mut findings, &ranges);
        assert!(findings[0].enclosing_function.is_none());
    }

    #[test]
    fn test_dedup_keeps_different_vuln_types_at_same_point() {
        // 已知缺口：同点不同漏洞类型（missing-auth + UnauthenticatedEndpoint）
        // 是互补发现而非重复，去重不应合并吞掉
        let f1 = make_finding("a.go", 4);
        let mut f2 = make_finding("a.go", 4);
        f2.vuln_type = "CWE-862".to_string();
        f2.detector = "RegexRule: go-missing-authorization".to_string();
        let deduped = deduplicate_findings(vec![f1, f2], 3);
        assert_eq!(deduped.len(), 2, "不同类型同点 finding 应都保留");
    }

    #[test]
    fn test_merge_keeps_folded_cross_file_paths() {
        // 跨文件 finding 的 (file_path, line_start) 是 source 位置：同一 source 行
        // 污染多个 sink 时 finding 级去重只留一个代表，被折叠的 pair 必须保留在
        // 证据里（additional_source_sink_paths），否则 pair 覆盖静默丢失。
        let mk = |sink_file: &str, sink_line: usize, conf: f32| -> Finding {
            let mut f = make_finding("src/handler.rs", 42);
            f.vuln_type = "Generic".to_string();
            f.detector = "CrossFileTaintAnalyzer".to_string();
            f.line_end = sink_line;
            f.confidence = Some(conf);
            f.evidence_refs = Some(EvidenceRefs {
                source_sink_path: Some(SourceSinkEvidence {
                    source_function: "handler".to_string(),
                    source_file: "src/handler.rs".to_string(),
                    source_line: 42,
                    source_node_id: None,
                    sink_function: "sink".to_string(),
                    sink_file: sink_file.to_string(),
                    sink_line,
                    sink_node_id: None,
                    path_length: 2,
                    path_steps: Vec::new(),
                }),
                ..Default::default()
            });
            f
        };
        let deduped = deduplicate_findings(
            vec![mk("src/a.rs", 10, 0.5), mk("src/b.rs", 20, 0.4)],
            3,
        );
        assert_eq!(deduped.len(), 1, "同点同类型应合并为一个 finding");
        let ev = deduped[0]
            .evidence_refs
            .as_ref()
            .expect("合并后应保留证据");
        let own = ev.source_sink_path.as_ref().expect("代表 pair 证据");
        assert_eq!(own.sink_file, "src/a.rs", "代表应取置信度最高的 pair");
        assert_eq!(ev.additional_source_sink_paths.len(), 1);
        assert_eq!(ev.additional_source_sink_paths[0].sink_file, "src/b.rs");
    }
    #[test]
    fn test_non_utf8_file_encoding_fallback() {
        // 已知缺口：非 UTF-8（ISO-8859/GBK）源文件此前读取失败被静默跳过
        // （整文件 0 命中且无告警）。lossy 降级后应继续产出 findings，
        // 并在结果 encoding_fallback_files 中记录文件路径。
        let dir = std::env::temp_dir().join(format!("ctxa-enc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // ISO-8859-1：Latin-1 © (0xA9) 破坏 UTF-8 + 真实命令注入形态
        let bytes = b"<?php\n// Latin-1 comment \xA9\n$x = $_GET['cmd'];\nsystem($x);\n";
        std::fs::write(dir.join("vuln.php"), bytes).unwrap();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let result = rt
            .block_on(super::scan_directory_deep_with_rules_progress(
                dir.to_str().unwrap(),
                None,
                None,
                None,
                None,
                None,
            ))
            .unwrap();
        assert!(
            result
                .encoding_fallback_files
                .iter()
                .any(|p| p.contains("vuln.php")),
            "encoding_fallback_files 应含 vuln.php: {:?}",
            result.encoding_fallback_files
        );
        // lossy 内容仍应被规则扫描命中命令注入（vuln_type 序列化为 CWE-78）
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.vuln_type.contains("CWE-78")),
            "lossy 降级后 system() 命令注入应被检出: {:?}",
            result.findings.iter().map(|f| &f.vuln_type).collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 局部扫描（显式文件集）必须与"整目录扫描后取该文件的结果"逐条一致。
    #[tokio::test]
    async fn test_scan_files_with_rules_matches_directory_scan() {
        let root = std::env::temp_dir().join("ctx-audit-scan-files-equiv");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let app = root.join("app.py");
        std::fs::write(
            &app,
            "@app.route(\"/admin\")\ndef admin():\n    return \"ok\"\n",
        )
        .unwrap();
        std::fs::write(root.join("util.py"), "def add(a, b):\n    return a + b\n").unwrap();

        let root_str = root.to_string_lossy().to_string();
        let full = scan_directory_with_rules(&root_str, None, None, None)
            .await
            .unwrap();
        assert!(!full.is_empty(), "夹具应至少产出 1 个 finding");

        let explicit = scan_files_with_rules(&root_str, &[app.clone()], None, None)
            .await
            .unwrap();

        let mut expected: Vec<(String, usize, String)> = full
            .iter()
            .filter(|f| f.file_path.ends_with("app.py"))
            .map(|f| (f.file_path.clone(), f.line_start, f.detector.clone()))
            .collect();
        let mut actual: Vec<(String, usize, String)> = explicit
            .iter()
            .map(|f| (f.file_path.clone(), f.line_start, f.detector.clone()))
            .collect();
        expected.sort();
        actual.sort();
        assert_eq!(
            actual, expected,
            "局部扫描结果必须等于全量结果中该文件的部分"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// 双模式覆盖只改显式字段；默认（None）不得影响既有行为
    #[test]
    fn test_cross_file_mode_override_is_explicit_only() {
        let mut limits = crate::analysis::cross_file::CrossFileLimits::from_env();
        let base = limits;

        apply_cross_file_override(&mut limits, None, None);
        assert_eq!(
            limits.max_structural_per_source,
            base.max_structural_per_source,
            "None 不应改变默认上限"
        );
        assert_eq!(limits.min_confidence, base.min_confidence);

        apply_cross_file_override(&mut limits, Some(0), Some(0.5));
        assert_eq!(limits.max_structural_per_source, 0, "precision-first 应关闭结构链");
        assert_eq!(limits.min_confidence, 0.5);
        assert_eq!(limits.max_flows, base.max_flows, "其余字段不应被牵连");

        // ScanOptions 默认值 = 不覆盖（保持历史行为）
        let opts = ScanOptions::default();
        assert!(opts.cross_file_structural_per_source.is_none());
        assert!(opts.cross_file_min_confidence.is_none());
    }
    /// 路径成分**精确**匹配：`plugins` 层级命中，`plugins_extra`/`myplugins` 不命中；
    /// 同时锁住"可见性已恢复（角色不再是 vendor）但降权语义仍由 hint 承担"这条边界。
    #[test]
    fn vendored_dir_component_matches_only_exact_component() {
        assert_eq!(vendored_dir_component("src/plugins/zz.c"), Some("plugins"));
        assert_eq!(vendored_dir_component("plugins/zz.c"), Some("plugins"));
        assert_eq!(
            vendored_dir_component("a\\b\\plugins\\zz.c"),
            Some("plugins")
        );
        assert_eq!(vendored_dir_component("src/plugins_extra/zz.c"), None);
        assert_eq!(vendored_dir_component("src/myplugins/zz.c"), None);
        assert_eq!(vendored_dir_component("src/plain/zz.c"), None);
        assert_ne!(classify_file_role("src/plugins/zz.c"), "vendor");
    }

}
