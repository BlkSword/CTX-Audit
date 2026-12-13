// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 版本差异信号归因（drift-signals/v1）：把 base / head 两棵源码树的候选链
//! （入口→危险汇）折叠成可比较的信号键，输出"漏洞版独有 / 修复版新增 / 两版都在"。
//!
//! 这是 CVE 定位的归因基础：修复提交常常只是**移动/改名**危险汇，或删掉危险调用，
//! 文件级 diff 无法区分"同一信号换了行号"与"信号真的消失"。这里按语义键比较：
//!
//! - `kind`：`sink.kind`（危险汇类型，如 exec / deserialize / xss）；
//! - `file`：`sink.file` 规范化后的相对路径（剥掉 base/head 根前缀、统一 `/`、折叠 `./..`）；
//! - `symbol`：`steps` 最后一项的符号名（汇所在函数；无 steps 或无名则空串）；
//! - `expr`：`sink.expr` 空白折叠并截断到 120 字符。
//!
//! 三类结果：
//!
//! - `removed`：base 有、head 无——漏洞版独有（修复删掉的危险信号）；
//! - `introduced`：head 有、base 无——修复版新增（重构引入或换了形态）；
//! - `persisting`：两侧都有（未处理的同形信号，样本取 head 侧记录）。
//!
//! 每条样本额外带"改动是否就在汇附近"的邻近性证据（用于把 `persisting` 再分成
//! "汇附近被改过"与"汇与上下文都没动"）：
//!
//! - `base_line` / `head_line`：两侧 `sink.line`（缺失为 `null`）；
//! - `file_changed`：两侧文件规范化全文（CRLF→LF、逐行裁掉行尾空白）是否不同；
//! - `sink_line_changed`：汇所在行（下标 `line - 1`）的行文本是否不同；
//! - `context_changed`：汇行前后各 20 行窗口（越界裁剪）的行文本是否不同——
//!   行号漂移 ±20 内的改动也会被这个窗口捕获；
//! - 读不到文件、行号缺失或越界时一律保守置 `true`（宁可提示"需要人看"，不伪造"没动"）。
//!
//! 顶层 `proximity` 字段：对**全部** `persisting` 信号（不受 `samples` 条数截断）按 `kind`
//! 聚合邻近性计数 `{total, file_changed, sink_line_changed, context_changed}`，
//! 用来区分"汇附近确实没改"与"改在附近的样本没进前 20 条"；键按字典序、口径与样本字段一致。
//!
//! 顶层 `upstream` 字段：对**全部** `persisting` 信号（同样不受样本条数截断）归因"上游是否
//! 动过"，供回放区分"汇本身没改、但调用链上游/配置层改了"：
//!
//! - `step_file_changed`：步骤文件变更计数（`steps[*].file` 规范化后去掉汇所在文件，
//!   取 base/head 两侧步骤文件并集去重；同一文件被多条信号共用时按信号各计一次）；
//! - `signals_with_step_change`：至少有一个变更步骤文件的 `persisting` 信号数；
//! - `config_files_changed` / `config_files_changed_count`：两侧"配置类文件"内容不同或
//!   新增/删除的相对路径（字典序）与条数；判定为后缀 `.yml/.yaml/.properties/.xml/.conf`
//!   且路径含 `config` / `security` / `web` / `middleware` 任一；
//! - `by_kind`：按汇类型的步骤文件变更计数 `{kind: {step_changed}}`，Σ 等于
//!   `step_file_changed`；`persisting` 出现过的 `kind` 全部列出（计数可为 0）；
//! - 比较一律用规范化全文（CRLF→LF、逐行裁行尾空白），与邻近性字段同口径；一侧缺失
//!   （新增/删除/读不到）保守算 changed；配置类文件遍历按目录项名字排序、广度优先，
//!   候选数与目录数各有安全上限，超限置 `config_files_truncated = true`。
//!
//! 边界与确定性：
//!
//! - 只读：不写文件、不看墙钟、不用随机数；排序一律按键字典序（kind → file → symbol → expr），
//!   同一键重复出现时保留候选链原排序里最先的一条；
//! - 两侧各扫一遍候选链代价高，比较集按候选链原有排序取前 2000 条（`limit` 只控制样本条数，
//!   不影响比较集），任一侧超过即输出 `truncated = true`，此时 counts 只代表被比较的子集；
//! - `limit`：每类（removed / introduced / persisting）输出样本条数上限，`0` 表示用默认值 20，
//!   大于 1000 时按 1000 收敛；
//! - 键只到"函数 + 表达式"粒度，不建模行号与参数流：同名同形的汇在不同分支被改动时
//!   会合并成同一条 `persisting`，需要行级证据时再看 `ctx-audit chain` 的单链条目。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

/// 每侧参与比较的候选链条数上限：比较集固定取按原排序的前该条数，超出即标 `truncated`。
const MAX_COMPARE_CHAINS: usize = 2000;

/// 每类差异输出的样本条数上限。
const SAMPLE_LIMIT: usize = 20;

/// 表达式键的字符截断上限。
const EXPR_MAX_CHARS: usize = 120;

/// 每类样本条数的安全上限（`--limit` 过大时收敛，避免报告撑爆）。
const MAX_SAMPLE_LIMIT: usize = 1000;

/// 汇邻近性上下文窗口半径（行）：以汇行为中心比较前后各 20 行（越界裁剪）。
const CONTEXT_RADIUS: usize = 20;

/// 配置类文件候选的路径数上限：超出即置 `config_files_truncated = true`（按字典序收敛）。
const MAX_CONFIG_FILES: usize = 1000;

/// 配置类文件扫描遍历的目录数上限：防御符号链接环，超出同样标记截断。
const MAX_SCAN_DIRS: usize = 20_000;

/// 配置类文件的路径关键词：相对路径（小写）含任一即命中，需同时满足后缀判定。
const CONFIG_PATH_KEYWORDS: [&str; 4] = ["config", "security", "web", "middleware"];

/// 一条候选链的归并键。
///
/// 字段声明顺序即字典序（kind → file → symbol → expr），由派生的 `Ord` 依序比较，
/// 因此 `BTreeMap` 的迭代顺序就是确定的输出顺序。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SignalKey {
    kind: String,
    file: String,
    symbol: String,
    expr: String,
}

/// 归并键附带的样本信息（证据分层 + 入口路由 + 汇行号 + 调用链步骤文件）。
#[derive(Clone, Debug)]
struct ChainSignal {
    tier: String,
    entry_route: String,
    /// 汇行号（`sink.line`，缺失为 `None`）；只作邻近性证据，不参与归并键比较。
    line: Option<u64>,
    /// 调用链步骤文件（`steps[*].file` 规范化后的相对路径，按链上顺序去重；无 steps 则为空）。
    /// 只作上游归因，不参与归并键比较。
    step_files: Vec<String>,
}

/// 一条待输出样本：同一信号键在 base / head 两侧各自的记录（一侧缺失即该类独有）。
struct SampleEntry<'a> {
    key: &'a SignalKey,
    base: Option<&'a ChainSignal>,
    head: Option<&'a ChainSignal>,
}

impl<'a> SampleEntry<'a> {
    /// 展示侧记录：优先 head（当前树），缺 head 时退回 base（`removed` 样本）。
    fn shown(&self) -> Option<&'a ChainSignal> {
        self.head.or(self.base)
    }
}

/// 版本差异信号归因报告：比较 base / head 两棵源码树的候选链键集合。
///
/// - `base` / `head`：两棵源码树根目录（只读）；
/// - `limit`：每类差异输出的样本条数上限；`0` 表示用默认值 20。
///
/// 返回 `drift-signals/v1` 报告：`counts` / `by_kind` / `samples` 三类差异（removed /
/// introduced / persisting），外加 `truncated` 与 `compare`（两侧候选链规模与生效上限）。
/// 每条样本除信号键与证据分层外，还带汇邻近性字段（`base_line` / `head_line` /
/// `file_changed` / `sink_line_changed` / `context_changed`，口径见模块文档）；
/// 顶层 `proximity` 对全部 `persisting` 信号按 `kind` 聚合同一组计数（不受样本条数截断）；
/// 顶层 `upstream` 归因 persisting 信号的步骤文件与两侧配置类文件是否改动（同样不截断）。
pub fn drift_signals_report(base: &Path, head: &Path, limit: usize) -> Result<Value, String> {
    // 每类样本条数上限：limit = 0 表示用默认值，过大时按 MAX_SAMPLE_LIMIT 收敛
    let sample_limit = if limit == 0 {
        SAMPLE_LIMIT
    } else {
        limit.min(MAX_SAMPLE_LIMIT)
    };
    // 两侧共用 base/head 根做路径前缀剥离，保证同一文件在两侧落到同一相对键
    let roots: [&Path; 2] = [base, head];
    // 比较集固定取前 MAX_COMPARE_CHAINS 条候选链（limit 不参与比较集取舍）
    let (base_signals, base_chains) = collect_side_signals(base, &roots)?;
    let (head_signals, head_chains) = collect_side_signals(head, &roots)?;

    // BTreeMap 按键有序迭代 ⇒ 下面三个 Vec 天然按键字典序排列，样本顺序确定
    let mut removed: Vec<SampleEntry> = Vec::new();
    let mut introduced: Vec<SampleEntry> = Vec::new();
    let mut persisting: Vec<SampleEntry> = Vec::new();
    for (key, base_sig) in base_signals.iter() {
        match head_signals.get(key) {
            // 两侧同在：展示取 head 侧（当前树）的层级与入口，但两侧行号都保留作邻近性证据
            Some(head_sig) => persisting.push(SampleEntry {
                key,
                base: Some(base_sig),
                head: Some(head_sig),
            }),
            None => removed.push(SampleEntry {
                key,
                base: Some(base_sig),
                head: None,
            }),
        }
    }
    for (key, head_sig) in head_signals.iter() {
        if !base_signals.contains_key(key) {
            introduced.push(SampleEntry {
                key,
                base: None,
                head: Some(head_sig),
            });
        }
    }

    // 邻近性统计共用一对文件缓存：persisting 全量与三类样本都只按需各读一次文件
    let mut base_cache = FileCache::new(base);
    let mut head_cache = FileCache::new(head);
    let proximity = proximity_by_kind(&persisting, &mut base_cache, &mut head_cache);
    // 上游/配置归因：persisting 信号的步骤文件与两侧配置类文件是否改动（供回放判定上游）
    let upstream = upstream_summary(&persisting, base, head, &mut base_cache, &mut head_cache);
    let upstream_by_kind: BTreeMap<String, Value> = upstream
        .by_kind
        .iter()
        .map(|(kind, count)| (kind.clone(), json!({ "step_changed": count })))
        .collect();
    let config_files_changed_count = upstream.config_files_changed.len();
    let removed_samples = signal_samples(&removed, sample_limit, &mut base_cache, &mut head_cache);
    let introduced_samples =
        signal_samples(&introduced, sample_limit, &mut base_cache, &mut head_cache);
    let persisting_samples =
        signal_samples(&persisting, sample_limit, &mut base_cache, &mut head_cache);

    // 任一侧候选链超过比较集上限即标记截断（counts 只代表被比较的子集）
    let truncated = base_chains > MAX_COMPARE_CHAINS || head_chains > MAX_COMPARE_CHAINS;
    Ok(json!({
        "schema": "drift-signals/v1",
        "base": display_path(base),
        "head": display_path(head),
        "counts": {
            "removed": removed.len(),
            "introduced": introduced.len(),
            "persisting": persisting.len(),
        },
        "by_kind": {
            "removed": count_by_kind(&removed),
            "introduced": count_by_kind(&introduced),
            "persisting": count_by_kind(&persisting),
        },
        "samples": {
            "removed": removed_samples,
            "introduced": introduced_samples,
            "persisting": persisting_samples,
        },
        // 全部 persisting 信号（不受样本条数截断）按汇类型聚合的邻近性计数
        "proximity": proximity,
        // 上游/配置归因：persisting 信号的步骤文件 + 两侧配置类文件是否改动（口径见模块文档）
        "upstream": {
            "step_file_changed": upstream.step_file_changed,
            "signals_with_step_change": upstream.signals_with_step_change,
            "config_files_changed_count": config_files_changed_count,
            "config_files_changed": upstream.config_files_changed,
            "config_files_truncated": upstream.config_files_truncated,
            "by_kind": upstream_by_kind,
        },
        "truncated": truncated,
        // 两侧规模与生效上限：用于判断 counts 是全集还是被截断的子集
        "compare": {
            "chains_base": base_chains,
            "chains_head": head_chains,
            "signals_base": base_signals.len(),
            "signals_head": head_signals.len(),
            "chain_cap": MAX_COMPARE_CHAINS,
            "sample_limit": sample_limit,
            "limit": limit,
        },
    }))
}

/// 采集一侧的候选链信号：返回 (键 → 样本信息, 该侧候选链总数)。
///
/// 下层以 `limit = 0` 取全部候选链，本层再按 `MAX_COMPARE_CHAINS` 收敛比较集，
/// 让 `truncated` 的含义可解释（只表示比较集被 2000 条安全上限截断）。
fn collect_side_signals(
    root: &Path,
    roots: &[&Path],
) -> Result<(BTreeMap<SignalKey, ChainSignal>, usize), String> {
    let report = super::chain_candidates_report(root, 0, None, None, None, true, None)?;
    let chains = match report.get("chains").and_then(|v| v.as_array()) {
        Some(items) => items,
        None => return Ok((BTreeMap::new(), 0)),
    };
    let mut signals: BTreeMap<SignalKey, ChainSignal> = BTreeMap::new();
    // 候选链已由 candidates 按证据分层/评分做过确定性排序，这里按原顺序取前 cap 条
    for chain in chains.iter().take(MAX_COMPARE_CHAINS) {
        let key = signal_key(chain, roots);
        signals
            .entry(key)
            .or_insert_with(|| chain_signal(chain, roots));
    }
    Ok((signals, chains.len()))
}

/// 单条候选链 → 归并键（kind / 相对路径 / 汇所在符号 / 规范化表达式）。
fn signal_key(chain: &Value, roots: &[&Path]) -> SignalKey {
    let sink = chain.get("sink");
    let kind = sink
        .and_then(|s| s.get("kind"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let file = normalize_rel_path(
        sink.and_then(|s| s.get("file"))
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        roots,
    );
    let expr = normalize_expr(
        sink.and_then(|s| s.get("expr"))
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    );
    SignalKey {
        kind,
        file,
        symbol: sink_symbol(chain),
        expr,
    }
}

/// 单条候选链 → 样本信息（证据分层 + 入口路由 + 步骤文件；`entry` 为 null 时路由为空串）。
fn chain_signal(chain: &Value, roots: &[&Path]) -> ChainSignal {
    let tier = chain
        .get("evidence")
        .and_then(|e| e.get("tier"))
        .and_then(|v| v.as_str())
        .or_else(|| chain.get("tier").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    let entry_route = chain
        .get("entry")
        .and_then(|e| e.get("route"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    // 汇行号只作邻近性证据：missing / 非数字都记 None，由比较处保守置 true
    let line = chain
        .get("sink")
        .and_then(|s| s.get("line"))
        .and_then(|v| v.as_u64());
    ChainSignal {
        tier,
        entry_route,
        line,
        step_files: collect_step_files(chain, roots),
    }
}

/// 汇所在符号：取 `steps` 最后一项的名字（`symbol` 字段，兼容 `name`）；无 steps 或无名则空串。
fn sink_symbol(chain: &Value) -> String {
    let Some(steps) = chain.get("steps").and_then(|v| v.as_array()) else {
        return String::new();
    };
    let Some(last) = steps.last() else {
        return String::new();
    };
    last.get("symbol")
        .and_then(|v| v.as_str())
        .or_else(|| last.get("name").and_then(|v| v.as_str()))
        .unwrap_or("")
        .trim()
        .to_string()
}

/// 调用链步骤文件：`steps[*].file` 规范化后的相对路径，按链上顺序去重（空路径跳过）。
///
/// 步骤数组来自候选链 JSON（每项 `file` / `line` / `symbol`），文件路径与 `sink.file`
/// 同一套规范化口径，保证两侧同名文件落到同一键上。
fn collect_step_files(chain: &Value, roots: &[&Path]) -> Vec<String> {
    let Some(steps) = chain.get("steps").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for step in steps.iter() {
        let rel = normalize_rel_path(
            step.get("file").and_then(|v| v.as_str()).unwrap_or(""),
            roots,
        );
        if rel.is_empty() || out.contains(&rel) {
            continue;
        }
        out.push(rel);
    }
    out
}

/// 按汇类型统计条数（`BTreeMap` 保证输出键有序）。
fn count_by_kind(items: &[SampleEntry<'_>]) -> BTreeMap<String, usize> {
    let mut out: BTreeMap<String, usize> = BTreeMap::new();
    for item in items.iter() {
        *out.entry(item.key.kind.clone()).or_insert(0) += 1;
    }
    out
}

/// 取前 `cap` 条样本（调用方已按键字典序排好，输出确定）。
///
/// 每条样本在原有信号键 / 证据分层之后追加汇邻近性字段；文件读取走调用方传入的缓存
/// （同一文件在整份报告里每侧最多读一次）。
fn signal_samples(
    entries: &[SampleEntry<'_>],
    cap: usize,
    base_cache: &mut FileCache<'_>,
    head_cache: &mut FileCache<'_>,
) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for entry in entries.iter().take(cap) {
        out.push(sample_json(entry, base_cache, head_cache));
    }
    out
}

/// 一条样本的汇邻近性证据：两侧汇行号 + 三项比较结果（口径见模块文档）。
struct Proximity {
    base_line: Option<u64>,
    head_line: Option<u64>,
    file_changed: bool,
    sink_line_changed: bool,
    context_changed: bool,
}

/// 计算一条样本的邻近性证据：文件按侧缓存，同一文件每侧只读一次。
fn proximity_of(
    entry: &SampleEntry<'_>,
    base_cache: &mut FileCache<'_>,
    head_cache: &mut FileCache<'_>,
) -> Proximity {
    let key = entry.key;
    let base_line = entry.base.and_then(|s| s.line);
    let head_line = entry.head.and_then(|s| s.line);
    let base_lines = base_cache.lines(&key.file);
    let head_lines = head_cache.lines(&key.file);
    Proximity {
        base_line,
        head_line,
        file_changed: file_changed(base_lines, head_lines),
        sink_line_changed: sink_line_changed(base_lines, base_line, head_lines, head_line),
        context_changed: context_changed(base_lines, base_line, head_lines, head_line),
    }
}

/// 一条样本 → JSON：原有键不动，仅在尾部追加汇邻近性证据。
fn sample_json(
    entry: &SampleEntry<'_>,
    base_cache: &mut FileCache<'_>,
    head_cache: &mut FileCache<'_>,
) -> Value {
    let key = entry.key;
    let sig = entry.shown();
    let prox = proximity_of(entry, base_cache, head_cache);
    json!({
        "kind": key.kind.as_str(),
        "file": key.file.as_str(),
        "symbol": key.symbol.as_str(),
        "expr": key.expr.as_str(),
        "tier": sig.map(|s| s.tier.as_str()).unwrap_or(""),
        "entry_route": sig.map(|s| s.entry_route.as_str()).unwrap_or(""),
        // ── 汇邻近性证据：回答"这次改动是否就落在汇附近" ──
        "base_line": prox.base_line,
        "head_line": prox.head_line,
        "file_changed": prox.file_changed,
        "sink_line_changed": prox.sink_line_changed,
        "context_changed": prox.context_changed,
    })
}

/// 单个汇类型的邻近性聚合计数（口径与样本字段完全一致）。
#[derive(Default)]
struct ProximityCounts {
    total: usize,
    file_changed: usize,
    sink_line_changed: usize,
    context_changed: usize,
}

/// 全部 `persisting` 信号按 `kind` 聚合邻近性计数，返回按键字典序排列的 JSON 对象。
///
/// 不截断到样本条数：某类信号若真的"改在汇附近"但没排进前 20 条样本，这里的计数仍会体现。
/// 复用调用方传入的文件缓存，因此聚合本身不额外读文件。
fn proximity_by_kind(
    entries: &[SampleEntry<'_>],
    base_cache: &mut FileCache<'_>,
    head_cache: &mut FileCache<'_>,
) -> BTreeMap<String, Value> {
    let mut counts: BTreeMap<String, ProximityCounts> = BTreeMap::new();
    for entry in entries.iter() {
        let prox = proximity_of(entry, base_cache, head_cache);
        let slot = counts.entry(entry.key.kind.clone()).or_default();
        slot.total += 1;
        if prox.file_changed {
            slot.file_changed += 1;
        }
        if prox.sink_line_changed {
            slot.sink_line_changed += 1;
        }
        if prox.context_changed {
            slot.context_changed += 1;
        }
    }
    counts
        .into_iter()
        .map(|(kind, c)| {
            (
                kind,
                json!({
                    "total": c.total,
                    "file_changed": c.file_changed,
                    "sink_line_changed": c.sink_line_changed,
                    "context_changed": c.context_changed,
                }),
            )
        })
        .collect()
}

/// `upstream` 聚合：persisting 信号的调用链上游（步骤文件）与配置类文件是否改动。
struct UpstreamSummary {
    /// 步骤文件变更计数（信号 × 去重文件；同一文件被多条信号共用时按信号各计一次）。
    step_file_changed: usize,
    /// 至少有一个变更步骤文件的 persisting 信号数（信号级计数，供回放直接判定）。
    signals_with_step_change: usize,
    /// 两侧配置类文件候选并集中内容不同/新增/删除的相对路径（字典序）。
    config_files_changed: Vec<String>,
    /// 配置类文件候选扫描是否因 `MAX_CONFIG_FILES` / `MAX_SCAN_DIRS` 截断。
    config_files_truncated: bool,
    /// 各汇类型的步骤文件变更数（键字典序；Σ = `step_file_changed`）。
    by_kind: BTreeMap<String, usize>,
}

/// 计算 `upstream` 聚合：persisting 信号的步骤文件变更 + 两侧配置类文件变更。
///
/// 步骤文件取 base/head 两侧链上步骤文件的并集（去掉汇所在文件），按规范化全文比较；
/// 配置类文件按目录遍历取两侧候选并集，比较口径相同。两侧读不到的路径一律保守算 changed。
/// 文件读取复用调用方传入的缓存，因此本聚合不会重复读同一文件。
fn upstream_summary(
    entries: &[SampleEntry<'_>],
    base: &Path,
    head: &Path,
    base_cache: &mut FileCache<'_>,
    head_cache: &mut FileCache<'_>,
) -> UpstreamSummary {
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut step_file_changed = 0usize;
    let mut signals_with_step_change = 0usize;
    for entry in entries.iter() {
        let changed = changed_step_file_count(entry, base_cache, head_cache);
        // 计数为 0 也要建键：by_kind 覆盖全部 persisting 汇类型（0 显式出现，便于回放判读）
        *by_kind.entry(entry.key.kind.clone()).or_insert(0) += changed;
        step_file_changed += changed;
        if changed > 0 {
            signals_with_step_change += 1;
        }
    }
    // 配置类文件：两侧候选并集，规范化全文不同或一侧缺失（新增/删除/读不到）即算改动
    let (base_config, base_truncated) = collect_config_files(base);
    let (head_config, head_truncated) = collect_config_files(head);
    let mut union: BTreeSet<String> = BTreeSet::new();
    union.extend(base_config);
    union.extend(head_config);
    let mut config_files_changed: Vec<String> = Vec::new();
    for rel in union.iter() {
        let base_lines = base_cache.lines(rel);
        let head_lines = head_cache.lines(rel);
        if file_changed(base_lines, head_lines) {
            config_files_changed.push(rel.clone());
        }
    }
    UpstreamSummary {
        step_file_changed,
        signals_with_step_change,
        config_files_changed,
        config_files_truncated: base_truncated || head_truncated,
        by_kind,
    }
}

/// 一条 persisting 信号里"步骤文件在 base/head 内容不同"的数量。
///
/// 步骤文件取 base → head 两侧链上步骤的并集（去重、按链上顺序），去掉汇所在文件
/// （`sink.file`）与空路径；一侧缺失文件（新增/删除/读不到）保守算 changed。
fn changed_step_file_count(
    entry: &SampleEntry<'_>,
    base_cache: &mut FileCache<'_>,
    head_cache: &mut FileCache<'_>,
) -> usize {
    let mut changed = 0usize;
    let mut seen: Vec<&str> = Vec::new();
    for sig in [entry.base, entry.head].into_iter().flatten() {
        for file in sig.step_files.iter() {
            let file = file.as_str();
            if file.is_empty() || file == entry.key.file.as_str() || seen.contains(&file) {
                continue;
            }
            seen.push(file);
            let base_lines = base_cache.lines(file);
            let head_lines = head_cache.lines(file);
            if file_changed(base_lines, head_lines) {
                changed += 1;
            }
        }
    }
    changed
}

/// 配置类文件判定：后缀 ∈ `.yml/.yaml/.properties/.xml/.conf`，且相对路径（小写）含
/// `config` / `security` / `web` / `middleware` 任一。
fn is_config_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(ext, "yml" | "yaml" | "properties" | "xml" | "conf")
        && CONFIG_PATH_KEYWORDS.iter().any(|kw| lower.contains(*kw))
}

/// 遍历一侧文件树，挑出配置类文件候选的相对路径（字典序去重）。
///
/// 遍历口径与索引一致（`index::should_skip` 跳过依赖/构建/点号目录）：目录项按名字排序、
/// 广度优先，保证同一棵树在任何机器上得到同样的候选集与截断点（确定性、不看墙钟）。
/// 返回 (路径列表, 是否截断)：达到 `MAX_CONFIG_FILES` 或 `MAX_SCAN_DIRS` 即截断。
fn collect_config_files(root: &Path) -> (Vec<String>, bool) {
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut truncated = false;
    let mut dirs_seen = 0usize;
    let mut queue: VecDeque<(PathBuf, String)> =
        VecDeque::from([(root.to_path_buf(), String::new())]);
    'walk: while let Some((dir, dir_rel)) = queue.pop_front() {
        if dirs_seen >= MAX_SCAN_DIRS {
            truncated = true;
            break;
        }
        dirs_seen += 1;
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().to_string();
            let path = entry.path();
            let child_rel = if dir_rel.is_empty() {
                name.clone()
            } else {
                format!("{dir_rel}/{name}")
            };
            if path.is_dir() {
                if !super::index::should_skip(&name) {
                    queue.push_back((path, child_rel));
                }
                continue;
            }
            if !is_config_file(&child_rel) {
                continue;
            }
            if out.len() >= MAX_CONFIG_FILES {
                truncated = true;
                break 'walk;
            }
            out.insert(child_rel);
        }
    }
    (out.into_iter().collect(), truncated)
}

/// 单侧文件内容缓存：键是规范化后的相对路径，值是可读时的规范化行文本（`None` = 读不到）。
struct FileCache<'a> {
    root: &'a Path,
    files: BTreeMap<String, Option<Vec<String>>>,
}

impl<'a> FileCache<'a> {
    fn new(root: &'a Path) -> Self {
        FileCache {
            root,
            files: BTreeMap::new(),
        }
    }

    /// 读取并规范化相对路径文件的行文本；读不到（或路径无法归属到本侧树）返回 `None`。
    fn lines(&mut self, rel: &str) -> Option<&[String]> {
        if !self.files.contains_key(rel) {
            let lines = read_norm_lines(self.root, rel);
            self.files.insert(rel.to_string(), lines);
        }
        self.files.get(rel).and_then(|v| v.as_deref())
    }
}

/// 读取相对路径文件并按口径规范化：UTF-8 读入 → `\r\n` 统一为 `\n` → 每行裁掉行尾空白。
///
/// 读失败（含非 UTF-8）返回 `None`；调用方据此把邻近性字段保守置 `true`。
fn read_norm_lines(root: &Path, rel: &str) -> Option<Vec<String>> {
    if rel.is_empty() {
        return None;
    }
    // 归一化后仍是绝对风格路径（未能剥离根前缀）：无法归属到单侧树，按不可读处理
    if is_abs_like(rel) {
        return None;
    }
    let raw = std::fs::read_to_string(root.join(rel)).ok()?;
    let text = raw.replace("\r\n", "\n");
    Some(
        text.split('\n')
            .map(|line| line.trim_end().to_string())
            .collect(),
    )
}

/// 规范化全文是否相同：逐行比较等价于比较 `行文本.join("\n")`。
fn same_text(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x == y)
}

/// 文件内容是否变化：任一侧读不到即保守置 `true`。
fn file_changed(base: Option<&[String]>, head: Option<&[String]>) -> bool {
    match (base, head) {
        (Some(a), Some(b)) => !same_text(a, b),
        _ => true,
    }
}

/// 取 1 基行号对应的行文本：行号缺失、为 0 或越界都返回 `None`。
fn line_text(lines: Option<&[String]>, line: Option<u64>) -> Option<&str> {
    let lines = lines?;
    let idx = usize::try_from(line?.checked_sub(1)?).ok()?;
    lines.get(idx).map(|s| s.as_str())
}

/// 汇所在行文本是否变化：任一侧缺文件 / 缺行号 / 越界都保守判为 `true`。
fn sink_line_changed(
    base: Option<&[String]>,
    base_line: Option<u64>,
    head: Option<&[String]>,
    head_line: Option<u64>,
) -> bool {
    match (line_text(base, base_line), line_text(head, head_line)) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

/// 汇行前后各 `CONTEXT_RADIUS` 行的窗口文本（越界裁剪；行号缺失 / 越界返回 `None`）。
fn context_window(lines: Option<&[String]>, line: Option<u64>) -> Option<Vec<&str>> {
    let lines = lines?;
    let idx = usize::try_from(line?.checked_sub(1)?).ok()?;
    if idx >= lines.len() {
        return None;
    }
    let start = idx.saturating_sub(CONTEXT_RADIUS);
    let end = (idx + CONTEXT_RADIUS).min(lines.len() - 1);
    Some(lines[start..=end].iter().map(|s| s.as_str()).collect())
}

/// 汇上下文是否变化：窗口文本不同则 `true`；读不到 / 行号缺失 / 越界同样保守置 `true`。
///
/// 窗口覆盖 ±20 行，因此行号漂移不超过 20 行的小改动仍会被这里捕获。
fn context_changed(
    base: Option<&[String]>,
    base_line: Option<u64>,
    head: Option<&[String]>,
    head_line: Option<u64>,
) -> bool {
    match (
        context_window(base, base_line),
        context_window(head, head_line),
    ) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

/// 展示用路径：统一 `/`（输出不依赖平台分隔符）。
fn display_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// 相对路径规范化：统一 `/`、剥离 base/head 根前缀、折叠 `.` / `..` 段。
fn normalize_rel_path(raw: &str, roots: &[&Path]) -> String {
    let unified = raw.trim().replace('\\', "/");
    if unified.is_empty() {
        return String::new();
    }
    // 相对路径（`load_files` 产出即为相对路径）直接用；绝对路径先按已知根剥前缀，
    // 保证同一文件在 base/head 两侧落到同一键。
    let rel = if is_abs_like(&unified) {
        strip_known_root(&unified, roots).unwrap_or(unified)
    } else {
        unified
    };
    collapse_dots(&rel)
}

/// 是否形如绝对路径：`/x`、`C:/x` 或 `//host/share`（Windows 盘符也算）。
fn is_abs_like(p: &str) -> bool {
    if p.starts_with('/') {
        return true;
    }
    let b = p.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

/// 剥离已知根前缀：先精确匹配，再按 ASCII 大小写不敏感兜底（Windows 盘符/路径大小写差异）。
fn strip_known_root(raw: &str, roots: &[&Path]) -> Option<String> {
    let mut normalized_roots: Vec<String> = Vec::new();
    for root in roots.iter() {
        let r = root.to_string_lossy().replace('\\', "/");
        let r = r.trim_end_matches('/').to_string();
        if r.is_empty() || r == "." {
            continue;
        }
        normalized_roots.push(r);
    }
    for root in normalized_roots.iter() {
        if let Some(rest) = strip_prefix_seg(raw, root) {
            return Some(rest.to_string());
        }
    }
    let lower = raw.to_ascii_lowercase();
    for root in normalized_roots.iter() {
        let lower_root = root.to_ascii_lowercase();
        if let Some(rest) = strip_prefix_seg(&lower, &lower_root) {
            // 大小写不敏感命中：两侧字节长度一致，按剩余长度从原串切片，保留原始大小写
            let start = raw.len() - rest.len();
            return Some(raw[start..].to_string());
        }
    }
    None
}

/// 按"整段"前缀剥离：`raw == prefix` 得空串，`raw` 以 `prefix/` 开头得剩余部分，否则 None。
fn strip_prefix_seg<'a>(raw: &'a str, prefix: &str) -> Option<&'a str> {
    if raw == prefix {
        return Some("");
    }
    let rest = raw.strip_prefix(prefix)?;
    rest.strip_prefix('/')
}

/// 折叠路径段：丢弃空段与 `.`，`..` 回退上一级（无可回退时保留），返回 `/` 连接结果。
fn collapse_dots(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if parts.last().map(|p| *p != "..").unwrap_or(false) {
                    parts.pop();
                } else {
                    // 无法再回退的 `..` 原样保留，避免把不同文件折叠成同一键
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// 表达式规范化：折叠所有空白为单个空格、去首尾空白，按字符截断到 `EXPR_MAX_CHARS`。
fn normalize_expr(raw: &str) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= EXPR_MAX_CHARS {
        return collapsed;
    }
    // 按字符（非字节）截断，避免在多字节字符中间切断
    collapsed.chars().take(EXPR_MAX_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rel_path_normalizes_separators_and_root() {
        let root = Path::new("C:/repo/ctx");
        assert_eq!(normalize_rel_path("src/a.js", &[root]), "src/a.js");
        assert_eq!(
            normalize_rel_path("C:\\repo\\ctx\\src\\a.js", &[root]),
            "src/a.js"
        );
        assert_eq!(normalize_rel_path("./src/../src/b.js", &[root]), "src/b.js");
        assert_eq!(
            normalize_rel_path("C:/other/x.js", &[root]),
            "C:/other/x.js"
        );
    }

    #[test]
    fn expr_collapses_whitespace_and_truncates() {
        assert_eq!(
            normalize_expr("  runtime\n\t exec( x ) "),
            "runtime exec( x )"
        );
        let long = "a".repeat(EXPR_MAX_CHARS + 40);
        assert_eq!(normalize_expr(&long).chars().count(), EXPR_MAX_CHARS);
    }

    #[test]
    fn key_orders_by_kind_file_symbol_expr() {
        let k1 = SignalKey {
            kind: "exec".to_string(),
            file: "b.js".to_string(),
            symbol: "run".to_string(),
            expr: "exec(x)".to_string(),
        };
        let k2 = SignalKey {
            file: "a.js".to_string(),
            ..k1.clone()
        };
        assert!(k2 < k1);
    }

    #[test]
    fn chain_json_maps_to_signal_key() {
        let chain = json!({
            "sink": {"kind": "exec", "file": "src/a.js", "line": 7, "expr": "  exec(\n  cmd ) "},
            "steps": [{"symbol": "outer"}, {"symbol": "run"}],
            "entry": {"route": "/run"},
            "evidence": {"tier": "structural"},
        });
        let key = signal_key(&chain, &[]);
        assert_eq!(key.kind, "exec");
        assert_eq!(key.file, "src/a.js");
        assert_eq!(key.symbol, "run");
        assert_eq!(key.expr, "exec( cmd )");
        let sig = chain_signal(&chain, &[]);
        assert_eq!(sig.tier, "structural");
        assert_eq!(sig.entry_route, "/run");
        assert_eq!(sig.line, Some(7));

        // entry 为 null、steps 为空、expr 缺失：样本字段退化为空串
        let bare = json!({
            "sink": {"kind": "eval", "file": "b.py"},
            "steps": [],
            "entry": null,
            "evidence": {"tier": "heuristic"},
        });
        let bare_key = signal_key(&bare, &[]);
        assert_eq!(bare_key.kind, "eval");
        assert_eq!(bare_key.file, "b.py");
        assert_eq!(bare_key.symbol, "");
        assert_eq!(bare_key.expr, "");
        assert_eq!(chain_signal(&bare, &[]).entry_route, "");
        assert_eq!(chain_signal(&bare, &[]).line, None);
        assert!(chain_signal(&bare, &[]).step_files.is_empty());
    }

    #[test]
    fn context_window_covers_line_and_clips_edges() {
        let lines: Vec<String> = (0..100).map(|i| format!("l{i}")).collect();
        let window = context_window(Some(&lines), Some(50)).expect("窗口应存在");
        assert_eq!(window.len(), 2 * CONTEXT_RADIUS + 1);
        assert_eq!(window[0], "l29");
        assert_eq!(window[CONTEXT_RADIUS], "l49");
        assert_eq!(window[2 * CONTEXT_RADIUS], "l69");
        // 越界裁剪：首行 / 末行只剩半侧窗口
        assert_eq!(context_window(Some(&lines), Some(1)).unwrap().len(), 21);
        assert_eq!(context_window(Some(&lines), Some(100)).unwrap().len(), 21);
        // 行号缺失 / 越界 / 空文件 / 文件读不到：窗口不存在
        assert!(context_window(Some(&lines), None).is_none());
        assert!(context_window(Some(&lines), Some(0)).is_none());
        assert!(context_window(Some(&lines), Some(101)).is_none());
        assert!(context_window(Some(&[]), Some(1)).is_none());
        assert!(context_window(None, Some(1)).is_none());
    }

    #[test]
    fn proximity_flags_follow_normalized_text() {
        let base: Vec<String> = vec!["fn a() {".into(), "  exec(cmd)".into(), "}".into()];
        let mut head = base.clone();
        head[1] = "  exec(safe)".into();
        // 同一行文本不同 ⇒ 汇行变化；上下文随之变化；全文也变化
        assert!(file_changed(Some(&base), Some(&head)));
        assert!(!same_text(&base, &head));
        assert!(sink_line_changed(
            Some(&base),
            Some(2),
            Some(&head),
            Some(2)
        ));
        assert!(context_changed(Some(&base), Some(2), Some(&head), Some(2)));
        // 行号互换（漂移）时按各自行号取窗口：窗口内容不同 ⇒ 上下文变化
        let shifted: Vec<String> = vec![
            "// 新增注释".into(),
            "fn a() {".into(),
            "  exec(cmd)".into(),
            "}".into(),
        ];
        assert!(file_changed(Some(&base), Some(&shifted)));
        assert!(!sink_line_changed(
            Some(&base),
            Some(2),
            Some(&shifted),
            Some(3)
        ));
        assert!(context_changed(
            Some(&base),
            Some(2),
            Some(&shifted),
            Some(3)
        ));
        // 行尾空白在规范化阶段已被裁掉：裁剪后与 base 逐行相同（不算改动）
        let trailing_raw = ["fn a() {  ", "  exec(cmd)\t", "}   "];
        let trailing: Vec<String> = trailing_raw
            .iter()
            .map(|l| l.trim_end().to_string())
            .collect();
        assert!(same_text(&base, &trailing));
        assert!(!file_changed(Some(&base), Some(&trailing)));
        assert!(!sink_line_changed(
            Some(&base),
            Some(2),
            Some(&trailing),
            Some(2)
        ));
    }

    #[test]
    fn missing_file_or_line_is_conservatively_changed() {
        // 不存在的根目录：读不到即保守置 true，不伪造"没动"
        let key = SignalKey {
            kind: "exec".to_string(),
            file: "src/nope.js".to_string(),
            symbol: "run".to_string(),
            expr: "exec(x)".to_string(),
        };
        let base_sig = ChainSignal {
            tier: "structural".to_string(),
            entry_route: "/run".to_string(),
            line: Some(7),
            step_files: Vec::new(),
        };
        let head_sig = ChainSignal {
            tier: "structural".to_string(),
            entry_route: "/run".to_string(),
            line: Some(9),
            step_files: Vec::new(),
        };
        let removed = SampleEntry {
            key: &key,
            base: Some(&base_sig),
            head: None,
        };
        let persisting = SampleEntry {
            key: &key,
            base: Some(&base_sig),
            head: Some(&head_sig),
        };
        let mut base_cache = FileCache::new(Path::new("ctx-audit-no-such-base-tree"));
        let mut head_cache = FileCache::new(Path::new("ctx-audit-no-such-head-tree"));
        let samples = signal_samples(&[removed, persisting], 20, &mut base_cache, &mut head_cache);
        assert_eq!(samples.len(), 2);
        // 已有键保持不变（drift-signals/v1 兼容）
        assert_eq!(samples[0]["kind"].as_str(), Some("exec"));
        assert_eq!(samples[0]["file"].as_str(), Some("src/nope.js"));
        assert_eq!(samples[0]["symbol"].as_str(), Some("run"));
        assert_eq!(samples[0]["expr"].as_str(), Some("exec(x)"));
        assert_eq!(samples[0]["tier"].as_str(), Some("structural"));
        assert_eq!(samples[0]["entry_route"].as_str(), Some("/run"));
        // 新增字段：行号按侧给出，缺侧为 null；读不到文件时三项布尔一律 true
        assert_eq!(samples[0]["base_line"].as_u64(), Some(7));
        assert!(samples[0]["head_line"].is_null());
        assert_eq!(samples[1]["base_line"].as_u64(), Some(7));
        assert_eq!(samples[1]["head_line"].as_u64(), Some(9));
        for sample in samples.iter() {
            assert_eq!(sample["file_changed"].as_bool(), Some(true));
            assert_eq!(sample["sink_line_changed"].as_bool(), Some(true));
            assert_eq!(sample["context_changed"].as_bool(), Some(true));
        }
    }

    #[test]
    fn proximity_aggregates_all_persisting_by_kind() {
        // 两个 exec + 一个 eval；根目录不存在 ⇒ 三项均保守 true，便于核对计数
        let exec_key = SignalKey {
            kind: "exec".to_string(),
            file: "src/nope.js".to_string(),
            symbol: "run".to_string(),
            expr: "exec(a)".to_string(),
        };
        let eval_key = SignalKey {
            kind: "eval".to_string(),
            file: "src/nope2.js".to_string(),
            symbol: "run2".to_string(),
            expr: "eval(b)".to_string(),
        };
        let sig = ChainSignal {
            tier: "structural".to_string(),
            entry_route: "/run".to_string(),
            line: Some(3),
            step_files: Vec::new(),
        };
        let e1 = SampleEntry {
            key: &exec_key,
            base: Some(&sig),
            head: Some(&sig),
        };
        let e2 = SampleEntry {
            key: &exec_key,
            base: Some(&sig),
            head: Some(&sig),
        };
        let e3 = SampleEntry {
            key: &eval_key,
            base: Some(&sig),
            head: Some(&sig),
        };
        let mut base_cache = FileCache::new(Path::new("ctx-audit-no-such-base-tree"));
        let mut head_cache = FileCache::new(Path::new("ctx-audit-no-such-head-tree"));
        let prox = proximity_by_kind(&[e1, e2, e3], &mut base_cache, &mut head_cache);
        // BTreeMap 保证键有序：eval 在 exec 之前
        let keys: Vec<&str> = prox.keys().map(|k| k.as_str()).collect();
        assert_eq!(keys, vec!["eval", "exec"]);
        let exec = prox.get("exec").expect("exec 聚合应存在");
        assert_eq!(exec["total"].as_u64(), Some(2));
        assert_eq!(exec["file_changed"].as_u64(), Some(2));
        assert_eq!(exec["sink_line_changed"].as_u64(), Some(2));
        assert_eq!(exec["context_changed"].as_u64(), Some(2));
        let eval = prox.get("eval").expect("eval 聚合应存在");
        assert_eq!(eval["total"].as_u64(), Some(1));
    }

    #[test]
    fn read_norm_lines_treats_unusable_paths_as_missing() {
        // 路径为空 / 绝对风格 / 不存在：一律视作不可读（保守置 true 的来源）
        assert!(read_norm_lines(Path::new("ctx-audit-root"), "").is_none());
        assert!(read_norm_lines(Path::new("ctx-audit-root"), "C:/abs/x.js").is_none());
        assert!(read_norm_lines(Path::new("ctx-audit-root"), "/abs/x.js").is_none());
        assert!(read_norm_lines(Path::new("ctx-audit-root"), "no/such/file.js").is_none());
    }

    /// 测试用临时根目录（tag + 进程号隔离，先清空保证可重跑）。
    fn tmp_root(tag: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("ctx-drift-upstream-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// 写一个相对路径文件（自动创建父目录）。
    fn write_file(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(p, content).unwrap();
    }

    #[test]
    fn chain_signal_collects_normalized_step_files() {
        let roots = [Path::new("C:/repo/ctx")];
        let chain = json!({
            "sink": {"kind": "exec", "file": "C:/repo/ctx/src/a.js", "line": 9, "expr": "exec(x)"},
            "steps": [
                {"file": "C:\\repo\\ctx\\src\\route.js", "line": 1, "symbol": "handler"},
                {"file": "C:/repo/ctx/src/a.js", "line": 5, "symbol": "run"},
                {"file": "src/route.js", "line": 2, "symbol": "handler"},
                {"line": 3, "symbol": "no_file"},
            ],
        });
        let files = collect_step_files(&chain, &roots);
        // 统一分隔符 + 剥根前缀 + 去重：route.js（两条同形写法）与 a.js
        assert_eq!(
            files,
            vec!["src/route.js".to_string(), "src/a.js".to_string()]
        );
        let sig = chain_signal(&chain, &roots);
        assert_eq!(sig.step_files, files);
        // 无 steps：步骤文件为空（不影响既有信号键）
        let bare = json!({"sink": {"kind": "eval", "file": "b.py"}});
        assert!(collect_step_files(&bare, &roots).is_empty());
    }

    #[test]
    fn config_file_predicate_needs_suffix_and_keyword() {
        assert!(is_config_file("src/main/resources/config/application.yml"));
        assert!(is_config_file("src/main/resources/config/application.yaml"));
        assert!(is_config_file("web/WEB-INF/web.xml"));
        assert!(is_config_file("a/security/auth.properties"));
        assert!(is_config_file("middleware/route.conf"));
        // 只有关键词、后缀不符
        assert!(!is_config_file("src/config/app.json"));
        // 只有后缀、路径不含关键词
        assert!(!is_config_file("src/main/resources/application.yml"));
        assert!(!is_config_file("src/app.properties"));
        // 没有后缀
        assert!(!is_config_file("src/config/app"));
    }

    #[test]
    fn upstream_counts_changed_step_and_config_files() {
        let base = tmp_root("changed");
        let head = tmp_root("changed-head");
        // 汇文件两侧相同；route.js 是上游步骤且被改；util.js 是上游步骤但未改
        let sink_js = "function run(cmd) {\n  exec(cmd);\n}\n";
        write_file(&base, "src/a.js", sink_js);
        write_file(&head, "src/a.js", sink_js);
        write_file(&base, "src/route.js", "function handler() { run(x); }\n");
        write_file(&head, "src/route.js", "function handler() { run(y); }\n");
        write_file(&base, "src/util.js", "function helper() {}\n");
        write_file(&head, "src/util.js", "function helper() {}\n");
        // 配置类：application.yml 改动、db.properties 只在 head 新增、web.xml 两侧相同
        write_file(
            &base,
            "src/main/resources/config/application.yml",
            "server:\n  port: 80\n",
        );
        write_file(
            &head,
            "src/main/resources/config/application.yml",
            "server:\n  port: 81\n",
        );
        write_file(
            &head,
            "src/main/resources/config/db.properties",
            "jdbc.url=x\n",
        );
        write_file(&base, "web/WEB-INF/web.xml", "<web-app/>\n");
        write_file(&head, "web/WEB-INF/web.xml", "<web-app/>\n");
        // 非配置类文件的改动不进入配置清单
        write_file(&base, "src/main.js", "console.log(1);\n");
        write_file(&head, "src/main.js", "console.log(2);\n");

        let chain = json!({
            "sink": {"kind": "exec", "file": "src/a.js", "line": 2, "expr": "exec(cmd)"},
            "steps": [
                {"file": "src/route.js", "line": 1, "symbol": "handler"},
                {"file": "src/util.js", "line": 1, "symbol": "helper"},
                {"file": "src/a.js", "line": 2, "symbol": "run"},
            ],
        });
        let roots = [base.as_path(), head.as_path()];
        let key = signal_key(&chain, &roots);
        let base_sig = chain_signal(&chain, &roots);
        let head_sig = base_sig.clone();
        let entry = SampleEntry {
            key: &key,
            base: Some(&base_sig),
            head: Some(&head_sig),
        };
        let mut base_cache = FileCache::new(base.as_path());
        let mut head_cache = FileCache::new(head.as_path());
        let up = upstream_summary(
            &[entry],
            base.as_path(),
            head.as_path(),
            &mut base_cache,
            &mut head_cache,
        );
        // 步骤文件去掉汇文件后：route.js 变、util.js 未变 ⇒ 1
        assert_eq!(up.step_file_changed, 1);
        assert_eq!(up.signals_with_step_change, 1);
        assert_eq!(up.by_kind.get("exec"), Some(&1));
        // 配置类清单按字典序：yml 改 + properties 新增；web.xml 相同、main.js 非配置类
        assert_eq!(
            up.config_files_changed,
            vec![
                "src/main/resources/config/application.yml".to_string(),
                "src/main/resources/config/db.properties".to_string(),
            ]
        );
        assert!(!up.config_files_truncated);
    }

    #[test]
    fn upstream_counts_missing_step_files_as_changed() {
        // 根目录不存在：步骤文件读不到 ⇒ 保守算 changed；汇文件本身不参与比较
        let key = SignalKey {
            kind: "exec".to_string(),
            file: "src/a.js".to_string(),
            symbol: "run".to_string(),
            expr: "exec(cmd)".to_string(),
        };
        let sig = ChainSignal {
            tier: "structural".to_string(),
            entry_route: "/run".to_string(),
            line: Some(2),
            step_files: vec!["src/route.js".to_string(), "src/a.js".to_string()],
        };
        let base = Path::new("ctx-audit-no-such-upstream-base");
        let head = Path::new("ctx-audit-no-such-upstream-head");
        let entry = SampleEntry {
            key: &key,
            base: Some(&sig),
            head: Some(&sig),
        };
        let mut base_cache = FileCache::new(base);
        let mut head_cache = FileCache::new(head);
        let up = upstream_summary(&[entry], base, head, &mut base_cache, &mut head_cache);
        assert_eq!(up.step_file_changed, 1);
        assert_eq!(up.signals_with_step_change, 1);
        assert_eq!(up.by_kind.get("exec"), Some(&1));
        // 两侧都读不到配置类文件 ⇒ 候选并集为空
        assert!(up.config_files_changed.is_empty());
        assert!(!up.config_files_truncated);

        // 步骤只含汇文件 ⇒ 计数 0，但该 kind 仍出现在 by_kind（回放可据此判读"上游没动"）
        let sink_only = ChainSignal {
            step_files: vec!["src/a.js".to_string()],
            ..sig.clone()
        };
        let entry = SampleEntry {
            key: &key,
            base: Some(&sink_only),
            head: Some(&sink_only),
        };
        let up = upstream_summary(&[entry], base, head, &mut base_cache, &mut head_cache);
        assert_eq!(up.step_file_changed, 0);
        assert_eq!(up.signals_with_step_change, 0);
        assert_eq!(up.by_kind.get("exec"), Some(&0));
    }

    #[test]
    fn report_exposes_upstream_section_without_touching_v1_keys() {
        // 两棵极小树：上游段必须存在，配置类文件改动即使没有候选链也要报出来
        let base = tmp_root("report");
        let head = tmp_root("report-head");
        write_file(&base, "src/main.js", "function a() {}\n");
        write_file(&head, "src/main.js", "function a() {}\n");
        write_file(&base, "config/security/app.yml", "auth: basic\n");
        write_file(&head, "config/security/app.yml", "auth: none\n");
        let report = drift_signals_report(&base, &head, 0).expect("报告应生成");
        assert_eq!(report["schema"].as_str(), Some("drift-signals/v1"));
        let changed: Vec<&str> = report["upstream"]["config_files_changed"]
            .as_array()
            .expect("配置类清单应为数组")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(changed, vec!["config/security/app.yml"]);
        assert_eq!(
            report["upstream"]["config_files_changed_count"].as_u64(),
            Some(1)
        );
        assert_eq!(report["upstream"]["step_file_changed"].as_u64(), Some(0));
        assert_eq!(
            report["upstream"]["signals_with_step_change"].as_u64(),
            Some(0)
        );
        assert_eq!(
            report["upstream"]["config_files_truncated"].as_bool(),
            Some(false)
        );
        // 登记过的 kind 才会出现在 by_kind：无候选链 ⇒ 空对象
        assert_eq!(
            report["upstream"]["by_kind"].as_object().map(|m| m.len()),
            Some(0)
        );
        // 既有字段不受影响（schema 兼容：只加字段）
        assert_eq!(report["counts"]["persisting"].as_u64(), Some(0));
        assert!(report["proximity"].is_object());
        assert!(report["samples"]["persisting"].is_array());
    }
}
