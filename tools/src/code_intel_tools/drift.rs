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

use std::collections::BTreeMap;
use std::path::Path;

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

/// 归并键附带的样本信息（证据分层 + 入口路由 + 汇行号）。
#[derive(Clone, Debug)]
struct ChainSignal {
    tier: String,
    entry_route: String,
    /// 汇行号（`sink.line`，缺失为 `None`）；只作邻近性证据，不参与归并键比较。
    line: Option<u64>,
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
/// 顶层 `proximity` 对全部 `persisting` 信号按 `kind` 聚合同一组计数（不受样本条数截断）。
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
        signals.entry(key).or_insert_with(|| chain_signal(chain));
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

/// 单条候选链 → 样本信息（证据分层 + 入口路由；`entry` 为 null 时路由为空串）。
fn chain_signal(chain: &Value) -> ChainSignal {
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
        let sig = chain_signal(&chain);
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
        assert_eq!(chain_signal(&bare).entry_route, "");
        assert_eq!(chain_signal(&bare).line, None);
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
        };
        let head_sig = ChainSignal {
            tier: "structural".to_string(),
            entry_route: "/run".to_string(),
            line: Some(9),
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
}
