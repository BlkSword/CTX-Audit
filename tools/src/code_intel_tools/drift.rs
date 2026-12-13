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

/// 归并键附带的样本信息（证据分层 + 入口路由）。
#[derive(Clone, Debug)]
struct ChainSignal {
    tier: String,
    entry_route: String,
}

/// 版本差异信号归因报告：比较 base / head 两棵源码树的候选链键集合。
///
/// - `base` / `head`：两棵源码树根目录（只读）；
/// - `limit`：每类差异输出的样本条数上限；`0` 表示用默认值 20。
///
/// 返回 `drift-signals/v1` 报告：`counts` / `by_kind` / `samples` 三类差异（removed /
/// introduced / persisting），外加 `truncated` 与 `compare`（两侧候选链规模与生效上限）。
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
    let mut removed: Vec<(&SignalKey, &ChainSignal)> = Vec::new();
    let mut introduced: Vec<(&SignalKey, &ChainSignal)> = Vec::new();
    let mut persisting: Vec<(&SignalKey, &ChainSignal)> = Vec::new();
    for (key, sig) in base_signals.iter() {
        match head_signals.get(key) {
            // 两侧同在：样本取 head 侧（当前树）的层级与入口
            Some(head_sig) => persisting.push((key, head_sig)),
            None => removed.push((key, sig)),
        }
    }
    for (key, sig) in head_signals.iter() {
        if !base_signals.contains_key(key) {
            introduced.push((key, sig));
        }
    }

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
            "removed": signal_samples(&removed, sample_limit),
            "introduced": signal_samples(&introduced, sample_limit),
            "persisting": signal_samples(&persisting, sample_limit),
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
    ChainSignal { tier, entry_route }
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
fn count_by_kind(items: &[(&SignalKey, &ChainSignal)]) -> BTreeMap<String, usize> {
    let mut out: BTreeMap<String, usize> = BTreeMap::new();
    for (key, _) in items.iter() {
        *out.entry(key.kind.clone()).or_insert(0) += 1;
    }
    out
}

/// 取前 `cap` 条样本（调用方已按键字典序排好，输出确定）。
fn signal_samples(items: &[(&SignalKey, &ChainSignal)], cap: usize) -> Vec<Value> {
    items
        .iter()
        .take(cap)
        .map(|(key, sig)| {
            json!({
                "kind": key.kind.as_str(),
                "file": key.file.as_str(),
                "symbol": key.symbol.as_str(),
                "expr": key.expr.as_str(),
                "tier": sig.tier.as_str(),
                "entry_route": sig.entry_route.as_str(),
            })
        })
        .collect()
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
    }
}
