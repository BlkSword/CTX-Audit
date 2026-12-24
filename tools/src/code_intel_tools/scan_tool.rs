// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 规则扫描工具面：把 `ctx-audit scan` 的规则引擎暴露给 Agent。
//!
//! 与高阶工具面的区别：这里跑的是**规则/污点/跨文件**三档扫描，产出的是
//! 传统 SAST 风格的 finding（文件/行/规则/严重度/置信度），用于快速建立
//! "哪里可能有洞"的候选集；后续仍应交给链档与载荷判定做证据化收敛。
//!
//! 输出有界：默认只返回前 N 条，并显式标注总数与截断。

use deepaudit_core::scanning::{
    scan_directory_deep_with_rules_progress, scan_directory_with_opts, Finding, ScanOptions,
};
use serde_json::{json, Value};
use std::path::Path;

/// 扫描档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// 仅规则（最快）
    Rules,
    /// 规则 + 单文件 AST 污点
    Taint,
    /// 规则 + 污点 + 跨文件
    Deep,
}

impl ScanMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rules" | "fast" => Some(ScanMode::Rules),
            "taint" => Some(ScanMode::Taint),
            "deep" | "cross-file" | "crossfile" => Some(ScanMode::Deep),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            ScanMode::Rules => "rules",
            ScanMode::Taint => "taint",
            ScanMode::Deep => "deep",
        }
    }
}

/// 规则扫描报告。
pub fn scan_report(
    project: &Path,
    mode: ScanMode,
    min_severity: &str,
    limit: usize,
) -> Result<Value, String> {
    let root = project
        .canonicalize()
        .map_err(|e| format!("项目路径无效: {e}"))?;
    let root_str = root.to_string_lossy().to_string();

    let mut opts = ScanOptions::default();
    opts.enable_taint = matches!(mode, ScanMode::Taint | ScanMode::Deep);
    opts.enable_cross_file = matches!(mode, ScanMode::Deep);
    // 扫描侧不把测试文件当噪声排除（用户可能就想扫测试），但会在输出里标注角色。
    opts.include_tests = true;

    let started = std::time::Instant::now();
    // 已知缺口修复（2026-12-20）：`ScanMode::Taint/Deep` 原先只设了 enable_taint 却调用
    // `scan_directory_with_opts`——该函数只跑规则/浅扫，Stage B（AST 污点）与 Stage C（跨文件）
    // 只在 `scan_directory_deep_with_rules_progress` 里执行。于是 `scan_code`（MCP/triage --scan）
    // 的 taint/deep 档静默退化成 rules：RuoYi 上 `Log Injection AsyncFactory:120` 完全不出现。
    // 现在与 CLI `scan --taint/--deep` 走同一深扫入口。
    let findings = if matches!(mode, ScanMode::Taint | ScanMode::Deep) {
        futures_lite_block_on(scan_directory_deep_with_rules_progress(
            &root_str,
            None,
            None,
            None,
            Some(opts),
            None,
        ))?
        .findings
    } else {
        futures_lite_block_on(scan_directory_with_opts(&root_str, None, None, None, opts, None))?
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let min_rank = severity_rank(min_severity);
    let total_before = findings.len();
    let mut kept: Vec<&Finding> = findings
        .iter()
        .filter(|f| severity_rank(&f.severity) >= min_rank)
        .collect();
    // 稳定排序：严重度降序 → 文件 → 行
    kept.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_start.cmp(&b.line_start))
    });

    let cap = if limit == 0 { 200 } else { limit.min(500) };
    let truncated = kept.len() > cap;
    let items: Vec<Value> = kept
        .iter()
        .take(cap)
        .map(|f| {
            let mut item = json!({
                "file": f.file_path,
                "line": f.line_start,
                "line_end": f.line_end,
                "rule": f.detector,
                "vuln_type": f.vuln_type,
                "severity": f.severity,
                // 证据留痕（2026-12-20）：降档/降级原因随 finding 一起返回，调用方不必回读原始 finding
                "severity_original": f.severity_original,
                "severity_downgraded_by": f.severity_downgraded_by,
                "reasoning_hint": f.reasoning_hint.as_deref().map(|s| s.chars().take(240).collect::<String>()),
                "confidence": f.confidence,
                "corroboration": f.corroboration_count,
                "description": f.description.chars().take(300).collect::<String>(),
            });
            // 只有通过审阅确认（taint-confirmation/v1 的锚点/作用域/绑定校验）的
            // finding 才追加 taint_confirmed=true 与证据对象；未确认时省略这两个键，
            // 保持旧输出形状（不给每条 finding 加 null 噪声）。
            if let Some(ev) = &f.taint_confirmation {
                item["taint_confirmed"] = json!(true);
                item["taint_confirmation"] = json!(ev);
            }
            item
        })
        .collect();

    let mut by_severity: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut by_type: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut by_rule: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut by_downgrade: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut downgraded = 0usize;
    let mut taint_confirmed = 0usize;
    for f in kept.iter() {
        if f.taint_confirmation.is_some() {
            taint_confirmed += 1;
        }
        *by_severity.entry(f.severity.clone()).or_insert(0) += 1;
        *by_type.entry(f.vuln_type.clone()).or_insert(0) += 1;
        // 检测器维度（rule）：regex/AST/污点/跨文件各报了多少——by_type 是漏洞类型，不是检测器。
        *by_rule.entry(f.detector.clone()).or_insert(0) += 1;
        if f.severity_original.is_some() || !f.severity_downgraded_by.is_empty() {
            downgraded += 1;
            for why in f.severity_downgraded_by.iter() {
                *by_downgrade.entry(why.clone()).or_insert(0) += 1;
            }
        }
    }

    // preview_limit / previewed：findings 是本次响应里实际返回的预览条数（上限 cap=limit.min(500)；
    // limit=0 时 cap=200），不是“扫描只产出这么多条”。total/after_severity_filter/by_type 保留全量口径，
    // 让调用方不会把 returned 当作扫描总量；若随后被 MCP 负载预算再截断，还会带 truncated_by_budget /
    // items_removed_by_key（见 code_intel_tools.rs::apply_payload_budget_with）。
    Ok(json!({
        "schema": "scan-report/v1",
        "project": root_str,
        "mode": mode.label(),
        "min_severity": min_severity,
        "elapsed_ms": elapsed_ms,
        "total": total_before,
        "after_severity_filter": kept.len(),
        "returned": items.len(),
        "preview_limit": cap,
        "previewed": items.len(),
        "truncated": truncated,
        "by_severity": by_severity,
        "by_type": by_type,
        "by_rule": by_rule,
        "downgraded": downgraded,
        "by_downgrade_reason": by_downgrade,
        // 人工确认捕获参数源并恢复一档的 finding 数（在 kept / 严重度过滤之后）。
        "taint_confirmed": taint_confirmed,
        "findings": items,
        "limits": [
            "规则扫描是候选集，不是判定结论",
            "无数据流证据的结构链默认降级为 info",
            format!("findings 预览上限 {cap} 条（previewed/total 对比看是否截断）"),
        ],
        "uncertainty": {
            "level": "medium",
            "reasons": ["pattern_rules", "heuristic_confidence"],
        },
    }))
}

fn severity_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

/// 在同步上下文里跑 async 扫描（工具执行本身是 async，但扫描 API 是 async fn）。
fn futures_lite_block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(fut)
    })
}
