// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! `ctx-audit triage` —— 统一分诊板：事实与线索分栏 + 优先级排序（不判决）。
//! `--truth-file` 时把已知真值 findings 与 leads 对照，输出 recall/precision 评估（评测闭环，不是 CI）。
//! `--reviewed-profile`（opt-in）切换独立复核口径：人工审阅确认 / 白名单本地 fixture 动态验证的链按 P1 排序；
//! 不改写 evidence.tier/score/confirmed_by_engine，也不是引擎严格证明。

use miette::{miette, IntoDiagnostic, Result};
use std::path::PathBuf;

pub async fn execute(path: String, limit: usize, scan: Option<String>, truth_file: Option<String>, reviewed_profile: bool, output: String) -> Result<()> {
    let root = PathBuf::from(&path);
    if !root.exists() {
        return Err(miette!("路径不存在: {}", path));
    }
    let scan_ref = scan.as_deref().map(str::trim).filter(|s| !s.is_empty());
    // 可选扫描走 tokio block_in_place（多线程运行时）；默认路径无扫描。
    let data = ctx_audit_tools::audit_triage_report_with_profile(&root, limit, scan_ref, reviewed_profile).map_err(|e| miette!("{}", e))?;
    if let Some(tf) = truth_file.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let raw = std::fs::read_to_string(tf).map_err(|e| miette!("读取 truth 文件失败 {}: {}", tf, e))?;
        let truth: serde_json::Value = serde_json::from_str(&raw).map_err(|e| miette!("truth 文件不是合法 JSON: {}", e))?;
        let ev = ctx_audit_tools::evaluate_triage_truth_with_profile(&data, &truth, reviewed_profile);
        println!("{}", serde_json::to_string_pretty(&ev).into_diagnostic()?);
        return Ok(());
    }
    if output.eq_ignore_ascii_case("md") {
        print!("{}", ctx_audit_tools::triage_markdown(&data));
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&data).into_diagnostic()?);
    Ok(())
}
