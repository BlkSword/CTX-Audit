// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! `ctx-audit triage` —— 统一分诊板：事实与线索分栏 + 优先级排序（不判决）。

use miette::{miette, IntoDiagnostic, Result};
use std::path::PathBuf;

pub async fn execute(path: String, limit: usize, scan: Option<String>, output: String) -> Result<()> {
    let root = PathBuf::from(&path);
    if !root.exists() {
        return Err(miette!("路径不存在: {}", path));
    }
    let scan_ref = scan.as_deref().map(str::trim).filter(|s| !s.is_empty());
    // 可选扫描走 tokio block_in_place（多线程运行时）；默认路径无扫描。
    let data = ctx_audit_tools::audit_triage_report(&root, limit, scan_ref).map_err(|e| miette!("{}", e))?;
    if output.eq_ignore_ascii_case("md") {
        print!("{}", ctx_audit_tools::triage_markdown(&data));
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&data).into_diagnostic()?);
    Ok(())
}
