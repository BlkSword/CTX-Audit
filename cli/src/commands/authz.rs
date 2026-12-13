// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! `ctx-audit authz` —— 越权/IDOR 证据面（只给证据，不做判决）。

use miette::{miette, IntoDiagnostic, Result};
use std::path::PathBuf;

pub async fn execute(path: String, limit: usize, output: String) -> Result<()> {
    let root = PathBuf::from(&path);
    if !root.exists() {
        return Err(miette!("路径不存在: {}", path));
    }
    let data = ctx_audit_tools::authz_candidates_report(&root, limit)
        .map_err(|e| miette!("{}", e))?;
    if output.eq_ignore_ascii_case("md") {
        println!("# 越权/IDOR 证据候选\n");
        println!(
            "- 扫描文件: {} · 候选: {}",
            data["files_scanned"].as_u64().unwrap_or(0),
            data["candidates"].as_u64().unwrap_or(0),
        );
        println!("\n| 文件 | 行 | 路由 | 命中调用 |");
        println!("|---|---|---|---|");
        if let Some(items) = data["items"].as_array() {
            for it in items {
                println!(
                    "| {} | {} | {} | {} |",
                    it["file"].as_str().unwrap_or(""),
                    it["line"].as_u64().unwrap_or(0),
                    it["route"].as_str().unwrap_or("-"),
                    it["query_call"].as_str().unwrap_or("").replace('|', "\\|"),
                );
            }
        }
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&data).into_diagnostic()?);
    Ok(())
}
