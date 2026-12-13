// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! `ctx-audit ui` —— 模板/前端 sink 证据面（.vue/.html/.tsx 等）。

use miette::{miette, IntoDiagnostic, Result};
use std::path::PathBuf;

pub async fn execute(path: String, limit: usize, output: String) -> Result<()> {
    let root = PathBuf::from(&path);
    if !root.exists() {
        return Err(miette!("路径不存在: {}", path));
    }
    let data = ctx_audit_tools::ui_candidates_report(&root, limit)
        .map_err(|e| miette!("{}", e))?;
    if output.eq_ignore_ascii_case("md") {
        println!("# 模板/前端 sink 候选\n");
        println!(
            "- 扫描文件: {} · 候选: {} · 有守卫: {}",
            data["files_scanned"].as_u64().unwrap_or(0),
            data["candidates"].as_u64().unwrap_or(0),
            data["with_guard"].as_u64().unwrap_or(0),
        );
        println!("\n| 文件 | 行 | kind | tier | killed_at | 表达式 |");
        println!("|---|---|---|---|---|---|");
        if let Some(items) = data["items"].as_array() {
            for it in items {
                println!(
                    "| {} | {} | {} | {} | {} | {} |",
                    it["file"].as_str().unwrap_or(""),
                    it["line"].as_u64().unwrap_or(0),
                    it["kind"].as_str().unwrap_or(""),
                    it["evidence"]["tier"].as_str().unwrap_or(""),
                    it["evidence"]["killed_at"].as_str().unwrap_or("-"),
                    it["expr"].as_str().unwrap_or("").replace('|', "\\|"),
                );
            }
        }
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&data).into_diagnostic()?);
    Ok(())
}
