// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! `ctx-audit drift-signals` —— 两棵源码树之间的候选链信号差异（版本归因）。

use miette::{miette, IntoDiagnostic, Result};
use std::path::PathBuf;

pub async fn execute(base: String, head: String, limit: usize, output: String) -> Result<()> {
    let b = PathBuf::from(&base);
    let h = PathBuf::from(&head);
    if !b.exists() || !h.exists() {
        return Err(miette!("路径不存在: {} / {}", base, head));
    }
    let data = ctx_audit_tools::drift_signals_report(&b, &h, limit)
        .map_err(|e| miette!("{}", e))?;
    if output.eq_ignore_ascii_case("md") {
        println!("# 版本差异信号\n");
        println!(
            "- removed: {} · introduced: {} · persisting: {}",
            data["counts"]["removed"].as_u64().unwrap_or(0),
            data["counts"]["introduced"].as_u64().unwrap_or(0),
            data["counts"]["persisting"].as_u64().unwrap_or(0),
        );
        for section in ["removed", "introduced", "persisting"] {
            println!("\n## {}\n\n| kind | file | symbol | tier |\n|---|---|---|---|", section);
            if let Some(items) = data["samples"][section].as_array() {
                for it in items {
                    println!(
                        "| {} | {} | {} | {} |",
                        it["kind"].as_str().unwrap_or(""),
                        it["file"].as_str().unwrap_or(""),
                        it["symbol"].as_str().unwrap_or(""),
                        it["tier"].as_str().unwrap_or(""),
                    );
                }
            }
        }
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&data).into_diagnostic()?);
    Ok(())
}
