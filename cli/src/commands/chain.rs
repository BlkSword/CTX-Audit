// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! `ctx-audit chain` —— 法医台：候选链 / 链档 / 步骤证伪。

use miette::{miette, IntoDiagnostic, Result};
use std::path::PathBuf;

#[allow(clippy::too_many_arguments)]
pub async fn execute(
    path: String,
    list: bool,
    id: Option<String>,
    assert_step: Option<usize>,
    expect: String,
    sink: Option<String>,
    entry: Option<String>,
    learn: bool,
    before: Option<String>,
    after: Option<String>,
    vocab: Option<String>,
    out: Option<String>,
    no_builtin_vocab: bool,
    compare: Option<String>,
    limit: usize,
    min_tier: Option<String>,
    output: String,
) -> Result<()> {
    let root = PathBuf::from(&path);
    if !root.exists() {
        return Err(miette!("路径不存在: {}", path));
    }

    // `chain --compare <fixed>`：输出修复新增闸门
    if let Some(fixed) = compare {
        let fixed_root = PathBuf::from(&fixed);
        let data = ctx_audit_tools::chain_guard_delta_report(&root, &fixed_root)
            .map_err(|e| miette!("{}", e))?;
        println!("{}", serde_json::to_string_pretty(&data).into_diagnostic()?);
        return Ok(());
    }

    // `chain learn`：从 漏洞版→修复版 的 diff 派生词表
    if learn {
        let (Some(b), Some(a)) = (before, after) else {
            return Err(miette!("--learn 需要同时提供 --before 与 --after"));
        };
        let before_root = PathBuf::from(b);
        let after_root = PathBuf::from(a);
        let vocab = ctx_audit_tools::learn_vocab(&before_root, &after_root)
            .map_err(|e| miette!("{}", e))?;
        let text = serde_json::to_string_pretty(&vocab).into_diagnostic()?;
        if let Some(out_path) = out {
            if let Some(parent) = std::path::Path::new(&out_path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&out_path, &text).into_diagnostic()?;
            eprintln!(
                "vocab written: {} (sinks={}, entries={})",
                out_path,
                vocab["sink_patterns"].as_array().map(|a| a.len()).unwrap_or(0),
                vocab["entry_names"].as_array().map(|a| a.len()).unwrap_or(0)
            );
        } else {
            println!("{text}");
        }
        return Ok(());
    }

    if let Some(step) = assert_step {
        // 机械步骤证伪：离线复核口径与 MCP assert_chain_step / 库函数 chain_assert_step_report 同源。
        let Some(chain_id) = id else {
            return Err(miette!("--assert-step 需要同时提供 --id <CHAIN_ID>"));
        };
        if step == 0 {
            eprintln!("--assert-step 从 1 开始（1-based）；收到 0");
            std::process::exit(2);
        }
        if expect != "line_present" && expect != "line_absent" {
            eprintln!("--expect 只接受 line_present 或 line_absent（收到 {expect}）");
            std::process::exit(2);
        }
        let data = ctx_audit_tools::chain_assert_step_report(&root, &chain_id, step, &expect)
            .map_err(|e| miette!("{}", e))?;
        let pass = data["pass"].as_bool().unwrap_or(false);
        if output.eq_ignore_ascii_case("md") {
            println!("# 链步骤证伪：`{}` 第 {} 步", chain_id, step);
            println!();
            println!("- 期望: `{}` · 结果: **{}**（pass={}）", expect, if pass { "PASS" } else { "FAIL" }, pass);
            if let Some(d) = data.get("detail") {
                println!("- 文件: `{}:{}` · 符号: `{}`", d["file"].as_str().unwrap_or(""), d["line"].as_u64().unwrap_or(0), d["symbol"].as_str().unwrap_or(""));
                let text = d["line_text"].as_str().unwrap_or("");
                if !text.is_empty() { println!("- 源码行: `{}`", text.replace('`', "\\`")); }
                if d.get("present").is_some() { println!("- 符号在该行出现: {}", d["present"].as_bool().unwrap_or(false)); }
                if let Some(reason) = d.get("reason").and_then(|v| v.as_str()) { println!("- 拒绝原因: {}（该链共 {} 步）", reason, d["steps"].as_u64().unwrap_or(0)); }
            }
            if !pass { std::process::exit(1); }
            return Ok(());
        }
        println!("{}", serde_json::to_string_pretty(&data).into_diagnostic()?);
        if !pass { std::process::exit(1); }
        return Ok(());
    }

    if let Some(chain_id) = id {
        if output.eq_ignore_ascii_case("md") {
            let md = ctx_audit_tools::chain_dossier_markdown(&root, &chain_id)
                .map_err(|e| miette!("{}", e))?;
            println!("{md}");
            return Ok(());
        }
        let d = ctx_audit_tools::chain_dossier_report(&root, &chain_id)
            .map_err(|e| miette!("{}", e))?;
        println!("{}", serde_json::to_string_pretty(&d).into_diagnostic()?);
        return Ok(());
    }

    // 默认：列出候选链
    let _ = list;
    let data = ctx_audit_tools::chain_candidates_report(
        &root,
        limit,
        sink.as_deref(),
        entry.as_deref(),
        vocab.as_deref(),
        !no_builtin_vocab,
        min_tier.as_deref(),
    )
        .map_err(|e| miette!("{}", e))?;
    if output.eq_ignore_ascii_case("md") {
        println!("# 候选链（入口→危险汇）\n");
        if let Some(stats) = data.get("stats") {
            println!(
                "- 扫描汇: {} · 可达链: {} · 无入口候选: {}",
                stats.get("sinks_scanned").and_then(|v| v.as_u64()).unwrap_or(0),
                stats.get("chains_found").and_then(|v| v.as_u64()).unwrap_or(0),
                stats.get("sinks_reached").and_then(|v| v.as_u64()).unwrap_or(0),
            );
            if let Some(f) = data.get("funnel") {
                println!(
                    "- 证据分层: confirmed {} / structural {} / heuristic {} · 淘汰: locus {} symbol {} reach {} guard {} control {} argument {} grammar {}",
                    f["by_tier"]["confirmed"].as_u64().unwrap_or(0),
                    f["by_tier"]["structural"].as_u64().unwrap_or(0),
                    f["by_tier"]["heuristic"].as_u64().unwrap_or(0),
                    f["killed_at"]["locus"].as_u64().unwrap_or(0),
                    f["killed_at"]["symbol"].as_u64().unwrap_or(0),
                    f["killed_at"]["reach"].as_u64().unwrap_or(0),
                    f["killed_at"]["guard"].as_u64().unwrap_or(0),
                    f["killed_at"]["control"].as_u64().unwrap_or(0),
                    f["killed_at"]["argument"].as_u64().unwrap_or(0),
                    f["killed_at"]["grammar"].as_u64().unwrap_or(0),
                );
            }
        }
        println!("\n| ID | 入口 | auth | 汇 | 步数 | 不确定度 |");
        println!("|---|---|---|---|---|---|");
        if let Some(chains) = data.get("chains").and_then(|v| v.as_array()) {
            for c in chains {
                println!(
                    "| `{}` | {} {} ({}:{}) | {} | {} ({}:{}) | {} | {} |",
                    c["chain_id"].as_str().unwrap_or(""),
                    c["entry"]["method"].as_str().unwrap_or("ANY"),
                    c["entry"]["route"].as_str().unwrap_or(""),
                    c["entry"]["file"].as_str().unwrap_or(""),
                    c["entry"]["handler_line"].as_u64().unwrap_or(0),
                    c["entry"]["auth"].as_str().unwrap_or("unknown"),
                    c["sink"]["kind"].as_str().unwrap_or(""),
                    c["sink"]["file"].as_str().unwrap_or(""),
                    c["sink"]["line"].as_u64().unwrap_or(0),
                    c["steps"].as_array().map(|v| v.len()).unwrap_or(0),
                    c["uncertainty"]["level"].as_str().unwrap_or(""),
                );
            }
        }
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&data).into_diagnostic()?);
    Ok(())
}
