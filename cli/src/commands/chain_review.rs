// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! `ctx-audit chain-review` —— 人工 / 本地动态复核辅助。
//!
//! 只读：`--id <CHAIN_ID>` 打印一份可直接填写的 chain-confirmation/v1 模板（锚点原文摘录与整行
//! SHA-256 已按当前源码算好；reviewer/basis/verdict 留空，原样保存会被引擎判为无效记录）；
//! `--status` 只打印记录文件级状态。**不写项目文件、不执行动态验证**；真实目标的验证只在
//! CTX_AUDIT_VERIFY_DIR 白名单的本地 fixture 上进行。

use miette::{miette, IntoDiagnostic, Result};
use std::path::PathBuf;

pub async fn execute(path: String, id: Option<String>, status: bool, output: String) -> Result<()> {
    let root = PathBuf::from(&path);
    if !root.exists() {
        return Err(miette!("路径不存在: {}", path));
    }
    if status {
        let s = ctx_audit_tools::chain_confirmation_status(&root);
        println!("{}", serde_json::to_string_pretty(&s).into_diagnostic()?);
        return Ok(());
    }
    let Some(cid) = id else {
        return Err(miette!("需要 --id <CHAIN_ID> 生成复核模板，或 --status 查看记录文件状态"));
    };
    let t = ctx_audit_tools::chain_review_template_report(&root, &cid).map_err(|e| miette!("{}", e))?;
    if output.eq_ignore_ascii_case("md") {
        println!("# 人工复核模板 {}\n\n- 当前引擎证据 tier: `{}`（confirmed_by_engine={}）", cid, t["_template_for"]["current_evidence_tier"].as_str().unwrap_or(""), t["_template_for"]["current_confirmed_by_engine"].as_bool().unwrap_or(false));
        println!("- 目标记录文件: `.ctx-audit/chain-confirmations.json`\n");
        if let Some(anchors) = t["confirmations"][0]["anchors"].as_array() {
            println!("| # | role | file:line | sha256 | excerpt |\n|---|---|---|---|---|");
            for a in anchors {
                println!("| {} | {} | `{}:{}` | `{}` | `{}` |", a["step"].as_u64().unwrap_or(0), a["role"].as_str().unwrap_or(""), a["file"].as_str().unwrap_or(""), a["line"].as_u64().unwrap_or(0), a["sha256"].as_str().unwrap_or(""), a["excerpt"].as_str().unwrap_or("").replace('|', "\\|"));
            }
        }
        println!("\n## 填写说明\n");
        if let Some(h) = t["_how_to_use"].as_array() {
            for (i, x) in h.iter().enumerate() { println!("{}. {}", i + 1, x.as_str().unwrap_or("")); }
        }
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&t).into_diagnostic()?);
    Ok(())
}
