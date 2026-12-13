// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 前端/模板 sink 证据面：.vue / .html / .svelte / .tsx / .jsx / 模板文件。
//!
//! 为什么单独做：引擎的 AST/污点管线不解析模板，导致「模板渲染型 XSS」在这类文件上零可见。
//! 这里用规则检测 sink，再按「是否变量绑定 + 是否有净化器」给证据分层，输出与 chain 候选同构的
//! evidence 字段，供审计流程直接消费。

use std::path::Path;

use serde_json::{json, Value};

/// (kind, needle)：needle 命中即视为该 sink。kind 用于后续判定与统计。
const SINKS: [(&str, &str); 14] = [
    ("xss", "v-html"),
    ("xss", "innerHTML"),
    ("xss", "dangerouslySetInnerHTML"),
    ("xss", "document.write("),
    ("xss", "insertAdjacentHTML"),
    ("xss", "{@html"),
    ("xss", "{{{"),
    ("xss", "|safe"),
    ("xss", "| safe"),
    ("url_binding", ":href="),
    ("url_binding", ":src="),
    ("url_binding", "v-bind:href"),
    ("url_binding", "href={"),
    ("url_binding", "src={"),
];

/// 净化器/编码器：命中视为该文件对 XSS sink 有守卫（保守口径：同文件即算，不做数据流）。
const SANITIZERS: [&str; 12] = [
    "sanitizeHtml",
    "DOMPurify",
    "rehype-sanitize",
    "escapeHtml",
    "htmlEscape",
    "encodeURIComponent",
    "encodeURI(",
    "xss(",
    "sanitize-html",
    "bleach.",
    "html/template",
    "encodeForHTML",
];

fn is_ui_file(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        ".vue", ".html", ".htm", ".svelte", ".tsx", ".jsx", ".hbs", ".twig", ".jinja",
        ".j2", ".ejs", ".pug",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//") || trimmed.starts_with("<!--") || trimmed.starts_with("*")
}

/// 值是否为字面量（静态字符串）：v-html 后跟引号串，或赋值右侧直接是引号串。
fn looks_literal(expr: &str) -> bool {
    let t = expr.trim();
    if let Some(pos) = t.find('=') {
        let v = t[pos + 1..].trim();
        return v.starts_with('"') || v.starts_with('\'');
    }
    if let Some(pos) = t.find(':') {
        let v = t[pos + 1..].trim();
        return v.starts_with('"') || v.starts_with('\'');
    }
    false
}

/// 扫描模板/前端文件的 sink，输出带证据分层的候选。
pub fn ui_candidates_report(project: &Path, limit: usize) -> Result<Value, String> {
    let loaded = super::index::load_files(project);
    let mut candidates: Vec<Value> = Vec::new();
    let mut files_scanned = 0usize;
    let mut by_kind: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut by_tier: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut with_guard = 0usize;

    for (path, content) in loaded.files.iter() {
        if !is_ui_file(path) {
            continue;
        }
        files_scanned += 1;
        let guard_hit = SANITIZERS.iter().find(|s| content.contains(**s)).copied();
        for (idx, raw) in content.lines().enumerate() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || is_comment_line(trimmed) {
                continue;
            }
            let hit = SINKS.iter().find(|(_, needle)| trimmed.contains(*needle));
            let Some((kind, needle)) = hit else { continue };
            let expr: String = trimmed.chars().take(200).collect();
            let control = !looks_literal(&expr);
            let guard = guard_hit.is_some()
                || (*kind == "url_binding"
                    && ["startsWith(", "allowlist", "allowedHost", "isSameOrigin"]
                        .iter()
                        .any(|t| content.contains(*t)));
            let (tier, killed_at) = if !control {
                ("heuristic", Value::Null)
            } else if guard {
                ("heuristic", json!("guard"))
            } else {
                ("structural", Value::Null)
            };
            *by_kind.entry(kind.to_string()).or_default() += 1;
            *by_tier.entry(tier.to_string()).or_default() += 1;
            if guard {
                with_guard += 1;
            }
            candidates.push(json!({
                "schema": "ui-candidate/v1",
                "file": path,
                "line": idx + 1,
                "kind": kind,
                "sink": needle,
                "expr": expr,
                "controllability": if control { "template_binding" } else { "literal" },
                "guard": { "present": guard, "kind": guard_hit.unwrap_or("") },
                "evidence": {
                    "passed": if control { vec!["locus", "control"] } else { vec!["locus"] },
                    "killed_at": killed_at,
                    "tier": tier,
                    "tier_basis": if !control { "literal" } else if guard { "same_file_sanitizer" } else { "unprotected_template" },
                    "note": "模板文件不走 AST/污点：locus=文件行存在，control=绑定可变值，guard=同文件净化器",
                },
            }));
            if limit > 0 && candidates.len() >= limit {
                break;
            }
        }
        if limit > 0 && candidates.len() >= limit {
            break;
        }
    }

    candidates.sort_by(|a, b| {
        a["file"]
            .as_str()
            .unwrap_or("")
            .cmp(b["file"].as_str().unwrap_or(""))
            .then(a["line"].as_u64().unwrap_or(0).cmp(&b["line"].as_u64().unwrap_or(0)))
    });
    Ok(json!({
        "schema": "ui-candidates-report/v1",
        "project": project.to_string_lossy(),
        "files_scanned": files_scanned,
        "candidates": candidates.len(),
        "by_kind": by_kind,
        "by_tier": by_tier,
        "with_guard": with_guard,
        "items": candidates,
        "note": "模板/前端 sink 的证据面：只做规则级定位 + 同文件净化器判定，不做数据流；template 层不参与 chain 候选。",
    }))
}