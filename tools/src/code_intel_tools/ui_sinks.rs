// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 前端/模板 sink 证据面（模板感知的轻量解析）：.vue / .html / .svelte / .tsx / .jsx / 模板文件。
//!
//! 与旧版纯正则相比：按 <script>/<style> 区分代码区与模板区，模板区解析属性值与 {{ }} 插值，
//! 代码区识别 innerHTML / dangerouslySetInnerHTML 等 sink；守卫分"表达式内直接净化"与"同文件净化"两档。

use std::path::Path;

use serde_json::{json, Value};

/// 需要识别的属性/调用形式：(needle, kind, context_hint)
const ATTR_SINKS: [(&str, &str, &str); 8] = [
    ("v-html", "xss", "template_attr"),
    (":href", "url_binding", "template_attr"),
    (":src", "url_binding", "template_attr"),
    ("v-bind:href", "url_binding", "template_attr"),
    ("dangerouslySetInnerHTML", "xss", "jsx_attr"),
    ("innerHTML", "xss", "script"),
    ("document.write(", "xss", "script"),
    ("insertAdjacentHTML", "xss", "script"),
];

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

/// 字面量判定：去掉引号后仍含标识符/插值即视为变量绑定。
fn is_literal_expr(expr: &str) -> bool {
    let t = expr.trim();
    if t.is_empty() {
        return true;
    }
    if t.contains("{{") || t.contains("${") {
        return false;
    }
    let inner = t.trim_matches('"').trim_matches('\'');
    if inner.len() != t.len() {
        // 外层有引号：内部若还有引号/插值则不是纯字面量
        return !(inner.contains('"') || inner.contains('\'') || inner.contains("{{"));
    }
    false
}

/// 取属性名之后的取值文本：支持 `attr="..."`、`attr={'...'}`、`attr={{...}}`、`attr={"..."}`。
fn attr_value(line: &str, attr: &str) -> Option<String> {
    let pos = line.find(attr)?;
    let mut rest = &line[pos + attr.len()..];
    rest = rest.trim_start();
    if !rest.starts_with('=') {
        // 支持对象属性形式 innerHTML: value
        rest = rest.trim_start_matches(':').trim_start();
        rest = rest.trim_start_matches('=').trim_start();
        if rest.is_empty() {
            return None;
        }
    } else {
        rest = rest[1..].trim_start();
    }
    if rest.starts_with('{') {
        // JSON/JSX 对象或插值：截到配对的 }
        let mut depth = 0i32;
        for (i, c) in rest.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(rest[..i + 1].to_string());
                    }
                }
                _ => {}
            }
        }
        return Some(rest.to_string());
    }
    let quote = rest.chars().next()?;
    if quote == '"' || quote == '\'' {
        let body = &rest[1..];
        let end = body.find(quote)?;
        return Some(body[..end].to_string());
    }
    // 无引号：截到空白或 > 或 >
    let end = rest
        .char_indices()
        .find(|(_, c)| c.is_whitespace() || *c == '>' || *c == '/')
        .map(|(i, _)| i)
        .unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

/// 单行扫描：返回 (kind, sink, expr, context)。
fn scan_line(line: &str, in_script: bool, mustache_ok: bool) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    // 必须逃逸语义：Vue/HTML 的 {{ }} 默认转义，不构成 XSS；只有非转义模板引擎或显式 raw/safe 才报。
    let raw_marker = line.contains("{{{")
        || line.contains("|safe")
        || line.contains("| safe")
        || line.contains("{@html")
        || line.contains("| raw")
        || line.contains("|raw");
    if !in_script && mustache_ok && raw_marker {
        // 非转义模板插值 {{ expr }}
        let mut rest = line;
        while let Some(a) = rest.find("{{") {
            let after = &rest[a + 2..];
            let Some(b) = after.find("}}") else { break };
            let expr = after[..b].trim().to_string();
            if !expr.is_empty() {
                out.push(("xss".to_string(), "mustache".to_string(), expr.clone(), "interpolation".to_string()));
            }
            rest = &after[b + 2..];
        }
    }
    for (needle, kind, hint) in ATTR_SINKS.iter() {
        let in_scope = if *hint == "script" { in_script || line.contains("innerHTML") } else { !in_script };
        if !in_scope {
            continue;
        }
        if !line.contains(*needle) {
            continue;
        }
        if *needle == "innerHTML" && line.contains("dangerouslySetInnerHTML") {
            continue;
        }
        let Some(v) = attr_value(line, needle) else { continue };
        let ctx = if *hint == "script" { "script" } else { hint };
        out.push((kind.to_string(), needle.to_string(), v, ctx.to_string()));
    }
    // JSX 花括号属性：href={x} / src={x}（仅在非脚本区或 JSX 文件里出现）
    for (needle, kind) in [("href={", "url_binding"), ("src={", "url_binding")] {
        if let Some(pos) = line.find(needle) {
            let rest = &line[pos + needle.len() - 1..];
            let mut depth = 0i32;
            for (i, c) in rest.char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            out.push((kind.to_string(), needle.to_string(), rest[..i].trim().to_string(), "jsx_attr".to_string()));
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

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
        let file_guard = SANITIZERS.iter().find(|s| content.contains(**s)).copied();
        let jsx_like = path.ends_with(".tsx") || path.ends_with(".jsx");
        let mut in_script = jsx_like;
        let mut in_style = false;
        for (idx, raw) in content.lines().enumerate() {
            let lower = raw.to_ascii_lowercase();
            if lower.contains("<script") {
                in_script = true;
            }
            if lower.contains("</script") {
                in_script = false;
            }
            if lower.contains("<style") {
                in_style = true;
            }
            if lower.contains("</style") {
                in_style = false;
            }
            if in_style {
                continue;
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || is_comment_line(trimmed) {
                continue;
            }
            let mustache_ok = [".hbs", ".twig", ".jinja", ".j2", ".ejs"]
                .iter()
                .any(|e| path.to_ascii_lowercase().ends_with(e));
            for (kind, sink, expr, ctx) in scan_line(trimmed, in_script, mustache_ok) {
                let literal = is_literal_expr(&expr);
                let expr_guard = SANITIZERS.iter().any(|s| expr.contains(*s));
                let guard = expr_guard || file_guard.is_some();
                let guard_scope = if expr_guard {
                    "expression"
                } else if file_guard.is_some() {
                    "file"
                } else {
                    ""
                };
                let (tier, killed_at) = if literal {
                    ("heuristic", Value::Null)
                } else if guard {
                    ("heuristic", json!("guard"))
                } else {
                    ("structural", Value::Null)
                };
                *by_kind.entry(kind.clone()).or_default() += 1;
                *by_tier.entry(tier.to_string()).or_default() += 1;
                if guard {
                    with_guard += 1;
                }
                candidates.push(json!({
                    "schema": "ui-candidate/v1",
                    "file": path,
                    "line": idx + 1,
                    "kind": kind,
                    "sink": sink,
                    "context": ctx,
                    "expr": expr.chars().take(160).collect::<String>(),
                    "controllability": if literal { "literal" } else { "template_binding" },
                    "guard": { "present": guard, "kind": file_guard.unwrap_or(""), "scope": guard_scope },
                    "evidence": {
                        "passed": if literal { vec!["locus"] } else { vec!["locus", "control"] },
                        "killed_at": killed_at,
                        "tier": tier,
                        "tier_basis": if literal { "literal" } else if guard { "sanitized" } else { "unprotected_template" },
                        "note": "模板感知：区分 script/模板区，模板区解析属性与 mustache 插值；守卫分表达式内与同文件两档",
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
        "note": "模板/前端 sink 证据面：模板识别为轻量解析（script/模板区、属性、插值），非完整模板 AST",
    }))
}