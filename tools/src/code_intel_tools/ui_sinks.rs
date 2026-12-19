// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 前端/模板 sink 证据面（模板感知的轻量解析）：.vue / .html / .svelte / .tsx / .jsx / 模板文件。
//!
//! 与旧版纯正则相比：按 <script>/<style> 区分代码区与模板区，模板区解析属性值与 {{ }} 插值，
//! 代码区识别 innerHTML / dangerouslySetInnerHTML 等 sink；守卫分"表达式内直接净化"与"同文件净化"两档。

use std::path::Path;

use serde_json::{json, Value};

/// 需要识别的属性/调用形式：(needle, kind, context_hint)
const ATTR_SINKS: [(&str, &str, &str); 21] = [
    ("th:onclick", "xss", "template_attr"),
    ("onclick", "xss", "template_attr"),
    ("onerror", "xss", "template_attr"),
    ("th:inline", "xss", "template_attr"),
    ("outerHTML", "xss", "script"),
    ("[innerHTML]", "xss", "template_attr"),
    ("ng-bind-html", "xss", "template_attr"),
    (".html(", "xss", "script"),
    ("srcdoc", "xss", "template_attr"),
    ("th:attr", "xss", "template_attr"),
    ("v-html", "xss", "template_attr"),
    (":href", "url_binding", "template_attr"),
    (":src", "url_binding", "template_attr"),
    ("v-bind:href", "url_binding", "template_attr"),
    ("th:utext", "xss", "template_attr"),
    ("th:href", "url_binding", "template_attr"),
    ("th:src", "url_binding", "template_attr"),
    ("dangerouslySetInnerHTML", "xss", "jsx_attr"),
    ("innerHTML", "xss", "script"),
    ("document.write(", "xss", "script"),
    ("insertAdjacentHTML", "xss", "script"),
];

/// 查找属性名，跳过 Thymeleaf 的 th:href / th:src（不能被 Vue 的 :href / :src 误匹配）。
fn find_attr(line: &str, attr: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(rel) = line[from..].find(attr) {
        let pos = from + rel;
        if attr == ":href" || attr == ":src" {
            // 跳过命名空间属性（th:href、xlink:href）与 v-bind 前缀；只认独立的 Vue 简写 :href/:src
            let prev = line[..pos].chars().last();
            let prefixed = prev
                .map(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == ':')
                .unwrap_or(false);
            if prefixed {
                from = pos + attr.len();
                continue;
            }
        }
        return Some(pos);
    }
    None
}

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
        ".j2", ".ejs", ".pug", ".ftl", ".jsp", ".js",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

/// 第三方库/压缩产物不作为应用 sink 证据：`.min.js`、`/libs/`、`/vendor/` 等。
/// 这些是前端依赖自带 DOM 写入，不是审计目标的应用代码。
fn is_vendor_ui_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    if p.ends_with(".min.js") || p.contains("-min.js") {
        return true;
    }
    let segments: Vec<&str> = p.split('/').collect();
    if segments.iter().any(|s| matches!(*s, "libs" | "lib" | "vendor" | "third-party" | "third_party" | "node_modules" | "dist" | "bower_components")) {
        return true;
    }
    let name = segments.last().copied().unwrap_or("");
    ["jquery", "bootstrap", "vue.", "vue-", "react.", "react-", "echarts", "layui", "layer.", "layer-", "three.", "moment", "highlight", "summernote", "cropper", "select2", "ztree", "fileinput", "sparkline", "jsonview"]
        .iter()
        .any(|pre| name.starts_with(pre))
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
    // Thymeleaf 静态链接表达式 @{/path}（不含 ${} 变量）视为常量
    if t.starts_with("@{") {
        return true;
    }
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
    let pos = find_attr(line, attr)?;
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
        // Thymeleaf 静态链接 @{/css/x.css} 不是用户输入；只有含 ${} 才是动态绑定
        if (*needle == "th:href" || *needle == "th:src") && v.trim().starts_with("@{") && !v.contains("${") {
            continue;
        }
        // 事件处理器（onclick=/onerror=/th:onclick）：只有拼接/插值/变量绑定才算动态注入；
        // 静态 `onclick="return false"`、纯函数名不是 sink。
        if matches!(*needle, "onclick" | "onerror" | "th:onclick" | "th:attr" | "th:inline" | "srcdoc") {
            // Thymeleaf 转义内联 `[[${...}]]` 会 HTML 转义，不算非转义注入；`[(${...})]` 或裸 `${}` 才算。
            let escaped_inline = v.contains("[[${") && !v.contains("[(${");
            let raw_marker = v.contains("[(${") || (v.contains("${") && !escaped_inline) || v.contains("{{") || v.contains("`");
            let concat = v.contains("+ ") || v.contains("+=") || v.contains("' +") || v.contains("'+");
            let data_ref = v.contains("row.") || v.contains("item.") || v.contains("data.");
            if !(raw_marker || concat || data_ref) {
                continue;
            }
            if escaped_inline && !concat && !data_ref {
                continue;
            }
        }
        // `onclick=` must not match `th:onclick=` twice: skip when prefix is `th:` for the plain needle.
        if *needle == "onclick" {
            let pos = find_attr(line, needle).unwrap_or(0);
            if line[..pos].ends_with("th:") || line[..pos].ends_with("v-") {
                continue;
            }
        }
        let ctx = if *hint == "script" { "script" } else { hint };
        out.push((kind.to_string(), needle.to_string(), v, ctx.to_string()));
    }
    // Thymeleaf 非转义内联：[(${expr})]（[[]] 默认转义，[(...)] 才是不转义）
    if !in_script {
        let mut rest = line;
        while let Some(a) = rest.find("[(${") {
            let after = &rest[a + 3..];
            if let Some(b) = after.find(")]") {
                let expr = after[..b].trim().to_string();
                if !expr.is_empty() {
                    out.push(("xss".to_string(), "[(${".to_string(), expr, "template_inline".to_string()));
                }
                rest = &after[b + 2..];
            } else {
                break;
            }
        }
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
        if !is_ui_file(path) || is_vendor_ui_path(path) {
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
                // 守卫分两档：表达式内直接净化（强：killed_at=guard）；同文件出现净化器（弱：
                // 文件级出现 ≠ 支配该 sink——RuoYi index.html 的 escapeHtml 曾把 13 条 menu.url
                // 候选整文件误标 sanitized）。弱守卫不杀候选，只降为 heuristic 并留 caveat。
                let strong_guard = expr_guard;
                let weak_file_guard = !expr_guard && file_guard.is_some();
                let guard = expr_guard || weak_file_guard;
                let guard_scope = if expr_guard {
                    "expression"
                } else if weak_file_guard {
                    "file"
                } else {
                    ""
                };
                let (tier, killed_at, tier_basis) = if literal {
                    ("heuristic", Value::Null, "literal")
                } else if strong_guard {
                    ("heuristic", json!("guard"), "sanitized")
                } else if weak_file_guard {
                    ("heuristic", Value::Null, "file_level_guard_not_dominated")
                } else {
                    ("structural", Value::Null, "unprotected_template")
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
                    "guard": { "present": guard, "kind": file_guard.unwrap_or(""), "scope": guard_scope, "dominates": strong_guard },
                    "evidence": {
                        "passed": if literal { vec!["locus"] } else if strong_guard { vec!["locus"] } else { vec!["locus", "control"] },
                        "killed_at": killed_at,
                        "tier": tier,
                        "tier_basis": tier_basis,
                        "note": "模板感知：区分 script/模板区，模板区解析属性与 mustache 插值；守卫分表达式内（强）与同文件（弱，不杀候选）两档",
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
        "note": "模板/前端 sink 证据面：模板识别为轻量解析（script/模板区、属性、插值、事件处理器、JS/DOM 拼接），非完整模板 AST；文件级净化器只是弱守卫，不杀候选",
        "guard_policy": "expression=strong(killed_at=guard); file=weak(file_level_guard_not_dominated, tier=heuristic, killed_at=null)",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thymeleaf_attrs_are_not_confused_with_vue() {
        // 静态 th:href / th:src 不应报
        let l1 = r#"<link th:href="@{/css/x.css}" rel="stylesheet">"#;
        assert!(scan_line(l1, false, false).is_empty(), "static th:href should be skipped");
        // 动态 th:href 要报 url_binding
        let l2 = r#"<a th:href="${url}">x</a>"#;
        let h2 = scan_line(l2, false, false);
        assert!(h2.iter().any(|h| h.0 == "url_binding" && h.1 == "th:href"), "dynamic th:href should be reported: {h2:?}");
        // th:utext 是非转义输出，要报 xss
        let l3 = r#"<div th:utext="${content}"></div>"#;
        let h3 = scan_line(l3, false, false);
        assert!(h3.iter().any(|h| h.0 == "xss" && h.1 == "th:utext"), "th:utext should be reported: {h3:?}");
        // 非转义内联 [(${...})]
        let l4 = r#"<span>[(${content})]</span>"#;
        let h4 = scan_line(l4, false, false);
        assert!(h4.iter().any(|h| h.0 == "xss" && h.1 == "[(${"), "unescaped inline should be reported: {h4:?}");
        // xlink:href 是 SVG 命名空间属性，不是 Vue 的 :href
        let l5 = r##"<use xlink:href="#icon"/>"##;
        assert!(scan_line(l5, false, false).is_empty(), "xlink:href should be skipped");
    }
}
