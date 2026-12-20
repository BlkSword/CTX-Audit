// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 配置事实抽取（triage `facts.config`）：只读项目内 `application*.yml/yaml/properties`、`bootstrap*`，
//! 抽取稀疏的安全相关开关（XSS 过滤排除路径、CSRF 开关、Druid statViewServlet、springdoc/swagger），
//! 每条带 `file`/`line`/`path`/`value`。**只报读到的配置事实**，不判断“是否安全”——由人工/Agent 结合
//! 端点覆盖与模板/规则证据综合。

use serde_json::{json, Value};
use std::path::Path;

/// 只关心的点路径（后缀匹配）：按 key 的最后两段匹配。
fn is_interesting_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(".xss.excludes") || p == "xss.excludes" || p.ends_with(".xss.enabled") || p == "xss.enabled"
        || p.ends_with(".csrf.enabled") || p == "csrf.enabled"
        || p.contains("statviewservlet")
        || p.contains("webstatfilter.enabled")
        || p.contains("springdoc") || p.contains("swagger") || p.contains("knife4j")
        || p.ends_with("demoenabled") || p == "demoenabled" || p.ends_with("demo-enabled")
}

/// 读一个文件：支持 YAML 缩进路径与 properties 点路径；返回 (line, dotted_path, value)。
fn parse_config_lines(content: &str, is_properties: bool) -> Vec<(u64, String, String)> {
    let mut out = Vec::new();
    if is_properties {
        for (i, raw) in content.lines().enumerate() {
            let t = raw.trim();
            if t.starts_with('#') || t.starts_with('!') { continue; }
            let Some(eq) = t.find('=').or_else(|| t.find(':')) else { continue };
            let (k, v) = (t[..eq].trim(), t[eq + 1..].trim());
            if k.is_empty() { continue; }
            if is_interesting_path(k) {
                out.push(((i + 1) as u64, k.to_string(), v.to_string()));
            }
        }
        return out;
    }
    // YAML：只跟踪缩进栈（不处理 flow 列表/多文档的复杂通例；对本仓库/常见 Spring 配置足够）。
    let mut stack: Vec<(usize, String)> = Vec::new();
    for (i, raw) in content.lines().enumerate() {
        let line = raw.trim_end();
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("---") { continue; }
        let indent = line.len() - line.trim_start().len();
        // 列表项：`- group: 'default'` 等忽略（其下键值仍按当前栈归属）
        if t.starts_with('-') { continue; }
        let Some(colon) = t.find(':') else { continue };
        let key = t[..colon].trim().trim_matches('"');
        let val = t[colon + 1..].trim().trim_matches('"');
        if key.is_empty() || key.contains(' ') { continue; }
        while stack.last().map(|(ind, _)| *ind >= indent).unwrap_or(false) { stack.pop(); }
        let path = if stack.is_empty() { key.to_string() } else { format!("{}.{}", stack.iter().map(|(_, k)| k.as_str()).collect::<Vec<_>>().join("."), key) };
        if val.is_empty() {
            // 空值可能是段头（statViewServlet:）也可能是“空标量”（allow: 后无值 ⇒ 空串）。
            // 对白名单类键记录空值并仍压栈（同级下一个键会按缩进把它弹出）。
            if is_interesting_path(&path)
                && matches!(key.to_ascii_lowercase().as_str(), "allow" | "excludes" | "exclude" | "whitelist" | "whites")
            {
                out.push(((i + 1) as u64, path.clone(), String::new()));
            }
            stack.push((indent, key.to_string()));
        } else if is_interesting_path(&path) {
            out.push(((i + 1) as u64, path, val.to_string()));
        }
    }
    out
}

/// 项目配置事实（triage 用）：上限目录/文件数，只读小文件。
pub fn project_config_facts(project: &Path) -> Value {
    let mut found: Vec<(String, u64, String, String)> = Vec::new();
    let mut files_scanned = 0usize;
    let mut stack = vec![project.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        visited += 1;
        if visited > 3000 { break; }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            if p.is_dir() {
                if matches!(name.as_str(), "target" | "node_modules" | ".git" | ".ctx-audit" | "dist" | "build" | "vendor" | "test" | "tests") { continue; }
                stack.push(p);
                continue;
            }
            let is_cfg = (name.starts_with("application") || name.starts_with("bootstrap")) && (name.ends_with(".yml") || name.ends_with(".yaml") || name.ends_with(".properties"));
            if !is_cfg { continue; }
            let Ok(meta) = std::fs::metadata(&p) else { continue };
            if meta.len() > 512 * 1024 { continue; }
            let Ok(content) = std::fs::read_to_string(&p) else { continue };
            files_scanned += 1;
            let rel = p.strip_prefix(project).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            for (line, path, val) in parse_config_lines(&content, name.ends_with(".properties")) {
                found.push((rel.clone(), line, path, val));
            }
            if files_scanned > 200 { break; }
        }
    }
    found.sort();
    found.truncate(200);
    let items: Vec<Value> = found
        .iter()
        .map(|(f, l, p, v)| json!({"file": f, "line": l, "path": p, "value": v}))
        .collect();
    // 便捷索引：把关键开关语义化成命名键（值仍是原文）。
    let get_last = |suffix: &str| -> Option<(String, String, String)> {
        found.iter().rev().find(|(_, _, p, _)| { let lp = p.to_ascii_lowercase(); lp == suffix || lp.ends_with(&format!(".{suffix}")) }).map(|(f, l, p, v)| (f.clone(), l.to_string(), v.clone()))
    };
    let xss_enabled = get_last("xss.enabled").map(|(_, _, v)| v);
    let xss_excludes = found.iter().filter(|(_, _, p, _)| { let lp = p.to_ascii_lowercase(); lp == "xss.excludes" || lp.ends_with(".xss.excludes") }).next_back().map(|(f, l, _, v)| json!({"file": f, "line": l, "value": v}));
    let csrf_enabled = get_last("csrf.enabled").map(|(_, _, v)| v);
    let druid_stat_enabled = found.iter().find(|(_, _, p, _)| p.to_ascii_lowercase().contains("statviewservlet") && p.to_ascii_lowercase().ends_with("enabled")).map(|(f, l, _, v)| json!({"file": f, "line": l, "value": v}));
    let druid_login = found.iter().find(|(_, _, p, _)| p.to_ascii_lowercase().contains("statviewservlet") && p.to_ascii_lowercase().contains("login-username")).map(|(f, l, _, v)| json!({"file": f, "line": l, "value": v}));
    let druid_allow = found.iter().find(|(_, _, p, _)| p.to_ascii_lowercase().contains("statviewservlet") && p.to_ascii_lowercase().ends_with(".allow")).map(|(f, l, _, v)| json!({"file": f, "line": l, "value": v}));
    let springdoc_swagger_enabled = found.iter().find(|(_, _, p, _)| { let lp = p.to_ascii_lowercase(); lp.contains("springdoc") && lp.contains("swagger") && lp.ends_with("enabled") }).map(|(f, l, _, v)| json!({"file": f, "line": l, "value": v}));
    let demo_enabled = found.iter().find(|(_, _, p, _)| { let lp = p.to_ascii_lowercase(); lp == "demoenabled" || lp.ends_with(".demoenabled") || lp.ends_with(".demo-enabled") }).map(|(f, l, _, v)| json!({"file": f, "line": l, "value": v}));
    json!({
        "schema": "project-config-facts/v1",
        "files_scanned": files_scanned,
        "items": items,
        "summary": {
            "xss_enabled": xss_enabled,
            "xss_excludes": xss_excludes,
            "csrf_enabled": csrf_enabled,
            "druid_stat_view_enabled": druid_stat_enabled,
            "druid_login_username": druid_login,
            "druid_allow": druid_allow,
            "springdoc_swagger_enabled": springdoc_swagger_enabled,
            "demo_enabled": demo_enabled,
        },
        "note": "只报读到的配置事实（application*/bootstrap* 的 yml/yaml/properties）；不判断‘是否安全’，须结合端点覆盖与模板/规则证据读。值保持原文。",
    })
}
