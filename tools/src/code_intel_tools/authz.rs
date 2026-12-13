// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 越权 / IDOR 证据面：把"路径参数可取 + 按 id 取对象 + 未见归属/作用域线索"的 handler
//! 列成**启发式证据**，不建模资源归属、不下越权结论（判定留给 Agent/人工与运行期验证）。
//!
//! 三条线索（1+2 命中且 3 未命中才产出候选）：
//!
//! - 线索 1（参数可控）：路由字面量带 `{id}` / `:id` / `<id>`，或 handler 窗口内出现
//!   `@PathVariable` / `@RequestParam` / `req.params` / `request.params` / `params.id`；
//! - 线索 2（按 id 取对象）：窗口内出现 `findById(` / `getById(` / `selectById(` /
//!   `findUnique(` / `model.findById(`（这些调用自带 id 语义），或 `findOne(` /
//!   `repository.find` / `query(` 且同一行出现独立的 `id` 记号（`provided` / `valid`
//!   这类子串不算）；
//! - 线索 3（归属/作用域线索，出现即**不报**，视为已有校验）：`userId` / `ownerId` /
//!   `accountId` / `tenantId` / `currentUser` / `principal` / `getSubject` / `session.user` /
//!   `req.user` / `@AuthenticationPrincipal`，以及上述 ID 的 snake_case 变体。
//!
//! 命中只代表"值得人工看一眼"，不是漏洞结论。已知边界：
//!
//! - 线索 3 只认名字：经中间层/自定义命名（`creator`、`belongs_to`）或 SQL join 过滤归属时
//!   会被误抑制（漏报）；
//! - 窗口按花括号配平收缩、上限 80 行；路由行只**引用**已定义 handler（`router.get(p, fn)`）
//!   时不展开同名函数，该端点漏报；
//! - 反过来，同一窗口内相邻方法的按 id 查询/作用域名会串味，产生误报；
//! - 路由里的参数名只是"路径段"，不校验语义（`{slug}` 也计入线索 1）。

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{json, Value};

/// handler 代码窗口行数上限（与 routes.rs 的 handler_window 口径一致的约 80 行）。
const HANDLER_WINDOW_LINES: usize = 80;

/// 找方法体开括号的前瞻行数：注解行与方法签名之间通常只有 1–2 行。
const BODY_OPEN_LOOKAHEAD: usize = 6;

/// `query_call` 证据片段截断长度。
const QUERY_SNIPPET_MAX: usize = 160;

/// 可产生 HTTP 端点的源码后缀（文档/配置不参与端点扫描）。
const ROUTE_FILE_EXTS: &[&str] = &[
    "java", "kt", "kts", "js", "mjs", "cjs", "jsx", "ts", "tsx", "py", "go", "php", "rb", "cs",
    "rs", "ex", "exs", "scala",
];

/// 线索 1：handler 体内的路径参数/请求参数来源。
const BODY_PARAM_HINTS: &[&str] = &[
    "@PathVariable",
    "@RequestParam",
    "req.params",
    "request.params",
    "params.id",
];

/// 线索 2：自带 `id` 语义的按 id 取对象调用（小写匹配，命中即算线索 2）。
const ID_LOOKUP_STRONG: &[&str] = &[
    "findbyid(",
    "getbyid(",
    "selectbyid(",
    "findunique(",
    "model.findbyid(",
];

/// 线索 2：需要同一行再出现独立 `id` 记号才算的调用（否则误报面太大）。
const ID_LOOKUP_WEAK: &[&str] = &["findone(", "repository.find", "query("];

/// 线索 3：归属/作用域线索（小写匹配，出现即抑制候选，视为已有资源归属校验）。
const SCOPING_HINTS: &[&str] = &[
    "userid",
    "user_id",
    "ownerid",
    "owner_id",
    "accountid",
    "account_id",
    "tenantid",
    "tenant_id",
    "currentuser",
    "current_user",
    "principal",
    "getsubject",
    "session.user",
    "req.user",
    "request.user",
    "@authenticationprincipal",
];

/// 是否为含路由语义的源码文件（按后缀，路径大小写不敏感）。
fn is_route_capable_file(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    ROUTE_FILE_EXTS.iter().any(|e| *e == ext.as_str())
}

/// 注释行判定：窗口扫描跳过注释，避免注释/文档里的示例文字算成线索。
fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with('#')
        || trimmed.starts_with("--")
        || trimmed.starts_with("<!--")
}

/// 参数名/标识符形态判定：挡住 `{id:[0-9]+}` 这类约束残留与过长片段。
fn is_param_ident(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '$')
}

/// 从路由字面量里抽第一个路径参数名：`/users/{id}`、`/users/:id`、`/user/<int:id>`。
fn route_param(route: &str) -> Option<String> {
    if route.is_empty() {
        return None;
    }
    // ① `{id}` / `{id:[0-9]+}`（Spring 注解、Next.js `[id]` 归一后的形态）
    if let Some(open) = route.find('{') {
        if let Some(close) = route[open + 1..].find('}') {
            let inner = &route[open + 1..open + 1 + close];
            let name = inner.split(':').next().unwrap_or(inner).trim();
            if is_param_ident(name) {
                return Some(name.to_string());
            }
        }
    }
    // ② `:id`（Express/Koa）：要求 `:` 前是路径分隔符，避免把协议名之类算进来
    if !route.contains("://") {
        for (idx, _) in route.match_indices(':') {
            let prev = route[..idx].chars().next_back();
            if !matches!(prev, Some('/') | Some('.')) {
                continue;
            }
            let rest = &route[idx + 1..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if is_param_ident(&name) {
                return Some(name);
            }
        }
    }
    // ③ `<int:id>` / `<id>`（Flask/Rails）
    if let Some(open) = route.find('<') {
        if let Some(close) = route[open + 1..].find('>') {
            let inner = &route[open + 1..open + 1 + close];
            let name = inner.rsplit(':').next().unwrap_or(inner).trim();
            if is_param_ident(name) {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// 从 handler 窗口里抽参数名（路由字面量没给出参数名时的兜底展示）。
fn body_param(body: &[&str]) -> Option<String> {
    for raw in body {
        let t = raw.trim();
        if t.is_empty() || is_comment_line(t) {
            continue;
        }
        for hint in ["@PathVariable(", "@RequestParam("] {
            if let Some(pos) = t.find(hint) {
                let rest = &t[pos + hint.len()..];
                if let Some(quote) = rest.find('"') {
                    let after = &rest[quote + 1..];
                    if let Some(end) = after.find('"') {
                        let name = after[..end].trim();
                        if is_param_ident(name) {
                            return Some(name.to_string());
                        }
                    }
                }
            }
        }
        for hint in ["req.params.", "request.params."] {
            if let Some(pos) = t.find(hint) {
                let rest = &t[pos + hint.len()..];
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if is_param_ident(&name) {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

/// 一行的**代码层**花括号净增量：跳过字符串/字符/模板字面量与行注释。
///
/// 注解里的 `{"/a","/b"}` 与路由字面量 `"/users/{id}"` 都是字面量内容，
/// 不能当成方法体开括号，否则窗口会在路由行立即收口。
fn brace_delta(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut delta = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'/' if bytes.get(i + 1) == Some(&b'/') => break,
            b'{' => delta += 1,
            b'}' => delta -= 1,
            _ => {}
        }
        i += 1;
    }
    delta
}

/// 取 handler 代码窗口（0 基、闭区间）：从路由行起找方法体开括号，再按花括号配平收缩，
/// 最多 [`HANDLER_WINDOW_LINES`] 行；找不到方法体（路由行只引用已定义 handler）时
/// 退化为固定窗口并如实保留噪声面。
fn handler_window(lines: &[&str], route_line: usize) -> (usize, usize) {
    let last = lines.len().saturating_sub(1);
    let start = route_line.saturating_sub(1).min(last);
    let hard_end = (start + HANDLER_WINDOW_LINES).min(last);
    let look_end = (start + BODY_OPEN_LOOKAHEAD).min(hard_end);
    let mut body_start: Option<usize> = None;
    for i in start..=look_end {
        if brace_delta(lines[i]) > 0 {
            body_start = Some(i);
            break;
        }
    }
    let Some(body_start) = body_start else {
        return (start, hard_end);
    };
    let mut depth = 0i32;
    for i in body_start..=hard_end {
        depth += brace_delta(lines[i]);
        if depth <= 0 {
            return (start, i);
        }
    }
    (start, hard_end)
}

/// 只在"独立 id 记号"上判真：`id`、`id,`、`id)`、`.id`、`{id:`、`params.id`；
/// `provided` / `valid` / `userId` 这类子串不算（后者本身属于线索 3 词表）。
fn contains_id_token(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut from = 0usize;
    while let Some(pos) = lower[from..].find("id") {
        let at = from + pos;
        let before = if at == 0 { b' ' } else { bytes[at - 1] };
        let after = bytes.get(at + 2).copied().unwrap_or(b' ');
        let before_ok = !before.is_ascii_alphanumeric() && before != b'_';
        let after_ok = !after.is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        from = at + 2;
    }
    false
}

/// 线索 2：在窗口里找"按 id 取对象"的调用行；返回命中的调用片段。
fn find_id_lookup(body: &[&str]) -> Option<String> {
    for raw in body {
        let t = raw.trim();
        if t.is_empty()
            || is_comment_line(t)
            || t.starts_with("import ")
            || t.starts_with("use ")
            || t.starts_with("package ")
        {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        let strong = ID_LOOKUP_STRONG.iter().any(|call| lower.contains(*call));
        let weak = ID_LOOKUP_WEAK.iter().any(|call| lower.contains(*call));
        if strong || (weak && contains_id_token(&lower)) {
            return Some(t.chars().take(QUERY_SNIPPET_MAX).collect());
        }
    }
    None
}

/// 线索 3：窗口里是否出现归属/作用域线索（出现即视为"有校验"，不报）。
fn scoping_present(body: &[&str]) -> bool {
    body.iter().any(|raw| {
        let t = raw.trim();
        if t.is_empty() || is_comment_line(t) {
            return false;
        }
        let lower = t.to_ascii_lowercase();
        SCOPING_HINTS.iter().any(|hint| lower.contains(*hint))
    })
}

/// 越权 / IDOR 证据面：列出"路径参数 + 按 id 取对象 + 未见归属/作用域线索"的 handler。
///
/// 只做启发式证据，不判定是否越权；`limit > 0` 时按 `(file, line)` 排序后截断，
/// 并如实上报 `total_hits` / `truncated_at_limit`（不静默截断）。
pub fn authz_candidates_report(project: &Path, limit: usize) -> Result<Value, String> {
    let loaded = super::index::load_files(project);
    let mut files_scanned = 0usize;
    let mut items: Vec<Value> = Vec::new();
    let mut seen: BTreeSet<(String, u64)> = BTreeSet::new();

    for (path, content) in loaded.files.iter() {
        if !is_route_capable_file(path) || super::chain::is_test_or_example_path(path) {
            continue;
        }
        files_scanned += 1;
        let mut routes =
            super::framework::scan_routes_in_file_prefixed(path, content, "", "authz-candidates", "")
                .routes;
        // Next.js app-router：文件系统路由不进注解扫描（`[id]` 目录已归一为 `{id}`）。
        routes.extend(super::routes::next_app_router_routes(path, content));
        let lines: Vec<&str> = content.lines().collect();
        if lines.is_empty() {
            continue;
        }
        for route in routes.iter() {
            // 类级前缀不是端点：只对 method 级路由定位 handler。
            if route.get("scope").and_then(|v| v.as_str()) != Some("method") {
                continue;
            }
            let line_no = route.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
            if line_no == 0 {
                continue;
            }
            let route_path = route.get("route").and_then(|v| v.as_str()).unwrap_or("");
            let route_text = route.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let route_view = if route_path.is_empty() {
                route_text
            } else {
                route_path
            };
            let window = handler_window(&lines, line_no as usize);
            let body: &[&str] = &lines[window.0..=window.1];

            // 线索 1：路由字面量带路径参数，或 handler 体内有显式参数来源。
            let mut param = route_param(route_view);
            let body_has_param = body.iter().any(|raw| {
                let t = raw.trim();
                !t.is_empty()
                    && !is_comment_line(t)
                    && BODY_PARAM_HINTS.iter().any(|hint| t.contains(*hint))
            });
            if param.is_none() && !body_has_param {
                continue;
            }
            if param.is_none() {
                param = body_param(body);
            }

            // 线索 2：按 id 取对象。
            let Some(query_call) = find_id_lookup(body) else {
                continue;
            };

            // 线索 3：归属/作用域线索出现即抑制（视为已校验资源归属）。
            if scoping_present(body) {
                continue;
            }

            // 同一 handler（同文件同行）只产出一条：多值映射 `{"/a","/b"}` 不重复计数。
            if !seen.insert((path.clone(), line_no)) {
                continue;
            }

            items.push(json!({
                "file": path,
                "line": line_no,
                "route": route_view,
                "param": param,
                "query_call": query_call,
                "scoping_present": false,
                "evidence": {
                    "tier": "heuristic",
                    "killed_at": Value::Null,
                    "note": "未建模资源归属，需人工判定",
                },
            }));
        }
    }

    items.sort_by(|a, b| {
        a["file"]
            .as_str()
            .unwrap_or("")
            .cmp(b["file"].as_str().unwrap_or(""))
            .then(
                a["line"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&b["line"].as_u64().unwrap_or(0)),
            )
    });
    let total_hits = items.len();
    let truncated_at_limit = limit > 0 && total_hits > limit;
    if limit > 0 {
        items.truncate(limit);
    }

    Ok(json!({
        "schema": "authz-candidates/v1",
        "project": project.to_string_lossy(),
        "files_scanned": files_scanned,
        "candidates": items.len(),
        "items": items,
        "total_hits": total_hits,
        "limit": limit,
        "truncated_at_limit": truncated_at_limit,
        "index_truncated_at_limit": loaded.truncated_at_limit,
        "note": "启发式证据面：路径参数 + 按 id 取对象 + 未见归属/作用域线索；未建模资源归属，候选需人工判定",
    }))
}
