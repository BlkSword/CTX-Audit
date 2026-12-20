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
    let id = super::index::build_id(&loaded.files);
    let permission = missing_permission_candidates(project, &loaded.files, &id, limit);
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
        // 新增独立 section（不改既有 items/candidates 语义）：缺权限注解 / 仅全局鉴权的方法级事实。
        "permission_candidates": permission,
        "note": "启发式证据面：路径参数 + 按 id 取对象 + 未见归属/作用域线索；未建模资源归属，候选需人工判定。permission_candidates 另列方法级缺权限注解事实",
    }))
}

/// 缺权限注解证据面（RuoYi 盲区：authz 只报 IDOR、不报 `@RequiresPermissions` 缺失）。
///
/// 判定只读端点表已经落好的事实字段（同一份 `compute_routes`，与 `explain_route`/链档同源）：
/// - `annotation_state == "absent"`：映射行/方法/类窗口内没有生效的鉴权/权限注解；
/// - 默认只收**未覆盖**端点（`no_global_config_found` / `no_global_match_found` /
///   `excluded_from_interceptor` / `coverage_unknown`），或**已被全局规则覆盖但没有任何方法级注解**的端点
///   （`covered_by_global_config` 等）：后者单列为 `covered_by_global_config_no_annotation`，
///   它是“缺细粒度权限”的事实线索，不是未鉴权。
/// - `present_without_consumer` 单独列出：写了注解但项目里找不到消费者。
///
/// 这是**事实证据**，不是漏洞判定；`evidence.tier` 固定 `heuristic`。
/// 从映射注解行往下找最近的 handler 方法定义：返回 (定义行, 方法名)。
/// 跳过注解行/注释；兼容 Java 的多行签名与 JS/TS 的 `export async function GET(`/`const GET =`。
fn handler_after_mapping(content: &str, map_line: usize) -> Option<(u64, String)> {
    let lines: Vec<&str> = content.lines().collect();
    let start = map_line.min(lines.len());
    for i in start..lines.len().min(start + 16) {
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with('@') || t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") || t.starts_with("return") {
            continue;
        }
        // Java/TS 方法：标识符紧跟 `(`，且同行或下一行有 `{`（或 `throws` 后另有 `{`）
        let before = t.split('(').next().unwrap_or("");
        let name = before
            .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .next()
            .unwrap_or("");
        if name.is_empty() || name.len() < 2 || matches!(name, "if" | "for" | "while" | "switch" | "catch" | "new" | "return") {
            continue;
        }
        let rest = t.splitn(2, '(').nth(1).unwrap_or("");
        let has_body = t.contains('{') || lines.get(i + 1).map(|n| n.trim().starts_with('{')).unwrap_or(false);
        if rest.contains(')') && has_body {
            return Some(((i + 1) as u64, name.to_string()));
        }
    }
    None
}

/// 同一控制器（同文件）里读到的鉴权/权限注解出现次数（用于“类内不对称”事实标注）。
/// 只数真实代码行里的 @ 注解引用（含 import 行则退化为出现次数），不做授权语义判断。
fn count_auth_annotations(content: &str) -> usize {
    const TOKENS: [&str; 10] = [
        "@RequiresPermissions", "@RequiresRoles", "@PreAuthorize", "@PostAuthorize", "@Secured",
        "@RolesAllowed", "@SaCheckPermission", "@SaCheckRole", "@SaCheckLogin", "@Authenticated",
    ];
    content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with("import ") && !t.starts_with("//") && !t.starts_with('*') && !t.starts_with("/*")
        })
        .filter(|l| TOKENS.iter().any(|tok| l.contains(tok)))
        .count()
}

fn missing_permission_candidates(project: &Path, files: &[(String, String)], id: &str, limit: usize) -> Value {
    let filter = super::routes::RouteFilter::default();
    let table = super::routes::compute_routes(project, files, id, false, &filter, false);
    let all = table
        .data
        .get("routes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut items: Vec<Value> = Vec::new();
    let mut by_state: std::collections::BTreeMap<String, usize> = Default::default();
    let mut by_coverage: std::collections::BTreeMap<String, usize> = Default::default();
    let mut by_class: std::collections::BTreeMap<String, usize> = Default::default();
    for r in all.iter() {
        if r.get("scope").and_then(|v| v.as_str()) != Some("method") {
            continue;
        }
        if r.get("not_an_endpoint").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let state = r.get("annotation_state").and_then(|v| v.as_str()).unwrap_or("unknown");
        if state != "absent" && state != "present_without_consumer" {
            continue;
        }
        let cov = r.get("global_coverage").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
        // 只看“方法级没有权限注解”的端点：被全局门覆盖的也收，但要分桶。
        let covered = matches!(
            cov.as_str(),
            "covered_by_global_config" | "covered_by_middleware" | "covered_by_internal_auth" | "covered_by_annotation"
        );
        let classification = if state == "present_without_consumer" {
            "annotation_without_consumer"
        } else if covered {
            "covered_by_global_config_no_annotation"
        } else if cov == "permitted_by_global_config" {
            // 显式放行（permitAll/anon）：是公开端点，单独分桶，不能混进“没有全局门”。
            "explicitly_permitted_no_annotation"
        } else {
            "no_global_guard_no_annotation"
        };
        *by_state.entry(state.to_string()).or_default() += 1;
        *by_coverage.entry(cov.clone()).or_default() += 1;
        let file = r.get("file").and_then(|v| v.as_str()).unwrap_or("");
        // 类内不对称事实：同文件里已有其它方法带权限注解 → 本方法缺注解的可疑度显著更高。
        // 这是“事实标注”，不是漏洞结论（注解可能加在类上、切面或其它层）。
        let same_file_auth_annotations = files
            .iter()
            .find(|(p, _)| p == file)
            .map(|(_, c)| count_auth_annotations(c))
            .unwrap_or(0);
        let file_has_peer_annotations = same_file_auth_annotations > 0;
        let map_line = r.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let (handler, handler_line) = files
            .iter()
            .find(|(p, _)| p == file)
            .and_then(|(_, c)| handler_after_mapping(c, map_line))
            .map(|(l, n)| (Some(n), Some(l)))
            .unwrap_or((None, None));
        *by_class.entry(classification.to_string()).or_default() += 1;
        items.push(json!({
            "kind": "missing_permission_annotation",
            "classification": classification,
            "file": r.get("file").cloned().unwrap_or(Value::Null),
            "line": r.get("line").cloned().unwrap_or(Value::Null),
            "handler": handler,
            "handler_line": handler_line.map(|l| json!(l)).unwrap_or(Value::Null),
            "route": r.get("route").cloned().unwrap_or(Value::Null),
            "http_method": r.get("http_method").cloned().unwrap_or(Value::Null),
            "annotation_absent": state == "absent",
            "annotation_state": state,
            "annotations_present": r.get("annotations_present").cloned().unwrap_or(json!([])),
            "annotation_effective_by": r.get("annotation_effective_by").cloned().unwrap_or(Value::Null),
            "global_coverage": cov,
            "same_file_auth_annotations": same_file_auth_annotations,
            "file_has_peer_annotations": file_has_peer_annotations,
            "internal_auth_via": r.get("internal_auth_via").cloned().unwrap_or(Value::Null),
            "coverage_caveat": r.get("coverage_caveat").cloned().unwrap_or(Value::Null),
            "evidence": {
                "tier": "heuristic",
                "killed_at": Value::Null,
                "annotation_state": state,
                "basis": "auth_annotations_near+annotation_effective+aspect_backed+global_coverage",
                "note": "窗口内未读到生效的鉴权/权限注解；不等于无鉴权（可能由全局配置/中间件/helper 覆盖）；缺细粒度权限注解是事实线索，需人工判定",
            },
        }));
    }
    // 确定性排序：未覆盖优先，其次覆盖分桶，再按 (file,line)。
    let rank = |it: &Value| match it.get("classification").and_then(|v| v.as_str()).unwrap_or("") {
        "no_global_guard_no_annotation" => 0u8,
        "annotation_without_consumer" => 1,
        "covered_by_global_config_no_annotation" => 2,
        "explicitly_permitted_no_annotation" => 3,
        _ => 4,
    };
    // 排序：分类优先级 -> 类内不对称（同文件已有带注解的其它方法）优先 -> 文件/行。
    items.sort_by_key(|it| {
        (
            rank(it),
            !it.get("file_has_peer_annotations").and_then(|v| v.as_bool()).unwrap_or(false),
            it.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            it.get("line").and_then(|v| v.as_u64()).unwrap_or(0),
        )
    });
    let total = items.len();
    let truncated = limit > 0 && total > limit;
    if limit > 0 {
        items.truncate(limit);
    }
    json!({
        "schema": "authz-permission-candidates/v1",
        "candidates": items.len(),
        "items": items,
        "total_hits": total,
        "truncated_at_limit": truncated,
        "by_state": by_state,
        "by_coverage": by_coverage,
        "by_classification": by_class,
        // 面向控制台/Agent 的顶层摘要：total_hits 与 by_* 是完整计数（items 受 limit 截断）。
        "note": "方法级缺权限注解证据（heuristic）：只读端点表 annotation_state 事实；覆盖状态与缺注解须一起读；“缺注解”不是漏洞结论。分类：no_global_guard_no_annotation=未覆盖且无注解（高）；annotation_without_consumer=写了注解但无消费者；covered_by_global_config_no_annotation=仅全局门覆盖、无方法级权限注解；explicitly_permitted_no_annotation=显式放行（anon/permitAll）",
    })
}
