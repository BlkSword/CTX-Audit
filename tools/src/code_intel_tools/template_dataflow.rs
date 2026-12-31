// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 模板侧数据流与写侧来源建模（阶段 C 大事一；**启发式静态证据**，不是 confirmed 证明）。
//!
//! 把模板桥接链从「入口线索」推进到「可复核的写侧可达性材料」：
//! - 模板表达式变量：对 Thymeleaf 的 ${...} / *{...} 以及 JS formatter 中的
//!   row.<field> / <obj>.<field> 做点分标识符抽取；只对 ui 已判结构性、非转义输出的那一行。
//! - model 属性 → service → mapper → MyBatis XML/注解 SQL → 表/列：从视图 handler 的
//!   mmap.put("notice", noticeService.selectNoticeById(id)) 出发，按名字级解析：
//!   receiver 类型声明 → 接口实现 → mapper 调用 → namespace → XML statement → resultMap → 列。
//! - 写侧：同表同列的 insert/update statement → mapper 方法 → service 实现 → 控制器里的
//!   调用点 → 所在路由的 annotation_state / global_coverage / 注解参数。
//! - 输出侧：沿用 ui_sinks 的 guard 判定与 sink 种类（本层不重判表达式）；补充 @Xss 校验
//!   注解是否出现在 domain 字段/getter 上（只报注解存在与否，不判断其是否足以防住）。
//! - XSS 过滤配置：复用 config_facts 的 xss.enabled / xss.excludes 与既有前缀匹配。
//!
//! 边界（必须如实呈现，不得把本层输出当 confirmed）：
//! - 全部是单文件文本/轻量结构解析，不建完整类型/别名/重载解析；同名方法/重载可能选错实现。注解 SQL 文本只做字面量扫描（不解析动态 <script>/<if>、text block、多语句/存储过程调用）；DataTable 行字段只解析模板内 prefix+url 字面量与 handler 体内名字级 service 调用。
//! - model 变量只覆盖 mmap.put / model.addAttribute("x", service.call(...)) → 单个 mapper 调用的直链；
//!   DTO 转换、取多跳 service、手写 setter 等不解。
//! - DataTable 行字段（row.<field> 与同列 formatter 的 value）：模板内 `prefix = ctx + "/x"` + `url: prefix + "/list"`
//!   字面量定位列表端点 handler → handler 体 `List<Domain> xs = svc.list(...)` → service 实现 → mapper → XML/注解
//!   select 的 resultMap/列 → 同表同列写侧（update 仅 WHERE 之前、insert 仅 VALUES 之前）。只认 `/list` 族端点的字面量；
//!   变量拼接、第三方 URL、无列表端点、字段不在 resultMap/SQL → 保持未解析，不发明列/路由。
//! - Mapper 注解 SQL：@Select/@Insert/@Update/@Delete（Mapper 接口方法）作为 XML 缺失或 XML 无对应 statement 时的回退；
//!   列映射来自 @Results/@Result(property→column)，或 SQL 文本中真实出现的 camelCase→snake_case；`xml_file=null`、
//!   `statement_kind="annotation_sql"`、附 `annotation_name`/`annotation_line`。同表写侧同样扫描注解 @Insert/@Update。
//! - 写侧列匹配：XML/注解 update 只看 WHERE 之前的 SET 段，insert 只看 VALUES 之前的列清单；仅出现在 WHERE 的列不算被写入。
//! - @Xss 只作为“存在该约束注解”的事实，不等同于 HTML 转义；xss.excludes 只做配置覆盖匹配。
//! - 永不修改 tier/killed_at/controllability，永不输出 confirmed；渲染关系的启发式不确定性仍在。

use super::chain::fnv_chain_id;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn norm_path(p: &str) -> String {
    p.replace('\\', "/")
}

fn ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}
fn ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

/// 行号（1-based）取源码行；越界返回空串。
fn line_at<'a>(content: &'a str, line: u64) -> &'a str {
    if line == 0 {
        return "";
    }
    content.lines().nth((line - 1) as usize).unwrap_or("")
}

fn snake_case(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn contains_word(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let lower = hay.to_lowercase();
    let mut from = 0usize;
    while let Some(pos) = lower[from..].find(needle) {
        let at = from + pos;
        let before_ok = at == 0 || !(lower.as_bytes()[at - 1].is_ascii_alphanumeric() || lower.as_bytes()[at - 1] == b'_');
        let end = at + needle.len();
        let after_ok = end >= lower.len() || !(lower.as_bytes()[end].is_ascii_alphanumeric() || lower.as_bytes()[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        from = at + 1;
    }
    false
}

// ── 模板表达式变量抽取 ──────────────────────────────────────────────────────

/// 从模板候选所在原始行抽出可复核的变量引用。
/// 返回 [{"kind","root","path","property","line","context"}...]（确定性去重排序）。
pub(crate) fn extract_template_variables(raw_line: &str, context: &str, line: u64) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut push = |kind: &str, root: &str, path: &str, prop: &str, out: &mut Vec<Value>| {
        let key = (kind.to_string(), path.to_string());
        if seen.insert(key) {
            out.push(json!({
                "kind": kind, "root": root, "path": path, "property": prop,
                "line": line, "context": context,
            }));
        }
    };
    let skip_roots: BTreeSet<&str> = [
        "$", "this", "window", "document", "console", "Math", "JSON", "Object", "Array", "String", "Number",
    ]
    .iter()
    .copied()
    .collect();
    // Thymeleaf 表达式：${...} / *{...}
    for (open, kind) in [("${", "thymeleaf_model_expression"), ("*{", "thymeleaf_bound_field_expression")] {
        let mut from = 0usize;
        while let Some(pos) = raw_line[from..].find(open) {
            let start = from + pos + open.len();
            let rest = &raw_line[start..];
            let end = rest.find('}').unwrap_or(rest.len());
            let expr = &rest[..end];
            let bytes = expr.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                let c = expr[i..].chars().next().unwrap_or(' ');
                if ident_start(c) {
                    let st = i;
                    let mut j = i;
                    while j < bytes.len() {
                        let ch = expr[j..].chars().next().unwrap_or(' ');
                        if ident_char(ch) {
                            j += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                    let mut segs: Vec<String> = vec![expr[st..j].to_string()];
                    let mut k = j;
                    while k < bytes.len() && expr[k..].starts_with('.') {
                        let mut n = k + 1;
                        if n < bytes.len() {
                            let ch = expr[n..].chars().next().unwrap_or(' ');
                            if ident_start(ch) {
                                let s2 = n;
                                while n < bytes.len() {
                                    let ch2 = expr[n..].chars().next().unwrap_or(' ');
                                    if ident_char(ch2) {
                                        n += ch2.len_utf8();
                                    } else {
                                        break;
                                    }
                                }
                                segs.push(expr[s2..n].to_string());
                                k = n;
                                continue;
                            }
                        }
                        break;
                    }
                    i = k;
                    let root = segs[0].as_str();
                    if skip_roots.contains(root)
                        || matches!(root, "true" | "false" | "null" | "not" | "and" | "or")
                        || root.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true)
                    {
                        continue;
                    }
                    // 工具对象（#strings.isEmpty、@dict.getType）和方法调用链（fn(a.b) 里的 fn）不是模型变量。
                    let prev_char = expr[..st].chars().last();
                    if matches!(prev_char, Some('#') | Some('@') | Some('$')) {
                        continue;
                    }
                    if expr[k..].trim_start().starts_with('(') {
                        continue;
                    }
                    let path = segs.join(".");
                    let prop = if segs.len() > 1 { segs.last().cloned().unwrap_or_default() } else { String::new() };
                    push(kind, root, &path, &prop, &mut out);
                    continue;
                }
                i += c.len_utf8().max(1);
            }
            from = start + end + 1;
            if from >= raw_line.len() {
                break;
            }
        }
    }
    // JS formatter / 拼接：点分变量链（row.noticeTitle / d.deptId / value 等）。
    if matches!(context, "js_string_concat" | "js_sprintf_html" | "js_attr_concat" | "template_attr") {
        let bytes = raw_line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let c = raw_line[i..].chars().next().unwrap_or(' ');
            if c == '\'' || c == '"' {
                // 跳过字符串字面量内容。
                let q = c;
                let mut j = i + 1;
                while j < bytes.len() {
                    let ch = raw_line[j..].chars().next().unwrap_or(' ');
                    if ch == '\\' {
                        j += 2.min(bytes.len() - j);
                        continue;
                    }
                    if ch == q {
                        j += ch.len_utf8();
                        break;
                    }
                    j += ch.len_utf8();
                }
                i = j;
                continue;
            }
            if ident_start(c) {
                let st = i;
                let mut j = i;
                while j < bytes.len() {
                    let ch = raw_line[j..].chars().next().unwrap_or(' ');
                    if ident_char(ch) {
                        j += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                let first = &raw_line[st..j];
                let mut k = j;
                let mut segs: Vec<String> = vec![first.to_string()];
                while k < bytes.len() && raw_line[k..].starts_with('.') {
                    let mut n = k + 1;
                    if n < bytes.len() {
                        let ch = raw_line[n..].chars().next().unwrap_or(' ');
                        if ident_start(ch) {
                            let s2 = n;
                            while n < bytes.len() {
                                let ch2 = raw_line[n..].chars().next().unwrap_or(' ');
                                if ident_char(ch2) {
                                    n += ch2.len_utf8();
                                } else {
                                    break;
                                }
                            }
                            segs.push(raw_line[s2..n].to_string());
                            k = n;
                            continue;
                        }
                    }
                    break;
                }
                i = k;
                if skip_roots.contains(first) || first.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true) {
                    continue;
                }
                if k < bytes.len() && raw_line[k..].starts_with('(') && segs.len() == 1 {
                    continue;
                }
                // 方法调用链（actions.push(...)、$.table.xxx(...)）不是数据变量引用。
                if k < bytes.len() && raw_line[k..].starts_with('(') {
                    continue;
                }
                if segs.len() >= 2 {
                    let path = segs.join(".");
                    let prop = segs.last().cloned().unwrap_or_default();
                    let kind = if first == "row" { "datatable_row_field" } else { "dotted_expression" };
                    push(kind, first, &path, &prop, &mut out);
                } else if first == "value" && context == "js_string_concat" {
                    push("formatter_value", first, first, "", &mut out);
                }
            } else {
                i += c.len_utf8().max(1);
            }
        }
    }
    out.sort_by(|a, b| {
        (a["kind"].as_str().unwrap_or(""), a["path"].as_str().unwrap_or(""))
            .cmp(&(b["kind"].as_str().unwrap_or(""), b["path"].as_str().unwrap_or("")))
    });
    out
}

// ── Java 轻量解析 ───────────────────────────────────────────────────────────

fn find_word(hay: &str, word: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(pos) = hay[from..].find(word) {
        let at = from + pos;
        let b = hay.as_bytes();
        let before_ok = at == 0 || !(b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_' || b[at - 1] == b'$' || b[at - 1] == b'.');
        let end = at + word.len();
        let after_ok = end >= b.len() || !(b[end].is_ascii_alphanumeric() || b[end] == b'_' || b[end] == b'$');
        if before_ok && after_ok {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// 在内容里找 "<Type> <var>;" / "private <Type> <var> ..." 形式的字段声明类型（去掉泛型）。
fn declared_type(content: &str, var: &str) -> Option<String> {
    for raw in content.lines() {
        let t = raw.trim();
        if t.starts_with("//") || t.starts_with('*') || t.starts_with("import ") || t.starts_with("package ") {
            continue;
        }
        let Some(pos) = find_word(t, var) else { continue };
        let after = t[pos + var.len()..].trim_start();
        if !(after.starts_with(';') || after.starts_with('=') || after.starts_with(',') || after.starts_with(')')) {
            continue;
        }
        let before = t[..pos].trim_end();
        if before.is_empty() || before.contains("return ") || before.contains("new ") {
            continue;
        }
        let last = before
            .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$' || c == '<' || c == '>' || c == '.'))
            .next()
            .unwrap_or("");
        let base = last.split('<').next().unwrap_or("").rsplit('.').next().unwrap_or("");
        if base.is_empty() || base.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true) {
            continue;
        }
        if !base.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$') {
            continue;
        }
        return Some(base.to_string());
    }
    None
}

fn brace_events(line: &str, in_block_comment: &mut bool) -> Vec<char> {
    let mut out = Vec::new();
    let mut it = line.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    while let Some(c) = it.next() {
        if *in_block_comment {
            if c == '*' && it.peek() == Some(&'/') {
                it.next();
                *in_block_comment = false;
            }
            continue;
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c == '/' {
            match it.peek() {
                Some('/') => break,
                Some('*') => {
                    it.next();
                    *in_block_comment = true;
                    continue;
                }
                _ => {}
            }
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            continue;
        }
        if c == '{' || c == '}' {
            out.push(c);
        }
    }
    out
}

/// 从 Java 方法定义行（1-based）起，用花括号配对求方法体范围（0-based，左闭右开）。
fn body_range(content: &str, def_line: u32) -> Option<(usize, usize)> {
    let lines: Vec<&str> = content.lines().collect();
    let start = def_line.saturating_sub(1) as usize;
    if start >= lines.len() {
        return None;
    }
    let mut depth = 0i32;
    let mut opened = false;
    let mut in_block = false;
    for (i, l) in lines.iter().enumerate().skip(start) {
        for ch in brace_events(l, &mut in_block) {
            if ch == '{' {
                depth += 1;
                opened = true;
            } else if ch == '}' {
                depth -= 1;
                if opened && depth <= 0 {
                    return Some((start, i + 1));
                }
            }
        }
    }
    if opened {
        Some((start, lines.len()))
    } else {
        None
    }
}

/// 方法声明行：先信 chain::definitions（类方法）；接口里的抽象方法以 ";" 结束时补文本查找。
fn method_decl_line(content: &str, method: &str) -> Option<u32> {
    let defs = super::chain::definitions(content, "java");
    if let Some((_, l)) = defs.iter().find(|(n, _)| n == method) {
        return Some(*l);
    }
    for (i, raw) in content.lines().enumerate() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with('*') || t.starts_with('@') || t.starts_with("return") {
            continue;
        }
        let pat = format!("{method}(");
        let Some(pos) = t.find(&pat) else { continue };
        // 原始前缀必须止于空白（不能是 myselectNoticeById( 这样的后缀命中）。
        let raw_before = &t[..pos];
        let boundary_ok = raw_before.chars().last().map(|c| c.is_whitespace()).unwrap_or(false);
        let before = raw_before.trim_end();
        if !boundary_ok || before.is_empty() || before.contains('.') || before.contains('=') || !before.contains(char::is_whitespace) {
            continue;
        }
        return Some((i + 1) as u32);
    }
    None
}

/// 找 "receiver.method(" 的第一个出现（receiver 为简单标识符）。
fn parse_receiver_call(expr: &str) -> Option<(String, String, usize)> {
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = expr[i..].chars().next().unwrap_or(' ');
        if ident_start(c) {
            let st = i;
            let mut j = i;
            while j < bytes.len() {
                let ch = expr[j..].chars().next().unwrap_or(' ');
                if ident_char(ch) {
                    j += ch.len_utf8();
                } else {
                    break;
                }
            }
            let first_end = j;
            if j < bytes.len() && expr[j..].starts_with('.') {
                let mut n = j + 1;
                if n < bytes.len() {
                    let ch = expr[n..].chars().next().unwrap_or(' ');
                    if ident_start(ch) {
                        let s2 = n;
                        while n < bytes.len() {
                            let ch2 = expr[n..].chars().next().unwrap_or(' ');
                            if ident_char(ch2) {
                                n += ch2.len_utf8();
                            } else {
                                break;
                            }
                        }
                        if expr[n..].trim_start().starts_with('(') {
                            return Some((expr[st..first_end].to_string(), expr[s2..n].to_string(), st));
                        }
                    }
                }
            }
            i = j;
            continue;
        }
        i += c.len_utf8().max(1);
    }
    None
}

/// 解析 handler 内对 Model/ModelMap 的 put / addAttribute（属性名, 值表达式）。
fn parse_model_bindings(lines: &[&str], start: usize, end: usize) -> Vec<Value> {
    let mut out = Vec::new();
    for (idx, raw) in lines.iter().enumerate().take(end).skip(start) {
        let t = raw.trim();
        if t.starts_with("//") || t.starts_with('*') || t.starts_with("return ") {
            continue;
        }
        for marker in [".put(", ".addAttribute("] {
            let mut from = 0usize;
            while let Some(pos) = t[from..].find(marker) {
                let at = from + pos;
                let before = &t[..at];
                let receiver: String = before
                    .chars()
                    .rev()
                    .take_while(|c| ident_char(*c))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                from = at + marker.len();
                let recv_low = receiver.to_ascii_lowercase();
                let plausible = if marker == ".addAttribute(" {
                    recv_low.contains("model") || recv_low == "mv"
                } else {
                    recv_low.contains("map") || recv_low.contains("model") || recv_low == "mv" || recv_low == "mav"
                };
                if !plausible {
                    continue;
                }
                let rest = &t[at + marker.len()..];
                let close = rest.rfind(')').unwrap_or(rest.len());
                let args = &rest[..close];
                let args_trim = args.trim_start();
                let q = args_trim.chars().next().unwrap_or(' ');
                if q != '"' && q != '\'' {
                    continue;
                }
                let qend = args_trim[1..].find(q).map(|x| x + 1).unwrap_or(args_trim.len());
                let attr = args_trim[1..qend].to_string();
                let after_attr = args_trim[qend + 1..].trim_start();
                if !after_attr.starts_with(',') {
                    continue;
                }
                let value_expr = after_attr[1..].trim().to_string();
                out.push(json!({
                    "attribute": attr, "line": idx + 1,
                    "binding_expr": t.chars().take(240).collect::<String>(),
                    "value_expr": value_expr, "receiver": receiver, "sink": marker.trim_start_matches('.'),
                }));
            }
        }
    }
    out
}

fn find_java_file<'a>(files: &'a [(String, String)], type_name: &str) -> Option<(&'a str, &'a str)> {
    let fname = format!("{type_name}.java");
    for (p, c) in files.iter() {
        if norm_path(p).rsplit('/').next() == Some(fname.as_str()) {
            return Some((p.as_str(), c.as_str()));
        }
    }
    None
}

fn class_name_of(content: &str) -> String {
    for raw in content.lines() {
        let t = raw.trim();
        if t.starts_with("//") || t.starts_with('*') || t.starts_with('@') {
            continue;
        }
        for kw in ["class ", "interface "] {
            if let Some(pos) = t.find(kw) {
                let rest = &t[pos + kw.len()..];
                let name: String = rest.chars().take_while(|c| ident_char(*c)).collect();
                if !name.is_empty() {
                    return name;
                }
            }
        }
    }
    String::new()
}

/// 返回实现该类/接口的 (文件, 内容, 类名)。接口则找 implements 它的类；找不到返回 None（不猜）。
fn resolve_impl<'a>(files: &'a [(String, String)], type_name: &str) -> Option<(&'a str, &'a str, String)> {
    let (p, c) = find_java_file(files, type_name)?;
    let is_interface = content_has_interface(c, type_name);
    if is_interface {
        for (p2, c2) in files.iter() {
            let np = norm_path(p2);
            if !np.ends_with(".java") || content_has_interface(c2, type_name) {
                continue;
            }
            let has_impl = c2.lines().any(|l| l.contains("implements") && find_word(l, type_name).is_some());
            if has_impl {
                let cn = class_name_of(c2);
                if !cn.is_empty() {
                    return Some((p2.as_str(), c2.as_str(), cn));
                }
            }
        }
        None
    } else {
        let cn = class_name_of(c);
        Some((p, c, if cn.is_empty() { type_name.to_string() } else { cn }))
    }
}

fn content_has_interface(content: &str, type_name: &str) -> bool {
    let pat = format!("interface {type_name}");
    content.lines().any(|l| {
        let t = l.trim();
        !t.starts_with("//") && !t.starts_with('*') && (t.starts_with(&pat) || t.contains(&format!(" {pat}")) || t.contains(&format!(" {pat}{{ ")))
    })
}

// ── MyBatis XML 轻量解析 ───────────────────────────────────────────────────

fn attr_value(tag: &str, name: &str) -> Option<String> {
    let pat = format!("{name}=\"");
    let pat2 = format!("{name}='");
    if let Some(pos) = tag.find(&pat) {
        let rest = &tag[pos + pat.len()..];
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    if let Some(pos) = tag.find(&pat2) {
        let rest = &tag[pos + pat2.len()..];
        let end = rest.find('\'')?;
        return Some(rest[..end].to_string());
    }
    None
}

#[derive(Clone)]
struct Stmt {
    kind: String,
    id: String,
    start: usize, // 0-based
    end: usize,   // exclusive
}

fn xml_tag_blocks(xml: &str, tag: &str) -> Vec<Stmt> {
    let lines: Vec<&str> = xml.lines().collect();
    let mut out = Vec::new();
    let open_pat = format!("<{tag} ");
    let close_pat = format!("</{tag}>");
    let mut i = 0usize;
    while i < lines.len() {
        let l = lines[i];
        if l.contains(&open_pat) {
            let id = attr_value(l, "id").unwrap_or_default();
            if !id.is_empty() {
                let mut j = i;
                while j < lines.len() && !lines[j].contains(&close_pat) {
                    j += 1;
                }
                let end = (j + 1).min(lines.len());
                out.push(Stmt { kind: tag.to_string(), id, start: i, end });
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn xml_blocks(xml: &str) -> Vec<Stmt> {
    let mut v = Vec::new();
    for tag in ["select", "insert", "update", "delete"] {
        v.extend(xml_tag_blocks(xml, tag));
    }
    v.sort_by_key(|s| s.start);
    v
}

/// 把 statement 内联的 <include refid="x"/> 替换成对应 <sql id="x"> 的行（保留原行号）。
fn resolved_bodies(xml: &str, stmt: &Stmt, sql: &[Stmt]) -> Vec<(usize, String)> {
    let lines: Vec<&str> = xml.lines().collect();
    let mut out = Vec::new();
    for i in stmt.start..stmt.end.min(lines.len()) {
        let l = lines[i];
        if l.contains("<include") {
            if let Some(refid) = attr_value(l, "refid") {
                if let Some(b) = sql.iter().find(|s| s.id == refid) {
                    for j in b.start..b.end.min(lines.len()) {
                        out.push((j + 1, lines[j].to_string()));
                    }
                    continue;
                }
            }
        }
        out.push((i + 1, l.to_string()));
    }
    out
}

fn table_of(body: &str, kind: &str) -> Option<String> {
    // 去掉 XML 标签（`<update id=...>`/`<if test=...>` 里的词不是 SQL），
    // 再折叠所有空白（SQL 常以 tab/换行缩进 `from`），按关键字后面的表名取词。
    let low = strip_xml_tags(body).to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ");
    let take_word = |from: usize| -> Option<String> {
        let rest = low[from..].trim_start();
        let w: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if w.is_empty() { None } else { Some(w) }
    };
    match kind {
        "select" => {
            let pos = low.find(" from ")?;
            take_word(pos + 6)
        }
        "insert" => {
            let pos = low.find("into ")?;
            take_word(pos + 5)
        }
        "update" => {
            let pos = low.find("update ")?;
            take_word(pos + 7)
        }
        "delete" => {
            let pos = low.find("from ")?;
            take_word(pos + 5)
        }
        _ => None,
    }
}

/// 读 resultMap 块：property → (column, line)。
fn result_map_columns(xml: &str, result_map_id: &str) -> Vec<(String, String, usize)> {
    let blocks = xml_tag_blocks(xml, "resultMap");
    let Some(b) = blocks.iter().find(|s| s.id == result_map_id) else { return Vec::new() };
    let lines: Vec<&str> = xml.lines().collect();
    let mut out = Vec::new();
    for i in b.start..b.end.min(lines.len()) {
        let l = lines[i];
        let t = l.trim_start();
        if t.starts_with("<result") || t.starts_with("<id") {
            if let (Some(prop), Some(col)) = (attr_value(l, "property"), attr_value(l, "column")) {
                out.push((prop, col, i + 1));
            }
        }
    }
    out
}

fn find_column_line(body_lines: &[(usize, String)], column: &str) -> Option<usize> {
    body_lines.iter().find(|(_, l)| contains_word(l, column)).map(|(n, _)| *n)
}

/// 把 XML 标签替换为空格，只留 SQL 文本（用于表名/列名/词汇匹配）。
fn strip_xml_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        if c == '<' { in_tag = true; out.push(' '); continue; }
        if c == '>' { in_tag = false; out.push(' '); continue; }
        if !in_tag { out.push(c); }
    }
    out
}

fn param_binding_line(body_lines: &[(usize, String)], property: &str) -> Option<(String, usize)> {
    for (n, l) in body_lines {
        let mut from = 0usize;
        while let Some(pos) = l[from..].find("#{") {
            let st = from + pos + 2;
            let rest = &l[st..];
            let end = rest.find('}').unwrap_or(rest.len());
            let expr = rest[..end].trim().to_string();
            let last = expr.rsplit('.').next().unwrap_or("").trim();
            if last.eq_ignore_ascii_case(property) {
                return Some((format!("#{{{expr}}}"), *n));
            }
            from = st + end;
            if from >= l.len() { break; }
        }
    }
    None
}

fn annotation_arg_above(content: &str, map_line: u64, ann: &str) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    let start = map_line.saturating_sub(12) as usize;
    let end = (map_line as usize).min(lines.len());
    let pat = format!("@{ann}(");
    for i in (start..end).rev() {
        if let Some(pos) = lines[i].find(&pat) {
            let rest = &lines[i][pos + pat.len()..];
            let r = rest.trim_start();
            let q = r.chars().next()?;
            if q != '"' && q != '\'' {
                continue;
            }
            let e = r[1..].find(q)?;
            return Some(r[1..1 + e].to_string());
        }
    }
    None
}

// ── MyBatis 注解 SQL 轻量解析（@Select/@Insert/@Update/@Delete） ─────────────

#[derive(Clone)]
struct JavaAnn {
    name: String,
    args: String,
    start_line: usize,
    end_line: usize,
}

/// mapper 接口里带 SQL 注解的方法（kind=select/insert/update/delete；id=方法名）。
#[derive(Clone)]
struct AnnStmt {
    kind: String,
    id: String,
    lines: Vec<(usize, String)>,
    annotation: JavaAnn,
    siblings: Vec<JavaAnn>,
}

/// 按行扫描 mapper 接口：收集紧邻方法声明上方的 Java 注解块（含跨行括号），
/// 方法声明取首个顶层括号前的最后一个标识符；只有带 SQL 注解的方法成为 AnnStmt。
fn mapper_annotation_statements(content: &str) -> Vec<AnnStmt> {
    let lines: Vec<&str> = content.lines().collect();
    let mut stmts: Vec<AnnStmt> = Vec::new();
    let mut pending: Vec<JavaAnn> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') { i += 1; continue; }
        if t.starts_with('@') {
            let start = i;
            let mut depth = 0i32;
            let mut seen = false;
            let mut quote: Option<char> = None;
            let mut esc = false;
            let mut j = i;
            let mut text = String::new();
            while j < lines.len() {
                let l = lines[j];
                text.push_str(l); text.push('\n');
                for c in l.chars() {
                    if let Some(q) = quote { if esc { esc = false; } else if c == '\\' { esc = true; } else if c == q { quote = None; } continue; }
                    match c { '"' | '\'' => quote = Some(c), '(' => { depth += 1; seen = true; }, ')' => depth -= 1, _ => {} }
                }
                j += 1;
                if !seen || depth <= 0 { break; }
                // 无括号的标记注解只看当前行（避免吞掉下一行）。
                if !seen { break; }
            }
            let raw_name: String = t[1..].chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect();
            let name = raw_name.rsplit('.').next().unwrap_or("").to_string();
            pending.push(JavaAnn { name, args: text, start_line: start + 1, end_line: j });
            i = j.max(i + 1);
            continue;
        }
        // 非注解代码行：若上方挂着带 SQL 注解的方法声明，则记下这条语句。
        if !pending.is_empty() {
            let has_sql = pending.iter().any(|a| matches!(a.name.as_str(), "Select" | "Insert" | "Update" | "Delete"));
            if has_sql && t.ends_with(';') || has_sql && t.contains('(') && !t.starts_with("package ") && !t.starts_with("import ") {
                if let Some(name) = java_decl_method_name(t) {
                    if let Some(a) = pending.iter().rev().find(|a| matches!(a.name.as_str(), "Select" | "Insert" | "Update" | "Delete")) {
                        let kind = a.name.to_ascii_lowercase();
                        let ann_lines: Vec<(usize, String)> = (a.start_line..=a.end_line.min(lines.len())).map(|ln| (ln, lines[ln - 1].to_string())).collect();
                        stmts.push(AnnStmt { kind, id: name, lines: ann_lines, annotation: a.clone(), siblings: pending.clone() });
                    }
                }
            }
            pending.clear();
        }
        i += 1;
    }
    stmts
}

/// 接口方法声明行的方法名：首个 `(` 前最后一个标识符；排除 interface/class/package 等声明。
fn java_decl_method_name(t: &str) -> Option<String> {
    let t = t.trim();
    if t.starts_with("package ") || t.starts_with("import ") || t.starts_with("interface ") || t.starts_with("class ") { return None; }
    let open = t.find('(')?;
    let before = t[..open].trim_end();
    if before.is_empty() || before.contains('=') || before.contains('.') && !before.contains(' ') { return None; }
    let name: String = before.chars().rev().take_while(|c| ident_char(*c)).collect::<Vec<_>>().into_iter().rev().collect();
    if name.is_empty() || !name.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_' || c == '$').unwrap_or(false) { return None; }
    let kw = ["if", "for", "while", "switch", "catch", "return", "new", "throw", "else", "try", "do", "case", "interface", "class", "enum"];
    if kw.contains(&name.as_str()) { return None; }
    Some(name)
}

/// 取出 Java 字符串字面量内容（仅双引号；支持转义；按出现顺序）。
fn java_string_literals(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '"' {
            if i + 2 < chars.len() && chars[i + 1] == '"' && chars[i + 2] == '"' { break; } // text block 不解析
            let mut cur = String::new();
            i += 1;
            while i < chars.len() {
                let c = chars[i];
                if c == '\\' && i + 1 < chars.len() {
                    let n = chars[i + 1];
                    match n { 'n' => cur.push('\n'), 't' => cur.push('\t'), 'r' => cur.push('\r'), other => { cur.push('\\'); cur.push(other); } }
                    i += 2;
                    continue;
                }
                if c == '"' { i += 1; break; }
                cur.push(c);
                i += 1;
            }
            out.push(cur);
            continue;
        }
        i += 1;
    }
    out
}

/// 把注解参数文本（可能跨行）中的字符串字面量按行展开为 (物理行号, 文本)。
fn annotation_sql_lines(a: &JavaAnn) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (off, l) in a.args.lines().enumerate() {
        let lits = java_string_literals(l);
        if !lits.is_empty() {
            out.push((a.start_line + off, lits.join(" ")));
        } else if l.contains('#') || l.contains('$') {
            // 同一注解的字符串被换行拆开时仍保留行号（内容已在相邻行收集）。
        }
    }
    out
}

/// 注解参数里的 `name = "value"`（等号两侧可有空白/换行；只读第一个匹配）。
fn ann_attr(inner: &str, name: &str) -> Option<String> {
    let bytes = inner.as_bytes();
    let mut from = 0usize;
    while let Some(pos) = inner[from..].find(name) {
        let at = from + pos;
        from = at + name.len();
        let prev_ok = at == 0 || !ident_char(inner[..at].chars().next_back().unwrap_or(' '));
        if !prev_ok { continue; }
        let rest = inner[at + name.len()..].trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else { continue; };
        let r = after_eq.trim_start();
        let Some(q) = r.chars().next() else { continue; };
        if q != '"' && q != '\'' { continue; }
        let mut out = String::new();
        let mut j = 1usize;
        while j < r.len() {
            let ch = r[j..].chars().next().unwrap_or(' ');
            if ch == '\\' { j += 1; if j < r.len() { let n2 = r[j..].chars().next().unwrap_or(' '); out.push(n2); j += n2.len_utf8(); } continue; }
            if ch == q { return Some(out); }
            out.push(ch);
            j += ch.len_utf8();
        }
        return None;
    }
    None
}
/// @Results/@Result 的 property→(column, line) 映射（只解析 @Result(property=..,column=..)）。
fn annotation_result_columns(siblings: &[JavaAnn]) -> Vec<(String, String, usize)> {
    let mut out = Vec::new();
    for a in siblings.iter().filter(|a| a.name == "Results") {
        let mut from = 0usize;
        while let Some(pos) = a.args[from..].find("@Result(") {
            let at = from + pos;
            let rest = &a.args[at + "@Result(".len()..];
            let mut depth = 1i32; let mut quote: Option<char> = None; let mut esc = false; let mut end = rest.len();
            for (i, c) in rest.char_indices() {
                if let Some(q) = quote { if esc { esc = false; } else if c == '\\' { esc = true; } else if c == q { quote = None; } continue; }
                match c { '"' | '\'' => quote = Some(c), '(' => depth += 1, ')' => { depth -= 1; if depth == 0 { end = i; break; } }, _ => {} }
            }
            let inner = &rest[..end];
            let prop = ann_attr(inner, "property");
            let col = ann_attr(inner, "column");
            if let (Some(p), Some(c)) = (prop, col) {
                let line = a.start_line + a.args[..at].matches('\n').count();
                out.push((p, c, line));
            }
            from = at + "@Result(".len() + end + 1;
            if from >= a.args.len() { break; }
        }
    }
    out
}

/// 从方法声明后的前几个物理行里取第一个形参的（规范化）类型名；用于 domain 类型定位。
fn first_param_type(content: &str, method: &str) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    let dl = method_decl_line(content, method)? as usize;
    let joined: String = lines.iter().skip(dl.saturating_sub(1)).take(8).copied().collect::<Vec<_>>().join(" ");
    let open = joined.find('(')?;
    let rest = &joined[open + 1..];
    let mut depth = 1i32; let mut quote: Option<char> = None; let mut end = rest.len();
    for (i, c) in rest.char_indices() {
        if let Some(q) = quote { if c == q { quote = None; } continue; }
        match c { '"' | '\'' => quote = Some(c), '(' => depth += 1, ')' => { depth -= 1; if depth == 0 { end = i; break; } }, _ => {} }
    }
    let args = &rest[..end];
    let first = super::chain_scan::split_top_args(args).into_iter().next()?.trim().to_string();
    let mut t = first.as_str();
    loop {
        t = t.trim_start();
        if let Some(r) = t.strip_prefix('@') {
            let mut e = 0usize; let mut d = 0i32; let mut q: Option<char> = None;
            for (i, c) in r.char_indices() {
                if let Some(qq) = q { if c == qq { q = None; } continue; }
                match c { '"' | '\'' => q = Some(c), '(' => d += 1, ')' => { d -= 1; if d == 0 { e = i + 1; break; } }, c if d == 0 && c.is_whitespace() => { e = i; break; }, _ => {} }
            }
            if e == 0 { e = r.len(); }
            t = &r[e..];
            continue;
        }
        break;
    }
    let toks: Vec<&str> = t.split_whitespace().collect();
    if toks.len() < 2 { return None; }
    let ty = normalize_java_type_name(&toks[..toks.len() - 1].join(" "));
    if ty.is_empty() { None } else { Some(ty) }
}

fn normalize_java_type_name(raw: &str) -> String {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let mut base = String::new(); let mut depth = 0i32;
    for c in compact.chars() { match c { '<' => depth += 1, '>' => { if depth > 0 { depth -= 1; } }, _ if depth == 0 => base.push(c), _ => {} } }
    base.rsplit('.').next().unwrap_or(&base).to_string()
}

// ── DataTable 行变量（row.* / formatter value）→ 列表端点轻量解析 ───────────

#[derive(Clone)]
struct RowListEndpoint {
    prefix_path: String,
    prefix_line: usize,
    suffix: String,
    url_line: usize,
    route: String,
}

/// 取文本中第一段单/双引号字符串字面量（不处理转义，够用于模板/注解字面量）。
fn first_quoted(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = s[i..].chars().next().unwrap_or(' ');
        if c == '"' || c == '\'' {
            let q = c;
            let start = i + q.len_utf8();
            let mut out = String::new();
            let mut j = start;
            while j < bytes.len() {
                let ch = s[j..].chars().next().unwrap_or(' ');
                if ch == '\\' && j + 1 < bytes.len() { out.push(ch); j += 1; let n2 = s[j..].chars().next().unwrap_or(' '); out.push(n2); j += n2.len_utf8(); continue; }
                if ch == q { return Some((out, start)); }
                out.push(ch);
                j += ch.len_utf8();
            }
            return None;
        }
        i += c.len_utf8().max(1);
    }
    None
}

/// 只在模板里找「var prefix = ctx + "/x"」+「url: prefix + "/y"」的字面量形态（启发式）；
/// 变量拼接、第三方 URL、裸 url 变量均不解析（返回 None 或跳过）。
fn template_row_list_endpoint(tpl: &str) -> Option<RowListEndpoint> {
    let lines: Vec<&str> = tpl.lines().collect();
    let mut prefix_path = String::new();
    let mut prefix_line = 0usize;
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.starts_with("var prefix") || t.starts_with("let prefix") || t.starts_with("const prefix") {
            if let Some(pos) = t.find("ctx") {
                let after_ctx = t[pos + 3..].trim_start();
                if let Some(r) = after_ctx.strip_prefix('+') {
                    if let Some((q, _)) = first_quoted(r) {
                        let q = q.trim().trim_matches('/').to_string();
                        if !q.is_empty() { prefix_path = q; prefix_line = i + 1; break; }
                    }
                }
            }
        }
    }
    if prefix_path.is_empty() { return None; }
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        let rest = if let Some(r) = t.strip_prefix("url:") { r }
            else if let Some(r) = t.strip_prefix("url :") { r }
            else if let Some(r) = t.strip_prefix("url =") { r } else { continue };
        let rest = rest.trim();
        let pos = match rest.find("prefix") { Some(p) => p, None => continue };
        let after = rest[pos + "prefix".len()..].trim_start();
        let suffix = if let Some(r) = after.strip_prefix('+') {
            match first_quoted(r) { Some((q, _)) => q, None => continue }
        } else if after.is_empty() || after.starts_with(',') || after.starts_with(';') || after.starts_with(')') {
            String::new()
        } else { continue };
        let suffix = if suffix.trim_matches('/').is_empty() { String::new() } else { format!("/{}", suffix.trim().trim_matches('/')) };
        let route = format!("/{}{}", prefix_path.trim_matches('/'), suffix);
        return Some(RowListEndpoint { prefix_path: prefix_path.clone(), prefix_line, suffix, url_line: i + 1, route });
    }
    None
}

/// 模板中 `field: 'xxx'` 赋值（用于 formatter 的 value 列归属）。
fn field_assignment(t: &str) -> Option<String> {
    let mut from = 0usize;
    while let Some(pos) = t[from..].find("field") {
        let at = from + pos;
        from = at + 5;
        let prev_ok = at == 0 || !ident_char(t[..at].chars().next_back().unwrap_or(' '));
        let after = &t[at + 5..];
        let next_ok = after.chars().next().map(|c| !ident_char(c)).unwrap_or(true);
        if !prev_ok || !next_ok { continue; }
        let trimmed = after.trim_start();
        let r = if let Some(r) = trimmed.strip_prefix(':') { r } else if let Some(r) = trimmed.strip_prefix('=') { r } else { continue };
        if let Some((q, _)) = first_quoted(r) {
            if !q.is_empty() && q.chars().all(|c| c.is_alphanumeric() || c == '_') { return Some(q); }
        }
    }
    None
}

/// formatter 的 `value` 属于哪个 DataTable 列：从变量行向上找最近的 field 赋值；
/// 若先遇到上一条列对象的结束 `},`/`}` 则说明当前列没有 field（如操作列）→ 不归属、不猜。
fn formatter_column_field(tpl: &str, line: u64) -> Option<(String, usize)> {
    let lines: Vec<&str> = tpl.lines().collect();
    let mut i = (line as usize).saturating_sub(1).min(lines.len());
    let lower = i.saturating_sub(80);
    while i > lower {
        i -= 1;
        let t = lines.get(i)?.trim();
        if t.is_empty() { continue; }
        if let Some(f) = field_assignment(t) { return Some((f, i + 1)); }
        // 同一列对象的 formatter 定义行（如 formatter: function(value, row, index) {）不是对象结束，继续向上找 field。
        if t.contains("formatter") && t.contains("function") { continue; }
        if t == "}," || t == "}" || t == "};" || t.starts_with("},") || t.starts_with("}]") || t == "]" { return None; }
    }
    None
}

/// 写侧列匹配：update 只看 WHERE 之前（set 赋值段），insert 只看 VALUES 之前的列清单；
/// 仅出现在 where 条件/predicate 里的列（如主键 id）不算被写入。
fn write_column_line(kind: &str, body: &[(usize, String)], column: &str) -> Option<usize> {
    // 逐行在写段内按词边界匹配列名；update 只看到 WHERE 之前的 SET 片段（同一行也按关键字截断），
    // insert 只看到 VALUES 之前的列清单（同一行也一样）；WHERE/VALUES 之后（值绑定、ON DUPLICATE KEY）不算。
    for (n, l) in body {
        let low = l.to_ascii_lowercase();
        match kind {
            "update" => {
                let cut = find_word(&low, "where").unwrap_or(l.len());
                if find_word(&l[..cut], column).is_some() { return Some(*n); }
                if cut < l.len() { return None; }
            }
            "insert" => {
                if let Some(pos) = find_word(&low, "values") {
                    let pre = &l[..pos];
                    return if find_word(pre, column).is_some() { Some(*n) } else { None };
                }
                if find_word(l, column).is_some() { return Some(*n); }
            }
            _ => { if find_word(l, column).is_some() { return Some(*n); } }
        }
    }
    None
}

/// 在已小写的 SQL 文本里找一个整词（ASCII 标识符边界）的字节位置。
fn find_word_ci(lower: &str, word: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(pos) = lower[from..].find(word) {
        let at = from + pos;
        let before_ok = at == 0 || !ident_char(lower[..at].chars().next_back().unwrap_or(' '));
        let after = at + word.len();
        let after_ok = after >= lower.len() || !ident_char(lower[after..].chars().next().unwrap_or(' '));
        if before_ok && after_ok { return Some(at); }
        from = at + word.len();
    }
    None
}


struct RowListSource {
    info: Value,
    recv_type: Option<String>,
    service_method: Option<String>,
}

// ── 项目级索引与链视图 ────────────────────────────────────────────────────

#[derive(Clone)]
struct HandlerRange {
    file: String,
    handler: String,
    def_line: u32,
    start: usize, // 0-based body range
    end: usize,
    route: Value,
}

pub(crate) struct TemplateDataflowModel {
    handlers: Vec<HandlerRange>,
    xss_enabled: bool,
    xss_excludes: String,
    xss_excludes_file: String,
    xss_excludes_line: u64,
}

impl TemplateDataflowModel {
    /// 构建一次性索引：路由表 + handler 体范围 + xss 配置事实。
    pub(crate) fn build(project: &std::path::Path, files: &[(String, String)]) -> Self {
        let id = super::index::build_id(files);
        let table = super::routes::compute_routes(project, files, &id, false, &super::routes::RouteFilter::default(), false);
        let routes = table.data["routes"].as_array().cloned().unwrap_or_default();
        let content_of = |file: &str| -> &str {
            files.iter().find(|(p, _)| p == file).map(|(_, c)| c.as_str()).unwrap_or("")
        };
        let mut handlers = Vec::new();
        let mut cache: BTreeMap<String, Vec<(String, u32)>> = BTreeMap::new();
        for r in routes.iter() {
            if r["scope"].as_str() != Some("method") {
                continue;
            }
            let file = r["file"].as_str().unwrap_or("").to_string();
            if !file.ends_with(".java") {
                continue;
            }
            let content = content_of(&file);
            if content.is_empty() {
                continue;
            }
            let map_line = r["line"].as_u64().unwrap_or(0) as u32;
            let defs = cache.entry(file.clone()).or_insert_with(|| super::chain::definitions(content, "java"));
            let declared = r.get("handler_line").and_then(|v| v.as_u64()).map(|v| v as u32);
            let next_def = defs.iter().filter(|(_, l)| *l >= map_line.max(1)).min_by_key(|(_, l)| *l).cloned();
            let (hname, hline) = match next_def {
                Some((n, l)) => (r.get("handler").and_then(|v| v.as_str()).map(|s| s.to_string()).unwrap_or(n), declared.unwrap_or(l)),
                None => continue,
            };
            let Some((start, end)) = body_range(content, hline) else { continue };
            handlers.push(HandlerRange { file: file.clone(), handler: hname, def_line: hline, start, end, route: r.clone() });
        }
        let cfg = super::config_facts::project_config_facts(project);
        let summary = &cfg["summary"];
        let xss_enabled = summary["xss_enabled"].as_str() == Some("true");
        let xss_excludes = summary["xss_excludes"]["value"].as_str().unwrap_or("").to_string();
        let xss_excludes_file = summary["xss_excludes"]["file"].as_str().unwrap_or("").to_string();
        let xss_excludes_line = summary["xss_excludes"]["line"].as_u64().unwrap_or(0);
        TemplateDataflowModel { handlers, xss_enabled, xss_excludes, xss_excludes_file, xss_excludes_line }
    }

    fn handler_for_link<'a>(&'a self, file: &str, handler_line: u64) -> Option<&'a HandlerRange> {
        self.handlers.iter().find(|h| h.file == file && h.def_line as u64 == handler_line)
    }

    fn resolve_row_variable(&self, files: &[(String, String)], tpl_file: &str, tpl_line: u64, tpl_raw: &str, var: &Value, handler_route: &str) -> Value {
        let prop = var["property"].as_str().unwrap_or("");
        let field = if var["kind"] == "datatable_row_field" {
            if var["root"] != "row" { return json!({"resolution": "datatable_row_field_not_modelled", "reason": "non_row_formatter_variable"}); }
            prop.to_string()
        } else if var["kind"] == "formatter_value" {
            // 需要整份模板：从变量行向上找到同一列对象的 field（只有变量所在单行无法回溯）。
            let tpl = files.iter().find(|(p, _)| norm_path(p) == norm_path(tpl_file)).map(|(_, c)| c.as_str()).unwrap_or(tpl_raw);
            match formatter_column_field(tpl, tpl_line) {
                Some((f, fl)) => { let mut v = self.resolve_row_field(files, tpl_file, &f, handler_route); v["formatter_value_column"] = json!(f); v["formatter_value_field_line"] = json!(fl); return v; }
                None => return json!({"resolution": "datatable_row_field_not_modelled", "reason": "formatter_value_column_not_linked"}),
            }
        } else {
            return json!({"resolution": "datatable_row_field_not_modelled", "reason": "not_a_row_variable"});
        };
        self.resolve_row_field(files, tpl_file, &field, handler_route)
    }

    fn resolve_row_field(&self, files: &[(String, String)], tpl_file: &str, field: &str, handler_route: &str) -> Value {
        let tpl = files.iter().find(|(p, _)| norm_path(p) == norm_path(tpl_file)).map(|(_, c)| c.as_str()).unwrap_or("");
        let Some(ep) = template_row_list_endpoint(tpl) else {
            return json!({"resolution": "datatable_row_field_not_modelled", "reason": "template_list_endpoint_not_located", "field": field});
        };
        let src = match self.row_list_source(files, &ep, handler_route) {
            Some(s) => s,
            None => return json!({"resolution": "datatable_row_field_not_modelled", "reason": "list_endpoint_or_service_not_located", "field": field, "template_list_endpoint": {"route": ep.route, "prefix_var_line": ep.prefix_line, "url_line": ep.url_line}}),
        };
        let Some((svc_file, svc_content, svc_line, mapper_var, mapper_method, mapper_call_line)) = self.row_service_mapper_call(files, &src) else {
            let mut info = src.info.clone();
            info["resolution"] = json!("datatable_row_field_not_modelled");
            info["reason"] = json!("service_impl_or_mapper_call_not_located");
            info["field"] = json!(field);
            return info;
        };
        let Some(mapper_type) = declared_type(&svc_content, &mapper_var) else {
            let mut info = src.info.clone(); info["resolution"] = json!("datatable_row_field_not_modelled"); info["reason"] = json!("mapper_type_not_declared"); info["field"] = json!(field); return info;
        };
        let Some((mapper_interface_file, mapper_interface_content)) = find_java_file(files, &mapper_type) else {
            let mut info = src.info.clone(); info["resolution"] = json!("datatable_row_field_not_modelled"); info["reason"] = json!("mapper_interface_not_found"); info["field"] = json!(field); return info;
        };
        let namespace = {
            let pkg = mapper_interface_content.lines().find_map(|l| l.trim().strip_prefix("package ").map(|r| r.trim_end_matches(';').trim().to_string())).unwrap_or_default();
            if pkg.is_empty() { mapper_type.clone() } else { format!("{pkg}.{mapper_type}") }
        };
        let xml_entry = files.iter().find(|(p, c)| norm_path(p).ends_with(".xml") && c.contains("<mapper") && c.contains(&format!("namespace=\"{namespace}\"")));
        let mut info = src.info.clone();
        info["field"] = json!(field);
        info["mapper_type"] = json!(mapper_type);
        info["mapper_interface_file"] = json!(mapper_interface_file);
        info["mapper_method"] = json!(mapper_method);
        info["mapper_namespace"] = json!(namespace);
        info["mapper_call_line"] = json!(mapper_call_line);
        info["service_file"] = json!(svc_file);
        info["service_def_line"] = json!(svc_line);
        let (xml_file, xml, use_ann) = match xml_entry {
            Some((p, c)) => (Some(p.clone()), c.as_str(), false),
            None => (None, "", true),
        };
        let ann_stmts = mapper_annotation_statements(mapper_interface_content);
        let mut read_info: Option<Value> = None;
        let mut write_statements: Vec<Value> = Vec::new();
        let mut write_routes: Vec<Value> = Vec::new();
        let mut write_note = "";
        let mut read_table_col: Option<(String, String)> = None;
        if !use_ann {
            let x = xml;
            let stmts = xml_blocks(x);
            let sqls = xml_tag_blocks(x, "sql");
            if let Some(read_stmt) = stmts.iter().find(|s| s.kind == "select" && s.id == mapper_method) {
                let body = resolved_bodies(x, read_stmt, &sqls);
                let joined: String = body.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
                let Some(t) = table_of(&joined, "select") else {
                    info["resolution"] = json!("datatable_row_field_not_modelled"); info["reason"] = json!("table_not_found_in_select_sql"); return info;
                };
                let mut col = String::new(); let mut basis = String::new(); let mut mline: Value = Value::Null;
                if let Some(rm_id) = attr_value(&x.lines().nth(read_stmt.start).unwrap_or(""), "resultMap") {
                    let maps = result_map_columns(x, &rm_id);
                    if let Some((_, c, ln)) = maps.iter().find(|(p, _, _)| p == field) { col = c.clone(); basis = format!("resultMap {rm_id} property={field} → column={c}"); mline = json!(ln); }
                }
                if col.is_empty() {
                    let guess = snake_case(field);
                    if contains_word(&joined, &guess) { col = guess; basis = "camelCase→snake_case 列名匹配（SQL 文本中真实出现）".to_string(); }
                }
                if col.is_empty() { info["resolution"] = json!("datatable_row_field_not_modelled"); info["reason"] = json!("field_not_mapped_to_column_by_resultmap_or_snake_case"); info["table"] = json!(t); info["statement_id"] = json!(read_stmt.id); return info; }
                let Some(col_line) = find_column_line(&body, &col) else { info["resolution"] = json!("datatable_row_field_not_modelled"); info["reason"] = json!("mapped_column_not_in_select_sql"); return info; };
                read_info = Some(json!({
                    "resolved": true, "statement_kind": "xml", "statement_id": read_stmt.id, "statement_line": read_stmt.start + 1,
                    "xml_file": xml_file, "table": t, "column": col, "column_line": col_line,
                    "property": field, "result_mapping": basis, "result_mapping_line": mline,
                    "param_binding": param_binding_line(&body, field).map(|(e, l)| json!({"expr": e, "line": l})).unwrap_or(Value::Null),
                }));
                // 写侧（XML）：同表同列的 insert/update；update 只看 where 之前，insert 只看 values 之前。
                for st in stmts.iter() {
                    if !(st.kind == "insert" || st.kind == "update") { continue; }
                    let wb = resolved_bodies(x, st, &sqls);
                    let wj: String = wb.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
                    let Some(wt) = table_of(&wj, &st.kind) else { continue };
                    if wt != t { continue; }
                    let Some(wcol_line) = write_column_line(&st.kind, &wb, &col) else { continue };
                    let wparam = param_binding_line(&wb, field);
                    let (routes, svc_hits) = self.write_route_hits_for_svc_names(files, &svc_content, &[st.id.clone()]);
                    write_routes.extend(routes.clone());
                    write_statements.push(json!({
                        "statement_id": st.id, "kind": st.kind, "statement_kind": "xml", "xml_file": xml_file, "statement_line": st.start + 1,
                        "column_line": wcol_line, "table": t, "column": col,
                        "sql_line": wb.iter().find(|(n, _)| *n == wcol_line).map(|(_, l)| l.trim().chars().take(200).collect::<String>()).unwrap_or_default(),
                        "param_binding": wparam.as_ref().map(|(e, l)| json!({"expr": e, "line": l})).unwrap_or(Value::Null),
                        "column_param_bound": wparam.is_some(), "mapper_method_line": method_decl_line(mapper_interface_content, &st.id),
                        "service_methods": svc_hits, "write_routes": routes,
                    }));
                }
                write_note = "XML 路径：同表同列 insert/update（update 仅 where 之前、insert 仅 values 之前的列）→ mapper 方法 → service 实现 → controller handler 调用点；名字级匹配。";
                read_table_col = Some((t, col.clone()));
            }
        }
        if read_table_col.is_none() {
            let read_ann = ann_stmts.iter().find(|a| a.kind == "select" && a.id == mapper_method);
            let Some(ra) = read_ann else {
                info["resolution"] = json!("datatable_row_field_not_modelled");
                info["reason"] = if use_ann { json!("mapper_xml_not_found_and_annotation_sql_not_matched") } else { json!("mapper_statement_not_found") };
                return info;
            };
            let body = annotation_sql_lines(&ra.annotation);
            let joined: String = body.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
            let Some(t) = table_of(&joined, "select") else { info["resolution"] = json!("datatable_row_field_not_modelled"); info["reason"] = json!("table_not_found_in_annotation_select"); return info; };
            let mut col = String::new(); let mut basis = String::new(); let mut mline: Value = Value::Null;
            let maps = annotation_result_columns(&ra.siblings);
            if let Some((_, c, ln)) = maps.iter().find(|(p, _, _)| p == field) { col = c.clone(); basis = format!("@Results @Result property={field} → column={c}"); mline = json!(ln); }
            if col.is_empty() { let guess = snake_case(field); if contains_word(&joined, &guess) { col = guess; basis = "camelCase→snake_case 列名匹配（注解 SQL 文本中真实出现）".to_string(); } }
            if col.is_empty() { info["resolution"] = json!("datatable_row_field_not_modelled"); info["reason"] = json!("field_not_mapped_to_column_by_results_or_snake_case"); info["table"] = json!(t); info["statement_id"] = json!(ra.id); return info; }
            let Some(col_line) = find_column_line(&body, &col) else { info["resolution"] = json!("datatable_row_field_not_modelled"); info["reason"] = json!("mapped_column_not_in_annotation_select_sql"); return info; };
            info["statement_kind"] = json!("annotation_sql");
            info["annotation_name"] = json!(format!("@{}", ra.annotation.name));
            info["annotation_line"] = json!(ra.annotation.start_line);
            read_info = Some(json!({
                "resolved": true, "statement_kind": "annotation_sql", "statement_id": ra.id, "statement_line": ra.annotation.start_line,
                "annotation_name": format!("@{}", ra.annotation.name), "annotation_line": ra.annotation.start_line,
                "xml_file": Value::Null, "table": t, "column": col, "column_line": col_line,
                "property": field, "result_mapping": basis, "result_mapping_line": mline,
                "param_binding": param_binding_line(&body, field).map(|(e, l)| json!({"expr": e, "line": l})).unwrap_or(Value::Null),
            }));
            for st in ann_stmts.iter() {
                if !(st.kind == "insert" || st.kind == "update") { continue; }
                let wb = annotation_sql_lines(&st.annotation);
                let wj: String = wb.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
                let Some(wt) = table_of(&wj, &st.kind) else { continue };
                if wt != t { continue; }
                let Some(wcol_line) = write_column_line(&st.kind, &wb, &col) else { continue };
                let wparam = param_binding_line(&wb, field);
                let (routes, svc_hits) = self.write_route_hits_for_svc_names(files, &svc_content, &[st.id.clone()]);
                write_routes.extend(routes.clone());
                write_statements.push(json!({
                    "statement_id": st.id, "kind": st.kind, "statement_kind": "annotation_sql", "annotation_name": format!("@{}", st.annotation.name),
                    "annotation_line": st.annotation.start_line, "statement_line": st.annotation.start_line,
                    "statement_kind": "annotation_sql",
                    "xml_file": Value::Null, "column_line": wcol_line, "table": t, "column": col,
                    "sql_line": wb.iter().find(|(n, _)| *n == wcol_line).map(|(_, l)| l.trim().chars().take(200).collect::<String>()).unwrap_or_default(),
                    "param_binding": wparam.as_ref().map(|(e, l)| json!({"expr": e, "line": l})).unwrap_or(Value::Null),
                    "column_param_bound": wparam.is_some(), "mapper_method_line": st.annotation.start_line,
                    "service_methods": svc_hits, "write_routes": routes,
                }));
            }
            write_note = "注解 SQL 路径：@Select/@Insert/@Update（update 仅 where 之前、insert 仅 values 之前）→ mapper 方法 → service 实现 → controller handler 调用点；名字级匹配。";
            read_table_col = Some((t, col.clone()));
        }
        let (table, column) = read_table_col.unwrap();
        let mut uniq: Vec<Value> = Vec::new();
        for r in write_routes.into_iter() {
            let key = (r["file"].clone(), r["handler_line"].clone(), r["call_line"].clone());
            if !uniq.iter().any(|u| (u["file"].clone(), u["handler_line"].clone(), u["call_line"].clone()) == key) { uniq.push(r); }
        }
        uniq.sort_by(|a, b| (a["route"].as_str().unwrap_or(""), a["call_line"].as_u64().unwrap_or(0)).cmp(&(b["route"].as_str().unwrap_or(""), b["call_line"].as_u64().unwrap_or(0))));
        let write_routes_for_table = uniq.clone();
        info["resolution"] = json!("datatable_row_field_to_mybatis_column");
        info["table"] = json!(table);
        info["column"] = json!(column);
        info["read"] = read_info.unwrap_or(Value::Null);
        info["write"] = json!({"resolved": !write_statements.is_empty(), "table": table, "column": column, "property": field, "write_statements": write_statements, "write_routes": uniq, "note": write_note});
        info["gaps"] = json!(["row_value_assignment_and_rendering_not_proven", "name_level_list_endpoint_and_mapper_binding"]);
        let _ = write_routes_for_table;
        info
    }

    fn row_list_source(&self, files: &[(String, String)], ep: &RowListEndpoint, handler_route: &str) -> Option<RowListSource> {
        if !(ep.suffix == "/list" || ep.suffix.ends_with("/list")) { return None; }
        let want = format!("/{}{}", ep.prefix_path.trim_matches('/'), ep.suffix);
        let h = self.handlers.iter().filter(|h| {
            let route = h.route["route"].as_str().unwrap_or("");
            let hp = h.route["http_method"].as_str().unwrap_or("");
            (route == want || route == ep.route) && (hp.eq_ignore_ascii_case("post") || hp.eq_ignore_ascii_case("get"))
        }).min_by_key(|h| if h.route["route"].as_str().unwrap_or("") == want { 0 } else { 1 });
        let h = h?;
        let hc = files.iter().find(|(p, _)| norm_path(p) == norm_path(&h.file)).map(|(_, c)| c.as_str()).unwrap_or("");
        let hlines: Vec<&str> = hc.lines().collect();
        let body_lines: Vec<&str> = hlines.iter().skip(h.start).take(h.end.saturating_sub(h.start)).copied().collect();
        let sig_txt: String = body_lines.iter().take(12).copied().collect::<Vec<_>>().join(" ");
        let mut param_types: Vec<String> = Vec::new();
        if let Some(open) = sig_txt.find('(') {
            let rest = &sig_txt[open + 1..];
            let mut depth = 1i32; let mut quote: Option<char> = None; let mut end = rest.len();
            for (i, c) in rest.char_indices() {
                if let Some(q) = quote { if c == q { quote = None; } continue; }
                match c { '"' | '\'' => quote = Some(c), '(' => depth += 1, ')' => { depth -= 1; if depth == 0 { end = i; break; } }, _ => {} }
            }
            for raw in super::chain_scan::split_top_args(&rest[..end]) {
                let mut t = raw.trim();
                loop {
                    t = t.trim_start();
                    if let Some(r) = t.strip_prefix('@') {
                        let mut e = 0usize; let mut d = 0i32; let mut q: Option<char> = None;
                        for (i, c) in r.char_indices() {
                            if let Some(qq) = q { if c == qq { q = None; } continue; }
                            match c { '"' | '\'' => q = Some(c), '(' => d += 1, ')' => { d -= 1; if d == 0 { e = i + 1; break; } }, c if d == 0 && c.is_whitespace() => { e = i; break; }, _ => {} }
                        }
                        if e == 0 { e = r.len(); }
                        t = &r[e..];
                        continue;
                    }
                    break;
                }
                let toks: Vec<&str> = t.split_whitespace().collect();
                if toks.len() < 2 { continue; }
                let ty = normalize_java_type_name(&toks[..toks.len() - 1].join(" "));
                if !ty.is_empty() && find_java_file(files, &ty).is_some() { param_types.push(ty); }
            }
        }
        let domain = param_types.into_iter().next();
        let mut recv_type: Option<String> = None;
        let mut service_method: Option<String> = None;
        for raw in body_lines.iter() {
            let t = raw.trim();
            if t.starts_with("//") || t.starts_with('*') || t.starts_with("return ") { continue; }
            let mut best: Option<(String, String)> = None;
            let mut from = 0usize;
            while let Some(pos) = t[from..].find('.') {
                let at = from + pos; from = at + 1;
                let recv: String = t[..at].chars().rev().take_while(|c| ident_char(*c)).collect::<Vec<_>>().into_iter().rev().collect();
                let rest = &t[at + 1..];
                let m: String = rest.chars().take_while(|c| ident_char(*c)).collect();
                if recv.is_empty() || m.is_empty() { continue; }
                if rest[m.len()..].trim_start().starts_with('(') { best = Some((recv, m)); }
            }
            if let Some((recv, m)) = best {
                if let Some(rt) = declared_type(hc, &recv) {
                    if find_java_file(files, &rt).is_some() { recv_type = Some(rt); service_method = Some(m); break; }
                }
            }
        }
        let (recv_type, service_method) = match (recv_type, service_method) { (Some(a), Some(b)) => (a, b), _ => return None };
        let info = json!({
            "template_list_endpoint": {"route": h.route["route"], "http_method": h.route["http_method"], "handler": h.handler, "handler_line": h.def_line, "file": h.file, "prefix_var_line": ep.prefix_line, "url_line": ep.url_line, "basis": "template_prefix_and_url_literals"},
            "list_handler_domain_type": domain, "list_service_type": recv_type, "list_service_method": service_method,
            "list_handler_mapping_line": h.route["line"].clone(), "list_handler_annotation_state": h.route["annotation_state"].clone(),
            "list_handler_method_permission_annotation": matches!(h.route["annotation_state"].as_str().unwrap_or(""), "covered" | "aspect"),
            "list_handler_permission_value": annotation_arg_above(hc, h.route["line"].as_u64().unwrap_or(0), "RequiresPermissions").or_else(|| annotation_arg_above(hc, h.route["line"].as_u64().unwrap_or(0), "PreAuthorize")),
            "list_handler_xss_route_excluded": self.xss_enabled && super::triage::xss_excludes_match(&self.xss_excludes, h.route["route"].as_str().unwrap_or(""), true),
            "list_handler_route_matches_chain_entry": h.route["route"].as_str().unwrap_or("") == handler_route,
            "chain_entry_route": handler_route,
        });
        Some(RowListSource { info, recv_type: Some(recv_type), service_method: Some(service_method) })
    }

    fn row_service_mapper_call(&self, files: &[(String, String)], src: &RowListSource) -> Option<(String, String, u32, String, String, usize)> {
        let recv_type = src.recv_type.as_deref()?;
        let method = src.service_method.as_deref()?;
        let (impl_file, impl_content, _impl_class) = resolve_impl(files, recv_type)?;
        let svc_line = method_decl_line(impl_content, method)?;
        let (bs, be) = body_range(impl_content, svc_line)?;
        let impl_lines: Vec<&str> = impl_content.lines().collect();
        let mut mapper_call: Option<(String, String, usize)> = None;
        for (idx, raw) in impl_lines.iter().enumerate().take(be).skip(bs) {
            let t = raw.trim();
            if t.starts_with("//") || t.starts_with('*') { continue; }
            if let Some((mr, mm, _)) = parse_receiver_call(t) {
                if mr != "this" && mr != "super" { mapper_call = Some((mr, mm, idx + 1)); break; }
            }
        }
        let (mapper_var, mapper_method, mapper_call_line) = mapper_call?;
        Some((impl_file.to_string(), impl_content.to_string(), svc_line, mapper_var, mapper_method, mapper_call_line))
    }

    fn write_route_hits_for_svc_names(&self, files: &[(String, String)], impl_content: &str, stmt_ids: &[String]) -> (Vec<Value>, Vec<Value>) {
        let impl_lines: Vec<&str> = impl_content.lines().collect();
        let svc_defs = super::chain::definitions(impl_content, "java");
        let mut svc_method_hits: Vec<Value> = Vec::new();
        let mut svc_names: Vec<String> = Vec::new();
        for id in stmt_ids {
            let pat = format!(".{id}(");
            for (name, dl) in svc_defs.iter() {
                if let Some((sb, se)) = body_range(impl_content, *dl) {
                    if let Some((ci, _)) = impl_lines.iter().enumerate().take(se).skip(sb).find(|(_, l)| !l.trim_start().starts_with("//") && l.contains(&pat)) {
                        if !svc_method_hits.iter().any(|h: &Value| h["method"] == json!(name) && h["call_line"] == json!(ci + 1)) {
                            svc_method_hits.push(json!({"method": name, "def_line": dl, "call_line": ci + 1}));
                        }
                        if !svc_names.contains(name) { svc_names.push(name.clone()); }
                    }
                }
            }
        }
        let mut routes_for_stmt: Vec<Value> = Vec::new();
        if svc_names.is_empty() { return (routes_for_stmt, svc_method_hits); }
        for h in self.handlers.iter() {
            let Some((_, hc)) = files.iter().find(|(p, _)| norm_path(p) == norm_path(&h.file)) else { continue };
            let hlines: Vec<&str> = hc.lines().collect();
            for (idx, raw) in hlines.iter().enumerate().take(h.end).skip(h.start) {
                let t = raw.trim();
                if t.starts_with("//") || t.starts_with('*') { continue; }
                if svc_names.iter().any(|n| t.contains(&format!(".{n}("))) {
                    let map_line = h.route["line"].as_u64().unwrap_or(0);
                    let ann_state = h.route["annotation_state"].as_str().unwrap_or("unknown");
                    let ann_names = h.route["annotations_present"].as_array().cloned().unwrap_or_default();
                    let permission_val = annotation_arg_above(hc, map_line, "RequiresPermissions")
                        .or_else(|| annotation_arg_above(hc, map_line, "PreAuthorize"))
                        .or_else(|| annotation_arg_above(hc, map_line, "SaCheckPermission"));
                    let route_obj = json!({
                        "route": h.route["route"], "method": h.route["http_method"],
                        "file": h.file, "mapping_line": map_line,
                        "handler": h.handler, "handler_line": h.def_line, "call_line": idx + 1,
                        "annotation_state": ann_state, "annotations_present": ann_names,
                        "annotation_effective_by": h.route["annotation_effective_by"].clone(),
                        "global_coverage": h.route["global_coverage"].clone(),
                        "permission_value": permission_val,
                        "method_permission_annotation": matches!(ann_state, "covered" | "aspect") && !ann_names.is_empty(),
                        "annotation_gap": ann_state == "absent",
                        "xss_route_excluded": self.xss_enabled && super::triage::xss_excludes_match(&self.xss_excludes, h.route["route"].as_str().unwrap_or(""), true),
                        "basis": "name_level_service_call_in_handler_body",
                    });
                    let dup = routes_for_stmt.iter().any(|r: &Value| r["file"] == route_obj["file"] && r["handler_line"] == route_obj["handler_line"] && r["call_line"] == route_obj["call_line"]);
                    if !dup { routes_for_stmt.push(route_obj); }
                }
            }
        }
        (routes_for_stmt, svc_method_hits)
    }
    fn xss_view(&self, route: &str, template: &str) -> Value {
        let template_excluded = self.xss_enabled && super::triage::xss_excludes_match(&self.xss_excludes, template, false);
        let route_excluded = self.xss_enabled && super::triage::xss_excludes_match(&self.xss_excludes, route, true);
        json!({
            "xss_enabled": self.xss_enabled,
            "xss_excludes": self.xss_excludes,
            "xss_excludes_file": self.xss_excludes_file,
            "xss_excludes_line": self.xss_excludes_line,
            "template_path_matches_excludes": template_excluded,
            "route_matches_excludes": route_excluded,
            "note": "配置事实 + 前缀匹配（与 triage xss_excludes_match 同口径）；只说明路由/模板是否落在配置的排除前缀内，不判断运行期过滤器实际行为",
        })
    }

    /// 单条模板桥接链的数据流视图（启发式；永不影响 tier）。
    pub(crate) fn chain_view(&self, files: &[(String, String)], ui: &Value, link: &Value) -> Value {
        let tpl_file = ui["file"].as_str().unwrap_or("").to_string();
        let tpl_line = ui["line"].as_u64().unwrap_or(0);
        let sink = ui["sink"].as_str().unwrap_or("");
        let context = ui["context"].as_str().unwrap_or("");
        let ctrl_file = link["file"].as_str().unwrap_or("");
        let handler_line = link["handler_line"].as_u64().unwrap_or(0);
        let route = link["route"].as_str().unwrap_or("");
        let ctrl = files.iter().find(|(p, _)| norm_path(p) == norm_path(ctrl_file)).map(|(_, c)| c.as_str()).unwrap_or("");
        let raw_line = line_at(
            files.iter().find(|(p, _)| norm_path(p) == norm_path(&tpl_file)).map(|(_, c)| c.as_str()).unwrap_or(""),
            tpl_line,
        );
        let variables = extract_template_variables(raw_line, context, tpl_line);
        let mut bindings: Vec<Value> = Vec::new();
        let mut primary_path: Option<Value> = None;
        let mut variables_out: Vec<Value> = Vec::new();
        // DataTable 行字段的轻量解析结果（与 thymeleaf model 变量分开计数；都只是启发式材料）。
        let mut row_ready = 0usize;
        let mut row_attempted = 0usize;
        let mut row_entries: Vec<Value> = Vec::new();
        let mut first_row_path: Option<Value> = None;
        let mut first_row_id: Option<String> = None;
        let mut first_row_field: Option<String> = None;
        if let Some(h) = self.handler_for_link(ctrl_file, handler_line) {
            let lines: Vec<&str> = ctrl.lines().collect();
            bindings = parse_model_bindings(&lines, h.start, h.end);
        }
        for v in variables.iter() {
            let mut nv = v.clone();
            let kind = v["kind"].as_str().unwrap_or("");
            if kind.starts_with("thymeleaf") {
                let root = v["root"].as_str().unwrap_or("");
                let prop = v["property"].as_str().unwrap_or("");
                if let Some(b) = bindings.iter().find(|b| b["attribute"].as_str() == Some(root)) {
                    let expr = b["value_expr"].as_str().unwrap_or("");
                    nv["model_binding"] = b.clone();
                    let resolved = self.resolve_binding(files, ctrl, expr, prop);
                    if let Some(path) = resolved.as_ref() {
                        if path["read"]["resolved"].as_bool() == Some(true) {
                            nv["resolution"] = json!("model_binding_to_mybatis_chain");
                            nv["read_statement"] = path["read"]["statement_id"].clone();
                            nv["table"] = path["read"]["table"].clone();
                            nv["column"] = path["read"]["column"].clone();
                        } else {
                            nv["resolution"] = json!("model_binding_found_but_read_path_unresolved");
                        }
                        if primary_path.is_none() && path["read"]["resolved"].as_bool() == Some(true) {
                            primary_path = Some(path.clone());
                        }
                    } else {
                        nv["resolution"] = json!("model_binding_found_but_read_path_unresolved");
                    }
                } else {
                    nv["resolution"] = json!(if bindings.is_empty() { "handler_model_bindings_not_found" } else { "model_binding_not_found" });
                }
            } else if v["root"] == "row" || kind == "formatter_value" {
                row_attempted += 1;
                let resolved = self.resolve_row_variable(files, &tpl_file, tpl_line, raw_line, v, route);
                for key in ["reason", "table", "column", "read", "write", "gaps", "template_list_endpoint", "list_handler_domain_type", "list_service_type", "list_service_method", "list_handler_annotation_state", "list_handler_method_permission_annotation", "list_handler_permission_value", "list_handler_xss_route_excluded", "list_handler_route_matches_chain_entry", "field", "mapper_method", "mapper_type", "mapper_interface_file", "mapper_namespace", "mapper_call_line", "service_file", "service_def_line", "formatter_value_column", "formatter_value_field_line", "statement_kind", "annotation_name", "annotation_line"] {
                    if let Some(val) = resolved.get(key) { if !val.is_null() { nv[key] = val.clone(); } }
                }
                nv["resolution"] = resolved["resolution"].clone();
                if resolved["resolution"] == "datatable_row_field_to_mybatis_column" {
                    row_ready += 1;
                    row_entries.push(json!({"field": resolved["field"], "formula_value": kind == "formatter_value", "table": resolved["table"], "column": resolved["column"], "statement_kind": resolved["read"]["statement_kind"], "read_statement": resolved["read"]["statement_id"], "read_statement_line": resolved["read"]["statement_line"], "mapper_method": resolved["mapper_method"], "list_route": resolved["template_list_endpoint"]["route"]}));
                    if first_row_path.is_none() {
                        first_row_path = Some(json!({"variable": v.clone(), "resolved": resolved.clone()}));
                        first_row_id = resolved["read"]["statement_id"].as_str().filter(|x| !x.is_empty()).map(|x| x.to_string());
                        first_row_field = resolved["field"].as_str().map(|x| x.to_string());
                    }
                }
            } else {
                nv["resolution"] = json!("expression_variable_not_resolved");
            }
            variables_out.push(nv);
        }
        let auto_escape: Value = match sink {
            "th:utext" | "[($" => json!(false),
            _ => Value::Null,
        };
        let output = json!({
            "sink": sink, "context": context,
            "ui_tier": ui["evidence"]["tier"].clone(),
            "expression_guard_present": ui["guard"]["present"].clone(),
            "template_auto_escape": auto_escape,
            "basis": "沿用 ui_sinks 的 sink/guard 判定，本层不重新判转义",
        });
        let input_filter = self.xss_view(route, &tpl_file);
        let read_path = primary_path.as_ref().map(|p| p["read"].clone()).unwrap_or(Value::Null);
        let write_side = primary_path.as_ref().map(|p| p["write"].clone()).unwrap_or(Value::Null);
        let variables_resolved = variables_out.iter().filter(|v| v["resolution"] == "model_binding_to_mybatis_chain").count();
        let write_routes_len = write_side["write_routes"].as_array().map(|a| a.len()).unwrap_or(0);
        let write_routes_with_perm = write_side["write_routes"].as_array().map(|a| a.iter().filter(|r| r["method_permission_annotation"].as_bool() == Some(true)).count()).unwrap_or(0);
        let write_routes_gap = write_side["write_routes"].as_array().map(|a| a.iter().filter(|r| r["annotation_gap"].as_bool() == Some(true)).count()).unwrap_or(0);
        let write_routes_consumer_missing = write_side["write_routes"].as_array().map(|a| a.iter().filter(|r| r["annotation_state"].as_str() == Some("present_without_consumer")).count()).unwrap_or(0);
        let mut gaps: Vec<&str> = vec!["template_render_link_is_heuristic", "assignment_control_not_proven"];
        if variables_resolved == 0 && row_ready == 0 { gaps.push("template_variable_to_model_binding_not_resolved"); }
        if read_path.is_null() && row_ready == 0 {
            gaps.push("read_path_not_resolved");
        } else if !read_path.is_null() {
            if write_routes_len == 0 { gaps.push("no_write_route_call_site_linked"); }
            if write_side["write_statements"].as_array().map(|a| a.is_empty()).unwrap_or(true) { gaps.push("no_write_statement_linked"); }
        }
        if write_routes_gap > 0 { gaps.push("write_route_without_method_permission_annotation"); }
        if write_routes_consumer_missing > 0 { gaps.push("write_route_annotation_without_consumer"); }
        if row_attempted > 0 && row_ready == 0 { gaps.push("datatable_row_field_to_mybatis_column_not_resolved_or_not_modelled"); }
        if self.xss_enabled && output["template_auto_escape"].as_bool() == Some(false) && input_filter["template_path_matches_excludes"].as_bool() == Some(true) {
            gaps.push("xss_filter_excludes_template");
        }
        let mut df = json!({
            "schema": "template-dataflow/v1",
            "tier": "heuristic",
            "establishes_confirmed": false,
            "verdict_effect": "none",
            "template": {"file": tpl_file, "line": tpl_line, "sink": sink, "context": context,
                         "raw_line": raw_line.trim().chars().take(240).collect::<String>()},
            "variables": variables_out,
            "model_bindings": bindings,
            "output": output,
            "input_filter": input_filter,
            "read_path": read_path,
            "write_side": write_side,
            "gaps": gaps,
            "datatable_row": {
                "schema": "template-datatable-row/v1",
                "tier": "heuristic", "establishes_confirmed": false, "verdict_effect": "none",
                "variables_attempted": row_attempted, "variables_resolved": row_ready,
                "entries": row_entries,
                "table": first_row_path.as_ref().map(|p| p["resolved"]["table"].clone()).unwrap_or(Value::Null),
                "column": first_row_path.as_ref().map(|p| p["resolved"]["column"].clone()).unwrap_or(Value::Null),
                "read_statement": first_row_path.as_ref().map(|p| p["resolved"]["read"].clone()).unwrap_or(Value::Null),
                "write_side": first_row_path.as_ref().map(|p| p["resolved"]["write"].clone()).unwrap_or(Value::Null),
                "primary_path": first_row_path.clone().unwrap_or(Value::Null),
                "note": "DataTable 行字段（row.* 与同列 formatter value）→ 模板内 prefix+url 字面量定位列表端点 → handler 体 service 调用 → 实现 → mapper select → resultMap/列；写侧同表同列（update 仅 where 前、insert 仅 values 前）。名字级/文本启发式，不证明字段赋值控制/实际渲染，不计 confirmed",
            },
            "summary": format!("模板变量 {} 个（已接 model→mapper 列 {} 个）· 读路径 {} · 写侧路由 {} 条（带方法级权限注解 {} · 缺注解 {}）· DataTable 行字段 {}/{} 个已接列表端点→mapper 列", variables_out.len(), variables_resolved, if primary_path.is_some() { "已解析（启发式）" } else { "未解析" }, write_routes_len, write_routes_with_perm, write_routes_gap, row_ready, row_attempted),
            "note": "启发式静态数据流：按名字级解析 model 属性→service→mapper→表/列及同表同列写语句→控制器调用点→路由注解事实；不证明赋值/控制流、不证明实际渲染关系，不产出 confirmed",
        });
        if let Some(o) = df.as_object_mut() {
            o.insert("chain_fingerprint".to_string(), json!(fnv_chain_id(&tpl_file, tpl_line as u32, &[])));
        }
        df
    }

    /// 解析 model binding 的返回值表达式 → 读路径 + 写侧。
    fn resolve_binding(&self, files: &[(String, String)], controller: &str, expr: &str, property: &str) -> Option<Value> {
        let (recv, method, _) = parse_receiver_call(expr)?;
        let recv_type = declared_type(controller, &recv)?;
        self.resolve_by_types(files, &recv_type, &method, property)
    }

    /// 注解 SQL 路径（mapper 接口方法上 @Select/@Insert/@Update/@Delete）：与 XML 路径同形输出，
    /// 但 statement_kind="annotation_sql"、annotation 字段给出注解名/行号；仍为启发式静态证据。
    #[allow(clippy::too_many_arguments)]
    fn resolve_annotation_by_types(
        &self, files: &[(String, String)], recv_type: &str, _impl_file: &str, impl_class: String, svc_line: u32,
        impl_content: &str, mapper_var: &str, mapper_method: &str, mapper_call_line: usize, mapper_type: String,
        mapper_interface_file: &str, mapper_interface_content: &str, mapper_interface_line: u32, namespace: &str,
        method: &str, property: &str, ann_stmts: &[AnnStmt],
    ) -> Option<Value> {
        let _ = mapper_var;
        let read_stmt = ann_stmts.iter().find(|a| a.kind == "select" && a.id == mapper_method)?;
        let body = annotation_sql_lines(&read_stmt.annotation);
        let joined: String = body.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
        let table = table_of(&joined, "select")?;
        let mut column = String::new();
        let mut mapping_basis = String::new();
        let mut mapping_line: Value = Value::Null;
        let maps = annotation_result_columns(&read_stmt.siblings);
        if let Some((_, col, ln)) = maps.iter().find(|(p, _, _)| p == property) {
            column = col.clone();
            mapping_basis = format!("@Results @Result property={property} → column={col}");
            mapping_line = json!(ln);
        }
        if column.is_empty() {
            let guess = snake_case(property);
            if contains_word(&joined, &guess) {
                column = guess;
                mapping_basis = "camelCase→snake_case 列名匹配（注解 SQL 文本中真实出现）".to_string();
            }
        }
        if column.is_empty() { return None; }
        let column_line = find_column_line(&body, &column)?;
        let param_bound = param_binding_line(&body, property);
        let read = json!({
            "resolved": true,
            "service_type": recv_type, "service_class": impl_class,
            "service_file": files.iter().find(|(p, c)| c.lines().any(|l| l.contains(&format!("class {impl_class}")))).map(|(p, _)| p.clone()).unwrap_or_default(),
            "service_method": method, "service_def_line": svc_line, "service_call_line": mapper_call_line,
            "mapper_type": mapper_type, "mapper_interface_file": mapper_interface_file,
            "mapper_method": mapper_method, "mapper_interface_line": mapper_interface_line,
            "mapper_namespace": namespace, "xml_file": Value::Null, "statement_id": read_stmt.id,
            "statement_kind": "annotation_sql", "statement_line": read_stmt.annotation.start_line,
            "annotation_name": format!("@{}", read_stmt.annotation.name),
            "annotation_line": read_stmt.annotation.start_line,
            "table": table, "column": column, "column_line": column_line,
            "property": property, "result_mapping": mapping_basis, "result_mapping_line": mapping_line,
            "param_binding": param_bound.as_ref().map(|(e, l)| json!({"expr": e, "line": l})).unwrap_or(Value::Null),
            "selected_sql_lines": body.iter().filter(|(_, l)| !l.trim().is_empty()).map(|(n, l)| json!({"line": n, "text": l.trim().chars().take(160).collect::<String>()})).collect::<Vec<_>>(),
        });
        // 写侧：同 mapper 接口的注解 @Insert/@Update 语句（同表同列）→ service 实现 → 控制器路由调用点。
        let mut write_statements: Vec<Value> = Vec::new();
        let mut write_routes: Vec<Value> = Vec::new();
        let impl_lines: Vec<&str> = impl_content.lines().collect();
        for st in ann_stmts.iter() {
            if !(st.kind == "insert" || st.kind == "update") { continue; }
            let wb = annotation_sql_lines(&st.annotation);
            let wj: String = wb.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
            let Some(wt) = table_of(&wj, &st.kind) else { continue };
            if wt != table { continue; }
            let Some(wcol_line) = find_column_line(&wb, &column) else { continue };
            let wparam = param_binding_line(&wb, property);
            let svc_defs = super::chain::definitions(impl_content, "java");
            let mut svc_method_hits: Vec<Value> = Vec::new();
            let mut svc_names: Vec<String> = Vec::new();
            for (name, dl) in svc_defs.iter() {
                if let Some((sb, se)) = body_range(impl_content, *dl) {
                    let pat = format!(".{}(", st.id);
                    if let Some((ci, _)) = impl_lines.iter().enumerate().take(se).skip(sb).find(|(_, l)| !l.trim_start().starts_with("//") && l.contains(&pat)) {
                        svc_method_hits.push(json!({"method": name, "def_line": dl, "call_line": ci + 1}));
                        if !svc_names.contains(name) { svc_names.push(name.clone()); }
                    }
                }
            }
            let mut routes_for_stmt: Vec<Value> = Vec::new();
            for h in self.handlers.iter() {
                let Some((_, hc)) = files.iter().find(|(p, _)| norm_path(p) == norm_path(&h.file)) else { continue };
                if svc_names.is_empty() { continue; }
                let hlines: Vec<&str> = hc.lines().collect();
                for (idx, raw) in hlines.iter().enumerate().take(h.end).skip(h.start) {
                    let t = raw.trim();
                    if t.starts_with("//") || t.starts_with('*') { continue; }
                    if svc_names.iter().any(|n| t.contains(&format!(".{n}("))) {
                        let map_line = h.route["line"].as_u64().unwrap_or(0);
                        let ann_state = h.route["annotation_state"].as_str().unwrap_or("unknown");
                        let ann_names = h.route["annotations_present"].as_array().cloned().unwrap_or_default();
                        let permission_val = annotation_arg_above(hc, map_line, "RequiresPermissions")
                            .or_else(|| annotation_arg_above(hc, map_line, "PreAuthorize"))
                            .or_else(|| annotation_arg_above(hc, map_line, "SaCheckPermission"));
                        let route_obj = json!({
                            "route": h.route["route"], "method": h.route["http_method"],
                            "file": h.file, "mapping_line": map_line,
                            "handler": h.handler, "handler_line": h.def_line, "call_line": idx + 1,
                            "annotation_state": ann_state, "annotations_present": ann_names,
                            "annotation_effective_by": h.route["annotation_effective_by"].clone(),
                            "global_coverage": h.route["global_coverage"].clone(),
                            "permission_value": permission_val,
                            "method_permission_annotation": matches!(ann_state, "covered" | "aspect") && !ann_names.is_empty(),
                            "annotation_gap": ann_state == "absent",
                            "xss_route_excluded": self.xss_enabled && super::triage::xss_excludes_match(&self.xss_excludes, h.route["route"].as_str().unwrap_or(""), true),
                            "basis": "name_level_service_call_in_handler_body",
                        });
                        let dup = routes_for_stmt.iter().any(|r: &Value| r["file"] == route_obj["file"] && r["handler_line"] == route_obj["handler_line"] && r["call_line"] == route_obj["call_line"]);
                        if !dup { routes_for_stmt.push(route_obj); }
                    }
                }
            }
            write_routes.extend(routes_for_stmt.clone());
            write_statements.push(json!({
                "statement_id": st.id, "kind": st.kind, "statement_kind": "annotation_sql", "xml_file": Value::Null,
                "annotation_name": format!("@{}", st.annotation.name), "annotation_line": st.annotation.start_line,
                "statement_line": st.annotation.start_line, "column_line": wcol_line,
                "table": table, "column": column,
                "sql_line": wb.iter().find(|(n, _)| *n == wcol_line).map(|(_, l)| l.trim().chars().take(200).collect::<String>()).unwrap_or_default(),
                "param_binding": wparam.as_ref().map(|(e, l)| json!({"expr": e, "line": l})).unwrap_or(Value::Null),
                "column_param_bound": wparam.is_some(),
                "mapper_method_line": st.annotation.start_line,
                "service_methods": svc_method_hits,
                "write_routes": routes_for_stmt,
            }));
        }
        let mut uniq: Vec<Value> = Vec::new();
        for r in write_routes.into_iter() {
            let key = (r["file"].clone(), r["handler_line"].clone(), r["call_line"].clone());
            if !uniq.iter().any(|u| (u["file"].clone(), u["handler_line"].clone(), u["call_line"].clone()) == key) { uniq.push(r); }
        }
        uniq.sort_by(|a, b| {
            (a["route"].as_str().unwrap_or(""), a["call_line"].as_u64().unwrap_or(0))
                .cmp(&(b["route"].as_str().unwrap_or(""), b["call_line"].as_u64().unwrap_or(0)))
        });
        // domain 类型：取写语句对应 mapper 方法的第一个参数类型（注解 SQL 无 parameterType 属性）。
        let domain_type = ann_stmts.iter()
            .filter(|s| s.kind == "insert" || s.kind == "update")
            .find_map(|s| first_param_type(mapper_interface_content, &s.id))
            .unwrap_or_default();
        let domain_view = self.domain_field_view(files, &domain_type, property);
        let write = json!({
            "resolved": !write_statements.is_empty(),
            "table": table, "column": column, "property": property,
            "write_statements": write_statements,
            "write_routes": uniq,
            "domain_field": domain_view,
            "note": "注解 SQL（@Select/@Insert/@Update/@Delete）路径：写语句→mapper 方法→service 实现→controller handler 调用点 均为名字级匹配；列来自 @Results/@Result 或 SQL 文本，未证明实际参数绑定/执行",
        });
        Some(json!({ "read": read, "write": write }))
    }
    fn resolve_by_types(&self, files: &[(String, String)], recv_type: &str, method: &str, property: &str) -> Option<Value> {
        let (impl_file, impl_content, impl_class) = resolve_impl(files, recv_type)?;
        let svc_line = method_decl_line(impl_content, method)?;
        let (bs, be) = body_range(impl_content, svc_line)?;
        let impl_lines: Vec<&str> = impl_content.lines().collect();
        let mut mapper_call: Option<(String, String, usize)> = None;
        for (idx, raw) in impl_lines.iter().enumerate().take(be).skip(bs) {
            let t = raw.trim();
            if t.starts_with("//") || t.starts_with('*') {
                continue;
            }
            if let Some((mr, mm, _)) = parse_receiver_call(t) {
                if mr != "this" && mr != "super" {
                    mapper_call = Some((mr, mm, idx + 1));
                    break;
                }
            }
        }
        let (mapper_var, mapper_method, mapper_call_line) = mapper_call?;
        let mapper_type = declared_type(impl_content, &mapper_var)?;
        let (mapper_interface_file, mapper_interface_content) = find_java_file(files, &mapper_type)?;
        let mapper_interface_line = method_decl_line(mapper_interface_content, &mapper_method)?;
        let namespace = {
            let pkg = mapper_interface_content
                .lines()
                .find_map(|l| l.trim().strip_prefix("package ").map(|r| r.trim_end_matches(';').trim().to_string()))
                .unwrap_or_default();
            if pkg.is_empty() { mapper_type.clone() } else { format!("{pkg}.{mapper_type}") }
        };
        let xml_entry = files.iter().find(|(p, c)| norm_path(p).ends_with(".xml") && c.contains("<mapper") && c.contains(&format!("namespace=\"{namespace}\"")));
        let (xml_file, xml) = match xml_entry {
            Some((p, c)) => (p.clone(), c.as_str()),
            None => {
                // 注解 SQL 回退：MyBatis Mapper 接口方法上的 @Select/@Insert/@Update/@Delete。
                let ann_stmts = mapper_annotation_statements(mapper_interface_content);
                if !ann_stmts.is_empty() {
                    if let Some(v) = self.resolve_annotation_by_types(files, recv_type, impl_file, impl_class.clone(), svc_line, impl_content, &mapper_var, &mapper_method, mapper_call_line, mapper_type.clone(), mapper_interface_file, mapper_interface_content, mapper_interface_line, &namespace, &method, property, &ann_stmts) {
                        return Some(v);
                    }
                }
                return Some(json!({
                    "read": {
                        "resolved": false, "reason": if ann_stmts.is_empty() { "mapper_xml_not_found" } else { "annotation_sql_statement_not_matched" }, "namespace": namespace,
                        "mapper_type": mapper_type, "mapper_interface_file": mapper_interface_file,
                        "mapper_method": mapper_method, "mapper_interface_line": mapper_interface_line,
                        "mapper_call_line": mapper_call_line, "service_impl": impl_file, "service_class": impl_class,
                        "service_method": method, "service_def_line": svc_line,
                        "annotation_statements_considered": ann_stmts.len(),
                    },
                    "write": {"resolved": false, "reason": if ann_stmts.is_empty() { "mapper_xml_not_found" } else { "annotation_sql_statement_not_matched" }, "write_statements": [], "write_routes": []},
                }));
            }
        };
        let stmts = xml_blocks(xml);
        let sqls = xml_tag_blocks(xml, "sql");
        let read_stmt = match stmts.iter().find(|s| s.kind == "select" && s.id == mapper_method) {
            Some(s) => s,
            None => {
                let ann_stmts = mapper_annotation_statements(mapper_interface_content);
                if !ann_stmts.is_empty() {
                    if let Some(v) = self.resolve_annotation_by_types(files, recv_type, impl_file, impl_class.clone(), svc_line, impl_content, &mapper_var, &mapper_method, mapper_call_line, mapper_type.clone(), mapper_interface_file, mapper_interface_content, mapper_interface_line, &namespace, &method, property, &ann_stmts) {
                        return Some(v);
                    }
                }
                return None;
            }
        };
        let body = resolved_bodies(xml, read_stmt, &sqls);
        let joined: String = body.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
        let table = table_of(&joined, "select")?;
        let mut column = String::new();
        let mut mapping_basis = String::new();
        let mut mapping_line: Value = Value::Null;
        if let Some(rm_id) = attr_value(&xml.lines().nth(read_stmt.start).unwrap_or(""), "resultMap") {
            let maps = result_map_columns(xml, &rm_id);
            if let Some((_, col, ln)) = maps.iter().find(|(p, _, _)| p == property) {
                column = col.clone();
                mapping_basis = format!("resultMap {rm_id} property={property} → column={col}");
                mapping_line = json!(ln);
            }
        }
        if column.is_empty() {
            let guess = snake_case(property);
            if contains_word(&joined, &guess) {
                column = guess;
                mapping_basis = "camelCase→snake_case 列名匹配（SQL 文本中真实出现）".to_string();
            }
        }
        let column_line = if column.is_empty() { None } else { find_column_line(&body, &column) };
        let Some(column_line) = column_line else { return None };
        let param_bound = param_binding_line(&body, property);
        let read = json!({
            "resolved": true,
            "service_type": recv_type, "service_class": impl_class,
            "service_file": impl_file, "service_method": method, "service_def_line": svc_line, "service_call_line": mapper_call_line,
            "mapper_type": mapper_type, "mapper_interface_file": mapper_interface_file,
            "mapper_method": mapper_method, "mapper_interface_line": mapper_interface_line,
            "mapper_namespace": namespace, "xml_file": xml_file, "statement_id": read_stmt.id,
            "statement_kind": read_stmt.kind, "statement_line": read_stmt.start + 1,
            "table": table, "column": column, "column_line": column_line,
            "property": property, "result_mapping": mapping_basis, "result_mapping_line": mapping_line,
            "param_binding": param_bound.as_ref().map(|(e, l)| json!({"expr": e, "line": l})).unwrap_or(Value::Null),
            "selected_sql_lines": body.iter().filter(|(_, l)| !l.trim().is_empty()).map(|(n, l)| json!({"line": n, "text": l.trim().chars().take(160).collect::<String>()})).collect::<Vec<_>>(),
        });
        // 写侧：同 XML 里同表同列的 insert/update 语句 → mapper 方法 → service 实现 → controller 路由调用点。
        let mut write_statements: Vec<Value> = Vec::new();
        let mut write_routes: Vec<Value> = Vec::new();
        for st in stmts.iter() {
            if !(st.kind == "insert" || st.kind == "update") {
                continue;
            }
            let wb = resolved_bodies(xml, st, &sqls);
            let wj: String = wb.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
            let Some(wt) = table_of(&wj, &st.kind) else { continue };
            if wt != table { continue; }
            let Some(wcol_line) = find_column_line(&wb, &column) else { continue };
            let wparam = param_binding_line(&wb, property);
            let mapper_method_line = method_decl_line(mapper_interface_content, &st.id);
            let svc_defs = super::chain::definitions(impl_content, "java");
            let mut svc_method_hits: Vec<Value> = Vec::new();
            let mut svc_names: Vec<String> = Vec::new();
            for (name, dl) in svc_defs.iter() {
                if let Some((sb, se)) = body_range(impl_content, *dl) {
                    let pat = format!(".{}(", st.id);
                    if let Some((ci, _)) = impl_lines.iter().enumerate().take(se).skip(sb).find(|(_, l)| !l.trim_start().starts_with("//") && l.contains(&pat)) {
                        svc_method_hits.push(json!({"method": name, "def_line": dl, "call_line": ci + 1}));
                        if !svc_names.contains(name) { svc_names.push(name.clone()); }
                    }
                }
            }
            let mut routes_for_stmt: Vec<Value> = Vec::new();
            for h in self.handlers.iter() {
                let Some((_, hc)) = files.iter().find(|(p, _)| norm_path(p) == norm_path(&h.file)) else { continue };
                if svc_names.is_empty() { continue; }
                let hlines: Vec<&str> = hc.lines().collect();
                for (idx, raw) in hlines.iter().enumerate().take(h.end).skip(h.start) {
                    let t = raw.trim();
                    if t.starts_with("//") || t.starts_with('*') { continue; }
                    if svc_names.iter().any(|n| t.contains(&format!(".{n}("))) {
                        let map_line = h.route["line"].as_u64().unwrap_or(0);
                        let ann_state = h.route["annotation_state"].as_str().unwrap_or("unknown");
                        let ann_names = h.route["annotations_present"].as_array().cloned().unwrap_or_default();
                        let permission_val = annotation_arg_above(hc, map_line, "RequiresPermissions")
                            .or_else(|| annotation_arg_above(hc, map_line, "PreAuthorize"))
                            .or_else(|| annotation_arg_above(hc, map_line, "SaCheckPermission"));
                        let route_obj = json!({
                            "route": h.route["route"], "method": h.route["http_method"],
                            "file": h.file, "mapping_line": map_line,
                            "handler": h.handler, "handler_line": h.def_line, "call_line": idx + 1,
                            "annotation_state": ann_state, "annotations_present": ann_names,
                            "annotation_effective_by": h.route["annotation_effective_by"].clone(),
                            "global_coverage": h.route["global_coverage"].clone(),
                            "permission_value": permission_val,
                            "method_permission_annotation": matches!(ann_state, "covered" | "aspect") && !ann_names.is_empty(),
                            "annotation_gap": ann_state == "absent",
                            "xss_route_excluded": self.xss_enabled && super::triage::xss_excludes_match(&self.xss_excludes, h.route["route"].as_str().unwrap_or(""), true),
                            "basis": "name_level_service_call_in_handler_body",
                        });
                        let dup = routes_for_stmt.iter().any(|r: &Value| r["file"] == route_obj["file"] && r["handler_line"] == route_obj["handler_line"] && r["call_line"] == route_obj["call_line"]);
                        if !dup {
                            routes_for_stmt.push(route_obj);
                        }
                    }
                }
            }
            write_routes.extend(routes_for_stmt.clone());
            write_statements.push(json!({
                "statement_id": st.id, "kind": st.kind, "xml_file": xml_file,
                "statement_line": st.start + 1, "column_line": wcol_line,
                "table": table, "column": column,
                "sql_line": wb.iter().find(|(n, _)| *n == wcol_line).map(|(_, l)| l.trim().chars().take(200).collect::<String>()).unwrap_or_default(),
                "param_binding": wparam.as_ref().map(|(e, l)| json!({"expr": e, "line": l})).unwrap_or(Value::Null),
                "column_param_bound": wparam.is_some(),
                "mapper_method_line": mapper_method_line,
                "service_methods": svc_method_hits,
                "write_routes": routes_for_stmt,
            }));
        }
        // 去重写路由（同表多 statement 命中同一调用点时只保留一份）。
        let mut uniq: Vec<Value> = Vec::new();
        for r in write_routes.into_iter() {
            let key = (r["file"].clone(), r["handler_line"].clone(), r["call_line"].clone());
            if !uniq.iter().any(|u| (u["file"].clone(), u["handler_line"].clone(), u["call_line"].clone()) == key) {
                uniq.push(r);
            }
        }
        uniq.sort_by(|a, b| {
            (a["route"].as_str().unwrap_or(""), a["call_line"].as_u64().unwrap_or(0))
                .cmp(&(b["route"].as_str().unwrap_or(""), b["call_line"].as_u64().unwrap_or(0)))
        });
        // domain 字段的 @Xss 校验注解事实（按 insert/update 的 parameterType 定位 domain 类）。
        let domain_type = stmts
            .iter()
            .filter(|s| s.kind == "insert" || s.kind == "update")
            .filter_map(|s| attr_value(xml.lines().nth(s.start).unwrap_or(""), "parameterType"))
            .find(|t| t.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false))
            .unwrap_or_default();
        let domain_view = self.domain_field_view(files, &domain_type, property);
        let write = json!({
            "resolved": !write_statements.is_empty(),
            "table": table, "column": column, "property": property,
            "write_statements": write_statements,
            "write_routes": uniq,
            "domain_field": domain_view,
            "note": "写语句→mapper 方法→service 实现→controller handler 内调用点 均为名字级匹配；未证明请求参数实际绑定到该对象字段（依赖框架绑定约定）",
        });
        Some(json!({ "read": read, "write": write }))
    }

    /// domain 字段上的 @Xss 注解事实（字段或 getter 上读到即算 present；不判断约束效果）。
    fn domain_field_view(&self, files: &[(String, String)], domain_type: &str, property: &str) -> Value {
        if domain_type.is_empty() || !domain_type.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
            return Value::Null;
        }
        let Some((file, content)) = find_java_file(files, domain_type) else { return Value::Null };
        let lines: Vec<&str> = content.lines().collect();
        let mut field_line: Value = Value::Null;
        let decl_pat = format!(" {property};");
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim();
            if t.starts_with("//") || t.starts_with('*') || t.starts_with('@') { continue; }
            if t.contains(&decl_pat) && t.contains("private ") {
                field_line = json!(i + 1);
                break;
            }
        }
        let getter = format!("get{}", {
            let mut cs = property.chars();
            match cs.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + cs.as_str(),
                None => String::new(),
            }
        });
        let mut getter_line: Value = Value::Null;
        let mut xss_line: Value = Value::Null;
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim();
            if t.contains(&format!("{getter}(")) && (t.contains("public ") || t.contains("String ") || t.contains("protected ")) {
                getter_line = json!(i + 1);
                let mut j = i;
                while j > 0 {
                    j -= 1;
                    let a = lines[j].trim();
                    if a.is_empty() || a.starts_with("//") || a.starts_with('*') || a.starts_with("/*") { continue; }
                    if a.starts_with('@') {
                        if a.contains("@Xss") {
                            xss_line = json!(j + 1);
                        }
                        continue;
                    }
                    break;
                }
                break;
            }
        }
        json!({
            "domain_class": domain_type, "file": file, "property": property,
            "field_line": field_line, "getter_line": getter_line,
            "xss_constraint_annotation_present": !xss_line.is_null(),
            "xss_constraint_line": xss_line,
            "basis": "读取 domain 字段/getter 前的注解行是否含 @Xss（只报注解存在性；校验/清洗强度未建模）",
        })
    }
}

/// 对模板桥接链的 template_dataflow 做汇总（triage facts.template_dataflow）。
pub(crate) fn aggregate_template_dataflow(chains: &[&Value]) -> Value {
    let mut vars_total = 0usize;
    let mut vars_resolved = 0usize;
    let mut model_bound = 0usize;
    let mut read_resolved = 0usize;
    let mut write_resolved = 0usize;
    let mut rows: Vec<Value> = Vec::new();
    let mut write_routes: BTreeMap<String, Value> = BTreeMap::new();
    let mut tables: BTreeMap<String, usize> = BTreeMap::new();
    let mut row_vars_total = 0usize;
    let mut row_vars_resolved = 0usize;
    let mut row_chains = 0usize;
    let mut row_read_resolved = 0usize;
    let mut row_write_resolved = 0usize;
    let mut row_write_routes: BTreeMap<String, Value> = BTreeMap::new();
    let mut row_tables: BTreeMap<String, usize> = BTreeMap::new();
    for c in chains.iter() {
        let df = &c["template_dataflow"];
        if !df.is_object() { continue; }
        let vars = df["variables"].as_array().cloned().unwrap_or_default();
        vars_total += vars.len();
        let vres = vars.iter().filter(|v| v["resolution"] == "model_binding_to_mybatis_chain").count();
        vars_resolved += vres;
        let read_ok = df["read_path"]["resolved"].as_bool() == Some(true);
        if read_ok { read_resolved += 1; }
        if !df["model_bindings"].as_array().map(|a| a.is_empty()).unwrap_or(true) { model_bound += 1; }
        let ws = &df["write_side"];
        let wrs = ws["write_routes"].as_array().cloned().unwrap_or_default();
        if !wrs.is_empty() { write_resolved += 1; }
        if let Some(t) = df["read_path"]["table"].as_str() {
            *tables.entry(t.to_string()).or_default() += 1;
        }
        for r in wrs.iter() {
            let key = format!("{} {}", r["method"].as_str().unwrap_or("?"), r["route"].as_str().unwrap_or("?"));
            write_routes.entry(key).or_insert_with(|| r.clone());
        }
        // DataTable 行字段的解析计数（与上面 model→mapper 口径分开报账）。
        let row = &df["datatable_row"];
        let r_attempted = row["variables_attempted"].as_u64().unwrap_or(0) as usize;
        let r_resolved = row["variables_resolved"].as_u64().unwrap_or(0) as usize;
        row_vars_total += r_attempted;
        row_vars_resolved += r_resolved;
        if r_attempted > 0 { row_chains += 1; }
        let r_read_ok = r_resolved > 0 && row["read_statement"]["resolved"].as_bool() == Some(true);
        if r_read_ok { row_read_resolved += 1; }
        // 一个链的 datatable_row.write_side 只记录首个已解析行字段的路径（如 formatter value 归属的 userName 列）；
        // 同一模板里其他 row.* 字段（如 userId → insert 写）可能连到不同列/写语句/路由，汇总取 variables 中所有已解析字段写侧的并集。
        let mut r_wrs: Vec<Value> = Vec::new();
        for r in row["write_side"]["write_routes"].as_array().cloned().unwrap_or_default() { r_wrs.push(r); }
        for v in vars.iter().filter(|v| v["resolution"] == "datatable_row_field_to_mybatis_column") {
            for r in v["write"]["write_routes"].as_array().cloned().unwrap_or_default() { r_wrs.push(r); }
        }
        if r_resolved > 0 && !r_wrs.is_empty() { row_write_resolved += 1; }
        if r_resolved > 0 { if let Some(t) = row["table"].as_str() { *row_tables.entry(t.to_string()).or_default() += 1; } }
        for r in r_wrs.iter() {
            let key = format!("{} {}", r["method"].as_str().unwrap_or("?"), r["route"].as_str().unwrap_or("?"));
            row_write_routes.entry(key).or_insert_with(|| r.clone());
        }
        let mut row_ws_items: Vec<Value> = row["write_side"]["write_statements"].as_array().cloned().unwrap_or_default();
        for v in vars.iter().filter(|v| v["resolution"] == "datatable_row_field_to_mybatis_column") { for s in v["write"]["write_statements"].as_array().cloned().unwrap_or_default() { row_ws_items.push(s); } }
        let row_write_statements: Vec<Value> = if r_resolved > 0 { Some(row_ws_items.iter().map(|s| json!({
            "statement_id": s["statement_id"], "kind": s["kind"], "statement_kind": s["statement_kind"], "statement_line": s["statement_line"], "column_line": s["column_line"],
            "annotation_name": s["annotation_name"], "annotation_line": s["annotation_line"]
        })).collect()).unwrap_or_default() } else { Vec::new() };
        rows.push(json!({
            "chain_id": c["chain_id"],
            "template_file": df["template"]["file"], "template_line": df["template"]["line"],
            "sink": df["template"]["sink"], "sink_context": df["template"]["context"],
            "variables": vars.iter().map(|v| json!({"kind": v["kind"], "path": v["path"], "resolution": v["resolution"], "table": v["table"], "column": v["column"]})).collect::<Vec<_>>(),
            "variables_resolved": vres,
            "read_statement": if read_ok { json!({"xml_file": df["read_path"]["xml_file"], "statement_id": df["read_path"]["statement_id"], "statement_line": df["read_path"]["statement_line"], "table": df["read_path"]["table"], "column": df["read_path"]["column"], "column_line": df["read_path"]["column_line"]}) } else { Value::Null },
            "write_statements": ws["write_statements"].as_array().map(|a| a.iter().map(|s| json!({"statement_id": s["statement_id"], "kind": s["kind"], "statement_line": s["statement_line"], "column_line": s["column_line"]})).collect::<Vec<_>>()).unwrap_or_default(),
            "write_routes": wrs,
            "datatable_row": {
                "variables_attempted": r_attempted, "variables_resolved": r_resolved,
                "entries": row["entries"], "table": row["table"], "column": row["column"],
                "read_statement": if r_read_ok { row["read_statement"].clone() } else { Value::Null },
                "write_statements": row_write_statements,
                "write_routes": r_wrs,
                "gaps": row["gaps"],
            },
            "gaps": df["gaps"],
        }));
    }
    let routes_total = write_routes.len();
    let with_perm = write_routes.values().filter(|r| r["method_permission_annotation"].as_bool() == Some(true)).count();
    let gap = write_routes.values().filter(|r| r["annotation_gap"].as_bool() == Some(true)).count();
    let consumer_missing = write_routes.values().filter(|r| r["annotation_state"].as_str() == Some("present_without_consumer")).count();
    let excluded = write_routes.values().filter(|r| r["xss_route_excluded"].as_bool() == Some(true)).count();
    json!({
        "schema": "template-dataflow-summary/v1",
        "tier": "heuristic",
        "establishes_confirmed": false,
        "chains_considered": chains.len(),
        "chains_with_variables": rows.iter().filter(|r| r["variables"].as_array().map(|a| !a.is_empty()).unwrap_or(false)).count(),
        "variables_total": vars_total,
        "variables_resolved_to_mybatis": vars_resolved,
        "chains_with_model_binding": model_bound,
        "chains_with_read_path": read_resolved,
        "chains_with_write_routes": write_resolved,
        "write_routes_total": routes_total,
        "write_routes_with_method_permission_annotation": with_perm,
        "write_routes_without_method_permission_annotation": gap,
        "write_routes_with_annotation_without_consumer": consumer_missing,
        "write_routes_excluded_by_xss_config": excluded,
        // DataTable 行字段（row.* / formatter value）经模板 url→列表端点→mapper 的启发式解析计数；与上面 model 变量口径分开。
        "datatable_row_variables_attempted": row_vars_total,
        "datatable_row_variables_resolved": row_vars_resolved,
        "chains_with_datatable_row_variables": row_chains,
        "chains_with_datatable_row_read_path": row_read_resolved,
        "chains_with_datatable_row_write_routes": row_write_resolved,
        "datatable_row_write_statements_total": rows.iter().map(|r| r["datatable_row"]["write_statements"].as_array().map(|a| a.len()).unwrap_or(0)).sum::<usize>(),
        "datatable_row_write_routes_total": row_write_routes.len(),
        "datatable_row_write_routes": row_write_routes.values().cloned().collect::<Vec<_>>(),
        "datatable_row_write_routes_with_method_permission_annotation": row_write_routes.values().filter(|r| r["method_permission_annotation"].as_bool() == Some(true)).count(),
        "datatable_row_write_routes_without_method_permission_annotation": row_write_routes.values().filter(|r| r["annotation_gap"].as_bool() == Some(true)).count(),
        "datatable_row_write_routes_excluded_by_xss_config": row_write_routes.values().filter(|r| r["xss_route_excluded"].as_bool() == Some(true)).count(),
        "datatable_row_tables": row_tables,
        "tables": tables,
        "rows": rows,
        "note": "启发式模板侧数据流汇总：变量抽取、model→service→mapper→列、同表同列写语句→写路由注解覆盖，及 DataTable 行字段经模板列表端点→mapper 的轻量解析；全部为名字级/文本启发式，不证明实际渲染/赋值控制/参数绑定，不计 confirmed、不改 tier",
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_thymeleaf_and_formatter_variables() {
        let v = extract_template_variables("<div th:utext=\"${notice.noticeContent}\">", "template_attr", 48);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0]["root"], "notice");
        assert_eq!(v[0]["path"], "notice.noticeContent");
        assert_eq!(v[0]["property"], "noticeContent");
        assert_eq!(v[0]["kind"], "thymeleaf_model_expression");
        let v2 = extract_template_variables(r#"actions.push('<a class=\"btn\" onclick=\"showReadUsers(\'' + row.noticeId + '\', \'' + row.noticeTitle + '\')\">阅读用户</a> ');"#, "js_string_concat", 111);
        let paths: Vec<&str> = v2.iter().map(|x| x["path"].as_str().unwrap_or("")).collect();
        assert!(paths.contains(&"row.noticeId"), "{v2:?}");
        assert!(paths.contains(&"row.noticeTitle"), "{v2:?}");
        assert!(v2.iter().any(|x| x["kind"] == "datatable_row_field"));
        let v3 = extract_template_variables("<div th:utext=\"static only\"></div>", "template_attr", 1);
        assert!(v3.is_empty(), "{v3:?}");
    }

    fn write_tree(root: &std::path::Path, files: &[(&str, &str)]) {
        let _ = std::fs::remove_dir_all(root);
        for (rel, body) in files {
            let path = root.join(rel);
            if let Some(parent) = path.parent() { let _ = std::fs::create_dir_all(parent); }
            let _ = std::fs::write(&path, body);
        }
    }

    const CTRL: &str = r#"package com.app;
@Controller
@RequestMapping("/system/notice")
public class NoticeController {
    @Autowired
    private INoticeService noticeService;
    private String prefix = "system/notice";
    @RequiresPermissions("system:notice:add")
    @PostMapping("/add")
    public AjaxResult addSave(@Validated Notice notice) {
        notice.setCreateBy(getLoginName());
        return toAjax(noticeService.insertNotice(notice));
    }
    @RequiresPermissions("system:notice:edit")
    @PostMapping("/edit")
    public AjaxResult editSave(@Validated Notice notice) {
        return toAjax(noticeService.updateNotice(notice));
    }
    @GetMapping("/view/{noticeId}")
    public String view(@PathVariable("noticeId") Long noticeId, ModelMap mmap) {
        mmap.put("notice", noticeService.selectById(noticeId));
        return prefix + "/view";
    }
}
"#;

    const SVC_IFACE: &str = "package com.app;\npublic interface INoticeService {\n    public Notice selectById(Long id);\n    public int insertNotice(Notice notice);\n    public int updateNotice(Notice notice);\n}\n";
    const SVC_IMPL: &str = r#"package com.app;
@Service
public class NoticeServiceImpl implements INoticeService {
    @Autowired
    private NoticeMapper noticeMapper;
    public Notice selectById(Long id)
    {
        return noticeMapper.selectById(id);
    }
    public int insertNotice(Notice notice)
    {
        return noticeMapper.insertNotice(notice);
    }
    public int updateNotice(Notice notice)
    {
        return noticeMapper.updateNotice(notice);
    }
}
"#;
    const MAPPER: &str = "package com.app.mapper;\npublic interface NoticeMapper {\n    public Notice selectById(Long id);\n    public int insertNotice(Notice notice);\n    public int updateNotice(Notice notice);\n}\n";
    const XML: &str = r#"<?xml version="1.0"?>
<mapper namespace="com.app.mapper.NoticeMapper">
    <resultMap type="Notice" id="NoticeResult">
        <result property="noticeContent" column="notice_content" />
    </resultMap>
    <sql id="vo">
        select notice_id, notice_title, cast(notice_content as char) as notice_content
        from sys_notice
    </sql>
    <select id="selectById" resultMap="NoticeResult">
        <include refid="vo"/>
        where notice_id = #{noticeId}
    </select>
    <insert id="insertNotice" parameterType="Notice">
        insert into sys_notice (
            <if test="noticeContent != null">notice_content, </if>
            create_time
        ) values (
            <if test="noticeContent != null">#{noticeContent}, </if>
            sysdate()
        )
    </insert>
    <update id="updateNotice" parameterType="Notice">
        update sys_notice
        <set>
            <if test="noticeContent != null">notice_content = #{noticeContent}, </if>
        </set>
        where notice_id = #{noticeId}
    </update>
</mapper>
"#;
    const DOMAIN: &str = r#"package com.app;
public class Notice extends BaseEntity {
    private Long noticeId;
    private String noticeTitle;
    private String noticeContent;
    public String getNoticeContent() {
        return noticeContent;
    }
    public void setNoticeContent(String noticeContent) { this.noticeContent = noticeContent; }
}
"#;

    fn fixture(tag: &str, controller: &str, with_annotation: bool) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("ctx-audit-template-dataflow-{tag}-{}", std::process::id()));
        let domain = if with_annotation {
            DOMAIN.replace("    public String getNoticeContent() {", "    @Xss(message = \"no script\")\n    public String getNoticeContent() {")
        } else { DOMAIN.to_string() };
        write_tree(&root, &[
            ("src/main/java/com/app/NoticeController.java", controller),
            ("src/main/java/com/app/INoticeService.java", SVC_IFACE),
            ("src/main/java/com/app/NoticeServiceImpl.java", SVC_IMPL),
            ("src/main/java/com/app/mapper/NoticeMapper.java", MAPPER),
            ("src/main/java/com/app/Notice.java", &domain),
            ("src/main/java/com/app/ShiroConfig.java", "package com.app;\n@Configuration\npublic class ShiroConfig {\n    public void init() { new AuthorizationAttributeSourceAdvisor(); }\n}\n"),
            ("src/main/resources/mapper/NoticeMapper.xml", XML),
            ("src/main/resources/application.yml", "xss:\n  enabled: true\n  excludes: /system/notice/*\n"),
            ("src/main/resources/templates/system/notice/view.html", "<div th:utext=\"${notice.noticeContent}\">x</div>\n"),
        ]);
        root
    }

    #[test]
    fn resolves_model_to_mapper_column_and_write_routes_without_changing_tier() {
        let root = fixture("full", CTRL, true);
        let report = crate::code_intel_tools::chain_candidates_report(&root, 0, Some("xss"), None, None, true, None).unwrap();
        let chains = report["chains"].as_array().unwrap();
        let c = chains.iter().find(|c| c["evidence"]["template_chain"].as_bool() == Some(true)).expect("template chain");
        assert_eq!(c["evidence"]["tier"], "heuristic");
        assert_eq!(c["evidence"]["killed_at"], "reach");
        assert_eq!(c["tier"], "candidate");
        assert_eq!(c["controllability"], "unknown");
        let df = &c["template_dataflow"];
        println!("DF={}", df);
        assert_eq!(df["schema"], "template-dataflow/v1");
        assert_eq!(df["tier"], "heuristic");
        assert_eq!(df["establishes_confirmed"], false);
        assert_eq!(df["verdict_effect"], "none");
        assert_eq!(df["variables"][0]["path"], "notice.noticeContent");
        assert_eq!(df["variables"][0]["resolution"], "model_binding_to_mybatis_chain");
        assert_eq!(df["read_path"]["table"], "sys_notice");
        assert_eq!(df["read_path"]["column"], "notice_content");
        assert_eq!(df["read_path"]["statement_id"], "selectById");
        assert_eq!(df["read_path"]["xml_file"], "src/main/resources/mapper/NoticeMapper.xml");
        assert_eq!(df["read_path"]["service_class"], "NoticeServiceImpl");
        let writers = df["write_side"]["write_statements"].as_array().unwrap();
        assert!(writers.iter().any(|w| w["statement_id"] == "insertNotice" && w["kind"] == "insert"));
        assert!(writers.iter().any(|w| w["statement_id"] == "updateNotice" && w["kind"] == "update"));
        let routes: Vec<&str> = df["write_side"]["write_routes"].as_array().unwrap().iter().map(|r| r["route"].as_str().unwrap()).collect();
        assert!(routes.contains(&"/system/notice/add"), "{routes:?}");
        assert!(routes.contains(&"/system/notice/edit"), "{routes:?}");
        assert!(!routes.contains(&"/system/notice/view/{noticeId}"), "read handler must not be a write route: {routes:?}");
        let add = df["write_side"]["write_routes"].as_array().unwrap().iter().find(|r| r["route"] == "/system/notice/add").unwrap();
        assert_eq!(add["annotation_state"], "covered");
        assert_eq!(add["method_permission_annotation"], true);
        assert_eq!(add["permission_value"], "system:notice:add");
        assert_eq!(add["xss_route_excluded"], true);
        let domain = &df["write_side"]["domain_field"];
        assert_eq!(domain["xss_constraint_annotation_present"], true);
        assert_eq!(domain["domain_class"], "Notice");
        assert_eq!(df["output"]["template_auto_escape"], false);
        assert_eq!(df["input_filter"]["template_path_matches_excludes"], true);
        let gaps: Vec<&str> = df["gaps"].as_array().unwrap().iter().map(|g| g.as_str().unwrap()).collect();
        assert!(gaps.contains(&"assignment_control_not_proven"));
        assert!(gaps.contains(&"template_render_link_is_heuristic"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn write_route_without_permission_annotation_is_reported_as_gap_not_confirmed() {
        let ctrl = CTRL.replace("    @RequiresPermissions(\"system:notice:add\")\n", "");
        assert!(!ctrl.contains("system:notice:add"));
        let root = fixture("gap", &ctrl, false);
        let report = crate::code_intel_tools::chain_candidates_report(&root, 0, Some("xss"), None, None, true, None).unwrap();
        let c = report["chains"].as_array().unwrap().iter().find(|c| c["evidence"]["template_chain"].as_bool() == Some(true)).expect("template chain");
        let df = &c["template_dataflow"];
        let add = df["write_side"]["write_routes"].as_array().unwrap().iter().find(|r| r["route"] == "/system/notice/add").expect("add write route");
        assert_eq!(add["annotation_state"], "absent");
        assert_eq!(add["annotation_gap"], true);
        assert_eq!(add["method_permission_annotation"], false);
        let gaps: Vec<&str> = df["gaps"].as_array().unwrap().iter().map(|g| g.as_str().unwrap()).collect();
        assert!(gaps.contains(&"write_route_without_method_permission_annotation"), "{gaps:?}");
        assert_eq!(df["write_side"]["domain_field"]["xss_constraint_annotation_present"], false);
        assert_eq!(c["evidence"]["tier"], "heuristic");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unresolved_sink_variable_is_reported_without_inventing_path() {
        let ctrl = CTRL.replace("mmap.put(\"notice\"", "mmap.put(\"other\"");
        let root = fixture("unres", &ctrl, true);
        let report = crate::code_intel_tools::chain_candidates_report(&root, 0, Some("xss"), None, None, true, None).unwrap();
        let chains = report["chains"].as_array().unwrap();
        if let Some(c) = chains.iter().find(|c| c["evidence"]["template_chain"].as_bool() == Some(true)) {
            let df = &c["template_dataflow"];
            assert_eq!(df["variables"][0]["resolution"], "model_binding_not_found");
            assert!(df["read_path"].is_null());
            assert_eq!(df["tier"], "heuristic");
        }
        let _ = std::fs::remove_dir_all(&root);
    }
    // ── DataTable row.* 与 Mapper 注解 SQL（template-dataflow/v1 扩展） ─────────

    const REC_CTRL: &str = r#"package com.app;
@Controller
@RequestMapping("/system/record")
public class RecordController {
    @Autowired
    private IRecordService recordService;
    @GetMapping()
    @RequiresPermissions("system:record:view")
    public String record() {
        return prefix + "/list";
    }
    @PostMapping("/list")
    @RequiresPermissions("system:record:list")
    public TableDataInfo list(Record record) {
        startPage();
        List<Record> list = recordService.selectRecordList(record);
        return getDataTable(list);
    }
    @RequiresPermissions("system:record:add")
    @PostMapping("/add")
    public AjaxResult addSave(@Validated Record record) {
        return toAjax(recordService.insertRecord(record));
    }
    @RequiresPermissions("system:record:edit")
    @PostMapping("/edit")
    public AjaxResult editSave(@Validated Record record) {
        return toAjax(recordService.updateRecord(record));
    }
    private String prefix = "system/record";
}
"#;
    const REC_SVC_IFACE: &str = "package com.app;\npublic interface IRecordService {\n    public java.util.List<Record> selectRecordList(Record record);\n    public int insertRecord(Record record);\n    public int updateRecord(Record record);\n}\n";
    const REC_SVC_IMPL: &str = r#"package com.app;
@Service
public class RecordServiceImpl implements IRecordService {
    @Autowired
    private RecordMapper recordMapper;
    public java.util.List<Record> selectRecordList(Record record) {
        return recordMapper.selectRecordList(record);
    }
    public int insertRecord(Record record) {
        return recordMapper.insertRecord(record);
    }
    public int updateRecord(Record record) {
        return recordMapper.updateRecord(record);
    }
}
"#;
    const REC_MAPPER: &str = "package com.app.mapper;\npublic interface RecordMapper {\n    public java.util.List<Record> selectRecordList(Record record);\n    public int insertRecord(Record record);\n    public int updateRecord(Record record);\n}\n";
    const REC_XML: &str = r#"<?xml version="1.0"?>
<mapper namespace="com.app.mapper.RecordMapper">
    <resultMap type="Record" id="RecordResult">
        <id property="recordId" column="record_id" />
        <result property="userName" column="user_name" />
    </resultMap>
    <sql id="recordVo">
        select record_id, user_id, user_name from sys_record
    </sql>
    <select id="selectRecordList" parameterType="Record" resultMap="RecordResult">
        <include refid="recordVo"/>
        <where>
            <if test="userName != null">and user_name like #{userName}</if>
        </where>
    </select>
    <insert id="insertRecord" parameterType="Record">
        insert into sys_record (user_id, user_name) values (#{userId}, #{userName})
    </insert>
    <update id="updateRecord" parameterType="Record">
        update sys_record set user_name = #{userName} where record_id = #{recordId}
    </update>
</mapper>
"#;
    const REC_DOMAIN: &str = r#"package com.app;
public class Record {
    private Long recordId;
    private Long userId;
    private String userName;
    private String remark;
    @Xss(message = "no script")
    public String getRemark() { return remark; }
    public String getUserName() { return userName; }
}
"#;
    const REC_LIST_TPL: &str = r#"<!DOCTYPE html>
<html><body>
<script>
    var prefix = ctx + "system/record";
    $(function() {
        var options = {
            url: prefix + "/list",
            columns: [{
                field: 'userName',
                title: 'name',
                formatter: function(value, row, index) {
                    return '<a href="javascript:void(0)" onclick="editRecord(\'' + row.userId + '\', \'' + row.userName + '\')">' + value + '</a>';
                }
            }, {
                field: 'userId',
                title: 'id'
            }]
        };
        $.table.init(options);
    });
</script>
</body></html>
"#;
    const REC_ANN_MAPPER: &str = r#"package com.app.mapper;
public interface RecordMapper {
    @Select("select record_id, user_id, remark from sys_record where record_id = #{recordId}")
    @Results({
        @Result(property = "remark", column = "remark"),
        @Result(property = "userName", column = "user_name")
    })
    public Record selectRecordById(Long recordId);
    @Insert("insert into sys_record (user_name, remark) values (#{userName}, #{remark})")
    public int insertRecord(Record record);
    @Update({"update sys_record set remark = #{remark} where record_id = #{recordId}"})
    public int updateRecord(Record record);
}
"#;
    const REC_ANN_SVC_IFACE: &str = "package com.app;\npublic interface IRecordService {\n    public Record selectRecordById(Long id);\n    public int insertRecord(Record record);\n    public int updateRecord(Record record);\n}\n";
    const REC_ANN_SVC_IMPL: &str = r#"package com.app;
@Service
public class RecordServiceImpl implements IRecordService {
    @Autowired
    private RecordMapper recordMapper;
    public Record selectRecordById(Long id) {
        return recordMapper.selectRecordById(id);
    }
    public int insertRecord(Record record) {
        return recordMapper.insertRecord(record);
    }
    public int updateRecord(Record record) {
        return recordMapper.updateRecord(record);
    }
}
"#;
    const REC_ANN_CTRL: &str = r#"package com.app;
@Controller
@RequestMapping("/system/record")
public class RecordController {
    @Autowired
    private IRecordService recordService;
    private String prefix = "system/record";
    @GetMapping("/view/{recordId}")
    @RequiresPermissions("system:record:view")
    public String view(@PathVariable("recordId") Long recordId, ModelMap mmap) {
        mmap.put("record", recordService.selectRecordById(recordId));
        return prefix + "/view";
    }
    @RequiresPermissions("system:record:add")
    @PostMapping("/add")
    public AjaxResult addSave(@Validated Record record) {
        return toAjax(recordService.insertRecord(record));
    }
    @RequiresPermissions("system:record:edit")
    @PostMapping("/edit")
    public AjaxResult editSave(@Validated Record record) {
        return toAjax(recordService.updateRecord(record));
    }
}
"#;
    const REC_VIEW_TPL: &str = "<div th:utext=\"${record.remark}\">x</div>\n";

    fn record_xml_fixture(tag: &str, mapper_xml: &str, tpl: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("ctx-audit-template-row-{tag}-{}", std::process::id()));
        write_tree(&root, &[
            ("src/main/java/com/app/RecordController.java", REC_CTRL),
            ("src/main/java/com/app/IRecordService.java", REC_SVC_IFACE),
            ("src/main/java/com/app/RecordServiceImpl.java", REC_SVC_IMPL),
            ("src/main/java/com/app/mapper/RecordMapper.java", REC_MAPPER),
            ("src/main/java/com/app/Record.java", REC_DOMAIN),
            ("src/main/java/com/app/ShiroConfig.java", "package com.app;\n@Configuration\npublic class ShiroConfig {\n    public void init() { new AuthorizationAttributeSourceAdvisor(); }\n}\n"),
            ("src/main/resources/mapper/RecordMapper.xml", mapper_xml),
            ("src/main/resources/application.yml", "xss:\n  enabled: true\n  excludes: /system/record/*\n"),
            ("src/main/resources/templates/system/record/list.html", tpl),
        ]);
        root
    }

    fn record_ann_fixture(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("ctx-audit-template-ann-{tag}-{}", std::process::id()));
        write_tree(&root, &[
            ("src/main/java/com/app/RecordController.java", REC_ANN_CTRL),
            ("src/main/java/com/app/IRecordService.java", REC_ANN_SVC_IFACE),
            ("src/main/java/com/app/RecordServiceImpl.java", REC_ANN_SVC_IMPL),
            ("src/main/java/com/app/mapper/RecordMapper.java", REC_ANN_MAPPER),
            ("src/main/java/com/app/Record.java", REC_DOMAIN),
            ("src/main/java/com/app/ShiroConfig.java", "package com.app;\n@Configuration\npublic class ShiroConfig {\n    public void init() { new AuthorizationAttributeSourceAdvisor(); }\n}\n"),
            ("src/main/resources/application.yml", "xss:\n  enabled: true\n  excludes: /system/record/*\n"),
            ("src/main/resources/templates/system/record/view.html", REC_VIEW_TPL),
        ]);
        root
    }

    #[test]
    fn datatable_row_fields_resolve_via_list_endpoint_to_mapper_columns_and_write_routes() {
        // 纯函数：update 只看 where 之前，insert 只看 values 之前。
        let upd_body = vec![(1usize, "update sys_record set user_name = #{userName}".to_string()), (2usize, "where record_id = #{recordId}".to_string())];
        assert_eq!(write_column_line("update", &upd_body, "user_name"), Some(1));
        assert_eq!(write_column_line("update", &upd_body, "record_id"), None, "where-only column is not written by update");
        let ins_body = vec![(1usize, "insert into sys_record (user_id, user_name)".to_string()), (2usize, "values (#{userId}, #{userName})".to_string()), (3usize, "on duplicate key update user_id = #{userId}".to_string())];
        assert_eq!(write_column_line("insert", &ins_body, "user_id"), Some(1));
        assert_eq!(write_column_line("insert", &ins_body, "user_name"), Some(1));
        // 单行 SQL：关键字同一行也按 SET/VALUES 边界截断（不能把 WHERE 中的列算成写列，也不能漏掉同一行的列清单）。
        let one_line_upd = vec![(7usize, "update sys_record set user_name = #{userName}, remark = #{remark} where record_id = #{recordId}".to_string())];
        assert_eq!(write_column_line("update", &one_line_upd, "user_name"), Some(7));
        assert_eq!(write_column_line("update", &one_line_upd, "record_id"), None, "same-line WHERE-only column is not written");
        let one_line_ins = vec![(8usize, "insert into sys_record (user_id, user_name) values (#{userId}, #{userName})".to_string())];
        assert_eq!(write_column_line("insert", &one_line_ins, "user_id"), Some(8));
        assert_eq!(write_column_line("insert", &one_line_ins, "userId"), None, "values binding is not a column list");
        assert_eq!(write_column_line("insert", &[(9usize, "insert into sys_record (user_name) values (#{userName}) on duplicate key update user_id = #{userId}".to_string())], "user_id"), None, "ON DUPLICATE KEY part is not the insert column list");
        // 模板 url 字面量定位列表端点；变量拼接/第三方 URL 不识别。
        let ep = template_row_list_endpoint(REC_LIST_TPL).expect("template list endpoint");
        assert_eq!(ep.route, "/system/record/list");
        assert_eq!(ep.suffix, "/list");
        assert!(template_row_list_endpoint("<script>var url = prefix + \"/list\";</script>").is_none());
        assert!(template_row_list_endpoint("<script>url: \"http://evil.example/list\"</script>").is_none());
        // formatter 的 value 归属：向上找 field；操作列（无 field，先遇到 },）不归属。
        let tpl_lines: Vec<&str> = REC_LIST_TPL.lines().collect();
        let value_line = tpl_lines.iter().position(|l| l.contains("+ value +")).unwrap() + 1;
        assert_eq!(formatter_column_field(REC_LIST_TPL, value_line as u64), Some(("userName".to_string(), value_line - 3)));
        let op_tpl = "columns: [{\n  title: '操作',\n  formatter: function(value, row, index) {\n    return row.userId;\n  }\n}]";
        assert_eq!(formatter_column_field(op_tpl, 4), None);
        let root = record_xml_fixture("xmlrow", REC_XML, REC_LIST_TPL);
        let report = crate::code_intel_tools::chain_candidates_report(&root, 0, Some("xss"), None, None, true, None).unwrap();
        let chains = report["chains"].as_array().unwrap();
        let c = chains.iter().find(|c| c["evidence"]["template_chain"].as_bool() == Some(true) && c["sink"]["file"].as_str().unwrap_or("").ends_with("record/list.html")).expect("record template chain");
        assert_eq!(c["evidence"]["tier"], "heuristic", "row resolution must not promote tier: {c}");
        assert_eq!(c["evidence"]["killed_at"], "reach");
        assert_eq!(c["tier"], "candidate");
        assert_eq!(c["controllability"], "unknown");
        let df = &c["template_dataflow"];
        assert_eq!(df["tier"], "heuristic");
        assert_eq!(df["establishes_confirmed"], false);
        let row = &df["datatable_row"];
        assert_eq!(row["tier"], "heuristic");
        assert_eq!(row["establishes_confirmed"], false);
        assert!(row["variables_attempted"].as_u64().unwrap_or(0) >= 3, "row.userId, row.userName, formatter value: {row}");
        let entries = row["entries"].as_array().unwrap();
        assert!(entries.iter().any(|e| e["field"] == "userId" && e["column"] == "user_id" && e["table"] == "sys_record" && e["statement_kind"] == "xml"), "entries={entries:?}");
        assert!(entries.iter().any(|e| e["field"] == "userName" && e["column"] == "user_name" && e["list_route"] == "/system/record/list"), "entries={entries:?}");
        assert!(entries.iter().any(|e| e["field"] == "userName" && e["formula_value"] == true), "formatter value must resolve through its column field: {entries:?}");
        let vars = df["variables"].as_array().unwrap();
        let u = vars.iter().find(|v| v["kind"] == "datatable_row_field" && v["path"] == "row.userId").expect("row.userId variable");
        assert_eq!(u["resolution"], "datatable_row_field_to_mybatis_column", "{u}");
        assert_eq!(u["table"], "sys_record");
        assert_eq!(u["column"], "user_id");
        assert_eq!(u["template_list_endpoint"]["route"], "/system/record/list");
        assert_eq!(u["template_list_endpoint"]["http_method"], "POST");
        assert_eq!(u["list_service_type"], "IRecordService");
        assert_eq!(u["list_service_method"], "selectRecordList");
        assert_eq!(u["mapper_type"], "RecordMapper");
        assert_eq!(u["mapper_method"], "selectRecordList");
        assert_eq!(u["read"]["statement_id"], "selectRecordList");
        assert_eq!(u["read"]["statement_kind"], "xml");
        assert_eq!(u["read"]["xml_file"], "src/main/resources/mapper/RecordMapper.xml");
        // userId 未写入 resultMap，只能按 camelCase→snake_case 回退（无 resultMap 映射行）；映射行断言放在 userName 上。
        assert!(u["read"]["result_mapping_line"].is_null(), "userId falls back to snake_case, no resultMap mapping line: {u}");
        let ws = u["write"]["write_statements"].as_array().unwrap();
        assert!(ws.iter().any(|s| s["statement_id"] == "insertRecord" && s["kind"] == "insert" && s["column_param_bound"] == true), "{ws:?}");
        assert!(!ws.iter().any(|s| s["statement_id"] == "updateRecord"), "user_id is only in WHERE of update, not SET: {ws:?}");
        let wr: Vec<&str> = u["write"]["write_routes"].as_array().unwrap().iter().map(|r| r["route"].as_str().unwrap_or("")).collect();
        assert!(wr.contains(&"/system/record/add"), "{wr:?}");
        assert!(!wr.contains(&"/system/record/edit"), "user_id not written by update → edit route must not be linked for it: {wr:?}");
        let un = vars.iter().find(|v| v["kind"] == "datatable_row_field" && v["path"] == "row.userName").expect("row.userName variable");
        assert_eq!(un["resolution"], "datatable_row_field_to_mybatis_column");
        assert_eq!(un["column"], "user_name");
        assert_eq!(un["read"]["result_mapping_line"], 5, "userName is mapped by <result> on line 5: {un}");
        let wsn = un["write"]["write_statements"].as_array().unwrap();
        assert!(wsn.iter().any(|s| s["statement_id"] == "insertRecord" && s["kind"] == "insert"), "{wsn:?}");
        assert!(wsn.iter().any(|s| s["statement_id"] == "updateRecord" && s["kind"] == "update" && s["column_param_bound"] == true), "{wsn:?}");
        let wrn: Vec<&str> = un["write"]["write_routes"].as_array().unwrap().iter().map(|r| r["route"].as_str().unwrap_or("")).collect();
        assert!(wrn.contains(&"/system/record/add") && wrn.contains(&"/system/record/edit"), "{wrn:?}");
        let add = un["write"]["write_routes"].as_array().unwrap().iter().find(|r| r["route"] == "/system/record/add").unwrap();
        assert_eq!(add["method_permission_annotation"], true);
        assert_eq!(add["permission_value"], "system:record:add");
        assert_eq!(add["annotation_state"], "covered");
        // 汇总（triage facts 同源）：仍是 heuristic / establishes_confirmed=false；计数分开报账。
        let sum = aggregate_template_dataflow(&[c]);
        assert_eq!(sum["schema"], "template-dataflow-summary/v1");
        assert_eq!(sum["tier"], "heuristic");
        assert_eq!(sum["establishes_confirmed"], false);
        assert!(sum["datatable_row_variables_resolved"].as_u64().unwrap_or(0) >= 3, "{sum}");
        assert_eq!(sum["datatable_row_tables"]["sys_record"], 1);
        assert!(sum["datatable_row_write_routes_total"].as_u64().unwrap_or(0) >= 2);
        assert!(sum["datatable_row_write_routes_with_method_permission_annotation"].as_u64().unwrap_or(0) >= 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn datatable_row_field_not_mapped_stays_unresolved_without_inventing_column() {
        // 模板引用 row.secretNote，但 resultMap 与 SQL 都没有对应列 → 报未解析，不编造路径。
        let tpl = REC_LIST_TPL.replace("row.userId + '\\', '\\' + row.userName", "row.userId + '\\', '\\' + row.secretNote");
        let root = record_xml_fixture("xmlrowneg", REC_XML, &tpl);
        let report = crate::code_intel_tools::chain_candidates_report(&root, 0, Some("xss"), None, None, true, None).unwrap();
        let chains = report["chains"].as_array().unwrap();
        if let Some(c) = chains.iter().find(|c| c["evidence"]["template_chain"].as_bool() == Some(true)) {
            let df = &c["template_dataflow"];
            let vars = df["variables"].as_array().unwrap();
            let bad = vars.iter().find(|v| v["path"] == "row.secretNote");
            if let Some(b) = bad {
                assert_eq!(b["resolution"], "datatable_row_field_not_modelled", "{b}");
                assert!(b.get("column").is_none() || b["column"].is_null(), "must not invent a column: {b}");
                assert!(b["reason"].as_str().unwrap_or("").contains("not_mapped"), "{b}");
            }
            assert_eq!(df["tier"], "heuristic");
            assert_eq!(df["establishes_confirmed"], false);
            assert_eq!(c["evidence"]["tier"], "heuristic");
            let entries = df["datatable_row"]["entries"].as_array().map(|a| a.len()).unwrap_or(0);
            assert_eq!(entries, df["datatable_row"]["variables_resolved"].as_u64().unwrap_or(9) as usize);
        }
        // 模板 url 指向不存在于路由表的端点 → 不解析、不发明读路径。
        let tpl2 = REC_LIST_TPL.replace("system/record", "system/nonexistent");
        let root2 = record_xml_fixture("xmlrowneg2", REC_XML, &tpl2);
        let report2 = crate::code_intel_tools::chain_candidates_report(&root2, 0, Some("xss"), None, None, true, None).unwrap();
        for c in report2["chains"].as_array().unwrap().iter().filter(|c| c["evidence"]["template_chain"].as_bool() == Some(true)) {
            let df = &c["template_dataflow"];
            assert_eq!(df["datatable_row"]["variables_resolved"], 0, "{df}");
            assert!(df["datatable_row"]["entries"].as_array().map(|a| a.is_empty()).unwrap_or(true));
            assert_eq!(c["evidence"]["tier"], "heuristic");
        }
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }

    #[test]
    fn annotation_sql_mapper_resolves_model_read_write_and_stays_heuristic() {
        // 纯函数：注解 SQL 解析器识别 @Select/@Results/@Insert/@Update 的方法名、行号与列映射。
        let stmts = mapper_annotation_statements(REC_ANN_MAPPER);
        let names: Vec<(&str, &str)> = stmts.iter().map(|s| (s.kind.as_str(), s.id.as_str())).collect();
        assert!(names.contains(&("select", "selectRecordById")), "{names:?}");
        assert!(names.contains(&("insert", "insertRecord")), "{names:?}");
        assert!(names.contains(&("update", "updateRecord")), "{names:?}");
        let read = stmts.iter().find(|s| s.id == "selectRecordById").unwrap();
        assert_eq!(read.annotation.name, "Select");
        let maps = annotation_result_columns(&read.siblings);
        assert!(maps.iter().any(|(p, c, _)| p == "remark" && c == "remark"), "{maps:?}");
        let sql_lines = annotation_sql_lines(&read.annotation);
        assert!(sql_lines.iter().any(|(_, l)| l.contains("from sys_record")), "{sql_lines:?}");
        let root = record_ann_fixture("annview");
        let report = crate::code_intel_tools::chain_candidates_report(&root, 0, Some("xss"), None, None, true, None).unwrap();
        let chains = report["chains"].as_array().unwrap();
        let c = chains.iter().find(|c| c["evidence"]["template_chain"].as_bool() == Some(true) && c["sink"]["file"].as_str().unwrap_or("").ends_with("record/view.html")).expect("annotation-sql template chain");
        assert_eq!(c["evidence"]["tier"], "heuristic");
        assert_eq!(c["evidence"]["killed_at"], "reach");
        assert_eq!(c["tier"], "candidate");
        assert_eq!(c["controllability"], "unknown");
        let df = &c["template_dataflow"];
        println!("ANN_DF={df}");
        assert_eq!(df["tier"], "heuristic");
        assert_eq!(df["establishes_confirmed"], false);
        let rp = &df["read_path"];
        assert_eq!(rp["resolved"], true, "annotation SQL read path must resolve: {df}");
        assert_eq!(rp["statement_kind"], "annotation_sql");
        assert_eq!(rp["statement_id"], "selectRecordById");
        assert_eq!(rp["table"], "sys_record");
        assert_eq!(rp["column"], "remark");
        assert_eq!(rp["annotation_name"], "@Select");
        assert_eq!(rp["annotation_line"], 3);
        assert!(rp["xml_file"].is_null(), "annotation path must not claim an XML file: {rp}");
        assert_eq!(rp["result_mapping_line"], 5);
        let ws = df["write_side"]["write_statements"].as_array().unwrap();
        assert!(ws.iter().any(|s| s["statement_id"] == "insertRecord" && s["statement_kind"] == "annotation_sql" && s["annotation_name"] == "@Insert"), "{ws:?}");
        assert!(ws.iter().any(|s| s["statement_id"] == "updateRecord" && s["statement_kind"] == "annotation_sql" && s["column_param_bound"] == true), "{ws:?}");
        let routes: Vec<&str> = df["write_side"]["write_routes"].as_array().unwrap().iter().map(|r| r["route"].as_str().unwrap_or("")).collect();
        assert!(routes.contains(&"/system/record/add") && routes.contains(&"/system/record/edit"), "{routes:?}");
        let edit = df["write_side"]["write_routes"].as_array().unwrap().iter().find(|r| r["route"] == "/system/record/edit").unwrap();
        assert_eq!(edit["permission_value"], "system:record:edit");
        assert_eq!(edit["xss_route_excluded"], true);
        assert_eq!(df["write_side"]["domain_field"]["domain_class"], "Record");
        assert_eq!(df["write_side"]["domain_field"]["xss_constraint_annotation_present"], true, "{df}");
        // triage facts：模板侧数据流汇总仍 heuristic，变量计数来自注解路径。
        let tri = crate::code_intel_tools::triage::audit_triage_report(&root, 0, None).unwrap();
        let td = &tri["facts"]["template_dataflow"];
        assert_eq!(td["tier"], "heuristic");
        assert_eq!(td["establishes_confirmed"], false);
        assert_eq!(td["variables_resolved_to_mybatis"], 1, "{td}");
        assert_eq!(td["tables"]["sys_record"], 1);
        assert_eq!(tri["facts"]["chains"]["by_tier"]["confirmed"], 0);
        let _ = std::fs::remove_dir_all(&root);
    }

}
