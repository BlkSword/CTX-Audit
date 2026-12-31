// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 跨函数值传播：函数级参数摘要 + 沿既有名字级链的保守组合。
//!
//! 这是给已有名字级候选链**补控制证据**的摘要层，不是完整的过程间数据流引擎：
//! 不做完整类型系统/别名或对象建模，也不新建调用边。只回答：从 HTTP handler 的
//! 请求数据形参出发，沿该候选链已有的函数步骤，能否由赋值/纯变换/函数摘要证明
//! 请求载荷到达 sink 的可注入实参？
//!
//! 重载消歧（有限）：名字级调用图本身不解析重载；摘要层先用调用点实参个数缩小候选，
//! 仅当同语言、同形参个数的定义不止一个时才尝试静态类型消歧，且只限 Java：从调用点
//! 字面量、`new`、强转、已声明的简单局部变量/形参（含 `byte[]` 等数组类型）、数组下标
//! 与少数常见返回类型（如 `HttpServletResponse.getOutputStream()` → ServletOutputStream，
//! 按保守子类型表兼容 OutputStream）推断实参类型，与候选定义规范化后的形参类型逐一
//! 比对；恰有一个候选在每个调用点都命中链上锚定定义才继续。类型未知、候选形参无类型、
//! 命中 0 个或多个、调用点不属于同一锚定定义、或非 Java 重载，一律保持歧义拒绝。
//! 这只减少 `ambiguous_overloaded_callee`，不改变“仅同函数严格证明才可 confirmed”的口径。
//!
//! 明确的不传播规则（宁缺勿假）：
//! - 未知库 API 的返回值不继承实参污点（只有纯变换白名单和项目内真实函数定义可传播）；
//! - HTTP 客户端响应体（sendGet/sendPost/httpGet/… 等，无论是已知实现还是未知库调用）不传播；
//! - 数值/布尔派生（`.length`/`.size()`/`.isEmpty()`/`.hashCode()`、顶层比较/逻辑/算术）不是可注入载荷；
//! - 净化器名字（encode/escape/htmlEscape/escapeHtml/sanitize/clean/…）一律截断，即使项目里定义了同名函数；
//! - `new` 表达式（对象构造）与 getter/未知方法调用不传播；
//! - `param→field/store` 摘要只记录『某函数把形参派生值写进了字段/成员』这一事实，
//!   不跨函数传递（无字段/别名建模）；也不拿它或摘要证明升 confirmed。
//!
//! 结果分级：本模块得到的 proof.kind = `interproc_request_param_summary`，
//! `confirmation_eligible=false`。它把控制阶段从『名字级 unknown』升级为『有函数摘要证据的
//! parameter_mapped』，但 confirmed 仍只接受同一 handler 函数体内的 `intraproc_request_param_def_use`。

use super::chain::chain_language_of;
use super::chain_scan::{ident_char, request_params_of, sink_control_args, split_top_args, strip_string_literals, taint_ident_value_use, taint_preserving_call};
use super::probe::definitions_multi;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_SUMMARY_DEPTH: usize = 6;
const MAX_EXPR_DEPTH: usize = 12;
const MAX_STATES: usize = 24;

pub(crate) const INTERPROC_PROOF_KIND: &str = "interproc_request_param_summary";

#[derive(Clone, Debug)]
pub(crate) struct InterprocProof {
    pub value: Value,
}

#[derive(Clone, Debug)]
pub(crate) struct InterprocReject {
    pub reason: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub(crate) enum InterprocOutcome {
    Proved(InterprocProof),
    Rejected(InterprocReject),
    NotApplicable(&'static str),
}

#[derive(Clone, Copy, Debug)]
struct FnSpan {
    sig: usize,
    sig_end: usize,
    last: usize,
}

#[derive(Clone)]
struct Node {
    fi: usize,
    sig0: usize,
    name: String,
}

#[derive(Clone)]
struct State {
    taint: BTreeSet<String>,
    hops: Vec<Value>,
}

/// 参数声明拆成（规范化类型, 形参名）；动态语言无类型时类型为空串。
fn parse_param_type_and_name(raw: &str) -> Option<(String, String)> {
    let mut t = raw.trim();
    if t.is_empty() { return None; }
    loop {
        t = t.trim_start();
        if let Some(rest) = t.strip_prefix('@') {
            let mut end = 0usize;
            let mut depth = 0i32;
            let mut quote: Option<char> = None;
            for (i, c) in rest.char_indices() {
                if let Some(q) = quote { if c == q { quote = None; } continue; }
                match c {
                    '"' | '\'' => { quote = Some(c); }
                    '(' => depth += 1,
                    ')' => { depth -= 1; if depth == 0 { end = i + 1; break; } }
                    c if depth == 0 && c.is_whitespace() => { end = i; break; }
                    _ => {}
                }
            }
            if end == 0 { end = rest.len(); }
            t = &rest[end..];
            continue;
        }
        break;
    }
    let t = t.split('=').next().unwrap_or(t).trim();
    let t: String = t.chars().filter(|c| !matches!(c, '(' | ')' | ',' | ';')).collect();
    let toks: Vec<&str> = t.split_whitespace().collect();
    let last = toks.last()?;
    let nm = last.trim_matches(|c: char| c == '*' || c == '&');
    if nm.is_empty() || !nm.chars().all(ident_char) { return None; }
    let mut rest: Vec<&str> = toks[..toks.len() - 1].to_vec();
    while matches!(rest.first().copied(), Some("final") | Some("volatile") | Some("transient")) {
        rest.remove(0);
    }
    let ty = if rest.is_empty() { String::new() } else { normalize_type(&rest.join(" ")) };
    Some((ty, nm.to_string()))
}

/// 简单类型名规范化：去空白/泛型实参/包前缀；String... 视作 String[]；byte [] 同 byte[]。
fn normalize_type(raw: &str) -> String {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() { return String::new(); }
    let mut base = String::new();
    let mut depth = 0i32;
    for c in compact.chars() {
        match c {
            '<' => depth += 1,
            '>' => { if depth > 0 { depth -= 1; } }
            _ if depth == 0 => base.push(c),
            _ => {}
        }
    }
    let mut suffix = String::new();
    let mut core = base.as_str();
    loop {
        if let Some(rest) = core.strip_suffix("...") {
            suffix.push_str("[]");
            core = rest;
        } else if let Some(rest) = core.strip_suffix("[]") {
            suffix.push_str("[]");
            core = rest;
        } else {
            break;
        }
    }
    let simple = core.rsplit('.').next().unwrap_or(core);
    if simple.is_empty() { return String::new(); }
    format!("{simple}{suffix}")
}

fn is_java_type_token(t: &str) -> bool {
    if t.is_empty() { return false; }
    let prim = ["byte", "short", "int", "long", "float", "double", "boolean", "char"];
    let simple = normalize_type(t);
    if simple.is_empty() { return false; }
    let base = simple.trim_end_matches("[]");
    prim.contains(&base) || base.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
}

/// 已知的静态返回类型（仅常见 Servlet/JDK 对象方法；未知一律 None，不猜）。
fn known_return_type(recv_type: &str, method: &str) -> Option<&'static str> {
    let r = normalize_type(recv_type);
    let base = r.trim_end_matches("[]");
    match (base, method) {
        ("HttpServletResponse", "getOutputStream") | ("ServletResponse", "getOutputStream") => Some("ServletOutputStream"),
        ("HttpServletResponse", "getWriter") | ("ServletResponse", "getWriter") => Some("PrintWriter"),
        ("ServletRequest", "getInputStream") | ("HttpServletRequest", "getInputStream") => Some("ServletInputStream"),
        _ => None,
    }
}

/// 保守的子类型关系（只列常见 JDK/Servlet 父子，不做完整继承图建模）。
fn known_subtype(actual: &str, expected: &str) -> bool {
    if actual == expected { return true; }
    const PAIRS: [(&str, &str); 12] = [
        ("ServletOutputStream", "OutputStream"),
        ("FileOutputStream", "OutputStream"),
        ("ByteArrayOutputStream", "OutputStream"),
        ("FilterOutputStream", "OutputStream"),
        ("ObjectOutputStream", "OutputStream"),
        ("PrintWriter", "Writer"),
        ("StringWriter", "Writer"),
        ("ServletInputStream", "InputStream"),
        ("FileInputStream", "InputStream"),
        ("ByteArrayInputStream", "InputStream"),
        ("HttpServletResponse", "ServletResponse"),
        ("HttpServletRequest", "ServletRequest"),
    ];
    PAIRS.iter().any(|(a, b)| *a == actual && *b == expected)
}

fn type_compatible(actual: &str, expected: &str) -> bool {
    let a = normalize_type(actual);
    let e = normalize_type(expected);
    if a.is_empty() || e.is_empty() { return false; }
    if a == e { return true; }
    // Object 是任何引用类型（含数组）的父类型：Object 形参与更具体形参同时命中时保持歧义。
    if e == "Object" {
        let prim = ["byte", "short", "int", "long", "float", "double", "boolean", "char"];
        return a.ends_with("[]") || !prim.contains(&a.as_str());
    }
    if a.ends_with("[]") || e.ends_with("[]") { return false; }
    known_subtype(&a, &e)
}

/// 从调用点的实参表达式推断静态类型：只认字面量、new、强转、已声明的局部变量/形参、
/// 数组下标与上表的常见返回类型；其余返回 None（未知不参与消歧）。
fn infer_arg_type(expr: &str, env: &HashMap<String, String>) -> Option<String> {
    let mut e = expr.trim();
    loop {
        let s = e.trim();
        if s.starts_with('(') {
            if let Some(close) = matching_close(s, 0) {
                if close == s.len() - 1 { e = &s[1..close]; continue; }
                let inner = s[1..close].trim();
                let rest = s[close + 1..].trim();
                if !rest.is_empty() && is_java_type_token(inner) && !inner.contains(' ') {
                    return Some(normalize_type(inner));
                }
            }
        }
        break;
    }
    let e = e.trim();
    if e.is_empty() { return None; }
    if e.starts_with('"') && e.ends_with('"') && e.len() >= 2 { return Some("String".to_string()); }
    if e.starts_with('\'') && e.ends_with('\'') && e.len() >= 2 { return Some("char".to_string()); }
    if e == "true" || e == "false" { return Some("boolean".to_string()); }
    if e.starts_with("new ") {
        let rest = e[4..].trim_start();
        let mut ty = String::new();
        for c in rest.chars() {
            if c.is_alphanumeric() || c == '_' || c == '$' || c == '.' { ty.push(c); } else { break; }
        }
        if ty.is_empty() { return None; }
        let is_array = rest[ty.len()..].trim_start().starts_with('[');
        let base = normalize_type(&ty);
        if base.is_empty() { return None; }
        return Some(if is_array { format!("{base}[]") } else { base });
    }
    // 链式/单次方法调用：仅接收者为已声明简单变量且返回类型在已知表中。
    if e.ends_with(')') {
        if let Some(open) = matching_open_at_end(e) {
            let before = e[..open].trim_end();
            let mut start = before.len();
            while start > 0 {
                let ch = before[..start].chars().next_back().unwrap();
                if ident_char(ch) { start -= ch.len_utf8(); } else { break; }
            }
            let name = &before[start..];
            let recv = before[..start].trim_end();
            if !name.is_empty() && recv.ends_with('.') {
                let recv = recv[..recv.len() - 1].trim_end();
                let rt = env.get(recv)?;
                return known_return_type(rt, name).map(|s| s.to_string());
            }
        }
        return None;
    }
    // 数组下标：数组元素的简单类型（byte[] → byte）。
    if e.ends_with(']') {
        if let Some(open) = e.rfind('[') {
            if open > 0 {
                let base = e[..open].trim();
                if !base.is_empty() && base.chars().all(ident_char) {
                    let ty = env.get(base)?;
                    if let Some(elem) = ty.strip_suffix("[]") { return Some(elem.to_string()); }
                }
            }
        }
        return None;
    }
    if e.chars().all(ident_char) { return env.get(e).cloned(); }
    None
}

/// 更新局部静态类型环境：仅声明/赋值的简单局部变量；成员写、带下标的写不跟踪。
fn update_local_type(env: &mut HashMap<String, String>, lhs: &str, rhs: &str) -> bool {
    let lhs = lhs.trim();
    if lhs.is_empty() || lhs.contains('.') || lhs.contains('(') { return false; }
    let name: String = lhs.chars().rev().take_while(|c| ident_char(*c)).collect::<Vec<_>>().into_iter().rev().collect();
    if name.is_empty() || matches!(name.as_str(), "if" | "for" | "while" | "switch" | "catch" | "return" | "throw" | "else") { return false; }
    let prefix = lhs[..lhs.len() - name.len()].trim();
    if prefix.is_empty() {
        // 无声明类型的赋值：已知则更新（仅当新类型兼容时保留更强声明类型），未知则移除。
        match infer_arg_type(rhs, env) {
            Some(t) => {
                let keep = env.get(&name).map(|old| type_compatible(&t, old)).unwrap_or(false);
                if !keep { env.insert(name, t); }
            }
            None => { /* 保留已声明类型（静态语言），不因未知右值抹掉 */ }
        }
        return true;
    }
    let mut decl = prefix;
    loop {
        let first = decl.split_whitespace().next().unwrap_or("");
        if matches!(first, "final" | "volatile" | "transient") {
            decl = decl[first.len()..].trim_start();
            continue;
        }
        break;
    }
    if decl.is_empty() { return false; }
    // 形如 `String tableName` / `byte[] data` / `List<Foo> xs`；前缀必须至少有一个类型记号。
    // 下标写（`arr[i] = ...` 的 lhs 前缀为 `arr[`）不是声明：normalize_type 后不是合法类型记号，被拒。
    let ty = normalize_type(decl);
    if ty.is_empty() || !is_java_type_token(&ty) { return false; }
    if decl.contains('[') && ty.matches("[]").count() == 0 { return false; }
    env.insert(name, ty);
    true
}
/// 类型唯一消歧：所有实参类型都已知、每个候选形参类型个数相同且全部兼容时，恰有一个候选才返回其下标。
fn choose_overload_by_types(cands: &[(usize, usize, Vec<String>)], arg_types: &[Option<String>]) -> Option<usize> {
    if arg_types.is_empty() || arg_types.iter().any(|t| t.as_deref().map(|s| s.is_empty()).unwrap_or(true)) { return None; }
    let mut hit: Vec<usize> = Vec::new();
    for (idx, (_, _, ptypes)) in cands.iter().enumerate() {
        if ptypes.len() != arg_types.len() || ptypes.iter().any(|t| t.is_empty()) { continue; }
        let ok = arg_types.iter().enumerate().all(|(i, actual)| {
            actual.as_deref().map(|a| type_compatible(a, &ptypes[i])).unwrap_or(false)
        });
        if ok { hit.push(idx); }
    }
    if hit.len() == 1 { Some(hit[0]) } else { None }
}

fn short(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn matching_close(code: &str, open: usize) -> Option<usize> {
    let bytes = code.as_bytes();
    if bytes.get(open).copied() != Some(b'(') { return None; }
    let mut depth = 0i32;
    for (i, c) in code[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => { depth -= 1; if depth == 0 { return Some(open + i); } }
            _ => {}
        }
    }
    None
}

fn unwrap_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if !t.starts_with('(') { return t; }
        if let Some(close) = matching_close(t, 0) {
            if close == t.len() - 1 { s = &t[1..close]; continue; }
        }
        return t;
    }
}

fn sig_end_of(lines: &[&str], start: usize, limit: usize) -> usize {
    let mut depth = 0i32;
    let mut seen = false;
    for i in start..limit.min(lines.len()).min(start + 30) {
        for c in lines[i].chars() {
            match c {
                '(' => { depth += 1; seen = true; }
                ')' => depth -= 1,
                _ => {}
            }
        }
        if seen && depth <= 0 { return i; }
    }
    start
}

fn body_last(lines: &[&str], start: usize, limit: usize, sig_end: usize) -> usize {
    let mut depth = 0i32;
    let mut seen = false;
    let mut last = sig_end;
    for i in start..limit.min(lines.len()) {
        for c in lines[i].chars() {
            match c {
                '{' => { depth += 1; seen = true; }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if seen {
            last = i;
            if depth <= 0 { break; }
        } else if i >= sig_end && lines[i].trim().ends_with(';') {
            return i;
        }
    }
    last
}

/// 仅同语言同名字的函数摘要才可信；跨语言同名不是同一个名字解析域。
fn same_language(a: &str, b: &str) -> bool { chain_language_of(a) == chain_language_of(b) }

fn is_sanitizer_name(name: &str) -> bool {
    const SAN: [&str; 12] = ["encode", "escape", "htmlEscape", "escapeHtml", "escapeJava", "escapeXml", "sanitize", "encodeURIComponent", "encodeURI", "clean", "percentEncode", "urlEncode"];
    SAN.contains(&name)
}

fn split_assignment(line: &str) -> Option<(String, String, bool)> {
    let s = line.trim().trim_end_matches(';');
    let bytes = s.as_bytes();
    let mut quote = false;
    let mut esc = false;
    let mut depth = 0i32;
    for (bi, ch) in s.char_indices() {
        if quote {
            if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' || ch == '\'' { quote = false; }
            continue;
        }
        if ch == '"' || ch == '\'' { quote = true; continue; }
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '=' if depth == 0 => {
                let prev = if bi == 0 { b' ' } else { bytes[bi - 1] };
                let next = bytes.get(bi + 1).copied().unwrap_or(b' ');
                let plus = prev == b'+';
                if plus {
                    return Some((s[..bi - 1].trim().to_string(), s[bi + 1..].trim().to_string(), true));
                }
                if matches!(prev, b'=' | b'!' | b'<' | b'>') || next == b'=' || next == b'>' { continue; }
                return Some((s[..bi].trim().to_string(), s[bi + 1..].trim().to_string(), false));
            }
            _ => {}
        }
    }
    None
}

/// 单行方法定义（`public String f(String s) { String v = s; return v; }`）常被主定义抽取器
/// 以“同行含 `=`”排除；摘要层独立识别这类定义，只用于函数摘要，不改名字级调用图。
fn single_line_java_method(t: &str) -> Option<String> {
    if !t.contains('{') || !t.trim_end().ends_with('}') { return None; }
    if t.starts_with('@') || t.starts_with('}') || t.contains("=>") { return None; }
    let open = t.find('(')?;
    let before = t[..open].trim_end();
    if before.contains('=') || before.contains(';') || before.contains('.') { return None; }
    let parts: Vec<&str> = before.split_whitespace().collect();
    if parts.len() < 2 { return None; }
    if matches!(parts[0], "if" | "else" | "for" | "while" | "do" | "switch" | "try" | "catch" | "finally" | "return" | "throw" | "new" | "case" | "assert" | "class" | "interface" | "enum" | "record" | "package" | "import" | "extends" | "implements" | "synchronized" | "this" | "super") { return None; }
    let name = parts.last().copied().unwrap_or("");
    if name.is_empty() || !name.chars().all(ident_char) || name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) { return None; }
    const KW: [&str; 12] = ["if", "for", "while", "switch", "catch", "return", "throw", "else", "try", "do", "case", "new"];
    if KW.contains(&name) { return None; }
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut close: Option<usize> = None;
    for (i, c) in t[open..].char_indices() {
        if let Some(q) = quote { if esc { esc = false; } else if c == '\\' { esc = true; } else if c == q { quote = None; } continue; }
        match c { '"' | '\'' => quote = Some(c), '(' => depth += 1, ')' => { depth -= 1; if depth == 0 { close = Some(open + i); break; } }, _ => {} }
    }
    let close = close?;
    let rest = t[close + 1..].trim();
    if !rest.starts_with('{') { return None; }
    Some(name.to_string())
}

pub(crate) struct InterprocAnalyzer<'a> {
    files: &'a [(String, String)],
    lines: Vec<Vec<&'a str>>,
    spans: Vec<Vec<(String, FnSpan)>>,
    by_name: HashMap<String, Vec<(usize, usize)>>,
    memo: HashMap<String, bool>,
    visiting: HashSet<String>,
    trace: Vec<Value>,
    blocked: Vec<(&'static str, String)>,
    return_rejections: HashMap<String, (&'static str, String)>,
    /// 当前函数的局部静态类型环境（只服务重载消歧；遇到未知右值时移除，不猜）。
    types: HashMap<String, String>,
}

impl<'a> InterprocAnalyzer<'a> {
    pub(crate) fn new(files: &'a [(String, String)]) -> Self {
        let mut lines: Vec<Vec<&'a str>> = Vec::with_capacity(files.len());
        let mut spans: Vec<Vec<(String, FnSpan)>> = Vec::with_capacity(files.len());
        let mut by_name: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
        for (fi, (path, content)) in files.iter().enumerate() {
            let ls: Vec<&str> = content.lines().collect();
            let lang = chain_language_of(path);
            let mut defs = if matches!(lang, "java" | "js" | "ts" | "py" | "go" | "c") { definitions_multi(content, lang) } else { Vec::new() };
            defs.sort_by_key(|(_, l)| *l);
            defs.dedup_by(|a, b| a.1 == b.1);
            if lang == "java" {
                for (li, raw) in ls.iter().enumerate() {
                    let t = raw.trim();
                    if t.is_empty() || t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") { continue; }
                    if defs.iter().any(|(_, l)| *l as usize == li + 1) { continue; }
                    if let Some(name) = single_line_java_method(t) { defs.push((name, (li + 1) as u32)); }
                }
                defs.sort_by_key(|(_, l)| *l);
                defs.dedup_by(|a, b| a.1 == b.1);
            }
            let mut fs: Vec<(String, FnSpan)> = Vec::new();
            for (i, (name, l1)) in defs.iter().enumerate() {
                if *l1 == 0 { continue; }
                let start = (*l1 - 1) as usize;
                if start >= ls.len() { continue; }
                let limit = defs.get(i + 1).map(|(_, nl)| (*nl).saturating_sub(1) as usize).unwrap_or(ls.len()).max(start + 1);
                let sig_end = sig_end_of(&ls, start, limit);
                let last = body_last(&ls, start, limit, sig_end);
                fs.push((name.clone(), FnSpan { sig: start, sig_end, last }));
                by_name.entry(name.clone()).or_default().push((fi, start));
            }
            lines.push(ls);
            spans.push(fs);
        }
        InterprocAnalyzer { files, lines, spans, by_name, memo: HashMap::new(), visiting: HashSet::new(), trace: Vec::new(), blocked: Vec::new(), return_rejections: HashMap::new(), types: HashMap::new() }
    }

    fn span_at(&self, fi: usize, sig0: usize) -> Option<FnSpan> {
        self.spans.get(fi).and_then(|v| v.iter().find(|(_, s)| s.sig == sig0).map(|(_, s)| *s))
    }

    /// 形参表解析（不受注解/字符串中的括号干扰）：从定义行首个 '(' 起的顶层配对 ')'。
    fn sig_open_close(&self, fi: usize, sig0: usize) -> Option<(usize, String)> {
        let span = self.span_at(fi, sig0)?;
        let text = self.signature_text(fi, sig0);
        let mut depth = 0i32; let mut quote: Option<char> = None; let mut esc = false; let mut open: Option<usize> = None;
        for (i, c) in text.char_indices() {
            if let Some(q) = quote { if esc { esc = false; } else if c == '\\' { esc = true; } else if c == q { quote = None; } continue; }
            match c { '"' | '\'' => quote = Some(c), '(' => { if open.is_none() { open = Some(i); } depth += 1; }, ')' => { depth -= 1; if depth == 0 { if let Some(o) = open { return Some((o, text[o + 1..i].to_string())); } } }, _ => {} }
        }
        let _ = span;
        None
    }

    /// 取形参名列表；带注解形参如 `@PathVariable("x") String table` 也能解析（剥注解+括号）。
    fn clean_param_names(&self, fi: usize, sig0: usize) -> Vec<String> {
        let Some((_, inner)) = self.sig_open_close(fi, sig0) else { return Vec::new() };
        let mut names = Vec::new();
        for raw in super::chain_scan::split_signature_args(&inner) {
            let mut t = raw.trim();
            if t.is_empty() { continue; }
            // 剥前导注解（含其括号中的参数/字符串）与 final 等修饰符。
            loop {
                t = t.trim_start();
                if let Some(rest) = t.strip_prefix('@') {
                    let mut end = 0usize; let mut depth = 0i32; let mut quote: Option<char> = None;
                    for (i, c) in rest.char_indices() {
                        if let Some(q) = quote { if c == q { quote = None; } continue; }
                        match c { '"' | '\'' => { quote = Some(c); }, '(' => depth += 1, ')' => { depth -= 1; if depth == 0 { end = i + 1; break; } }, c if depth == 0 && c.is_whitespace() => { end = i; break; }, _ => {} }
                    }
                    if end == 0 { end = rest.len(); }
                    t = &rest[end..];
                    continue;
                }
                break;
            }
            let t = t.split('=').next().unwrap_or(t).trim(); // Python 默认值 / Java 注解已剥
            let t: String = t.chars().filter(|c| !matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';')).collect();
            let toks: Vec<&str> = t.split_whitespace().collect();
            if let Some(last) = toks.last() {
                let nm = last.trim_matches(|c: char| c == '*' || c == '&');
                if !nm.is_empty() && nm.chars().all(ident_char) { names.push(nm.to_string()); }
            }
        }
        names
    }

    /// 形参的（规范化类型, 名）；无类型时为 None。
    fn param_types(&self, fi: usize, sig0: usize) -> Vec<(Option<String>, String)> {
        let Some((_, inner)) = self.sig_open_close(fi, sig0) else { return Vec::new() };
        let mut out = Vec::new();
        for raw in super::chain_scan::split_signature_args(&inner) {
            if let Some((ty, nm)) = parse_param_type_and_name(&raw) {
                out.push((if ty.is_empty() { None } else { Some(ty) }, nm));
            }
        }
        out
    }

    /// 形参名对应的静态类型表（只含已知类型）。
    fn param_type_env(&self, fi: usize, sig0: usize) -> HashMap<String, String> {
        let mut env = HashMap::new();
        for (ty, nm) in self.param_types(fi, sig0) { if let Some(t) = ty { env.insert(nm, t); } }
        env
    }

    /// 只扫声明/赋值的轻量类型环境：从函数头到 up_to（0-based 行，不含该行）。
    fn locals_types(&self, fi: usize, sig0: usize, up_to: usize) -> HashMap<String, String> {
        let Some(span) = self.span_at(fi, sig0) else { return HashMap::new() };
        let mut env = self.param_type_env(fi, sig0);
        let stop = up_to.min(span.last + 1);
        for li in span.sig_end..stop {
            let orig = self.lines.get(fi).and_then(|l| l.get(li)).copied().unwrap_or("");
            let line: &str = if li == span.sig_end {
                match orig.find('{') { Some(pos) => &orig[pos + 1..], None => continue }
            } else { orig };
            for part in line.split(';') {
                let pt = part.trim();
                if pt.is_empty() || pt.starts_with("//") || pt.starts_with('*') || pt.starts_with("/*") { continue; }
                let Some((lhs, rhs, _plus)) = split_assignment(pt) else { continue; };
                if !update_local_type(&mut env, lhs.trim(), &rhs) { continue; }
            }
        }
        env
    }
    fn signature_text(&self, fi: usize, sig0: usize) -> String {
        let Some(span) = self.span_at(fi, sig0) else { return String::new(); };
        let max = span.sig_end.min(span.last).min(self.lines.get(fi).map(|l| l.len().saturating_sub(1)).unwrap_or(0));
        (span.sig..=max).filter_map(|i| self.lines[fi].get(i).copied()).collect::<Vec<_>>().join(" ")
    }

    fn param_names(&self, fi: usize, sig0: usize) -> Vec<String> { self.clean_param_names(fi, sig0) }

    fn local_taint(&mut self, fi: usize, sig0: usize, initial: &BTreeSet<String>, up_to: usize) -> BTreeSet<String> {
        self.simulate(fi, sig0, initial, Some(up_to), false, 0).0
    }

    /// 顺序行走函数体（may-taint，分支内的赋值视为可能执行）；返回（结束时污点集, 是否有污点 return）。
    fn simulate(&mut self, fi: usize, sig0: usize, initial: &BTreeSet<String>, up_to: Option<usize>, want_return: bool, depth: usize) -> (BTreeSet<String>, bool) {
        let Some(span) = self.span_at(fi, sig0) else { return (initial.clone(), false); };
        let stop = up_to.map(|u| u.min(span.last + 1)).unwrap_or(span.last + 1);
        let mut taint = initial.clone();
        let mut tyenv = self.param_type_env(fi, sig0);
        let mut found_return = false;
        // 单行函数体（`... { String v = s; return v; }`）不是每条语句一行：按 `;` 拆成伪语句。
        // 只拆物理行，不处理字符串里的分号（字符串字面量中的 `;` 拆分后仍是字面量片段，不会引入污点）。
        let mut pseudo: Vec<(usize, String)> = Vec::new();
        for li in span.sig_end..stop {
            let orig = self.lines.get(fi).and_then(|l| l.get(li)).copied().unwrap_or("");
            // 单行方法：函数体跟签名在同一物理行，从该行第一个 `{` 之后的文本开始扫描。
            let line: &str = if li == span.sig_end {
                match orig.find('{') { Some(pos) => &orig[pos + 1..], None => continue }
            } else { orig };
            for part in line.split(';') {
                let pt = part.trim();
                if !pt.is_empty() { pseudo.push((li, pt.to_string())); }
            }
        }
        for (i, raw) in pseudo {
            let t = raw.trim();
            if t.is_empty() || t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") { continue; }
            if want_return && t.starts_with("return") && (t.len() == 6 || !t[6..].chars().next().map(|c| ident_char(c)).unwrap_or(false)) {
                let body = t[6..].trim().trim_end_matches(';').trim();
                if !body.is_empty() {
                    self.types = tyenv.clone();
                    if self.eval_expr(body, &taint, fi, depth + 1) { found_return = true; }
                    else if mentions_taint(body, &taint) { record_blocked(&mut self.blocked, body); }
                }
                continue;
            }
            let Some((lhs, rhs, plus)) = split_assignment(t) else { continue; };
            let lhs_t = lhs.trim();
            let name: String = lhs_t.chars().rev().take_while(|c| ident_char(*c)).collect::<Vec<_>>().into_iter().rev().collect();
            if name.is_empty() || matches!(name.as_str(), "if" | "for" | "while" | "switch" | "catch") { continue; }
            let before = &lhs_t[..lhs_t.len().saturating_sub(name.len())];
            let bt = before.trim_end();
            // 局部数组声明 `byte[] data = ...` 的 `bt` 以 `[]` 结尾：左值是变量本身，不是下标/成员写。
            let type_array_lhs = bt.trim_end().ends_with("[]");
            let member = bt.ends_with('.') || (bt.ends_with(']') && !type_array_lhs);
            if member {
                if bt.ends_with(']') { continue; }
                // 字段/成员写只做事实记录：绝不能把成员名加入局部污点集，否则 `this.x = s; return x;`
                // 会把碰巧同名的局部变量/字段读误当形参派生。字段/别名建模不在摘要语义内。
                self.types = tyenv.clone();
                let rhs_t = self.eval_expr(&rhs, &taint, fi, depth + 1);
                if rhs_t {
                    let dup = self.trace.iter().any(|x| x["kind"] == "param_to_field_store" && x["target"] == short(lhs_t, 80) && x["expr"] == short(&rhs, 100) && x["line"] == i + 1);
                    if !dup { self.trace.push(json!({"kind": "param_to_field_store", "file": self.files[fi].0.clone(), "line": i + 1, "target": short(lhs_t, 80), "expr": short(&rhs, 100)})); }
                }
                continue;
            }
            let _ = type_array_lhs;
            if bt.contains('.') || bt.contains(')') { continue; }
            self.types = tyenv.clone();
            let rhs_t = self.eval_expr(&rhs, &taint, fi, depth + 1);
            let _ = update_local_type(&mut tyenv, lhs_t, &rhs);
            if rhs_t || (plus && taint.contains(&name)) {
                taint.insert(name);
            } else if !plus {
                if mentions_taint(&rhs, &taint) { record_blocked(&mut self.blocked, &rhs); }
                taint.remove(&name);
            }
        }
        (taint, found_return)
    }

    fn tainted_return(&mut self, fi: usize, sig0: usize, tainted_params: &BTreeSet<String>, depth: usize) -> bool {
        if depth > MAX_SUMMARY_DEPTH { return false; }
        if let Some((name_, _)) = self.spans.get(fi).and_then(|v| v.iter().find(|(_, s)| s.sig == sig0)) {
            if is_sanitizer_name(name_) { return false; }
        }
        if self.span_at(fi, sig0).is_none() { return false; }
        let key = format!("{}:{}:{}", fi, sig0, tainted_params.iter().cloned().collect::<Vec<_>>().join(","));
        if let Some(v) = self.memo.get(&key) {
            let hit = *v;
            if hit {
                let name = self.spans[fi].iter().find(|(_, s)| s.sig == sig0).map(|(n, _)| n.clone()).unwrap_or_default();
                if !self.trace.iter().any(|t| t["kind"] == "param_to_return" && t["function"] == name) {
                    self.trace.push(json!({"kind": "param_to_return", "function": name, "file": self.files[fi].0.clone(), "line": sig0 + 1, "tainted_params": tainted_params.iter().cloned().collect::<Vec<_>>()}));
                }
            }
            return hit;
        }
        if !self.visiting.insert(key.clone()) { return false; }
        let saved_blocked = std::mem::take(&mut self.blocked);
        let (_, found) = self.simulate(fi, sig0, tainted_params, None, true, depth);
        let inner_blocked = std::mem::take(&mut self.blocked);
        self.blocked = saved_blocked;
        self.visiting.remove(&key);
        self.memo.insert(key.clone(), found);
        if !found {
            let reason = inner_blocked.first().map(|(r, _)| *r).unwrap_or("no_tainted_return_value");
            let detail = inner_blocked.first().map(|(_, d)| d.clone()).unwrap_or_default();
            self.return_rejections.insert(key.clone(), (reason, detail));
        }
        if found {
            let name = self.spans[fi].iter().find(|(_, s)| s.sig == sig0).map(|(n, _)| n.clone()).unwrap_or_default();
            self.trace.push(json!({"kind": "param_to_return", "function": name, "file": self.files[fi].0.clone(), "line": sig0 + 1, "tainted_params": tainted_params.iter().cloned().collect::<Vec<_>>()}));
        }
        found
    }

    fn eval_expr(&mut self, expr: &str, taint: &BTreeSet<String>, fi: usize, depth: usize) -> bool {
        if depth > MAX_EXPR_DEPTH { return false; }
        let stripped = strip_string_literals(expr);
        let mut code = stripped.trim().trim_end_matches(';').trim();
        if code.is_empty() { return false; }
        code = unwrap_parens(code);
        if code.is_empty() { return false; }
        if taint.contains(code) { return true; }
        let tenv = self.types.clone();
        if code.starts_with("new ") || code.starts_with("new(") { return false; }
        // 顶层运算符分类：逻辑/比较/算术结果是数值或布尔，不传播；`+` 视作字符串拼接。
        // 用 char_indices 扫描（不能用字节下标切片，中文注释/非 ASCII 源码会造成边界错误）。
        let mut depth_p = 0i32;
        let mut it = code.char_indices().peekable();
        while let Some((i, c)) = it.next() {
            match c {
                '(' | '[' | '{' => depth_p += 1,
                ')' | ']' | '}' => depth_p -= 1,
                _ => {}
            }
            if depth_p == 0 {
                let rest = &code[i..];
                if rest.starts_with("==") || rest.starts_with("!=") || rest.starts_with("<=") || rest.starts_with(">=") || rest.starts_with("&&") || rest.starts_with("||") { return false; }
                if rest.starts_with("->") || rest.starts_with("=>") { let _ = it.next(); continue; }
                if c == '?' {
                    let after = &code[i + c.len_utf8()..];
                    if let Some(rel) = top_level_char(after, ':') {
                        let a = after[..rel].trim(); let bb = after[rel + 1..].trim();
                        return self.eval_expr(a, taint, fi, depth + 1) || self.eval_expr(bb, taint, fi, depth + 1);
                    }
                    return false;
                }
                if c == '+' && i > 0 {
                    let left = code[..i].trim(); let right = code[i + c.len_utf8()..].trim();
                    if right.is_empty() { return false; }
                    return self.eval_expr(left, taint, fi, depth + 1) || self.eval_expr(right, taint, fi, depth + 1);
                }
                if matches!(c, '-' | '*' | '/' | '%' | '<' | '>' | '&' | '|' | '^' | '!') && i > 0 { return false; }
                if c == '=' { return false; }
            }
        }
        let trimmed = code.trim();
        if trimmed.ends_with(')') {
            if let Some(open) = matching_open_at_end(trimmed) {
                let mut end = open;
                while end > 0 && trimmed.as_bytes()[end - 1].is_ascii_whitespace() { end -= 1; }
                let mut start = end;
                while start > 0 {
                    let ch = trimmed[..start].chars().next_back().unwrap();
                    if ident_char(ch) { start -= ch.len_utf8(); } else { break; }
                }
                if start == end { return false; }
                let name = &trimmed[start..end];
                let before = trimmed[..start].trim_end();
                let receiver: Option<&str> = if before.ends_with('.') { Some(before[..before.len() - 1].trim_end()) } else { None };
                let args = &trimmed[open + 1..trimmed.len() - 1];
                let arg_parts: Vec<&str> = split_top_args(args).into_iter().map(|a| a.trim()).filter(|a| !a.is_empty()).collect();
                // HTTP/client 响应对象方法与 getter/未知库调用不传播；即使项目内有同名零参函数也不是纯变换。
                if is_sanitizer_name(name) { return false; }
                let lower_name = name.to_ascii_lowercase();
                if taint_preserving_call(name) {
                    // 纯变换白名单优先（trim/getBytes/getBytes 等）；get*/is* 里只有白名单成员可传播。
                    let at = arg_parts.iter().any(|a| self.eval_expr(a, taint, fi, depth + 1));
                    let rt = receiver.map(|r| self.eval_expr(r, taint, fi, depth + 1)).unwrap_or(false);
                    return at || rt;
                }
                if lower_name.starts_with("get") || lower_name.starts_with("is") { return false; }
                if let Some(cands_all) = self.by_name.get(name).cloned() {
                    if arg_parts.is_empty() || cands_all.is_empty() { return false; }
                    let here_lang = self.files.get(fi).map(|(p, _)| super::chain::chain_language_of(p)).unwrap_or("other");
                    let cands: Vec<(usize, usize)> = cands_all.into_iter().filter(|(cfi, _)| self.files.get(*cfi).map(|(p, _)| super::chain::chain_language_of(p) == here_lang).unwrap_or(false)).collect();
                    // 同语言唯一候选直接内联；同名多候选/重载只在 Java 上尝试有限静态类型消歧：
                    // 仅认字面量/new/强转/已声明局部变量与参数/数组下标/常见 Servlet getter 的返回类型，
                    // 实参类型或候选形参类型任一未知、或命中多个/零个候选时一律保持歧义并拒绝（不猜）。
                    let chosen: (usize, usize) = if cands.len() == 1 {
                        cands[0]
                    } else if here_lang == "java" {
                        let typed: Vec<(usize, usize, Vec<String>)> = cands
                            .iter()
                            .filter(|(cfi, csig)| self.param_names(*cfi, *csig).len() == arg_parts.len())
                            .map(|(cfi, csig)| {
                                let pt: Vec<String> = self.param_types(*cfi, *csig).into_iter().map(|(t, _)| t.unwrap_or_default()).collect();
                                (*cfi, *csig, pt)
                            })
                            .collect();
                        let arg_types: Vec<Option<String>> = arg_parts.iter().map(|a| infer_arg_type(a, &tenv)).collect();
                        match choose_overload_by_types(&typed, &arg_types) {
                            Some(idx) => (typed[idx].0, typed[idx].1),
                            None => { self.note_ambiguous_callee(name); return false; }
                        }
                    } else {
                        self.note_ambiguous_callee(name);
                        return false;
                    };
                    let flags: Vec<bool> = arg_parts.iter().map(|a| self.eval_expr(a, taint, fi, depth + 1)).collect();
                    if !flags.iter().any(|b| *b) { return false; }
                    for (cfi, csig) in [chosen] {
                        let params = self.param_names(cfi, csig);
                        let mut tp = BTreeSet::new();
                        for (idx, flag) in flags.iter().enumerate() {
                            if *flag { if let Some(p) = params.get(idx) { tp.insert(p.clone()); } }
                        }
                        if tp.is_empty() { return false; }
                        let ok = self.tainted_return(cfi, csig, &tp, depth + 1);
                        if !ok {
                            let names: Vec<String> = tp.iter().cloned().collect();
                            if let Some((reason, detail)) = self.rejection_for_call(cfi, csig, &names) {
                                let d = short(&detail, 120);
                                if !self.blocked.iter().any(|(r, x)| *r == reason && *x == d) { self.blocked.push((reason, d)); }
                            }
                            return false;
                        }
                    }
                    return true;
                }
                return false;
            }
        }
        if trimmed.starts_with('(') {
            if let Some(close) = matching_close(trimmed, 0) {
                if close + 1 < trimmed.len() {
                    let rest = trimmed[close + 1..].trim();
                    if !rest.is_empty() && rest.chars().next().map(|c| ident_char(c) || c == '(').unwrap_or(false) {
                        return self.eval_expr(rest, taint, fi, depth + 1);
                    }
                }
            }
        }
        if trimmed.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '_' || c.is_whitespace()) { return false; }
        // 仅在顶层 `+` 已被归类为字符串拼接后，才允许“拼接载荷 + 数值/布尔派生”当作字符串结果；
        // 纯 `name.length()`/`name == x` 已在上方比较/算术/方法调用分支被拒。
        for t in taint.iter() { if local_value_use(trimmed, t) { return true; } }
        false
    }

    fn note_ambiguous_callee(&mut self, name: &str) {
        let r = "ambiguous_overloaded_callee";
        let d = short(name, 100);
        if !self.blocked.iter().any(|(x, _)| *x == r) { self.blocked.push((r, d)); }
    }

    fn blocked_detail(&self) -> Option<&'static str> { self.blocked.first().map(|(r, _)| *r) }

    fn call_sites(&self, caller: &Node, callee_name: &str) -> Vec<(usize, String)> {
        let Some(span) = self.span_at(caller.fi, caller.sig0) else { return Vec::new(); };
        if callee_name.is_empty() { return Vec::new(); }
        let mut out: Vec<(usize, String)> = Vec::new();
        for i in span.sig..=span.last.min(self.lines[caller.fi].len().saturating_sub(1)) {
            let raw = self.lines[caller.fi][i];
            let t = raw.trim_start();
            if t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") { continue; }
            let mut from = 0usize;
            while let Some(rel) = raw[from..].find(callee_name) {
                let pos = from + rel;
                from = pos + callee_name.len();
                let prev_ok = raw[..pos].chars().next_back().map(|c| !ident_char(c)).unwrap_or(true);
                if !prev_ok { continue; }
                let after = &raw[pos + callee_name.len()..];
                let ws = after.len() - after.trim_start().len();
                if !after[ws..].starts_with('(') { continue; }
                let open = pos + callee_name.len() + ws;
                let mut joined = raw[open + 1..].to_string();
                let last_k = (i + 20).min(span.last + 1).min(self.lines[caller.fi].len());
                let mut found = matching_close_from(&joined, 0);
                let mut k = i + 1;
                while found.is_none() && k < last_k {
                    joined.push('\n');
                    joined.push_str(self.lines[caller.fi][k]);
                    found = matching_close_from(&joined, 0);
                    k += 1;
                }
                if let Some(c) = found {
                    out.push((i, joined[..c].to_string()));
                }
            }
        }
        out.sort_by_key(|(l, a)| (*l, a.clone()));
        out.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        out
    }
}

fn matching_close_from(s: &str, start_after_open: usize) -> Option<usize> {
    let mut depth = 1i32;
    let mut quote: Option<char> = None;
    let mut esc = false;
    for (i, c) in s[start_after_open.min(s.len())..].char_indices() {
        if let Some(q) = quote {
            if esc { esc = false; } else if c == '\\' { esc = true; } else if c == q { quote = None; }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '(' => depth += 1,
            ')' => { depth -= 1; if depth == 0 { return Some(start_after_open + i); } }
            _ => {}
        }
    }
    None
}

fn matching_open_at_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.last().copied() != Some(b')') { return None; }
    let mut depth = 0i32;
    for (i, c) in s.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => { depth -= 1; if depth == 0 { return Some(i); } }
            _ => {}
        }
    }
    None
}

fn top_level_char(code: &str, want: char) -> Option<usize> {
    let mut depth = 0i32;
    for (i, c) in code.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 && c == want { return Some(i); }
    }
    None
}

/// 仅把 `ident` 作为**局部变量**的值使用当作载荷；成员访问 `x.ident` 不是同一个局部变量，
/// 数值/布尔读取与下标取值不传播。
fn local_value_use(code: &str, ident: &str) -> bool {
    if ident.is_empty() { return false; }
    let bytes = code.as_bytes();
    for (start, _) in code.match_indices(ident) {
        let end = start + ident.len();
        let prev = code[..start].chars().next_back();
        let prev_ok = prev.map(|c| !ident_char(c)).unwrap_or(true);
        if prev == Some('.') || prev == Some(':') { continue; }
        let next_ok = code[end..].chars().next().map(|c| !ident_char(c)).unwrap_or(true);
        if !prev_ok || !next_ok { continue; }
        let after = code[end..].trim_start();
        let after_call = after.trim_start_matches('(').trim_start();
        if after.starts_with('[') { continue; }
        // 成员访问 `obj.ident` / `obj.ident` 的字段读不是同一个局部变量（无字段/别名建模）。
        if after.starts_with('.') { continue; }
        let numeric_bool = (after.starts_with(".length") && after[".length".len()..].chars().next().map(|c| !ident_char(c)).unwrap_or(true))
            || after.starts_with(".size(") || after.starts_with(".size (")
            || after.starts_with(".isEmpty(") || after.starts_with(".isEmpty (")
            || after.starts_with(".hashCode(") || after.starts_with(".hashCode (")
            || after_call.starts_with(".size(") || after_call.starts_with(".isEmpty(");
        if numeric_bool { continue; }
        let _ = bytes;
        return true;
    }
    false
}

/// RHS 是否以标识符边界提到了某个当前受污染局部变量（用于记录被规则挡住的传播）。
fn mentions_taint(rhs: &str, taint: &BTreeSet<String>) -> bool {
    let code = strip_string_literals(rhs);
    for t in taint.iter() {
        for (start, _) in code.match_indices(t.as_str()) {
            let end = start + t.len();
            let prev_ok = code[..start].chars().next_back().map(|c| !ident_char(c)).unwrap_or(true);
            let next_ok = code[end..].chars().next().map(|c| !ident_char(c)).unwrap_or(true);
            if prev_ok && next_ok { return true; }
        }
    }
    false
}

fn blocked_rule(rhs: &str) -> &'static str {
    let r = classify_expr(rhs);
    if r != "unknown_call_or_not_param_derived" { return r; }
    if rhs.contains('(') { return "unknown_call_return_not_propagated"; }
    "not_derived_from_request_param"
}

fn record_blocked(blocked: &mut Vec<(&'static str, String)>, rhs: &str) {
    let reason = blocked_rule(rhs);
    let detail = short(rhs.trim(), 140);
    if blocked.last().map(|(r, d)| *r == reason && d == &detail).unwrap_or(false) { return; }
    blocked.push((reason, detail));
}

fn classify_expr(expr: &str) -> &'static str {
    let raw = strip_string_literals(expr);
    if raw.trim().is_empty() || raw.trim().chars().all(|c| !ident_char(c)) { return "constant_or_literal_only"; }
    let l = expr.to_ascii_lowercase();
    // 比较/逻辑表达式是布尔，不可注入；带比较/算术的返回摘要也不是载荷。
    if l.contains(" == ") || l.contains(" != ") || l.contains(" && ") || l.contains(" || ") || l.contains(" ? ") || l.contains(" <= ") || l.contains(" >= ") { return "numeric_or_boolean_derivation"; }
    if l.contains(".length") || l.contains(".size(") || l.contains(".isempty(") || l.contains(".hashcode(") { return "numeric_or_boolean_derivation"; }
    if l.contains("sendget(") || l.contains("sendpost(") || l.contains("sendsslpost(") || l.contains("httpget(") || l.contains("httppost(") || l.contains("getinputstream(") { return "http_response_body_not_request_input"; }
    if l.contains("urlencoder.encode") || l.contains("htmlutils.") || l.contains("percentencode(") || l.contains("html.escape") || l.contains("urlencode") { return "sanitizer_or_encoded_value"; }
    if l.contains("getcookies(") || l.contains("addcookie(") || l.contains("getheader(") || l.contains("getoutputstream(") { return "http_object_api_return"; }
    if l.contains("parseobject(") { return "unknown_deserialize_argument"; }
    "unknown_call_or_not_param_derived"
}

fn classify_args(arg_texts: &[String]) -> &'static str {
    if arg_texts.is_empty() { return "callee_call_has_no_arguments"; }
    for a in arg_texts {
        let r = classify_expr(a);
        if r != "unknown_call_or_not_param_derived" { return r; }
    }
    if arg_texts.iter().all(|a| a.trim().chars().all(|c| !ident_char(c))) { return "constant_or_literal_only"; }
    "not_derived_from_request_param"
}

fn locals_mention_expr_blocked(analyzer: &mut InterprocAnalyzer<'_>, fi: usize, sig0: usize, sink_idx: usize, states: &[State]) -> bool {
    for st in states.iter() {
        let locals = analyzer.local_taint(fi, sig0, &st.taint, sink_idx);
        if !locals.is_empty() { return true; }
    }
    false
}

/// 主入口：沿步骤给出的函数序列尝试组合函数摘要证明。
pub(crate) fn interprocedural_param_proof(
    analyzer: &mut InterprocAnalyzer<'_>,
    steps: &[Value],
    entry: &Value,
    handler_line: u32,
    sink_def_line: u32,
    sink_def_name: &str,
    sink_kind: &str,
    sink_expr: &str,
    sink_line: u32,
) -> InterprocOutcome {
    use InterprocOutcome::*;
    analyzer.trace.clear();
    analyzer.blocked.clear();
    if entry.get("entry_kind").and_then(|v| v.as_str()) != Some("http") { return NotApplicable("entry_not_http"); }
    let route = entry.get("route").and_then(|v| v.as_str()).unwrap_or("");
    if route.starts_with("callback:") || route == "library_entry" { return NotApplicable("pseudo_entry"); }
    if steps.len() < 2 || handler_line == 0 || sink_def_line == 0 { return NotApplicable("short_chain"); }
    let first_path = steps.first().and_then(|s| s.get("file")).and_then(|v| v.as_str()).unwrap_or("");
    let route_name = entry.get("handler").and_then(|v| v.as_str()).unwrap_or("");
    let mut nodes: Vec<Node> = Vec::new();
    let mut push_node = |nodes: &mut Vec<Node>, fi: usize, sig0: usize, name: String| {
        if let Some(last) = nodes.last() { if last.fi == fi && last.sig0 == sig0 { return; } }
        nodes.push(Node { fi, sig0, name });
    };
    for (i, st) in steps.iter().enumerate() {
        let Some(file) = st.get("file").and_then(|v| v.as_str()) else { return NotApplicable("step_file_missing"); };
        let Some(fi) = analyzer.files.iter().position(|(p, _)| p == file) else { return NotApplicable("step_file_not_indexed"); };
        if i > 0 && !same_language(first_path, file) { return NotApplicable("cross_language_step"); }
        let name = st.get("symbol").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if i == 0 {
            let mut sig0 = (handler_line as usize).saturating_sub(1);
            // 同一类多个 handler 时，名字级链的 source step 可能落在同类首个同名可达 def；
            // 若入口路由解析出的 handler 行不是定义，退回该文件内的同名定义。
            if analyzer.span_at(fi, sig0).is_none() {
                let by_name = analyzer.spans.get(fi).and_then(|v| v.iter().find(|(n, _)| *n == name).map(|(_, s)| s.sig));
                let by_route = if route_name.is_empty() { None } else { analyzer.spans.get(fi).and_then(|v| v.iter().find(|(n, _)| *n == route_name).map(|(_, s)| s.sig)) };
                if let Some(s) = by_name.or(by_route) { sig0 = s; }
            }
            push_node(&mut nodes, fi, sig0, name);
        } else if i + 1 == steps.len() {
            let sname = if sink_def_name.is_empty() { name } else { sink_def_name.to_string() };
            push_node(&mut nodes, fi, (sink_def_line as usize).saturating_sub(1), sname);
        } else {
            let line = st.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            if line == 0 { return NotApplicable("step_line_missing"); }
            push_node(&mut nodes, fi, line - 1, name);
        }
    }
    if nodes.len() < 2 && nodes.len() != 1 { return NotApplicable("same_function"); }
    if nodes.len() == 1 && nodes[0].sig0 + 1 != sink_def_line as usize { return NotApplicable("same_function"); }
    for n in nodes.iter() { if analyzer.span_at(n.fi, n.sig0).is_none() { return NotApplicable("definition_not_located"); } }
    let first_sig = analyzer.signature_text(nodes[0].fi, nodes[0].sig0);
    // 注解形参（@PathVariable/@RequestParam 括号）会打断薄签名解析器：用摘要层自己的顶层括号解析得到形参名，
    // 再判断类型是否框架对象/数值；动态语言按请求载体名。
    let clean_names = analyzer.clean_param_names(nodes[0].fi, nodes[0].sig0);
    let mut params: Vec<super::chain_scan::RequestParam> = request_params_of(&first_sig);
    if params.len() != clean_names.len() {
        let inner = analyzer.sig_open_close(nodes[0].fi, nodes[0].sig0).map(|(_, s)| s).unwrap_or_default();
        params = super::chain_scan::split_signature_args(&inner).iter().enumerate().filter_map(|(i, raw)| {
            let name = clean_names.get(i)?.clone();
            let lower = raw.to_ascii_lowercase();
            let framework = ["httpservletresponse", "servletresponse", "servletoutputstream", "outputstream", "printwriter", "httpsession", "servletcontext", "modelmap", "modelandview", "bindingresult", "errors", "redirectattributes", "locale", "principal", "authentication", "httpservletresponse"]
                .iter().any(|t| lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|tok| tok == *t));
            let numeric = ["byte", "short", "int", "long", "float", "double", "boolean", "integer", "bigdecimal", "biginteger", "char"]
                .iter().any(|t| lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '[' && c != ']').any(|tok| tok == *t || tok == "byte[]"));
            let dynamic = !raw.contains(' ') && !raw.contains('.');
            let bound = if dynamic { ["req","request","ctx","event","body","query","form","payload","input","data","params","args","cmd","target","filename","url","path"].contains(&name.to_ascii_lowercase().as_str()) } else { !framework && !numeric };
            Some(super::chain_scan::RequestParam { name, ty: String::new(), bound })
        }).collect();
    }
    let mut initial: BTreeSet<String> = BTreeSet::new();
    let mut sources: Vec<String> = Vec::new();
    for p in params.iter().filter(|p| p.bound) {
        initial.insert(p.name.clone());
        sources.push(format!("{}:{}", p.name, if p.ty.is_empty() { "untyped" } else { p.ty.as_str() }));
    }
    if initial.is_empty() { return Rejected(InterprocReject { reason: "no_bound_request_param", detail: short(&first_sig, 160) }); }
    let mut states = vec![State { taint: initial.clone(), hops: Vec::new() }];
    // 单节点 = source 与 sink 同属 handler（名字级链不单独列 helper step）；
    // 但 handler 函数体调用了真实 helper，摘要仍可沿这些调用证明参数→返回值→sink 实参。
    // 这是“handler 内联摘要”，一律 confirmation_eligible=false，不升 confirmed。
    if nodes.len() == 1 {
        let n = nodes[0].clone();
        let sink_idx = (sink_line as usize).saturating_sub(1);
        let Some(sink_args0) = sink_control_args(sink_kind, sink_expr) else { return Rejected(InterprocReject { reason: "sink_argument_unparsed", detail: short(sink_expr, 160) }); };
        let locals = analyzer.local_taint(n.fi, n.sig0, &initial, sink_idx);
        if analyzer.eval_expr(&sink_args0, &locals, n.fi, 0) {
            let summaries = analyzer.trace.clone();
            let value = json!({
                "kind": INTERPROC_PROOF_KIND,
                "scope": "handler_with_callee_summaries",
                "confirmation_eligible": false,
                "confirmation_note": "单 handler 内联合捷摘要（callee param→return / 纯变换 / sink 实参）；不是同函数 intraproc 严格证明，也不单独触发 confirmed",
                "sources": sources,
                "flow": n.name,
                "hops": [],
                "sink_argument": short(sink_args0.trim(), 160),
                "summaries": summaries,
                "negative_rules": ["http_response_body", "unknown_library_api_return", "numeric_boolean_derivation", "sanitizer_or_encoder", "unmodelled_field_store"],
            });
            return Proved(InterprocProof { value });
        }
        let mut reason = classify_expr(&sink_args0);
        if reason == "unknown_call_or_not_param_derived" { if let Some(b) = analyzer.blocked_detail() { reason = b; } }
        return Rejected(InterprocReject { reason, detail: short(sink_expr.trim(), 200) });
    }
    for e in 0..nodes.len() - 1 {
        let caller = nodes[e].clone();
        let callee = nodes[e + 1].clone();
        if caller.fi == callee.fi && caller.sig0 == callee.sig0 { return NotApplicable("same_function_step"); }
        let calls = analyzer.call_sites(&caller, &callee.name);
        if calls.is_empty() { return Rejected(InterprocReject { reason: "call_site_not_found_in_caller", detail: format!("{} -> {}", caller.name, callee.name) }); }
        let callee_params = analyzer.param_names(callee.fi, callee.sig0);
        if callee_params.is_empty() {
            let sig_text = analyzer.signature_text(callee.fi, callee.sig0);
            let empty_parens = sig_text.find('(').and_then(|o| sig_text[o + 1..].find(')').map(|c| sig_text[o + 1..o + 1 + c].trim().is_empty())).unwrap_or(false);
            let reason = if empty_parens { "callee_takes_no_arguments" } else { "callee_parameters_unparsed" };
            return Rejected(InterprocReject { reason, detail: callee.name.clone() });
        }
        // 重载消歧（保守、有限）：先用调用点实参个数缩小到同语言、同形参个数的定义；
        // 只剩一个时保持原行为（必要不充分）。同 arity 仍有多个时，仅对 Java 用调用点静态类型
        // （字面量/new/强转/已声明局部变量与形参/数组下标/少数 Servlet getter 返回类型）与形参
        // 规范化类型逐一比对；若每个调用点都唯一命中链上锚定的定义则继续，否则仍判歧义拒绝。
        // 任一实参类型未知、候选形参类型缺失、命中 0 个或多个、或调用点在非 Java 语言 → 不消歧。
        let call_argcs: Vec<usize> = calls.iter().map(|(_, a)| split_top_args(a).iter().filter(|x| !x.trim().is_empty()).count()).collect();
        let chosen_arity = callee_params.len();
        if call_argcs.iter().any(|n| *n != chosen_arity) {
            return Rejected(InterprocReject { reason: "callee_arity_mismatch", detail: format!("{}: call arg counts {:?} vs definition arity {}", callee.name, call_argcs, chosen_arity) });
        }
        let same_lang_all: Vec<(usize, usize)> = analyzer.by_name.get(&callee.name).map(|v| v.iter().filter(|(dfi, _)| same_language(&analyzer.files[*dfi].0, &analyzer.files[callee.fi].0)).cloned().collect()).unwrap_or_default();
        let arity_match: Vec<(usize, usize)> = same_lang_all.iter().filter(|(dfi, dsig)| analyzer.param_names(*dfi, *dsig).len() == chosen_arity).cloned().collect();
        if arity_match.len() > 1 {
            let callee_lang = chain_language_of(&analyzer.files[callee.fi].0);
            if callee_lang != "java" {
                return Rejected(InterprocReject { reason: "ambiguous_overloaded_callee", detail: format!("{} has {} same-language definitions with {} parameter(s)", callee.name, arity_match.len(), chosen_arity) });
            }
            let mut resolved_anchor_at = 0usize;
            for (line0, argtext) in calls.iter() {
                let raw_args: Vec<&str> = split_top_args(argtext).into_iter().map(|a| a.trim()).filter(|a| !a.is_empty()).collect();
                let tyenv = analyzer.locals_types(caller.fi, caller.sig0, *line0);
                let arg_types: Vec<Option<String>> = raw_args.iter().map(|a| infer_arg_type(a, &tyenv)).collect();
                let typed: Vec<(usize, usize, Vec<String>)> = arity_match.iter().map(|(dfi, dsig)| {
                    let pt: Vec<String> = analyzer.param_types(*dfi, *dsig).into_iter().map(|(t, _)| t.unwrap_or_default()).collect();
                    (*dfi, *dsig, pt)
                }).collect();
                match choose_overload_by_types(&typed, &arg_types) {
                    Some(idx) => {
                        if typed[idx].0 == callee.fi && typed[idx].1 == callee.sig0 {
                            resolved_anchor_at += 1;
                        } else {
                            let target_ty = typed[idx].2.join(", ");
                            return Rejected(InterprocReject { reason: "callee_definition_mismatch", detail: format!("{}: static argument types at call site line {} select another overload ({}) instead of the step-anchored definition", callee.name, line0 + 1, target_ty) });
                        }
                    }
                    None => {
                        return Rejected(InterprocReject { reason: "ambiguous_overloaded_callee", detail: format!("{} has {} same-language definitions with {} parameter(s); static argument types at call site line {} do not uniquely select one", callee.name, arity_match.len(), chosen_arity, line0 + 1) });
                    }
                }
            }
            if resolved_anchor_at == 0 {
                return Rejected(InterprocReject { reason: "callee_definition_mismatch", detail: format!("{}: no call site resolves to the step-anchored definition", callee.name) });
            }
        } else if !arity_match.iter().any(|(dfi, dsig)| *dfi == callee.fi && *dsig == callee.sig0) {
            return Rejected(InterprocReject { reason: "callee_definition_mismatch", detail: format!("{}: call arity matches {} candidate(s) but not the step-anchored definition", callee.name, arity_match.len()) });
        }
        let mut next: Vec<State> = Vec::new();
        let mut seen_sets: BTreeSet<String> = BTreeSet::new();
        let mut tried_args: Vec<String> = Vec::new();
        for st in states.iter() {
            for (line0, argtext) in calls.iter() {
                let locals = analyzer.local_taint(caller.fi, caller.sig0, &st.taint, *line0);
                let args = split_top_args(argtext);
                let mut nt: BTreeSet<String> = BTreeSet::new();
                let mut witnesses: Vec<Value> = Vec::new();
                for (idx, a) in args.iter().enumerate() {
                    let at = a.trim();
                    if at.is_empty() { continue; }
                    if idx >= callee_params.len() { break; }
                    tried_args.push(at.to_string());
                    if analyzer.eval_expr(at, &locals, caller.fi, 0) {
                        nt.insert(callee_params[idx].clone());
                        witnesses.push(json!({"index": idx + 1, "param": callee_params[idx], "expr": short(at, 120), "propagated": true}));
                    } else if mentions_taint(at, &locals) {
                        record_blocked(&mut analyzer.blocked, at);
                        witnesses.push(json!({"index": idx + 1, "param": callee_params[idx], "expr": short(at, 120), "propagated": false}));
                    }
                }
                if nt.is_empty() { continue; }
                let key = nt.iter().cloned().collect::<Vec<_>>().join(",");
                if !seen_sets.insert(key) { continue; }
                let mut hops = st.hops.clone();
                hops.push(json!({
                    "from": caller.name, "from_file": analyzer.files[caller.fi].0.clone(), "from_line": caller.sig0 + 1,
                    "to": callee.name, "to_file": analyzer.files[callee.fi].0.clone(), "to_line": callee.sig0 + 1,
                    "call_line": line0 + 1,
                    "tainted_arguments": witnesses,
                }));
                next.push(State { taint: nt, hops });
            }
        }
        if next.is_empty() {
            let mut reason = classify_args(&tried_args);
            if let Some(b) = analyzer.blocked_detail() {
                if reason == "not_derived_from_request_param" || reason == "unknown_call_or_not_param_derived" { reason = b; }
            }
            if reason == "not_derived_from_request_param" && tried_args.iter().all(|a| a.trim().chars().all(|c| !ident_char(c))) { reason = "constant_or_literal_only"; }
            let detail = tried_args.iter().map(|s| short(s, 100)).collect::<Vec<_>>().join(" | ");
            return Rejected(InterprocReject { reason, detail: short(&detail, 240) });
        }
        if next.len() > MAX_STATES { next.truncate(MAX_STATES); }
        states = next;
    }
    let Some(sink_args) = sink_control_args(sink_kind, sink_expr) else { return Rejected(InterprocReject { reason: "sink_argument_unparsed", detail: short(sink_expr, 160) }); };
    let last = nodes.last().cloned().unwrap();
    let sink_idx = (sink_line as usize).saturating_sub(1);
    let mut final_reason: &'static str = classify_expr(&sink_args);
    if final_reason == "unknown_call_or_not_param_derived" {
        if locals_mention_expr_blocked(analyzer, last.fi, last.sig0, sink_idx, &states) { /* blocked recorded */ }
        if let Some(b) = analyzer.blocked_detail() { final_reason = b; }
    }
    for st in states.iter() {
        let locals = analyzer.local_taint(last.fi, last.sig0, &st.taint, sink_idx);
        if analyzer.eval_expr(&sink_args, &locals, last.fi, 0) {
            let summaries = analyzer.trace.clone();
            let flow: Vec<String> = nodes.iter().map(|n| n.name.clone()).collect();
            let value = json!({
                "kind": INTERPROC_PROOF_KIND,
                "scope": "interprocedural_call_chain",
                "confirmation_eligible": false,
                "confirmation_note": "函数摘要沿名字级调用图组合；不做完整类型系统/别名/对象建模，仅对 Java 同参数个数的重载用调用点字面量、new、强转、已声明局部变量/形参等静态类型做唯一消歧（未知仍拒绝）；仅给出参数级控制证据，不单独触发 confirmed",
                "sources": sources,
                "flow": flow.join(" -> "),
                "hops": st.hops,
                "sink_argument": short(sink_args.trim(), 160),
                "summaries": summaries,
                "negative_rules": ["http_response_body", "unknown_library_api_return", "numeric_boolean_derivation", "sanitizer_or_encoder", "unmodelled_field_store"],
            });
            return Proved(InterprocProof { value });
        }
    }
    Rejected(InterprocReject { reason: final_reason, detail: short(sink_expr.trim(), 200) })
}

impl<'a> InterprocAnalyzer<'a> {
    /// 参数（形参名集合）→返回值摘要：函数体中存在由这些形参派生值的返回表达。
    pub(crate) fn return_summary(&mut self, fi: usize, sig0: usize, tainted_params: &[String]) -> bool {
        let set: BTreeSet<String> = tainted_params.iter().cloned().collect();
        self.tainted_return(fi, sig0, &set, 0)
    }

    /// 上次 return_summary 失败时，命中的第一条不传播规则（用于拒绝证据）。
    pub(crate) fn rejection_for_call(&self, fi: usize, sig0: usize, tainted_params: &[String]) -> Option<(&'static str, String)> {
        let set: BTreeSet<String> = tainted_params.iter().cloned().collect();
        let key = format!("{}:{}:{}", fi, sig0, set.iter().cloned().collect::<Vec<_>>().join(","));
        self.return_rejections.get(&key).cloned()
    }

    /// 记录到的形参派生值写入字段/成员（`this.saved = s`）事件；只做事实记录，不用于跨函数传播。
    pub(crate) fn field_store_records(&self) -> Vec<Value> {
        self.trace.iter().filter(|x| x["kind"] == "param_to_field_store").cloned().collect()
    }
}
#[cfg(test)]
#[path = "interproc_tests.rs"]
mod interproc_tests;