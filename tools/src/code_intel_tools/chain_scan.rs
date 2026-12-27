// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 链候选生成 v2（I1–I3）：
//! - **I1 跨文件绑定**：JS/TS 的 `import {a as b} from './x'` / `@/` 别名 → 目标文件+定义；
//!   Java 的 `import a.b.C` → 目标文件。调用边优先走绑定边，解决"名字级串台/连不上"。
//! - **I2 分层降噪**：链分 `shown`（可达 + 无守卫 + 敏感汇 + 有界步数）与 `candidate`；
//!   全量链按分数排序后截断到硬上限，输出 `chains_raw/shown/candidate`。
//! - **I3 性能**：并行扫描（rayon）+ 定义行二分 + 反向调用索引（不再按名字线性扫）+ BFS 预算。

use super::chain::{
    calls, chain_language_of as language_of, definitions, fnv_chain_id, guards_in, scan_sinks_with, DOSSIER_SCHEMA,
    MAX_STEPS,
};
use super::chain_vocab;
use super::*;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const MAX_DEPTH: usize = 16;
const MAX_FANOUT: usize = 8;
const MAX_VISIT_PER_SINK: usize = 160;
const MAX_TOTAL_VISITS: usize = 400_000;
const MAX_CHAINS_KEPT: usize = 200;
const MAX_ENTRY_HITS: usize = 6;

struct Extracted {
    defs: Vec<(String, u32)>,
    calls: Vec<(String, u32, bool, bool, bool)>, // (name, line, member, install, ctor)
}

/// 汇所在函数在**生产代码**里有没有调用者（`sink_dead` 提示）。
///
/// 真实事故：引擎给一条死代码链打了最高分——sink 所在模块的注释写着
/// 「isn't used at the moment」，全仓只有测试引用它。链在语法上成立，在可达性
/// 上不成立。判据是最小可复核的那种：把汇所在函数的定义名在全仓数一遍，
/// 排除定义行本身与测试路径；一个都没有就标记 `sink_dead` 并降分。
///
/// 返回 `(dead, callers, known, def_line)`：
/// - `known=false` 表示没能确定汇所在方法/函数名（如匿名回调/对象字面量里的方法）——
///   未建模不能写成已证实，调用方只在 known 时输出 `sink_dead` / `sink_callers`。
/// - `def_line` 是汇所在方法/函数的声明行，用于识别“汇所在方法本身就是入口 handler”。
///
/// 2026-12-27 修复：旧实现只认 Python/Rust/Go 的前缀（`def `/`fn `/`pub fn `/`func `），
/// Java 的 `private void genCode(...)`、`public static void writeBytes(...)` 取不到方法名，
/// 返回 `(false, 0)` 后被调用方当成 callers==0 → 全部 Java 链被误标
/// `sink_dead=true / sink_callers=0`（例如一个明明被同类其它方法调用的 private helper）。
/// 现在 Java 分支走 `probe::definitions_multi`
/// （与名字级调用图同源，覆盖 Allman 花括号与多行签名）定位汇所在方法，按 Java 调用形态
/// 数调用者并排除声明行；Python/Rust/Go 分支保持原逻辑不变。
fn sink_dead_hint(files: &[(String, String)], sink_file: &str, sink_line: u32) -> (bool, usize, bool, u32) {
    if sink_file.to_ascii_lowercase().ends_with(".java") {
        return java_sink_dead_hint(files, sink_file, sink_line);
    }
    let Some((_, content)) = files.iter().find(|(p, _)| p == sink_file) else {
        return (false, 0, false, 0);
    };
    let lines: Vec<&str> = content.lines().collect();
    let mut name = String::new();
    let mut idx = (sink_line as usize).min(lines.len()).saturating_sub(1);
    loop {
        let t = lines[idx].trim();
        let rest = if let Some(r) = t.strip_prefix("async def ") {
            Some(r)
        } else if let Some(r) = t.strip_prefix("def ") {
            Some(r)
        } else if let Some(r) = t.strip_prefix("pub fn ") {
            Some(r)
        } else if let Some(r) = t.strip_prefix("fn ") {
            Some(r)
        } else if let Some(r) = t.strip_prefix("func ") {
            Some(r)
        } else {
            None
        };
        if let Some(r) = rest {
            name = r
                .split(['(', ':', '<', ' '])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            break;
        }
        if idx == 0 {
            break;
        }
        idx -= 1;
    }
    if name.is_empty() || name.len() < 3 {
        return (false, 0, false, 0);
    }
    // 只数**指向这个模块**的调用。同名函数很常见（这个项目里 monolith 和
    // singlefile 都叫 create_snapshot），只按裸名数会把另一条生产路径的调用
    // 算进来，于是死代码看着像活的。
    let stem = sink_file
        .rsplit('/')
        .next()
        .unwrap_or(sink_file)
        .trim_end_matches(".py")
        .trim_end_matches(".rs")
        .trim_end_matches(".go")
        .to_string();
    let qualified = format!("{stem}.{name}(");
    let bare = format!("{name}(");
    let mut callers = 0usize;
    for (p, c) in files {
        let pl = p.replace('\\', "/").to_ascii_lowercase();
        if pl.contains("/test") || pl.contains("_test.") || pl.contains("conftest") {
            continue;
        }
        // 这个文件是否从汇所在模块导入过名字
        let imports_stem = c.contains(&format!("from .{stem} import"))
            || c.contains(&format!("from ..{stem} import"))
            || c.contains(&format!("import {stem}"))
            || c.contains(&format!("use crate::{stem}"));
        for line in c.lines() {
            let t = line.trim();
            if t.starts_with("def ")
                || t.starts_with("async def ")
                || t.starts_with("fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("func ")
                || t.starts_with('#')
                || t.starts_with("//")
                || t.starts_with("/*")
                || t.starts_with('*')
                || t.starts_with('@')
            {
                continue;
            }
            if t.contains(&qualified) || (imports_stem && t.contains(&bare)) {
                callers += 1;
            }
        }
    }
    (callers == 0, callers, true, 0)
}

/// Java 专用：用与建图同源的 `probe::definitions_multi` 定位汇所在方法（覆盖 Allman 花括号、
/// 多行签名、注解剥离），再按名字级口径数生产代码里的调用行。
/// - 声明行（本方法定义、接口/抽象方法声明 `void f(...);`）不算调用；
/// - 只数 Java 文件里去掉字符串字面量后仍含 `name(` 的非注解/非注释行；
/// - 同名重载/跨类同名只能按名字级合并计数，这是名字级口径的既有边界；
/// - **只有 `private` 方法零调用才返回 dead=true**。public/protected/包级可见方法
///   可能被框架回调（如 Shiro 过滤器 `@Override`）、接口多态分发、反射或仓库外调用；
///   名字级计数为 0 不能证明它们死，因此只给 `sink_callers=0` 事实，不写 `sink_dead`。
fn java_sink_dead_hint(files: &[(String, String)], sink_file: &str, sink_line: u32) -> (bool, usize, bool, u32) {
    let Some((_, content)) = files.iter().find(|(p, _)| p == sink_file) else {
        return (false, 0, false, 0);
    };
    let Some((name, def_line)) = super::probe::definitions_multi(content, "java")
        .into_iter()
        .filter(|(_, l)| *l <= sink_line)
        .max_by_key(|(_, l)| *l)
    else {
        return (false, 0, false, 0);
    };
    if name.is_empty() || name.len() < 3 {
        return (false, 0, false, 0);
    }
    // 声明可见性：只有 private 方法才适合用“全仓零调用”下 dead 结论。
    // public/protected/包级方法可能是框架回调（@Override）、接口多态或跨包 API。
    let decl_line = content.lines().nth(def_line.saturating_sub(1) as usize).unwrap_or("");
    let decl_head = decl_line.split('(').next().unwrap_or("");
    let is_private = decl_head.split_whitespace().any(|w| w == "private");
    let bare = format!("{name}(");
    let mut callers = 0usize;
    for (p, c) in files {
        if !p.to_ascii_lowercase().ends_with(".java") {
            continue;
        }
        let pl = p.replace('\\', "/").to_ascii_lowercase();
        if pl.contains("/test") || pl.contains("_test.") || pl.contains("conftest") {
            continue;
        }
        let defs: BTreeSet<u32> = super::probe::definitions_multi(c, "java")
            .into_iter()
            .map(|(_, l)| l)
            .collect();
        for (li, line) in c.lines().enumerate() {
            let t = line.trim();
            if t.is_empty()
                || t.starts_with("//")
                || t.starts_with("/*")
                || t.starts_with('*')
                || t.starts_with('@')
            {
                continue;
            }
            let code = strip_string_literals(t);
            if defs.contains(&((li + 1) as u32)) || java_decl_line(&code, &bare) {
                continue;
            }
            if contains_java_call(&code, &bare) {
                callers += 1;
            }
        }
    }
    (callers == 0 && is_private, callers, true, def_line)
}

/// `code`（已去字符串字面量）中是否出现独立的 Java 调用 `name(`：出现位置前一个字符
/// 不能是标识符字符（避免 `regenCode(` 命中 `genCode(`）。Java 的方法调用多为裸名
/// `name(` / `obj.name(` / `this.name(`；带空格 `name (` 不在名字级口径内。
fn contains_java_call(code: &str, bare: &str) -> bool {
    let bytes = code.as_bytes();
    let mut from = 0usize;
    while let Some(pos) = code[from..].find(bare) {
        let at = from + pos;
        let ok = at == 0 || {
            let prev = bytes[at - 1] as char;
            !(prev.is_ascii_alphanumeric() || prev == '_' || prev == '$')
        };
        if ok {
            return true;
        }
        from = at + 1;
        if from >= code.len() {
            break;
        }
    }
    false
}

/// `t` 是否是把 `bare`（`name(`）作为**声明**的行：`void f(...);`、`public Foo bar(...)` 等。
/// 调用行（`obj.f(...)`、`return f(...)`、`= f(...)`、裸 `f(...)` 语句）返回 false。
fn java_decl_line(t: &str, bare: &str) -> bool {
    let Some(pos) = t.find(bare) else { return false };
    let prefix = t[..pos].trim_end();
    // 裸 `name(` 或 `obj.name(`：调用。
    if prefix.is_empty() || prefix.ends_with('.') {
        return false;
    }
    // 表达式上下文里的 `name(`：调用。
    if prefix.contains('=') || prefix.contains('(') || prefix.contains(',') || prefix.contains('+') {
        return false;
    }
    let words: Vec<&str> = prefix.split_whitespace().collect();
    if words.is_empty() {
        return false;
    }
    if matches!(
        words[0],
        "return" | "throw" | "new" | "else" | "case" | "if" | "for" | "while" | "switch"
            | "catch" | "do" | "try" | "package" | "import"
    ) {
        return false;
    }
    // 声明形状：有返回类型/修饰符（≥2 token）或以 `;`/`{` 收尾/带 throws。
    let decl_tail = t.ends_with(';') || t.ends_with('{') || t.contains("throws") || t.ends_with(')');
    decl_tail && (words.len() >= 2 || t.ends_with(';'))
}

fn skipped_path(path: &str) -> bool {
    const BAD: [&str; 8] = [
        "/__tests__/", "/__mocks__/", "/node_modules/", "/dist/", "/build/", "/.next/", "/test/", "/tests/",
    ];
    BAD.iter().any(|seg| path.contains(seg))
}

/// 非相对、非别名、且包目录在仓库里根本不存在 → 视为"跨包未知"，禁止同名兜底。
/// 相对路径解析失败（React 的 virtual `./ReactFlightClientConfig` 之类）→ 允许同名兜底，
/// 但该边只会被标为 ambiguous（不冒充 certain）。
fn blocked_import_spec(spec: &str, top_dirs: &BTreeSet<String>) -> bool {
    if spec.starts_with('.') || spec.starts_with("@/") {
        return false;
    }
    let first = spec.split('/').next().unwrap_or("");
    !top_dirs.contains(first)
}

fn enclosing_line(lines: &[u32], line: u32) -> Option<u32> {
    // lines 已升序：找 <= line 的最后一个
    let idx = lines.partition_point(|l| *l <= line);
    if idx == 0 {
        None
    } else {
        Some(lines[idx - 1])
    }
}

fn def_line_of(defs: &[(String, u32)], name: &str, after: u32) -> Option<u32> {
    let mut best: Option<u32> = None;
    for (n, l) in defs {
        if n == name && *l >= after && best.map(|b| *l < b).unwrap_or(true) {
            best = Some(*l);
        }
    }
    best
}

/// 解析 JS/TS import：返回 (本地名, 模块说明符, 目标导出名)。
fn parse_js_imports(content: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = content[cursor..].find("import ") {
        let start = cursor + rel;
        let rest = &content[start..];
        // 只在合理窗口内找 ` from '...'`，避免跨语句误配
        let mut win_end = rest.len().min(1200);
        while win_end > 0 && !rest.is_char_boundary(win_end) {
            win_end -= 1;
        }
        let window = &rest[..win_end];
        let Some(fp) = window.find(" from ") else {
            cursor = start + 7;
            continue;
        };
        // 部分写法是 `import from "x"`（无绑定标识符）：此时 " from " 的起点是 6，
        // 直接切 window[7..fp] 会因 begin > end 而 panic。
        if fp < 7 {
            cursor = start + 7;
            continue;
        }
        let head = &window[7..fp].trim();
        let after = &window[fp + 6..];
        let mut chars = after.chars();
        let q = chars.next().unwrap_or(' ');
        if q != '\'' && q != '"' {
            cursor = start + 7;
            continue;
        }
        let spec = after[1..].split(q).next().unwrap_or("").to_string();
        if spec.is_empty() {
            cursor = start + 7;
            continue;
        }
        // head 可能是 `{a, b as c}`、`X`、`X, {..}`、`* as ns`
        if let Some(bstart) = head.find('{') {
            if let Some(bend) = head.rfind('}') {
                let inner = &head[bstart + 1..bend];
                for part in inner.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    let mut it = part.split_whitespace();
                    let imported = it.next().unwrap_or("").to_string();
                    let local = match (it.next(), it.next()) {
                        (Some("as"), Some(l)) => l.to_string(),
                        _ => imported.clone(),
                    };
                    if !local.is_empty() && !imported.is_empty() {
                        out.push((local, spec.clone(), imported));
                    }
                }
            }
        } else {
            let local = head.trim().trim_start_matches("type ").trim();
            if !local.is_empty() && !local.starts_with('*') {
                out.push((local.to_string(), spec.clone(), "default".to_string()));
            }
        }
        cursor = start + 7;
    }
    out
}

struct Pre {
    paths: Vec<String>,
    pos: BTreeMap<String, usize>,
    defs: Vec<Vec<(String, u32)>>,
    def_lines: Vec<Vec<u32>>,
    name_defs: BTreeMap<String, Vec<(usize, u32)>>,
    // 反向调用索引：被调 (文件 idx, 定义名) → 调用点 (文件 idx, 行, 绑定边?, 直接调用?)
    incoming: BTreeMap<(usize, String), Vec<(usize, u32, bool, bool, bool, bool)>>,
    contents_bytes: Vec<usize>,
    bindings: BTreeMap<(usize, String), (usize, String)>,
    imports: BTreeMap<usize, BTreeSet<usize>>,
}

fn build_pre(files: &[(String, String)]) -> Pre {
    let extracted: Vec<Extracted> = files
        .par_iter()
        .map(|(path, content)| {
            let lang = language_of(path);
            if skipped_path(path) || !matches!(lang, "js" | "ts" | "java" | "py" | "go" | "c") {
                return Extracted {
                    defs: Vec::new(),
                    calls: Vec::new(),
                };
            }
            // 与 probe/file_cache 同源：用 definitions_multi 补齐多行签名定义（私有 helper 常见形态）。
            // 旧版 chain::definitions 要求同一行含 `(` `)` `{`，多行签名不入图 ⇒ 私有 helper 不建边。
            Extracted {
                defs: super::probe::definitions_multi(content, lang),
                calls: calls(content),
            }
        })
        .collect();

    let mut pos: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, (p, _)) in files.iter().enumerate() {
        pos.insert(p.clone(), idx);
    }

    let mut defs: Vec<Vec<(String, u32)>> = Vec::with_capacity(files.len());
    let mut def_lines: Vec<Vec<u32>> = Vec::with_capacity(files.len());
    let mut name_defs: BTreeMap<String, Vec<(usize, u32)>> = BTreeMap::new();
    let mut contents_bytes: Vec<usize> = Vec::with_capacity(files.len());
    for (idx, e) in extracted.iter().enumerate() {
        let mut ds = e.defs.clone();
        ds.sort_by(|a, b| a.1.cmp(&b.1));
        let mut lines: Vec<u32> = ds.iter().map(|(_, l)| *l).collect();
        lines.sort_unstable();
        lines.dedup();
        for (n, l) in ds.iter() {
            name_defs.entry(n.clone()).or_default().push((idx, *l));
        }
        defs.push(ds);
        def_lines.push(lines);
        contents_bytes.push(files[idx].1.len());
    }

    // 绑定：JS/TS import + Java import
    let all_paths: BTreeSet<String> = files.iter().map(|(p, _)| p.clone()).collect();
    // Java 类名 → 文件 idx（预建索引，避免每个 import 线性扫描全仓库）
    let mut java_class_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, (p, _)) in files.iter().enumerate() {
        if let Some(name) = p.rsplit('/').next() {
            if let Some(cls) = name.strip_suffix(".java") {
                java_class_idx.entry(cls.to_string()).or_insert(idx);
            }
        }
    }
    let mut bindings: BTreeMap<(usize, String), (usize, String)> = BTreeMap::new();
    let mut imports: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    // 顶部目录（用于判断"包是否存在"）
    let mut top_dirs: BTreeSet<String> = BTreeSet::new();
    for (p, _) in files.iter() {
        if let Some(seg) = p.split('/').next() {
            top_dirs.insert(seg.to_string());
        }
    }
    // 从"仓库里不存在的包"导入的本地名：禁止按同名跨文件兜底连边
    let mut blocked_imports: BTreeSet<(usize, String)> = BTreeSet::new();
    for (idx, (path, content)) in files.iter().enumerate() {
        let lang = language_of(path);
        if lang == "js" || lang == "ts" {
            for (local, spec, imported) in parse_js_imports(content) {
                let resolved = chain_vocab::resolve_js_target(path, &spec, &all_paths);
                if resolved.is_none() && blocked_import_spec(&spec, &top_dirs) {
                    blocked_imports.insert((idx, local.clone()));
                }
                if let Some(target) = resolved {
                    if let Some(&ti) = pos.get(&target) {
                        imports.entry(idx).or_default().insert(ti);
                        if imported != "default" {
                            bindings.insert((idx, local), (ti, imported));
                        }
                    }
                }
            }
        } else if lang == "java" {
            for raw in content.lines() {
                let t = raw.trim();
                let Some(rest) = t.strip_prefix("import ") else { continue };
                let rest = rest.trim_end_matches(';').trim();
                if rest.starts_with("static ") {
                    continue;
                }
                let cls = rest.rsplit('.').next().unwrap_or("");
                if cls.is_empty() {
                    continue;
                }
                if let Some(&ti) = java_class_idx.get(cls) {
                    imports.entry(idx).or_default().insert(ti);
                    bindings.insert((idx, cls.to_string()), (ti, cls.to_string()));
                }
            }
        }
    }

    // 反向调用索引
    let mut incoming: BTreeMap<(usize, String), Vec<(usize, u32, bool, bool, bool, bool)>> = BTreeMap::new();
    for (idx, e) in extracted.iter().enumerate() {
        for (name, line, member, install, ctor) in e.calls.iter() {
            if blocked_imports.contains(&(idx, name.clone())) {
                continue;
            }
            let direct = !*member;
            if let Some((tf, tname)) = bindings.get(&(idx, name.clone())) {
                let has_def = defs.get(*tf).map(|d| d.iter().any(|(n, _)| n == tname)).unwrap_or(false);
                if has_def {
                    incoming
                        .entry((*tf, tname.clone()))
                        .or_default()
                        .push((idx, *line, true, direct, *install, *ctor));
                } else if let Some(targets) = name_defs.get(tname) {
                    for (df, _dl) in targets.iter().take(64) {
                        incoming
                            .entry((*df, tname.clone()))
                            .or_default()
                            .push((idx, *line, false, direct, *install, *ctor));
                    }
                }
            } else if let Some(targets) = name_defs.get(name) {
                for (tf, _dl) in targets.iter().take(64) {
                    incoming
                        .entry((*tf, name.clone()))
                        .or_default()
                        .push((idx, *line, false, direct, *install, *ctor));
                }
            }
        }
    }
    for v in incoming.values_mut() {
        v.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        v.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    }

    let paths: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
    Pre {
        paths,
        pos,
        defs,
        def_lines,
        name_defs,
        incoming,
        contents_bytes,
        bindings,
        imports,
    }
}

fn entry_index(pre: &Pre, entries: &[Value]) -> BTreeMap<(usize, u32), Value> {
    let mut out: BTreeMap<(usize, u32), Value> = BTreeMap::new();
    for e in entries {
        let file = e.get("file").and_then(|v| v.as_str()).unwrap_or("");
        let line = e.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let Some(&fi) = pre.pos.get(file) else { continue };
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let lookup_name = e.get("handler").and_then(|v| v.as_str()).unwrap_or(route);
        let dl = def_line_of(&pre.defs[fi], lookup_name, 0)
            .or_else(|| {
                // 路由行本身即函数定义（Express 内联 `router.get('/x', function handler(req){...})`）
                pre.def_lines[fi].iter().copied().find(|l| *l == line)
            })
            .or_else(|| {
                // 注解在方法上方：取映射行之后最近的函数定义（有界：14 行内；
                // 避免内联匿名 handler 落到下一个无关函数上，造成 entry 错配/漏配）
                pre.def_lines[fi].iter().copied().find(|l| *l > line && *l <= line.saturating_add(14))
            })
            .or_else(|| enclosing_line(&pre.def_lines[fi], line))
            .or(Some(line));
        let Some(dl) = dl else { continue };
        let auth = e.get("auth").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
        let kind_label = e
            .get("entry_kind")
            .and_then(|v| v.as_str())
            .unwrap_or("http")
            .to_string();
        let auth_label = if kind_label == "library_entry" || auth.is_empty() {
            if kind_label == "library_entry" { "not_applicable".to_string() } else { "unknown".to_string() }
        } else {
            auth
        };
        let info = json!({
            "kind": kind_label,
            "method": e.get("method").cloned().unwrap_or(Value::Null),
            "route": if route.is_empty() { e.get("route").cloned().unwrap_or(Value::Null) } else { json!(route) },
            "file": file,
            "mapping_line": line,
            "handler_line": dl,
            // 可调用单元名：HTTP 入口的 route 是路径，动态验证需要函数名
            "handler": lookup_name,
            "entry_kind": e.get("entry_kind").cloned().unwrap_or(Value::Null),
            // 注解入口分级（由 collect_entries 写入）：透传到链档 entry，供 chain_score 降噪。
            "annotation_kind": e.get("annotation_kind").cloned().unwrap_or(Value::Null),
            "annotation_priority": e.get("annotation_priority").cloned().unwrap_or(Value::Null),
            "auth": auth_label,
            // 方法级鉴权注解证据（与 auth 全局判定并列；RuoYi 盲区：@RequiresPermissions 不进链档）
            "entry_auth_annotation": e.get("entry_auth_annotation").cloned().unwrap_or(Value::Null),
        });
        out.insert((fi, dl), info);
    }
    out
}

/// 解析 `name(` 括号内参数个数；返回 (个数, 是否 varargs)。
fn paren_count(raw: &str, name: &str) -> Option<(usize, bool)> {
    let needle = format!("{name}(");
    let pos = raw.find(&needle)?;
    let start = pos + needle.len();
    let mut depth = 1i32;
    let mut commas = 0usize;
    for (off, ch) in raw[start..].char_indices() {
        match ch {
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let inner = &raw[start..start + off];
                    if inner.trim().is_empty() {
                        return Some((0, inner.contains("...")));
                    }
                    return Some((commas + 1, inner.contains("...")));
                }
            }
            ',' if depth == 1 => commas += 1,
            _ => {}
        }
    }
    None
}

/// 候选链前向校验：每一步必须存在"上一步函数体内对下一步函数的真实调用"，
/// 且实参个数与目标定义形参匹配（区分重载）。无法解析时保守放行。
fn steps_forward_valid(pre: &Pre, files: &[(String, String)], steps: &[Value]) -> bool {
    if steps.len() < 2 {
        return true;
    }
    for w in steps.windows(2) {
        let Some(af) = w[0].get("file").and_then(|v| v.as_str()) else { continue };
        let Some(al) = w[0].get("line").and_then(|v| v.as_u64()) else { continue };
        let Some(bf) = w[1].get("file").and_then(|v| v.as_str()) else { continue };
        let Some(bl) = w[1].get("line").and_then(|v| v.as_u64()) else { continue };
        let Some(bn) = w[1].get("symbol").and_then(|v| v.as_str()) else { continue };
        // 同函数内的直接链（entry→sink 在同一函数体）：不要求自调用
        if af == bf
            && w[0].get("symbol").and_then(|v| v.as_str()) == Some(bn)
        {
            continue;
        }
        let (Some(&ai), Some(&bi)) = (pre.pos.get(af), pre.pos.get(bf)) else { continue };
        let Some(caller_def) = enclosing_line(&pre.def_lines[ai], al as u32) else { continue };
        let total = files[ai].1.lines().count() as u32;
        let end = pre.def_lines[ai]
            .iter()
            .filter(|l| **l > caller_def)
            .min()
            .map(|l| l.saturating_sub(1))
            .unwrap_or(total)
            .max(caller_def);
        let key = (bi, bn.to_string());
        let Some(callers) = pre.incoming.get(&key) else { return false };
        let Some(call_site) = callers
            .iter()
            .find(|(cf, cl, _, _, _, _)| *cf == ai && *cl > caller_def && *cl <= end)
        else {
            return false;
        };
        // arity 校验
        let call_text = files[ai].1.lines().nth(call_site.1.saturating_sub(1) as usize);
        let target_def = pre.defs[bi]
            .iter()
            .filter(|(n, l)| n == bn && *l <= bl as u32)
            .map(|(_, l)| *l)
            .max();
        let def_text = target_def.and_then(|dl| files[bi].1.lines().nth(dl.saturating_sub(1) as usize));
        if let (Some(ct), Some(dt)) = (call_text, def_text) {
            if let (Some((ca, _)), Some((dp, va))) = (paren_count(ct, bn), paren_count(dt, bn)) {
                let ok = if va { ca + 1 >= dp } else { ca == dp };
                if !ok {
                    return false;
                }
            }
        }
    }
    true
}

fn confidence_of(pre: &Pre, caller: usize, callee: usize, bound: bool, direct: bool) -> &'static str {
    if bound || caller == callee || direct {
        "certain"
    } else if pre
        .imports
        .get(&caller)
        .map(|s| s.contains(&callee))
        .unwrap_or(false)
    {
        "certain"
    } else {
        "inferred"
    }
}

struct WorkBudget {
    visits: usize,
}

/// 从 sink 反向可达入口；返回 (path, breakpoints, entry, sink_def)。
#[allow(clippy::type_complexity)]
fn payload_name(name: &str) -> bool {
    const TOK: [&str; 8] = [
        "process", "parse", "resolve", "read", "decode", "deserialize", "unmarshal", "convert",
    ];
    let lower = name.to_ascii_lowercase();
    TOK.iter().any(|t| lower.contains(t))
}

#[allow(clippy::type_complexity)]
fn reverse_reach(
    pre: &Pre,
    sink_file: usize,
    sink_line: u32,
    entries: &BTreeMap<(usize, u32), Value>,
    budget: &mut WorkBudget,
) -> (Vec<(usize, u32, String, &'static str)>, Vec<Value>, Value) {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let Some(start_def) = enclosing_line(&pre.def_lines[sink_file], sink_line) else {
        return (Vec::new(), Vec::new(), Value::Null);
    };
    let start_name = pre.defs[sink_file]
        .iter()
        .find(|(_, l)| *l == start_def)
        .map(|(n, _)| n.clone())
        .unwrap_or_default();

    if let Some(info) = entries.get(&(sink_file, start_def)).cloned() {
        let route = info.get("route").and_then(|v| v.as_str()).unwrap_or("");
        if route == start_name {
            return (Vec::new(), Vec::new(), Value::Null);
        }
        return (
            vec![
                (sink_file, start_def, start_name.clone(), "dataflow"),
                (sink_file, start_def, start_name, "dataflow"),
            ],
            Vec::new(),
            info,
        );
    }

    let mut banned: BTreeSet<(usize, u32)> = BTreeSet::new();
    let mut best: Option<(Vec<(usize, u32, String, &'static str)>, Value, usize)> = None;

    for _attempt in 0..2 {
        let mut dist: BTreeMap<(usize, u32), u32> = BTreeMap::new();
        let mut prev: BTreeMap<(usize, u32), ((usize, u32), String, &'static str)> = BTreeMap::new();
        let mut heap: BinaryHeap<Reverse<(u32, u32, usize, u32)>> = BinaryHeap::new();
        dist.insert((sink_file, start_def), 0);
        heap.push(Reverse((0, 0, sink_file, start_def)));
        let mut hit: Option<((usize, u32), Value)> = None;
        let mut weak_hit: Option<((usize, u32), Value)> = None;

        while let Some(Reverse((cost, hops, cf, cl))) = heap.pop() {
        // 确定性预算：只看访问数，不看墙钟时间（同输入必须同结果）。
            budget.visits += 1;
            if budget.visits > MAX_TOTAL_VISITS {
                break;
            }
            if dist.get(&(cf, cl)).map(|c| *c < cost).unwrap_or(false) {
                continue;
            }
            if let Some(info) = entries.get(&(cf, cl)) {
                const STRONG: [&str; 10] = [
                    "format", "substitute", "replace", "process", "decode", "parse",
                    "deserialize", "unmarshal", "execute", "render",
                ];
                let route = info.get("route").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                if STRONG.iter().any(|t| route.contains(t)) {
                    hit = Some(((cf, cl), info.clone()));
                    break;
                }
                if weak_hit.is_none() {
                    weak_hit = Some(((cf, cl), info.clone()));
                }
            }
            if hops as usize > MAX_DEPTH {
                continue;
            }
            let name = pre.defs[cf]
                .iter()
                .find(|(_, l)| *l == cl)
                .map(|(n, _)| n.clone())
                .unwrap_or_default();
            let Some(callers) = pre.incoming.get(&(cf, name)) else { continue };
            for (sf, sl, _bound, direct, install, ctor) in callers.iter() {
                if banned.contains(&(*sf, *sl)) {
                    continue;
                }
                let Some(caller_def) = enclosing_line(&pre.def_lines[*sf], *sl) else { continue };
                if banned.contains(&(*sf, caller_def)) {
                    continue;
                }
                let Some(caller_name) = pre.defs[*sf]
                    .iter()
                    .find(|(_, l)| *l == caller_def)
                    .map(|(n, _)| n.clone())
                else {
                    continue;
                };
                let edge_kind: &'static str = if *install || *ctor {
                    "construction"
                } else if *direct {
                    "dataflow"
                } else {
                    "call"
                };
                // 载荷转换函数优先（边代价 0），普通数据流 6，间接调用 40，构造/安装 100；
                // 若最短路径不含载荷跳，则 ban 掉首跳重搜，偏好"含 process/parse/read 跳"的证据链。
                let w: u32 = match edge_kind {
                    "construction" => 100,
                    "dataflow" if payload_name(&caller_name) => 0,
                    "dataflow" => 6,
                    _ => 40,
                };
                let ncost = cost + w;
                let key = (*sf, caller_def);
                if dist.get(&key).map(|c| *c <= ncost).unwrap_or(false) {
                    continue;
                }
                dist.insert(key, ncost);
                prev.insert(key, ((cf, cl), caller_name, edge_kind));
                heap.push(Reverse((ncost, hops + 1, *sf, caller_def)));
            }
        }

        let hit = hit.or(weak_hit);
        let Some(((ef, el), info)) = hit else { break };
        let mut rev: Vec<(usize, u32, String, &'static str)> = Vec::new();
        let mut cur = (ef, el);
        let mut guard = 0;
        loop {
            let name = pre.defs[cur.0]
                .iter()
                .find(|(_, l)| *l == cur.1)
                .map(|(n, _)| n.clone())
                .unwrap_or_default();
            let edge = prev.get(&cur).map(|(_, _, k)| *k).unwrap_or("entry");
            rev.push((cur.0, cur.1, name, edge));
            guard += 1;
            if guard > 64 {
                break;
            }
            match prev.get(&cur) {
                Some((p, _, _)) => cur = *p,
                None => break,
            }
        }
        let payload_hops = rev.iter().filter(|(_, _, n, _)| payload_name(n)).count();
        if best.as_ref().map(|(_, _, p)| payload_hops > *p).unwrap_or(true) {
            best = Some((rev.clone(), info.clone(), payload_hops));
        }
        if payload_hops >= 2 {
            return (rev, Vec::new(), info);
        }
        // 重搜：ban 掉入口之后的第一跳
        if rev.len() > 1 {
            banned.insert((rev[1].0, rev[1].1));
        } else {
            break;
        }
    }

    match best {
        Some((rev, info, hops)) if hops >= 2 => (rev, Vec::new(), info),
        Some((rev, info, _)) => {
            // 没有找到含载荷转换跳的证据链：显式标注"载荷边界未解析"，
            // 不假装这是完整数据流链（宁缺勿假）。
            let at = rev
                .get(1)
                .map(|(f, l, _, _)| format!("{}:{}", pre.paths.get(*f).cloned().unwrap_or_default(), l))
                .unwrap_or_default();
            (
                rev,
                vec![json!({
                    "kind": "payload_boundary",
                    "at": at,
                    "candidates": [],
                    "confidence": "low",
                })],
                info,
            )
        }
        None => (Vec::new(), Vec::new(), Value::Null),
    }
}

fn files_path(pre: &Pre, idx: usize) -> String {
    pre.paths.get(idx).cloned().unwrap_or_default()
}

/// 数据可控性（启发式）：sink 表达式/所在函数签名/前几步是否出现"请求侧"标识符。
/// 只判断"看起来来自请求"，不判断能否注入；basis 显式标注为 name_heuristic。
/// 从函数签名行解析参数名（Java/Python/JS 通用近似）。
fn params_of(sig: &str) -> Vec<String> {
    let Some(open) = sig.find('(') else { return Vec::new() };
    let Some(close) = sig[open..].find(')').map(|i| open + i) else { return Vec::new() };
    let inner = &sig[open + 1..close];
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in inner.chars() {
        match ch {
            '<' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            '>' | ']' | '}' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                push_param(&cur, &mut out);
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    push_param(&cur, &mut out);
    out
}

fn push_param(seg: &str, out: &mut Vec<String>) {
    let seg = seg.trim();
    if seg.is_empty() {
        return;
    }
    // 去掉注解/默认值，取最后的标识符
    let seg = seg.split('=').next().unwrap_or(seg);
    let name: String = seg
        .chars()
        .rev()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if name.is_empty() || name == "self" || name == "cls" {
        return;
    }
    if name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
        return; // 类型名（Java 参数 `String cmd` 里最后是变量名，已由反向取词处理；纯类型不是参数）
    }
    out.push(name);
}

/// 在 handler 到 sink 之间找“从请求参数派生出来的变量”（简易 def-use）。
///
/// 支持两类绑定：`const name = rhs`（lhs 末标识符）与 `const { name, age: a } = rhs`（解构，
/// 取 `{...}` 内的本地绑定名）——Express/Koa/Next 的 `const { name } = req.query/body` 是
/// 最常见的数据来源形态；旧版 lhs 取到 `}` 为空，导致 request_sourced 对这类 handler 恒假。
/// 赋值符判定排除 `==`/`===`/`<=`/`>=`/`!=`/`=>`，避免把条件表达式当赋源。
fn derived_from_params(content: &str, start_line: u32, end_line: u32, params: &[String]) -> BTreeSet<String> {
    let mut derived: BTreeSet<String> = BTreeSet::new();
    let lines: Vec<&str> = content.lines().collect();
    for i in start_line.saturating_sub(1) as usize..(end_line as usize).min(lines.len()) {
        let line = lines[i];
        // 找真正的赋值 '='：前一个字符不是 = ! < >（排除比较/箭头）
        let bytes = line.as_bytes();
        let eq = line.char_indices().find_map(|(idx, ch)| {
            if ch != '=' { return None; }
            let prev = if idx == 0 { None } else { Some(bytes[idx - 1] as char) };
            let next = bytes.get(idx + 1).copied().map(|b| b as char);
            if matches!(prev, Some('=') | Some('!') | Some('<') | Some('>')) || next == Some('=') || next == Some('>') {
                None
            } else {
                Some(idx)
            }
        });
        let Some(eq) = eq else { continue };
        let rhs = &line[eq + 1..];
        let direct_param = params.iter().any(|p| rhs.contains(p.as_str()))
            || derived.iter().any(|d| rhs.contains(d.as_str()));
        if !direct_param {
            continue;
        }
        let lhs = line[..eq].trim();
        // 解构绑定：`const { a, b: c } = ...` / `const [a, b] = ...`
        if let Some(open) = lhs.find('{') {
            if let Some(close) = lhs[open..].find('}') {
                let inner = &lhs[open + 1..open + close];
                for part in inner.split(',') {
                    let p = part.trim();
                    if p.is_empty() { continue; }
                    if let Some(rest) = p.strip_prefix("...") {
                        let rest = rest.trim();
                        if !rest.is_empty() { derived.insert(rest.to_string()); }
                        continue;
                    }
                    let no_default = p.split('=').next().unwrap_or(p).trim();
                    let alias = no_default.split(':').nth(1).unwrap_or(no_default).trim();
                    if !alias.is_empty() && alias.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$') {
                        derived.insert(alias.to_string());
                    }
                }
                continue;
            }
        }
        if let Some(open) = lhs.find('[') {
            let lhs_tail = &lhs[open..];
            for part in lhs_tail.trim_matches(|c| c == '[' || c == ']').split(',') {
                let p = part.trim();
                if !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$') {
                    derived.insert(p.to_string());
                }
            }
            continue;
        }
        let lhs_name: String = lhs
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if !lhs_name.is_empty() && !matches!(lhs_name.as_str(), "if" | "for" | "while" | "switch" | "return") {
            derived.insert(lhs_name);
        }
    }
    derived
}

/// 判断 sink 表达式是否使用参数（或由参数派生的变量）。
fn sink_uses_params(sink_expr: &str, params: &[String], derived: &BTreeSet<String>) -> bool {
    if params.iter().any(|p| sink_expr.contains(p.as_str())) {
        return true;
    }
    derived.iter().any(|d| sink_expr.contains(d.as_str()))
}

// ── 参数级可控性（confirm 级）的严格证明 ─────────────────────────────
// 2026-12-24：旧 `params_of`/`derived_from_params` 只是字符串启发式，会把
//   - `HttpServletResponse response` 这个接收者当成可控数据；
//   - 单字母参数 `s` 在 `response.addCookie(cookie)` 里 `contains` 命中；
//   - `String data = service.downloadCode(tableName)`（未知调用的返回值）当成参数派生
// 从而把 controller:255（data.length 数值）、utils:219（编码后的文件名）、cookie-utils:131
// （跨语言伪链）误标 confirmed。`controllability_basis=param_def_use`
// 必须意味着：HTTP handler 的请求数据参数（排除响应/会话/模型等框架对象），在同一函数体内
// 经简单赋值/纯变换传播到 sink 的数据实参；只做跨语言名字级图内的保守证明（宁缺勿假）。

#[derive(Clone, Debug)]
pub(crate) struct RequestParam {
    pub(crate) name: String,
    pub(crate) ty: String,
    pub(crate) bound: bool,
}

pub(crate) fn ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// 去掉 Java 注解（含带参数列表的注解），返回剩余声明文本。
pub(crate) fn strip_leading_java_annotations(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if !s.starts_with('@') {
            return s;
        }
        let bytes = s.as_bytes();
        let mut i = 1usize;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'(' {
            let mut depth = 0i32;
            let mut quote: Option<u8> = None;
            let mut escaped = false;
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
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
        }
        s = &s[i.min(s.len())..];
    }
}

/// 顶层按逗号切分参数表（考虑 () [] {} <> 与引号）。
pub(crate) fn split_signature_args(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (i, c) in inner.char_indices() {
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
        match c {
            '"' | '\'' => quote = Some(c),
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth = (depth - 1).max(0),
            ',' if depth == 0 => {
                out.push(inner[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(inner[start..].to_string());
    out
}

/// 解析 handler 形参：仅把可绑定请求数据的参数记为 bound。
/// 排除响应/会话/模型/Writer 等框架对象；数值/布尔不能承载注入载荷；动态语言只认明确的
/// 请求载体名（req/request/ctx/event/body/query/form/payload/input/data）。
pub(crate) fn request_params_of(sig: &str) -> Vec<RequestParam> {
    let Some(open) = sig.find('(') else { return Vec::new() };
    let Some(close) = sig[open..].find(')').map(|i| open + i) else { return Vec::new() };
    let inner = &sig[open + 1..close];
    let mut out = Vec::new();
    for raw in split_signature_args(inner) {
        let seg = raw.trim();
        if seg.is_empty() { continue; }
        // 去掉 Java 注解与 Python 默认值（顶层 `=`）。
        let mut s = strip_leading_java_annotations(seg);
        let mut q: Option<char> = None;
        let mut depth = 0i32;
        let mut cut = None;
        for (i, c) in s.char_indices() {
            if let Some(qq) = q { if c == qq { q = None; } continue; }
            match c {
                '"' | '\'' => q = Some(c),
                '<' | '(' | '[' => depth += 1,
                '>' | ')' | ']' => depth = (depth - 1).max(0),
                '=' if depth == 0 && !s[i..].starts_with("==") => { cut = Some(i); break; }
                _ => {}
            }
        }
        if let Some(cu) = cut { s = &s[..cu]; }
        let s = s.trim();
        if s.is_empty() { continue; }
        let toks: Vec<&str> = s.split_whitespace().collect();
        let last_raw = toks.last().copied().unwrap_or("").trim_matches(|c| c == ',' || c == ';');
        let last_raw = last_raw.trim_end_matches("[]");
        let name = last_raw.trim_start_matches(|c| c == '*' || c == '&');
        if name.is_empty() || !name.chars().next().map(|c| c == '_' || c == '$' || c.is_alphabetic()).unwrap_or(false) || !name.chars().all(ident_char) { continue; }
        if name == "self" || name == "cls" { continue; }
        if toks.len() == 1 {
            let lower = name.to_ascii_lowercase();
            let bound = matches!(lower.as_str(), "req" | "request" | "ctx" | "event" | "body" | "query" | "form" | "payload" | "input" | "data" | "params" | "args" | "cmd" | "target" | "filename" | "url" | "path");
            out.push(RequestParam { name: name.to_string(), ty: String::new(), bound });
            continue;
        }
        let ty_raw: Vec<&str> = toks[..toks.len() - 1].iter().copied().filter(|t| !matches!(*t, "final" | "const" | "volatile" | "transient")).collect();
        let ty = ty_raw.join(" ");
        let tl = ty.to_ascii_lowercase();
        let simple = ty_raw.last().copied().unwrap_or("").to_ascii_lowercase();
        let framework_obj = ["servletresponse", "servletoutputstream", "outputstream", "printwriter", "httpsession", "servletcontext", "modelmap", "modelandview", "bindingresult", "errors", "redirectattributes", "locale", "principal", "authentication", "httpservletresponse", "response"].iter().any(|t| simple == *t || tl.contains(t));
        let numeric = matches!(simple.as_str(), "byte" | "short" | "int" | "long" | "float" | "double" | "boolean" | "integer" | "bigdecimal" | "biginteger" | "char");
        let numeric = numeric || simple.trim_end_matches("[]").eq("byte");
        let bound = !framework_obj && !numeric;
        out.push(RequestParam { name: name.to_string(), ty: ty.trim().to_string(), bound });
    }
    out
}

/// 方法签名可能跨行：从 handler 定义行起拼到首个配对 `)` 的行（上限 10 行）。
pub(crate) fn handler_signature_text(content: &str, handler_line: u32) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let start = handler_line.saturating_sub(1) as usize;
    let mut out = String::new();
    let mut depth = 0i32;
    let mut seen_open = false;
    for l in lines.iter().skip(start).take(10) {
        out.push_str(l);
        out.push(' ');
        for c in l.chars() {
            if c == '(' { depth += 1; seen_open = true; } else if c == ')' { depth -= 1; }
        }
        if seen_open && depth <= 0 { break; }
        if !seen_open && l.contains(';') { break; }
    }
    out
}

/// 把“受污染标识符”的读取限制到真正可承载载荷的位置：`.length`/`.size()`/`.isEmpty()` 等
/// 数值/布尔读取不构成注入值（如 `data.length`）。
pub(crate) fn taint_ident_value_use(code: &str, ident: &str) -> bool {
    if ident.is_empty() { return false; }
    let bytes = code.as_bytes();
    for (start, _) in code.match_indices(ident) {
        let end = start + ident.len();
        let prev_ok = code[..start].chars().next_back().map(|c| !ident_char(c)).unwrap_or(true);
        let next_ok = code[end..].chars().next().map(|c| !ident_char(c)).unwrap_or(true);
        if !prev_ok || !next_ok { continue; }
        let after = code[end..].trim_start();
        let after_code = after.trim_start_matches('(').trim_start();
        let bounded = after.starts_with(".length") && after[".length".len()..].chars().next().map(|c| !ident_char(c)).unwrap_or(true)
            || after.starts_with(".size(") || after.starts_with(".size (")
            || after.starts_with(".isEmpty(") || after.starts_with(".isEmpty (")
            || after.starts_with(".hashCode(") || after.starts_with(".hashCode (")
            || after_code.starts_with(".size(") || after_code.starts_with(".isEmpty(");
        if !bounded { return true; }
        let _ = bytes;
    }
    false
}

/// RHS 的顶层纯变换白名单：只有可传递/加工值的纯函数才让污染继续传播；
/// 未知调用的返回值（如下载/HTTP 响应对象）不再视为请求参数派生；净化器不传播。
pub(crate) fn taint_preserving_call(name: &str) -> bool {
    const SAN: [&str; 10] = ["encode", "escape", "htmlEscape", "escapeHtml", "escapeJava", "escapeXml", "sanitize", "encodeURIComponent", "encodeURI", "clean"];
    if SAN.contains(&name) { return false; }
    const ALLOW: [&str; 28] = ["toString", "trim", "strip", "substring", "split", "replace", "replaceAll", "replaceFirst", "toLowerCase", "toUpperCase", "getBytes", "toCharArray", "chars", "concat", "valueOf", "format", "join", "append", "insert", "copyOf", "copyOfRange", "of", "asList", "stream", "map", "collect", "toList", "toSet"];
    // 不再把任意 get*()/is*() 当作纯变换：`service.getBy(name)` 里参数虽被 tainted 使用，
    // 返回值是未知调用结果而非已证明的派生值；只有显式纯字符串/集合变换才传播污染。
    ALLOW.contains(&name)
}

fn calls_taint_preserving(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            let mut j = i;
            while j > 0 && bytes[j - 1].is_ascii_whitespace() { j -= 1; }
            let end = j;
            while j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_' || bytes[j - 1] == b'$') { j -= 1; }
            if j < end {
                let callee = &code[j..end];
                if !matches!(callee, "if" | "for" | "while" | "switch" | "catch" | "synchronized" | "return" | "throw" | "assert" | "super" | "this") && !taint_preserving_call(callee) {
                    return false;
                }
            }
        }
        i += 1;
    }
    true
}

/// 表达式（已含在 RHS / sink 实参中）是否携带可注入的请求污染。
pub(crate) fn expr_carries_taint(expr: &str, tainted: &BTreeSet<String>) -> bool {
    let code = strip_string_literals(expr);
    if !calls_taint_preserving(&code) { return false; }
    tainted.iter().any(|t| taint_ident_value_use(&code, t))
}

/// 取 sink 调用（最右顶层调用，方法链取最后一段）的实参文本。
fn last_thinking_call_args(expr: &str) -> Option<&str> {
    let bytes = expr.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut depth = 0i32;
    let mut open: Option<usize> = None;
    let mut last: Option<(usize, usize)> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped { escaped = false; } else if b == b'\\' { escaped = true; } else if b == q { quote = None; }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' { quote = Some(b); i += 1; continue; }
        if b == b'(' {
            if depth == 0 { open = Some(i + 1); }
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                if let Some(o) = open.take() { last = Some((o, i)); }
            }
            if depth < 0 { break; }
        }
        i += 1;
    }
    last.map(|(a, b)| &expr[a..b])
}

/// sink 的可控实参：header_injection 的第二个参数（header 值）才是注入载值；
/// 第一个参数（header 名）固定不算（如常量 Content-Length）。
pub(crate) fn sink_control_args(kind: &str, sink_expr: &str) -> Option<String> {
    let args = last_thinking_call_args(sink_expr)?;
    let parts = split_top_args(args);
    let parts: Vec<&str> = parts.into_iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() { return None; }
    let use_parts: &[&str] = if kind == "header_injection" && parts.len() >= 2 { &parts[1..] } else { &parts[..] };
    Some(use_parts.join(","))
}

#[derive(Debug, Clone)]
struct ParamTaintProof {
    sources: Vec<String>,
    propagations: Vec<Value>,
}

/// 同一 HTTP handler 函数体内的参数级 def-use（保守）。
/// 返回 Some 表示 sink 的可注入实参确实由请求绑定参数经赋值/纯变换得到；
/// 空 sources 或 None 表示未成立（不把未知调用返回值/响应对象/长度当可控数据）。
fn intraproc_param_taint(content: &str, handler_line: u32, sink_line: u32, kind: &str, sink_expr: &str) -> Option<ParamTaintProof> {
    if sink_line <= handler_line { return None; }
    let sig = handler_signature_text(content, handler_line);
    let params = request_params_of(&sig);
    if params.is_empty() { return None; }
    let mut taint: BTreeSet<String> = BTreeSet::new();
    let mut sources: Vec<String> = Vec::new();
    for p in params.iter().filter(|p| p.bound) {
        taint.insert(p.name.clone());
        sources.push(format!("{}:{}", p.name, if p.ty.is_empty() { "untyped" } else { p.ty.as_str() }));
    }
    if taint.is_empty() { return None; }
    let lines: Vec<&str> = content.lines().collect();
    let lo = handler_line as usize;
    let hi = (sink_line as usize).saturating_sub(1).min(lines.len());
    let mut propagations: Vec<Value> = Vec::new();
    for i in lo..hi {
        let raw = lines.get(i).copied().unwrap_or("");
        let t = raw.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") { continue; }
        // 找顶层赋值符 `=`/`+=`（跳过比较、箭头、字符串）。
        let bytes = raw.as_bytes();
        let mut quote = false;
        let mut esc = false;
        let mut depth = 0i32;
        let mut op: Option<(usize, bool)> = None; // (byte idx, is_plus_eq)
        for (bi, ch) in raw.char_indices() {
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
                    if prev == b'+' {
                        op = Some((bi, true));
                        break;
                    }
                    if matches!(prev, b'=' | b'!' | b'<' | b'>') || next == b'=' || next == b'>' { continue; }
                    op = Some((bi, false));
                    break;
                }
                _ => {}
            }
        }
        let _ = t;
        let Some((eq, plus)) = op else { continue };
        let rhs = &raw[eq + 1 + if plus { 0 } else { 0 }..];
        let lhs = raw[..if plus { eq.saturating_sub(1) } else { eq }].trim();
        // LHS 必须是简单局部变量（允许 final/类型声明）；字段/数组元素/成员赋值不跟踪。
        let lhs_tail = lhs.trim_end();
        let lhs_name: String = lhs_tail.chars().rev().take_while(|c| ident_char(*c)).collect::<Vec<_>>().into_iter().rev().collect();
        if lhs_name.is_empty() || matches!(lhs_name.as_str(), "if" | "for" | "while" | "switch" | "return") { continue; }
        let before_name = &lhs_tail[..lhs_tail.len() - lhs_name.len()];
        if before_name.trim_end().ends_with('.') || before_name.trim_end().ends_with(']') { continue; }
        let rhs_tainted = expr_carries_taint(rhs, &taint);
        if rhs_tainted || (plus && taint.contains(&lhs_name)) {
            if taint.insert(lhs_name.clone()) {
                propagations.push(json!({"to": lhs_name, "line": i + 1, "expr": t.chars().take(180).collect::<String>()}));
            }
        } else if !plus {
            // 简单局部变量被不含污染的值重新赋值 ⇒ 旧污染被覆盖。
            taint.remove(&lhs_name);
        }
    }
    let args = sink_control_args(kind, sink_expr)?;
    if expr_carries_taint(&args, &taint) {
        Some(ParamTaintProof { sources, propagations })
    } else {
        None
    }
}

fn request_sourced(sink_expr: &str, sink_def_sig: &str, context: &str, steps: &[Value]) -> bool {
    // 证据优先级：函数签名（参数/注解）> 表达式里的高信号请求对象。
    // 只看签名可避免把"远程响应 body"误判成请求输入（zfile 的 /115、/sharepoint 即此误报）。
    let sig = sink_def_sig.to_ascii_lowercase();
    const STRONG_SIG: [&str; 14] = [
        "request", "req.", "getparameter", "httpservletrequest", "requestbody",
        "requestparam", "multipartfile", "form", "query", "args", "cmd", "target",
        "filename", "payload",
    ];
    if STRONG_SIG.iter().any(|t| sig.contains(t)) {
        return true;
    }
    // Python 等无签名注解：只认明确的请求取值访问器（避免把 HttpRequest 之类的
    // 上游 HTTP 客户端误判为请求输入）
    const ACCESSORS: [&str; 25] = [
        "request.args", "request.form", "request.get_json", "request.query",
        "request.json", "request.values", "request.headers", "request.data",
        // JS/TS（Express/Koa/Next/Cloudflare Workers）：
        "req.query", "req.params", "req.body", "req.cookies", "req.headers",
        "request.query", "request.params", "request.body", "request.cookies", "request.headers",
        "ctx.query", "ctx.params", "ctx.request.body", "event.queryparameters", "event.pathparameters",
        "event.body", "params.id",
    ];
    let ctx = context.to_ascii_lowercase();
    if ACCESSORS.iter().any(|t| ctx.contains(t)) {
        return true;
    }
    let expr = sink_expr.to_ascii_lowercase();
    if ACCESSORS.iter().any(|t| expr.contains(t)) {
        return true;
    }
    let _ = steps;
    false
}

/// 去掉字符串字面量（双引号/单引号），用于判断实参是否"纯字面量"。
pub(crate) fn strip_string_literals(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                // 字符串内的反斜杠转义：`\"` 不结束字面量（如 Content-Disposition 里的引号）
                if c == '\\' {
                    let _ = chars.next();
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                } else {
                    out.push(c);
                }
            }
        }
    }
    out
}

/// 顶层实参切分（考虑括号/方括号/花括号与字符串）。
pub(crate) fn split_top_args(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if c == '\\' {
                escaped = true;
                continue;
            }
            if escaped {
                escaped = false;
                continue;
            }
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

/// 取表达式里第一个调用括号内的实参串。
fn first_call_args(expr: &str) -> Option<&str> {
    let open = expr.find('(')?;
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in expr[open..].char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if c == '\\' {
                escaped = true;
                continue;
            }
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&expr[open + 1..open + i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// 实参是否为常量形态：纯字面量/数字/布尔，或单个全大写标识符（项目常量约定）。
fn arg_is_constant(arg: &str) -> bool {
    let t = arg.trim();
    if t.is_empty() {
        return false;
    }
    if t == "true" || t == "false" || t == "null" || t == "undefined" || t == "None" {
        return true;
    }
    let stripped = strip_string_literals(t);
    let has_ident = stripped.chars().any(|c| c.is_alphabetic());
    if !has_ident {
        return true;
    }
    t.chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '.')
}

/// 汇实参是否"常量目标"：整体不可控（例如 redirect 到固定路径）。
fn constant_sink_argument(kind: &str, expr: &str) -> bool {
    let Some(args) = first_call_args(expr) else { return false };
    let parts = split_top_args(args);
    let non_empty: Vec<&str> = parts.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if non_empty.is_empty() {
        return false;
    }
    if non_empty.iter().all(|a| arg_is_constant(a)) {
        return true;
    }
    if kind == "redirect" {
        let first = non_empty[0];
        if arg_is_constant(first) {
            return true;
        }
        if let Some(inner) = first.find("new URL(") {
            let rest = first[inner + "new URL(".len()..].trim_start();
            if rest.starts_with('"') || rest.starts_with('\'') {
                return true;
            }
            let after = rest.split(',').next().unwrap_or("").trim();
            if arg_is_constant(after) {
                return true;
            }
        }
    }
    false
}

/// 汇调用是否解析到"项目内自定义包装函数"（而非已知库 API）。
fn sink_resolution(
    pre: &Pre,
    def_names: &BTreeSet<String>,
    fi: usize,
    expr: &str,
    recv_type: &str,
) -> &'static str {
    // 接收者类型能解析到项目内定义 ⇒ 视为自有类型上的包装调用
    if !recv_type.is_empty() && def_names.contains(recv_type) {
        return "local_wrapper";
    }
    let Some(open) = expr.find('(') else { return "unknown" };
    let head = expr[..open].trim_end();
    let name: String = head
        .chars()
        .rev()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if name.is_empty() {
        return "unknown";
    }
    let defined_here = pre
        .defs
        .get(fi)
        .map(|d| d.iter().any(|(n, _)| n == &name))
        .unwrap_or(false);
    if def_names.contains(&name) && !defined_here {
        return "local_wrapper";
    }
    "library_api"
}

/// 汇内文法判定：返回 (标签, 是否"可证明安全")。
/// sql: 占位符参数化且无拼接 ⇒ 安全；显式拼接 ⇒ 动态。
fn sink_grammar(kind: &str, expr: &str) -> (&'static str, bool) {
    let has_plus = expr.split('+').count() > 1;
    let has_interp = expr.contains("${");
    match kind {
        "sql" => {
            let placeholder = expr.contains("?") || expr.contains("$1") || expr.matches(':').count() >= 1;
            if placeholder && !has_plus {
                ("parameterized", true)
            } else if has_plus || has_interp {
                ("concatenated", false)
            } else {
                ("literal_or_unknown", false)
            }
        }
        "template" | "eval" | "spel" | "script_engine" | "ognl" | "groovy" => {
            if has_plus || has_interp {
                ("dynamic_template", false)
            } else {
                ("literal_template", true)
            }
        }
        "path" | "file_write" => {
            if expr.contains("..") || has_plus {
                ("suspicious_concat", false)
            } else {
                ("unknown", false)
            }
        }
        "exec" => {
            if has_plus || has_interp {
                ("shell_concat", false)
            } else {
                ("literal_or_unknown", false)
            }
        }
        _ => ("n/a", false),
    }
}

// ── 接收者类型推断 v2：局部声明 / 参数 / 字段 / 别名链 ──────────────────────
// 纯文本确定性推断：不读时钟、不用随机数；同一输入必得同一结果。
// 返回值第二项是类型来源，供 evidence.receiver_type_source 消费。

/// 已知容器/包裹型泛型外层：取内层元素类型作为接收者类型。
const CONTAINER_GENERICS: &[&str] = &[
    "list", "arraylist", "linkedlist", "vector", "stack", "set", "hashset", "treeset",
    "linkedhashset", "sortedset", "collection", "iterable", "queue", "deque", "arraydeque",
    "optional", "vec", "box", "rc", "arc", "refcell", "cell", "mutex", "rwlock", "future",
    "promise", "observable", "flux", "mono", "publisher",
];

/// map 型泛型外层：第二个类型参数（值类型）才是有用类型。
const MAP_GENERICS: &[&str] = &[
    "map", "hashmap", "treemap", "linkedhashmap", "concurrentmap", "concurrenthashmap",
];

/// 字段回溯窗口上限（行）：只扫方法定义行上方，避免整文件线性扫描。
const FIELD_SCAN_LINES: usize = 800;

/// 调用链最左端标识符（a.b().c() 取 a）。
fn receiver_base_of(expr: &str) -> String {
    let Some(open) = expr.find('(') else { return String::new() };
    let head = expr[..open].trim_end();
    let recv: String = head
        .trim_end_matches('.')
        .chars()
        .rev()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$' || *c == '.')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let mut segs = recv.split('.');
    let first = segs.next().unwrap_or("");
    // this.foo.bar() / self.foo.bar()：接收者类型属于 foo（字段/属性），不是关键字本身。
    if first == "this" || first == "self" {
        return segs.next().unwrap_or("").to_string();
    }
    first.to_string()
}

/// 去掉左侧声明关键字前缀（let/const/var/final），供别名提取。
fn strip_decl_keyword(t: &str) -> Option<&str> {
    const KWS: [&str; 5] = ["let ", "const ", "var ", "final ", "readonly "];
    KWS.iter()
        .find_map(|kw| t.strip_prefix(*kw).map(|rest| rest.trim_start()))
}

/// 简单标识符（允许 this./self. 前缀、声明关键字与行尾分号）。
fn simple_ident_of(s: &str) -> Option<String> {
    let mut t = s.trim().trim_end_matches(';').trim();
    if let Some(rest) = t.strip_prefix("this.") {
        t = rest;
    } else if let Some(rest) = t.strip_prefix("self.") {
        t = rest;
    }
    let mut guard = 0usize;
    while guard < 4 {
        let Some(rest) = strip_decl_keyword(t) else { break };
        t = rest;
        guard += 1;
    }
    if t.is_empty() || t.len() > 64 {
        return None;
    }
    let first = t.chars().next()?;
    if !(first.is_alphabetic() || first == '_' || first == '$') {
        return None;
    }
    if !t.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$') {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "return" | "new" | "this" | "self" | "super" | "null" | "none" | "true" | "false"
    ) {
        return None;
    }
    Some(t.to_string())
}

/// 去注解/可空/数组后缀，保留限定名与泛型主体。
fn strip_type_suffixes(ty: &str) -> &str {
    let mut t = ty.trim();
    let mut guard = 0usize;
    while guard < 8 {
        guard += 1;
        if t.ends_with("[]") {
            t = t[..t.len() - 2].trim_end();
        } else if t.ends_with("...") {
            t = t[..t.len() - 3].trim_end();
        } else if t.ends_with('?') {
            t = t[..t.len() - 1].trim_end();
        } else if t.starts_with('@') || t.starts_with('?') || t.starts_with('!') {
            t = t[1..].trim_start();
        } else {
            break;
        }
    }
    t
}

/// 类型外层名（List<Foo> 取 List，pkg.Foo 保留原样）。
fn base_type_name(ty: &str) -> String {
    let t = strip_type_suffixes(ty);
    let body = match t.find('<') {
        Some(p) => t[..p].trim_end(),
        None => t,
    };
    body.trim().to_string()
}

/// 声明的接收者类型归一：泛型容器取内层、自有泛型取外层。
fn refine_receiver_type(ty: &str) -> String {
    refine_type_inner(ty, 0)
}

fn refine_type_inner(ty: &str, depth: usize) -> String {
    let t = strip_type_suffixes(ty);
    if t.is_empty() {
        return String::new();
    }
    let outer = base_type_name(t);
    if depth >= 3 {
        return outer;
    }
    let Some(open) = t.find('<') else { return outer };
    let Some(close) = t.rfind('>') else { return outer };
    if close <= open {
        return outer;
    }
    let parts = split_generic_args(&t[open + 1..close]);
    let outer_l = outer.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let pick = if MAP_GENERICS.contains(&outer_l.as_str()) {
        parts.last().copied()
    } else if CONTAINER_GENERICS.contains(&outer_l.as_str()) {
        parts.first().copied()
    } else {
        None
    };
    match pick {
        Some(p) if !p.trim().is_empty() => refine_type_inner(p, depth + 1),
        _ => outer,
    }
}

/// 泛型实参按顶层逗号切分（只跟踪尖括号）。
fn split_generic_args(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

/// 读取一个类型记号（Foo / pkg.Foo[] / List<Foo> / Map<String, List<Foo>>）。
fn take_type_token(s: &str) -> String {
    // 跳过 Rust/C++ 形态的类型限定前缀：&mut / & / * / readonly
    let mut rest = s.trim_start();
    let mut guard = 0usize;
    while guard < 6 {
        guard += 1;
        if rest.starts_with('&') || rest.starts_with('*') {
            rest = rest[1..].trim_start();
        } else if let Some(r) = rest.strip_prefix("mut ") {
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix("readonly ") {
            rest = r.trim_start();
        } else {
            break;
        }
    }
    let s = rest;
    let mut out = String::new();
    let mut angle = 0i32;
    for c in s.chars() {
        if angle > 0 {
            match c {
                '<' => {
                    angle += 1;
                    out.push(c);
                }
                '>' => {
                    angle -= 1;
                    out.push(c);
                }
                ',' => out.push(c),
                '[' | ']' => out.push(c),
                _ if c.is_whitespace() => {}
                _ if c.is_alphanumeric()
                    || c == '_'
                    || c == '.'
                    || c == '$'
                    || c == '?'
                    || c == '@' =>
                {
                    out.push(c);
                }
                _ => break,
            }
            continue;
        }
        match c {
            '<' => {
                angle += 1;
                out.push(c);
            }
            '[' => out.push(c),
            ']' => {
                out.push(c);
                break;
            }
            _ if c.is_alphanumeric() || c == '_' || c == '.' || c == '$' => out.push(c),
            _ => break,
        }
    }
    out.trim().to_string()
}

/// 标识符前紧邻的类型记号（反向扫描，支持泛型与数组）。
fn trailing_type_before(before: &str) -> String {
    let chars: Vec<char> = before.chars().collect();
    let mut i = chars.len();
    let mut angle = 0i32;
    let mut bracket = 0i32;
    while i > 0 {
        let c = chars[i - 1];
        if c == '>' {
            angle += 1;
            i -= 1;
            continue;
        }
        if c == '<' {
            if angle == 0 {
                break;
            }
            angle -= 1;
            i -= 1;
            continue;
        }
        if c == ']' {
            bracket += 1;
            i -= 1;
            continue;
        }
        if c == '[' {
            if bracket == 0 {
                break;
            }
            bracket -= 1;
            i -= 1;
            continue;
        }
        if angle > 0 || bracket > 0 {
            i -= 1;
            continue;
        }
        if c.is_alphanumeric() || c == '_' || c == '.' || c == '$' || c == '@' || c == '?' {
            i -= 1;
            continue;
        }
        break;
    }
    chars[i..].iter().collect::<String>().trim().to_string()
}

/// 窗口内单行声明形态（保持原分支顺序：new → ident: → Type ident）。
fn decl_type_on_line(t: &str, ident: &str) -> Option<String> {
    // 1) new Type(：构造类型即实例类型（取外层）
    if let Some(pos) = t.find("new ") {
        let ty = take_type_token(&t[pos + 4..]);
        if !ty.is_empty() {
            return Some(base_type_name(&ty));
        }
    }
    // 2) ident: Type（TS/Python/Kotlin 标注）
    if let Some(pos) = t.find(&format!("{}:", ident)) {
        let ty = take_type_token(t[pos + ident.len() + 1..].trim_start());
        if !ty.is_empty() {
            return Some(refine_receiver_type(&ty));
        }
    }
    // 3) Type ident（Java/C#/Go，类型需大写开头）
    if let Some(pos) = t.find(&format!("{} ", ident)) {
        let ty = trailing_type_before(t[..pos].trim_end());
        if !ty.is_empty() {
            let base = base_type_name(&ty);
            if base.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                return Some(refine_receiver_type(&ty));
            }
        }
    }
    None
}

/// ident: 的位置（带前边界校验，避免 myfoo: 命中 foo:）。
fn ident_annotation_pos(t: &str, ident: &str) -> Option<usize> {
    let needle = format!("{}:", ident);
    let mut from = 0usize;
    while let Some(rel) = t[from..].find(&needle) {
        let pos = from + rel;
        from = pos + needle.len().max(1);
        let prev = t[..pos].chars().next_back();
        let ok = match prev {
            None => true,
            Some(c) => {
                c.is_whitespace() || c == ',' || c == '(' || c == '{' || c == ';' || c == '<'
            }
        };
        if ok {
            return Some(pos);
        }
    }
    None
}

/// 函数签名区参数声明：Foo foo / foo: Foo。
fn param_type_on_line(t: &str, ident: &str) -> Option<String> {
    let mut from = 0usize;
    while let Some(rel) = t[from..].find(ident) {
        let pos = from + rel;
        from = pos + ident.len();
        let next = t[pos + ident.len()..].chars().next();
        let ok_next = match next {
            None => true,
            Some(c) => c == ',' || c == ')' || c == ':' || c.is_whitespace(),
        };
        if !ok_next {
            continue;
        }
        let prev = t[..pos].chars().next_back();
        let ok_prev = match prev {
            None => false,
            Some(c) => c.is_whitespace() || c == ',' || c == '(',
        };
        if !ok_prev {
            continue;
        }
        let ty = trailing_type_before(t[..pos].trim_end());
        if ty.is_empty() {
            continue;
        }
        let base = base_type_name(&ty);
        if !base.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
            continue;
        }
        return Some(refine_receiver_type(&ty));
    }
    if let Some(pos) = ident_annotation_pos(t, ident) {
        let ty = take_type_token(t[pos + ident.len() + 1..].trim_start());
        if !ty.is_empty() {
            return Some(refine_receiver_type(&ty));
        }
    }
    None
}

/// 行首空白宽度（制表符按 1 计）：成员声明与方法签名同缩进。
fn leading_ws(line: &str) -> usize {
    line.chars().take_while(|c| c.is_whitespace()).count()
}

/// 函数签名区结束行（0 基）：定义行起括号平衡回到 0 的那一行。
fn signature_end_index(lines: &[&str], start: usize) -> usize {
    if start >= lines.len() {
        return start;
    }
    let mut depth = 0i32;
    let mut seen = false;
    let mut idx = start;
    let end = (start + 40).min(lines.len());
    while idx < end {
        for c in lines[idx].chars() {
            match c {
                '(' => {
                    depth += 1;
                    seen = true;
                }
                ')' => depth -= 1,
                _ => {}
            }
        }
        if seen && depth <= 0 {
            return idx;
        }
        idx += 1;
    }
    start
}

/// 窗口内声明推断：签名区 → param，函数体 → local_decl。
fn receiver_type_in_window(
    lines: &[&str],
    lo: usize,
    hi: usize,
    ident: &str,
    sig_end: usize,
) -> Option<(String, &'static str)> {
    let end = hi.min(lines.len());
    for idx in lo..end {
        let t = lines[idx].trim();
        if t.is_empty() || !t.contains(ident) {
            continue;
        }
        let in_sig = idx <= sig_end;
        if in_sig {
            if let Some(ty) = param_type_on_line(t, ident) {
                if !ty.is_empty() {
                    return Some((ty, "param"));
                }
            }
        }
        if let Some(ty) = decl_type_on_line(t, ident) {
            if !ty.is_empty() {
                return Some((ty, if in_sig { "param" } else { "local_decl" }));
            }
        }
    }
    None
}

/// 容器（类/结构体）声明行：向上回溯字段时遇到即停，避免跨类。
fn is_container_header(t: &str) -> bool {
    if !t.ends_with('{') {
        return false;
    }
    const HEADERS: [&str; 7] = [
        "class", "interface", "enum", "struct", "impl", "namespace", "module",
    ];
    t.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|tok| !tok.is_empty())
        .any(|tok| HEADERS.contains(&tok))
}

/// 成员字段声明行 → 类型（private Foo foo; / protected Foo foo = / Foo foo; / foo: Foo;）。
fn field_decl_line(t: &str, ident: &str) -> Option<String> {
    if ident.is_empty() || t.contains("->") || t.contains('{') {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    for kw in [
        "return ", "import ", "package ", "using ", "use ", "fn ", "func ", "def ", "function ",
        "let ", "const ", "var ", "throw ",
    ] {
        if lower.contains(kw) {
            return None;
        }
    }
    // A) foo: Type（TS/C# 字段标注）
    if let Some(pos) = ident_annotation_pos(t, ident) {
        let ty = take_type_token(t[pos + ident.len() + 1..].trim_start());
        if !ty.is_empty() {
            return Some(refine_receiver_type(&ty));
        }
    }
    // B) [修饰符] Type foo 后接 ; = , 或行尾
    let mut from = 0usize;
    while let Some(rel) = t[from..].find(ident) {
        let pos = from + rel;
        from = pos + ident.len();
        let next = t[pos + ident.len()..].chars().next();
        let ok_next = match next {
            None => true,
            Some(c) => c == ';' || c == '=' || c == ',' || c.is_whitespace(),
        };
        if !ok_next {
            continue;
        }
        let prev = t[..pos].chars().next_back();
        let ok_prev = match prev {
            None => false,
            Some(c) => c.is_whitespace() || c == ',' || c == '(' || c == ';',
        };
        if !ok_prev {
            continue;
        }
        let ty = trailing_type_before(t[..pos].trim_end());
        if ty.is_empty() {
            continue;
        }
        let base = base_type_name(&ty);
        if !base.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
            continue;
        }
        return Some(refine_receiver_type(&ty));
    }
    None
}

/// 函数定义行上方的成员声明（主流约定：字段先于方法）。
fn field_type_above(lines: &[&str], def_idx: usize, ident: &str) -> Option<String> {
    if def_idx == 0 || def_idx >= lines.len() || ident.is_empty() {
        return None;
    }
    let def_indent = leading_ws(lines[def_idx]);
    let limit = def_idx.saturating_sub(FIELD_SCAN_LINES);
    let mut open_up = 0i32;
    let mut idx = def_idx;
    while idx > limit {
        idx -= 1;
        let raw = lines[idx];
        let t = raw.trim();
        if t.is_empty()
            || t.starts_with("//")
            || t.starts_with('*')
            || t.starts_with("/*")
            || t.starts_with('#')
        {
            continue;
        }
        if is_container_header(t) {
            break;
        }
        let opens = t.matches('(').count() as i32;
        let closes = t.matches(')').count() as i32;
        let d = closes - opens;
        if open_up > 0 || d != 0 {
            open_up += d;
            if open_up < 0 {
                open_up = 0;
            }
            continue;
        }
        if t.ends_with('{') || t.ends_with('}') {
            continue;
        }
        if leading_ws(raw) != def_indent {
            continue;
        }
        if !t.contains(ident) {
            continue;
        }
        if let Some(ty) = field_decl_line(t, ident) {
            return Some(ty);
        }
    }
    None
}

/// 单赋值位置：排除 == != <= >= => 与多赋值行。
fn assign_pos(line: &str) -> Option<usize> {
    let b = line.as_bytes();
    let mut found: Option<usize> = None;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'=' {
            let prev = if i > 0 { b[i - 1] } else { 0 };
            let next = if i + 1 < b.len() { b[i + 1] } else { 0 };
            let prev_bad = matches!(
                prev,
                b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|'
                    | b'^' | b':'
            );
            let next_bad = next == b'=' || next == b'>';
            if !prev_bad && !next_bad {
                if found.is_some() {
                    return None;
                }
                found = Some(i);
            }
        }
        i += 1;
    }
    found
}

/// 别名回溯：ident = other / other = ident（双向类型等价边），近处优先。
fn alias_source_in_window(lines: &[&str], lo: usize, hi: usize, ident: &str) -> Option<String> {
    let mut idx = hi.min(lines.len());
    let floor = lo.min(idx);
    while idx > floor {
        idx -= 1;
        let t = lines[idx].trim();
        if t.is_empty()
            || t.starts_with("//")
            || t.starts_with('*')
            || t.starts_with("/*")
            || t.starts_with('#')
        {
            continue;
        }
        if !t.contains(ident) {
            continue;
        }
        let Some(eq) = assign_pos(t) else { continue };
        let lhs = simple_ident_of(&t[..eq]);
        let rhs = simple_ident_of(&t[eq + 1..]);
        let (Some(lhs), Some(rhs)) = (lhs, rhs) else { continue };
        if lhs == rhs {
            continue;
        }
        if lhs == ident {
            return Some(rhs);
        }
        if rhs == ident {
            return Some(lhs);
        }
    }
    None
}

/// 解析接收者类型：局部/参数 → 字段 → 别名链（深度 ≤ 3）。
fn resolve_receiver_type(
    lines: &[&str],
    def_idx: usize,
    lo: usize,
    hi: usize,
    ident: &str,
    depth: usize,
) -> (String, &'static str) {
    if ident.len() < 2 || depth > 3 {
        return (String::new(), "none");
    }
    let sig_end = signature_end_index(lines, def_idx);
    if let Some((ty, src)) = receiver_type_in_window(lines, lo, hi, ident, sig_end) {
        return (ty, src);
    }
    if let Some(ty) = field_type_above(lines, def_idx, ident) {
        return (ty, "field");
    }
    if depth >= 3 {
        return (String::new(), "none");
    }
    if let Some(src_ident) = alias_source_in_window(lines, lo, hi, ident) {
        let (ty, _) = resolve_receiver_type(lines, def_idx, lo, hi, &src_ident, depth + 1);
        if !ty.is_empty() {
            return (ty, "alias");
        }
    }
    (String::new(), "none")
}

/// 接收者类型 + 来源（local_decl|field|param|alias|none）。
fn receiver_type_rich(
    content: &str,
    def_start: u32,
    sink_line: u32,
    expr: &str,
) -> (String, &'static str) {
    let recv = receiver_base_of(expr);
    if recv.is_empty() || recv.len() < 2 {
        return (String::new(), "none");
    }
    let lines: Vec<&str> = content.lines().collect();
    let def_idx = def_start.saturating_sub(1) as usize;
    let lo = def_idx.min(lines.len());
    let hi = (sink_line as usize).min(lines.len());
    if lo >= hi {
        return (String::new(), "none");
    }
    resolve_receiver_type(&lines, def_idx, lo, hi, &recv, 0)
}

/// 兼容旧签名：只返回类型名（来源见 receiver_type_rich）。
#[allow(dead_code)]
fn receiver_type_of(content: &str, def_start: u32, sink_line: u32, expr: &str) -> String {
    receiver_type_rich(content, def_start, sink_line, expr).0
}

/// 行级花括号深度（粗略：忽略字符串/行注释内的括号），用于守卫支配的近似判定。
fn line_brace_depths(lines: &[&str]) -> Vec<i32> {
    let mut out = Vec::with_capacity(lines.len());
    let mut depth = 0i32;
    for line in lines {
        out.push(depth);
        let mut in_s = false;
        let mut in_d = false;
        let mut prev = '\0';
        for c in line.chars() {
            match c {
                '"' if !in_s && prev != '\\' => in_d = !in_d,
                '\'' if !in_d && prev != '\\' => in_s = !in_s,
                '{' if !in_s && !in_d => depth += 1,
                '}' if !in_s && !in_d => depth -= 1,
                _ => {}
            }
            prev = c;
        }
        // 行尾 `//` 注释里的括号已计入；行首深度差通常仍可用（近似）
    }
    out
}

/// 朴素缩进深度（Python 等缩进语言）。
fn line_indent_depths(lines: &[&str]) -> Vec<i32> {
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let n = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        out.push((n / 4) as i32);
    }
    out
}

/// 守卫是否"必然经过"：与汇同深度，或在守卫后 3 行内有无条件退出。
fn guard_dominates_line(depths: &[i32], lines: &[&str], guard_idx: usize, sink_idx: usize) -> bool {
    if guard_idx >= sink_idx {
        return false;
    }
    let gd = depths.get(guard_idx).copied().unwrap_or(0);
    let sd = depths.get(sink_idx).copied().unwrap_or(0);
    if gd == sd {
        return true;
    }
    if gd < sd {
        return false;
    }
    // 更深的守卫：只有提前退出（if (...) return/throw/continue/break/next）才保证后续不执行
    for k in guard_idx..(guard_idx + 4).min(lines.len()) {
        let t = lines[k].trim();
        if t.contains("return")
            || t.contains("throw ")
            || t.starts_with("continue")
            || t.starts_with("break")
            || t.starts_with("next")
            || t.contains("raise ")
            || t.contains("panic(")
        {
            return true;
        }
        if t.ends_with('}') || t.ends_with(");") {
            break;
        }
    }
    false
}

// ── 块级支配（函数内 CFG 近似） ──────────────────────────────
// 旧近似 `guard_dominates_line` 只看"行深度 + 守卫后 3 行有无退出"：
// `if (a) { guard(); }` 与 `if (a) { guard(); return; }` 被当成同一类，
// 兄弟分支（if/else）也会被当成顺序执行。这里在**同一文件内**把花括号解析成
// 块区间 [open, close] 与块类型，按块嵌套关系判定"到汇的每条路径是否都经过
// 守卫"；不建跨函数/跨文件 IR。缩进语言（.py 等无花括号块头）保留旧的
// indent 深度逻辑兜底。

/// 花括号块数量上限（防病态输入；超限按解析失败回退旧逻辑）。
const MAX_BLOCK_SPANS: usize = 20_000;

/// 块类型：只区分"顺序执行"与"条件/循环（可能不执行）"。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BlockKind {
    /// if（含 else if）分支体
    If,
    /// else 分支体
    Else,
    For,
    While,
    Do,
    Switch,
    Try,
    Catch,
    /// finally 体：无论 try 如何结束都会执行
    Finally,
    /// 其他块（函数体/闭包体/对象字面量/match 体等）
    Other,
}

impl BlockKind {
    /// 条件/循环块：到达外层时其内容不保证执行（分支可绕开、循环可 0 次）。
    fn conditional(self) -> bool {
        !matches!(self, BlockKind::Finally)
    }
}

/// 花括号块区间（行下标闭区间）。同行开闭的块不严格包含任何行，视为行内透明。
#[derive(Clone, Copy, Debug)]
struct BlockSpan {
    open: usize,
    close: usize,
    kind: BlockKind,
    parent: Option<usize>,
    depth: usize,
}

/// 文件内块树：块区间 + 每行所属最内层块（块头行/块尾行归外层）。
struct BlockTree {
    spans: Vec<BlockSpan>,
    line_block: Vec<Option<usize>>,
}

impl BlockTree {
    /// 解析块区间并建立"行 → 最内层块"映射；无主 `}`（字符串/块注释干扰）视为解析失败。
    fn build(lines: &[&str]) -> Result<BlockTree, ()> {
        let spans = parse_block_spans(lines)?;
        let mut line_block: Vec<Option<usize>> = vec![None; lines.len()];
        for (i, span) in spans.iter().enumerate() {
            // 严格包含：块头行（语句在上一层执行）与块尾行不计入本块。
            let end = span.close.min(lines.len());
            for k in (span.open + 1)..end {
                let deeper = match line_block[k] {
                    None => true,
                    Some(cur) => span.depth > spans[cur].depth,
                };
                if deeper {
                    line_block[k] = Some(i);
                }
            }
        }
        Ok(BlockTree { spans, line_block })
    }
}

/// 扫描花括号：跳过行内字符串/字符字面量与 `//` 行注释；返回块区间（未闭合块收尾到末行）。
fn parse_block_spans(lines: &[&str]) -> Result<Vec<BlockSpan>, ()> {
    let mut spans: Vec<BlockSpan> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let bytes = line.as_bytes();
        let mut in_single = false;
        let mut in_double = false;
        let mut i = 0usize;
        while i < bytes.len() {
            let c = bytes[i] as char;
            let prev = if i == 0 { '\0' } else { bytes[i - 1] as char };
            // 行注释：其后的花括号不参与块解析（与旧 line_brace_depths 的近似一致）
            if !in_single && !in_double && c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            match c {
                '"' if !in_single && prev != '\\' => in_double = !in_double,
                '\'' if !in_double && prev != '\\' => in_single = !in_single,
                '{' if !in_single && !in_double => {
                    if spans.len() >= MAX_BLOCK_SPANS {
                        return Err(());
                    }
                    let kind = block_kind_before(line, i);
                    spans.push(BlockSpan {
                        open: idx,
                        close: idx,
                        kind,
                        parent: stack.last().copied(),
                        depth: stack.len(),
                    });
                    stack.push(spans.len() - 1);
                }
                '}' if !in_single && !in_double => match stack.pop() {
                    Some(id) => spans[id].close = idx,
                    None => return Err(()),
                },
                _ => {}
            }
            i += 1;
        }
    }
    // 文件片段里未闭合的块：收尾到末行，保守视为仍在作用域内。
    let last = lines.len().saturating_sub(1);
    for id in stack {
        spans[id].close = last;
    }
    Ok(spans)
}

/// `{` 所属块的类型：只看该 `{` 之前的块头（`} else {` 只看最后一个 `}` 之后）。
fn block_kind_before(line: &str, brace_byte: usize) -> BlockKind {
    let prefix = &line[..brace_byte];
    let head = match prefix.rfind('}') {
        Some(p) => &prefix[p + 1..],
        None => prefix,
    };
    let head = head.trim();
    let word = |w: &str| head.split(|c: char| !(c.is_alphanumeric() || c == '_')).any(|t| t == w);
    if word("else") {
        return if word("if") { BlockKind::If } else { BlockKind::Else };
    }
    if word("catch") || word("rescue") {
        return BlockKind::Catch;
    }
    if word("finally") || word("ensure") {
        return BlockKind::Finally;
    }
    if word("try") {
        return BlockKind::Try;
    }
    if word("for") || word("foreach") {
        return BlockKind::For;
    }
    if word("while") {
        return BlockKind::While;
    }
    if word("do") {
        return BlockKind::Do;
    }
    if word("switch") || word("match") {
        return BlockKind::Switch;
    }
    if word("if") {
        return BlockKind::If;
    }
    BlockKind::Other
}

/// 缩进语言探测（典型 .py）：无花括号块头，或 def/class/elif/except/pass 等特征
/// 明显且花括号块头极少（dict/集合字面量）。命中的文件走旧的 indent 深度逻辑。
fn looks_indent_language(lines: &[&str]) -> bool {
    let mut brace_headers = 0usize;
    let mut py_headers = 0usize;
    let mut semi_lines = 0usize;
    for line in lines.iter().take(600) {
        let t = line.trim();
        if t.ends_with('{') {
            brace_headers += 1;
        }
        if t.ends_with(';') {
            semi_lines += 1;
        }
        if t.starts_with("def ")
            || t.starts_with("class ")
            || t.starts_with("elif ")
            || t.starts_with("except")
            || t.starts_with("raise ")
            || t == "pass"
        {
            py_headers += 1;
        }
    }
    brace_headers == 0 || (py_headers >= 1 && semi_lines == 0 && brace_headers <= 2)
}

/// 行首是否为无条件退出语句（词边界匹配，避免 `returned` / `breakdown` 误命中）。
fn line_is_exit(t: &str) -> bool {
    let t = t.trim_start();
    if t.is_empty() || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || t.starts_with('#') {
        return false;
    }
    for kw in ["return", "throw", "raise", "continue", "break", "next", "goto", "panic!", "unreachable!"] {
        if let Some(rest) = t.strip_prefix(kw) {
            if kw.ends_with('!') {
                return true;
            }
            let boundary = match rest.chars().next() {
                None => true,
                Some(c) => c.is_whitespace() || matches!(c, ';' | '(' | ')' | '{' | '}'),
            };
            if boundary {
                return true;
            }
        }
    }
    for kw in ["exit(", "sys.exit(", "process::exit(", "os.Exit("] {
        if t.starts_with(kw) {
            return true;
        }
    }
    false
}

/// 块"直接层级"（不含嵌套子块）是否存在无条件退出，且退出不早于守卫行。
fn block_has_direct_exit(tree: &BlockTree, lines: &[&str], block: usize, guard_idx: usize) -> bool {
    let span = &tree.spans[block];
    let end = span.close.min(lines.len());
    for k in (span.open + 1)..end {
        if tree.line_block.get(k).copied().flatten() != Some(block) {
            continue; // 嵌在子块里的退出是有条件的，不算
        }
        if k < guard_idx {
            continue; // 早于守卫的退出：死代码，不据此判定
        }
        let t = lines.get(k).copied().unwrap_or("");
        if line_is_exit(t) {
            return true;
        }
    }
    false
}

/// sink 块是否在 guard 块内（含同块）。
fn block_contains_block(tree: &BlockTree, outer: usize, inner: usize) -> bool {
    let mut cur = Some(inner);
    while let Some(i) = cur {
        if i == outer {
            return true;
        }
        cur = tree.spans[i].parent;
    }
    false
}

/// 块树上判定守卫支配：
/// 1. guard 在根层 ⇒ 汇所在块只能开在 guard 之后（否则该块会严格包含 guard），已先执行；
/// 2. 汇在 guard 块内/后代 ⇒ 顺序执行支配；
/// 3. guard 块在汇前关闭 ⇒ 条件/循环块需块内直接层级存在无条件退出才支配；
///    finally 体无条件执行，直接支配。
fn guard_dominates_in_tree(tree: &BlockTree, lines: &[&str], guard_idx: usize, sink_idx: usize) -> bool {
    let g = tree.line_block.get(guard_idx).copied().flatten();
    let gi = match g {
        None => return true,
        Some(i) => i,
    };
    if let Some(si) = tree.line_block.get(sink_idx).copied().flatten() {
        if block_contains_block(tree, gi, si) {
            return true;
        }
    }
    let span = &tree.spans[gi];
    if span.close < sink_idx {
        if !span.kind.conditional() {
            return true;
        }
        return block_has_direct_exit(tree, lines, gi, guard_idx);
    }
    false
}

/// 块级守卫支配：guard 是否位于"到 sink 的所有路径"上（同一文件、函数内近似）。
///
/// 与旧的行近似不同，这里解析花括号块栈（if/else/for/while/try/catch/finally/
/// switch/do 的 `{` 与 `}`），按块嵌套与关闭位置判定：
/// - 同块顺序或汇在守卫块的后代块内 ⇒ 支配；
/// - 守卫位于条件/循环块内且该块在汇前关闭 ⇒ 仅当块内直接层级有无条件退出
///   （return/throw/raise/continue/break/next/panic!/exit）才支配；
/// - else 分支同理（兄弟分支不互相支配）；
/// - 缩进语言（.py）或花括号解析失败 ⇒ 回退旧 `guard_dominates_line`。
///
/// 结果确定、无墙钟依赖。
fn guard_dominates_block(lines: &[&str], guard_idx: usize, sink_idx: usize) -> bool {
    if lines.is_empty() || guard_idx >= sink_idx || sink_idx >= lines.len() {
        return false;
    }
    if looks_indent_language(lines) {
        return guard_dominates_line(&line_indent_depths(lines), lines, guard_idx, sink_idx);
    }
    match BlockTree::build(lines) {
        Ok(tree) if !tree.spans.is_empty() => guard_dominates_in_tree(&tree, lines, guard_idx, sink_idx),
        // 无花括号块头（纯缩进片段）或解析失败：回退旧的行近似
        _ => guard_dominates_line(&line_brace_depths(lines), lines, guard_idx, sink_idx),
    }
}

fn injection_kind(kind: &str) -> bool {
    matches!(
        kind,
        "exec" | "eval" | "sql" | "template" | "ssrf" | "file_write" | "jndi"
            | "redirect" | "header_injection" | "spel" | "script_engine" | "ognl" | "groovy" | "classloader"
            | "xss"
    )
}

fn sensitive(kind: &str) -> bool {
    matches!(
        kind,
        "exec" | "eval" | "deserialize" | "reflect" | "module_access" | "template" | "sql"
            | "file_write" | "jndi" | "ssrf" | "xml_parse" | "redirect" | "header_injection"
            | "spel" | "script_engine" | "ognl" | "groovy" | "classloader" | "xss"
    )
}

fn chain_score(c: &Value) -> i32 {
    let mut s = 0i32;
    if !c["entry"].is_null() {
        s += 50;
    }
    let kind = c["sink"]["kind"].as_str().unwrap_or("");
    s += match kind {
        "exec" | "eval" | "deserialize" | "reflect" | "module_access" | "template" | "jndi"
        | "spel" | "script_engine" | "ognl" | "groovy" | "classloader" => 30,
        "sql" | "file_write" => 20,
        "xml_parse" => 25,
        "header_injection" => 12,
        "xss" => 18,
        "ssrf" | "redirect" => 8,
        _ => 0,
    };
    let unguarded = c["guards"]
        .as_array()
        .map(|a| a.iter().all(|g| g["verdict"].as_str() != Some("blocking")))
        .unwrap_or(true);
    if unguarded {
        s += 15;
    }
    let steps = c["steps"].as_array().map(|a| a.len()).unwrap_or(0) as i32;
    s += (12 - steps.min(12)).max(0);
    if c["breakpoints"].as_array().map(|a| a.is_empty()).unwrap_or(true) {
        s += 5;
    }
    // 注解入口降噪：低优先级注解入口（@Scheduled / @CacheEvict）执行面弱，降权但不剔除。
    if c["entry"]["annotation_priority"].as_str() == Some("low") {
        s = s.saturating_sub(15);
    }
    // 模板 XSS 桥接链：入口归属只是启发式渲染链接，证据强度按折扣排序（降权不改 tier / 可控性）。
    if c["evidence"]["template_chain"].as_bool() == Some(true) {
        s = s.saturating_sub(30);
    }
    s
}

fn is_shown(c: &Value) -> bool {
    let kind = c["sink"]["kind"].as_str().unwrap_or("");
    let steps = c["steps"].as_array().map(|a| a.len()).unwrap_or(0);
    let controllable = matches!(
        c["controllability"].as_str(),
        Some("request_sourced") | Some("parameter_mapped")
    );
    !c["entry"].is_null()
        && sensitive(kind)
        && steps <= 12
        && (!injection_kind(kind) || controllable)
}

/// 生成候选链 v2。
pub(crate) fn candidates(
    files: &[(String, String)],
    entries: &[Value],
    auth: &BTreeMap<(String, u32), String>,
    sink_kind: Option<&str>,
    entry_filter: Option<&str>,
    vocab: Option<&Value>,
    include_builtin_sinks: bool,
    limit: usize,
    project: Option<&std::path::Path>,
) -> (Vec<Value>, BTreeMap<String, usize>) {
    // 入口扩展：框架隐式入口 + 词表派生
    let mut all_entries: Vec<Value> = entries.to_vec();
    let nextjs = chain_vocab::nextjs_entries(files);
    let nextjs_count = nextjs.len();
    all_entries.extend(nextjs);
    let python = chain_vocab::python_entries(files);
    let python_count = python.len();
    all_entries.extend(python);
    let go = chain_vocab::go_entries(files);
    let go_count = go.len();
    all_entries.extend(go);
    if let Some(v) = vocab {
        if let Some(names) = v.get("entry_names").and_then(|x| x.as_array()) {
            for n in names.iter().take(300) {
                let name = n.get("name").and_then(|x| x.as_str()).unwrap_or("");
                let file = n.get("file").and_then(|x| x.as_str()).unwrap_or("");
                let line = n.get("line").and_then(|x| x.as_u64()).unwrap_or(0);
                const STEMS: [&str; 21] = [
                    "decode", "action", "request", "handler", "route", "render", "create",
                    "fetch", "stream", "dispatch", "endpoint", "invoke", "parse",
                    "deserialize", "read", "exec", "from", "unmarshal", "format", "lookup", "substitute",
                ];
                let lower = name.to_ascii_lowercase();
                if name.is_empty() || file.is_empty() || !STEMS.iter().any(|s| lower.contains(s)) {
                    continue;
                }
                all_entries.push(json!({
                    "file": file, "line": line, "method": "LIB", "route": name,
                    "entry_kind": "library_entry",
                }));
            }
        }
    }
    // 入口鉴权补齐（来自路由表）
    for e in all_entries.iter_mut() {
        if let Some(f) = e.get("file").and_then(|v| v.as_str()) {
            if let Some(l) = e.get("line").and_then(|v| v.as_u64()) {
                if let Some(v) = auth.get(&(f.to_string(), l as u32)) {
                    if let Some(o) = e.as_object_mut() {
                        o.insert("auth".to_string(), json!(v));
                    }
                }
            }
        }
    }
    // 方法级鉴权注解证据（RuoYi 盲区）：与 auth 并列写入 entry.entry_auth_annotation，
    // 形态 {"annotation":"RequiresPermissions","state":"covered|aspect|present_without_consumer"}。
    // 只在 project 可用时计算（与 guard 同源的 compute_routes）。
    if let Some(root) = project {
        let ann_map = super::chain::auth_annotation_map(root, files, &format!("ann:{}", files.len()));
        if !ann_map.is_empty() {
            for e in all_entries.iter_mut() {
                if let (Some(f), Some(l)) = (e.get("file").and_then(|v| v.as_str()), e.get("line").and_then(|v| v.as_u64())) {
                    if let Some((ann, state)) = ann_map.get(&(f.to_string(), l as u32)) {
                        if let Some(o) = e.as_object_mut() {
                            o.insert(
                                "entry_auth_annotation".to_string(),
                                json!({"annotation": ann, "state": state}),
                            );
                        }
                    }
                }
            }
        }
    }

    let t0 = Instant::now();
    let pre = build_pre(files);
    // 项目内定义名集合：用于"汇是否包装在自有函数里"的符号解析
    let def_names: BTreeSet<String> = pre
        .defs
        .iter()
        .flat_map(|d| d.iter().map(|(n, _)| n.clone()))
        .collect();
    let t_extract = t0.elapsed().as_millis() as u64;

    // 库级入口补充：无 HTTP 路由的库代码（如 log4j2/React）按"请求/载荷入口"函数名收集，
    // 让链能止于 format/substitute/process 这类框架入口，而不是悬空（entry=null）。
    {
        const LIB_STEMS: [&str; 16] = [
            "format", "convert", "substitute", "replace", "process", "handle", "decode",
            "parse", "deserialize", "unmarshal", "render", "execute", "lookup", "read",
            "resolve", "consume",
        ];
        let mut added = 0usize;
        for (fi, defs) in pre.defs.iter().enumerate() {
            if added >= 2000 {
                break;
            }
            let path = &pre.paths[fi];
            // 库级入口：Java 库 + C/C++（无可路由表的库代码按 request-facing 函数名收口；
            // JS/Python/Go 的入口启发式已单独处理，避免污染）。
            let lang_ok = path.ends_with(".java") || matches!(path.rsplit('.').next().unwrap_or(""), "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hh");
            if !lang_ok {
                continue;
            }
            for (name, line) in defs.iter() {
                let lower = name.to_ascii_lowercase();
                if lower.len() < 4 || !LIB_STEMS.iter().any(|t| lower.contains(t)) {
                    continue;
                }
                if all_entries.iter().any(|e| {
                    e.get("file").and_then(|v| v.as_str()) == Some(path.as_str())
                        && e.get("route").and_then(|v| v.as_str()) == Some(name.as_str())
                }) {
                    continue;
                }
                all_entries.push(json!({
                    "file": path,
                    "line": line,
                    "method": "LIB",
                    "route": name,
                    "entry_kind": "library_entry",
                }));
                added += 1;
                if added >= 2000 {
                    break;
                }
            }
        }
    }
    // 动态派发：把注册进框架回调的函数也当作入口（注册/监听类 API）。
    {
        const REG: [&str; 8] = [
            "register(", "addListener(", "addHandler(", "subscribe(", "setHandler(", "on(",
            "addCallback(", "handler(",
        ];
        // 2026-12-24：`on(` 这类带左括号的模式是**后缀**，旧实现用 `t.contains(r)` 会命中
        // `setLoginLocation(` 里的 `on(` / `processTag(` 里的等任何以 on 结尾的方法名，
        // 再把紧随其后的 `SomeHelper.getRealIp(...)` 误注册成 callback 入口。
        // 必须要求模式左边界是标识符边界（行首或 `.`/`(` 等非标识符字符），且左括号不是
        // 字符串里的文本；紧随其后的标识符还必须是函数引用（后面不是 `(`），不能是调用结果。
        fn callback_pattern_at(text: &str, at: usize, pat: &str) -> bool {
            let before_ok = at == 0
                || text[..at]
                    .chars()
                    .next_back()
                    .map(|c| !(c.is_alphanumeric() || c == '_' || c == '$'))
                    .unwrap_or(true);
            if !before_ok {
                return false;
            }
            // 单/双引号字符串内的 `on(` 不是可执行注册语法。
            let mut quote: Option<char> = None;
            let mut escaped = false;
            for (i, c) in text.char_indices() {
                if i >= at {
                    break;
                }
                if let Some(q) = quote {
                    if escaped {
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == q {
                        quote = None;
                    }
                } else if c == '"' || c == '\'' {
                    quote = Some(c);
                }
            }
            if quote.is_some() {
                return false;
            }
            let tail = &text[at + pat.len()..];
            let name_len = tail
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$' || *c == '.')
                .map(|c| c.len_utf8())
                .sum::<usize>();
            let name_tail = &tail[name_len..];
            let is_function_ref = !name_tail.trim_start().starts_with('(');
            is_function_ref
        }
        let mut added = 0usize;
        for (path, content) in files.iter() {
            if added >= 500 {
                break;
            }
            for line_text in content.lines() {
                let t = line_text.trim();
                if t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") {
                    continue;
                }
                if !REG.iter().any(|r| t.contains(r)) {
                    continue;
                }
                let mut hit: Option<(usize, u32, String)> = None;
                for r in REG {
                    let mut from = 0usize;
                    while let Some(rel) = t[from..].find(r) {
                        let pos = from + rel;
                        if !callback_pattern_at(t, pos, r) {
                            from = pos + r.len();
                            continue;
                        }
                        let after = t[pos + r.len()..].trim_start();
                        let name: String = after
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
                            .collect();
                        let last = name.rsplit('.').next().unwrap_or("").to_string();
                        if last.len() >= 4 {
                            if let Some((f, l)) = pre.name_defs.get(&last).and_then(|v| v.first()).copied() {
                                hit = Some((f, l, last));
                                break;
                            }
                        }
                        from = pos + r.len();
                    }
                    if hit.is_some() {
                        break;
                    }
                }
                if let Some((f, l, name)) = hit {
                    all_entries.push(json!({
                        "file": files[f].0.clone(),
                        "line": l,
                        "method": "CB",
                        "route": format!("callback:{name}"),
                        "entry_kind": "callback_registration",
                    }));
                    added += 1;
                    if added >= 500 {
                        break;
                    }
                }
            }
        }
    }

    let entry_idx = entry_index(&pre, &all_entries);

    let extra_sinks: Vec<(String, String)> = vocab
        .and_then(|v| v.get("sink_patterns").and_then(|x| x.as_array()))
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    Some((
                        p.get("kind")?.as_str()?.to_string(),
                        p.get("pattern")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let t1 = Instant::now();
    let mut sinks = scan_sinks_with(files, &extra_sinks, include_builtin_sinks);
    // 测试/示例代码里的危险调用不是生产攻击面：直接剔除，避免候选链落在测试文件上。
    let sinks_before_filter = sinks.len();
    sinks.retain(|s| {
        s.get("file")
            .and_then(|v| v.as_str())
            .map(|f| !super::chain::is_test_or_example_path(f))
            .unwrap_or(true)
    });
    let sinks_filtered = sinks_before_filter - sinks.len();
    let t_sinks = t1.elapsed().as_millis() as u64;
    sinks.sort_by(|a, b| {
        (
            a["file"].as_str().unwrap_or(""),
            a["line"].as_u64().unwrap_or(0),
            a["kind"].as_str().unwrap_or(""),
        )
            .cmp(&(
                b["file"].as_str().unwrap_or(""),
                b["line"].as_u64().unwrap_or(0),
                b["kind"].as_str().unwrap_or(""),
            ))
    });

    let mut stats: BTreeMap<String, usize> = BTreeMap::new();
    stats.insert("sinks_scanned".to_string(), sinks.len());
    stats.insert("sinks_filtered_test_paths".to_string(), sinks_filtered);
    stats.insert("entries".to_string(), all_entries.len());
    stats.insert("entries_nextjs".to_string(), nextjs_count);
    stats.insert("entries_python".to_string(), python_count);
    stats.insert("entries_go".to_string(), go_count);

    let t2 = Instant::now();
    // 入边集合：用于过滤"无人 import 的死代码文件"的兜底候选
    let mut inbound: BTreeSet<usize> = BTreeSet::new();
    for targets in pre.imports.values() {
        for t in targets.iter() {
            inbound.insert(*t);
        }
    }
    let mut budget = WorkBudget { visits: 0 };
    let mut interproc_analyzer: Option<super::interproc::InterprocAnalyzer<'_>> = None;
    let mut chains: Vec<Value> = Vec::new();
    let mut reached = 0usize;

    // 确定性预算：按"处理的汇数量"截断，而不是墙钟时间——同输入必须给出同一结果。
    const MAX_SINKS_SCANNED: usize = 4000;
    let mut budget_truncated = false;
    let mut sinks_processed = 0usize;
    for sink in sinks.iter() {
        if sinks_processed >= MAX_SINKS_SCANNED {
            budget_truncated = true;
            break;
        }
        sinks_processed += 1;
        if let Some(k) = sink_kind {
            if sink.get("kind").and_then(|v| v.as_str()) != Some(k) {
                continue;
            }
        }
        let file = sink.get("file").and_then(|v| v.as_str()).unwrap_or("");
        let line = sink.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let kind = sink.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let Some(&fi) = pre.pos.get(file) else { continue };
        let Some(sink_def_line) = enclosing_line(&pre.def_lines[fi], line) else { continue };

        let (path, mut breakpoints, entry_info) = reverse_reach(&pre, fi, line, &entry_idx, &mut budget);
        let sink_def_name = pre.defs[fi]
            .iter()
            .find(|(_, l)| *l == sink_def_line)
            .map(|(n, _)| n.clone())
            .unwrap_or_default();

        if !entry_info.is_null() && path.len() >= 2 {
            reached += 1;
            let rev: Vec<(usize, u32, String, &'static str)> = path;
            let mut steps: Vec<Value> = Vec::new();
            for (i, (f, l, name, edge)) in rev.iter().enumerate() {
                let role = if i == 0 {
                    "source"
                } else if i + 1 == rev.len() {
                    "sink"
                } else {
                    "propagation"
                };
                steps.push(json!({
                    "file": files.get(*f).map(|(p, _)| p.clone()).unwrap_or_default(),
                    "line": l,
                    "symbol": name,
                    "role": role,
                    "edge": edge,
                    "certainty": match *edge {
                        "dataflow" => "certain",
                        "construction" => "construction",
                        "entry" => "certain",
                        _ => "inferred",
                    },
                }));
            }
            if steps.len() > MAX_STEPS {
                steps.truncate(MAX_STEPS);
                breakpoints.push(json!({
                    "kind": "ambiguous_chain", "at": format!("{}:{}", file, line),
                    "candidates": [], "confidence": "low",
                }));
            }
            if let Some(last) = steps.last_mut() {
                if let Some(o) = last.as_object_mut() {
                    o.insert("line".to_string(), json!(line));
                    o.insert("expr".to_string(), sink.get("expr").cloned().unwrap_or(Value::Null));
                }
            }
            // 前向校验：与探针同口径（真实调用 + 重载参数匹配），失败则丢弃
            if !steps_forward_valid(&pre, files, &steps) {
                *stats.entry("dropped_unverifiable".to_string()).or_default() += 1;
                continue;
            }
            // 探针校验：候选必须被探针判定为结构可达，否则不输出。
            // 名字级候选生成与探针图不是同一套边，这里用探针结论兜底，
            // 保证"输出的每条候选都能被同一条命令复核为可达"。
            if let Some(root) = project {
                let ef = steps
                    .first()
                    .and_then(|x| x.get("file"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let el = steps
                    .first()
                    .and_then(|x| x.get("line"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                let sf = steps
                    .last()
                    .and_then(|x| x.get("file"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let reachable = super::probe::can_reach_report(root, ef, el, sf, line)
                    .map(|v| v["reachable"].as_bool().unwrap_or(false))
                    .unwrap_or(false);
                if !reachable {
                    *stats.entry("dropped_unreachable".to_string()).or_default() += 1;
                    continue;
                }
            }
            // 守卫：入口与汇窗口
            let mut guards: Vec<Value> = Vec::new();
            // 守卫扫描：入口区间 + 汇区间 + 链上每个中间步骤的窗口
            // （CVE 修复的闸门常落在中间步骤，如 fastjson 的 checkAutoType）
            let mut seen_guard: BTreeSet<(String, u64)> = BTreeSet::new();
            let mut push_guards = |c: &str, lo: u32, hi: u32, p: &str, guards: &mut Vec<Value>| {
                for g in super::chain::guards_range(c, lo, hi, p) {
                    let key = (
                        g.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        g.get("line").and_then(|v| v.as_u64()).unwrap_or(0),
                    );
                    if seen_guard.insert(key) {
                        guards.push(g);
                    }
                }
            };
            let (f0, l0) = (rev[0].0, rev[0].1);
            if let Some((p, c)) = files.get(f0) {
                let handler_line = entry_info
                    .get("handler_line")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32)
                    .unwrap_or(l0);
                push_guards(c, l0, handler_line, p, &mut guards);
            }
            if let Some((p, c)) = files.get(fi) {
                push_guards(c, sink_def_line, line, p, &mut guards);
            }
            for (sf, sl, _sym, _conf) in rev.iter().take(8) {
                if let Some((p, c)) = files.get(*sf) {
                    push_guards(c, sl.saturating_sub(2), sl + 2, p, &mut guards);
                }
            }
            // 断点降噪：只保留贴着链上步骤的断点，其余只作为 uncertainty 理由
            let step_pos: Vec<(String, u64)> = steps
                .iter()
                .map(|st| {
                    (
                        st.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        st.get("line").and_then(|v| v.as_u64()).unwrap_or(0),
                    )
                })
                .collect();
            breakpoints.retain(|b| {
                let at = b.get("at").and_then(|v| v.as_str()).unwrap_or("");
                let Some((f, l)) = at.rsplit_once(':') else { return false };
                let Ok(line) = l.parse::<u64>() else { return false };
                step_pos.iter().any(|(sf, sl)| {
                    sf.ends_with(f.rsplit('/').next().unwrap_or(f)) && (*sl as i64 - line as i64).abs() <= 2
                })
            });
            let mut reasons: Vec<String> = Vec::new();
            for b in breakpoints.iter() {
                if let Some(k) = b.get("kind").and_then(|v| v.as_str()) {
                    if !reasons.iter().any(|r| r == k) {
                        reasons.push(k.to_string());
                    }
                }
            }
            let auth_v = entry_info.get("auth").and_then(|v| v.as_str()).unwrap_or("unknown");
            if auth_v == "unknown" && !reasons.iter().any(|r| r == "unmodelled_framework") {
                reasons.push("unmodelled_framework".to_string());
            }
            let steps_total = steps.len();
            let sink_expr = sink.get("expr").and_then(|v| v.as_str()).unwrap_or("");
            let sink_sig = files
                .get(fi)
                .and_then(|(_, c)| c.lines().nth(sink_def_line.saturating_sub(1) as usize))
                .unwrap_or("");
            let ctx: String = files
                .get(fi)
                .map(|(_, c)| {
                    c.lines()
                        .skip(line.saturating_sub(6) as usize)
                        .take(5)
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            // 参数级可控性 v2：入口 handler 的参数 →（def-use）→ sink 表达式
            let entry_handler_line = entry_info
                .get("handler_line")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .unwrap_or(0);
            let entry_sig = files
                .get(rev[0].0)
                .and_then(|(_, c)| c.lines().nth(entry_handler_line.saturating_sub(1) as usize))
                .unwrap_or("");
            // 旧 params_of/derived_from_params 仍由 request_sourced 的既有测试覆盖；
            // confirm 路径不再读取这两个字符串启发式集合。
            // 2026-12-24：`param_def_use` 只给**严格证明**的同函数参数级污点：
            // 入口是真实 HTTP handler（非 callback/library_entry），sink 就在同一个函数体内，
            // handler 的请求数据形参经简单赋值/纯变换到达 sink 的可注入实参。旧的字符串 contains
            // 启发式（`params_of`/`derived_from_params`）只保留为 request_sourced 名字级线索，
            // 不再允许触发 confirmed；否则 `data.length`、响应对象、单字母参数都能“变可控”。
            let same_handler_fn = fi == rev[0].0 && sink_def_line == entry_handler_line;
            let true_http = entry_info.get("entry_kind").and_then(|v| v.as_str()) == Some("http")
                && entry_info.get("route").and_then(|v| v.as_str()).map(|r| !r.starts_with("callback:") && r != "library_entry").unwrap_or(false);
            let proof = if same_handler_fn && true_http {
                files
                    .get(fi)
                    .and_then(|(_, c)| intraproc_param_taint(c, entry_handler_line, line, kind, sink_expr))
            } else {
                None
            };
            // 跨函数函数摘要：沿既有名字级链（steps）把 HTTP handler 的请求数据形参经
            // param→return / 局部变换 / param→field-store 记录 / sink 实参 的保守摘要传下去。
            // 只给参数级控制证据（controllability_basis=param_summary），**不单独触发 confirmed**：
            // confirmed 仍只接受同一 handler 函数体内的严格证明（proof.kind=intraproc_request_param_def_use）。
            let mut interproc_proof: Option<Value> = None;
            let mut interproc_rejection: Option<Value> = None;
            if proof.is_none() && true_http && steps_total >= 2 {
                if interproc_analyzer.is_none() {
                    interproc_analyzer = Some(super::interproc::InterprocAnalyzer::new(files));
                }
                if let Some(an) = interproc_analyzer.as_mut() {
                    match super::interproc::interprocedural_param_proof(
                        an, &steps, &entry_info, entry_handler_line, sink_def_line, &sink_def_name,
                        kind, sink_expr, line,
                    ) {
                        super::interproc::InterprocOutcome::Proved(p) => {
                            interproc_proof = Some(p.value);
                            *stats.entry("interproc_proved".to_string()).or_default() += 1;
                        }
                        super::interproc::InterprocOutcome::Rejected(r) => {
                            *stats.entry("interproc_rejected".to_string()).or_default() += 1;
                            *stats.entry(format!("interproc_rejected_{}", r.reason)).or_default() += 1;
                            interproc_rejection = Some(json!({
                                "stage": "control",
                                "kind": "interproc_summary_rejected",
                                "reason": r.reason,
                                "detail": r.detail,
                                "confirmation_eligible": false,
                            }));
                        }
                        super::interproc::InterprocOutcome::NotApplicable(_) => {
                            *stats.entry("interproc_not_applicable".to_string()).or_default() += 1;
                        }
                    }
                }
            }
            let param_mapped = proof.is_some() || interproc_proof.is_some();
            let controllable = param_mapped || request_sourced(sink_expr, sink_sig, &ctx, &steps);
            let ctrl_label = if param_mapped { "parameter_mapped" } else { "request_sourced" };
            let ctrl_basis = if proof.is_some() { "param_def_use" } else if interproc_proof.is_some() { "param_summary" } else { "name_heuristic" };
            let cid = fnv_chain_id(file, line, &steps);
            // ── 证据漏斗：locus → symbol → reach → guard → control → argument ──
            // 每个候选记录"在哪一级被淘汰"，供 agent/CI 按 tier 消费；confirmed 需全过且可控性为参数级 SSA。
            let (recv_type, recv_type_source) = receiver_type_rich(
                files.get(fi).map(|(_, c)| c.as_str()).unwrap_or(""),
                sink_def_line,
                line,
                sink_expr,
            );
            let resolution = sink_resolution(&pre, &def_names, fi, sink_expr, &recv_type);
            let symbol_ok = resolution != "unknown";
            let arg_constant = constant_sink_argument(kind, sink_expr);
            let (grammar_label, grammar_safe) = sink_grammar(kind, sink_expr);
            let locus_ok = !sink_def_name.is_empty()
                && (entry_info.get("route").is_some() || entry_handler_line > 0);
            let inferred_edges = steps
                .iter()
                .filter(|s| s.get("certainty").and_then(|v| v.as_str()) == Some("inferred"))
                .count();
            let reach_ok = steps_total >= 2 && inferred_edges * 2 <= steps_total;
            let blocking_guards = guards
                .iter()
                .filter(|g| g.get("verdict").and_then(|v| v.as_str()) == Some("blocking"))
                .count();
            // 守卫相关性：位于汇之前、且提到汇表达式标识符 ⇒ 保守视为可能真的挡住
            let sink_ids: Vec<String> = sink_expr
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|t| t.len() >= 3)
                .map(|t| t.to_string())
                .collect();
            // 守卫支配（块级 CFG）：按花括号块嵌套判定"到汇的路径是否必经守卫"；
            // 缩进语言（.py）与解析失败在 guard_dominates_block 内回退旧的行近似。
            let src_text = files.get(fi).map(|(_, c)| c.as_str()).unwrap_or("");
            let src_lines: Vec<&str> = src_text.lines().collect();
            let mut direct_guards = 0usize;
            for g in guards.iter_mut() {
                if let Some(obj) = g.as_object_mut() {
                    let gl = obj.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let text = obj
                        .get("text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let before = gl < line && gl >= sink_def_line;
                    let mentions = sink_ids.iter().any(|id| text.contains(id.as_str()));
                    let dominates = before
                        && guard_dominates_block(
                            &src_lines,
                            (gl.saturating_sub(1)) as usize,
                            (line.saturating_sub(1)) as usize,
                        );
                    obj.insert("relative".to_string(), json!(if before { "before" } else { "after" }));
                    obj.insert("mentions_sink".to_string(), json!(mentions));
                    obj.insert("dominating".to_string(), json!(dominates));
                    if before && mentions && dominates {
                        direct_guards += 1;
                    } else if before && mentions {
                        breakpoints.push(json!({
                            "kind": "guard_may_bypass",
                            "at": format!("{}:{}", file, gl),
                            "candidates": [],
                            "confidence": "low",
                        }));
                    }
                }
            }
            let guard_ok = blocking_guards == 0 && direct_guards == 0;
            let control_ok = controllable && !arg_constant && !grammar_safe;
            // confirm 只认本版新增的严格证明（proof），不是字符串 basis 标签本身。
            let strong_control = proof.is_some();
            let mut evidence_passed: Vec<&'static str> = Vec::new();
            if locus_ok {
                evidence_passed.push("locus");
                *stats.entry("funnel_passed_locus".to_string()).or_default() += 1;
            } else {
                *stats.entry("funnel_killed_locus".to_string()).or_default() += 1;
            }
            if locus_ok && symbol_ok {
                evidence_passed.push("symbol");
                *stats.entry("funnel_passed_symbol".to_string()).or_default() += 1;
            } else if locus_ok {
                *stats.entry("funnel_killed_symbol".to_string()).or_default() += 1;
            }
            if locus_ok && symbol_ok && reach_ok {
                evidence_passed.push("reach");
                *stats.entry("funnel_passed_reach".to_string()).or_default() += 1;
            } else if locus_ok && symbol_ok {
                *stats.entry("funnel_killed_reach".to_string()).or_default() += 1;
            }
            if locus_ok && symbol_ok && reach_ok && guard_ok {
                evidence_passed.push("guard");
                *stats.entry("funnel_passed_guard".to_string()).or_default() += 1;
            } else if locus_ok && symbol_ok && reach_ok {
                *stats.entry("funnel_killed_guard".to_string()).or_default() += 1;
            }
            if locus_ok && symbol_ok && reach_ok && guard_ok && control_ok {
                evidence_passed.push("control");
                *stats.entry("funnel_passed_control".to_string()).or_default() += 1;
            } else if locus_ok && symbol_ok && reach_ok && guard_ok && arg_constant {
                *stats.entry("funnel_killed_argument".to_string()).or_default() += 1;
            } else if locus_ok && symbol_ok && reach_ok && guard_ok && grammar_safe {
                *stats.entry("funnel_killed_grammar".to_string()).or_default() += 1;
            } else if locus_ok && symbol_ok && reach_ok && guard_ok {
                *stats.entry("funnel_killed_control".to_string()).or_default() += 1;
            }
            let killed_at = if !locus_ok {
                "locus"
            } else if !symbol_ok {
                "symbol"
            } else if !reach_ok {
                "reach"
            } else if !guard_ok {
                "guard"
            } else if !control_ok {
                if arg_constant {
                    "argument"
                } else if grammar_safe {
                    "grammar"
                } else {
                    "control"
                }
            } else {
                ""
            };
            let tier = if control_ok
                && strong_control
                && locus_ok
                && symbol_ok
                && reach_ok
                && guard_ok
                && resolution != "local_wrapper"
            {
                "confirmed"
            } else if guard_ok && reach_ok && symbol_ok {
                "structural"
            } else {
                "heuristic"
            };
            let tier_basis = if tier == "confirmed" {
                "param_def_use"
            } else if tier == "structural" && control_ok && interproc_proof.is_some() {
                "param_summary_control"
            } else if tier == "structural" && control_ok {
                "name_heuristic_control"
            } else if tier == "structural" {
                "no_control"
            } else {
                "weak_evidence"
            };
            chains.push(json!({
                "schema": DOSSIER_SCHEMA,
                "chain_id": cid,
                "entry": entry_info,
                "sink": {
                    "kind": kind,
                    "file": sink.get("file").cloned().unwrap_or(Value::Null),
                    "line": sink.get("line").cloned().unwrap_or(Value::Null),
                    "expr": sink.get("expr").cloned().unwrap_or(Value::Null),
                },
                "steps": steps,
                "guards": guards,
                "breakpoints": breakpoints,
                "controllability": if controllable { ctrl_label } else { "unknown" },
                "controllability_basis": if controllable { ctrl_basis } else { "none" },
                "controllability_proof": proof.as_ref().map(|p| json!({
                    "kind": "intraproc_request_param_def_use",
                    "scope": "same_handler_function",
                    "confirmation_eligible": true,
                    "sources": p.sources,
                    "propagations": p.propagations,
                })).or(interproc_proof.clone()).unwrap_or(Value::Null),
                "controllability_rejection": interproc_rejection.clone(),
                "uncertainty": {"level": if reasons.is_empty() { "low" } else { "medium" }, "reasons": reasons},
                "verdict_candidates": ["reachable_unauthenticated", "reachable_authenticated", "unreachable"],
                "falsify": [format!("ctx-audit chain <ROOT> --id {cid}")],
                "steps_total": steps_total,
                "evidence": {
                    "passed": evidence_passed,
                    "killed_at": if killed_at.is_empty() { Value::Null } else { json!(killed_at) },
                    "tier": tier,
                    "tier_basis": tier_basis,
                    "inferred_edges": inferred_edges,
                    "blocking_guards": blocking_guards,
                    "direct_guards": direct_guards,
                    "symbol_resolution": resolution,
                    "argument_constant": arg_constant,
                    "sink_grammar": grammar_label,
                    "grammar_safe": grammar_safe,
                    "receiver_type": recv_type,
                    "receiver_type_source": recv_type_source,
                    "entry_auth": auth_v,
                    "entry_auth_annotation": entry_info.get("entry_auth_annotation").cloned().unwrap_or(Value::Null),
                    "meaning": "locus=能定位函数/入口；symbol=汇可解析；reach=链条边有调用证据；guard=无阻断/相关守卫；control=外部可控；argument=非常量目标；tier=confirmed|structural|heuristic；entry_auth=全局覆盖判定，entry_auth_annotation=方法级鉴权注解证据",
                },
            }));
        } else {
            // 死代码过滤：无人 import 且无路由/框架入口指向的文件，不产出兜底档
            if !inbound.contains(&fi)
                && !all_entries.iter().any(|e| {
                    e.get("file").and_then(|v| v.as_str()) == files.get(fi).map(|(p, _)| p.as_str())
                })
            {
                continue;
            }
            // 汇级兜底档
            let cand_entries: Vec<Value> = all_entries
                .iter()
                .take(3)
                .map(|e| json!({
                    "route": e.get("route").cloned().unwrap_or(Value::Null),
                    "file": e.get("file").cloned().unwrap_or(Value::Null),
                    "line": e.get("line").cloned().unwrap_or(Value::Null),
                    "entry_kind": e.get("entry_kind").cloned().unwrap_or(Value::Null),
                }))
                .collect();
            let mut guards: Vec<Value> = Vec::new();
            if let Some((p, c)) = files.get(fi) {
                guards.extend(guards_in(c, line, p));
            }
            *stats.entry("funnel_killed_locus".to_string()).or_default() += 1;
            let cid_fb = fnv_chain_id(file, line, &[]);
            chains.push(json!({
                "schema": DOSSIER_SCHEMA,
                "chain_id": cid_fb,
                "entry": Value::Null,
                "sink": {
                    "kind": kind,
                    "file": sink.get("file").cloned().unwrap_or(Value::Null),
                    "line": sink.get("line").cloned().unwrap_or(Value::Null),
                    "expr": sink.get("expr").cloned().unwrap_or(Value::Null),
                },
                "steps": [{
                    "file": file, "line": line, "symbol": sink_def_name,
                    "role": "sink", "certainty": "certain",
                }],
                "guards": guards,
                "breakpoints": [{
                    "kind": if cand_entries.is_empty() { "ambiguous_chain" } else { "framework_magic" },
                    "at": format!("{}:{}", file, line),
                    "candidates": cand_entries.iter().filter_map(|c| c["route"].as_str()).collect::<Vec<_>>(),
                    "candidate_entries": cand_entries,
                    "confidence": "low",
                }],
                "uncertainty": {"level": "high", "reasons": ["unmodelled_framework"]},
                "verdict_candidates": ["reachable_unauthenticated", "reachable_authenticated", "unreachable"],
                "falsify": [format!("ctx-audit chain <ROOT> --id {cid_fb}")],
                "steps_total": 1,
                // 汇级兜底档（无入口）：漏斗第一级 locus 即淘汰，仅作为"有汇无入口"的线索
                "evidence": {
                    "passed": [],
                    "killed_at": "locus",
                    "tier": "heuristic",
                    "tier_basis": "no_entry",
                    "inferred_edges": 0,
                    "blocking_guards": 0,
                    "direct_guards": 0,
                    "symbol_resolution": "unknown",
                    "argument_constant": false,
                },
            }));
        }
    }

    // 模板 XSS 候选：只由 project 驱动的内置模板证据面产生；
    // 单独标记 evidence.template_chain=true，不经过 native 语法/调用图/守卫/可控性判据。
    // 放在 native 循环之后、分层排序之前，由共用的 is_shown/score/sort/limit 统一处理。
    if let Some(root) = project {
        if include_builtin_sinks && sink_kind.map(|k| k == "xss").unwrap_or(true) {
            let (tchains, tstats) = super::template_chain::template_xss_chains(root, files);
            let raw = tchains.len();
            let passed_locus = tchains.iter().filter(|c| {
                c["evidence"]["passed"].as_array().map(|a| a.iter().any(|v| v.as_str() == Some("locus"))).unwrap_or(false)
            }).count();
            let passed_symbol = tchains.iter().filter(|c| {
                c["evidence"]["passed"].as_array().map(|a| a.iter().any(|v| v.as_str() == Some("symbol"))).unwrap_or(false)
            }).count();
            let killed_reach = tchains.iter().filter(|c| c["evidence"]["killed_at"].as_str() == Some("reach")).count();
            if raw > 0 {
                *stats.entry("funnel_passed_locus".to_string()).or_default() += passed_locus;
                *stats.entry("funnel_passed_symbol".to_string()).or_default() += passed_symbol;
                *stats.entry("funnel_killed_reach".to_string()).or_default() += killed_reach;
                chains.extend(tchains);
            }
            for (k, v) in tstats { stats.insert(k, v); }
        }
    }
    stats.insert("t_extract_ms".to_string(), t_extract as usize);
    stats.insert("t_sinks_ms".to_string(), t_sinks as usize);
    stats.insert("t_bfs_ms".to_string(), t2.elapsed().as_millis() as usize);
    stats.insert(
        "chains_linked".to_string(),
        chains.iter().filter(|c| !c["entry"].is_null()).count(),
    );
    if budget_truncated {
        stats.insert("truncated_by_time_budget".to_string(), 1);
    }
    stats.insert("sinks_processed".to_string(), sinks_processed);
    stats.insert("chains_raw".to_string(), chains.len());
    stats.insert("sinks_reached".to_string(), reached);

    // I2：分层 + 排序 + 硬上限
    for c in chains.iter_mut() {
        let shown = is_shown(c);
        let mut score = chain_score(c);
        // 模板桥接链的 "汇" 是模板指令，不是可被调用者引用的函数：不参与 native sink_dead_hint，
        // 也不输出 sink_dead/sink_callers（缺省即未建模，不能写成 true 或 0 误导）。
        let template_bridge = c["evidence"]["template_chain"].as_bool() == Some(true);
        // 死代码提示：只在确实定位到汇所在方法/函数名（known）时才给出 sink_dead/sink_callers；
        // 定位不到（匿名回调/对象字面量/未识别声明形态）属于未建模：省略字段，不写成 true/0。
        let dead = if template_bridge { (false, 0usize, false, 0u32) } else { c
            .get("sink")
            .and_then(|s| s.get("file"))
            .and_then(|v| v.as_str())
            .map(|f| {
                let line = c["sink"]["line"].as_u64().unwrap_or(0) as u32;
                sink_dead_hint(files, f, line)
            })
            .unwrap_or((false, 0, false, 0))
        };
        // 汇所在方法本身就是入口 handler（HTTP 路由/框架回调直接调用它）时，
        // 生产代码里没有显式 `name(` 调用是正常的（路由/框架调用不入名字级计数），
        // 不能据此把入口方法判死；只有确定名字且不在入口方法上、callers==0 才判 dead 并扣分。
        let entry_file = c["entry"]["file"].as_str().unwrap_or("");
        let entry_handler_line = c["entry"]["handler_line"].as_u64().unwrap_or(0) as u32;
        let sink_file = c["sink"]["file"].as_str().unwrap_or("");
        let is_entry_method = dead.2 && sink_file == entry_file && entry_handler_line > 0 && dead.3 == entry_handler_line;
        if dead.2 && dead.0 && !is_entry_method {
            score = score.saturating_sub(40);
        }
        if let Some(o) = c.as_object_mut() {
            o.insert("tier".to_string(), json!(if shown { "shown" } else { "candidate" }));
            o.insert("score".to_string(), json!(score));
            if dead.2 {
                if dead.0 && !is_entry_method {
                    o.insert("sink_dead".to_string(), json!(true));
                    o.insert(
                        "sink_dead_basis".to_string(),
                        json!("汇所在函数在生产代码里没有调用者（仅测试或无人调用）"),
                    );
                }
                o.insert("sink_callers".to_string(), json!(dead.1));
            }
        }
    }

    chains.sort_by(|a, b| {
        let sa = (a["tier"].as_str() == Some("shown")) as u8;
        let sb = (b["tier"].as_str() == Some("shown")) as u8;
        sb.cmp(&sa).then_with(|| {
            chain_score(b)
                .cmp(&chain_score(a))
                .then_with(|| a["sink"]["file"].as_str().cmp(&b["sink"]["file"].as_str()))
                .then_with(|| a["sink"]["line"].as_u64().cmp(&b["sink"]["line"].as_u64()))
        })
    });
    if let Some(filter) = entry_filter {
        chains.retain(|c| {
            c["entry"]["route"].as_str().map(|r| r.contains(filter)).unwrap_or(false)
                || c["entry"]["file"].as_str().map(|f| f.contains(filter)).unwrap_or(false)
        });
    }
    let shown = chains.iter().filter(|c| c["tier"] == "shown").count();
    let candidate = chains.len() - shown;
    stats.insert("chains_shown".to_string(), shown);
    stats.insert("chains_candidate".to_string(), candidate);
    stats.insert("budget_visits".to_string(), budget.visits);
    chains.truncate(MAX_CHAINS_KEPT);
    let take = if limit == 0 {
        chains.len()
    } else {
        limit.min(chains.len())
    };
    chains.truncate(take);
    stats.insert("chains_found".to_string(), chains.len());
    (chains, stats)
}

#[cfg(test)]
mod guard_block_tests {
    use super::*;

    fn dominates(src: &str, guard_idx: usize, sink_idx: usize) -> bool {
        let lines: Vec<&str> = src.lines().collect();
        guard_dominates_block(&lines, guard_idx, sink_idx)
    }

    #[test]
    fn same_block_sequential_guard_dominates() {
        // 同一顺序块（函数体）内：守卫一定先于汇执行。
        let src = "fn f() {\n    guard();\n    sink();\n}\n";
        assert!(dominates(src, 1, 2));
    }

    #[test]
    fn if_block_without_exit_does_not_dominate() {
        // 守卫在 if 块内、块在汇前关闭但没有无条件退出 ⇒ 条件为假时绕过守卫。
        let src = "fn f() {\n    if (a) {\n        guard();\n    }\n    sink();\n}\n";
        assert!(!dominates(src, 2, 4));
    }

    #[test]
    fn if_block_with_early_return_dominates() {
        // 守卫块在汇前关闭且块内直接层级存在无条件提前退出（return）⇒ 提前终止守卫。
        let src = "fn f() {\n    if (!ok) {\n        guard();\n        return;\n    }\n    sink();\n}\n";
        assert!(dominates(src, 2, 5));
    }

    #[test]
    fn else_branch_does_not_dominate() {
        // 守卫在 else 分支、汇在 if/else 之后：if 为真时不经过守卫。
        let src = "fn f() {\n    if (a) {\n        log();\n    } else {\n        guard();\n    }\n    sink();\n}\n";
        assert!(!dominates(src, 4, 6));
    }
}


#[cfg(test)]
mod literal_tests {
    use super::*;

    #[test]
    fn derived_from_params_tracks_destructuring_and_assignments() {
        // Express/Next 常见：`const { name } = req.query`、`const q = req.body.q`；
        // 旧版解构 lhs 取到 `}` 截断为空 → 派生集丢失 → control 门恒 unknown。
        let src = "function handler(req, res) {\n  const { name, age: years } = req.query;\n  const q = req.body.q;\n  el.innerHTML = q;\n  if (name == 'x') {}\n}";
        let params = vec!["req".to_string(), "res".to_string()];
        let derived = derived_from_params(src, 1, 6, &params);
        assert!(derived.contains("name"), "derived={derived:?}");
        assert!(derived.contains("years"), "derived={derived:?}");
        assert!(derived.contains("q"), "derived={derived:?}");
        assert!(!derived.contains("if"), "comparison must not be treated as assignment: {derived:?}");
        // 比较表达式 `name == 'x'` 不应产生派生变量
        assert!(!derived.contains("x"));
    }

    #[test]
    fn request_sourced_recognises_js_request_accessors() {
        let empty: Vec<Value> = Vec::new();
        assert!(request_sourced("req.query.name", "handler(req, res)", "", &empty));
        assert!(request_sourced("x", "handler(req, res)", "const q = req.body.q", &empty));
        assert!(request_sourced("event.queryParameters.id", "handler(event)", "", &empty));
        // 非请求来源不误判
        assert!(!request_sourced("data.name", "handler(data)", "const s = data.name", &empty));
    }

    #[test]
    fn test_escaped_quotes_are_literal() {
        assert!(arg_is_constant("\"attachment; filename=\\\"report.zip\\\"\""));
        assert!(constant_sink_argument(
            "header_injection",
            "response.setHeader(\"Content-Disposition\", \"attachment; filename=\\\"report.zip\\\"\");"
        ));
        assert!(!constant_sink_argument("header_injection", "response.addHeader(\"X\", userInput);"));
        assert!(!constant_sink_argument("header_injection", "response.addHeader(\"Content-Length\", \"\" + data.length);"));
    }
}

#[cfg(test)]
mod confirmed_chain_tests {
    use super::*;

    const DEMO: &str = r#"
public class DemoController {
    @GetMapping("/x")
    public void direct(String name, HttpServletResponse response) {
        response.setHeader("X-Name", name);
    }

    @GetMapping("/length")
    public void length(HttpServletResponse response, String tables) {
        byte[] data = service.downloadCode(tables);
        int unused = data.length;
        response.setHeader("Content-Length", "" + data.length);
    }

    @GetMapping("/constant")
    public void constant(String name, HttpServletResponse response) {
        response.setHeader("Content-Disposition", "attachment; filename=report.zip");
    }

    @GetMapping("/derived")
    public void derived(String name, HttpServletResponse response) {
        String lower = name.trim().toLowerCase();
        String label = "Hello " + lower;
        response.setHeader("X", label);
    }

    @GetMapping("/sanitized")
    public void sanitized(String name, HttpServletResponse response) {
        String safe = HtmlUtils.htmlEscape(name);
        response.setHeader("X", safe);
    }

    @GetMapping("/reset")
    public void reset(String name, HttpServletResponse response) {
        String value = name;
        value = "fixed";
        response.setHeader("X", value);
    }
}
public class Helper {
    public static void child(HttpServletResponse response, String tables) {
        byte[] data = service.downloadCode(tables);
        response.setHeader("Content-Length", "" + data.length);
    }
}
"#;

    fn files_of(src: &str) -> Vec<(String, String)> {
        vec![("DemoController.java".to_string(), src.to_string())]
    }

    fn chains_of(files: &[(String, String)]) -> Vec<Value> {
        let entries = crate::code_intel_tools::chain::collect_entries(files, "demo-id");
        let auth = BTreeMap::new();
        let (chains, _stats) = candidates(files, &entries, &auth, None, None, None, true, 0, None);
        chains
    }

    fn found<'a>(chains: &'a [Value], kind: &str, line: u64) -> Option<&'a Value> {
        chains.iter().find(|c| c["sink"]["kind"] == kind && c["sink"]["line"] == line)
    }

    fn line_of(src: &str, needle: &str) -> u32 {
        (src.lines().position(|l| l.contains(needle)).expect(needle) + 1) as u32
    }

    #[test]
    fn confirmed_requires_request_param_to_reach_header_value() {
        let chains = chains_of(&files_of(DEMO));
        // response.setHeader("X-Name", name) with request param `name`.
        let c = found(&chains, "header_injection", line_of(DEMO, "setHeader(\"X-Name\", name)") as u64).expect("direct tainted header chain");
        assert_eq!(c["evidence"]["tier"], "confirmed", "{c}");
        assert_eq!(c["controllability"], "parameter_mapped");
        assert_eq!(c["controllability_basis"], "param_def_use");
        let proof = &c["controllability_proof"];
        assert_eq!(proof["kind"], "intraproc_request_param_def_use");
        assert_eq!(proof["sources"][0], "name:String");
        // Content-Length from data.length (numeric property) must NOT be confirmed.
        let length = found(&chains, "header_injection", line_of(DEMO, "\"Content-Length\", \"\" + data.length") as u64).expect("length chain");
        assert_ne!(length["evidence"]["tier"], "confirmed", "{length}");
        assert!(length["controllability_proof"].is_null(), "{length}");
        // constant filename must stay out of confirmed (killed at argument).
        let constant = found(&chains, "header_injection", line_of(DEMO, "filename=report.zip") as u64).expect("constant chain");
        assert_ne!(constant["evidence"]["tier"], "confirmed", "{constant}");
    }

    #[test]
    fn transform_propagates_but_sanitizer_stops_and_overwrite_clears() {
        // Intraprocedural proof is a function-level unit: probe the same helper used by candidates.
        let (_, content) = &files_of(DEMO)[0];
        let handler = line_of(DEMO, "public void derived(");
        let sink = line_of(DEMO, "setHeader(\"X\", label)");
        let p = intraproc_param_taint(content, handler, sink, "header_injection", "response.setHeader(\"X\", label);")
            .expect("trim/toLower/label concat remains tainted");
        assert_eq!(p.sources, vec!["name:String".to_string()]);
        assert!(p.propagations.len() >= 2, "{:?}", p.propagations);
        assert!(intraproc_param_taint(content, line_of(DEMO, "public void sanitized("), line_of(DEMO, "setHeader(\"X\", safe)"), "header_injection", "response.setHeader(\"X\", safe);").is_none());
        assert!(intraproc_param_taint(content, line_of(DEMO, "public void reset("), line_of(DEMO, "setHeader(\"X\", value)"), "header_injection", "response.setHeader(\"X\", value);").is_none(), "reassignment to constant must clear taint");
    }

    #[test]
    fn response_object_and_cross_function_are_not_confirmed() {
        // `response` is HttpServletResponse, excluded from sources (only name is a source).
        let params = request_params_of("public void f(String name, HttpServletResponse response)");
        assert_eq!(params.len(), 2);
        assert_eq!(params[0].name, "name");
        assert!(params[0].bound);
        assert_eq!(params[1].name, "response");
        assert!(!params[1].bound);
        // Unknown call results and response getters do not count as tainted values.
        let tainted: BTreeSet<String> = ["name".to_string()].into_iter().collect();
        assert!(!expr_carries_taint("service.getBy(name)", &tainted));
        assert!(!expr_carries_taint("data.length", &tainted));
        assert!(expr_carries_taint("name.trim()", &tainted));
        assert!(!expr_carries_taint("name.trim()", &BTreeSet::new()));
    }
}

#[cfg(test)]
mod sink_dead_tests {
    use super::*;

    fn line_of(src: &str, needle: &str) -> u32 {
        (src.lines().position(|l| l.contains(needle)).expect(needle) + 1) as u32
    }

    fn files_of(src: &str) -> Vec<(String, String)> {
        vec![("src/DemoController.java".to_string(), src.to_string())]
    }

    fn chains_of(files: &[(String, String)]) -> Vec<Value> {
        let entries = crate::code_intel_tools::chain::collect_entries(files, "demo-id");
        let auth = BTreeMap::new();
        let (chains, _stats) = candidates(files, &entries, &auth, None, None, None, true, 0, None);
        chains
    }

    const JAVA_CONTROLLER: &str = r#"public class DemoController {
    public void render(String name, HttpServletResponse response) {
        writeHeader(name, response);
    }

    public void writeHeader(String name, HttpServletResponse response) {
        byte[] data = encode(name);
        response.setHeader("Content-Length", "" + data.length);
    }

    private void orphanExec(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }
}
"#;

    const JAVA_INTERFACE: &str = r#"package demo;

public interface Worker {
    void helper(String value);
}
"#;

    const JAVA_IMPL: &str = r#"package demo;

public class WorkerImpl implements Worker {
    @Override
    public void helper(String value) {
        Runtime.getRuntime().exec(value);
    }
}
"#;

    const JAVA_CALLER: &str = r#"package demo;

public class Caller {
    public void run() {
        new WorkerImpl().helper("x");
    }
}
"#;

    #[test]
    fn java_sink_in_called_method_is_not_dead() {
        // Regression: Java methods were not recognized by the old prefix-only scanner,
        // so every Java sink was tagged sink_dead=true / sink_callers=0.
        let files = files_of(JAVA_CONTROLLER);
        let sink = line_of(JAVA_CONTROLLER, "response.setHeader(\"Content-Length\"");
        let (dead, callers, known, def_line) = sink_dead_hint(&files, "src/DemoController.java", sink);
        assert!(known, "Java enclosing method should be identified");
        assert!(!dead, "writeHeader is called by render; must not be flagged dead");
        assert!(callers >= 1, "caller count should include same-file bare calls, got {callers}");
        assert_eq!(def_line, line_of(JAVA_CONTROLLER, "public void writeHeader("));
    }

    #[test]
    fn java_uncalled_method_is_dead() {
        let files = files_of(JAVA_CONTROLLER);
        let sink = line_of(JAVA_CONTROLLER, "Runtime.getRuntime().exec(command)");
        let (dead, callers, known, def_line) = sink_dead_hint(&files, "src/DemoController.java", sink);
        assert!(known);
        assert!(dead, "orphanExec has no production caller and is not an entry handler");
        assert_eq!(callers, 0);
        assert_eq!(def_line, line_of(JAVA_CONTROLLER, "private void orphanExec("));
    }

    #[test]
    fn java_interface_declaration_is_not_a_caller_and_public_method_is_not_declared_dead() {
        // `void helper(String value);` in the interface is a declaration, not a call.
        let alone = vec![("Worker.java".to_string(), JAVA_INTERFACE.to_string()), ("WorkerImpl.java".to_string(), JAVA_IMPL.to_string())];
        let sink = line_of(JAVA_IMPL, "Runtime.getRuntime().exec(value)");
        let (dead, callers, known, _) = sink_dead_hint(&alone, "WorkerImpl.java", sink);
        assert!(known);
        assert_eq!(callers, 0, "the interface declaration is not a call site");
        // `public void helper(...)` implements an interface: zero internal callers does not prove dead.
        assert!(!dead, "public/overridable method must not be declared dead on zero name-level callers");

        let mut with_caller = alone.clone();
        with_caller.push(("Caller.java".to_string(), JAVA_CALLER.to_string()));
        let (dead, callers, known, _) = sink_dead_hint(&with_caller, "WorkerImpl.java", sink);
        assert!(known);
        assert!(!dead, "Caller.run invokes helper on a WorkerImpl instance");
        assert!(callers >= 1);
    }

    #[test]
    fn java_public_or_protected_method_without_callers_is_reported_as_zero_callers_not_dead() {
        // Framework callbacks (`@Override protected ...`) and public API methods may be invoked
        // outside the name-level call sites the scanner sees. Report `callers=0` but do not assert dead.
        let files = vec![("src/DemoFilter.java".to_string(), r#"public class DemoFilter {
    @Override
    protected boolean onRequest(ServletRequest request, ServletResponse response) throws Exception {
        return true;
    }
}
"#.to_string())];
        let sink = line_of(&files[0].1, "return true;");
        let (dead, callers, known, def_line) = sink_dead_hint(&files, "src/DemoFilter.java", sink);
        assert!(known);
        assert_eq!(callers, 0);
        assert!(!dead, "protected framework callback must not be declared dead");
        assert_eq!(def_line, line_of(&files[0].1, "protected boolean onRequest("));
    }

    #[test]
    fn rust_old_behavior_is_preserved() {
        let sink_mod = "pub fn run() {\n    helper::helper();\n}\nfn helper() {\n    std::process::Command::new(\"sh\");\n}\n";
        let caller = "use crate::helper;\npub fn main() {\n    let _ = helper::helper();\n}\n";
        let files = vec![("src/helper.rs".to_string(), sink_mod.to_string()), ("src/main.rs".to_string(), caller.to_string())];
        let (dead, callers, known, _) = sink_dead_hint(&files, "src/helper.rs", 5);
        assert!(known);
        assert!(!dead, "the imported module call site should count as a caller");
        assert!(callers >= 1);
        let orphan = vec![("src/orphan.rs".to_string(), "fn lonely() {\n    std::process::Command::new(\"sh\");\n}\n".to_string())];
        let (dead, callers, known, _) = sink_dead_hint(&orphan, "src/orphan.rs", 2);
        assert!(known);
        assert!(dead);
        assert_eq!(callers, 0);
    }

    #[test]
    fn unknown_language_is_unmodelled_not_declared_dead() {
        // JS is not modelled by the caller scanner today: omit sink_dead/sink_callers instead
        // of inventing `sink_dead=true, sink_callers=0`.
        let files = vec![("web/index.js".to_string(), "function run() {\n  document.write(x);\n}\n".to_string())];
        let (dead, callers, known, _) = sink_dead_hint(&files, "web/index.js", 2);
        assert!(!known);
        assert!(!dead);
        assert_eq!(callers, 0);
    }

    const JAVA_CHAIN_DEMO: &str = r#"public class SinkController {
    @GetMapping("/chain")
    public void route(String name, HttpServletResponse response) {
        helper(name, response);
    }

    private void helper(String name, HttpServletResponse response) {
        response.setHeader("X-Name", name);
    }

    private void orphan(String name, HttpServletResponse response) {
        response.setHeader("X-Orphan", name);
    }
}
"#;

    #[test]
    fn chains_distinguish_called_helper_from_uncalled_method_and_route_entry() {
        let files = files_of(JAVA_CHAIN_DEMO);
        let chains = chains_of(&files);
        let helper_line = line_of(JAVA_CHAIN_DEMO, "response.setHeader(\"X-Name\"") as u64;
        let orphan_line = line_of(JAVA_CHAIN_DEMO, "response.setHeader(\"X-Orphan\"") as u64;
        let helper = chains.iter().find(|c| c["sink"]["kind"] == "header_injection" && c["sink"]["line"] == helper_line).expect("helper chain");
        assert!(helper.get("sink_dead").is_none(), "called helper must not carry sink_dead: {helper}");
        assert!(helper["sink_callers"].as_u64().unwrap_or(0) >= 1, "{helper}");
        let orphan = chains.iter().find(|c| c["sink"]["kind"] == "header_injection" && c["sink"]["line"] == orphan_line).expect("orphan chain");
        assert_eq!(orphan["sink_dead"], true, "{orphan}");
        assert_eq!(orphan["sink_callers"], 0, "{orphan}");
    }

    const JAVA_ROUTE: &str = r#"public class SinkController {
    @GetMapping("/direct")
    public void direct(String name, HttpServletResponse response) {
        response.setHeader("X-Direct", name);
    }
}
"#;

    #[test]
    fn route_handler_with_no_explicit_caller_is_not_declared_dead() {
        // The framework dispatches the route handler; zero bare-name call sites is expected and
        // must not be reported as dead code (nor lose score for it).
        let files = files_of(JAVA_ROUTE);
        let sink = line_of(JAVA_ROUTE, "response.setHeader(\"X-Direct\"") as u64;
        let chains = chains_of(&files);
        let c = chains.iter().find(|c| c["sink"]["kind"] == "header_injection" && c["sink"]["line"] == sink).expect("direct header chain");
        assert!(c.get("sink_dead").is_none(), "entry method must not be flagged dead: {c}");
        assert_eq!(c["sink_callers"], 0, "{c}");
    }
}
