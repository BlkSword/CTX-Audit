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
// helper after find_attr: determine whether a .html(...) call's first argument is purely a static string literal
/// For `.html(` / `outerHTML` etc. JS calls, find whether the call's argument (after `(`) is a single
/// complete JS string literal (single, double, or backtick without interpolation). This is a
/// syntactic skip for plainer false positives such as $el.html('<div>static</div>') or
/// $el.html("<span>...</span>"). Any concatenation, variables, calls, template interpolation or
/// trailing expression returns None (=> still treated as dynamic candidate). Conservative: only
/// returns true when the expression is wholly quoted and the closing quote is followed by `)`
/// (possibly whitespace) — methods/chains afterwards are left for existing logic.
fn html_call_static_literal_arg(line: &str, att: &str) -> bool {
    let Some(pos) = line.find(att) else { return false; };
    let mut rest = &line[pos + att.len()..];
    // `.html (` variants? scanner currently requires literal `.html(` no space; support optional spaces
    rest = rest.trim_start();
    let q = rest.chars().next();
    let quote = match q { Some('\'') | Some('"') | Some('`') => q.unwrap(), _ => return false };
    let body = &rest[quote.len_utf8()..];
    // scan literal with escapes; backtick interpolation `${` counts dynamic
    let mut escaped = false;
    let mut end_byte = None;
    for (i, c) in body.char_indices() {
        if escaped { escaped = false; continue; }
        if c == '\\' { escaped = true; continue; }
        if quote == '`' && c == '$' && body[i + 1..].starts_with('{') { return false; }
        if c == quote { end_byte = Some(i); break; }
    }
    if let Some(i) = end_byte {
        let after = body[i + quote.len_utf8()..].trim_start();
        // require the literal is the sole argument and call closes immediately; no +, no comma, no concat.
        if after.starts_with(')') {
            return true;
        }
        // ignore jQuery chained calls after the static set e.g. .html('<table...>').find('table')
        // only if the returned html is chained directly (no + or comma in same expression before end)
        // It is still a static write: allow `.` chain immediately followed by method calls (not `+`).
        if after.starts_with('.') { return true; }
        return false;
    }
    false
}


/// Phase 2e: recognize an inline event handler expression built solely from quoted string
/// literals, literal Thymeleaf `@{...}` fragments without `${...}`, and `+` concatenation.
/// Such an expression cannot carry attacker-controlled data even if it contains escapes or
/// a harmless `this.src=` prefix (e.g. th:onerror="'this.src=' + @{'/img/profile.jpg'}").
/// Conservative: any identifier, function call, comma, `${}`, `*{}`, `__` or other token
/// returns false and leaves the original candidate/reporting path unchanged.
fn event_expr_only_static_literals(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut i = 0usize; let mut saw_value = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() { i += 1; continue; }
        if b == b'+' { i += 1; continue; }
        if b == b'\'' || b == b'"' {
            let q = b; i += 1; let start = i; let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' { i += 2; continue; }
                if bytes[i] == q { closed = true; i += 1; break; }
                i += 1;
            }
            if !closed || i > bytes.len() { return false; }
            if i == start { /* empty literal is still a literal */ }
            saw_value = true; continue;
        }
        if b == b'@' && bytes.get(i + 1) == Some(&b'{') {
            let mut depth = 0i32; let mut j = i + 1; let mut closed = false; let start = i + 2;
            while j < bytes.len() {
                match bytes[j] {
                    b'{' => depth += 1,
                    b'}' => { depth -= 1; if depth == 0 { closed = true; break; } }
                    _ => {}
                }
                j += 1;
            }
            if !closed { return false; }
            let inner = &expr[start..j];
            if inner.contains("${") || inner.contains("*{") || inner.contains("__") || inner.contains("#{") || inner.contains("{@") { return false; }
            // only literal path/content characters; no arbitrary expressions/identifiers outside literal
            if !inner.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | ':' | ' ' | '\'' | '"')) { return false; }
            i = j + 1; saw_value = true; continue;
        }
        return false;
    }
    saw_value
}


/// Phase 2g: conservative static-i18n filter for Vue v-html.
/// True only when the complete attribute value is a single call $t('literal') (or t(...))
/// with exactly one quoted literal argument and nothing else: no concatenation, member access,
/// function arguments, object lookup, template interpolation or escapes. Vue v-html is an
/// intentional raw HTML sink, but rendering a fixed translation key that carries no data is not
/// an XSS candidate. Dynamic lookups ($t(keyVar)), concatenations, $tc/$te or arbitrary calls
/// still return false and stay on the original reporting path. No other sink is touched.
fn v_html_is_static_translation_literal(expr: &str) -> bool {
    let e = expr.trim();
    for prefix in ["$t(", "t("] {
        if let Some(rest) = e.strip_prefix(prefix) {
            if !rest.ends_with(')') { return false; }
            let inner = rest[..rest.len() - ')'.len_utf8()].trim();
            if inner.is_empty() { return false; }
            let first = inner.as_bytes()[0];
            if first != b'\'' && first != b'\"' { return false; }
            if !inner.ends_with(first as char) { return false; }
            let lit = &inner[1..inner.len() - 1];
            // Allow normal translation text and punctuation, but no escapes, nested quotes or
            // expression/interpolation syntaxes. A trailing/embedded quote or ${...} is dynamic.
            if lit.is_empty() { return false; }
            if lit.contains('\\') || lit.contains("${") || lit.contains("{{") || lit.contains("}}") { return false; }
            return !lit.contains(first as char);
        }
    }
    false
}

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
/// 找赋值语句的 '='：跳过字符串字面量（含转义）内的 '='（如 `'<a class="..."'`、`onclick="..."`），
/// 避免把字符串里的属性 `=` 误当 JS 赋值；同时排除 `==`/`!=`/`<=`/`>=`/`=>`。
fn find_assignment_eq(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    // JSX/TSX 标签深度：`<Tag attr={...}>` 里的 '=' 是 JSX 属性而非 JS 赋值（rallly/answer 实测：
    // 否则 `href={...}`/`src={...}` 会被当 attr_concat 假命中）。
    let mut tag_depth: i32 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' { i += 2; continue; }
            if b == q { quote = None; }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' { quote = Some(b); i += 1; continue; }
        if b == b'<' {
            let next = bytes.get(i + 1).copied().unwrap_or(0);
            if next != b'=' && next != b'<' {
                tag_depth += 1;
            }
            i += 1;
            continue;
        }
        if b == b'>' && tag_depth > 0 {
            // 跳过 `=>` 的 '>'；`>=` 等比较不会出现在标签内
            let prev = if i == 0 { 0 } else { bytes[i - 1] };
            if prev != b'=' {
                tag_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'=' && tag_depth == 0 {
            let prev = if i == 0 { 0 } else { bytes[i - 1] };
            let next = bytes.get(i + 1).copied().unwrap_or(0);
            if !matches!(prev, b'=' | b'!' | b'<' | b'>') && next != b'=' && next != b'>' {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// 去掉字符串字面量与模板字面量的静态片段（保留 `${...}` 插值内容），用于判断“动态值”是否可能携带 URL 协议。
/// 例：`` `/login?redirectTo=${encodeURIComponent(pathname)}` `` → `encodeURIComponent(pathname)`（固定相对路径前缀，协议不可控）；
///     `linkToApp("/new", { ref })` → `linkToApp(, { ref })`（函数名 link 不是 URL 字段）。
fn strip_string_static(expr: &str) -> String {
    let bytes = expr.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' { i += 2; continue; }
            if b == q { quote = None; i += 1; continue; }
            if q == b'`' && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                // 保留模板插值：拷贝 `${...}`（平衡花括号，简化处理）
                let mut depth = 0i32;
                let mut j = i + 1;
                while j < bytes.len() {
                    match bytes[j] {
                        b'{' => depth += 1,
                        b'}' => { depth -= 1; if depth == 0 { break; } }
                        _ => {}
                    }
                    j += 1;
                }
                out.push(' ');
                out.push_str(&expr[i + 2..j.min(bytes.len())]);
                out.push(' ');
                i = j + 1;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' { quote = Some(b); i += 1; continue; }
        out.push(b as char);
        i += 1;
    }
    out
}

/// 动态表达式中是否出现 URL 语义字段：url/Url/URL/href/Href/redirect/Redirect/src/Src 子串；
/// `link`/`Link` 仅按标识符/成员边界匹配（`link.href`、`.link` 算，`linkToApp(` 不算）。
fn has_url_field(s: &str) -> bool {
    if ["url", "Url", "URL", "href", "Href", "redirect", "Redirect", "src", "Src"].iter().any(|t| s.contains(t)) {
        return true;
    }
    // `link`/`Link`：camelCase 后缀（inviteLink/adminLink/pollLink）与成员（link.href）算 URL 字段；
    // 函数名 `linkToApp(...)`/`link(` 不算（b62 实测：rallly `linkToApp("/new")` 函数名曾被误当 URL 字段）。
    if s.contains("link") || s.contains("Link") {
        let is_fn_name = s.contains("linkTo") || s.contains("LinkTo") || s.contains("link(") || s.contains("Link(");
        if !is_fn_name {
            return true;
        }
    }
    false
}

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
    // JS 字符串拼接 HTML 的事件处理器（RY-02 形态）：
    //   actions.push('<a ... onclick="showReadUsers(\'' + row.noticeId + '\', \'' + row.noticeTitle + '\')">...')
    // 在脚本区里 onclick= 不是 HTML 属性而是 JS 字符串内容——此前完全看漏。判据：
    // ① 行内出现 on<event>= 片段（含转义引号拼接形态）；② 同一片段里有数据引用（row./item./data./...）；
    // ③ 该行是字符串拼接（出现 + 或 '< / "< 的 HTML 字面量片段）。纯静态按钮字符串不报。
    if in_script {
        const EVENTS: [&str; 8] = ["onclick=", "onerror=", "onmouseover=", "onfocus=", "onblur=", "onchange=", "onload=", "onsubmit="];
        if let Some(pos) = EVENTS.iter().filter_map(|e| line.find(e)).min() {
            let tail = &line[pos..];
            let data_ref = ["dict.", "row.", "item.", "record.", "data.", "result.", "res.", "user.", "msg.", "noticeTitle", "title", "content", "value"]
                .iter()
                .any(|t| tail.contains(t));
            let concat = tail.contains("+ ") || tail.contains("+")
                || line.contains("'+ ") || line.contains("'+'") || line.contains("\"+ ") || line.contains("+ \"");
            let html_string = line.contains("'<") || line.contains("\"<") || line.contains("`<");
            if data_ref && concat && html_string {
                let expr = tail.chars().take(160).collect::<String>();
                let sink = if tail.contains("onclick") { "onclick" } else if tail.contains("onerror") { "onerror" } else { "js_html_event" };
                out.push(("xss".to_string(), sink.to_string(), expr, "js_string_concat".to_string()));
            }
        }
        // JS sprintf/模板函数把数据填进 HTML（RY-04：$.common.sprintf("<span class='%s'>%s</span>", cssClass, dict.dictLabel)）：
        // 行内出现 sprintf( + HTML 标签字面量 + %s/%d 占位 + 数据引用（dict./row./item./data./record./value）→ 结构性 XSS。
        // 纯静态 sprintf 格式化（无数据引用）不报。
        if line.contains("sprintf(") || line.contains("format(") {
            let html_literal = line.contains("\"<") || line.contains("'<") || line.contains("`<");
            let placeholder = line.contains("%s") || line.contains("%d");
            let data_ref = ["dict.", "row.", "item.", "record.", "data.", "result.", "value", "user.", "msg"].iter().any(|t| line.contains(t));
            if html_literal && placeholder && data_ref {
                let expr = line.trim().chars().take(160).collect::<String>();
                out.push(("xss".to_string(), "sprintf".to_string(), expr, "js_sprintf_html".to_string()));
            }
        }
        // JS 属性值拼接：var listClass = "badge badge-" + dict.listClass; 这类“变量名带 attr 语义”
        // （class/css/style/href/src/url/attr/id/title）且 RHS 含拼接 + 数据引用 → 属性注入候选（RY-04 的 listClass/cssClass 形态）。
        if let Some(eq) = find_assignment_eq(line) {
            let lhs_raw = line[..eq].trim();
            let lhs = lhs_raw.rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$' || c == '.')).next().unwrap_or("").to_ascii_lowercase();
            // LHS 仅认“属性语义变量名”（listClass/cssClass/className/style/href/src/url/attr/title/…）；
            // 且必须是整词后缀/驼峰片段，避免 `classification`/`classify` 等无关变量名误中。
            let lhs_attr = ["class", "css", "style", "href", "src", "url", "attr", "title"].iter().any(|k| lhs == *k || lhs.ends_with(k) || (k.len() >= 4 && lhs.contains(k)));
            if lhs_attr {
                let rhs = &line[eq + 1..];
                let data_ref = ["dict.", "row.", "item.", "record.", "data.", "result.", "value", "user.", "msg"].iter().any(|t| rhs.contains(t));
                if data_ref && rhs.contains('+') {
                    let expr = line.trim().chars().take(160).collect::<String>();
                    out.push(("xss".to_string(), "attr_concat".to_string(), expr, "js_attr_concat".to_string()));
                }
            }
        }
        // JS 拼接 HTML 标签里的属性值（RY-03 的 index.js:317 iframe src 形态）：
        //   '<iframe ... src="' + dataUrl + '" ...>'
        // 在脚本区出现 `src="' +`/`src='" +`/`href="' +`/`href='" +` 之类的“属性引号 + 拼接 + 变量”
        // 且该行含 HTML 标签字面量 → url_binding（html_attr_concat）。
        {
            let attr_concat_pairs = [
                ("src=\"' +", "src"), ("src='\" +", "src"),
                ("src=\"'", "src"), ("src='\"", "src"),
                ("href=\"' +", "href"), ("href='\" +", "href"),
                ("href=\"'", "href"), ("href='\"", "href"),
                ("action=\"' +", "action"), ("action='\" +", "action"),
                ("data-url=\"' +", "data-url"), ("data-id=\"' +", "data-id"),
            ];
            let html_literal = line.contains("'<") || line.contains("\"<") || line.contains("`<");
            if html_literal {
                if attr_concat_pairs.iter().any(|(pat, _)| line.contains(pat)) {
                    let expr = line.trim().chars().take(160).collect::<String>();
                    out.push(("url_binding".to_string(), "html_attr_concat".to_string(), expr, "js_html_attr_concat".to_string()));
                }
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
        // .js/.mjs 文件本身就是脚本（JS 字符串拼接 HTML 的检测需要 in_script=true）；
        // tsx/jsx 也按脚本处理。此前仅 tsx/jsx 置 in_script，.js 里的 onclick 字符串拼接（RY-02 形态）
        // 既不进 ATTR_SINKS（非脚本区）也不进 JS-concat 检测 → 漏报。
        let jsx_like = path.ends_with(".tsx") || path.ends_with(".jsx") || path.ends_with(".js") || path.ends_with(".mjs");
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
                // Phase 2d (2026-01-01): static literal .html('<tag>...</tag>') / .html("...") is not a dynamic XSS source.
                // Skip only when first arg is a complete quoted literal (no + / interpolation / comma).
                if sink == ".html(" && html_call_static_literal_arg(trimmed, ".html(") {
                    continue;
                }
                // Phase 2e: static-only inline event expressions (all string/@{} literal, only +) do not carry data.
                if matches!(sink.as_str(), "onerror") && event_expr_only_static_literals(&expr) {
                    continue;
                }
                // Phase 2g: v-html bound to a complete static translation call $t('literal') is not data.
                // Dynamic lookup, concatenation, interpolation, escapes or any other sink remains reported.
                if sink == "v-html" && v_html_is_static_translation_literal(&expr) {
                    continue;
                }
                let literal = is_literal_expr(&expr);
                let expr_guard = SANITIZERS.iter().any(|s| expr.contains(*s));
                // 守卫分两档：表达式内直接净化（强：killed_at=guard）；同文件出现净化器（弱：
                // 文件级出现 ≠ 支配该 sink——RuoYi index.html 的 escapeHtml 曾把 13 条 menu.url
                // 候选整文件误标 sanitized）。弱守卫不杀候选，只降为 heuristic 并留 caveat。
                let strong_guard = expr_guard;
                let weak_file_guard = !expr_guard && file_guard.is_some();
                // URL scheme 语义（2026-12-20）：动态 URL 绑定（th:href/th:src/:href/html_attr_concat 等）引用
                // url/target/href/src 类字段、表达式内又不见 scheme 白名单（startsWith/new URL/http(s)/…）时，
                // 文件级 escapeHtml 等 HTML 转义**不改变 javascript:/data: 协议**——弱守卫不能把它降 heuristic。
                // 判据只看表达式（避免 index.html 里静态 `href="http://doc…"` 误当守卫）。
                let url_scheme_unbounded = kind == "url_binding" && {
                    // 只看“动态值”部分：去掉字符串字面量与模板静态片段（固定 `/login?...` 前缀、`linkToApp("/new")` 的函数名都不算 URL 可携带协议）。
                    let stripped = strip_string_static(expr.as_str());
                    let e = stripped.as_str();
                    let url_field = has_url_field(e) || e.contains("target") || e.contains("url(");
                    let scheme_guard = ["startsWith", "http://", "https://", "new URL", "URL(", "isSafeUrl", "sanitizeUrl", "allowSchemes"].iter().any(|k| e.contains(k));
                    url_field && !scheme_guard
                };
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
                } else if url_scheme_unbounded {
                    // 文件级弱守卫（escapeHtml 等）不改变 URL 协议 → 仍 structural，并写明原因。
                    ("structural", Value::Null, "url_scheme_unbounded")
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
                    "controllability": if literal { "literal" } else if url_scheme_unbounded { "url_scheme_unbounded" } else { "template_binding" },
                    "url_scheme_unbounded": url_scheme_unbounded,
                    "guard": { "present": guard, "kind": file_guard.unwrap_or(""), "scope": guard_scope, "dominates": strong_guard, "scheme_normalized": url_scheme_unbounded },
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

    #[test]
    fn static_literal_html_argument_is_skipped_dynamic_concat_still_reported() {
        assert!(html_call_static_literal_arg("$el.html('<div>static</div>')", ".html("));
        assert!(html_call_static_literal_arg("$el.html(\"static\")", ".html("));
        assert!(html_call_static_literal_arg("$el.html(`static`)", ".html("));
        assert!(html_call_static_literal_arg("$el.html('<table></table>').find('table')", ".html("));
        assert!(!html_call_static_literal_arg("$el.html(data)", ".html("));
        assert!(!html_call_static_literal_arg("$el.html('<span>' + value + '</span>')", ".html("));
        assert!(!html_call_static_literal_arg("$el.html(`<span>${value}</span>`)", ".html("));
        assert!(!html_call_static_literal_arg("$el.html('<span>' + name)", ".html("));
        // scan_line itself still reports the .html call (skip happens at candidate emission, not scan).
        let line = "$('#x').html('<div>static</div>')";
        assert!(scan_line(line, true, false).iter().any(|(_, s, _, _)| s == ".html("));
        let dyn_line = "$('#x').html('<div>' + name + '</div>')";
        assert!(scan_line(dyn_line, true, false).iter().any(|(_, s, _, _)| s == ".html("));
    }

    #[test]
    fn static_only_onerror_string_concat_is_recognized_but_dynamic_is_not() {
        // Event attr expressions are evaluated after HTML/JS quote thresholds; here test parser direct.
        assert!(event_expr_only_static_literals("'hello' + 'world'"));
        assert!(event_expr_only_static_literals("@{'/img/profile.jpg'}"));
        assert!(event_expr_only_static_literals("'this.src=' + @{'/img/profile.jpg'} + ''"));
        assert!(event_expr_only_static_literals(r#"'this.src=\'' + @{'/img/profile.jpg'} + '\''"#));
        assert!(!event_expr_only_static_literals("'hello' + row.userId"));
        assert!(!event_expr_only_static_literals("'hello' + value"));
        assert!(!event_expr_only_static_literals("throw new Error('x')"));
        assert!(!event_expr_only_static_literals("'x' + @{${user.avatar}}"));
        assert!(!event_expr_only_static_literals("@{'/x'} + data.name"));
        assert!(!event_expr_only_static_literals("`x${value}`"));
        // scan_line still reports onerror; skip is at candidate emission.
        let hits = scan_line("<img th:onerror=\"foo()\">", false, false);
        assert!(hits.is_empty(), "pure function onerror stays non-sink in scan_line: {hits:?}");
    }

    #[test]
    fn static_i18n_v_html_call_is_recognized_but_dynamic_remains() {
        assert!(v_html_is_static_translation_literal("$t('instances.auditevents.timestamp')"));
        assert!(v_html_is_static_translation_literal("$t(\"instances.caches.name\")"));
        assert!(v_html_is_static_translation_literal("t('instances.env.refreshed_configurations')"));
        assert!(!v_html_is_static_translation_literal("$t(someKey)"));
        assert!(!v_html_is_static_translation_literal("$t('key' + suffix)"));
        assert!(!v_html_is_static_translation_literal("$t('x', { name: user.name })"));
        assert!(!v_html_is_static_translation_literal("$tc('key')"));
        assert!(!v_html_is_static_translation_literal("$t(`key${suffix}`)"));
        assert!(!v_html_is_static_translation_literal("$t('x') + row.value"));
        assert!(!v_html_is_static_translation_literal("row.value"));
        // Only exact static v-html translation is skipped at emission; scan_line still reports v-html.
        let static_line = r#"<th v-html="$t('instances.auditevents.timestamp')" />"#;
        assert!(scan_line(static_line, false, false).iter().any(|(_, s, _, _)| s == "v-html"));
        let dyn_line = r#"<span v-html="$t(key)" />"#;
        assert!(!v_html_is_static_translation_literal("$t(key)"));
        assert!(scan_line(dyn_line, false, false).iter().any(|(_, s, _, _)| s == "v-html"));
    }
}
