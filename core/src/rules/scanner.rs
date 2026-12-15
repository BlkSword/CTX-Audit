use crate::rules::model::{Rule, SanitizerMatch};
use crate::scanner::{Finding, Scanner};
use async_trait::async_trait;
use regex::Regex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use tree_sitter::{Language, Parser, Query, QueryCursor};

pub enum RuleMatcher {
    Regex(Regex),
    TreeSitter(Query),
}

pub struct CompiledRule {
    pub rule: Rule,
    pub matcher: RuleMatcher,
    pub language: Option<Language>,
}

pub struct RuleScanner {
    compiled_rules: Vec<CompiledRule>,
    context_lines: usize,
}

// ────────────────────────────────────────────────────────
// 已编译规则扫描器缓存
// ────────────────────────────────────────────────────────

/// 缓存条目上限（超出后清空重建；条目本身不可变，清空不会影响正在使用它的调用方）。
const MAX_CACHED_SCANNERS: usize = 8;

fn scanner_cache() -> &'static Mutex<HashMap<u64, Arc<RuleScanner>>> {
    static CACHE: OnceLock<Mutex<HashMap<u64, Arc<RuleScanner>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 规则集指纹：取规则集序列化结果的 hash，任一字面量字段变化都会重新编译
/// （宁可多编译，不可用错规则）。
fn rules_fingerprint(rules: &[Rule]) -> Option<u64> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let json = serde_json::to_string(rules).ok()?;
    let mut hasher = DefaultHasher::new();
    json.hash(&mut hasher);
    Some(hasher.finish())
}

/// 取（或构建并缓存）给定规则集的已编译扫描器。
///
/// 动机（同一台机器实测）：规则编译是**每次扫描的固定大头**，且与项目文件数无关——
/// 嵌入式 86 条规则 ≈2.9s，而 1 条项目规则仅 ≈0.03s；
/// 1 文件项目整次扫描 3.35s vs 300 文件项目 3.52s（多 300 个文件只多 0.17s）。
/// 缓存后同一规则集只编译一次，daemon 的增量重扫与 CLI 的重复扫描都能省下这部分。
///
/// 指纹取自规则集内容；序列化失败时不缓存（保守：宁可每次编译，也不用错规则）。
pub fn cached_scanner(rules: Vec<Rule>) -> Arc<RuleScanner> {
    let key = rules_fingerprint(&rules);

    if let Some(key) = key {
        if let Ok(cache) = scanner_cache().lock() {
            if let Some(existing) = cache.get(&key) {
                return existing.clone();
            }
        }
    }

    let scanner = Arc::new(RuleScanner::new(rules));

    if let Some(key) = key {
        if let Ok(mut cache) = scanner_cache().lock() {
            if !cache.contains_key(&key) {
                if cache.len() >= MAX_CACHED_SCANNERS {
                    cache.clear();
                }
                cache.insert(key, scanner.clone());
            }
        }
    }

    scanner
}

/// 清空已编译扫描器缓存（测试与规则热加载强制刷新用）。
pub fn clear_scanner_cache() {
    if let Ok(mut cache) = scanner_cache().lock() {
        cache.clear();
    }
}

/// 当前缓存条目数（可观测性用）。
pub fn scanner_cache_len() -> usize {
    scanner_cache().lock().map(|c| c.len()).unwrap_or(0)
}

impl RuleScanner {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self::with_context_lines(rules, 3)
    }

    pub fn with_context_lines(rules: Vec<Rule>, context_lines: usize) -> Self {
        let mut compiled_rules = Vec::new();
        for rule in rules {
            // Priority: Query (AST) > patterns (multi-lang) > Pattern (Regex)
            if let Some(query_str) = &rule.query {
                if let Some(lang) = get_language_for_rule(&rule.language) {
                    match Query::new(&lang, query_str) {
                        Ok(query) => {
                            compiled_rules.push(CompiledRule {
                                rule: rule.clone(),
                                matcher: RuleMatcher::TreeSitter(query),
                                language: Some(lang),
                            });
                        }
                        Err(e) => {
                            eprintln!("Invalid Tree-sitter query for rule {}: {}", rule.id, e);
                        }
                    }
                } else {
                    eprintln!(
                        "Unsupported language for Tree-sitter rule {}: {}",
                        rule.id, rule.language
                    );
                }
            } else if let Some(patterns) = &rule.patterns {
                // 多语言模式：为每个 LanguagePattern 创建独立的编译规则
                for lp in patterns {
                    if let Ok(regex) = compile_rule_regex(&lp.pattern) {
                        // 创建一条带特定语言的副本
                        let mut lang_rule = rule.clone();
                        lang_rule.language = lp.language.clone();
                        lang_rule.pattern = Some(lp.pattern.clone());
                        lang_rule.patterns = None; // 避免重复展开
                        compiled_rules.push(CompiledRule {
                            rule: lang_rule,
                            matcher: RuleMatcher::Regex(regex),
                            language: None,
                        });
                    } else {
                        eprintln!(
                            "Invalid regex pattern for rule {} ({}): {}",
                            rule.id, lp.language, lp.pattern
                        );
                    }
                }
            } else if let Some(pattern) = &rule.pattern {
                if let Ok(regex) = compile_rule_regex(pattern) {
                    compiled_rules.push(CompiledRule {
                        rule: rule.clone(),
                        matcher: RuleMatcher::Regex(regex),
                        language: None,
                    });
                } else {
                    eprintln!("Invalid regex pattern for rule {}: {}", rule.id, pattern);
                }
            }
        }
        Self {
            compiled_rules,
            context_lines,
        }
    }

    /// 同步扫描文件（可在任意线程调用，不需要 async runtime）
    pub fn scan_file_sync(&self, path: &PathBuf, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        // 注释范围惰性计算：仅在首个命中时解析一次。
        // 命中点位于注释内则丢弃——注释中的代码不会执行，必为误报。
        let mut comment_ranges_cache: Option<Vec<(usize, usize)>> = None;
        // 字符串字面量范围同理，仅对 exclude_string_literals 的规则生效
        let mut string_ranges_cache: Option<Vec<(usize, usize)>> = None;
        // 条件编译块范围（仅 C 家族）：块内命中降 info——如 #ifdef MPE 平台分支
        // 的死代码（thttpd gets() 场景），不丢弃交由判定层
        let mut preproc_ranges_cache: Option<Vec<(usize, usize)>> = None;
        // PHP include 链守卫内容：仅在带 sanitizer_include_chain 的
        // 规则首次做 sanitizer 检查时解析一次
        let mut guard_content_cache: Option<Option<String>> = None;
        // PHP 非裸调用形态的名字范围（php_bare_call_only 规则）：->method(、
        // ::method(、new Foo(、function foo( 的命中不是内建函数裸调用
        let mut php_bare_call_ranges_cache: Option<Vec<(usize, usize)>> = None;

        // ：C 系 regex 匹配使用展开后的内容，行号保持不变；代码片段仍取自原文
        let expanded_content = maybe_expand_c_object_macros(content, &extension);

        for compiled in &self.compiled_rules {
            // Simple language check based on extension
            if !rule_matches_extension(&compiled.rule.language, &extension) {
                continue;
            }

            match &compiled.matcher {
                RuleMatcher::Regex(regex) => {
                    let original_content = content;
                    let content = if is_c_family_ext(&extension) {
                        expanded_content.as_str()
                    } else {
                        content
                    };
                    let mut emitted = false;
                    for cap in regex.captures_iter(content) {
                        if emitted && compiled.rule.once_per_file {
                            break;
                        }
                        if let Some(m) = cap.get(0) {
                            let start_pos = m.start();
                            let guard = guard_for_rule(
                                &compiled.rule,
                                path,
                                &extension,
                                &mut guard_content_cache,
                            );
                            if is_rule_sanitized(content, start_pos, &compiled.rule, guard) {
                                continue;
                            }
                            // 函数级授权检查（已知缺口：资源操作函数体内
                            // 无身份/属主校验即"缺失授权"候选。函数级语义——
                            // 同文件远处 import 的 auth 模块不豁免本函数。
                            if compiled.rule.auth_check_in_func
                                && enclosing_func_has_auth_check(
                                    content,
                                    start_pos,
                                    &extension,
                                    &compiled.rule.sanitizers,
                                )
                            {
                                continue;
                            }
                            // 入口点签名守卫（require_sig_tokens）：函数名启发式类规则
                            // 会把非入口函数误标（如 Go 内部 UpdateXxx 无 HTTP 参数）。
                            // 仅当命中是声明式（func 开头）且函数头不含任何入口点 token
                            // 时才跳过——非 Web 可达入口谈不上"缺失 HTTP 授权"。
                            if !compiled.rule.require_sig_tokens.is_empty()
                                && matched_decl_starts_with_func(content, start_pos)
                                && !sig_has_entrypoint_token(
                                    content,
                                    start_pos,
                                    &compiled.rule.require_sig_tokens,
                                )
                            {
                                continue;
                            }
                            let ranges = comment_ranges_cache
                                .get_or_insert_with(|| collect_comment_ranges(content, &extension));
                            if position_in_ranges(ranges, start_pos) {
                                continue;
                            }
                            if compiled.rule.exclude_string_literals {
                                let sranges = string_ranges_cache.get_or_insert_with(|| {
                                    collect_string_ranges(content, &extension)
                                });
                                if position_in_ranges(sranges, start_pos) {
                                    continue;
                                }
                            }
                            if compiled.rule.php_bare_call_only {
                                // 命中文本与"非裸调用名"范围有交叠即丢弃——
                                // $pdo->exec( 的命中带前缀字符 `>`，用区间
                                // 交叠而非点位判断
                                let branges = php_bare_call_ranges_cache.get_or_insert_with(|| {
                                    collect_php_non_bare_call_ranges(content, &extension)
                                });
                                if range_overlaps_ranges(branges, start_pos, m.end()) {
                                    continue;
                                }
                            }
                            let end_pos = m.end();

                            // Convert byte offset to line number
                            let line_start = content[..start_pos].matches('\n').count() + 1;
                            let line_end = content[..end_pos].matches('\n').count() + 1;

                            // 常量参数 / 安全格式串检测：sink 的参数攻击者不可控时
                            // 标记 likely_fp 并降为 info（不丢弃，交由上层/LLM 最终判定）。
                            // 凭证/密钥类规则除外——硬编码常量正是此类规则要发现的问题。
                            // 缺失检查类规则（missing/unprotected）同样除外——问题在
                            // "没有调用某校验"，与命中点参数是否字面量无关。
                            let matched_text = &content[start_pos..end_pos];
                            // 同行文本：规则可能只命中标识符后缀（如 DB_PASSWORD 命中 PASSWORD），
                            // 判断“值就是键名”必须用整行的赋值目标，见 is_config_key_value。
                            let line_begin =
                                content[..start_pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                            let line_end = content[start_pos..]
                                .find('\n')
                                .map(|p| start_pos + p)
                                .unwrap_or(content.len());
                            let matched_line = &content[line_begin..line_end];
                            // `io.Copy(` 共现检查（已知缺口：io.Copy 的参数是
                            // io.Reader/io.Writer 接口，流拷贝目标（HTTP 响应/管道/
                            // zip writer/临时文件）不是文件路径写入。仅当同一函数内
                            // 存在文件打开调用（os.Create/os.OpenFile）才保留——
                            // 那才是"用户可控路径 → 打开 → 拷贝"的危险形态。
                            if compiled.rule.go_io_copy_requires_open_file
                                && extension == "go"
                                && matched_text.to_lowercase().contains("io.copy(")
                                && !go_enclosing_func_has_file_open(content, start_pos)
                            {
                                continue;
                            }
                            // `sizeof *p`（无括号解引用形式）被分配器乘法 pattern 误读为
                            // 乘法（redis setproctitle.c 场景），必为误报，直接丢弃。
                            // 带括号的 sizeof(int) 不受影响——那才是真的乘法。
                            if is_c_family_ext(&extension) && contains_sizeof_deref(matched_text)
                            {
                                continue;
                            }
                            let likely_fp = if is_credential_related(&compiled.rule, matched_text)
                            {
                                if is_placeholder_secret(&compiled.rule, matched_text) {
                                    Some("值为占位符/示例，非真实凭证")
                                } else if is_config_key_value(matched_text, matched_line) {
                                    // 诊断：定位被本启发式判为 FP 的具体行（跨项目核对降误报范围）。
                                    if std::env::var_os("CTX_AUDIT_FP_TRACE").is_some() {
                                        tracing::info!(
                                            "[FpTrace] config-key-fp {}:{} {}",
                                            path.display(),
                                            line_start,
                                            matched_line.trim()
                                        );
                                    }
                                    Some("引号内值为配置 key 名称，非真实凭证")
                                } else {
                                    None
                                }
                            } else if is_missing_check_related(&compiled.rule) {
                                None
                            } else if compiled.rule.skip_likely_fp {
                                // skip_likely_fp：API 存在即风险类规则不降权——
                                // 模板字面量含嵌套括号时 extract_call_args 按
                                // rfind('(') 取参数会错位误判"参数全部为字面量"，
                                // 且该语义下常量参数也不构成安全保证
                                None
                            } else {
                                evaluate_likely_fp_assignment(matched_text)
                                    .or_else(|| evaluate_likely_fp_args(content, start_pos, end_pos))
                                    .or_else(|| {
                                        // 条件编译块内（平台分支）的命中降 info：
                                        // 可能是非目标平台死代码（thttpd #ifdef MPE 场景）
                                        if is_c_family_ext(&extension) {
                                            let pranges = preproc_ranges_cache
                                                .get_or_insert_with(|| {
                                                    collect_preproc_ranges(content, &extension)
                                                });
                                            if position_in_ranges(pranges, start_pos) {
                                                return Some("位于条件编译块内，可能不适用于目标平台");
                                            }
                                        }
                                        None
                                    })
                                    .or_else(|| {
                                        if is_placeholder_secret(&compiled.rule, matched_text) {
                                            Some("值为占位符/示例，非真实凭证")
                                        } else {
                                            None
                                        }
                                    })
                            };

                            findings.push(create_finding(
                                &compiled.rule,
                                path,
                                line_start,
                                // 注意：本作用域内的 `line_end` 已在上面被遮蔽为**字节偏移**
                                // （用于切片 matched_line），不能当行号用——此处重新换算。
                                content[..end_pos].matches('\n').count() + 1,
                                format!("RegexRule: {}", compiled.rule.id),
                                original_content,
                                3,
                                likely_fp,
                            ));
                            emitted = true;
                        }
                    }
                }
                RuleMatcher::TreeSitter(query) => {
                    if let Some(lang) = &compiled.language {
                        // 廉价前置过滤：查询只可能命中含特定字面量的文件时，
                        // 跳过对整个文件的 tree-sitter 解析（大仓 parse 占 ~30%）
                        if !compiled.rule.prefilter.is_empty()
                            && !compiled
                                .rule
                                .prefilter
                                .iter()
                                .any(|p| content.contains(p.as_str()))
                        {
                            continue;
                        }
                        thread_local! {
                            static PARSER_CACHE: std::cell::RefCell<HashMap<String, Parser>> =
                                std::cell::RefCell::new(HashMap::new());
                        }
                        let tree = PARSER_CACHE.with(|cache| {
                            let mut cache = cache.borrow_mut();
                            let lang_key = format!("{:?}", lang);
                            let parser = cache.entry(lang_key).or_insert_with(|| {
                                let mut p = Parser::new();
                                let _ = p.set_language(lang);
                                p
                            });
                            parser.parse(content, None)
                        });
                        if let Some(tree) = tree {
                            let mut cursor = QueryCursor::new();
                            let matches =
                                cursor.matches(query, tree.root_node(), content.as_bytes());

                            let mut emitted = false;
                            for m in matches {
                                if emitted && compiled.rule.once_per_file {
                                    break;
                                }
                                if let Some(capture) = m.captures.first() {
                                    let node = capture.node;
                                    let start_byte = node.start_byte();
                                    let guard = guard_for_rule(
                                        &compiled.rule,
                                        path,
                                        &extension,
                                        &mut guard_content_cache,
                                    );
                                    if is_rule_sanitized(content, start_byte, &compiled.rule, guard) {
                                        continue;
                                    }
                                    let start_pos = node.start_position();
                                    let end_pos = node.end_position();

                                    findings.push(create_finding(
                                        &compiled.rule,
                                        path,
                                        start_pos.row + 1,
                                        end_pos.row + 1,
                                        format!("ASTRule: {}", compiled.rule.id),
                                        content,
                                        3,
                                        None,
                                    ));
                                    emitted = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        findings
    }
}

#[async_trait]
impl Scanner for RuleScanner {
    fn name(&self) -> String {
        "RuleBasedScanner".to_string()
    }

    async fn scan_file(&self, path: &PathBuf, content: &str) -> Vec<Finding> {
        self.scan_file_sync(path, content)
    }
}

/// 编译规则正则。Rust regex crate 不支持 `(?m)`/`(?s)`/`(?i)` 等 inline flag
/// （`Regex::new("(?m)...")` 直接报错导致规则静默跳过——规则作者常踩的坑）。
/// 这里把行首 inline flag 组（(?m)(?s)(?i)(?im)... 形态）转换为等价语义：
/// `(?m)` -> RegexBuilder::multi_line(true)（^/$ 按行匹配）
/// `(?s)` -> RegexBuilder::dot_matches_new_line(true)
/// `(?i)` -> RegexBuilder::case_insensitive(true)
/// 组合（如 `(?im)`）按字符逐个解析。非 flag 前缀（命名组 `(?P<name>`、
/// `(?<name>`）不匹配"全 m/s/i 字符"条件，原样保留由 RegexBuilder 处理。
fn compile_rule_regex(pattern: &str) -> Result<regex::Regex, regex::Error> {
    // 解析行首 inline flag 组并从 pattern 中剥除
    let mut flags = String::new();
    let mut rest = pattern;
    if let Some(inner) = pattern.strip_prefix("(?") {
        if let Some(end) = inner.find(')') {
            let flag_part = &inner[..end];
            // 仅当全部是 m/s/i 字符时才视为 flag 组（排除命名组 (?P<...>、(?<...>)
            if !flag_part.is_empty()
                && flag_part.chars().all(|c| matches!(c, 'm' | 's' | 'i'))
            {
                flags.push_str(flag_part);
                rest = &inner[end + 1..];
            }
        }
    }
    let mut builder = regex::RegexBuilder::new(rest);
    for c in flags.chars() {
        match c {
            'm' => {
                builder.multi_line(true);
            }
            's' => {
                builder.dot_matches_new_line(true);
            }
            'i' => {
                builder.case_insensitive(true);
            }
            _ => {}
        }
    }
    builder.build()
}

/// 带 sanitizer_include_chain 的规则：惰性解析当前文件的 PHP include 链，
/// 返回守卫文件合并内容（无链或非 PHP 返回 None）。
fn guard_for_rule<'a>(
    rule: &Rule,
    path: &PathBuf,
    extension: &str,
    cache: &'a mut Option<Option<String>>,
) -> Option<&'a str> {
    if !rule.sanitizer_include_chain {
        return None;
    }
    cache
        .get_or_insert_with(|| collect_php_guard_content(path, extension))
        .as_deref()
}

/// PHP include/require 链解析（已知缺口：从被扫描文件出发，提取
/// include/require 语句中的路径字面量，best-effort 解析为磁盘文件并递归，
/// 收集守卫文件内容（深度≤3、文件≤16、仅 .php，环路去重）。
///
/// 解析启发式：`__DIR__`/`dirname(__FILE__)` → 当前文件目录；
/// 其余常量前缀（如 ROOT_DIR）同样回落到当前文件目录；
/// 字符串里的 `..`/`./` 手工归一。解析失败的路径直接跳过——
/// 这是去误报辅助，宁可漏豁免也不引入异常。
fn collect_php_guard_content(path: &PathBuf, extension: &str) -> Option<String> {
    if extension != "php" {
        return None;
    }
    let mut visited = std::collections::HashSet::new();
    let mut out = String::new();
    let mut budget = 16usize;
    collect_php_guard_recursive(path, 0, &mut visited, &mut budget, &mut out);
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn collect_php_guard_recursive(
    path: &PathBuf,
    depth: usize,
    visited: &mut std::collections::HashSet<PathBuf>,
    budget: &mut usize,
    out: &mut String,
) {
    if depth > 3 || *budget == 0 {
        return;
    }
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let Some(dir) = path.parent().map(|p| p.to_path_buf()) else {
        return;
    };
    for inc in extract_php_include_literals(&content) {
        if *budget == 0 {
            return;
        }
        let Some(resolved) = resolve_php_include(&dir, &inc) else {
            continue;
        };
        if resolved.extension().and_then(|e| e.to_str()) != Some("php") {
            continue;
        }
        if !visited.insert(resolved.clone()) {
            continue;
        }
        if let Ok(guard) = std::fs::read_to_string(&resolved) {
            *budget -= 1;
            out.push_str(&guard);
            out.push('\n');
            collect_php_guard_recursive(&resolved, depth + 1, visited, budget, out);
        }
    }
}

/// PHP include 语句预编译正则（进程内只编译一次；原实现每次调用重编译）。
fn php_include_stmt_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)(?:require|include)(?:_once)?\s*\(?\s*([^;\n]{1,200})")
            .expect("include stmt regex")
    })
}

/// PHP 字符串字面量预编译正则（进程内只编译一次）。
fn php_string_lit_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r#"['"]([^'"]{1,200})['"]"#).expect("string lit regex"))
}

/// 提取 include/require 语句中的字符串字面量路径。
fn extract_php_include_literals(content: &str) -> Vec<String> {
    let stmt_re = php_include_stmt_regex();
    let str_re = php_string_lit_regex();
    let mut lits = Vec::new();
    for cap in stmt_re.captures_iter(content) {
        let expr = &cap[1];
        // 表达式中不得有函数调用（动态路径不解析），变量拼接按字面量部分尝试
        for scap in str_re.captures_iter(expr) {
            lits.push(scap[1].to_string());
        }
    }
    lits
}

/// 把 include 字面量解析为磁盘路径：优先相对当前文件目录；
/// 归一化 `./`、`../` 与前导 `/`（ROOT_DIR.'/x.php' 场景）。
fn resolve_php_include(dir: &PathBuf, lit: &str) -> Option<PathBuf> {
    let cleaned = lit.trim_start_matches('/').replace('\\', "/");
    let mut candidate = dir.clone();
    for part in cleaned.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                candidate.pop();
            }
            p => candidate.push(p),
        }
    }
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

/// 检查规则命中是否被 sanitizer 豁免。
/// 默认前缀语义（命中点之前出现即豁免）；规则声明 `sanitizer_file_scope: true` 时
/// 全文件任一处出现即豁免（"缺失检查"类规则：校验在文件任意位置都算已接入防护）。
/// `sanitizer_match: all` 时要求全部 sanitizer 都出现才豁免（防护完整性检查）。
/// `guard` 为 include 链守卫内容，命中即豁免——全局校验无"位置"语义。
/// 死过滤模式的进程内编译缓存（pattern → 可选正则）。
///
/// 原实现每次调用 `Regex::new(pattern)`；这里用全局 memo（Regex 克隆共享内部
/// 结构，代价极低），非法模式也缓存为 None 避免反复失败重编译。
fn dead_pattern_matches(pattern: &str, content_lower: &str) -> bool {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Option<Regex>>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let compiled = {
        let mut guard = cache.lock().unwrap();
        guard
            .entry(pattern.to_string())
            .or_insert_with(|| Regex::new(pattern).ok())
            .clone()
    };
    match compiled {
        Some(re) => re.is_match(content_lower),
        None => false,
    }
}

fn is_rule_sanitized(content: &str, pos: usize, rule: &Rule, guard: Option<&str>) -> bool {
    // ：死过滤模式命中时 sanitizer 豁免不成立（文本存在但恒不生效）
    if !rule.dead_sanitizer_patterns.is_empty() {
        let lower = content.to_lowercase();
        for pattern in &rule.dead_sanitizer_patterns {
            if dead_pattern_matches(pattern, &lower) {
                return false;
            }
        }
    }

    let match_all = rule.sanitizer_match == SanitizerMatch::All;
    if rule.sanitizer_after_lines > 0 {
        // 后向窗口语义：仅看命中点之后 N 行（替代前缀语义），
        // 避免同文件 import/其他守卫造成的前缀误豁免
        if is_sanitized_within_lines_after(content, pos, &rule.sanitizers, match_all, rule.sanitizer_after_lines) {
            return true;
        }
        // 前向窗口语义（有界，）：仅看命中点之前 N 行，
        // 覆盖"先净化后使用"形态（sanitize 在 sink 上一两行），远处 import/守卫不吃
        if rule.sanitizer_before_lines > 0
            && is_sanitized_within_lines_before(content, pos, &rule.sanitizers, match_all, rule.sanitizer_before_lines)
        {
            return true;
        }
    } else {
        let effective_pos = if rule.sanitizer_file_scope {
            content.len()
        } else {
            pos
        };
        if is_sanitized_before(content, effective_pos, &rule.sanitizers, match_all) {
            return true;
        }
    }
    if let Some(guard) = guard {
        return is_sanitized_before(guard, guard.len(), &rule.sanitizers, match_all);
    }
    false
}

/// 检查命中点之后 N 行内（含命中行剩余部分）是否出现 sanitizer 模式。
/// 检查匹配位置之后 N 行内是否出现 sanitizer（后向窗口语义）。
/// 用于"先取路径后校验"形态：校验调用紧跟 sink 之后。
fn is_sanitized_within_lines_after(
    content: &str,
    pos: usize,
    sanitizers: &[String],
    match_all: bool,
    lines: usize,
) -> bool {
    if sanitizers.is_empty() || pos >= content.len() {
        return false;
    }
    let mut end = content.len();
    let mut seen = 0;
    for (i, b) in content[pos..].bytes().enumerate() {
        if b == b'\n' {
            seen += 1;
            if seen >= lines {
                end = pos + i;
                break;
            }
        }
    }
    let window = content[pos..end].to_lowercase();
    let contains = |s: &String| window.contains(&s.to_lowercase());
    if match_all {
        sanitizers.iter().all(contains)
    } else {
        sanitizers.iter().any(contains)
    }
}

/// 检查匹配位置之前 N 行内是否出现 sanitizer（前向窗口语义，）。
/// 用于"先净化后使用"形态（`const safe = sanitize(x); sink(dir, safe)`），
/// 窗口有界以避免同文件远处 import/无关守卫误豁免。
fn is_sanitized_within_lines_before(
    content: &str,
    pos: usize,
    sanitizers: &[String],
    match_all: bool,
    lines: usize,
) -> bool {
    if sanitizers.is_empty() || pos == 0 {
        return false;
    }
    let mut start = 0;
    let mut seen = 0;
    for (i, b) in content[..pos].bytes().enumerate().rev() {
        if b == b'\n' {
            seen += 1;
            if seen >= lines {
                start = i + 1;
                break;
            }
        }
    }
    let window = content[start..pos].to_lowercase();
    let contains = |s: &String| window.contains(&s.to_lowercase());
    if match_all {
        sanitizers.iter().all(contains)
    } else {
        sanitizers.iter().any(contains)
    }
}

/// 检查匹配位置之前是否出现 sanitizer 模式。
/// 用于规则级去误报：命中点之前存在净化代码，则跳过该发现。
/// `match_all` 为 true 时要求所有 sanitizer 都出现（任一缺失即不豁免）。
fn is_sanitized_before(content: &str, pos: usize, sanitizers: &[String], match_all: bool) -> bool {
    if sanitizers.is_empty() || pos == 0 {
        return false;
    }
    let prefix = &content[..pos.min(content.len())];
    let prefix_lower = prefix.to_lowercase();
    let contains = |s: &String| prefix_lower.contains(&s.to_lowercase());
    if match_all {
        sanitizers.iter().all(contains)
    } else {
        sanitizers.iter().any(contains)
    }
}

/// printf 族函数：格式串为字面量且不含 %s/%[ 时，输出长度有界，
/// 攻击者无法控制写入内容，可判 likely_fp。
const PRINTF_FAMILY: &[&str] = &[
    "sprintf", "vsprintf", "snprintf", "vsnprintf", "fprintf", "printf", "swprintf", "fwprintf",
];

/// 从匹配位置提取调用的参数文本（字符串感知的括号配平）。
/// match_start/match_end 为规则命中区间（通常以 `(` 结尾）。
/// 返回 (函数名, 参数文本)。提取失败返回 None。
fn extract_call_args(content: &str, match_start: usize, match_end: usize) -> Option<(String, String)> {
    let matched = content.get(match_start..match_end)?;
    let paren_rel = matched.rfind('(')?;
    let func_name = matched[..paren_rel]
        .trim_end()
        .rsplit(|c: char| !c.is_alphanumeric() && c != '_' && c != ':' && c != '.')
        .next()?
        .to_string();
    if func_name.is_empty() {
        return None;
    }

    let bytes = content.as_bytes();
    let mut i = match_start + paren_rel;
    let mut depth = 0usize;
    let mut args = String::new();
    let mut in_str: Option<u8> = None;
    let mut prev = 0u8;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            args.push(c as char);
            if c == q && prev != b'\\' {
                in_str = None;
            }
        } else if c == b'"' || c == b'\'' || c == b'`' {
            in_str = Some(c);
            args.push(c as char);
        } else if c == b'(' {
            depth += 1;
            if depth > 1 {
                args.push(c as char);
            }
        } else if c == b')' {
            depth -= 1;
            if depth == 0 {
                return Some((func_name, args));
            }
            args.push(c as char);
        } else if depth >= 1 {
            args.push(c as char);
        }
        prev = c;
        i += 1;
    }
    None
}

/// 判断参数文本是否全为字面量/常量（字符串、字符、数字、布尔、None/null）。
/// 字符串字面量内的内容不参与标识符判定。
fn args_all_literals(args: &str) -> bool {
    let mut cleaned = String::with_capacity(args.len());
    let bytes = args.as_bytes();
    let mut i = 0;
    let mut in_str: Option<u8> = None;
    let mut prev = 0u8;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = in_str {
            // 模板字面量含 ${} 插值则不是纯字面量（响应头拼接场景：
            // `filename="${name}"` 变量攻击者可控，降 info 会埋没真问题）
            if q == b'`' && c == b'{' && prev == b'$' && (i < 2 || bytes[i - 2] != b'\\') {
                return false;
            }
            if c == q && prev != b'\\' {
                in_str = None;
            }
        } else if c == b'"' || c == b'\'' || c == b'`' {
            in_str = Some(c);
        } else {
            cleaned.push(c as char);
        }
        prev = c;
        i += 1;
    }
    // 清理后不允许出现任何标识符（函数调用、变量、关键字 true/false/null/None 除外）
    !cleaned
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
        .filter(|tok| !tok.is_empty())
        .any(|tok| {
            let t = tok.trim_matches('.');
            !t.is_empty()
                && t.chars().next().map(|c| c.is_alphabetic() || c == '_').unwrap_or(false)
                && !matches!(t, "true" | "false" | "null" | "None" | "TRUE" | "FALSE" | "NULL")
        })
}

/// 提取参数文本中的字符串字面量列表
fn extract_string_literals(args: &str) -> Vec<String> {
    let mut lits = Vec::new();
    let bytes = args.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'"' || c == b'\'' {
            let q = c;
            let mut j = i + 1;
            let mut lit = String::new();
            while j < bytes.len() && (bytes[j] != q || bytes[j - 1] == b'\\') {
                lit.push(bytes[j] as char);
                j += 1;
            }
            if j < bytes.len() {
                lits.push(lit);
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    lits
}

/// 拷贝族函数：源参数为字符串字面量时，拷贝长度有界（如 strcpy(dst, "literal")）
const COPY_FAMILY: &[&str] = &["strcpy", "strcat", "wcscpy", "wcscat", "lstrcpy", "lstrcat"];

/// 取顶层逗号分隔的最后一个参数（不深入嵌套括号）
fn last_top_level_arg(args: &str) -> &str {
    let mut depth = 0i32;
    let mut last_split = 0usize;
    let bytes = args.as_bytes();
    let mut in_str: Option<u8> = None;
    let mut prev = 0u8;
    for (i, &c) in bytes.iter().enumerate() {
        if let Some(q) = in_str {
            if c == q && prev != b'\\' {
                in_str = None;
            }
        } else if c == b'"' || c == b'\'' {
            in_str = Some(c);
        } else if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth -= 1;
        } else if c == b',' && depth == 0 {
            last_split = i + 1;
        }
        prev = c;
    }
    args[last_split..].trim()
}

/// 判断文本是否为单个字符串字面量（允许空白包裹）
fn is_string_literal(s: &str) -> bool {
    let s = s.trim();
    s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
}

/// 向下钳制到最近的 char 边界（字节索引可能落在多字节字符内部）
fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    let mut i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// 向上钳制到最近的 char 边界
fn ceil_char_boundary(s: &str, i: usize) -> usize {
    let mut i = i.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// 评估赋值语句右值是否为字符串字面量（innerHTML/outerHTML 常量右值误报抑制）。
fn evaluate_likely_fp_assignment(matched: &str) -> Option<&'static str> {
    let lower = matched.to_lowercase();
    if !(lower.contains(".innerhtml") || lower.contains(".outerhtml") || lower.contains("document.write(")) {
        return None;
    }
    let eq = matched.find('=')?;
    let rhs = matched[eq + 1..].trim();
    if is_string_literal_rhs(rhs) {
        Some("innerHTML/outerHTML/document.write 右值为字符串字面量，非用户输入")
    } else {
        None
    }
}

/// 判断 RHS 是否为完整字符串字面量（单引号/双引号/反引号，且无拼接/插值）。
fn is_string_literal_rhs(rhs: &str) -> bool {
    let rhs = rhs.trim();
    if rhs.len() < 2 {
        return false;
    }
    let (open, close) = match rhs.as_bytes()[0] {
        b'"' => (b'"', b'"'),
        b'\'' => (b'\'', b'\''),
        b'`' => (b'`', b'`'),
        _ => return false,
    };
    if rhs.as_bytes()[rhs.len() - 1] != close {
        return false;
    }
    let inner = &rhs[1..rhs.len() - 1];
    !inner.contains('$') && !inner.contains('+') && !inner.contains('`')
}

/// 分配器族：长度为“变量 × 数字常量”时，溢出需长度超过 SIZE_MAX/常量，
/// 真实边界（如路径长度、报文长度）不可达 —— 实测 C 项目该形态为纯 FP。
const ALLOC_FAMILY: &[&str] = &[
    "malloc", "realloc", "calloc", "alloca", "xmalloc", "zmalloc", "ngx_alloc",
    "ngx_palloc", "ngx_pnalloc",
];

/// 参数是否为 `变量 * 数字常量`（允许常数在左；取最后一个逗号后的实参，
/// 以覆盖 `realloc(p, len * 2)` 形态）。两个变量相乘（`n * m`）返回 false。
fn scaled_by_numeric_constant(args: &str) -> bool {
    let arg = args.rsplit(',').next().unwrap_or(args).trim();
    let arg = arg.trim_end_matches(';').trim();
    let is_num = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    let is_var = |s: &str| {
        !s.is_empty()
            && s.chars().next().map(|c| c.is_alphabetic() || c == '_').unwrap_or(false)
            && s.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.' || c == '-')
    };
    let mut parts = arg.split('*');
    let Some(lhs) = parts.next().map(str::trim) else {
        return false;
    };
    let Some(rhs) = parts.next().map(str::trim) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    (is_var(lhs) && is_num(rhs)) || (is_num(lhs) && is_var(rhs))
}

/// printf 族格式串的**编译期输出长度上界**；算不出上界时返回 `None`（= 不得据此判 likely_fp）。
///
/// 为什么必须这么严：宽度说明符与整数精度都是**最小值不是上限**。
/// 实测（真实 CVE 用例）：`sprintf(buf, "%08lX%04X%02hX", time(NULL), getpid(), cnt)`
/// 在 `pid = 0x61B24` 时产出 15 字符 + NUL = **16 字节**，写穿 `char buf[15]` 一字节
/// （上游按缓冲区溢出修复）——而旧判据只看"字面量且无 %s"，把这条 `critical` 降成了 `info`。
///
/// 唯一能判有界的形态：
///   · 纯字面量、`%%`
///   · `%c`（恰好 1 字节）
///   · **`%s` 带显式精度** `%.Ns`（字符串精度才是截断上限）
/// 其余（`%d`/`%i`/`%u`/`%o`/`%x`/`%X`/`%f`/`%e`/`%g`/`%p`/`%n`，以及无精度的 `%s`）
/// 一律算不出上界：整数精度只补零、浮点整数部分无界。
fn printf_output_bound(fmt: &str) -> Option<usize> {
    let b = fmt.as_bytes();
    let mut i = 0usize;
    let mut total = 0usize;
    while i < b.len() {
        if b[i] != b'%' {
            total += 1;
            i += 1;
            continue;
        }
        i += 1;
        if i >= b.len() {
            return None; // 末尾孤立 `%`
        }
        if b[i] == b'%' {
            total += 1;
            i += 1;
            continue;
        }
        // 标志（`-+ #0'`）
        while i < b.len() && matches!(b[i], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
            i += 1;
        }
        // 精度：`.<数字>`（`%.*s` 这类运行期精度算不出上界）
        let mut precision: Option<usize> = None;
        if i < b.len() && b[i] == b'.' {
            i += 1;
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if start == i {
                return None;
            }
            precision = fmt[start..i].parse::<usize>().ok();
        } else {
            // 宽度（最小值）——吃掉但不作为上界
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
        }
        // 长度修饰符
        while i < b.len() && matches!(b[i], b'h' | b'l' | b'L' | b'j' | b'z' | b't' | b'q') {
            i += 1;
        }
        if i >= b.len() {
            return None;
        }
        let conv = b[i] as char;
        i += 1;
        match conv {
            'c' => total += 1,
            's' => match precision {
                Some(p) => total += p, // 字符串精度 = 截断上限
                None => return None,
            },
            _ => return None, // 其余转换都没有编译期上界
        }
    }
    Some(total)
}

/// 评估 sink 调用的参数是否攻击者不可控（likely_fp）。
/// 返回 Some(原因) 表示可降级为 info：
/// - 参数全部为字面量（如 os.popen("netstat ...")）
/// - printf 族格式串为字面量且不含 %s/%[（输出长度有界）
/// - strcpy/strcat 族源参数为字符串字面量（拷贝长度有界）
fn evaluate_likely_fp_args(content: &str, match_start: usize, match_end: usize) -> Option<&'static str> {
    let (func_name, args) = extract_call_args(content, match_start, match_end)?;
    if args.trim().is_empty() {
        return None;
    }

    // shell=true 是高风险信号 — 不降权，保持高置信度
    // 注意：±200 字节的窗口可能落在多字节字符内部，必须钳制到 char 边界，
    // 否则按字节切片会 panic（emlog 实测：中文注释触发 end byte index 非边界）
    let context_start = floor_char_boundary(content, match_start.saturating_sub(200));
    let context_end = ceil_char_boundary(content, (match_end + 200).min(content.len()));
    let context = &content[context_start..context_end].to_lowercase();
    if context.contains("shell=true") || context.contains("shell = true") {
        return None;
    }

    if args_all_literals(&args) {
        return Some("参数全部为字面量，攻击者不可控");
    }
    let short_name = func_name.rsplit(|c| c == ':' || c == '.').next().unwrap_or(&func_name);
    // 长度×数字常量的分配：溢出需要长度量级超过 SIZE_MAX/常量，普通长度不可达。
    // 保留 `n * m`（变量×变量）为高风险形态，只有攻击者能放大长度时才可能命中。
    if ALLOC_FAMILY.contains(&short_name) && scaled_by_numeric_constant(&args) {
        return Some("分配长度为变量×数字常量，溢出需长度超过 SIZE_MAX/常量，普通边界不可达");
    }
    if PRINTF_FAMILY.contains(&short_name) {
        let lits = extract_string_literals(&args);
        // printf 族：第一个字符串字面量即格式串（可能跳过 dst/stream 参数，取首个字面量近似）
        if let Some(fmt) = lits.first() {
            if !fmt.is_empty() && printf_output_bound(fmt).is_some() {
                return Some("printf 族格式串为字面量且每个转换都有编译期上界，输出有界");
            }
        }
    }
    if COPY_FAMILY.contains(&short_name) && is_string_literal(last_top_level_arg(&args)) {
        return Some("拷贝源为字符串字面量，长度有界");
    }
    None
}

/// 明显的占位符/示例口令值（模板配置），非真实凭证
const PLACEHOLDER_SECRETS: &[&str] = &[
    "user_password",
    "your_password",
    "your-password",
    "yourpassword",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "replace_me",
    "insert_password",
    "password_here",
    "your_secret",
    "your-secret",
    "example_password",
    "******",
];

/// 缺失检查类规则（id 含 missing/unprotected）：问题是"没有调用某校验"，
/// 命中点参数是否字面量与可利用性无关，不做参数字面量降权
fn is_missing_check_related(rule: &Rule) -> bool {
    rule.id.contains("missing") || rule.id.contains("unprotected")
}

/// 判断是否为凭证/密钥类规则（此类规则的"常量"正是问题本身，不做参数字面量降权）
fn is_credential_related(rule: &Rule, matched_text: &str) -> bool {    rule.cwe
        .as_deref()
        .map(|c| c == "CWE-259" || c == "CWE-798")
        .unwrap_or(false)
        || rule.id.contains("password")
        || rule.id.contains("secret")
        || rule.id.contains("credential")
        || rule.id.contains("crypto-key")
        || matched_text.to_lowercase().contains("password")
}

/// 凭证类规则命中明显的占位符值时判 likely_fp
fn is_placeholder_secret(rule: &Rule, matched_text: &str) -> bool {
    if !is_credential_related(rule, matched_text) {
        return false;
    }
    let lower = matched_text.to_lowercase();
    PLACEHOLDER_SECRETS.iter().any(|p| lower.contains(p))
}

/// 判断引号内的值是否为配置 key 名称（仅含标识符字符），而非真实凭证
/// 例如 Go const: const SSOClientSecret = "sso_client_secret" 中的值是 key 名称
fn is_config_key_value(matched_text: &str, line: &str) -> bool {
    // 提取引号内的值：锚定第一个 '='。此前用 rfind(quote) 定位，当命中文本
    // 包含收尾引号时（如 sensitive-info-leak 的 [^'"]{10,} 形态）会取到收尾
    // 引号，导致 PHP 枚举 case `case DB_PASSWORD = 'DB_PASSWORD';` 被当成
    // 高 severity 硬编码凭证。
    let Some(eq_pos) = matched_text.find('=') else {
        return false;
    };
    let rhs = matched_text[eq_pos + 1..].trim_start();
    let quote = match rhs.chars().next() {
        Some(q @ ('"' | '\'')) => q,
        _ => return false,
    };
    let rest = &rhs[1..];
    let value = match rest.find(quote) {
        // 命中文本含收尾引号：取引号之间的值
        Some(end) => &rest[..end],
        // 模式在收尾引号前截断（Go const 场景）：取到空白/分隔符为止
        None => rest
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == ')')
            .next()
            .unwrap_or(""),
    };
    if value.len() < 4 {
        return false;
    }

    // 配置 key 名称特征：只含标识符字符（字母、数字、下划线、点、连字符）
    let is_identifier = value
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '.' || c == '-');
    if !is_identifier {
        return false;
    }

    // 赋值目标取“整行”而非命中文本：规则可能只命中标识符后缀
    // （`DB_PASSWORD` 命中 `PASSWORD`），只看命中文本会把键名误当成 `PASSWORD`。
    let lhs_src = match line.rfind('=') {
        Some(p) => &line[..p],
        None => &matched_text[..eq_pos],
    };
    let lhs_name = lhs_src
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'))
        .find(|s| !s.is_empty())
        .unwrap_or("");

    // 收窄到“值就是键名本身”（大小写/分隔符不敏感）：
    // `DB_PASSWORD = 'DB_PASSWORD'`、`SSOClientSecret = "sso_client_secret"`
    // 是配置键名而非凭证；而 `API_TOKEN = 'supersecrettoken'` 这类真实硬编码
    // 凭证的值与键名不同，不应降权。
    let normalize = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect()
    };
    if lhs_name.is_empty() || normalize(lhs_name) != normalize(value) {
        return false;
    }

    // 排除明显是真实密钥的情况：包含 Base64 特征或高熵片段
    let has_base64_pattern = value.len() >= 12
        && (value.contains("+/") || value.contains("==") || value.contains("AAAA"));
    if has_base64_pattern {
        return false;
    }

    // 排除明显的 hash 值（连续长十六进制串）
    let has_hash_pattern = value.len() >= 16
        && value.chars().all(|c| c.is_ascii_hexdigit())
        && !value.contains('_');
    if has_hash_pattern {
        return false;
    }

    true
}

fn create_finding(
    rule: &Rule,
    path: &PathBuf,
    line_start: usize,
    line_end: usize,
    detector: String,
    content: &str,
    context_lines: usize,
    likely_fp: Option<&'static str>,
) -> Finding {
    let code_snippet = Some(crate::scanner::extract_code_context(
        content,
        line_start,
        line_end,
        context_lines,
    ));
    let file_path = path.to_string_lossy().to_string();
    let vuln_type = rule.cwe.clone().unwrap_or_else(|| "Unknown".to_string());

    // 文件角色分类（含 minified 内容识别）
    let file_role = Some(crate::scanner::classify_file_role_with_content(&file_path, content).to_string());

    // 安全屏障检测
    let barriers = {
        let b = crate::scanner::detect_barriers(content, line_start, line_end, &vuln_type);
        if b.is_empty() {
            None
        } else {
            Some(b)
        }
    };

    // 根据角色和屏障调整严重程度。
    // 路径中含 `plugins` 目录的**编译型源码**：可见性已由扫描器恢复（不再静默剔除），
    // 但这里仍按 `vendor` 降权并留痕 —— 恢复可见不等于提高它的权重。
    let vendored_hint = crate::scanner::vendored_dir_component(&file_path);
    let mut severity_role = file_role.as_deref().unwrap_or("production");
    if vendored_hint.is_some() && severity_role == "production" {
        severity_role = "vendor";
    }
    let raw_severity = format!("{:?}", rule.severity).to_lowercase();
    let adjusted = crate::scanner::adjust_severity(
        &raw_severity,
        severity_role,
        barriers.as_deref().unwrap_or(&[]),
    );
    // 降级必须**留痕**：调用方按 `min_severity` 过滤时，只看得到"降过级之后"的结果，
    // 无从知道曾有一条更高级别的候选被降下来（这与 `total_hits`/`truncated_at_limit` 那套
    // "任何截断/降级都如实上报"的契约不对称）。
    let mut downgraded_by: Vec<String> = Vec::new();
    if adjusted != raw_severity {
        downgraded_by.push(format!(
            "adjust_severity:{}→{} (file_role={}{} barriers={})",
            raw_severity,
            adjusted,
            file_role.as_deref().unwrap_or("production"),
            vendored_hint
                .map(|dir| format!(", vendored_dir_hint({})", dir))
                .unwrap_or_default(),
            barriers.as_deref().map(|b| b.len()).unwrap_or(0)
        ));
    }
    // likely_fp：参数攻击者不可控（全字面量 / 安全格式串），降为 info
    let severity = if let Some(reason) = likely_fp {
        downgraded_by.push(format!("likely_fp:{}", reason));
        "info".to_string()
    } else {
        adjusted
    };
    let severity_original = if downgraded_by.is_empty() {
        None
    } else {
        Some(raw_severity.clone())
    };

    // 证据补全（R-缺陷 A）：规则类 finding 此前 source/sink_snippet、enclosing_function、
    // evidence_refs 全为空（规则型命中的证据完整率极低）。这里补齐：
    // - snippets：命中行本身（regex/tree-sitter 规则没有 source→sink 路径，命中行即证据）；
    // - enclosing_function：向上找最近函数签名，便于 LLM 直接查调用图；
    // - evidence_refs.matched_pattern：命中的规则与模式（可追溯）。
    let matched_line = Some(crate::scanner::extract_code_context(
        content,
        line_start,
        line_end,
        0,
    ));
    let language_for_fn = if rule.language.eq_ignore_ascii_case("all") {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| {
                match e.to_lowercase().as_str() {
                    "rs" => "rust",
                    "py" => "python",
                    "js" | "jsx" | "mjs" | "cjs" => "javascript",
                    "ts" | "tsx" => "typescript",
                    "java" => "java",
                    "go" => "go",
                    "php" => "php",
                    "c" | "h" => "c",
                    "cpp" | "cc" | "hpp" => "cpp",
                    _ => "",
                }
                .to_string()
            })
            .unwrap_or_default()
    } else {
        rule.language.to_lowercase()
    };
    let enclosing_function =
        crate::scanner::find_enclosing_function_name(content, line_start, &language_for_fn);
    let pattern_desc = rule
        .pattern
        .clone()
        .or_else(|| {
            rule.patterns
                .as_ref()
                .and_then(|ps| ps.first().map(|p| p.pattern.clone()))
        })
        .unwrap_or_default();
    let evidence_refs = Some(crate::scanner::EvidenceRefs {
        matched_pattern: Some(format!("{}::{}", rule.id, pattern_desc)),
        ..Default::default()
    });

    // 生成标记原因
    let reasoning_hint = Some(match likely_fp {
        Some(reason) => format!(
            "Matched {} pattern in {} context; likely_fp: {}",
            rule.id,
            file_role.as_deref().unwrap_or("unknown"),
            reason
        ),
        None => format!(
            "Matched {} pattern in {} context",
            rule.id,
            file_role.as_deref().unwrap_or("unknown")
        ),
    });

    Finding {
        finding_id: crate::scanner::stable_finding_id(
            &file_path,
            line_start,
            0,
            &vuln_type,
            code_snippet.as_deref().unwrap_or(""),
        ),
        file_path,
        line_start,
        line_end,
        detector,
        vuln_type,
        severity,
        description: rule.description.clone(),
        analysis_trail: None,
        llm_output: None,
        confidence: None,
        corroboration_count: None,
        code_snippet,
        source_snippet: matched_line.clone(),
        sink_snippet: matched_line,
        enclosing_function,
        file_role,
        barriers,
        reasoning_hint,
        evidence_refs,
        severity_original,
        severity_downgraded_by: downgraded_by,
        ..Default::default()
    }
}

fn get_language_for_rule(language: &str) -> Option<Language> {
    match language.to_lowercase().as_str() {
        "python" => Some(tree_sitter_python::LANGUAGE.into()),
        "javascript" => Some(tree_sitter_javascript::LANGUAGE.into()),
        "typescript" => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        "rust" => Some(tree_sitter_rust::LANGUAGE.into()),
        "go" => Some(tree_sitter_go::LANGUAGE.into()),
        "java" => Some(tree_sitter_java::LANGUAGE.into()),
        "c" => Some(tree_sitter_c::LANGUAGE.into()),
        "cpp" => Some(tree_sitter_cpp::LANGUAGE.into()),
        "json" => Some(tree_sitter_json::LANGUAGE.into()),
        "html" => Some(tree_sitter_html::LANGUAGE.into()),
        _ => None,
    }
}

/// 按文件扩展名选择 tree-sitter 语言（用于注释范围检测）
fn get_language_for_extension(extension: &str) -> Option<Language> {
    match extension {
        "py" => Some(tree_sitter_python::LANGUAGE.into()),
        "php" | "phtml" => Some(tree_sitter_php::LANGUAGE_PHP.into()),
        "js" | "jsx" | "mjs" | "cjs" => Some(tree_sitter_javascript::LANGUAGE.into()),
        "ts" => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        "tsx" => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        "java" => Some(tree_sitter_java::LANGUAGE.into()),
        "rs" => Some(tree_sitter_rust::LANGUAGE.into()),
        "go" => Some(tree_sitter_go::LANGUAGE.into()),
        "c" | "h" => Some(tree_sitter_c::LANGUAGE.into()),
        "cpp" | "hpp" | "cc" | "cxx" => Some(tree_sitter_cpp::LANGUAGE.into()),
        "html" | "htm" => Some(tree_sitter_html::LANGUAGE.into()),
        "css" => Some(tree_sitter_css::LANGUAGE.into()),
        _ => None,
    }
}

/// 收集内容中所有注释节点的字节范围（按扩展名选语言）。
/// 不支持的语言返回空表（即不做注释过滤，行为与旧版一致）。
/// 最低成本近似：C/C++ 对象宏展开（行保持）。
///
/// 仅处理单行、无续行符、无参数的对象宏（`#define NAME body`），
/// 正文去重替换 `NAME` 标识符为 body，不新增/删除换行，因此行号不变。
/// 函数宏、带 `\` 续行、正文超长（>200）的宏跳过——这些属于研究级部分。
fn maybe_expand_c_object_macros(content: &str, extension: &str) -> String {
    if !is_c_family_ext(extension) {
        return content.to_string();
    }

    let lines: Vec<&str> = content.lines().collect();
    let mut macros: Vec<(String, String)> = Vec::new();

    for line in &lines {
        let trimmed = line.trim_start();
        if !trimmed.starts_with("#define") {
            continue;
        }
        let rest = trimmed["#define".len()..].trim();
        let mut body_start = None;
        for (i, ch) in rest.char_indices() {
            if ch == ' ' || ch == '\t' {
                body_start = Some(i);
                break;
            }
            if ch == '(' {
                body_start = None;
                break;
            }
        }
        let Some(idx) = body_start else { continue };
        let name = rest[..idx].trim();
        let body = rest[idx..].trim();
        if !is_c_macro_ident(name)
            || body.is_empty()
            || body.len() > 200
            || body.contains('\\')
        {
            continue;
        }
        macros.push((name.to_string(), body.to_string()));
    }

    if macros.is_empty() {
        return content.to_string();
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    for line in &lines {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#define") {
            out.push((*line).to_string());
            continue;
        }
        let mut expanded = (*line).to_string();
        for (name, body) in &macros {
            expanded = replace_c_macro_ident(&expanded, name, body);
        }
        out.push(expanded);
    }
    out.join("\n")
}

fn is_c_macro_ident(s: &str) -> bool {
    if s.is_empty() || !s.is_ascii() {
        return false;
    }
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// 替换字符串中的 C 标识符（避免词内子串）。不做注释/字符串感知——命中语法
/// 范围过滤仍由 collect_comment_ranges / collect_string_ranges 在展开后内容上兜底。
fn replace_c_macro_ident(line: &str, ident: &str, body: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    loop {
        let Some(idx) = rest.find(ident) else {
            out.push_str(rest);
            break;
        };
        let end = idx + ident.len();
        let before_ok = idx == 0 || !is_c_ident_byte(rest.as_bytes()[idx - 1]);
        let after_ok = end >= rest.len() || !is_c_ident_byte(rest.as_bytes()[end]);
        if before_ok && after_ok {
            out.push_str(&rest[..idx]);
            out.push_str(body);
            rest = &rest[end..];
        } else {
            out.push_str(&rest[..idx + 1]);
            rest = &rest[idx + 1..];
        }
    }
    out
}

fn is_c_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn collect_comment_ranges(content: &str, extension: &str) -> Vec<(usize, usize)> {
    collect_node_ranges(content, extension, |kind| kind.contains("comment"))
}

/// 收集内容中所有字符串字面量节点的字节范围（按扩展名选语言）。
/// 用于 sink 调用类规则排除字符串内的误报（如错误消息里的 "system()"）。
fn collect_string_ranges(content: &str, extension: &str) -> Vec<(usize, usize)> {
    collect_node_ranges(content, extension, |kind| {
        kind.contains("string") && !kind.contains("escape")
    })
}

/// C 家族扩展名判定（C/C++ 源与头文件）
fn is_c_family_ext(extension: &str) -> bool {
    matches!(extension, "c" | "h" | "cpp" | "cc" | "cxx" | "hpp")
}

/// 判断文本是否包含无括号 sizeof 解引用形式 `sizeof *p`。
/// 分配器乘法 pattern（`\w+\s*\*\s*\w+`）会把它误读为乘法。
fn contains_sizeof_deref(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut idx = 0;
    while let Some(pos) = text[idx..].find("sizeof") {
        let abs = idx + pos + "sizeof".len();
        // sizeof 后跳过空白，若紧跟 `*` 即为无括号解引用形式
        let mut i = abs;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'*' {
            return true;
        }
        idx = abs;
    }
    false
}

/// 收集条件编译块（#if/#ifdef/#ifndef/#elif/#else）的字节范围。
/// 排除接近覆盖全文件的范围——那是头文件 include guard，不是平台分支。
fn collect_preproc_ranges(content: &str, extension: &str) -> Vec<(usize, usize)> {
    let total = content.len();
    let mut ranges = collect_node_ranges(content, extension, |kind| {
        kind.starts_with("preproc_if") || kind == "preproc_elif" || kind == "preproc_else"
    });
    ranges.retain(|&(start, end)| (end - start) * 10 < total * 9);
    ranges
}

/// 用 tree-sitter 解析内容并收集谓词命中的节点字节范围。
/// 不支持的语言返回空表（即不做过滤，行为与旧版一致）。
fn collect_node_ranges(
    content: &str,
    extension: &str,
    pred: impl Fn(&str) -> bool,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let lang = match get_language_for_extension(extension) {
        Some(l) => l,
        None => return ranges,
    };

    thread_local! {
        static COMMENT_PARSER_CACHE: RefCell<HashMap<String, Parser>> =
            RefCell::new(HashMap::new());
    }
    let tree = COMMENT_PARSER_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let lang_key = format!("{:?}", lang);
        let parser = cache.entry(lang_key).or_insert_with(|| {
            let mut p = Parser::new();
            let _ = p.set_language(&lang);
            p
        });
        parser.parse(content, None)
    });
    let tree = match tree {
        Some(t) => t,
        None => return ranges,
    };

    // 迭代遍历（避免深递归），收集谓词命中节点的字节范围
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if pred(node.kind()) {
            ranges.push((node.start_byte(), node.end_byte()));
            continue; // 该类节点不会再嵌套代码
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    ranges.sort_unstable();
    ranges
}

/// 判断字节区间 [start, end) 是否与任一已排序范围有交叠
fn range_overlaps_ranges(ranges: &[(usize, usize)], start: usize, end: usize) -> bool {
    if start >= end {
        return false;
    }
    // 二分找到第一个 end > start 的范围，若其 start < end 则交叠
    let idx = ranges.partition_point(|&(_, e)| e <= start);
    match ranges.get(idx) {
        Some(&(s, _)) => s < end,
        None => false,
    }
}

/// 文件打开调用正则（io.Copy 共现检查用，已知缺口：
/// `os.Create(`/`os.OpenFile(`（排除 `os.CreateTemp(`——临时文件良性）以及
/// `*Os*Create/OpenFile` 命名包装（如 `SafeOsOpenFile(`——打开语义同 os.OpenFile，
/// 清洗与否属判定层职责）。编译失败时返回 None（不豁免，保守保留）。
fn go_file_open_call_regex() -> Option<&'static Regex> {
    use std::sync::OnceLock;
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:\bos\.(?:Create|OpenFile)\s*\(|[A-Z][A-Za-z]*Os(?:Create|OpenFile)\s*\()"#)
            .ok()
    })
    .as_ref()
}

/// Go：`io.Copy(` 命中点的共现检查（已知缺口——查找命中点所在的最深
/// 函数/方法/函数字面量节点，判断其函数体是否包含文件打开调用
/// （os.Create / os.OpenFile 及包装）。无函数包裹（顶层裸调用）保守返回 false
/// （不豁免）；无法解析时不豁免。已知限制：注释/字符串内的打开调用也会计数。
fn go_enclosing_func_has_file_open(content: &str, pos: usize) -> bool {
    thread_local! {
        static GO_PARSER_CACHE: RefCell<HashMap<String, Parser>> = RefCell::new(HashMap::new());
    }
    let tree = GO_PARSER_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let parser = cache.entry("go".to_string()).or_insert_with(|| {
            let mut p = Parser::new();
            let _ = p.set_language(&tree_sitter_go::LANGUAGE.into());
            p
        });
        parser.parse(content, None)
    });
    let tree = match tree {
        Some(t) => t,
        None => return false,
    };
    // 递归查找包含 pos 的最深函数类节点（function_declaration /
    // method_declaration / func_literal）
    fn find_func<'a>(node: tree_sitter::Node<'a>, pos: usize) -> Option<tree_sitter::Node<'a>> {
        if node.start_byte() > pos || node.end_byte() <= pos {
            return None;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if let Some(found) = find_func(child, pos) {
                return Some(found);
            }
        }
        if matches!(
            node.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            Some(node)
        } else {
            None
        }
    }
    let Some(func) = find_func(tree.root_node(), pos) else {
        return false;
    };
    let body = &content[func.start_byte()..func.end_byte()];
    go_file_open_call_regex()
        .map(|re| re.is_match(body))
        .unwrap_or(false)
}

/// 授权检查语义（missing-authorization 家族，已知缺口：
/// 命中点所在函数/方法体内是否出现任一授权关键字。
/// 资源操作（按 id/name 的 get/delete/update/remove 等）的函数体内
/// 没有身份/属主校验（currentUser/owner/isAdmin/hasRole 等）即为
/// "缺失授权"候选（CWE-862）。函数作用域语义：同文件远处 import 的
/// auth 模块不豁免本函数（区别于 sanitizer_file_scope 的文件级语义）。
/// 授权关键字由调用方提供（规则 sanitizers 列表）。
/// 支持语言：go/java/python/javascript/typescript/php/rust/c/cpp。
/// 解析失败或无法确定函数范围时返回 false（保守：不豁免，交由判定层）。
fn enclosing_func_has_auth_check(
    content: &str,
    pos: usize,
    extension: &str,
    auth_keywords: &[String],
) -> bool {
    if auth_keywords.is_empty() || pos >= content.len() {
        return false;
    }
    let lang = match get_language_for_extension(extension) {
        Some(l) => l,
        None => return false,
    };
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return false;
    }
    let tree = match parser.parse(content, None) {
        Some(t) => t,
        None => return false,
    };
    // 递归查找包含 pos 的最深函数类节点——函数/方法定义体是授权检查的
    // 作用域边界。按语言映射函数节点类型：
    // go: function_declaration / method_declaration / func_literal
    // java: method_declaration / constructor_declaration
    // python:function_definition
    // js/ts: function_declaration / method_definition / arrow_function /
    // function_expression / generator_function_declaration
    // php: function_definition / method_declaration
    // rust: function_item / closure_expression
    // c/cpp: function_definition
    fn find_func<'a>(node: tree_sitter::Node<'a>, pos: usize) -> Option<tree_sitter::Node<'a>> {
        if node.start_byte() > pos || node.end_byte() <= pos {
            return None;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if let Some(found) = find_func(child, pos) {
                return Some(found);
            }
        }
        match node.kind() {
            "function_declaration"
            | "method_declaration"
            | "func_literal"
            | "constructor_declaration"
            | "function_definition"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "generator_function_declaration"
            | "function_item"
            | "closure_expression" => Some(node),
            _ => None,
        }
    }
    let Some(func) = find_func(tree.root_node(), pos) else {
        return false;
    };
    let body = &content[func.start_byte()..func.end_byte()];
    let body_lower = body.to_lowercase();
    auth_keywords
        .iter()
        .any(|kw| body_lower.contains(&kw.to_lowercase()))
}

/// 判断命中是否位于"func 开头"的 Go 函数声明处（require_sig_tokens 守卫
/// 只作用于声明式命中，避免误伤函数体内的非声明命中）。
fn matched_decl_starts_with_func(content: &str, start_pos: usize) -> bool {
    content[start_pos..]
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("func ")
}

/// 入口点签名守卫：取命中位置到函数头首个 `{` 之间的函数头文本，检查是否
/// 包含任一入口点 token（Web 框架请求/响应参数类型名，如 `http.`/`gin.`）。
fn sig_has_entrypoint_token(content: &str, start_pos: usize, tokens: &[String]) -> bool {
    if tokens.is_empty() || start_pos >= content.len() {
        return true;
    }
    let rest = &content[start_pos..];
    let Some(rel_end) = rest.find('{') else {
        return false;
    };
    let header = &content[start_pos..start_pos + rel_end];
    let header_lower = header.to_lowercase();
    tokens
        .iter()
        .any(|t| header_lower.contains(&t.to_lowercase()))
}

/// 收集 PHP 文件中"非裸调用"形态的被调用名/定义名字节范围：
/// 方法调用（member_call_expression）、静态调用（scoped_call_expression）、
/// 构造调用（object_creation_expression）、函数/方法定义（function_definition /
/// method_declaration）。命中点落在这些名字范围内即不是内建函数裸调用
/// （`$pdo->exec(`、`Foo::exec(`、`new System()`、`function exec(`）。
/// 非 PHP 文件返回空表（即不做过滤）。
fn collect_php_non_bare_call_ranges(content: &str, extension: &str) -> Vec<(usize, usize)> {
    if extension != "php" && extension != "phtml" {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let lang: Language = tree_sitter_php::LANGUAGE_PHP.into();
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return ranges;
    }
    let tree = match parser.parse(content, None) {
        Some(t) => t,
        None => return ranges,
    };
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let name_node = match node.kind() {
            // $obj->method(：被调用方法名
            "member_call_expression" => node.child_by_field_name("name"),
            // Foo::method(：被调用方法名
            "scoped_call_expression" => node.child_by_field_name("name"),
            // new Foo(：类名（0.23 无 name 字段，取首个命名子节点）
            "object_creation_expression" => node.named_child(0),
            // function foo(/方法定义：定义名
            "function_definition" | "method_declaration" => node.child_by_field_name("name"),
            _ => None,
        };
        if let Some(n) = name_node {
            ranges.push((n.start_byte(), n.end_byte()));
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    ranges.sort_unstable();
    ranges
}

/// 判断字节偏移是否落在任一注释范围内（ranges 已排序）
fn position_in_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    ranges
        .binary_search_by(|&(start, end)| {
            if pos < start {
                std::cmp::Ordering::Greater
            } else if pos >= end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_sanitized_before_skips_when_sanitizer_precedes() {
        let content = "cookie.setSecure(true);\nresponse.addCookie(cookie);";
        let sanitizers = vec!["setSecure".to_string()];
        assert!(is_sanitized_before(content, content.len(), &sanitizers, false));
    }

    #[test]
    fn test_is_sanitized_before_no_skip_when_sanitizer_absent() {
        let content = "response.addCookie(cookie);";
        let sanitizers = vec!["setSecure".to_string()];
        assert!(!is_sanitized_before(content, content.len(), &sanitizers, false));
    }

    #[test]
    fn test_is_sanitized_before_match_all_requires_full_set() {
        // sanitizer_match=all：危险集合必须完整覆盖，缺任一即不豁免。
        // 场景：某 CVE——只过滤 LD_ 而缺 DYLD_/LDR_/_RLD/=() 视为防护不完整。
        let sanitizers: Vec<String> = ["LD_", "DYLD_", "LDR_", "_RLD", "=()"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let partial = "if (sstarts(vp, \"LD_\")) continue;  envp[n++] = sfmt(...);";
        assert!(
            !is_sanitized_before(partial, partial.len(), &sanitizers, true),
            "只覆盖 LD_ 子集：all 语义下不豁免"
        );
        let full = "sstarts(vp, \"LD_\"); sstarts(vp, \"LDR_\"); sstarts(vp, \"_RLD\"); sstarts(vp, \"DYLD_\"); strstr(vp, \"=()\");";
        assert!(
            is_sanitized_before(full, full.len(), &sanitizers, true),
            "全集覆盖：all 语义下豁免"
        );
        // any 语义保持旧行为：任一出现即豁免
        assert!(is_sanitized_before(partial, partial.len(), &sanitizers, false));
    }

    #[test]
    fn test_collect_comment_ranges_js() {
        let content = "var a = eval(x); // eval(y) 注释\n/* eval(z) 块注释 */\nvar b = eval(w);";
        let ranges = collect_comment_ranges(content, "js");
        // 行注释与块注释都被收集
        assert_eq!(ranges.len(), 2, "ranges: {:?}", ranges);
        // 代码位置的 eval 不在注释内
        let code_pos = content.find("eval(x)").unwrap();
        assert!(!position_in_ranges(&ranges, code_pos));
        let tail_pos = content.find("eval(w)").unwrap();
        assert!(!position_in_ranges(&ranges, tail_pos));
        // 注释内的 eval 在注释内
        let line_comment_pos = content.find("eval(y)").unwrap();
        assert!(position_in_ranges(&ranges, line_comment_pos));
        let block_comment_pos = content.find("eval(z)").unwrap();
        assert!(position_in_ranges(&ranges, block_comment_pos));
    }

    #[test]
    fn test_collect_comment_ranges_python() {
        let content = "exec(cmd)  # exec(other) 注释\n# 整行注释 exec(x)\nexec(cmd2)";
        let ranges = collect_comment_ranges(content, "py");
        assert_eq!(ranges.len(), 2, "ranges: {:?}", ranges);
        assert!(!position_in_ranges(&ranges, content.find("exec(cmd)").unwrap()));
        assert!(position_in_ranges(&ranges, content.find("exec(other)").unwrap()));
        assert!(position_in_ranges(&ranges, content.find("exec(x)").unwrap()));
        assert!(!position_in_ranges(&ranges, content.find("exec(cmd2)").unwrap()));
    }

    #[test]
    fn test_comment_ranges_unsupported_language() {
        let ranges = collect_comment_ranges("eval(x) // eval(y)", "txt");
        assert!(ranges.is_empty());
    }

    #[test]
    fn test_config_key_value_self_referential_only() {
        // 值等于键名本身（大小写/分隔符不敏感）→ 配置 key 名称，非凭证。
        // 收尾引号可能被模式包含（sensitive-info-leak 的 [^'"]{10,} 形态），
        // 此前 rfind(quote) 会取到收尾引号，使该判定整体失效。
        // 规则只命中后缀 PASSWORD，键名要从整行取。
        assert!(is_config_key_value(
            "PASSWORD = 'DB_PASSWORD'",
            "    case DB_PASSWORD = 'DB_PASSWORD';"
        ));
        assert!(is_config_key_value(
            "PASSWORD = 'DB_PASSWORD'",
            "DB_PASSWORD = 'DB_PASSWORD'"
        ));
        assert!(is_config_key_value(
            "Secret = \"sso_client_secret\"",
            "const SSOClientSecret = \"sso_client_secret\""
        ));
        // 真实硬编码凭证：值与键名不同 → 不降权。
        assert!(!is_config_key_value(
            "TOKEN = 'supersecrettoken'",
            "API_TOKEN = 'supersecrettoken'"
        ));
        assert!(!is_config_key_value(
            "password = 'correct-horse-battery'",
            "password = 'correct-horse-battery'"
        ));
    }

    #[test]
    fn test_likely_fp_const_args() {
        // 全字面量参数 → likely_fp（os.popen 硬编码命令场景）
        let content = r#"tmp = os.popen("netstat -anp |grep tcp").read()"#;
        let start = content.find("os.popen(").unwrap();
        let end = start + "os.popen(".len();
        assert!(evaluate_likely_fp_args(content, start, end).is_some());
    }

    #[test]
    fn test_likely_fp_alloc_scaled_by_numeric_constant() {
        // malloc(len * 2)/realloc(p, len * 2)：常量缩放，普通长度不可达 → likely_fp
        let content = r#"buf = malloc(len * 2);"#;
        let start = content.find("malloc(").unwrap();
        assert!(evaluate_likely_fp_args(content, start, start + "malloc(".len()).is_some());
        let content = r#"buf = realloc(p, len * 4);"#;
        let start = content.find("realloc(").unwrap();
        assert!(evaluate_likely_fp_args(content, start, start + "realloc(".len()).is_some());
        // 变量×变量仍是真实溢出形态，不降权
        let content = r#"buf = malloc(n * m);"#;
        let start = content.find("malloc(").unwrap();
        assert!(evaluate_likely_fp_args(content, start, start + "malloc(".len()).is_none());
    }

    #[test]
    fn test_likely_fp_innerhtml_const_rhs() {
        assert!(evaluate_likely_fp_assignment(r#"document.getElementById("x").innerHTML = '<i class="bi"></i>'"#).is_some());
        assert!(evaluate_likely_fp_assignment("el.outerHTML = `static`").is_some());
        assert!(evaluate_likely_fp_assignment("el.innerHTML = ''").is_some());
        assert!(evaluate_likely_fp_assignment("el.innerHTML = userData").is_none());
        assert!(evaluate_likely_fp_assignment("el.innerHTML = '<i>' + userData").is_none());
    }

    #[test]
    fn test_likely_fp_printf_bounded_format() {
        // **本轮修正**：`%d:%d: … %c` 里的宽度/整数精度都是**最小**值，算不出输出上界
        // （实测真实 CVE 用例 `"%08lX%04X%02hX"` 会写穿 15 字节缓冲）⇒ 不再降级。
        let content = r#"{  sprintf (error, "%d:%d: Expected , before %c", cur_line, e_off, b);"#;
        let start = content.find("sprintf (").unwrap();
        let end = start + "sprintf (".len();
        assert!(evaluate_likely_fp_args(content, start, end).is_none());

        // 有编译期上界的形态才降级：纯字面量 / `%c` / 带精度的 `%s`
        for content in [
            r#"sprintf(buf, "static text")"#,
            r#"sprintf(buf, "%c", ch)"#,
            r#"sprintf(buf, "%.8s", user)"#,
        ] {
            let start = content.find("sprintf(").unwrap();
            let end = start + "sprintf(".len();
            assert!(
                evaluate_likely_fp_args(content, start, end).is_some(),
                "应有上界: {content}"
            );
        }
    }

    #[test]
    fn test_printf_output_bound() {
        // 有上界
        assert_eq!(printf_output_bound("ab"), Some(2));
        assert_eq!(printf_output_bound("%c"), Some(1));
        assert_eq!(printf_output_bound("%.8s"), Some(8));
        assert_eq!(printf_output_bound("x%c%c"), Some(3));
        assert_eq!(printf_output_bound("100%%"), Some(4));
        // 无上界：宽度/整数精度只是最小值
        assert_eq!(printf_output_bound("%08lX%04X%02hX"), None);
        assert_eq!(printf_output_bound("%d"), None);
        assert_eq!(printf_output_bound("%04d"), None);
        assert_eq!(printf_output_bound("%.4d"), None);
        assert_eq!(printf_output_bound("%s"), None);
        assert_eq!(printf_output_bound("%f"), None);
        assert_eq!(printf_output_bound("%.*s"), None);
    }

    #[test]
    fn test_likely_fp_printf_percent_s_not_downgraded() {
        // 格式串含 %s → 不降权（可能写入任意长字符串）
        let content = r#"sprintf(dst, "%s", user)"#;
        let start = content.find("sprintf(").unwrap();
        let end = start + "sprintf(".len();
        assert!(evaluate_likely_fp_args(content, start, end).is_none());
    }

    #[test]
    fn test_likely_fp_variable_args_not_downgraded() {
        // 参数含变量 → 不降权（真实污点场景）
        let content = "result = exec(userInput)";
        let start = content.find("exec(").unwrap();
        let end = start + "exec(".len();
        assert!(evaluate_likely_fp_args(content, start, end).is_none());
    }

    #[test]
    fn test_placeholder_secret_detected() {
        // 占位符口令 → likely_fp（status-client.py USER_PASSWORD 场景）
        let content = r#"PASSWORD = "USER_PASSWORD""#;
        let rule = Rule {
            id: "no-hardcoded-passwords".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "all".to_string(),
            pattern: Some(r"(?i)password\s*=\s*\S+".to_string()),
            patterns: None,
            query: None,
            cwe: Some("CWE-259".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let scanner = RuleScanner::new(vec![rule]);
        let findings = scanner.scan_file_sync(&PathBuf::from("a.py"), content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "info");
        assert!(findings[0]
            .reasoning_hint
            .as_deref()
            .unwrap_or("")
            .contains("likely_fp"));
    }

    #[test]
    fn test_go_missing_auth_require_sig_tokens() {
        // E-3 FP 清理：函数名启发式命中内部非入口函数（无 HTTP 参数）应跳过，
        // 真 handler（含 *http.Request / gin.Context）保留
        let mk_rule = || Rule {
            id: "go-missing-authorization".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "go".to_string(),
            pattern: Some(
                r"(?m)^\s*func\s+(?:\([^)]*\)\s+)?\w*(?:Get|Delete|Update|Remove|Find|Edit)\w*\s*\([^)]*\)\s*\{"
                    .to_string(),
            ),
            patterns: None,
            query: None,
            cwe: Some("CWE-862".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec!["http.".into(), "gin.".into(), "echo.".into()],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        // 内部非入口函数：UpdateLastFileModTime 无 HTTP 请求/响应参数
        let internal = "package cfg\n\nfunc (c *Config) UpdateLastFileModTime() {\n}\n";
        // 真 handler：*http.Request 参数
        let handler = "package api\n\nfunc (h *Handler) UpdateNote(w http.ResponseWriter, r *http.Request) {\n}\n";
        // gin handler
        let gin = "package api\n\nfunc DeleteNote(c *gin.Context) {\n}\n";
        let scanner = RuleScanner::new(vec![mk_rule()]);
        assert_eq!(scanner.scan_file_sync(&PathBuf::from("cfg.go"), internal).len(), 0);
        assert_eq!(scanner.scan_file_sync(&PathBuf::from("api.go"), handler).len(), 1);
        assert_eq!(scanner.scan_file_sync(&PathBuf::from("api.go"), gin).len(), 1);
    }

    #[test]
    fn test_real_password_not_downgraded() {
        // 真实弱口令保持原严重度（不降为 info）
        let content = r#"PASSWORD = "Xq9#kLz2$mP""#;
        let rule = Rule {
            id: "no-hardcoded-passwords".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "all".to_string(),
            pattern: Some(r"(?i)password\s*=\s*\S+".to_string()),
            patterns: None,
            query: None,
            cwe: Some("CWE-259".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let scanner = RuleScanner::new(vec![rule]);
        let findings = scanner.scan_file_sync(&PathBuf::from("a.py"), content);
        assert_eq!(findings.len(), 1);
        assert_ne!(findings[0].severity, "info");
    }

    #[test]
    fn test_missing_check_rule_not_downgraded_by_literal_args() {
        // 缺失检查类规则（php-missing-csrf-token 场景）：命中点参数为字面量
        // 与可利用性无关——漏洞是"没有调用 token 校验"，不得降权为 info
        let content = r#"<?php
$source = Input::postStrVar('source', '');
$upsql = Input::postStrVar('upsql', '');
"#;
        let rule = Rule {
            id: "php-missing-csrf-token".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Medium,
            language: "php".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "php".to_string(),
                pattern: r"\bInput::post[A-Za-z]*\s*\(".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-352".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let scanner = RuleScanner::new(vec![rule]);
        let findings = scanner.scan_file_sync(&PathBuf::from("upgrade.php"), content);
        assert_eq!(findings.len(), 2);
        assert!(
            findings.iter().all(|f| f.severity != "info"),
            "缺失检查类规则不得因字面量参数降权为 info"
        );
    }

    #[test]
    fn test_sanitizer_file_scope_covers_whole_file() {
        // sanitizer_file_scope=true：校验调用在命中点之后（文件任意位置）也豁免；
        // 默认前缀语义则不豁免——emlog widgets.php（:139 才有 checkToken）场景
        let content = "<?php\n$a = $_POST['title'];\n// ...\nLoginAuth::checkToken();\n";
        let mk_rule = |file_scope: bool| Rule {
            id: "php-missing-csrf-token".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Medium,
            language: "php".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "php".to_string(),
                pattern: r"\$_POST\s*\[".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-352".to_string()),
            sanitizers: vec!["checktoken(".to_string()],
            sanitizer_file_scope: file_scope,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let prefix_findings =
            RuleScanner::new(vec![mk_rule(false)]).scan_file_sync(&PathBuf::from("w.php"), content);
        assert_eq!(prefix_findings.len(), 1, "前缀语义下命中点在 checkToken 之前，不豁免");
        let file_findings =
            RuleScanner::new(vec![mk_rule(true)]).scan_file_sync(&PathBuf::from("w.php"), content);
        assert_eq!(file_findings.len(), 0, "文件级语义下全文件任一处 checkToken 即豁免");
    }

    #[test]
    fn test_sanitizer_after_lines_window() {
        // sanitizer_after_lines=N：命中点之后 N 行内出现 sanitizer 即豁免，
        // 且不受命中点之前文本影响（import/其他守卫不造成误豁免）。
        // 某 CVE 场景：resolve 后紧跟 checkDirectoryTraversal 校验
        let guarded = "import static x.FileUtils.checkDirectoryTraversal;\nclass T {\n  void f() {\n    var p = root.resolve(name);\n    checkDirectoryTraversal(root, p);\n  }\n}\n";
        let unguarded = "import static x.FileUtils.checkDirectoryTraversal;\nclass T {\n  void f() {\n    var p = root.resolve(name);\n    return new FileSystemResource(p);\n  }\n}\n";
        let mk_rule = |after: usize| Rule {
            id: "path-traversal".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "java".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "java".to_string(),
                pattern: r"\.resolve\s*\(".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-22".to_string()),
            sanitizers: vec!["checkDirectoryTraversal(".to_string()],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: after,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        // 前缀语义：校验在命中点之后 → 守卫版也无法豁免（正是本字段要解决的问题）
        let prefix_guarded =
            RuleScanner::new(vec![mk_rule(0)]).scan_file_sync(&PathBuf::from("T.java"), guarded);
        assert_eq!(prefix_guarded.len(), 1, "前缀语义看不到命中点之后的校验");
        let prefix_unguarded =
            RuleScanner::new(vec![mk_rule(0)]).scan_file_sync(&PathBuf::from("T.java"), unguarded);
        assert_eq!(prefix_unguarded.len(), 1);
        // 后向窗口：守卫版豁免（校验在窗口内），未守卫版保留
        let win_guarded =
            RuleScanner::new(vec![mk_rule(2)]).scan_file_sync(&PathBuf::from("T.java"), guarded);
        assert_eq!(win_guarded.len(), 0, "校验在命中后 2 行内，豁免");
        let win_unguarded =
            RuleScanner::new(vec![mk_rule(2)]).scan_file_sync(&PathBuf::from("T.java"), unguarded);
        assert_eq!(win_unguarded.len(), 1, "窗口内无校验，保留命中");
    }

    #[test]
    fn test_sanitizer_before_lines_window() {
        // sanitizer_before_lines=N：命中点之前 N 行内出现 sanitizer 即豁免，
        // 覆盖"先净化后使用"形态（sanitize 在 sink 上一两行），
        // 且不受同文件远处文本影响（无界前缀语义会把远处 import/守卫误当净化）。
        // 真实修复形态：const sanitized = sanitize(name); path.join(dir, sanitized);
        let guarded = "const sanitize = require('x');\nfunction f(dir, name) {\n  const sanitized = sanitize(name);\n  return path.join(dir, sanitized);\n}\n";
        let unguarded = "const sanitize = require('x');\nfunction f(dir, name) {\n  return path.join(dir, name);\n}\n";
        let distant = "const y = sanitize(q);\n\n\n\n\n\n\nfunction f(dir, name) {\n  return path.join(dir, name);\n}\n";
        let mk_rule = |after: usize, before: usize| Rule {
            id: "path-traversal".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "javascript".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "javascript".to_string(),
                pattern: r"path\.join\s*\(".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-22".to_string()),
            sanitizers: vec!["sanitize(".to_string()],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: after,
            sanitizer_before_lines: before,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        // 仅后向窗口（现有语义）：净化在命中点之前 → 守卫版也不豁免
        let after_only =
            RuleScanner::new(vec![mk_rule(2, 0)]).scan_file_sync(&PathBuf::from("f.js"), guarded);
        assert_eq!(after_only.len(), 1, "后向窗口看不到命中点之前的净化");
        // 前向窗口：守卫版豁免（净化在窗口内），未守卫版保留
        let win_guarded =
            RuleScanner::new(vec![mk_rule(2, 2)]).scan_file_sync(&PathBuf::from("f.js"), guarded);
        assert_eq!(win_guarded.len(), 0, "净化在命中前 2 行内，豁免");
        let win_unguarded =
            RuleScanner::new(vec![mk_rule(2, 2)]).scan_file_sync(&PathBuf::from("f.js"), unguarded);
        assert_eq!(win_unguarded.len(), 1, "窗口内无净化，保留命中");
        // 远处净化（超出窗口）不误豁免——与无界前缀语义的关键区别
        let win_distant =
            RuleScanner::new(vec![mk_rule(2, 2)]).scan_file_sync(&PathBuf::from("f.js"), distant);
        assert_eq!(win_distant.len(), 1, "净化超出前向窗口，不误豁免");
    }

    #[test]
    fn test_java_xxe_factory_hardening_setfeature_exempt() {
        // 某 CVE 回放：修复形态——
        // SAXParserFactory.newInstance() 后紧跟 setFeature(disallow-doctype-decl,
        // true) + external-general-entities=false 即视为已加固，豁免；
        // 漏洞版（仅工厂创建+解析，无加固）保留命中。
        let hardened = "class R {\n  void parseDmozFile(File f) throws Exception {\n    SAXParserFactory parserFactory = SAXParserFactory.newInstance();\n    parserFactory.setFeature(\"http://xml.org/sax/features/external-general-entities\", false);\n    parserFactory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n    SAXParser parser = parserFactory.newSAXParser();\n    XMLReader reader = parser.getXMLReader();\n    reader.parse(new InputSource(in));\n  }\n}\n";
        let vulnerable = "class R {\n  void parseDmozFile(File f) throws Exception {\n    SAXParserFactory parserFactory = SAXParserFactory.newInstance();\n    SAXParser parser = parserFactory.newSAXParser();\n    XMLReader reader = parser.getXMLReader();\n    reader.parse(new InputSource(in));\n  }\n}\n";
        let mk_rule = |after: usize, before: usize| Rule {
            id: "xxe-detection".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Critical,
            language: "java".to_string(),
            pattern: Some(
                r"(?i)(DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|XMLReaderFactory\.createXMLReader|TransformerFactory\.newInstance|SchemaFactory\.newInstance)"
                    .to_string(),
            ),
            patterns: None,
            query: None,
            cwe: Some("CWE-611".to_string()),
            sanitizers: vec![
                "disallow-doctype-decl".to_string(),
                "external-general-entities".to_string(),
                "external-parameter-entities".to_string(),
                "load-external-dtd".to_string(),
            ],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: after,
            sanitizer_before_lines: before,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        // 无窗口（仅前缀语义）：加固在命中点之后 → 加固版也命中（正是本字段要解决的问题）
        let prefix = RuleScanner::new(vec![mk_rule(0, 0)])
            .scan_file_sync(&PathBuf::from("R.java"), hardened);
        assert_eq!(prefix.len(), 1, "前缀语义看不到工厂创建之后的加固");
        // 后向窗口：加固版豁免，漏洞版保留
        let win_hardened = RuleScanner::new(vec![mk_rule(8, 0)])
            .scan_file_sync(&PathBuf::from("R.java"), hardened);
        assert_eq!(win_hardened.len(), 0, "setFeature 加固在命中后 8 行内，豁免");
        let win_vulnerable = RuleScanner::new(vec![mk_rule(8, 0)])
            .scan_file_sync(&PathBuf::from("R.java"), vulnerable);
        assert_eq!(win_vulnerable.len(), 1, "无加固调用，保留命中");
    }

    #[test]
    fn test_java_xxe_parse_sink_hardened_before_window() {
        // xxe-injection 的 .parse( sink：加固 setFeature 在解析调用之前（工厂配置
        // 形态）→ 前向窗口豁免；无加固保留。
        let hardened = "class T {\n  void f(InputStream is) throws Exception {\n    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\n    factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n    javax.xml.parsers.DocumentBuilder.parse(is);\n  }\n}\n";
        let vulnerable = "class T {\n  void f(InputStream is) throws Exception {\n    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\n    javax.xml.parsers.DocumentBuilder.parse(is);\n  }\n}\n";
        let rule = Rule {
            id: "xxe-injection".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Critical,
            language: "java".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "java".to_string(),
                pattern: r"(?i)(DocumentBuilder\.parse\s*\(|SAXParser\.parse\s*\(|XMLReader\.parse\s*\()"
                    .to_string(),
            }]),
            query: None,
            cwe: Some("CWE-611".to_string()),
            sanitizers: vec![
                "disallow-doctype-decl".to_string(),
                "external-general-entities".to_string(),
                "external-parameter-entities".to_string(),
                "load-external-dtd".to_string(),
            ],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 1,
            sanitizer_before_lines: 8,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let hardened_res =
            RuleScanner::new(vec![rule.clone()]).scan_file_sync(&PathBuf::from("T.java"), hardened);
        assert_eq!(hardened_res.len(), 0, "解析前的 setFeature 加固豁免 parse sink");
        let vulnerable_res =
            RuleScanner::new(vec![rule]).scan_file_sync(&PathBuf::from("T.java"), vulnerable);
        assert_eq!(vulnerable_res.len(), 1, "无加固，parse sink 保留命中");
    }

    #[test]
    fn test_java_xxe_import_line_not_flagged() {
        // 回归：xxe-detection 旧模式 `javax.xml.parsers.SAXParser` 无词边界，
        // 会把 `import javax.xml.parsers.SAXParserFactory;` 整行误标。
        let import_only = "import javax.xml.parsers.SAXParserFactory;\nimport javax.xml.parsers.DocumentBuilderFactory;\nclass T {}\n";
        let rule = Rule {
            id: "xxe-detection".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Critical,
            language: "java".to_string(),
            pattern: Some(
                r"(?i)(DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|XMLReaderFactory\.createXMLReader|TransformerFactory\.newInstance|SchemaFactory\.newInstance)"
                    .to_string(),
            ),
            patterns: None,
            query: None,
            cwe: Some("CWE-611".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let res = RuleScanner::new(vec![rule]).scan_file_sync(&PathBuf::from("T.java"), import_only);
        assert_eq!(res.len(), 0, "import 行不构成 XML 解析器创建");
    }

    #[test]
    fn test_deserialization_self_write_exempt() {
        // unsafe-deserialization 内外源区分：同文件命中点之前出现
        // ObjectOutputStream/writeObject（自产自销回环，如 Lucene 索引自写自读）
        // → 内部可信源，豁免；无自写逻辑 → 保留
        let guarded = "class T {\n  void save() { var o = new ObjectOutputStream(fos); o.writeObject(idx); }\n  Object load() { return new ObjectInputStream(fis).readObject(); }\n}\n";
        let unguarded = "class T {\n  Object load() { return new ObjectInputStream(req.getInputStream()).readObject(); }\n}\n";
        let rule = Rule {
            id: "unsafe-deserialization".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Critical,
            language: "java".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "java".to_string(),
                pattern: r"ObjectInputStream\s*\(".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-502".to_string()),
            sanitizers: vec!["ObjectOutputStream".to_string(), "writeObject".to_string()],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let g = RuleScanner::new(vec![rule.clone()])
            .scan_file_sync(&PathBuf::from("T.java"), guarded);
        assert_eq!(g.len(), 0, "自写自读回环应豁免");
        let u = RuleScanner::new(vec![rule]).scan_file_sync(&PathBuf::from("T.java"), unguarded);
        assert_eq!(u.len(), 1, "外部输入反序列化应保留");
    }

    #[test]
    fn test_likely_fp_strcpy_literal_source() {
        // strcpy 源为字面量 → likely_fp（json.c e_alloc_failure 场景）
        let content = r#"strcpy (error, "Memory allocation failure");"#;
        let start = content.find("strcpy (").unwrap();
        let end = start + "strcpy (".len();
        assert!(evaluate_likely_fp_args(content, start, end).is_some());
    }

    #[test]
    fn test_likely_fp_strcpy_variable_source_not_downgraded() {
        // strcpy 源为变量 → 不降权（可能溢出）
        let content = "strcpy(dst, user_input);";
        let start = content.find("strcpy(").unwrap();
        let end = start + "strcpy(".len();
        assert!(evaluate_likely_fp_args(content, start, end).is_none());
    }

    #[test]
    fn test_template_literal_with_interpolation_not_literal() {
        // 模板字面量含 ${} 插值 → 非纯字面量，不降权
        // （Content-Disposition `filename="${folder.name}"` 场景）
        assert!(!args_all_literals("\"Content-Disposition\", `attachment; filename=\"${folder.name}.zip\"`"));
        // 转义 \${ 不是插值 → 仍为字面量
        assert!(args_all_literals("\"Content-Type\", `attachment; filename=\\${literal}`"));
        // 无插值模板字面量 → 纯字面量，维持降权
        assert!(args_all_literals("\"Content-Type\", `application/zip`"));
    }

    #[test]
    fn test_likely_fp_template_literal_interpolation_not_downgraded() {
        // 端到端：setHeader 第二参数为含插值的模板字面量 → 不降 info
        let content = "res.raw.setHeader('Content-Disposition', `attachment; filename=\"${folder.name}.zip\"`);";
        let start = content.find("setHeader(").unwrap() - 4; // 从 .setHeader 前的点起算，模拟 pattern 命中
        let end = content.find("setHeader(").unwrap() + "setHeader(".len();
        assert!(evaluate_likely_fp_args(content, start, end).is_none());
        // 纯字面量第二参数 → 仍降权
        let content2 = "res.raw.setHeader('Content-Type', 'application/zip');";
        let start2 = content2.find("setHeader(").unwrap() - 4;
        let end2 = content2.find("setHeader(").unwrap() + "setHeader(".len();
        assert!(evaluate_likely_fp_args(content2, start2, end2).is_some());
    }

    #[test]
    fn test_exclude_string_literals_skips_string_content() {
        // exclude_string_literals=true：字符串字面量内的 sink 名（如错误消息里的
        // "system()"）不报，真实调用仍报——sqlite3_rsync.c "popen() failed" 场景
        let mk_rule = |exclude: bool| Rule {
            id: "c-command-execution".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "c".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "c".to_string(),
                pattern: r"\b(system|popen)\s*\(".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-78".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: exclude,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let content = "if( (p=popen(cmd,\"r\"))==0 ){\n  fprintf(stderr,\"popen() failed\");\n}\n";
        let off_findings =
            RuleScanner::new(vec![mk_rule(false)]).scan_file_sync(&PathBuf::from("a.c"), content);
        assert_eq!(off_findings.len(), 2, "默认不排除字符串：真实调用 + 字符串内各 1 条");
        let on_findings =
            RuleScanner::new(vec![mk_rule(true)]).scan_file_sync(&PathBuf::from("a.c"), content);
        assert_eq!(on_findings.len(), 1, "开启后只保留真实调用");
        assert_eq!(on_findings[0].line_start, 1);
    }

    #[test]
    fn test_php_bare_call_only_drops_non_bare_call_forms() {
        // php_bare_call_only=true：$pdo->exec(、Foo::exec(、new System()、
        // function exec( 定义点全部丢弃；裸 exec( 调用保留——kanboard Schema
        // $pdo->exec 与 pagekit Connection::exec 定义点场景
        let mk_rule = |bare_only: bool| Rule {
            id: "command-injection".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Critical,
            language: "php".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "php".to_string(),
                pattern: r"(?i)(?:^|[^\w])(?:system|exec)\s*\(".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-78".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: bare_only,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let content = concat!(
            "<?php\n",
            "class C { public function exec($s) { return parent::exec($s); } }\n",
            "$pdo->exec($sql);\n",
            "Foo::exec($cmd);\n",
            "$d = new System();\n",
            "exec($user_input);\n",
        );
        let off = RuleScanner::new(vec![mk_rule(false)])
            .scan_file_sync(&PathBuf::from("a.php"), content);
        assert!(off.len() >= 5, "默认不消歧：方法/静态/构造/定义/裸调用全报，实际 {}", off.len());
        let on = RuleScanner::new(vec![mk_rule(true)])
            .scan_file_sync(&PathBuf::from("a.php"), content);
        assert_eq!(on.len(), 1, "开启后只保留裸调用，实际 {:?}", on.iter().map(|f| f.line_start).collect::<Vec<_>>());
        // 行号为 5 的原因：命中含前缀换行符（(?:^|[^\w]) 消费了 \n），
        // 行号按命中起点计算——与生产 pattern 行为一致
        assert_eq!(on[0].line_start, 5, "保留的应是裸 exec($user_input)");
    }

    #[test]
    fn test_php_http_sink_download_variable_url_forms() {
        // php-http-sink-download 规则形态（某 CVE 回放）：
        // Http::sink($file)->get($episode->path) 变量 URL 命中；
        // 字面量 URL、SafeHttp->download 封装、无 sink 的 Http::get($url) 均豁免
        let rule = Rule {
            id: "php-http-sink-download".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Medium,
            language: "php".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "php".to_string(),
                pattern: r"(?i)Http::sink\s*\([^)]*\)\s*->\s*(?:get|post)\s*\(\s*[^)]*\$".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-918".to_string()),
            sanitizers: vec!["issafeurl(".to_string()],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 8,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        // 正例：某 CVE 漏洞版形态（enclosure URL 二阶来源直下载）+ post 变体
        let vuln = concat!(
            "<?php\n",
            "Http::sink($file)->get($episode->path)->throw();\n",
            "Http::sink($target)->post($row->download_url, ['verify' => false]);\n",
        );
        let hits = RuleScanner::new(vec![rule.clone()])
            .scan_file_sync(&PathBuf::from("a.php"), vuln);
        assert_eq!(hits.len(), 2, "变量 URL 的 sink 下载应命中，实际 {:?}", hits.iter().map(|f| f.line_start).collect::<Vec<_>>());

        // 负例：字面量 URL / SafeHttp 封装下载 / 无 sink 的普通请求
        let safe = concat!(
            "<?php\n",
            "Http::sink($file)->get('https://api.example.com/fixture.mp3');\n",
            "$safeHttp->download((string) $episode->path, $file);\n",
            "$resp = Http::get($url);\n",
        );
        let clean = RuleScanner::new(vec![rule.clone()])
            .scan_file_sync(&PathBuf::from("b.php"), safe);
        assert_eq!(clean.len(), 0, "字面量 URL 与封装下载不应命中，实际 {:?}", clean.iter().map(|f| f.line_start).collect::<Vec<_>>());

        // 负例：某 CVE 修复形态——isSafeUrl 前置校验（有界前向窗口豁免）
        let guarded = concat!(
            "<?php\n",
            "if (!Network::isSafeUrl((string) $episode->path)) {\n",
            "    throw UnsafeUrlException::forUrl((string) $episode->path);\n",
            "}\n",
            "\n",
            "Http::sink($file)->get($episode->path)->throw();\n",
        );
        let exempt = RuleScanner::new(vec![rule])
            .scan_file_sync(&PathBuf::from("c.php"), guarded);
        assert_eq!(exempt.len(), 0, "isSafeUrl 前置校验应豁免，实际 {:?}", exempt.iter().map(|f| f.line_start).collect::<Vec<_>>());
    }

    #[test]
    fn test_sizeof_deref_not_misread_as_multiplication() {
        // `sizeof *tmp`（无括号解引用）不得被分配器乘法 pattern 误报；
        // `n * sizeof(int)` 真实乘法仍应报——redis setproctitle.c 场景
        let rule = Rule {
            id: "cpp-integer-overflow".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "c".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "c".to_string(),
                pattern: r"(?i)(\bmalloc\s*\(\s*\w+\s*\*\s*\w+|\brealloc\s*\(\s*[^,]+,\s*\w+\s*\*\s*\w+)"
                    .to_string(),
            }]),
            query: None,
            cwe: Some("CWE-120".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let scanner = RuleScanner::new(vec![rule]);
        let fp = scanner.scan_file_sync(
            &PathBuf::from("a.c"),
            "if (!(tmp = malloc(sizeof *tmp)))\n",
        );
        assert_eq!(fp.len(), 0, "sizeof *tmp 不得误报");
        let tp = scanner.scan_file_sync(&PathBuf::from("b.c"), "p = malloc(n * sizeof(int));\n");
        assert_eq!(tp.len(), 1, "n * sizeof(int) 真实乘法仍应报");
    }

    #[test]
    fn test_preproc_branch_downgraded_to_info() {
        // 条件编译平台分支内的命中降 info（thttpd #ifdef MPE gets() 场景），
        // 块外命中保持原级别
        let rule = Rule {
            id: "c-command-execution".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "c".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "c".to_string(),
                pattern: r"\b(system|popen)\s*\(".to_string(),
            }]),
            query: None,
            cwe: Some("CWE-78".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let content = "#ifdef MPE\nsystem(cmd1);\n#endif\nsystem(cmd2);\n";
        let findings = RuleScanner::new(vec![rule]).scan_file_sync(&PathBuf::from("a.c"), content);
        assert_eq!(findings.len(), 2);
        let inside = findings.iter().find(|f| f.line_start == 2).unwrap();
        let outside = findings.iter().find(|f| f.line_start == 4).unwrap();
        assert_eq!(inside.severity, "info", "条件编译块内应降 info");
        assert_eq!(outside.severity, "high", "块外保持原级别");
    }

    #[test]
    fn test_regex_rule_skips_commented_code() {        let rule = Rule {
            id: "test-eval".to_string(),
            name: "test".to_string(),
            description: "test".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "javascript".to_string(),
            pattern: Some(r"eval\s*\(".to_string()),
            patterns: None,
            query: None,
            cwe: Some("CWE-94".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let scanner = RuleScanner::new(vec![rule]);
        let content = "// eval(commented)\nvar x = eval(active);\n/* eval(blocked) */";
        let findings = scanner.scan_file_sync(&PathBuf::from("a.js"), content);
        assert_eq!(findings.len(), 1, "只应命中未注释的 eval: {:?}", findings.iter().map(|f| f.line_start).collect::<Vec<_>>());
        assert_eq!(findings[0].line_start, 2);
    }

    /// 规则静默失败防线：所有嵌入规则的 pattern 必须能被 Rust regex 编译。
    /// Rust regex 不支持 lookaround（`(?<=`/`(?!`/`(?=`），历史上有 5 条规则
    /// 因此静默失效（eval/subprocess/yaml.load/硬编码密钥/CSRF），扫描照常进行
    /// 但召回缺失无任何告警。此测试把"pattern 无效"从启动日志升级为编译期失败。
    #[test]
    fn test_all_embedded_rule_patterns_compile() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        assert!(!rules.is_empty(), "嵌入规则加载为空");
        let mut invalid = Vec::new();
        for rule in &rules {
            if let Some(patterns) = &rule.patterns {
                for lp in patterns {
                    if regex::Regex::new(&lp.pattern).is_err() {
                        invalid.push(format!("{}({}): {}", rule.id, lp.language, lp.pattern));
                    }
                }
            }
            if let Some(pattern) = &rule.pattern {
                if regex::Regex::new(pattern).is_err() {
                    invalid.push(format!("{}: {}", rule.id, pattern));
                }
            }
        }
        assert!(invalid.is_empty(), "以下规则 pattern 无法编译:\n{}", invalid.join("\n"));
    }

    /// unsafe-redirect 规则语义回归：此前 YAML 双反斜杠导致 pattern 无法编译（规则静默失效）。
    #[test]
    fn test_unsafe_redirect_rule_patterns_match_and_guard() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == "unsafe-redirect")
            .expect("embedded unsafe-redirect rule");
        let patterns = rule.patterns.as_ref().expect("patterns");
        for lp in patterns {
            let re = compile_rule_regex(&lp.pattern)
                .unwrap_or_else(|e| panic!("{} pattern 编译失败: {e}", lp.language));
            let (pos, neg) = match lp.language.as_str() {
                "java" => (
                    "response.sendRedirect(request.getParameter(\"next\"));",
                    "response.sendRedirect(\"/home\");",
                ),
                "javascript" => (
                    "res.redirect(req.query.next);",
                    "res.redirect(\"/home\");",
                ),
                "python" => (
                    "return redirect(request.args.get(\"next\"))",
                    "return redirect(\"/home\")",
                ),
                _ => continue,
            };
            assert!(re.is_match(pos), "{} 应命中: {pos}", lp.language);
            assert!(!re.is_match(neg), "{} 不应命中: {neg}", lp.language);
        }
    }

    /// ReDoS 家族：**锚定的无限量词**（`\s*$`、` +$`、`[ \t]+$`、`^\n+|\n+$`）。
    ///
    /// 真实漏报驱动（漏洞版命中、修复版豁免）：
    /// axios-某 CVE（`str.replace(/^\s*/,'').replace(/\s*$/,'')`）、
    /// markdown-it-CVE-2022-21670（`replace(/ +$/, "")`）、
    /// turndown-CVE-2025-9670（`replace(/^\n+|\n+$/g, '')`）。
    /// 旧 pattern 把该家族硬编码成 `\n` + `+`，只覆盖 turndown 一条。
    ///
    /// 负例（必须不报）：**双锚定** `/^\s+$/` 一类是线性正则——
    /// 模式体排除 `^`，因此从开分隔符起步时无法跨过前导锚点。
    #[test]
    fn test_redos_anchored_quantifier_family() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == "redos-detection")
            .expect("redos-detection 规则应存在")
            .clone();
        let scanner = RuleScanner::new(vec![rule]);

        let vulns = [
            ("axios.js", "return str.replace(/^\\s*/, '').replace(/\\s*$/, '');"),
            ("markdown-it.js", "state.pending = state.pending.replace(/ +$/, \"\");"),
            ("turndown.js", "content = content.replace(/^\\n+|\\n+$/g, '')"),
            ("tabs.js", "return s.replace(/[ \\t]+$/, '');"),
            ("twice.js", "return s.replace(/\\s*$/g, '');"),
        ];
        for (name, src) in vulns {
            let f = scanner.scan_file_sync(&PathBuf::from(name), src);
            assert!(!f.is_empty(), "应命中锚定无限量词: {name} `{src}`");
        }

        let safes = [
            ("ok1.js", "if (/^\\s+$/.test(value)) { return null; }"),
            ("ok2.js", "const m = /^[a-z]+$/i.test(s);"),
            ("ok3.js", "if (/^\\d+$/.test(id)) { return; }"),
            ("ok4.js", "const parts = line.split(/\\s+/);"),
            // 实测负例（本轮 FP 排查中发现，缺这些约束会误报 15 条真实仓库 finding）：
            // 正则**内部**的转义斜杠与字符类里的引号不得被当作分隔符。
            ("ok5.js", "const validMediaType = /^[a-z]+\\/[a-z0-9\\-\\+\\._]+$/i;"),
            ("ok6.js", "const base64WithPadding = /^[A-Za-z0-9+/]+={0,2}$/;"),
            ("ok7.js", "const alpha = /^['x]+$/i;"),
            ("ok8.js", "  'ar-OM': /^((\\+|00)968)([79]\\d{7})$/, "),
            // 实测 FP（本轮三态 A/B 发现）：双锚定字符类正则含 `*`/`|`；
            // 以及 `^` 锚定 + 分组 + 末尾 `$` 的日期正则（`/^(\d{4})…([ T]{1}\.*|$)/`）。
            ("ok9.js", "const symbolRegex = /^[a*|^]+$/;"),
            ("ok10.js", "const ordinalMatch = str.match(/^(\\d{4})-?(\\d{3})([ T]{1}\\.*|$)/);"),
        ];
        for (name, src) in safes {
            let f = scanner.scan_file_sync(&PathBuf::from(name), src);
            assert!(
                f.is_empty(),
                "双锚定/无锚定是线性正则，不应命中: {name} `{src}` -> {f:?}"
            );
        }
    }

    /// 原型污染规则（CWE-1321）：for..in 拷贝循环的 hasOwnProperty 守卫豁免 +
    /// options 合并拷贝形态召回（无守卫的 for..in 属性拷贝是原型污染入口）
    #[test]
    fn test_prototype_pollution_rule_hasownproperty_exemption() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == "prototype-pollution")
            .expect("prototype-pollution 规则应存在")
            .clone();
        let scanner = RuleScanner::new(vec![rule]);

        // 负例 1：无守卫的 merge/copy 函数 for..in 拷贝 → 命中
        let vulnerable = "function shallowCopyObject(obj) {\n  var ret = {};\n  for (var i in obj) {\n    ret[i] = obj[i];\n  }\n  return ret;\n}";
        let f1 = scanner.scan_file_sync(&PathBuf::from("vuln.js"), vulnerable);
        assert!(!f1.is_empty(), "无守卫拷贝循环应命中");

        // 正例 1：循环内 hasOwnProperty 守卫（修复形态）→ 豁免
        let fixed = "function shallowCopyObject(obj) {\n  var ret = {};\n  for (var i in obj) {\n    if (Object.prototype.hasOwnProperty.call(obj, i)) {\n      ret[i] = obj[i];\n    }\n  }\n  return ret;\n}";
        let f2 = scanner.scan_file_sync(&PathBuf::from("fixed.js"), fixed);
        assert!(f2.is_empty(), "hasOwnProperty 守卫应豁免: {:?}", f2.len());

        // 负例 2：options 合并拷贝（无守卫）→ 命中
        let opts_merge = "function wrap(options) {\n  var opts = {};\n  if (options) {\n    for (var key in options) {\n      opts[key] = options[key];\n    }\n  }\n}";
        let f3 = scanner.scan_file_sync(&PathBuf::from("merge.js"), opts_merge);
        assert!(!f3.is_empty(), "options 无守卫合并拷贝应命中");

        // 正例 2：options 合并拷贝带 hasOwnProperty 守卫 → 豁免
        let opts_guarded = "function wrap(options) {\n  var opts = {};\n  for (var key in options) {\n    if (Object.prototype.hasOwnProperty.call(options, key)) {\n      opts[key] = options[key];\n    }\n  }\n}";
        let f4 = scanner.scan_file_sync(&PathBuf::from("merge_fixed.js"), opts_guarded);
        assert!(f4.is_empty(), "带守卫的 options 合并应豁免: {:?}", f4.len());
    }
    /// 原型污染扩展（能力移植自 Purifier 精华）：lodash/deepmerge 等 sink、
    /// 多级 __proto__ / constructor.prototype 显式污染、EJS outputFunctionName gadget
    #[test]
    fn test_prototype_pollution_extended_patterns() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let sink_rule = rules
            .iter()
            .find(|r| r.id == "prototype-pollution")
            .expect("prototype-pollution 规则应存在")
            .clone();
        let pollution_rule = rules
            .iter()
            .find(|r| r.id == "prototype-pollution-pollution")
            .expect("prototype-pollution-pollution 规则应存在")
            .clone();
        let gadget_rule = rules
            .iter()
            .find(|r| r.id == "prototype-pollution-gadget")
            .expect("prototype-pollution-gadget 规则应存在")
            .clone();
        let sink_scanner = RuleScanner::new(vec![sink_rule]);
        let pollution_scanner = RuleScanner::new(vec![pollution_rule]);
        let gadget_scanner = RuleScanner::new(vec![gadget_rule]);

        // lodash/deepmerge 类危险 sink
        let lodash_merge = "const merged = _.merge({}, req.body);";
        assert!(!sink_scanner
            .scan_file_sync(&PathBuf::from("lodash.js"), lodash_merge)
            .is_empty());

        // Object.assign 外部输入
        let assign = "const other = Object.assign({}, req.query);";
        assert!(!sink_scanner
            .scan_file_sync(&PathBuf::from("assign.js"), assign)
            .is_empty());

        // 多级 __proto__ 括号写入（此前规则的盲区）
        let proto_multi = "obj[\"__proto__\"][\"polluted\"] = true;";
        assert!(!pollution_scanner
            .scan_file_sync(&PathBuf::from("proto.js"), proto_multi)
            .is_empty());

        // constructor.prototype 多级写入
        let ctor_proto = "obj.constructor.prototype.polluted = true;";
        assert!(!pollution_scanner
            .scan_file_sync(&PathBuf::from("ctor.js"), ctor_proto)
            .is_empty());

        // 高信号 gadget：EJS outputFunctionName
        let gadget = "const opts = { outputFunctionName: 'x' };";
        assert!(!gadget_scanner
            .scan_file_sync(&PathBuf::from("gadget.js"), gadget)
            .is_empty());

        // 带 hasOwnProperty 守卫的 merge 仍应豁免
        let guarded = "function merge(target, source) {\n  for (const k in source) {\n    if (Object.prototype.hasOwnProperty.call(source, k)) {\n      target[k] = source[k];\n    }\n  }\n}";
        assert!(sink_scanner
            .scan_file_sync(&PathBuf::from("guarded.js"), guarded)
            .is_empty());
    }

    /// yaml.load 危险/安全形态判别（unsafe-deserialization 规则，archivy SafeLoader 场景回归）
    #[test]
    fn test_yaml_load_pattern_safeloader_excluded() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == "unsafe-deserialization")
            .expect("unsafe-deserialization 规则应存在");
        let py_pattern = rule
            .patterns
            .as_ref()
            .unwrap()
            .iter()
            .find(|lp| lp.language == "python")
            .unwrap();
        let re = regex::Regex::new(&py_pattern.pattern).unwrap();

        // 危险形态应命中
        assert!(re.is_match("data = yaml.load(user_input)"));
        assert!(re.is_match("yaml.load(stream, Loader=yaml.Loader)"));
        assert!(re.is_match("yaml.load(stream, Loader=UnsafeLoader)"));
        assert!(re.is_match("yaml.unsafe_load(payload)"));
        // 安全形态不命中（SafeLoader/CSafeLoader/BaseLoader + 显式 Loader 参数）
        assert!(!re.is_match("yaml.load(f.read(), Loader=yaml.SafeLoader)"));
        assert!(!re.is_match("yaml.load(text, Loader=yaml.CSafeLoader)"));
        assert!(!re.is_match("yaml.load(text, Loader=BaseLoader)"));
    }

    /// 已知缺口：sanitizer_include_chain=true 时，bootstrap include 链中的
    /// 全局守卫文件（如统一校验 CSRF 的 security/csrf.php）参与豁免判定——
    /// projectsend 形态：页面 → bootstrap.php → includes/security/csrf.php。
    #[test]
    fn test_sanitizer_include_chain_global_guard() {
        let dir = std::env::temp_dir().join(format!("ctx_audit_1013_{}", std::process::id()));
        let sec = dir.join("includes").join("security");
        std::fs::create_dir_all(&sec).unwrap();
        std::fs::write(
            dir.join("bootstrap.php"),
            "<?php\nrequire_once ROOT_DIR . '/includes/security/csrf.php';\n",
        )
        .unwrap();
        std::fs::write(
            sec.join("csrf.php"),
            "<?php\nif (!defined('IS_INSTALL') && $_POST && !validateCsrfToken()) { exit; }\n",
        )
        .unwrap();
        let page = dir.join("users-add.php");
        let page_content = "<?php\nrequire_once 'bootstrap.php';\n$name = $_POST['name'];\n";
        std::fs::write(&page, page_content).unwrap();

        let mut rule = Rule {
            id: "php-missing-csrf-token".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::Medium,
            language: "php".to_string(),
            pattern: Some(r"\$_POST\s*\[".to_string()),
            patterns: None,
            query: None,
            cwe: Some("CWE-352".to_string()),
            sanitizers: vec!["validatecsrftoken(".to_string()],
            sanitizer_file_scope: true,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: true,
            exclude_string_literals: false,
            sanitizer_include_chain: true,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };
        let scanner = RuleScanner::new(vec![rule.clone()]);
        let findings = scanner.scan_file_sync(&page, page_content);
        assert!(
            findings.is_empty(),
            "全局守卫文件含校验调用，页面应被豁免: {:?}",
            findings.len()
        );

        // 对照：同一文件不开 include_chain → 仍报告（证明豁免来自守卫链）
        rule.sanitizer_include_chain = false;
        let scanner = RuleScanner::new(vec![rule]);
        let findings = scanner.scan_file_sync(&page, page_content);
        assert_eq!(findings.len(), 1, "不开 include_chain 时应报告缺失校验");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn mk_go_io_copy_rule(require_open: bool) -> Rule {
        Rule {
            id: "arbitrary-file-write".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "all".to_string(),
            pattern: None,
            patterns: Some(vec![crate::rules::model::LanguagePattern {
                language: "go".to_string(),
                pattern: r"(?i)(os\.Rename\s*\(|os\.WriteFile\s*\(|io\.Copy\s*\(|ioutil\.WriteFile\s*\()"
                    .to_string(),
            }]),
            query: None,
            cwe: Some("CWE-22".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: require_open,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        }
    }

    #[test]
    fn test_go_io_copy_kept_when_same_func_opens_user_file() {
        // 正例：同函数 os.Create(用户路径) + io.Copy —— 任意文件写入危险形态
        let content = r#"package main

func save(path string, r io.Reader) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	f.Close()
	return err
}
"#;
        let scanner = RuleScanner::new(vec![mk_go_io_copy_rule(true)]);
        let findings = scanner.scan_file_sync(&PathBuf::from("a.go"), content);
        assert_eq!(findings.len(), 1, "同函数文件打开+io.Copy 应保留");
        assert_eq!(findings[0].line_start, 8);
    }

    #[test]
    fn test_go_io_copy_kept_with_os_openfile_wrapper() {
        // 正例：*Os*OpenFile 命名包装（SafeOsOpenFile 形态）同样计入共现
        let content = r#"package main

func store(path string, r io.Reader) error {
	f, err := SafeOsOpenFile(path, os.O_WRONLY|os.O_CREATE, 0664)
	if err != nil {
		return err
	}
	if _, err = io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
"#;
        let scanner = RuleScanner::new(vec![mk_go_io_copy_rule(true)]);
        let findings = scanner.scan_file_sync(&PathBuf::from("a.go"), content);
        assert_eq!(findings.len(), 1, "包装打开调用也应计入共现");
    }

    #[test]
    fn test_go_io_copy_exempted_for_stream_copy() {
        // 负例：HTTP 响应流拷贝（无文件打开）——实测误标主形态
        let content = r#"package main

func handler(w http.ResponseWriter, f *os.File) {
	io.Copy(w, f)
}
"#;
        let scanner = RuleScanner::new(vec![mk_go_io_copy_rule(true)]);
        let findings = scanner.scan_file_sync(&PathBuf::from("a.go"), content);
        assert!(
            findings.is_empty(),
            "流拷贝（无文件打开）应豁免，got {}",
            findings.len()
        );
    }

    #[test]
    fn test_go_io_copy_exempted_for_create_temp() {
        // 负例：os.CreateTemp 是良性临时文件，不计入共现
        let content = r#"package main

func extract(zipFile io.Reader) error {
	f, err := os.CreateTemp("", "tmpzip.*.zip")
	if err != nil {
		return err
	}
	_, err = io.Copy(f, zipFile)
	return err
}
"#;
        let scanner = RuleScanner::new(vec![mk_go_io_copy_rule(true)]);
        let findings = scanner.scan_file_sync(&PathBuf::from("a.go"), content);
        assert!(
            findings.is_empty(),
            "CreateTemp+io.Copy 应豁免，got {}",
            findings.len()
        );
    }

    #[test]
    fn test_go_io_copy_exempted_when_open_in_other_func() {
        // 负例：文件打开在另一函数（跨函数链），共现式不做函数间关联
        let content = r#"package main

func open(path string) (*os.File, error) {
	return os.Create(path)
}

func copyTo(f *os.File, r io.Reader) error {
	_, err := io.Copy(f, r)
	return err
}
"#;
        let scanner = RuleScanner::new(vec![mk_go_io_copy_rule(true)]);
        let findings = scanner.scan_file_sync(&PathBuf::from("a.go"), content);
        assert!(
            findings.is_empty(),
            "跨函数文件打开不应计入共现，got {}",
            findings.len()
        );
    }

    #[test]
    fn test_go_io_copy_flag_off_keeps_finding() {
        // 对照：规则字段关闭时保持旧行为（向后兼容）
        let content = r#"package main

func handler(w http.ResponseWriter, f *os.File) {
	io.Copy(w, f)
}
"#;
        let scanner = RuleScanner::new(vec![mk_go_io_copy_rule(false)]);
        let findings = scanner.scan_file_sync(&PathBuf::from("a.go"), content);
        assert_eq!(findings.len(), 1, "字段关闭时保持旧行为");
    }

    #[test]
    fn test_compile_rule_regex_inline_flags() {
        // Rust regex 支持 (?i)/(?m)/(?s) inline flag——compile_rule_regex 不应破坏它们
        let re = compile_rule_regex(r"(?m)^foo").expect("compile (?m)");
        assert!(re.is_match("abc\nfoo"));
        let re2 = compile_rule_regex(r"(?i)FOO").expect("compile (?i)");
        assert!(re2.is_match("foo"));
        let re3 = compile_rule_regex(r"(?s)a.b").expect("compile (?s)");
        assert!(re3.is_match("a\nb"));
        let re4 = compile_rule_regex(r"^func\s+").expect("compile plain");
        assert!(re4.is_match("func bar"));
    }

    #[test]
    fn test_missing_authorization_func_scope() {
        // 漏洞版：资源操作函数体内无授权关键字 → 应命中
        let vuln = r#"package main
func (s *Server) UpdateAccount(w http.ResponseWriter, r *http.Request) {
    var req accountRequest
    json.NewDecoder(r.Body).Decode(&req)
    s.db.UpdateAccount(req)
    w.WriteHeader(200)
}
"#;
        let rule = Rule {
            id: "go-missing-authorization".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "go".to_string(),
            pattern: Some(r"(?m)^\s*func\s+(?:\([^)]*\)\s+)?\w*(?:Get|Delete|Update|Remove|Find|Edit|Modify|GetById|DeleteById|UpdateById)\w*\s*\([^)]*\)\s*\{".to_string()),
            patterns: None,
            query: None,
            cwe: Some("CWE-862".to_string()),
            sanitizers: vec!["user_id".to_string(), "currentuser".to_string()],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: true,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            references: None,
            remediation: None,
        };
        let scanner = RuleScanner::new(vec![rule]);
        let findings = scanner.scan_file_sync(&PathBuf::from("vuln.go"), vuln);
        assert!(!findings.is_empty(), "vuln.go 应命中 missing-authorization");

        // 修复版：函数体内有 user_id 校验 → 应豁免
        let fixed = r#"package main
func (s *Server) UpdateAccountFixed(w http.ResponseWriter, r *http.Request) {
    userID := c.GetString("user_id")
    if userID == "" {
        http.Error(w, "unauthorized", 401)
        return
    }
    s.db.UpdateAccount(req)
    w.WriteHeader(200)
}
"#;
        let rule2 = Rule {
            id: "go-missing-authorization".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "go".to_string(),
            pattern: Some(r"(?m)^\s*func\s+(?:\([^)]*\)\s+)?\w*(?:Get|Delete|Update|Remove|Find|Edit|Modify|GetById|DeleteById|UpdateById)\w*\s*\([^)]*\)\s*\{".to_string()),
            patterns: None,
            query: None,
            cwe: Some("CWE-862".to_string()),
            sanitizers: vec!["user_id".to_string(), "currentuser".to_string()],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: true,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            references: None,
            remediation: None,
        };
        let scanner2 = RuleScanner::new(vec![rule2]);
        let findings2 = scanner2.scan_file_sync(&PathBuf::from("fixed.go"), fixed);
        assert!(findings2.is_empty(), "fixed.go 应豁免 missing-authorization");
    }

    #[test]
    fn test_eval_pattern_excludes_angular_dollar_eval() {
        // 登记：AngularJS 的 $$eval(/$eval( 是框架作用域求值 API，
        // 不得命中 JS eval 代码注入规则；原生 eval( 仍须命中
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let scanner = RuleScanner::new(rules);
        let content = "scope.$$eval('a + b');\nscope.$eval('a + b');\neval(userInput);\n";
        let findings = scanner.scan_file_sync(&PathBuf::from("app.js"), content);
        let eval_hits: Vec<_> = findings
            .iter()
            .filter(|f| f.detector == "RegexRule: code-injection")
            .collect();
        assert_eq!(
            eval_hits.len(),
            1,
            "仅原生 eval( 应命中 code-injection: {:?}",
            eval_hits.iter().map(|f| f.line_start).collect::<Vec<_>>()
        );
        assert_eq!(eval_hits[0].line_start, 3);
    }

    /// Bun/Deno 运行时文件 sink：上传接口 Bun.write(dir + filename)
    /// 路径穿越任意写家族；紧锚点（req./filename 等）防宽松词回归
    #[test]
    fn test_path_traversal_bun_deno_sinks() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == "path-traversal")
            .expect("path-traversal 规则应存在")
            .clone();
        let scanner = RuleScanner::new(vec![rule]);

        // 正例 1：Bun.write 拼接请求体文件名（真实 CVE 形态）→ 命中
        let bun_vuln = "export async function upload(req: Request) {\n  const name = req.body.name;\n  await Bun.write(uploadDir + req.body.name, data);\n}";
        let f1 = scanner.scan_file_sync(&PathBuf::from("upload.js"), bun_vuln);
        assert!(!f1.is_empty(), "Bun.write(req.body.name) 应命中 path-traversal");

        // 正例 2：Deno.writeTextFile 拼接 query 参数 → 命中
        let deno_vuln = "await Deno.writeTextFile(dir + params.filename, body);";
        let f2 = scanner.scan_file_sync(&PathBuf::from("serve.js"), deno_vuln);
        assert!(!f2.is_empty(), "Deno.writeTextFile(params.filename) 应命中 path-traversal");

        // 负例 1：sanitize 净化形态（sanitizers 窗口豁免 + 无锚点词）→ 不命中
        let sanitized = "await Bun.write(join(dir, sanitize(name)), data);";
        let f3 = scanner.scan_file_sync(&PathBuf::from("fixed.js"), sanitized);
        assert!(f3.is_empty(), "sanitize 净化形态应豁免: {:?}", f3.len());

        // 负例 2：静态字面量路径（无用户输入锚点）→ 不命中
        let static_path = "await Bun.write(\"dist/index.html\", html);";
        let f4 = scanner.scan_file_sync(&PathBuf::from("build.js"), static_path);
        assert!(f4.is_empty(), "静态字面量路径不应命中: {:?}", f4.len());
    }

    /// 文件移动/复制 sink（历史漏检根因：文件移动/复制未建模）：
    /// fs.rename/fs.copyFile 的 dst（第二参数）为用户路径形态；
    /// src（第一参数）参数序约束防 multiparty 临时文件误报
    #[test]
    fn test_path_traversal_rename_copy_sinks() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == "path-traversal")
            .expect("path-traversal 规则应存在")
            .clone();
        let scanner = RuleScanner::new(vec![rule]);

        // 正例 1：真实形态——dst = path.join(serverpath, 未清洗文件名)
        let mesh_vuln = "function handleUploadFileBatch(req, res) {\n  const ftarget = getRandomPassword() + '-' + file.originalFilename;\n  fs.rename(tmpPath, path.join(serverpath, ftarget), cb);\n}";
        let f1 = scanner.scan_file_sync(&PathBuf::from("webserver.js"), mesh_vuln);
        assert!(
            !f1.is_empty(),
            "fs.rename dst=path.join(用户文件名) 应命中 path-traversal"
        );

        // 正例 2：copyFile 第二参数直接为请求体文件名 → 命中
        let copy_vuln = "fs.copyFile(src, uploadDir + req.body.filename, cb);";
        let f2 = scanner.scan_file_sync(&PathBuf::from("upload.js"), copy_vuln);
        assert!(!f2.is_empty(), "fs.copyFile(req.body.filename) 应命中");

        // 正例 3：Python os.rename dst 为请求参数 → 命中
        let py_vuln = "os.rename(tmp, os.path.join(UPLOAD_DIR, request.files['f'].filename))";
        let f3 = scanner.scan_file_sync(&PathBuf::from("upload.py"), py_vuln);
        assert!(!f3.is_empty(), "os.rename 用户 dst 应命中");

        // 正例 4：Go os.Rename 第二参数为用户路径 → 命中
        let go_vuln = "os.Rename(tmp, filepath.Join(uploadDir, r.FormValue(\"name\")))";
        let f7 = scanner.scan_file_sync(&PathBuf::from("upload.go"), go_vuln);
        assert!(!f7.is_empty(), "os.Rename 用户 dst 应命中");

        // 负例 1：src 参数含用户输入但 dst 为常量（参数序约束）→ 不命中
        let src_only = "fs.rename(req.body.src, \"backup.db\", cb);";
        let f4 = scanner.scan_file_sync(&PathBuf::from("backup.js"), src_only);
        assert!(
            f4.is_empty(),
            "仅 src 用户可控不应命中（dst 语义区分）: {:?}",
            f4.len()
        );

        // 负例 2：dst 经 path.basename 净化 → 豁免
        let sanitized = "fs.rename(tmp, path.join(dir, path.basename(name)), cb);";
        let f5 = scanner.scan_file_sync(&PathBuf::from("fixed.js"), sanitized);
        assert!(f5.is_empty(), "path.basename 净化形态应豁免: {:?}", f5.len());

        // 负例 3：静态字面量 dst → 不命中
        let static_dst = "fs.copyFile(src, \"/var/backups/snap.db\");";
        let f6 = scanner.scan_file_sync(&PathBuf::from("snap.js"), static_dst);
        assert!(f6.is_empty(), "静态字面量 dst 不应命中: {:?}", f6.len());
    }

    /// Prisma $queryRawUnsafe 原始 SQL 直插（真实形态补入）：
    /// 模板字面量/拼接形态命中；$queryRaw tagged-template 参数化豁免
    #[test]
    fn test_prisma_queryraw_injection() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == "js-prisma-queryraw-injection")
            .expect("js-prisma-queryraw-injection 规则应存在")
            .clone();
        let scanner = RuleScanner::new(vec![rule]);

        // 正例 1：真实形态——symbols.join 直插（漏洞版本）
        let vuln = "const rows = await prisma.$queryRawUnsafe(`SELECT * FROM \"AssetProfile\" WHERE symbol IN (${symbols.join(',')})`);";
        let f1 = scanner.scan_file_sync(&PathBuf::from("data-provider.service.ts"), vuln);
        assert!(!f1.is_empty(), "$queryRawUnsafe 模板插值应命中");
        // 嵌套括号形态不得被 const-args 降级（rfind('(') 错位误判字面量）
        assert_eq!(
            f1[0].severity, "high",
            "嵌套括号模板字面量应保持 high（skip_likely_fp）: {:?}",
            f1[0].reasoning_hint
        );

        // 正例 2：模板插值直插
        let vuln2 = "await prisma.$queryRawUnsafe(`UPDATE users SET name = '${req.body.name}'`);";
        let f2 = scanner.scan_file_sync(&PathBuf::from("update.js"), vuln2);
        assert!(!f2.is_empty(), "$queryRawUnsafe req.body 插值应命中");

        // 负例 1：$queryRaw 参数化形态（修复版）→ 豁免
        let fixed = "const rows = await prisma.$queryRaw`SELECT * FROM \"AssetProfile\" WHERE symbol IN (${Prisma.join(symbols)})`;";
        let f3 = scanner.scan_file_sync(&PathBuf::from("data-provider.service.ts"), fixed);
        assert!(f3.is_empty(), "$queryRaw 参数化形态应豁免: {:?}", f3.len());

        // 负例 2：常量直插（无插值/无用户锚点）→ 不命中
        let const_query = "await prisma.$queryRawUnsafe(`SELECT COUNT(*) FROM users`);";
        let f4 = scanner.scan_file_sync(&PathBuf::from("count.js"), const_query);
        assert!(f4.is_empty(), "常量查询不应命中: {:?}", f4.len());
    }

    /// 客户端模板裸插提示（历史漏检盲区：客户端模板拼接）：
    /// mustache 三花 / EJS <%- / Vue v-html 低置信 XSS 提示
    #[test]
    fn test_client_template_bare_insert() {
        let rules = crate::rules::embedded::load_embedded_pattern_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == "client-template-bare-insert")
            .expect("client-template-bare-insert 规则应存在")
            .clone();
        let scanner = RuleScanner::new(vec![rule]);

        // 正例 1：mustache 三花裸插（同族——template-book-result 全字段裸插）
        let hbs = "<script type=\"text/template\">\n<a href=\"{{url}}\">{{{title}}}</a>\n</script>";
        let f1 = scanner.scan_file_sync(&PathBuf::from("book_edit.html"), hbs);
        assert!(!f1.is_empty(), "三花裸插应命中");

        // 正例 2：EJS <%- 裸插
        let ejs = "<div><%- userHtml %></div>";
        let f2 = scanner.scan_file_sync(&PathBuf::from("view.html"), ejs);
        assert!(!f2.is_empty(), "<%- %> EJS 裸插应命中");

        // 正例 3：Vue v-html 绑定
        let vue = "<p v-html=\"post.body\"></p>";
        let f3 = scanner.scan_file_sync(&PathBuf::from("Post.html"), vue);
        assert!(!f3.is_empty(), "v-html 绑定应命中");

        // 负例 1：双花转义形态不命中
        let escaped = "<p>{{ title }}</p>";
        let f4 = scanner.scan_file_sync(&PathBuf::from("safe.html"), escaped);
        assert!(f4.is_empty(), "{{ }} 转义形态不应命中: {:?}", f4.len());

        // 负例 2：EJS 转义形态 <%= %> 不命中
        let ejs_safe = "<p><%= user.name %></p>";
        let f5 = scanner.scan_file_sync(&PathBuf::from("view.html"), ejs_safe);
        assert!(f5.is_empty(), "<%= %> EJS 转义形态不应命中: {:?}", f5.len());
    }

    #[test]
    fn test_expand_c_object_macros_keeps_lines() {
        let src = "#define SYSTEM system
int main(void) {
  SYSTEM(\"ls\");
  return 0;
}
";
        let expanded = maybe_expand_c_object_macros(src, "c");
        assert_eq!(expanded.lines().count(), src.lines().count());
        assert!(expanded.contains("system(\"ls\")"));
        // 非 C 文件不展开
        let unchanged = maybe_expand_c_object_macros(src, "js");
        assert_eq!(unchanged, src);
    }

    #[test]
    fn test_replace_c_macro_ident_word_boundary() {
        assert_eq!(
            replace_c_macro_ident("SYSTEM(\"ls\")", "SYSTEM", "system"),
            "system(\"ls\")"
        );
        assert_eq!(
            replace_c_macro_ident("MY_SYSTEM(\"ls\")", "SYSTEM", "system"),
            "MY_SYSTEM(\"ls\")"
        );
    }

    /// 已编译扫描器缓存：同一规则集复用同一实例，规则内容变化必须重新编译。
    #[test]
    fn test_cached_scanner_reuses_compiled_rules() {
        let rule = || Rule {
            id: "cache-probe".to_string(),
            name: "t".to_string(),
            description: "t".to_string(),
            severity: crate::rules::model::Severity::High,
            language: "python".to_string(),
            pattern: Some(r"eval\(".to_string()),
            patterns: None,
            query: None,
            cwe: Some("CWE-95".to_string()),
            sanitizers: vec![],
            sanitizer_file_scope: false,
            sanitizer_match: SanitizerMatch::Any,
            once_per_file: false,
            exclude_string_literals: false,
            sanitizer_include_chain: false,
            php_bare_call_only: false,
            sanitizer_after_lines: 0,
            sanitizer_before_lines: 0,
            go_io_copy_requires_open_file: false,
            auth_check_in_func: false,
            skip_likely_fp: false,
            dead_sanitizer_patterns: vec![],
            require_sig_tokens: vec![],
            prefilter: vec![],
            category: None,
            owasp: None,
            remediation: None,
            references: None,
        };

        clear_scanner_cache();
        let first = cached_scanner(vec![rule()]);
        let second = cached_scanner(vec![rule()]);
        assert!(Arc::ptr_eq(&first, &second), "同一规则集应复用同一编译结果");
        assert_eq!(scanner_cache_len(), 1);

        // 规则内容变化 → 指纹变化 → 重新编译
        let mut changed = rule();
        changed.pattern = Some(r"exec\(".to_string());
        let third = cached_scanner(vec![changed]);
        assert!(!Arc::ptr_eq(&first, &third), "规则内容变化必须重新编译");
        assert_eq!(scanner_cache_len(), 2);

        clear_scanner_cache();
        assert_eq!(scanner_cache_len(), 0);
    }
}

fn rule_matches_extension(language: &str, extension: &str) -> bool {
    match language.to_lowercase().as_str() {
        "python" => extension == "py",
        "javascript" | "typescript" => {
            ["js", "jsx", "ts", "tsx", "mjs", "cjs", "vue"].contains(&extension)
        }
        "rust" => extension == "rs",
        "go" => extension == "go",
        "java" => extension == "java",
        "c" => extension == "c" || extension == "h",
        "cpp" => ["cpp", "hpp", "cc", "cxx"].contains(&extension),
        "all" | "*" => true,
        _ => language.eq_ignore_ascii_case(extension),
    }
}
