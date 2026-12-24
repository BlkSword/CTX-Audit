// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 捕获参数污点源的显式人工确认（taint-confirmation/v1）。
//!
//! `AstTaintAnalyzer` 对匿名内部类/回调体捕获的外层参数只给推测性 source：
//! `(callback param)` → severity 降一档。这里为“人已把来源链对到 HTTP 入口”
//! 的少数命中提供可审计的恢复途径，而不是把同族推测性源整体升档：
//! 确认记录必须带审阅者、依据、来源链文字与可定位的源码锚点；引擎逐条校验
//! 锚点文本、捕获作用域和 finding 绑定，全部通过后才把该条 finding 恢复一档
//! 并挂上 `taint_confirmation` 证据。引擎没有替代人工证明来源可达，也不把
//! 该命中叫“动态已验证”。
//!
//! 约定：项目根下 `.ctx-audit/taint-confirmations.json`（缺省/损坏/版本不符即忽略）。
//! schema: `{"schema":"taint-confirmation/v1","confirmations":[record...]}`。

use super::Finding;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

/// 确认记录文件（相对项目根）。
pub const TAINT_CONFIRMATIONS_REL: &str = ".ctx-audit/taint-confirmations.json";
/// 确认记录版本。未知版本整份忽略，不做向下兼容猜测。
pub const TAINT_CONFIRMATIONS_SCHEMA: &str = "taint-confirmation/v1";

/// 源码锚点：人类指出的来源链/捕获点，引擎验证该行仍含这段文本。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaintConfirmationAnchor {
    /// 项目根相对路径。
    pub file: String,
    /// 1-based 行号。
    pub line: usize,
    /// 该行应有的一段原文（单行，比较时折叠空白）。
    pub excerpt: String,
    /// entry（HTTP 映射声明）| flow（携带参数名的调用/赋值）| sink | capture。
    pub role: String,
}

/// 一条人工确认：把某个回调捕获参数绑定到明确列出的来源链。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintConfirmationRecord {
    /// 确认 ID（同一文件内唯一）。
    pub id: String,
    /// 捕获该参数的文件（项目根相对路径）。
    pub file: String,
    /// 嵌套回调/匿名类函数声明的起始行（1-based，与 AST FunctionBody.start_line 一致）。
    pub callback_line: usize,
    /// 被捕获的外层方法形参名。
    pub param: String,
    /// finding 的源行号（回调体内使用该形参的行）。
    pub source_line: usize,
    /// finding 的汇行号（与 AstTaintScanner finding 的 line_end 精确绑定）。
    pub sink_line: usize,
    /// finding 的漏洞类型名（如 Log Injection）。
    pub vuln_type: String,
    /// 审阅者标识（非空）。
    pub reviewer: String,
    /// 确认依据（非空，写清为何该参数来自外部输入、路径未净化）。
    pub basis: String,
    /// 可选确认时间（仅留痕，不参与排序）。
    #[serde(default)]
    pub confirmed_at: Option<String>,
    /// 来源链文字说明（至少两条非空，按入口到捕获点顺序）。
    #[serde(default)]
    pub origin: Vec<String>,
    /// 源码锚点（至少两条；含 entry 与携带该参名或 getter 的 flow 锚点）。
    #[serde(default)]
    pub anchors: Vec<TaintConfirmationAnchor>,
}

#[derive(Debug, Deserialize)]
struct TaintConfirmationFile {
    #[serde(default)]
    schema: String,
    #[serde(default)]
    confirmations: Vec<TaintConfirmationRecord>,
}

/// 挂到 Finding 上的确认证据（序列化进 JSON；未确认的 finding 不带该字段）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintConfirmationEvidence {
    /// 固定为 taint-confirmation/v1。
    pub schema: String,
    /// 生效的确认记录 ID。
    pub id: String,
    /// 审阅者。
    pub reviewer: String,
    /// 确认依据。
    pub basis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<String>,
    /// 人工声明的来源链（原样保留）。
    pub origin: Vec<String>,
    /// 通过的锚点数（等于记录中的锚点数才生效）。
    pub anchors_verified: usize,
    /// 锚点角色集合（去重排序）。
    pub anchor_roles: Vec<String>,
    /// 引擎实际做过的校验（作用域/绑定/锚点）；不是人工声明。
    pub engine_checks: Vec<String>,
    /// 应用确认前的严重度。
    pub severity_before: String,
    /// 应用确认后的严重度。
    pub severity_after: String,
    /// 口径说明：人工确认只核定来源归属，不等于动态验证。
    pub note: String,
}

fn normalize_rel(raw: &str) -> Option<String> {
    let s = raw.trim().replace('\\', "/");
    if s.is_empty() || s.starts_with('/') || s.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in s.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn finding_rel(file: &str, root: &Path) -> Option<String> {
    let p = Path::new(file);
    if !p.is_absolute() {
        return normalize_rel(file);
    }
    for base in [root.to_path_buf(), root.canonicalize().unwrap_or_else(|_| root.to_path_buf())] {
        if let Ok(rel) = p.strip_prefix(&base) {
            if let Some(r) = normalize_rel(&rel.to_string_lossy()) {
                return Some(r);
            }
        }
    }
    if let (Ok(pc), Ok(rc)) = (p.canonicalize(), root.canonicalize()) {
        if let Ok(rel) = pc.strip_prefix(&rc) {
            return normalize_rel(&rel.to_string_lossy());
        }
    }
    None
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// 标识符边界匹配（避免 username 命中 usernameX）。
fn mentions_ident(text: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let needle = ident.as_bytes();
    let mut start = 0usize;
    while let Some(pos) = text[start..].find(ident) {
        let idx = start + pos;
        let end = idx + needle.len();
        let before_ok = idx == 0 || {
            let c = bytes[idx - 1] as char;
            !(c.is_alphanumeric() || c == '_' || c == '$')
        };
        let after_ok = end >= bytes.len() || {
            let c = bytes[end] as char;
            !(c.is_alphanumeric() || c == '_' || c == '$')
        };
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn read_anchor_line(root: &Path, rel: &str, line: usize) -> Result<String, String> {
    let full = root.join(rel);
    let content = std::fs::read_to_string(&full).map_err(|e| format!("读取锚点文件 {} 失败: {e}", rel))?;
    let actual = content
        .lines()
        .nth(line.saturating_sub(1))
        .ok_or_else(|| format!("锚点行越界: {}:{}", rel, line))?;
    Ok(collapse_ws(actual))
}

/// 校验全部锚点与“外部 entry + 外部 flow”最低证据面，返回锚点文本（给 AST 作用域校验复用）。
fn verify_anchors(
    root: &Path,
    rec: &TaintConfirmationRecord,
) -> Result<(Vec<String>, Vec<String>), String> {
    if rec.anchors.len() < 2 {
        return Err("锚点少于 2 条".to_string());
    }
    let mut roles = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut entries = 0usize;
    let mut flows = 0usize;
    let mut lines = Vec::new();
    for a in &rec.anchors {
        let role = a.role.trim();
        if !matches!(role, "entry" | "flow" | "sink" | "capture") {
            return Err(format!("未知锚点角色 {role:?}"));
        }
        let rel = normalize_rel(&a.file).ok_or_else(|| format!("锚点路径不合法: {}", a.file))?;
        if a.line == 0 {
            return Err(format!("锚点行号为 0: {rel}"));
        }
        let excerpt = collapse_ws(&a.excerpt);
        if excerpt.is_empty() || excerpt.chars().count() > 240 {
            return Err(format!("锚点摘录为空或过长: {rel}:{}", a.line));
        }
        let actual = read_anchor_line(root, &rel, a.line)?;
        if !actual.contains(&excerpt) {
            return Err(format!("锚点文本不匹配: {rel}:{} 期望含 {:?}", a.line, excerpt));
        }
        if role == "entry" {
            if !actual.contains("Mapping(") {
                return Err(format!("entry 锚点须指向 HTTP 映射声明行: {rel}:{}", a.line));
            }
            entries += 1;
        }
        if role == "flow" {
            let p = rec.param.trim();
            // 变量直用或 DTO/Token getter 命名（如 username 的 getUsername()）都算携带该参。
            let mut getter = String::from("get");
            let mut chars = p.chars();
            if let Some(first) = chars.next() {
                getter.push(first.to_ascii_uppercase());
                getter.extend(chars);
            }
            getter.push('(');
            if !mentions_ident(&actual, p) && !actual.contains(&getter) {
                return Err(format!("flow 锚点行未携带参数 {p}（或 getter）: {rel}:{}", a.line));
            }
            flows += 1;
        }
        roles.insert(role.to_string());
        files.insert(rel);
    }
    if entries == 0 {
        return Err("缺少 entry 锚点（HTTP 映射声明）".to_string());
    }
    if flows == 0 {
        return Err("缺少携带该参数名或 getter 的 flow 锚点".to_string());
    }
    if files.is_empty() {
        return Err("至少需要一个源码锚点文件".to_string());
    }
    lines.push(format!("anchors_verified={} (roles={})", rec.anchors.len(), roles.iter().cloned().collect::<Vec<_>>().join("+")));
    Ok((roles.into_iter().collect(), lines))
}

/// 重新解析捕获文件，验证：回调函数起始行与记录一致、源/汇行位于该回调体、
/// 外层方法确实声明了该形参、源行确实以标识符边界使用该参数。只支持既有 Java/Kotlin 语法族。
fn verify_capture_scope(
    root: &Path,
    rec: &TaintConfirmationRecord,
    capture_rel: &str,
) -> Result<Vec<String>, String> {
    let ext = Path::new(capture_rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(ext.as_str(), "java" | "kt" | "kts") {
        return Err("捕获文件不是 Java/Kotlin".to_string());
    }
    let param = rec.param.trim();
    if param.is_empty() {
        return Err("参名为空".to_string());
    }
    let full = root.join(capture_rel);
    let content = std::fs::read_to_string(&full).map_err(|e| format!("读取捕获文件 {capture_rel} 失败: {e}"))?;
    let lines: Vec<&str> = content.lines().collect();
    if rec.callback_line == 0 || rec.source_line == 0 || rec.sink_line == 0 {
        return Err("行号不得为 0".to_string());
    }
    if rec.source_line > rec.sink_line {
        return Err("source_line 在 sink_line 之后".to_string());
    }
    if lines.len() < rec.sink_line {
        return Err("源/汇行号越界".to_string());
    }
    if !mentions_ident(lines[rec.source_line - 1], param) {
        return Err(format!("源行未以标识符边界使用参数 {param}"));
    }
    let (functions, _assignments, _calls) = crate::ast::parser::with_thread_local_parser(|p| {
        p.extract_all_for_taint(&full, &content)
    });
    let callback = functions
        .iter()
        .find(|f| {
            f.start_line == rec.callback_line
                && rec.source_line >= f.start_line
                && rec.source_line <= f.end_line
                && rec.sink_line >= f.start_line
                && rec.sink_line <= f.end_line
        })
        .ok_or_else(|| format!("未找到起始于第 {} 行且覆盖源/汇行的回调函数", rec.callback_line))?;
    let outer = functions
        .iter()
        .find(|f| {
            f.start_line < callback.start_line
                && f.end_line >= callback.end_line
                && (f.params.iter().any(|p| p.as_str() == param)
                    || f.typed_params.iter().any(|p| p.name == param))
        })
        .ok_or_else(|| format!("未找到声明形参 {param} 且包围该回调的外层方法"))?;
    if outer.name == callback.name {
        return Err("外层方法名与回调函数名相同，拒绝作为捕获作用域".to_string());
    }
    let mut checks = Vec::new();
    checks.push(format!(
        "callback_scope={}@{}-{}; outer={}@{}; declared_param={}",
        callback.name, callback.start_line, callback.end_line, outer.name, outer.start_line, param
    ));
    checks.push("source_line_uses_param_with_identifier_boundary=true".to_string());
    checks.push("finding_binding=file+param+source_line+sink_line+vuln_type".to_string());
    Ok(checks)
}

fn finding_matches(
    f: &Finding,
    root: &Path,
    capture_rel: &str,
    rec: &TaintConfirmationRecord,
) -> bool {
    if f.taint_confirmation.is_some() {
        return false;
    }
    if !f.detector.starts_with("AstTaintScanner") {
        return false;
    }
    if f.file_role.as_deref() != Some("production") {
        return false;
    }
    if f.severity_original.is_some() || !f.severity_downgraded_by.is_empty() {
        return false;
    }
    if f.vuln_type != rec.vuln_type || f.line_start != rec.source_line || f.line_end != rec.sink_line {
        return false;
    }
    if finding_rel(&f.file_path, root).as_deref() != Some(capture_rel) {
        return false;
    }
    let label = format!("{} (callback param)", rec.param.trim());
    let hint = f.reasoning_hint.as_deref().unwrap_or("");
    if !hint.contains(&label) && !f.description.contains(&label) {
        return false;
    }
    true
}

fn restore_one_step(severity: &str) -> String {
    match severity {
        "info" => "low".to_string(),
        "low" => "medium".to_string(),
        other => other.to_string(),
    }
}

/// 对已产出的 findings 应用项目内的显式人工确认。
///
/// 缺省没有确认文件时是 no-op；不可解析/版本不符时整份忽略；每条记录须通过
/// 非空审阅者/依据、至少两条来源链说明、全部锚点文本匹配、外部 entry/flow 锚点、
/// AST 捕获作用域与 finding 精确绑定。任一不满足只跳过该记录，不改 finding。
/// 命中后仅撤销推测性源的那一档降级（info→low、low→medium），其它降档留痕
/// （`severity_original` / `severity_downgraded_by` 非空）的 finding 不参与。
pub fn apply_taint_confirmations(findings: &mut [Finding], project_path: &Path) {
    let confirm_path = project_path.join(TAINT_CONFIRMATIONS_REL);
    let Ok(text) = std::fs::read_to_string(&confirm_path) else {
        return;
    };
    let parsed: TaintConfirmationFile = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("污点源确认文件不是合法 JSON，已忽略: {} ({e})", confirm_path.display());
            return;
        }
    };
    if parsed.schema != TAINT_CONFIRMATIONS_SCHEMA {
        tracing::warn!(
            "污点源确认文件 schema {:?} 不受支持（需要 {}），已忽略",
            parsed.schema, TAINT_CONFIRMATIONS_SCHEMA
        );
        return;
    }
    let mut seen_ids: HashSet<String> = HashSet::new();
    for rec in &parsed.confirmations {
        let id = rec.id.trim().to_string();
        if id.is_empty() || id.len() > 128 || !seen_ids.insert(id.clone()) {
            tracing::warn!("忽略重复或非法 id 的污点源确认记录");
            continue;
        }
        if rec.reviewer.trim().is_empty() || rec.basis.trim().is_empty() {
            tracing::warn!("污点源确认记录 {id} 缺少 reviewer/basis，已忽略");
            continue;
        }
        if rec.origin.len() < 2 || rec.origin.iter().any(|s| s.trim().is_empty()) {
            tracing::warn!("污点源确认记录 {id} 的来源链说明不足两条，已忽略");
            continue;
        }
        let Some(capture_rel) = normalize_rel(&rec.file) else {
            tracing::warn!("污点源确认记录 {id} 的文件路径不合法，已忽略");
            continue;
        };
        // sink/capture 不是最低要求（捕获作用域由引擎重解析），但不会因此跳过。
        let (roles, anchor_checks) = match verify_anchors(project_path, rec) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("污点源确认记录 {id} 锚点校验未通过，已忽略: {e}");
                continue;
            }
        };
        let mut engine_checks = match verify_capture_scope(project_path, rec, &capture_rel) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("污点源确认记录 {id} 捕获作用域校验未通过，已忽略: {e}");
                continue;
            }
        };
        engine_checks.extend(anchor_checks);
        let anchors_verified = rec.anchors.len();
        for f in findings.iter_mut() {
            if !finding_matches(f, project_path, &capture_rel, rec) {
                continue;
            }
            let before = f.severity.clone();
            let after = restore_one_step(&before);
            f.severity = after.clone();
            f.taint_confirmation = Some(TaintConfirmationEvidence {
                schema: TAINT_CONFIRMATIONS_SCHEMA.to_string(),
                id: id.clone(),
                reviewer: rec.reviewer.trim().to_string(),
                basis: rec.basis.trim().to_string(),
                confirmed_at: rec.confirmed_at.clone(),
                origin: rec.origin.clone(),
                anchors_verified,
                anchor_roles: roles.clone(),
                engine_checks: engine_checks.clone(),
                severity_before: before,
                severity_after: after,
                note: "人工确认核定来源归属（HTTP 入口→捕获参数）；引擎仅校验锚点文本与捕获作用域，不等于动态验证或漏洞最终判决".to_string(),
            });
            tracing::info!(
                "[TaintConfirmation] {} applied: {}:{} source param username -> {} (reviewer={}, anchors={})",
                id, capture_rel, rec.source_line, rec.param, rec.reviewer, anchors_verified
            );
            break;
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    // `serde_json::Value` 在测试里用于篡改确认记录字段。

    fn lines_of(code: &str, needle: &str) -> Vec<usize> {
        code.lines()
            .enumerate()
            .filter(|(_, l)| l.contains(needle))
            .map(|(i, _)| i + 1)
            .collect()
    }

    const FACTORY: &str = r#"package demo;
import java.util.TimerTask;
public class CaptureFactory {
    private static final Logger auditLogger = LoggerFactory.getLogger("audit");
    public static TimerTask recordLogin(final String username, final String status) {
        return new TimerTask() {
            @Override
            public void run() {
                StringBuilder s = new StringBuilder();
                s.append(LogUtils.getBlock(username));
                auditLogger.info(s.toString());
            }
        };
    }
}
"#;

    const FLOW: &str = r#"package demo;
import javax.servlet.http.HttpServletRequest;
public class CaptureFlow {
    @PostMapping("/login")
    public String login(HttpServletRequest request) {
        String username = request.getParameter("username");
        return doLogin(username);
    }
    private String doLogin(String username) {
        CaptureFactory.recordLogin(username, "fail");
        return username;
    }
}
"#;

    fn setup(case: &str) -> (std::path::PathBuf, Value, String, String) {
        let root = std::env::temp_dir().join(format!("ctx-tconf-{}-{}", std::process::id(), case));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("src/main/java/demo");
        std::fs::create_dir_all(&src).unwrap();
        let factory = src.join("CaptureFactory.java");
        let flow = src.join("CaptureFlow.java");
        let src_line = lines_of(FACTORY, "LogUtils.getBlock(username)")[0];
        // Raw string 的第一个文本行（package demo;）就是第 1 行；@Override 在第 7 行。
        assert_eq!(lines_of(FACTORY, "@Override"), vec![7], "fixture callback declaration starts at its @Override annotation");
        assert_eq!(lines_of(FACTORY, "public void run()"), vec![8]);
        assert_eq!(src_line, 10, "s.append(LogUtils.getBlock(username)); is fixture line 10");
        let entry_line = lines_of(FLOW, "@PostMapping")[0];
        let flow_line = lines_of(FLOW, "recordLogin(username")[0];
        // AstTaintScanner 的同一行代表汇是 getBlock（同源行），确认记录与 finding 的 line_end 精确绑定。
        let sink_line = src_line;
        std::fs::write(&factory, FACTORY).unwrap();
        std::fs::write(&flow, FLOW).unwrap();
        let rec = json!({
            "schema": "taint-confirmation/v1",
            "confirmations": [{
                "id": "TC-DEMO-1",
                "file": "src/main/java/demo/CaptureFactory.java",
                "callback_line": 7,
                "param": "username",
                "source_line": src_line,
                "sink_line": sink_line,
                "vuln_type": "Log Injection",
                "reviewer": "security-review@example.invalid",
                "basis": "HTTP request parameter flows through doLogin into captured username.",
                "origin": ["POST /login -> login(HttpServletRequest)", "doLogin(username) -> recordLogin(username,..)", "TimerTask.run captures username -> LogUtils.getBlock -> auditLogger.info"],
                "anchors": [
                    {"file": "src/main/java/demo/CaptureFlow.java", "line": entry_line, "excerpt": "@PostMapping(\"/login\")", "role": "entry"},
                    {"file": "src/main/java/demo/CaptureFlow.java", "line": flow_line, "excerpt": "CaptureFactory.recordLogin(username, \"fail\");", "role": "flow"},
                    {"file": "src/main/java/demo/CaptureFactory.java", "line": 10, "excerpt": "s.append(LogUtils.getBlock(username));", "role": "capture"}
                ]
            }]
        });
        let confirm_dir = root.join(".ctx-audit");
        std::fs::create_dir_all(&confirm_dir).unwrap();
        std::fs::write(confirm_dir.join("taint-confirmations.json"), rec.to_string()).unwrap();
        (root, rec, FACTORY.to_string(), FLOW.to_string())
    }

    fn fake_finding(root: &Path) -> Finding {
        Finding {
            detector: "AstTaintScanner".to_string(),
            file_path: root.join("src/main/java/demo/CaptureFactory.java").to_string_lossy().to_string(),
            line_start: 10,
            line_end: 10,
            vuln_type: "Log Injection".to_string(),
            severity: "low".to_string(),
            severity_original: None,
            severity_downgraded_by: vec![],
            file_role: Some("production".to_string()),
            reasoning_hint: Some("Taint flow: username (callback param) -> getBlock".to_string()),
            description: "Log Injection: username (callback param) -> getBlock".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn confirmed_capture_restores_one_severity_with_anchor_evidence() {
        let (root, _rec, _f, _g) = setup("positive");
        let f = fake_finding(&root);
        let mut fs = vec![f];
        apply_taint_confirmations(&mut fs, &root);
        let f = fs[0].clone();
        assert_eq!(f.severity, "medium", "confirmed captured param should restore low->medium: {:?}", f.taint_confirmation);
        let ev = f.taint_confirmation.as_ref().expect("confirmation evidence must be attached");
        assert_eq!(ev.id, "TC-DEMO-1");
        assert_eq!(ev.anchors_verified, 3);
        assert_eq!(ev.severity_before, "low");
        assert_eq!(ev.severity_after, "medium");
        assert_eq!(ev.anchor_roles, vec!["capture", "entry", "flow"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_or_tampered_anchor_leaves_finding_low() {
        let (root, rec, _f, _g) = setup("tamper");
        let mut bad = rec.clone();
        bad["confirmations"][0]["anchors"][0]["excerpt"] = json!("@PostMapping(\"/admin\")");
        std::fs::write(root.join(TAINT_CONFIRMATIONS_REL), bad.to_string()).unwrap();
        let mut fs = vec![fake_finding(&root)];
        apply_taint_confirmations(&mut fs, &root);
        assert_eq!(fs[0].severity, "low");
        assert!(fs[0].taint_confirmation.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_reviewer_or_basis_and_other_downgrades_are_rejected() {
        let (root, rec, _f, _g) = setup("reviewer");
        let mut bad = rec.clone();
        bad["confirmations"][0]["reviewer"] = json!("");
        std::fs::write(root.join(TAINT_CONFIRMATIONS_REL), bad.to_string()).unwrap();
        let mut fs = vec![fake_finding(&root)];
        apply_taint_confirmations(&mut fs, &root);
        assert_eq!(fs[0].severity, "low");
        std::fs::write(root.join(TAINT_CONFIRMATIONS_REL), rec.to_string()).unwrap();
        let mut other = fake_finding(&root);
        other.severity_original = Some("medium".to_string());
        other.severity_downgraded_by.push("db_roundtrip_selfwritten".to_string());
        let mut fs2 = vec![other];
        apply_taint_confirmations(&mut fs2, &root);
        assert_eq!(fs2[0].severity, "low");
        assert!(fs2[0].taint_confirmation.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unknown_schema_is_ignored() {
        let (root, rec, _f, _g) = setup("schema");
        let mut bad = rec.clone();
        bad["schema"] = json!("taint-confirmation/v2");
        std::fs::write(root.join(TAINT_CONFIRMATIONS_REL), bad.to_string()).unwrap();
        let mut fs = vec![fake_finding(&root)];
        apply_taint_confirmations(&mut fs, &root);
        assert_eq!(fs[0].severity, "low");
        assert!(fs[0].taint_confirmation.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 端到端：真实扫描路径对捕获参数只给低档推测性 finding；同一项目写入
    /// 锚点/作用域校验通过的确认记录后，重新跑扫描（post-pass）才恢复 low→medium
    /// 并挂 taint_confirmation。未确认、错误绑定均不能升档。
    #[test]
    fn end_to_end_scan_requires_valid_confirmation_to_restore() {
        let (root, _rec, _f, _g) = setup("e2e");
        let confirm_path = root.join(TAINT_CONFIRMATIONS_REL);
        let record = std::fs::read_to_string(&confirm_path).unwrap();
        std::fs::remove_file(&confirm_path).unwrap();
        let root_str = root.to_string_lossy().to_string();
        let mut opts = crate::scanner::ScanOptions::default();
        opts.enable_taint = true;
        opts.enable_cross_file = false;
        opts.include_tests = true;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let scan = || {
            rt.block_on(crate::scanner::scan_directory_deep_with_rules_progress(
                &root_str, None, None, None, Some(opts.clone()), None,
            ))
            .expect("scan fixture")
        };
        let base = scan();
        let base_hits: Vec<_> = base.findings.iter().filter(|f| f.detector.starts_with("AstTaintScanner") && f.vuln_type == "Log Injection").collect();
        assert!(!base_hits.is_empty(), "fixture must produce the captured-username log finding: {:?}", base.findings.iter().map(|f| (&f.detector, &f.vuln_type, f.line_start)).collect::<Vec<_>>());
        assert!(base_hits.iter().all(|f| f.severity == "low" && f.taint_confirmation.is_none()), "without confirmation the captured source must stay low: {:?}", base_hits.iter().map(|f| (&f.severity, &f.taint_confirmation)).collect::<Vec<_>>());
        std::fs::write(&confirm_path, record).unwrap();
        let confirmed = scan();
        let hits: Vec<_> = confirmed.findings.iter().filter(|f| f.detector.starts_with("AstTaintScanner") && f.vuln_type == "Log Injection").collect();
        assert!(!hits.is_empty(), "confirmed scan still has the finding");
        let ev = hits.iter().find_map(|f| f.taint_confirmation.as_ref());
        assert!(ev.is_some(), "valid confirmation must attach evidence: {:?}", hits.iter().map(|f| (&f.severity, &f.taint_confirmation)).collect::<Vec<_>>());
        assert!(hits.iter().any(|f| f.severity == "medium" && f.taint_confirmation.is_some()), "confirmed captured-param finding should restore one level: {:?}", hits.iter().map(|f| (&f.severity, &f.taint_confirmation)).collect::<Vec<_>>());
        // 其它 finding（例如普通规则命中）的处置：不因确认记录被批量升档/改动。
        let unchanged_others = confirmed.findings.iter().filter(|f| f.taint_confirmation.is_none() && !f.detector.starts_with("AstTaintScanner")).count();
        assert_eq!(unchanged_others, base.findings.iter().filter(|f| !f.detector.starts_with("AstTaintScanner")).count(), "non-taint findings unchanged");
        let _ = std::fs::remove_dir_all(&root);
    }
}