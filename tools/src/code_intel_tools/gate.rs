// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! PR 安全漂移闸门（gate/v1）。
//!
//! 输入 base / head 两棵源码树，输出"本次改动是否引入安全漂移"的判决：
//! - `new_unauthenticated_route`：新增/变更后未被鉴权覆盖的 HTTP 入口；
//! - `auth_regression`：既有入口从"被覆盖"变成"未覆盖"；
//! - `auth_config_regression`：声明式鉴权配置回退（覆盖路径被删 / 排除路径新增）；
//! - `guard_removed`：同一入口的链上守卫从有到无；
//! - `dangerous_sink_added`：新增的危险汇（且能连到入口）。
//!
//! 闸门只做"漂移"判定，不做漏洞定性：它不宣称 base 是安全的，只断言
//! "这次改动让原本受保护的路径变得不受保护 / 新增了可达的危险汇"。

use super::chain::{auth_map, collect_entries};
use super::chain_scan;
use super::index;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const GATE_SCHEMA: &str = "gate/v1";
const SENSITIVE_KINDS: [&str; 19] = [
    "exec",
    "eval",
    "deserialize",
    "reflect",
    "module_access",
    "template",
    "sql",
    "file_write",
    "jndi",
    "ssrf",
    // W2 链层新增的三类汇：此前闸门不认 ⇒ 新增 XXE/重定向/头注入汇不会被拦
    "xml_parse",
    "redirect",
    "header_injection",
    // W3 表达式/脚本执行类汇：SpEL、脚本引擎、OGNL、Groovy 与 jndi 同属"代码执行"面，
    // 漏认会让新增的表达式注入汇在闸门里静默通过。
    "spel",
    "script_engine",
    "ognl",
    "groovy",
    "classloader",
    // 2026-12-19：XSS 进链层（模板/前端非转义输出），闸门同步认它
    "xss",
];

fn fnv64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct AuthPatterns {
    include: BTreeSet<String>,
    exclude: BTreeSet<String>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    file_hash: BTreeMap<String, u64>,
    routes: BTreeMap<String, Value>,
    route_guards: BTreeMap<String, BTreeSet<String>>,
    route_auth: BTreeMap<String, String>,
    sinks: BTreeSet<(String, String)>,
    shown_sinks: BTreeSet<(String, String)>,
    linked_sinks: BTreeSet<(String, String)>,
    indirect_sinks: BTreeSet<(String, String)>,
    auth_patterns: BTreeMap<String, AuthPatterns>,
    /// 每条路由的方法级注解投影（"METHOD route" → {annotation_state, classification, ...}）；旧缓存反序列化缺失时为空。
    #[serde(default)]
    route_annotations: BTreeMap<String, Value>,
    /// 模板/前端 XSS 证据面投影（(file,line,sink,context) → tier）：供 PR 闸门识别“新增/回退 UI 强汇”。
    #[serde(default)]
    ui_candidates: BTreeSet<(String, u32, String, String)>,
    #[serde(default)]
    ui_tiers: BTreeMap<String, String>,
    /// 模板/前端动态 URL 绑定（th:href/th:src/:href/html_attr_concat 等）投影：供 PR 闸门识别 URL 证据面漂移。
    #[serde(default)]
    url_candidates: BTreeSet<(String, u32, String, String)>,
    #[serde(default)]
    url_tiers: BTreeMap<String, String>,
    chain_count: usize,
    shown_count: usize,
    /// 链的人工/动态复核投影（chain_id → 三层独立判定）：仅在 opt-in 的 reviewed_profile 口径下参与判定；
    /// 随快照缓存一起保存（版本盐 v8 起）；旧缓存反序列化缺失时由 serde default 补空，不改写 tier 或普通门禁判决。
    #[serde(default)]
    reviewed_chains: BTreeMap<String, Value>,
}

/// 模板/前端证据面（ui_sinks）轻量投影：
/// - `candidates/tiers`：xss 类候选（模板/前端 XSS 强汇），供 gate 判断新增/回退；
/// - `url_candidates/url_tiers`：url_binding 类候选（th:href/th:src/:href/html_attr_concat 等动态 URL 绑定），
///   含 heuristic（文件级弱守卫）→structural（url_scheme_unbounded）的 tier 迁移，供闸门识别 URL 证据面漂移。
#[derive(Default)]
struct UiProjection {
    candidates: BTreeSet<(String, u32, String, String)>,
    tiers: BTreeMap<String, String>,
    url_candidates: BTreeSet<(String, u32, String, String)>,
    url_tiers: BTreeMap<String, String>,
}

fn ui_evidence_projection(root: &Path) -> UiProjection {
    let mut out = UiProjection::default();
    if let Ok(v) = super::ui_sinks::ui_candidates_report(root, 0) {
        if let Some(items) = v["items"].as_array() {
            for it in items {
                let kind = it["kind"].as_str().unwrap_or("");
                if kind != "xss" && kind != "url_binding" {
                    continue;
                }
                let file = it["file"].as_str().unwrap_or("").to_string();
                let line = it["line"].as_u64().unwrap_or(0) as u32;
                let sink = it["sink"].as_str().unwrap_or("").to_string();
                let context = it["context"].as_str().unwrap_or("").to_string();
                let tier = it["evidence"]["tier"].as_str().unwrap_or("heuristic").to_string();
                let key = format!("{}:{}:{}:{}", file, line, sink, context);
                if kind == "xss" {
                    out.tiers.insert(key, tier);
                    out.candidates.insert((file, line, sink, context));
                } else {
                    out.url_tiers.insert(key, tier);
                    out.url_candidates.insert((file, line, sink, context));
                }
            }
        }
    }
    out
}

fn load_snapshot(root: &Path) -> Result<Snapshot, String> {
    let loaded = index::load_files(root);
    let id = index::build_id(&loaded.files);
    let auth = auth_map(root, &loaded.files, &id);
    let entries = collect_entries(&loaded.files, &id);
    let (mut chains, _stats) =
        chain_scan::candidates(&loaded.files, &entries, &auth, None, None, None, true, 0, Some(root));
    // 人工/动态复核记录只读核验：投影到快照用于可选的 --strict-reviewed；不改写任何 tier。
    let confirmation_summary = super::chain_confirmation::annotate_chains_with_reviews(root, &mut chains);

    let mut routes: BTreeMap<String, Value> = BTreeMap::new();
    let mut route_guards: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut route_auth: BTreeMap<String, String> = BTreeMap::new();
    let mut sinks: BTreeSet<(String, String)> = BTreeSet::new();
    let mut shown_sinks: BTreeSet<(String, String)> = BTreeSet::new();
    let mut linked_sinks: BTreeSet<(String, String)> = BTreeSet::new();
    let mut indirect_sinks: BTreeSet<(String, String)> = BTreeSet::new();

    for e in entries.iter() {
        let kind = e.get("entry_kind").and_then(|v| v.as_str()).unwrap_or("http");
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        if kind == "library_entry" || !route.starts_with('/') {
            continue;
        }
        let file = e.get("file").and_then(|v| v.as_str()).unwrap_or("");
        let line = e.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let handler_line = e
            .get("handler_line")
            .and_then(|v| v.as_u64())
            .unwrap_or(line as u64) as u32;
        let method = e
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("ANY")
            .to_string();
        let key = format!("{method} {route}");
        let label = auth
            .get(&(file.to_string(), line))
            .or_else(|| auth.get(&(file.to_string(), handler_line)))
            .cloned()
            .or_else(|| e.get("auth").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .unwrap_or_else(|| "unknown".to_string());
        route_auth.insert(key.clone(), label);
        routes.insert(
            key,
            json!({
                "file": file,
                "line": line,
                "handler_line": handler_line,
                "route": route,
                "method": method,
            }),
        );
    }

    for c in chains.iter() {
        let Some(entry) = c.get("entry") else { continue };
        if entry.is_null() {
            continue;
        }
        let route = entry.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let method = entry.get("method").and_then(|v| v.as_str()).unwrap_or("ANY");
        if route.starts_with('/') {
            let key = format!("{method} {route}");
            let gset = route_guards.entry(key).or_default();
            if let Some(gs) = c.get("guards").and_then(|v| v.as_array()) {
                for g in gs {
                    if let Some(k) = g.get("kind").and_then(|v| v.as_str()) {
                        gset.insert(k.to_string());
                    }
                }
            }
        }
        if let Some(sink) = c.get("sink") {
            if let (Some(f), Some(k)) = (
                sink.get("file").and_then(|v| v.as_str()),
                sink.get("kind").and_then(|v| v.as_str()),
            ) {
                sinks.insert((f.to_string(), k.to_string()));
                // 模板桥接链的渲染边是启发式（tier=heuristic、killed_at=reach），不冒充已连到入口的
                // linked_sink 让 --strict-sinks 直接阻断；模板 XSS 新增由 ui 证据面（可选 --strict-ui）报告。
                if c["evidence"]["template_chain"].as_bool() != Some(true) {
                    linked_sinks.insert((f.to_string(), k.to_string()));
                }
                let entry_auth = entry
                    .get("auth")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                // 只有“强鉴权证据”才压掉危险汇阻断：声明式配置/中间件/切面注解。
                // covered_by_internal_auth 是名字级启发式（helper 链），不能当作闸门放行理由，
                // 否则可能把未鉴权入口上的新增危险汇降级成 info（假安全）。
                let strong_covered = entry_auth.starts_with("covered_by_global_config")
                    || entry_auth.starts_with("covered_by_middleware")
                    || entry_auth.starts_with("covered_by_annotation");
                let gated = c.get("tier").and_then(|v| v.as_str()) == Some("shown")
                    && entry_auth != "not_applicable"
                    && !strong_covered;
                let steps = c.get("steps").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
                if gated {
                    if steps <= 3 {
                        shown_sinks.insert((f.to_string(), k.to_string()));
                    } else {
                        // 服务层/切面里的新增汇：链较长，先记为 info，避免把框架切面误判为阻断
                        indirect_sinks.insert((f.to_string(), k.to_string()));
                    }
                }
            }
        }
    }

    let mut file_hash = BTreeMap::new();
    for (p, c) in loaded.files.iter() {
        file_hash.insert(p.clone(), fnv64(c));
    }
    let auth_patterns = extract_auth_patterns(&loaded.files);
    // 方法级注解状态投影（与 authz permission_candidates 同源）：供 PR 闸门识别“注解被移除/新增”
    let route_annotations = super::routes::route_annotation_states(root, &loaded.files, &id);
    let ui_proj = ui_evidence_projection(root);

    Ok(Snapshot {
        file_hash,
        routes,
        route_guards,
        route_auth,
        sinks,
        shown_sinks,
        linked_sinks,
        indirect_sinks,
        auth_patterns,
        route_annotations,
        ui_candidates: ui_proj.candidates,
        ui_tiers: ui_proj.tiers,
        url_candidates: ui_proj.url_candidates,
        url_tiers: ui_proj.url_tiers,
        chain_count: chains.len(),
        shown_count: chains
            .iter()
            .filter(|c| c.get("tier").and_then(|v| v.as_str()) == Some("shown"))
            .count(),
        reviewed_chains: chain_review_projection(&chains, &confirmation_summary),
    })
}

/// 把每条链的独立复核判定收进快照（按 chain_id）；未命中人工/动态复核的链不入表。
fn chain_review_projection(chains: &[Value], summary: &Value) -> BTreeMap<String, Value> {
    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    for c in chains.iter() {
        let reviewed = c.get("reviewed_confirmed").and_then(|v| v.as_bool()).unwrap_or(false);
        let dynamic = c.get("dynamic_verified").and_then(|v| v.as_bool()).unwrap_or(false);
        // 只有生效的人工确认 / 动态验证才进入投影；rejected/likely 的记录不是确认，不参与 reviewed 口径。
        if !reviewed && !dynamic { continue; }
        let Some(cid) = c.get("chain_id").and_then(|v| v.as_str()) else { continue };
        let r = c.get("review");
        out.insert(cid.to_string(), json!({
            "reviewed_confirmed": reviewed,
            "dynamic_verified": dynamic,
            "confirmed_by_engine": c.get("confirmed_by_engine").and_then(|v| v.as_bool()).unwrap_or(false),
            "review_id": r.and_then(|r| r.get("id")).cloned().unwrap_or(Value::Null),
            "human_verdict": r.and_then(|r| r.get("human_verdict")).cloned().unwrap_or(Value::Null),
            "reviewer": r.and_then(|r| r.get("reviewer")).cloned().unwrap_or(Value::Null),
            "sink_kind": c.get("sink").and_then(|x| x.get("kind")).cloned().unwrap_or(Value::Null),
            "sink_file": c.get("sink").and_then(|x| x.get("file")).cloned().unwrap_or(Value::Null),
            "sink_line": c.get("sink").and_then(|x| x.get("line")).cloned().unwrap_or(Value::Null),
            "entry_route": c.get("entry").and_then(|x| x.get("route")).cloned().unwrap_or(Value::Null),
            "evidence_tier": c.get("evidence").and_then(|x| x.get("tier")).cloned().unwrap_or(Value::Null),
        }));
    }
    let _ = summary;
    out
}


fn string_literals(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' || b == b'`' {
            let quote = b;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            if i <= bytes.len() {
                out.push(line[start..i.min(line.len())].to_string());
            }
        }
        i += 1;
    }
    out
}

fn extract_auth_patterns(files: &[(String, String)]) -> BTreeMap<String, AuthPatterns> {
    const INCLUDE: [&str; 6] = [
        "addpathpatterns",
        "addinclude",
        "sarouter.match",
        "requestmatchers",
        "antmatchers",
        "pathmatchers",
    ];
    const EXCLUDE: [&str; 3] = ["excludepathpatterns", "addexclude", "permitall"];
    let mut out: BTreeMap<String, AuthPatterns> = BTreeMap::new();
    for (path, content) in files.iter() {
        // 策略只能来自生产源码/配置：文档里的示例（如 security docs 的 `permitAll` 代码块）、
        // 测试夹具与构建脚本都不是项目策略。实测：文档里的示例代码会被当作策略、导致误报成
        // `auth_config_regression`（"移除覆盖模式 /instances/**"）。
        let role = super::framework::policy_file_role(path);
        if matches!(role, "documentation" | "test" | "vendor" | "build" | "fixture") {
            continue;
        }
        if !content.contains("addPathPatterns")
            && !content.contains("addInclude")
            && !content.contains("SaRouter")
            && !content.contains("permitAll")
            && !content.contains("requestMatchers")
            && !content.contains("antMatchers")
        {
            continue;
        }
        let mut ap = AuthPatterns::default();
        for raw in content.lines() {
            let t = raw.trim();
            if t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") {
                continue;
            }
            let lower = t.to_ascii_lowercase();
            let is_inc = INCLUDE.iter().any(|k| lower.contains(k));
            let is_exc = EXCLUDE.iter().any(|k| lower.contains(k));
            if !is_inc && !is_exc {
                continue;
            }
            for lit in string_literals(t) {
                if !(lit.starts_with('/') || lit.contains("**") || lit.contains('/')) {
                    continue;
                }
                // 同一行可能同时出现 addPathPatterns 与 excludePathPatterns：
                // 按"字面量之前最近的关键字"归类。
                let pos = t.find(&lit).unwrap_or(0);
                let before = t[..pos].to_ascii_lowercase();
                let last_inc = INCLUDE
                    .iter()
                    .filter_map(|k| before.rfind(k).map(|i| (i, true)))
                    .max_by_key(|(i, _)| *i);
                let last_exc = EXCLUDE
                    .iter()
                    .filter_map(|k| before.rfind(k).map(|i| (i, false)))
                    .max_by_key(|(i, _)| *i);
                let is_exclude = match (last_inc, last_exc) {
                    (Some((i, _)), Some((j, _))) => j > i,
                    (None, Some(_)) => true,
                    _ => false,
                };
                if is_exclude {
                    ap.exclude.insert(lit);
                } else {
                    ap.include.insert(lit);
                }
            }
        }
        if !ap.include.is_empty() || !ap.exclude.is_empty() {
            out.insert(path.clone(), ap);
        }
    }
    out
}

fn is_covered(label: &str) -> bool {
    label.starts_with("covered") || label.starts_with("auth")
}

fn verdict(kind: &str, severity: &str, title: &str, evidence: String, extra: Value) -> Value {
    let mut v = json!({
        "kind": kind,
        "severity": severity,
        "title": title,
        "evidence": evidence,
    });
    if let (Some(obj), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
        for (k, val) in extra.iter() {
            obj.insert(k.clone(), val.clone());
        }
    }
    v
}

/// UI 证据面漂移（xss / url_binding 两个族）：按 (file,sink,context) 分组做**多重集**匹配。
/// 先按精确行号配对；剩余项再按行号顺序配对（近似“行号平移”：上方插入/删除代码导致偏移不算增删）；
/// 多出来的 head 项才算新增（仅 structural 报 warn），多出来的 base 项才算移除（仅 structural 报 info）。
/// 配对的 tier 变化：heuristic→structural 报 warn（tier_raised），structural→弱报 info（tier_lowered）。
/// 同文件同 sink+context 多条候选时，增删其一不会被整体视为 shift（修 b58 近似漏报）。
fn diff_ui_family(
    base_set: &BTreeSet<(String, u32, String, String)>,
    base_tiers: &BTreeMap<String, String>,
    head_set: &BTreeSet<(String, u32, String, String)>,
    head_tiers: &BTreeMap<String, String>,
    kinds: [&str; 4], // added, removed, raised, lowered
    label: &str,
    strict_ui: bool,
    verdicts: &mut Vec<Value>,
) {
    let block_or_warn = if strict_ui { "block" } else { "warn" };
    let block_suffix = if strict_ui { "（严格模式阻断）" } else { "" };
    let mut groups: BTreeSet<(String, String, String)> = BTreeSet::new();
    for (f, _l, s, c) in base_set.iter() { groups.insert((f.clone(), s.clone(), c.clone())); }
    for (f, _l, s, c) in head_set.iter() { groups.insert((f.clone(), s.clone(), c.clone())); }
    let tier_of = |tiers: &BTreeMap<String, String>, f: &str, l: u32, s: &str, c: &str| -> String {
        tiers.get(&format!("{}:{}:{}:{}", f, l, s, c)).cloned().unwrap_or_else(|| "heuristic".to_string())
    };
    for (file, sink, context) in groups.iter() {
        let base_items: Vec<(u32, String)> = base_set
            .iter()
            .filter(|(f, _l, s, c)| f == file && s == sink && c == context)
            .map(|(f, l, s, c)| (*l, tier_of(base_tiers, f, *l, s, c)))
            .collect();
        let head_items: Vec<(u32, String)> = head_set
            .iter()
            .filter(|(f, _l, s, c)| f == file && s == sink && c == context)
            .map(|(f, l, s, c)| (*l, tier_of(head_tiers, f, *l, s, c)))
            .collect();
        let mut base_used = vec![false; base_items.len()];
        let mut head_used = vec![false; head_items.len()];
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        // 1) 精确行号配对
        for (hi, (hl, _)) in head_items.iter().enumerate() {
            for (bi, (bl, _)) in base_items.iter().enumerate() {
                if !base_used[bi] && bl == hl {
                    base_used[bi] = true;
                    head_used[hi] = true;
                    pairs.push((bi, hi));
                    break;
                }
            }
        }
        // 2) 剩余项按行号顺序配对（行号平移近似）
        let rem_base: Vec<usize> = (0..base_items.len()).filter(|i| !base_used[*i]).collect();
        let rem_head: Vec<usize> = (0..head_items.len()).filter(|i| !head_used[*i]).collect();
        for (k, bi) in rem_base.iter().enumerate() {
            if let Some(hi) = rem_head.get(k) {
                base_used[*bi] = true;
                head_used[*hi] = true;
                pairs.push((*bi, *hi));
            }
        }
        // 3) 配对项 tier 变化
        for (bi, hi) in pairs.iter() {
            let (bl, btier) = &base_items[*bi];
            let (hl, htier) = &head_items[*hi];
            let bt = btier.as_str();
            let ht = htier.as_str();
            if bt != "structural" && ht == "structural" {
                verdicts.push(verdict(
                    kinds[2],
                    block_or_warn,
                    &format!("既有{}升级为结构性（守卫消失或表达式动态化）{}", label, block_suffix),
                    format!("{}:{} {} [{}] tier {} -> structural", file, hl, sink, context, bt),
                    json!({"file": file, "line": hl, "base_line": bl, "sink": sink, "context": context, "base_tier": bt, "head_tier": ht}),
                ));
            } else if bt == "structural" && ht != "structural" {
                verdicts.push(verdict(
                    kinds[3],
                    "info",
                    &format!("既有{}降级（加入表达式内守卫/常量化为弱证据）", label),
                    format!("{}:{} {} [{}] tier structural -> {}", file, hl, sink, context, ht),
                    json!({"file": file, "line": hl, "base_line": bl, "sink": sink, "context": context, "base_tier": bt, "head_tier": ht}),
                ));
            }
        }
        // 4) 多出来的 head 项 → 新增（仅 structural 报 warn）
        for (hi, (hl, htier)) in head_items.iter().enumerate() {
            if head_used[hi] { continue; }
            if htier.as_str() == "structural" {
                verdicts.push(verdict(
                    kinds[0],
                    block_or_warn,
                    &format!("新增模板/前端{}候选（结构性）{}", label, block_suffix),
                    format!("{}:{} {} [{}] tier=structural", file, hl, sink, context),
                    json!({"file": file, "line": hl, "sink": sink, "context": context, "tier": htier}),
                ));
            }
        }
        // 5) 多出来的 base 项 → 移除（仅 structural 报 info）
        for (bi, (bl, btier)) in base_items.iter().enumerate() {
            if base_used[bi] { continue; }
            if btier.as_str() == "structural" {
                verdicts.push(verdict(
                    kinds[1],
                    "info",
                    &format!("既有结构性{}候选消失（模板删除或改写）", label),
                    format!("{}:{} {} [{}] removed", file, bl, sink, context),
                    json!({"file": file, "line": bl, "sink": sink, "context": context, "base_tier": btier}),
                ));
            }
        }
    }
}

fn diff_fields(
    base: &Snapshot,
    head: &Snapshot,
    strict_sinks: bool,
    strict_annotations: bool,
    strict_ui: bool,
) -> (
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<Value>,
) {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    for (p, h) in head.file_hash.iter() {
        match base.file_hash.get(p) {
            None => added.push(p.clone()),
            Some(bh) if bh != h => modified.push(p.clone()),
            _ => {}
        }
    }
    for p in base.file_hash.keys() {
        if !head.file_hash.contains_key(p) {
            deleted.push(p.clone());
        }
    }
    added.sort();
    modified.sort();
    deleted.sort();

    let mut verdicts = Vec::new();

    // 1) 新增未鉴权入口 / 既有入口鉴权回退
    for (key, info) in head.routes.iter() {
        let label = head.route_auth.get(key).cloned().unwrap_or_default();
        if !base.routes.contains_key(key) {
            if is_covered(&label) {
                verdicts.push(verdict(
                    "new_route_covered",
                    "info",
                    "新增入口：已有全局鉴权覆盖",
                    format!("{} auth={}", key, label),
                    json!({"route": key, "entry": info, "auth": label}),
                ));
            } else {
                verdicts.push(verdict(
                    "new_unauthenticated_route",
                    "block",
                    "新增入口：未被鉴权覆盖",
                    format!("{} auth={}", key, label),
                    json!({"route": key, "entry": info, "auth": label}),
                ));
            }
        } else {
            let blabel = base.route_auth.get(key).cloned().unwrap_or_default();
            if is_covered(&blabel) && !is_covered(&label) {
                verdicts.push(verdict(
                    "auth_regression",
                    "block",
                    "既有入口：鉴权覆盖从有到无",
                    format!("{} {} -> {}", key, blabel, label),
                    json!({"route": key, "entry": info, "base_auth": blabel, "head_auth": label}),
                ));
            }
            // 方法级注解变化（与 authz permission_candidates/explain-route 同源）：
            // base 有生效权限注解、head 缺失 → 记为 warn（不 block：可能改由全局门/切面/helper 接管，需人工确认）；
            // base 无、head 有 → info（鉴权加固）。旧缓存无 route_annotations 时不判（避免误报）。
            let bann = base.route_annotations.get(key);
            let hann = head.route_annotations.get(key);
            if let (Some(ba), Some(ha)) = (bann, hann) {
                let bstate = ba["annotation_state"].as_str().unwrap_or("unknown");
                let hstate = ha["annotation_state"].as_str().unwrap_or("unknown");
                let bclass = ba["classification"].as_str().unwrap_or("");
                let hclass = ha["classification"].as_str().unwrap_or("");
                if bstate == "covered" && hstate == "absent" {
                    // 默认 warn（提示人工确认）；`--strict-annotations` 时升级为 block（CI 硬门禁）。
                    verdicts.push(verdict(
                        "annotation_regression",
                        if strict_annotations { "block" } else { "warn" },
                        if strict_annotations { "既有入口：方法级权限注解从有到无（严格模式阻断）" } else { "既有入口：方法级权限注解从有到无" },
                        format!("{} annotation covered -> absent（base {} / head {}）", key, bclass, hclass),
                        json!({"route": key, "entry": info, "base_annotation": ba, "head_annotation": ha}),
                    ));
                } else if bstate != "covered" && hstate == "covered" {
                    verdicts.push(verdict(
                        "annotation_added",
                        "info",
                        "既有入口：新增方法级权限注解",
                        format!("{} annotation {} -> covered（{}）", key, bstate, ha["annotations_present"]),
                        json!({"route": key, "entry": info, "base_annotation": ba, "head_annotation": ha}),
                    ));
                } else if bclass == "covered_by_global_config_no_annotation"
                    && hclass == "covered_by_global_config_no_annotation"
                    && bstate == "absent" && hstate == "absent"
                {
                    // 不变项不产 verdict；仅当注解“存在但无消费者”变化时提示
                }
            }
            // 注解存在但无消费者新出现（写了注解但没生效消费者）→ warn 供确认消费者是否被删
            if let (Some(ba), Some(ha)) = (base.route_annotations.get(key), head.route_annotations.get(key)) {
                let bstate = ba["annotation_state"].as_str().unwrap_or("unknown");
                let hstate = ha["annotation_state"].as_str().unwrap_or("unknown");
                if bstate != "present_without_consumer" && hstate == "present_without_consumer" {
                    // 默认 warn（提示确认消费者是否被删）；`--strict-annotations` 时升级为 block（注解在但拦截器/切面被删 = 鉴权失效）。
                    verdicts.push(verdict(
                        "annotation_consumer_missing",
                        if strict_annotations { "block" } else { "warn" },
                        if strict_annotations { "既有入口：写了权限注解但未找到生效消费者（严格模式阻断）" } else { "既有入口：写了权限注解但未找到生效消费者" },
                        format!("{} {} -> present_without_consumer（{}）", key, bstate, ha["annotations_present"]),
                        json!({"route": key, "entry": info, "base_annotation": ba, "head_annotation": ha}),
                    ));
                }
            }
        }
    }

    // 2) 声明式鉴权配置回退
    for (file, hpat) in head.auth_patterns.iter() {
        let Some(bpat) = base.auth_patterns.get(file) else { continue };
        for removed in bpat.include.difference(&hpat.include) {
            verdicts.push(verdict(
                "auth_config_regression",
                "block",
                "鉴权配置：覆盖路径被删除",
                format!("{} 移除覆盖模式 {}", file, removed),
                json!({"file": file, "pattern": removed, "change": "removed_include"}),
            ));
        }
        for added in hpat.exclude.difference(&bpat.exclude) {
            verdicts.push(verdict(
                "auth_config_regression",
                "block",
                "鉴权配置：新增排除（放行）路径",
                format!("{} 新增排除模式 {}", file, added),
                json!({"file": file, "pattern": added, "change": "added_exclude"}),
            ));
        }
    }

    // 3) 守卫从有到无 / 新增守卫（info）
    for (key, hguards) in head.route_guards.iter() {
        let Some(bguards) = base.route_guards.get(key) else { continue };
        if !bguards.is_empty() && hguards.is_empty() {
            verdicts.push(verdict(
                "guard_removed",
                "block",
                "入口守卫从有到无",
                format!("{} base={:?} head=[]", key, bguards),
                json!({"route": key, "base_guards": bguards.iter().collect::<Vec<_>>()}),
            ));
        } else if bguards.is_empty() && !hguards.is_empty() {
            verdicts.push(verdict(
                "guard_added",
                "info",
                "入口新增守卫",
                format!("{} {:?}", key, hguards),
                json!({"route": key, "head_guards": hguards.iter().collect::<Vec<_>>()}),
            ));
        }
    }

    // 3b) 模板/前端 XSS 证据面漂移（ui_sinks 投影）：新增结构性强汇 → warn；tier 升级（heuristic→structural）→ warn；
    //     降级/移除（守卫加固或删除）→ info。均不进 exit_code（advisory，与 annotation warn 同级；需人工确认数据流）。
    //     按多重集匹配（见 diff_ui_family）：同文件同 sink+context 多条候选时增删其一不会被整体视作行号平移。
    diff_ui_family(
        &base.ui_candidates,
        &base.ui_tiers,
        &head.ui_candidates,
        &head.ui_tiers,
        ["ui_xss_sink_added", "ui_xss_sink_removed", "ui_xss_sink_tier_raised", "ui_xss_sink_tier_lowered"],
        " XSS ",
        strict_ui,
        &mut verdicts,
    );
    // 3c) 模板/前端动态 URL 绑定证据面漂移（url_binding：th:href/th:src/:href/html_attr_concat 等）。
    //     heuristic→structural（如 url_scheme_unbounded 取消弱守卫）→ warn；structural→弱 → info；新增结构性 → warn；消失 → info。
    diff_ui_family(
        &base.url_candidates,
        &base.url_tiers,
        &head.url_candidates,
        &head.url_tiers,
        ["ui_url_binding_added", "ui_url_binding_removed", "ui_url_binding_tier_raised", "ui_url_binding_tier_lowered"],
        " URL 绑定 ",
        strict_ui,
        &mut verdicts,
    );

    // 4) 新增危险汇：只有"新增且已 shown（入口可达 + 注入类可控）"才阻断；
    //    base 未出现、但仅 candidate 的新汇记为 info，避免把修复 PR 里的加固代码当阻断。
    let mut new_sinks: BTreeSet<(String, String)> = BTreeSet::new();
    let mut new_unshown: BTreeSet<(String, String)> = BTreeSet::new();
    let candidate_sinks: &BTreeSet<(String, String)> = if strict_sinks {
        &head.linked_sinks
    } else {
        &head.shown_sinks
    };
    for (f, k) in head.sinks.iter() {
        if !base.sinks.contains(&(f.clone(), k.clone())) {
            if candidate_sinks.contains(&(f.clone(), k.clone())) {
                new_sinks.insert((f.clone(), k.clone()));
            } else {
                new_unshown.insert((f.clone(), k.clone()));
            }
        }
    }
    for (file, kind) in new_sinks.iter() {
        if SENSITIVE_KINDS.contains(&kind.as_str()) {
            verdicts.push(verdict(
                "dangerous_sink_added",
                "block",
                if strict_sinks { "新增危险汇（严格模式：任意可达入口）" } else { "新增危险汇（已连到未鉴权入口）" },
                format!("{}:{}", file, kind),
                json!({"sink_file": file, "sink_kind": kind}),
            ));
        }
    }
    for (file, kind) in new_unshown.iter() {
        if SENSITIVE_KINDS.contains(&kind.as_str()) {
            let long_chain = head.indirect_sinks.contains(&(file.clone(), kind.clone()));
            verdicts.push(verdict(
                "new_sink_candidate",
                "info",
                if long_chain { "新增危险汇（服务/切面层，链较长，未阻断）" } else { "新增危险汇（仅 candidate，未阻断）" },
                format!("{}:{}", file, kind),
                json!({"sink_file": file, "sink_kind": kind}),
            ));
        }
    }

    verdicts.sort_by(|a, b| {
        (a["severity"].as_str().unwrap_or(""), a["kind"].as_str().unwrap_or(""))
            .cmp(&(b["severity"].as_str().unwrap_or(""), b["kind"].as_str().unwrap_or("")))
    });
    (added, modified, deleted, verdicts)
}

/// 闸门选项：严格汇模式与豁免规则文件。
#[derive(Default, Clone, Debug)]
pub struct GateOptions {
    /// 受保护接口新增危险汇也阻断（默认只拦未鉴权入口 + shown 链）
    pub strict_sinks: bool,
    /// 方法级权限注解回退（covered→absent）也阻断（默认仅 warn；CI 严格门禁时用）
    pub strict_annotations: bool,
    /// 模板/前端证据面（XSS 强汇 / URL 绑定）漂移也阻断（默认仅 warn 提示；CI 严格门禁时用）
    pub strict_ui: bool,
    /// 人工/本地动态复核口径（opt-in）：head 快照中带生效 `reviewed_confirmed=true` 或
    /// `dynamic_verified=true` 的链在结论成立时输出独立 verdict（默认降为 warn；配 `reviewed_block` 才 block）。
    /// 这不是引擎严格证明，不改写 evidence.tier / 普通 `--strict-*` 判决；`light` 模式不评估。
    pub reviewed_profile: bool,
    /// 与 `reviewed_profile` 合用：把复核确认链的 verdict 升级为 block（默认 false=warn）。
    pub reviewed_block: bool,
    /// 豁免规则 JSON（也可放在 <head>/.ctx-audit/gate-allow.json 自动加载）
    pub allow_path: Option<std::path::PathBuf>,
    /// 快照缓存目录（CI 里对 base/head 分别缓存可把冷启动降到热启动）
    pub cache_dir: Option<std::path::PathBuf>,
    /// git tree sha（base, head）：提供后缓存 key 不再依赖读文件，热启动可跳过索引
    pub cache_keys: Option<(String, String)>,
    /// 轻量快照：只做路由/守卫/汇，不做反向可达 BFS（大仓库用，判决口径略保守）
    pub light: bool,
}

/// 轻量快照：路由/守卫/汇 + 鉴权模式，不做反向可达 BFS。
///
/// 判决口径：新增汇只有"落在路由 handler 同一函数内"才算已连到入口；
/// 服务/切面层的汇一律按 indirect 处理（info），与完整模式的长链规则一致。
fn load_snapshot_light(root: &Path) -> Result<Snapshot, String> {
    let loaded = super::index::load_files(root);
    let id = super::index::build_id(&loaded.files);
    let auth = super::chain::auth_map(root, &loaded.files, &id);
    let entries = super::chain::collect_entries(&loaded.files, &id);

    let content_of: BTreeMap<&str, &str> = loaded
        .files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();

    let mut routes: BTreeMap<String, Value> = BTreeMap::new();
    let mut route_guards: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut route_auth: BTreeMap<String, String> = BTreeMap::new();
    // file -> [(handler_line, key, auth)]
    let mut handlers_by_file: BTreeMap<String, Vec<(u32, String, String)>> = BTreeMap::new();

    for e in entries.iter() {
        let kind = e.get("entry_kind").and_then(|v| v.as_str()).unwrap_or("http");
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        if kind == "library_entry" || !route.starts_with('/') {
            continue;
        }
        let file = e.get("file").and_then(|v| v.as_str()).unwrap_or("");
        let line = e.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        // 轻量模式没有 entry_index，按 handler 名/first def after mapping 自行推导 handler_line
        let handler_line = {
            let defs: Vec<(String, u32)> = content_of
                .get(file)
                .map(|c| {
                    super::chain::definitions(c, super::chain::chain_language_of(file))
                })
                .unwrap_or_default();
            let by_name = e
                .get("handler")
                .and_then(|v| v.as_str())
                .and_then(|h| defs.iter().find(|(n, _)| n == h).map(|(_, l)| *l));
            by_name
                .or_else(|| defs.iter().filter(|(_, l)| *l >= line).map(|(_, l)| *l).min())
                .unwrap_or(line)
        };
        let method = e.get("method").and_then(|v| v.as_str()).unwrap_or("ANY").to_string();
        let key = format!("{method} {route}");
        let label = auth
            .get(&(file.to_string(), line))
            .or_else(|| auth.get(&(file.to_string(), handler_line)))
            .cloned()
            .or_else(|| e.get("auth").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .unwrap_or_else(|| "unknown".to_string());
        route_auth.insert(key.clone(), label.clone());
        routes.insert(
            key.clone(),
            json!({"file": file, "line": line, "handler_line": handler_line, "route": route, "method": method}),
        );
        handlers_by_file.entry(file.to_string()).or_default().push((
            handler_line,
            key.clone(),
            label,
        ));
        if let Some(content) = content_of.get(file) {
            let end_line = content_of
                .get(file)
                .map(|c| super::chain::definitions(c, super::chain::chain_language_of(file)))
                .unwrap_or_default()
                .iter()
                .filter(|(_, l)| *l > handler_line)
                .map(|(_, l)| *l)
                .min()
                .map(|n| n.saturating_sub(1))
                .unwrap_or(handler_line.saturating_add(120));
            let gs = super::chain::guards_range(
                content,
                line.min(handler_line),
                end_line.max(handler_line),
                file,
            );
            let set = route_guards.entry(key).or_default();
            for g in gs {
                if let Some(k) = g.get("kind").and_then(|v| v.as_str()) {
                    set.insert(k.to_string());
                }
            }
        }
    }

    // 汇扫描（无 BFS）：direct = 汇与路由 handler 在同一函数
    let sinks_all = super::chain::scan_sinks_with(&loaded.files, &[], true);
    let mut sinks: BTreeSet<(String, String)> = BTreeSet::new();
    let mut shown_sinks: BTreeSet<(String, String)> = BTreeSet::new();
    let mut linked_sinks: BTreeSet<(String, String)> = BTreeSet::new();
    let mut indirect_sinks: BTreeSet<(String, String)> = BTreeSet::new();
    let defs_cache: std::sync::Mutex<BTreeMap<String, Vec<(String, u32)>>> =
        std::sync::Mutex::new(BTreeMap::new());
    for sw in sinks_all.iter() {
        let Some(file) = sw.get("file").and_then(|v| v.as_str()) else { continue };
        let kind = sw.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let line = sw.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        sinks.insert((file.to_string(), kind.to_string()));
        let def_line = {
            let mut cache = defs_cache.lock().unwrap();
            let defs = cache.entry(file.to_string()).or_insert_with(|| {
                content_of
                    .get(file)
                    .map(|c| super::chain::definitions(c, super::chain::chain_language_of(file)))
                    .unwrap_or_default()
            });
            defs.iter().filter(|(_, l)| *l <= line).map(|(_, l)| *l).max()
        };
        let direct = def_line
            .and_then(|dl| {
                handlers_by_file
                    .get(file)
                    .and_then(|hs| hs.iter().find(|(hl, _, _)| *hl == dl).cloned())
            });
        match direct {
            Some((_hl, key, label)) => {
                linked_sinks.insert((file.to_string(), kind.to_string()));
                let gated = label != "not_applicable" && !label.starts_with("covered");
                if gated {
                    shown_sinks.insert((file.to_string(), kind.to_string()));
                } else {
                    indirect_sinks.insert((file.to_string(), kind.to_string()));
                }
                let _ = key;
            }
            None => {
                indirect_sinks.insert((file.to_string(), kind.to_string()));
            }
        }
    }

    let mut file_hash = BTreeMap::new();
    for (p, c) in loaded.files.iter() {
        file_hash.insert(p.clone(), fnv64(c));
    }
    let auth_patterns = extract_auth_patterns(&loaded.files);
    let route_annotations = super::routes::route_annotation_states(root, &loaded.files, &id);
    let chain_count = 0usize;
    let shown_count = shown_sinks.len();
    let ui_proj = ui_evidence_projection(root);
    Ok(Snapshot {
        file_hash,
        routes,
        route_guards,
        route_auth,
        sinks,
        shown_sinks,
        linked_sinks,
        indirect_sinks,
        auth_patterns,
        route_annotations,
        ui_candidates: ui_proj.candidates,
        ui_tiers: ui_proj.tiers,
        url_candidates: ui_proj.url_candidates,
        url_tiers: ui_proj.url_tiers,
        chain_count,
        shown_count,
        // 轻量模式不构建链，不做人工复核投影；reviewed_profile 只在完整快照模式生效（报告会标明）。
        reviewed_chains: BTreeMap::new(),
    })
}

fn tree_key(file_hash: &BTreeMap<String, u64>) -> u64 {
    // 版本盐：快照结构/判定规则变化时让旧缓存失效
    let mut acc: u64 = fnv64("gate-snapshot-v8");
    let mut items: Vec<(&String, &u64)> = file_hash.iter().collect();
    items.sort();
    for (p, h) in items {
        acc ^= fnv64(p);
        acc = acc.wrapping_mul(0x100000001b3);
        acc ^= *h;
        acc = acc.wrapping_mul(0x100000001b3);
    }
    acc
}

fn load_snapshot_or_light(root: &Path, light: bool) -> Result<Snapshot, String> {
    if light {
        load_snapshot_light(root)
    } else {
        load_snapshot(root)
    }
}

/// 快照内容还依赖只读复核记录（.ctx-audit/chain-confirmations.json）与本地动态验证白名单开关；
/// 缓存键必须把这些输入算进去，否则同内容的两棵树（或记录变化前后）会错误共用一份快照。
fn snapshot_aux_key(root: &Path) -> u64 {
    let mut acc: u64 = fnv64("ctx-audit-review-aux-v1");
    let p = root.join(super::chain_confirmation::CHAIN_CONFIRMATIONS_REL);
    match std::fs::read(&p) {
        Ok(bytes) => { acc = acc.wrapping_mul(0x100000001b3) ^ fnv64("present"); for b in bytes { acc = acc.wrapping_mul(0x100000001b3) ^ (b as u64); } }
        Err(_) => { acc = acc.wrapping_mul(0x100000001b3) ^ fnv64("absent"); }
    }
    let env_v = std::env::var("CTX_AUDIT_VERIFY_DIR").unwrap_or_default();
    acc = acc.wrapping_mul(0x100000001b3) ^ fnv64(&env_v);
    acc
}

fn load_snapshot_cached(
    root: &Path,
    cache_dir: Option<&Path>,
    explicit_key: Option<&str>,
    light: bool,
) -> Result<Snapshot, String> {
    let Some(dir) = cache_dir else { return load_snapshot_or_light(root, light) };
    // 有 git tree sha 时完全不用读文件即可判缓存；否则回退到"读文件 + 哈希"。
    let key = match explicit_key {
        // v8 / light-v5：快照结构增加运行期 reviewed_chains 投影（不写入缓存），版本盐随之递增让旧缓存失效。
        Some(ns) => fnv64(if light { "gate-snapshot-light-v5" } else { "gate-snapshot-v8" }).wrapping_mul(0x100000001b3) ^ fnv64(ns),
        None => {
            let loaded = super::index::load_files(root);
            let mut file_hash: BTreeMap<String, u64> = BTreeMap::new();
            for (p, c) in loaded.files.iter() {
                file_hash.insert(p.clone(), fnv64(c));
            }
            tree_key(&file_hash)
        }
    };
    // 复核记录/白名单开关影响快照中的 reviewed_chains，必须进缓存键（内容相同的 base/head 也不能共用）。
    let key = key.wrapping_mul(0x100000001b3) ^ snapshot_aux_key(root);
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join(format!("{:016x}.json", key));
    if path.exists() {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(cached) = serde_json::from_str::<Snapshot>(&text) {
                return Ok(cached);
            }
        }
    }
    let snap = load_snapshot_or_light(root, light)?;
    if let Ok(text) = serde_json::to_string(&snap) {
        let _ = std::fs::write(&path, text);
    }
    Ok(snap)
}

fn load_waivers(head: &Path, allow: Option<&Path>) -> Vec<Value> {
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    if let Some(p) = allow {
        files.push(p.to_path_buf());
    }
    let auto = head.join(".ctx-audit").join("gate-allow.json");
    if auto.exists() && allow.map(|p| p != auto).unwrap_or(true) {
        files.push(auto);
    }
    let mut out = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
        match v {
            Value::Array(items) => out.extend(items),
            Value::Object(obj) => {
                if let Some(items) = obj.get("rules").and_then(|v| v.as_array()) {
                    out.extend(items.clone());
                }
            }
            _ => {}
        }
    }
    out
}

fn waived(v: &Value, waivers: &[Value]) -> Option<String> {
    for w in waivers {
        let kind_ok = w.get("kind").and_then(|x| x.as_str()).map(|k| v["kind"].as_str() == Some(k)).unwrap_or(true);
        let route_ok = w
            .get("route")
            .and_then(|x| x.as_str())
            .map(|r| v["evidence"].as_str().unwrap_or("").contains(r) || v["route"].as_str() == Some(r))
            .unwrap_or(true);
        let file_ok = w
            .get("file")
            .and_then(|x| x.as_str())
            .map(|f| {
                v["evidence"].as_str().unwrap_or("").contains(f)
                    || v["sink_file"].as_str() == Some(f)
                    || v["file"].as_str() == Some(f)
            })
            .unwrap_or(true);
        if kind_ok && route_ok && file_ok {
            return Some(
                w.get("reason")
                    .and_then(|x| x.as_str())
                    .unwrap_or("waived by gate-allow")
                    .to_string(),
            );
        }
    }
    None
}

/// 人工/本地动态复核口径的独立结论（opt-in）：只读核验过的 reviewed_confirmed / dynamic_verified 链。
/// 默认 warn 提示（reviewed_block=false）；reviewed_block=true 时 block。
/// 它不把人工审阅包装成引擎证明：verdict 带 `confirmation_basis`/`not_engine_confirmed=true`，
/// 且不改变 evidence.tier / by_tier / 普通门禁判决。
fn reviewed_profile_verdicts(base: &Snapshot, head: &Snapshot, review_block: bool) -> Vec<Value> {
    let severity = if review_block { "block" } else { "warn" };
    let mut out: Vec<Value> = Vec::new();
    for (cid, r) in head.reviewed_chains.iter() {
        let reviewed = r["reviewed_confirmed"].as_bool().unwrap_or(false);
        let dynamic = r["dynamic_verified"].as_bool().unwrap_or(false);
        if !reviewed && !dynamic { continue; }
        let verdict_kind = if dynamic { "chain_dynamic_fixture_verified" } else { "chain_reviewed_confirmed" };
        let base_state = base.reviewed_chains.get(cid);
        let base_reviewed = base_state.and_then(|b| b["reviewed_confirmed"].as_bool()).unwrap_or(false);
        let base_dynamic = base_state.and_then(|b| b["dynamic_verified"].as_bool()).unwrap_or(false);
        // 已在 base 中同口径成立的链不算本次漂移；只对“本次新增/新近成立”的复核结论报警。
        if base_reviewed && (!dynamic || base_dynamic) { continue; }
        let title = if dynamic { "新增链：本地白名单 fixture 动态复跑验证（非引擎 confirmed，opt-in reviewed 口径）" } else { "新增链：人工复核确认（非引擎 confirmed，opt-in reviewed 口径）" };
        let route = r["entry_route"].as_str().unwrap_or("");
        let file = r["sink_file"].as_str().unwrap_or("");
        let line = r["sink_line"].as_u64().unwrap_or(0);
        let evidence = format!("chain {} route={} sink={}:{}:{} reviewed_confirmed={} dynamic_verified={} evidence_tier={} reviewer={} review_id={}", cid, if route.is_empty() { "-" } else { route }, file, line, r["sink_kind"].as_str().unwrap_or("?"), reviewed, dynamic, r["evidence_tier"].as_str().unwrap_or("?"), r["reviewer"].as_str().unwrap_or("-"), r["review_id"].as_str().unwrap_or("-"));
        out.push(verdict(verdict_kind, severity, title, evidence, json!({
            "chain_id": cid, "route": route, "sink_file": file, "sink_line": line, "sink_kind": r["sink_kind"],
            "reviewed_confirmed": reviewed, "dynamic_verified": dynamic, "confirmed_by_engine": r["confirmed_by_engine"],
            "evidence_tier": r["evidence_tier"], "review_id": r["review_id"], "human_verdict": r["human_verdict"], "reviewer": r["reviewer"],
            "confirmation_basis": if dynamic { "local_whitelisted_fixture_dynamic_reverification" } else { "human_review_declaration_anchor_verified" },
            "not_engine_confirmed": r["confirmed_by_engine"].as_bool() != Some(true),
            "review_schema": super::chain_confirmation::CHAIN_CONFIRMATIONS_SCHEMA,
        })));
    }
    out
}
pub fn gate_report(base: &Path, head: &Path) -> Result<Value, String> {
    gate_report_with_options(base, head, &GateOptions::default())
}

/// PR 漂移闸门（带选项）。
pub fn gate_report_with_options(
    base: &Path,
    head: &Path,
    opts: &GateOptions,
) -> Result<Value, String> {
    let t0 = std::time::Instant::now();
    // 双树并行扫描：两棵树互不依赖，用 thread scope 同时构建快照（可选快照缓存）。
    let cache = opts.cache_dir.as_deref();
    let opts_light = opts.light;
    let (bkey, hkey) = opts
        .cache_keys
        .as_ref()
        .map(|(b, h)| (Some(b.as_str()), Some(h.as_str())))
        .unwrap_or((None, None));
    let (bsnap, hsnap) = std::thread::scope(|scope| {
        let h = scope.spawn(|| load_snapshot_cached(head, cache, hkey, opts_light));
        let b = load_snapshot_cached(base, cache, bkey, opts_light);
        (b, h.join().unwrap())
    });
    let bsnap = bsnap?;
    let hsnap = hsnap?;
    let (added, modified, deleted, mut verdicts) =
        diff_fields(&bsnap, &hsnap, opts.strict_sinks, opts.strict_annotations, opts.strict_ui);
    if opts.reviewed_profile && !opts.light {
        verdicts.extend(reviewed_profile_verdicts(&bsnap, &hsnap, opts.reviewed_block));
        verdicts.sort_by(|a, b| {
            (a["severity"].as_str().unwrap_or(""), a["kind"].as_str().unwrap_or("")).cmp(&(b["severity"].as_str().unwrap_or(""), b["kind"].as_str().unwrap_or("")))
        });
    }
    let waivers = load_waivers(head, opts.allow_path.as_deref());
    let mut waived_count = 0usize;
    for v in verdicts.iter_mut() {
        if let Some(reason) = waived(v, &waivers) {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("waived".to_string(), json!(true));
                obj.insert("waive_reason".to_string(), json!(reason));
                if obj.get("severity").and_then(|s| s.as_str()) == Some("block") {
                    obj.insert("severity".to_string(), json!("waived"));
                    waived_count += 1;
                }
            }
        }
    }
    let blocks = verdicts
        .iter()
        .filter(|v| v["severity"].as_str() == Some("block"))
        .count();
    let _ = waived_count;
    let warns = verdicts
        .iter()
        .filter(|v| v["severity"].as_str() == Some("warn"))
        .count();
    let infos = verdicts
        .iter()
        .filter(|v| v["severity"].as_str() == Some("info"))
        .count();
    let duration_ms = t0.elapsed().as_millis() as u64;
    let mut out = json!({
        "schema": GATE_SCHEMA,
        "base": {
            "files": bsnap.file_hash.len(),
            "routes": bsnap.routes.len(),
            "chains": bsnap.chain_count,
            "chains_shown": bsnap.shown_count,
        },
        "head": {
            "files": hsnap.file_hash.len(),
            "routes": hsnap.routes.len(),
            "chains": hsnap.chain_count,
            "chains_shown": hsnap.shown_count,
        },
        "changed_files": {
            "added": added,
            "modified": modified,
            "deleted": deleted,
        },
        "summary": {
            "blocks": blocks,
            "warns": warns,
            "infos": infos,
            "waived": verdicts
                .iter()
                .filter(|v| v["severity"].as_str() == Some("waived"))
                .count(),
            "strict_sinks": opts.strict_sinks,
            "strict_annotations": opts.strict_annotations,
            "strict_ui": opts.strict_ui,
            "ui_xss_candidates": hsnap.ui_candidates.len(),
        "ui_url_binding_candidates": hsnap.url_candidates.len(),
            "light": opts.light,
            "cache_dir": opts.cache_dir.as_ref().map(|p| p.display().to_string()),
            "exit_code": if blocks > 0 { 2 } else { 0 },
        },
        "verdicts": verdicts,
        "duration_ms": duration_ms,
    });
    // 独立复核口径的说明键只在显式 opt-in 时出现：默认报告与旧口径逐字段一致。
    if opts.reviewed_profile {
        if let Some(sum) = out["summary"].as_object_mut() {
            sum.insert("reviewed_profile".to_string(), json!(true));
            sum.insert("reviewed_block".to_string(), json!(opts.reviewed_block));
            sum.insert("reviewed_chains_in_head".to_string(), json!(hsnap.reviewed_chains.len()));
            sum.insert("reviewed_profile_note".to_string(), json!("reviewed_profile=独立人工/本地复核口径（opt-in）：只读核验记录；reviewed_confirmed/dynamic_verified 不改写 evidence.tier，不是引擎 confirmed"));
        }
    }
    Ok(out)
}

/// 把 gate 报告渲染成 PR 评论用的 Markdown。
pub fn gate_markdown(report: &Value) -> String {
    let blocks = report["summary"]["blocks"].as_u64().unwrap_or(0);
    let warns = report["summary"]["warns"].as_u64().unwrap_or(0);
    let infos = report["summary"]["infos"].as_u64().unwrap_or(0);
    let mut out = String::new();
    out.push_str(if blocks > 0 {
        "## ❌ CTX-Audit PR 安全漂移闸门：拦截\n\n"
    } else {
        "## ✅ CTX-Audit PR 安全漂移闸门：通过\n\n"
    });
    out.push_str(&format!(
        "block={} warn={} info={} ｜ 变更文件 {}/{}/{}（新增/修改/删除）\n\n",
        blocks,
        warns,
        infos,
        report["changed_files"]["added"].as_array().map(|a| a.len()).unwrap_or(0),
        report["changed_files"]["modified"].as_array().map(|a| a.len()).unwrap_or(0),
        report["changed_files"]["deleted"].as_array().map(|a| a.len()).unwrap_or(0),
    ));
    if let Some(verdicts) = report["verdicts"].as_array() {
        if verdicts.is_empty() {
            out.push_str("本次改动未发现安全漂移。\n");
            return out;
        }
        // 三行化：先给"判决 / 原因 / 证据"，细节表折叠在后
        out.push_str("### 阻断判决\n\n");
        for v in verdicts.iter().filter(|v| v["severity"].as_str() == Some("block")) {
            out.push_str(&format!(
                "- ❌ **BLOCK** `{}` — {}\n  - 原因：{}\n  - 证据：{}\n",
                v["kind"].as_str().unwrap_or(""),
                v["evidence"].as_str().unwrap_or("").replace('|', "\\|"),
                v["title"].as_str().unwrap_or(""),
                v["evidence"].as_str().unwrap_or("").replace('|', "\\|"),
            ));
        }
        out.push_str("\n### 明细\n\n");
        out.push_str("| 严重度 | 类型 | 证据 |\n|---|---|---|\n");
        for v in verdicts {
            let sev = match v["severity"].as_str().unwrap_or("info") {
                "block" => "❌ block",
                "warn" => "⚠️ warn",
                _ => "ℹ️ info",
            };
            out.push_str(&format!(
                "| {} | `{}` | {} |\n",
                sev,
                v["kind"].as_str().unwrap_or(""),
                v["evidence"].as_str().unwrap_or("").replace('|', "\\|")
            ));
        }
    }
    out
}

/// 从一次 gate 报告生成 `gate-allow.json` 草稿。
///
/// 安全边界：只对"新增未鉴权入口"生成候选；鉴权回退、配置回退、守卫删除
/// 必须人工判断，只记录到 `skipped` 统计里。
pub fn suggest_waivers(report: &Value) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut skipped: std::collections::BTreeMap<String, usize> = Default::default();
    if let Some(vs) = report.get("verdicts").and_then(|v| v.as_array()) {
        for v in vs {
            if v.get("severity").and_then(|x| x.as_str()) != Some("block") {
                continue;
            }
            let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("");
            if kind != "new_unauthenticated_route" {
                *skipped.entry(kind.to_string()).or_default() += 1;
                continue;
            }
            let route = v
                .get("route")
                .and_then(|x| x.as_str())
                .or_else(|| v.get("evidence").and_then(|x| x.as_str()))
                .unwrap_or("")
                .trim()
                .to_string();
            if route.is_empty() || rules.iter().any(|r| r["route"].as_str() == Some(route.as_str())) {
                continue;
            }
            rules.push(json!({
                "kind": kind,
                "route": route,
                "reason": "<填理由：为何该路由设计上公开>",
                "owner": "",
                "expires": "",
                "evidence": v.get("evidence").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    rules.sort_by(|a, b| {
        a["route"]
            .as_str()
            .unwrap_or("")
            .cmp(b["route"].as_str().unwrap_or(""))
    });
    json!({
        "schema": "gate-allow/v1",
        "source": "gate_observe",
        "rules": rules,
        "skipped": skipped,
        "note": "仅路由级新入口可自动建议；鉴权回退/配置回退/守卫删除必须人工判断",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_tree(root: &Path, files: &[(&str, &str)]) {
        for (p, c) in files {
            let full = root.join(p);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let mut f = std::fs::File::create(&full).unwrap();
            f.write_all(c.as_bytes()).unwrap();
        }
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ctx-gate-test-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_new_unauthenticated_route() {
        let base = tmp("base");
        let head = tmp("head");
        let common = r#"
@RestController
public class A {
    @GetMapping("/ok")
    public String ok() { return "ok"; }
}
"#;
        write_tree(&base, &[("src/A.java", common)]);
        write_tree(
            &head,
            &[
                ("src/A.java", common),
                (
                    "src/B.java",
                    r#"
@RestController
public class B {
    @GetMapping("/anon/new")
    public String run(String cmd) throws Exception {
        return Runtime.getRuntime().exec(cmd).toString();
    }
}
"#,
                ),
            ],
        );
        let r = gate_report(&base, &head).unwrap();
        let kinds: Vec<&str> = r["verdicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["kind"].as_str().unwrap_or(""))
            .collect();
        assert!(kinds.contains(&"new_unauthenticated_route"), "kinds={kinds:?}");
        assert!(kinds.contains(&"dangerous_sink_added"), "kinds={kinds:?}");
        assert_eq!(r["summary"]["exit_code"], 2);
    }

    #[test]
    fn strict_sinks_blocks_covered_route_sink() {
        let base = tmp("base3");
        let head = tmp("head3");
        let cfg = r#"
@Configuration
public class SaTokenConfigure implements WebMvcConfigurer {
    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new SaInterceptor(handle -> {
            SaRouter.match("/admin/**", () -> {
                StpUtil.checkLogin();
                StpUtil.checkRole("admin");
            });
        })).addPathPatterns("/**").excludePathPatterns("/admin");
    }
}
"#;
        let ctrl = r#"
@RestController
@RequestMapping("/admin")
public class AdminController {
    @GetMapping("/run")
    public String run(String cmd) { return "ok"; }
}
"#;
        let head_ctrl = ctrl.replace(
            "public String run(String cmd) { return \"ok\"; }",
            "public String run(String cmd) throws Exception { return Runtime.getRuntime().exec(cmd).toString(); }",
        );
        write_tree(&base, &[("src/SaTokenConfigure.java", cfg), ("src/AdminController.java", ctrl)]);
        write_tree(&head, &[("src/SaTokenConfigure.java", cfg), ("src/AdminController.java", &head_ctrl)]);
        let default = gate_report(&base, &head).unwrap();
        assert_eq!(default["summary"]["blocks"], 0, "covered route should not block by default");
        let strict = gate_report_with_options(
            &base,
            &head,
            &GateOptions { strict_sinks: true, strict_annotations: false, strict_ui: false, reviewed_profile: false, reviewed_block: false, allow_path: None, cache_dir: None, cache_keys: None, light: false },
        )
        .unwrap();
        let kinds: Vec<&str> = strict["verdicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["kind"].as_str().unwrap_or(""))
            .collect();
        assert!(kinds.contains(&"dangerous_sink_added"), "kinds={kinds:?}");
    }

    #[test]
    fn suggest_waivers_only_route_level() {
        let report = json!({"verdicts": [
            {"severity": "block", "kind": "new_unauthenticated_route", "route": "GET /api/share/list", "evidence": "GET /api/share/list auth=no_global_match_found"},
            {"severity": "block", "kind": "auth_regression", "route": "POST /admin", "evidence": "POST /admin"},
            {"severity": "block", "kind": "new_unauthenticated_route", "route": "GET /api/share/list", "evidence": "dup"},
            {"severity": "info", "kind": "new_route_covered", "route": "GET /ok"}
        ]});
        let draft = suggest_waivers(&report);
        let rules = draft["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "{draft}");
        assert_eq!(rules[0]["route"], "GET /api/share/list");
        assert_eq!(draft["skipped"]["auth_regression"], 1);
    }

    #[test]
    fn waivers_downgrade_block() {
        let base = tmp("base4");
        let head = tmp("head4");
        let f = r#"
@RestController
public class A {
    @GetMapping("/ok")
    public String ok() { return "ok"; }
}
"#;
        write_tree(&base, &[("src/A.java", f)]);
        write_tree(
            &head,
            &[
                ("src/A.java", f),
                (
                    "src/B.java",
                    r#"
@RestController
public class B {
    @GetMapping("/anon/new")
    public String run() { return "ok"; }
}
"#,
                ),
            ],
        );
        let allow = head.join("allow.json");
        std::fs::write(
            &allow,
            r#"{"rules":[{"kind":"new_unauthenticated_route","route":"/anon/new","reason":"public by design"}]}"#,
        )
        .unwrap();
        let r = gate_report_with_options(
            &base,
            &head,
            &GateOptions { strict_sinks: false, strict_annotations: false, strict_ui: false, reviewed_profile: false, reviewed_block: false, allow_path: Some(allow), cache_dir: None, cache_keys: None, light: false },
        )
        .unwrap();
        assert_eq!(r["summary"]["blocks"], 0);
        assert_eq!(r["summary"]["waived"], 1);
        assert_eq!(r["summary"]["exit_code"], 0);
    }

    /// 模板/前端 XSS 证据面漂移：默认只 warn（不进 exit_code），`strict_ui=true` 时升 block。
    /// 覆盖 ui_xss_sink_added 与 ui_xss_removed/tier 恢复方向不误报；且 URL 绑定族同样受 strict_ui 控制。
    #[test]
    fn strict_ui_promotes_structural_ui_drift_to_block() {
        let base = tmp("base-ui-strict");
        let head = tmp("head-ui-strict");
        let common_java = r#"
@RestController
public class A {
    @GetMapping("/ok")
    public String ok() { return "ok"; }
}
"#;
        let tpl_base = r#"<html><body><div th:text="${msg}">x</div></body></html>
"#;
        // head 模板新增 th:utext 非转义输出（结构性强汇）→ ui_xss_sink_added。
        let tpl_head = r#"<html><body><div th:text="${msg}">x</div><div th:utext="${msg}">y</div></body></html>
"#;
        write_tree(&base, &[("src/A.java", common_java), ("src/main/resources/templates/index.html", tpl_base)]);
        write_tree(&head, &[("src/A.java", common_java), ("src/main/resources/templates/index.html", tpl_head)]);
        let default = gate_report(&base, &head).unwrap();
        let kinds: Vec<&str> = default["verdicts"].as_array().unwrap().iter().map(|v| v["kind"].as_str().unwrap_or("")).collect();
        assert!(kinds.contains(&"ui_xss_sink_added"), "default should report ui_xss_sink_added as warn: {kinds:?} {}", default["verdicts"]);
        assert_eq!(default["summary"]["blocks"], 0, "UI drift is advisory by default");
        assert_eq!(default["summary"]["exit_code"], 0);
        let strict = gate_report_with_options(&base, &head, &GateOptions { strict_sinks: false, strict_annotations: false, strict_ui: true, reviewed_profile: false, reviewed_block: false, allow_path: None, cache_dir: None, cache_keys: None, light: false }).unwrap();
        let sv: Vec<&Value> = strict["verdicts"].as_array().unwrap().iter().collect();
        let ui = sv.iter().find(|v| v["kind"] == "ui_xss_sink_added").expect("strict should still report ui_xss_sink_added");
        assert_eq!(ui["severity"], "block", "strict_ui promotes UI drift to block: {ui}");
        assert_eq!(strict["summary"]["blocks"], 1, "{}", strict["summary"]);
        assert_eq!(strict["summary"]["exit_code"], 2);
        assert_eq!(strict["summary"]["strict_ui"], true);
        // 同一棵树自比较：strict_ui 下 0 verdicts、exit_code 0（不误报自身）。
        let same = gate_report_with_options(&base, &base, &GateOptions { strict_sinks: false, strict_annotations: false, strict_ui: true, reviewed_profile: false, reviewed_block: false, allow_path: None, cache_dir: None, cache_keys: None, light: false }).unwrap();
        assert_eq!(same["verdicts"].as_array().unwrap().len(), 0, "self compare should have no verdicts: {}", same["verdicts"]);
        assert_eq!(same["summary"]["exit_code"], 0);
    }

    /// `strict_annotations=true` 时既有入口的注解回退（covered→absent）从 warn 升 block；默认仍 warn。
    #[test]
    fn strict_annotations_blocks_covered_to_absent() {
        let base = tmp("base-ann-strict");
        let head = tmp("head-ann-strict");
        let advisor = r#"
@Configuration
public class ShiroConfig {
    @Bean
    public AuthorizationAttributeSourceAdvisor authorizationAttributeSourceAdvisor() { return null; }
}
"#;
        let cfg = r#"
@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
        return http.build();
    }
}
"#;
        let ctrl_base = r#"
@RestController
public class AdminController {
    @RequiresPermissions("admin:view")
    @GetMapping("/admin/view")
    public String view() { return "ok"; }
}
"#;
        // head：去掉方法级 @RequiresPermissions（注解回退 covered→absent）。
        let ctrl_head = ctrl_base.replace("    @RequiresPermissions(\"admin:view\")\n", "");
        write_tree(&base, &[("src/ShiroConfig.java", advisor), ("src/SecurityConfig.java", cfg), ("src/AdminController.java", ctrl_base)]);
        write_tree(&head, &[("src/ShiroConfig.java", advisor), ("src/SecurityConfig.java", cfg), ("src/AdminController.java", &ctrl_head)]);
        let default = gate_report(&base, &head).unwrap();
        let dk: Vec<&str> = default["verdicts"].as_array().unwrap().iter().map(|v| v["kind"].as_str().unwrap_or("")).collect();
        assert!(dk.contains(&"annotation_regression"), "default should warn annotation_regression: {dk:?} {}", default["verdicts"]);
        let warn_v = default["verdicts"].as_array().unwrap().iter().find(|v| v["kind"] == "annotation_regression").unwrap();
        assert_eq!(warn_v["severity"], "warn", "default annotation_regression is warn: {warn_v}");
        let strict = gate_report_with_options(&base, &head, &GateOptions { strict_sinks: false, strict_annotations: true, strict_ui: false, reviewed_profile: false, reviewed_block: false, allow_path: None, cache_dir: None, cache_keys: None, light: false }).unwrap();
        let sv = strict["verdicts"].as_array().unwrap();
        let blk = sv.iter().find(|v| v["kind"] == "annotation_regression").expect("strict should report annotation_regression");
        assert_eq!(blk["severity"], "block", "strict_annotations promotes annotation_regression to block: {blk}");
        assert!(strict["summary"]["blocks"].as_u64().unwrap() >= 1, "{}", strict["summary"]);
        assert_eq!(strict["summary"]["exit_code"], 2);
        assert_eq!(strict["summary"]["strict_annotations"], true);
    }

    #[test]
    fn clean_refactor_passes() {
        let base = tmp("base2");
        let head = tmp("head2");
        let f1 = r#"
@RestController
public class A {
    @GetMapping("/ok")
    public String ok() { String x = "ok"; return x; }
}
"#;
        let f2 = f1.replace("String x = \"ok\"; return x;", "String y = \"ok\"; return y;");
        write_tree(&base, &[("src/A.java", f1)]);
        write_tree(&head, &[("src/A.java", &f2)]);
        let r = gate_report(&base, &head).unwrap();
        assert_eq!(r["summary"]["blocks"], 0);
        assert_eq!(r["summary"]["exit_code"], 0);
    }

    /// 模板桥接链是启发式（killed_at=reach, tier=heuristic）：新增结构性模板 XSS 时，
    /// 不能把它当作已连到入口的 linked sink 让 strict_sinks 直接阻断；仍由 ui 证据面 advisory 报出。
    #[test]
    fn template_bridge_chain_does_not_become_strict_linked_sink() {
        let base = tmp("base-template-bridge");
        let head = tmp("head-template-bridge");
        let ctrl = r#"
@RestController
public class A {
    @GetMapping("/ok")
    public String ok() { return "ok"; }
}
"#;
        let tpl_base = r#"<html><body><div th:text="${msg}">x</div></body></html>
"#;
        let tpl_head = r#"<html><body><div th:text="${msg}">x</div><div th:utext="${msg}">y</div></body></html>
"#;
        write_tree(&base, &[("src/A.java", ctrl), ("src/main/resources/templates/index.html", tpl_base)]);
        write_tree(&head, &[("src/A.java", ctrl), ("src/main/resources/templates/index.html", tpl_head)]);
        let strict = GateOptions { strict_sinks: true, strict_ui: false, ..GateOptions::default() };
        let same = gate_report_with_options(&head, &head, &strict).unwrap();
        assert_eq!(same["summary"]["blocks"], 0, "self compare no verdicts: {}", same["verdicts"]);
        let snap = load_snapshot(&head).unwrap();
        let xss_tpl: Vec<_> = snap.linked_sinks.iter().filter(|(f, k)| k == "xss" && f.starts_with("src/main/resources/templates/")).cloned().collect();
        assert!(xss_tpl.is_empty(), "heuristic template chain must not enter linked_sinks: {xss_tpl:?}");
        let r = gate_report_with_options(&base, &head, &strict).unwrap();
        let kinds: Vec<&str> = r["verdicts"].as_array().unwrap().iter().map(|v| v["kind"].as_str().unwrap_or("")).collect();
        assert!(kinds.contains(&"ui_xss_sink_added"), "template XSS drift is still visible via ui evidence: {kinds:?} {}", r["verdicts"]);
        assert!(!kinds.contains(&"dangerous_sink_added"), "heuristic template bridge is not a strict linked sink: {kinds:?}");
        assert_eq!(r["summary"]["blocks"], 0);
        assert_eq!(r["summary"]["exit_code"], 0);
    }

/// 对照：直接构造 gate 的严格汇输入（head.linked_sinks 有 xss 汇、base 没有），严格模式仍判 dangerous_sink_added。
/// 只验证 diff_fields 的闸门行为，不声称这是从真实 JS 源码得到的 native 链。
#[test]
fn native_linked_xss_sink_still_blocks_strict_sinks() {
    let mk = |linked: bool| Snapshot {
        file_hash: BTreeMap::new(), routes: BTreeMap::new(), route_guards: BTreeMap::new(), route_auth: BTreeMap::new(),
        sinks: if linked { [("app/X.java".to_string(), "xss".to_string())].into_iter().collect() } else { BTreeSet::new() },
        shown_sinks: BTreeSet::new(),
        linked_sinks: if linked { [("app/X.java".to_string(), "xss".to_string())].into_iter().collect() } else { BTreeSet::new() },
        indirect_sinks: BTreeSet::new(), auth_patterns: BTreeMap::new(), route_annotations: BTreeMap::new(),
        ui_candidates: BTreeSet::new(), ui_tiers: BTreeMap::new(), url_candidates: BTreeSet::new(), url_tiers: BTreeMap::new(),
        chain_count: if linked { 1 } else { 0 }, shown_count: 0, reviewed_chains: BTreeMap::new(),
    };
    let base = mk(false);
    let head = mk(true);
    let diffs = diff_fields(&base, &head, true, false, false);
    let kinds: Vec<&str> = diffs.3.iter().map(|v| v["kind"].as_str().unwrap_or("")).collect();
    assert!(kinds.contains(&"dangerous_sink_added"), "strict linked xss must block: {kinds:?}");
    assert!(diffs.3.iter().any(|v| v["severity"] == "block"));
    let default = diff_fields(&base, &head, false, false, false);
    assert!(default.3.iter().all(|v| v["kind"] != "dangerous_sink_added"), "default must not block via linked_sinks: {:?}", default.3);
}
}
