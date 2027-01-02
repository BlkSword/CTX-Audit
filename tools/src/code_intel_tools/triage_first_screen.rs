// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 首屏分层视图（`triage-first-screen/v1`）：只做展示层的同族归并与层内排序。
//!
//! 约束（Phase 1，低风险）：
//! - **不改原始 `leads` 数组**：顺序、行数、`id`、`priority`/`evidence.tier`/`confirmed_*`
//!   以及 truth 评测输入全部保持原口径；本模块只读取已经完整构造的 leads（未截断前）。
//! - 聚类键为 `source + file + kind`：同一文件同一来源同一类证据的多行近邻候选折成一簇，
//!   `cluster_size`/`members` 保留全部行；Phase 2f：template_xss_candidate bridge chain 的 xss
//!   镜像行折入同文件 `ui/xss` 簇（`mirror_rows`；仅展示层，不删 legacy 行），无 UI 对应者的
//!   孤立 bridge 仍保留其原簇；其余来源/kind 不合并。
//! - 层规则：`focus` = P1 或 P2 且代表 lead 带焦点互指/数据流信号；`next` = 其余 P2；
//!   `rest` = P3。焦点信号全部来自已有字段（互指布尔、模板渲染链接、配置 linked_count、
//!   template-dataflow 的 read_path / datatable_row.variables_resolved），不新增判据、不推断结论。
//! - 同簇代表 lead：优先级高者在前；同优先级时焦点信号多者在前；再按行号、原始下标（确定性）。
//! - 簇排序：原优先级 → 层 → 证据强度（Phase 2：corroborated > structural > heuristic）→ 簇内并集焦点信号数 → 代表焦点信号数 → 簇大小 → 来源/文件/行/类。
//! - Phase 2 `evidence_strength` 仅参与**层内排序**：`corroborated`=带跨面互指（权限→模板）/xss 排除/配置关联/模板数据流等第二项证据；
//!   `structural`=仅有结构性信号（如 url_scheme_unbounded / 类内不对称 / native chain structural）；
//!   `heuristic`=其余。第三字段仍是展示层标注，绝不等同于 `confirmed` 或 `evidence.tier`。
//! - 输出 groups 截断到 `raw_returned`（与 legacy `--limit` 相同预算：100 条默认 = 100 簇；
//!   legacy `leads` 仍返回 100 条原始行）；`groups_total` 始终报全量簇数。

use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// 焦点信号（仅来自已有字段的事实标注，不是新判据）。顺序同时是输出顺序。
pub(crate) const FOCUS_SIGNALS: [&str; 10] = [
    "priority_p1",
    "permission_renders_xss_template",
    "permission_class_asymmetry",
    "ui_render_route_auth_gap",
    "ui_xss_filter_excluded",
    "ui_url_scheme_unbounded",
    "ui_dataflow_model_to_mapper_column",
    "ui_dataflow_row_to_mapper_column",
    "chain_native_structural_http",
    "config_linked_leads",
];

#[derive(Default, Clone, Copy)]
struct DataflowSignals {
    row_to_mapper_column: bool,
    model_to_mapper_column: bool,
}

/// 从桥接链 lead 的 `template_dataflow` 建 (ui file, ui line) → 数据流信号索引。
/// 只认已经存在的启发式静态字段：`datatable_row.variables_resolved > 0` 表示行字段接上了
/// mapper 列；`read_path` 非空（或 `variables_resolved_to_mybatis > 0`）表示模板变量接上了列。
/// 这里不升级 `tier`，也不声称赋值控制/实际渲染被证明。
fn dataflow_index(leads: &[Value]) -> BTreeMap<(String, u64), DataflowSignals> {
    let mut map: BTreeMap<(String, u64), DataflowSignals> = BTreeMap::new();
    for l in leads {
        if l["source"].as_str() != Some("chain") || l["template_xss_candidate"].as_bool() != Some(true) {
            continue;
        }
        let tr = &l["template_render"];
        let (Some(file), Some(line)) = (tr["ui_file"].as_str(), tr["ui_line"].as_u64()) else { continue };
        let td = &l["template_dataflow"];
        if !td.is_object() {
            continue;
        }
        let row_ok = td["datatable_row"]["variables_resolved"].as_u64().unwrap_or(0) > 0;
        let model_ok = td["read_path"].is_object() || td["variables_resolved_to_mybatis"].as_u64().unwrap_or(0) > 0;
        if !row_ok && !model_ok {
            continue;
        }
        let e = map.entry((file.to_string(), line)).or_default();
        e.row_to_mapper_column |= row_ok;
        e.model_to_mapper_column |= model_ok;
    }
    map
}

fn passed_stage(l: &Value, stage: &str) -> bool {
    l.get("passed")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().any(|x| x.as_str() == Some(stage)))
        .unwrap_or(false)
}

fn signals_for_lead(l: &Value, df: &BTreeMap<(String, u64), DataflowSignals>) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    if l["priority_rank"].as_u64().unwrap_or(3) == 1 {
        out.push("priority_p1");
    }
    match l["source"].as_str().unwrap_or("") {
        "permission" => {
            if l["renders_xss_template"].as_bool() == Some(true) {
                out.push("permission_renders_xss_template");
            }
            if l["file_has_peer_annotations"].as_bool() == Some(true) {
                out.push("permission_class_asymmetry");
            }
        }
        "ui" => {
            if l["render_links_auth_gap_count"].as_u64().unwrap_or(0) > 0 {
                out.push("ui_render_route_auth_gap");
            }
            if l["xss_filter_excluded"].as_bool() == Some(true) {
                out.push("ui_xss_filter_excluded");
            }
            if l["url_scheme_unbounded"].as_bool() == Some(true) {
                out.push("ui_url_scheme_unbounded");
            }
            if let (Some(file), Some(line)) = (l["file"].as_str(), l["line"].as_u64()) {
                if let Some(d) = df.get(&(file.to_string(), line)) {
                    if d.model_to_mapper_column { out.push("ui_dataflow_model_to_mapper_column"); }
                    if d.row_to_mapper_column { out.push("ui_dataflow_row_to_mapper_column"); }
                }
            }
        }
        "chain" => {
            // 仅 native structural、真实 http 入口、已通过 reach+guard 的两个漏斗关键步、
            // 且不是常量参数（argument_constant=true 的 T142-144 类噪声不进 focus）。
            if l["template_xss_candidate"].as_bool() != Some(true)
                && l["tier"].as_str() == Some("structural")
                && l["entry_kind"].as_str() == Some("http")
                && passed_stage(l, "reach")
                && passed_stage(l, "guard")
                && l["evidence"]["argument_constant"].as_bool() != Some(true)
            {
                out.push("chain_native_structural_http");
            }
        }
        "config" => {
            if l["linked_count"].as_u64().unwrap_or(0) > 0 {
                out.push("config_linked_leads");
            }
        }
        _ => {}
    }
    out
}

#[derive(Clone)]
struct RowInfo<'a> {
    idx: usize,
    lead: &'a Value,
    signals: Vec<&'static str>,
    strength: &'static str,
    strength_rank: u8,
    risk: &'static str,
    risk_rank: u8,
    // Phase 2f: a template_xss_candidate bridge chain row that mirrors an existing UI cluster
    // (same file + xss). It is folded into that UI cluster for first-screen display only.
    mirror: bool,
}

struct Cluster<'a> {
    rows: Vec<RowInfo<'a>>,
    layer: &'static str,
    signals: Vec<&'static str>,
    primary_signals: Vec<&'static str>,
    strength: &'static str,
    strength_rank: u8,
    risk: &'static str,
    risk_rank: u8,
    mirror_rows: usize,
}

/// Phase 2：层内证据强度（仅用于展示排序；不回写 tier/priority/score/confirmed）。
fn evidence_strength(l: &Value, signals: &[&'static str]) -> (&'static str, u8) {
    if priority_rank(l) == 1 {
        return ("p1", 4);
    }
    // "corroborated" means there is a second concrete evidence fact beyond a generic
    // structural signal: cross-source reverse link, config exclusion, or template dataflow.
    // Pure render-link presence (ui_render_route_auth_gap alone), url scheme unbounded,
    // permission class asymmetry and native-chain structural are "structural", not corroborated.
    // This keeps high-signal structural evidence (e.g. permission class asymmetry for a
    // specific handler) in front of heuristic rows without inflating it above verified linkage.
    // Phase 2c：native structural HTTP chain 仅当未被漏斗淘汰（无 killed_at）才可 corroborated；
    // 被 control 等阶段淘汰的 chain 仍是 focus 结构性线索（chain_native_structural_http 信号保留，
    // 不改变 layer），但降为 structural、排在同层其他 corroborated 之后。仅展示排序，不改原字段。
    let chain_killed = l["killed_at"].is_string() || l["evidence"]["killed_at"].is_string();
    let corroborated = signals.iter().any(|s| matches!(*s,
        "permission_renders_xss_template"
            | "ui_xss_filter_excluded"
            | "ui_dataflow_model_to_mapper_column"
            | "ui_dataflow_row_to_mapper_column"
            | "config_linked_leads"
    )) || (signals.contains(&"chain_native_structural_http") && !chain_killed);
    if corroborated {
        return ("corroborated", 3);
    }
    if !signals.is_empty() {
        // Any remaining structural signal (render-link auth gap, URL scheme unbounded,
        // permission class asymmetry, config/permission fact) is structural, not heuristic.
        return ("structural", 2);
    }
    // native structural chain without HTTP entry (library entry/callback) is still a
    // structural engine candidate; put it ahead of bare heuristic rows within the same layer.
    if l["source"].as_str() == Some("chain")
        && l["template_xss_candidate"].as_bool() != Some(true)
        && l["tier"].as_str() == Some("structural")
        && l["evidence"]["argument_constant"].as_bool() != Some(true)
        && passed_stage(l, "reach")
        && passed_stage(l, "guard")
    {
        return ("structural", 2);
    }
    ("heuristic", 1)
}

/// Phase 2b：层内二次排序的**低置信形态提示**（只在同层同 evidence_strength 内做次级排序；
/// 不回写 legacy priority/tier/score/confirmed，也不删任何候选）。
/// `numeric_id_onclick`：UI XSS `js_string_concat` + `onclick/onerror` 的表达式里只拼接数字 ID 字段
/// （`row.roleId`/`row.userId` 等），没有 triage 既有 P1 口径认可的文字类字段（Title/title/Content/content/
/// Message/message/msg/remark/memo/info/Name/name）。这类形态仅作展示层靠后提示，仍需人工核对
/// 实际数据类型/上下文；带文字类字段的**不**标记。其余 UI 格局不标记，保持原有证据等级排序。
fn heuristic_risk(l: &Value) -> (&'static str, u8) {
    if l["source"].as_str() == Some("ui")
        && l["kind"].as_str() == Some("xss")
        && l["context"].as_str() == Some("js_string_concat")
        && matches!(l["sink"].as_str(), Some("onclick") | Some("onerror"))
    {
        let expr = l["expr"].as_str().unwrap_or("");
        let text_field = ["Title", "title", "Content", "content", "Message", "message", "msg", "remark", "Remark", "memo", "info"]
            .iter()
            .any(|t| expr.contains(*t));
        let name_field = (expr.contains("Name") || expr.contains("name"))
            && !expr.contains("tableName") && !expr.contains("columnName") && !expr.contains("fieldName");
        if !text_field && !name_field && expr.contains("Id") {
            return ("numeric_id_onclick", 1);
        }
    }
    ("", 0)
}

fn layer_order(layer: &str) -> u8 {
    match layer {
        "focus" => 0,
        "next" => 1,
        _ => 2,
    }
}

fn src_rank(source: &str) -> u8 {
    match source {
        "permission" | "config" | "authz_category" => 0,
        "ui" => 1,
        "chain" => 2,
        "scan" => 3,
        _ => 4,
    }
}

fn priority_rank(l: &Value) -> u64 {
    l["priority_rank"].as_u64().unwrap_or(3)
}

fn line_no(l: &Value) -> u64 {
    l["line"].as_u64().unwrap_or(0)
}

/// 供 Markdown/JSON 共用的紧凑展示投影：只拷贝首屏渲染与下钻需要的字段；
/// 完整原始对象仍由 legacy `leads`（及 `--limit 0`/`--scan` 全量）给出，不把大块证据复制进首屏视图。
const COMPACT_KEYS: [&str; 48] = [
    "id", "priority", "priority_rank", "source", "kind", "evidence_class",
    "file", "line", "method", "route", "handler", "context", "sink", "expr",
    "fact", "why", "refute",
    "chain_id", "tier", "killed_at", "score", "entry_kind", "entry_is_callback",
    "missing_for_confirmed", "template_dataflow_summary",
    "confirmed_by_engine", "reviewed_confirmed", "dynamic_verified", "review",
    "render_link_count", "render_links", "render_links_auth_gap_count",
    "renders_xss_template", "rendered_xss_template_count", "rendered_xss_templates",
    "xss_filter_excluded", "url_scheme_unbounded", "druid_console_route",
    "file_has_peer_annotations", "same_file_auth_annotations", "linked_count",
    "state_changing", "template_xss_candidate", "config_refs",
    "reviewed_profile_enabled", "reviewed_profile_promoted", "base_priority", "priority_basis",
];

fn compact_lead(l: &Value, signals: &[&'static str]) -> Value {
    let mut out = Map::new();
    for k in COMPACT_KEYS {
        if let Some(v) = l.get(k) {
            if !v.is_null() {
                out.insert(k.to_string(), v.clone());
            }
        }
    }
    out.insert("signals".to_string(), json!(signals));
    let (risk, _risk_rank) = heuristic_risk(l);
    if !risk.is_empty() { out.insert("heuristic_risk".to_string(), json!(risk)); }
    Value::Object(out)
}

/// 纯函数：输入是未截断的全量 leads（已带 legacy `id`），输出顶层 `first_screen` 对象。
/// `raw_returned` = legacy `leads` 本次返回行数，也是首屏返回簇数上限（同预算）。
pub(crate) fn build_first_screen(leads: &[Value], raw_returned: usize) -> Value {
    let df = dataflow_index(leads);
    // Phase 2f: a template_xss_candidate bridge chain row is a heuristic mirror of an existing
    // UI candidate on the same template. Display only: fold such mirror rows into the existing
    // source=ui+file+kind=xss cluster so they no longer occupy separate top-N slots. Orphan
    // bridge rows (no UI counterpart) keep their original cluster/key and remain visible.
    let ui_keys: BTreeSet<(String, String, String)> = leads.iter()
        .filter(|l| l["source"].as_str() == Some("ui"))
        .map(|l| ("ui".to_string(), l["file"].as_str().unwrap_or("").to_string(), l["kind"].as_str().unwrap_or("").to_string()))
        .collect();
    let mut grouped: BTreeMap<(String, String, String), Vec<RowInfo>> = BTreeMap::new();
    let mut merged_mirror_rows = 0usize;
    for (idx, l) in leads.iter().enumerate() {
        let signals = signals_for_lead(l, &df);
        let mut key = (
            l["source"].as_str().unwrap_or("").to_string(),
            l["file"].as_str().unwrap_or("").to_string(),
            l["kind"].as_str().unwrap_or("").to_string(),
        );
        let is_bridge_mirror = l["source"].as_str() == Some("chain")
            && l["template_xss_candidate"].as_bool() == Some(true)
            && l["kind"].as_str() == Some("xss");
        let mirror = if is_bridge_mirror {
            let ui_key = ("ui".to_string(), key.1.clone(), "xss".to_string());
            if ui_keys.contains(&ui_key) {
                key = ui_key;
                merged_mirror_rows += 1;
                true
            } else { false }
        } else { false };
        let (strength, strength_rank) = evidence_strength(l, &signals);
        let (risk, risk_rank) = heuristic_risk(l);
        grouped.entry(key).or_default().push(RowInfo { idx, lead: l, signals, strength, strength_rank, risk, risk_rank, mirror });
    }
    let mut clusters: Vec<Cluster> = Vec::with_capacity(grouped.len());
    for (_key, mut rows) in grouped {
        rows.sort_by(|a, b| {
            priority_rank(a.lead)
                .cmp(&priority_rank(b.lead))
                .then_with(|| a.mirror.cmp(&b.mirror))
                .then_with(|| b.strength_rank.cmp(&a.strength_rank))
                .then_with(|| a.risk_rank.cmp(&b.risk_rank))
                .then_with(|| b.signals.len().cmp(&a.signals.len()))
                .then_with(|| line_no(a.lead).cmp(&line_no(b.lead)))
                .then_with(|| a.idx.cmp(&b.idx))
        });
        let primary = &rows[0];
        let primary_signals = primary.signals.clone();
        let signals: Vec<&'static str> = FOCUS_SIGNALS
            .iter()
            .filter(|s| rows.iter().any(|r| r.signals.iter().any(|x| x == *s)))
            .copied()
            .collect();
        let pr = priority_rank(primary.lead);
        let layer = if pr == 1 {
            "focus"
        } else if pr == 2 && !primary_signals.is_empty() {
            "focus"
        } else if pr == 2 {
            "next"
        } else {
            "rest"
        };
        let strength = rows[0].strength;
        let strength_rank = rows[0].strength_rank;
        let risk = rows[0].risk;
        let risk_rank = rows[0].risk_rank;
        let mirror_rows = rows.iter().filter(|r| r.mirror).count();
        clusters.push(Cluster { rows, layer, signals, primary_signals, strength, strength_rank, risk, risk_rank, mirror_rows });
    }
    clusters.sort_by(|a, b| {
        let pa = a.rows[0].lead;
        let pb = b.rows[0].lead;
        priority_rank(pa)
            .cmp(&priority_rank(pb))
            .then_with(|| layer_order(a.layer).cmp(&layer_order(b.layer)))
            .then_with(|| b.strength_rank.cmp(&a.strength_rank))
            .then_with(|| a.risk_rank.cmp(&b.risk_rank))
            .then_with(|| b.signals.len().cmp(&a.signals.len()))
            .then_with(|| b.primary_signals.len().cmp(&a.primary_signals.len()))
            .then_with(|| b.rows.len().cmp(&a.rows.len()))
            .then_with(|| src_rank(pa["source"].as_str().unwrap_or("")).cmp(&src_rank(pb["source"].as_str().unwrap_or(""))))
            .then_with(|| pa["file"].as_str().unwrap_or("").cmp(pb["file"].as_str().unwrap_or("")))
            .then_with(|| line_no(pa).cmp(&line_no(pb)))
            .then_with(|| pa["kind"].as_str().unwrap_or("").cmp(pb["kind"].as_str().unwrap_or("")))
    });
    let groups_total = clusters.len();
    let shown = raw_returned.min(groups_total);
    let mut groups: Vec<Value> = Vec::with_capacity(shown);
    let mut by_layer: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows_by_layer: BTreeMap<String, usize> = BTreeMap::new();
    for k in ["focus", "next", "rest"] {
        by_layer.insert(k.to_string(), 0);
        rows_by_layer.insert(k.to_string(), 0);
    }
    let mut by_primary_source: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_primary_priority: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_primary_evidence_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_evidence_strength: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_heuristic_risk: BTreeMap<String, usize> = BTreeMap::new();
    by_heuristic_risk.insert("numeric_id_onclick".to_string(), 0);
    let mut signal_clusters_returned: BTreeMap<String, usize> = BTreeMap::new();
    for s in FOCUS_SIGNALS { signal_clusters_returned.insert(s.to_string(), 0); }
    let mut rows_represented = 0usize;
    let mut distinct_files: BTreeSet<String> = BTreeSet::new();
    for (i, c) in clusters.iter().take(shown).enumerate() {
        let primary = c.rows[0].lead;
        let source = primary["source"].as_str().unwrap_or("");
        let kind = primary["kind"].as_str().unwrap_or("");
        let file = primary["file"].as_str().unwrap_or("");
        let priority = primary["priority"].as_str().unwrap_or("P3");
        let evidence_class = primary["evidence_class"].as_str().unwrap_or("");
        let members: Vec<Value> = c.rows.iter().map(|r| compact_lead(r.lead, &r.signals)).collect();
        groups.push(json!({
            "cluster_id": format!("FS{:03}", i + 1),
            "rank": i + 1,
            "layer": c.layer,
            "cluster_size": c.rows.len(),
            "mirror_rows": c.mirror_rows,
            "source": source,
            "kind": kind,
            "file": file,
            "priority": priority,
            "priority_rank": priority_rank(primary),
            "evidence_class": evidence_class,
            "lead_id": if primary["id"].is_string() { primary["id"].clone() } else { json!(format!("L{:03}", c.rows[0].idx + 1)) },
            "signals": c.signals,
            "primary_signals": c.primary_signals,
            "evidence_strength": c.strength,
            "evidence_strength_rank": c.strength_rank,
            "heuristic_risk": if c.risk.is_empty() { Value::Null } else { json!(c.risk) },
            "heuristic_risk_rank": c.risk_rank,
            "primary": compact_lead(primary, &c.primary_signals),
            "members": members,
        }));
        rows_represented += c.rows.len();
        distinct_files.insert(file.to_string());
        *by_layer.entry(c.layer.to_string()).or_default() += 1;
        *rows_by_layer.entry(c.layer.to_string()).or_default() += c.rows.len();
        *by_primary_source.entry(source.to_string()).or_default() += 1;
        *by_primary_priority.entry(priority.to_string()).or_default() += 1;
        *by_primary_evidence_class.entry(evidence_class.to_string()).or_default() += 1;
        *by_evidence_strength.entry(c.strength.to_string()).or_default() += 1;
        if !c.risk.is_empty() { *by_heuristic_risk.entry(c.risk.to_string()).or_default() += 1; }
        for s in &c.signals {
            if let Some(v) = signal_clusters_returned.get_mut(*s) { *v += 1; }
        }
    }
    let stats = json!({
        "schema": "triage-first-screen-stats/v1",
        "groups_total": groups_total,
        "groups_returned": shown,
        "leads_total": leads.len(),
        "raw_leads_returned": raw_returned,
        "template_bridge_mirrors_folded": merged_mirror_rows,
        "rows_represented": rows_represented,
        "rows_folded": rows_represented.saturating_sub(shown),
        "distinct_files_returned": distinct_files.len(),
        "by_layer": by_layer,
        "rows_by_layer": rows_by_layer,
        "by_primary_source": by_primary_source,
        "by_primary_priority": by_primary_priority,
        "by_primary_evidence_class": by_primary_evidence_class,
        "by_evidence_strength": by_evidence_strength,
        "by_heuristic_risk": by_heuristic_risk,
        "signal_clusters_returned": signal_clusters_returned,
    });
    json!({
        "schema": "triage-first-screen/v1",
        "basis": "展示层归并视图：不改原始 leads 顺序/行数/证据判据/确认布尔，也不作为 truth 评测输入。主聚类键 source+file+kind（同簇多行代表同一证据面上的近邻候选）；另将 template_xss_candidate bridge chain 的 xss 镜像行折入同文件 UI xss 簇（mirror_rows；仅展示层归并，不删 legacy 行），合并仅减少首屏重复，不减少事实。",
        "folding_key": ["source", "file", "kind"],
        "mirror_folding": "chain template_xss_candidate=true kind=xss with a same-file ui xss cluster is folded into that ui cluster (mirror_rows counts them); orphan bridge rows without a UI counterpart retain their original cluster",
        "layers": {
            "focus": "P1，或 P2 且代表 lead 至少带一个 focus_signals（已有互指/数据流字段）",
            "next": "P2 的其余簇",
            "rest": "P3 的簇"
        },
        "focus_signals": FOCUS_SIGNALS,
        "note": "cluster_size 保留原始行数；members 含全部成员（首项为代表 lead；Phase 2f 起同文件 UI xss 簇末的 template bridge mirror 行也计入 members；mirror_rows 标出其中镜像行数，仍不删 legacy leads），signals 是簇内并集（镜像行不新增 focus signal），primary_signals 是代表 lead 自身信号；模板数据流信号仅来自启发式静态字段（read_path / datatable_row.variables_resolved），不升级 tier、不声称 confirmed。Phase 2 的 evidence_strength/evidence_strength_rank 仅用于层内排序（corroborated=带跨面互指/数据流/配置排除/权限→XSS 模板等第二项证据；structural=仅有结构性信号（含 auth gap、url_scheme、类内不对称、被 control 淘汰的 native chain 等）；heuristic=其余），不是漏洞确认等级。Phase 2b heuristic_risk 仅同层同 strength 内的次级排序提示：numeric_id_onclick=UI xss js_string_concat onclick/onerror 且表达式仅拼接 *Id 类字段、无文字类字段，靠后展示但不删除/不降 priority/tier/score。",
        "stats": stats,
        "groups": groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lead(priority_rank: u8, source: &str, file: &str, line: u64, kind: &str) -> Value {
        json!({
            "id": format!("T{:03}", line),
            "priority": format!("P{}", priority_rank),
            "priority_rank": priority_rank,
            "source": source,
            "kind": kind,
            "evidence_class": if source == "permission" || source == "config" { "fact" } else { "lead" },
            "file": file,
            "line": line,
            "fact": format!("{source}:{kind} line {line}"),
            "why": "why",
            "refute": "refute",
        })
    }

    #[test]
    fn folds_same_source_file_kind_and_keeps_original_rows_untouched() {
        let leads = vec![
            lead(2, "ui", "t.html", 10, "xss"),
            lead(2, "ui", "t.html", 30, "xss"),
            { let mut l = lead(2, "ui", "t.html", 20, "xss"); l["xss_filter_excluded"] = json!(true); l },
            lead(3, "ui", "t.html", 40, "xss"),
            lead(2, "ui", "t.html", 5, "url_binding"),
            { let mut l = lead(2, "permission", "C.java", 7, "missing_permission_annotation"); l["file_has_peer_annotations"] = json!(true); l },
            { let mut l = lead(2, "permission", "C.java", 17, "missing_permission_annotation"); l["file_has_peer_annotations"] = json!(true); l },
        ];
        let before = serde_json::to_string(&leads).unwrap();
        let fs = build_first_screen(&leads, 100);
        assert_eq!(serde_json::to_string(&leads).unwrap(), before, "builder must be read-only over raw leads");
        assert_eq!(fs["stats"]["groups_total"], 3);
        assert_eq!(fs["stats"]["rows_represented"], 7);
        assert_eq!(fs["stats"]["rows_folded"], 4);
        // xss cluster: representative is the signal-bearing P2 line 20; then P2 line10/30, then P3 line40.
        let xss = fs["groups"].as_array().unwrap().iter().find(|g| g["kind"] == "xss").unwrap();
        assert_eq!(xss["cluster_size"], 4);
        assert_eq!(xss["layer"], "focus");
        assert_eq!(xss["primary"]["line"], 20);
        assert_eq!(xss["members"].as_array().unwrap().iter().map(|m| m["line"].as_u64().unwrap()).collect::<Vec<_>>(), vec![20, 10, 30, 40]);
        assert_eq!(xss["signals"], json!(["ui_xss_filter_excluded"]));
        // Same file different kind is a separate cluster and has no focus signal -> next.
        let url = fs["groups"].as_array().unwrap().iter().find(|g| g["kind"] == "url_binding").unwrap();
        assert_eq!(url["cluster_size"], 1);
        assert_eq!(url["layer"], "next");
        // Permission cluster is folded too (2 lines, class asymmetry signal -> focus).
        let perm = fs["groups"].as_array().unwrap().iter().find(|g| g["source"] == "permission").unwrap();
        assert_eq!(perm["cluster_size"], 2);
        assert_eq!(perm["layer"], "focus");
        assert_eq!(perm["signals"], json!(["permission_class_asymmetry"]));
        assert_eq!(perm["primary_signals"], json!(["permission_class_asymmetry"]));
        assert_eq!(perm["primary"]["line"], 7);
    }

    #[test]
    fn layers_order_p1_then_p2_focus_then_p2_next_then_p3_rest() {
        let leads = vec![
            lead(3, "ui", "z.html", 1, "xss"),
            lead(2, "ui", "b.html", 1, "xss"),
            { let mut l = lead(2, "ui", "a.html", 1, "xss"); l["xss_filter_excluded"] = json!(true); l },
            lead(1, "ui", "p.html", 1, "xss"),
            lead(2, "ui", "c.html", 1, "xss"),
        ];
        let fs = build_first_screen(&leads, 100);
        let gs = fs["groups"].as_array().unwrap();
        let order: Vec<(&str, &str)> = gs.iter().map(|g| (g["layer"].as_str().unwrap(), g["file"].as_str().unwrap())).collect();
        assert_eq!(order, vec![("focus", "p.html"), ("focus", "a.html"), ("next", "b.html"), ("next", "c.html"), ("rest", "z.html")]);
        assert_eq!(fs["stats"]["by_layer"], json!({"focus": 2, "next": 2, "rest": 1}));
        assert_eq!(fs["stats"]["by_primary_priority"], json!({"P1": 1, "P2": 3, "P3": 1}));
        // Deterministic across repeated builds.
        assert_eq!(fs, build_first_screen(&leads, 100));
    }

    #[test]
    fn dataflow_signals_come_from_bridge_chain_fields_on_the_same_template_line() {
        let mut ui = lead(2, "ui", "tpl/t.html", 48, "xss");
        ui["sink"] = json!("th:utext");
        let mut bridge_row = lead(3, "chain", "tpl/t.html", 48, "xss");
        bridge_row["template_xss_candidate"] = json!(true);
        bridge_row["template_render"] = json!({"ui_file": "tpl/t.html", "ui_line": 48});
        bridge_row["template_dataflow"] = json!({"read_path": null, "datatable_row": {"variables_resolved": 2}});
        let mut bridge_model = lead(3, "chain", "tpl/u.html", 10, "xss");
        bridge_model["template_xss_candidate"] = json!(true);
        bridge_model["template_render"] = json!({"ui_file": "tpl/u.html", "ui_line": 10});
        bridge_model["template_dataflow"] = json!({"read_path": {"column": "notice_content"}, "datatable_row": {"variables_resolved": 0}});
        let mut ui_u = lead(2, "ui", "tpl/u.html", 10, "xss");
        ui_u["render_links_auth_gap_count"] = json!(0);
        let leads = vec![ui, bridge_row, ui_u, bridge_model];
        let fs = build_first_screen(&leads, 100);
        let gs = fs["groups"].as_array().unwrap();
        assert_eq!(gs.len(), 2, "bridge mirror rows fold into their UI counterparts");
        let g_row = gs.iter().find(|g| g["source"] == "ui" && g["file"] == "tpl/t.html").unwrap();
        assert_eq!(g_row["layer"], "focus");
        assert_eq!(g_row["primary_signals"], json!(["ui_dataflow_row_to_mapper_column"]));
        // Phase 2f: template bridge chain rows are folded into the same-file UI xss cluster (display only).
        assert_eq!(g_row["cluster_size"], 2);
        assert_eq!(g_row["mirror_rows"], 1);
        assert!(g_row["members"].as_array().unwrap().iter().any(|m| m["source"] == "chain"), "bridge member must remain in members");
        assert!(gs.iter().all(|g| g["source"] != "chain"), "no separate bridge cluster should remain: {gs:?}");
        assert_eq!(fs["stats"]["template_bridge_mirrors_folded"], 2, "both t and u bridge mirror rows folded");
        let g_u = gs.iter().find(|g| g["source"] == "ui" && g["file"] == "tpl/u.html").unwrap();
        assert_eq!(g_u["cluster_size"], 2);
        assert_eq!(g_u["mirror_rows"], 1);
        assert_eq!(g_u["layer"], "focus");
        assert_eq!(g_u["primary_signals"], json!(["ui_dataflow_model_to_mapper_column"]));
    }

    #[test]
    fn chain_focus_requires_native_structural_http_with_reach_guard_and_non_constant_argument() {
        let mk = |id: &str, template: bool, tier: &str, entry: &str, passed: Value, arg_const: bool, source: &str| {
            let mut l = lead(2, "chain", "C.java", 100, "header_injection");
            l["id"] = json!(id);
            l["template_xss_candidate"] = json!(template);
            l["tier"] = json!(tier);
            l["entry_kind"] = json!(entry);
            l["passed"] = passed;
            l["evidence"] = json!({"argument_constant": arg_const});
            l["source"] = json!(source);
            l
        };
        let leads = vec![
            mk("T001", false, "structural", "http", json!(["locus", "symbol", "reach", "guard"]), false, "chain"),
            mk("T002", false, "structural", "http", json!(["locus", "symbol", "reach", "guard"]), true, "chain"),
            mk("T003", false, "structural", "library_entry", json!(["locus", "symbol", "reach", "guard", "control"]), false, "chain"),
            mk("T004", false, "structural", "http", json!(["locus", "symbol", "guard"]), false, "chain"),
            mk("T005", true, "heuristic", "http", json!(["locus", "symbol"]), false, "chain"),
            mk("T006", true, "structural", "http", json!(["locus", "symbol", "reach", "guard"]), false, "chain"),
        ];
        let fs = build_first_screen(&leads, 100);
        let by_id = |id: &str| fs["groups"].as_array().unwrap().iter().find(|g| g["file"] == "C.java").unwrap().clone();
        // All six leads share chain|C.java|header_injection: folded into one cluster; representative
        // is the first sorted member by line/idx; here line all 100 so T001 is first and focus.
        let g = by_id("T001");
        assert_eq!(g["cluster_size"], 6);
        assert_eq!(g["primary"]["id"], "T001");
        assert_eq!(g["signals"], json!(["chain_native_structural_http"]));
        assert_eq!(g["layer"], "focus");
        // Individually each non-qualifying lead alone must not get chain_native_structural_http.
        for bad in ["T002", "T003", "T004", "T005", "T006"] {
            let l = leads.iter().find(|x| x["id"] == bad).unwrap().clone();
            let fs1 = build_first_screen(&[l], 100);
            let sigs = fs1["groups"][0]["signals"].clone();
            assert_eq!(sigs, json!([]), "{bad} must not be a focus signal: {fs1}");
            assert_eq!(fs1["groups"][0]["layer"], "next", "{bad}");
        }
    }

    #[test]
    fn truncation_stats_reflect_returned_groups_and_represented_rows() {
        let leads = vec![
            lead(1, "ui", "p.html", 1, "xss"),
            lead(2, "ui", "a.html", 1, "xss"),
            lead(2, "ui", "a.html", 2, "xss"),
            lead(2, "ui", "b.html", 1, "xss"),
            lead(3, "ui", "c.html", 1, "xss"),
        ];
        let fs = build_first_screen(&leads, 2);
        assert_eq!(fs["stats"]["groups_total"], 4);
        assert_eq!(fs["stats"]["groups_returned"], 2);
        assert_eq!(fs["stats"]["raw_leads_returned"], 2);
        assert_eq!(fs["stats"]["leads_total"], 5);
        // Returned groups: p.html (1 row), a.html (2 rows) -> 3 represented rows, folded 1.
        assert_eq!(fs["stats"]["rows_represented"], 3);
        assert_eq!(fs["stats"]["rows_folded"], 1);
        assert_eq!(fs["stats"]["distinct_files_returned"], 2);
        assert_eq!(fs["stats"]["by_primary_evidence_class"], json!({"lead": 2}));
        assert_eq!(fs["groups"].as_array().unwrap().len(), 2);
        assert_eq!(fs["groups"][1]["cluster_id"], "FS002");
        assert_eq!(fs["groups"][1]["cluster_size"], 2);
    }

    #[test]
    fn phase2_evidence_strength_orders_only_within_layer_and_keeps_layer_rules() {
        // P2 focus: corroborated (dataflow) before structural (url_scheme_unbounded) and heuristic-class-asymmetry.
        let mut dataflow_ui = lead(2, "ui", "z-dataflow.html", 10, "xss");
        let mut bridge = lead(3, "chain", "z-dataflow.html", 10, "xss");
        bridge["template_xss_candidate"] = json!(true);
        bridge["template_render"] = json!({"ui_file": "z-dataflow.html", "ui_line": 10});
        bridge["template_dataflow"] = json!({"read_path": null, "datatable_row": {"variables_resolved": 1}});
        let _ = dataflow_ui.as_object_mut().unwrap().insert("id".to_string(), json!("T201"));
        let mut url_ui = lead(2, "ui", "a-url.html", 1, "url_binding");
        url_ui["url_scheme_unbounded"] = json!(true);
        let mut perm = lead(2, "permission", "C.java", 7, "missing_permission_annotation");
        perm["file_has_peer_annotations"] = json!(true);
        let leads = vec![url_ui, perm, dataflow_ui, bridge];
        let fs = build_first_screen(&leads, 100);
        let gs = fs["groups"].as_array().unwrap();
        let by_file = |f: &str| gs.iter().find(|g| g["source"] == "ui" && g["file"] == f).unwrap();
        let d = by_file("z-dataflow.html");
        let u = by_file("a-url.html");
        let p = gs.iter().find(|g| g["source"] == "permission").unwrap();
        assert_eq!(d["layer"], "focus");
        assert_eq!(u["layer"], "focus");
        assert_eq!(p["layer"], "focus");
        assert_eq!(d["evidence_strength"], "corroborated");
        assert_eq!(u["evidence_strength"], "structural");
        assert_eq!(p["evidence_strength"], "structural");
        // A pure render-link auth gap is not a second corroboration: it stays structural.
        let mut gap_only = lead(2, "ui", "gap.html", 1, "xss");
        gap_only["render_links_auth_gap_count"] = json!(1);
        let fs_gap = build_first_screen(&[gap_only], 100);
        assert_eq!(fs_gap["groups"][0]["layer"], "focus");
        assert_eq!(fs_gap["groups"][0]["evidence_strength"], "structural");
        let rank = |file: &str| gs.iter().position(|g| g["source"] == "ui" && g["file"] == file).unwrap();
        assert!(rank("z-dataflow.html") < rank("a-url.html"), "corroborated dataflow must sort before structural within focus: {gs:?}");
        // Phase 2f: the xss template bridge is a mirror row folded into the same-file UI cluster;
        // it no longer forms a separate rest cluster or contributes a separate heuristic count.
        assert_eq!(gs.len(), 3, "url ui + permission + UI dataflow cluster (bridge folded)");
        assert!(gs.iter().all(|g| g["source"] != "chain"));
        let dz = gs.iter().find(|g| g["source"] == "ui" && g["file"] == "z-dataflow.html").unwrap();
        assert_eq!(dz["cluster_size"], 2);
        assert_eq!(dz["mirror_rows"], 1);
        assert_eq!(dz["primary_signals"], json!(["ui_dataflow_row_to_mapper_column"]));
        assert_eq!(dz["layer"], "focus");
        assert_eq!(fs["stats"]["template_bridge_mirrors_folded"], 1);
        assert_eq!(fs["stats"]["groups_total"], 3);
        assert_eq!(fs["stats"]["rows_represented"], 4);
        assert_eq!(fs["stats"]["rows_folded"], 1);
        // stats counts include strength breakdown (mirror rows do not create extra displayed clusters).
        assert_eq!(fs["stats"]["by_evidence_strength"], json!({"corroborated": 1, "structural": 2}));
        // P1 stays first regardless of strength.
        let mut p1 = lead(1, "ui", "p1.html", 1, "xss");
        p1["id"] = json!("T300");
        let fs2 = build_first_screen(&[leads[0].clone(), p1], 100);
        assert_eq!(fs2["groups"][0]["priority"], "P1");
        assert_eq!(fs2["groups"][0]["evidence_strength"], "p1");
    }

    #[test]
    fn phase2b_numeric_id_onclick_gets_risk_tag_and_sorts_after_text_field_same_strength() {
        let mk = |file: &str, line: u64, expr: &str, sig: bool| {
            let mut l = lead(2, "ui", file, line, "xss");
            l["id"] = json!(format!("T{}", line));
            l["context"] = json!("js_string_concat");
            l["sink"] = json!("onclick");
            l["expr"] = json!(expr);
            if sig { l["xss_filter_excluded"] = json!(true); }
            l
        };
        // Both are corroborated (same strength), but the second has a text field (noticeTitle) so it is higher value.
        let numeric = mk("num.html", 10, "onclick=\"$.operate.view(' + row.roleId + ')\">", true);
        let text = mk("text.html", 10, "onclick=\"showUsers(' + row.noticeId + ', ' + row.noticeTitle + ')\">", true);
        let fs = build_first_screen(&[numeric, text], 100);
        let gs = fs["groups"].as_array().unwrap();
        let numg = gs.iter().find(|g| g["file"] == "num.html").unwrap();
        let txtg = gs.iter().find(|g| g["file"] == "text.html").unwrap();
        assert_eq!(numg["evidence_strength"], "corroborated");
        assert_eq!(numg["heuristic_risk"], "numeric_id_onclick");
        assert_eq!(numg["heuristic_risk_rank"], 1);
        assert_eq!(txtg["evidence_strength"], "corroborated");
        assert!(txtg["heuristic_risk"].is_null());
        let pos = |file: &str| gs.iter().position(|g| g["file"] == file).unwrap();
        assert!(pos("text.html") < pos("num.html"), "text-field onclick should sort before numeric-id onclick: {gs:?}");
        assert_eq!(fs["stats"]["by_evidence_strength"], json!({"corroborated": 2}));
        assert_eq!(fs["stats"]["by_heuristic_risk"]["numeric_id_onclick"], 1);
        // Priority/tier/score fields on leads are untouched by the display-layer tag.
        assert!(numg["primary"].get("tier").is_none());
    }
    #[test]
    fn phase2c_killed_chain_keeps_focus_signal_but_is_not_corroborated() {
        let mk = |id: &str, file: &str, killed: Value| {
            let mut l = lead(2, "chain", file, 100, "header_injection");
            l["id"] = json!(id);
            l["tier"] = json!("structural");
            l["entry_kind"] = json!("http");
            l["passed"] = json!(["locus", "symbol", "reach", "guard"]);
            l["evidence"] = json!({"argument_constant": false, "killed_at": killed.clone()});
            l["killed_at"] = killed;
            l
        };
        let killed = mk("T100", "killed.java", json!("control"));
        let passes = mk("T101", "passes.java", Value::Null);
        let fs = build_first_screen(&[killed, passes], 100);
        let gs = fs["groups"].as_array().unwrap();
        let kg = gs.iter().find(|g| g["file"] == "killed.java").unwrap();
        let pg = gs.iter().find(|g| g["file"] == "passes.java").unwrap();
        assert_eq!(kg["layer"], "focus");
        assert_eq!(kg["signals"], json!(["chain_native_structural_http"]));
        assert_eq!(kg["evidence_strength"], "structural");
        assert_eq!(pg["layer"], "focus");
        assert_eq!(pg["evidence_strength"], "corroborated");
        let p = |f: &str| gs.iter().position(|g| g["file"] == f).unwrap();
        assert!(p("passes.java") < p("killed.java"), "passing chain must sort before killed-at-control chain: {gs:?}");
        assert_eq!(fs["stats"]["by_evidence_strength"], json!({"corroborated": 1, "structural": 1}));
    }

    #[test]
    fn phase2f_template_bridge_mirrors_fold_into_ui_cluster_but_orphans_remain() {
        let mut ui = lead(2, "ui", "templates/a.html", 114, "xss");
        ui["render_links_auth_gap_count"] = json!(1);
        let mut bridge = lead(3, "chain", "templates/a.html", 114, "xss");
        bridge["template_xss_candidate"] = json!(true);
        bridge["template_render"] = json!({"ui_file": "templates/a.html", "ui_line": 114});
        let mut orphan = lead(3, "chain", "templates/orphan.html", 9, "xss");
        orphan["template_xss_candidate"] = json!(true);
        orphan["template_render"] = json!({"ui_file": "templates/orphan.html", "ui_line": 9});
        let native = lead(2, "chain", "C.java", 50, "header_injection");
        let fs = build_first_screen(&[ui.clone(), bridge.clone(), orphan.clone(), native], 100);
        let gs = fs["groups"].as_array().unwrap();
        assert_eq!(gs.len(), 3, "UI+mirror folds to 1, orphan bridge stays rest, native chain stays: {gs:?}");
        let g = gs.iter().find(|g| g["source"] == "ui" && g["file"] == "templates/a.html").unwrap();
        assert_eq!(g["cluster_size"], 2);
        assert_eq!(g["mirror_rows"], 1);
        assert_eq!(g["lead_id"], "T114", "UI representative stays the primary, never the bridge");
        assert_eq!(g["layer"], "focus");
        assert_eq!(g["signals"], json!(["ui_render_route_auth_gap"]));
        let gs_or = gs.iter().find(|g| g["source"] == "chain" && g["file"] == "templates/orphan.html").unwrap();
        assert_eq!(gs_or["layer"], "rest");
        assert_eq!(gs_or["mirror_rows"], 0);
        let gs_native = gs.iter().find(|g| g["source"] == "chain" && g["file"] == "C.java").unwrap();
        assert_eq!(gs_native["mirror_rows"], 0);
        assert_eq!(gs_native["layer"], "next");
        assert_eq!(fs["stats"]["template_bridge_mirrors_folded"], 1);
        assert_eq!(fs["stats"]["groups_total"], 3);
        assert_eq!(fs["stats"]["rows_represented"], 4);
        assert_eq!(fs["stats"]["rows_folded"], 1);
        // raw leads are not modified: display-only fold
        assert_eq!(ui["line"], 114);
        assert_eq!(bridge["template_xss_candidate"], true);
    }
}


