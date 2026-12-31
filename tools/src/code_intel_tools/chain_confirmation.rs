// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 链候选的人工 / 本地动态复核记录（chain-confirmation/v1）。
//!
//! 与 core 的 `taint-confirmation/v1` 同一思路：项目根下 `.ctx-audit/chain-confirmations.json`
//! 由审阅者写入声明式记录，引擎**逐条核验**后才把结论挂在对应链候选上，并且**不改写**
//! 自动证据分层的任何字段：`evidence.tier` / `controllability_proof` 原样保留，
//! `confirmed_by_engine`（严格 proof 门）与 `reviewed_confirmed`（人工结论）、
//! `dynamic_verified`（白名单本地 fixture 复跑成功）是三个独立字段。
//!
//! 引擎核验内容：
//! - `chain_id` 在本次重新计算的候选里存在，且按 sink 与各 step 的 file:line 可复算；
//! - 每条锚点的文件/行仍可读，折叠空白后的原文包含 `excerpt`，整行 SHA-256 等于 `sha256`；
//! - 至少一条 `entry` 锚点绑定第 1 步、一条 `sink` 锚点绑定最后一步/汇坐标；
//! - 可选 `dynamic` 复现引用：只接受 `CTX_AUDIT_VERIFY_DIR` 白名单内的本地 fixture，
//!   引擎不执行记录里的 `command`（它只是声明文本），而是用同一条受限本地验证器重新执行
//!   `fixture/function/payload/archetype`，要求实际 tier 与证据摘要（`evidence_sha256`）
//!   都与记录一致；只有实际 `tier=payload_verified` 才置 `dynamic_verified=true`。
//!
//! 边界：`reviewer` 是声明式标识，不是身份认证；`reviewed_at`/`reproduced_at` 仅留痕，
//! 引擎不把声明时间当可信时间；人工确认不等于引擎严格证明，也不等于动态验证真实目标；
//! 默认引擎口径不变：本文件不改变 evidence.tier / by_tier 计数，也不改变默认 triage 优先级与旧 truth 数值。
//! 独立的 opt-in reviewed 口径（triage/gate 的 reviewed_profile 与 truth 的 reviewed_profile 块）
//! 只消费这里核验过的三个独立布尔，在报告中另列；不把复核声明混入 confirmed_by_engine。

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

/// 复核记录文件（相对项目根）。
pub const CHAIN_CONFIRMATIONS_REL: &str = ".ctx-audit/chain-confirmations.json";
/// 复核记录版本；未知版本整份忽略。
pub const CHAIN_CONFIRMATIONS_SCHEMA: &str = "chain-confirmation/v1";
/// 记录里允许的人工结论。
pub const CHAIN_REVIEW_VERDICTS: [&str; 3] = ["confirmed", "likely", "rejected"];
/// 动态证据允许声明的期望 tier（与 verify/v1 的实际结果比对）。
pub const CHAIN_REVIEW_DYNAMIC_TIERS: [&str; 4] = [
    "payload_verified",
    "verified_killed",
    "payload_reached_without_marker",
    "inconclusive",
];
/// 动态证据允许的载荷类型（与 verify_payload_report 支持集合一致）。
pub const CHAIN_REVIEW_DYNAMIC_ARCHETYPES: [&str; 8] = [
    "sql", "ssrf", "path", "command", "template", "deserialize", "xss", "jndi",
];

/// UTF-8 字节的 SHA-256（小写十六进制）。
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

/// 锚点行与摘要口径：折叠空白后单行去首尾空白，取整行 UTF-8 字节的 SHA-256。
pub fn chain_anchor_line_digest(raw_line: &str) -> String {
    sha256_hex(collapse_ws(raw_line).as_bytes())
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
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

/// 严格证明门（引擎自动）：仅有 `evidence.tier=confirmed` 且带非空 `controllability_proof`
/// 的 native 链才为真；模板桥接链永远不在此列。
pub fn chain_confirmed_by_engine(c: &Value) -> bool {
    c["evidence"]["tier"].as_str() == Some("confirmed")
        && !c["controllability_proof"].is_null()
        && c["evidence"]["template_chain"].as_bool() != Some(true)
}

fn str_field(obj: &Value, key: &str) -> Result<String, String> {
    let s = obj.get(key).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if s.is_empty() {
        Err(format!("缺少非空字段 {key}"))
    } else {
        Ok(s)
    }
}

fn read_display_line(root: &Path, rel: &str, line: usize) -> Result<String, String> {
    if line == 0 {
        return Err("锚点行号为 0".to_string());
    }
    let content = std::fs::read_to_string(root.join(rel))
        .map_err(|e| format!("读取锚点文件失败 {rel}: {e}"))?;
    let actual = content
        .lines()
        .nth(line - 1)
        .ok_or_else(|| format!("锚点行越界: {rel}:{line}"))?;
    Ok(collapse_ws(actual))
}

/// 逐个核验锚点。返回证据数组（每项已通过文本/摘要/步骤绑定检查）。
fn verify_anchors(root: &Path, chain: &Value, rec: &Value) -> Result<Vec<Value>, String> {
    let anchors = rec
        .get("anchors")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "缺少锚点数组".to_string())?;
    if anchors.len() < 2 {
        return Err("锚点少于 2 条（至少 entry + sink）".to_string());
    }
    let steps = chain["steps"].as_array().cloned().unwrap_or_default();
    let sink_file = chain["sink"]["file"].as_str().unwrap_or("");
    let sink_line = chain["sink"]["line"].as_u64().unwrap_or(0);
    let mut out: Vec<Value> = Vec::new();
    let mut roles: BTreeSet<String> = BTreeSet::new();
    let mut has_entry = false;
    let mut has_sink = false;
    for (i, a) in anchors.iter().enumerate() {
        let role = a.get("role").and_then(|v| v.as_str()).unwrap_or("").trim();
        if !matches!(role, "entry" | "sink" | "step" | "context") {
            return Err(format!("第 {} 条锚点 role 非法: {role:?}", i + 1));
        }
        let step = a.get("step").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let raw_file = a.get("file").and_then(|v| v.as_str()).unwrap_or("");
        let rel = normalize_rel(raw_file).ok_or_else(|| format!("第 {} 条锚点路径不合法: {raw_file:?}", i + 1))?;
        let line = a.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        if line == 0 {
            return Err(format!("第 {} 条锚点行号为 0: {rel}", i + 1));
        }
        let excerpt = collapse_ws(a.get("excerpt").and_then(|v| v.as_str()).unwrap_or(""));
        if excerpt.is_empty() || excerpt.chars().count() > 240 {
            return Err(format!("第 {} 条锚点摘录为空或超过 240 字符: {rel}:{line}", i + 1));
        }
        let declared_sha = a.get("sha256").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
        if declared_sha.len() != 64 || !declared_sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("第 {} 条锚点缺少合法 sha256（整行折叠空白后的 64 位小写十六进制）: {rel}:{line}", i + 1));
        }
        let actual = read_display_line(root, &rel, line).map_err(|e| format!("第 {} 条{e}", i + 1))?;
        if actual != excerpt && !actual.contains(&excerpt) {
            return Err(format!("第 {} 条锚点原文不再包含 excerpt: {rel}:{line}", i + 1));
        }
        let actual_sha = sha256_hex(actual.as_bytes());
        if actual_sha != declared_sha {
            return Err(format!("第 {} 条锚点整行 sha256 不匹配（源码已变或摘要错误）: {rel}:{line}", i + 1));
        }
        let step_match = match role {
            "entry" | "sink" | "step" => {
                if step == 0 || step > steps.len() {
                    return Err(format!("第 {} 条{role} 锚点的 step 越界: {step}（共 {} 步）", i + 1, steps.len()));
                }
                let st = &steps[step - 1];
                st["file"].as_str() == Some(rel.as_str()) && st["line"].as_u64() == Some(line as u64)
            }
            _ => true,
        };
        if !step_match {
            return Err(format!("第 {} 条锚点 file:line 与链第 {step} 步不一致: {rel}:{line}", i + 1));
        }
        if role == "entry" {
            if step != 1 {
                return Err(format!("第 {} 条 entry 锚点未绑定第 1 步（source/handler）: step={step}", i + 1));
            }
            has_entry = true;
        }
        if role == "sink" {
            if step != steps.len() || rel != sink_file || line as u64 != sink_line {
                return Err(format!("第 {} 条 sink 锚点未绑定链汇坐标: {rel}:{line}", i + 1));
            }
            has_sink = true;
        }
        roles.insert(role.to_string());
        out.push(json!({
            "anchor": i + 1,
            "role": role,
            "step": if step == 0 { Value::Null } else { json!(step) },
            "file": rel,
            "line": line,
            "excerpt": excerpt.chars().take(240).collect::<String>(),
            "sha256_matches": true,
            "excerpt_present": true,
            "step_matches": if role == "context" { Value::Null } else { json!(true) }
        }));
    }
    if !has_entry {
        return Err("缺少 entry 锚点（绑定链第 1 步 handler/source 行）".to_string());
    }
    if !has_sink {
        return Err("缺少 sink 锚点（绑定链最后一步/汇坐标）".to_string());
    }
    Ok(out)
}

/// 动态证据引用：运行时校验白名单 + 真实重跑。Ok((evidence, dynamic_verified))。
fn verify_dynamic(project: &Path, rec: &Value) -> Result<(Option<Value>, bool), String> {
    let d = match rec.get("dynamic") {
        None | Some(Value::Null) => return Ok((None, false)),
        Some(v) if v.is_object() => v,
        Some(_) => return Err("dynamic 字段必须是对象或 null".to_string()),
    };
    let kind = str_field(d, "kind")?;
    if kind != "local_fixture_run" {
        return Err(format!("不支持的 dynamic.kind: {kind}（只接受 local_fixture_run）"));
    }
    let fixture_raw = str_field(d, "fixture")?;
    let fixture = normalize_rel(&fixture_raw).ok_or_else(|| format!("dynamic.fixture 路径不合法: {fixture_raw}"))?;
    let function = str_field(d, "function")?;
    let payload = str_field(d, "payload")?;
    let archetype = str_field(d, "archetype")?;
    if !CHAIN_REVIEW_DYNAMIC_ARCHETYPES.contains(&archetype.as_str()) {
        return Err(format!("dynamic.archetype 不受支持: {archetype}"));
    }
    let expected_tier = str_field(d, "expected_tier")?;
    if !CHAIN_REVIEW_DYNAMIC_TIERS.contains(&expected_tier.as_str()) {
        return Err(format!("dynamic.expected_tier 不受支持: {expected_tier}"));
    }
    let expected_sha = str_field(d, "evidence_sha256")?.to_ascii_lowercase();
    if expected_sha.len() != 64 || !expected_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("dynamic.evidence_sha256 不是 64 位十六进制摘要".to_string());
    }
    let reproduced_at = d.get("reproduced_at").cloned().unwrap_or(Value::Null);
    let command = d.get("command").cloned().unwrap_or(Value::Null);
    let mut ev = json!({
        "kind": kind,
        "fixture": fixture,
        "function": function,
        "payload": payload,
        "archetype": archetype,
        "expected_tier": expected_tier,
        "expected_sha256": expected_sha,
        "dynamic_verified": false,
        "declared_reproduced_at": reproduced_at,
        "declared_command": command,
    });
    let allow_env = std::env::var("CTX_AUDIT_VERIFY_DIR").ok().filter(|s| !s.trim().is_empty());
    let Some(allow_env) = allow_env else {
        ev["status"] = json!("not_enabled");
        ev["note"] = json!("未设置 CTX_AUDIT_VERIFY_DIR：未复跑本地 fixture，只保留声明与人工审阅；不是动态已验证");
        return Ok((Some(ev), false));
    };
    let allow = match std::path::PathBuf::from(&allow_env).canonicalize() {
        Ok(p) => p,
        Err(e) => {
            ev["status"] = json!("whitelist_invalid");
            ev["note"] = json!(format!("CTX_AUDIT_VERIFY_DIR 无效，未复跑: {e}"));
            return Ok((Some(ev), false));
        }
    };
    let target = project.join(&fixture).canonicalize().map_err(|e| format!("dynamic.fixture 不存在或不可读: {fixture}: {e}"))?;
    if !target.starts_with(&allow) {
        ev["status"] = json!("outside_whitelist");
        ev["note"] = json!("fixture 不在 CTX_AUDIT_VERIFY_DIR 白名单内：未执行；只保留声明与人工审阅，不是动态已验证");
        return Ok((Some(ev), false));
    }
    let actual = super::verify::verify_payload_report_with_dir(project, &fixture, &function, &payload, &archetype, Some(allow_env.clone()))?;
    let actual_tier = actual["tier"].as_str().unwrap_or("unknown").to_string();
    let actual_sha = actual["evidence_sha256"].as_str().unwrap_or("").to_ascii_lowercase();
    let tier_matches = actual_tier == expected_tier;
    let digest_matches = !actual_sha.is_empty() && actual_sha == expected_sha;
    ev["actual_tier"] = json!(actual_tier);
    ev["actual_sha256"] = json!(actual_sha);
    ev["tier_matches"] = json!(tier_matches);
    ev["digest_matches"] = json!(digest_matches);
    ev["sandbox"] = actual.get("sandbox").cloned().unwrap_or(Value::Null);
    if !tier_matches || !digest_matches {
        return Err(format!(
            "dynamic 证据与重跑不一致（tier_matches={tier_matches}, digest_matches={digest_matches}, actual_tier={actual_tier}）"
        ));
    }
    let verified = actual_tier == "payload_verified";
    ev["status"] = json!(if verified { "reproduced_payload_verified" } else { "reproduced_without_payload_verified" });
    ev["dynamic_verified"] = json!(verified);
    ev["note"] = json!("引擎在 CTX_AUDIT_VERIFY_DIR 白名单本地 fixture 上实际重跑，实际 tier 与证据摘要均与记录一致；只证明该 fixture 行为，不是对真实目标的动态验证");
    Ok((Some(ev), verified))
}

/// 输出用的三独立判定字段（只对原对象写入顶层布尔键，不改 evidence/tier）。
fn stamp_three(c: &mut Value, reviewed_confirmed: bool, dynamic_verified: bool) {
    let engine = chain_confirmed_by_engine(c);
    if let Some(o) = c.as_object_mut() {
        o.insert("confirmed_by_engine".to_string(), json!(engine));
        o.insert("reviewed_confirmed".to_string(), json!(reviewed_confirmed));
        o.insert("dynamic_verified".to_string(), json!(dynamic_verified));
    }
}

/// 把已核验的记录证据挂到链上；不触碰 tier / controllability / score。
fn apply_record(chain: &mut Value, rec: &Value, anchors: &[Value], chain_recomputed: bool, dyn_ev: Option<Value>, dynamic_verified: bool, engine_confirmed: bool) -> Result<(), String> {
    let obj = rec.as_object().ok_or_else(|| "记录不是 JSON 对象".to_string())?;
    let id = str_field(rec, "id")?;
    let reviewer = str_field(rec, "reviewer")?;
    let basis = str_field(rec, "basis")?;
    let verdict = str_field(rec, "verdict")?;
    if !CHAIN_REVIEW_VERDICTS.contains(&verdict.as_str()) {
        return Err(format!("verdict 不受支持: {verdict}（可选 confirmed|likely|rejected）"));
    }
    let reviewed_at = obj.get("reviewed_at").cloned().unwrap_or(Value::Null);
    let uncertainty: Vec<String> = match obj.get("uncertainty") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => {
            let mut v = Vec::new();
            for x in a {
                let s = x.as_str().ok_or_else(|| "uncertainty 必须是字符串数组".to_string())?.trim();
                if !s.is_empty() { v.push(s.to_string()); }
            }
            v
        }
        Some(_) => return Err("uncertainty 必须是字符串数组".to_string()),
    };
    let reviewed_confirmed = verdict == "confirmed";
    let mut flags: Vec<&str> = Vec::new();
    if reviewed_confirmed && !engine_confirmed { flags.push("human_review_only_engine_not_confirmed"); }
    if reviewed_confirmed && engine_confirmed { flags.push("human_confirmed_and_engine_confirmed"); }
    if verdict == "likely" { flags.push("human_likely_not_confirmed"); }
    if verdict == "rejected" { flags.push("human_rejected"); }
    if dynamic_verified && verdict == "rejected" { flags.push("dynamic_payload_verified_but_human_rejected"); }
    if dynamic_verified && !reviewed_confirmed { flags.push("dynamic_verified_without_human_confirmed"); }
    let tier_at_review = chain["evidence"]["tier"].as_str().unwrap_or("unknown").to_string();
    let mut roles: BTreeSet<String> = BTreeSet::new();
    for a in anchors { if let Some(r) = a["role"].as_str() { roles.insert(r.to_string()); } }
    let anchors_verified = anchors.len();
    let review = json!({
        "schema": CHAIN_CONFIRMATIONS_SCHEMA,
        "id": id,
        "reviewer": reviewer,
        "basis": basis,
        "reviewed_at": reviewed_at,
        "human_verdict": verdict,
        "reviewed_confirmed": reviewed_confirmed,
        "uncertainty": uncertainty,
        "confirmed_by_engine": engine_confirmed,
        "engine_confirmed": engine_confirmed,
        "engine_tier_at_review": tier_at_review,
        "anchors_verified": anchors_verified,
        "anchor_roles": roles.into_iter().collect::<Vec<_>>(),
        "anchor_evidence": anchors,
        "chain_binding": {
            "chain_id": chain["chain_id"],
            "chain_id_present_in_fresh_scan": true,
            "chain_id_recomputed": chain_recomputed,
            "entry_anchor_bound": true,
            "sink_anchor_bound": true,
            "steps_total": chain["steps_total"],
        },
        "engine_checks": [
            "chain_id_present_in_fresh_scan=true",
            format!("chain_id_recomputed={chain_recomputed}"),
            format!("anchors_verified={anchors_verified} (full_line_sha256+excerpt+step_binding)"),
            "entry_anchor_bound_to_step_1=true",
            "sink_anchor_bound_to_sink_coordinates=true",
            format!("engine_tier={tier_at_review} (unchanged by review)"),
        ],
        "dynamic_verified": dynamic_verified,
        "dynamic_verification": dyn_ev,
        "flags": flags,
        "note": "reviewer 是声明式标识而非身份认证；reviewed_confirmed 是人工结论，不等于引擎严格证明；动态验证只发生在 CTX_AUDIT_VERIFY_DIR 白名单本地 fixture，不执行记录里的 command；三字段分开，不改写 evidence.tier / by_tier；仅在显式 opt-in 的 reviewed_profile 口径中另列，不改写默认 truth 指标"
    });
    stamp_three(chain, reviewed_confirmed, dynamic_verified);
    if let Some(o) = chain.as_object_mut() {
        o.insert("review".to_string(), review);
    }
    Ok(())
}

fn summary_skeleton() -> Value {
    json!({
        "schema": CHAIN_CONFIRMATIONS_SCHEMA,
        "file": CHAIN_CONFIRMATIONS_REL,
        "file_present": false,
        "status": "absent",
        "records_total": 0,
        "records_applied": 0,
        "records_ignored": 0,
        "ignored": [],
        "confirmed_by_engine": 0,
        "reviewed_confirmed": 0,
        "dynamic_verified": 0,
        "note": "confirmed_by_engine=严格 proof 门；reviewed_confirmed=通过锚点核验的人工结论；dynamic_verified=白名单本地 fixture 重跑得到 payload_verified 且摘要匹配。三者独立，不改写 evidence.tier / by_tier；默认排序与旧 truth 指标不变，只有显式 opt-in 的 reviewed_profile 口径才另列其影响"
    })
}

/// 给本次报告的链候选挂上三层独立判定与复核证据；返回 confirmation_summary。
/// 没有记录文件时：只补三个 false 布尔（与 confirmed_by_engine 真值）并返回 absent 摘要。
pub(crate) fn annotate_chains_with_reviews(project: &Path, chains: &mut [Value]) -> Value {
    let mut summary = summary_skeleton();
    for c in chains.iter_mut() {
        stamp_three(c, false, false);
    }
    let engine_count = chains.iter().filter(|c| chain_confirmed_by_engine(c)).count();
    summary["confirmed_by_engine"] = json!(engine_count);
    let path = project.join(CHAIN_CONFIRMATIONS_REL);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return summary,
        Err(e) => {
            summary["status"] = json!("read_error");
            summary["error"] = json!(e.to_string());
            return summary;
        }
    };
    summary["file_present"] = json!(true);
    let parsed: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            summary["status"] = json!("invalid_json");
            summary["error"] = json!(e.to_string());
            return summary;
        }
    };
    let file_schema = parsed.get("schema").and_then(|v| v.as_str()).unwrap_or("");
    let records = parsed.get("confirmations").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    summary["records_total"] = json!(records.len());
    if file_schema != CHAIN_CONFIRMATIONS_SCHEMA {
        summary["status"] = json!("unsupported_schema");
        summary["file_schema"] = json!(file_schema);
        summary["records_ignored"] = json!(records.len());
        let ignored: Vec<Value> = records.iter().map(|r| json!({"id": r.get("id").and_then(|v| v.as_str()).unwrap_or(""), "reason": format!("schema 不受支持: {file_schema}")})).collect();
        summary["ignored"] = json!(ignored);
        return summary;
    }
    summary["status"] = json!("ok");
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut reviewed_ok: BTreeSet<String> = BTreeSet::new();
    let mut dynamic_ok: BTreeSet<String> = BTreeSet::new();
    let mut ignored: Vec<Value> = Vec::new();
    let mut applied = 0usize;
    for (ri, rec) in records.iter().enumerate() {
        let raw_id = rec.get("id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let raw_cid = rec.get("chain_id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let mut ignore = |reason: String, ignored: &mut Vec<Value>| {
            ignored.push(json!({"index": ri, "id": raw_id, "chain_id": raw_cid, "reason": reason}));
        };
        if raw_id.is_empty() || raw_id.len() > 128 {
            ignore("id 为空或超过 128 字符".to_string(), &mut ignored);
            continue;
        }
        if !seen_ids.insert(raw_id.clone()) {
            ignore(format!("id 重复: {raw_id}"), &mut ignored);
            continue;
        }
        let Some(obj) = rec.as_object() else {
            ignore("记录不是 JSON 对象".to_string(), &mut ignored);
            continue;
        };
        let _ = obj;
        let Some(ci) = chains.iter().position(|c| c["chain_id"].as_str() == Some(raw_cid.as_str())) else {
            ignore("chain_id 不在本次重新计算的候选链中（或已被源码/行号变化淘汰）".to_string(), &mut ignored);
            continue;
        };
        if chains[ci].get("review").is_some() {
            ignore("该链已有生效的审阅记录（同一文件按记录顺序先到先得）".to_string(), &mut ignored);
            continue;
        }
        // 提前检查文本字段，给 invalid record 稳定 reason。
        let mut pre_err: Option<String> = None;
        for key in ["reviewer", "basis"] {
            if rec.get(key).and_then(|v| v.as_str()).map(|s| s.trim().is_empty()).unwrap_or(true) {
                pre_err = Some(format!("缺少非空字段 {key}"));
                break;
            }
        }
        if pre_err.is_none() {
            let verdict = rec.get("verdict").and_then(|v| v.as_str()).unwrap_or("").trim();
            if !CHAIN_REVIEW_VERDICTS.contains(&verdict) {
                pre_err = Some(format!("verdict 不受支持: {verdict}（可选 confirmed|likely|rejected）"));
            }
        }
        if let Some(e) = pre_err { ignore(e, &mut ignored); continue; }
        let anchors = match verify_anchors(project, &chains[ci], rec) {
            Ok(a) => a,
            Err(e) => { ignore(e, &mut ignored); continue; }
        };
        let (dyn_ev, dynamic_verified) = match verify_dynamic(project, rec) {
            Ok(v) => v,
            Err(e) => { ignore(e, &mut ignored); continue; }
        };
        let engine_confirmed = chain_confirmed_by_engine(&chains[ci]);
        let recomputed = {
            let steps = chains[ci]["steps"].as_array().cloned().unwrap_or_default();
            let sf = chains[ci]["sink"]["file"].as_str().unwrap_or("");
            let sl = chains[ci]["sink"]["line"].as_u64().unwrap_or(0) as u32;
            super::chain::fnv_chain_id(sf, sl, &steps) == raw_cid
        };
        if !recomputed {
            ignore("chain_id 按 sink+steps 无法复算一致".to_string(), &mut ignored);
            continue;
        }
        let verdict = rec.get("verdict").and_then(|v| v.as_str()).unwrap_or("").trim();
        match apply_record(&mut chains[ci], rec, &anchors, recomputed, dyn_ev, dynamic_verified, engine_confirmed) {
            Ok(()) => {
                applied += 1;
                if verdict == "confirmed" { reviewed_ok.insert(raw_cid.clone()); }
                if dynamic_verified { dynamic_ok.insert(raw_cid.clone()); }
            }
            Err(e) => { ignore(e, &mut ignored); }
        }
    }
    summary["records_applied"] = json!(applied);
    summary["records_ignored"] = json!(ignored.len());
    summary["ignored"] = json!(ignored);
    summary["reviewed_confirmed"] = json!(reviewed_ok.len());
    summary["dynamic_verified"] = json!(dynamic_ok.len());
    summary
}

/// 人工复核模板：按指定链的当前步骤生成可直接填写的记录骨架（锚点摘录/整行摘要已算好，
/// reviewer/basis/verdict 留空 —— 原样保存也会被引擎判为无效记录，绝不自动确认）。
/// `_how_to_use` 只是填写说明，引擎读记录文件时忽略未知顶层键。
pub fn chain_review_template_report(project: &Path, chain_id: &str) -> Result<Value, String> {
    let d = super::chain_dossier_report(project, chain_id)?;
    let steps = d["steps"].as_array().cloned().unwrap_or_default();
    if steps.len() < 2 {
        return Err(format!("链 {chain_id} 少于 2 步，无法生成 entry+sink 锚点模板"));
    }
    let sink_file = d["sink"]["file"].as_str().unwrap_or("");
    let sink_line = d["sink"]["line"].as_u64().unwrap_or(0);
    let last = steps.last().unwrap();
    if last["file"].as_str().unwrap_or("") != sink_file || last["line"].as_u64().unwrap_or(0) != sink_line {
        return Err(format!("链 {chain_id} 的最后一步与汇坐标不一致，拒绝生成锚点模板"));
    }
    let mut anchors: Vec<Value> = Vec::new();
    for (i, st) in steps.iter().enumerate() {
        let rel = st["file"].as_str().unwrap_or("");
        let rel = normalize_rel(rel).ok_or_else(|| format!("链步骤路径不合法: {rel}"))?;
        let line = st["line"].as_u64().unwrap_or(0) as usize;
        let actual = read_display_line(project, &rel, line)?;
        let excerpt: String = actual.chars().take(240).collect();
        let role = if i == 0 { "entry" } else if i + 1 == steps.len() { "sink" } else { "step" };
        anchors.push(json!({
            "role": role,
            "step": i + 1,
            "file": rel,
            "line": line,
            "excerpt": excerpt,
            "sha256": sha256_hex(actual.as_bytes()),
        }));
    }
    let draft = json!({
        "schema": CHAIN_CONFIRMATIONS_SCHEMA,
        "confirmations": [{
            "id": format!("REVIEW-{chain_id}-1"),
            "chain_id": chain_id,
            "reviewer": "",
            "reviewed_at": "",
            "basis": "",
            "verdict": "",
            "uncertainty": [],
            "anchors": anchors,
            "dynamic": Value::Null,
        }],
        "_how_to_use": [
            "把本文件保存为 <项目根>/.ctx-audit/chain-confirmations.json，按真实审阅填写 reviewer、reviewed_at、basis、verdict（confirmed|likely|rejected）与 uncertainty；留空的记录会被引擎忽略。",
            "anchors[].sha256 是锚点整行（折叠空白后）的 SHA-256，excerpt 是该行的一段原文；源码变化后旧记录核验失败，需重新生成模板并重新审阅。",
            "动态证据只允许本地 fixture：设置 CTX_AUDIT_VERIFY_DIR 指向 fixture 目录，运行 `ctx-audit verify <ROOT> --file <fixture> --function <fn> --payload <payload> --archetype <archetype> -o json`，把实际 tier 与 evidence_sha256 填入 dynamic.expected_tier / dynamic.evidence_sha256；真实目标只做人工复核，不执行验证。",
            "dynamic.command 只是供人复现的声明文本，引擎不执行它；引擎用 verify_payload 的受限本地验证器重跑并比对证据摘要。",
            "三层判定互不等同：confirmed_by_engine（严格静态 proof） / reviewed_confirmed（人工声明经锚点核验） / dynamic_verified（白名单本地 fixture 实跑 payload_verified 且摘要一致）；都不得改写 evidence.tier。"
        ],
        "_template_for": {
            "chain_id": chain_id,
            "entry": d["entry"].clone(),
            "sink": d["sink"].clone(),
            "current_evidence_tier": d["evidence"]["tier"].clone(),
            "current_confirmed_by_engine": d["confirmed_by_engine"].clone(),
            "current_reviewed_confirmed": d["reviewed_confirmed"].clone(),
            "dossier_command": format!("ctx-audit chain <ROOT> --id {chain_id}"),
            "dossier_markdown_command": format!("ctx-audit chain <ROOT> --id {chain_id} -o md"),
        },
    });
    Ok(draft)
}

/// 读取项目内复核记录并给出只读状态摘要（不生成链、不执行任何东西）：用于人工先看哪些记录生效/为何被忽略。
/// 与 annotate 不同，这里没有候选链上下文，只返回记录列表的 schema/字段级校验摘要；逐条绑定结果以 chain 报告为准。
pub fn chain_confirmation_status(project: &Path) -> Value {
    let path = project.join(CHAIN_CONFIRMATIONS_REL);
    let mut out = summary_skeleton();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return out,
    };
    out["file_present"] = json!(true);
    let parsed: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            out["status"] = json!("invalid_json");
            out["error"] = json!(e.to_string());
            return out;
        }
    };
    out["records_total"] = json!(parsed.get("confirmations").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0));
    if parsed.get("schema").and_then(|v| v.as_str()).unwrap_or("") != CHAIN_CONFIRMATIONS_SCHEMA {
        out["status"] = json!("unsupported_schema");
        return out;
    }
    out["status"] = json!("schema_ok_binding_requires_chain_report");
    out["note"] = json!("仅 schema/文件级摘要；记录是否生效、三个判定字段与忽略原因以 chain/triage 报告的 confirmation_summary 为准（需重新计算链并逐条核验锚点）");
    out
}

/// 给任意 docs/链 JSON 顶层读写这三个独立字段时使用；保持与 annotate 同口径。
pub fn chain_confirmation_fields(c: &Value) -> Value {
    json!({
        "confirmed_by_engine": chain_confirmed_by_engine(c),
        "reviewed_confirmed": c["reviewed_confirmed"].as_bool().unwrap_or(false),
        "dynamic_verified": c["dynamic_verified"].as_bool().unwrap_or(false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sha256_and_anchor_digest_are_stable_and_whitespace_collapsed() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(chain_anchor_line_digest("  a   b\t\n"), chain_anchor_line_digest("a b"));
        assert_ne!(chain_anchor_line_digest("a b"), chain_anchor_line_digest("a c"));
        assert_eq!(normalize_rel("./a\\b"), Some("a/b".to_string()));
        assert_eq!(normalize_rel("../a"), None);
        assert_eq!(normalize_rel("/a"), None);
    }
    #[test]
    fn engine_confirmed_requires_strict_proof_and_native_chain() {
        let c = json!({"evidence":{"tier":"confirmed"},"controllability_proof":{"kind":"intraproc_request_param_def_use"}});
        assert!(chain_confirmed_by_engine(&c));
        let mut bridge = c.clone();
        bridge["evidence"]["template_chain"] = json!(true);
        assert!(!chain_confirmed_by_engine(&bridge));
        let mut no_proof = c.clone();
        no_proof["controllability_proof"] = Value::Null;
        assert!(!chain_confirmed_by_engine(&no_proof));
        let structural = json!({"evidence":{"tier":"structural"},"controllability_proof":null});
        assert!(!chain_confirmed_by_engine(&structural));
    }
}
