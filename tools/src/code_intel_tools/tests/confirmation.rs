// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0
//! scan_code / triage 工具面对捕获参数源人工确认的行为回归。
//!
//! 用仓库内的 `fixtures/captured-param-confirmation` 三个 Java 源文件：
//! 未确认时（无 `.ctx-audit/taint-confirmations.json` 或记录被篡改）只有
//! `AstTaintScanner` 的 low 推测性 finding；合法的审阅记录让同一条 finding
//! 恢复一档并随响应带 `taint_confirmed`/`taint_confirmation`，其它输出形状不变。

use crate::code_intel_tools::scan_tool::{scan_report, ScanMode};
use serde_json::Value;

const FACTORY: &str = include_str!("../../../../fixtures/captured-param-confirmation/src/main/java/demo/AsyncFactory.java");
const CONTROLLER: &str = include_str!("../../../../fixtures/captured-param-confirmation/src/main/java/demo/LoginController.java");
const LOGUTILS: &str = include_str!("../../../../fixtures/captured-param-confirmation/src/main/java/demo/LogUtils.java");
const RECORD: &str = include_str!("../../../../fixtures/captured-param-confirmation/confirmation-template.json");

/// 准备临时项目：3 个 Java 源文件 + 可选确认记录（写项目根 `.ctx-audit/`）。
/// 返回项目根；`record` 为 None 表示不写确认文件。
fn project(tag: &str, record: Option<&str>) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("ctx-audit-confirm-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("src/main/java/demo");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("AsyncFactory.java"), FACTORY).unwrap();
    std::fs::write(src.join("LoginController.java"), CONTROLLER).unwrap();
    std::fs::write(src.join("LogUtils.java"), LOGUTILS).unwrap();
    if let Some(r) = record {
        let dir = root.join(".ctx-audit");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("taint-confirmations.json"), r).unwrap();
    }
    root
}

fn log_injection_findings(v: &Value) -> Vec<&Value> {
    v["findings"]
        .as_array()
        .map(|a| a.iter().filter(|f| f["vuln_type"] == "Log Injection").collect())
        .unwrap_or_default()
}

/// 真实 `scan_report(taint)` 路径：无确认低档且完全不带确认键；合法确认才升一档并带证据；
/// 篡改锚点后不生效。顶层 `taint_confirmed` 计数按已过滤的 findings 统计。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_report_confirmed_captured_param_is_evidence_gated() {
    // 1) 无确认文件：保持推测性 source 的低档 finding，且不新增确认键（旧输出形状）。
    let root = project("no-record", None);
    let base = scan_report(&root, ScanMode::Taint, "low", 50).expect("baseline scan_report");
    assert_eq!(base["taint_confirmed"], 0, "{base}");
    let hits = log_injection_findings(&base);
    assert_eq!(hits.len(), 1, "expected exactly the captured username finding: {base}");
    let f = hits[0];
    assert_eq!(f["severity"], "low");
    assert_eq!(f["rule"], "AstTaintScanner");
    assert_eq!(f["line"], 17);
    assert!(f.get("taint_confirmed").is_none(), "unconfirmed finding must omit taint_confirmed: {f}");
    assert!(f.get("taint_confirmation").is_none(), "unconfirmed finding must omit evidence: {f}");
    assert!(f["reasoning_hint"].as_str().unwrap().contains("username (callback param)"));
    let _ = std::fs::remove_dir_all(&root);

    // 2) 合法确认记录：low -> medium，带审阅证据；仅此一条 finding 变化。
    let root = project("valid-record", Some(RECORD));
    let confirmed = scan_report(&root, ScanMode::Taint, "low", 50).expect("confirmed scan_report");
    assert_eq!(confirmed["taint_confirmed"], 1, "{confirmed}");
    let hits2 = log_injection_findings(&confirmed);
    assert_eq!(hits2.len(), 1, "{confirmed}");
    let c = hits2[0];
    assert_eq!(c["severity"], "medium", "confirmed captured param restores one level: {c}");
    assert_eq!(c["taint_confirmed"], true);
    let ev = &c["taint_confirmation"];
    assert_eq!(ev["schema"], "taint-confirmation/v1");
    assert_eq!(ev["id"], "DEMO-CAPTURED-PARAM-1");
    assert_eq!(ev["anchors_verified"], 8);
    assert_eq!(ev["severity_before"], "low");
    assert_eq!(ev["severity_after"], "medium");
    assert!(!ev["reviewer"].as_str().unwrap_or("").is_empty());
    assert!(!ev["basis"].as_str().unwrap_or("").is_empty());
    assert!(ev["origin"].as_array().map(|a| a.len() >= 2).unwrap_or(false));
    assert!(ev["engine_checks"].as_array().map(|a| a.iter().any(|x| x.as_str().unwrap_or("").contains("callback_scope=run@14-"))).unwrap_or(false), "scope must be re-parsed: {ev}");
    // 只有这一条 finding 被改变；规则类 finding 的 severity/计数不受确认影响。
    let base_other: Vec<(&str, &str)> = base["findings"].as_array().unwrap().iter().filter(|x| x["rule"] != "AstTaintScanner").map(|x| (x["rule"].as_str().unwrap(), x["severity"].as_str().unwrap())).collect();
    let conf_other: Vec<(&str, &str)> = confirmed["findings"].as_array().unwrap().iter().filter(|x| x["rule"] != "AstTaintScanner").map(|x| (x["rule"].as_str().unwrap(), x["severity"].as_str().unwrap())).collect();
    assert_eq!(base_other, conf_other, "non-taint findings should be unchanged");
    // 升档后 medium 过滤才包含它（未确认的 low 不会因为确认文件存在就被选中）。
    let medium = scan_report(&root, ScanMode::Taint, "medium", 50).expect("medium scan_report");
    assert_eq!(medium["taint_confirmed"], 1, "{medium}");
    assert_eq!(log_injection_findings(&medium).len(), 1, "{medium}");
    let _ = std::fs::remove_dir_all(&root);

    // 3) 锚点摘录被改：校验失败 → 仍是 low，不带确认键/证据。
    let mut tampered: Value = serde_json::from_str(RECORD).unwrap();
    tampered["confirmations"][0]["anchors"][2]["excerpt"] = serde_json::json!("AsyncFactory.recordLogininfor(username, \"success\", \"ok\");");
    let root = project("tampered", Some(&tampered.to_string()));
    let bad = scan_report(&root, ScanMode::Taint, "low", 50).expect("tampered scan_report");
    assert_eq!(bad["taint_confirmed"], 0, "{bad}");
    let f = log_injection_findings(&bad)[0];
    assert_eq!(f["severity"], "low");
    assert!(f.get("taint_confirmation").is_none());
    let _ = std::fs::remove_dir_all(&root);
}

/// triage --scan taint：确认前是 P3 low 推测性源（speculative_source=true、无 taint_confirmed），
/// 确认后同一 scan lead 成 P2、severity=medium 并透传证据；scan facts 的推测性源总数不变，
/// taint_confirmed_candidates 由 0 变 1；Markdown 头部的扫描摘要也体现确认数。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn triage_scan_lead_and_facts_surface_confirmed_source() {
    let root = project("triage-confirmed", Some(RECORD));
    let report = crate::code_intel_tools::triage::audit_triage_report(&root, 100, Some("taint")).expect("triage");
    let scan_facts = &report["facts"]["scan"];
    assert_eq!(scan_facts["speculative_source_candidates"], 1, "{scan_facts}");
    assert_eq!(scan_facts["taint_confirmed_candidates"], 1, "{scan_facts}");
    let leads = report["leads"].as_array().unwrap();
    let scan_leads: Vec<&Value> = leads.iter().filter(|l| l["source"] == "scan" && l["kind"] == "Log Injection" && l["file"].as_str().unwrap_or("").ends_with("AsyncFactory.java")).collect();
    assert_eq!(scan_leads.len(), 1, "{report}");
    let l = scan_leads[0];
    assert_eq!(l["priority"], "P2", "confirmed medium should rank P2: {l}");
    assert_eq!(l["severity"], "medium");
    assert_eq!(l["taint_confirmed"], true);
    assert_eq!(l["taint_confirmation"]["id"], "DEMO-CAPTURED-PARAM-1");
    assert_eq!(l["taint_confirmation"]["anchors_verified"], 8);
    assert!(l["why"].as_str().unwrap().contains("审阅确认"));
    assert!(l["why"].as_str().unwrap().contains("不等于动态验证"));
    let md = crate::code_intel_tools::triage::triage_markdown(&report);
    assert!(md.contains("其中已审阅确认 taint_confirmed=1 条，恢复一档"), "{md}");

    // 同一项目去掉确认文件：无确认键依赖旧字段假设，lead 回到 P3/low 推测性源。
    std::fs::remove_file(root.join(".ctx-audit/taint-confirmations.json")).unwrap();
    let base = crate::code_intel_tools::triage::audit_triage_report(&root, 100, Some("taint")).expect("triage base");
    let scan_facts = &base["facts"]["scan"];
    assert_eq!(scan_facts["speculative_source_candidates"], 1, "{scan_facts}");
    assert_eq!(scan_facts["taint_confirmed_candidates"], 0, "{scan_facts}");
    let leads = base["leads"].as_array().unwrap();
    let scan_leads: Vec<&Value> = leads.iter().filter(|l| l["source"] == "scan" && l["kind"] == "Log Injection" && l["file"].as_str().unwrap_or("").ends_with("AsyncFactory.java")).collect();
    assert_eq!(scan_leads.len(), 1, "{base}");
    let l = scan_leads[0];
    assert_eq!(l["priority"], "P3");
    assert_eq!(l["severity"], "low");
    assert_eq!(l["speculative_source"], true);
    assert!(l.get("taint_confirmed").is_none(), "unconfirmed scan lead keeps old shape: {l}");
    assert!(l.get("taint_confirmation").is_none());
    assert!(l["why"].as_str().unwrap().contains("推测性源"));
    let md0 = crate::code_intel_tools::triage::triage_markdown(&base);
    assert!(md0.contains("其中已审阅确认 taint_confirmed=0 条，恢复一档"), "{md0}");
    let _ = std::fs::remove_dir_all(&root);
}
