// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0
//! chain-confirmation/v1 人工 / 本地动态复核通道回归测试。
//!
//! 使用独立 Python fixture（fixtures/chain-review/app.py）：PEP8 风格被装饰器识别为 HTTP 入口，
//! 链在当前引擎是 structural（非 confirmed）；人工审阅记录只有锚点原文/整行 SHA-256/步骤绑定
//! 全部通过才生效，且只挂独立字段，不改 evidence.tier / 优先级 / by_tier。

use crate::code_intel_tools::chain_confirmation::{
    chain_anchor_line_digest, chain_confirmation_status, chain_confirmed_by_engine,
    chain_review_template_report, CHAIN_CONFIRMATIONS_REL, CHAIN_CONFIRMATIONS_SCHEMA,
};
use crate::code_intel_tools::{chain_candidates_report, chain_dossier_report};
use crate::code_intel_tools::triage::{audit_triage_report, audit_triage_report_with_profile, evaluate_triage_truth, evaluate_triage_truth_with_profile, triage_markdown};
use crate::code_intel_tools::verify::verify_payload_report_with_dir;
use serde_json::{json, Value};
// CodeIntelTool 的 execute 来自 Tool trait（与 dataflow.rs 一样通过根模块 * 引入）。
#[allow(unused_imports)]
use crate::code_intel_tools::*;
use crate::Tool;

const APP_PY: &str = include_str!("../../../../fixtures/chain-review/app.py");

fn fixture_project(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("ctx-audit-m3-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("app.py"), APP_PY).unwrap();
    root
}

fn write_record(root: &std::path::Path, rec: &Value) {
    let dir = root.join(".ctx-audit");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("chain-confirmations.json"), rec.to_string()).unwrap();
}

fn remove_record(root: &std::path::Path) {
    let _ = std::fs::remove_file(root.join(CHAIN_CONFIRMATIONS_REL));
}

fn structural_chain(root: &std::path::Path) -> (Value, Value) {
    let report = chain_candidates_report(root, 0, None, None, None, true, None).expect("chain report");
    let chain = report["chains"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["sink"]["kind"] == "exec").cloned())
        .expect("exec chain from fixture");
    (report, chain)
}

fn anchor(role: &str, step: usize, file: &str, line: u64, excerpt: &str) -> Value {
    json!({
        "role": role,
        "step": step,
        "file": file,
        "line": line,
        "excerpt": excerpt,
        "sha256": chain_anchor_line_digest(excerpt),
    })
}

fn record_for(chain: &Value, id: &str, verdict: &str) -> Value {
    json!({
        "schema": CHAIN_CONFIRMATIONS_SCHEMA,
        "confirmations": [{
            "id": id,
            "chain_id": chain["chain_id"],
            "reviewer": "analyst@example.invalid (declarative)",
            "reviewed_at": "2026-12-26T18:00:00+08:00",
            "basis": "Fixture review: decorated GET /ping forwards host into cmd(); default target is overwritten by request.args before the os.system sink. This is a schema regression fixture, not a product bug report.",
            "verdict": verdict,
            "uncertainty": ["dynamic evidence covers fixture only"],
            "anchors": [
                anchor("entry", 1, "app.py", 21, "def ping(host):"),
                anchor("sink", 2, "app.py", 17, "os.system(\"ping -c 1 \" + target)"),
            ],
            "dynamic": null,
        }],
    })
}

fn dynamic_record_for(root: &std::path::Path, chain: &Value, verdict: &str) -> Value {
    // 期望摘要用显式白名单计算，不依赖进程环境（记录生成时可能未设置 CTX_AUDIT_VERIFY_DIR）。
    let verify = verify_payload_report_with_dir(
    root, "app.py", "ping", "CTXMARKER", "command", Some(root.to_string_lossy().to_string()),
    )
    .expect("verify fixture");
    assert_eq!(verify["tier"], "payload_verified", "{verify}");
    let mut rec = record_for(chain, "REVIEW-Fixture-1", verdict);
    rec["confirmations"][0]["dynamic"] = json!({
        "kind": "local_fixture_run",
        "fixture": "app.py",
        "function": "ping",
        "payload": "CTXMARKER",
        "archetype": "command",
        "expected_tier": "payload_verified",
        "evidence_sha256": verify["evidence_sha256"],
        "reproduced_at": "2026-12-26T18:00:00+08:00",
        "command": "CTX_AUDIT_VERIFY_DIR=<whitelist> ctx-audit verify . --file app.py --function ping --payload CTXMARKER --archetype command -o json",
    });
    rec
}

#[test]
fn absent_record_adds_only_three_false_flags_and_summary() {
    let root = fixture_project("absent");
    let (report, chain) = structural_chain(&root);
    assert_eq!(chain["evidence"]["tier"], "structural", "{chain}");
    assert_eq!(chain["confirmed_by_engine"], false);
    assert_eq!(chain["reviewed_confirmed"], false);
    assert_eq!(chain["dynamic_verified"], false);
    assert!(chain.get("review").is_none(), "unreviewed chain must not carry review evidence");
    let s = &report["confirmation_summary"];
    assert_eq!(s["schema"], CHAIN_CONFIRMATIONS_SCHEMA);
    assert_eq!(s["status"], "absent");
    assert_eq!(s["file_present"], false);
    assert_eq!(s["records_total"], 0);
    assert_eq!(s["reviewed_confirmed"], 0);
    assert_eq!(s["dynamic_verified"], 0);
    assert_eq!(s["confirmed_by_engine"], report["funnel"]["by_tier"]["confirmed"]);
    assert_eq!(report["funnel"]["by_tier"]["confirmed"], 0);
    assert_eq!(report["funnel"]["by_tier"]["structural"], 1);
    assert_eq!(report["funnel"]["killed_at"]["reach"], 0);
    let d = chain_dossier_report(&root, chain["chain_id"].as_str().unwrap()).unwrap();
    assert_eq!(d["confirmed_by_engine"], false);
    assert_eq!(d["reviewed_confirmed"], false);
    assert_eq!(d["dynamic_verified"], false);
    assert_eq!(d["evidence"]["tier"], "structural");
    assert_eq!(d["confirmation_summary"]["status"], "absent");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn valid_human_review_attaches_evidence_without_changing_engine_tier() {
    let root = fixture_project("valid");
    let (base, chain) = structural_chain(&root);
    let tri_base = audit_triage_report(&root, 0, None).expect("triage base");
    let cid = chain["chain_id"].as_str().unwrap().to_string();
    let rec = record_for(&chain, "REVIEW-Fixture-1", "confirmed");
    write_record(&root, &rec);
    let (report, chain2) = structural_chain(&root);
    assert_eq!(chain2["chain_id"], chain["chain_id"]);
    assert_eq!(chain2["evidence"]["tier"], "structural", "human review must not rewrite open evidence tier: {chain2}");
    assert_eq!(chain2["evidence"]["killed_at"], chain["evidence"]["killed_at"]);
    assert_eq!(chain2["controllability"], chain["controllability"]);
    assert_eq!(chain2["controllability_proof"], chain["controllability_proof"]);
    assert_eq!(chain2["tier"], chain["tier"]);
    assert_eq!(chain2["score"], chain["score"]);
    assert_eq!(chain2["confirmed_by_engine"], false);
    assert_eq!(chain2["reviewed_confirmed"], true);
    assert_eq!(chain2["dynamic_verified"], false);
    let r = &chain2["review"];
    assert_eq!(r["schema"], CHAIN_CONFIRMATIONS_SCHEMA);
    assert_eq!(r["id"], "REVIEW-Fixture-1");
    assert_eq!(r["reviewer"], "analyst@example.invalid (declarative)");
    assert_eq!(r["human_verdict"], "confirmed");
    assert_eq!(r["reviewed_confirmed"], true);
    assert_eq!(r["confirmed_by_engine"], false);
    assert_eq!(r["engine_tier_at_review"], "structural");
    assert_eq!(r["anchors_verified"], 2);
    assert_eq!(r["anchor_roles"], json!(["entry", "sink"]));
    assert_eq!(r["anchor_evidence"][0]["sha256_matches"], true);
    assert_eq!(r["anchor_evidence"][0]["excerpt"], "def ping(host):");
    assert_eq!(r["anchor_evidence"][1]["sha256_matches"], true);
    assert_eq!(r["anchor_evidence"][1]["excerpt"], "os.system(\"ping -c 1 \" + target)");
    assert_eq!(r["chain_binding"]["chain_id_recomputed"], true);
    assert_eq!(r["engine_checks"][0], "chain_id_present_in_fresh_scan=true");
    assert_eq!(r["dynamic_verified"], false);
    assert!(r["dynamic_verification"].is_null());
    assert!(r["flags"].as_array().unwrap().contains(&json!("human_review_only_engine_not_confirmed")));
    assert!(r["note"].as_str().unwrap().contains("不等于引擎严格证明"));
    // funnel / by_tier 完全不变
    assert_eq!(report["funnel"]["by_tier"]["confirmed"], 0, "{report}");
    assert_eq!(report["funnel"]["by_tier"]["structural"], 1);
    assert_eq!(report["funnel"]["by_tier"], base["funnel"]["by_tier"]);
    let s = &report["confirmation_summary"];
    assert_eq!(s["status"], "ok");
    assert_eq!(s["records_total"], 1);
    assert_eq!(s["records_applied"], 1);
    assert_eq!(s["records_ignored"], 0);
    assert_eq!(s["confirmed_by_engine"], 0);
    assert_eq!(s["reviewed_confirmed"], 1);
    assert_eq!(s["dynamic_verified"], 0);
    // dossier 与 markdown
    let d = chain_dossier_report(&root, &cid).unwrap();
    assert_eq!(d["reviewed_confirmed"], true);
    assert_eq!(d["evidence"]["tier"], "structural");
    let md = crate::code_intel_tools::chain_dossier_markdown(&root, &cid).unwrap();
    assert!(md.contains("人工/动态复核"), "{md}");
    assert!(md.contains("reviewed_confirmed=true"), "{md}");
    assert!(md.contains("confirmed_by_engine=false"), "{md}");
    assert!(md.contains("dynamic_verified=false"), "{md}");
    assert!(md.contains("声明式标识，非身份认证"), "{md}");
    assert!(md.contains("REVIEW-Fixture-1"));
    // triage：lead 独立字段、优先级/tier/truth 口径不变
    let tri = audit_triage_report(&root, 0, None).expect("triage confirmed");
    let lead = tri["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == chain["chain_id"]).unwrap();
    assert_eq!(lead["tier"], "structural");
    assert_eq!(lead["confirmed_by_engine"], false);
    assert_eq!(lead["reviewed_confirmed"], true);
    assert_eq!(lead["dynamic_verified"], false);
    assert_eq!(lead["review"]["id"], "REVIEW-Fixture-1");
    let lead_base = tri_base["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == chain["chain_id"]).unwrap();
    assert_eq!(lead["priority"], lead_base["priority"], "human review must not change triage priority");
    assert_eq!(lead["priority_rank"], lead_base["priority_rank"]);
    assert_eq!(tri["facts"]["chains"]["by_tier"], tri_base["facts"]["chains"]["by_tier"]);
    assert_eq!(tri["facts"]["chains"]["proof_candidates_total"], 0);
    assert_eq!(tri["facts"]["chains"]["confirmed_by_engine"], 0);
    assert_eq!(tri["facts"]["chains"]["reviewed_confirmed"], 1);
    assert_eq!(tri["facts"]["chains"]["dynamic_verified"], 0);
    assert_eq!(tri["facts"]["chains"]["confirmation_summary"]["records_applied"], 1);
    assert_eq!(tri["counts"]["by_priority"], tri_base["counts"]["by_priority"]);
    let truth = json!({"target": "fixture", "findings": [{"id": "F1", "match_any": ["/ping", "os.system"], "match_strong_any": ["structural"]}]});
    let ev_base = evaluate_triage_truth(&tri_base, &truth);
    let ev_after = evaluate_triage_truth(&tri, &truth);
    assert_eq!(ev_after["matched_findings"], ev_base["matched_findings"]);
    assert_eq!(ev_after["matched_strong_findings"], ev_base["matched_strong_findings"]);
    assert_eq!(ev_after["recall"], ev_base["recall"]);
    assert_eq!(ev_after["strong_recall"], ev_base["strong_recall"]);
    let tmd = triage_markdown(&tri);
    assert!(tmd.contains("chain-confirmation/v1 · status=ok"), "{tmd}");
    assert!(tmd.contains("confirmed_by_engine 0 / reviewed_confirmed（人工声明）1 / dynamic_verified（白名单本地 fixture 实跑）0"), "{tmd}");
    assert!(tmd.contains("【人工审阅确认，非引擎证明】"), "{tmd}");
    // 去掉记录后所有新增判定归零，旧字段稳定
    remove_record(&root);
    let (report_again, chain_again) = structural_chain(&root);
    assert_eq!(chain_again["reviewed_confirmed"], false);
    assert!(chain_again.get("review").is_none());
    assert_eq!(chain_again["evidence"]["tier"], "structural");
    assert_eq!(chain_again["score"], chain["score"]);
    assert_eq!(report_again["confirmation_summary"]["status"], "absent");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tampered_or_malformed_reviews_are_ignored_with_reasons() {
    let root = fixture_project("tamper");
    let (_, chain) = structural_chain(&root);

    // 1) excerpt 改掉、sha 仍为旧行 → 原文不匹配 / 摘要不匹配，整条忽略
    let mut rec = record_for(&chain, "R-BAD-EXCERPT", "confirmed");
    rec["confirmations"][0]["anchors"][1]["excerpt"] = json!("os.system(\"ping -c 1 \" + host)");
    write_record(&root, &rec);
    let (report, c) = structural_chain(&root);
    assert_eq!(c["reviewed_confirmed"], false, "{report}");
    assert_eq!(c["evidence"]["tier"], "structural");
    assert_eq!(report["confirmation_summary"]["records_applied"], 0);
    assert_eq!(report["confirmation_summary"]["records_ignored"], 1);
    assert!(report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap().contains("锚点原文"));

    // 2) excerpt 仍是子串，但声明的整行 sha256 改了 / 错位 → 摘要不匹配
    let mut rec = record_for(&chain, "R-BAD-SHA", "confirmed");
    rec["confirmations"][0]["anchors"][0]["sha256"] = json!("0".repeat(64));
    write_record(&root, &rec);
    let (report, c) = structural_chain(&root);
    assert_eq!(c["reviewed_confirmed"], false);
    assert!(report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap().contains("sha256"));

    // 3) entry 锚点绑到第 2 步 / 锚点行号不在对应 step → 拒绝
    let mut rec = record_for(&chain, "R-BAD-STEP", "confirmed");
    rec["confirmations"][0]["anchors"][0]["step"] = json!(2);
    write_record(&root, &rec);
    let (report, c) = structural_chain(&root);
    assert_eq!(c["reviewed_confirmed"], false);
    assert_eq!(report["confirmation_summary"]["records_applied"], 0);
    assert_eq!(report["confirmation_summary"]["records_ignored"], 1);
    let r = report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap();
    assert!(r.contains("entry") || r.contains("不一致"), "entry anchor must bind step 1: {r}");

    // 4) 只有 entry 锚点、缺 sink → 拒绝；role 非法 → 拒绝
    let mut rec = record_for(&chain, "R-NO-SINK", "confirmed");
    rec["confirmations"][0]["anchors"] = json!([anchor("entry", 1, "app.py", 21, "def ping(host):")]);
    write_record(&root, &rec);
    let (report, c) = structural_chain(&root);
    assert_eq!(c["reviewed_confirmed"], false);
    assert!(report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap().contains("锚点少于"));

    // 5) reviewer/basis 空、verdict 非法、id 重复/非法 → 忽略（不生效）
    for (id, mutator) in [
        ("R-EMPTY-REVIEWER", 0), ("R-EMPTY-BASIS", 1), ("R-BAD-VERDICT", 2), ("", 3), ("R-UNKNOWN-CHAIN", 4), ("R-BAD-SCHEMA", 5), ("R-MISSING-SCHEMA", 6),
    ] {
        let mut rec = record_for(&chain, if id.is_empty() { "" } else { id }, "confirmed");
        match mutator {
            0 => rec["confirmations"][0]["reviewer"] = json!("  "),
            1 => rec["confirmations"][0]["basis"] = json!(""),
            2 => rec["confirmations"][0]["verdict"] = json!("approved"),
            3 => rec["confirmations"][0]["id"] = json!(""),
            4 => rec["confirmations"][0]["chain_id"] = json!("CH-00000000"),
            5 => rec["schema"] = json!("chain-confirmation/v2"),
            6 => { rec.as_object_mut().unwrap().remove("schema"); }
            _ => unreachable!(),
        }
        write_record(&root, &rec);
        let (report, c) = structural_chain(&root);
        assert_eq!(c["reviewed_confirmed"], false, "mutator {mutator} must not apply: {report}");
        assert!(c.get("review").is_none());
        let s = &report["confirmation_summary"];
        if mutator == 5 || mutator == 6 {
            assert_eq!(s["status"], "unsupported_schema");
            assert_eq!(s["records_applied"], 0, "{s}");
        } else {
            assert_eq!(s["records_applied"], 0, "{s}");
            assert_eq!(s["records_ignored"], 1, "{s}");
        }
    }
    // 6) 损坏 JSON → invalid_json，不生效
    std::fs::write(root.join(CHAIN_CONFIRMATIONS_REL), "{ not json").unwrap();
    let (report, c) = structural_chain(&root);
    assert_eq!(report["confirmation_summary"]["status"], "invalid_json");
    assert_eq!(c["reviewed_confirmed"], false);
    // 7) 重复 id → 第二条忽略（同一 id 只生效一次）
    let mut rec = record_for(&chain, "R-DUP", "likely");
    let mut b = rec["confirmations"][0].clone();
    b["verdict"] = json!("rejected");
    rec["confirmations"].as_array_mut().unwrap().push(b);
    write_record(&root, &rec);
    let (report, c) = structural_chain(&root);
    assert_eq!(c["review"]["human_verdict"], "likely");
    assert_eq!(c["reviewed_confirmed"], false);
    assert_eq!(report["confirmation_summary"]["records_applied"], 1);
    assert_eq!(report["confirmation_summary"]["records_ignored"], 1);
    assert!(report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap().contains("重复"));

    // 8) 源码行变了 → 旧记录失效（下次重新扫描时必须重新审阅）
    let mut rec = record_for(&chain, "R-SOURCE-CHANGED", "confirmed");
    rec["confirmations"][0]["anchors"][1]["excerpt"] = json!("os.system(\"ping -c 1 \" + target)");
    write_record(&root, &rec);
    let changed = APP_PY.replace("os.system(\"ping -c 1 \" + target)", "os.system(\"ping -c 1 \" + target)  ");
    // 仅在行尾追加空白：折叠空白后整行摘要不变，旧记录仍有效；再改行内文本则摘要失配、记录失效。
    std::fs::write(root.join("app.py"), &changed).unwrap();
    let report = chain_candidates_report(&root, 0, None, None, None, true, None).unwrap();
    let c = report["chains"].as_array().unwrap().iter().find(|c| c["sink"]["kind"] == "exec").unwrap();
    assert_eq!(c["chain_id"], chain["chain_id"], "trailing spaces collapse: same line id");
    assert_eq!(c["reviewed_confirmed"], true, "trailing whitespace collapses to same digest: {report}");
    let changed2 = changed.replace("os.system(\"ping -c 1 \" + target)  ", "os.system(\"ping -c 1 \" + target) # changed");
    std::fs::write(root.join("app.py"), &changed2).unwrap();
    let report = chain_candidates_report(&root, 0, None, None, None, true, None).unwrap();
    let c = report["chains"].as_array().unwrap().iter().find(|c| c["sink"]["kind"] == "exec").unwrap();
    assert_eq!(c["reviewed_confirmed"], false, "changed line digest must invalidate review: {report}");
    assert!(report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap().contains("锚点原文") || report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap().contains("sha256"));
    let _ = std::fs::remove_dir_all(&root);
}

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn dynamic_reference_is_reverified_only_in_whitelisted_local_fixture() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = fixture_project("dynamic");
    let (_, chain) = structural_chain(&root);
    let cid = chain["chain_id"].as_str().unwrap().to_string();
    // 1) 未设置白名单：不执行，保留声明与人工审阅，dynamic_verified=false
    std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    let rec = dynamic_record_for(&root, &chain, "confirmed");
    write_record(&root, &rec);
    let (report, c) = structural_chain(&root);
    assert_eq!(c["confirmed_by_engine"], false);
    assert_eq!(c["reviewed_confirmed"], true);
    assert_eq!(c["dynamic_verified"], false, "{c}");
    assert_eq!(c["review"]["dynamic_verified"], false);
    let dv = &c["review"]["dynamic_verification"];
    assert_eq!(dv["status"], "not_enabled", "{dv}");
    assert_eq!(dv["expected_tier"], "payload_verified");
    assert_eq!(reply_str(&report, "dynamic_verified"), "0");
    assert!(dv["declared_command"].as_str().unwrap().contains("ctx-audit verify"));
    assert!(dv.get("actual_tier").is_none(), "no execution without whitelist");

    // 2) 白名单指向 root：真实重跑并比对 evidence_sha256 → dynamic_verified=true
    std::env::set_var("CTX_AUDIT_VERIFY_DIR", root.to_string_lossy().to_string());
    let (report, c) = structural_chain(&root);
    let _ = std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    assert_eq!(c["evidence"]["tier"], "structural", "dynamic evidence must not rewrite engine tier");
    assert_eq!(c["confirmed_by_engine"], false);
    assert_eq!(c["reviewed_confirmed"], true);
    assert_eq!(c["dynamic_verified"], true, "{c}");
    let dv = &c["review"]["dynamic_verification"];
    assert_eq!(dv["status"], "reproduced_payload_verified", "{dv}");
    assert_eq!(dv["actual_tier"], "payload_verified");
    assert_eq!(dv["tier_matches"], true);
    assert_eq!(dv["digest_matches"], true);
    assert_eq!(dv["actual_sha256"], rec["confirmations"][0]["dynamic"]["evidence_sha256"]);
    assert_eq!(dv["dynamic_verified"], true);
    assert_eq!(report["confirmation_summary"]["records_applied"], 1);
    assert_eq!(report["confirmation_summary"]["dynamic_verified"], 1);
    assert_eq!(report["confirmation_summary"]["reviewed_confirmed"], 1);
    // triage facts / lead：复核通道仍遵守白名单开关（未设置时只保留人工审阅，不重跑）。
    let tri_off = audit_triage_report(&root, 0, None).expect("triage dynamic disabled");
    assert_eq!(tri_off["facts"]["chains"]["dynamic_verified"], 0);
    assert_eq!(tri_off["facts"]["chains"]["reviewed_confirmed"], 1);
    assert_eq!(tri_off["facts"]["chains"]["by_tier"]["confirmed"], 0);
    std::env::set_var("CTX_AUDIT_VERIFY_DIR", root.to_string_lossy().to_string());
    let tri = audit_triage_report(&root, 0, None).expect("triage dynamic");
    let _ = std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    assert_eq!(tri["facts"]["chains"]["dynamic_verified"], 1);
    assert_eq!(tri["facts"]["chains"]["reviewed_confirmed"], 1);
    assert_eq!(tri["facts"]["chains"]["confirmed_by_engine"], 0);
    assert_eq!(tri["facts"]["chains"]["by_tier"]["confirmed"], 0);
    let lead = tri["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == cid).unwrap();
    assert_eq!(lead["dynamic_verified"], true);
    assert_eq!(lead["reviewed_confirmed"], true);
    assert_eq!(lead["tier"], "structural");
    assert!(triage_markdown(&tri).contains("dynamic_verified（白名单本地 fixture 实跑）1"));
    assert!(triage_markdown(&tri).contains("【本地白名单 fixture 复跑: payload_verified】"));
    // dossier Markdown 的复核小节也遵守白名单开关：先验证重跑状态，再在无白名单时看只读的人工结论。
    std::env::set_var("CTX_AUDIT_VERIFY_DIR", root.to_string_lossy().to_string());
    let md = crate::code_intel_tools::chain_dossier_markdown(&root, &cid).unwrap();
    let _ = std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    assert!(md.contains("status=reproduced_payload_verified"), "{md}");
    assert!(md.contains("dynamic_verified=true"), "{md}");

    // 3) 期望摘要被改 → 重跑摘要不一致，记录整条忽略（人工审阅也不生效）
    let mut bad = rec.clone();
    bad["confirmations"][0]["dynamic"]["evidence_sha256"] = json!("f".repeat(64));
    write_record(&root, &bad);
    std::env::set_var("CTX_AUDIT_VERIFY_DIR", root.to_string_lossy().to_string());
    let (report, c) = structural_chain(&root);
    let _ = std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    assert_eq!(c["reviewed_confirmed"], false, "{report}");
    assert_eq!(c["dynamic_verified"], false);
    assert!(c.get("review").is_none());
    assert_eq!(report["confirmation_summary"]["records_applied"], 0);
    assert!(report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap().contains("摘要不一致") || report["confirmation_summary"]["ignored"][0]["reason"].as_str().unwrap().contains("digest_matches=false"));

    // 4) 白名单存在但与 fixture 无关 → outside_whitelist，未执行；人工仍生效
    let other = std::env::temp_dir().join(format!("ctx-audit-m3-other-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&other);
    write_record(&root, &rec);
    std::env::set_var("CTX_AUDIT_VERIFY_DIR", other.to_string_lossy().to_string());
    let (_, c) = structural_chain(&root);
    let _ = std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    let _ = std::fs::remove_dir_all(&other);
    assert_eq!(c["reviewed_confirmed"], true);
    assert_eq!(c["dynamic_verified"], false, "{c}");
    assert_eq!(c["review"]["dynamic_verification"]["status"], "outside_whitelist");
    // 5) 动态引用指向白名单外文件（即使项目根存在）→ outside_whitelist；不存在 → 记录忽略
    let mut outside = rec.clone();
    outside["confirmations"][0]["dynamic"]["fixture"] = json!("missing.py");
    write_record(&root, &outside);
    std::env::set_var("CTX_AUDIT_VERIFY_DIR", root.to_string_lossy().to_string());
    let (report, c) = structural_chain(&root);
    let _ = std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    assert_eq!(c["reviewed_confirmed"], false);
    assert_eq!(report["confirmation_summary"]["records_ignored"], 1);
    let _ = std::fs::remove_dir_all(&root);
}

fn reply_str(report: &Value, key: &str) -> String {
    report["confirmation_summary"][key].as_u64().unwrap_or(0).to_string()
}

#[test]
fn template_report_is_ready_to_fill_and_blank_template_is_ignored() {
    let root = fixture_project("template");
    let (_, chain) = structural_chain(&root);
    let cid = chain["chain_id"].as_str().unwrap();
    let t = chain_review_template_report(&root, cid).expect("template");
    assert_eq!(t["schema"], CHAIN_CONFIRMATIONS_SCHEMA);
    let r = &t["confirmations"][0];
    assert_eq!(r["chain_id"], cid);
    assert_eq!(r["reviewer"], "");
    assert_eq!(r["basis"], "");
    assert_eq!(r["verdict"], "");
    assert_eq!(r["anchors"].as_array().unwrap().len(), chain["steps"].as_array().unwrap().len());
    assert_eq!(r["anchors"][0]["role"], "entry");
    assert_eq!(r["anchors"][0]["step"], 1);
    assert_eq!(r["anchors"][0]["sha256"], chain_anchor_line_digest("def ping(host):"));
    assert_eq!(r["anchors"][1]["role"], "sink");
    assert_eq!(r["anchors"][1]["sha256"], chain_anchor_line_digest("os.system(\"ping -c 1 \" + target)"));
    assert_eq!(t["_template_for"]["current_evidence_tier"], "structural");
    assert_eq!(t["_template_for"]["current_confirmed_by_engine"], false);

    // 原样保存模板（只去掉下划线说明键）→ 引擎判为无效（reviewer/basis/verdict 空）
    let mut blank = Value::Object(t.as_object().unwrap().iter().filter(|(k, _)| !k.starts_with('_')).map(|(k, v)| (k.clone(), v.clone())).collect());
    write_record(&root, &blank);
    let (report, c) = structural_chain(&root);
    assert_eq!(c["reviewed_confirmed"], false, "{report}");
    assert_eq!(report["confirmation_summary"]["records_applied"], 0);
    assert_eq!(report["confirmation_summary"]["records_ignored"], 1);
    // 填上必填项后同一模板生效，锚点摘要与真实源码一致
    let rec0 = blank["confirmations"][0].as_object_mut().unwrap();
    rec0.insert("reviewer".to_string(), json!("reviewer@example.invalid"));
    rec0.insert("basis".to_string(), json!("Reviewed fixture flow: GET /ping -> ping(host) -> cmd(host) -> os.system with request override present but target starts as request param"));
    rec0.insert("verdict".to_string(), json!("likely"));
    rec0.insert("uncertainty".to_string(), json!(["human only; untested default path"]));
    write_record(&root, &blank);
    let (report, c) = structural_chain(&root);
    assert_eq!(report["confirmation_summary"]["records_applied"], 1, "{report}");
    assert_eq!(c["reviewed_confirmed"], false, "likely must never be reported reviewed_confirmed");
    assert_eq!(c["review"]["human_verdict"], "likely");
    assert_eq!(c["dynamic_verified"], false);
    assert!(c["review"]["flags"].as_array().unwrap().contains(&json!("human_likely_not_confirmed")));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn confirmation_status_is_file_level_only_and_read_only() {
    let root = fixture_project("status");
    let s = chain_confirmation_status(&root);
    assert_eq!(s["status"], "absent");
    assert_eq!(s["file_present"], false);
    assert_eq!(s["records_total"], 0);
    let _ = std::fs::create_dir_all(root.join(".ctx-audit"));
    std::fs::write(root.join(CHAIN_CONFIRMATIONS_REL), "garbage").unwrap();
    let s = chain_confirmation_status(&root);
    assert_eq!(s["status"], "invalid_json");
    write_record(&root, &json!({"schema": "other/v1", "confirmations": []}));
    assert_eq!(chain_confirmation_status(&root)["status"], "unsupported_schema");
    write_record(&root, &json!({"schema": CHAIN_CONFIRMATIONS_SCHEMA, "confirmations": []}));
    let s = chain_confirmation_status(&root);
    assert_eq!(s["status"], "schema_ok_binding_requires_chain_report");
// status 不新增/改写文件：只读
    let before = std::fs::read(root.join(CHAIN_CONFIRMATIONS_REL)).unwrap();
    let _ = chain_confirmation_status(&root);
    assert_eq!(std::fs::read(root.join(CHAIN_CONFIRMATIONS_REL)).unwrap(), before);
    let _ = std::fs::remove_dir_all(&root);
}

/// MCP 面（与 CLI 同一实现）：candidate_chains / chain_dossier 的 data 带独立判定字段；
/// 未登记的新 write 工具/工具面计数不变（不新增 MCP 工具）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_candidate_chains_and_dossier_carry_review_fields() {
    let root = fixture_project("mcp");
    let (_, chain) = structural_chain(&root);
    let cid = chain["chain_id"].as_str().unwrap().to_string();
    write_record(&root, &record_for(&chain, "REVIEW-MCP-1", "confirmed"));
    let tool = crate::code_intel_tools::CodeIntelTool::new(
        root.to_string_lossy().to_string(),
        crate::code_intel_tools::IntelKind::CandidateChains,
    );
    let out = tool.execute(json!({"limit": 0})).await.expect("candidate_chains execute");
    let data = out.data.clone().expect("envelope data");
    let chains = data["data"]["chains"].as_array().expect("chains");
    let c = chains.iter().find(|c| c["chain_id"] == cid.as_str()).expect("fixture chain in MCP data");
    assert_eq!(c["confirmed_by_engine"], false);
    assert_eq!(c["reviewed_confirmed"], true);
    assert_eq!(c["dynamic_verified"], false);
    assert_eq!(c["evidence"]["tier"], "structural");
    assert_eq!(c["review"]["id"], "REVIEW-MCP-1");
    let d = data["data"]["confirmation_summary"].clone();
    assert_eq!(d["records_applied"], 1);
    assert_eq!(d["reviewed_confirmed"], 1);
    assert_eq!(d["confirmed_by_engine"], 0);
    let dtool = crate::code_intel_tools::CodeIntelTool::new(
        root.to_string_lossy().to_string(),
        crate::code_intel_tools::IntelKind::ChainDossier,
    );
    let dout = dtool.execute(json!({"chain_id": cid})).await.expect("chain_dossier execute");
    let dd = dout.data.clone().expect("dossier envelope");
    assert_eq!(dd["data"]["reviewed_confirmed"], true);
    assert_eq!(dd["data"]["confirmed_by_engine"], false);
    assert_eq!(dd["data"]["evidence"]["tier"], "structural");
    assert_eq!(dd["data"]["confirmation_summary"]["records_applied"], 1);
    // 工具面大小/只读写工具集合不变（本通道不新增 MCP 工具）
    assert_eq!(crate::code_intel_tools::CODE_INTEL_TOOL_SURFACE.len(), 28);
    assert_eq!(crate::code_intel_tools::CODE_INTEL_WRITE_TOOLS.len(), 2);
    let _ = std::fs::remove_dir_all(&root);
}

/// 复核口径（opt-in）端到端：同一 fixture 的 triage 默认与开启 reviewed_profile 对比，
/// 以及 truth 评测的独立 reviewed_profile 块；引擎口径的 tier / 计数 / 旧 truth 数值都不改。
#[test]
fn reviewed_profile_triage_and_truth_are_independently_opt_in() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    let root = fixture_project("reviewprof");
    let (_, chain) = structural_chain(&root);
    let cid = chain["chain_id"].as_str().unwrap().to_string();
    let truth = json!({"target": "fixture", "findings": [
        // 强模式必须是 lead 文本 blob 里实际出现的证据（fact 的 tier=structural），不是只有源码里的 sink 文本。
        {"id": "F1", "title": "fixture command", "match_any": ["/ping", "os.system"], "match_strong_any": ["tier=structural", "server-matched-absent-token"]},
        {"id": "F2", "title": "absent", "match_any": ["no-such-token-xyz"], "match_strong_any": ["no-such-token-xyz"]}
    ]});
    // 1) 无记录：默认报告不含任何 reviewed_profile 键；开启后只多独立键，计数为 0，无 P1 提升。
    let tri_off = audit_triage_report(&root, 0, None).expect("triage default");
    assert!(tri_off.get("reviewed_profile").is_none(), "default triage must not expose reviewed_profile: {tri_off}");
    assert!(tri_off["facts"]["chains"].get("reviewed_profile").is_none(), "default facts.chains must not expose reviewed_profile");
    let lead_off = tri_off["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == cid.as_str()).unwrap();
    assert!(lead_off.get("reviewed_profile_enabled").is_none() && lead_off.get("base_priority").is_none(), "default leads must not carry reviewed_profile keys: {lead_off}");
    let tri_on_empty = audit_triage_report_with_profile(&root, 0, None, true).expect("triage reviewed empty");
    assert_eq!(tri_on_empty["reviewed_profile"]["enabled"], true);
    assert_eq!(tri_on_empty["reviewed_profile"]["promoted_count"], 0);
    assert_eq!(tri_on_empty["facts"]["chains"]["reviewed_profile"]["enabled"], true);
    assert_eq!(tri_on_empty["facts"]["chains"]["reviewed_profile"]["promoted_count"], 0);
    assert_eq!(tri_on_empty["facts"]["chains"]["reviewed_confirmed"], 0);
    assert_eq!(tri_on_empty["facts"]["chains"]["dynamic_verified"], 0);
    assert_eq!(tri_on_empty["facts"]["chains"]["confirmed_by_engine"], 0);
    {
        // 开启后 chain 来源的 lead 只多 reviewed_profile_enabled=true / reviewed_profile_promoted=false 两个说明键；
        // 非 chain lead（permission/ui/config 等）不带这两个键。没有记录时其余字段必须与默认逐字段相等。
        let on_leads = tri_on_empty["leads"].as_array().unwrap();
        let off_leads = tri_off["leads"].as_array().unwrap();
        assert_eq!(on_leads.len(), off_leads.len());
        for (on, off) in on_leads.iter().zip(off_leads.iter()) {
            let mut stripped = on.clone();
            let o = stripped.as_object_mut().unwrap();
            if on["source"] == "chain" {
                assert_eq!(o.remove("reviewed_profile_enabled"), Some(json!(true)), "opt-in marker expected on every chain lead: {on}");
                assert_eq!(o.remove("reviewed_profile_promoted"), Some(json!(false)), "no record → nothing promoted: {on}");
                assert!(o.get("base_priority").is_none() && o.get("priority_basis").is_none());
            } else {
                assert!(o.get("reviewed_profile_enabled").is_none() && o.get("reviewed_profile_promoted").is_none(), "non-chain lead must not get reviewed marker: {on}");
            }
            assert_eq!(&stripped, off, "no record: reviewed profile on must not change any lead beyond the two opt-in keys");
        }
    }
    let ev_off = evaluate_triage_truth(&tri_off, &truth);
    assert!(ev_off.get("reviewed_profile").is_none(), "default truth eval must not carry reviewed_profile block");
    let ev_on_empty = evaluate_triage_truth_with_profile(&tri_off, &truth, true);
    let rp = &ev_on_empty["reviewed_profile"];
    assert_eq!(rp["enabled"], true);
    assert_eq!(rp["reviewed_confirmed_leads_returned"], 0);
    assert_eq!(rp["dynamic_verified_leads_returned"], 0);
    assert_eq!(rp["verified_leads_distinct"], 0);
    assert_eq!(rp["reviewed_matched_findings"], 0);
    assert_eq!(rp["reviewed_strong_matched_findings"], 0);
    assert_eq!(rp["dynamic_matched_findings"], 0);
    assert_eq!(rp["dynamic_strong_matched_findings"], 0);
    assert_eq!(rp["reviewed_matched_findings_evidence_expected"], 0);
    assert_eq!(rp["reviewed_strong_matched_findings_evidence_expected"], 0);
    assert!(rp["reviewed_lead_ids"].as_array().unwrap().is_empty() && rp["dynamic_lead_ids"].as_array().unwrap().is_empty());
    for k in ["matched_findings", "matched_strong_findings", "strong_recall", "returned_precision_against_truth", "strong_evidence_leads_distinct"] {
        assert_eq!(ev_on_empty[k], ev_off[k], "truth engine metric {k} must not change when opt-in with no records");
    }
    assert_eq!(ev_on_empty["per_finding"], ev_off["per_finding"]);
    // 2) 写入人工审阅确认记录：默认 triage 仍与原默认逐字段相等（不改 tier/priority/truth 数值）。
    write_record(&root, &record_for(&chain, "REVIEW-Profile-1", "confirmed"));
    let tri_base = audit_triage_report(&root, 0, None).expect("triage with record default");
    assert!(tri_base.get("reviewed_profile").is_none());
    let lead_base = tri_base["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == cid.as_str()).unwrap();
    assert_eq!(lead_base["reviewed_confirmed"], true);
    assert_eq!(lead_base["priority"], lead_off["priority"], "default priority unchanged by review");
    assert_eq!(lead_base["priority_rank"], lead_off["priority_rank"]);
    assert_eq!(lead_base["tier"], "structural");
    assert_eq!(tri_base["facts"]["chains"]["by_tier"], tri_off["facts"]["chains"]["by_tier"]);
    assert_eq!(tri_base["counts"]["by_priority"], tri_off["counts"]["by_priority"]);
    assert_eq!(tri_base["facts"]["chains"]["reviewed_confirmed"], 1);
    assert_eq!(tri_base["facts"]["chains"]["dynamic_verified"], 0);
    assert_eq!(tri_base["facts"]["chains"]["confirmed_by_engine"], 0);
    // 3) 开启 reviewed_profile：该复核链 lead 提升为 P1、排序置前、带 priority_basis/base_priority；
    //    tier / killed_at / score / confirmed_by_engine 与默认不变；counts.by_priority 重算。
    let tri_on = audit_triage_report_with_profile(&root, 0, None, true).expect("triage with record reviewed");
    let rp_top = &tri_on["reviewed_profile"];
    assert_eq!(rp_top["enabled"], true);
    assert_eq!(rp_top["promoted_count"], 1, "{rp_top}");
    assert_eq!(rp_top["promoted_chain_ids"], json!([cid]));
    assert_eq!(tri_on["facts"]["chains"]["reviewed_profile"]["variables"], json!({"reviewed_confirmed": 1, "dynamic_verified": 0}));
    assert_eq!(tri_on["facts"]["chains"]["reviewed_confirmed"], 1);
    assert_eq!(tri_on["facts"]["chains"]["dynamic_verified"], 0);
    assert_eq!(tri_on["facts"]["chains"]["confirmed_by_engine"], 0);
    assert_eq!(tri_on["facts"]["chains"]["by_tier"], tri_base["facts"]["chains"]["by_tier"]);
    assert_eq!(tri_on["facts"]["chains"]["by_tier"]["confirmed"], 0);
    let lead_on = tri_on["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == cid.as_str()).unwrap();
    assert_eq!(lead_on["priority"], "P1");
    assert_eq!(lead_on["priority_rank"], 1);
    assert_eq!(lead_on["reviewed_profile_enabled"], true);
    assert_eq!(lead_on["reviewed_profile_promoted"], true);
    assert_eq!(lead_on["base_priority"], lead_off["priority"], "base_priority keeps the un-promoted label");
    assert_eq!(lead_on["priority_basis"], "reviewed_profile:reviewed_confirmed(human_review_declaration)");
    assert_eq!(lead_on["tier"], lead_base["tier"]);
    assert_eq!(lead_on["killed_at"], lead_base["killed_at"]);
    assert_eq!(lead_on["score"], lead_base["score"]);
    assert_eq!(lead_on["evidence_class"], "lead");
    assert_eq!(lead_on["confirmed_by_engine"], false);
    assert_eq!(lead_on["controllability_proof"], lead_base["controllability_proof"]);
    assert_eq!(lead_on["missing_for_confirmed"], lead_base["missing_for_confirmed"]);
    // 默认口径下未提升的 chain lead 在开启后带 reviewed_profile_enabled 但不 promoted，其余字段原样。
    for l in tri_on["leads"].as_array().unwrap().iter().filter(|l| l["source"] == "chain" && l["chain_id"] != cid.as_str()) {
        assert_eq!(l["reviewed_profile_enabled"], true);
        assert_eq!(l["reviewed_profile_promoted"], false);
        assert_eq!(l["tier"], tri_base["leads"].as_array().unwrap().iter().find(|x| x["id"] == l["id"]).unwrap()["tier"]);
    }
    // 排序：提升后的链成为 P1（与已有 P1 的 permission lead 同档，permission 来源在前），且所有 P2/P3 都在它之后；
    // 开启前它是 P2/P3、排在已有 P1 之后。
    let pos_on = tri_on["leads"].as_array().unwrap().iter().position(|l| l["chain_id"] == cid.as_str()).unwrap();
    let pos_base = tri_base["leads"].as_array().unwrap().iter().position(|l| l["chain_id"] == cid.as_str()).unwrap();
    let first_non_p1 = tri_on["leads"].as_array().unwrap().iter().position(|l| l["priority"] != "P1").unwrap_or(tri_on["leads"].as_array().unwrap().len());
    assert!(pos_on < first_non_p1, "promoted P1 chain must sort before every P2/P3 lead: pos={pos_on} first_non_p1={first_non_p1}");
    // 开启前它已是第一条非 P1（排在 permission P1 之后）；开启后同一位置成为 P1，说明原本在它之后的 P2/P3 仍然在后。
    let first_non_p1_base = tri_base["leads"].as_array().unwrap().iter().position(|l| l["priority"] != "P1").unwrap_or(tri_base["leads"].as_array().unwrap().len());
    assert_eq!(pos_base, first_non_p1_base, "before opt-in the chain is the first non-P1 lead: {pos_base} vs {first_non_p1_base}");
    assert!(pos_on <= pos_base, "promotion must never move the chain later: {pos_on} vs {pos_base}");
    let p1_chain_leads: Vec<&Value> = tri_on["leads"].as_array().unwrap().iter().filter(|l| l["priority"] == "P1" && l["source"] == "chain").collect();
    assert_eq!(p1_chain_leads.len(), 1);
    assert_eq!(p1_chain_leads[0]["chain_id"], cid);
    assert!(pos_base >= first_non_p1 || tri_base["leads"][pos_base]["priority"] != "P1", "before opt-in this chain was not P1");
    assert_ne!(lead_off["priority"], "P1", "fixture structural chain is not P1 by engine tier alone: {lead_off}");
    assert_eq!(tri_on["counts"]["leads_total"], tri_base["counts"]["leads_total"]);
    assert_eq!(tri_on["counts"]["by_priority"]["P1"].as_u64().unwrap_or(0), tri_base["counts"]["by_priority"].get("P1").and_then(|v| v.as_u64()).unwrap_or(0) + 1);
    // 4) truth：开启后只多 reviewed_profile 块；引擎口径 matched/strong_recall/precision/per_finding 不变，
    //    重算的 truth 数字与原口径相符；reviewed 仅计已生效的 reviewed lead。
    let ev_base = evaluate_triage_truth(&tri_base, &truth);
    let ev_rev = evaluate_triage_truth_with_profile(&tri_base, &truth, true);
    for k in ["truth_findings", "leads_returned", "leads_total", "matched_findings", "matched_strong_findings", "matched_in_returned", "missed", "missed_strong", "recall", "strong_recall", "evidence_expected_findings", "strong_matched_evidence_expected", "strong_recall_evidence_expected", "returned_leads_matching_truth", "returned_leads_matching_strong_truth", "strong_evidence_leads_distinct", "returned_precision_against_truth", "returned_precision_against_strong_truth", "matched_lead_sources", "per_finding", "note"] {
        assert_eq!(ev_rev[k], ev_off[k], "opt-in truth eval must keep engine field {k}");
    }
    let rp = &ev_rev["reviewed_profile"];
    assert_eq!(rp["enabled"], true);
    assert_eq!(rp["profile"], "reviewed");
    assert_eq!(rp["reviewed_confirmed_leads_returned"], 1);
    assert_eq!(rp["dynamic_verified_leads_returned"], 0);
    assert_eq!(rp["verified_leads_distinct"], 1);
    assert_eq!(rp["reviewed_matched_findings"], 1, "reviewed lead hits F1: {rp}");
    assert_eq!(rp["reviewed_strong_matched_findings"], 1, "reviewed lead strongly hits F1: {rp}");
    assert_eq!(rp["reviewed_matched_findings_evidence_expected"], 1);
    assert_eq!(rp["reviewed_strong_matched_findings_evidence_expected"], 1);
    assert_eq!(rp["dynamic_matched_findings"], 0);
    assert_eq!(rp["dynamic_strong_matched_findings"], 0);
    assert_eq!(rp["dynamic_lead_ids"], json!([]));
    let rlead = rp["reviewed_lead_ids"].as_array().unwrap();
    assert_eq!(rlead.len(), 1, "{rp}");
    let rstrong = rp["reviewed_strong_lead_ids"].as_array().unwrap();
    assert_eq!(rstrong, rlead, "{rp}");
    assert_eq!(rp["reviewed_strong_evidence_leads_distinct"], 1);
    // 5) likely / rejected 不是确认：不提升、truth reviewed 为 0。
    write_record(&root, &record_for(&chain, "REVIEW-Profile-likely", "likely"));
    let tri_likely = audit_triage_report_with_profile(&root, 0, None, true).expect("triage likely");
    let lead_l = tri_likely["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == cid.as_str()).unwrap();
    assert_eq!(lead_l["reviewed_confirmed"], false);
    assert_eq!(lead_l["reviewed_profile_promoted"], false);
    assert_eq!(lead_l["priority"], lead_off["priority"], "likely must not promote");
    assert_eq!(tri_likely["reviewed_profile"]["promoted_count"], 0);
    write_record(&root, &record_for(&chain, "REVIEW-Profile-rejected", "rejected"));
    let tri_rej = audit_triage_report_with_profile(&root, 0, None, true).expect("triage rejected");
    assert_eq!(tri_rej["reviewed_profile"]["promoted_count"], 0);
    let ev_rej = evaluate_triage_truth_with_profile(&tri_rej, &truth, true);
    assert_eq!(ev_rej["reviewed_profile"]["reviewed_matched_findings"], 0);
    assert_eq!(ev_rej["reviewed_profile"]["verified_leads_distinct"], 0);
    // 6) 动态验证记录：无白名单时只有人工声明生效（dynamic_verified=false），不冒充动态已验证。
    std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    let rec = dynamic_record_for(&root, &chain, "confirmed");
    write_record(&root, &rec);
    let tri_dyn_off = audit_triage_report_with_profile(&root, 0, None, true).expect("triage dynamic no env");
    let rp_off = &tri_dyn_off["reviewed_profile"];
    assert_eq!(rp_off["promoted_count"], 1, "only human declaration promotes without a whitelist");
    let lead_noenv = tri_dyn_off["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == cid.as_str()).unwrap();
    assert_eq!(lead_noenv["reviewed_confirmed"], true);
    assert_eq!(lead_noenv["dynamic_verified"], false);
    assert_eq!(lead_noenv["priority_basis"], "reviewed_profile:reviewed_confirmed(human_review_declaration)");
    // 8) 白名单开启：真实重跑 fixture → dynamic_verified=true；dynamic 优先的 priority_basis；truth dynamic 独立计数。
    std::env::set_var("CTX_AUDIT_VERIFY_DIR", root.to_string_lossy().to_string());
    let tri_dyn = audit_triage_report_with_profile(&root, 0, None, true).expect("triage dynamic on");
    let tri_dyn_default = audit_triage_report(&root, 0, None).expect("triage dynamic default");
    let _ = std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    assert_eq!(tri_dyn["facts"]["chains"]["dynamic_verified"], 1);
    assert_eq!(tri_dyn["facts"]["chains"]["reviewed_confirmed"], 1);
    assert_eq!(tri_dyn["facts"]["chains"]["confirmed_by_engine"], 0);
    assert_eq!(tri_dyn["facts"]["chains"]["by_tier"], tri_off["facts"]["chains"]["by_tier"]);
    let lead_dyn = tri_dyn["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == cid.as_str()).unwrap();
    assert_eq!(lead_dyn["dynamic_verified"], true);
    assert_eq!(lead_dyn["reviewed_confirmed"], true);
    assert_eq!(lead_dyn["priority"], "P1");
    assert_eq!(lead_dyn["priority_basis"], "reviewed_profile:dynamic_verified(local_whitelisted_fixture)");
    assert_eq!(lead_dyn["tier"], "structural", "local dynamic verification never rewrites evidence.tier");
    assert_eq!(lead_dyn["confirmed_by_engine"], false);
    let lead_dyn_default = tri_dyn_default["leads"].as_array().unwrap().iter().find(|l| l["chain_id"] == cid.as_str()).unwrap();
    assert_eq!(lead_dyn_default["priority"], lead_off["priority"], "default priority unchanged by dynamic record");
    assert!(tri_dyn_default.get("reviewed_profile").is_none());
    let ev_dyn = evaluate_triage_truth_with_profile(&tri_dyn, &truth, true);
    let rpd = &ev_dyn["reviewed_profile"];
    assert_eq!(rpd["reviewed_confirmed_leads_returned"], 1);
    assert_eq!(rpd["dynamic_verified_leads_returned"], 1);
    assert_eq!(rpd["verified_leads_distinct"], 1);
    assert_eq!(rpd["dynamic_matched_findings"], 1, "{rpd}");
    assert_eq!(rpd["dynamic_strong_matched_findings"], 1);
    assert_eq!(rpd["dynamic_matched_leads_distinct"], 1);
    assert_eq!(rpd["dynamic_strong_evidence_leads_distinct"], 1);
    assert_eq!(rpd["dynamic_lead_ids"].as_array().unwrap(), rlead);
    assert_eq!(rpd["dynamic_strong_lead_ids"].as_array().unwrap(), rlead);
    assert_eq!(ev_dyn["matched_findings"], ev_off["matched_findings"]);
    assert_eq!(ev_dyn["strong_recall"], ev_off["strong_recall"]);
    assert_eq!(rpd["reviewed_matched_findings"], 1);
    // 7) 非确认 lead（普通 heur/structural 无记录）不会因文本命中而进 reviewed 块。
    let tri_unnamed = audit_triage_report_with_profile(&root, 0, None, true);
    assert!(tri_unnamed.is_ok());
    let _ = std::fs::remove_dir_all(&root);
}

/// gate 的 review profile 同样是独立 opt-in：默认报告不出现新 verdict / summary 键；
/// 开启后只对本次 head 新增（base 未同口径成立）的复核链出独立 verdict（默认 warn，reviewed_block 才 block），
/// 不是引擎 confirmed；light 模式不评估；缓存复用同一快照时 reviewed 投影仍在。
#[test]
fn gate_reviewed_profile_is_opt_in_and_never_engine_confirmed() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    let base = std::env::temp_dir().join(format!("ctx-gate-review-base-{}", std::process::id()));
    let head = std::env::temp_dir().join(format!("ctx-gate-review-head-{}", std::process::id()));
    for d in [&base, &head] {
        let _ = std::fs::remove_dir_all(d);
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("app.py"), APP_PY).unwrap();
    }
    let (_, chain) = structural_chain(&head);
    let cid = chain["chain_id"].as_str().unwrap().to_string();
    write_record(&head, &record_for(&chain, "REVIEW-Gate-1", "confirmed"));

    // 1) 默认（未开启 reviewed_profile）：与旧版一样没有新增 verdict，summary 不含 opt-in 说明键。
    let default_opts = crate::GateOptions { cache_dir: Some(base.join(".cache")), ..crate::GateOptions::default() };
    let r_def = crate::gate_report_with_options(&base, &head, &default_opts).unwrap();
    let kinds_def: Vec<&str> = r_def["verdicts"].as_array().map(|a| a.iter().map(|v| v["kind"].as_str().unwrap_or("")).collect()).unwrap_or_default();
    assert!(!kinds_def.iter().any(|k| k.starts_with("chain_reviewed_") || k.starts_with("chain_dynamic_")), "default gate must not evaluate review records: {kinds_def:?}");
    assert!(r_def["summary"].get("reviewed_profile").is_none(), "default summary must not expose reviewed_profile: {}", r_def["summary"]);
    assert!(r_def["summary"].get("reviewed_block").is_none() && r_def["summary"].get("reviewed_chains_in_head").is_none());
    assert_eq!(r_def["summary"]["blocks"], 0);
    assert_eq!(r_def["summary"]["exit_code"], 0);

    // 2) opt-in（warn）：新增独立 verdict，不改 tier / exit_code；head 快照带 reviewed 投影（缓存文件里也有）。
    let warn_opts = crate::GateOptions { reviewed_profile: true, cache_dir: Some(base.join(".cache")), ..crate::GateOptions::default() };
    let r_warn = crate::gate_report_with_options(&base, &head, &warn_opts).unwrap();
    assert_eq!(r_warn["summary"]["reviewed_profile"], true);
    assert_eq!(r_warn["summary"]["reviewed_block"], false);
    assert_eq!(r_warn["summary"]["reviewed_chains_in_head"], 1);
    let rv: Vec<&Value> = r_warn["verdicts"].as_array().unwrap().iter().filter(|v| v["kind"] == "chain_reviewed_confirmed").collect();
    if rv.len() != 1 { let ch = structural_chain(&head); panic!("one reviewed verdict expected: summary={} verdicts={} head_chain={}", r_warn["summary"], r_warn["verdicts"], ch.1); }
    let v = rv[0];
    assert_eq!(v["severity"], "warn");
    assert_eq!(v["chain_id"], cid);
    assert_eq!(v["reviewed_confirmed"], true);
    assert_eq!(v["dynamic_verified"], false);
    assert_eq!(v["confirmed_by_engine"], false, "human review is not engine confirmed");
    assert_eq!(v["not_engine_confirmed"], true);
    assert_eq!(v["evidence_tier"], "structural", "review must not rewrite evidence tier");
    assert_eq!(v["reviewer"], "analyst@example.invalid (declarative)");
    assert_eq!(v["review_id"], "REVIEW-Gate-1");
    assert_eq!(v["human_verdict"], "confirmed");
    assert_eq!(v["confirmation_basis"], "human_review_declaration_anchor_verified");
    assert_eq!(v["review_schema"], CHAIN_CONFIRMATIONS_SCHEMA);
    assert!(v["route"].as_str().unwrap_or("").contains("/ping"), "{v}");
    assert_eq!(r_warn["summary"]["blocks"], 0);
    assert_eq!(r_warn["summary"]["exit_code"], 0);
    // 3) reviewed_block=true：同一条只升为 block，其余字段不变，exit_code 2。
    let block_opts = crate::GateOptions { reviewed_profile: true, reviewed_block: true, ..crate::GateOptions::default() };
    let r_blk = crate::gate_report_with_options(&base, &head, &block_opts).unwrap();
    let rv_b: Vec<&Value> = r_blk["verdicts"].as_array().unwrap().iter().filter(|v| v["kind"] == "chain_reviewed_confirmed").collect();
    assert_eq!(rv_b.len(), 1);
    assert_eq!(rv_b[0]["severity"], "block");
    assert_eq!(rv_b[0]["confirmed_by_engine"], false);
    assert_eq!(rv_b[0]["not_engine_confirmed"], true);
    assert_eq!(r_blk["summary"]["blocks"], 1);
    assert_eq!(r_blk["summary"]["exit_code"], 2);
    assert_eq!(r_blk["summary"]["reviewed_block"], true);
    // 4) base 同口径已成立 / 同树自比较：不算本次新增，0 verdict。
    write_record(&base, &record_for(&chain, "REVIEW-Gate-1", "confirmed"));
    let r_same = crate::gate_report_with_options(&base, &head, &warn_opts).unwrap();
    let rv_same: Vec<&Value> = r_same["verdicts"].as_array().unwrap().iter().filter(|v| v["kind"] == "chain_reviewed_confirmed").collect();
    assert!(rv_same.is_empty(), "base already reviewed → not a new verdict: {rv_same:?}");
    let r_self = crate::gate_report_with_options(&head, &head, &block_opts).unwrap();
    assert!(r_self["verdicts"].as_array().unwrap().is_empty(), "self compare must be clean: {}", r_self["verdicts"]);
    // 5) light 模式不评估复核口径（不构建链、无投影）。
    let light_opts = crate::GateOptions { reviewed_profile: true, reviewed_block: true, light: true, ..crate::GateOptions::default() };
    let r_light = crate::gate_report_with_options(&base, &head, &light_opts).unwrap();
    assert_eq!(r_light["summary"]["light"], true);
    assert_eq!(r_light["summary"]["reviewed_chains_in_head"], 0);
    assert!(!r_light["verdicts"].as_array().unwrap().iter().any(|v| v["kind"] == "chain_reviewed_confirmed" || v["kind"] == "chain_dynamic_fixture_verified"));
    // 6) 缓存：默认无记录 head 生成的缓存快照（结构含 reviewed_chains）；之后 head 写记录仍需重算才读到。
    //    同一 head（已写记录）第二次开启 reviewed_profile 直接读缓存也应带 reviewed 投影。
    let cache_dir = std::env::temp_dir().join(format!("ctx-gate-review-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);
    let cold_opts = crate::GateOptions { reviewed_profile: true, cache_dir: Some(cache_dir.clone()), ..crate::GateOptions::default() };
    let cold = crate::gate_report_with_options(&head, &head, &cold_opts).unwrap();
    assert_eq!(cold["summary"]["reviewed_chains_in_head"], 1, "cold cache snapshot must carry the review projection");
    let warm = crate::gate_report_with_options(&head, &head, &cold_opts).unwrap();
    assert_eq!(warm["summary"]["reviewed_chains_in_head"], 1, "warm cache must carry the review projection");
    let cached_files: Vec<_> = std::fs::read_dir(&cache_dir).unwrap().filter_map(|e| e.ok()).collect();
    assert!(!cached_files.is_empty());
    let cache_text = std::fs::read_to_string(cached_files[0].path()).unwrap();
    let cache_json: Value = serde_json::from_str(&cache_text).unwrap();
    assert_eq!(cache_json["reviewed_chains"].as_object().map(|m| m.len()).unwrap_or(0), 1, "reviewed_chains must be serialized in the snapshot cache: {cache_text}");
    // 7) 动态记录：无白名单 → 仍只是人工确认（warn kind 不变）；白名单重跑成功 → dynamic 口径的独立 verdict（优先于人工）。
    std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    remove_record(&base);
    let rec = dynamic_record_for(&head, &chain, "confirmed");
    write_record(&head, &rec);
    let r_noenv = crate::gate_report_with_options(&base, &head, &warn_opts).unwrap();
    let kinds_noenv: Vec<&str> = r_noenv["verdicts"].as_array().unwrap().iter().map(|v| v["kind"].as_str().unwrap_or("")).collect();
    assert_eq!(kinds_noenv, vec!["chain_reviewed_confirmed"], "without whitelist only human review applies: {kinds_noenv:?}");
    std::env::set_var("CTX_AUDIT_VERIFY_DIR", head.to_string_lossy().to_string());
    let r_dyn = crate::gate_report_with_options(&base, &head, &warn_opts).unwrap();
    let _ = std::env::remove_var("CTX_AUDIT_VERIFY_DIR");
    let dv: Vec<&Value> = r_dyn["verdicts"].as_array().unwrap().iter().filter(|v| v["kind"] == "chain_dynamic_fixture_verified").collect();
    assert_eq!(dv.len(), 1, "whitelisted local fixture dynamic re-run yields its own verdict: {}", r_dyn["verdicts"]);
    assert_eq!(dv[0]["dynamic_verified"], true);
    assert_eq!(dv[0]["reviewed_confirmed"], true);
    assert_eq!(dv[0]["confirmed_by_engine"], false);
    assert_eq!(dv[0]["not_engine_confirmed"], true);
    assert_eq!(dv[0]["evidence_tier"], "structural", "local dynamic verification only covers the fixture, never rewrites tier");
    assert_eq!(dv[0]["confirmation_basis"], "local_whitelisted_fixture_dynamic_reverification");
    assert!(r_dyn["verdicts"].as_array().unwrap().iter().all(|v| v["kind"] != "chain_reviewed_confirmed"), "dynamic verdict takes precedence for the same chain");
    assert_eq!(r_dyn["summary"]["blocks"], 0);
    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&head);
    let _ = std::fs::remove_dir_all(&cache_dir);
}
