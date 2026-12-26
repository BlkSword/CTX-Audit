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
use crate::code_intel_tools::triage::{audit_triage_report, evaluate_triage_truth, triage_markdown};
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
