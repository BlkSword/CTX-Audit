// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 模板 XSS 候选链：把 ui 证据面的结构性模板 XSS 候选，经控制器视图渲染的
//! **启发式**链接接到链层入口。
//!
//! 边界（必须如实呈现）：
//! - 只接 `ui_sinks` 已判为 structural 且 `guard.present=false` 的 XSS 模板候选；
//!   heuristic/命中守卫的不升级；沿用 ui 侧的表达式判定，不在桥接层另做字面量/数据流校正；
//! - 入口是控制器 handler，视图渲染关系来自目录/视图名字面量窗口（render_link），
//!   不是调用图证明，更不是参数级数据流；
//! - 因此 evidence.tier 固定为 heuristic，killed_at=reach，controllability=unknown，
//!   永不产出 confirmed / shown；不修改既有 native 链的判据。
//! - `.ftl`/`.jsp` 与 `.html` 同门（只用于模板 XSS 候选入口，不喂给 native 汇扫描）。

use super::chain::{fnv_chain_id, is_test_or_example_path, DOSSIER_SCHEMA};
use super::triage::template_render_links;
use super::template_dataflow::TemplateDataflowModel;
use super::ui_sinks::ui_candidates_report;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

const TEMPLATE_EXTS: [&str; 3] = ["html", "ftl", "jsp"];

fn template_ext(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    TEMPLATE_EXTS.contains(&ext.as_str())
}

/// 模板位于控制器视图目录下才有 render_link 可用；静态目录的 .html 不算视图模板。
fn is_view_template(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    norm.contains("/templates/") && template_ext(&norm)
}

/// 控制器返回行里的视图字面量（如 `return prefix + "/view"` → `view`）。
/// 渲染链接命中时就要求该行含带闭合引号的视图名字面量，所以它一定能在源码该行找到。
fn view_literal_symbol(raw: &str, fallback: &str) -> String {
    let mut chars = raw.char_indices();
    while let Some((i, c)) = chars.next() {
        if c != '\'' && c != '"' { continue; }
        let rest = &raw[i + 1..];
        let end = rest.find(c).unwrap_or(rest.len());
        let lit = rest[..end].trim().trim_start_matches('/').trim_end_matches('/');
        if !lit.is_empty() { return lit.to_string(); }
    }
    raw.split_whitespace().next().unwrap_or(fallback).to_string()
}

/// 模板汇所在行的可证伪符号：优先用实际命中的指令/调用 token；
/// 赋值型 JS 拼接（attr_concat）没有字面 token，退回到该行赋值的变量名。
fn template_sink_symbol(raw: &str, expr: &str, detector: &str) -> String {
    if !detector.is_empty() && raw.contains(detector) {
        return detector.to_string();
    }
    let mut t = expr.trim_start();
    for prefix in ["var ", "let ", "const ", "window.", "document.", "return "] {
        if let Some(rest) = t.strip_prefix(prefix) { t = rest; break; }
    }
    let first: String = t.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$' || *c == '.').collect();
    let last = first.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    if !last.is_empty() && raw.contains(last) { return last.to_string(); }
    let mut rt = raw.trim_start();
    for prefix in ["var ", "let ", "const "] {
        if let Some(rest) = rt.strip_prefix(prefix) { rt = rest; break; }
    }
    let ident: String = rt.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$').collect();
    if !ident.is_empty() && raw.contains(&ident) { return ident; }
    detector.to_string()
}

/// 生成模板 XSS 候选链。每次只读 project 的文件；输出顺序确定（模板路径/行 → 入口映射行/路由）。
/// stats 与 candidates 的合并统计同名（`template_xss_*` / `template_files_in_gate`）。
pub(crate) fn template_xss_chains(
    project: &Path,
    files: &[(String, String)],
) -> (Vec<Value>, BTreeMap<String, usize>) {
    let mut stats: BTreeMap<String, usize> = BTreeMap::new();
    for k in [
        "template_files_in_gate",
        "template_xss_structural",
        "template_xss_render_links",
        "template_xss_linked_candidates",
        "template_xss_unlinked_candidates",
        "template_xss_unresolved_candidates",
        "template_xss_filtered_test_paths",
        "template_xss_links_skipped",
        "template_xss_chains",
        "template_xss_scan_failed",
    ] {
        stats.insert(k.to_string(), 0);
    }
    stats.insert(
        "template_files_in_gate".to_string(),
        files.iter().filter(|(p, _)| template_ext(&p.replace('\\', "/"))).count(),
    );
    let report = match ui_candidates_report(project, 0) {
        Ok(v) => v,
        Err(_) => {
            stats.insert("template_xss_scan_failed".to_string(), 1);
            return (Vec::new(), stats);
        }
    };
    let links_map = template_render_links(project);
    // 模板侧数据流/写侧来源模型（阶段 C 大事一）：一次性构建，逐链产出启发式静态证据；
    // 不参与 tier/killed_at/controllability 判定。
    let dataflow_model = TemplateDataflowModel::build(project, files);
    let items = report["items"].as_array().cloned().unwrap_or_default();
    let mut out: Vec<Value> = Vec::new();
    for it in items.iter() {
        if it["kind"].as_str() != Some("xss") { continue; }
        if it["evidence"]["tier"].as_str() != Some("structural") { continue; }
        if it["guard"]["present"].as_bool() == Some(true) { continue; }
        let file_raw = it["file"].as_str().unwrap_or("");
        let file = file_raw.replace('\\', "/");
        if !template_ext(&file) { continue; }
        *stats.entry("template_xss_structural".to_string()).or_default() += 1;
        if is_test_or_example_path(&file) {
            *stats.entry("template_xss_filtered_test_paths".to_string()).or_default() += 1;
            continue;
        }
        if !is_view_template(&file) {
            *stats.entry("template_xss_unlinked_candidates".to_string()).or_default() += 1;
            continue;
        }
        let links: Vec<Value> = links_map
            .get(file_raw)
            .or_else(|| links_map.get(&file))
            .cloned()
            .unwrap_or_default();
        if links.is_empty() {
            *stats.entry("template_xss_unlinked_candidates".to_string()).or_default() += 1;
            continue;
        }
        let line = it["line"].as_u64().unwrap_or(0);
        if line == 0 {
            *stats.entry("template_xss_links_skipped".to_string()).or_default() += links.len();
            *stats.entry("template_xss_unresolved_candidates".to_string()).or_default() += 1;
            continue;
        }
        let raw_tpl = files
            .iter()
            .find(|(p, _)| p.replace('\\', "/") == file)
            .map(|(_, c)| c.as_str())
            .unwrap_or("");
        let raw_sink_line = raw_tpl
            .lines()
            .nth((line - 1) as usize)
            .unwrap_or("")
            .trim()
            .to_string();
        let expr = it["expr"].as_str().unwrap_or("").to_string();
        let detector = it["sink"].as_str().unwrap_or("");
        let sink_symbol = template_sink_symbol(&raw_sink_line, &expr, detector);
        let mut emitted_for_candidate = 0usize;
        for link in links.iter() {
            let controller = link["file"].as_str().unwrap_or("").replace('\\', "/");
            let route = link["route"].as_str().unwrap_or("");
            let method = link["method"].as_str().unwrap_or("ANY");
            let mapping = link["line"].as_u64().unwrap_or(0);
            let handler = link["handler"].as_str().unwrap_or("");
            let handler_line = link["handler_line"].as_u64().unwrap_or(0);
            let view_return_line = link["view_return_line"].as_u64().unwrap_or(0);
            if controller.is_empty()
                || route.is_empty()
                || mapping == 0
                || handler.is_empty()
                || handler_line == 0
                || view_return_line == 0
                || is_test_or_example_path(&controller)
            {
                *stats.entry("template_xss_links_skipped".to_string()).or_default() += 1;
                continue;
            }
            *stats.entry("template_xss_render_links".to_string()).or_default() += 1;
            let raw_ctrl = files
                .iter()
                .find(|(p, _)| p.replace('\\', "/") == controller)
                .map(|(_, c)| c.as_str())
                .unwrap_or("");
            let raw_return_line = raw_ctrl
                .lines()
                .nth((view_return_line - 1) as usize)
                .unwrap_or("")
                .trim()
                .to_string();
            let view_symbol = view_literal_symbol(&raw_return_line, handler);
            let steps = vec![
                json!({
                    "file": controller, "line": handler_line, "symbol": handler,
                    "role": "source", "certainty": "certain", "edge": "entry"
                }),
                json!({
                    "file": controller, "line": view_return_line, "symbol": view_symbol,
                    "role": "propagation", "certainty": "inferred", "edge": "template_render",
                    "expr": raw_return_line.chars().take(160).collect::<String>()
                }),
                json!({
                    "file": file, "line": line, "symbol": sink_symbol,
                    "role": "sink", "certainty": "inferred", "edge": "template_render",
                    "expr": expr
                }),
            ];
            let cid = fnv_chain_id(&file, line as u32, &steps);
            let ann_state = link["annotation_state"].as_str().unwrap_or("unknown");
            let ann_name = link["annotation_effective_by"]
                .as_str()
                .or_else(|| link["annotation_aspect_by"].as_str())
                .or_else(|| {
                    link["annotations_present"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("");
            let entry_ann = if !ann_name.is_empty() && matches!(ann_state, "covered" | "aspect") {
                json!({"annotation": ann_name, "state": ann_state})
            } else {
                Value::Null
            };
            let auth = link["global_coverage"].as_str().unwrap_or("unknown");
            let entry_info = json!({
                "kind": "http",
                "method": method,
                "route": route,
                "file": controller,
                "mapping_line": mapping,
                "handler_line": handler_line,
                "handler": handler,
                "entry_kind": "http",
                "annotation_kind": Value::Null,
                "annotation_priority": Value::Null,
                "auth": auth,
                "entry_auth_annotation": entry_ann.clone(),
            });
            let inferred_edges = steps.iter().filter(|s| s["certainty"] == "inferred").count();
            out.push(json!({
                "schema": DOSSIER_SCHEMA,
                "chain_id": cid,
                "entry": entry_info,
                "sink": {"kind": "xss", "file": file, "line": line, "expr": expr},
                "steps": steps,
                "guards": [],
                "breakpoints": [{
                    "kind": "template_render_link",
                    "at": format!("{}:{}", controller, view_return_line),
                    "candidates": [route],
                    "confidence": "low",
                    "basis": link["basis"].clone(),
                    "note": "目录/视图名字面量窗口的启发式链接，不是已验证的唯一渲染关系"
                }],
                "controllability": "unknown",
                "controllability_basis": "none",
                "uncertainty": {
                    "level": "high",
                    "reasons": [
                        "template_render_link_heuristic",
                        "template_dataflow_is_heuristic_static_evidence",
                        "template_sink_not_a_call_target"
                    ]
                },
                "verdict_candidates": ["reachable_unauthenticated", "reachable_authenticated", "unreachable"],
                "falsify": [
                    format!("ctx-audit chain <ROOT> --id {cid}"),
                    "ctx-audit ui <ROOT> --limit 0".to_string()
                ],
                "steps_total": 3,
                "evidence": {
                    "passed": ["locus", "symbol"],
                    "killed_at": "reach",
                    "tier": "heuristic",
                    "tier_basis": "template_render_link_unverified",
                    "inferred_edges": inferred_edges,
                    "blocking_guards": 0,
                    "direct_guards": 0,
                    "symbol_resolution": "template_directive",
                    "argument_constant": false,
                    "sink_grammar": "n/a",
                    "grammar_safe": false,
                    "receiver_type": "",
                    "receiver_type_source": "none",
                    "entry_auth": auth,
                    "entry_auth_annotation": entry_ann,
                    "template_chain": true,
                    "template_model": "ui structural XSS + handler_window_view_literal render link + heuristic template/write-side dataflow (template_dataflow; not a control-flow or confirmed proof)",
                    "meaning": "locus=能定位入口/汇行；symbol=模板指令或拼接形态可定位；reach=入口→模板实际渲染的边未证明（inferred 边过半）；control=外部可控性未建模；tier=heuristic 候选，不是 confirmed；entry_auth=全局覆盖判定，entry_auth_annotation=方法级鉴权注解证据"
                },
                "template_render": {
                    "basis": link["basis"].clone(),
                    "confidence": "heuristic",
                    "note": "渲染归属仍是启发式；模板侧数据流/写侧来源见 template_dataflow（启发式静态证据，不是 confirmed 证明）",
                    "render_link": link,
                    "ui_candidate": it
                },
                "template_dataflow": dataflow_model.chain_view(files, it, link)
            }));
            emitted_for_candidate += 1;
        }
        if emitted_for_candidate > 0 {
            *stats.entry("template_xss_linked_candidates".to_string()).or_default() += 1;
        } else {
            *stats.entry("template_xss_unresolved_candidates".to_string()).or_default() += 1;
        }
    }
    out.sort_by(|a, b| {
        (
            a["sink"]["file"].as_str().unwrap_or(""),
            a["sink"]["line"].as_u64().unwrap_or(0),
            a["entry"]["file"].as_str().unwrap_or(""),
            a["entry"]["handler_line"].as_u64().unwrap_or(0),
            a["entry"]["route"].as_str().unwrap_or(""),
            a["chain_id"].as_str().unwrap_or(""),
        )
            .cmp(&(
                b["sink"]["file"].as_str().unwrap_or(""),
                b["sink"]["line"].as_u64().unwrap_or(0),
                b["entry"]["file"].as_str().unwrap_or(""),
                b["entry"]["handler_line"].as_u64().unwrap_or(0),
                b["entry"]["route"].as_str().unwrap_or(""),
                b["chain_id"].as_str().unwrap_or(""),
            ))
    });
    stats.insert("template_xss_chains".to_string(), out.len());
    (out, stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_intel_tools::chain_assert_step_report;
    use crate::code_intel_tools::chain_candidates_report;
    use crate::code_intel_tools::chain_dossier_report;
    use crate::code_intel_tools::triage::audit_triage_report;

    fn write_tree(root: &Path, files: &[(&str, &str)]) {
        let _ = std::fs::remove_dir_all(root);
        for (rel, body) in files {
            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, body.replace("\n", "\r\n")).unwrap();
        }
    }

    // 两个控制器；ShowController 的 handler 窗口含 /notice/view 返回字面量，
    // OtherController 的 handler 不返回该视图（无链接）。装饰控制器用 \" / x \" 避开窗口文本匹配。
    const SHOW_CONTROLLER: &str = r#"package app;
@Controller
@RequestMapping("/system/notice")
public class ShowController {
    private String prefix = "system/notice";
    @RequiresPermissions("notice:view")
    @GetMapping("/view")
    public String view(ModelMap mmap) {
        mmap.put("noticeContent", service.load());
        return prefix + "/view";
    }
}
"#;
    const OTHER_CONTROLLER: &str = r#"package app;
@Controller
@RequestMapping("/other")
public class OtherController {
    @GetMapping("/index")
    public String index() {
        return prefix + "/index";
    }
}
"#;

    fn project(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("ctx-audit-template-chain-{tag}-{}", std::process::id()));
        write_tree(&root, &[
            ("src/main/java/app/ShowController.java", SHOW_CONTROLLER),
            ("src/main/java/app/OtherController.java", OTHER_CONTROLLER),
            (
                "src/main/java/app/ShiroConfig.java",
                "package app;\n@Configuration\npublic class ShiroConfig {\n    public void init() { new AuthorizationAttributeSourceAdvisor(); }\n}\n",
            ),
            ("src/main/resources/templates/system/notice/view.html", concat!(
                "<div th:utext=\"${notice.noticeContent}\">x</div>\n",
                "<script>var ok = 1;</script>\n"
            )),
            ("src/main/resources/templates/system/notice/view.ftl", "<button onclick=\"go('${user.name}')\">go</button>\n"),
            ("src/main/resources/templates/system/notice/view.jsp", "<div th:utext=\"${notice.detail}\">x</div>\n"),
            ("src/main/resources/templates/system/notice/literal.html", "<div th:utext=\"static only\"></div>\n"),
            ("src/main/resources/templates/system/notice/guarded.html", "<div th:utext=\"${encodeForHTML(notice.body)}\"></div>\n"),
            ("src/main/resources/templates/system/notice/unlinked.html", "<div th:utext=\"${notice.unlinked}\"></div>\n"),
            ("src/main/resources/static/page.html", "<div th:utext=\"${static.value}\"></div>\n"),
            ("src/main/resources/templates/vendor/view.html", "<div th:utext=\"${vendor.value}\"></div>\n"),
        ]);
        root
    }

    fn templates<'a>(chains: &'a [Value]) -> Vec<&'a Value> {
        chains.iter().filter(|c| c["evidence"]["template_chain"].as_bool() == Some(true)).collect()
    }

    #[test]
    fn emits_linked_structural_candidates_for_html_ftl_jsp_without_promoting_tier() {
        let root = project("emit");
        let r = chain_candidates_report(&root, 0, None, None, None, true, None).unwrap();
        let chains = r["chains"].as_array().unwrap();
        let t = templates(chains);
        // view.html/view.ftl/view.jsp 同名视图各挂到同一 handler 的渲染链接（不同模板引擎文件）；
    // fixture 内 literal.html 无渲染链接；guarded 被 ui 判 heuristic；unlinked/static/vendor 均无链。
    // 这里只验证 fixture 的 ui 判定结果，不声称桥接层修正了 ui 侧的字面量/表达式判定。
        assert_eq!(t.len(), 3, "chains={}", chains.len());
        let files: Vec<&str> = t.iter().map(|c| c["sink"]["file"].as_str().unwrap()).collect();
        assert!(files.iter().any(|f| f.ends_with("notice/view.html")));
        assert!(files.iter().any(|f| f.ends_with("notice/view.ftl")));
        assert!(files.iter().any(|f| f.ends_with("notice/view.jsp")));
        for c in t.iter() {
            assert_eq!(c["schema"], "chain-dossier/v1");
            assert_eq!(c["sink"]["kind"], "xss");
            assert_eq!(c["evidence"]["tier"], "heuristic");
            assert_eq!(c["evidence"]["killed_at"], "reach");
            assert_eq!(c["evidence"]["tier_basis"], "template_render_link_unverified");
            assert_eq!(c["tier"], "candidate");
            assert_eq!(c["controllability"], "unknown");
            assert_eq!(c["entry"]["route"], "/system/notice/view");
            assert_eq!(c["entry"]["method"], "GET");
            assert_eq!(c["entry"]["handler"], "view");
            assert_eq!(c["entry"]["handler_line"], 8);
            assert_eq!(c["entry"]["mapping_line"], 7);
            assert_eq!(c["entry"]["auth"], c["template_render"]["render_link"]["global_coverage"]);
            assert_eq!(c["entry"]["entry_auth_annotation"]["annotation"], "RequiresPermissions");
            assert_eq!(c["steps_total"], 3);
            assert_eq!(c["steps"][0]["role"], "source");
            assert_eq!(c["steps"][1]["line"], 10);
            assert_eq!(c["steps"][2]["role"], "sink");
            assert_eq!(c["guards"], serde_json::json!([]));
            assert_eq!(c["breakpoints"][0]["kind"], "template_render_link");
            assert!(c.get("sink_dead").is_none(), "template sink must not be reported as dead code");
            assert!(c.get("sink_callers").is_none());
            let inv = c.as_object().unwrap();
            let tid = inv["chain_id"].as_str().unwrap();
            assert!(tid.starts_with("CH-") && tid.len() == 11, "{tid}");
        }
        let stats = r["stats"].as_object().unwrap();
        let stat = |k: &str| stats.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
        assert_eq!(stat("template_xss_structural"), 6, "structural xss: {stats:?}");
        assert_eq!(stat("template_xss_chains"), 3);
        assert_eq!(stat("template_xss_linked_candidates"), 3);
        assert_eq!(stat("template_xss_unlinked_candidates"), 3, "literal + unlinked + static templates");
        assert_eq!(stat("template_xss_render_links"), 3);
        assert_eq!(stat("chains_raw"), 3);
        assert_eq!(stat("chains_found"), 3);
        assert_eq!(stat("chains_linked"), 3);
        assert_eq!(stat("chains_shown"), 0);
        assert_eq!(r["funnel"]["killed_at"]["reach"], 3);
        assert_eq!(r["funnel"]["by_tier"]["heuristic"], 3);
        assert_eq!(r["funnel"]["passed"]["locus"], 3);
        assert_eq!(r["funnel"]["passed"]["reach"], 0);
        assert_eq!(r["entry_first"]["no_entry_chains"], 0);
    }

    #[test]
    fn template_chains_are_deterministic_and_filtrable_but_never_shown_by_tier_or_sink() {
        let root = project("filters");
        let a = chain_candidates_report(&root, 0, None, None, None, true, None).unwrap();
        let b = chain_candidates_report(&root, 0, None, None, None, true, None).unwrap();
        let ids = |v: &Value| v["chains"].as_array().unwrap().iter().map(|c| c["chain_id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(ids(&a), ids(&b), "deterministic ordering/ids");
        let first = templates(a["chains"].as_array().unwrap())[0];
        assert_eq!(first["steps"][2]["file"], first["sink"]["file"]);
        // --sink xss 只留模板候选；--sink reflect 不混入模板候选。
        let xss = chain_candidates_report(&root, 0, Some("xss"), None, None, true, None).unwrap();
        assert_eq!(templates(xss["chains"].as_array().unwrap()).len(), 3);
        let reflect = chain_candidates_report(&root, 0, Some("reflect"), None, None, true, None).unwrap();
        assert!(templates(reflect["chains"].as_array().unwrap()).is_empty());
        // heuristic tier 是上限：min_tier=structural / confirmed 都不能把桥接链当 strong 证据。
        for tier in ["structural", "confirmed"] {
            let r = chain_candidates_report(&root, 0, None, None, None, true, Some(tier)).unwrap();
            assert!(templates(r["chains"].as_array().unwrap()).is_empty(), "min_tier={tier} must exclude template heuristic");
        }
        let h = chain_candidates_report(&root, 0, None, None, None, true, Some("heuristic")).unwrap();
        assert_eq!(templates(h["chains"].as_array().unwrap()).len(), 3);
        // entry 过滤只保留匹配的入口。
        let e = chain_candidates_report(&root, 0, None, Some("ShowController"), None, true, None).unwrap();
        assert_eq!(templates(e["chains"].as_array().unwrap()).len(), 3);
        // HTML 报告默认 route→view 链接没有被伪造：OtherController 不返回 /view，不出现。
        assert!(a["chains"].as_array().unwrap().iter().all(|c| c["entry"]["file"].as_str().unwrap().contains("ShowController")));
    }

    #[test]
    fn dossier_assert_step_and_triage_keep_template_candidates_as_weak_leads() {
        let root = project("dossier");
        let r = chain_candidates_report(&root, 0, None, None, None, true, None).unwrap();
        let first = templates(r["chains"].as_array().unwrap())[0].clone();
        let id = first["chain_id"].as_str().unwrap();
        let d = chain_dossier_report(&root, id).unwrap();
        assert_eq!(d["chain_id"], id);
        assert_eq!(d["payload"]["tier"], "unavailable");
        assert_eq!(d["payload"]["reason"], "template_render_link_is_heuristic_and_template_payload_not_proven");
        for step in 1..=3usize {
            let asserted = chain_assert_step_report(&root, id, step, "line_present").unwrap();
            assert_eq!(asserted["pass"], true, "step {step}: {asserted}");
        }
        let tri = audit_triage_report(&root, 0, None).unwrap();
        assert_eq!(tri["facts"]["chains"]["total"], 3);
        assert_eq!(tri["facts"]["chains"]["native_total"], 0);
        assert_eq!(tri["facts"]["chains"]["template_xss_total"], 3);
        assert_eq!(tri["facts"]["chains"]["template_xss"]["confirmed"], 0);
        assert_eq!(tri["facts"]["chains"]["template_xss"]["by_tier"]["heuristic"], 3);
        assert_eq!(tri["facts"]["chains"]["template_xss"]["killed_at"]["reach"], 3);
        let leads = tri["leads"].as_array().unwrap();
        let tleads: Vec<&Value> = leads.iter().filter(|l| l["template_xss_candidate"].as_bool() == Some(true)).collect();
        assert_eq!(tleads.len(), 3, "leads={}", leads.len());
        for l in tleads.iter() {
            assert_eq!(l["source"], "chain");
            assert_eq!(l["priority"], "P3", "heuristic render link is a weak lead, {l}");
            assert_eq!(l["tier"], "heuristic");
            assert_eq!(l["killed_at"], "reach");
            assert_eq!(l["evidence"]["template_chain"], true);
            assert!(l["missing_for_confirmed"].as_str().unwrap().contains("启发式"));
            assert_eq!(l["template_render"]["confidence"], "heuristic");
            assert_eq!(l["template_render"]["ui_tier"], "structural");
            assert_eq!(l["template_render"]["ui_file"], l["file"]);
        }
        assert!(tri["honesty"].as_array().unwrap().iter().any(|h| h.as_str().unwrap().contains("template_chain")));
        let md = crate::code_intel_tools::triage::triage_markdown(&tri);
        assert!(md.contains("模板 XSS 桥接链: 3 条"), "{md}");
        assert!(md.contains("不计 confirmed"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
