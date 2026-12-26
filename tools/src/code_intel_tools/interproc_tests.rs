use super::*;
use crate::code_intel_tools::chain_scan::{candidates, expr_carries_taint};
use std::collections::BTreeMap;

fn src_of(src: &str) -> Vec<(String, String)> {
    vec![("DemoController.java".to_string(), src.to_string())]
}

fn chains_of(files: &[(String, String)]) -> Vec<Value> {
    let entries = crate::code_intel_tools::chain::collect_entries(files, "demo-id");
    let auth = BTreeMap::new();
    let (chains, _stats) = candidates(files, &entries, &auth, None, None, None, true, 0, None);
    chains
}

fn line_of(src: &str, needle: &str) -> u64 {
    (src.lines().position(|l| l.contains(needle)).expect(needle) + 1) as u64
}

fn sig_index(src: &str, needle: &str) -> usize {
    src.lines().position(|l| l.contains(needle)).expect(needle)
}

fn header_at<'a>(chains: &'a [Value], line: u64) -> Option<&'a Value> {
    chains.iter().find(|c| c["sink"]["kind"] == "header_injection" && c["sink"]["line"] == line)
}

const DERIVE: &str = r#"
public class DC {
    @GetMapping("/d")
    public void d(String name, HttpServletResponse response) {
        String label = decorate(name);
        response.setHeader("X", label);
    }
    @GetMapping("/f")
    public void f(String name, HttpServletResponse response) {
        response.setHeader("Y", decorate(name));
    }
    private String decorate(String raw) {
        return raw.trim().toLowerCase();
    }
}
"#;

#[test]
fn summary_return_summary_probes_positive_and_negative() {
    let files = src_of(DERIVE);
    let mut an = InterprocAnalyzer::new(&files);
    let dec = sig_index(DERIVE, "private String decorate");
    assert!(an.return_summary(0, dec, &["raw".to_string()]), "pure trim/toLowerCase propagates");
    assert!(!an.return_summary(0, dec, &["other".to_string()]), "unused param does not propagate");
    let files2 = src_of("public class DN {\n  public String length(String s) { return s.length(); }\n  public boolean eq(String s) { return s == \"x\"; }\n  public int arith(String s) { return s.length() + 1; }\n  public String getter(String s) { return service.getBy(s); }\n  public String clientGet(String url) { return HttpUtils.sendGet(url); }\n  public String clean(String s) { return HtmlUtils.htmlEscape(s); }\n  public String encodeWrap(String s) { return encodeURIComponent(s); }\n}\n");
    let mut bn = InterprocAnalyzer::new(&files2);
    for (needle, param) in [("public String length", "s"), ("public boolean eq", "s"), ("public int arith", "s"), ("public String getter", "s"), ("public String clientGet", "url"), ("public String clean", "s"), ("public String encodeWrap", "s")] {
        let idx = sig_index(&files2[0].1, needle);
        assert!(!bn.return_summary(0, idx, &[param.to_string()]), "{needle} must not propagate");
    }
}

#[test]
fn cross_function_pure_return_summary_is_proof_but_not_confirmed() {
    let chains = chains_of(&src_of(DERIVE));
    let line = line_of(DERIVE, "setHeader(\"X\", label)");
    let c = header_at(&chains, line).unwrap_or_else(|| panic!("decorate chain missing at {line}; chains={chains:?}"));
    let p = &c["controllability_proof"];
    assert_eq!(p["kind"], INTERPROC_PROOF_KIND, "{c}");
    // 该链的名字级 steps 只有 source+sink 两个节点（helper 不在 steps 里）；
    // 摘要层在 handler 内联 callee 摘要，得到 handler_with_callee_summaries。
    assert_eq!(p["scope"], "handler_with_callee_summaries");
    assert_eq!(p["confirmation_eligible"], false);
    assert_eq!(c["controllability"], "parameter_mapped", "{c}");
    assert_eq!(c["controllability_basis"], "param_summary", "{c}");
    assert_eq!(c["evidence"]["tier_basis"], "param_summary_control", "{c}");
    assert_ne!(c["evidence"]["tier"], "confirmed", "{c}");
    // 摘要证据（callee param→return）记录在 summaries；hops 仅列名字级链上的独立中间步骤。
    assert!(p["summaries"].as_array().map(|a| a.iter().any(|s| s["kind"] == "param_to_return" && s["function"] == "decorate")).unwrap_or(false), "{p}");
    assert!(p["sources"].as_array().map(|a| a.iter().any(|s| s == "name:String")).unwrap_or(false), "{p}");

    // direct sink argument via summary: setHeader("Y", decorate(name))
    let line_f = line_of(DERIVE, "setHeader(\"Y\", decorate(name))");
    let cf = header_at(&chains, line_f).expect("arg-passing chain");
    let pf = &cf["controllability_proof"];
    assert_eq!(pf["kind"], INTERPROC_PROOF_KIND, "{cf}");
    // 直接作为 sink 实参的 decorate(name) 也在 summaries 里。
    assert!(pf["summaries"].as_array().map(|a| a.iter().any(|s| s["function"] == "decorate")).unwrap_or(false), "{pf}");
    assert_eq!(cf["evidence"]["tier_basis"], "param_summary_control", "{cf}");
    assert_ne!(cf["evidence"]["tier"], "confirmed", "{cf}");
}

#[test]
fn multi_hop_return_summary_chains_param_to_return() {
    let a = "public class AController {\n    @GetMapping(\"/m\")\n    public void m(String name, HttpServletResponse response) {\n        String v = outer(name);\n        response.setHeader(\"X\", v);\n    }\n    public String outer(String s) {\n        return inner(s).trim();\n    }\n}\n";
    let b = "public class BHelper {\n    public String inner(String t) {\n        return t.toLowerCase();\n    }\n}\n";
    let files = vec![("AController.java".to_string(), a.to_string()), ("BHelper.java".to_string(), b.to_string())];
    let chains = chains_of(&files);
    let c = header_at(&chains, line_of(a, "setHeader(\"X\", v)")).unwrap_or_else(|| panic!("multi-hop chain missing; chains={chains:?}"));
    let p = &c["controllability_proof"];
    assert_eq!(p["kind"], INTERPROC_PROOF_KIND, "{c}");
    assert_eq!(p["confirmation_eligible"], false, "{p}");
    // 两跳 helper 摘要（m→outer→inner）都记录到 summaries；内层 inner 的形参 t 可达 return。
    let sums = p["summaries"].as_array().expect("summaries");
    assert!(sums.iter().any(|s| s["function"] == "outer"), "{p}");
    assert!(sums.iter().any(|s| s["function"] == "inner" && s["kind"] == "param_to_return" && s["tainted_params"] == json!(["t"])), "{p}");
    assert_eq!(c["controllability_basis"], "param_summary", "{c}");
    assert_eq!(c["evidence"]["tier_basis"], "param_summary_control", "{c}");
    assert_ne!(c["evidence"]["tier"], "confirmed", "{c}");
}

const NUMERIC: &str = r#"
public class DN {
    @GetMapping("/n")
    public void n(String name, HttpServletResponse response) {
        String ld = name.length();
        response.setHeader("Content-Length", ld);
        response.setHeader("X-Eq", eq(name));
        response.setHeader("X-Len", lengthOf(name));
        response.setHeader("X-Arith", plus(name));
    }
    private boolean eq(String s) { return s == "x"; }
    private int lengthOf(String s) { return s.length(); }
    private int plus(String s) { return s.length() + 1; }
}
"#;

#[test]
fn numeric_boolean_derivation_never_propagates_cross_function() {
    let files = src_of(NUMERIC);
    let mut an = InterprocAnalyzer::new(&files);
    for (needle, param) in [("private boolean eq", "s"), ("private int lengthOf", "s"), ("private int plus", "s")] {
        let idx = sig_index(NUMERIC, needle);
        assert!(!an.return_summary(0, idx, &[param.to_string()]), "{needle} must not propagate");
    }
    let tainted: BTreeSet<String> = ["name".to_string()].into_iter().collect();
    for e in ["name.length", "name.length()", "name.size()", "name.isEmpty()"] {
        assert!(!expr_carries_taint(e, &tainted), "{e}");
    }
    // 顶层比较/算术由摘要 eval_expr 拒绝；基础 expr_carries_taint 只检名字。
    for e in ["name == \"x\"", "name == 'x'", "name.length() + 1"] {
        assert!(!an.eval_expr(e, &tainted, 0, 0), "{e}");
    }
    // 字符串拼接仍携带 name 本身（即使右操作数是数值）：`name + name.length()` 的结果仍是可注入字符串。
    assert!(an.eval_expr("name + name.length()", &tainted, 0, 0));
    let chains = chains_of(&files);
    for c in chains.iter().filter(|c| c["sink"]["kind"] == "header_injection") {
        assert_ne!(c["evidence"]["tier"], "confirmed", "{c}");
        assert_ne!(c["controllability_proof"]["kind"], INTERPROC_PROOF_KIND, "{c}");
    }
}

const CONSTANT: &str = r#"
public class DK {
    @GetMapping("/k")
    public void k(String name, HttpServletResponse response) {
        response.setHeader("X", fixed(name));
    }
    private String fixed(String ignored) { return "attachment; filename=report.zip"; }
}
"#;

#[test]
fn constants_and_ignored_params_are_rejected() {
    let files = src_of(CONSTANT);
    let mut an = InterprocAnalyzer::new(&files);
    let idx = sig_index(CONSTANT, "private String fixed");
    assert!(!an.return_summary(0, idx, &["ignored".to_string()]));
    for c in chains_of(&files) {
        assert!(!(c["sink"]["kind"] == "header_injection" && c["evidence"]["tier"] == "confirmed"), "{c}");
    }
}

#[test]
fn library_getter_and_http_response_bodies_do_not_propagate() {
    let src = r#"public class DL {
    public String copy(String url, String param) {
        String body = HttpUtils.sendGet(url, param);
        return body;
    }
    public String httpGet(String url) {
        return HttpUtils.sendGet(url);
    }
    @GetMapping("/l")
    public void l(String name, HttpServletResponse response) {
        response.setHeader("X-A", bodyOf(name));
        response.setHeader("X-B", httpGet(name));
    }
    public String bodyOf(String u) { return HttpUtils.sendGet(u, "x"); }
}
"#;
    let files = src_of(src);
    let mut an = InterprocAnalyzer::new(&files);
    let m = &mut an;
    assert!(!m.return_summary(0, sig_index(src, "public String copy("), &["url".to_string(), "param".to_string()]));
    assert!(!m.return_summary(0, sig_index(src, "public String httpGet("), &["url".to_string()]));
    assert!(!m.return_summary(0, sig_index(src, "public String bodyOf("), &["u".to_string()]));
    let tainted: BTreeSet<String> = ["name".to_string()].into_iter().collect();
    for e in ["HttpUtils.sendGet(name, param)", "service.downloadCode(name)", "data.length", "request.getCookies()", "request.getHeader(name)", "Runtime.getRuntime().maxMemory()"] {
        assert!(!expr_carries_taint(e, &tainted), "{e}");
    }
    for c in chains_of(&files).iter().filter(|c| c["sink"]["kind"] == "header_injection") {
        assert_ne!(c["evidence"]["tier"], "confirmed", "{c}");
        assert_ne!(c["controllability_proof"]["kind"], INTERPROC_PROOF_KIND, "{c}");
    }
}

const SAN: &str = r#"
public class DS {
    @GetMapping("/s")
    public void s(String name, HttpServletResponse response) {
        response.setHeader("X", htmlEscape(name));
        response.setHeader("Y", encodeURIComponent(name));
    }
    public String htmlEscape(String s) { return "x" + s; }
    public String encodeURIComponent(String s) { return s; }
}
"#;

#[test]
fn sanitizers_clear_overwrites_clear_and_field_stores_do_not_propagate() {
    let files = src_of(SAN);
    let mut an = InterprocAnalyzer::new(&files);
    assert!(!an.return_summary(0, sig_index(SAN, "public String htmlEscape("), &["s".to_string()]));
    assert!(!an.return_summary(0, sig_index(SAN, "public String encodeURIComponent("), &["s".to_string()]));
    let tainted: BTreeSet<String> = ["name".to_string()].into_iter().collect();
    for e in ["name.trim()", "name.toLowerCase()", "name.toString()", "name.substring(1)", "name.replace(\"a\",\"b\")", "\"prefix\" + name", "name.concat(\"!\")", "String.valueOf(name)", "(name)"] {
        assert!(expr_carries_taint(e, &tainted), "{e}");
    }
    for e in ["HtmlUtils.htmlEscape(name)", "URLEncoder.encode(name, \"UTF-8\")", "encodeURIComponent(name)", "service.sanitize(name)", "service.clean(name)", "percentEncode(name)", "HtmlUtils.escapeHtml(name)"] {
        assert!(!expr_carries_taint(e, &tainted), "{e}");
    }
    let reset = "public class DR {\n    public String f(String s) { String v = s; v = \"fixed\"; return v; }\n}\n";
    let rf = src_of(reset);
    let mut ra = InterprocAnalyzer::new(&rf);
    assert!(!ra.return_summary(0, sig_index(reset, "public String f("), &["s".to_string()]), "overwrite clears");
    let store = "public class DT {\n    private String saved;\n    public String f(String s) { this.saved = s; return this.saved; }\n}\n";
    let sf = src_of(store);
    let mut sa = InterprocAnalyzer::new(&sf);
    let store_idx = sig_index(store, "public String f(");
    assert!(!sa.return_summary(0, store_idx, &["s".to_string()]), "field store is not a cross-function model");
    // param→field-store 事实可以记录；只记录不继续传播。
    sa.trace.clear();
    let _ = sa.simulate(0, store_idx, &["s".to_string()].into_iter().collect(), None, false, 0);
    let stores = sa.field_store_records();
    assert!(stores.iter().any(|x| x["target"] == "this.saved"), "store event recorded: {stores:?}");
    for c in chains_of(&files).iter().filter(|c| c["sink"]["kind"] == "header_injection") {
        assert_ne!(c["evidence"]["tier"], "confirmed", "{c}");
    }
}

#[test]
fn cross_language_and_overload_ambiguity_are_not_proved() {
    let java = "public class Filter {\n    public static String processTag(String tag, String name) {\n        return \"<\" + tag + \">\";\n    }\n}\n";
    let js = "function handle(req, res) {\n  var out = processTag(req.query.tag);\n  window.open(out);\n}\n";
    let files = vec![("Filter.java".to_string(), java.to_string()), ("x.js".to_string(), js.to_string())];
    let mut an = InterprocAnalyzer::new(&files);
    assert!(an.span_at(0, 1).is_some());
    for c in chains_of(&files) {
        assert_ne!(c["controllability_proof"]["kind"], INTERPROC_PROOF_KIND, "{c}");
    }
    let over = r#"public class OV {
    public String f(String x) { return x; }
    public String f(String x, String y) { return y; }
    @GetMapping("/o")
    public void h(String name, HttpServletResponse response) {
        response.setHeader("X", f(name, "k"));
    }
}
"#;
    let of = src_of(over);
    let mut oa = InterprocAnalyzer::new(&of);
    let first = sig_index(over, "public String f(String x) ");
    let second = sig_index(over, "public String f(String x, String y)");
    assert!(oa.return_summary(0, first, &["x".to_string()]));
    assert!(!oa.return_summary(0, second, &["x".to_string()]));
    let chains = chains_of(&of);
    let l = line_of(over, "setHeader(\"X\", f(name, \"k\"))");
    if let Some(c) = header_at(&chains, l) {
        assert_ne!(c["controllability_proof"]["kind"], INTERPROC_PROOF_KIND, "{c}");
    }
}

#[test]
fn intermediate_http_body_and_field_or_array_reads_are_not_param_values() {
    let src = r#"
public class DH {
    public String fetch(String u) { return HttpUtils.sendGet(u); }
    @GetMapping("/h")
    public void h(String url, HttpServletResponse response) {
        String body = fetch(url);
        response.setHeader("X", body);
        response.setHeader("Y", obj.url);
        response.setHeader("Z", arr[0]);
    }
}
"#;
    let files = src_of(src);
    let tainted: BTreeSet<String> = ["url".to_string()].into_iter().collect();
    // expr_carries_taint 是宽松名字级启发式（`obj.url` 含受污染名会 true）；摘要层只认局部变量值使用。
    assert!(!local_value_use("obj.url", "url"));
    assert!(!local_value_use("arr[0]", "arr"));
    let mut an0 = InterprocAnalyzer::new(&files);
    assert!(!an0.eval_expr("obj.url", &tainted, 0, 0));
    assert!(!an0.eval_expr("arr[0]", &tainted, 0, 0));
    let mut an = InterprocAnalyzer::new(&files);
    assert!(!an.return_summary(0, sig_index(src, "public String fetch("), &["u".to_string()]));
    for c in chains_of(&files).iter().filter(|c| c["sink"]["kind"] == "header_injection") {
        assert_ne!(c["controllability_proof"]["kind"], INTERPROC_PROOF_KIND, "{c}");
    }
}

#[test]
fn intraproc_proof_remains_eligible_and_distinct_kind() {
    let direct = "public class DP {\n    @GetMapping(\"/p\")\n    public void p(String name, HttpServletResponse response) {\n        response.setHeader(\"X-Name\", name);\n    }\n}\n";
    let chains = chains_of(&src_of(direct));
    let c = header_at(&chains, line_of(direct, "setHeader(\"X-Name\", name)")).expect("direct chain");
    assert_eq!(c["controllability_proof"]["kind"], "intraproc_request_param_def_use", "{c}");
    assert_eq!(c["controllability_proof"]["confirmation_eligible"], true, "{c}");
    assert_eq!(c["evidence"]["tier"], "confirmed", "{c}");
}
#[test]
fn annotated_path_variable_is_a_bound_source_and_arity_disambiguates_gencode() {
    let src = r#"public class GenController {
    @GetMapping("/download/{tableName}")
    public void download(HttpServletResponse response, @PathVariable("tableName") String tableName) throws IOException {
        byte[] data = genTableService.downloadCode(tableName);
        genCode(response, data);
    }
    private void genCode(HttpServletResponse response, byte[] data) throws IOException {
        response.setHeader("Content-Disposition", "fixed-name.zip");
        response.addHeader("Content-Length", "" + data.length);
    }
    public AjaxResult genCode(String tableName) { return null; }
}
"#;
    let files = src_of(src);
    let mut an = InterprocAnalyzer::new(&files);
    let dl = sig_index(src, "public void download(");
    let names = an.clean_param_names(0, dl);
    assert_eq!(names, vec!["response".to_string(), "tableName".to_string()], "annotation parens must not truncate params");
    // 1-arg overload is not the 2-arg call's target; only arity can narrow it.
    let g2 = sig_index(src, "private void genCode(");
    let g1 = sig_index(src, "public AjaxResult genCode(");
    assert_eq!(an.param_names(0, g2).len(), 2);
    assert_eq!(an.param_names(0, g1).len(), 1);
    let chains = chains_of(&files);
    for c in chains.iter().filter(|c| c["sink"]["kind"] == "header_injection") {
        assert_ne!(c["evidence"]["tier"], "confirmed", "{c}");
        assert_eq!(c["controllability_proof"].is_null() || c["controllability_proof"]["confirmation_eligible"] == false, true, "{c}");
    }
}
#[test]
fn local_array_declaration_is_a_variable_not_subscript() {
    let src = "public class DA {\n    public String f(String s) {\n        byte[] data = s.getBytes();\n        return data;\n    }\n    public String g(String s) {\n        byte[] box = new byte[1];\n        return s.trim();\n    }\n}\n";
    let files = src_of(src);
    let mut an = InterprocAnalyzer::new(&files);
    let f = sig_index(src, "public String f(");
    let g = sig_index(src, "public String g(");
    // byte[] data = s.getBytes(): 白名单 getBytes(读取接收者 s) 使 data 入污点集；返回 data 仍是形参派生。
    assert!(an.return_summary(0, f, &["s".to_string()]), "array-typed local declaration must be a simple LHS variable");
    // byte[] box = new byte[1] 是构造数组、非请求派生；函数末尾 `return s.trim();` 是另一个显式 return，
    // 因此同一函数仍可存在污点 return（不代表 box 被污染）。验证 box 未被加入局部污点集。
    an.trace.clear();
    let gt: BTreeSet<String> = ["s".to_string()].into_iter().collect();
    let r = an.simulate(0, g, &gt, Some((src.lines().position(|l| l.contains("return s.trim();")).unwrap())), false, 0).0;
    assert!(!r.contains("box"), "new byte[] construction must not taint box: {r:?}");
    assert!(r.contains("s"));
    // 下标/字段写仍不当作局部变量。
    assert!(!local_value_use("obj.s", "s"));
    assert!(!local_value_use("xs[0]", "xs"));
}