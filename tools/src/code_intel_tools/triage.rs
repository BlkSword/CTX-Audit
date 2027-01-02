// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 统一分诊板（`ctx-audit triage`）：把引擎给的**事实**与**线索**分栏摆在同一屏。
//!
//! 设计取舍（2026-12-20）：引擎当前的价值已经从“候选链自动发现”转向“鉴权/覆盖事实 + 证据留痕”；
//! 但此前这些信号散在 `audit`（覆盖）、`authz --permission`（缺注解事实）、`ui`（模板 sink）、
//! `chain`（候选链）、`scan`（规则/污点）五处，调用方需要自己拼。
//! 本模块只做**汇总 + 统一排序 + 标注证据类别**，不新增判断逻辑：
//!
//! - `facts`：可枚举、可证伪的确定性事实（端点覆盖数字、方法级权限注解缺口分桶、边界声明）；
//! - `leads`：按优先级排好的待看条目——每条带 `evidence_class`（`fact`=事实线索；`lead`=启发式候选）、
//!   `why`（为什么排在这）、`refute`（怎么证伪/下一步命令）；
//! - `scan`：可选（`--scan rules|taint|deep`），复用 `scan_tool::scan_report`，不进默认路径。
//!
//! 明确不做：不把 `heuristic`/`structural` 叫“漏洞”；不把 `killed_at` 条目混进 leads；
//! 不因为 `annotation_state=absent` 就当“未授权”。

use serde_json::{json, Value};
use std::path::Path;

fn priority_label(p: u8) -> &'static str {
    match p {
        1 => "P1",
        2 => "P2",
        _ => "P3",
    }
}

fn truncate_str(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n).collect::<String>() + "…" }
}

/// xss.excludes 模式（如 `/system/notice/*`）是否覆盖给定文件（模板路径）或路由。
/// 只做模式→路径的保守匹配（去掉尾部 `*`/`/` 后检查 `/templates<prefix>` 或路由前缀）。
pub(crate) fn xss_excludes_match(excludes: &str, file_or_route: &str, is_route: bool) -> bool {
    let target = file_or_route.replace('\\', "/");
    for pat in excludes.split(',') {
        let p = pat.trim();
        if p.is_empty() { continue; }
        let prefix = p.trim_end_matches('*').trim_end_matches('/');
        if prefix.is_empty() { continue; }
        if is_route {
            if target == prefix || target.starts_with(&format!("{prefix}/")) || target.starts_with(&format!("{prefix}*")) {
                return true;
            }
        } else if target.contains(&format!("/templates{prefix}")) {
            return true;
        }
    }
    false
}

/// 演示/测试用控制器（路径含 demo/ 或文件名/类名含 Demo/Test）：类内无任何权限注解时，
/// 缺注解大概率是“演示代码随包发布”的事实，而非细粒度权限遗漏。只做路径/命名事实标注。
fn is_demo_or_test_controller_file(file: &str) -> bool {
    let p = file.replace('\\', "/").to_ascii_lowercase();
    p.contains("/demo/") || p.contains("/test/") || p.contains("testcontroller") || p.contains("democontroller") || p.contains("demotable")
        || p.contains("demoform") || p.contains("demooperate") || p.contains("demodialog") || p.contains("demoreport") || p.contains("demoicon")
}

/// API 文档端点（springdoc/springfox/swagger 自动注册）的路由判断。
fn is_api_doc_route(route: &str) -> bool {
    route.starts_with("/v3/api-docs") || route.starts_with("/v2/api-docs") || route.starts_with("/swagger-ui") || route.starts_with("/swagger-resources")
}

/// 状态修改型 HTTP 方法（CSRF 适用面）：POST/PUT/DELETE/PATCH。
fn is_state_changing_method(m: &str) -> bool {
    matches!(m.to_ascii_uppercase().as_str(), "POST" | "PUT" | "DELETE" | "PATCH")
}

/// 候选链在漏斗被淘汰后“距 confirmed 还缺什么”的一句话说明（按 killed_at 分档）。
/// confirmed 需全过且严格同函数请求参数污点证明（controllability_proof.kind=...）、
/// 符号解析非 local_wrapper；这些是证据条件，不是阈值——把启发式直接叫 confirmed 会变成误报。
/// "proof" 是未到某一淘汰级、但 proof=null 的名字级/伪入口候选所缺的严格证明。
fn chain_missing_hint(killed: &str) -> &'static str {
    match killed {
        "control" => "可控性未到参数级：需要入口参数 def-use 到汇（controllability=parameter_mapped）；当前仅名字级 request_sourced/unknown",
        "proof" => "缺严格同函数请求参数污点证明（controllability_proof=null）：仅 HTTP handler 的请求数据形参经赋值/纯变换到汇的可注入实参才可确认，名字级线索/回调或库伪入口不够",
        "argument" => "汇目标参数是常量（如固定 header/固定文件名）；即便入口可控也不可注入",
        "reach" => "入口→汇的调用边证据不足（推断边过多或链不完整）",
        "guard" => "存在阻断/相关守卫，或守卫支配关系未排除",
        "grammar" => "载荷语法被固定模板/安全写法杀死",
        "symbol" => "汇符号无法解析（unknown）",
        "locus" => "未定位到入口/汇所在函数（无入口或死代码）",
        "" => "全部证据级已通过；仍需人工/动态确认",
        _ => "被漏斗某一级淘汰，仅作线索",
    }
}

/// 跨函数摘要拒绝理由 → 人读短语（triage lead 用；依据链层的 controllability_rejection 对象）。
fn interproc_rejection_label(reason: &str) -> &'static str {
    match reason {
        "http_response_body_not_request_input" => "HTTP 客户端响应体不是 HTTP 请求输入（不传播）",
        "numeric_or_boolean_derivation" => "数值/布尔派生（.length/.size/.isEmpty/.hashCode 或比较/算术）不可注入",
        "sanitizer_or_encoded_value" => "净化器/编码结果（encode/escape/URLEncoder 等）截断传播",
        "http_object_api_return" => "HTTP 对象 API 返回值（getCookies/getHeader/getOutputStream 等）不是请求参数",
        "unknown_deserialize_argument" => "序列化库调用返回值未建模（未知 API 返回值不传播）",
        "unknown_call_return_not_propagated" => "未知调用返回值不传播（仅同文件真实函数的摘要可传播）",
        "unknown_library_api_return" => "库 API 返回值不传播",
        "not_derived_from_request_param" => "sink 实参/调用实参未由请求数据形参派生",
        "callee_parameters_unparsed" => "被调函数形参表无法解析",
        "call_site_not_found_in_caller" => "调用者函数体内未找到对应 callee 的调用点",
        "no_bound_request_param" => "HTTP handler 没有可绑定的请求数据形参",
        "constant_or_literal_only" => "sink/调用实参是纯字面量或常量拼接（不含请求参数值）",
        "ambiguous_overloaded_callee" => "同名同参数个数的多个定义：Java 摘要层按调用点静态类型（字面量/new/强转/已声明的局部变量与形参等）仍无法唯一消歧，或非 Java / 类型未知，不做猜测",
        "callee_takes_no_arguments" => "被调函数无参数，摘要无实参可传",
        "callee_arity_mismatch" => "调用点实参个数与定位到的定义形参个数不一致（疑似名字级重载误连）",
        "callee_definition_mismatch" => "调用实参个数对应的定义不是链上定位到的定义（疑似名字级重载误连）",
        "no_tainted_return_value" => "被调函数返回值不是形参派生（无污点 return）",
        "sink_argument_unparsed" => "sink 可注入实参无法解析",
        _ => "跨函数摘要未成立",
    }
}

/// 跨函数摘要的 proof 标记：non-null 且 confirmation_eligible=false（或 kind 是摘要 kind）。
fn is_interproc_summary_proof(p: &Value) -> bool {
    p["kind"].as_str() == Some("interproc_request_param_summary") || p["confirmation_eligible"].as_bool() == Some(false)
}

/// 从映射注解之后、视图返回之前定位控制器 handler 声明（方法名 + 行号）。
/// 轻量文本启发：取首个带返回类型/修饰符的 `name(` 行；不解析注解参数，也不跨文件。
fn render_handler_decl(content: &str, mapping_line: u64, before_line: u64) -> Option<(String, u64)> {
    let lines: Vec<&str> = content.lines().collect();
    let start = mapping_line.saturating_sub(1) as usize;
    let end = (before_line.saturating_sub(1) as usize).min(lines.len());
    const KEYWORDS: [&str; 12] = ["if", "for", "while", "switch", "catch", "return", "new", "throw", "else", "try", "do", "case"];
    for i in start..end {
        let t = lines.get(i)?.trim();
        if t.is_empty() || t.starts_with('@') || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || t.starts_with("<!--") { continue; }
        let Some(open) = t.find('(') else { continue };
        let before = t[..open].trim_end();
        if before.is_empty() || before.contains('=') || before.contains(';') || !before.contains(char::is_whitespace) { continue; }
        let name: String = before.chars().rev().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect::<Vec<_>>().into_iter().rev().collect();
        if name.is_empty() || KEYWORDS.contains(&name.as_str()) || name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true) { continue; }
        return Some((name, (i + 1) as u64));
    }
    None
}

/// 模板 → 可能渲染它的控制器路由（保守链接，用于把 ui 模板 XSS 候选接到 HTTP 入口上）：
/// 判据：模板路径 `/templates/<dir>/<name>.<ext>` 的 `<dir>`（如 system/notice）与 `<name>`（如 view）；
/// 在路由表中找 handler 文件**同时**满足：① 文件内容含该目录字面量（`"system/notice"`，即控制器 prefix）；
/// ② 文件内容含 `"/<name>` 字面量（如 `return prefix + "/view"` 的 `"/view"`）。
/// 返回 template 相对路径 → 链接列表 [{route, method, file, line, handler_line, global_coverage, annotation_state, basis}]。
/// 只是启发式链接（同目录/同名视图可能被多个控制器复用），不代表唯一对应；找不到时为空。
pub(crate) fn template_render_links(project: &Path) -> std::collections::BTreeMap<String, Vec<Value>> {
    use std::collections::BTreeMap;
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let loaded = super::index::load_files(project);
    let id = super::index::build_id(&loaded.files);
    let table = super::routes::compute_routes(project, &loaded.files, &id, false, &super::routes::RouteFilter::default(), false);
    let routes = table.data["routes"].as_array().cloned().unwrap_or_default();
    let content_of = |file: &str| -> &str {
        loaded
            .files
            .iter()
            .find(|(p, _)| p == file)
            .map(|(_, c)| c.as_str())
            .unwrap_or("")
    };
    let mut templates: Vec<(String, String, String)> = Vec::new();
    for (p, _) in loaded.files.iter() {
        let norm = p.replace('\\', "/");
        let Some(idx) = norm.find("/templates/") else { continue };
        let ext_ok = [".html", ".htm", ".ftl", ".jsp"].iter().any(|e| norm.to_ascii_lowercase().ends_with(e));
        if !ext_ok { continue; }
        let rel = &norm[idx + "/templates/".len()..];
        let view = rel.rsplit_once('.').map(|(a, _)| a.to_string()).unwrap_or_else(|| rel.to_string());
        let Some((dir, name)) = view.rsplit_once('/') else { continue };
        if dir.is_empty() || name.is_empty() { continue; }
        templates.push((p.clone(), dir.to_string(), name.to_string()));
    }
    for (tpl, dir, name) in templates {
        // 视图名字面量必须**带闭合引号**（`"/view"`/`'/view'`），否则 `"/notice"` 会误中 `"/notice/list"`。
        let lit_dq = format!("\"/{name}\"");
        let lit_sq = format!("'/{name}'");
        let dir_dq = format!("\"{dir}\"");
        let dir_sq = format!("'{dir}'");
        let mut links: Vec<Value> = Vec::new();
        for r in routes.iter() {
            if r["scope"].as_str() != Some("method") { continue; }
            let file = r["file"].as_str().unwrap_or("");
            let content = content_of(file);
            if content.is_empty() { continue; }
            let has_dir = content.contains(&dir_dq) || content.contains(&dir_sq);
            let route = r["route"].as_str().unwrap_or("");
            let route_dir_match = route.trim_end_matches('/').ends_with(&format!("/{dir}")) || route == format!("/{dir}");
            if !(has_dir || route_dir_match) { continue; }
            // 只看该路由映射行起的 handler 窗口（≤45 行，遇下一个映射注解即停）：视图名字面量要出现在
            // 该 handler 的返回语句附近，才算“这个路由渲染了这个视图”（避免整控制器所有路由都挂同一模板）。
            let map_line = r["line"].as_u64().unwrap_or(0) as usize;
            let all_lines: Vec<&str> = content.lines().collect();
            let start = map_line.saturating_sub(1);
            let mut end = (start + 45).min(all_lines.len());
            let mut passed_route_line = false;
            for (i, l) in all_lines.iter().enumerate().skip(start).take(45) {
                let t = l.trim();
                if i > start && (t.starts_with("@GetMapping") || t.starts_with("@PostMapping") || t.starts_with("@PutMapping") || t.starts_with("@DeleteMapping") || t.starts_with("@RequestMapping")) {
                    end = i;
                    break;
                }
                if t.starts_with("@") { passed_route_line = true; }
            }
            let _ = passed_route_line;
            let mut hit_window: Option<(u64, String)> = None;
            for (i, l) in all_lines.iter().enumerate().take(end).skip(start) {
                let t = l.trim();
                if t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") { continue; }
                // 映射注解行自身（`@GetMapping("/localrefresh")`）里的路径字面量不是视图返回：跳过注解行。
                if t.starts_with('@') { continue; }
                if l.contains(&lit_dq) || l.contains(&lit_sq) {
                    hit_window = Some(((i + 1) as u64, t.chars().take(120).collect::<String>()));
                    break;
                }
            }
            let Some((hit_line, hit_text)) = hit_window else { continue };
            // handler 方法名/定义行：路由表只带映射注解行；从映射行到视图返回行之间取方法声明。
            // 视图返回字面量仍可能被同目录/同名视图复用，链接只给启发式归属。
            let declared = render_handler_decl(content, r["line"].as_u64().unwrap_or(0), hit_line);
            let handler_name = r.get("handler").and_then(|v| v.as_str()).map(|s| s.to_string()).or_else(|| declared.as_ref().map(|(n, _)| n.clone()));
            let handler_line_value = r.get("handler_line").filter(|v| !v.is_null()).cloned().or_else(|| declared.as_ref().map(|(_, l)| json!(*l)));
            links.push(json!({
                "route": route,
                "method": r["http_method"].clone(),
                "file": file,
                "line": r["line"].clone(),
                "handler": handler_name,
                "handler_line": handler_line_value,
                "global_coverage": r["global_coverage"].clone(),
                "annotation_state": r["annotation_state"].clone(),
                "annotations_present": r.get("annotations_present").cloned().unwrap_or(json!([])),
                "annotation_effective_by": r.get("annotation_effective_by").cloned().unwrap_or(Value::Null),
                "annotation_aspect_by": r.get("annotation_aspect_by").cloned().unwrap_or(Value::Null),
                "view_return_line": hit_line,
                "view_return_text": hit_text,
                // 该渲染路由的鉴权缺口标记：annotation_state=absent（方法级无生效权限注解）→ 与 ui XSS 候选互指。
                "auth_gap": r["annotation_state"].as_str() == Some("absent"),
                "basis": "handler_window_view_literal",
            }));
            if links.len() >= 12 { break; }
        }
        if !links.is_empty() {
            out.insert(tpl, links);
        }
    }
    out
}

/// 统一分诊报告（CLI `ctx-audit triage` 共用）。
pub fn audit_triage_report(project: &Path, limit: usize, scan_mode: Option<&str>) -> Result<Value, String> {
    audit_triage_report_with_profile(project, limit, scan_mode, false)
}

/// 统一分诊报告的复核口径入口（`reviewed_profile=true` 时把人工审阅确认 / 本地动态验证的链
/// 作为独立 P1 口径，不改写 evidence.tier / confirmed_by_engine / 默认报告）。
pub fn audit_triage_report_with_profile(project: &Path, limit: usize, scan_mode: Option<&str>, reviewed_profile: bool) -> Result<Value, String> {
    // --scan 时上限放宽到 800（默认 400；limit=0 仍 200），因为 scan 档会加数百条 leads，
    // 否则低严重度的真实污点命中（如 RuoYi Log Injection low / AsyncFactory:120）会被截断。
    let cap = if limit == 0 { 200usize } else if scan_mode.map(|s| !s.trim().is_empty()).unwrap_or(false) { limit.clamp(1, 800) } else { limit.clamp(1, 400) };
    // ── 1) 覆盖/鉴权事实（audit_bundle 同一份端点表） ─────────────────────
    let bundle = super::audit_bundle(project)?;
    let cov = &bundle["coverage"];
    let method_routes = cov["method_routes"].as_u64().unwrap_or(0);
    let by_verdict = cov["by_verdict"].clone();
    let covered = by_verdict["covered_by_global_config"].as_u64().unwrap_or(0);
    let permitted = by_verdict["permitted_by_global_config"].as_u64().unwrap_or(0);
    let unknown = by_verdict["coverage_unknown"].as_u64().unwrap_or(0)
        + by_verdict["framework_not_modeled"].as_u64().unwrap_or(0)
        + by_verdict["ambiguous_across_chains"].as_u64().unwrap_or(0);

    // ── 2) 缺权限注解事实面（authz permission_candidates；limit=0 全量） ────
    let authz = super::authz::authz_candidates_report(project, 0)?;
    let perm = authz.get("permission_candidates").cloned().unwrap_or(Value::Null);
    let perm_items = perm["items"].as_array().cloned().unwrap_or_default();
    let perm_by_class = perm["by_classification"].clone();
    let perm_by_cov = perm["by_coverage"].clone();
    let perm_total = perm["total_hits"].as_u64().unwrap_or(0);

    // ── 3) 模板/前端 sink 证据面（ui；limit=0 全量） ────────────────────────
    let ui = super::ui_sinks::ui_candidates_report(project, 0)?;
    let ui_items = ui["items"].as_array().cloned().unwrap_or_default();
    let ui_total = ui["candidates"].as_u64().unwrap_or(0);

    // ── 4) 候选链（chain；limit=0 全部） ────────────────────────────────────
    let chain_report = super::chain_candidates_report(project, 0, None, None, None, true, None)?;
    let chains = chain_report["chains"].as_array().cloned().unwrap_or_default();
    let chain_funnel = chain_report["funnel"].clone();
    // 模板→控制器视图渲染链接（ui 模板候选的 HTTP 入口线索；ui 循环直接挂到候选上）。
    let template_links = template_render_links(project);
    // 反向索引：路由 → 该路由 handler 渲染的模板上的 XSS 证据（供 permission lead 互指）。
    // 只收 kind==xss；tier 用于区分结构性 vs heuristic。键为 route（不含 method；同 path 的 GET/POST 共享表现）。
    let mut route_to_xss_templates: std::collections::BTreeMap<String, Vec<Value>> = std::collections::BTreeMap::new();
    for it in ui_items.iter() {
        if it["kind"].as_str() != Some("xss") {
            continue;
        }
        let file = it["file"].as_str().unwrap_or("");
        let Some(links) = template_links.get(file) else { continue };
        for l in links {
            let route = l["route"].as_str().unwrap_or("").to_string();
            if route.is_empty() {
                continue;
            }
            route_to_xss_templates.entry(route).or_default().push(json!({
                "template": file,
                "line": it["line"].clone(),
                "sink": it["sink"].clone(),
                "context": it["context"].clone(),
                "tier": it["evidence"]["tier"].clone(),
                "expr": truncate_str(it["expr"].as_str().unwrap_or(""), 100),
            }));
        }
    }

    // ── 4b) 配置事实（xss.excludes / csrf / druid statView / springdoc 开关） ──
    let config_facts = super::config_facts::project_config_facts(project);
    let cfg_xss_enabled = config_facts["summary"]["xss_enabled"].as_str() == Some("true");
    let cfg_xss_excludes = config_facts["summary"]["xss_excludes"]["value"].as_str().unwrap_or("").to_string();
    let cfg_druid_enabled = config_facts["summary"]["druid_stat_view_enabled"]["value"].as_str() == Some("true");
    let cfg_springdoc_enabled = config_facts["summary"]["springdoc_swagger_enabled"]["value"].as_str() == Some("true");
    let cfg_csrf_disabled = config_facts["summary"]["csrf_enabled"].as_str() == Some("false");
    let cfg_demo_enabled = config_facts["summary"]["demo_enabled"]["value"].as_str() == Some("true");
    let cfg_demo_file = config_facts["summary"]["demo_enabled"]["file"].as_str().unwrap_or("").to_string();
    let cfg_demo_line = config_facts["summary"]["demo_enabled"]["line"].as_u64().unwrap_or(0);

    // ── 5) 待看条目汇总 ─────────────────────────────────────────────────────
    // 排序口径（2026-12-20 调整，依据 b25/b26 实测）：
    //  · P1 = 真实发现级：ui 非转义强汇（th:utext 等）、confirmed 链、scan critical/high、缺注解里“未覆盖且无注解”；
    //  · P2 = 结构性线索：缺注解其他分桶、structural/heuristic ui、带入口的链（含 killed 的仅作线索）、scan medium；
    //  · P3 = 弱线索/仅事实：无入口链、scan low/info。
    // 注意：RuoYi 的缺注解 152 条里 147 条属于“仅全局门覆盖、无方法级注解”（covered_by_global_config_no_annotation），
    // 若都放 P2，会把真正的结构性候选（如 onerror 拼接）挤到返回上限之外 → 因此这些分桶降 P3；
    // 只有真正未覆盖且无注解/注解无消费者才升 P1。显式放行（permitAll/anon）也降 P3。
    let mut leads: Vec<Value> = Vec::new();
    for it in perm_items.iter() {
        let class = it["classification"].as_str().unwrap_or("");
        let peer = it["file_has_peer_annotations"].as_bool().unwrap_or(false);
        let peers = it["same_file_auth_annotations"].as_u64().unwrap_or(0);
        // 类内不对称：同一控制器里别的方法带权限注解而本方法没有 → 升一档（事实标注，不是结论）。
        let mut p = match class {
            "no_global_guard_no_annotation" | "annotation_without_consumer" => 1u8,
            "covered_by_global_config_no_annotation" if peer => 2u8,
            _ if peer && class != "explicitly_permitted_no_annotation" => 2u8,
            _ => 3u8,
        };
        let method = it["http_method"].as_str().unwrap_or("ANY");
        let route = it["route"].as_str().unwrap_or("");
        let cfile = it["file"].as_str().unwrap_or("");
        // 事实联动：该端点是否落在“启用中的 Druid 监控台”路径上（配置事实 → 权限事实）。
        let is_druid_route = cfg_druid_enabled && (route == "/druid/*" || route == "/druid" || route.starts_with("/druid/"));
        // API 文档端点（springdoc/swagger 自动注册）与配置开关互指；这些是低危信息暴露事实，保持 P3。
        let is_api_doc = is_api_doc_route(route);
        // 演示/测试控制器：全文件无任何权限注解、且路径/命名属 demo/test → 作为单独一类事实（P2），
        // 与“生产控制器缺细节权限”区分开（RuoYi /test/user/** 之类）。
        // 注意（b36 实测）：演示/测试控制器不能升 P2——RuoYi 有 92 个 demo 端点，
        // 会把 26 条类内不对称 permission 与 28 条 ui structural 一起挤出首屏；保持 P3，
        // 仅用下方 authz_category 汇总 lead 单独呈现该类事实。
        let demo_ctrl = !peer && is_demo_or_test_controller_file(cfile);
        let state_changing = is_state_changing_method(method);
        let mut config_refs: Vec<&str> = Vec::new();
        if is_druid_route { config_refs.push("druid_console_enabled"); }
        if is_api_doc && cfg_springdoc_enabled { config_refs.push("springdoc_swagger_enabled"); }
        if state_changing && cfg_csrf_disabled { config_refs.push("csrf_disabled_by_config"); }
        if demo_ctrl { config_refs.push("demo_test_controller_no_annotations"); }
        // 反向互指：该路由 handler 渲染的模板上有结构性 XSS 候选（ui 证据面）→ 这个“仅全局门覆盖、无方法级注解”的
        // 路由就是那类模板的输出入口：缺细粒度权限 + 模板非转义输出 + （若在 xss.excludes 内）过滤器不覆盖，三者相接。
        let rendered_xss: Vec<Value> = route_to_xss_templates.get(route).cloned().unwrap_or_default();
        let strong_rendered: Vec<Value> = rendered_xss.iter().filter(|t| t["tier"].as_str() == Some("structural")).cloned().collect();
        let renders_xss_template = !strong_rendered.is_empty();
        if renders_xss_template && !config_refs.contains(&"xss_filter_excludes_path") {
            // 仅当该模板命中 xss.excludes 时再加配置互指（与 ui lead 同口径）。
            let excluded_any = strong_rendered.iter().any(|t| {
                let tf = t["template"].as_str().unwrap_or("");
                cfg_xss_enabled && xss_excludes_match(&cfg_xss_excludes, tf, false)
            });
            if excluded_any { config_refs.push("xss_filter_excludes_path"); }
        }
        leads.push(json!({
            "priority": priority_label(p),
            "priority_rank": p,
            "source": "permission",
            "evidence_class": "fact",
            "kind": "missing_permission_annotation",
            "config_refs": json!(config_refs),
            // 该路由（经 render_links 启发式）渲染的模板上的结构性 XSS 候选（反向互指；无则空数组）。
            "renders_xss_template": renders_xss_template,
            "rendered_xss_templates": strong_rendered.clone(),
            "rendered_xss_template_count": strong_rendered.len(),
            "druid_console_route": is_druid_route,
            "api_doc_route": is_api_doc,
            "state_changing": state_changing,
            "csrf_off_applies": state_changing && cfg_csrf_disabled,
            "demo_or_test_controller": demo_ctrl,
            "file": it["file"].clone(),
            "line": it["line"].clone(),
            "handler": it["handler"].clone(),
            "handler_line": it["handler_line"].clone(),
            "route": it["route"].clone(),
            "method": it["http_method"].clone(),
            "fact": format!("{class} · annotation_state={} · global_coverage={}{}", it["annotation_state"].as_str().unwrap_or("unknown"), it["global_coverage"].as_str().unwrap_or("unknown"), if peer { format!(" · 同文件另有 {peers} 处权限注解（类内不对称）") } else { String::new() }),
            "why": if is_druid_route {
                "Druid StatViewServlet 端点（配置 statViewServlet.enabled=true）仅靠全局门覆盖、无方法级权限注解；结合 druid_console_enabled 事实（login-username/allow 空）核对是否任意登录用户可达"
            } else if is_api_doc {
                "API 文档端点（springdoc/swagger 由依赖自动注册）：仅靠全局门覆盖、无方法级权限注解；结合 springdoc_swagger_enabled 事实核对是否仅登录级可达"
            } else if demo_ctrl {
                "演示/测试控制器（路径或类名含 demo/test）且全文件无任何权限注解：生产环境默认随包发布时通常仅需登录（演示代码，按加固/设计遗留处理，不是生产权限遗漏）"
            } else { match class {
                "no_global_guard_no_annotation" => "未覆盖且方法级无生效权限注解（最高优先核对）",
                "annotation_without_consumer" => "方法上有注解但全仓未找到生效消费者（注解可能是装饰）",
                "covered_by_global_config_no_annotation" if peer => "仅靠全局门覆盖、无方法级权限注解；但同一控制器其它方法带权限注解（类内不对称，优先核对）",
                "covered_by_global_config_no_annotation" => "仅靠全局门覆盖、无方法级权限注解（缺细粒度权限线索，不是未鉴权）",
                "explicitly_permitted_no_annotation" => "全局配置显式放行（permitAll/anon），无方法级注解",
                _ => "缺权限注解的事实线索",
            } },
            "file_has_peer_annotations": peer,
            "same_file_auth_annotations": peers,
            "xref_hint": if renders_xss_template { format!("该路由渲染的模板有 {} 条结构性 XSS 候选（见 rendered_xss_templates / ui render_links）；结合缺方法级权限注解一起核对写侧权限与输出转义", strong_rendered.len()) } else { String::new() },
            "refute": format!("ctx-audit explain-route . {route} --method {method}"),
            "evidence": it["evidence"].clone(),
            "classification": it["classification"].clone(),
        }));
    }
    for it in ui_items.iter() {
        let tier = it["evidence"]["tier"].as_str().unwrap_or("heuristic");
        let kind = it["kind"].as_str().unwrap_or("");
        let sink = it["sink"].as_str().unwrap_or("");
        // UI 排序：只把“非转义输出型”强汇（th:utext / v-html / dangerouslySetInnerHTML 等）放 P1；
        // `.html(`、事件属性、动态 th:href 等混有大量字面量/静态绑定假阳性，降 P2/P3，
        // 让真实模板 XSS（如 notice/view.html:48 的 th:utext）排在 P1 前列。
        let context = it["context"].as_str().unwrap_or("");
        // 强汇（非转义输出）：模板/前端固有 sink。但 `innerHTML`/`outerHTML` 在 .js 的常量/库式
        // 拼接（如 resize-tabs.js:1 的 outerHTML 属性赋值）会抢 P1：JS 上下文的 innerHTML/outerHTML
        // 仅在带 `+`/插值/数据引用时才视为强（RuoYi b45 实测 resize-tabs.js:1 抢 T001 的教训）。
        let strong_xss_sink = match sink {
            "th:utext" | "v-html" | "dangerouslySetInnerHTML" | "[innerHTML]" | "ng-bind-html" | "{@html" | "|safe" => true,
            "innerHTML" | "outerHTML" => {
                let expr = it["expr"].as_str().unwrap_or("");
                // 脚本区（.js）的 innerHTML/outerHTML：仅当表达式显示“动态数据/拼接”信号（`+`、`${`、row./data./item./result./value/变量名）才进 P1；
                // 否则（纯字面量、库函数里的表达式片段如 resize-tabs.js 的 `h.$dropdown.find(`）降 P2。
                // 模板区（.html/.vue）仍按原有规则视为强汇。
                if context != "script" { true } else {
                    expr.contains('+') || expr.contains("${") || expr.contains("row.") || expr.contains("data.") || expr.contains("item.") || expr.contains("result.") || expr.contains("value") || expr.contains("var ") || expr.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false)
                }
            }
            // js_sprintf_html / js_attr_concat：新捕获的 JS 模板拼接族（RY-04 形态），但 RuoYi 实测
            // 结构性 20 条会把两条真实 XSS 挤出首屏（b50：view.html:48→T010、notice.html:111→T009）。
            // 统一留在 P2（structural），待人工/证据进一步收敛；P1 只留“已确认口径”的强形态。
            // RY-03：动态 URL 绑定（th:href/th:src/html_attr_concat）引用 url/target 字段且无 scheme 白名单 →
            // 文件级 escapeHtml 弱守卫不改变协议 → 结构性（ui 侧已升 structural）；triage P1 仅对“表达式为 URL 字段直绑”
            // 的 structural 放 P1，其余（如静态形象/验证码）保持 P2/P3。
            "th:href" | "th:src" | ":href" | ":src" | "html_attr_concat" if it["url_scheme_unbounded"].as_bool() == Some(true) && tier == "structural" => true,
            "sprintf" | "attr_concat" => false,
            "onclick" | "onerror" if context == "js_string_concat" => {
                // JS 字符串拼接内联事件（RY-02 形态）：只有引用“文本型字段”（title/name/content/msg 等）才算
                // 可逃逸引号的高风险形态 → P1；`row.userId`/`row.noticeId` 这类数值 id 拼接是 RuoYi
                // 全站模板的常态（b46 实测 53 条 P1，把 view.html:48 挤到 T022），降 P2。
                let expr = it["expr"].as_str().unwrap_or("");
                let text_field = ["Title", "title", "Content", "content", "Message", "message", "msg", "remark", "Remark", "memo", "info"]
                    .iter()
                    .any(|t| expr.contains(t));
                let name_field = (expr.contains("Name") || expr.contains("name"))
                    && !expr.contains("tableName") && !expr.contains("columnName") && !expr.contains("fieldName");
                text_field || name_field
            }
            _ => false,
        };
        let p = if tier == "confirmed" {
            1u8
        } else if kind == "xss" && strong_xss_sink && tier == "structural" {
            1u8
        } else if tier == "structural" {
            2u8
        } else {
            3u8
        };
        let file = it["file"].as_str().unwrap_or("");
        let line = it["line"].as_u64().unwrap_or(0);
        // 事实联动：该模板是否落在 xss.excludes 排除路径内（过滤器不覆盖 ⇒ 存储型 XSS 前提成立）。
        let xss_excluded = cfg_xss_enabled && kind == "xss" && xss_excludes_match(&cfg_xss_excludes, file, false);
        // 模板→路由渲染链接（仅模板文件命中时存在）：把 ui 模板 XSS 候选挂到可能渲染它的控制器入口上。
        let render_links: Vec<Value> = if kind == "xss" { template_links.get(file).cloned().unwrap_or_default() } else { Vec::new() };
        // 渲染入口的鉴权缺口：链接路由中 annotation_state=absent 的条数（无方法级生效权限注解）。
        let render_auth_gap_count = render_links.iter().filter(|l| l["auth_gap"].as_bool() == Some(true)).count();
        leads.push(json!({
            "priority": priority_label(p),
            "priority_rank": p,
            "source": "ui",
            "evidence_class": "lead",
            "kind": kind,
            "file": it["file"].clone(),
            "line": it["line"].clone(),
            "sink": it["sink"].clone(),
            "context": it["context"].clone(),
            "expr": truncate_str(it["expr"].as_str().unwrap_or(""), 140),
            // url_binding：动态 URL 绑定（th:href/th:src/:href 等）。若表达式引用 url/target/redirect/link 等字段
            // 且未见 scheme 白名单校验（http/https/javascript: 判定、startsWith、URL 解析等）→ 标注潜在 scheme 注入（javascript:/data:）。
            "url_scheme_unbounded": it["url_scheme_unbounded"].as_bool().unwrap_or(false),
            "url_scheme_control_unproven": if kind == "url_binding" { let e = it["expr"].as_str().unwrap_or(""); let url_field = ["url", "Url", "target", "href", "src", "link", "Link", "redirect"].iter().any(|k| e.contains(k)); let scheme_guard = ["startsWith", "http://", "https://", "new URL", "URL(", "isSafeUrl", "sanitizeUrl", "allowSchemes"].iter().any(|k| e.contains(k)); url_field && !scheme_guard } else { false },
            "xss_filter_excluded": xss_excluded,
            // 模板 XSS 的入口线索：可能渲染该模板的控制器路由（启发式链接，见 template_render_links）。
            // 空数组=未找到（动态视图名/非控制器渲染/模板不在 controller 视图目录）。
            "render_links": render_links.clone(),
            "render_link_count": render_links.len(),
            // 渲染该模板的路由里，有多少条 annotation_state=absent（无方法级生效权限注解）：
            // 缺细粒度权限 + 模板非转义输出（+ 若命中 xss.excludes）→ 三者互指的第一手线索（启发式链接）。
            "render_links_auth_gap_count": render_auth_gap_count,
            "config_refs": if xss_excluded { json!(["xss_filter_excludes_path"]) } else { json!([]) },
            "fact": if xss_excluded {
                format!("tier={tier} · kill={} · guard={} · xss.enabled=true 且该文件在 xss.excludes({}) 内（过滤器不覆盖）", it["evidence"]["killed_at"].as_str().unwrap_or("null"), it["guard"]["kind"].as_str().unwrap_or("none"), cfg_xss_excludes)
            } else {
                format!("tier={tier} · kill={} · guard={}", it["evidence"]["killed_at"].as_str().unwrap_or("null"), it["guard"]["kind"].as_str().unwrap_or("none"))
            },
            "why": if kind == "xss" && strong_xss_sink && xss_excluded {
                "非转义输出型强汇 + 该模板在 xss.excludes 排除路径内：XSS 过滤器不覆盖，优先核对数据来源与写入权限"
            } else if kind == "xss" && strong_xss_sink && context == "js_string_concat" {
                "JS 字符串拼接内联事件处理器（onclick/onerror）且表达式引用行数据：拼接引号可逃逸 → XSS（需人工确认字段来源/转义）"
            } else if kind == "xss" && strong_xss_sink && context == "js_sprintf_html" {
                "JS sprintf/format 把数据填入 HTML 标签（%s 占位）：不做 HTML 转义 → 结构性 XSS（RY-04 形态，需人工确认字段来源/转义）"
            } else if kind == "xss" && strong_xss_sink && context == "js_attr_concat" {
                "JS 属性值拼接（class/css/href 等）且 RHS 引用数据：可闭合属性逃逸 → 属性注入 XSS（需人工确认字段来源/转义）"
            } else if kind == "url_binding" {
                if it["url_scheme_unbounded"].as_bool() == Some(true) && tier == "structural" {
                    "动态 URL 绑定引用 url/target 类字段且未见协议白名单：文件级 escapeHtml 只做 HTML 转义、不改变 javascript:/data: 协议（结构性 URL scheme 注入候选）"
                } else if context == "js_html_attr_concat" {
                    "JS 拼接 HTML 属性值（iframe src/href 等）且属性值来自拼接变量：可闭合引号注入属性 → 需核对 URL 来源与协议白名单（javascript:/data:）"
                } else {
                    "动态 URL 绑定（th:href/th:src/:href 等）：需核对 URL 是否来自可写数据且未做协议白名单（javascript:/data: 可执行脚本）；模板引擎对链接表达式的转义/拦截因版本而异"
                }
            } else if kind == "xss" && strong_xss_sink {
                "非转义输出型强汇（th:utext/v-html 等）：模板不会自动转义，优先核对数据来源与写入权限"
            } else if kind == "xss" && context == "js_sprintf_html" {
                "JS sprintf/format 把数据填入 HTML 标签（%s 占位）：未做 HTML 转义。P2 结构性候选（RuoYi 同类 20+ 条，需人工确认字段是否文本类/可被低权写入；RY-04 的 ry-ui.js:547 即此类）"
            } else if kind == "xss" && context == "js_attr_concat" {
                "JS 属性值拼接（class/css/href 等）且 RHS 引用数据：可闭合属性逃逸。P2 结构性候选（需人工确认字段来源/转义；RY-04 的 listClass 拼接即此类）"
            } else {
                "模板/前端 sink 未命中表达式内强守卫；该族假阳性较多，需人工确认表达式是否为动态绑定与可达"
            },
            "refute": format!("ctx-audit ui . --limit 0  # then sed -n '{line},{}p' {file}", line + 12),
            "evidence": it["evidence"].clone(),
        }));
    }
    for c in chains.iter() {
        let ev = &c["evidence"];
        let tier = ev["tier"].as_str().unwrap_or(c["tier"].as_str().unwrap_or("heuristic"));
        let killed = ev["killed_at"].as_str().unwrap_or("");
        let entry = &c["entry"];
        let route = entry["route"].as_str().unwrap_or("");
        let has_entry = !route.is_empty();
        // 模板桥接链的渲染关系仅是启发式链接（evidence.tier=heuristic），不是调用图证据：
        // 降为 P3 弱线索，避免 89 条桥接候选挤占默认窗口里的 native P2 / P3 证据；链候选总数与 tier 不变。
        let template_bridge = ev["template_chain"].as_bool() == Some(true);
        let reviewed_ok = c["reviewed_confirmed"].as_bool() == Some(true);
        let dynamic_ok = c["dynamic_verified"].as_bool() == Some(true);
        let mut p = match (tier, has_entry) {
            ("confirmed", _) => 1u8,
            (_, _) if template_bridge => 3u8,
            ("structural", true) => 2u8,
            (_, true) => 2u8,
            _ => 3u8,
        };
        // 复核口径（opt-in）：人工审阅确认 / 白名单本地 fixture 动态验证的链在显式开启时按 P1 排；
        // 这是独立口径，不改写 evidence.tier/killed_at/score/confirmed_by_engine。
        let reviewed_promoted = reviewed_profile && (reviewed_ok || dynamic_ok);
        if reviewed_promoted { p = 1u8; }
        let chain_id = c["chain_id"].as_str().unwrap_or("");
        let interproc_gap: Option<String> = if is_interproc_summary_proof(&c["controllability_proof"]) {
            if killed == "control" { Some("跨函数摘要控制证据未能到达 sink 的可注入实参（见 controllability_rejection）".to_string()) } else { None }
        } else if c["controllability_rejection"].is_object() {
            let reason = c["controllability_rejection"]["reason"].as_str().unwrap_or("");
            let detail = c["controllability_rejection"]["detail"].as_str().unwrap_or("");
            Some(format!("跨函数函数摘要未成立：{}（{}）；{}；controllability_rejection.detail={}", interproc_rejection_label(reason), reason, chain_missing_hint(if killed.is_empty() { "control" } else { killed }), detail))
        } else { None };
        let mut lead = json!({
            "priority": priority_label(p),
            "priority_rank": p,
            "source": "chain",
            "evidence_class": "lead",
            "kind": c["sink"]["kind"].clone(),
            "chain_id": c["chain_id"].clone(),
            "file": c["sink"]["file"].clone(),
            "line": c["sink"]["line"].clone(),
            "route": c["entry"]["route"].clone(),
            "method": c["entry"]["method"].clone(),
            "tier": tier,
            "killed_at": ev["killed_at"].clone(),
            "passed": ev["passed"].clone(),
            "controllability": c["controllability"].clone(),
            "controllability_basis": c["controllability_basis"].clone(),
            "controllability_proof": c["controllability_proof"].clone(),
            "controllability_rejection": c["controllability_rejection"].clone(),
            "score": c["score"].clone(),
            "fact": format!("tier={tier} · killed_at={killed} · entry_auth={} · ctrl={}", entry["auth"].as_str().unwrap_or("unknown"), c["controllability"].as_str().unwrap_or("unknown")),
            "why": if ev["template_chain"].as_bool() == Some(true) { "模板结构性 XSS 候选经控制器视图名字面量启发式挂到入口，但未证明该路由实际渲染模板，也未建模模板数据流/参数级可控性（heuristic 候选，不是 confirmed）" } else if killed.is_empty() { "通过漏斗全部检查，未在某一级被淘汰（仍需人工/动态确认）" } else { "到达候选清单但在漏斗中被淘汰：仅作排序参考，不要当发现" },
            // 距 confirmed 缺什么（按 killed_at / 证据字段）；让读者知道“升档还差哪一步”而不是只看 tier。
            // 模板桥接链的 tier 固定为 heuristic；先给桥接专用缺口说明，其余沿用严格参数级 proof 门。
            "missing_for_confirmed": if ev["template_chain"].as_bool() == Some(true) {
                "仅启发式模板渲染链接：尚未证明该入口实际渲染此模板，也未建模模板数据流与外部可控性；需参数级 def-use 或更强证据并人工复核".to_string()
            } else if tier == "confirmed" && !c["controllability_proof"].is_null() {
                "无（严格证据级已通过；仍需人工/动态终验）".to_string()
            } else if is_interproc_summary_proof(&c["controllability_proof"]) {
                if killed.is_empty() {
                    "已通过证据漏斗并取得跨函数函数摘要控制证据（controllability_proof.kind=interproc_request_param_summary，confirmation_eligible=false）：摘要沿既有名字级调用图组合，仅对 Java 同 arity 重载按调用点静态类型做有限唯一消歧、不做完整类型系统/别名/对象建模，不足以 confirmed；仍需同函数严格证明或人工/动态复核".to_string()
                } else if killed == "control" {
                    interproc_gap.clone().unwrap_or_default()
                } else {
                    chain_missing_hint(killed).to_string()
                }
            } else if c["controllability_rejection"].is_object() {
                interproc_gap.clone().unwrap_or_else(|| chain_missing_hint(if killed.is_empty() { "control" } else { killed }).to_string())
            } else if killed.is_empty() && c["controllability_proof"].is_null() {
                chain_missing_hint("proof").to_string()
            } else if killed.is_empty() {
                chain_missing_hint("").to_string()
            } else {
                chain_missing_hint(killed).to_string()
            },
            "tier_basis": ev["tier_basis"].clone(),
            "symbol_resolution": ev["symbol_resolution"].clone(),
            "entry_kind": entry["entry_kind"].clone(),
            "entry_is_callback": entry["route"].as_str().map(|r| r.starts_with("callback:")).unwrap_or(false),
            "refute": format!("ctx-audit chain . --id {chain_id}"),
            "evidence": ev.clone(),
            "entry_auth_annotation": entry["entry_auth_annotation"].clone(),
            "template_xss_candidate": ev["template_chain"].as_bool() == Some(true),
            "template_render": if ev["template_chain"].as_bool() == Some(true) {
                json!({
                    "ui_file": c["template_render"]["ui_candidate"]["file"].clone(),
                    "ui_line": c["template_render"]["ui_candidate"]["line"].clone(),
                    "ui_sink": c["template_render"]["ui_candidate"]["sink"].clone(),
                    "ui_context": c["template_render"]["ui_candidate"]["context"].clone(),
                    "ui_expr": c["template_render"]["ui_candidate"]["expr"].clone(),
                    "ui_tier": c["template_render"]["ui_candidate"]["evidence"]["tier"].clone(),
                    "render_link": c["template_render"]["render_link"].clone(),
                    "basis": "handler_window_view_literal",
                    "confidence": "heuristic",
                    "note": "启发式渲染归属；仅作链层候选线索，不是调用图/数据流证明"
                })
            } else { Value::Null },
            // 模板侧数据流与写侧来源模型（template-dataflow/v1）：启发式静态证据，挂在桥接 lead 上，
            // 明确 establishes_confirmed=false / verdict_effect=none，绝不参与 tier/优先级/truth 口径。
            "template_dataflow": if ev["template_chain"].as_bool() == Some(true) {
                c["template_dataflow"].clone()
            } else { Value::Null },
            "template_dataflow_summary": if ev["template_chain"].as_bool() == Some(true) {
                c["template_dataflow"]["summary"].clone()
            } else { Value::Null },
        });
        // 人工/动态复核通道：三个独立布尔（不做成 tier=confirmed，不影响 priority/排序）。
        // 在 json! 宏之外补齐，避免巨型字面量触发宏递归上限。
        if let Some(o) = lead.as_object_mut() {
            o.insert("confirmed_by_engine".to_string(), json!(c["confirmed_by_engine"].as_bool().unwrap_or(false)));
            o.insert("reviewed_confirmed".to_string(), json!(c["reviewed_confirmed"].as_bool().unwrap_or(false)));
            o.insert("dynamic_verified".to_string(), json!(c["dynamic_verified"].as_bool().unwrap_or(false)));
            o.insert("review".to_string(), c.get("review").cloned().unwrap_or(Value::Null));
            if reviewed_profile {
                o.insert("reviewed_profile_enabled".to_string(), json!(true));
                o.insert("reviewed_profile_promoted".to_string(), json!(reviewed_promoted));
                if reviewed_promoted {
                    o.insert("base_priority".to_string(), json!(priority_label(match (tier, has_entry) { ("confirmed", _) => 1u8, (_, _) if template_bridge => 3u8, ("structural", true) => 2u8, (_, true) => 2u8, _ => 3u8 })));
                    o.insert("priority_basis".to_string(), json!(if dynamic_ok { "reviewed_profile:dynamic_verified(local_whitelisted_fixture)" } else { "reviewed_profile:reviewed_confirmed(human_review_declaration)" }));
                }
            }
        }
        leads.push(lead);
    }

    // ── 5b) 配置事实 → leads（只报读到的开关；P2 配置事实，不是漏洞结论） ────
    {
        let summary = &config_facts["summary"];
        // 反向引用：把受该配置事实影响/关联的 ui/permission leads 标出来（证据↔事实互指）。
        let linked_xss: Vec<Value> = leads
            .iter()
            .filter(|l| l["xss_filter_excluded"].as_bool() == Some(true))
            .map(|l| json!({"source": l["source"], "file": l["file"], "line": l["line"], "kind": l["kind"], "sink": l["sink"]}))
            .collect();
        let linked_druid: Vec<Value> = leads
            .iter()
            .filter(|l| l["druid_console_route"].as_bool() == Some(true))
            .map(|l| json!({"source": l["source"], "route": l["route"], "method": l["method"], "file": l["file"], "line": l["line"], "classification": l["classification"]}))
            .collect();
        let linked_api_docs: Vec<Value> = leads
            .iter()
            .filter(|l| l["api_doc_route"].as_bool() == Some(true))
            .map(|l| json!({"source": l["source"], "route": l["route"], "method": l["method"], "file": l["file"], "line": l["line"], "classification": l["classification"], "priority": l["priority"]}))
            .collect();
        let linked_csrf_state: Vec<Value> = leads
            .iter()
            .filter(|l| l["csrf_off_applies"].as_bool() == Some(true))
            .map(|l| json!({"source": l["source"], "route": l["route"], "method": l["method"], "file": l["file"], "line": l["line"], "classification": l["classification"], "priority": l["priority"]}))
            .collect();
        let linked_demo: Vec<Value> = leads
            .iter()
            .filter(|l| l["demo_or_test_controller"].as_bool() == Some(true))
            .map(|l| json!({"source": l["source"], "route": l["route"], "method": l["method"], "file": l["file"], "line": l["line"], "handler": l["handler"], "priority": l["priority"]}))
            .collect();
        let cfg_file = |key: &str| -> (String, u64) {
            let v = &summary[key];
            (v["file"].as_str().unwrap_or("").to_string(), v["line"].as_u64().unwrap_or(0))
        };
        if summary["xss_enabled"].as_str() == Some("true") {
            if let Some(ex) = summary["xss_excludes"].as_object() {
                let ex_file = ex.get("file").and_then(|v| v.as_str()).unwrap_or("");
                let ex_line = ex.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
                let ex_val = ex.get("value").and_then(|v| v.as_str()).unwrap_or("");
                leads.push(json!({
                    "priority": "P2", "priority_rank": 2u8, "source": "config", "evidence_class": "fact",
                    "kind": "xss_filter_excludes_path",
                    "file": ex_file, "line": ex_line,
                    "fact": format!("xss.enabled=true 但 excludes={ex_val}（这些路径不过 XSS 过滤器）"),
                    "linked_leads": linked_xss.clone(),
                    "linked_count": linked_xss.len(),
                    "why": if linked_xss.is_empty() {
                        "XSS 过滤器排除路径是存储型 XSS 的可达前提：当前未发现匹配的强汇/模板线索，仍须结合被排除路径上的输出点人工核对"
                    } else {
                        "XSS 过滤器排除路径是存储型 XSS 的可达前提：已关联到同路径下的 ui 候选（见 linked_leads），优先核对数据来源与写入权限"
                    },
                    "refute": format!("sed -n '{ex_line},{}p' {ex_file}", ex_line + 8),
                }));
            }
        }
        if summary["csrf_enabled"].as_str() == Some("false") {
            // csrf.enabled 这一项只存了值，没有 file/line；从 items 里找
            if let Some(it) = config_facts["items"].as_array().and_then(|a| a.iter().find(|x| x["path"].as_str().map(|p| p.to_ascii_lowercase().ends_with("csrf.enabled")).unwrap_or(false))) {
                leads.push(json!({
                    "priority": "P2", "priority_rank": 2u8, "source": "config", "evidence_class": "fact",
                    "kind": "csrf_disabled_by_config",
                    "file": it["file"].clone(), "line": it["line"].clone(),
                    "fact": format!("csrf.enabled=false（CSRF 防护未启用）；端点表中状态修改型（POST/PUT/DELETE/PATCH）且缺方法级权限注解的端点 {} 条", linked_csrf_state.len()),
                    "linked_leads": linked_csrf_state.clone(),
                    "linked_count": linked_csrf_state.len(),
                    "why": if linked_csrf_state.is_empty() {
                        "配置事实：状态修改型端点可能缺少 CSRF 防护；端点表中未找到匹配的状态修改型待核端点（可能已注解或未登记），仍须结合实际部署核对"
                    } else {
                        "配置事实：状态修改型（POST/PUT/DELETE/PATCH）且缺方法级权限注解的端点见 linked_leads（仅全局门或放行）；CSRF 关闭时这些端点是否依赖其它防护须人工核对（不单独构成漏洞）"
                    },
                    "refute": format!("ctx-audit triage . --limit 0  # see facts.config"),
                }));
            }
        }
        if summary["druid_stat_view_enabled"]["value"].as_str() == Some("true") {
            let (f, l) = cfg_file("druid_stat_view_enabled");
            let user = summary["druid_login_username"]["value"].as_str().unwrap_or("");
            let allow = summary["druid_allow"]["value"].as_str().unwrap_or("");
            leads.push(json!({
                "priority": "P2", "priority_rank": 2u8, "source": "config", "evidence_class": "fact",
                "kind": "druid_console_enabled",
                "file": f, "line": l,
                "fact": format!("statViewServlet.enabled=true · login-username={user} · allow={}（空=允许所有访问）", if allow.is_empty() { "<空>" } else { allow }),
                "linked_leads": linked_druid.clone(),
                "linked_count": linked_druid.len(),
                "why": if linked_druid.is_empty() {
                    "Druid 监控台启用且 allow 为空：若全局门只到登录级，任意登录用户可达 /druid/*（配置事实，未在端点表找到 /druid/* 记录，需确认登记来源）"
                } else {
                    "Druid 监控台启用且 allow 为空，且端点表有 /druid/* 记录（仅全局门覆盖/无方法级注解，见 linked_leads）：若全局门只到登录级，任意登录用户可达"
                },
                "refute": format!("ctx-audit explain-route . /druid/*"),
            }));
        }
        if summary["demo_enabled"]["value"].as_str() == Some("true") {
            let (f, l) = cfg_file("demo_enabled");
            leads.push(json!({
                "priority": "P3", "priority_rank": 3u8, "source": "config", "evidence_class": "fact",
                "kind": "demo_enabled",
                "file": f, "line": l,
                "fact": "demoEnabled=true（演示开关打开，随包发布）",
                "linked_leads": linked_demo.clone(),
                "linked_count": linked_demo.len(),
                "why": if linked_demo.is_empty() {
                    "配置事实：demoEnabled=true（演示功能开启）；未发现全文件无注解的 demo/test 控制器（可能已移除或命名不同）"
                } else {
                    "配置事实：demoEnabled=true 且有全文件无权限注解的演示/测试控制器（见 linked_leads，如 /test/user/**）：生产环境保持开启时通常仅需登录即可访问（加固/设计遗留）"
                },
                "refute": format!("sed -n '{l},{}p' {f}", l + 4),
            }));
        }
        if summary["springdoc_swagger_enabled"]["value"].as_str() == Some("true") {
            let (f, l) = cfg_file("springdoc_swagger_enabled");
            leads.push(json!({
                "priority": "P3", "priority_rank": 3u8, "source": "config", "evidence_class": "fact",
                "kind": "springdoc_swagger_enabled",
                "file": f, "line": l,
                "fact": format!("springdoc.swagger-ui.enabled=true（API 文档/UI 启用）；端点表中 API 文档端点 {} 条", linked_api_docs.len()),
                "linked_leads": linked_api_docs.clone(),
                "linked_count": linked_api_docs.len(),
                "why": if linked_api_docs.is_empty() {
                    "配置事实：API 文档端点由依赖自动注册；端点表未登记 /v3/api-docs 等（可能依赖清单未识别或未启用），须核对覆盖判定"
                } else {
                    "配置事实：API 文档端点已登记（见 linked_leads，仅全局门覆盖/无方法级权限注解）：核对是否仅登录级可达（springdoc 绕过细粒度权限）"
                },
                "refute": "ctx-audit explain-route . /v3/api-docs",
            }));
        }
    }

    // ── 5c) 类内注解类别事实：演示/测试控制器（全文件无权限注解） ─────────────
    {
        let demo: Vec<Value> = leads
            .iter()
            .filter(|l| l["demo_or_test_controller"].as_bool() == Some(true))
            .map(|l| json!({"route": l["route"], "method": l["method"], "handler": l["handler"], "file": l["file"], "line": l["line"], "priority": l["priority"]}))
            .collect();
        let demo_files: std::collections::BTreeSet<String> = demo.iter().filter_map(|l| l["file"].as_str().map(|s| s.to_string())).collect();
        if !demo.is_empty() {
            leads.push(json!({
                "priority": "P3", "priority_rank": 3u8, "source": "authz_category", "evidence_class": "fact",
                "kind": "demo_test_controller_no_annotations",
                "file": demo[0]["file"].clone(), "line": demo[0]["line"].clone(),
                "fact": if cfg_demo_enabled {
                    format!("演示/测试控制器 {} 个文件 / {} 个端点：全文件无任何权限注解（路径或命名含 demo/test）；配置 demoEnabled=true（{}:{}）", demo_files.len(), demo.len(), cfg_demo_file, cfg_demo_line)
                } else {
                    format!("演示/测试控制器 {} 个文件 / {} 个端点：全文件无任何权限注解（路径或命名含 demo/test）", demo_files.len(), demo.len())
                },
                "linked_leads": demo.clone(),
                "linked_count": demo.len(),
                "config_refs": if cfg_demo_enabled { json!(["demo_enabled"]) } else { json!([]) },
                "demo_enabled": cfg_demo_enabled,
                "why": if cfg_demo_enabled {
                    "事实分类：这些端点来自 demo/test 控制器且全文件无权限注解，且配置 demoEnabled=true（演示开关打开，随包发布）：若生产环境保持开启则通常仅需登录（按加固/设计遗留处理），不应与生产控制器缺细粒度权限混为一谈"
                } else {
                    "事实分类：这些端点来自 demo/test 控制器且全文件无权限注解——若生产环境默认随包发布则通常仅需登录（按加固/设计遗留处理），不应与生产控制器缺细粒度权限混为一谈"
                },
                "refute": "ctx-audit triage . --limit 0 -o json  # filter source=permission & demo_or_test_controller=true",
            }));
        }
    }

    // 可选：规则/污点扫描（默认不跑，避免把分诊变成慢路径）。
    let mut scan_section: Value = Value::Null;
    let mut scan_count = 0usize;
    let mut scan_errors: Vec<String> = Vec::new();
    if let Some(mode_str) = scan_mode {
        if !mode_str.is_empty() {
            match super::scan_tool::ScanMode::parse(mode_str) {
                // limit=500（scan_report 上限）：`limit=0` 走 200 条封顶会把 low 严重度 finding 截掉
                // （实测 RuoYi taint 档：high15+medium189=204 > 200，low 45 条被丢，含 RY-09 的 AsyncFactory Log Injection）。
                Some(mode) => match super::scan_tool::scan_report(project, mode, "low", 500) {
                    Ok(rep) => {
                        scan_count = rep["returned"].as_u64().unwrap_or(0) as usize;
                        for f in rep["findings"].as_array().cloned().unwrap_or_default() {
                            let sev = f["severity"].as_str().unwrap_or("info");
                            let mut p = match sev {
                                "critical" | "high" => 1u8,
                                "medium" => 2u8,
                                _ => 3u8,
                            };
                            // 已被降档（severity_original 存在，如 vendor 角色降级/字面量 likely_fp）的扫描条目降一档优先级：
                            // 它们保留在 leads 里带原文，但不应占据 P1 首屏。仅对 high/medium 降一档（critical 已降为 high 的 vendor 规则命中 → P2）。
                            if f["severity_original"].as_str().is_some() && p < 3 {
                                p += 1;
                            }
                            let file = f["file"].as_str().unwrap_or("");
                            let line = f["line"].as_u64().unwrap_or(0);
                            let has_downgrade = f["severity_original"].as_str().is_some()
                                || f["severity_downgraded_by"].as_array().map(|a| !a.is_empty()).unwrap_or(false);
                            // RY-09 形态：AstTaintScanner 的推测性源（captured callback param / tainted param）——
                            // 源符号带 "(callback param)" 或 "(tainted param)"，core 按推测性 source 降一级 severity；
                            // 这里显式标注（不改严重度/优先级），避免把 low 档误读为“已确认外部输入”。
                            let hint_text = f["reasoning_hint"].as_str().unwrap_or("");
                            let speculative_source = hint_text.contains("(callback param)") || hint_text.contains("(tainted param)");
                            let http_captured_param = hint_text.contains("(callback param)");
                            // 捕获参数源的审阅确认（taint-confirmation/v1）：已确认的 finding
                            // 由 core 恢复一档，这里透传确认证据，并在 why 里区分“审阅确认”
                            // 与“仍为推测性源”（未确认者不能读成已证实外部输入）。
                            let taint_confirmed = f["taint_confirmed"].as_bool() == Some(true);
                            let taint_confirmation = f["taint_confirmation"].clone();
                            // 降档留痕：原始严重度/降档原因随扫描 lead 一起带出，避免调用方把 info 档当原始结论。
                            let fact = if taint_confirmed {
                                format!("severity={sev}（捕获参数源已审阅确认，恢复一档）· rule={}", f["rule"].as_str().unwrap_or(""))
                            } else if let Some(orig) = f["severity_original"].as_str() {
                                format!("severity={sev}（原 {orig}，降档: {}）· rule={}", f["severity_downgraded_by"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("+")).unwrap_or_default(), f["rule"].as_str().unwrap_or(""))
                            } else {
                                format!("severity={sev} · rule={}", f["rule"].as_str().unwrap_or(""))
                            };
                            let mut lead = json!({
                                "priority": priority_label(p),
                                "priority_rank": p,
                                "source": "scan",
                                "evidence_class": "lead",
                                "kind": f["vuln_type"].clone(),
                                "file": f["file"].clone(),
                                "line": f["line"].clone(),
                                "severity": f["severity"].clone(),
                                "severity_original": f["severity_original"].clone(),
                                "severity_downgraded_by": f["severity_downgraded_by"].clone(),
                                "reasoning_hint": f["reasoning_hint"].clone(),
                                "rule": f["rule"].clone(),
                                // 推测性源标记（true=源是回调捕获参数/被污染参数，非已确认 HTTP 直接输入）。
                                "speculative_source": speculative_source,
                                "captured_callback_param": http_captured_param,
                                "fact": fact,
                                "why": if taint_confirmed {
                                    "扫描命中；捕获参数源已由审阅确认（taint-confirmation/v1：来源链/锚点/绑定），core 据此恢复一档严重度；属于审阅确认，不等于动态验证"
                                } else if has_downgrade {
                                    "规则/污点扫描命中，但已按项目事实降档（见 severity_original / severity_downgraded_by / reasoning_hint）；按原档或 info 参考核实"
                                } else if speculative_source {
                                    "污点扫描命中；源为推测性源（回调捕获参数/被污染参数，非已确认 HTTP 直接输入）→ core 已降一级严重度；核对捕获来源是否真来自可达入口且未净化（reasoning_hint）；升档需人工确认真实入口"
                                } else {
                                    "规则/污点扫描命中；未降档；核对是否在测试/死代码或已有净化（reasoning_hint）"
                                },
                                "refute": format!("ctx-audit scan . --taint --min-severity info  # line {line} of {file}"),
                            });
                            // 只有审阅确认（core taint_confirmation 已通过锚点/作用域/绑定校验）的
                            // lead 才追加 taint_confirmed=true 与证据；未确认时保持旧输出形状。
                            if taint_confirmed {
                                lead["taint_confirmed"] = json!(true);
                                lead["taint_confirmation"] = taint_confirmation;
                            }
                            leads.push(lead);
                        }
                        // 按检测器（rule）汇总：深层档（taint/deep）里 AstTaintScanner / CrossFileTaintAnalyzer 与 RegexRule 的占比
                        // 一眼可见（scan_report 只有 by_type/by_severity；by_rule 在 triage 侧从 findings 汇总）。
                        let mut by_rule: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
                        let mut speculative_count = 0usize;
                        let mut speculative_examples: Vec<Value> = Vec::new();
                        let mut taint_confirmed_count = 0usize;
                        for f2 in rep["findings"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
                            *by_rule.entry(f2["rule"].as_str().unwrap_or("?").to_string()).or_default() += 1;
                            if f2["taint_confirmed"].as_bool() == Some(true) {
                                taint_confirmed_count += 1;
                            }
                            let ht = f2["reasoning_hint"].as_str().unwrap_or("");
                            if ht.contains("(callback param)") || ht.contains("(tainted param)") {
                                speculative_count += 1;
                                if speculative_examples.len() < 8 {
                                    speculative_examples.push(json!({"file": f2["file"], "line": f2["line"], "rule": f2["rule"], "severity": f2["severity"], "kind": f2["vuln_type"], "hint": ht.chars().take(160).collect::<String>()}));
                                }
                            }
                        }
                        scan_section = json!({
                            "mode": mode_str,
                            "total": rep["total"],
                            "after_severity_filter": rep["after_severity_filter"],
                            "by_severity": rep["by_severity"],
                            "by_type": rep["by_type"],
                            // scan_report 现自带原生 by_rule（b84 起）；旧报告回退到 triage 侧从 findings 汇总的 by_rule。
                            "by_rule": if rep["by_rule"].is_object() { rep["by_rule"].clone() } else { json!(by_rule) },
                            // 推测性源（回调捕获参数/被污染参数）的扫描条数 + 样例：core 已降一级 severity，
                            // 这些 low 命中不代表“已确认外部输入”，升档需人工确认真实入口。
                            "speculative_source_candidates": speculative_count,
                            "speculative_source_examples": speculative_examples,
                            // 已由审阅确认（`.ctx-audit/taint-confirmations.json` 全部校验通过）
                            // 并恢复一档严重度的捕获参数源条数；未确认的不计入。
                            "taint_confirmed_candidates": taint_confirmed_count,
                            "returned": rep["returned"],
                            // scan_report 预览口径（b79 起提供 preview_limit/previewed；旧版回退为 None 时不输出该键）。
                            "preview_limit": rep["preview_limit"],
                            "previewed": rep["previewed"],
                            "truncated": rep["truncated"],
                            "downgraded": rep["downgraded"],
                            "by_downgrade_reason": rep["by_downgrade_reason"],
                        });
                    }
                    Err(e) => scan_errors.push(e),
                },
                None => scan_errors.push(format!("未知 --scan 档位 {mode_str}（可选 rules|taint|deep）")),
            }
        }
    }

    // 确定性排序：优先级 → 来源顺序（permission < ui < chain < scan）→ 文件 → 行 → 标题
    let src_rank = |s: &str| match s { "permission" => 0u8, "config" => 0, "authz_category" => 0, "ui" => 1, "chain" => 2, "scan" => 3, _ => 4 };
    leads.sort_by(|a, b| {
        let ka = a["priority_rank"].as_u64().unwrap_or(3);
        let kb = b["priority_rank"].as_u64().unwrap_or(3);
        // 同优先级同来源内的“互指优先”：渲染了结构性 XSS 模板的 permission lead（renders_xss_template=true）
        // 排在同档其它 permission 条目前（仅 permission 来源；b76 实测若把 gap ui 候选也提前，会把 RY-07 的
        // 第 2 条强证据挤出默认前 100 → distinct 26→25，收益为负，故只保留 permission 侧）。
        // 不改优先级标签/计数。
        let xa = if a["source"].as_str() == Some("permission") && a["renders_xss_template"].as_bool() == Some(true) { 0u8 } else { 1u8 };
        let xb = if b["source"].as_str() == Some("permission") && b["renders_xss_template"].as_bool() == Some(true) { 0u8 } else { 1u8 };
        ka.cmp(&kb)
            .then_with(|| src_rank(a["source"].as_str().unwrap_or("")).cmp(&src_rank(b["source"].as_str().unwrap_or(""))))
            .then_with(|| xa.cmp(&xb))
            .then_with(|| a["file"].as_str().unwrap_or("").cmp(b["file"].as_str().unwrap_or("")))
            .then_with(|| a["line"].as_u64().unwrap_or(0).cmp(&b["line"].as_u64().unwrap_or(0)))
            .then_with(|| a["kind"].as_str().unwrap_or("").cmp(b["kind"].as_str().unwrap_or("")))
    });
    let total_leads = leads.len();
    let mut by_source: std::collections::BTreeMap<String, usize> = Default::default();
    let mut by_priority: std::collections::BTreeMap<String, usize> = Default::default();
    for l in leads.iter() {
        *by_source.entry(l["source"].as_str().unwrap_or("").to_string()).or_default() += 1;
        *by_priority.entry(l["priority"].as_str().unwrap_or("P3").to_string()).or_default() += 1;
    }
    // 未截断前的全量互指计数（facts 里的数不应随 returned 上限缩小；b73 实测 returned=100 时 facts/表头仍应报全量）。
    let full_ui_linked = leads.iter().filter(|l| l["source"].as_str() == Some("ui") && l["render_link_count"].as_u64().unwrap_or(0) > 0).count();
    // 渲染入口缺方法级权限注解的 ui 候选数（全量，truncate 前）。
    let full_ui_linked_auth_gap = leads.iter().filter(|l| l["source"].as_str() == Some("ui") && l["render_links_auth_gap_count"].as_u64().unwrap_or(0) > 0).count();
    let full_perm_rendering = leads.iter().filter(|l| l["source"].as_str() == Some("permission") && l["renders_xss_template"].as_bool() == Some(true)).count();
    let returned = cap.min(leads.len());
    // 先给全量 leads 赋确定性编号（未返回项不会出现在 legacy leads 中），再构建首屏视图，
    // 保证 first_screen 的 lead_id / primary.id / members[].id 与 legacy T### 完全一致。
    for (i, l) in leads.iter_mut().enumerate() {
        if let Some(o) = l.as_object_mut() {
            o.insert("id".to_string(), json!(format!("T{:03}", i + 1)));
        }
    }
    // 首屏分层视图（展示层，Phase 1）：在截断前对全量 leads 做同族归并；
    // 不改原始 leads 的顺序/行数/id，也不作为 truth 评测输入。
    let first_screen = super::triage_first_screen::build_first_screen(&leads, returned);
    leads.truncate(returned);

    let mut boundaries: Vec<&str> = Vec::new();
    if method_routes == 0 { boundaries.push("endpoint_axis_no_routes"); }
    if cov["dynamic_endpoint_registrations"].as_u64().unwrap_or(0) > 0 { boundaries.push("dynamic_endpoint_registration"); }
    if cov["unmodelled_route_files"].as_u64().unwrap_or(0) > 0 { boundaries.push("unmodelled_route_files"); }
    if cov["index_truncated_at_limit"].as_bool().unwrap_or(false) { boundaries.push("index_truncated"); }

    let scan_opt = if scan_section.is_null() { Value::Null } else { scan_section };
    // 链按汇类型分布（json! 里不能放 let 语句，先在外部算好）。
    let mut chain_by_kind_map: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for c in chains.iter() {
        *chain_by_kind_map.entry(c["sink"]["kind"].as_str().unwrap_or("unknown").to_string()).or_default() += 1;
    }
    let chain_by_kind = json!(chain_by_kind_map);
    // 模板 XSS 桥接链（evidence.template_chain）：仅启发式渲染链接 + ui structural 候选。
    // facts 须同时给全量与 native 分母，避免把桥接候选误读成调用图证明或 confirmed。
    let template_chains: Vec<&Value> = chains.iter().filter(|c| c["evidence"]["template_chain"].as_bool() == Some(true)).collect();
    let native_chain_count = chains.len().saturating_sub(template_chains.len());
    let mut template_by_tier: std::collections::BTreeMap<String, usize> = Default::default();
    let mut template_killed: std::collections::BTreeMap<String, usize> = Default::default();
    for c in template_chains.iter() {
        *template_by_tier.entry(c["evidence"]["tier"].as_str().unwrap_or("heuristic").to_string()).or_default() += 1;
        *template_killed.entry(c["evidence"]["killed_at"].as_str().unwrap_or("unknown").to_string()).or_default() += 1;
    }
    let template_auth_gap = template_chains.iter().filter(|c| c["template_render"]["render_link"]["auth_gap"].as_bool() == Some(true)).count();
    let template_confirmed = template_chains.iter().filter(|c| c["evidence"]["tier"].as_str() == Some("confirmed")).count();
    // 阶段 C 大事一：模板侧数据流/写侧来源模型（启发式静态证据）。汇总与逐链视图分开存放；
    // facts.template_xss.dataflow_modelled 只表示“做了启发式模板侧建模”，不表示已证 confirmed。
    let template_dataflow_summary = super::template_dataflow::aggregate_template_dataflow(&template_chains);
    let mut interproc_rejection_counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for c in chains.iter() {
        if let Some(reason) = c["controllability_rejection"]["reason"].as_str() {
            *interproc_rejection_counts.entry(reason.to_string()).or_insert(0) += 1;
        }
    }
    let interproc_rejection_reasons = json!(interproc_rejection_counts);
    let interproc_proof_candidates_total = chains.iter().filter(|c| c["controllability_proof"]["kind"].as_str() == Some("interproc_request_param_summary")).count();
    let controllability_proved_total = chains.iter().filter(|c| !c["controllability_proof"].is_null()).count();
    let interproc_rejections_total = chains.iter().filter(|c| c["controllability_rejection"].is_object()).count();
    let named_controllability = chains.iter().filter(|c| c["controllability_basis"].as_str() == Some("param_def_use") && c["controllability_proof"]["kind"].as_str() == Some("intraproc_request_param_def_use") && c["controllability_proof"]["confirmation_eligible"].as_bool() != Some(false)).count();
    let named_summary_control = chains.iter().filter(|c| c["controllability_basis"].as_str() == Some("param_summary") && c["controllability_proof"]["kind"].as_str() == Some("interproc_request_param_summary")).count();
    let interproc_summary = json!({
        "proof_kind": "interproc_request_param_summary",
        "confirmation_eligible": false,
        "basis": "param_summary",
        "note": "函数级摘要沿既有名字级调用图组合（param→return / 局部纯变换 / store 记录 / sink 实参）；不做完整类型系统/别名/对象建模，不新建边，不升 confirmed；Java 同 arity 重载可做有限静态类型唯一消歧（未知仍拒）。只有 kind=intraproc_request_param_def_use 且 confirmation_eligible=true 才触发 confirmed。"
    });
    // 复核口径（opt-in）：独立计数与 P1 提升；绝不改 tier/score/confirmed_by_engine。
    let reviewed_chain_ids: Vec<String> = chains.iter().filter(|c| c["reviewed_confirmed"].as_bool() == Some(true)).filter_map(|c| c["chain_id"].as_str().map(|s| s.to_string())).collect();
    let dynamic_chain_ids: Vec<String> = chains.iter().filter(|c| c["dynamic_verified"].as_bool() == Some(true)).filter_map(|c| c["chain_id"].as_str().map(|s| s.to_string())).collect();
    let reviewed_profile_promoted_ids: Vec<String> = chains.iter().filter(|c| c["reviewed_confirmed"].as_bool() == Some(true) || c["dynamic_verified"].as_bool() == Some(true)).filter_map(|c| c["chain_id"].as_str().map(|s| s.to_string())).collect();
    let mut out = json!({
        "schema": "audit-triage/v1",
        "project": bundle["project"].clone(),
        "posture": "facts = 可证伪的枚举事实；leads = 排序后的待看条目（evidence_class=fact 为事实线索，lead 为启发式候选）。优先级：P1=发现级线索（ui 非转义强汇/confirmed 链/scan high+critical/未覆盖且无注解）；P2=结构性候选；P3=弱线索与仅事实记录（含仅全局门覆盖的缺注解、无入口链）。除 scan 外均不执行代码，也不下漏洞结论。",
        "facts": {
            "coverage": {
                "method_routes": cov["method_routes"].clone(),
                "by_verdict": by_verdict,
                "covered_by_global_config": covered,
                "permitted_by_global_config": permitted,
                "annotation_covered": cov["annotation_covered"].clone(),
                "uncovered": cov["uncovered"].clone(),
                "coverage_unknown": unknown,
                "confidence": cov["confidence"].clone(),
                "boundaries": boundaries,
            },
            "permission_annotations": {
                "schema": "authz-permission-candidates/v1",
                "total_hits": perm_total,
                "by_classification": perm_by_class,
                "by_coverage": perm_by_cov,
                "note": "方法级未读到生效鉴权/权限注解的事实（annotation_state=absent/present_without_consumer）；缺注解≠无鉴权，须结合 global_coverage 与业务权限归属读",
            },
            "ui": {
                "candidates": ui["candidates"].clone(),
                "by_kind": ui["by_kind"].clone(),
                "by_tier": ui["by_tier"].clone(),
                // 模板 XSS 候选 → 控制器视图渲染链接（保守启发式：控制器文件含目录字面量+视图名字面量）。
                "template_render_linked_candidates_total": full_ui_linked,
                "template_render_linked_candidates": leads.iter().filter(|l| l["source"].as_str() == Some("ui") && l["render_link_count"].as_u64().unwrap_or(0) > 0).count(),
                "template_render_linked_files": template_links.len(),
                // 渲染链接中该路由 annotation_state=absent（无方法级生效权限注解）的 ui 候选（全量）：
                // 缺细粒度权限 + 模板结构性 XSS +（如命中）xss.excludes 不覆盖 —— 与 permission 侧 renders_xss_template 互为反向。
                "template_render_linked_candidates_with_auth_gap_total": full_ui_linked_auth_gap,
            },
            // 反向互指：缺权限注解的端点中，有多少个（经 render_links）渲染了带结构性 XSS 候选的模板。
            "xref": {
                "permission_leads_rendering_xss_templates_total_count": full_perm_rendering,
                "permission_leads_rendering_xss_templates_returned_count": leads.iter().filter(|l| l["source"].as_str() == Some("permission") && l["renders_xss_template"].as_bool() == Some(true)).count(),
                "permission_leads_rendering_xss_templates": full_perm_rendering,
                "permission_leads_rendering_xss_templates_total": by_source.get("permission").copied().unwrap_or(0),
                "routes_with_xss_templates": route_to_xss_templates.len(),
                "note": "permission lead 的 renders_xss_template / rendered_xss_templates 来自 ui 模板候选的 render_links 反向索引（启发式链接；结构性 XSS 候选取 tier=structural）。三项互指：缺方法级权限注解 + 路由渲染的模板有非转义 XSS 候选 + （如命中）xss.excludes 不覆盖。不是漏洞结论。",
            },
            "chains": {
                "funnel": chain_funnel,
                "total": chains.len(),
                // 距 confirmed 的阻塞分布（tier 证据字段派生；明确 confirmed 需要的额外条件）：
                // confirmed 需严格同函数请求参数污点证明 + 全漏斗通过 + 非 local_wrapper。
                // controllability_basis 的标签不再是证明；proof 必须非 null（见 lead.controllability_proof）。
                "confirmed_requirements": ["locus", "symbol", "reach", "guard", "control=parameter_mapped", "controllability_proof.kind=intraproc_request_param_def_use", "controllability_proof.confirmation_eligible=true", "controllability_basis=param_def_use", "entry_kind=http（非 callback/library_entry 伪入口）", "!argument_constant", "!grammar_safe", "symbol_resolution!=local_wrapper"],
                "proof_required": true,
                "proof_required_kind": "intraproc_request_param_def_use",
                "proof_candidates_total": chains.iter().filter(|c| c["controllability_proof"]["kind"].as_str() == Some("intraproc_request_param_def_use")).count(),
                "interproc_proof_candidates_total": interproc_proof_candidates_total,
                "controllability_proved_total": controllability_proved_total,
                "interproc_rejections_total": interproc_rejections_total,
                "interproc_rejection_reasons": interproc_rejection_reasons,
                "interproc_summary": interproc_summary,
                "by_tier": chain_funnel["by_tier"].clone(),
                "killed_at": chain_funnel["killed_at"].clone(),
                // 人工/动态复核通道独立计数（与 by_tier/proof_candidates_total 分开；
                // 不进入 priority、不改 truth 口径）。
                "confirmation_summary": chain_report["confirmation_summary"].clone(),
                "confirmed_by_engine": chains.iter().filter(|c| c["confirmed_by_engine"].as_bool() == Some(true)).count(),
                "reviewed_confirmed": chains.iter().filter(|c| c["reviewed_confirmed"].as_bool() == Some(true)).count(),
                "dynamic_verified": chains.iter().filter(|c| c["dynamic_verified"].as_bool() == Some(true)).count(),
                "confirmed_blockers": {
                    // 仅计严格证明候选；仅字符串 basis 标签而无 proof 的历史候选不算 named controllability。
                    "named_controllability": named_controllability,
                    "named_summary_control": named_summary_control,
                    "no_entry_or_callback_entry": chains.iter().filter(|c| c["entry"].is_null() || c["entry"]["route"].as_str().map(|r| r.starts_with("callback:")).unwrap_or(false)).count(),
                    "structural_but_not_confirmed": chains.iter().filter(|c| c["evidence"]["tier"].as_str() == Some("structural")).count(),
                },
                // 按汇类型分布（便于和 ui/scan 的 kind 对照；此前 facts.chains 无 by_kind）。
                "by_kind": chain_by_kind.clone(),
                // 桥接候选与 native 调用图链分开报账；total/by_tier/by_kind 含两者。
                "native_total": native_chain_count,
                "template_xss_total": template_chains.len(),
                "template_xss": {
                    "total": template_chains.len(),
                    "by_tier": json!(template_by_tier),
                    "killed_at": json!(template_killed),
                    "confirmed": template_confirmed,
                    "render_link_basis": "handler_window_view_literal",
                    "render_links_auth_gap": template_auth_gap,
                    "dataflow_modelled": "heuristic_static_only",
                    "dataflow_establishes_confirmed": false,
                    "controllability_modelled": false,
                    "note": "ui structural XSS 模板候选 + 控制器视图渲染字面量启发式链接 + 启发式模板侧数据流/写侧来源（见 facts.template_dataflow）；tier=heuristic、killed_at=reach（实际渲染/参数级可控性/载荷存活未证明）。它们是桥接候选而非 native 调用图链，不计 confirmed；只接 ui_sinks 判为 structural 且 guard.present=false 的候选；heuristic/命中守卫的不接。"
                },
            },
            "config": config_facts,
            "template_dataflow": template_dataflow_summary,
            "scan": scan_opt,
            "scan_errors": scan_errors,
        },
        "counts": {
            "leads_total": total_leads,
            "leads_returned": returned,
            "by_source": by_source,
            "by_priority": by_priority,
            "killed_or_downgraded": {
                "chain_killed": chain_funnel["killed_at"].clone(),
                "ui_with_guard": ui["with_guard"].clone(),
            },
        },
        "leads": leads,
        "first_screen": first_screen,
        "honesty": [
            "facts 只陈述引擎读到/没读到的事实；absent 注解不等于未授权",
            "leads 中 evidence_class=lead 的条目是启发式候选（structural/heuristic），不是确认漏洞；confirmed 才进入发现",
            "候选链 killed_at 非空的条目表示被漏斗某一级淘汰，仅作排序与线索，不要当发现",
            "controllability_proof.kind=interproc_request_param_summary 是沿名字级调用图组合的跨函数函数摘要控制证据（controllability_basis=param_summary，confirmation_eligible=false），不做完整类型系统/别名/对象建模，不升 confirmed；Java 同 arity 重载仅按调用点静态类型有限消歧，未知仍拒；controllability_rejection 记录摘要在哪条不传播规则/调用实参上失败",
            "只有 controllability_proof.kind=intraproc_request_param_def_use 且 confirmation_eligible=true（同一 handler 函数体严格请求参数污点）才可进 confirmed",
            "config 来源的条目是 application 配置的原文事实（xss.excludes/csrf/druid/springdoc 开关），不是漏洞结论；须结合端点覆盖与模板/规则证据读",
            "模板 XSS 桥接链（evidence.template_chain=true）来自 ui structural 候选 + handler_window_view_literal 启发式渲染链接，并附 template_dataflow（变量抽取/model→service→mapper→表列/写侧同列语句与路由注解/输出与过滤器事实）：全部是启发式静态证据，tier=heuristic、killed_at=reach、controllability=unknown，establishes_confirmed=false；不是 native 调用图/confirmed 证明，永不计 confirmed；heuristic/命中守卫的模板候选不接；沿用 ui 侧表达式/字面量判定；ui lead 的 render_links 仍只是入口线索，chain lead 才是链层候选；日志/跨方法污点见 scan --taint 覆盖边界",
        ],
    });
    if let Some(o) = out.as_object_mut() {
        o.insert("scan_mode".to_string(), json!(scan_mode.unwrap_or("")));
    }
    if reviewed_profile {
        // 独立复核口径只在显式 opt-in 时写入：默认报告全部键与旧口径逐字段一致。
        // 先在独立对象里组装 facts.chains.reviewed_profile，再统一插入，避免对 out 的嵌套可变借用冲突。
        let fps = json!({
            "enabled": true,
            "basis": "opt-in 独立口径：reviewed_confirmed（人工审阅声明，锚点核验）/ dynamic_verified（白名单本地 fixture 复跑）不是引擎 confirmed，也不作为引擎命中计入；evidence.tier / confirmed_by_engine / 默认优先级均不改写。开启后复核链前移为 P1 会改变 --limit 截断窗口的组成，窗口内引擎统计可能随窗口变化",
            "variables": {"reviewed_confirmed": reviewed_chain_ids.len(), "dynamic_verified": dynamic_chain_ids.len()},
            "promoted_chain_ids": reviewed_profile_promoted_ids.clone(),
            "promoted_count": reviewed_profile_promoted_ids.len(),
            "note": "被复核链在 leads 中按 P1 排序并带 priority_basis（base_priority=原档位），不改 tier/score/确认布尔；--limit 截断时窗口内引擎统计可能因窗口组成变化而变；未开启时不出现本键",
        });
        if let Some(chains_facts) = out.get_mut("facts").and_then(|f| f.get_mut("chains")).and_then(|c| c.as_object_mut()) {
            chains_facts.insert("reviewed_profile".to_string(), fps);
        }
        let top = json!({
            "enabled": true,
            "basis": "独立复核口径：人工审阅确认（chain-confirmation/v1 reviewed_confirmed）与本地白名单 fixture 动态验证（dynamic_verified）按 P1 排序；不改写 evidence.tier/killed_at/score/confirmed_by_engine，也不是引擎严格证明；--limit 截断时窗口内引擎统计可能因 P1 重排改变窗口组成而变化",
            "promoted_chain_ids": reviewed_profile_promoted_ids.clone(),
            "promoted_count": reviewed_profile_promoted_ids.len(),
            "by_priority_override": "leads 中复核链 priority=P1、priority_rank=1，并带 reviewed_profile_promoted=true、base_priority、priority_basis",
            "note": "默认（未开启 --reviewed-profile）报告与旧口径逐字段一致；开启后只改这些复核链的 priority/priority_rank 与排序（以及由排序导致的返回窗口组成），不改证据字段/tier/score/确认布尔。--limit 截断时窗口内引擎统计可能变化；reviewed_profile 块本身独立另列",
        });
        if let Some(o) = out.as_object_mut() { o.insert("reviewed_profile".to_string(), top); }
    }
    Ok(out)
}


/// 用已知真值（历史审计 findings，`audit-truth/v1`）评估 triage 的召回/精度（评测闭环，不是 CI）。
/// truth: `{schema, findings:[{id,title?,match_any:[substr,...]}]}`；lead 的 JSON（file/route/fact/kind/...）
/// 任一 match_any 子串命中即算该 finding 被覆盖。输出 per-finding 命中明细与汇总 recall/precision。
///
/// **强/弱命中分档（2026-12-20）**：findings 可带可选 `match_strong_any:[substr,...]`——命中任一强模式为
/// `strong_hit`（强证据：如 ui xss 结构性、scan AstTaintScanner 等）；仅命中泛化 `match_any` 者为 `weak_hit`
/// （如 url_binding 同文件、permission 同文件、同文件 Prototype Pollution）。未给强模式的 finding 全部按 strong 计（兼容旧真值）。
pub fn evaluate_triage_truth(data: &Value, truth: &Value) -> Value {
    evaluate_triage_truth_with_profile(data, truth, false)
}

/// 复核口径入口（opt-in）：reviewed_profile=true 时在旧有 triage-truth-eval/v1 上只追加独立的
/// reviewed_profile 块（人工审阅确认 / 白名单本地 fixture 动态验证的 lead 覆盖了哪些 truth finding）。
/// 引擎口径 matched_findings/strong_recall 等的计算方式不变，也不把复核记录算作引擎强证据；
/// 但开启 reviewed_profile 时 P1 重排会改变 --limit 截断窗口组成，窗口内引擎统计（如 precision、distinct）可能随之变化。
pub fn evaluate_triage_truth_with_profile(data: &Value, truth: &Value, reviewed_profile: bool) -> Value {
    let leads = data["leads"].as_array().cloned().unwrap_or_default();
    let truth_items = truth["findings"].as_array().cloned().unwrap_or_default();
    let lead_blob = |l: &Value| -> String {
        let mut s = String::new();
        for k in ["file", "route", "fact", "kind", "why", "sink", "handler", "expr", "severity", "evidence_class", "classification", "context"] {
            if let Some(v) = l.get(k).and_then(|x| x.as_str()) { s.push_str(v); s.push(' '); }
        }
        // 布尔/数值特征也进 blob（如 ui lead 的 url_scheme_unbounded=true），供 match_strong_all 精确收窄强模式。
        if l.get("url_scheme_unbounded").and_then(|v| v.as_bool()) == Some(true) {
            s.push_str(" url_scheme_unbounded ");
        }
        s
    };
    let mut per_finding: Vec<Value> = Vec::new();
    let mut matched_count = 0usize;
    let mut strong_count = 0usize;
    let mut in_returned_count = 0usize;
    // 证据面口径：`evidence_expected=false` 的发现（如仅配置/口令策略类）不计入“应有强证据”分母。
    let mut evidence_expected_total = 0usize;
    let mut strong_evidence_expected = 0usize;
    let mut any_truth_lead_ids: std::collections::BTreeSet<String> = Default::default();
    let mut any_strong_lead_ids: std::collections::BTreeSet<String> = Default::default();
    let mut matched_sources: std::collections::BTreeMap<String, usize> = Default::default();
    // 每个 finding 的独立强证据集合（lead id 去重）→ per_finding.strong_evidence_lead_ids / strong_evidence_count。
    let mut strong_evidence_all: std::collections::BTreeSet<String> = Default::default();
    // 复核口径（opt-in）独立计数：reviewed_confirmed / dynamic_verified 的 lead 不参与引擎口径 recall/precision。
    let mut rev_matched = 0usize;
    let mut rev_strong_matched = 0usize;
    let mut rev_dyn_matched = 0usize;
    let mut rev_dyn_strong_matched = 0usize;
    let mut rev_matched_evidence_expected = 0usize;
    let mut rev_strong_matched_evidence_expected = 0usize;
    let mut rev_any_leads: std::collections::BTreeSet<String> = Default::default();
    let mut rev_strong_leads: std::collections::BTreeSet<String> = Default::default();
    let mut rev_dyn_any_leads: std::collections::BTreeSet<String> = Default::default();
    let mut rev_dyn_strong_leads: std::collections::BTreeSet<String> = Default::default();
    let mut verified_leads: std::collections::BTreeSet<String> = Default::default();
    let mut rev_confirmed_leads_returned = 0usize;
    let mut dynamic_verified_leads_returned = 0usize;
    for l in leads.iter() {
        let lid = l["id"].as_str().unwrap_or("").to_string();
        let rc = l["reviewed_confirmed"].as_bool() == Some(true);
        let dv = l["dynamic_verified"].as_bool() == Some(true);
        if rc { rev_confirmed_leads_returned += 1; }
        if dv { dynamic_verified_leads_returned += 1; }
        if (rc || dv) && !lid.is_empty() { verified_leads.insert(lid); }
    }
    for t in truth_items.iter() {
        let tid = t["id"].as_str().unwrap_or("");
        let pats: Vec<String> = t["match_any"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
        let strong_pats: Vec<String> = t["match_strong_any"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
        // match_strong_all：AND 组——任一 lead 同时包含某组内全部子串才算强命中（如 ["ry-ui.js","js_sprintf_html"]）。
        // 用于把“文件级强模式”收窄到具体上下文；与 match_strong_any（OR）并用。
        let strong_all: Vec<Vec<String>> = t["match_strong_all"]
            .as_array()
            .map(|groups| {
                groups
                    .iter()
                    .filter_map(|g| g.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect::<Vec<String>>()))
                    .filter(|v| !v.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        // 有 match_strong_any / match_strong_all 字段（即使空数组）→ 按强模式判定；都无（旧真值）→ 全部按强计（兼容）。
        let has_strong_spec = t.get("match_strong_any").is_some() || t.get("match_strong_all").is_some();
        let mut hits: Vec<Value> = Vec::new();
        let mut strong_hits = 0usize;
        let mut strong_evidence_by_lead: std::collections::BTreeMap<String, Value> = Default::default();
        for l in leads.iter() {
            let blob = lead_blob(l);
            let any_hit = pats.iter().any(|p| blob.contains(p.as_str()));
            let strong_hit = if has_strong_spec {
                strong_pats.iter().any(|p| blob.contains(p.as_str()))
                    || strong_all.iter().any(|g| g.iter().all(|p| blob.contains(p.as_str())))
            } else { any_hit };
            if any_hit || strong_hit {
                let lid = l["id"].as_str().unwrap_or("").to_string();
                let lsrc = l["source"].as_str().unwrap_or("?").to_string();
                // 复核口径的命中 lead id 集合：只在已有文本证据命中 truth 模式时收集。
                let is_rc = l["reviewed_confirmed"].as_bool() == Some(true);
                let is_dv = l["dynamic_verified"].as_bool() == Some(true);
                if is_rc && !lid.is_empty() {
                    rev_any_leads.insert(lid.clone());
                    if strong_hit { rev_strong_leads.insert(lid.clone()); }
                }
                if is_dv && !lid.is_empty() {
                    rev_dyn_any_leads.insert(lid.clone());
                    if strong_hit { rev_dyn_strong_leads.insert(lid.clone()); }
                }
                any_truth_lead_ids.insert(lid.clone());
                if strong_hit {
                    strong_hits += 1;
                    any_strong_lead_ids.insert(lid.clone());
                    // 独立强证据：同一 finding 下按 lead id 去重，并按 source 计数（不把 46 条 hit 当成 46 份证据）。
                    let entry = strong_evidence_by_lead.entry(lid.clone()).or_insert_with(|| json!({"triage_id": lid, "source": lsrc, "priority": l["priority"], "kind": l["kind"], "file": l["file"], "line": l["line"]}));
                    let _ = entry;
                }
                *matched_sources.entry(l["source"].as_str().unwrap_or("?").to_string()).or_default() += 1;
                hits.push(json!({"triage_id": l["id"], "priority": l["priority"], "source": l["source"], "kind": l["kind"], "evidence_class": l["evidence_class"], "file": l["file"], "line": l["line"], "hit_strength": if strong_hit { "strong" } else { "weak" }}));
            }
        }
        // best priority = 最小 P 数字
        let best = hits.iter().filter_map(|h| h["priority"].as_str()).min().map(|s| s.to_string());
        let matched = !hits.is_empty();
        let strong_matched = strong_hits > 0;
        let evidence_expected = t.get("evidence_expected").and_then(|v| v.as_bool()).unwrap_or(true);
        if matched { matched_count += 1; }
        if strong_matched { strong_count += 1; }
        // 复核口径（opt-in）：分别按 reviewed_confirmed（人工声明）与 dynamic_verified（白名单本地 fixture 实跑）
        // 统计该 finding 的匹配 / 强匹配；只用于独立块，不进引擎 matched_findings / strong_recall / precision。
        let hit_flags = |l: &Value| -> (bool, bool) {
            let blob = lead_blob(l);
            let any_hit = pats.iter().any(|p| blob.contains(p.as_str()));
            let strong_hit = if has_strong_spec {
                strong_pats.iter().any(|p| blob.contains(p.as_str()))
                    || strong_all.iter().any(|g| g.iter().all(|p| blob.contains(p.as_str())))
            } else { any_hit };
            (any_hit || strong_hit, strong_hit)
        };
        let rev_hit_any = leads.iter().any(|l| l["reviewed_confirmed"].as_bool() == Some(true) && hit_flags(l).0);
        let rev_hit_strong = leads.iter().any(|l| l["reviewed_confirmed"].as_bool() == Some(true) && hit_flags(l).1);
        let dyn_hit_any = leads.iter().any(|l| l["dynamic_verified"].as_bool() == Some(true) && hit_flags(l).0);
        let dyn_hit_strong = leads.iter().any(|l| l["dynamic_verified"].as_bool() == Some(true) && hit_flags(l).1);
        if rev_hit_any { rev_matched += 1; }
        if rev_hit_strong { rev_strong_matched += 1; }
        if dyn_hit_any { rev_dyn_matched += 1; }
        if dyn_hit_strong { rev_dyn_strong_matched += 1; }
        if rev_hit_any && evidence_expected { rev_matched_evidence_expected += 1; }
        if rev_hit_strong && evidence_expected { rev_strong_matched_evidence_expected += 1; }
        if evidence_expected {
            evidence_expected_total += 1;

            if strong_matched { strong_evidence_expected += 1; }
        }
        if hits.iter().any(|h| h["triage_id"].as_str().map(|s| s.starts_with('T')).unwrap_or(false)) { in_returned_count += 1; }
        let mut m: std::collections::BTreeMap<String, usize> = Default::default();
        for h in hits.iter() { *m.entry(h["source"].as_str().unwrap_or("?").to_string()).or_default() += 1; }
        // 独立强证据：按 lead id 去重后的条数 + 按 source 的条数（后者可看出 ui/scan/permission 各贡献多少条不同 lead）。
        let mut distinct_by_source: std::collections::BTreeMap<String, usize> = Default::default();
        for (_lid, ev) in strong_evidence_by_lead.iter() {
            *distinct_by_source.entry(ev["source"].as_str().unwrap_or("?").to_string()).or_default() += 1;
            strong_evidence_all.insert(_lid.clone());
        }
        let distinct_count = strong_evidence_by_lead.len();
        per_finding.push(json!({"id": tid, "title": t["title"].clone(), "matched": matched, "matched_strong": strong_matched, "evidence_expected": evidence_expected, "strong_hits": strong_hits, "strong_evidence_count": distinct_count, "strong_evidence_lead_ids": strong_evidence_by_lead.keys().collect::<Vec<_>>(), "strong_evidence_by_source": distinct_by_source, "weak_hits": hits.len().saturating_sub(strong_hits), "best_priority": best, "matched_by_sources": m,
            "hits": hits, "match_any": pats, "match_strong_any": strong_pats, "match_strong_all": strong_all}));
    }
    let total = truth_items.len();
    let returned = leads.len();
    let precision = if returned > 0 { (any_truth_lead_ids.len() as f64) / (returned as f64) } else { 0.0 };
    let strong_precision = if returned > 0 { (any_strong_lead_ids.len() as f64) / (returned as f64) } else { 0.0 };
    let recall = if total > 0 { (matched_count as f64) / (total as f64) } else { 0.0 };
    let strong_recall = if total > 0 { (strong_count as f64) / (total as f64) } else { 0.0 };
    let strong_recall_evidence_expected = if evidence_expected_total > 0 { (strong_evidence_expected as f64) / (evidence_expected_total as f64) } else { 0.0 };
    let mut out = json!({
        "schema": "triage-truth-eval/v1",
        "truth_target": truth["target"].clone(),
        "truth_findings": total,
        "leads_returned": returned,
        "leads_total": data["counts"]["leads_total"].clone(),
        "matched_findings": matched_count,
        "matched_strong_findings": strong_count,
        "matched_in_returned": in_returned_count,
        "missed": total.saturating_sub(matched_count),
        "missed_strong": total.saturating_sub(strong_count),
        "recall": format!("{:.2}", recall).parse::<f64>().unwrap_or(0.0),
        "strong_recall": format!("{:.2}", strong_recall).parse::<f64>().unwrap_or(0.0),
        "evidence_expected_findings": evidence_expected_total,
        "strong_matched_evidence_expected": strong_evidence_expected,
        "strong_recall_evidence_expected": format!("{:.2}", strong_recall_evidence_expected).parse::<f64>().unwrap_or(0.0),
        "returned_leads_matching_truth": any_truth_lead_ids.len(),
        "returned_leads_matching_strong_truth": any_strong_lead_ids.len(),
        // 独立强证据 lead 数（跨全部 finding 按 lead id 去重；注意同一 lead 可命中多条 finding，故 ≤ 各 finding strong_evidence_count 之和）。
        "strong_evidence_leads_distinct": strong_evidence_all.len(),
        "returned_precision_against_truth": format!("{:.2}", precision).parse::<f64>().unwrap_or(0.0),
        "returned_precision_against_strong_truth": format!("{:.2}", strong_precision).parse::<f64>().unwrap_or(0.0),
        "matched_lead_sources": matched_sources,
        "per_finding": per_finding,
        "note": "以历史审计 findings 为真值评估 triage 覆盖：match_any 为子串匹配（file/route/fact/kind 等），只表示“引擎的 leads 覆盖了该发现的相关证据/事实”，不等于引擎独立发现了漏洞；match_strong_any 命中为强证据（strong_hit）；strong_hits 是命中次数，strong_evidence_count 是同一 finding 下按 lead id 去重后的独立强证据条数，strong_evidence_leads_distinct 是跨 finding 的独立强证据 lead 数；仅 match_any 命中为弱证据（weak_hit）；evidence_expected=false 的发现（如配置/口令策略类）不计入 strong_recall_evidence_expected 分母；未命中=当前 leads 无对应内容（可能需 --scan 或人工）。",
    });
    if reviewed_profile {
        // 独立复核口径块：只回答被人工复核声明 / 白名单本地 fixture 动态验证标记过的 lead，其已有文本证据覆盖哪些 truth finding；
        // 不改写上面引擎口径的 matched/strong_recall/precision 等任何字段。
        let rp = json!({
            "profile": "reviewed",
            "enabled": true,
            "basis": "独立复核口径：只统计 lead 上 reviewed_confirmed=true（人工审阅声明，锚点已核验）或 dynamic_verified=true（白名单本地 fixture 实跑）的命中/强证据；不是引擎严格证明，也不把复核标记计作引擎命中。开启后的 P1 重排会改变 --limit 截断窗口组成，窗口内引擎统计（precision、distinct 等）可能随窗口变化；本块计数独立给出",
            "truth_findings": total,
            "leads_returned": returned,
            "reviewed_confirmed_leads_returned": rev_confirmed_leads_returned,
            "dynamic_verified_leads_returned": dynamic_verified_leads_returned,
            "verified_leads_distinct": verified_leads.len(),
            "reviewed_matched_findings": rev_matched,
            "reviewed_strong_matched_findings": rev_strong_matched,
            "reviewed_strong_evidence_leads_distinct": rev_strong_leads.len(),
            "reviewed_matched_findings_evidence_expected": rev_matched_evidence_expected,
            "reviewed_strong_matched_findings_evidence_expected": rev_strong_matched_evidence_expected,
            "dynamic_matched_findings": rev_dyn_matched,
            "dynamic_strong_matched_findings": rev_dyn_strong_matched,
            "dynamic_matched_leads_distinct": rev_dyn_any_leads.len(),
            "dynamic_strong_evidence_leads_distinct": rev_dyn_strong_leads.len(),
            "evidence_expected_findings": evidence_expected_total,
            "not_reported": "不把 reviewed/dynamic 计入引擎 strong_recall / precision；如需按复核口径衡量覆盖率，请以 reviewed_matched_findings / truth_findings 与 reviewed_strong_matched_findings / truth_findings 单独解读，并注明记录性质。reviewed_profile 开启时引擎的窗口内统计可能因 P1 重排改变窗口组成而变化，应与默认口径分开阅读",
            "note": "无人工/动态复核记录的 lead 不计入本块（记录为 0 条时各计数为 0）；lead id 只列 reviewed_confirmed 或 dynamic_verified 且已有文本证据命中 truth 模式的 lead。reviewed_profile 开启时 P1 重排会改变 --limit 截断窗口组成，窗口内引擎统计可能变化；引擎 matched/strong 命中规则本身不变",
            "reviewed_lead_ids": rev_any_leads.iter().collect::<Vec<_>>(),
            "reviewed_strong_lead_ids": rev_strong_leads.iter().collect::<Vec<_>>(),
            "dynamic_lead_ids": rev_dyn_any_leads.iter().collect::<Vec<_>>(),
            "dynamic_strong_lead_ids": rev_dyn_strong_leads.iter().collect::<Vec<_>>(),
        });
        if let Some(o) = out.as_object_mut() { o.insert("reviewed_profile".to_string(), rp); }
    }
    out
}

/// Markdown 版分诊板（人读；与 JSON 同源）。
pub fn triage_markdown(v: &Value) -> String {
    let mut s = String::new();
    let cov = &v["facts"]["coverage"];
    s.push_str("# 分诊板（triage）\n\n");
    s.push_str(&format!("- 项目: `{}`\n", v["project"].as_str().unwrap_or("")));
    s.push_str(&format!(
        "- 端点: {}（covered_by_global_config {} · permitted {} · annotation_covered {} · uncovered {} · unknown {}）\n",
        cov["method_routes"].as_u64().unwrap_or(0),
        cov["covered_by_global_config"].as_u64().unwrap_or(0),
        cov["permitted_by_global_config"].as_u64().unwrap_or(0),
        cov["annotation_covered"].as_u64().unwrap_or(0),
        cov["uncovered"].as_u64().unwrap_or(0),
        cov["coverage_unknown"].as_u64().unwrap_or(0),
    ));
    let pa = &v["facts"]["permission_annotations"];
    s.push_str(&format!(
        "- 缺权限注解事实: total {} · by_classification={} · by_coverage={}\n",
        pa["total_hits"].as_u64().unwrap_or(0),
        pa["by_classification"],
        pa["by_coverage"],
    ));
    s.push_str(&format!(
        "- UI: {} {} · 链: {} · leads: {}（返回 {}）\n",
        v["facts"]["ui"]["candidates"].as_u64().unwrap_or(0),
        v["facts"]["ui"]["by_kind"],
        v["facts"]["chains"]["total"].as_u64().unwrap_or(0),
        v["counts"]["leads_total"].as_u64().unwrap_or(0),
        v["counts"]["leads_returned"].as_u64().unwrap_or(0),
    ));
    // 首屏视图摘要（仅新报告带 first_screen；旧 JSON/最小测试报告缺该键时跳过，不输出误导性 0）。
    if let Some(fs) = v["first_screen"].as_object() {
        if let Some(st) = fs.get("stats").and_then(|z| z.as_object()) {
            let layer = |k: &str| st.get("by_layer").and_then(|z| z.get(k)).and_then(|z| z.as_u64()).unwrap_or(0);
            let strength_brief = st.get("by_evidence_strength").and_then(|z| z.as_object()).map(|m| {
                let mut parts: Vec<String> = m.iter().map(|(k, v)| format!("{}={}", k, v.as_u64().unwrap_or(0))).collect();
                if parts.is_empty() { String::new() } else { format!(" · 证据强度 {{{}}}", parts.join(", ")) }
            }).unwrap_or_default();
            s.push_str(&format!(
                "- 首屏视图（展示层归并，不改原始 leads/证据判据/truth 评测）: 原始 leads {}（返回 {}）→ 簇 {}（展示 {}）· 代表行 {} + 成员覆盖 {}（折叠 {}）· 去重文件 {} · 层 focus {} / next {} / rest {}{}\n",
                st.get("leads_total").and_then(|z| z.as_u64()).unwrap_or(0),
                st.get("raw_leads_returned").and_then(|z| z.as_u64()).unwrap_or(0),
                st.get("groups_total").and_then(|z| z.as_u64()).unwrap_or(0),
                st.get("groups_returned").and_then(|z| z.as_u64()).unwrap_or(0),
                st.get("groups_returned").and_then(|z| z.as_u64()).unwrap_or(0),
                st.get("rows_represented").and_then(|z| z.as_u64()).unwrap_or(0),
                st.get("rows_folded").and_then(|z| z.as_u64()).unwrap_or(0),
                st.get("distinct_files_returned").and_then(|z| z.as_u64()).unwrap_or(0),
                layer("focus"), layer("next"), layer("rest"), strength_brief,
            ));
        }
    }
    // 模板/路由互指（有则显示；旧报告缺字段时跳过，不输出误导性的 0）。
    // 全量口径优先（template_render_linked_candidates_total），旧报告回退到 candidates。
    let linked_ui = v["facts"]["ui"]["template_render_linked_candidates_total"].as_u64().or_else(|| v["facts"]["ui"]["template_render_linked_candidates"].as_u64());
    if let Some(n) = linked_ui {
        s.push_str(&format!(
            "- 模板渲染链接: ui 候选 {} 条可挂到控制器视图路由（模板文件 {} 个）\n",
            n,
            v["facts"]["ui"]["template_render_linked_files"].as_u64().unwrap_or(0),
        ));
        if let Some(g) = v["facts"]["ui"]["template_render_linked_candidates_with_auth_gap_total"].as_u64() {
            s.push_str(&format!(
                "  - 其中渲染路由无方法级生效权限注解（annotation_state=absent）的 ui 候选: {} 条\n",
                g
            ));
        }
    }
    if let Some(x) = v["facts"]["xref"].as_object() {
        if let Some(n) = x.get("permission_leads_rendering_xss_templates").and_then(|z| z.as_u64()) {
            s.push_str(&format!(
                "- 互指（权限↔模板 XSS）: 缺权限注解端点中 {} / {} 个（经渲染链接）渲染了带结构性 XSS 候选的模板（涉及 {} 条路由）；详见 permission lead 的 `renders_xss_template` / `rendered_xss_templates`\n",
                n,
                x.get("permission_leads_rendering_xss_templates_total").and_then(|z| z.as_u64()).unwrap_or(0),
                x.get("routes_with_xss_templates").and_then(|z| z.as_u64()).unwrap_or(0),
            ));
        }
    }
    // 链层摘要（tier/killed_at/阻塞分布/by_kind）：旧报告缺字段时跳过，不输出误导性 0。
    if let Some(ch) = v["facts"]["chains"].as_object() {
        if let Some(total) = ch.get("total").and_then(|z| z.as_u64()) {
            let mut bits: Vec<String> = Vec::new();
            if let Some(bt) = ch.get("by_tier").and_then(|z| z.as_object()) {
                for (k, val) in bt.iter() {
                    bits.push(format!("{k}={}", val.as_u64().unwrap_or(0)));
                }
            }
            let mut line = format!("- 链层: {} 条", total);
            if !bits.is_empty() { line.push_str(&format!(" · by_tier {{{}}}", bits.join(", "))); }
            if let Some(bk) = ch.get("by_kind").and_then(|z| z.as_object()) {
                let mut kb: Vec<String> = Vec::new();
                for (k, val) in bk.iter() { kb.push(format!("{k}={}", val.as_u64().unwrap_or(0))); }
                if !kb.is_empty() { line.push_str(&format!(" · by_kind {{{}}}", kb.join(", "))); }
            }
            if let Some(cb) = ch.get("confirmed_blockers").and_then(|z| z.as_object()) {
                let named = cb.get("named_controllability").and_then(|z| z.as_u64()).unwrap_or(0);
                let no_entry = cb.get("no_entry_or_callback_entry").and_then(|z| z.as_u64()).unwrap_or(0);
                let structural = cb.get("structural_but_not_confirmed").and_then(|z| z.as_u64()).unwrap_or(0);
                line.push_str(&format!(" · 距 confirmed 阻塞: 无入口/callback 伪入口 {} · 有入口但缺参数级可控性 {} · structural 未 confirmed {}", no_entry, named, structural));
            }
            // 严格 proof 候选数（新字段；旧最小报告缺字段时不输出）。
            if let Some(p) = ch.get("proof_candidates_total").and_then(|z| z.as_u64()) {
                line.push_str(&format!(" · 严格参数级证明 {}", p));
            }
            if let Some(p) = ch.get("interproc_proof_candidates_total").and_then(|z| z.as_u64()) {
                line.push_str(&format!(" · 跨函数摘要控制证据 {}（不升 confirmed）", p));
            }
            if let Some(p) = ch.get("interproc_rejections_total").and_then(|z| z.as_u64()) {
                line.push_str(&format!(" · 跨函数摘要拒绝 {}", p));
            }
            s.push_str(&line);
            s.push('\n');
            if let Some(tpl) = ch.get("template_xss").and_then(|z| z.as_object()) {
                if let Some(n) = tpl.get("total").and_then(|z| z.as_u64()) {
                    let mut tb: Vec<String> = Vec::new();
                    if let Some(m) = tpl.get("by_tier").and_then(|z| z.as_object()) { for (k, val) in m.iter() { tb.push(format!("{k}={}", val.as_u64().unwrap_or(0))); } }
                    let mut kb: Vec<String> = Vec::new();
                    if let Some(m) = tpl.get("killed_at").and_then(|z| z.as_object()) { for (k, val) in m.iter() { kb.push(format!("{k}={}", val.as_u64().unwrap_or(0))); } }
                    let gap = tpl.get("render_links_auth_gap").and_then(|z| z.as_u64()).unwrap_or(0);
                    s.push_str(&format!("- 模板 XSS 桥接链: {} 条（tier {{{}}} · killed_at {{{}}} · render links auth_gap {}）——ui structural 候选 + 控制器视图渲染启发式链接；未证明实际渲染/数据流/可控性，全部 candidate，不计 confirmed\n", n, tb.join(", "), kb.join(", "), gap));
                }
            }
        }
    }
    // 模板侧数据流/写侧来源（启发式静态证据；旧报告缺该块时跳过）。
    if let Some(tdf) = v["facts"]["template_dataflow"].as_object() {
        if let Some(considered) = tdf.get("chains_considered").and_then(|z| z.as_u64()) {
            s.push_str(&format!("- 模板侧数据流（启发式静态证据，establishes_confirmed=false）: 考察 {} 条桥接链 · 模板变量 {} 个（已接 model→mapper 列 {} 个）· 有读路径 {} 条 · 写侧路由 {} 条（带方法级权限注解 {} · 缺注解 {} · 落在 xss.excludes 前缀 {}）· 未证明渲染/赋值控制/参数绑定，不计 confirmed\n", considered, tdf.get("variables_total").and_then(|z| z.as_u64()).unwrap_or(0), tdf.get("variables_resolved_to_mybatis").and_then(|z| z.as_u64()).unwrap_or(0), tdf.get("chains_with_read_path").and_then(|z| z.as_u64()).unwrap_or(0), tdf.get("write_routes_total").and_then(|z| z.as_u64()).unwrap_or(0), tdf.get("write_routes_with_method_permission_annotation").and_then(|z| z.as_u64()).unwrap_or(0), tdf.get("write_routes_without_method_permission_annotation").and_then(|z| z.as_u64()).unwrap_or(0), tdf.get("write_routes_excluded_by_xss_config").and_then(|z| z.as_u64()).unwrap_or(0)));
        }
    }
    // 扫描摘要（仅当本次跑了 --scan）：total → after_severity_filter → returned，预览上限与降档、检测器、推测性源。
    if let Some(sc) = v["facts"]["scan"].as_object() {
        let mode = sc.get("mode").and_then(|z| z.as_str()).unwrap_or("?");
        let mut line = format!(
            "- 扫描（--scan {}）: total {} → after_severity_filter {} → returned {}（truncated {} · downgraded {}",
            mode,
            sc.get("total").and_then(|z| z.as_u64()).unwrap_or(0),
            sc.get("after_severity_filter").and_then(|z| z.as_u64()).unwrap_or(0),
            sc.get("returned").and_then(|z| z.as_u64()).unwrap_or(0),
            sc.get("truncated").and_then(|z| z.as_bool()).unwrap_or(false),
            sc.get("downgraded").and_then(|z| z.as_u64()).unwrap_or(0),
        );
        if let Some(pl) = sc.get("preview_limit").and_then(|z| z.as_u64()) {
            line.push_str(&format!(" · preview_limit {}", pl));
        }
        if let Some(pv) = sc.get("previewed").and_then(|z| z.as_u64()) {
            line.push_str(&format!(" · previewed {}", pv));
        }
        line.push('）');
        s.push_str(&line);
        s.push('\n');
        if let Some(br) = sc.get("by_rule").and_then(|z| z.as_object()) {
            let mut rb: Vec<String> = Vec::new();
            for (k, val) in br.iter() { rb.push(format!("{}={}", k, val.as_u64().unwrap_or(0))); }
            if !rb.is_empty() {
                s.push_str(&format!("  - 检测器（by_rule）: {}\n", rb.join(" · ")));
            }
        }
        if let Some(ss) = sc.get("speculative_source_candidates").and_then(|z| z.as_u64()) {
            if ss > 0 {
                let tc = sc.get("taint_confirmed_candidates").and_then(|z| z.as_u64()).unwrap_or(0);
                s.push_str(&format!("  - 推测性源（回调捕获参数/被污染参数，core 已降一级严重度）: {} 条（其中已审阅确认 taint_confirmed={} 条，恢复一档）\n", ss, tc));
            }
        }
    }
    // 人工/动态复核摘要（新通道；旧报告缺该键时不输出）。三个判定字段分开，不改 tier。
    if let Some(cf) = v["facts"]["chains"].get("confirmation_summary") {
        if cf.is_object() {
            let st = cf["status"].as_str().unwrap_or("absent");
            s.push_str(&format!(
                "- 人工/动态复核（chain-confirmation/v1 · status={}）: 记录 {} 条，生效 {}，忽略 {} · confirmed_by_engine {} / reviewed_confirmed（人工声明）{} / dynamic_verified（白名单本地 fixture 实跑）{}\n",
                st,
                cf["records_total"].as_u64().unwrap_or(0),
                cf["records_applied"].as_u64().unwrap_or(0),
                cf["records_ignored"].as_u64().unwrap_or(0),
                cf["confirmed_by_engine"].as_u64().unwrap_or(0),
                cf["reviewed_confirmed"].as_u64().unwrap_or(0),
                cf["dynamic_verified"].as_u64().unwrap_or(0),
            ));
            if let Some(ig) = cf["ignored"].as_array() {
                for it in ig.iter().take(5) {
                    s.push_str(&format!("  - 未生效 `{}`（{}）: {}\n", it["id"].as_str().unwrap_or(""), it["chain_id"].as_str().unwrap_or(""), it["reason"].as_str().unwrap_or("")));
                }
            }
        }
    }
    s.push('\n');
    if let Some(sm) = v["facts"]["config"]["summary"].as_object() {
        let mut bits: Vec<String> = Vec::new();
        for (k, val) in sm.iter() {
            if val.is_null() { continue; }
            if let Some(scalar) = val.as_str() { bits.push(format!("{k}={scalar}")); }
            else if let Some(o) = val.as_object() {
                bits.push(format!("{k}={}（{}:{}）", o.get("value").and_then(|x| x.as_str()).unwrap_or(""), o.get("file").and_then(|x| x.as_str()).unwrap_or(""), o.get("line").and_then(|x| x.as_u64()).unwrap_or(0)));
            }
        }
        if !bits.is_empty() {
            s.push_str(&format!("- 配置事实: {}\n\n", bits.join(" · ")));
        }
    }
    // 首屏分层视图（人读优先）：每簇一行，列出代表 lead 与折叠成员数；legacy leads 全表仍保留在下方。
    // Phase 2：有 evidence_strength 的报告加一列（旧最小 JSON 缺该键时显示 '-'，不破坏既有表格）。
    if let Some(fs) = v["first_screen"].as_object() {
        if let Some(groups) = fs.get("groups").and_then(|g| g.as_array()) {
            s.push_str("## 首屏视图（展示层：同 source+file+kind 归并；不改原始 leads、证据判据或 truth 评测）\n\n");
            s.push_str("| 排名 | 层 | 优先级 | 证据强度 | 来源 | 位置 | 条数 | 焦点信号 | 代表 lead 摘要 |\n|---|---|---|---|---|---|---|---|---|\n");
            for g in groups {
                let p = &g["primary"];
                let loc = format!("{}:{}", g["file"].as_str().unwrap_or(""), p["line"].as_u64().unwrap_or(0));
                let sigs: Vec<String> = g["signals"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|z| z.to_string())).collect()).unwrap_or_default();
                let mut brief = p["why"].as_str().unwrap_or("").to_string();
                if let Some(k) = p["kind"].as_str() { brief = format!("{}: {}", k, brief); }
                let members: Vec<String> = g["members"].as_array().map(|a| a.iter().filter_map(|m| m["line"].as_u64().map(|n| n.to_string())).collect()).unwrap_or_default();
                if g["cluster_size"].as_u64().unwrap_or(1) > 1 {
                    brief.push_str(&format!(" 〔折叠 {} 行: {}{}〕", g["cluster_size"].as_u64().unwrap_or(1), members.iter().take(8).cloned().collect::<Vec<_>>().join(","), if members.len() > 8 { ",…" } else { "" }));
                }
                s.push_str(&format!(
                    "| {} | {} | {} | {} | {} | `{}` | {} | {} | {} |\n",
                    g["rank"].as_u64().unwrap_or(0),
                    g["layer"].as_str().unwrap_or(""),
                    g["priority"].as_str().unwrap_or(""),
                    g["evidence_strength"].as_str().unwrap_or("-"),
                    g["source"].as_str().unwrap_or(""),
                    loc,
                    g["cluster_size"].as_u64().unwrap_or(1),
                    sigs.join(", "),
                    brief.replace('|', "\\|"),
                ));
            }
            s.push_str("\n<details><summary>原始 leads 表（legacy，顺序与行数不变）</summary>\n\n");
        }
    }
    s.push_str("| 优先级 | 来源 | 证据类别 | 位置 | 是什么 | 为什么 | 证伪/下一步 |\n|---|---|---|---|---|---|---|\n");
    if let Some(items) = v["leads"].as_array() {
        for it in items {
            let loc = format!("{}:{}", it["file"].as_str().unwrap_or(""), it["line"].as_u64().unwrap_or(0));
            let what = it["fact"].as_str().unwrap_or("");
            let mut why = it["why"].as_str().unwrap_or("").to_string();
            // 互指附注（只在有链接/反向命中时加，不改变列数）：
            if let Some(links) = it["render_links"].as_array() {
                if !links.is_empty() {
                    let bits: Vec<String> = links
                        .iter()
                        .take(3)
                        .map(|l| {
                            format!(
                                "{} {} → {}:{}（视图返回行 {}）",
                                l["method"].as_str().unwrap_or("?"),
                                l["route"].as_str().unwrap_or("?"),
                                l["file"].as_str().unwrap_or("").rsplit('/').next().unwrap_or(""),
                                l["line"].as_u64().unwrap_or(0),
                                l["view_return_line"].as_u64().unwrap_or(0),
                            )
                        })
                        .collect();
                    let gap = it["render_links_auth_gap_count"].as_u64().unwrap_or(0);
                    let gap_note = if gap > 0 { format!("，其中 {} 条路由无方法级生效权限注解", gap) } else { String::new() };
                    why.push_str(&format!(" \u{3010}模板渲染入口: {}（render_links，启发式{}）\u{3011}", bits.join("；"), gap_note));
                }
            }
            if it["renders_xss_template"].as_bool() == Some(true) {
                let n = it["rendered_xss_template_count"].as_u64().unwrap_or(0);
                let names: Vec<String> = it["rendered_xss_templates"].as_array().map(|a| a.iter().take(3).map(|t| format!("{}:{}", t["template"].as_str().unwrap_or("").rsplit('/').next().unwrap_or(""), t["line"].as_u64().unwrap_or(0))).collect()).unwrap_or_default();
                why.push_str(&format!(" \u{3010}该路由渲染的模板有 {} 条结构性 XSS 候选（{}）\u{3011}", n, names.join("、")));
            }
            // 链 lead：把「距 confirmed 还缺什么」也带进人读表格的 why 列（JSON 里已有 missing_for_confirmed 字段）。
            if it["source"].as_str() == Some("chain") {
                if let Some(m) = it["template_dataflow_summary"].as_str() {
                    if !m.is_empty() {
                        why.push_str(&format!(" \u{3010}模板侧数据流（启发式）: {}\u{3011}", m));
                    }
                }
                if let Some(m) = it["missing_for_confirmed"].as_str() {
                    if !m.is_empty() {
                        let cb = if it["entry_is_callback"].as_bool() == Some(true) { "（入口为 callback 伪入口）" } else { "" };
                        why.push_str(&format!(" \u{3010}距 confirmed: {}{}\u{3011}", m, cb));
                    }
                }
                // 人工/动态复核标记（独立于 tier）；只在有结论时追加。
                if it["reviewed_confirmed"].as_bool() == Some(true) {
                    why.push_str(" 【人工审阅确认，非引擎证明】");
                } else if it["review"].is_object() && !it["review"].is_null() {
                    why.push_str(&format!(" 【人工结论: {}】", it["review"]["human_verdict"].as_str().unwrap_or("")));
                }
                if it["dynamic_verified"].as_bool() == Some(true) {
                    why.push_str(" 【本地白名单 fixture 复跑: payload_verified】");
                }
            }
            let next = it["refute"].as_str().unwrap_or("");
            s.push_str(&format!(
                "| {} | {} | {} | `{}` | {} | {} | `{}` |\n",
                it["priority"].as_str().unwrap_or("P3"),
                it["source"].as_str().unwrap_or(""),
                it["evidence_class"].as_str().unwrap_or(""),
                loc, what.replace('|', "\\|"), why.replace('|', "\\|"), next.replace('|', "\\|"),
            ));
        }
    }
    if v["first_screen"].as_object().map(|f| f.get("groups").is_some()).unwrap_or(false) {
        s.push_str("\n</details>\n");
    }
    s.push_str("\n> ");
    if let Some(h) = v["honesty"].as_array() {
        for (i, x) in h.iter().enumerate() {
            if i > 0 { s.push_str("；"); }
            s.push_str(x.as_str().unwrap_or(""));
        }
    }
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn xss_excludes_matches_template_path_and_route_prefix() {
        assert!(xss_excludes_match("/system/notice/*", "ruoyi-admin/src/main/resources/templates/system/notice/view.html", false));
        assert!(xss_excludes_match("/system/notice/*", "ruoyi-admin/src/main/resources/templates/system/notice/notice.html", false));
        assert!(!xss_excludes_match("/system/notice/*", "ruoyi-admin/src/main/resources/templates/system/demo/table.html", false));
        assert!(xss_excludes_match("/system/notice/*", "/system/notice", true));
        assert!(xss_excludes_match("/system/notice/*", "/system/notice/view/{noticeId}", true));
        assert!(!xss_excludes_match("/system/notice/*", "/system/notice2", true));
        assert!(xss_excludes_match("/a/*, /b/*", "/b/c", true));
        assert!(!xss_excludes_match("", "/x", true));
    }

    #[test]
    fn demo_and_api_doc_route_classifiers() {
        assert!(is_demo_or_test_controller_file("ruoyi-admin/src/main/java/com/ruoyi/web/controller/demo/DemoTableController.java"));
        assert!(is_demo_or_test_controller_file("foo/TestController.java"));
        assert!(!is_demo_or_test_controller_file("ruoyi-admin/src/main/java/com/ruoyi/web/controller/system/SysNoticeController.java"));
        assert!(is_api_doc_route("/v3/api-docs"));
        assert!(is_api_doc_route("/swagger-ui/index.html"));
        assert!(!is_api_doc_route("/system/notice"));
        assert!(is_state_changing_method("POST"));
        assert!(is_state_changing_method("delete"));
        assert!(!is_state_changing_method("GET"));
    }

    #[test]
    fn chain_missing_hint_is_non_empty_for_every_killed_stage() {
        for k in ["proof", "control", "argument", "reach", "guard", "grammar", "symbol", "locus", ""] {
            assert!(!chain_missing_hint(k).is_empty(), "empty hint for {k}");
        }
        assert!(chain_missing_hint("control").contains("可控性"));
        assert!(chain_missing_hint("argument").contains("常量"));
        assert!(chain_missing_hint("proof").contains("proof") && chain_missing_hint("proof").contains("证明"));
    }

    #[test]
    fn triage_markdown_header_includes_chain_summary_and_skips_missing_sections() {
        // 最小报告：只放 triage_markdown 会读到的字段，验证摘要行按字段存在性输出。
        let v = json!({
            "project": "/tmp/p",
            "facts": {
                "coverage": {"method_routes": 1, "covered_by_global_config": 1, "permitted_by_global_config": 0, "annotation_covered": 0, "uncovered": 0, "coverage_unknown": 0},
                "permission_annotations": {"total_hits": 0, "by_classification": {}, "by_coverage": {}},
                "ui": {"candidates": 2, "by_kind": {"xss": 1}, "by_tier": {"structural": 1}, "template_render_linked_candidates": 1, "template_render_linked_candidates_total": 1, "template_render_linked_files": 1, "template_render_linked_candidates_with_auth_gap_total": 1},
                "xref": {"permission_leads_rendering_xss_templates": 1, "permission_leads_rendering_xss_templates_total": 1, "routes_with_xss_templates": 1},
                "chains": {"total": 2, "by_tier": {"confirmed": 0, "structural": 1, "heuristic": 1}, "by_kind": {"deserialize": 1, "file_write": 1}, "confirmed_blockers": {"named_controllability": 0, "no_entry_or_callback_entry": 1, "structural_but_not_confirmed": 1}},
                "config": {"summary": {}}
            },
            "counts": {"leads_total": 3, "leads_returned": 3},
            "leads": [
                {"priority": "P1", "source": "ui", "evidence_class": "lead", "file": "t.html", "line": 48, "fact": "tier=structural", "why": "th:utext", "refute": "ctx-audit ui .", "render_links": [{"route": "/system/notice/view/{noticeId}", "method": "GET", "file": "a/SysNoticeController.java", "line": 112, "view_return_line": 116}], "render_links_auth_gap_count": 1},
                {"priority": "P2", "source": "chain", "evidence_class": "lead", "file": "a/GenController.java", "line": 255, "fact": "tier=structural", "why": "killed at control", "refute": "ctx-audit chain .", "missing_for_confirmed": "可控性未到参数级", "entry_is_callback": true},
                {"priority": "P2", "source": "permission", "evidence_class": "fact", "file": "a/SysNoticeController.java", "line": 112, "fact": "annotation_state=absent", "why": "仅靠全局门覆盖", "refute": "ctx-audit explain-route .", "renders_xss_template": true, "rendered_xss_template_count": 1, "rendered_xss_templates": [{"template": "view.html", "line": 48}]}
            ],
            "honesty": ["事实不是漏洞"]
        });
        let md = triage_markdown(&v);
        assert!(md.contains("链层: 2 条"), "missing chain summary: {md}");
        assert!(md.contains("by_tier {confirmed=0, heuristic=1, structural=1}"), "{md}");
        assert!(md.contains("距 confirmed 阻塞: 无入口/callback 伪入口 1"), "{md}");
        assert!(md.contains("模板渲染链接: ui 候选 1 条"), "{md}");
        assert!(md.contains("互指（权限↔模板 XSS）: 缺权限注解端点中 1 / 1 个"), "{md}");
        assert!(md.contains("模板渲染入口: GET /system/notice/view/{noticeId} → SysNoticeController.java:112（视图返回行 116）"), "{md}");
        assert!(md.contains("该路由渲染的模板有 1 条结构性 XSS 候选（view.html:48）"), "{md}");
        assert!(md.contains("距 confirmed: 可控性未到参数级（入口为 callback 伪入口）"), "{md}");
        assert!(!md.contains("扫描（--scan"), "scan summary must be absent without facts.scan: {md}");
        // facts.scan 存在时输出扫描摘要（preview_limit/previewed/by_rule 缺失也应容错）。
        let mut v2 = v.clone();
        v2["facts"]["scan"] = json!({"mode": "deep", "total": 541, "after_severity_filter": 313, "returned": 313, "truncated": false, "downgraded": 123, "preview_limit": 500, "previewed": 313, "by_rule": {"AstTaintScanner": 12, "CrossFileTaintAnalyzer": 64}, "speculative_source_candidates": 6});
        let md2 = triage_markdown(&v2);
        assert!(md2.contains("扫描（--scan deep）: total 541 → after_severity_filter 313 → returned 313"), "{md2}");
        assert!(md2.contains("preview_limit 500 · previewed 313"), "{md2}");
        assert!(md2.contains("AstTaintScanner=12"), "{md2}");
        assert!(md2.contains("推测性源（回调捕获参数/被污染参数，core 已降一级严重度）: 6 条"), "{md2}");
        // 旧报告无 template_xss 子块 → 不输出桥接链摘要，不能凭空显示 0。
        assert!(!md.contains("模板 XSS 桥接链:"), "{md}");
        // 带桥接子块时渲染一行且明确不计 confirmed。
        let mut v3 = v.clone();
        v3["facts"]["chains"]["template_xss"] = json!({"total": 89, "by_tier": {"heuristic": 89}, "killed_at": {"reach": 89}, "render_links_auth_gap": 25});
        let md3 = triage_markdown(&v3);
        assert!(md3.contains("模板 XSS 桥接链: 89 条（tier {heuristic=89} · killed_at {reach=89} · render links auth_gap 25）"), "{md3}");
        assert!(md3.contains("不计 confirmed"), "{md3}");
    }

    /// evaluate_triage_truth：match_strong_all（AND 组）与 match_strong_any（OR）并用；
    /// 独立强证据按 lead id 去重（strong_hits 可 > strong_evidence_count），跨 finding 汇总 distinct；
    /// evidence_expected=false 的条目不进强证据分母。
    #[test]
    fn truth_eval_strong_and_distinct_evidence_accounting() {
        let data = json!({
            "leads": [
                {"id": "T001", "priority": "P1", "source": "ui", "kind": "xss", "evidence_class": "lead", "file": "templates/a/notice.html", "line": 111, "expr": "row.noticeTitle", "context": "js_string_concat", "why": "onclick handler sink", "fact": "tier=structural"},
                {"id": "T002", "priority": "P1", "source": "ui", "kind": "url_binding", "evidence_class": "lead", "file": "templates/index.html", "line": 10, "expr": "menu.url", "url_scheme_unbounded": true, "why": "sink", "fact": "tier=structural"},
                {"id": "T003", "priority": "P2", "source": "ui", "kind": "xss", "evidence_class": "lead", "file": "static/js/ry-ui.js", "line": 547, "context": "js_sprintf_html", "why": "sink", "fact": "tier=structural"},
                {"id": "T004", "priority": "P3", "source": "scan", "kind": "Log Injection", "evidence_class": "lead", "file": "AsyncFactory.java", "line": 120, "why": "low", "fact": "severity=low"}
            ],
            "counts": {"leads_total": 4}
        });
        let truth = json!({"target": "unit-fixture", "findings": [
            {"id": "RY-A", "title": "utext", "evidence_expected": true, "match_any": ["th:utext"], "match_strong_any": ["[th:utext]"], "match_strong_all": [["notice/view.html", "th:utext"]]},
            {"id": "RY-B", "title": "js concat", "evidence_expected": true, "match_strong_all": [["notice.html", "js_string_concat", "onclick"]]},
            {"id": "RY-C", "title": "url", "evidence_expected": true, "match_strong_all": [["index.html", "url_scheme_unbounded", "structural"]]},
            {"id": "RY-D", "title": "ry-ui", "evidence_expected": true, "match_any": ["ry-ui.js"], "match_strong_any": ["js_sprintf_html"], "match_strong_all": [["ry-ui.js", "js_sprintf_html"], ["ry-ui.js", "js_attr_concat"]]},
            {"id": "RY-E", "title": "config only", "evidence_expected": false, "match_any": ["AsyncFactory"], "match_strong_any": ["Log Injection"]}
        ]});
        let ev = evaluate_triage_truth(&data, &truth);
        assert_eq!(ev["schema"], "triage-truth-eval/v1");
        assert_eq!(ev["truth_findings"], 5);
        assert_eq!(ev["leads_returned"], 4);
        // 4/5 命中；RY-A 无 th:utext lead（T001 是 onclick/js_string_concat）且 RY-B 无 match_strong_any 只有 all 组 → 强命中。
        let per = ev["per_finding"].as_array().unwrap();
        let by_id = |id: &str| per.iter().find(|f| f["id"] == id).unwrap().clone();
        let a = by_id("RY-A");
        assert_eq!(a["matched"], false, "RY-A should miss: {a}");
        let b = by_id("RY-B");
        assert_eq!(b["matched_strong"], true, "RY-B all-group should strong-hit: {b}");
        assert_eq!(b["strong_evidence_count"], 1, "{b}");
        let c = by_id("RY-C");
        assert_eq!(c["matched_strong"], true, "RY-C via url_scheme_unbounded boolean in blob: {c}");
        // RY-D：T003 命中 js_sprintf_html（any 与 all 第一组都成立）→ 1 条强证据（按 lead id 去重）。
        let d = by_id("RY-D");
        assert_eq!(d["matched_strong"], true, "{d}");
        assert_eq!(d["strong_evidence_count"], 1, "{d}");
        let e = by_id("RY-E");
        assert_eq!(e["matched_strong"], true, "{e}");
        assert_eq!(e["evidence_expected"], false, "{e}");
        // 汇总：matched 4 / strong 4（含 evidence_expected=false 的 RY-E）；evidence_expected 分母=4、强中 3 → 0.75。
        assert_eq!(ev["matched_findings"], 4, "{ev}");
        assert_eq!(ev["matched_strong_findings"], 4, "{ev}");
        assert_eq!(ev["evidence_expected_findings"], 4, "{ev}");
        assert_eq!(ev["strong_matched_evidence_expected"], 3, "{ev}");
        assert_eq!(ev["strong_recall_evidence_expected"], 0.75, "{ev}");
        assert_eq!(ev["strong_recall"], 0.8, "{ev}");
        assert_eq!(ev["recall"], 0.8, "{ev}");
        // 独立强证据 lead 跨 finding 去重：RY-B/RY-C/RY-D/RY-E 分别命中 T001/T002/T003/T004 → 4 条不同 lead。
        assert_eq!(ev["strong_evidence_leads_distinct"], 4, "{ev}");
        assert_eq!(ev["returned_leads_matching_strong_truth"], 4, "{ev}");
        assert_eq!(ev["returned_leads_matching_truth"], 4, "{ev}");
        // 同一 lead 同时命中两条 finding 时，distinct 仍只算 1（T003 同时命中 RY-D 的 any 与 all 两组，但只有一条 lead）。
        let truth2 = json!({"target": "unit-fixture-2", "findings": [
            {"id": "X1", "title": "x1", "match_any": ["ry-ui.js"], "match_strong_any": ["js_sprintf_html"]},
            {"id": "X2", "title": "x2", "match_any": ["ry-ui.js"], "match_strong_any": ["js_sprintf_html"]}
        ]});
        let ev2 = evaluate_triage_truth(&data, &truth2);
        assert_eq!(ev2["matched_strong_findings"], 2, "{ev2}");
        assert_eq!(ev2["strong_evidence_leads_distinct"], 1, "same lead counted once across findings: {ev2}");
        let x1 = ev2["per_finding"].as_array().unwrap().iter().find(|f| f["id"] == "X1").unwrap();
        assert_eq!(x1["strong_hits"], 1, "{x1}");
        assert_eq!(x1["strong_evidence_count"], 1, "{x1}");
    }

    /// 严格参数级证明进入 triage lead（而不是只让人看一个字符串标签）；
    /// 无 proof 的名字级线索不计入“有入口但缺参数级可控性”的已证候选。
    #[test]
    fn triage_exposes_intraproc_proof_and_only_counts_proven_candidates() {
        let root = std::env::temp_dir().join(format!("ctx-audit-param-proof-triage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("src/main/java/app");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("DemoController.java"), concat!(
            "package app;\n",
            "@RestController\n",
            "public class DemoController {\n",
            "    @GetMapping(\"/greet\")\n",
            "    public String greet(String name, HttpServletResponse response) {\n",
            "        String label = name.trim();\n",
            "        response.setHeader(\"X-Name\", label);\n",
            "        response.setHeader(\"Content-Length\", \"\" + label.length());\n",
            "        return \"ok\";\n",
            "    }\n",
            "}\n",
        )).unwrap();
        let report = audit_triage_report(&root, 0, None).expect("triage report");
        let chains = report["facts"]["chains"].clone();
        assert_eq!(chains["by_tier"]["confirmed"], 1, "{chains}");
        assert_eq!(chains["confirmed_blockers"]["named_controllability"], 1, "{chains}");
        assert_eq!(chains["confirmed_blockers"]["no_entry_or_callback_entry"], 0, "{chains}");
        assert_eq!(chains["proof_required"], true, "{chains}");
        assert_eq!(chains["proof_candidates_total"], 1, "{chains}");
        let leads: Vec<&serde_json::Value> = report["leads"].as_array().unwrap().iter().filter(|l| l["source"] == "chain").collect();
        assert_eq!(leads.len(), 2, "{}", report["leads"]);
        let confirmed = leads.iter().find(|l| l["priority"] == "P1").expect("confirmed chain lead P1");
        assert_eq!(confirmed["tier"], "confirmed", "{confirmed}");
        assert_eq!(confirmed["controllability"], "parameter_mapped", "{confirmed}");
        assert_eq!(confirmed["controllability_basis"], "param_def_use", "{confirmed}");
        assert_eq!(confirmed["controllability_proof"]["kind"], "intraproc_request_param_def_use", "{confirmed}");
        assert!(confirmed["controllability_proof"]["sources"].as_array().unwrap().iter().any(|s| s == "name:String"), "{confirmed}");
        assert!(confirmed["controllability_proof"]["propagations"].as_array().unwrap().iter().any(|p| p["to"] == "label"), "{confirmed}");
        // The sibling Content-Length uses label.length (numeric property), not the header value.
        let other = leads.iter().find(|l| l["priority"] != "P1").expect("structural sibling chain");
        assert_ne!(other["tier"], "confirmed", "{other}");
        assert!(other["controllability_proof"].is_null(), "{other}");
        // 数值实参链已被控制门拦在 control（不是“等人工终验”的已证候选）；
        // 只有穿过所有漏斗级却无严格 proof 的伪/名字级候选才应给出 proof 缺失提示。
        assert_eq!(other["tier"], "structural", "{other}");
        assert_eq!(other["killed_at"], "control", "{other}");
        assert!(other["missing_for_confirmed"].as_str().unwrap_or("").contains("可控性未到参数级"), "{other}");
        let md = triage_markdown(&report);
        assert!(md.contains("by_tier {confirmed=1, heuristic=0, structural=1}") || md.contains("confirmed=1"), "{md}");
        assert!(md.contains("有入口但缺参数级可控性 1"), "{md}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
