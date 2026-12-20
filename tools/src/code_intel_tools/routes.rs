// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! 端点表 / 单条路由判定 / 敏感返回面 —— `get_project_routes`、`explain_route` 与 CLI 共用。
//!
//! 设计要点（R249 能力实测的产物）：
//!
//! - **端点表逻辑只写一次**：项目级扫描（策略链只构建一次 → 逐文件标注覆盖）在这里实现，
//!   MCP 工具与 `ctx-audit diff-routes` 都调它，避免两条口径漂移。
//! - **索引截断必须影响结论**：内容索引达到文件数上限时，路由表本身就是残缺的，
//!   此时任何 `no_global_config_found` 都不可信 → 降级为 `coverage_unknown` 并带 caveat，
//!   而不是继续输出"高置信的错答案"。
//! - **单条路由判定要可机械证伪**：`explain_route` 输出 decided_by（逐项检查 + 出处）
//!   与 `falsify`（一条能跑的命令），把"信任成本"换成"运行一条命令"。
//! - **敏感返回面**是启发式：只报在 handler 窗口里**读到**的字段名命中，不推断泄漏。

use super::*;
use std::collections::BTreeMap;

/// 敏感字段命名线索（小写匹配）。只做"读到即报"，不做推断。
pub(crate) const SENSITIVE_FIELD_HINTS: [&str; 17] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "aes",
    "aeskey",
    "token",
    "accesstoken",
    "refreshtoken",
    "apikey",
    "api_key",
    "accesskey",
    "secretkey",
    "credential",
    "privatekey",
    "adminusername",
    "sessionid",
];

/// 鉴权注解名单（方法级/类级）。命中即视为"声明式鉴权注解存在"。
pub(crate) const AUTH_ANNOTATIONS: [&str; 12] = [
    "SaCheckLogin",
    "SaCheckRole",
    "SaCheckPermission",
    "SaCheckSafe",
    "PreAuthorize",
    "PostAuthorize",
    "RequiresPermissions",
    "RequiresRoles",
    "Secured",
    "RolesAllowed",
    "PermitAll",
    "DenyAll",
];

/// 端点表过滤参数（与工具入参一一对应）。
#[derive(Clone, Debug)]
pub(crate) struct RouteFilter {
    pub(crate) min_role: String,
    pub(crate) route_pattern: String,
    pub(crate) only_uncovered: bool,
}

impl Default for RouteFilter {
    fn default() -> Self {
        Self {
            min_role: "production".to_string(),
            route_pattern: String::new(),
            only_uncovered: false,
        }
    }
}

/// 一次端点扫描的完整产物：`data` 即信封里的 `data` 对象。
pub(crate) struct RouteTable {
    pub(crate) data: Value,
    pub(crate) provenance: Vec<Provenance>,
    pub(crate) reasons: Vec<&'static str>,
    /// 内容索引是否因文件数上限被截断（决定结论可信度）
    pub(crate) index_truncated: bool,
}

/// `coverage_unknown` 之外的"未覆盖"判定集合。
pub(crate) fn is_uncovered_verdict(v: &str) -> bool {
    matches!(
        v,
        "no_global_config_found" | "no_global_match_found" | "coverage_unknown"
    )
}

/// 项目级端点表：策略链只构建一次，再逐文件标注覆盖（O(N) 而非逐文件 O(N²)）。
pub(crate) fn compute_routes(
    root: &Path,
    files: &[(String, String)],
    id: &str,
    refresh: bool,
    filter: &RouteFilter,
    index_truncated: bool,
) -> RouteTable {
    let bundle = policy_bundle(root, files, id);
    let policy_files: &[(String, String)] = &bundle.files;
    let excluded_policy_sources = bundle.excluded.clone();
    let mut all_chains = security_config_chains(policy_files);
    all_chains.extend(reactive_security_chains(policy_files));
    all_chains.extend(spring_xml_security_chains(policy_files));
    all_chains.extend(shiro_filter_chains(policy_files));
    all_chains.extend(sa_token_security_chains(policy_files));
    let container_filters = container_filter_registrations(policy_files);
    let interceptor_regs = interceptor_registrations(policy_files);
    let exclude_patterns = interceptor_exclude_patterns(policy_files);
    let mut routes: Vec<Value> = Vec::new();
    let mut provenance: Vec<Provenance> = Vec::new();
    let mut routes_total = 0usize;
    let mut files_with_routes = 0usize;
    let mut truncated_at_limit = false;
    let mut nonproduction_files_present = 0usize;
    let mut unparsed_route_files = 0usize;
    let mut unparsed_route_samples: Vec<Value> = Vec::new();
    let mut unmodelled_stacks: std::collections::BTreeMap<&'static str, usize> = Default::default();
    let mut route_roles: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let (sindex, _, _) = crate::symbol_index::get_or_build(root, refresh, None);
    let aspect_annotations = aspect_backed_annotations(files);
    let route_cap = max_project_route_hits();
    let mut annotation_covered_count = 0usize;
    let mut helper_index: Option<HelperAuthIndex> = None;
    let mut dynamic_registration_files = 0usize;
    let mut dynamic_registration_samples: Vec<Value> = Vec::new();
    // 跨文件 Express mount 前缀（`app.use('/api', posts)` → posts 文件整体加 /api）
    let mount_prefixes = express_mount_prefixes(files);
    for (path, content) in files.iter() {
        if !crate::symbol_index::is_code_file(path) {
            continue;
        }
        if policy_file_role(path) != "production" {
            nonproduction_files_present += 1;
        }
        let unmodelled = unmodelled_route_declaration(path, content);
        if let Some(fw_name) = unmodelled {
            unparsed_route_files += 1;
            *unmodelled_stacks.entry(fw_name).or_default() += 1;
            if unparsed_route_samples.len() < 5 {
                unparsed_route_samples.push(json!({"file": path, "framework": fw_name}));
            }
        }
        // 运行期动态注册端点（注解扫描看不到）——必须告警，不能沉默
        for (kind, line) in dynamic_registration_sites(path, content) {
            if !dynamic_registration_samples
                .iter()
                .any(|v| v.get("file").and_then(|f| f.as_str()) == Some(path.as_str()))
            {
                dynamic_registration_files += 1;
            }
            if dynamic_registration_samples.len() < 5 {
                dynamic_registration_samples
                    .push(json!({"kind": kind, "file": path, "line": line}));
            }
        }
        let mount_prefix = mount_prefixes.get(path).map(|s| s.as_str()).unwrap_or("");
        let mut scan = scan_routes_in_file_prefixed(path, content, "", id, mount_prefix);
        // Next.js app-router：page/route 文件即路由（文件系统路由，注解扫描看不到）
        let mut next_routes = next_app_router_routes(path, content);
        if !next_routes.is_empty() {
            scan.routes_total += next_routes.len();
            scan.routes.append(&mut next_routes);
        }
        // 未建模栈里"顺带"报出来的路由，必须在条目上标明栈名：
        // 否则消费者会把 method=ANY 的疑似路由当成已建模结论。
        if let Some(fw_name) = unmodelled {
            for r in scan.routes.iter_mut() {
                if let Some(obj) = r.as_object_mut() {
                    obj.insert("unmodelled_stack".to_string(), json!(fw_name));
                }
            }
        }
        if scan.routes_total > 0 {
            files_with_routes += 1;
        }
        routes_total += scan.routes_total;
        for mut r in scan.routes {
            if routes.len() >= route_cap {
                truncated_at_limit = true;
                break;
            }
            if let Some(obj) = r.as_object_mut() {
                obj.insert("file".to_string(), json!(path));
            }
            let role = r
                .get("file_role")
                .and_then(|v| v.as_str())
                .unwrap_or("production")
                .to_string();
            *route_roles.entry(role).or_insert(0) += 1;
            if let Some(line) = r.get("line").and_then(|v| v.as_u64()) {
                provenance.push(prov(path, line as u32, id));
            }
            routes.push(r);
        }
        if truncated_at_limit {
            break;
        }
    }
    // 非 Controller 端点（RuoYi 盲区 A9：Druid 监控台 / springdoc / Swagger UI）：
    // 这些端点由第三方 Servlet/自动配置注册，不在任何 @Controller 里，但同样是可达 HTTP 入口。
    // 只根据项目内的**明确注册/依赖事实**合成路由（不猜）：
    //   - Druid：`StatViewServlet` 注册（`DruidStatViewServlet` / `ServletRegistrationBean` + `/druid/*`）→ /druid/*；
    //   - springdoc / Swagger：`springdoc` 或 `springfox`/`swagger-ui` 依赖或配置 → /v3/api-docs、/swagger-ui/**、/swagger-resources/**、/v2/api-docs。
    // 其鉴权由上层 `annotate_route_coverage` 按 Shiro/Spring 链规则照常判定（例如 RuoYi Shiro `/** = user`
    // ⇒ covered_by_global_config，但只有 user 级，不等于有细粒度权限）。
    {
        let mut tp_count = 0usize;
        for (fpath, content) in files.iter() {
            let low = fpath.replace('\\', "/").to_ascii_lowercase();
            let c_low = content.to_ascii_lowercase();
            if low.ends_with(".java") && (content.contains("StatViewServlet") || content.contains("DruidStatViewServlet") || c_low.contains("druid-starter") && c_low.contains("servletregistrationbean")) {
                if routes.len() >= route_cap { truncated_at_limit = true; break; }
                let line = content.lines().position(|l| l.contains("StatViewServlet") || l.contains("/druid")).map(|i| (i + 1) as u64).unwrap_or(1);
                let mut route = json!({"http_method": "ANY", "route": "/druid/*", "line": line, "scope": "method", "text": format!("{}:* → Druid StatViewServlet", "/druid"), "route_source": "third_party_registration", "third_party": "druid", "file": fpath});
                if let Some(o) = route.as_object_mut() { o.insert("file_role".to_string(), json!("production")); o.insert("route_path_unresolved".to_string(), json!(false)); }
                routes.push(route);
                tp_count += 1;
            }
            // 依赖/构建清单文件才作为 springdoc/springfox/swagger 端点的合成依据；logback.xml 等
            // 运行配置里的 logger 名（`org.springdoc` 等）不是依赖声明，曾把 logback.xml:80 误合成 /v3/api-docs、/swagger-ui/**。
            let is_dep_manifest = low.ends_with(".gradle") || low.ends_with(".kts") || low.ends_with("pom.xml") || low.ends_with("build.gradle") || low.contains("/pom.xml") || low.contains("build.gradle");
            if is_dep_manifest && (c_low.contains("springdoc") || c_low.contains("springfox") || c_low.contains("swagger-ui") || c_low.contains("knife4j")) {
                let is_springdoc = c_low.contains("springdoc") || c_low.contains("knife4j");
                let mut items = vec![];
                if is_springdoc { items.push(("/v3/api-docs", "GET")); items.push(("/swagger-ui/**", "GET")); }
                if c_low.contains("springfox") || c_low.contains("swagger") { items.push(("/v2/api-docs", "GET")); items.push(("/swagger-resources/**", "GET")); }
                let line = content.lines().position(|l| { let ll=l.to_ascii_lowercase(); ll.contains("springdoc") || ll.contains("springfox") || ll.contains("swagger-ui") || ll.contains("knife4j") }).map(|i| (i + 1) as u64).unwrap_or(1);
                for (route_path, method) in items {
                    if routes.len() >= route_cap { truncated_at_limit = true; break; }
                    let mut route = json!({"http_method": method, "route": route_path, "line": line, "scope": "method", "text": route_path, "route_source": "third_party_dependency", "third_party": if is_springdoc {"springdoc"} else {"springfox"}, "file": fpath});
                    if let Some(o) = route.as_object_mut() { o.insert("file_role".to_string(), json!("production")); o.insert("route_path_unresolved".to_string(), json!(false)); }
                    routes.push(route);
                    tp_count += 1;
                }
            }
            // 配置文件里的路径开关：`xss.excludes` / `springdoc.api-docs.path` 等不改端点枚举，只留事实。
        }
        let _ = tp_count;
    }

    // 多模块：按端点所在文件挑生效链，逐文件标注 `coverage_scope`
    let graph = &bundle.graph;
    let mut by_file: std::collections::BTreeMap<String, Vec<usize>> = Default::default();
    for (i, r) in routes.iter().enumerate() {
        if let Some(f) = r.get("file").and_then(|v| v.as_str()) {
            by_file.entry(f.to_string()).or_default().push(i);
        }
    }
    for (file, idxs) in by_file.iter() {
        let (scoped, scope_label) = graph.scoped_chains(&all_chains, file);
        let mut group: Vec<Value> = idxs.iter().map(|i| routes[*i].clone()).collect();
        annotate_route_coverage(&mut group, &scoped);
        annotate_container_filters(&mut group, &container_filters);
        annotate_interceptors(&mut group, &interceptor_regs);
        annotate_interceptor_excludes(&mut group, &exclude_patterns);
        // 中间件鉴权（Express app.use / Flask before_request）：补声明式配置覆盖不到的短板
        annotate_middleware_coverage(&mut group, files);
        annotate_unresolved_go_middleware(&mut group, files);
        // 注解级覆盖：`@SaCheckLogin` / `@PreAuthorize` 等只有**有消费者**时才算数。
        // 实测缺口（R254）：未覆盖清单原先只看路径规则，把 3 条注解覆盖的端点算成"未覆盖"。
        let content_opt = files
            .iter()
            .find(|(p, _)| p.as_str() == file.as_str())
            .map(|(_, c)| c.as_str());
        if let Some(content) = content_opt {
            for (k, i) in idxs.iter().enumerate() {
                if group[k].get("scope").and_then(|v| v.as_str()) != Some("method") {
                    continue;
                }
                let line = routes[*i].get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let anns = auth_annotations_near(content, line);
                let mut effective = anns.iter().find_map(|a| {
                    let name = a.get("annotation").and_then(|v| v.as_str()).unwrap_or("");
                    annotation_effective(name, files).then(|| name.to_string())
                });
                let mut aspect_by: Option<String> = None;
                if effective.is_none() {
                    aspect_by = custom_auth_annotation_near(content, line, &aspect_annotations);
                    effective = aspect_by.clone();
                }
                // 注解状态落表（RuoYi 盲区：authz 不报缺权限注解、链档看不见方法级注解）。
                // 这是“读到了什么”的事实字段，不改 global_coverage 枚举；“缺注解”须结合
                // global_coverage 一起读，不能单独当漏洞。
                let state = if effective.is_some() {
                    if aspect_by.is_some() { "aspect" } else { "covered" }
                } else if anns.is_empty() {
                    "absent"
                } else {
                    "present_without_consumer"
                };
                let ann_names: Vec<String> = anns
                    .iter()
                    .filter_map(|a| a.get("annotation").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .collect();
                if let Some(obj) = group[k].as_object_mut() {
                    obj.insert("annotation_state".to_string(), json!(state));
                    obj.insert("annotations_present".to_string(), json!(ann_names));
                    obj.insert("annotation_effective_by".to_string(), json!(effective));
                    obj.insert("annotation_aspect_by".to_string(), json!(aspect_by));
                }
                if let Some(name) = effective {
                    if let Some(obj) = group[k].as_object_mut() {
                        obj.insert("annotation_covered".to_string(), json!(true));
                        obj.insert("annotation_covered_by".to_string(), json!(name));
                        let cov = obj.get("global_coverage").and_then(|v| v.as_str()).unwrap_or("");
                        if cov.starts_with("no_global") || cov == "coverage_unknown" || cov == "unknown" || cov.is_empty() {
                            obj.insert("global_coverage".to_string(), json!("covered_by_annotation"));
                        }
                    }
                }
            }
        }
        // 类不是 Spring Bean ⇒ 映射注解不会被注册：与 explain_route 口径保持一致，
        // 否则端点表会说"未覆盖"、单条判定会说"非端点"（R250 实测到的自相矛盾）。
        if let Some((_, content)) = files.iter().find(|(p, _)| p == file) {
            for (k, i) in idxs.iter().enumerate() {
                if group[k].get("scope").and_then(|v| v.as_str()) != Some("method") {
                    continue;
                }
                let line = routes[*i].get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if file_route_is_bean(content, line, file) == Some(false) {
                    if let Some(obj) = group[k].as_object_mut() {
                        obj.insert("not_an_endpoint".to_string(), json!(true));
                        obj.insert(
                            "coverage_caveat".to_string(),
                            json!("declaring_class_not_a_bean"),
                        );
                    }
                }
            }
        }
        // 路由内 helper 鉴权：handler 直接调用或一跳内调用的函数含鉴权/session 校验

        for (k, i) in idxs.iter().enumerate() {
            if group[k].get("annotation_covered").and_then(|v| v.as_bool()) == Some(true) {
                continue;
            }
            let cov = group[k]
                .get("global_coverage")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !(cov.starts_with("no_global") || cov == "coverage_unknown" || cov == "unknown" || cov.is_empty()) {
                continue;
            }
            let line = routes[*i].get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            if helper_index.is_none() {
                helper_index = Some(build_helper_auth_index(files));
            }
            let hidx = helper_index.as_ref().unwrap();
            let Some(content) = files.iter().find(|(p, _)| p == file).map(|(_, c)| c.as_str()) else {
                continue;
            };
            if handler_self_auth(content, line) {
                if let Some(obj) = group[k].as_object_mut() {
                    obj.insert("global_coverage".to_string(), json!("covered_by_internal_auth"));
                    obj.insert("internal_auth_via".to_string(), json!("handler_self_auth"));
                }
                continue;
            }
            let seeds: Vec<String> = body_of(content, line)
                .map(|b| chain::calls(&b).into_iter().map(|(n, _, _, _, _)| n).collect())
                .unwrap_or_default();
            if let Some(via) = helper_auth_via(hidx, &seeds) {
                if let Some(obj) = group[k].as_object_mut() {
                    obj.insert("global_coverage".to_string(), json!("covered_by_internal_auth"));
                    obj.insert("internal_auth_via".to_string(), json!(via));
                }
            }
        }
        for (k, i) in idxs.iter().enumerate() {
            let mut v = std::mem::take(&mut group[k]);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("coverage_scope".to_string(), json!(scope_label));
            }
            routes[*i] = v;
        }
    }
    let route_paths_unresolved = routes
        .iter()
        .filter(|r| r.get("route").map(|v| v.is_null()).unwrap_or(true))
        .count();
    let excluded_policy_json: Vec<Value> = excluded_policy_sources
        .iter()
        .map(|(p, role)| json!({"file": p, "role": role}))
        .collect();
    // 未建模保护栈（如 JAX-RS 过滤器）：项目级同样不得报"没有保护"，
    // 与单文件口径保持一致 —— 改写为 framework_not_modeled 并带 caveat。
    let unmodeled_signals = unmodeled_protection_signals(policy_files);
    if !unmodeled_signals.is_empty() && all_chains.is_empty() {
        let (fw_name, fw_file, fw_line) = unmodeled_signals[0].clone();
        for r in routes.iter_mut() {
            if r.get("scope").and_then(|v| v.as_str()) == Some("class") {
                continue;
            }
            if r.get("global_coverage").and_then(|v| v.as_str()) == Some("no_global_config_found") {
                if let Some(obj) = r.as_object_mut() {
                    obj.insert(
                        "global_coverage".to_string(),
                        json!("framework_not_modeled"),
                    );
                    obj.insert(
                        "coverage_caveat".to_string(),
                        json!("unmodeled_protection_signal"),
                    );
                    obj.insert("unmodeled_framework".to_string(), json!(fw_name));
                    obj.insert(
                        "unmodeled_source".to_string(),
                        json!({"file": fw_file, "line": fw_line}),
                    );
                }
            }
        }
    }
    // 索引截断：路由表本身残缺 → 一切"没有保护"的结论降级为 coverage_unknown。
    // 这是 R249 实测暴露的最坏失败模式（halo：3 vs 221 条路由，结论整体翻转）。
    if index_truncated {
        for r in routes.iter_mut() {
            if r.get("scope").and_then(|v| v.as_str()) == Some("class") {
                continue;
            }
            let verdict = r
                .get("global_coverage")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if verdict == "no_global_config_found" || verdict == "no_global_match_found" {
                if let Some(obj) = r.as_object_mut() {
                    obj.insert("global_coverage".to_string(), json!("coverage_unknown"));
                    obj.insert(
                        "coverage_caveat".to_string(),
                        json!("index_truncated_at_limit"),
                    );
                }
            }
        }
    }
    // A1：端点过滤（默认只保留生产角色）与「未覆盖清单」
    let min_role = filter.min_role.to_lowercase();
    let route_pattern = filter.route_pattern.to_lowercase();
    let total_before_filter = routes.len();
    let mut filtered_by_role = 0usize;
    let mut filtered_by_pattern = 0usize;
    let mut kept: Vec<Value> = Vec::new();
    for mut r in routes.into_iter() {
        let role = r
            .get("file_role")
            .and_then(|v| v.as_str())
            .unwrap_or("production");
        if min_role != "any" && role != min_role {
            filtered_by_role += 1;
            continue;
        }
        if min_role == "any" && role != "production" {
            if let Some(obj) = r.as_object_mut() {
                obj.insert("non_production".to_string(), json!(true));
            }
        }
        if !route_pattern.is_empty() {
            let rt = r
                .get("route")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase();
            if !rt.contains(&route_pattern) {
                filtered_by_pattern += 1;
                continue;
            }
        }
        kept.push(r);
    }
    let key = |r: &Value| {
        (
            r.get("file")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            r.get("line").and_then(|v| v.as_u64()).unwrap_or(0),
        )
    };
    kept.sort_by_key(key);
    let mut verdict_counts: std::collections::BTreeMap<String, usize> = Default::default();
    let mut uncovered: Vec<Value> = Vec::new();
    let mut not_an_endpoint_count = 0usize;
    let mut annotation_covered_count = 0usize;
    for r in kept.iter() {
        if r.get("not_an_endpoint").and_then(|v| v.as_bool()) == Some(true) {
            not_an_endpoint_count += 1;
            *verdict_counts
                .entry("not_an_endpoint".to_string())
                .or_default() += 1;
            continue;
        }
        if r.get("annotation_covered").and_then(|v| v.as_bool()) == Some(true) {
            annotation_covered_count += 1;
            continue;
        }
        let v = r
            .get("global_coverage")
            .and_then(|x| x.as_str())
            .unwrap_or("unknown")
            .to_string();
        *verdict_counts.entry(v.clone()).or_default() += 1;
        if v == "no_global_config_found"
            || v == "no_global_match_found"
            || v == "excluded_from_interceptor"
        {
            uncovered.push(r.clone());
        }
    }
    // 未覆盖之外的"待判"路由：unknown / coverage_unknown / ambiguous 不应被 only_uncovered 静默吞掉。
    let mut needs_triage_count = 0usize;
    let mut needs_triage_samples: Vec<Value> = Vec::new();
    for r in kept.iter() {
        let cov = r
            .get("global_coverage")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .unwrap_or("unknown");
        if cov == "unknown" || cov == "coverage_unknown" || cov == "ambiguous_across_chains" {
            needs_triage_count += 1;
            if needs_triage_samples.len() < 20 {
                needs_triage_samples.push(json!({
                    "route": r.get("route").cloned().unwrap_or(Value::Null),
                    "http_method": r.get("http_method").cloned().unwrap_or(Value::Null),
                    "file": r.get("file").cloned().unwrap_or(Value::Null),
                    "line": r.get("line").cloned().unwrap_or(Value::Null),
                    "global_coverage": cov,
                }));
            }
        }
    }
    let routes: Vec<Value> = if filter.only_uncovered {
        uncovered.clone()
    } else {
        kept
    };
    let class_declarations = routes
        .iter()
        .filter(|r| r.get("scope").and_then(|v| v.as_str()) == Some("class"))
        .count();
    let mut reasons: Vec<&'static str> = vec!["project_level_scan", "syntax_scan"];
    if truncated_at_limit {
        reasons.push("truncated_at_limit");
    }
    if index_truncated {
        reasons.push("index_truncated_at_limit");
    }
    if route_paths_unresolved > 0 {
        reasons.push("route_paths_unresolved");
    }
    if !excluded_policy_json.is_empty() {
        reasons.push("policy_sources_excluded_nonproduction");
    }
    if nonproduction_files_present > 0 {
        reasons.push("nonproduction_files_present_see_route_roles");
    }
    if unparsed_route_files > 0 {
        reasons.push("unmodelled_route_declarations_present");
    }
    provenance.truncate(route_cap);
    let data = json!({
        "files_indexed": files.len(),
        "files_with_routes": files_with_routes,
        "routes": routes,
        // 索引截断时"未覆盖清单"不可信：显式抑制，而不是给一份残缺工单
        "uncovered_endpoints": if index_truncated { Vec::<Value>::new() } else { uncovered.clone() },
        "needs_triage": {
            "count": needs_triage_count,
            "samples": needs_triage_samples,
            "note": "global_coverage 为 unknown/coverage_unknown/ambiguous_across_chains：需要人工或 further-probe 判定，不能当作已覆盖",
        },
        "uncovered_suppressed_by_truncation": index_truncated,
        "verdict_counts": verdict_counts,
        "filter": {
            "min_role": min_role,
            "route_pattern": route_pattern,
            "only_uncovered": filter.only_uncovered,
            "total_before": total_before_filter,
            "filtered_by_role": filtered_by_role,
            "filtered_by_pattern": filtered_by_pattern,
        },
        "route_roles": route_roles,
        "route_paths_unresolved": route_paths_unresolved,
        "not_an_endpoint_routes": not_an_endpoint_count,
        "annotation_covered_routes": annotation_covered_count,
        "dynamic_endpoint_registrations": dynamic_registration_files,
        "dynamic_registration_samples": dynamic_registration_samples,
        "total_hits": {
            "routes": routes.len(),
            "method_routes": routes.len() - class_declarations,
            "class_declarations": class_declarations,
            "counts_scope": "returned",
            "scanned_routes": routes_total,
        },
        "limit": route_cap,
        "truncated_at_limit": truncated_at_limit,
        "index_truncated_at_limit": index_truncated,
        "limits": {
            "max_files": max_index_files(),
            "max_project_routes": route_cap,
        },
        "unmodelled_route_files": unparsed_route_files,
        "unmodelled_route_stacks": unmodelled_stacks,
        "unmodelled_route_samples": unparsed_route_samples,
        "policy_sources": {
            "used": policy_files.len(),
            "excluded_total": excluded_policy_json.len(),
            "excluded": excluded_policy_json,
        },
        "index": symbol_index_stats(&sindex, crate::symbol_index::HitSource::Miss, 0),
    });
    RouteTable {
        data,
        provenance,
        reasons,
        index_truncated,
    }
}

/// brief 视图：只留"判定所需"的字段（R249：完整信封 2.9KB/路由，无法进上下文）。
///
/// 保留字段刻意与既有消费方（工单生成器/回放脚本）对齐：
/// `route / http_method / file / line / scope / global_coverage / coverage_scope / global_match`。
pub(crate) fn brief_route(r: &Value) -> Value {
    let pick = |k: &str| r.get(k).cloned().unwrap_or(Value::Null);
    let mut out = json!({
        "route": pick("route"),
        "http_method": pick("http_method"),
        "file": pick("file"),
        "line": pick("line"),
        "scope": pick("scope"),
        "global_coverage": pick("global_coverage"),
        "coverage_scope": pick("coverage_scope"),
    });
    if let Some(m) = r.get("global_match").filter(|m| m.is_object()) {
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "global_match".to_string(),
                json!({
                    "pattern": m.get("pattern").cloned().unwrap_or(Value::Null),
                    "clause": m.get("clause").cloned().unwrap_or(Value::Null),
                    "file": m.get("file").cloned().unwrap_or(Value::Null),
                    "line": m.get("line").cloned().unwrap_or(Value::Null),
                }),
            );
        }
    }
    if r.get("not_an_endpoint").and_then(|v| v.as_bool()) == Some(true) {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("not_an_endpoint".to_string(), json!(true));
        }
    }
    if let Some(caveat) = r.get("coverage_caveat").filter(|v| !v.is_null()) {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("coverage_caveat".to_string(), caveat.clone());
        }
    }
    out
}

/// 一行一条的文本视图（LLM 可直接读，154 路由约 15KB）。
///
/// 格式：`METHOD route  file:line  verdict  [<- matched pattern @ file:line]`
pub(crate) fn brief_route_line(r: &Value) -> String {
    let method = r
        .get("http_method")
        .and_then(|v| v.as_str())
        .unwrap_or("ANY");
    let route = r
        .get("route")
        .and_then(|v| v.as_str())
        .unwrap_or("<unresolved>");
    let file = r.get("file").and_then(|v| v.as_str()).unwrap_or("");
    let line = r.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
    let verdict = if r.get("not_an_endpoint").and_then(|v| v.as_bool()) == Some(true) {
        "not_an_endpoint"
    } else {
        r.get("global_coverage")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
    };
    let matched = match r.get("global_match").filter(|m| m.is_object()) {
        Some(m) => format!(
            "  <- {} @ {}:{}",
            m.get("pattern").and_then(|v| v.as_str()).unwrap_or(""),
            m.get("file").and_then(|v| v.as_str()).unwrap_or(""),
            m.get("line").and_then(|v| v.as_u64()).unwrap_or(0)
        ),
        None => String::new(),
    };
    format!("{method} {route}  {file}:{line}  {verdict}{matched}")
}

/// 把完整 `data` 压成 brief 视图（可选分页：`limit`/`offset`）。
pub(crate) fn brief_data(data: &Value, limit: usize, offset: usize) -> Value {
    let mut out = data.clone();
    let Some(obj) = out.as_object_mut() else {
        return out;
    };
    let src_routes = data
        .get("routes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let total = src_routes.len();
    let start = offset.min(total);
    let end = if limit == 0 {
        total
    } else {
        (start + limit).min(total)
    };
    let page: Vec<Value> = src_routes[start..end].iter().map(brief_route).collect();
    obj.insert("routes".to_string(), Value::Array(page));
    let uncovered = data
        .get("uncovered_endpoints")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    obj.insert(
        "uncovered_endpoints".to_string(),
        Value::Array(uncovered.iter().map(brief_route).collect()),
    );
    let lines: Vec<Value> = obj
        .get("routes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|r| json!(brief_route_line(r)))
        .collect();
    obj.insert("routes_text".to_string(), Value::Array(lines));
    obj.insert("detail".to_string(), json!("brief"));
    obj.insert("provenance_omitted".to_string(), json!(true));
    obj.insert(
        "page".to_string(),
        json!({"offset": start, "limit": if limit == 0 { total } else { limit }, "returned": end - start, "total": total}),
    );
    out
}

/// `detail=lines`：只给文本行 + 摘要（154 路由约 15KB；结构化 brief 约 100KB）。
pub(crate) fn lines_data(data: &Value) -> Value {
    let routes = data
        .get("routes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let text: Vec<Value> = routes
        .iter()
        .map(|r| json!(brief_route_line(&brief_route(r))))
        .collect();
    json!({
        "detail": "lines",
        "files_indexed": data.get("files_indexed").cloned().unwrap_or(Value::Null),
        "index_truncated_at_limit": data.get("index_truncated_at_limit").cloned().unwrap_or(Value::Null),
        "verdict_counts": data.get("verdict_counts").cloned().unwrap_or(Value::Null),
        "filter": data.get("filter").cloned().unwrap_or(Value::Null),
        "total_hits": data.get("total_hits").cloned().unwrap_or(Value::Null),
        "uncovered_suppressed_by_truncation": data.get("uncovered_suppressed_by_truncation").cloned().unwrap_or(Value::Null),
        "unmodelled_route_files": data.get("unmodelled_route_files").cloned().unwrap_or(Value::Null),
        "unmodelled_route_stacks": data.get("unmodelled_route_stacks").cloned().unwrap_or(Value::Null),
        "not_an_endpoint_routes": data.get("not_an_endpoint_routes").cloned().unwrap_or(Value::Null),
        "routes_total": routes.len(),
        "routes_text": text,
        "format": "METHOD route  file:line  verdict  [<- matched_pattern @ file:line]",
    })
}

fn line_at<'a>(content: &'a str, line: usize) -> Option<&'a str> {
    content.lines().nth(line.saturating_sub(1))
}

/// 在路由声明行附近（含类级区域）扫描鉴权注解。只报**读到**的行，不推断。
/// 项目里"自定义注解 + 切面处理"的注解集合（如 @StoragePermissionCheck + @Aspect）。
pub(crate) fn aspect_backed_annotations(files: &[(String, String)]) -> std::collections::BTreeSet<String> {
    let mut declared: Vec<String> = Vec::new();
    for (p, c) in files.iter() {
        if !p.ends_with(".java") {
            continue;
        }
        for line in c.lines() {
            let t = line.trim();
            if let Some(pos) = t.find("@interface ") {
                let name: String = t[pos + 11..]
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                    .collect();
                if !name.is_empty() && !declared.contains(&name) {
                    declared.push(name);
                }
            }
        }
    }
    let mut out: std::collections::BTreeSet<String> = Default::default();
    for ann in declared {
        for (p, c) in files.iter() {
            if !p.ends_with(".java") {
                continue;
            }
            let lower_first = {
                let mut ch = ann.chars();
                match ch.next() {
                    Some(f) => format!("{}{}", f.to_ascii_lowercase(), ch.as_str()),
                    None => ann.clone(),
                }
            };
            let mentions = c.contains(&ann) || c.contains(&lower_first);
            // @Aspect 字面量，或切面方法签名（ProceedingJoinPoint）兜底：
            // 覆盖 @Aspect 由父类/组合提供、注解经元注解间接处理的场景。
            let aspect_like = c.contains("@Aspect") || c.contains("ProceedingJoinPoint");
            if mentions && aspect_like {
                out.insert(ann.clone());
                break;
            }
        }
    }
    out
}

/// 路由方法附近的切面注解（认证/权限由切面处理）。
pub(crate) fn custom_auth_annotation_near(
    content: &str,
    line: usize,
    aspects: &std::collections::BTreeSet<String>,
) -> Option<String> {
    if aspects.is_empty() {
        return None;
    }
    let lines: Vec<&str> = content.lines().collect();
    let start = line.saturating_sub(6);
    let class_line = class_decl_line_before(&lines, line);
    let class_start = class_line.map(|c| c.saturating_sub(30)).unwrap_or(lines.len());
    // 方法级切面注解可能写在映射注解**下方**（实测 zfile @StoragePermissionCheck 在 @PostMapping 后 4 行）
    let end = (line + 8).min(lines.len());
    let mut indices: Vec<usize> = (start..end).collect();
    if let Some(cl) = class_line {
        for i in class_start..cl {
            indices.push(i);
        }
    }
    indices.sort_unstable();
    for i in indices {
        let t = lines.get(i).copied().unwrap_or("").trim();
        if t.starts_with("import ") || t.starts_with("package ") {
            continue;
        }
        for ann in aspects.iter() {
            if mentions_annotation(t, ann) {
                return Some(ann.clone());
            }
        }
    }
    None
}

/// 预构建的 helper 鉴权索引：一次扫描项目，得到
///  - `auth_like`：函数体含 session/鉴权/签名校验 token 的函数名集合；
///  - `edges`：函数名 → 其函数体内调用的函数名。
///
/// 逐路由只在小型名字图上做 ≤3 跳 BFS，不再对每条未覆盖路由重复扫源码窗口
/// （大仓 TS/Java 项目上这是秒级热点）。
#[derive(Default)]
pub(crate) struct HelperAuthIndex {
    pub(crate) auth_like: std::collections::BTreeSet<String>,
    pub(crate) edges: BTreeMap<String, Vec<String>>,
}

// 只保留"强认证/session/签名校验"证据；jwt/auth(/redirect(/cookies( 这类宽泛子串
// 在框架/示例代码里大量出现，会造成"假安全"（把公开路由标成已鉴权）。
const INTERNAL_AUTH_TOKENS: [&str; 12] = [
    "isAuthenticated", "getCurrentUser", "getUser(", "getTeamForUser", "getSession",
    "requireAuth", "getToken", "current_user", "login_required", "jwt_required",
    "verifyToken", "constructEvent",
];

const HANDLER_SELF_TOKENS: [&str; 8] = [
    "constructEvent", "verifyToken", "isAuthenticated", "requireAuth",
    "getSession", "current_user", "login_required", "getServerSession",
];

fn body_of(content: &str, line: usize) -> Option<String> {
    let (start, end) = handler_window(content, line);
    let lines: Vec<&str> = content.lines().collect();
    let body = lines
        .get(start.saturating_sub(1)..=end.saturating_sub(1).min(lines.len().saturating_sub(1)))?
        .join("\n");
    Some(body)
}

pub(crate) fn build_helper_auth_index(files: &[(String, String)]) -> HelperAuthIndex {
    let mut idx = HelperAuthIndex::default();
    for (path, content) in files.iter() {
        let lang = chain::chain_language_of(path);
        if lang.is_empty() {
            continue;
        }
        // 与 probe/链层同源：多行签名（私有 helper 常见）也要进 helper 鉴权索引。
        for (name, line) in super::probe::definitions_multi(content, lang) {
            let Some(body) = body_of(content, line as usize) else { continue };
            if INTERNAL_AUTH_TOKENS.iter().any(|t| body.contains(t)) {
                idx.auth_like.insert(name.clone());
            }
            let mut callees: Vec<String> = chain::calls(&body).into_iter().map(|(n, _, _, _, _)| n).collect();
            callees.sort();
            callees.dedup();
            if !callees.is_empty() {
                let e = idx.edges.entry(name).or_default();
                e.extend(callees);
                e.sort();
                e.dedup();
            }
        }
    }
    idx
}

/// 小型名字图上的 ≤3 跳 helper 鉴权 BFS；返回调用链字符串。
pub(crate) fn helper_auth_via(index: &HelperAuthIndex, seeds: &[String]) -> Option<String> {
    let mut queue: std::collections::VecDeque<(String, Vec<String>)> = Default::default();
    let mut visited: std::collections::BTreeSet<String> = Default::default();
    for n in seeds.iter().take(24) {
        if !n.is_empty() {
            queue.push_back((n.clone(), vec![n.clone()]));
        }
    }
    while let Some((name, path)) = queue.pop_front() {
        if visited.len() > 300 {
            break;
        }
        if !visited.insert(name.clone()) {
            continue;
        }
        if index.auth_like.contains(&name) {
            return Some(path.join(">"));
        }
        if path.len() >= 3 {
            continue;
        }
        if let Some(next) = index.edges.get(&name) {
            for n in next.iter().take(24) {
                if visited.contains(n) {
                    continue;
                }
                let mut p = path.clone();
                p.push(n.clone());
                queue.push_back((n.clone(), p));
            }
        }
    }
    None
}

fn handler_self_auth(content: &str, line: usize) -> bool {
    body_of(content, line)
        .map(|b| HANDLER_SELF_TOKENS.iter().any(|t| b.contains(t)))
        .unwrap_or(false)
}

fn auth_annotations_near(content: &str, line: usize) -> Vec<Value> {
    let lines: Vec<&str> = content.lines().collect();
    // 方法级注解紧贴映射行（实测 @SaCheckLogin 在 @GetMapping 上方 1–3 行）。
    // 早期用 ±90 行窗口会把邻近方法/类注释里的注解算到本条路由上（R254 实测：3 条被算成 5 条）。
    let start = line.saturating_sub(6);
    // 类级注解：从类声明往上 30 行内找（与 Bean 判定同一锚点）
    let class_line = class_decl_line_before(&lines, line);
    let class_start = class_line.map(|c| c.saturating_sub(30)).unwrap_or(lines.len());
    let end = (line + 2).min(lines.len());
    let mut out: Vec<Value> = Vec::new();
    let mut indices: Vec<usize> = (start..end).collect();
    if let Some(cl) = class_line {
        for i in class_start..cl {
            indices.push(i);
        }
    }
    indices.sort_unstable();
    for i in indices {
        let text = lines.get(i).copied().unwrap_or("");
        let mut t = text.trim();
        if t.starts_with("import ") || t.starts_with("package ") {
            continue;
        }
        // 注释/Javadoc 里的注解字样不是注解（`* @RequiresPermissions` 会刷出假 covered）。
        // 行内 `// @RequiresPermissions` 也去掉后再判定。
        if t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
            continue;
        }
        if let Some(cut) = t.find("//") {
            let before = &t[..cut];
            let comment = &t[cut + 2..];
            if comment.trim_start().starts_with('@') {
                t = before.trim();
                if t.is_empty() {
                    continue;
                }
            }
        }
        for ann in AUTH_ANNOTATIONS {
            if mentions_annotation(t, ann) {
                out.push(json!({
                    "annotation": ann,
                    "file_line": (i + 1) as u64,
                    "text": t.chars().take(120).collect::<String>(),
                }));
                break;
            }
        }
        if out.len() >= 6 {
            break;
        }
    }
    out
}

/// 取 handler 的代码窗口（按首个 `{` 起做花括号配平，最多 80 行）。
fn handler_window(content: &str, line: usize) -> (usize, usize) {
    let lines: Vec<&str> = content.lines().collect();
    let start = line.saturating_sub(1).min(lines.len());
    let mut depth = 0i32;
    let mut opened = false;
    let mut end = start;
    for (i, text) in lines.iter().enumerate().skip(start).take(120) {
        // 字符串/字符/行注释内的花括号不计：映射行 `@GetMapping("/users/{id}")` 的 { } 不是方法体。
        let mut chars = text.chars().peekable();
        let mut in_str: Option<char> = None;
        while let Some(ch) = chars.next() {
            if let Some(q) = in_str {
                if ch == '\\' {
                    chars.next();
                } else if ch == q {
                    in_str = None;
                }
                continue;
            }
            if ch == '"' || ch == '\'' {
                in_str = Some(ch);
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'/') {
                break;
            }
            if ch == '{' {
                depth += 1;
                opened = true;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        end = i;
        if opened && depth <= 0 {
            break;
        }
    }
    (start + 1, end + 1)
}

/// 返回类型：从 handler 声明行往上看最近的 `public|protected|private ... 类型 名字(`。
fn handler_return_type(content: &str, line: usize) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    let start = line.saturating_sub(1);
    for i in (0..=start.min(lines.len().saturating_sub(1)))
        .rev()
        .take(12)
    {
        let t = lines[i].trim();
        if t.starts_with("import ") || t.starts_with("@") || t.is_empty() {
            continue;
        }
        if !(t.contains('(')
            && (t.contains("public ") || t.contains("protected ") || t.contains("private ")))
        {
            continue;
        }
        let head = t.split('(').next().unwrap_or("");
        let mut toks = head.split_whitespace().rev();
        let _name = toks.next()?;
        let ty = toks.next()?;
        if ty.len() <= 64 && !ty.contains('=') {
            return Some(ty.trim().to_string());
        }
    }
    None
}

fn looks_sensitive(name: &str) -> bool {
    let l = name.to_lowercase();
    SENSITIVE_FIELD_HINTS.iter().any(|h| l.contains(h))
}

/// 敏感返回面：只报 handler 窗口里**读到的**敏感字段名/调用，不推断是否泄漏。
pub(crate) fn sensitive_surface(files: &[(String, String)], file: &str, line: usize) -> Value {
    let content = files
        .iter()
        .find(|(p, _)| p == file)
        .map(|(_, c)| c.as_str())
        .unwrap_or("");
    if content.is_empty() {
        return json!({"available": false, "reason": "file_not_indexed"});
    }
    let (start, end) = handler_window(content, line);
    let lines: Vec<&str> = content.lines().collect();
    let mut hits: Vec<Value> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = Default::default();
    for (i, text) in lines
        .iter()
        .enumerate()
        .take(end.min(lines.len()))
        .skip(start.saturating_sub(1))
    {
        // getXxx() / setXxx(...) 形式的字段访问
        for token in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
            if token.len() < 4 || token.len() > 48 {
                continue;
            }
            // 只认 getter/setter/is 访问器，或小写开头的字段名：
            // 类型名（`SystemConfigDTO`）与基础设施名（`systemConfigService`）不是返回面字段。
            let accessor = ["get", "set", "is"].iter().find_map(|p| {
                token.strip_prefix(p).and_then(|rest| {
                    rest.strip_prefix(|c: char| c.is_uppercase())
                        .map(|_| rest)
                        .filter(|_| {
                            rest.chars()
                                .next()
                                .map(|c| c.is_uppercase())
                                .unwrap_or(false)
                        })
                })
            });
            let core = match accessor {
                Some(rest) => rest,
                None => {
                    if !token
                        .chars()
                        .next()
                        .map(|c| c.is_lowercase())
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    token
                }
            };
            if core.is_empty() {
                continue;
            }
            const INFRA_SUFFIX: [&str; 9] = [
                "Service",
                "Utils",
                "Context",
                "DTO",
                "Config",
                "Manager",
                "Controller",
                "Repository",
                "Mapper",
            ];
            if INFRA_SUFFIX.iter().any(|s| core.ends_with(s)) {
                continue;
            }
            if !looks_sensitive(core) {
                continue;
            }
            let key = core.to_lowercase();
            if !seen.insert(key) {
                continue;
            }
            hits.push(json!({
                "field": core,
                "line": (i + 1) as u64,
            }));
            if hits.len() >= 8 {
                break;
            }
        }
        if hits.len() >= 8 {
            break;
        }
    }
    json!({
        "available": true,
        "handler_window": {"start_line": start, "end_line": end},
        "return_type": handler_return_type(content, line),
        "sensitive_fields": hits,
        "risky_return": !hits.is_empty(),
        "basis": "identifier_heuristic",
        "caveat": "name_based_only_does_not_prove_leak",
    })
}

/// 路由所在类是否是 Spring Bean（只对 JVM 语言生效，读不到类声明则返回 None=未知）。
///
/// 动机：注解扫描会把"没有 `@Controller`/`@Component`、也不是 `@Bean` 注册"的普通类上的
/// `@GetMapping` 当成端点（R249 的 D2 诱饵）。这一条检查把它变成可机械判定的结论。
fn spring_bean_evidence(content: &str, route_line: usize, path: &str) -> Option<Value> {
    let is_jvm = path.ends_with(".java") || path.ends_with(".kt");
    if !is_jvm {
        return None;
    }
    let lines: Vec<&str> = content.lines().collect();
    let class_line = class_decl_line_before(&lines, route_line)?;
    let annotations = class_bean_annotations(&lines, class_line);
    Some(json!({
        "is_spring_bean": !annotations.is_empty(),
        "class_line": (class_line + 1) as u64,
        "annotations": annotations,
    }))
}

/// route_line 之前最近的类型声明行（class/interface/enum/record）。
fn class_decl_line_before(lines: &[&str], route_line: usize) -> Option<usize> {
    let upto = route_line.min(lines.len());
    for i in (0..upto).rev() {
        let t = lines[i].trim();
        if t.contains(" class ")
            || t.starts_with("class ")
            || t.contains(" interface ")
            || t.contains(" enum ")
            || t.contains(" record ")
        {
            return Some(i);
        }
    }
    None
}

/// 类声明上方（30 行内）读到的 Bean 注解；注释行不算。
fn class_bean_annotations(lines: &[&str], class_line: usize) -> Vec<Value> {
    const BEAN_ANNOTATIONS: [&str; 12] = [
        "@Controller",
        "@RestController",
        "@Component",
        "@Service",
        "@Repository",
        "@Configuration",
        "@Bean",
        "@Endpoint",
        "@WebServlet",
        "@ServerEndpoint",
        "@Path",
        "@RequestMapping",
    ];
    let start = class_line.saturating_sub(30);
    let mut found: Vec<Value> = Vec::new();
    for (i, text) in lines.iter().enumerate().take(class_line + 1).skip(start) {
        let t = text.trim();
        // 注释行不是注解：Javadoc 里提到 `@Bean` 不等于类被注册过（R249 的 D2 诱饵就靠这个坑）。
        if t.starts_with("import ")
            || t.starts_with("package ")
            || t.starts_with("*")
            || t.starts_with("/*")
            || t.starts_with("//")
            || t.starts_with("*/")
        {
            continue;
        }
        for ann in BEAN_ANNOTATIONS {
            // 类级注解总是行首（缩进后）；正文里出现的 `@Bean` 字样不算。
            if t.starts_with(ann) {
                found.push(json!({"annotation": ann, "line": (i + 1) as u64}));
                break;
            }
        }
    }
    found
}

/// 该文件里 route_line 之前最近一个类是否带 Bean 注解；非 JVM 语言返回 None（未知）。
pub(crate) fn file_route_is_bean(content: &str, route_line: usize, path: &str) -> Option<bool> {
    if !(path.ends_with(".java") || path.ends_with(".kt")) {
        return None;
    }
    let lines: Vec<&str> = content.lines().collect();
    let class_line = class_decl_line_before(&lines, route_line)?;
    Some(!class_bean_annotations(&lines, class_line).is_empty())
}

/// 该鉴权注解在这个项目里是否**有消费者**（决定"注解写了"是否等于"受保护"）。
///
/// 只认标准框架的消费入口；认不出就返回 false（保守，避免把死注解当保护）。
fn annotation_effective(annotation: &str, files: &[(String, String)]) -> bool {
    let mut sa_interceptor = false;
    let mut method_security = false;
    let mut shiro = false;
    for (_p, content) in files.iter().take(max_index_files()) {
        if !sa_interceptor && content.contains("SaInterceptor") {
            sa_interceptor = true;
        }
        if !method_security
            && (content.contains("@EnableMethodSecurity")
                || content.contains("@EnableGlobalMethodSecurity"))
        {
            method_security = true;
        }
        if !shiro
            && (content.contains("AuthorizationAttributeSourceAdvisor")
                || content.contains("ShiroAnnotationProcessor"))
        {
            shiro = true;
        }
        if sa_interceptor && method_security && shiro {
            break;
        }
    }
    if annotation.starts_with("Sa") {
        sa_interceptor
    } else if matches!(
        annotation,
        "PreAuthorize" | "PostAuthorize" | "Secured" | "RolesAllowed" | "PermitAll" | "DenyAll"
    ) {
        method_security
    } else if matches!(annotation, "RequiresPermissions" | "RequiresRoles") {
        shiro
    } else {
        false
    }
}

/// 单条路由判定：verdict + 逐项 decided_by + 可机械证伪命令 + 敏感返回面。
#[allow(clippy::too_many_arguments)]
pub(crate) fn explain_route(
    root: &Path,
    files: &[(String, String)],
    id: &str,
    refresh: bool,
    file: Option<&str>,
    route: Option<&str>,
    handler: Option<&str>,
    method: Option<&str>,
    index_truncated: bool,
) -> Result<Value, ToolError> {
    if file.is_none() && route.is_none() && handler.is_none() {
        return Err(ToolError::InvalidArgument(
            "explain_route 需要 route / file / handler 至少一个参数".to_string(),
        ));
    }
    // 取全表再在函数内做匹配：`route_pattern` 是 `get_project_routes` 公开的子串过滤语义，
    // 不能拿来当单条查询的匹配器（带 {id} 的模板路由、实际 URL、省略前缀都会 no_route_found）。
    let filter = RouteFilter {
        min_role: "any".to_string(),
        route_pattern: String::new(),
        only_uncovered: false,
    };
    let table = compute_routes(root, files, id, refresh, &filter, index_truncated);
    let empty: Vec<Value> = Vec::new();
    let all = table
        .data
        .get("routes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or(empty);
    // handler 定位：优先取“像方法声明”的行（有参数表、不是调用/注解/注释），
    // 再退化为首次 `handler(` 出现；旧口径取首次文本出现，容易指到注释或调用点。
    let handler_line: Option<u64> = match (handler, file) {
        (Some(h), Some(f)) => files.iter().find(|(p, _)| p == f).and_then(|(_, c)| {
            let needle = format!("{h}(");
            let lines: Vec<&str> = c.lines().collect();
            let mut decl: Option<u64> = None;
            let mut any: Option<u64> = None;
            for (i, l) in lines.iter().enumerate() {
                let t = l.trim();
                if !t.contains(&needle) {
                    continue;
                }
                if any.is_none() {
                    any = Some((i + 1) as u64);
                }
                if t.starts_with('.') || t.starts_with("//") || t.starts_with('*') || t.starts_with("return ") {
                    continue;
                }
                // 声明行：`handler(` 前有返回类型/修饰符，且该行或后几行出现 `{` 或 `throws`
                let head = t.split(&needle).next().unwrap_or("");
                let after = t.split(&needle).nth(1).unwrap_or("");
                let looks_decl = !head.trim().is_empty()
                    && !head.contains('=')
                    && after.contains(')')
                    && (after.contains('{') || after.contains("throws") || t.contains('{') || lines.get(i + 1).map(|n| n.trim() == "{" || n.trim().contains('{')).unwrap_or(false));
                if looks_decl {
                    decl = Some((i + 1) as u64);
                    break;
                }
            }
            decl.or(any)
        }),
        _ => None,
    };
    let norm = |s: &str| s.trim_start_matches("./").replace('\\', "/");
    let want_file = file.map(norm);
    let want_method = method.map(|m| m.trim().to_ascii_uppercase()).filter(|m| !m.is_empty());
    // 三段匹配：模板等价 / 精确相等 / 兼容子串。`/x/{id}`、`/x/1`、`/x/:id` 视为同一模板。
    let template_match = |q: &str, actual: &str| -> Option<u8> {
        let q = q.trim().trim_end_matches('/');
        let a = actual.trim().trim_end_matches('/');
        if q.is_empty() || a.is_empty() {
            return None;
        }
        if q.eq_ignore_ascii_case(a) {
            return Some(0);
        }
        let qs: Vec<&str> = q.split('/').collect();
        let as_: Vec<&str> = a.split('/').collect();
        if qs.len() == as_.len() {
            let is_ph = |s: &str| -> bool {
                (s.starts_with('{') && s.ends_with('}'))
                    || (s.starts_with(':') && s.len() > 1)
                    || (s.starts_with('<') && s.ends_with('>'))
                    || (s.starts_with('[') && s.ends_with(']'))
            };
            let mut ok = true;
            for (x, y) in qs.iter().zip(as_.iter()) {
                if x.eq_ignore_ascii_case(y) {
                    continue;
                }
                if is_ph(x) || is_ph(y) {
                    // 占位段与任意非空段等价（查询是具体值、表里是模板，或反之）
                    continue;
                }
                ok = false;
                break;
            }
            if ok {
                return Some(1);
            }
        }
        // 兼容旧行为：子串包含（仅退化为最后手段）
        if a.to_ascii_lowercase().contains(&q.to_ascii_lowercase()) {
            return Some(2);
        }
        None
    };
    let mut scored: Vec<(u8, u8, u8, &Value)> = Vec::new();
    for r in all
        .iter()
        .filter(|r| r.get("scope").and_then(|v| v.as_str()) == Some("method"))
        .filter(|r| match &want_file {
            Some(f) => r.get("file").and_then(|v| v.as_str()).map(norm) == Some(f.clone()),
            None => true,
        })
        .filter(|r| match (handler, handler_line) {
            (Some(_), Some(h)) => {
                let l = r.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
                l.abs_diff(h) <= 12
            }
            _ => true,
        })
    {
        let actual_route = r.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let route_rank = match route {
            Some(q) => match template_match(q, actual_route) {
                Some(k) => k,
                None => continue,
            },
            None => 0,
        };
        let actual_method = r.get("http_method").and_then(|v| v.as_str()).unwrap_or("ANY").to_ascii_uppercase();
        let (method_rank, method_matched) = match &want_method {
            Some(wm) => {
                if actual_method == *wm {
                    (0u8, true)
                } else if actual_method == "ANY" {
                    (1u8, false)
                } else {
                    continue;
                }
            }
            None => (if actual_method == "ANY" { 1 } else { 0 }, true),
        };
        scored.push((route_rank, method_rank, 0, r));
        let _ = method_matched;
    }
    if scored.is_empty() {
        return Ok(json!({
            "matched": false,
            "query": {"file": file, "route": route, "handler": handler, "method": want_method},
            "reason": "no_route_found",
            "download_hint": "检查 route 写法（含类级前缀）或改用 file + handler；带路径参数的路由支持 /x/{id}、/x/1 互配；可用 --method 指定 GET/POST",
            "routes_considered": all.len(),
        }));
    }
    scored.sort_by_key(|(rr, mr, _, r)| {
        (
            *rr,
            *mr,
            r.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            r.get("line").and_then(|v| v.as_u64()).unwrap_or(0),
        )
    });
    let candidates: Vec<&Value> = scored.iter().map(|(_, _, _, r)| *r).collect();
    let matched_by = match scored[0].0 {
        0 => "exact",
        1 => "template",
        _ => "substring",
    };
    let same_path_candidates: Vec<Value> = candidates
        .iter()
        .take(8)
        .map(|r| json!({"http_method": r.get("http_method").cloned().unwrap_or(Value::Null), "line": r.get("line").cloned().unwrap_or(Value::Null), "route": r.get("route").cloned().unwrap_or(Value::Null)}))
        .collect();
    let best = candidates[0];
    let best_file = best.get("file").and_then(|v| v.as_str()).unwrap_or("");
    let best_line = best.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let verdict = best
        .get("global_coverage")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let content = files
        .iter()
        .find(|(p, _)| p == best_file)
        .map(|(_, c)| c.as_str())
        .unwrap_or("");
    let annotations = auth_annotations_near(content, best_line);
    let mut checks: Vec<Value> = Vec::new();
    if let Some(gm) = best.get("global_match").filter(|v| v.is_object()) {
        checks.push(json!({
            "check": "path matched a declared rule",
            "result": "covered",
            "evidence": gm,
        }));
    } else if let Some(gs) = best.get("global_scope").filter(|v| v.is_object()) {
        checks.push(json!({
            "check": "no declared rule matches this path",
            "result": "no_match",
            "evidence": {
                "rules_total": gs.get("total_hits").cloned().unwrap_or(Value::Null),
                "rules": gs.get("rules").cloned().unwrap_or(Value::Null),
            },
        }));
    } else {
        checks.push(json!({
            "check": "no security chain / no rules found in the project",
            "result": "no_config",
            "evidence": Value::Null,
        }));
    }
    // 注解级保护：写了注解 ≠ 生效 —— 必须能指出消费者，否则只能报 "annotation_without_consumer"。
    let effective_annotation = annotations.iter().find_map(|a| {
        let name = a.get("annotation").and_then(|v| v.as_str()).unwrap_or("");
        annotation_effective(name, files).then(|| name.to_string())
    });
    checks.push(json!({
        "check": "method/class auth annotation",
        "result": if annotations.is_empty() {
            "absent"
        } else if effective_annotation.is_some() {
            "present_and_consumed"
        } else {
            "present_without_consumer"
        },
        "effective_by": effective_annotation,
        "evidence": annotations,
    }));
    let auth_filters: Vec<Value> = best
        .get("container_filters")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|f| {
            let name = f
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase();
            name.contains("auth")
                || name.contains("security")
                || name.contains("jwt")
                || name.contains("token")
        })
        .collect();
    let all_filters = best
        .get("container_filters")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    checks.push(json!({
        "check": "container filters with auth semantics",
        "result": if auth_filters.is_empty() { "none" } else { "present" },
        "evidence": {
            "count": all_filters.len(),
            "auth_semantic": auth_filters.iter().map(|f| json!({
                "name": f.get("name").cloned().unwrap_or(Value::Null),
                "file": f.get("file").cloned().unwrap_or(Value::Null),
                "line": f.get("line").cloned().unwrap_or(Value::Null),
            })).collect::<Vec<Value>>(),
        },
    }));
    checks.push(json!({
        "check": "registered interceptors",
        "result": best.get("interceptor_count").cloned().unwrap_or(json!(0)),
        "evidence": best.get("interceptors").and_then(|v| v.as_array()).cloned().unwrap_or_default()
            .iter().map(|x| json!({
                "name": x.get("name").cloned().unwrap_or(Value::Null),
                "pattern": x.get("pattern").cloned().unwrap_or(Value::Null),
                "file": x.get("file").cloned().unwrap_or(Value::Null),
                "line": x.get("line").cloned().unwrap_or(Value::Null),
            })).collect::<Vec<Value>>(),
    }));
    // 类是否真的是 Spring Bean：非 Bean 上的映射注解不是端点（R249 的 D2 诱饵）。
    let bean = spring_bean_evidence(content, best_line, best_file);
    let not_an_endpoint = bean
        .as_ref()
        .and_then(|b| b.get("is_spring_bean"))
        .and_then(|v| v.as_bool())
        .map(|is_bean| !is_bean)
        .unwrap_or(false);
    checks.push(json!({
        "check": "declaring class is a Spring bean",
        "result": match bean.as_ref().and_then(|b| b.get("is_spring_bean")).and_then(|v| v.as_bool()) {
            Some(true) => "present",
            Some(false) => "absent",
            None => "unknown",
        },
        "evidence": bean,
    }));
    // 断言优先级：非端点 > 全局规则覆盖/放行 > 注解级覆盖（需有消费者）> 未知 > 未覆盖
    let asserted = if not_an_endpoint {
        "not_an_endpoint"
    } else {
        match verdict.as_str() {
            "covered_by_global_config" | "covered_by_middleware" | "covered_by_annotation"
        | "covered_by_internal_auth" => "covered",
            "permitted_by_global_config" => "permitted",
            "coverage_unknown" => "unknown",
            "excluded_from_interceptor" => "uncovered",
            _ => {
                if effective_annotation.is_some() {
                    "covered"
                } else if annotations.is_empty() {
                    "uncovered"
                } else {
                    "annotation_without_consumer"
                }
            }
        }
    };
    let route_for_cmd = best.get("route").and_then(|v| v.as_str()).unwrap_or("");
    let falsify = format!(
        "ctx-audit explain-route {} {} --assert {}",
        root.display(),
        route_for_cmd,
        asserted
    );
    let sensitive = sensitive_surface(files, best_file, best_line);
    Ok(json!({
        "matched": true,
        "route": route_for_cmd,
        "http_method": best.get("http_method").cloned().unwrap_or(Value::Null),
        "matched_by": matched_by,
        "method_requested": want_method,
        "same_path_candidates": same_path_candidates,
        "annotation_state": best.get("annotation_state").cloned().unwrap_or(Value::Null),
        "annotations_present": best.get("annotations_present").cloned().unwrap_or(Value::Null),
        "annotation_effective_by": best.get("annotation_effective_by").cloned().unwrap_or(Value::Null),
        "file": best_file,
        "line": best_line,
        "scope": best.get("scope").cloned().unwrap_or(Value::Null),
        "verdict": verdict,
        "asserted_verdict": asserted,
        "coverage_scope": best.get("coverage_scope").cloned().unwrap_or(Value::Null),
        "coverage_caveat": best.get("coverage_caveat").cloned().unwrap_or(Value::Null),
        "decided_by": checks,
        "falsify": falsify,
        "sensitive_return": sensitive,
        "limits": {
            "index_truncated_at_limit": index_truncated,
            "max_files": max_index_files(),
        },
        "candidates_considered": candidates.len(),
        "not_an_endpoint": not_an_endpoint,
    }))
}

/// 路由指纹（diff 基线用）：method + 规范化路由 + 文件。
pub(crate) fn route_fingerprint(r: &Value) -> String {
    let method = r
        .get("http_method")
        .and_then(|v| v.as_str())
        .unwrap_or("ANY");
    let route = r.get("route").and_then(|v| v.as_str()).unwrap_or("");
    let file = r.get("file").and_then(|v| v.as_str()).unwrap_or("");
    format!("{method} {route} ({file})")
}

/// Next.js app-router 文件系统路由：`app/**/page.(tsx|ts|jsx|js)` 与 `route.(ts|js)`。
///
/// 语义：
/// - 路由组 `(group)`、私有目录 `_folder`、并行槽 `@slot` 不参与 URL；
/// - `[param]` / `[...slug]` / `[[...slug]]` 归一为 `{param}`；
/// - `page` 记 GET；`route` 按导出的 HTTP 动词展开（无导出时回退 GET）。
pub(crate) fn next_app_router_routes(path: &str, content: &str) -> Vec<Value> {
    let p = path.replace('\\', "/");
    let lower = p.to_ascii_lowercase();
    let app_idx = if let Some(i) = lower.rfind("/app/") {
        i + 5
    } else if lower.starts_with("app/") {
        4
    } else {
        return Vec::new();
    };
    let rel = &p[app_idx..];
    let mut parts: Vec<&str> = rel.split('/').collect();
    let Some(file) = parts.pop() else { return Vec::new() };
    let segments: Vec<&str> = file.split('.').collect();
    if segments.len() < 2 {
        return Vec::new();
    }
    let stem = segments[0];
    let ext = segments[segments.len() - 1];
    if !matches!(ext, "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs") {
        return Vec::new();
    }
    if stem != "page" && stem != "route" {
        return Vec::new();
    }
    let mut segs: Vec<String> = Vec::new();
    for seg in parts {
        if seg.is_empty() {
            continue;
        }
        if seg.starts_with('(') && seg.ends_with(')') {
            continue; // 路由组
        }
        if seg.starts_with('@') {
            return Vec::new(); // 并行槽不是独立路由
        }
        if seg.starts_with('_') {
            return Vec::new(); // 私有目录不路由
        }
        if seg.starts_with('[') {
            let inner = seg.trim_start_matches('[').trim_end_matches(']');
            let name = inner.trim_start_matches("...").trim_start_matches('[').trim_end_matches(']');
            if !name.is_empty() {
                segs.push(format!("{{{name}}}"));
            }
        } else {
            segs.push(seg.to_string());
        }
    }
    let route = if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    };
    let lines: Vec<&str> = content.lines().collect();
    if stem == "page" {
        let line = lines
            .iter()
            .position(|l| l.contains("export default"))
            .or_else(|| {
                lines
                    .iter()
                    .position(|l| l.contains("export function") || l.contains("export async function"))
            })
            .map(|i| (i + 1) as u32)
            .unwrap_or(1);
        return vec![json!({"http_method": "GET", "route": route, "line": line, "scope": "method"})];
    }
    const VERBS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
    let mut out: Vec<Value> = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let t = raw.trim();
        for v in VERBS {
            let pats = [
                format!("export async function {v}"),
                format!("export function {v}"),
                format!("export const {v}"),
                format!("export async const {v}"),
            ];
            // `export { handler as GET }` / `export { GET } from './impl'` 再导出（Next 14+ 常见）
            let reexport = t.starts_with("export {") && {
                let inner = t.trim_start_matches("export {").trim_end_matches("};");
                inner.split(',').any(|piece| {
                    let mut toks = piece.split_whitespace().rev();
                    let mut names = toks.by_ref().take(3).collect::<Vec<_>>();
                    names.reverse();
                    names.iter().any(|p| p.trim_matches(|c| c == '{' || c == '}' || c == ';') == v)
                })
            };
            if pats.iter().any(|p| t.starts_with(p.as_str())) || reexport {
                out.push(json!({
                    "http_method": v,
                    "route": route,
                    "line": (i + 1) as u32,
                    "scope": "method",
                }));
                break;
            }
        }
    }
    if out.is_empty() {
        let line = lines
            .iter()
            .position(|l| l.contains("export "))
            .map(|i| (i + 1) as u32)
            .unwrap_or(1);
        out.push(json!({"http_method": "GET", "route": route, "line": line, "scope": "method"}));
    }
    out
}

/// 端点表的“方法级注解状态”投影（gate/triage 复用）：key = "METHOD route"（route 为主路由），
/// value = {annotation_state, annotations_present, annotation_effective_by, global_coverage, classification, file, line}。
/// 仅 method scope 且非 not_an_endpoint；判定与 authz `permission_candidates` 同源（同一 compute_routes）。
pub(crate) fn route_annotation_states(
    project: &std::path::Path,
    files: &[(String, String)],
    id: &str,
) -> BTreeMap<String, serde_json::Value> {
    let filter = RouteFilter::default();
    let table = compute_routes(project, files, id, false, &filter, false);
    let all = table.data.get("routes").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut out = BTreeMap::new();
    for r in all.iter() {
        if r.get("scope").and_then(|v| v.as_str()) != Some("method") {
            continue;
        }
        if r.get("not_an_endpoint").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let state = r.get("annotation_state").and_then(|v| v.as_str()).unwrap_or("unknown");
        let cov = r.get("global_coverage").and_then(|v| v.as_str()).unwrap_or("unknown");
        let covered = matches!(cov, "covered_by_global_config" | "covered_by_middleware" | "covered_by_internal_auth" | "covered_by_annotation");
        let classification = if state == "present_without_consumer" {
            "annotation_without_consumer"
        } else if covered {
            "covered_by_global_config_no_annotation"
        } else if cov == "permitted_by_global_config" {
            "explicitly_permitted_no_annotation"
        } else {
            "no_global_guard_no_annotation"
        };
        // 路由表里 third-party 端点 `route` 带 `/**` 等；key 与 gate entries（"METHOD route"）对齐。
        let method = r.get("http_method").and_then(|v| v.as_str()).unwrap_or("ANY");
        let route = r.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let key = format!("{method} {route}");
        out.insert(key, json!({
            "annotation_state": state,
            "annotations_present": r.get("annotations_present").cloned().unwrap_or(json!([])),
            "annotation_effective_by": r.get("annotation_effective_by").cloned().unwrap_or(Value::Null),
            "global_coverage": cov,
            "classification": classification,
            "file": r.get("file").cloned().unwrap_or(Value::Null),
            "line": r.get("line").cloned().unwrap_or(Value::Null),
        }));
    }
    out
}

