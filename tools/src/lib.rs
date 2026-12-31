// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

//! CTX-Audit 工具系统
//!
//! 支持内置工具和外部工具适配器

// 分诊结果的大型 json! 字面量（阶段 C 模板数据流 + 跨函数摘要字段）在合并后超过默认展开深度。
#![recursion_limit = "256"]

#[cfg(feature = "legacy-tools")]
pub mod ast_tools;
pub mod bridge;
#[cfg(feature = "legacy-tools")]
pub mod call_graph_tools;
pub mod code_intel_tools;
pub mod executor;
pub mod external;
pub mod index_cache;
#[cfg(feature = "legacy-tools")]
pub mod pattern_tools;
pub mod registry;
#[cfg(feature = "legacy-tools")]
pub mod search_tools;
pub mod symbol_index;
#[cfg(feature = "legacy-tools")]
pub mod taint_tools;
pub mod text_scan;

// 重新导出常用类型
#[cfg(feature = "legacy-tools")]
pub use ast_tools::register_ast_tools;
pub use bridge::{
    legacy_tools_enabled, register_all_tools, register_all_tools_scoped, register_built_in_tools,
    register_built_in_tools_scoped,
};
pub use code_intel_tools::{
    audit_bundle, audit_write, audit_write_from_bundle, chain_assert_step_report,
    chain_candidates_report, chain_dossier_markdown, chain_dossier_report, chain_guard_delta_report,
    coverage_summary_report,
    learn_vocab,
    coverage_triage_report,
    explain_route_report, is_code_intel_tool, project_route_report,
    chain_confirmation_fields, chain_confirmation_status, chain_confirmed_by_engine, chain_review_template_report,
    register_code_intel_tools, register_code_intel_tools_with_legacy, security_baseline_report,
    CODE_INTEL_LEGACY_SURFACE,
    CODE_INTEL_TOOL_SURFACE,
};
pub use code_intel_tools::gate::{gate_markdown, gate_report, gate_report_with_options, GateOptions};
pub use code_intel_tools::harness::harness_skeleton_report;
pub use code_intel_tools::probe::{can_reach_report, slice_between_report};
pub use code_intel_tools::ant::payload_viability_report;
pub use code_intel_tools::ssa::param_flow_report;
pub use code_intel_tools::verify::verify_payload_report;
pub use code_intel_tools::audit_brief_report;
pub use code_intel_tools::trace_vulnerability_chain_report;
pub use code_intel_tools::ssa::{summary_report, summaries_for};
pub use code_intel_tools::gate::suggest_waivers;
pub use code_intel_tools::authz::authz_candidates_report;
pub use code_intel_tools::drift::drift_signals_report;
pub use code_intel_tools::ui_sinks::ui_candidates_report;
pub use code_intel_tools::triage::{audit_triage_report, audit_triage_report_with_profile, evaluate_triage_truth, evaluate_triage_truth_with_profile, triage_markdown};
pub use code_intel_tools::workflow::{audit_workflow_report, WorkflowOptions};
pub use code_intel_tools::poc::poc_package_report;
pub use code_intel_tools::autopilot::{autopilot_report, AutopilotOptions};
pub use executor::ToolExecutor;
#[cfg(feature = "legacy-tools")]
pub use pattern_tools::register_pattern_tools;
pub use registry::{Tool, ToolRegistry};
#[cfg(feature = "legacy-tools")]
pub use search_tools::register_search_tools;
#[cfg(feature = "legacy-tools")]
pub use taint_tools::register_taint_tools;

// 重新导出模型类型
pub use bridge::{
    FindingData, ToolCategory, ToolDefinition, ToolError, ToolErrorCode, ToolParameter,
    ToolParameterType, ToolResult,
};

/// 工具系统版本
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
