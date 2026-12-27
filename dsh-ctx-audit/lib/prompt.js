/**
 * Concise always-on guidance for the native CTX-Audit tool surface. The long
 * methodology is a runtime skill; this section only states what the adapter
 * owns: target binding, tool availability, read-only policy and first step.
 */
export function buildPromptText(state) {
  const lines = ['## CTX-Audit evidence tools (local plugin)'];
  const n = state?.toolCount ?? 0;
  if (!state?.connected || n === 0) {
    lines.push(
      'CTX-Audit tools are not available right now (no local ctx-audit engine connected, or the engine returned no tools).',
      'Do not invent audit evidence. Ask the user to build/install the local ctx-audit binary, then run `/ctx-audit reload` (or the Reconnect button in Settings → CTX-Audit).',
    );
    return lines.join('\n');
  }
  lines.push(
    `CTX-Audit is connected to a local ctx-audit engine and publishes ${n} native tool(s) named mcp__ctxaudit__<tool>.`,
    'The audit target is selected per conversation by the plugin and enforced at the bridge: tools always run against that directory. The user can change it with the composer target chip or `/ctx-audit target <path>`. Do not try to pass project_path; it is not a parameter.',
    'Start with coverage_summary, then coverage_triage and get_project_routes before drilling into a point with slice_backward, trace_params and payload_viability. Candidate chains, template_sinks, authz_candidates and drift_signals are evidence leads, never verdicts; read uncertainty and truncation fields and cite file:line evidence.',
  );
  if (state.readOnly) lines.push('The surface is read-only: report_finding and finish_analysis are not published. Deliver verdicts as final human-facing JSON.');
  else lines.push('Write tools report_finding/finish_analysis are available and write only audit artifacts under .ctx-audit/; their use may require user approval.');
  if (state.legacyTools) lines.push('Legacy fine-grained CTX tools are enabled in this profile.');
  return lines.join('\n');
}
