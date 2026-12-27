#!/usr/bin/env node
// Deterministic fake CTX-Audit MCP engine for plugin tests; speaks newline JSON-RPC on stdin/stdout.
if (process.argv.includes('--version')) { process.stdout.write('ctx-audit 0.2.1-fake\n'); process.exit(0); }
const DEFAULT_NAMES = ['coverage_summary','coverage_triage','get_project_routes','explain_route','assert_verdict','slice_backward','get_sanitizer_guards','get_framework_context','candidate_chains','chain_dossier','assert_chain_step','pr_drift_gate','can_reach','slice_between','harness_skeleton','trace_params','payload_viability','verify_payload','audit_brief','trace_vulnerability_chain','audit_workflow','autopilot','poc_package','scan_code','template_sinks','authz_candidates','drift_signals','report_finding','read_file','list_files','finish_analysis'];
const LEGACY_NAMES = ['get_project_index','get_symbol_definition','get_symbol_references','get_call_hierarchy','get_dataflow_path','get_incremental_status','get_security_baseline'];
const writeNames = new Set(['report_finding','finish_analysis']);
const schemaFor = (name) => ({
  type: 'object',
  required: name === 'read_file' ? ['file_path'] : [],
  properties: {
    ...(name === 'read_file' ? { file_path: { type: 'string', description: 'Path to read' }, start_line: { type: 'integer' }, end_line: { type: 'integer' } } : {}),
    ...(name === 'report_finding' || name === 'finish_analysis' ? { title: { type: 'string', description: 'Finding title' } } : {}),
    ...(name === 'coverage_summary' ? { refresh: { type: 'boolean' }, mode: { type: 'string', enum: ['fast', 'full'] } } : {}),
    project_path: { type: 'string', description: 'Engine project override (host binds)' },
  },
});
const legacy = process.argv.includes('--legacy-tools') || process.env.CTX_AUDIT_LEGACY_TOOLS === '1';
const names = legacy ? [...DEFAULT_NAMES, ...LEGACY_NAMES] : DEFAULT_NAMES;
const tools = names.map((name) => ({ name, description: writeNames.has(name) ? name + ' (write; fake)' : name + ' (fake read-only CTX-Audit tool)', inputSchema: schemaFor(name) }));
let buffer = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buffer += chunk;
  let idx;
  while ((idx = buffer.indexOf('\n')) >= 0) {
    const line = buffer.slice(0, idx).trim();
    buffer = buffer.slice(idx + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    if (msg.method === 'initialize') {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'ctx-audit', version: '0.2.1-fake' } } }) + '\n');
    } else if (msg.method === 'tools/list') {
      if (process.env.FAKE_ENGINE_NOISE === '1') process.stdout.write('fake engine log line, not JSON\n');
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools } }) + '\n');
    } else if (msg.method === 'tools/call') {
      const name = msg.params?.name;
      const args = msg.params?.arguments || {};
      if (args.mode === 'hang') continue;
      if (args.mode === 'hang' && process.env.FAKE_ENGINE_RECORD) {
        try { process.getBuiltinModule('node:fs').appendFileSync(process.env.FAKE_ENGINE_RECORD, JSON.stringify({ name, args, cwd: process.cwd() }) + '\n'); } catch {}
      }
      if (process.env.FAKE_ENGINE_RECORD && args.mode !== 'hang') {
        try { process.getBuiltinModule('node:fs').appendFileSync(process.env.FAKE_ENGINE_RECORD, JSON.stringify({ name, args, cwd: process.cwd(), argsList: process.argv.slice(2) }) + '\n'); } catch {}
      }
      if (process.env.FAKE_ENGINE_FAIL === '1') {
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'fake failure: ' + name }], isError: true } }) + '\n');
        continue;
      }
      const payload = { data: { tier: 'structural', files_indexed: 7, total: 3, items: [{ id: 'a' }, { id: 'b' }, { id: 'c' }] }, provenance: [{ file: 'a.java', line: 1 }, { file: 'b.java', line: 2 }], uncertainty: { level: 'medium', reasons: ['fake'] } };
      const text = name + ' fake result for ' + (args.file || args.file_path || args.title || '(none)');
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text }, { type: 'text', text: JSON.stringify(payload) }] } }) + '\n');
    } else if (msg.id !== undefined) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: {} }) + '\n');
    }
  }
});