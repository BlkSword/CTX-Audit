import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { convertJsonSchemaToValueSpec, buildParameterSpec, renderCallResult, capText, buildToolDefinitions, buildPresentationMeta, describeTool, humanToolLabel, presentCallTitle } from '../lib/tool-bridge.js';
const root = resolve(import.meta.dirname, '..');
const clientSource = readFileSync(join(root, 'lib', 'client.js'), 'utf8');
const ENGINE_TOOLS = ['coverage_summary','coverage_triage','get_project_routes','explain_route','assert_verdict','slice_backward','get_sanitizer_guards','get_framework_context','candidate_chains','chain_dossier','assert_chain_step','pr_drift_gate','can_reach','slice_between','harness_skeleton','trace_params','payload_viability','verify_payload','audit_brief','trace_vulnerability_chain','audit_workflow','autopilot','poc_package','scan_code','template_sinks','authz_candidates','drift_signals','report_finding','read_file','list_files','finish_analysis'];
function fakeTools() { return ENGINE_TOOLS.map((name) => ({ name, description: name + ' native test tool', inputSchema: { type: 'object', required: name === 'read_file' ? ['file_path'] : [], properties: { ...(name === 'read_file' ? { file_path: { type: 'string', description: 'file to read' }, start_line: { type: 'integer' } } : {}), refresh: { type: 'boolean', description: 'refresh index' }, project_path: { type: 'string', description: 'hidden target' } } } })); }
test('JSON Schema conversion covers scalar/enum/array/object/oneOf/const and falls back to json', () => {
  assert.deepEqual(convertJsonSchemaToValueSpec({ type: 'string', enum: ['a', 'b'], description: 'd', default: 'a' }), { type: 'string', enum: ['a', 'b'], description: 'd', default: 'a' }); assert.deepEqual(convertJsonSchemaToValueSpec({ type: 'string', enum: ['a', 2], description: 'd', default: 'a' }), { type: 'string', description: 'd', default: 'a' });
  assert.deepEqual(convertJsonSchemaToValueSpec({ type: 'integer', enum: [1,2] }), { type: 'integer', enum: [1,2] });
  assert.deepEqual(convertJsonSchemaToValueSpec({ type: 'array', items: { type: 'boolean' } }), { type: 'array', items: { type: 'boolean' } });
  assert.deepEqual(convertJsonSchemaToValueSpec({ type: 'object', properties: { a: { type: 'string' } }, required: ['a'], additionalProperties: false }), { type: 'object', properties: { a: { type: 'string', required: true } }, additionalProperties: false });
  const union = convertJsonSchemaToValueSpec({ oneOf: [{ type: 'string' }, { type: 'number' }] }); assert.equal('type' in union, false); assert.equal(union.oneOf.length, 2);
  assert.deepEqual(convertJsonSchemaToValueSpec({ type: 'string', const: 'x' }), { type: 'string', const: 'x' });
  assert.deepEqual(convertJsonSchemaToValueSpec({ anyOf: [{ type: 'string' }, { type: 'number' }], minimum: 1 }), { type: 'json' }); assert.deepEqual(convertJsonSchemaToValueSpec(null), { type: 'json' }); assert.deepEqual(convertJsonSchemaToValueSpec('bad'), { type: 'json' });
});
test('buildParameterSpec removes project_path and keeps requiredness on the parameter map', () => {
  const spec = buildParameterSpec(fakeTools()[28].inputSchema); assert.deepEqual(Object.keys(spec).sort(), ['file_path', 'refresh', 'start_line']); assert.equal(spec.file_path.required, true); assert.equal(spec.start_line.required, undefined);
  assert.deepEqual(buildParameterSpec(null), {}); assert.deepEqual(buildParameterSpec({ type: 'array' }), {});
  assert.deepEqual(buildParameterSpec({ type: 'object', properties: { keep: { type: 'string' }, drop: { type: 'number' } } }, { omitKeys: ['drop'] }), { keep: { type: 'string' } });
});
test('capText bounds output deterministically and notes the omitted character count', () => {
  assert.equal(capText('abc', 0), 'abc'); assert.equal(capText('abc', 10), 'abc'); assert.equal(capText(''), '');
  const raw = 'x'.repeat(1500) + 'MIDDLE' + 'y'.repeat(1500); const bounded = capText(raw, 800); assert.ok(bounded.length < raw.length); assert.match(bounded, /truncated \d+ chars/); assert.ok(bounded.startsWith('x')); assert.ok(bounded.endsWith('y')); assert.ok(!bounded.includes('MIDDLE'));
  assert.ok(capText(raw, 30).length <= 31);
});
test('renderCallResult returns one text block and handles empty values', () => {
  assert.deepEqual(renderCallResult({ text: 'hello' }, 0), [{ type: 'text', text: 'hello' }]); assert.equal(renderCallResult({ text: '' }, 0)[0].text, '(CTX-Audit returned no content)');
});
test('buildToolDefinitions builds 31 native definitions and hides project_path; read tools are concurrency safe, writes are not', () => {
  const seen = []; const defs = buildToolDefinitions({ tools: fakeTools(), serverName: 'ctxaudit', toolCallTimeoutMs: 600000, callTool: async (name, args) => { seen.push({ name, args }); return { text: name + ' out', blocks: [{ type: 'text', text: name + ' out' }], isError: false }; }, maxResultChars: 0 });
  assert.equal(defs.length, 31); assert.equal(new Set(defs.map(d => d.publicName)).size, 31);
  const read = defs.find(d => d.rawName === 'slice_backward'); const write = defs.find(d => d.rawName === 'report_finding');
  assert.equal(read.publicName, 'mcp__ctxaudit__slice_backward'); assert.equal(read.readOnly, true); assert.equal(read.definition.isConcurrencySafe({}), true); assert.equal(write.readOnly, false); assert.equal(write.definition.isConcurrencySafe({}), false);
  assert.equal(read.definition.parameters.properties.project_path, undefined); assert.equal(read.definition.timeoutMs, 600000);
  const title = read.definition.presentCall({ file: 'a.java' }); assert.equal(title.card, 'generic'); assert.equal(title.kind, 'read'); assert.match(title.title, /CTX-Audit · slice backward: a.java/);
  const exec = { signal: undefined }; return read.definition.execute({ file: 'a.java' }, exec).then(async (value) => {
    assert.deepEqual(value, { text: 'slice_backward out', blocks: [{ type: 'text', text: 'slice_backward out' }], isError: false }); assert.deepEqual(seen, [{ name: 'slice_backward', args: { file: 'a.java' } }]);
    const rendered = read.definition.output.render({}, value); assert.deepEqual(rendered, [{ type: 'text', text: 'slice_backward out' }]);
    const meta = read.definition.output.presentationMeta({}, { ...value, blocks: [{ type: 'text', text: 'headline' }, { type: 'text', text: JSON.stringify({ data: { tier: 'structural', files_indexed: 7, total: 3, items: [1,2,3] }, uncertainty: { level: 'low' }, provenance: [{}] }) }] });
    assert.equal(meta.v, 1); assert.equal(meta.tool, 'slice_backward'); assert.equal(meta.headline, 'headline'); assert.equal(meta.level, 'low'); assert.equal(meta.tier, 'structural'); assert.equal(meta.files, 7); assert.equal(meta.total, 3); assert.equal(meta.count, 3); assert.equal(meta.sources, 1);
  });
});
test('buildToolDefinitions filters only what execute is asked to; invalid/duplicate engine entries fail clearly', () => {
  const tools = fakeTools(); tools.push({ ...tools[0], description: 'duplicate' }); assert.throws(() => buildToolDefinitions({ tools, serverName: 'ctxaudit', callTool: async () => ({ text: '', blocks: [], isError: false }) }), /listed tool "coverage_summary" twice/);
  const built = buildToolDefinitions({ tools: [null, { name: 'x' }, ...fakeTools().slice(0, 2)], serverName: 's1', callTool: async () => ({ text: '', blocks: [], isError: false }) });
  assert.deepEqual(built.map(d => d.publicName), ['mcp__s1__x', 'mcp__s1__coverage_summary', 'mcp__s1__coverage_triage']);
  const notTask = buildToolDefinitions({ tools: [{ name: 'task_tool', execution: { taskSupport: 'required' }, inputSchema: {} }, ...fakeTools().slice(0,1)], serverName: 'ctxaudit', log: () => {}, callTool: async () => ({ text: '', blocks: [], isError: false }) }); assert.equal(notTask.some(d => d.rawName === 'task_tool'), false);
});
test('buildToolDefinitions validates required args via real DSH defineTool and surfaces engine isError', async () => {
  const defs = buildToolDefinitions({ tools: [fakeTools()[28]], serverName: 'ctxaudit', toolCallTimeoutMs: 5000, callTool: async () => ({ text: 'engine failure text', blocks: [{ type: 'text', text: 'engine failure text' }], isError: true }) });
  const def = defs[0].definition; const exec = { signal: undefined, agent: undefined };
  await assert.rejects(def.execute({}, exec), /invalid arguments|file_path|required/i);
  const e = await def.execute({ file_path: 'a.txt' }, exec).then(() => null, error => error); assert.ok(e instanceof Error); assert.match(e.message, /engine failure text/);
});
test('client JS keeps exactly the 31 default tool keys with no console page/sidebar registration', () => {
  const keys = new Function('return ' + clientSource.match(/const MCP_TOOL_NAMES = (\[[\s\S]*?\]);/)[1])(); assert.equal(keys.length, 31); assert.deepEqual(keys, ENGINE_TOOLS);
  assert.doesNotMatch(clientSource, /name:\s*['\"]main['\"]/); assert.doesNotMatch(clientSource, /sidebar\.panellist/); assert.doesNotMatch(clientSource, /<iframe|serveStatic|ctx-audit-console/);
  assert.match(clientSource, /MCP_TOOL_KEYS = MCP_TOOL_NAMES\.map\(\(name\) => `mcp__ctxaudit__\$\{name\}`\)/);
});
test('presentation metadata is bounded and tolerates arbitrary or malformed results', () => {
  const huge = buildPresentationMeta('coverage_summary', { isError: false, blocks: [{ type: 'text', text: 'h'.repeat(5000) }, { type: 'text', text: JSON.stringify({ data: { tier: 't'.repeat(100), files_indexed: -3, total: 1e99, items: [1] }, uncertainty: { level: 'l'.repeat(100) }, provenance: new Array(2000).fill({}) }) }] });
  assert.ok(JSON.stringify(huge).length <= 1500); assert.equal(huge.tool, 'coverage_summary'); assert.ok(!huge.level || huge.level.length <= 16); assert.equal(huge.title, undefined);
  assert.equal(buildPresentationMeta('x', { isError: true, text: 'bad' }).ok, false); assert.doesNotThrow(() => buildPresentationMeta('x', null)); assert.equal(buildPresentationMeta('x', undefined).v, 1);
  assert.equal(describeTool({ name: 'x', description: '' }), 'CTX-Audit engine tool "x"'); assert.match(describeTool({ name: 'x', description: 'read' }), /engine tool: x/); assert.equal(humanToolLabel('slice_backward'), 'slice backward'); assert.match(presentCallTitle('read_file', { file_path: 'a' }), /read file: a/);
  const cap = buildToolDefinitions({ tools: [fakeTools()[0]], serverName: 'ctxaudit', callTool: async () => ({ text: 'A'.repeat(500), blocks: [{ type: 'text', text: 'A'.repeat(500) }], isError: false }), maxResultChars: 100 });
  return cap[0].definition.execute({}, { signal: undefined }).then(v => { const text = cap[0].definition.output.render({}, v)[0].text; assert.ok(text.length <= 100); assert.match(text, /…/); });
});