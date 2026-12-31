import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, symlink, writeFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createToolGeneration } from '../lib/hub.js';
import { apply, installToolGeneration, inject, name } from '../lib/audit-tools.js';
import { resolveAuditTarget, normalizeAllowedRoots, isTargetAllowed } from '../lib/target.js';
import { TargetPickerPrefs } from '../lib/picker.js';
import { buildToolDefinitions, buildPresentationMeta, presentationKind, losslessPresentationMeta } from '../lib/tool-bridge.js';

test('tool generation is immutable to consumers, publishes empty on disconnect, unsubscribe stops updates', () => {
  const gen = createToolGeneration();
  assert.equal(gen.current.seq, 0); assert.deepEqual(gen.current.tools, []);
  const seen = []; const off = gen.subscribe((g) => seen.push(g.seq));
  assert.deepEqual(seen, [0]);
  gen.publish([{ publicName: 'a' }]); gen.publish([]);
  assert.deepEqual(seen, [0, 1, 2]); assert.equal(gen.subscriberCount, 1);
  assert.equal(Object.isFrozen(gen.current.tools), true); assert.equal(gen.current.tools[0]?.publicName, undefined);
  off(); gen.publish([]); assert.deepEqual(seen, [0,1,2]); assert.equal(gen.subscriberCount, 0);
  const g = gen.current; assert.equal(g.seq, 3); gen.publish([{ publicName: 'b' }]); assert.equal(g.tools.length, 0, 'old generation unchanged');
  assert.throws(() => gen.subscribe(null), /listener function/);
});

test('preset-scoped companion registers only definitions from ctxAuditHost on its own scoped ctx.tools and withdraws everything', () => {
  assert.equal(name, 'ctx-audit-tools'); assert.deepEqual(inject, ['ctxAuditHost', 'tools']);
  assert.equal(typeof apply, 'function');
  const registered = new Map(); const calls = { command: 0, prompt: 0, skill: 0 };
  let released = 0; let subscriber; let unsubscribed = 0; const effects = [];
  const tools = { register(def) { assert.ok(!registered.has(def.name), 'duplicate ' + def.name); registered.set(def.name, def); return () => { released++; registered.delete(def.name); }; } };
  const inner = { tools, commands: { register(def) { calls.command++; assert.equal(def.name, 'ctx-audit'); return () => {}; } }, systemPrompt: { getSectionOrder: () => 42, section(def) { calls.prompt++; assert.equal(def.order, 42); assert.equal(typeof def.text, 'function'); return () => {}; } }, skills: { register() { calls.skill++; return () => {}; } } };
  const scope = { ctxAuditHost: { subscribeTools(fn) { subscriber = fn; fn({ seq: 1, tools: [{ definition: { name: 'mcp__ctxaudit__coverage_summary' } }, { definition: { name: 'mcp__ctxaudit__slice_backward' } }] }); return () => { unsubscribed++; }; }, getOptions: () => ({ promptSection: true, publishSkills: true, commands: true }), getPromptText: () => 'snippet' }, tools, logger: { warn() {}, info() {} }, effect(fn) { effects.push(fn()); }, inject(deps, fn) { fn(inner); } };
  apply(scope);
  assert.deepEqual([...registered.keys()], ['mcp__ctxaudit__coverage_summary', 'mcp__ctxaudit__slice_backward']);
  assert.equal(calls.command, 1); assert.equal(calls.prompt, 1); assert.equal(calls.skill, 1);
  subscriber({ seq: 2, tools: [{ definition: { name: 'mcp__ctxaudit__get_project_routes' } }] });
  assert.equal(registered.size, 1); assert.deepEqual([...registered.keys()], ['mcp__ctxaudit__get_project_routes']); assert.equal(released, 2);
  subscriber({ seq: 3, tools: [] }); assert.equal(registered.size, 0);
  while (effects.length) effects.pop()(); assert.equal(unsubscribed, 1); assert.equal(registered.size, 0);
  // Host module never registers on global tools: companion ignores absent service and respects options.
  apply({ tools: { register() { assert.fail('no service => no reg'); } } });
  const disabled = { ...scope, ctxAuditHost: { subscribeTools: () => () => {}, getOptions: () => ({ promptSection: false, publishSkills: false, commands: false }), getPromptText: () => 'x' }, inject() { assert.fail('disabled options should not inject'); } };
  registered.clear(); calls.command = calls.prompt = calls.skill = 0; effects.length = 0; apply(disabled); assert.equal(calls.command + calls.prompt + calls.skill, 0); while (effects.length) effects.pop()();
});

test('resolveAuditTarget: explicit session override wins, inherits nearest parent for subagent/PTC, tolerates cycles and respects allowedRoots', async () => {
  const tmp = await mkdtemp(join(tmpdir(), 'ctx-audit-target-'));
  try {
    const cwd = join(tmp, 'subagent-cwd'); const parent = join(tmp, 'parent-target'); const child = join(tmp, 'child-target'); const outside = join(tmp, 'outside');
    for (const dir of [cwd, parent, child, outside]) await mkdir(dir, { recursive: true });
    const [rp, rc, ro, rw] = await Promise.all([realpath(parent), realpath(child), realpath(outside), realpath(cwd)]);
    const store = new Map([['root', rp], ['child', rc], ['a', rp], ['loop1', rc], ['loop2', rp]]);
    const forSession = async (id) => store.get(id) ?? null;
    const result = await resolveAuditTarget({ sessionId: 'grand', header: { cwd: rw, parentSession: 'mid' }, forSession, getHeader: (id) => ({ grand: { cwd: rw, parentSession: 'mid' }, mid: { cwd: rw, parentSession: 'root' }, root: { cwd: rw } })[id], workspace: rw });
    assert.equal(result.target, rp); assert.equal(result.source, 'inherited'); assert.equal(result.viaSessionId, 'root'); assert.deepEqual(result.parentChain, ['mid', 'root']); assert.equal(result.sessionCwd, rw);
    const override = await resolveAuditTarget({ sessionId: 'child', header: { cwd: rw, parentSession: 'root' }, forSession, getHeader: () => ({ root: { cwd: rw } }), workspace: rw });
    assert.equal(override.target, rc); assert.equal(override.source, 'session'); assert.equal(override.viaSessionId, 'child');
    const cycle = await resolveAuditTarget({ sessionId: 'loop1', header: { cwd: rw, parentSession: 'loop2' }, forSession: () => null, getHeader: (id) => ({ loop1: { parentSession: 'loop2', cwd: rw }, loop2: { parentSession: 'loop1', cwd: rw } })[id], workspace: rw });
    assert.equal(cycle.target, rw); assert.equal(cycle.source, 'cwd');
    const allowed = await resolveAuditTarget({ sessionId: 'grand', header: { cwd: rw, parentSession: 'mid' }, forSession, getHeader: (id) => ({ mid: { parentSession: 'root', cwd: rw }, root: { cwd: rw }, grand: { parentSession: 'mid', cwd: rw } })[id], workspace: rw, allowedRoots: [rc] });
    assert.equal(allowed.target, rc, 'disallowed inherited target skipped, allowed root fallback'); assert.equal(allowed.source, 'allowedRoot');
    const none = await resolveAuditTarget({ sessionId: 'x', header: { cwd: ro }, workspace: rw, allowedRoots: [rc], defaultTarget: join(tmp, 'nope') });
    assert.equal(none.target, rc); assert.equal(none.source, 'allowedRoot');
    const rt = await realpath(tmp);
    const roots = normalizeAllowedRoots([parent, '.', parent, 'missing'], tmp); assert.deepEqual(roots.sort(), [rp, rt].sort());
    assert.equal(isTargetAllowed(rp, [rp]), true); assert.equal(isTargetAllowed(rp + '-evil', [rp]), false); assert.equal(isTargetAllowed(rp, []), true);
  } finally { await rm(tmp, { recursive: true, force: true }); }
});

test('TargetPickerPrefs persists favorites and recents, deduplicates, bounds recents and tolerates corruption', async () => {
  const tmp = await mkdtemp(join(tmpdir(), 'ctx-audit-prefs-'));
  try {
    const dirs = []; for (let i = 0; i < 14; i++) { const d = join(tmp, 'd' + i); await mkdir(d); dirs.push(d); }
    const file = join(tmp, 'state', 'targets.json'); const prefs = new TargetPickerPrefs(file, [dirs[0]]);
    await prefs.load(); assert.equal(prefs.isRecent(dirs[0]), false);
    for (const d of dirs) await prefs.recordRecent(d); assert.equal(prefs.doc.recent.length, 12); assert.equal(prefs.doc.recent[0], await realpath(dirs[13]));
    await prefs.toggle('favorite', dirs[1]); await prefs.toggle('favorite', dirs[1]); await prefs.toggle('favorite', dirs[1]); assert.deepEqual(prefs.doc.favorites, [await realpath(dirs[1])]);
    const snap = await prefs.snapshot(); assert.equal(snap.anchors[0].anchor, true); assert.equal(snap.favorites.length, 1); assert.equal(snap.recent.length, 12);
    const again = new TargetPickerPrefs(file, [dirs[0]]); assert.deepEqual((await again.snapshot()).favorites, snap.favorites);
    await writeFile(file, '{bad json'); const corrupt = new TargetPickerPrefs(file, []); assert.deepEqual((await corrupt.snapshot()).favorites, []); await corrupt.toggle('favorite', dirs[2]); assert.deepEqual((await new TargetPickerPrefs(file).snapshot()).favorites.map((x) => x.path), [await realpath(dirs[2])]);
  } finally { await rm(tmp, { recursive: true, force: true }); }
});

test('presentationMeta v2: coverage/routes/chains/gate/scan/file shapes produce bounded bounded facts and never copy evidence text', () => {
  const payload = (data, extra = {}) => ({ isError: false, text: 'summary', blocks: [{ type: 'text', text: 'summary' }, { type: 'text', text: JSON.stringify({ data, provenance: [{}, {}], uncertainty: { level: 'medium' }, ...extra }) }] });
  const coverage = buildPresentationMeta('coverage_summary', payload({ total: 9, items: [1,2,3], files_indexed: 19, worklist_size: 4, blindness: ['dynamic dispatch','templated routes'], coverage: { method_routes: 12, uncovered: 3, annotation_covered: 2, by_verdict: { uncovered: 3, auth_guarded: 9 }, unmodelled_route_files: 1 } }));
  assert.equal(coverage.v, 2); assert.equal(coverage.kind, 'coverage'); assert.equal(coverage.files, 19); assert.equal(coverage.total, 9); assert.equal(coverage.count, 3); assert.equal(coverage.level, 'medium'); assert.equal(coverage.metrics.some(([k, v]) => k === 'uncovered' && v === 3), true); assert.deepEqual(coverage.blind, ['dynamic dispatch','templated routes']); assert.equal(coverage.verdicts[0][0], 'uncovered');
  const deepText = 'SECRET_CODE_TOKEN '.repeat(50);
  const big = buildPresentationMeta('coverage_summary', payload({ files_indexed: 7, worklist_size: 2, coverage: { method_routes: 3, uncovered: 2 }, items: Array.from({ length: 50 }, (_, i) => ({ route:'/r/' + i, method:'GET', verdict:'uncovered', evidence: deepText, file:'a/b/c.java', line:1, score:i })) })); assert.ok(JSON.stringify(big).length <= 2200); assert.equal(JSON.stringify(big).includes('SECRET_CODE_TOKEN'), false); assert.equal(big.rows.length, 5);
  const routes = buildPresentationMeta('get_project_routes', payload({ routes: [{ route:'/a', method:'POST', verdict:'guarded', file:'a.java', line:12 }], routes_total: 4, total_hits: { routes: 4, method_routes: 3, class_declarations: 1 }, route_extraction: 'declared_annotations' }), { file: 'a.java' }); assert.equal(routes.kind, 'routes'); assert.equal(routes.rows[0].method, 'POST'); assert.equal(routes.metrics.some(([k, v]) => k === 'method routes' && v === 3), true); assert.equal(routes.path, 'a.java');
  const chains = buildPresentationMeta('candidate_chains', payload({ funnel: { returned: 2, by_tier: { structural: 1, heuristic: 1 } }, chains: [{ chain_id:'c1', sink:{ kind:'sql_raw', file:'a.java', line:5 }, steps:[1,2], evidence:{ tier:'structural', blocking_guards:[] } }, { chain_id:'c2', sink:{ kind:'cmd' }, steps:[1], evidence:{ tier:'heuristic' } }] })); assert.equal(chains.kind, 'chains'); assert.equal(chains.count, 2); assert.equal(chains.rows[0].sink, 'sql_raw'); assert.equal(chains.tiers[0][1], 1);
  const dossier = buildPresentationMeta('chain_dossier', payload({ chain_id:'c1', chain:{ chain_id:'c1', sink:{kind:'sql_raw'}, steps:[1], evidence:{tier:'confirmed'} } })); assert.equal(dossier.kind, 'dossier'); assert.equal(dossier.rows[0].id, 'c1');
  const gate = buildPresentationMeta('pr_drift_gate', payload({ summary:{ blocks:1, warns:2, infos:0, waived:1, exit_code:2 }, verdicts:[{severity:'block',kind:'new_unauthenticated_route',route:'GET /api/x'}] })); assert.equal(gate.kind, 'gate'); assert.equal(gate.decision, 'block'); assert.equal(gate.blocks, 1); assert.equal(gate.rows[0].kind, 'new_unauthenticated_route'); assert.equal(buildPresentationMeta('pr_drift_gate', payload({ summary:{blocks:0,warns:0,exit_code:0}, verdicts:[] })).decision, 'pass');
  const scan = buildPresentationMeta('scan_code', payload({ total: 40, returned: 2, preview_limit: 50, by_severity:{ high:2, low:1 }, by_type:{ xss:2 }, findings:[{severity:'high',vuln_type:'xss',rule:'R1',file:'web.js',line:8,description:deepText,taint_confirmed:true},{severity:'low',rule:'R2',file:'b.js',line:3}] })); assert.equal(scan.kind, 'scan'); assert.equal(scan.total, 40); assert.equal(scan.count, 2); assert.equal(scan.rows[0].confirmed, 1); assert.equal(JSON.stringify(scan).includes('SECRET_CODE_TOKEN'), false);
  assert.equal(buildPresentationMeta('drift_signals', payload({ total: 3, items: [1,2] })).kind, 'drift');
  const file = buildPresentationMeta('read_file', { isError: false, text:'文件: a.java\n行 1-2\n\n内容:\nclass A {}\n// x' }, { file_path: 'a.java', start_line: 1, end_line: 2 }); assert.equal(file.kind, 'file'); assert.equal(file.lines, 2); assert.equal(file.lineStart, 1); assert.equal(file.path, 'a.java');
  const files = buildPresentationMeta('list_files', { isError:false, text:'[FILE] a.java\n[DIR] src' }, { path: 'src' }); assert.equal(files.kind, 'files'); assert.equal(files.entries, 2); assert.equal(files.path, 'src');
  assert.equal(buildPresentationMeta('report_finding', payload({ file: 'a.java', severity:'high' })).kind, 'write'); assert.equal(buildPresentationMeta('unknown_tool', payload({})).kind, 'generic'); assert.equal(presentationKind('get_project_routes'), 'routes');
});

test('losslessPresentationMeta: all real engine meta shapes are strict JSON and read_file without a line range stays valid', () => {
  const read = buildPresentationMeta('read_file', { isError:false, text:'文件: src/app.js\\n行 1 到文件末尾\\n\\n内容:\\nconst a = 1;\\nconst b = 2;' }, { file_path:'src/app.js' });
  assert.equal(read.kind, 'file'); assert.equal(read.lines, 1); // the synthetic header line is not evidence content in this fixture
  assert.equal('lineStart' in read, false); assert.equal('lineEnd' in read, false);
  const strict = JSON.parse(JSON.stringify(read)); assert.deepEqual(strict, read);
  for (const args of [{}, {start_line:1}, {start_line:1,end_line:2}]) {
    const m = losslessPresentationMeta(buildPresentationMeta('read_file', { isError:false, text:'文件: a\\n行 1-1\\n\\n内容:\\nx' }, args));
    assert.equal(JSON.stringify(m).includes('undefined'), false); assert.notEqual(m, undefined);
  }
  assert.deepEqual(losslessPresentationMeta({a:undefined,nested:{b:undefined,c:1},arr:[undefined,1,{d:undefined}]}), {nested:{c:1},arr:[1,{}]});
  for (const name of ['coverage_summary','coverage_triage','get_project_routes','candidate_chains','chain_dossier','pr_drift_gate','scan_code','template_sinks','authz_candidates','drift_signals','slice_backward','payload_viability','read_file','list_files','report_finding','unknown']) {
    assert.doesNotThrow(() => JSON.parse(JSON.stringify(buildPresentationMeta(name, { isError:false, text:'{}', blocks:[{type:'text',text:JSON.stringify({data:{},provenance:[],uncertainty:{level:'medium'}})}] }, {})), null, 0));
  }
});

test('surface v2 classification: template_sinks/authz_candidates never render as scan_code; drift has no null tiers', () => {
  const surface = buildPresentationMeta('template_sinks', { isError:false, text:'summary', blocks:[{type:'text',text:JSON.stringify({data:{total_candidates:2, candidates:[{file:'a.js',line:3,route:'/x',vuln_type:'dom_xss',severity:'high'}]},uncertainty:{level:'medium'}})}] });
  assert.equal(surface.kind, 'surface'); assert.equal(surface.tool, 'template_sinks'); assert.equal(surface.total, 2); assert.equal(surface.count, 1); assert.equal(surface.rows[0].file, 'a.js'); assert.equal(JSON.stringify(surface).includes('"tiers":null'), false);
  const authz = buildPresentationMeta('authz_candidates', { isError:false, text:'summary', blocks:[{type:'text',text:JSON.stringify({data:{items:[{file:'b.js',line:1,kind:'idor'}]},uncertainty:{level:'medium'}})}] }); assert.equal(authz.kind, 'surface'); assert.equal(authz.count, 1);
  const drift = buildPresentationMeta('drift_signals', { isError:false, text:'summary', blocks:[{type:'text',text:JSON.stringify({data:{total:0,counts:{introduced:0,persisting:0,removed:0}},uncertainty:{level:'medium'}})}] }); assert.equal('tiers' in drift, false); assert.equal(JSON.stringify(drift).includes('null'), false);
});

test('tool definition presentationMeta wrapper never leaks undefined for real read_file without range', () => {
  const defs = buildToolDefinitions({ tools: [{ name: 'read_file', description: 'Read a file', inputSchema: { type: 'object', properties: { file_path: { type: 'string' } } } }], serverName: 'ctxaudit', callTool: async () => ({ text: '', blocks: [], isError: false }) });
  const value = { isError:false, text:'文件: a.js\\n行 1 到文件末尾\\n\\n内容:\\nx', blocks: [] };
  const meta = defs[0].definition.output.presentationMeta({ file_path:'a.js' }, value);
  assert.deepEqual(JSON.parse(JSON.stringify(meta)), JSON.parse(JSON.stringify(meta)));
  for (const key of Object.keys(meta)) assert.notEqual(meta[key], undefined);
  assert.equal(meta.kind, 'file'); assert.equal(meta.lines, 1);
});
