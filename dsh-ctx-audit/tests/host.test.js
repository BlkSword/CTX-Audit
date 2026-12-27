import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, writeFile, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const root = resolve(import.meta.dirname, '..');

test('host apply: discovery, readOnly tools, per-session target enforcement, command, web guards and cleanup', async (t) => {
  const tmp = await mkdtemp(join(tmpdir(), 'ctx-audit-host-smoke-'));
  const workspace = join(tmp, 'workspace'); const targetA = join(tmp, 'target-a'); const targetB = join(tmp, 'target-b');
  await mkdir(workspace, { recursive: true }); await mkdir(targetA, { recursive: true }); await mkdir(targetB, { recursive: true });
  // Read fake tool list by spawning the fixture through the real engine session instead.
  const { MCPEngineSession } = await import(pathToFileURL(join(root, 'lib', 'engine.js')).href);
  const listing = new MCPEngineSession({ binary: process.execPath, args: [join(root, 'tests', 'fixtures', 'fake-engine.mjs'), 'mcp'] });
  await listing.start(); const fakeTools = await listing.listTools(); await listing.close();
  assert.equal(fakeTools.length, 31);
  const host = await import(pathToFileURL(join(root, 'lib', 'index.js')).href);
  const record = [];
  let activePool; let poolOptions;
  const makePool = (opts) => {
    poolOptions = opts; activePool = { opts, calls: [], async acquire(cwd, options) { this.calls.push({ cwd, options }); return { session: { serverInfo: { name: 'ctx-audit', version: '0.2.1-fake' }, protocolVersion: '2024-11-05', async listTools() { return fakeTools; }, async callTool(name, args, options) { record.push({ name, args, cwd, agent: options?.exec?.agent?.id, tools: opts.args }); if (args.mode === 'error') return fakeTools.find(t=>t.name===name)?.description.includes('write') ? { text: 'readonly test error', content: [{ type: 'text', text: 'readonly test error' }], isError: true } : { text: 'fake tool error', content: [{ type: 'text', text: 'fake tool error' }], isError: true }; return { text: name + ' text result', content: [{ type: 'text', text: name + ' text result' }, { type: 'text', text: JSON.stringify({ data: { tier: 'structural', files_indexed: 7, total: 3, items: [1,2,3] }, uncertainty: { level: 'medium' } }) }], isError: false }; } }, release() { activePool.calls[activePool.calls.length - 1].released = true; } }; }, async closeAll() { this.closed = true; } }; return activePool; };
  const tools = new Map(); const routes = []; const events = []; const commands = []; const prompts = []; const skills = []; let effects = []; let disposeTools; let disposePolicy; let lifecycle;
  const ctx = {
    logger: { info() {}, warn() {}, error() {} },
    tools: { register(def) { assert.equal(tools.has(def.name), false, 'duplicate ' + def.name); tools.set(def.name, def); return () => { tools.delete(def.name); }; } },
    effect(fn, label) { const d = fn(); if (typeof d === 'function') { if (label === 'dsh-ctx-audit: lifecycle') lifecycle = d; else effects.push(d); } return d; },
    on(event, listener) { events.push({ event, listener }); const d = () => {}; return d; },
    inject(deps, fn) { fn(ctx); },
    commands: { register(def) { commands.push(def); return () => { commands.splice(commands.indexOf(def), 1); }; } },
    systemPrompt: { getSectionOrder: (name) => 500, section(def) { prompts.push(def); return () => { prompts.splice(prompts.indexOf(def), 1); }; } },
    skills: { register(def) { skills.push(def); return () => { skills.splice(skills.indexOf(def), 1); }; } },
    webServer: { register(route) { routes.push(route); return () => { routes.splice(routes.indexOf(route), 1); }; } },
  };
  const config = host.Config({ enginePath: process.execPath, workspace, stateDir: join(tmp, 'state'), readOnly: true });
  try { await host.apply(ctx, config, { discoverEngine: () => ({ path: process.execPath, source: 'enginePath' }), engineVersion: () => 'ctx-audit 0.2.1-fake', createPool: makePool }); } catch(e) { console.log('STARTUP STACK', e.stack); process.exit(1); }
  assert.equal(tools.size, 29, 'readOnly default publishes 29');
  assert.equal(tools.has('mcp__ctxaudit__report_finding'), false); assert.equal(tools.has('mcp__ctxaudit__finish_analysis'), false);
  assert.equal(tools.has('mcp__ctxaudit__coverage_summary'), true);
  assert.equal(poolOptions.args.join(' '), 'mcp --read-only');
  assert.equal(prompts.length, 1); assert.equal(typeof prompts[0].text, 'function'); assert.match(prompts[0].text({}), /29 native tool/); assert.equal(prompts[0].interpolate, false);
  assert.equal(skills.length, 1); assert.equal(skills[0].name, 'ctx-audit-auditor');
  assert.equal(commands.length, 1); const command = commands[0]; assert.equal(command.name, 'ctx-audit');
  assert.equal(routes.length, 5); for (const route of routes) { assert.equal(route.kind, 'exact'); assert.equal(route.auth, 'required'); }
  assert.equal(events.filter(e => e.event === 'tools/pre-execute').length, 1);
  // call a read-only native tool as an agent in actual session cwd
  const agent = { id: 'session-one', session: { header: { cwd: workspace } } };
  const tool = tools.get('mcp__ctxaudit__slice_backward');
  assert.equal(Object.keys(tool.parameters.properties).includes('project_path'), false, 'project_path hidden from model');
  const result = await tool.execute({ file: 'src/App.java', line: 12 }, { agent, signal: undefined });
  assert.equal(result.text, 'slice_backward text result'); assert.equal(result.isError, false); assert.equal(Array.isArray(result.blocks), true);
  const call = record.at(-1); assert.equal(call.name, 'slice_backward'); assert.equal(call.cwd, await realpath(workspace)); assert.equal(call.args.project_path, await realpath(workspace)); assert.equal(call.args.file, 'src/App.java');
  const rendered = tool.output.render({}, result)[0].text;
  assert.match(rendered, /^slice_backward text result/);
  assert.equal(result.blocks.length, 2); assert.match(result.blocks[1].text, /"files_indexed":7/);
  const meta = tool.output.presentationMeta({}, result); assert.equal(meta.tier, 'structural'); assert.equal(meta.level, 'medium');
  // error flagged by engine throws to DSH
  const bad = await tool.execute({ file: 'x', mode: 'error' }, { agent, signal: undefined }).then(() => { throw new Error('should reject'); }, (e) => e); assert.match(bad.message, /fake tool error/);
  // command target selection is per session and enforced at the bridge
  let res = await command.handler({ rawInput: 'status', agent, attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'success'); assert.match(res.text, /29 个原生工具/); assert.match(res.text, /会话目标/);
  res = await command.handler({ rawInput: 'target ' + targetA, agent, attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'success'); assert.match(res.text, /target-a/);
  await tool.execute({ file: 'x' }, { agent, signal: undefined });
  assert.equal(record.at(-1).cwd, await realpath(targetA)); assert.equal(record.at(-1).args.project_path, await realpath(targetA));
  // Different session remains on its own cwd.
  const agent2 = { id: 'session-two', session: { header: { cwd: targetB } } };
  await tool.execute({ file: 'x' }, { agent: agent2, signal: undefined }); assert.equal(record.at(-1).cwd, await realpath(targetB));
  res = await command.handler({ rawInput: 'tools coverage', agent, attachments: [], signal: new AbortController().signal }); assert.match(res.text, /mcp__ctxaudit__coverage_summary/); assert.doesNotMatch(res.text, /slice_backward/);
  res = await command.handler({ rawInput: 'call slice_backward {"file":"a"}', agent, attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'success'); assert.match(res.text, /slice_backward text result/);
  res = await command.handler({ rawInput: 'call report_finding {"title":"x"}', agent, attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'error'); assert.match(res.text, /未知工具/);
  res = await command.handler({ rawInput: 'reload', agent, attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'success'); assert.equal(tools.size, 29);
  // write policy guard denies even an unregistered raw write name in readOnly mode.
  const pre = events.find(e => e.event === 'tools/pre-execute').listener; let nextCalled = 0;
  let d = await pre({ name: 'mcp__ctxaudit__report_finding', agent }, () => { nextCalled++; return { kind: 'allow' }; }); assert.equal(d.kind, 'deny'); assert.equal(d.info.code, 'CTX_AUDIT_READ_ONLY'); assert.equal(nextCalled, 0);
  d = await pre({ name: 'mcp__ctxaudit__slice_backward', agent }, () => { nextCalled++; return { kind: 'allow' }; }); assert.equal(d.kind, 'allow'); assert.equal(nextCalled, 1);
  d = await pre({ name: 'other_tool' }, () => ({ kind: 'allow' })); assert.equal(d.kind, 'allow');
  // HTTP routes: guard before any state access and method checks
  async function invoke(path, method, body, peer = { principal: { kind: 'owner' } }, reqUrl) {
    const route = routes.find(r => r.path === path); assert.ok(route, 'missing route ' + path);
    const headers = {}; let status = 200; let ended; const response = { get statusCode() { return status; }, set statusCode(v) { status = v; }, setHeader(k, v) { headers[k.toLowerCase()] = v; }, end(value) { ended = value; } };
    const req = { method, url: reqUrl || path, body, resume() {}, async *[Symbol.asyncIterator]() {} };
    await route.handler(req, response, peer === null ? undefined : peer); return { status, headers, body: ended ? JSON.parse(ended) : undefined };
  }
  let hr = await invoke('/ctx-audit/api/status', 'GET', undefined, null); assert.equal(hr.status, 401); assert.equal(hr.body, undefined);
  hr = await invoke('/ctx-audit/api/status', 'GET', undefined, { principal: { kind: 'guest' } }); assert.equal(hr.status, 403);
  hr = await invoke('/ctx-audit/api/status', 'POST'); assert.equal(hr.status, 405);
  hr = await invoke('/ctx-audit/api/status', 'GET'); assert.equal(hr.status, 200); assert.equal(hr.body.connected, true); assert.equal(hr.body.toolCount, 29); assert.equal(hr.body.policy.readOnly, true); assert.equal(hr.headers['cache-control'], 'no-store'); assert.match(hr.headers['content-type'], /application\/json/);
  hr = await invoke('/ctx-audit/api/scope', 'GET', undefined, undefined, '/ctx-audit/api/scope?sessionId=session-one'); assert.equal(hr.status, 200); assert.equal(hr.body.snapshot.selected, await realpath(targetA)); assert.equal(hr.body.snapshot.candidates.length >= 1, true);
  hr = await invoke('/ctx-audit/api/scope', 'GET', undefined, undefined, '/ctx-audit/api/scope'); assert.equal(hr.status, 400);
  hr = await invoke('/ctx-audit/api/scope/set', 'POST', { sessionId: 'session-two', target: join(tmp, 'missing') }); assert.equal(hr.status, 400); assert.match(hr.body.error, /not an existing directory/);
  hr = await invoke('/ctx-audit/api/scope/set', 'POST', { sessionId: 'session-two', target: targetB }); assert.equal(hr.status, 200); assert.equal(hr.body.snapshot.selected, await realpath(targetB));
  hr = await invoke('/ctx-audit/api/scope/clear', 'POST', { sessionId: 'session-two' }); assert.equal(hr.status, 200); assert.equal(hr.body.snapshot.selected, null);
  hr = await invoke('/ctx-audit/api/reload', 'POST'); assert.equal(hr.status, 200); assert.equal(hr.body.toolCount, 29);
  const state = JSON.parse(await readFile(join(tmp, 'state', 'scopes.json'), 'utf8')); assert.equal(state.sessions['session-one'], await realpath(targetA)); assert.equal('session-two' in state.sessions, false);
  // reload on a vanished engine should drop tools, close pool, not leave stale definitions
  const oldPool = activePool; await invoke('/ctx-audit/api/reload', 'POST'); // works still
  lifecycle(); assert.equal(tools.size, 0); assert.equal(commands.length, 0); assert.equal(prompts.length, 0); assert.equal(skills.length, 0); assert.equal(oldPool.closed, true);
  await rm(tmp, { recursive: true, force: true });
  
});
