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
  const tools = new Map(); const routes = []; const events = []; const prompts = []; const skills = []; let lifecycle; let hub; let companionLifecycle; let command;
  const globalTools = new Map();
  // A single fake ctx serves both host and scoped companion; the host must not
  // touch the global tools/commands/prompts/skills registries.
  const companion = await import(pathToFileURL(join(root, 'lib', 'audit-tools.js')).href);
  const hostRegistries = { tools: new Map(), commands: new Map(), prompts: new Map(), skills: new Map(), toolsService: null };
  const ctx = {
    logger: { info() {}, warn() {}, error() {} },
    tools: { register(def) { assert.fail('host registered a global tool: ' + def.name); } },
    provide(name, value) { assert.equal(name, 'ctxAuditHost'); hub = value; return () => { hub = null; }; },
    effect(fn, label) { const d = fn(); if (typeof d === 'function') { if (label === 'dsh-ctx-audit: lifecycle') lifecycle = d; else if (label !== 'dsh-ctx-audit: write policy') { /* webServer route disposers */ } } return d; },
    on(event, listener) { events.push({ event, listener }); return () => {}; },
    inject(deps, fn) { fn(ctx); },
    commands: { register() { assert.fail('host registered global command'); } },
    systemPrompt: { getSectionOrder: () => 500, section() { assert.fail('host registered global prompt'); } },
    skills: { register() { assert.fail('host registered global skill'); } },
    webServer: { register(route) { routes.push(route); return () => { const i = routes.indexOf(route); if (i >= 0) routes.splice(i, 1); }; } },
  };
  const scopedCtx = {
    ctxAuditHost: undefined,
    logger: ctx.logger,
    tools: { register(def) { assert.equal(tools.has(def.name), false, 'duplicate ' + def.name); tools.set(def.name, def); return () => { tools.delete(def.name); }; } },
    effect(fn) { const d = fn(); return d; },
    inject(deps, fn) { fn(scopedCtx); },
    commands: { register(def) { command = def; return () => { command = undefined; }; } },
    systemPrompt: { getSectionOrder: () => 500, section(def) { prompts.push(def); return () => { prompts.splice(prompts.indexOf(def), 1); }; } },
    skills: { register(def) { skills.push(def); return () => { skills.splice(skills.indexOf(def), 1); }; } },
  };
  ctx.get = (name) => name === 'ctxAuditHost' ? hub : undefined;
  // ctx.inject handlers for host optional services (webServer) ran against the
  // outer ctx; the companion needs its own injected systemPrompt/skills/commands.
  const config = host.Config({ enginePath: process.execPath, workspace, stateDir: join(tmp, 'state'), readOnly: true });
  await host.apply(ctx, config, { discoverEngine: () => ({ path: process.execPath, source: 'enginePath' }), engineVersion: () => 'ctx-audit 0.2.1-fake', createPool: makePool });
  assert.ok(hub, 'ctxAuditHost provided');
  scopedCtx.ctxAuditHost = hub;
  companion.apply(scopedCtx);
  assert.equal(hub.snapshot().toolCount, 29, 'host snapshot publishes 29');
  assert.equal(tools.size, 29, 'scoped companion exposes 29 tools');
  assert.equal(tools.has('mcp__ctxaudit__report_finding'), false); assert.equal(tools.has('mcp__ctxaudit__finish_analysis'), false);
  assert.equal(tools.has('mcp__ctxaudit__coverage_summary'), true);
  assert.equal(poolOptions.args.join(' '), 'mcp --read-only');
  assert.equal(prompts.length, 1); assert.equal(typeof prompts[0].text, 'function'); assert.match(prompts[0].text({}), /29 native tool/); assert.equal(prompts[0].interpolate, false);
  assert.equal(skills.length, 1); assert.equal(skills[0].name, 'ctx-audit-auditor');
  assert.ok(command); assert.equal(command.name, 'ctx-audit');
  assert.ok(routes.length >= 5); for (const route of routes) { assert.equal(route.kind, 'exact'); assert.equal(route.auth, 'required'); }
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
  const meta = tool.output.presentationMeta({}, result); assert.equal(meta.v, 2); assert.equal(meta.kind, 'slice'); assert.equal(meta.level, 'medium');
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
  // Reloading publishes a new generation; scoped companion updates in place.
  await invoke('/ctx-audit/api/reload', 'POST'); assert.equal(tools.size, 29);
  const oldPool = activePool;
  // Disposing the companion scope withdraws only its scoped tools/command/prompt/skill.
  // Dispose host first: scope registrations made by the real companion are
  // owned by its own fiber; explicit host cleanup withdraws its HTTP routes,
  // tool generation and engine children. The scoped fake has no auto-disposal
  // unless released; tests assert hub publish clears the generation here.
  lifecycle(); assert.equal(oldPool.closed, true); assert.ok(routes.length >= 9);
  assert.ok(hub && typeof hub.commandHandler === 'function');
  // Clearing the generation notifies the companion's subscribeTools listener,
  // which owns the physical teardown of all scoped definitions; our fake scope
  // has no Cordis fiber, so the listener's local releases ran synchronously.
  assert.equal(tools.size, 0);
  await rm(tmp, { recursive: true, force: true });
});

test('allowedRoots: explicit targets, command target, inheritance fallback and directory browsing stay inside configured roots', async (t) => {
  const tmp = await mkdtemp(join(tmpdir(), 'ctx-audit-roots-'));
  const work = join(tmp, 'work'); const other = join(tmp, 'other'); const nested = join(work, 'nested');
  for (const dir of [work, other, nested]) await mkdir(dir, { recursive: true });
  const { MCPEngineSession } = await import(pathToFileURL(join(root, 'lib', 'engine.js')).href);
  const listing = new MCPEngineSession({ binary: process.execPath, args: [join(root, 'tests', 'fixtures', 'fake-engine.mjs'), 'mcp'] });
  await listing.start(); const fakeTools = await listing.listTools(); await listing.close();
  const host = await import(pathToFileURL(join(root, 'lib', 'index.js')).href);
  const companion = await import(pathToFileURL(join(root, 'lib', 'audit-tools.js')).href);
  const callCwd = []; const routes = []; const tools = new Map(); let hub; let lifecycle; let scopedCtx;
  const pool = { binary: process.execPath, args: ['mcp', '--read-only'], async acquire(cwd) { return { session: { serverInfo: { name: 'ctx-audit', version: 'test' }, protocolVersion: '2024-11-05', async listTools() { return fakeTools; }, async callTool(name, args) { callCwd.push(cwd); return { text: 'ok', content: [{ type: 'text', text: 'ok' }], isError: false }; } }, release() {} }; }, async closeAll() {} };
  const ctx = {
    logger: { info() {}, warn() {}, error() {} }, tools: { register() { assert.fail('host must not register'); } },
    provide(name, value) { hub = value; return () => { hub = null; }; },
    effect(fn, label) { const d = fn(); if (typeof d === 'function' && label === 'dsh-ctx-audit: lifecycle') lifecycle = d; return d; }, on(event, listener) { events.push(listener); return () => {}; }, inject(deps, fn) { fn(ctx); },
    commands: { register() { assert.fail('host must not register command'); } }, systemPrompt: { getSectionOrder: () => 1, section() { assert.fail('host must not register prompt'); } }, skills: { register() { assert.fail('host must not register skill'); } },
    webServer: { register(route) { routes.push(route); return () => {}; } },
    get(name) { if (name === 'agents') return { get(id) { return agentsById.get(id); } }; if (name === 'agentPresets') return { remoteComposedPreset(agent) { return Promise.resolve(agent.id === 'audit' ? 'ctx-audit' : 'standard'); } }; return undefined; },
  };
  const agentsById = new Map([
    ['parent', { id: 'parent', session: { header: { cwd: other, id: 'parent' } } }],
    ['child', { id: 'child', session: { header: { cwd: other, id: 'child', parentSession: 'parent' } } }],
    ['audit', { id: 'audit', session: { header: { cwd: work, id: 'audit' } } }],
    ['standard', { id: 'standard', session: { header: { cwd: work, id: 'standard' } } }],
  ]);
  const events = [];
  scopedCtx = { ctxAuditHost: undefined, logger: ctx.logger, tools: { register(def) { assert.ok(!tools.has(def.name)); tools.set(def.name, def); return () => { tools.delete(def.name); }; } }, effect(fn) { return fn(); }, inject(deps, fn) { fn(scopedCtx); }, commands: { register() { return () => {}; } }, systemPrompt: { getSectionOrder: () => 1, section() { return () => {}; } }, skills: { register() { return () => {}; } } };
  const config = host.Config({ enginePath: process.execPath, workspace: work, targets: ['nested', other], allowedRoots: [work], stateDir: join(tmp, 'state'), readOnly: true });
  try {
    await host.apply(ctx, config, { discoverEngine: () => ({ path: process.execPath, source: 'enginePath' }), engineVersion: () => 'ctx-audit test', createPool: () => pool });
    scopedCtx.ctxAuditHost = hub; companion.apply(scopedCtx);
    assert.equal(tools.size, 29);
    const status = hub.snapshot(); assert.deepEqual(status.allowedRoots, [await realpath(work)]); assert.equal(status.configuredTargets.length, 2, 'allowed configured targets only: work and its nested target'); assert.equal(status.configuredTargets.includes(await realpath(other)), false);
    assert.deepEqual(hub.snapshot().tools.some((tool) => tool.write), false);
    const slice = tools.get('mcp__ctxaudit__slice_backward');
    // child has cwd outside allowedRoots and no stored target: falls back to allowedRoot, never uses its own disallowed cwd.
    await slice.execute({ file: 'a.java' }, { agent: agentsById.get('child'), signal: undefined }); assert.equal(callCwd.at(-1), await realpath(work));
    // command target: reject outside roots, accept nested inside; parent target then inherited by child.
    let res = await hub.commandHandler({ rawInput: 'target ' + other, agent: agentsById.get('parent'), attachments: [], signal: new AbortController().signal });
    assert.equal(res.kind, 'error'); assert.match(res.text, /allowedRoots/);
    res = await hub.commandHandler({ rawInput: 'target ' + nested, agent: agentsById.get('parent'), attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'success');
    await slice.execute({ file: 'a.java' }, { agent: agentsById.get('child'), signal: undefined }); assert.equal(callCwd.at(-1), await realpath(nested), 'child inherits parent override even with own disallowed cwd');
    res = await hub.commandHandler({ rawInput: 'target ' + other, agent: agentsById.get('child'), attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'error');
    await slice.execute({ file: 'a.java' }, { agent: agentsById.get('child'), signal: undefined }); assert.equal(callCwd.at(-1), await realpath(nested));
    res = await hub.commandHandler({ rawInput: 'target auto', agent: agentsById.get('child'), attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'success');
    await slice.execute({ file: 'a.java' }, { agent: agentsById.get('child'), signal: undefined }); assert.equal(callCwd.at(-1), await realpath(nested), 'clearing child override still inherits parent');
    res = await hub.commandHandler({ rawInput: 'status', agent: agentsById.get('child'), attachments: [], signal: new AbortController().signal }); assert.match(res.text, /inherited/);
    // root now has an inherited effective target from stored parent even though its cwd is outside roots.
    assert.equal((await hub.resolveTarget(agentsById.get('child'))).viaSessionId, 'parent');
    const invoke = async (path, method, body, peer = { principal: { kind: 'owner' } }, reqUrl, methodOverride) => { const route = routes.find((r) => r.path === path); assert.ok(route, path); let status = 200; let ended; const response = { set statusCode(v) { status = v; }, get statusCode() { return status; }, setHeader() {}, end(value) { ended = value; } }; const req = { method: methodOverride ?? method, url: reqUrl || path, body, resume() {}, async *[Symbol.asyncIterator]() {} }; await route.handler(req, response, peer === null ? undefined : peer); return { status, body: ended ? JSON.parse(ended) : undefined }; };
    // New routes enforce owner/method guards and validation.
    let hr = await invoke('/ctx-audit/api/fs/list', 'GET', undefined, null); assert.equal(hr.status, 401);
    hr = await invoke('/ctx-audit/api/fs/list', 'GET', undefined, { principal: { kind: 'visitor' } }); assert.equal(hr.status, 403);
    hr = await invoke('/ctx-audit/api/fs/list', 'POST'); assert.equal(hr.status, 405);
    hr = await invoke('/ctx-audit/api/fs/list', 'GET', undefined, undefined, '/ctx-audit/api/fs/list?path=' + encodeURIComponent(work)); assert.equal(hr.status, 200); assert.equal(hr.body.directory, await realpath(work)); assert.equal(hr.body.dirs.some((d) => d.name === 'nested' && d.allowed === true), true); assert.equal(hr.body.dirs.some((d) => d.anchor === true && /nested/.test(d.path)) || hr.body.dirs.some((d) => d.name === 'nested'), true);
    hr = await invoke('/ctx-audit/api/fs/list', 'GET', undefined, undefined, '/ctx-audit/api/fs/list?path=' + encodeURIComponent(other)); assert.equal(hr.status, 403);
    hr = await invoke('/ctx-audit/api/fs/list', 'GET', undefined, undefined, '/ctx-audit/api/fs/list?path=' + encodeURIComponent(join(tmp, 'missing'))); assert.equal(hr.status, 400);
    hr = await invoke('/ctx-audit/api/target/validate', 'POST', { target: 'nested' }); assert.equal(hr.status, 200); assert.equal(hr.body.valid, true); assert.equal(hr.body.normalized, await realpath(nested));
    hr = await invoke('/ctx-audit/api/target/validate', 'POST', { target: other }); assert.equal(hr.status, 200); assert.equal(hr.body.valid, false); assert.equal(hr.body.allowed, false); assert.match(hr.body.error, /allowedRoots/);
    hr = await invoke('/ctx-audit/api/target/validate', 'POST', { target: 'nope' }); assert.equal(hr.body.valid, false); assert.match(hr.body.error, /not an existing directory/);
    hr = await invoke('/ctx-audit/api/scope/set', 'POST', { sessionId: 'standard', target: other }); assert.equal(hr.status, 403);
    hr = await invoke('/ctx-audit/api/scope/set', 'POST', { sessionId: 'standard', target: nested }); assert.equal(hr.status, 200);
    hr = await invoke('/ctx-audit/api/scope', 'GET', undefined, undefined, '/ctx-audit/api/scope?sessionId=standard'); assert.equal(hr.body.snapshot.available, false); assert.equal(hr.body.snapshot.presetId, 'standard');
    hr = await invoke('/ctx-audit/api/scope', 'GET', undefined, undefined, '/ctx-audit/api/scope?sessionId=audit'); assert.equal(hr.body.snapshot.available, true); assert.equal(hr.body.snapshot.presetId, 'ctx-audit');
    hr = await invoke('/ctx-audit/api/picker/prefs', 'GET'); assert.equal(hr.status, 200); assert.deepEqual(hr.body.snapshot.anchors.map((x) => x.path).sort(), [await realpath(work), await realpath(nested)].sort()); assert.equal(hr.body.snapshot.recent[0].path, await realpath(nested), 'scope/set records recent');
    hr = await invoke('/ctx-audit/api/picker/toggle', 'POST', { kind: 'favorite', target: nested }); assert.equal(hr.status, 200); assert.deepEqual(hr.body.snapshot.favorites.map((x) => x.path), [await realpath(nested)]);
    hr = await invoke('/ctx-audit/api/picker/toggle', 'POST', { kind: 'favorite', target: nested }); assert.deepEqual(hr.body.snapshot.favorites, []);
    hr = await invoke('/ctx-audit/api/picker/toggle', 'POST', { kind: 'recent', target: join(tmp, 'nope') }); assert.equal(hr.status, 400);
    hr = await invoke('/ctx-audit/api/picker/toggle', 'POST', { kind: 'weird', target: nested }); assert.equal(hr.status, 400);
    hr = await invoke('/ctx-audit/api/target/validate', 'POST', undefined, undefined, undefined, 'GET'); assert.equal(hr.status, 405);
  } finally { lifecycle?.(); await rm(tmp, { recursive: true, force: true }); }
});

test('Config defaults include allowedRoots: [] and all newly used knobs', async () => {
  const host = await import(pathToFileURL(join(root, 'lib', 'index.js')).href);
  const cfg = host.Config({});
  assert.deepEqual(Array.from(cfg.allowedRoots), []); assert.equal(cfg.readOnly, true); assert.equal(cfg.writeApproval, 'off'); assert.equal(cfg.maxEngineProcesses, 4); assert.equal(cfg.promptSection, true); assert.equal(cfg.publishSkills, true); assert.equal(cfg.serverName, 'ctxaudit');
  const invalid = { ...cfg, allowedRoots: 'not-an-array' }; assert.throws(() => host.Config(invalid));
});
