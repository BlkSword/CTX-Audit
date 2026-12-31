import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const root = resolve(import.meta.dirname, '..');

async function fakeTools() {
  const { MCPEngineSession } = await import(pathToFileURL(join(root, 'lib', 'engine.js')).href);
  const listing = new MCPEngineSession({ binary: process.execPath, args: [join(root, 'tests', 'fixtures', 'fake-engine.mjs'), 'mcp'] });
  await listing.start(); const tools = await listing.listTools(); await listing.close(); return tools;
}

function makeHostHarness(tmp, options = {}) {
  const routes = []; const events = []; const tools = new Map(); let hub; let lifecycle; let command; let prompts = []; let skills = [];
  const scopedCtx = { ctxAuditHost: undefined, logger: { info() {}, warn() {}, error() {} }, tools: { register(def) { assert.equal(tools.has(def.name), false, 'duplicate ' + def.name); tools.set(def.name, def); return () => { tools.delete(def.name); }; } }, effect(fn) { const d = fn(); return d; }, inject(deps, fn) { fn(scopedCtx); }, commands: { register(def) { command = def; return () => { command = undefined; }; } }, systemPrompt: { getSectionOrder: () => 500, section(def) { prompts.push(def); return () => { prompts.splice(prompts.indexOf(def), 1); }; } }, skills: { register(def) { skills.push(def); return () => { skills.splice(skills.indexOf(def), 1); }; } } };
  const ctx = {
    logger: { info() {}, warn() {}, error() {} },
    tools: { register() { assert.fail('host must not register native tools globally'); } },
    provide(name, value) { assert.equal(name, 'ctxAuditHost'); hub = value; return () => { hub = null; }; },
    effect(fn, label) { const d = fn(); if (typeof d === 'function' && label === 'dsh-ctx-audit: lifecycle') lifecycle = d; return d; },
    on(event, listener) { events.push({ event, listener }); return () => {}; },
    inject(deps, fn) { fn(ctx); },
    commands: { register() { assert.fail('host must not register /ctx-audit globally'); } }, systemPrompt: { getSectionOrder: () => 500, section() { assert.fail('host must not register prompt globally'); } }, skills: { register() { assert.fail('host must not register skill globally'); } },
    webServer: { register(route) { routes.push(route); return () => { const i = routes.indexOf(route); if (i >= 0) routes.splice(i, 1); }; } },
    get(name) { if (name === 'ctxAuditHost') return hub; if (name === 'agents') return { get(id) { return agents.get(id); } }; if (name === 'agentPresets') return { remoteComposedPreset(agent) { return Promise.resolve(agent.id === 'audit' ? 'ctx-audit' : 'standard'); } }; return undefined; },
  };
  const agents = options.agents ?? new Map();
  return { ctx, scopedCtx, routes, events, tools, agents, get hub() { return hub; }, setHub: () => { scopedCtx.ctxAuditHost = hub; }, get command() { return command; }, get prompts() { return prompts; }, get skills() { return skills; }, get lifecycle() { return lifecycle; } };
}
const companion = await import(pathToFileURL(join(root, 'lib', 'audit-tools.js')).href);
function mountCompanion(h) { h.setHub(); companion.apply(h.scopedCtx); }

test('default host startup is manual-only: no discovery, engine spawn, tools or connect request until explicit connect', async (t) => {
  const tmp = await mkdtemp(join(tmpdir(), 'ctx-audit-host-manual-')); t.after(() => rm(tmp, { recursive: true, force: true }));
  const workspace = join(tmp, 'workspace'); await mkdir(workspace); const stateDir = join(tmp, 'state'); const toolList = await fakeTools();
  const calls = { discover: 0, pools: 0, routeConnects: 0 }; let activePool;
  const makePool = (opts) => { calls.pools++; activePool = { opts, calls: [], closed: false, async acquire(cwd, options) { this.calls.push({ cwd, options }); return { session: { serverInfo: { name: 'ctx-audit', version: '0.2.1-fake' }, protocolVersion: '2024-11-05', async listTools() { return toolList; }, async callTool(name, args) { return { text: name + ' fake result', content: [{ type: 'text', text: name + ' fake result' }, { type: 'text', text: JSON.stringify({ data: { tier: 'structural', files_indexed: 2 }, uncertainty: { level: 'medium' } }) }], isError: false }; } }, release() { activePool.calls.at(-1).released = true; } }; }, async closeAll() { this.closed = true; } }; return activePool; };
  const host = await import(pathToFileURL(join(root, 'lib', 'index.js')).href);
  const h = makeHostHarness(tmp); const config = host.Config({ enginePath: process.execPath, workspace, stateDir, readOnly: true });
  await host.apply(h.ctx, config, { discoverEngine: () => { calls.discover++; return { path: process.execPath, source: 'enginePath' }; }, engineVersion: () => 'ctx-audit 0.2.1-fake', createPool: makePool });
  assert.ok(h.hub); mountCompanion(h);
  const s0 = h.hub.snapshot(); assert.equal(s0.connected, false); assert.equal(s0.toolCount, 0); assert.equal(h.tools.size, 0); assert.equal(calls.discover, 0); assert.equal(calls.pools, 0); assert.equal(s0.manualConnect, true); assert.equal(s0.workspace, await realpath(workspace));
  assert.deepEqual([...h.routes.map((r) => r.path)].sort(), ['/ctx-audit/api/connect', '/ctx-audit/api/disconnect', '/ctx-audit/api/fs/list', '/ctx-audit/api/settings', '/ctx-audit/api/status']);
  // Status read isn't a connect.
  async function invoke(path, method, body, peer = { principal: { kind: 'owner' } }, reqUrl, methodOverride) {
    const route = h.routes.find((r) => r.path === path); assert.ok(route, 'missing route ' + path); let status = 200; let ended; const headers = {}; const response = { set statusCode(v) { status = v; }, get statusCode() { return status; }, setHeader(k, v) { headers[k.toLowerCase()] = v; }, end(value) { ended = value; } };
    const req = { method: methodOverride ?? method, url: reqUrl || path, body, resume() {}, async *[Symbol.asyncIterator]() {} }; await route.handler(req, response, peer === null ? undefined : peer); return { status, headers, body: ended ? JSON.parse(ended) : undefined };
  }
  let hr = await invoke('/ctx-audit/api/status', 'GET'); assert.equal(hr.status, 200); assert.equal(hr.body.connected, false); assert.equal(calls.discover, 0); assert.equal(calls.pools, 0); assert.equal(h.tools.size, 0);
  // Explicit manual connect does discovery and scoped registration.
  hr = await invoke('/ctx-audit/api/connect', 'POST'); assert.equal(hr.status, 200); assert.equal(hr.body.connected, true); assert.equal(hr.body.toolCount, 29); assert.equal(h.tools.size, 29); assert.equal(calls.discover, 1); assert.equal(calls.pools, 1); assert.equal(calls.routeConnects, 0);
  // Calling the real model-visible scoped tool routes to the one workspace.
  const tool = h.tools.get('mcp__ctxaudit__slice_backward'); const agent = { id: 'session-one', session: { header: { cwd: join(tmp, 'other-cwd') } } };
  assert.equal(Object.keys(tool.parameters.properties).includes('project_path'), false);
  const result = await tool.execute({ file: 'src/App.java', line: 12 }, { agent, signal: undefined }); assert.equal(result.isError, false); assert.equal(result.text, 'slice_backward fake result');
  assert.deepEqual({ cwd: activePool.calls.at(-1).cwd, options: activePool.calls.at(-1).options, released: activePool.calls.at(-1).released }, { cwd: await realpath(workspace), options: { legacy: false }, released: true });
  // No session target routes exist and commands no longer accept target/use.
  assert.equal(await invoke('/ctx-audit/api/scope', 'GET').then(() => false, () => true), true);
  let res = await h.hub.commandHandler({ rawInput: 'target /tmp', agent, attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'error');
  res = await h.hub.commandHandler({ rawInput: 'status', agent, attachments: [], signal: new AbortController().signal }); assert.equal(res.kind, 'success'); assert.match(res.text, /手动/); assert.match(res.text, /29 个原生工具/);
  // Disconnect explicitly clears the scoped surface; new real tool calls are not connected.
  hr = await invoke('/ctx-audit/api/disconnect', 'POST'); assert.equal(hr.status, 200); assert.equal(hr.body.connected, false); assert.equal(hr.body.toolCount, 0); assert.equal(h.tools.size, 0); assert.equal(activePool.closed, true);
  await assert.rejects(tool.execute({ file: 'src/App.java' }, { agent, signal: undefined }), /not connected|not connected|Connect|connect/);
  // Security on new routes: no auth 401, wrong role 403, wrong method 405 (guard precedes method).
  hr = await invoke('/ctx-audit/api/connect', 'POST', undefined, null); assert.equal(hr.status, 401);
  hr = await invoke('/ctx-audit/api/settings', 'POST', { workspace }, { principal: { kind: 'guest' } }); assert.equal(hr.status, 403);
  hr = await invoke('/ctx-audit/api/connect', 'POST', undefined, undefined, undefined, 'GET'); assert.equal(hr.status, 405);
  hr = await invoke('/ctx-audit/api/settings', 'POST', undefined, undefined, undefined, 'GET'); assert.equal(hr.status, 405);
  hr = await invoke('/ctx-audit/api/status', 'GET'); assert.equal(hr.headers['cache-control'], 'no-store'); assert.match(hr.headers['content-type'], /application\/json/);
  // No global command/prompt/skill; companion's scoped registrations come only from apply.
  assert.ok(h.command || true); assert.equal(h.command.name, 'ctx-audit');
  h.lifecycle?.(); assert.equal(h.hub !== undefined, true); h.scopedCtx.effect(() => {});
});

test('manual-only host: saved workspace and engine path drive later manual connect; switching workspace persists and disconnects; allowedRoots enforced', async (t) => {
  const tmp = await mkdtemp(join(tmpdir(), 'ctx-audit-host-workspace-')); t.after(() => rm(tmp, { recursive: true, force: true }));
  const work = join(tmp, 'work'); const other = join(tmp, 'other'); const outside = join(tmp, 'outside'); await mkdir(join(work, 'nested'), { recursive: true }); await mkdir(other); await mkdir(outside);
  const stateDir = join(tmp, 'state'); const toolList = await fakeTools(); const finite = join(tmp, 'ctx-audit-manual.exe'); await (await import('node:fs/promises')).writeFile(finite, 'placeholder');
  const host = await import(pathToFileURL(join(root, 'lib', 'index.js')).href); const h = makeHostHarness(tmp); const calls = { acquire: [], discover: [] }; let activePool;
  const makePool = (opts) => { activePool = { opts, calls: [], async acquire(cwd) { calls.acquire.push({ cwd, binary: opts.binary }); return { session: { serverInfo: { name: 'ctx-audit', version: 'test' }, protocolVersion: '2024-11-05', async listTools() { return toolList; }, async callTool(name, args) { return { text: name + ' ok', content: [{ type: 'text', text: name + ' ok' }], isError: false }; } }, release() {} }; }, async closeAll() {} }; return activePool; };
  let first = true;
  const config = host.Config({ enginePath: finite, workspace: work, allowedRoots: [work, other], stateDir, readOnly: true });
  await host.apply(h.ctx, config, { discoverEngine: ({ configured, workspace }) => { calls.discover.push({ configured, workspace }); return { path: first ? finite : configured, source: first ? 'enginePath' : 'configured' }; }, engineVersion: () => 'ctx-audit test', createPool: makePool }); mountCompanion(h);
  async function invoke(path, method, body, peer = { principal: { kind: 'owner' } }, reqUrl) { const route = h.routes.find((r) => r.path === path); assert.ok(route, path); let status = 200; let ended; const response = { set statusCode(v) { status = v; }, get statusCode() { return status; }, setHeader() {}, end(value) { ended = value; } }; const req = { method, url: reqUrl || path, body, resume() {}, async *[Symbol.asyncIterator]() {} }; await route.handler(req, response, peer === null ? undefined : peer); return { status, body: ended ? JSON.parse(ended) : undefined }; }
  // Validation and allowedRoots on workspace.
  let hr = await invoke('/ctx-audit/api/settings', 'POST', { workspace: join(tmp, 'does-not-exist') }); assert.equal(hr.status, 400); assert.match(hr.body.error, /not an existing directory/);
  hr = await invoke('/ctx-audit/api/settings', 'POST', { workspace: outside }); assert.equal(hr.status, 403); assert.match(hr.body.error, /allowedRoots/);
  hr = await invoke('/ctx-audit/api/settings', 'POST', { enginePath: join(tmp, 'no-such-engine') }); assert.equal(hr.status, 400); assert.match(hr.body.error, /not an existing executable/);
  hr = await invoke('/ctx-audit/api/settings', 'POST', { enginePath: work }); assert.equal(hr.status, 400); assert.match(hr.body.error, /is not an existing executable file|not an existing executable/);
  hr = await invoke('/ctx-audit/api/settings', 'POST', {}); assert.equal(hr.status, 400);
  assert.equal(calls.acquire.length, 0); assert.equal(h.tools.size, 0);
  // Connect initial -> engine receives persisted workspace and configured enginePath.
  hr = await invoke('/ctx-audit/api/connect', 'POST'); assert.equal(hr.body.connected, true); assert.equal(calls.discover.at(-1).configured, finite); assert.equal(await realpath(calls.acquire.at(-1).cwd), await realpath(work));
  // Edit engine path only to an existing file and workspace; this disconnects the old pool for manual reconnect.
  hr = await invoke('/ctx-audit/api/settings', 'POST', { workspace: other }); assert.equal(hr.status, 200); assert.equal(hr.body.changed, true); assert.equal(hr.body.snapshot.connected, false); assert.equal(hr.body.snapshot.workspace, await realpath(other)); assert.equal(h.tools.size, 0);
  const persisted = new (await import(pathToFileURL(join(root, 'lib', 'settings.js')).href)).RuntimeSettingsStore(join(stateDir, 'host-settings.json')); assert.equal((await persisted.load()).workspace, await realpath(other));
  // No background spawn after save: only manual connect causes acquisition.
  const acquireCount = calls.acquire.length; await new Promise((r) => setTimeout(r, 30)); assert.equal(calls.acquire.length, acquireCount);
  // New host instance reads persisted workspace/settings and still does not auto-connect.
  const host2 = await import(pathToFileURL(join(root, 'lib', 'index.js')).href); const h2 = makeHostHarness(tmp); let discover2 = 0;
  await host2.apply(h2.ctx, host2.Config({ enginePath: finite, workspace: work, allowedRoots: [work, other], stateDir, readOnly: true }), { discoverEngine: () => { discover2++; return { path: finite, source: 'enginePath' }; }, createPool: makePool }); mountCompanion(h2);
  assert.equal(discover2, 0); assert.equal(h2.hub.snapshot().connected, false); assert.equal(h2.hub.snapshot().workspace, await realpath(other)); assert.equal(h2.hub.snapshot().settings.workspace, await realpath(other));
  // No scope or favorite endpoints remain. Removed route yields not found in harness before handler.
  let scopeRoute; try { scopeRoute = await invoke('/ctx-audit/api/scope', 'GET'); } catch (error) { scopeRoute = error.message; } assert.equal(scopeRoute, '/ctx-audit/api/scope'); assert.equal(h2.routes.some((r) => r.path === '/ctx-audit/api/scope'), false);
  // Workspace command changes the one global dir and disconnects; need explicit connect afterwards.
  let res = await h2.hub.commandHandler({ rawInput: 'workspace ' + work, agent: { id: 's', session: { header: { cwd: other } } }, attachments: [] }); assert.equal(res.kind, 'success'); assert.equal(h2.hub.snapshot().connected, false); assert.equal(h2.hub.snapshot().workspace, await realpath(work));
  // Reject out of allowed roots via command.
  res = await h2.hub.commandHandler({ rawInput: 'workspace ' + outside, attachments: [] }); assert.equal(res.kind, 'error'); assert.equal(h2.hub.snapshot().workspace, await realpath(work));
  h.lifecycle?.(); h2.lifecycle?.(); void activePool;
});
