// End-to-end: real plugin apply() discovers/ spawns a real executable MCP engine
// (compiled tiny shim around the Node fake MCP fixture), publishes real DSH
// defineTool definitions, binds targets per session and reconnects.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, readFile, readdir, rm, realpath, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
const root = resolve(import.meta.dirname, '..');
const fixture = join(root, 'tests', 'fixtures', 'fake-engine.mjs');
const csc = process.platform === 'win32' ? 'C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe' : null;
function compileShim(dir) {
  const exe = join(dir, 'ctx-audit-fake.exe');
  const source = [ 'using System; using System.Diagnostics; using System.IO;',
    'class FakeEngine { static int Main(string[] args) {',
    '  string node = Environment.GetEnvironmentVariable("CTX_TEST_NODE") ?? "node";',
    '  string fixture = Environment.GetEnvironmentVariable("CTX_TEST_FIXTURE");',
    '  var psi = new ProcessStartInfo(); psi.FileName = node; psi.Arguments = "\\"" + fixture + "\\" " + string.Join(" ", args); psi.UseShellExecute = false; psi.RedirectStandardInput = true; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;',
    '  var p = Process.Start(psi); p.BeginErrorReadLine();',
    '  p.ErrorDataReceived += (s,e) => { if (e.Data != null) Console.Error.WriteLine(e.Data); };',
    '  var stdout = new StreamWriter(Console.OpenStandardOutput()); stdout.AutoFlush = true;',
    '  p.OutputDataReceived += (s,e) => { if (e.Data != null) stdout.WriteLine(e.Data); }; p.BeginOutputReadLine();',
    '  string line; while ((line = Console.ReadLine()) != null) { p.StandardInput.WriteLine(line); p.StandardInput.Flush(); }',
    '  p.StandardInput.Close(); p.WaitForExit(); return p.ExitCode; } }' ].join('\n');
  const cs = join(dir, 'Shim.cs'); writeFileSync(cs, source);
  const r = spawnSync(csc, ['/nologo', '/optimize+', '/out:' + exe, cs], { encoding: 'utf8', timeout: 20000 });
  return r.status === 0 && existsSync(exe) ? exe : null;
}
import { writeFileSync } from 'node:fs';
test('real spawned engine: manual connect publishes 29, connect reload works, workspace setting changes cwd, disconnect and dispose close', { skip: process.platform !== 'win32' ? 'Windows shim compile is test-only; POSIX script cover in engine.test.js' : false, timeout: 90000 }, async (t) => {
  const tmp = await mkdtemp(join(tmpdir(), 'ctx-audit-e2e-'));
  t.after(async () => { for (let i = 0; i < 20; i++) { try { await rm(tmp, { recursive: true, force: true }); return; } catch (e) { if (i === 19) throw e; await new Promise(r => setTimeout(r, 150)); } } });
  const exeScriptDir = join(tmp, 'bin'); await mkdir(exeScriptDir);
  const exe = compileShim(exeScriptDir); if (!exe) { t.skip('csc.exe unavailable'); return; }
  const ws = join(tmp, 'ws'); const other = join(tmp, 'other'); await mkdir(ws); await mkdir(other);
  const record = join(tmp, 'calls.jsonl'); process.env.FAKE_ENGINE_RECORD = record; process.env.CTX_TEST_NODE = process.execPath; process.env.CTX_TEST_FIXTURE = fixture;
  t.after(() => { delete process.env.FAKE_ENGINE_RECORD; delete process.env.CTX_TEST_NODE; delete process.env.CTX_TEST_FIXTURE; });
  const host = await import(pathToFileURL(join(root, 'lib', 'index.js')).href);
  const tools = new Map(); const routes = []; const logs = []; let lifecycle; let publishedHub = null; let companionLifecycle;
  const scopedTools = { register(def) { assert.equal(tools.has(def.name), false, 'duplicate ' + def.name); tools.set(def.name, def); return () => tools.delete(def.name); } };
  const ctx = {
    logger: { info: (m) => logs.push(m), warn: (m) => logs.push('W:' + m), error() {} },
    // Host no longer registers tools: the preset companion does, from ctxAuditHost.
    tools: { register() { throw new Error('host must not register native tools globally'); } },
    provide(name, value) { if (name !== 'ctxAuditHost') throw new Error('unexpected provide ' + name); publishedHub = value; return () => { publishedHub = null; }; },
    effect(fn) { const d = fn(); if (typeof d === 'function') lifecycle = d; return d; }, on() { return () => {}; }, inject(deps, fn) { fn(ctx); },
    commands: { register() { throw new Error('host must not register /ctx-audit globally'); } }, systemPrompt: { getSectionOrder: () => 1, section() { throw new Error('host must not register prompt globally'); } }, skills: { register() { throw new Error('host must not register skill globally'); } }, webServer: { register(route) { routes.push(route); return () => {}; } },
  };
  const companion = await import(pathToFileURL(join(root, 'lib', 'audit-tools.js')).href);
  const mountScopedCompanion = () => {
    const releases = [];
    const scopedCtx = { ctxAuditHost: publishedHub, logger: ctx.logger, tools: scopedTools, effect(fn) { const d = fn(); if (typeof d === 'function') releases.push(d); return d; }, inject(deps, fn) { fn(scopedCtx); }, commands: { register() { return () => {}; } }, systemPrompt: { getSectionOrder: () => 1, section() { return () => {}; } }, skills: { register() { return () => {}; } } };
    companion.apply(scopedCtx); return () => { while (releases.length > 0) { const release = releases.pop(); try { release?.(); } catch {} } };
  };
  const config = host.Config({ enginePath: exe, workspace: ws, stateDir: join(tmp, 'state'), readOnly: true });
  await host.apply(ctx, config);
  assert.ok(publishedHub, 'host provides ctxAuditHost');
  companionLifecycle = mountScopedCompanion();
  try {
    // Default host apply is manual-only: no subprocess/tool exists until POST connect.
    assert.equal(tools.size, 0); assert.equal(publishedHub.snapshot().connected, false);
    const connectRoute = routes.find(r => r.path === '/ctx-audit/api/connect'); let out; let status = 200;
    const respond = (v) => ({ set statusCode(n) { status = n; }, setHeader() {}, end(value) { out = value; } });
    await connectRoute.handler({ method: 'POST', url: connectRoute.path, resume() {} }, respond(), { principal: { kind: 'owner' } }); assert.equal(status, 200); assert.equal(JSON.parse(out).toolCount, 29); assert.equal(tools.size, 29, 'real spawn readOnly tools: ' + logs.join(' | ')); assert.equal(tools.has('mcp__ctxaudit__report_finding'), false);
    const tool = tools.get('mcp__ctxaudit__coverage_summary'); const agent = { id: 'real-session', session: { header: { cwd: other } } };
    const value = await tool.execute({ refresh: true }, { agent, signal: undefined });
    assert.match(value.text, /coverage_summary fake result/); assert.equal(value.blocks.length, 2); assert.match(value.blocks[1].text, /"files_indexed":7/);
    let lines = (await readFile(record, 'utf8')).trim().split(/\r?\n/).map(l => JSON.parse(l)); let last = lines.at(-1);
    assert.equal(last.name, 'coverage_summary'); assert.equal(last.args.project_path, await realpath(ws)); assert.equal(await realpath(last.cwd), await realpath(ws)); assert.deepEqual(last.argsList, ['mcp', '--read-only']);
    // Change the one global workspace via owner HTTP: old connection is disconnected and must be explicitly reconnected.
    const settingsRoute = routes.find(r => r.path === '/ctx-audit/api/settings'); out = undefined; status = 200;
    await settingsRoute.handler({ method: 'POST', url: settingsRoute.path, body: { workspace: other }, resume() {} }, respond(), { principal: { kind: 'owner' } });
    assert.equal(status, 200); assert.equal(JSON.parse(out).snapshot.connected, false); assert.equal(tools.size, 0);
    const saved = JSON.parse(await readFile(join(tmp, 'state', 'host-settings.json'), 'utf8')); assert.equal(saved.workspace, await realpath(other));
    out = undefined; status = 200; await connectRoute.handler({ method: 'POST', url: connectRoute.path, resume() {} }, respond(), { principal: { kind: 'owner' } });
    assert.equal(status, 200); assert.equal(JSON.parse(out).toolCount, 29); assert.equal(tools.size, 29);
    const tool2 = tools.get('mcp__ctxaudit__slice_backward');
    await tool2.execute({ refresh: true }, { agent, signal: undefined });
    lines = (await readFile(record, 'utf8')).trim().split(/\r?\n/).map(l => JSON.parse(l)); last = lines.at(-1);
    assert.equal(last.args.project_path, await realpath(other)); assert.equal(await realpath(last.cwd), await realpath(other));
    // Another session sees the same global workspace, not a per-session override.
    const agent2 = { id: 'other-session', session: { header: { cwd: ws } } }; await tool2.execute({ refresh: true }, { agent: agent2, signal: undefined });
    assert.equal(JSON.parse((await readFile(record, 'utf8')).trim().split(/\r?\n/).at(-1)).args.project_path, await realpath(other));
    // /ctx-audit connect replaces the generation/pool; still callable. Disconnect then withdraws tools.
    const reconnect = await publishedHub.commandHandler({ rawInput: 'connect', agent, attachments: [] }); assert.equal(reconnect.kind, 'success'); assert.equal(publishedHub.snapshot().toolCount, 29); assert.equal(tools.size, 29);
    const value2 = await tools.get('mcp__ctxaudit__slice_backward').execute({ file: 'src/X.java', line: 5 }, { agent, signal: undefined }); assert.match(value2.text, /slice_backward fake result/);
    const disconnected = await publishedHub.commandHandler({ rawInput: 'disconnect', agent, attachments: [] }); assert.equal(disconnected.kind, 'success'); assert.equal(tools.size, 0);
    await connectRoute.handler({ method: 'POST', url: connectRoute.path, resume() {} }, respond(), { principal: { kind: 'owner' } }); assert.equal(tools.size, 29);
    // Calls dispatched through remaining routes. Cleanup closes tool registrations and child processes.
    companionLifecycle(); companionLifecycle = undefined; assert.equal(tools.size, 0, 'scoped companion disposal withdraws tools');
    lifecycle(); await new Promise(r => setTimeout(r, 200)); lifecycle(); assert.equal(tools.size, 0);
  } finally { companionLifecycle?.(); lifecycle?.(); }
});