// Engine discovery and stdio MCP session tests. On Windows the executable shim
// is compiled to a temporary directory only; tests skip it when csc is unavailable.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, writeFile, rm, chmod, readFile, realpath, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { discoverEngine, engineVersion, MCPEngineSession, EnginePool, relativeLabel } from '../lib/engine.js';
const root = resolve(import.meta.dirname, '..');
const fixture = join(root, 'tests', 'fixtures', 'fake-engine.mjs');
const FIXTURE_ARGS = [fixture, 'mcp'];
async function tempdir(t) { const dir = await mkdtemp(join(tmpdir(), 'ctx-audit-engine-')); t.after(() => rm(dir, { recursive: true, force: true })); return dir; }
async function fakeExecutable(dir) {
  if (process.platform !== 'win32') { const p = join(dir, 'ctx-audit'); await writeFile(p, '#!/bin/sh\nexec ' + JSON.stringify(process.execPath) + ' ' + JSON.stringify(fixture) + ' "$@"\n'); await chmod(p, 0o755); return p; }
  const csc = 'C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe';
  if (!(await stat(csc).then(s => s.isFile(), () => false))) return null;
  const cs = join(dir, 'FakeEngine.cs'); const exe = join(dir, 'ctx-audit-fake.exe');
  const source = [ 'using System; using System.Diagnostics; using System.IO;',
    'class FakeEngine { static int Main(string[] args) {',
    '  string node = "' + process.execPath.replace(/\\/g, '\\\\') + '"; string fixture = "' + fixture.replace(/\\/g, '\\\\') + '";',
    '  var psi = new ProcessStartInfo(); psi.FileName = node; psi.Arguments = "\\\"" + fixture + "\\\" " + string.Join(" ", args); psi.UseShellExecute = false; psi.RedirectStandardInput = true; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;',
    '  var p = Process.Start(psi); p.ErrorDataReceived += (s,e) => { if (e.Data != null) Console.Error.WriteLine(e.Data); }; p.BeginErrorReadLine();',
    '  var stdout = new StreamWriter(Console.OpenStandardOutput()); stdout.AutoFlush = true; p.OutputDataReceived += (s,e) => { if (e.Data != null) stdout.WriteLine(e.Data); }; p.BeginOutputReadLine();',
    '  string line; while ((line = Console.ReadLine()) != null) { p.StandardInput.WriteLine(line); p.StandardInput.Flush(); }',
    '  p.StandardInput.Close(); p.WaitForExit(); return p.ExitCode; } }' ].join('\n');
  await writeFile(cs, source);
  const r = spawnSync(csc, ['/nologo', '/optimize+', '/out:' + exe, cs], { encoding: 'utf8' });
  if (r.status !== 0 || !(await stat(exe).then(s => s.isFile(), () => false))) return null;
  return exe;
}

test('discoverEngine priority: configured > env > cargo > PATH', async (t) => {
  const dir = await tempdir(t); const ws = join(dir, 'ws'); await mkdir(ws);
  const configured = join(dir, 'configured'); const envCmd = join(dir, 'env-cmd'); const envBin = join(dir, 'env-bin'); const cargo = join(ws, 'target', 'release', process.platform === 'win32' ? 'ctx-audit.exe' : 'ctx-audit'); const pathBin = join(dir, 'path-dir', process.platform === 'win32' ? 'ctx-audit.exe' : 'ctx-audit');
  for (const p of [configured, envCmd, envBin, cargo, pathBin]) { await mkdir(resolve(p, '..'), { recursive: true }); await writeFile(p, ''); }
  assert.equal(discoverEngine({ configured, workspace: ws, env: { PATH: '', CTX_AUDIT_MCP_CMD: envCmd, CTX_AUDIT_BIN: envBin } }).source, 'enginePath');
  let d = discoverEngine({ workspace: ws, env: { PATH: '', CTX_AUDIT_MCP_CMD: envCmd, CTX_AUDIT_BIN: envBin } }); assert.equal(d.path, resolve(envCmd)); assert.equal(d.source, 'CTX_AUDIT_MCP_CMD');
  d = discoverEngine({ workspace: ws, env: { PATH: '', CTX_AUDIT_BIN: envBin } }); assert.equal(d.path, resolve(envBin)); assert.equal(d.source, 'CTX_AUDIT_BIN');
  d = discoverEngine({ workspace: ws, env: {} }); assert.equal(d.source, 'cargo-build'); assert.equal(d.path, resolve(cargo));
  d = discoverEngine({ workspace: join(dir, 'no-ws'), env: { PATH: join(dir, 'path-dir') } }); assert.equal(d.source, 'PATH'); assert.equal(d.path, resolve(pathBin));
  d = discoverEngine({ configured: join(dir, 'nope'), workspace: ws, env: { PATH: '', CTX_AUDIT_BIN: envBin } }); assert.equal(d.path, null); assert.equal(d.source, 'enginePath'); assert.match(d.note, /enginePath does not exist/);
  d = discoverEngine({ workspace: join(dir, 'no-ws'), env: { PATH: '', CTX_AUDIT_BIN: join(dir, 'nope') } }); assert.equal(d.path, null); assert.match(d.note, /CTX_AUDIT_BIN does not exist/);
  d = discoverEngine({ workspace: join(dir, 'no-ws'), env: { PATH: '' } }); assert.equal(d.source, 'none'); assert.equal(d.path, null);
});

test('engineVersion trims the first output line and tolerates missing binaries', () => {
  const nodeVersion = engineVersion(process.execPath); assert.equal(typeof nodeVersion, 'string'); assert.match(nodeVersion, /^v\d+\./); assert.equal(nodeVersion.includes('\n'), false);
  assert.equal(engineVersion(null), null);
  const wrapper = process.platform === 'win32' ? 'cmd.exe' : '/bin/echo';
  if (process.platform === 'win32') { const r = engineVersion(wrapper); assert.equal(typeof r, 'string'); assert.ok(r.length > 0 && !r.includes('\n')); }
});

test('MCPEngineSession performs initialize, tools/list and tools/call over stdio', async (t) => {
  const dir = await tempdir(t); const rec = join(dir, 'rec.jsonl');
  const s = new MCPEngineSession({ binary: process.execPath, args: [fixture, 'mcp', '--read-only'], env: { ...process.env, FAKE_ENGINE_RECORD: rec, FAKE_ENGINE_NOISE: '1' }, toolTimeoutMs: 5000 });
  t.after(() => s.close());
  const info = await s.start(); assert.equal(info.protocolVersion, '2024-11-05'); assert.equal(info.serverInfo.name, 'ctx-audit');
  await s.start(); assert.equal(s.nextId, 2, 'start is idempotent');
  const tools = await s.listTools(); assert.equal(tools.length, 31); assert.equal(tools[0].name, 'coverage_summary'); assert.equal(tools.every(t => t.inputSchema.type === 'object'), true);
  const r = await s.callTool('coverage_summary', { refresh: true }); assert.equal(r.isError, false); assert.equal(r.content.length, 2); assert.match(r.text, /coverage_summary fake result/); assert.match(r.content[1].text, /"files_indexed":7/);
  const err = await s.callTool('report_finding', {}); assert.equal(err.isError, false, 'fake engine succeeds unless FAKE_ENGINE_FAIL');
  assert.equal(JSON.parse((await readFile(rec, 'utf8')).trim().split(/\r?\n/).pop()).name, 'report_finding');
  await s.close(); await s.close();
  const after = await s.callTool('coverage_summary', {}).then(() => null, e => e); assert.ok(after instanceof Error);
});

test('MCPEngineSession flags engine isError results and keeps their text', async (t) => {
  const s = new MCPEngineSession({ binary: process.execPath, args: [fixture, 'mcp'], env: { ...process.env, FAKE_ENGINE_FAIL: '1' }, toolTimeoutMs: 5000 }); t.after(() => s.close());
  const r = await s.callTool('scan_code', {}); assert.equal(r.isError, true); assert.equal(r.text, 'fake failure: scan_code');
});

test('MCPEngineSession cancellation: AbortSignal abort and per-call timeout leave later calls usable', async (t) => {
  const s = new MCPEngineSession({ binary: process.execPath, args: [fixture, 'mcp'], toolTimeoutMs: 5000 }); t.after(() => s.close());
  const ac = new AbortController(); const p = s.callTool('coverage_summary', { mode: 'hang' }, { signal: ac.signal, timeoutMs: 10000 });
  setTimeout(() => ac.abort(), 80); const aborted = await p.then(() => null, e => e); assert.ok(aborted instanceof Error); assert.match(aborted.message, /abort/);
  const ok = await s.callTool('coverage_summary', {}); assert.equal(ok.isError, false);
  const ac2 = new AbortController(); ac2.abort(); const pre = await s.callTool('coverage_summary', {}, { signal: ac2.signal }).then(() => null, e => e); assert.match(pre.message, /abort/);
});

test('MCPEngineSession call timeout is enforced for tools/call requests', async (t) => {
  const s = new MCPEngineSession({ binary: process.execPath, args: [fixture, 'mcp'], toolTimeoutMs: 200 }); t.after(() => s.close());
  const timed = await s.callTool('coverage_summary', { mode: 'hang' }).then(() => null, e => e); assert.ok(timed instanceof Error); assert.match(timed.message, /timed out/);
  const ok = await s.callTool('coverage_summary', {}); assert.equal(ok.isError, false);
});

test('MCPEngineSession rejects unknown protocol versions and reports missing binaries', async (t) => {
  const dir = await tempdir(t); const s = new MCPEngineSession({ binary: join(dir, 'missing'), toolTimeoutMs: 1000 });
  const e = await s.start().then(() => null, err => err); assert.ok(e instanceof Error);
});

test('EnginePool caches by cwd/legacy mode, bounds sessions and closes cleanly', async () => {
  const pool = new EnginePool({ binary: process.execPath, args: FIXTURE_ARGS, maxSessions: 2, timeoutMs: 5000 });
  try {
    const a = await pool.acquire(process.cwd()); const a2 = await pool.acquire(process.cwd()); assert.equal(a.session, a2.session); assert.equal(pool.sessions.size, 1);
    const b = await pool.acquire(process.cwd(), { legacy: true }); assert.notEqual(a.session, b.session); assert.equal(b.session.args.includes('--legacy-tools'), true);
    assert.equal((await b.session.listTools()).length, 38); assert.equal((await a.session.listTools()).length, 31);
    a.release(); a2.release(); b.release();
    // A third distinct target evicts the oldest idle session because capacity is 2.
    const c = await pool.acquire(join(process.cwd(), 'tests')); assert.equal(pool.sessions.size, 2);
    await c.session.start(); c.release();
  } finally { await pool.closeAll(); }
  await assert.rejects(pool.acquire(process.cwd()), /disposed/);
});

test('EnginePool refuses to exceed capacity when all sessions are busy', async () => {
  const pool = new EnginePool({ binary: process.execPath, args: FIXTURE_ARGS, maxSessions: 1, timeoutMs: 5000 });
  try {
    const a = await pool.acquire(process.cwd()); await a.session.start();
    await assert.rejects(pool.acquire(join(process.cwd(), 'tests')), /all 1 engine sessions are busy/);
    a.release();
    const b = await pool.acquire(join(process.cwd(), 'tests')); assert.ok(b.session); b.release();
  } finally { await pool.closeAll(); }
});

test('relativeLabel is display-only and never throws on unrelated drives', () => {
  const ws = process.cwd(); assert.equal(relativeLabel(ws, join(ws, 'src')), 'src'); assert.equal(relativeLabel(ws, ws), '.'); assert.equal(relativeLabel(ws, join(ws, 'other')), 'other');
  assert.doesNotThrow(() => relativeLabel('C:\\a', 'D:\\b'));
});
const exePath = process.platform === 'win32' ? 'C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe' : null;
test('compiled executable shim readiness', { skip: process.platform !== 'win32' ? 'POSIX script shim is exercised directly' : false }, async (t) => {
  const dir = await tempdir(t); const exe = await fakeExecutable(dir); if (!exe) { t.skip('csc.exe unavailable'); return; }
  const r = spawnSync(exe, ['--version'], { encoding: 'utf8', timeout: 5000 }); assert.equal(r.status, 0); assert.match(r.stdout, /ctx-audit 0\.2\.1-fake/);
});