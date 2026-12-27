import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, writeFile, rm, realpath, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { normalizeTarget, ScopeStore, isInsideOrEqual } from '../lib/scope.js';
async function workspace(t) { const dir = await mkdtemp(join(tmpdir(), 'ctx-audit-scope-')); t.after(() => rm(dir, { recursive: true, force: true })); return dir; }
test('normalizeTarget accepts existing dirs, resolves relative paths and rejects files/garbage', async (t) => {
  const dir = await workspace(t); const child = join(dir, 'a'); await mkdir(child); const file = join(dir, 'a.txt'); await writeFile(file, 'x');
  assert.equal(normalizeTarget(child), await realpath(child));
  assert.equal(normalizeTarget('a', dir), await realpath(child));
  assert.equal(normalizeTarget('', dir), null); assert.equal(normalizeTarget(null), null); assert.equal(normalizeTarget(42), null);
  assert.equal(normalizeTarget(file, dir), null); assert.equal(normalizeTarget(join(dir, 'missing'), dir), null);
});
test('isInsideOrEqual compares path boundaries, not string prefixes', () => {
  assert.equal(isInsideOrEqual('/work/a', '/work/a'), true); assert.equal(isInsideOrEqual('/work/a', '/work/ab'), false); assert.equal(isInsideOrEqual('/work/a', '/work/a/sub'), true); assert.equal(isInsideOrEqual('/work/a', '/work/b'), false);
  assert.equal(isInsideOrEqual('C:\\work\\a', 'C:\\work\\a\\sub'), true); assert.equal(isInsideOrEqual('C:\\work\\a', 'C:\\work\\ab'), false); assert.equal(isInsideOrEqual('', '/x'), false);
});
test('ScopeStore persists per-session selections and isolates sessions', async (t) => {
  const dir = await workspace(t); const a = join(dir, 'a'); const b = join(dir, 'b'); await mkdir(a); await mkdir(b); const file = join(dir, 'state', 'scopes.json');
  const store = new ScopeStore(file); assert.equal(await store.forSession('s1'), null); assert.equal(await store.set('s1', a), await realpath(a)); assert.equal(await store.set('s2', b), await realpath(b));
  assert.equal(await store.forSession('s1'), await realpath(a)); assert.equal(await store.forSession('s2'), await realpath(b)); assert.equal(await store.forSession('s3'), null); assert.equal(await store.forSession(''), null);
  const reopened = new ScopeStore(file); assert.equal(await reopened.forSession('s1'), await realpath(a)); assert.equal(await reopened.forSession('s2'), await realpath(b));
  assert.equal(await reopened.clear('s1'), true); assert.equal(await reopened.clear('s1'), false); assert.equal(await reopened.forSession('s1'), null); assert.equal(await reopened.forSession('s2'), await realpath(b));
  const raw = JSON.parse(await (await import('node:fs/promises')).readFile(file, 'utf8')); assert.equal(raw.version, 1); assert.deepEqual(Object.keys(raw.sessions), ['s2']);
});
test('ScopeStore validates session id and target directory', async (t) => {
  const dir = await workspace(t); const store = new ScopeStore(join(dir, 's.json'));
  await assert.rejects(store.set('', dir), /session id/); await assert.rejects(store.set(null, dir), /session id/);
  await assert.rejects(store.set('s', join(dir, 'nope')), /not an existing directory/); assert.equal(await store.forSession('s'), null);
});
test('ScopeStore tolerates corrupt/unknown-version state files without crashing', async (t) => {
  const dir = await workspace(t); const file = join(dir, 'scopes.json'); const a = join(dir, 'a'); await mkdir(a);
  await writeFile(file, '{broken json'); let store = new ScopeStore(file); assert.equal(await store.forSession('s'), null); assert.ok(store.doc.corrupt);
  await writeFile(file, JSON.stringify({ version: 99, sessions: { s: '/etc' } })); store = new ScopeStore(file); assert.equal(await store.forSession('s'), null);
  await writeFile(file, JSON.stringify({ version: 1, sessions: { s: join(dir, 'gone') } })); store = new ScopeStore(file); assert.equal(await store.forSession('s'), null);
  // A valid write replaces corrupt state and is durable.
  await store.set('new', a); assert.equal(await new ScopeStore(file).forSession('new'), await realpath(a));
});
test('ScopeStore serializes concurrent writes and recovers its queue after a failure', async (t) => {
  const dir = await workspace(t); const a = join(dir, 'a'); const b = join(dir, 'b'); await mkdir(a); await mkdir(b); const file = join(dir, 'nested', 'state', 'scopes.json');
  const store = new ScopeStore(file);
  await Promise.all([store.set('s1', a), store.set('s2', b), store.set('s3', a), store.clear('s2')]);
  const reopened = new ScopeStore(file); assert.equal(await reopened.forSession('s1'), await realpath(a)); assert.equal(await reopened.forSession('s2'), null); assert.equal(await reopened.forSession('s3'), await realpath(a));
  // Point at a directory as if it were the state file to force rename failure, then confirm the queue still serves later work.
  const broken = new ScopeStore(dir); await assert.rejects(broken.set('x', a));
  const fresh = new ScopeStore(join(dir, 'after.json')); await fresh.set('ok', a); assert.equal(await fresh.forSession('ok'), await realpath(a));
  const leftovers = (await readdir(dir)).filter((name) => name.endsWith('.tmp')); assert.deepEqual(leftovers, []);
});