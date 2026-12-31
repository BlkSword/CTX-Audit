import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, writeFile, rm, realpath } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { normalizeTarget, isInsideOrEqual, normalizeAllowedRoots, isTargetAllowed } from '../lib/scope.js';

async function workspace(t) { const dir = await mkdtemp(join(tmpdir(), 'ctx-audit-path-')); t.after(() => rm(dir, { recursive: true, force: true })); return dir; }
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
test('allowed roots normalize existing directories only and containment handles Windows-style boundaries', async (t) => {
  const dir = await workspace(t); const child = join(dir, 'child'); await mkdir(child);
  assert.deepEqual(normalizeAllowedRoots([dir, '.', dir, 'missing'], dir), [await realpath(dir)]);
  assert.equal(isTargetAllowed(join(dir, 'child'), [dir]), true); assert.equal(isTargetAllowed(dir + '-evil', [dir]), false); // sibling with matching string prefix is not inside assert.equal(isTargetAllowed(dir, []), true);
});
