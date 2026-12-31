import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, symlink, writeFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createToolGeneration } from '../lib/hub.js';
import { apply, installToolGeneration, inject, name } from '../lib/audit-tools.js';
import { RuntimeSettingsStore } from '../lib/settings.js';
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

test('RuntimeSettingsStore: persists workspace and engine path, survives corruption, serializes updates', async () => {
  const tmp = await mkdtemp(join(tmpdir(), 'ctx-audit-host-settings-'));
  try {
    const file = join(tmp, 'state', 'host-settings.json');
    const store = new RuntimeSettingsStore(file, { workspace: '/work/default', enginePath: '' });
    assert.deepEqual(store.snapshot, { version: 1, workspace: '/work/default', enginePath: '' });
    await store.load(); assert.equal((await store.load()).workspace, '/work/default');
    const changed = await store.update({ workspace: '/work/changed', enginePath: '/opt/bin/ctx-audit' });
    assert.equal(changed.workspace, '/work/changed'); assert.equal(changed.enginePath, '/opt/bin/ctx-audit');
    const fresh = new RuntimeSettingsStore(file, { workspace: '/ignored/default', enginePath: '/ignored/bin' });
    assert.deepEqual((await fresh.load()), { version: 1, workspace: '/work/changed', enginePath: '/opt/bin/ctx-audit' }, 'saved runtime values override profile defaults on restart');
    await Promise.all([fresh.update({ workspace: '/work/a' }), fresh.update({ workspace: '/work/b' }), fresh.update({ workspace: '/work/c' })]);
    assert.equal((await new RuntimeSettingsStore(file).load()).workspace, '/work/c');
    await writeFile(file, '{bad'); const corrupt = new RuntimeSettingsStore(file, { workspace: '/work/default', enginePath: '/ignored' });
    assert.equal((await corrupt.load()).workspace, '/work/default'); await corrupt.update({ workspace: '/work/repaired' }); assert.equal((await new RuntimeSettingsStore(file).load()).workspace, '/work/repaired');
  } finally { await rm(tmp, { recursive: true, force: true }); }
});
