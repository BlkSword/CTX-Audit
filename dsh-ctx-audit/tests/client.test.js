
// Browser bundle probe for @local/dsh-ctx-audit: loads lib/client.js as the
// harness module factory, verifies registrations, renders components with a
// lightweight synchronous React hook stub and drives API flows with stub fetch.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import vm from 'node:vm';

const root = resolve(import.meta.dirname, '..');
const source = readFileSync(join(root, 'lib', 'client.js'), 'utf8');

function makeReactStub() {
  const states = new Map();
  let cursor = 0;
  let effects = [];
  const React = {
    createElement(type, props, ...children) { const given = children.length > 0 ? children.flat() : (props && props.children !== undefined ? (Array.isArray(props.children) ? props.children : [props.children]) : []); return { type, props: { ...(props || {}), children: given } }; },
    useState(initial) {
      const idx = cursor++;
      if (!states.has(idx)) states.set(idx, { value: typeof initial === 'function' ? initial() : initial });
      return [states.get(idx).value, (v) => { states.get(idx).value = typeof v === 'function' ? v(states.get(idx).value) : v; }];
    },
    useCallback(fn) { return fn; },
    useMemo(fn) { return fn(); },
    useRef(initial) { const idx = cursor++; if (!states.has(idx)) states.set(idx, { current: initial }); return states.get(idx); },
    useEffect(fn) { effects.push(fn); },
  };
  function renderNode(node) {
    if (node === null || node === undefined || node === false || node === true) return null;
    if (Array.isArray(node)) return node.map(renderNode).filter((x) => x !== null);
    if (typeof node !== 'object') return node;
    if (typeof node.type === 'function') return renderNode(node.type(node.props));
    const raw = node.props && node.props.children;
    const kids = Array.isArray(raw) ? raw.map(renderNode).filter((x) => x !== null) : raw === undefined || raw === null ? [] : renderNode(raw);
    return { type: node.type, props: { ...node.props, children: kids } };
  }
  function render(element) { cursor = 0; effects = []; return renderNode(element); }
  async function flushEffects() {
    const pending = effects; effects = [];
    for (const fn of pending) await fn();
    await new Promise((r) => setTimeout(r, 0));
  }
  return Object.assign(React, { render, flushEffects, states });
}

function textOf(node) {
  if (node === null || node === undefined || node === false) return '';
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(textOf).join('');
  if (typeof node.type === 'string' && node.type.toLowerCase() === 'style') return '';
  return textOf(node.props && node.props.children);
}
function findAll(node, predicate, out = []) {
  if (!node || typeof node !== 'object') return out;
  if (Array.isArray(node)) { for (const item of node) findAll(item, predicate, out); return out; }
  if (predicate(node)) out.push(node);
  findAll(node.props && node.props.children, predicate, out);
  return out;
}
function buttonByText(tree, label) { const found = findAll(tree, (n) => n.type === 'button' && textOf(n).includes(label)); assert.ok(found.length > 0, 'button not found: ' + label); return found[0]; }

function loadClient(react) {
  let loaded;
  const window = { __ModuleLoader__: { load(definition) { loaded = definition; } } };
  vm.runInNewContext(source, { window, console, fetch: (...args) => globalThis.fetch(...args), document: undefined });
  assert.equal(loaded.id, '@local/dsh-ctx-audit');
  return loaded.factory((id) => { if (id === 'react') return react; throw new Error('unexpected require ' + id); });
}

function fakeFetch(routes) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init: init || {} });
    const hit = routes.find((r) => (typeof r.match === 'string' ? r.match === url : r.match.test(url)) && r.method === (init && init.method || 'GET'));
    if (!hit) throw new Error('unexpected fetch ' + (init && init.method || 'GET') + ' ' + url);
    return { ok: true, status: 200, json: async () => hit.response };
  };
  return { fetch, calls };
}

test('client module registers dictionaries, settings page, target picker and 31 keyed tool views; no console page/sidebar', () => {
  const react = makeReactStub(); const client = loadClient(react);
  assert.deepEqual(Array.from(client.inject), ['slots', 'locale']);
  assert.equal(typeof client.apply, 'function');
  const slots = []; const dictionaries = []; const effectReleases = [];
  const ctx = {
    effect(fn, label) { const release = fn(); if (typeof release === 'function') effectReleases.push(release); return release; },
    locale: {
      register(ns, dicts) { dictionaries.push({ ns, dicts }); return () => {}; },
      bind(ns) { return (key) => key; },
    },
    slots: {
      inject(name, fn) { assert.ok(['tool.call.toolview', 'settings.section', 'conversation.input.left'].includes(name)); return fn(); },
      register(descriptor, component) { const entry = { descriptor, component }; slots.push(entry); return () => { const i = slots.indexOf(entry); if (i >= 0) slots.splice(i, 1); }; },
    },
  };
  client.apply(ctx);
  assert.equal(dictionaries.length, 1); assert.equal(dictionaries[0].ns, 'settings.ctx-audit'); assert.equal(typeof dictionaries[0].dicts.en.nav, 'string'); assert.equal(typeof dictionaries[0].dicts.zh.nav, 'string');
  const bySlot = (name) => slots.filter((s) => s.descriptor.name === name);
  const settings = bySlot('settings.section'); assert.equal(settings.length, 1); assert.equal(settings[0].descriptor.id, 'ctx-audit'); assert.equal(settings[0].descriptor.label(), 'nav'); assert.equal(typeof settings[0].descriptor.inject, 'function'); assert.equal(settings[0].component, client.__internals.CtxAuditSettingsPage);
  const picker = bySlot('conversation.input.left'); assert.equal(picker.length, 1); assert.equal(picker[0].descriptor.id, 'ctx-audit-target'); assert.equal(picker[0].component, client.__internals.CtxTargetPicker);
  const views = bySlot('tool.call.toolview'); assert.equal(views.length, 31); assert.equal(new Set(views.map((v) => v.descriptor.key)).size, 31);
  for (const raw of Array.from(client.__internals.MCP_TOOL_NAMES)) assert.ok(views.some((v) => v.descriptor.key === 'mcp__ctxaudit__' + raw));
  assert.equal(slots.some((s) => ['main', 'sidebar.panellist'].includes(s.descriptor.name)), false);
  assert.equal(source.includes('sidebar.panellist'), false); assert.equal(source.includes('ctx-audit-console'), false); assert.equal(source.includes('<iframe'), false);
  assert.equal(effectReleases.length, 4); while (effectReleases.length) effectReleases.pop()(); assert.equal(slots.length, 0, 'unload withdraws every slot contribution');
});

test('Settings page reads status, renders engine/tool facts and reloads via POST /ctx-audit/api/reload', async () => {
  const react = makeReactStub(); const client = loadClient(react);
  assert.equal(client.__internals.NS, 'settings.ctx-audit'); assert.equal(client.__internals.API, '/ctx-audit/api');
  const initial = { ok: true, connected: false, toolCount: 0, engine: { path: null, source: 'none', version: null }, workspace: 'C:\\work\\project', policy: { readOnly: true, writeApproval: 'off', legacyTools: false }, tools: [], skills: [], lastError: 'ctx-audit binary not found' };
  const connected = { ok: true, packageName: '@local/dsh-ctx-audit', version: '0.2.1', connected: true, toolCount: 2, engine: { path: '/bin/ctx-audit', source: 'enginePath', version: 'ctx-audit 0.2.1', serverInfo: { version: '0.2.1' } }, workspace: 'C:\\work\\project', policy: { readOnly: true, writeApproval: 'off', legacyTools: false }, tools: [ { publicName: 'mcp__ctxaudit__coverage_summary', rawName: 'coverage_summary', description: 'Coverage summary', readOnly: true, write: false }, { publicName: 'mcp__ctxaudit__report_finding', rawName: 'report_finding', description: 'Report finding', write: true } ], skills: ['ctx-audit-auditor'] };
  const stub = fakeFetch([ { match: '/ctx-audit/api/status', method: 'GET', response: initial }, { match: '/ctx-audit/api/reload', method: 'POST', response: connected } ]);
  const oldFetch = globalThis.fetch; globalThis.fetch = stub.fetch;
  try {
    const tree = react.render(react.createElement(client.__internals.CtxAuditSettingsPage, {})); assert.match(textOf(tree), /正在读取 CTX-Audit 状态/);
    await react.flushEffects(); const loaded = react.render(react.createElement(client.__internals.CtxAuditSettingsPage, {}));
    assert.match(textOf(loaded), /^.*CTX-Audit.*$/); assert.match(textOf(loaded), /未连接/); assert.match(textOf(loaded), /未发现本地 ctx-audit/); assert.match(textOf(loaded), /ctx-audit binary not found/); assert.match(textOf(loaded), /尚未发布任何工具/);
    assert.equal(stub.calls.length, 1); assert.equal(stub.calls[0].url, '/ctx-audit/api/status'); assert.equal(stub.calls[0].init.method || 'GET', 'GET'); assert.equal(stub.calls[0].init.credentials, 'same-origin');
    const reloadButton = buttonByText(loaded, '重新发现并连接'); reloadButton.props.onClick();
    await new Promise((r) => setTimeout(r, 30));
    const ready = react.render(react.createElement(client.__internals.CtxAuditSettingsPage, {}));
    const text = textOf(ready); assert.match(text, /已连接 · 2 个原生工具/); assert.match(text, /\/bin\/ctx-audit/); assert.match(text, /mcp__ctxaudit__coverage_summary/); assert.match(text, /report_finding/); assert.match(text, /readOnly=true/); assert.match(text, /ctx-audit-auditor/); assert.match(text, /写入/);
    assert.equal(stub.calls.length, 2); assert.equal(stub.calls[1].url, '/ctx-audit/api/reload'); assert.equal(stub.calls[1].init.method, 'POST');
    const input = findAll(ready, (n) => n.type === 'input')[0]; input.props.onChange({ target: { value: 'coverage' } });
    const filtered = react.render(react.createElement(client.__internals.CtxAuditSettingsPage, {})); assert.match(textOf(filtered), /coverage_summary/); assert.doesNotMatch(textOf(filtered), /report_finding\\b/);
  } finally { globalThis.fetch = oldFetch; }
});

test('composer target picker shows effective target, applies a candidate per session and can restore cwd', async () => {
  const react = makeReactStub(); const client = loadClient(react);
  const snapshot = (selected) => ({ ok: true, snapshot: { sessionId: 'session-1', selected, candidates: [ { path: '/work/project', name: 'project' }, { path: '/work/other', name: 'other' } ], effectiveHint: selected || '/work/project', defaultCwd: '/work/project' } });
  const stub = fakeFetch([
    { match: /^\/ctx-audit\/api\/scope\?sessionId=session-1$/, method: 'GET', response: snapshot(null) },
    { match: '/ctx-audit/api/scope/set', method: 'POST', response: snapshot('/work/other') },
    { match: '/ctx-audit/api/scope/clear', method: 'POST', response: snapshot(null) },
  ]);
  const oldFetch = globalThis.fetch; globalThis.fetch = stub.fetch;
  try {
    assert.equal(react.render(react.createElement(client.__internals.CtxTargetPicker, {})), null, 'no session id => no picker');
    let tree = react.render(react.createElement(client.__internals.CtxTargetPicker, { sessionId: 'session-1' }));
    assert.equal(tree.type, 'div'); const chip = findAll(tree, (n) => n.type === 'button')[0]; assert.equal(chip.props['aria-haspopup'], 'dialog'); assert.equal(chip.props['aria-expanded'], false); assert.match(textOf(chip), /CTX-Audit 目标/);
    await react.flushEffects(); tree = react.render(react.createElement(client.__internals.CtxTargetPicker, { sessionId: 'session-1' }));
    assert.match(textOf(findAll(tree, (n) => n.type === 'button')[0]), /project（默认）/);
    findAll(tree, (n) => n.type === 'button')[0].props.onClick();
    tree = react.render(react.createElement(client.__internals.CtxTargetPicker, { sessionId: 'session-1' }));
    const dialog = findAll(tree, (n) => n.props && n.props.role === 'dialog')[0]; assert.ok(dialog); assert.match(textOf(dialog), /本次会话的审计目标/); assert.match(textOf(dialog), /会话覆盖|跟随会话 cwd/); assert.match(textOf(dialog), /\/work\/other/);
    const chooseOther = findAll(dialog, (n) => n.type === 'button' && textOf(n).includes('选择') && findAll(n, (x) => x.type === 'div').length === 0); assert.ok(chooseOther.length >= 2);
    // The candidate row's second button is its selection action.
    const rowOther = findAll(dialog, (n) => n.type === 'div' && textOf(n).includes('/work/other') && textOf(n).includes('选择')).pop(); assert.ok(rowOther);
    const targetButton = findAll(rowOther, (n) => n.type === 'button')[0]; targetButton.props.onClick();
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(stub.calls.at(-1).url, '/ctx-audit/api/scope/set'); assert.equal(stub.calls.at(-1).init.method, 'POST'); assert.equal(stub.calls.at(-1).init.headers['content-type'], 'application/json'); assert.deepEqual(JSON.parse(stub.calls.at(-1).init.body), { sessionId: 'session-1', target: '/work/other' });
    tree = react.render(react.createElement(client.__internals.CtxTargetPicker, { sessionId: 'session-1' }));
    assert.match(textOf(findAll(tree, (n) => n.type === 'button')[0]), /CTX-Audit 目标 · other/); assert.equal(findAll(tree, (n) => n.props && n.props.role === 'dialog').length, 0);
    findAll(tree, (n) => n.type === 'button')[0].props.onClick();
    tree = react.render(react.createElement(client.__internals.CtxTargetPicker, { sessionId: 'session-1' }));
    const restore = buttonByText(tree, '跟随 cwd'); restore.props.onClick();
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(stub.calls.at(-1).url, '/ctx-audit/api/scope/clear'); assert.deepEqual(JSON.parse(stub.calls.at(-1).init.body), { sessionId: 'session-1' });
    tree = react.render(react.createElement(client.__internals.CtxTargetPicker, { sessionId: 'session-1' }));
    assert.match(textOf(findAll(tree, (n) => n.type === 'button')[0]), /project（默认）/);
  } finally { globalThis.fetch = oldFetch; }
});

test('CtxAuditToolRow renders preparing/start without args and settled text/meta across all default tool names', () => {
  const react = makeReactStub(); const client = loadClient(react); const Row = client.__internals.CtxAuditToolRow;
  const keys = Array.from(client.__internals.MCP_TOOL_KEYS); assert.equal(keys.length, 31);
  for (const key of keys) {
    const pending = react.render(react.createElement(Row, { phase: 'preparing', block: undefined, toolName: key }));
    assert.match(textOf(pending), /CTX-Audit/); assert.match(textOf(pending), /准备中/);
    const running = react.render(react.createElement(Row, { phase: 'start', block: { call: { name: key } } })); assert.match(textOf(running), /调用中/);
  }
  const lines = Array.from({ length: 12 }, (_, i) => 'line ' + (i + 1));
  const value = { text: lines.join('\n') + '\n' + JSON.stringify({ data: { tier: 'structural', files_indexed: 7 }, uncertainty: { level: 'medium' } }), blocks: [ { type: 'text', text: lines.join('\n') + '\n' + JSON.stringify({ data: { tier: 'structural', files_indexed: 7 }, uncertainty: { level: 'medium' } }) } ], isError: false };
  let tree = react.render(react.createElement(Row, { phase: 'result', block: { call: { name: 'mcp__ctxaudit__slice_backward' }, content: value.blocks, meta: { v: 1, tool: 'slice_backward', ok: true, headline: 'slice headline', level: 'medium', tier: 'structural' }, value } }));
  assert.equal(tree.props['data-ctx-audit-tool'], 'slice_backward'); assert.equal(tree.props['data-ctx-audit-state'], 'done'); assert.match(textOf(tree), /slice_backward/); assert.match(textOf(tree), /完成/); assert.match(textOf(tree), /uncertainty medium/); assert.match(textOf(tree), /tier structural/); assert.match(textOf(tree), /13 行/); assert.match(textOf(tree), /还有 7 行/);
  const expand = buttonByText(tree, '展开'); expand.props.onClick(); tree = react.render(react.createElement(Row, { phase: 'result', block: { call: { name: 'mcp__ctxaudit__slice_backward' }, content: value.blocks, meta: { v: 1, tool: 'slice_backward' } } }));
  assert.match(textOf(tree), /收起/); assert.match(textOf(tree), /line 12/); assert.match(textOf(tree), /uncertainty/); assert.equal(textOf(tree).includes('还有 7 行'), false);
  const errTree = react.render(react.createElement(Row, { phase: 'result', block: { call: { name: 'mcp__ctxaudit__scan_code' }, isError: true, content: [{ type: 'text', text: 'engine exploded' }] } }));
  assert.equal(errTree.props['data-ctx-audit-state'], 'error'); assert.match(textOf(errTree), /失败/); assert.match(textOf(errTree), /engine exploded/);
  const errorObject = react.render(react.createElement(Row, { phase: 'result', block: { call: { name: 'mcp__ctxaudit__scan_code' }, error: { name: 'AbortError', code: 'ABORTED' } } })); assert.match(textOf(errorObject), /AbortError: ABORTED/);
  assert.equal(client.__internals.toolResultText({ content: [{ type: 'text', text: 'a' }, 'b', { type: 'text', text: 'c' }] }), 'a\nb\nc'); assert.equal(client.__internals.normalizeMeta({ v: 1, tool: 'x' }).tool, 'x'); assert.equal(client.__internals.normalizeMeta({ v: 2, tool: 'x' }), undefined); assert.deepEqual(Array.from(client.__internals.targetCandidateList({ candidates: [{ path: '/a' }, { path: '/a' }, { path: '/b' }] }), (x) => x.path), ['/a', '/b']);
});

test('requestJson fails closed on HTTP error or ok:false and reads the API error', async () => {
  const react = makeReactStub(); const client = loadClient(react);
  const oldFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => ({ ok: false, status: 403, json: async () => ({ ok: false, error: 'Forbidden' }) });
    const err = await client.__internals.api.status().then(() => null, (e) => e); assert.ok(err && typeof err.message === 'string'); assert.match(err.message, /Forbidden/);
    globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ ok: false, error: 'engine down' }) });
    const err2 = await client.__internals.api.reload().then(() => null, (e) => e); assert.match(err2.message, /engine down/);
    globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ ok: true, snapshot: { selected: null } }) });
    assert.deepEqual(await client.__internals.api.scope('s 1'), { selected: null });
  } finally { globalThis.fetch = oldFetch; }
});
