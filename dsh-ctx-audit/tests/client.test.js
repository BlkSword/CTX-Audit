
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
function buttonByText(tree, label) { const found = findAll(tree, (n) => n.type === 'button' && (label.startsWith('^') ? textOf(n).startsWith(label.slice(1)) : textOf(n) === label)); assert.ok(found.length > 0, 'button not found: ' + label); return found[0]; }
function submitFormWithInput(tree, inputId) { const input = findAll(tree, (n) => n.type === 'input' && n.props.id === inputId)[0]; assert.ok(input, 'missing input ' + inputId); const form = findAll(tree, (n) => n.type === 'form' && findAll(n, (x) => x.type === 'input' && x.props.id === inputId).length > 0)[0]; assert.ok(form && typeof form.props.onSubmit === 'function', 'missing form for ' + inputId); form.props.onSubmit({ preventDefault() {} }); }

function loadClient(react) {
  let loaded;
  const window = { __ModuleLoader__: { load(definition) { loaded = definition; } } };
  vm.runInNewContext(source, { window, console, fetch: (...args) => globalThis.fetch(...args), document: undefined, setTimeout, clearTimeout });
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

test('client registers only dictionaries, Settings page and 31 keyed tool cards — no composer target picker', () => {
  const react = makeReactStub(); const client = loadClient(react);
  assert.deepEqual(Array.from(client.inject), ['slots', 'locale']); const slots = []; const dictionaries = []; const release = [];
  const ctx = { effect(fn) { const d = fn(); if (typeof d === 'function') release.push(d); return d; }, locale: { register(ns, dicts) { dictionaries.push({ ns, dicts }); return () => {}; }, bind() { return (k) => k; } }, slots: { inject(name, fn) { assert.ok(['tool.call.toolview', 'settings.section'].includes(name), 'unexpected slot ' + name); return fn(); }, register(descriptor, component) { const entry = { descriptor, component }; slots.push(entry); return () => { const i = slots.indexOf(entry); if (i >= 0) slots.splice(i, 1); }; } } };
  client.apply(ctx); assert.equal(dictionaries.length, 1); const dicts = dictionaries[0].dicts; assert.ok(Object.keys(dicts.en).length >= 90); assert.deepEqual(Object.keys(dicts.zh).sort(), Object.keys(dicts.en).sort());
  assert.equal(slots.filter((s) => s.descriptor.name === 'settings.section').length, 1); assert.equal(slots.filter((s) => s.descriptor.name === 'conversation.input.left').length, 0); assert.equal(slots.filter((s) => s.descriptor.name === 'tool.call.toolview').length, 31);
  assert.equal(client.__internals.CtxTargetPicker, undefined); assert.equal(client.__internals.CtxAuditSettingsPage, slots.find((s) => s.descriptor.name === 'settings.section').component);
  assert.doesNotMatch(source, /conversation\.input\.left|CtxTargetPicker|targetPrefix|picker\/prefs/); assert.doesNotMatch(source, /sidebar\.panellist|ctx-audit-console|<iframe/);
  while (release.length) release.pop()(); assert.equal(slots.length, 0);
});

test('Settings: reading status is not connect; Connect and Disconnect are explicit POSTs only', async () => {
  const react = makeReactStub(); const client = loadClient(react); const Page = client.__internals.CtxAuditSettingsPage;
  const initial = { ok:true, connected:false, connecting:false, toolCount:0, engine:{path:null,source:'none',version:null}, workspace:'/work/project', policy:{readOnly:true,writeApproval:'off',legacyTools:false}, tools:[], skills:['ctx-audit-auditor'], settings:{workspace:'/work/project',enginePath:''}, allowedRoots:[], lastError:null };
  const connected = { ...initial, connected:true, toolCount:2, engine:{path:'/bin/ctx-audit',source:'enginePath',version:'ctx-audit 0.2.1'}, tools:[{publicName:'mcp__ctxaudit__coverage_summary',rawName:'coverage_summary',description:'Coverage',readOnly:true,write:false},{publicName:'mcp__ctxaudit__report_finding',rawName:'report_finding',description:'Write',readOnly:false,write:true}] };
  const stub = fakeFetch([{match:'/ctx-audit/api/status',method:'GET',response:initial},{match:'/ctx-audit/api/connect',method:'POST',response:connected},{match:'/ctx-audit/api/disconnect',method:'POST',response:initial}]);
  const old = globalThis.fetch; globalThis.fetch = stub.fetch;
  try {
    let tree = react.render(react.createElement(Page, {})); assert.match(textOf(tree), /正在读取/); await react.flushEffects(); tree = react.render(react.createElement(Page, {}));
    const text=textOf(tree); assert.match(text, /启动时不会自动连接/); assert.match(text, /未连接/); assert.match(text, /审计工作区/); assert.match(text, /ctx-audit 可执行文件路径/);
    assert.equal(stub.calls.length,1); assert.equal(stub.calls[0].init.method || 'GET','GET'); assert.equal(stub.calls[0].init.credentials,'same-origin');
    buttonByText(tree,'^连接').props.onClick(); await new Promise(r=>setTimeout(r,25)); tree = react.render(react.createElement(Page, {}));
    assert.equal(stub.calls.at(-1).url,'/ctx-audit/api/connect'); assert.equal(stub.calls.at(-1).init.method,'POST'); assert.match(textOf(tree), /已连接 · 2 个原生工具/); assert.match(textOf(tree), /mcp__ctxaudit__coverage_summary/); assert.match(textOf(tree), /readOnly=true/);
    buttonByText(tree,'断开连接').props.onClick(); await new Promise(r=>setTimeout(r,25)); tree = react.render(react.createElement(Page, {})); assert.equal(stub.calls.at(-1).url,'/ctx-audit/api/disconnect'); assert.match(textOf(tree), /未连接/);
  } finally { globalThis.fetch = old; }
});

test('Settings: workspace is editable, saved globally, browser selects only allowed directories, and no session scope call exists', async () => {
  const react = makeReactStub(); const client = loadClient(react); const Page = client.__internals.CtxAuditSettingsPage;
  const status0 = { ok:true, connected:true, toolCount:1, engine:{path:'/bin/ctx',source:'CTX_AUDIT_BIN',version:'ctx-audit 0.2.1'}, workspace:'/work/old', settings:{workspace:'/work/old',enginePath:'/bin/ctx'}, allowedRoots:['/work'], policy:{readOnly:true,writeApproval:'off',legacyTools:false}, tools:[{publicName:'mcp__ctxaudit__coverage_summary',rawName:'coverage_summary',description:'Coverage',write:false}], skills:['ctx-audit-auditor'], lastError:null };
  const afterSave = { ...status0, connected:false, toolCount:0, tools:[], workspace:'/work/old/new-target', settings:{workspace:'/work/old/new-target',enginePath:'/bin/ctx'} };
  const listing = { ok:true, directory:'/work', parent:null, dirs:[{name:'good',path:'/work/good',allowed:true,selected:false},{name:'escape',path:'/escape',allowed:false,selected:false}] };
  const stub = fakeFetch([{match:'/ctx-audit/api/status',method:'GET',response:status0},{match:'/ctx-audit/api/settings',method:'POST',response:{ok:true,snapshot:afterSave,changed:true}},{match:/^\/ctx-audit\/api\/fs\/list\?path=/,method:'GET',response:listing}]);
  const old=globalThis.fetch; globalThis.fetch=stub.fetch;
  try {
    let tree=react.render(react.createElement(Page,{})); await react.flushEffects(); tree=react.render(react.createElement(Page,{}));
    assert.match(textOf(tree), /当前工作区：\/work\/old/); assert.match(textOf(tree), /已连接 · 1 个原生工具/);
    const wsInput=findAll(tree,n=>n.type==='input' && n.props.id==='ctx-audit-workspace-input')[0]; assert.ok(wsInput); assert.equal(wsInput.props.value,'/work/old'); wsInput.props.onChange({target:{value:'/work/old/new-target'}});
    tree=react.render(react.createElement(Page,{})); const saveWs=buttonByText(tree,'保存工作区'); assert.equal(saveWs.props.disabled,false); submitFormWithInput(tree,'ctx-audit-workspace-input'); await new Promise(r=>setTimeout(r,25)); tree=react.render(react.createElement(Page,{}));
    const saveCall=stub.calls.find(x=>x.url==='/ctx-audit/api/settings'); assert.ok(saveCall); assert.deepEqual(JSON.parse(saveCall.init.body),{workspace:'/work/old/new-target'}); assert.match(textOf(tree), /已保存并已断开旧连接/); assert.match(textOf(tree), /未连接/); assert.match(textOf(tree), /当前工作区：\/work\/old\/new-target/);
    const beforeBrowse=stub.calls.length; buttonByText(tree,'选择工作区…').props.onClick(); tree=react.render(react.createElement(Page,{})); await react.flushEffects(); tree=react.render(react.createElement(Page,{}));
    assert.ok(stub.calls.length>beforeBrowse); assert.ok(stub.calls.filter((c,i)=>i>=beforeBrowse&&c.url!=='/ctx-audit/api/status').every((c)=>c.url.startsWith('/ctx-audit/api/fs/list?path='))); assert.equal(stub.calls.filter((c,i)=>i>=beforeBrowse && c.init.method==='POST' && c.url==='/ctx-audit/api/settings' && JSON.parse(c.init.body).workspace).length,0); assert.match(textOf(tree), /good/); assert.match(textOf(tree), /escape/); assert.match(textOf(tree), /不在 allowedRoots 内/);
    const rows=findAll(tree,n=>n.type==='div' && n.props.className==='ctx-dir'); const escapeRow=rows.find(r=>textOf(r).includes('escape')); assert.equal(buttonByText(escapeRow,'使用此目录').props.disabled,true);
    buttonByText(rows.find(r=>textOf(r).includes('good')),'使用此目录').props.onClick(); tree=react.render(react.createElement(Page,{})); assert.equal(findAll(tree,n=>n.type==='input'&&n.props.id==='ctx-audit-workspace-input')[0].props.value,'/work/good');
    assert.equal(stub.calls.some(x=>x.url.includes('/scope')||x.url.includes('/picker')),false);
  } finally { globalThis.fetch=old; }
});

test('Settings: engine path can be edited and saved; it stays manual and never triggers an implicit connect', async () => {
  const react=makeReactStub(); const client=loadClient(react); const Page=client.__internals.CtxAuditSettingsPage;
  const s0={ok:true,connected:false,connecting:false,toolCount:0,engine:{path:null,source:'none',version:null},workspace:'/w',settings:{workspace:'/w',enginePath:''},policy:{readOnly:true,writeApproval:'off',legacyTools:false},tools:[],skills:[],allowedRoots:[]};
  const s1={...s0,settings:{workspace:'/w',enginePath:'/opt/bin/ctx-audit'}};
  const stub=fakeFetch([{match:'/ctx-audit/api/status',method:'GET',response:s0},{match:'/ctx-audit/api/settings',method:'POST',response:{ok:true,snapshot:s1,changed:false}}]); const old=globalThis.fetch; globalThis.fetch=stub.fetch;
  try{ let tree=react.render(react.createElement(Page,{})); await react.flushEffects(); tree=react.render(react.createElement(Page,{}));
    const e=findAll(tree,n=>n.type==='input'&&n.props.id==='ctx-audit-engine-input')[0]; assert.ok(e); e.props.onChange({target:{value:'/opt/bin/ctx-audit'}}); tree=react.render(react.createElement(Page,{}));
    submitFormWithInput(tree,'ctx-audit-engine-input'); await new Promise(r=>setTimeout(r,25)); tree=react.render(react.createElement(Page,{}));
    const save=stub.calls.find(x=>x.url==='/ctx-audit/api/settings'); assert.deepEqual(JSON.parse(save.init.body),{enginePath:'/opt/bin/ctx-audit'}); assert.equal(stub.calls.some(x=>x.url==='/ctx-audit/api/connect'),false); assert.match(textOf(tree), /设置已保存/);
  } finally { globalThis.fetch=old; }
});

test('requestJson fails closed on HTTP error or ok:false and reads the API error', async () => {
  const react=makeReactStub(); const client=loadClient(react); const old=globalThis.fetch;
  try { globalThis.fetch=async()=>({ok:false,status:403,json:async()=>({ok:false,error:'Forbidden'})}); const e=await client.__internals.api.status().then(()=>null,e=>e); assert.match(e.message,/Forbidden/);
    globalThis.fetch=async()=>({ok:true,status:200,json:async()=>({ok:false,error:'engine down'})}); const e2=await client.__internals.api.connect().then(()=>null,e=>e); assert.match(e2.message,/engine down/);
    globalThis.fetch=async()=>({ok:true,status:200,json:async()=>({ok:true,snapshot:{connected:true}})}); assert.equal((await client.__internals.api.connect()).snapshot.connected,true);
    for(const k of ['scope','setScope','clearScope','pickerPrefs','togglePref','validateTarget','reload']) assert.equal(client.__internals.api[k],undefined,k);
  } finally { globalThis.fetch=old; }
});

test('bilingual dictionaries cover manual connection and workspace editing with identical key sets', () => {
  const react=makeReactStub(); const client=loadClient(react); const {en,zh,makeTranslator}=client.__internals; assert.deepEqual(Object.keys(zh).sort(),Object.keys(en).sort());
  for(const k of Object.keys(en)){ assert.equal(typeof en[k],'string'); assert.equal(typeof zh[k],'string'); assert.ok(en[k].length>0&&zh[k].length>0); }
  for(const k of ['connect','disconnect','autoConnectOff','workspaceLabel','saveWorkspace','browseWorkspace','chooseThisFolder','enginePathLabel','saveEnginePath','globalNote']) { assert.ok(en[k]&&zh[k],k); }
  assert.match(makeTranslator({t:(k)=>en[k]})('connected',{count:3}),/Connected · 3 native tools/); assert.match(makeTranslator({t:(k)=>zh[k]})('workspaceChangedDisconnected'),/已断开/); assert.match(en.autoConnectOff,/manual|off/i); assert.match(zh.autoConnectOff,/手动/);
  const allZhOutsideDict=false; const lines=source.split('\n'); const start=lines.findIndex(l=>l.includes('const en = {')); const end=lines.findIndex((l,i)=>i>start&&l.startsWith('    function format(')); const cjk=/[\u4e00-\u9fff]/; for(let i=0;i<lines.length;i++){ if(i>=start&&i<end)continue; assert.equal(cjk.test(lines[i]),false,'hard-coded CJK at line '+(i+1)); }
});

test('specialized cards remain complete after UI simplification and render surface leads separately from scan', () => {
  const react=makeReactStub(); const client=loadClient(react); const Row=client.__internals.CtxAuditToolRow; const render=(tool,meta)=>react.render(react.createElement(Row,{phase:'result',block:{call:{name:'mcp__ctxaudit__'+tool},content:[{type:'text',text:'summary'}],meta}}));
  for(const key of Array.from(client.__internals.MCP_TOOL_KEYS)){ const pre=react.render(react.createElement(Row,{phase:'preparing',block:undefined,toolName:key})); assert.match(textOf(pre),/准备中/); const run=react.render(react.createElement(Row,{phase:'start',block:{call:{name:key}}})); assert.match(textOf(run),/调用中/); }
  const coverage=render('coverage_summary',{v:2,tool:'coverage_summary',kind:'coverage',ok:true,files:19,metrics:[['files scanned',2],['uncovered',3]],blind:['auth_chain_missing'],rows:[{method:'GET',route:'/api/a',verdict:'uncovered'}]}); assert.match(textOf(coverage),/覆盖摘要/); assert.match(textOf(coverage),/3未覆盖/); assert.match(textOf(coverage),/2已扫描文件/); assert.match(textOf(coverage),/auth_chain_missing/);
  const scan=render('scan_code',{v:2,tool:'scan_code',kind:'scan',ok:true,total:1,count:1,rows:[{severity:'high',vuln_type:'Command Injection',file:'a.js',line:3,confirmed:0}]}); assert.match(textOf(scan),/扫描候选/); assert.match(textOf(scan),/Command Injection/);
  const surface=render('template_sinks',{v:2,tool:'template_sinks',kind:'surface',ok:true,total:1,count:1,rows:[{file:'a.html',line:2,vuln_type:'dom_xss',severity:'high'}]}); assert.equal(surface.props['data-ctx-audit-kind'],'surface'); assert.match(textOf(surface),/汇 \/ 越权线索/); assert.match(textOf(surface),/a\.html/); assert.doesNotMatch(textOf(surface),/扫描候选/);
  const gate=render('pr_drift_gate',{v:2,tool:'pr_drift_gate',kind:'gate',ok:true,decision:'block',blocks:1,warns:2,exitCode:2,rows:[{severity:'block',kind:'new_unauthenticated_route',route:'GET /x'}]}); assert.match(textOf(gate),/拦截 BLOCK/); assert.match(textOf(gate),/退出码 2/);
  const err=react.render(react.createElement(Row,{phase:'result',block:{call:{name:'mcp__ctxaudit__scan_code'},isError:true,content:[{type:'text',text:'engine exploded'}]}})); assert.equal(err.props['data-ctx-audit-state'],'error'); assert.match(textOf(err),/engine exploded/);
  assert.equal(client.__internals.toolResultText({content:[{type:'text',text:'a'},'b',{type:'text',text:'c'}]}),'a\nb\nc'); assert.equal(client.__internals.normalizeMeta({v:1,tool:'x'}).kind,'generic');
});
