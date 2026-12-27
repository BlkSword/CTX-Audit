/**
 * Browser half of `@local/dsh-ctx-audit`.
 *
 * A DSH adaptation plugin, not a console. Three small native surfaces:
 *   - Settings -> CTX-Audit: engine status, reconnect and the published tool list.
 *   - Composer target chip (`conversation.input.left`): pick the audit target for
 *     THIS conversation. The host binds the selection at the tool bridge.
 *   - One compact `tool.call.toolview` row for each default CTX engine tool.
 *
 * Authored in the host's module-loader shim format: React comes from the shell,
 * the client reads only this plugin's owner-authenticated JSON API.
 */
window.__ModuleLoader__.load({
  id: '@local/dsh-ctx-audit',
  factory(require) {
    var module = { exports: {} };
    var exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' });

    const React = require('react');
    const h = React.createElement;
    const { useState, useEffect, useCallback, useMemo, useRef } = React;
    let ReactDOM;
    try { ReactDOM = require('react-dom'); } catch { ReactDOM = undefined; }

    const NS = 'settings.ctx-audit';
    const API = '/ctx-audit/api';
    const TARGET_SLOT_ID = 'ctx-audit-target';
    const SETTINGS_SLOT_ID = 'ctx-audit';

    /** Host-side dictionary; slot components also receive the bound translator as props.t. */
    const en = {
      nav: 'CTX-Audit',
      title: 'CTX-Audit',
      description: 'Native DSH adapter for the local CTX-Audit evidence engine: engine discovery, read-only tools bound per conversation, and the bundled auditor skill.',
    };
    const zh = {
      nav: 'CTX-Audit',
      title: 'CTX-Audit',
      description: '本地 CTX-Audit 证据引擎的 DSH 原生适配插件：自动发现连接引擎、按会话绑定只读工具、注册随包审计 skill。',
    };

    /** CTX-Audit default tool surface: 28 high-level + 3 base tools. */
    const MCP_TOOL_NAMES = [
      'coverage_summary', 'coverage_triage', 'get_project_routes', 'explain_route', 'assert_verdict',
      'slice_backward', 'get_sanitizer_guards', 'get_framework_context', 'candidate_chains', 'chain_dossier',
      'assert_chain_step', 'pr_drift_gate', 'can_reach', 'slice_between', 'harness_skeleton',
      'trace_params', 'payload_viability', 'verify_payload', 'audit_brief', 'trace_vulnerability_chain',
      'audit_workflow', 'autopilot', 'poc_package', 'scan_code', 'template_sinks',
      'authz_candidates', 'drift_signals', 'report_finding', 'read_file', 'list_files', 'finish_analysis',
    ];
    const MCP_TOOL_KEYS = MCP_TOOL_NAMES.map((name) => `mcp__ctxaudit__${name}`);

    /** All visuals use host theme variables with fallbacks; each component owns its CSS. */
    const CSS = `
.ctx-panel{display:flex;flex-direction:column;gap:12px;padding:4px 0 24px;color:var(--dsw-alias-label-primary,inherit);font-size:13px;line-height:1.55;max-width:860px}
.ctx-title{margin:0;font-size:18px;font-weight:600}
.ctx-sub{margin:0;color:var(--dsw-alias-label-tertiary,inherit);font-size:12px}
.ctx-card{border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.28));border-radius:var(--dsw-radius-sm,8px);background:var(--dsw-alias-bg-layer-1,var(--dsw-alias-bg-base,transparent));padding:10px 12px}
.ctx-row{display:flex;align-items:baseline;gap:8px;padding:2.5px 0}
.ctx-k{color:var(--dsw-alias-label-tertiary,inherit);min-width:92px;flex:none;font-size:12px}
.ctx-v{overflow-wrap:anywhere;min-width:0}
.ctx-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px}
.ctx-btn{border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.35));background:transparent;color:inherit;border-radius:var(--dsw-radius-sm,8px);padding:3px 10px;font-size:12px;cursor:pointer}
.ctx-btn:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover,rgba(128,128,128,.12))}
.ctx-btn:disabled{opacity:.5;cursor:default}
.ctx-ok{color:var(--dsw-alias-state-success-primary,#1a7f37)}
.ctx-bad{color:var(--dsw-alias-state-error-primary,#b42318)}
.ctx-muted{color:var(--dsw-alias-label-tertiary,inherit);font-size:11.5px}
.ctx-code{font-family:var(--dsw-font-markdown-code-font-family,ui-monospace,Menlo,monospace);font-size:11.5px}
.ctx-err{color:var(--dsw-alias-label-error,#b42318);font-size:12px}
.ctx-search{width:100%;box-sizing:border-box;padding:5px 8px;border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.35));border-radius:var(--dsw-radius-sm,6px);background:transparent;color:inherit;font-size:12px}
.ctx-tools{display:flex;flex-direction:column;max-height:330px;overflow:auto;margin-top:8px;gap:2px}
.ctx-tool{display:flex;gap:8px;align-items:baseline;padding:4px 5px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(128,128,128,.16))}
.ctx-tool:last-child{border-bottom:none}
.ctx-tool-name{flex:1;min-width:0;overflow-wrap:anywhere}
.ctx-chip{display:inline-flex;align-items:center;gap:5px;max-width:260px;border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.35));border-radius:var(--dsw-radius-lg,999px);padding:2px 9px;font-size:11.5px;background:transparent;color:inherit;cursor:pointer}
.ctx-chip:disabled{opacity:.6;cursor:default}
.ctx-chip-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ctx-pop{width:min(420px,85vw);max-height:56vh;overflow:auto;text-align:left;border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.3));border-radius:var(--dsw-radius-md,10px);background:var(--dsw-alias-bg-layer-2,var(--dsw-alias-bg-base,#fff));box-shadow:0 10px 30px rgba(0,0,0,.18);padding:10px 12px;box-sizing:border-box}
.ctx-pop-row{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:4px 0}
.ctx-input-row{display:flex;gap:6px;margin-top:6px}
.ctx-input-row .ctx-search{flex:1;min-width:0}
.ctx-trow{border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.28));border-radius:var(--dsw-radius-sm,8px);padding:7px 9px;background:var(--dsw-alias-bg-layer-1,transparent);display:flex;flex-direction:column;gap:5px;color:var(--dsw-alias-label-primary,inherit);font-size:13px;line-height:1.5}
.ctx-trow-h{display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.ctx-badge{border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.35));border-radius:var(--dsw-radius-lg,999px);padding:1px 7px;font-size:10.5px;color:var(--dsw-alias-label-secondary,inherit)}
.ctx-scroll{max-height:320px;overflow:auto;scrollbar-width:thin}
.ctx-log{font-family:var(--dsw-font-markdown-code-font-family,ui-monospace,Menlo,monospace);font-size:11.5px;white-space:pre-wrap;overflow-wrap:anywhere;margin:0;background:transparent}
`;

    function errorMessage(error) {
      return error && typeof error.message === 'string' ? error.message : String(error);
    }

    /** Read one owner-authenticated host route; returns the snapshot payload. */
    async function requestJson(path, method, body) {
      const m = method || 'GET';
      const headers = { accept: 'application/json' };
      if (body !== undefined) headers['content-type'] = 'application/json';
      const response = await fetch(API + path, {
        method: m, headers, credentials: 'same-origin',
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error((payload && payload.error) || `${m} ${API}${path} failed with HTTP ${response.status}`);
      if (!payload || payload.ok === false) throw new Error((payload && payload.error) || 'the CTX-Audit host route reported a failure');
      return payload.snapshot !== undefined ? payload.snapshot : payload;
    }

    const api = {
      status: () => requestJson('/status', 'GET'),
      reload: () => requestJson('/reload', 'POST'),
      scope: (sessionId) => requestJson(`/scope?sessionId=${encodeURIComponent(sessionId)}`, 'GET'),
      setScope: (sessionId, target) => requestJson('/scope/set', 'POST', { sessionId, target }),
      clearScope: (sessionId) => requestJson('/scope/clear', 'POST', { sessionId }),
    };

    function shortPath(value) {
      if (typeof value !== 'string' || value.length === 0) return '（未选择）';
      const norm = value.replace(/[\\/]+$/, '');
      return norm.split(/[\\/]/).pop() || norm;
    }

    /* ── Settings → CTX-Audit ───────────────────────────────────────────── */

    /** Native settings page: engine status, reconnect, policy and live tool list. */
    function CtxAuditSettingsPage(props) {
      const safe = props && typeof props === 'object' ? props : {};
      const [status, setStatus] = useState({ phase: 'loading', data: null, error: '' });
      const [busy, setBusy] = useState(false);
      const [query, setQuery] = useState('');
      const refresh = useCallback(async () => {
        try { const next = await api.status(); setStatus({ phase: 'ready', data: next, error: '' }); }
        catch (error) { setStatus((prev) => ({ ...prev, phase: 'ready', error: errorMessage(error) })); }
      }, []);
      useEffect(() => { void refresh(); }, [refresh]);
      const reload = useCallback(async () => {
        setBusy(true);
        try { const next = await api.reload(); setStatus({ phase: 'ready', data: next, error: '' }); }
        catch (error) { setStatus((prev) => ({ ...prev, error: errorMessage(error) })); }
        finally { setBusy(false); }
      }, []);
      const data = status.data;
      const allTools = useMemo(() => (data && Array.isArray(data.tools) ? data.tools : []), [data]);
      const needle = query.trim().toLowerCase();
      const tools = useMemo(() => allTools.filter((tool) => !needle || `${tool.publicName} ${tool.rawName} ${tool.description || ''}`.toLowerCase().includes(needle)), [needle, allTools]);

      const rows = [];
      if (!data) {
        rows.push(h('p', { key: 'loading', className: 'ctx-sub' }, status.error ? `读取 CTX-Audit 状态失败：${status.error}` : '正在读取 CTX-Audit 状态…'));
      } else {
        const engine = data.engine || {};
        const policy = data.policy || {};
        rows.push(h('div', { key: 'status', className: 'ctx-card' }, [
          h('div', { key: 's', className: 'ctx-row' }, [h('span', { key: 'k', className: 'ctx-k' }, '连接'), h('span', { key: 'v', className: data.connected ? 'ctx-ok' : 'ctx-bad' }, data.connected ? `已连接 · ${data.toolCount} 个原生工具` : '未连接')]),
          h('div', { key: 'e', className: 'ctx-row' }, [h('span', { key: 'k', className: 'ctx-k' }, '引擎'), h('span', { key: 'v', className: 'ctx-v ctx-code' }, engine.path ? `${engine.path}（来源：${engine.source}）` : '未发现本地 ctx-audit')]),
          h('div', { key: 'ver', className: 'ctx-row' }, [h('span', { key: 'k', className: 'ctx-k' }, '版本'), h('span', { key: 'v', className: 'ctx-v ctx-code' }, engine.version || data.version || '—')]),
          h('div', { key: 'ws', className: 'ctx-row' }, [h('span', { key: 'k', className: 'ctx-k' }, '工作区'), h('span', { key: 'v', className: 'ctx-v ctx-code' }, data.workspace || '—')]),
          h('div', { key: 'p', className: 'ctx-row' }, [h('span', { key: 'k', className: 'ctx-k' }, '策略'), h('span', { key: 'v', className: 'ctx-v' }, `readOnly=${policy.readOnly} · writeApproval=${policy.writeApproval} · legacyTools=${policy.legacyTools}`)]),
          data.lastError ? h('div', { key: 'err', className: 'ctx-err' }, `最后错误：${data.lastError}`) : null,
          h('div', { key: 'actions', className: 'ctx-actions' }, [
            h('button', { key: 'reload', className: 'ctx-btn', type: 'button', disabled: busy, onClick: reload }, busy ? '正在重新发现并连接…' : '重新发现并连接'),
            h('span', { key: 'where', className: 'ctx-muted' }, '也可在会话里运行 /ctx-audit reload'),
          ]),
        ]));
        rows.push(h('div', { key: 'tools', className: 'ctx-card' }, [
          h('div', { key: 'head', className: 'ctx-actions' }, [h('strong', { key: 't', children: `工具（显示 ${tools.length} / 共 ${allTools.length}）` }), h('span', { key: 'm', className: 'ctx-muted', children: '默认 readOnly=true 隐藏 report_finding / finish_analysis' })]),
          h('input', { key: 'q', className: 'ctx-search', type: 'search', placeholder: '按工具名或描述筛选…', value: query, onChange: (event) => setQuery(event.target.value), 'aria-label': '筛选 CTX-Audit 工具' }),
          h('div', { key: 'list', className: 'ctx-tools' }, tools.length === 0
            ? h('span', { className: 'ctx-muted' }, allTools.length === 0 ? '尚未发布任何工具：先检查引擎路径并点“重新发现并连接”。' : '没有匹配的工具。')
            : tools.map((tool) => h('div', { key: tool.publicName, className: 'ctx-tool' }, [
                h('span', { key: 'n', className: 'ctx-tool-name ctx-code', children: tool.publicName }),
                h('span', { key: 'rw', className: tool.write ? 'ctx-bad' : 'ctx-ok', children: tool.write ? '写入' : '只读' }),
              ]))),
        ]));
        if (Array.isArray(data.skills)) rows.push(h('p', { key: 'skills', className: 'ctx-sub', children: `随包 skill：${data.skills.length > 0 ? data.skills.join(', ') : '未注册'}；会话中用 skill 工具加载 ctx-audit-auditor。` }));
        rows.push(h('p', { key: 'hint', className: 'ctx-sub', children: '输入框左侧的 CTX-Audit 控件可按会话选择审计目录。命令：/ctx-audit status | reload | tools | target <path> | call <tool> <json>。' }));
        if (status.error) rows.push(h('p', { key: 'rerr', className: 'ctx-err' }, `刷新失败：${status.error}`));
      }
      return h('div', { className: 'ctx-panel', 'data-ctx-audit': 'settings' }, [
        h('style', { key: 'css' }, CSS),
        h('h2', { key: 'title', className: 'ctx-title' }, 'CTX-Audit'),
        h('p', { key: 'desc', className: 'ctx-sub' }, 'DSH 原生适配：自动发现并连接本地 CTX-Audit 引擎，发布原生工具，按会话绑定审计目标，并提供随包审计 skill。'),
        ...rows,
      ]);
    }

    /* ── Composer target picker ─────────────────────────────────────────── */

    function targetCandidateList(snapshot) {
      const seen = new Set();
      const out = [];
      for (const entry of Array.isArray(snapshot && snapshot.candidates) ? snapshot.candidates : []) {
        if (entry && typeof entry.path === 'string' && !seen.has(entry.path)) { seen.add(entry.path); out.push(entry); }
      }
      return out;
    }

    /** Per-conversation target chip: quick picks plus any existing absolute/relative directory. */
    function CtxTargetPicker(props) {
      const safe = props && typeof props === 'object' ? props : {};
      const sessionId = typeof safe.sessionId === 'string' ? safe.sessionId : '';
      const [open, setOpen] = useState(false);
      const [snapshot, setSnapshot] = useState({ loading: true, selected: null, candidates: [], effectiveHint: '' });
      const [error, setError] = useState('');
      const [busy, setBusy] = useState(false);
      const [custom, setCustom] = useState('');
      const [anchor, setAnchor] = useState(null);
      const buttonRef = useRef(null);
      const popoverRef = useRef(null);

      const load = useCallback(async () => {
        if (!sessionId) return;
        try {
          const next = await api.scope(sessionId);
          setSnapshot({ loading: false, selected: next.selected || null, candidates: Array.isArray(next.candidates) ? next.candidates : [], effectiveHint: next.effectiveHint || '' });
          setError('');
        } catch (err) { setError(errorMessage(err)); setSnapshot((prev) => ({ ...prev, loading: false })); }
      }, [sessionId]);
      useEffect(() => { void load(); return undefined; }, [load]);

      useEffect(() => {
        if (!open || typeof document === 'undefined') return undefined;
        const onPointer = (event) => {
          if (popoverRef.current && popoverRef.current.contains && popoverRef.current.contains(event.target)) return;
          if (buttonRef.current && buttonRef.current.contains && buttonRef.current.contains(event.target)) return;
          setOpen(false);
        };
        const onKey = (event) => { if (event.key === 'Escape') setOpen(false); };
        document.addEventListener('mousedown', onPointer);
        document.addEventListener('keydown', onKey);
        return () => { document.removeEventListener('mousedown', onPointer); document.removeEventListener('keydown', onKey); };
      }, [open]);

      const toggle = () => {
        if (!sessionId) return;
        if (!open) {
          const rect = buttonRef.current && buttonRef.current.getBoundingClientRect ? buttonRef.current.getBoundingClientRect() : null;
          if (rect) setAnchor({ left: Math.max(8, Math.min(rect.left, (typeof window !== 'undefined' ? window.innerWidth : 1200) - 432)), bottom: Math.max(8, (typeof window !== 'undefined' ? window.innerHeight : 800) - rect.top + 6) });
          void load();
        }
        setOpen(!open);
      };

      const apply = useCallback(async (target) => {
        if (!sessionId || typeof target !== 'string') return;
        if (busy) return;
        setBusy(true);
        try {
          const next = target.length === 0 ? await api.clearScope(sessionId) : await api.setScope(sessionId, target);
          const snapshotValue = next && next.snapshot ? next.snapshot : next;
          setSnapshot({ loading: false, selected: snapshotValue.selected || null, candidates: Array.isArray(snapshotValue.candidates) ? snapshotValue.candidates : [], effectiveHint: snapshotValue.effectiveHint || '' });
          setError(''); setOpen(false); setCustom('');
        } catch (err) { setError(errorMessage(err)); } finally { setBusy(false); }
      }, [sessionId, busy]);

      if (!sessionId) return null;
      const label = snapshot.loading ? 'CTX-Audit 目标…' : `CTX-Audit 目标 · ${snapshot.selected ? shortPath(snapshot.selected) : (snapshot.effectiveHint ? shortPath(snapshot.effectiveHint) + '（默认）' : '未选择')}`;
      const button = h('button', {
        key: 'chip', ref: buttonRef, type: 'button', className: 'ctx-chip', onClick: toggle,
        'aria-haspopup': 'dialog', 'aria-expanded': open ? true : false, 'aria-label': '选择本次会话的 CTX-Audit 审计目标',
        title: snapshot.selected || snapshot.effectiveHint || '选择本次会话的 CTX-Audit 审计目标',
      }, [
        h('span', { key: 'dot', className: snapshot.selected ? 'ctx-ok' : 'ctx-muted', children: '●' }),
        h('span', { key: 'name', className: 'ctx-chip-name', children: label }),
      ]);

      let popover = null;
      if (open) {
        const rows = [];
        rows.push(h('div', { key: 'head', className: 'ctx-actions' }, [h('strong', { key: 't', children: '本次会话的审计目标' }), h('span', { key: 'mode', className: 'ctx-muted', children: snapshot.selected ? '会话覆盖' : '跟随会话 cwd' })]));
        rows.push(h('p', { key: 'hint', className: 'ctx-sub' }, `当前：${snapshot.selected || snapshot.effectiveHint || '—'}。只影响本会话；工具调用由桥接层绑定到该目录。`));
        if (error) rows.push(h('p', { key: 'err', className: 'ctx-err' }, error));
        for (const candidate of targetCandidateList(snapshot)) {
          rows.push(h('div', { key: candidate.path, className: 'ctx-pop-row' }, [
            h('span', { key: 'p', className: 'ctx-code ctx-v', children: candidate.path }),
            h('button', { key: 'b', className: 'ctx-btn', type: 'button', disabled: busy, onClick: () => { void apply(candidate.path); } }, snapshot.selected === candidate.path ? '已选择' : '选择'),
          ]));
        }
        rows.push(h('form', { key: 'custom', className: 'ctx-input-row', onSubmit: (event) => { if (event && event.preventDefault) event.preventDefault(); const value = custom.trim(); if (value.length > 0) { void apply(value); } } }, [
          h('input', { key: 'i', className: 'ctx-search ctx-code', type: 'text', value: custom, placeholder: '另一个已存在目录（绝对路径，或相对工作区）', onChange: (event) => setCustom(event.target.value), 'aria-label': '输入另一个已存在目录' }),
          h('button', { key: 'go', className: 'ctx-btn', type: 'submit', disabled: busy || custom.trim().length === 0 }, busy ? '保存中…' : '设为目标'),
        ]));
        rows.push(h('div', { key: 'clear', className: 'ctx-pop-row' }, [h('span', { key: 'cl', className: 'ctx-muted', children: '清除会话覆盖，恢复跟随会话 cwd' }), h('button', { key: 'cb', className: 'ctx-btn', type: 'button', disabled: busy || !snapshot.selected, onClick: () => { void apply(''); } }, '跟随 cwd')]));
        rows.push(h('p', { key: 'end', className: 'ctx-sub', children: '也可在会话里输入 /ctx-audit target <路径> 或 /ctx-audit target auto。' }));
        const style = anchor ? { position: 'fixed', left: anchor.left, bottom: anchor.bottom, zIndex: 1000, margin: 0 } : { position: 'absolute', left: 0, bottom: 'calc(100% + 6px)', zIndex: 1000, margin: 0 };
        const pop = h('div', { key: 'pop', ref: popoverRef, role: 'dialog', 'aria-label': '本次会话的 CTX-Audit 审计目标', className: 'ctx-pop', style }, [h('style', { key: 'css' }, CSS), ...rows]);
        if (ReactDOM && typeof ReactDOM.createPortal === 'function' && typeof document !== 'undefined' && anchor) popover = ReactDOM.createPortal(pop, document.body);
        else popover = pop;
      }
      return h('div', { className: 'ctx-target-picker', style: { position: 'relative', display: 'inline-flex' }, 'data-ctx-audit': 'target-picker' }, [button, popover]);
    }

    /* ── Tool cards ─────────────────────────────────────────────────────── */

    function toolResultText(block) {
      if (!block || typeof block !== 'object') return '';
      const parts = [];
      if (Array.isArray(block.content)) {
        for (const part of block.content) {
          if (part && typeof part.text === 'string') parts.push(part.text);
          else if (typeof part === 'string') parts.push(part);
          else if (part) { try { parts.push(JSON.stringify(part)); } catch { /* ignore */ } }
        }
      }
      if (parts.length > 0) return parts.join('\n');
      if (typeof block.text === 'string' && block.text.length > 0) return block.text;
      const value = block.value;
      if (value && Array.isArray(value.blocks)) {
        for (const part of value.blocks) if (part && typeof part.text === 'string') parts.push(part.text);
        if (parts.length > 0) return parts.join('\n');
      }
      if (value && typeof value.text === 'string' && value.text.length > 0) return value.text;
      if (block.error && typeof block.error === 'object') return `${block.error.name || 'Error'}${block.error.code ? ': ' + block.error.code : ''}${block.error.reason ? ' — ' + (typeof block.error.reason === 'string' ? block.error.reason : '') : ''}`;
      return '';
    }

    function normalizeMeta(meta) {
      if (typeof meta === 'string') { try { meta = JSON.parse(meta); } catch { return undefined; } }
      if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return undefined;
      if (meta.v !== 1 || typeof meta.tool !== 'string') return undefined;
      return meta;
    }

    /** Keyed tool.call.toolview row: compact synthesis while pending, expandable text result after. */
    function CtxAuditToolRow(props) {
      const safe = props && typeof props === 'object' ? props : {};
      const [expanded, setExpanded] = useState(false);
      const phase = safe.phase === 'preparing' || safe.phase === 'start' ? safe.phase : 'result';
      const block = safe.block;
      const wireName = (block && block.call && block.call.name) || safe.toolName || (block && block.name) || 'ctx-audit';
      const short = String(wireName).replace(/^mcp__ctxaudit__/, '');
      const text = phase === 'result' ? toolResultText(block) : '';
      const lines = text.length > 0 ? text.split(/\r?\n/) : [];
      const isError = phase === 'result' && Boolean(block && (block.isError || block.error || (block.value && block.value.isError)));
      const meta = phase === 'result' ? normalizeMeta(block && block.meta) : undefined;
      const shown = expanded ? lines.slice(0, 300) : lines.slice(0, 6);
      const omitted = lines.length - shown.length;

      const head = [
        h('span', { key: 'b', className: 'ctx-badge' }, 'CTX-Audit'),
        h('code', { key: 'n', className: 'ctx-code' }, short),
      ];
      if (phase === 'result') {
        head.push(h('span', { key: 's', className: isError ? 'ctx-bad' : 'ctx-ok' }, isError ? '失败' : '完成'));
        if (lines.length > 0) head.push(h('span', { key: 'l', className: 'ctx-muted' }, `${lines.length} 行`));
        if (lines.length > 6) head.push(h('button', { key: 't', className: 'ctx-btn', type: 'button', onClick: () => setExpanded((value) => !value) }, expanded ? '收起' : '展开'));
        if (meta && typeof meta.level === 'string') head.push(h('span', { key: 'u', className: 'ctx-muted' }, `uncertainty ${String(meta.level).slice(0, 24)}`));
        if (meta && typeof meta.tier === 'string') head.push(h('span', { key: 'tier', className: 'ctx-muted' }, `tier ${String(meta.tier).slice(0, 24)}`));
      } else {
        head.push(h('span', { key: 'p', className: 'ctx-muted' }, phase === 'start' ? '调用中…' : '准备中…'));
      }

      const body = [];
      if (meta && typeof meta.headline === 'string' && meta.headline.length > 0 && lines.length > 1) body.push(h('div', { key: 'headline', className: 'ctx-muted' }, meta.headline.slice(0, 160)));
      if (block && block.error) body.push(h('div', { key: 'e', className: 'ctx-err' }, `${block.error.name || 'Error'}${block.error.reason ? ': ' + (typeof block.error.reason === 'string' ? block.error.reason : '') : (block.error.code ? ': ' + block.error.code : '')}`));
      if (shown.length > 0) body.push(h('div', { key: 'c', className: 'ctx-scroll', style: { maxHeight: expanded ? '360px' : '104px' } }, [
        h('pre', { key: 'pre', className: 'ctx-log' }, shown.join('\n')),
        omitted > 0 ? h('span', { key: 'more', className: 'ctx-muted' }, `… 还有 ${omitted} 行${expanded ? '未显示' : '，点“展开”查看更多'}`) : null,
      ]));
      return h('div', { className: 'ctx-trow', 'data-ctx-audit-tool': short, 'data-ctx-audit-state': isError ? 'error' : phase === 'result' ? 'done' : 'running' }, [h('style', { key: 'css' }, CSS), h('div', { key: 'h', className: 'ctx-trow-h' }, head), ...body]);
    }

    /* ── Registration ───────────────────────────────────────────────────── */

    /** Required browser services: slot registry and dictionary registry. */
    const inject = ['slots', 'locale'];

    /** @param {any} ctx browser plugin context */
    function apply(ctx) {
      const t = ctx.locale.bind(NS);
      ctx.effect(() => ctx.locale.register(NS, { en, zh }), 'dsh-ctx-audit: dictionaries');
      ctx.effect(() => ctx.slots.inject('settings.section', () => ctx.slots.register({
        name: 'settings.section', id: SETTINGS_SLOT_ID, order: 70, label: () => t('nav'), locale: NS, inject: () => ({}),
      }, CtxAuditSettingsPage)), 'dsh-ctx-audit: settings page');
      ctx.effect(() => ctx.slots.inject('conversation.input.left', () => ctx.slots.register({
        name: 'conversation.input.left', id: TARGET_SLOT_ID, locale: NS,
      }, CtxTargetPicker)), 'dsh-ctx-audit: target picker');
      ctx.effect(() => ctx.slots.inject('tool.call.toolview', () => {
        const releases = [];
        for (const key of MCP_TOOL_KEYS) {
          releases.push(ctx.slots.register({ name: 'tool.call.toolview', key, locale: NS }, CtxAuditToolRow));
        }
        return () => { while (releases.length > 0) { const release = releases.pop(); try { release && release(); } catch { /* already disposed */ } } };
      }), 'dsh-ctx-audit: tool views');
    }

    exports.apply = apply;
    exports.inject = inject;
    exports.__internals = { NS, API, MCP_TOOL_NAMES, MCP_TOOL_KEYS, en, zh, requestJson, api, shortPath, CtxAuditSettingsPage, CtxTargetPicker, CtxAuditToolRow, toolResultText, normalizeMeta, targetCandidateList };
    return module.exports;
  },
});
