/**
 * Browser half of `@local/dsh-ctx-audit`.
 *
 * Native DSH UI surfaces only:
 *   - Settings -> CTX-Audit: status, reconnect, tools and scoped preset note.
 *   - Composer target chip (`conversation.input.left`): per-conversation audit
 *     target with explicit/inherited status, quick picks, favorites/recents,
 *     directory browsing and server-side path validation.
 *   - One compact `tool.call.toolview` keyed row per default CTX engine tool,
 *     rendering category-specific summaries from bounded presentationMeta v2.
 *
 * No console page, SPA, iframe, sidebar entry or legacy console API exists.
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

    /* ── Bilingual dictionaries (registered through ctx.locale) ─────────── */
    const en = {
      nav: 'CTX-Audit', title: 'CTX-Audit',
      description: 'Native DSH adapter for the local CTX-Audit evidence engine. Its tools, /ctx-audit command and skill exist only inside the CTX-Audit Auditor preset.',
      loading: 'Reading CTX-Audit status…', loadFailed: 'Could not read CTX-Audit status: {error}', connected: 'Connected · {count} native tools', disconnected: 'Not connected',
      engine: 'Engine', engineMissing: 'No local ctx-audit found', source: 'source: {source}', version: 'Version', workspace: 'Workspace', policy: 'Policy', lastError: 'Last error: {error}',
      reload: 'Rediscover and connect', reloading: 'Rediscovering and connecting…', reloadHint: 'Or run /ctx-audit reload inside an audit session',
      toolsHead: 'Tools (showing {shown} / {total})', readOnlyNote: 'Default readOnly=true hides report_finding and finish_analysis',
      filterPlaceholder: 'Filter tools by name or description…', noTools: 'No tools published yet. Check the engine path and press “Rediscover and connect”.', noMatch: 'No matching tools.',
      skills: 'Bundled skill: {names}', skillsHint: 'Load ctx-audit-auditor with the skill tool inside an audit session.', skillsNone: 'not registered',
      hint: 'Tools, /ctx-audit and the bundled skill are scoped to the CTX-Audit Auditor preset. Other presets do not see them. The composer target chip chooses a directory per conversation.',
      refreshFailed: 'Refresh failed: {error}', presetOnly: 'Exposed only to preset: CTX-Audit Auditor', allowedRoots: 'Allowed roots: {roots}', anyRoot: 'Any existing directory', noAllowedRoots: 'No allowed roots configured (any existing directory is allowed).',
      readOnly: 'Read-only', write: 'Write', presetBadge: 'Preset-scoped', connection: 'Connection', filesUnit: 'files', itemsUnit: 'items', totalUnit: 'total', siteCandidatesNone: 'No quick-pick directories configured.', entries: '{count} entries',

      targetPrefix: 'CTX-Audit target', targetDefault: 'CTX-Audit target…', none: 'not selected', defaultSuffix: ' (default)', inheritedSuffix: ' (inherited)',
      dialogTitle: 'Audit target for this conversation', current: 'Current: {path}', sourceExplicit: 'explicit for this conversation', sourceSession: 'selected for this conversation', sourceInherited: 'inherited from a parent conversation', sourceCwd: 'following the conversation cwd', sourceDefault: 'configured defaultTarget', sourceWorkspace: 'plugin workspace', sourceAllowed: 'allowed root', sourceNone: 'no allowed directory',
      overrideNote: 'Only this conversation is changed. Subagents and descendants inherit this selection. The host bridge binds every tool call to the directory.',
      inheritedNote: 'This conversation inherits its target from the parent session. Selecting a directory here creates an override for this conversation only.',
      candidates: 'Quick picks', favorites: 'Favorites', recent: 'Recent', browse: 'Browse directories',
      favNone: 'No favorite directories yet. Browse to a directory and add it to favorites.', recentNone: 'No recent targets yet.',
      open: 'Open', select: 'Select', selected: 'Selected', chooseDir: 'Use current directory', back: 'Parent folder',
      forbiddenDir: 'Outside allowed roots', allowedDir: 'Allowed', browserEmpty: 'No subdirectories here.', browserLoading: 'Listing directories…', browserFailed: 'Could not list directories: {error}', parent: 'Up one level',
      favoriteOn: 'Added to favorites', favoriteOff: 'Removed from favorites', favToggle: 'Toggle favorite',
      manualTitle: 'Enter a directory path', manualPlaceholder: 'Absolute path, or a path relative to the workspace', validating: 'Checking…', valid: 'Existing directory — OK', invalid: 'Not an existing directory', outside: 'This directory is outside allowedRoots',
      setTarget: 'Set as target', saving: 'Saving…', followCwd: 'Follow conversation cwd', clearOverride: 'Clear this conversation\'s override', clearDisabled: 'No explicit override to clear',
      commandHint: 'You can also use /ctx-audit target <path> or /ctx-audit target auto.', setDone: 'Target updated.',
      allowedRootsTitle: 'Allowed target roots', allowedRootsEmpty: 'This host allows any existing directory.', scopeRestricted: 'Target restricted by allowedRoots',

      phasePreparing: 'Preparing…', phaseStart: 'Running…', phaseDone: 'Done', phaseFailed: 'Failed', lines: '{count} lines', expand: 'Show more', collapse: 'Collapse', rawOut: 'Raw output', remaining: '… {count} more lines not shown', remainingHint: '… {count} more lines', uncertainty: 'uncertainty {level}', tier: 'tier {level}',
      ok: 'ok', cardCoverage: 'Coverage', cardTriage: 'Coverage triage', cardRoutes: 'Routes', cardRoute: 'Route verdict', cardAssert: 'Assertion', cardChains: 'Candidate chains', cardDossier: 'Chain dossier', cardGate: 'PR drift gate', cardScan: 'Finding candidates', cardSurface: 'Sink / authz leads', cardDrift: 'Drift signals', cardSlice: 'Code slice', cardPayload: 'Payload / PoC', cardFile: 'File evidence', cardFiles: 'Directory listing', cardWrite: 'Audit artifact write', cardGeneric: 'Engine evidence',
      gateBlock: 'BLOCK', gatePass: 'PASS', gateBlocks: '{count} blocking verdicts', gateWarns: '{count} warnings', gateInfos: '{count} info', gateWaived: '{count} waived', gateExit: 'exit {code}', noRows: 'No preview rows in meta; expand raw output.', tokens: 'tokens', chars: 'chars',
      metricMethodRoutes: 'method routes', metricUncovered: 'uncovered', metricCovered: 'covered', metricAnnotated: 'annotated', metricUnmodelled: 'unmodelled files', metricDynamic: 'dynamic', metricWorklist: 'worklist', metricTotalRoutes: 'total routes', metricClassDeclarations: 'class declarations', metricRoutes: 'routes', metricExtraction: 'extraction', metricReturned: 'returned', metricReviewed: 'reviewed', metricBlockingGuards: 'blocking guards', metricDirectGuards: 'direct guards', metricEntryAuth: 'entry auth', metricSnippets: 'snippets', metricPathNodes: 'path nodes', metricDecisionFacts: 'decision facts', metricFilesIndexed: 'files indexed', metricSymbols: 'symbols', metricCandidates: 'candidates', metricBlocking: 'blocking', metricConfirmed: 'confirmed', metricTruncated: 'truncated', metricPreviewLimit: 'preview limit', metricPreviewed: 'previewed', metricAfterSeverity: 'after severity filter', metricTaintConfirmed: 'taint confirmed', metricTotalCandidates: 'total candidates', metricTotal: 'total', metricHigh: 'high', metricMedium: 'medium', metricLow: 'low', metricCritical: 'critical', metricInfo: 'info', metricFiles: 'files', metricLines: 'lines', metricCount: 'items', metricPass: 'pass', metricAsserted: 'asserted', metricTier: 'tier', metricStructural: 'structural', metricHeuristic: 'heuristic', metricUncertain: 'uncertain', metricOk: 'ok', metricUnknown: 'unknown',
      kindLabel: 'kind', severityLabel: 'severity', verdictLabel: 'verdict', method: 'method', route: 'route', file: 'file', line: 'line', steps: 'steps', score: 'score', confirmed: 'confirmed', symbol: 'symbol', linesRange: 'lines {start}–{end}', sources: '{count} provenance', previewRows: 'Summary preview; expand raw output for the complete evidence JSON.', candidateNotice: 'Candidates are leads, not verdicts.', pathLabel: 'Path', dirLabel: 'Directory', noEvidence: 'No rows.',
    };
    const zh = {
      nav: 'CTX-Audit', title: 'CTX-Audit',
      description: '本地 CTX-Audit 证据引擎的 DSH 原生适配。工具、/ctx-audit 命令和审计 skill 只在 CTX-Audit Auditor 审计预设中可见。',
      loading: '正在读取 CTX-Audit 状态…', loadFailed: '读取 CTX-Audit 状态失败：{error}', connected: '已连接 · {count} 个原生工具', disconnected: '未连接',
      engine: '引擎', engineMissing: '未发现本地 ctx-audit', source: '来源：{source}', version: '版本', workspace: '工作区', policy: '策略', lastError: '最后错误：{error}',
      reload: '重新发现并连接', reloading: '正在重新发现并连接…', reloadHint: '也可在审计会话里运行 /ctx-audit reload',
      toolsHead: '工具（显示 {shown} / 共 {total}）', readOnlyNote: '默认 readOnly=true 隐藏 report_finding 和 finish_analysis',
      filterPlaceholder: '按工具名或描述筛选…', noTools: '尚未发布工具：先检查引擎路径并点“重新发现并连接”。', noMatch: '没有匹配的工具。',
      skills: '随包 skill：{names}', skillsHint: '在审计会话中用 skill 工具加载 ctx-audit-auditor。', skillsNone: '未注册',
      hint: '工具、/ctx-audit 与随包 skill 只对 CTX-Audit Auditor 预设可见，其他预设看不到。输入框目标控件可按会话选择审计目录。',
      refreshFailed: '刷新失败：{error}', presetOnly: '仅对预设可见：CTX-Audit Auditor', allowedRoots: '允许的目标根：{roots}', anyRoot: '任意已存在目录', noAllowedRoots: '未配置 allowedRoots（任意已存在目录均可选）。',
      readOnly: '只读', write: '写入', presetBadge: '预设内可见', connection: '连接', filesUnit: '文件', itemsUnit: '项', totalUnit: '共', siteCandidatesNone: '未配置快速候选目录。', entries: '{count} 个条目',

      targetPrefix: 'CTX-Audit 目标', targetDefault: 'CTX-Audit 目标…', none: '未选择', defaultSuffix: '（默认）', inheritedSuffix: '（继承）',
      dialogTitle: '本次会话的审计目标', current: '当前：{path}', sourceExplicit: '本次会话显式选择', sourceSession: '本次会话覆盖', sourceInherited: '继承自父会话', sourceCwd: '跟随会话 cwd', sourceDefault: '配置的 defaultTarget', sourceWorkspace: '插件工作区', sourceAllowed: '允许的根目录之一', sourceNone: '没有允许的目录',
      overrideNote: '只修改当前会话；子代理与后代继承这个选择。宿主桥接层把每次工具调用绑定到该目录。',
      inheritedNote: '当前会话继承父会话的目标；在这里选择目录会为当前会话建立覆盖。',
      candidates: '快速候选', favorites: '收藏', recent: '最近', browse: '浏览目录',
      favNone: '还没有收藏目录；可在浏览目录时加星标。', recentNone: '还没有最近使用的目录。',
      open: '打开', select: '选择', selected: '已选择', chooseDir: '选用当前目录', back: '上一级目录',
      forbiddenDir: '不在 allowedRoots 内', allowedDir: '允许', browserEmpty: '这里没有子目录。', browserLoading: '正在列出目录…', browserFailed: '读取目录失败：{error}', parent: '返回上一级',
      favoriteOn: '已收藏', favoriteOff: '已取消收藏', favToggle: '收藏/取消收藏',
      manualTitle: '输入目录路径', manualPlaceholder: '绝对路径，或相对工作区的路径', validating: '正在校验…', valid: '现存目录，可以使用', invalid: '不是现存目录', outside: '该目录不在 allowedRoots 内',
      setTarget: '设为目标', saving: '保存中…', followCwd: '跟随 cwd', clearOverride: '清除本次会话的覆盖', clearDisabled: '当前没有显式覆盖可清除',
      commandHint: '也可在会话里输入 /ctx-audit target <路径> 或 /ctx-audit target auto。', setDone: '目标已更新。',
      allowedRootsTitle: '允许的审计目标根目录', allowedRootsEmpty: '宿主允许任意已存在目录。', scopeRestricted: '目标受 allowedRoots 限制',

      phasePreparing: '准备中…', phaseStart: '调用中…', phaseDone: '完成', phaseFailed: '失败', lines: '{count} 行', expand: '展开', collapse: '收起', rawOut: '原始输出', remaining: '… 另有 {count} 行未显示', remainingHint: '… 还有 {count} 行', uncertainty: '不确定度 {level}', tier: '证据档 {level}',
      ok: '完成', cardCoverage: '覆盖摘要', cardTriage: '待审清单', cardRoutes: '路由表', cardRoute: '路由判定', cardAssert: '机械断言', cardChains: '候选链', cardDossier: '链档', cardGate: 'PR 漂移闸门', cardScan: '扫描候选', cardSurface: '汇 / 越权线索', cardDrift: '漂移信号', cardSlice: '代码切片', cardPayload: '载荷 / PoC', cardFile: '文件证据', cardFiles: '目录列表', cardWrite: '审计产物写入', cardGeneric: '引擎证据',
      gateBlock: '拦截 BLOCK', gatePass: '放行 PASS', gateBlocks: '{count} 个拦截判决', gateWarns: '{count} 个警告', gateInfos: '{count} 个信息', gateWaived: '{count} 个已豁免', gateExit: '退出码 {code}', noRows: '摘要没有预览行；展开原始输出查看完整证据。', tokens: 'token', chars: '字符',
      metricMethodRoutes: '方法路由', metricUncovered: '未覆盖', metricCovered: '已覆盖', metricAnnotated: '注解覆盖', metricUnmodelled: '未建模文件', metricDynamic: '动态注册', metricWorklist: '待审工作项', metricTotalRoutes: '路由总数', metricClassDeclarations: '类级声明', metricRoutes: '路由', metricExtraction: '提取方式', metricReturned: '已返回', metricReviewed: '已复核', metricBlockingGuards: '阻断守卫', metricDirectGuards: '直接守卫', metricEntryAuth: '入口鉴权', metricSnippets: '代码段', metricPathNodes: '路径节点', metricDecisionFacts: '决策事实', metricFilesIndexed: '已索引文件', metricSymbols: '符号', metricCandidates: '候选', metricBlocking: '阻断', metricConfirmed: '已确认', metricTruncated: '已截断', metricPreviewLimit: '预览上限', metricPreviewed: '已预览', metricAfterSeverity: '严重度过滤后', metricTaintConfirmed: '污点确认', metricTotalCandidates: '候选总数', metricTotal: '总数', metricHigh: '高危', metricMedium: '中危', metricLow: '低危', metricCritical: '严重', metricInfo: '信息', metricFiles: '文件', metricLines: '行数', metricCount: '条目', metricPass: '通过', metricAsserted: '断言判定', metricTier: '证据档', metricStructural: '结构性', metricHeuristic: '启发式', metricUncertain: '不确定', metricOk: '正常', metricUnknown: '未知',
      kindLabel: '类型', severityLabel: '严重度', verdictLabel: '判定', method: '方法', route: '路由', file: '文件', line: '行', steps: '步骤', score: '分值', confirmed: '已确认', symbol: '符号', linesRange: '行 {start}–{end}', sources: '{count} 条出处', previewRows: '摘要预览；展开原始输出查看完整证据 JSON。', candidateNotice: '候选只是线索，不是判定结论。', pathLabel: '路径', dirLabel: '目录', noEvidence: '没有内容。',
    };
    function format(template, vars) {
      return String(template).replace(/\{(\w+)\}/g, (_, key) => (vars && vars[key] !== undefined ? String(vars[key]) : '{' + key + '}'));
    }
    function makeTranslator(safe) {
      const given = safe && typeof safe.t === 'function' ? safe.t : undefined;
      return (key, vars) => {
        if (given) { const value = given(key, vars); if (typeof value === 'string' && value !== key) return format(value, vars); }
        const value = zh[key] ?? en[key] ?? key; return format(value, vars);
      };
    }

    const MCP_TOOL_NAMES = ['coverage_summary', 'coverage_triage', 'get_project_routes', 'explain_route', 'assert_verdict', 'slice_backward', 'get_sanitizer_guards', 'get_framework_context', 'candidate_chains', 'chain_dossier', 'assert_chain_step', 'pr_drift_gate', 'can_reach', 'slice_between', 'harness_skeleton', 'trace_params', 'payload_viability', 'verify_payload', 'audit_brief', 'trace_vulnerability_chain', 'audit_workflow', 'autopilot', 'poc_package', 'scan_code', 'template_sinks', 'authz_candidates', 'drift_signals', 'report_finding', 'read_file', 'list_files', 'finish_analysis'];
    const MCP_TOOL_KEYS = MCP_TOOL_NAMES.map((name) => 'mcp__ctxaudit__' + name);
    const CARD_KINDS = { coverage_summary: 'coverage', coverage_triage: 'triage', audit_brief: 'coverage', audit_workflow: 'coverage', autopilot: 'coverage', get_project_routes: 'routes', explain_route: 'route', assert_verdict: 'assert', assert_chain_step: 'assert', get_framework_context: 'routes', candidate_chains: 'chains', chain_dossier: 'dossier', trace_vulnerability_chain: 'chains', pr_drift_gate: 'gate', drift_signals: 'drift', scan_code: 'scan', template_sinks: 'surface', authz_candidates: 'surface', slice_backward: 'slice', slice_between: 'slice', can_reach: 'slice', trace_params: 'slice', payload_viability: 'payload', verify_payload: 'payload', poc_package: 'payload', harness_skeleton: 'payload', read_file: 'file', list_files: 'files', report_finding: 'write', finish_analysis: 'write' };
    const CARD_TITLE = { coverage: 'cardCoverage', triage: 'cardTriage', routes: 'cardRoutes', route: 'cardRoute', assert: 'cardAssert', chains: 'cardChains', dossier: 'cardDossier', gate: 'cardGate', scan: 'cardScan', drift: 'cardDrift', slice: 'cardSlice', payload: 'cardPayload', file: 'cardFile', files: 'cardFiles', write: 'cardWrite', generic: 'cardGeneric' };
    function kindOf(rawName, meta) { return (meta && typeof meta.kind === 'string' && meta.kind) || CARD_KINDS[rawName] || 'generic'; }

    const CSS = `
.ctx-panel{display:flex;flex-direction:column;gap:12px;padding:4px 0 24px;color:var(--dsw-alias-label-primary,inherit);font-size:13px;line-height:1.55;max-width:860px;text-align:start}
.ctx-title{margin:0;font-size:18px;font-weight:600} .ctx-sub{margin:0;color:var(--dsw-alias-label-tertiary,inherit);font-size:12px}
.ctx-card{border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.28));border-radius:var(--dsw-radius-sm,8px);background:var(--dsw-alias-bg-layer-1,var(--dsw-alias-bg-base,transparent));padding:10px 12px}
.ctx-row{display:flex;align-items:baseline;gap:8px;padding:2.5px 0} .ctx-k{color:var(--dsw-alias-label-tertiary,inherit);min-width:92px;flex:none;font-size:12px} .ctx-v{overflow-wrap:anywhere;min-width:0}
.ctx-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px}
.ctx-btn{border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.35));background:transparent;color:inherit;border-radius:var(--dsw-radius-sm,8px);padding:3px 10px;font-size:12px;cursor:pointer}
.ctx-btn:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover,rgba(128,128,128,.12))} .ctx-btn:disabled{opacity:.5;cursor:default}
.ctx-ok{color:var(--dsw-alias-state-success-primary,#1a7f37)} .ctx-bad{color:var(--dsw-alias-state-error-primary,#b42318)} .ctx-muted{color:var(--dsw-alias-label-tertiary,inherit);font-size:11.5px}
.ctx-code{font-family:var(--dsw-font-markdown-code-font-family,ui-monospace,Menlo,monospace);font-size:11.5px} .ctx-err{color:var(--dsw-alias-label-error,#b42318);font-size:12px}
.ctx-search{width:100%;box-sizing:border-box;padding:5px 8px;border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.35));border-radius:var(--dsw-radius-sm,6px);background:transparent;color:inherit;font-size:12px}
.ctx-tools{display:flex;flex-direction:column;max-height:330px;overflow:auto;margin-top:8px;gap:2px}
.ctx-tool{display:flex;gap:8px;align-items:baseline;padding:4px 5px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(128,128,128,.16))} .ctx-tool:last-child{border-bottom:none} .ctx-tool-name{flex:1;min-width:0;overflow-wrap:anywhere}
.ctx-chip{display:inline-flex;align-items:center;gap:5px;max-width:260px;border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.35));border-radius:var(--dsw-radius-lg,999px);padding:2px 9px;font-size:11.5px;background:transparent;color:inherit;cursor:pointer} .ctx-chip:disabled{opacity:.6;cursor:default} .ctx-chip-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ctx-pop{width:min(460px,88vw);max-height:66vh;overflow:auto;text-align:start;border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.3));border-radius:var(--dsw-radius-md,10px);background:var(--dsw-alias-bg-layer-2,var(--dsw-alias-bg-base,#fff));box-shadow:0 10px 30px rgba(0,0,0,.18);padding:10px 12px;box-sizing:border-box}
.ctx-pop-row{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:4px 0} .ctx-pop-row code,.ctx-v code{overflow-wrap:anywhere;min-width:0}
.ctx-input-row{display:flex;gap:6px;margin-top:6px} .ctx-input-row .ctx-search{flex:1;min-width:0}
.ctx-tabs{display:flex;gap:4px;flex-wrap:wrap;margin:8px 0 4px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(128,128,128,.16))}
.ctx-tab{border:none;background:transparent;color:var(--dsw-alias-label-tertiary,inherit);padding:4px 8px;font-size:12px;cursor:pointer;border-bottom:2px solid transparent} .ctx-tab-active{color:inherit;border-bottom-color:var(--dsw-alias-label-primary,currentColor);font-weight:600}
.ctx-dir{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:4px 2px;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(128,128,128,.1))} .ctx-dir:last-child{border-bottom:none} .ctx-dir-name{flex:1;min-width:0;cursor:pointer;text-align:start;background:transparent;border:none;color:inherit;padding:0;font:inherit;overflow-wrap:anywhere} .ctx-dir-name:hover{text-decoration:underline}
.ctx-pill{display:inline-flex;align-items:center;border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.32));border-radius:var(--dsw-radius-lg,999px);padding:1px 7px;font-size:10.5px;white-space:nowrap;color:var(--dsw-alias-label-secondary,inherit)} .ctx-pill-ok{border-color:var(--dsw-alias-state-success-primary,#1a7f37);color:var(--dsw-alias-state-success-primary,#1a7f37)} .ctx-pill-bad{color:var(--dsw-alias-state-error-primary,#b42318);border-color:var(--dsw-alias-state-error-primary,#b42318)}
.ctx-trow{border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.28));border-radius:var(--dsw-radius-sm,8px);padding:8px 10px;background:var(--dsw-alias-bg-layer-1,transparent);display:flex;flex-direction:column;gap:6px;color:var(--dsw-alias-label-primary,inherit);font-size:13px;line-height:1.5}
.ctx-trow-h{display:flex;align-items:center;gap:7px;flex-wrap:wrap} .ctx-badge{border:1px solid var(--dsw-alias-border-l2,rgba(128,128,128,.35));border-radius:var(--dsw-radius-lg,999px);padding:1px 7px;font-size:10.5px;color:var(--dsw-alias-label-secondary,inherit)} .ctx-kind{font-weight:600;font-size:12px}
.ctx-scroll{max-height:260px;overflow:auto;scrollbar-width:thin} .ctx-log{font-family:var(--dsw-font-markdown-code-font-family,ui-monospace,Menlo,monospace);font-size:11.5px;white-space:pre-wrap;overflow-wrap:anywhere;margin:0;background:transparent}
.ctx-chipline{display:flex;gap:5px;flex-wrap:wrap} .ctx-metric{display:inline-flex;align-items:baseline;gap:4px;border:1px solid var(--dsw-alias-border-l1,rgba(128,128,128,.22));border-radius:var(--dsw-radius-sm,6px);padding:1px 6px;font-size:11px;color:var(--dsw-alias-label-secondary,inherit)} .ctx-metric b{font-size:12px;color:var(--dsw-alias-label-primary,inherit)}
.ctx-table{display:flex;flex-direction:column;gap:1px;border:1px solid var(--dsw-alias-border-l1,rgba(128,128,128,.16));border-radius:var(--dsw-radius-sm,6px);overflow:auto;max-height:190px}
.ctx-tr{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr) auto auto;gap:8px;padding:3px 7px;font-size:11px;align-items:start;border-bottom:1px solid var(--dsw-alias-border-l1,rgba(128,128,128,.1))} .ctx-tr:last-child{border-bottom:none} .ctx-tr>span{overflow-wrap:anywhere;min-width:0} .ctx-tr-head{color:var(--dsw-alias-label-tertiary,inherit);font-size:10.5px;text-transform:uppercase;letter-spacing:.03em} .ctx-tr-main{font-family:var(--dsw-font-markdown-code-font-family,ui-monospace,Menlo,monospace);color:inherit} .ctx-tr-dim{color:var(--dsw-alias-label-tertiary,inherit)}
.ctx-jumbotron{display:flex;align-items:center;gap:10px;border-radius:var(--dsw-radius-sm,8px);padding:7px 10px;font-weight:600} .ctx-pass{background:var(--dsw-alias-bg-success-subtle,rgba(26,127,55,.1));color:var(--dsw-alias-state-success-primary,#1a7f37)} .ctx-block{background:var(--dsw-alias-bg-error-subtle,rgba(180,35,24,.1));color:var(--dsw-alias-state-error-primary,#b42318)} .ctx-jumbotron .ctx-btn{margin-left:auto}
.ctx-detail-head{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap;color:var(--dsw-alias-label-secondary,inherit);font-size:12px} .ctx-note{font-size:11px;color:var(--dsw-alias-label-tertiary,inherit)}
.ctx-section-title{font-size:11.5px;color:var(--dsw-alias-label-tertiary,inherit);margin:6px 0 2px} .ctx-target-summary{font-size:12px;line-height:1.6} .ctx-flag{font-size:10.5px;border-radius:var(--dsw-radius-sm,4px);padding:0 4px;border:1px solid currentColor} .ctx-fav{color:var(--dsw-alias-warning-primary,#a66b00)} .ctx-browse-head{display:flex;align-items:center;gap:6px;font-size:11.5px;padding:2px 0;flex-wrap:wrap} .ctx-browse-path{flex:1;min-width:0;overflow-wrap:anywhere;color:var(--dsw-alias-label-secondary,inherit)}
`;

    function errorMessage(error) { return error && typeof error.message === 'string' ? error.message : String(error); }
    async function requestJson(path, method, body) {
      const m = method || 'GET'; const headers = { accept: 'application/json' };
      if (body !== undefined) headers['content-type'] = 'application/json';
      const response = await fetch(API + path, { method: m, headers, credentials: 'same-origin', ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error((payload && payload.error) || (m + ' ' + API + path + ' failed with HTTP ' + response.status));
      return payload;
    }
    const api = {
      status: async () => { const r = await requestJson('/status', 'GET'); if (!r || r.ok === false) throw new Error((r && r.error) || 'status failed'); return r.snapshot !== undefined ? r.snapshot : r; },
      reload: async () => { const r = await requestJson('/reload', 'POST'); if (!r || r.ok === false) throw new Error((r && r.error) || 'reload failed'); return r.snapshot !== undefined ? r.snapshot : r; },
      scope: async (sessionId) => { const r = await requestJson('/scope?sessionId=' + encodeURIComponent(sessionId), 'GET'); if (!r || r.ok === false) throw new Error((r && r.error) || 'scope failed'); return r.snapshot; },
      setScope: async (sessionId, target) => { const r = await requestJson('/scope/set', 'POST', { sessionId, target }); if (!r || r.ok === false) throw new Error((r && r.error) || 'scope set failed'); return r.snapshot; },
      clearScope: async (sessionId) => { const r = await requestJson('/scope/clear', 'POST', { sessionId }); if (!r || r.ok === false) throw new Error((r && r.error) || 'scope clear failed'); return r.snapshot; },
      fsList: async (directory) => { const r = await requestJson('/fs/list?path=' + encodeURIComponent(directory || ''), 'GET'); if (!r || r.ok === false) throw new Error((r && r.error) || 'list failed'); return r; },
      pickerPrefs: async () => { const r = await requestJson('/picker/prefs', 'GET'); if (!r || r.ok === false) throw new Error((r && r.error) || 'preferences failed'); return r.snapshot; },
      togglePref: async (kind, target) => { const r = await requestJson('/picker/toggle', 'POST', { kind, target }); if (!r || r.ok === false) throw new Error((r && r.error) || 'preference update failed'); return r.snapshot; },
      validateTarget: async (target, base) => requestJson('/target/validate', 'POST', { target, base }),
    };
    function shortPath(value) { if (typeof value !== 'string' || value.length === 0) return ''; const norm = value.replace(/[\\/]+$/, ''); return norm.split(/[\\/]/).pop() || norm; }
    function sourceKey(source) { return source === 'session' ? 'sourceSession' : source === 'inherited' ? 'sourceInherited' : source === 'cwd' ? 'sourceCwd' : source === 'defaultTarget' ? 'sourceDefault' : source === 'workspace' ? 'sourceWorkspace' : source === 'allowedRoot' ? 'sourceAllowed' : 'sourceNone'; }

    /* ── Settings → CTX-Audit ───────────────────────────────────────────── */
    function CtxAuditSettingsPage(props) {
      const safe = props && typeof props === 'object' ? props : {}; const t = makeTranslator(safe);
      const [status, setStatus] = useState({ phase: 'loading', data: null, error: '' }); const [busy, setBusy] = useState(false); const [query, setQuery] = useState('');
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
      const tools = useMemo(() => allTools.filter((tool) => !needle || (tool.publicName + ' ' + tool.rawName + ' ' + (tool.description || '')).toLowerCase().includes(needle)), [needle, allTools]);
      const rows = [];
      if (!data) { rows.push(h('p', { key: 'loading', className: 'ctx-sub' }, status.error ? t('loadFailed', { error: status.error }) : t('loading'))); }
      else {
        const engine = data.engine || {}; const policy = data.policy || {};
        const ds = (key, value, cls) => h('div', { key: key, className: 'ctx-row' }, [h('span', { key: 'k', className: 'ctx-k' }, t(key === 's' ? 'engine' : key === 'ver' ? 'version' : key === 'ws' ? 'workspace' : 'policy')), h('span', { key: 'v', className: 'ctx-v ' + (cls || '') }, value)]);
        rows.push(h('div', { key: 'status', className: 'ctx-card' }, [
          h('div', { key: 's', className: 'ctx-row' }, [h('span', { key: 'k', className: 'ctx-k' }, t('connection')), h('span', { key: 'v', className: data.connected ? 'ctx-ok' : 'ctx-bad' }, data.connected ? t('connected', { count: data.toolCount }) : t('disconnected'))]),
          ds('e', engine.path ? engine.path + ' (' + t('source', { source: engine.source }) + ')' : t('engineMissing'), 'ctx-v ctx-code'),
          ds('ver', engine.version || data.version || '—', 'ctx-v ctx-code'),
          ds('ws', data.workspace || '—', 'ctx-v ctx-code'),
          h('div', { key: 'p', className: 'ctx-row' }, [h('span', { key: 'k', className: 'ctx-k' }, t('policy')), h('span', { key: 'v', className: 'ctx-v' }, 'readOnly=' + policy.readOnly + ' · writeApproval=' + policy.writeApproval + ' · legacyTools=' + policy.legacyTools)]),
          data.lastError ? h('div', { key: 'err', className: 'ctx-err' }, t('lastError', { error: data.lastError })) : null,
          h('div', { key: 'actions', className: 'ctx-actions' }, [h('button', { key: 'reload', className: 'ctx-btn', type: 'button', disabled: busy, onClick: reload }, busy ? t('reloading') : t('reload')), h('span', { key: 'where', className: 'ctx-muted' }, t('reloadHint'))]),
        ]));
        rows.push(h('div', { key: 'tools', className: 'ctx-card' }, [
          h('div', { key: 'head', className: 'ctx-actions' }, [h('strong', { key: 't' }, t('toolsHead', { shown: tools.length, total: allTools.length })), h('span', { key: 'm', className: 'ctx-muted' }, t('readOnlyNote'))]),
          h('input', { key: 'q', className: 'ctx-search', type: 'search', placeholder: t('filterPlaceholder'), value: query, onChange: (event) => setQuery(event.target.value), 'aria-label': t('filterPlaceholder') }),
          h('div', { key: 'list', className: 'ctx-tools' }, tools.length === 0 ? h('span', { className: 'ctx-muted' }, allTools.length === 0 ? t('noTools') : t('noMatch')) : tools.map((tool) => h('div', { key: tool.publicName, className: 'ctx-tool' }, [h('span', { key: 'n', className: 'ctx-tool-name ctx-code' }, tool.publicName), h('span', { key: 'rw', className: tool.write ? 'ctx-bad' : 'ctx-ok' }, tool.write ? t('write') : t('readOnly'))]))),
        ]));
        if (Array.isArray(data.skills)) rows.push(h('p', { key: 'skills', className: 'ctx-sub' }, t('skills', { names: data.skills.length > 0 ? data.skills.join(', ') : t('skillsNone') }) + ' — ' + t('skillsHint')));
        rows.push(h('p', { key: 'presetOnly', className: 'ctx-sub ctx-ok' }, t('presetOnly')));
        if (data.presetOnly) rows.push(h('p', { key: 'hint', className: 'ctx-sub' }, t('hint')));
        if (Array.isArray(data.allowedRoots) && data.allowedRoots.length > 0) rows.push(h('div', { key: 'roots', className: 'ctx-sub' }, [h('strong', { key: 'rt' }, t('allowedRootsTitle') + ': '), ...data.allowedRoots.map((root) => h('code', { key: root, className: 'ctx-code' }, root + '  '))]));
        if (status.error) rows.push(h('p', { key: 'rerr', className: 'ctx-err' }, t('refreshFailed', { error: status.error })));
      }
      return h('div', { className: 'ctx-panel', 'data-ctx-audit': 'settings' }, [h('style', { key: 'css' }, CSS), h('h2', { key: 'title', className: 'ctx-title' }, t('title')), h('p', { key: 'desc', className: 'ctx-sub' }, t('description')), ...rows]);
    }

    /* ── Composer target picker with inherited scope, browsing & favorites ── */
    function targetCandidateList(snapshot) { const seen = new Set(); const out = []; for (const entry of Array.isArray(snapshot && snapshot.candidates) ? snapshot.candidates : []) { if (entry && typeof entry.path === 'string' && !seen.has(entry.path)) { seen.add(entry.path); out.push(entry); } } return out; }
    function joinDir(parent, child) { if (!parent) return child; if (typeof parent !== 'string') return child; const sep = parent.includes('\\') && !parent.includes('/') ? '\\' : '/'; return parent.replace(/[\\/]+$/, '') + sep + child; }
    function CtxTargetPicker(props) {
      const safe = props && typeof props === 'object' ? props : {}; const t = makeTranslator(safe); const sessionId = typeof safe.sessionId === 'string' ? safe.sessionId : '';
      const [open, setOpen] = useState(false);
      const [snapshot, setSnapshot] = useState({ loading: true, available: null, presetId: null, selected: null, explicit: null, effective: null, effectiveSource: null, effectiveHint: '', inherited: false, inheritedFrom: null, candidates: [], allowedRoots: [] });
      const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
      const [tab, setTab] = useState('candidates'); const [prefs, setPrefs] = useState({ favorites: [], recent: [], anchors: [] });
      const [custom, setCustom] = useState(''); const [validation, setValidation] = useState(null);
      const [browsePath, setBrowsePath] = useState(''); const [browse, setBrowse] = useState(null); const [browseError, setBrowseError] = useState('');
      const [anchor, setAnchor] = useState(null); const buttonRef = useRef(null); const popoverRef = useRef(null);
      const normalize = (next) => ({ loading: false, available: next.available !== false, presetId: next.presetId || null, selected: next.selected || null, explicit: next.selected || null, effective: next.effective || null, effectiveSource: next.effectiveSource || null, effectiveHint: next.effectiveHint || '', inherited: next.inherited === true, inheritedFrom: next.inheritedFrom || null, candidates: Array.isArray(next.candidates) ? next.candidates : [], allowedRoots: Array.isArray(next.allowedRoots) ? next.allowedRoots : [], defaultCwd: next.defaultCwd || null, restriction: next.restriction || null, effectiveReason: next.effectiveReason || '' });
      const loadPrefs = useCallback(async () => { try { setPrefs(await api.pickerPrefs()); } catch { setPrefs({ favorites: [], recent: [], anchors: [] }); } }, []);
      const load = useCallback(async () => { if (!sessionId) return; try { setSnapshot(normalize(await api.scope(sessionId))); setError(''); } catch (err) { setError(errorMessage(err)); setSnapshot((prev) => ({ ...prev, loading: false })); } }, [sessionId]);
      useEffect(() => { void load(); return undefined; }, [load]);
      useEffect(() => { if (!open || typeof document === 'undefined') return undefined; const onPointer = (event) => { if (popoverRef.current && popoverRef.current.contains && popoverRef.current.contains(event.target)) return; if (buttonRef.current && buttonRef.current.contains && buttonRef.current.contains(event.target)) return; setOpen(false); }; const onKey = (event) => { if (event.key === 'Escape') setOpen(false); }; document.addEventListener('mousedown', onPointer); document.addEventListener('keydown', onKey); return () => { document.removeEventListener('mousedown', onPointer); document.removeEventListener('keydown', onKey); }; }, [open]);
      useEffect(() => { if (tab !== 'browse') return undefined; let cancelled = false; const path = browsePath || snapshot.effective || snapshot.effectiveHint || ''; if (!path) return undefined; setBrowseError(''); setBrowse(null); api.fsList(path).then((next) => { if (!cancelled) setBrowse(next); }).catch((err) => { if (!cancelled) setBrowseError(errorMessage(err)); }); return () => { cancelled = true; }; }, [tab, browsePath, open]);
      useEffect(() => { if (!open) return undefined; let cancelled = false; const text = custom.trim(); if (text.length === 0) { setValidation(null); return undefined; } setValidation({ state: 'checking' }); const timer = setTimeout(async () => { try { const resp = await api.validateTarget(text, snapshot.effective || snapshot.effectiveHint || ''); if (!cancelled) setValidation(resp && typeof resp === 'object' ? resp : { valid: false, error: 'invalid response' }); } catch (err) { if (!cancelled) setValidation({ valid: false, error: errorMessage(err) }); } }, 220); return () => { cancelled = true; clearTimeout(timer); }; }, [custom, open, snapshot.effective]);
      const toggle = () => { if (!sessionId) return; if (!open) { void loadPrefs(); const rect = buttonRef.current && buttonRef.current.getBoundingClientRect ? buttonRef.current.getBoundingClientRect() : null; if (rect) setAnchor({ left: Math.max(8, Math.min(rect.left, (typeof window !== 'undefined' ? window.innerWidth : 1200) - 480)), bottom: Math.max(8, (typeof window !== 'undefined' ? window.innerHeight : 800) - rect.top + 6) }); setBrowsePath(''); void load(); } setOpen(!open); };
      const apply = useCallback(async (target) => { if (!sessionId || typeof target !== 'string' || busy) return; setBusy(true); try { const next = target.length === 0 ? await api.clearScope(sessionId) : await api.setScope(sessionId, target); setSnapshot(normalize(next)); setError(''); setCustom(''); setValidation(null); if (target.length > 0) { setOpen(false); } } catch (err) { setError(errorMessage(err)); } finally { setBusy(false); } }, [sessionId, busy]);
      const toggleFavorite = useCallback(async (target) => { try { const next = await api.togglePref('favorite', target); setPrefs(next); } catch (err) { setError(errorMessage(err)); } }, []);
      if (!sessionId) return null;
      // Only sessions composed under the CTX-Audit Auditor preset get the picker.
      // Wait for the first scope answer; non-audit sessions remain completely clean.
      if (snapshot.loading || snapshot.available !== true) return null;
      const effective = snapshot.effective || snapshot.effectiveHint || '';
      const chipLabel = snapshot.loading ? t('targetDefault') : snapshot.explicit ? t('targetPrefix') + ' · ' + shortPath(snapshot.explicit) : t('targetPrefix') + ' · ' + (effective ? shortPath(effective) + (snapshot.inherited ? t('inheritedSuffix') : t('defaultSuffix')) : t('none'));
      const button = h('button', { key: 'chip', ref: buttonRef, type: 'button', className: 'ctx-chip', onClick: toggle, 'aria-haspopup': 'dialog', 'aria-expanded': open ? true : false, 'aria-label': t('dialogTitle'), title: effective || t('dialogTitle') }, [h('span', { key: 'dot', className: snapshot.inherited ? 'ctx-muted ctx-fav' : snapshot.explicit ? 'ctx-ok' : 'ctx-muted' }, '●'), h('span', { key: 'name', className: 'ctx-chip-name' }, chipLabel)]);
      let popover = null;
      if (open) {
        const rows = []; const tabs = ['candidates', 'favorites', 'recent', 'browse'];
        rows.push(h('div', { key: 'head', className: 'ctx-actions' }, [h('strong', { key: 't' }, t('dialogTitle')), h('span', { key: 's', className: snapshot.inherited ? 'ctx-muted ctx-fav' : snapshot.selected ? 'ctx-ok' : 'ctx-muted' }, snapshot.inherited ? t('sourceInherited') : snapshot.explicit ? t('sourceSession') : t('sourceCwd'))]));
        rows.push(h('div', { key: 'current', className: 'ctx-sub ctx-target-summary' }, [h('div', { key: 'p' }, t('current', { path: effective || t('none') })), h('div', { key: 'src', className: 'ctx-muted' }, snapshot.inherited ? t('inheritedNote') : t('overrideNote'))]));
        if (error) rows.push(h('p', { key: 'err', className: 'ctx-err' }, error));
        rows.push(h('div', { key: 'tabs', className: 'ctx-tabs', role: 'tablist' }, tabs.map((key) => h('button', { key: key, type: 'button', role: 'tab', 'aria-selected': tab === key, className: 'ctx-tab' + (tab === key ? ' ctx-tab-active' : ''), onClick: () => { setTab(key); if (key === 'browse') setBrowsePath(''); if (key === 'favorites' || key === 'recent') void loadPrefs(); } }, t(key)))));
        if (tab === 'candidates') {
          const list = targetCandidateList(snapshot);
          if (list.length === 0) rows.push(h('p', { key: 'none', className: 'ctx-muted' }, t('siteCandidatesNone')));
          for (const candidate of list) rows.push(h('div', { key: candidate.path, className: 'ctx-pop-row' }, [h('code', { key: 'p', className: 'ctx-code ctx-v' }, candidate.path), h('button', { key: 'b', className: 'ctx-btn', type: 'button', disabled: busy, onClick: () => { void apply(candidate.path); } }, snapshot.explicit === candidate.path ? t('selected') : t('select'))]));
          rows.push(h('p', { key: 'quick', className: 'ctx-note' }, t('manualTitle') + ' — ' + t('manualPlaceholder')));
        } else if (tab === 'favorites' || tab === 'recent') {
          const list = tab === 'favorites' ? prefs.favorites : prefs.recent;
          if (!list || list.length === 0) rows.push(h('p', { key: 'empty', className: 'ctx-muted' }, tab === 'favorites' ? t('favNone') : t('recentNone')));
          for (const entry of list || []) rows.push(h('div', { key: entry.path, className: 'ctx-pop-row' }, [h('code', { key: 'p', className: 'ctx-code ctx-v' }, entry.path), h('button', { key: 'b', className: 'ctx-btn', type: 'button', disabled: busy, onClick: () => { void apply(entry.path); } }, t('select'))]));
        } else if (tab === 'browse') {
          rows.push(h('div', { key: 'bpath', className: 'ctx-browse-head' }, [h('span', { key: 'p', className: 'ctx-browse-path ctx-code' }, browse && browse.directory ? browse.directory : (browsePath || t('none'))), browse && browse.parent ? h('button', { key: 'up', type: 'button', className: 'ctx-btn', onClick: () => setBrowsePath(browse.parent) }, t('parent')) : null, browse && browse.directory ? h('button', { key: 'choose', type: 'button', className: 'ctx-btn', disabled: busy || (browse.dirs || []).length === 0 && false, onClick: () => setBrowsePath(browse.parent || browse.directory) }, '↑') : null]));
          if (browseError) rows.push(h('p', { key: 'berr', className: 'ctx-err' }, t('browserFailed', { error: browseError })));
          else if (!browse) rows.push(h('p', { key: 'bl', className: 'ctx-muted' }, t('browserLoading')));
          else {
            const allowedHere = isInsideAny(browse.directory, snapshot.allowedRoots);
            rows.push(h('div', { key: 'choose', className: 'ctx-actions' }, [h('button', { key: 'use', className: 'ctx-btn', type: 'button', disabled: busy || !allowedHere, onClick: () => { void apply(browse.directory); } }, t('chooseDir')), h('button', { key: 'fav', type: 'button', className: 'ctx-btn', title: t('favToggle'), 'aria-label': t('favToggle'), onClick: () => { void toggleFavorite(browse.directory); } }, prefs.favorites.some((x) => x.path === browse.directory) ? '★ ' + t('favorites') : '☆ ' + t('favorites')), !allowedHere ? h('span', { key: 'no', className: 'ctx-bad ctx-muted' }, t('outside')) : null]));
            if (!browse.dirs || browse.dirs.length === 0) rows.push(h('p', { key: 'bdempty', className: 'ctx-muted' }, t('browserEmpty')));
            for (const dir of browse.dirs || []) rows.push(h('div', { key: dir.path, className: 'ctx-dir' }, [h('button', { key: 'n', type: 'button', className: 'ctx-dir-name ctx-code', title: dir.path, onClick: () => setBrowsePath(dir.path) }, '📁 ' + dir.name), h('span', { key: 'allow', className: dir.allowed ? 'ctx-muted' : 'ctx-bad ctx-muted' }, dir.allowed ? (dir.favorite ? '★ ' : '') + t('allowedDir') : t('forbiddenDir')), h('button', { key: 'pick', type: 'button', className: 'ctx-btn', disabled: busy || !dir.allowed, onClick: () => { void apply(dir.path); } }, t('select'))]));
          }
        }
        rows.push(h('div', { key: 'manual', className: 'ctx-section-title' }, t('manualTitle')));
        rows.push(h('form', { key: 'custom', className: 'ctx-input-row', onSubmit: (event) => { if (event && event.preventDefault) event.preventDefault(); const value = custom.trim(); if (value.length > 0 && validation && validation.valid) { void apply(value); } } }, [h('input', { key: 'i', className: 'ctx-search ctx-code', type: 'text', value: custom, placeholder: t('manualPlaceholder'), onChange: (event) => setCustom(event.target.value), 'aria-label': t('manualTitle') }), h('button', { key: 'go', className: 'ctx-btn', type: 'submit', disabled: busy || !custom.trim() || !validation || validation.valid !== true }, busy ? t('saving') : t('setTarget'))]));
        if (validation) { if (validation.state === 'checking') rows.push(h('p', { key: 'v', className: 'ctx-muted' }, t('validating'))); else if (validation.valid) rows.push(h('p', { key: 'v', className: 'ctx-ok ctx-muted' }, t('valid') + (validation.normalized ? ' · ' + validation.normalized : ''))); else rows.push(h('p', { key: 'v', className: 'ctx-err' }, validation.error === 'outside allowedRoots' || validation.allowed === false ? t('outside') : t('invalid'))); }
        if (snapshot.allowedRoots.length > 0) rows.push(h('p', { key: 'roots', className: 'ctx-note' }, t('allowedRootsTitle') + ': ' + snapshot.allowedRoots.join(' · ')));
        rows.push(h('div', { key: 'clear', className: 'ctx-pop-row' }, [h('span', { key: 'cl', className: 'ctx-muted' }, t('clearOverride')), h('button', { key: 'cb', className: 'ctx-btn', type: 'button', disabled: busy || !snapshot.explicit, onClick: () => { void apply(''); } }, t('followCwd'))]));
        rows.push(h('p', { key: 'end', className: 'ctx-sub' }, t('commandHint')));
        const style = anchor ? { position: 'fixed', left: anchor.left, bottom: anchor.bottom, zIndex: 1000, margin: 0 } : { position: 'relative', zIndex: 1000, marginTop: 6 };
        const pop = h('div', { key: 'pop', ref: popoverRef, role: 'dialog', 'aria-label': t('dialogTitle'), className: 'ctx-pop', style }, [h('style', { key: 'css' }, CSS), ...rows]);
        if (ReactDOM && typeof ReactDOM.createPortal === 'function' && typeof document !== 'undefined' && anchor) popover = ReactDOM.createPortal(pop, document.body); else popover = pop;
      }
      return h('div', { className: 'ctx-target-picker', style: { position: 'relative', display: 'inline-flex' }, 'data-ctx-audit': 'target-picker' }, [button, popover]);
    }
    function isInsideAny(target, roots) { if (!Array.isArray(roots) || roots.length === 0) return true; if (typeof target !== 'string') return false; const normalize = (v) => v.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase(); const t = normalize(target); return roots.some((root) => { const r = normalize(root); return t === r || t.startsWith(r + '/'); }); }

    /* ── Specialized tool cards from bounded meta v2 ─────────────────────── */
    function toolResultText(block) {
      if (!block || typeof block !== 'object') return ''; const parts = [];
      if (Array.isArray(block.content)) for (const part of block.content) { if (part && typeof part.text === 'string') parts.push(part.text); else if (typeof part === 'string') parts.push(part); else if (part) { try { parts.push(JSON.stringify(part)); } catch {} } }
      if (parts.length > 0) return parts.join('\n'); if (typeof block.text === 'string' && block.text.length > 0) return block.text; const value = block.value;
      if (value && Array.isArray(value.blocks)) { for (const part of value.blocks) if (part && typeof part.text === 'string') parts.push(part.text); if (parts.length > 0) return parts.join('\n'); }
      if (value && typeof value.text === 'string' && value.text.length > 0) return value.text;
      if (block.error && typeof block.error === 'object') return (block.error.name || 'Error') + (block.error.code ? ': ' + block.error.code : '') + (block.error.reason ? ' — ' + (typeof block.error.reason === 'string' ? block.error.reason : '') : '');
      return '';
    }
    function normalizeMeta(meta) { if (typeof meta === 'string') { try { meta = JSON.parse(meta); } catch { return undefined; } } if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return undefined; if ((meta.v !== 1 && meta.v !== 2) || typeof meta.tool !== 'string') return undefined; if (meta.v === 2 && typeof meta.kind !== 'string') return undefined; if (meta.v === 1) meta = { ...meta, v: 2, kind: kindOf(meta.tool) }; return meta; }
const METRIC_KEYS = { 'method routes':'metricMethodRoutes', unmatched:'metricUnmodelled', uncovered:'metricUncovered', covered:'metricCovered', annotated:'metricAnnotated', 'unmodelled files':'metricUnmodelled', dynamic:'metricDynamic', worklist:'metricWorklist', 'total routes':'metricTotalRoutes', 'class declarations':'metricClassDeclarations', routes:'metricRoutes', extraction:'metricExtraction', returned:'metricReturned', reviewed:'metricReviewed', 'blocking guards':'metricBlockingGuards', 'direct guards':'metricDirectGuards', 'entry auth':'metricEntryAuth', snippets:'metricSnippets', 'path nodes':'metricPathNodes', 'decision facts':'metricDecisionFacts', 'files indexed':'metricFilesIndexed', symbols:'metricSymbols', candidates:'metricCandidates', blocking:'metricBlocking', confirmed:'metricConfirmed', 'truncated at limit':'metricTruncated', 'truncated at':'metricTruncated', 'preview limit':'metricPreviewLimit', previewed:'metricPreviewed', 'after severity filter':'metricAfterSeverity', 'taint confirmed':'metricTaintConfirmed', 'total candidates':'metricTotalCandidates', total:'metricTotal', high:'metricHigh', medium:'metricMedium', low:'metricLow', critical:'metricCritical', info:'metricInfo', files:'metricFiles', lines:'metricLines', count:'metricCount', pass:'metricPass', asserted:'metricAsserted', tier:'metricTier', structural:'metricStructural', heuristic:'metricHeuristic', uncertain:'metricUncertain', ok:'metricOk', unknown:'metricUnknown' };
    function metricLabel(t, raw) { const label = String(raw ?? '').slice(0, 40).toLowerCase(); const key = METRIC_KEYS[label]; return key ? t(key) : String(raw ?? '').slice(0, 40); }
    function metricNodes(t, meta) { return Array.isArray(meta.metrics) ? meta.metrics.slice(0, 8).map((entry, i) => { const raw = Array.isArray(entry) ? entry[0] : ''; const value = Array.isArray(entry) ? entry[1] : ''; return h('span', { key: 'm' + i, className: 'ctx-metric' }, [h('b', { key: 'v' }, String(value).slice(0, 44)), h('span', { key: 'l' }, metricLabel(t, raw))]); } ) : []; }
    function verdictNodes(t, counts) { return Array.isArray(counts) ? counts.slice(0, 8).map((entry, i) => h('span', { key: 'v' + i, className: 'ctx-pill' }, (Array.isArray(entry) ? entry[0] : '?') + ': ' + (Array.isArray(entry) ? entry[1] : '?'))) : []; }
    function rowNodes(t, meta, kind) {
      const rows = Array.isArray(meta.rows) ? meta.rows.slice(0, 5) : [];
      if (rows.length === 0) return null;
      if (kind === 'gate') return h('div', { key: 'rows', className: 'ctx-table' }, rows.map((row, i) => h('div', { key: 'r' + i, className: 'ctx-tr' + (row.route ? '' : ' ctx-tr-dim') }, [h('span', { key: 'a', className: 'ctx-tr-main' }, String(row.route || row.kind || '—').slice(0, 120)), h('span', { key: 'b', className: 'ctx-tr-dim' }, String(row.kind || '').slice(0, 50)), row.severity && h('span', { key: 'c', className: row.severity === 'block' ? 'ctx-bad' : 'ctx-muted' }, String(row.severity).slice(0, 20)), h('span', { key: 'd' }, '')] )));
      if (kind === 'scan' || kind === 'drift') return h('div', { key: 'rows', className: 'ctx-table' }, rows.map((row, i) => h('div', { key: 'r' + i, className: 'ctx-tr' }, [h('span', { key: 'a', className: 'ctx-tr-main' }, String(row.file || row.rule || row.vuln_type || '—').slice(0, 100) + (row.line ? ':' + row.line : '')), h('span', { key: 'b', className: 'ctx-tr-dim' }, String(row.rule || row.vuln_type || '').slice(0, 60)), h('span', { key: 'c', className: row.severity && /high|critical/.test(row.severity) ? 'ctx-bad' : 'ctx-muted' }, String(row.severity || row.vuln_type || '').slice(0, 24)), row.confirmed === 1 ? h('span', { key: 'd', className: 'ctx-pill ctx-pill-ok' }, 'confirmed') : h('span', { key: 'd' })] )));
      if (kind === 'chains' || kind === 'dossier') return h('div', { key: 'rows', className: 'ctx-table' }, rows.map((row, i) => h('div', { key: 'r' + i, className: 'ctx-tr' }, [h('span', { key: 'a', className: 'ctx-tr-main' }, String(row.sink || 'sink').slice(0, 80)), h('span', { key: 'b', className: 'ctx-tr-dim ctx-code' }, String(row.id || '').slice(0, 48)), h('span', { key: 'c', className: 'ctx-muted' }, String(row.tier || '').slice(0, 20) + (row.steps ? ' · ' + row.steps + ' ' + t('steps') : '')), row.confirms === 1 ? h('span', { key: 'd', className: 'ctx-pill ctx-pill-ok' }, 'confirmed') : h('span', { key: 'd' })] )));
      if (kind === 'routes' || kind === 'triage' || kind === 'coverage') return h('div', { key: 'rows', className: 'ctx-table' }, [h('div', { key: 'hd', className: 'ctx-tr ctx-tr-head' }, [h('span', { key: 'a' }, t('route') + ' / ' + t('file')), h('span', { key: 'b' }, t('verdictLabel')), h('span', { key: 'c' }, t('score')), h('span', { key: 'd' })]), ...rows.map((row, i) => h('div', { key: 'r' + i, className: 'ctx-tr' }, [h('span', { key: 'a', className: 'ctx-tr-main' }, (row.method ? row.method + ' ' : '') + String(row.route || row.file || '—').slice(0, 110)), h('span', { key: 'b', className: 'ctx-muted' }, String(row.verdict || '').slice(0, 40)), h('span', { key: 'c', className: 'ctx-muted' }, row.score !== undefined ? String(row.score) : ''), row.line ? h('span', { key: 'd', className: 'ctx-muted ctx-code' }, ':' + row.line) : h('span', { key: 'd' })] ))]);
      return h('div', { key: 'rows', className: 'ctx-table' }, rows.map((row, i) => h('div', { key: 'r' + i, className: 'ctx-tr' }, [h('span', { key: 'a' }, Object.values(row).map((v) => String(v)).join(' · ').slice(0, 160)), h('span', { key: 'b' }), h('span', { key: 'c' }), h('span', { key: 'd' })] )));
    }
    function cardSummary(t, kind, meta) {
      const parts = [];
      if (kind === 'gate') { const blocked = (meta.blocks || 0) > 0; parts.push(h('div', { key: 'gate', className: 'ctx-jumbotron ' + (blocked ? 'ctx-block' : 'ctx-pass') }, [h('span', { key: 'l' }, blocked ? t('gateBlock') : t('gatePass')), h('span', { key: 'b', className: 'ctx-muted' }, t('gateBlocks', { count: meta.blocks || 0 }) + ' · ' + t('gateWarns', { count: meta.warns || 0 })), meta.exitCode !== undefined ? h('span', { key: 'e', className: 'ctx-pill' }, t('gateExit', { code: meta.exitCode })) : null])); }
      if (kind === 'coverage' || kind === 'triage' || kind === 'routes') { const nodes = metricNodes(t, meta); if (meta.files !== undefined) nodes.unshift(h('span', { key: 'files', className: 'ctx-metric' }, [h('b', { key: 'v' }, meta.files), h('span', { key: 'l' }, t('filesUnit'))])); if (nodes.length > 0) parts.push(h('div', { key: 'metrics', className: 'ctx-chipline' }, nodes)); if (meta.verdicts || meta.tiers) parts.push(h('div', { key: 'verdicts', className: 'ctx-chipline' }, verdictNodes(t, meta.verdicts || meta.tiers))); if (meta.blind && meta.blind.length > 0) parts.push(h('div', { key: 'blind', className: 'ctx-detail-head' }, meta.blind.map((b) => h('span', { key: b, className: 'ctx-pill ctx-pill-bad' }, String(b).slice(0, 50))))); }
      else if (kind === 'chains' || kind === 'dossier' || kind === 'payload' || kind === 'slice' || kind === 'scan' || kind === 'drift' || kind === 'surface' || kind === 'generic') { const nodes = metricNodes(t, meta); if (meta.tier) nodes.unshift(h('span', { key: 'tier', className: 'ctx-pill' }, 'tier ' + meta.tier)); if (meta.files !== undefined) nodes.unshift(h('span', { key: 'files', className: 'ctx-metric' }, [h('b', { key: 'v' }, meta.files), h('span', { key: 'l' }, 'files')])); if (meta.count !== undefined) nodes.unshift(h('span', { key: 'count', className: 'ctx-metric' }, [h('b', { key: 'v' }, meta.count), h('span', { key: 'l' }, t('itemsUnit'))])); if (meta.total !== undefined && kind !== 'scan') nodes.unshift(h('span', { key: 'total', className: 'ctx-metric' }, [h('b', { key: 'v' }, meta.total), h('span', { key: 'l' }, t('totalUnit'))])); if (nodes.length > 0) parts.push(h('div', { key: 'metrics', className: 'ctx-chipline' }, nodes)); if (meta.tiers) parts.push(h('div', { key: 'tiers', className: 'ctx-chipline' }, verdictNodes(t, meta.tiers))); if (meta.severities && meta.severities.length) parts.push(h('div', { key: 'sev', className: 'ctx-chipline' }, verdictNodes(t, meta.severities))); if (meta.types && meta.types.length) parts.push(h('div', { key: 'types', className: 'ctx-chipline' }, verdictNodes(t, meta.types))); }
      else if (kind === 'file') { const nodes = []; if (meta.lines !== undefined) nodes.push(h('span', { key: 'lines', className: 'ctx-metric' }, [h('b', { key: 'v' }, meta.lines), h('span', { key: 'l' }, 'lines')])); if (meta.lineStart !== undefined) nodes.push(h('span', { key: 'range', className: 'ctx-metric' }, t('linesRange', { start: meta.lineStart, end: meta.lineEnd || '…' }))); if (meta.path) nodes.push(h('code', { key: 'path', className: 'ctx-code ctx-tr-main' }, meta.path)); if (nodes.length) parts.push(h('div', { key: 'file', className: 'ctx-chipline' }, nodes)); }
      else if (kind === 'files') { if (meta.dir || meta.path) parts.push(h('div', { key: 'dir', className: 'ctx-detail-head' }, [h('code', { key: 'd', className: 'ctx-code' }, meta.path || meta.dir), h('span', { key: 'n', className: 'ctx-muted' }, meta.entries !== undefined ? meta.entries + ' entries' : '')])); }
      else if (kind === 'route' || kind === 'assert') { const nodes = metricNodes(t, meta); if (nodes.length > 0) parts.push(h('div', { key: 'metrics', className: 'ctx-chipline' }, nodes)); if (meta.count !== undefined && nodes.length === 0) parts.push(h('span', { key: 'count', className: 'ctx-muted' }, meta.count + ' items')); }
      const table = kind === 'file' || kind === 'files' || kind === 'write' ? null : rowNodes(t, meta, kind); if (table) parts.push(table);
      if (kind === 'chains' || kind === 'dossier') parts.push(h('p', { key: 'note', className: 'ctx-note' }, t('candidateNotice')));
      if (meta.level) parts.push(h('span', { key: 'level', className: 'ctx-pill ctx-muted' }, t('uncertainty', { level: meta.level.slice(0, 24) })));
      return parts;
    }
    /** Keyed tool.call.toolview row: specialized summary, expandable raw text. */
    function CtxAuditToolRow(props) {
      const safe = props && typeof props === 'object' ? props : {}; const t = makeTranslator(safe); const [expanded, setExpanded] = useState(false);
      const phase = safe.phase === 'preparing' || safe.phase === 'start' ? safe.phase : 'result'; const block = safe.block;
      const wireName = (block && block.call && block.call.name) || safe.toolName || (block && block.name) || 'ctx-audit';
      const short = String(wireName).replace(/^mcp__ctxaudit__/, '');
      const text = phase === 'result' ? toolResultText(block) : ''; const lines = text.length > 0 ? text.split(/\r?\n/) : [];
      const isError = phase === 'result' && Boolean(block && (block.isError || block.error || (block.value && block.value.isError)));
      let rawMeta = phase === 'result' ? normalizeMeta(block && block.meta) : undefined;
      if (rawMeta && phase === 'result' && !rawMeta.level) { try { const match = text.match(/\{[\s\S]*"uncertainty"[\s\S]*\}\s*$/); if (match) { const parsed = JSON.parse(match[0]); if (parsed && parsed.uncertainty && typeof parsed.uncertainty.level === 'string') rawMeta = { ...rawMeta, level: parsed.uncertainty.level.slice(0, 16) }; } } catch { /* raw is not JSON */ } }
      const meta = rawMeta || (phase === 'result' && !isError ? { v: 2, tool: short, kind: CARD_KINDS[short] || 'generic' } : undefined);
      const kind = kindOf(short, meta);
      const shownCount = expanded ? 300 : 4; const shown = lines.slice(0, shownCount); const omitted = lines.length - shown.length;
      const canExpand = lines.length > 4;
      const head = [h('span', { key: 'badge', className: 'ctx-badge' }, 'CTX-Audit'), h('span', { key: 'kind', className: 'ctx-kind' }, t(CARD_TITLE[kind] || 'cardGeneric')), h('code', { key: 'n', className: 'ctx-code ctx-muted' }, short)];
      if (phase === 'result') { head.push(h('span', { key: 'state', className: isError ? 'ctx-bad' : 'ctx-ok' }, isError ? t('phaseFailed') : t('phaseDone'))); if (lines.length > 0) head.push(h('span', { key: 'lines', className: 'ctx-muted' }, t('lines', { count: lines.length }))); if (canExpand) head.push(h('button', { key: 'toggle', type: 'button', className: 'ctx-btn', onClick: () => setExpanded((value) => !value) }, expanded ? t('collapse') : t('expand'))); }
      else head.push(h('span', { key: 'state', className: 'ctx-muted' }, phase === 'start' ? t('phaseStart') : t('phasePreparing')));
      const body = [];
      if (phase === 'result') {
        if (isError) body.push(h('div', { key: 'err', className: 'ctx-err' }, text || (block && block.error && block.error.code) || t('phaseFailed')));
        else if (meta) body.push(h('div', { key: 'summary', className: 'ctx-detail-head', 'data-ctx-audit-summary': kind }, cardSummary(t, kind, meta)));
        if (lines.length > 0) body.push(h('details', { key: 'raw', className: 'ctx-raw', open: isError && expanded ? true : undefined }, [h('summary', { key: 'sum', className: 'ctx-muted' }, t('rawOut')), h('div', { key: 'scroll', className: 'ctx-scroll', style: { maxHeight: expanded ? '360px' : '104px' } }, [h('pre', { key: 'pre', className: 'ctx-log' }, shown.join('\n')), omitted > 0 ? h('span', { key: 'more', className: 'ctx-muted' }, t('remaining', { count: omitted })) : null])]));
      }
      return h('div', { className: 'ctx-trow', 'data-ctx-audit-tool': short, 'data-ctx-audit-kind': kind, 'data-ctx-audit-state': isError ? 'error' : phase === 'result' ? 'done' : 'running' }, [h('style', { key: 'css' }, CSS), h('div', { key: 'h', className: 'ctx-trow-h' }, head), ...body]);
    }

    /* ── Registration ───────────────────────────────────────────────────── */
    const inject = ['slots', 'locale'];
    function apply(ctx) {
      const t = ctx.locale.bind(NS);
      ctx.effect(() => ctx.locale.register(NS, { en, zh }), 'dsh-ctx-audit: dictionaries');
      ctx.effect(() => ctx.slots.inject('settings.section', () => ctx.slots.register({ name: 'settings.section', id: SETTINGS_SLOT_ID, order: 70, label: () => t('nav'), locale: NS, inject: () => ({}) }, CtxAuditSettingsPage)), 'dsh-ctx-audit: settings page');
      ctx.effect(() => ctx.slots.inject('conversation.input.left', () => ctx.slots.register({ name: 'conversation.input.left', id: TARGET_SLOT_ID, locale: NS }, CtxTargetPicker)), 'dsh-ctx-audit: target picker');
      ctx.effect(() => ctx.slots.inject('tool.call.toolview', () => { const releases = []; for (const key of MCP_TOOL_KEYS) releases.push(ctx.slots.register({ name: 'tool.call.toolview', key, locale: NS }, CtxAuditToolRow)); return () => { while (releases.length > 0) { const release = releases.pop(); try { release && release(); } catch { /* already disposed */ } } }; }), 'dsh-ctx-audit: tool views');
    }
    exports.apply = apply; exports.inject = inject;
    exports.__internals = { NS, API, MCP_TOOL_NAMES, MCP_TOOL_KEYS, en, zh, format, makeTranslator, requestJson, api, shortPath, CARD_KINDS, CARD_TITLE, kindOf, CardRegistryHint: null, CtxAuditSettingsPage, CtxTargetPicker, CtxAuditToolRow, cardSummary, metricNodes, verdictNodes, rowNodes, toolResultText, normalizeMeta, targetCandidateList, joinDir };
    return module.exports;
  },
});
