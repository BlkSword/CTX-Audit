/**
 * Bridge CTX-Audit MCP tools into native DSH tool definitions.
 *
 * The engine's MCP inputSchema is plain JSON Schema; DSH defineTool takes its
 * authoring DSL. We convert the portable subset and fall back to type:'json'
 * for anything unsupported, so one exotic node can never break the whole set.
 *
 * Adaptation detail: CTX tools accept an optional project_path argument for a
 * process that serves several repositories. In this plugin the target is
 * selected per conversation and enforced by the host bridge, so project_path
 * is not exposed to the model; the engine session itself is started in the
 * selected directory. Every definition closes over the raw MCP tool name.
 */
import { defineTool } from '@deepseek-ai/dsh-tools';
import { isWriteTool, publicToolName } from './tool-names.js';

const ANNOTATION_KEYS = ['description', 'title', 'default', 'examples'];
const HIDDEN_INPUT_KEYS = Object.freeze(['project_path']);

function withAnnotations(target, source) {
  for (const key of ANNOTATION_KEYS) if (source[key] !== undefined) target[key] = source[key];
  return target;
}

function isScalar(value) {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value);
}

/** Convert one JSON Schema node to a DSH ValueSchemaSpec (unsupported -> json). */
export function convertJsonSchemaToValueSpec(node) {
  if (node === undefined || node === null || typeof node !== 'object' || Array.isArray(node)) return { type: 'json' };
  const schema = node;
  if (Array.isArray(schema.oneOf)) {
    const branches = schema.oneOf.map(convertJsonSchemaToValueSpec);
    if (branches.length >= 2) return withAnnotations({ oneOf: branches }, schema);
    if (branches.length === 1) return branches[0];
    return { type: 'json' };
  }
  if (schema.const !== undefined) {
    if (typeof schema.const === 'string') return withAnnotations({ type: 'string', const: schema.const }, schema);
    if (typeof schema.const === 'number') return withAnnotations(Number.isInteger(schema.const) ? { type: 'integer', const: schema.const } : { type: 'number', const: schema.const }, schema);
    if (typeof schema.const === 'boolean') return withAnnotations({ type: 'boolean', const: schema.const }, schema);
    if (schema.const === null) return withAnnotations({ type: 'null', const: null }, schema);
    return { type: 'json' };
  }
  const type = typeof schema.type === 'string' ? schema.type : undefined;
  if (type === 'string' || type === 'number' || type === 'integer' || type === 'boolean' || type === 'null') {
    const spec = { type };
    if (Array.isArray(schema.enum)) {
      const allowed = schema.enum.filter(isScalar);
      const homogeneous = allowed.every((entry) => type === 'null' ? entry === null : typeof entry === type || (type === 'integer' && typeof entry === 'number' && Number.isInteger(entry)));
      if (allowed.length === schema.enum.length && homogeneous) spec.enum = allowed;
    }
    return withAnnotations(spec, schema);
  }
  if (type === 'array') {
    const spec = { type: 'array' };
    if (schema.items !== undefined) spec.items = convertJsonSchemaToValueSpec(schema.items);
    return withAnnotations(spec, schema);
  }
  if (type === 'object' || (type === undefined && (schema.properties !== undefined || schema.required !== undefined))) {
    const required = Array.isArray(schema.required) ? schema.required.filter((entry) => typeof entry === 'string') : [];
    const properties = {};
    const declared = schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties) ? schema.properties : {};
    for (const [key, child] of Object.entries(declared)) {
      const converted = convertJsonSchemaToValueSpec(child);
      properties[key] = required.includes(key) ? { ...converted, required: true } : converted;
    }
    return withAnnotations({ type: 'object', properties, additionalProperties: schema.additionalProperties !== false }, schema);
  }
  return { type: 'json' };
}

/** Per-property parameter spec for defineTool. Hidden keys are removed from the schema. */
export function buildParameterSpec(inputSchema, options = {}) {
  if (!inputSchema || typeof inputSchema !== 'object' || Array.isArray(inputSchema)) return {};
  const converted = convertJsonSchemaToValueSpec(inputSchema);
  if (converted.type !== 'object' || !converted.properties || typeof converted.properties !== 'object') return {};
  const hidden = new Set(Array.isArray(options.omitKeys) ? options.omitKeys : HIDDEN_INPUT_KEYS);
  const properties = {};
  for (const [key, value] of Object.entries(converted.properties)) if (!hidden.has(key)) properties[key] = value;
  return properties;
}

/** Canonical output schema for every bridged tool. */
export const CALL_RESULT_OUTPUT_SCHEMA = Object.freeze({
  type: 'object',
  properties: {
    text: { type: 'string', description: 'Text projection of the CTX-Audit engine result.', required: true },
    blocks: { type: 'array', description: 'Raw MCP content blocks returned by the engine.', items: { type: 'json' }, required: true },
    isError: { type: 'boolean', description: 'Whether the engine flagged the result as an error.', required: true },
  },
  additionalProperties: false,
});

/** Bound a model-facing text result, keeping head and tail and naming the omission. */
export function capText(text, maxChars = 0) {
  const value = typeof text === 'string' ? text : String(text ?? '');
  if (!(Number.isFinite(maxChars) && maxChars > 0) || value.length <= maxChars) return value;
  const markerReserve = 128;
  if (maxChars <= markerReserve + 80) return value.slice(0, Math.max(1, maxChars - 1)) + '…';
  const head = Math.floor((maxChars - markerReserve) * 0.6);
  const tail = Math.max(1, maxChars - markerReserve - head);
  const omitted = value.length - head - tail;
  return value.slice(0, head) + `\n…[truncated ${omitted} chars; raise maxResultChars in ctx-audit config to see more]…\n` + value.slice(value.length - tail);
}

export function renderCallResult(value, maxChars = 0) {
  const text = capText(typeof value?.text === 'string' ? value.text : '', maxChars);
  return [{ type: 'text', text: text.length > 0 ? text : '(CTX-Audit returned no content)' }];
}

function boundedString(raw, maxChars) {
  if (typeof raw !== 'string') return undefined;
  const clean = raw.replace(/\s+/g, ' ').trim();
  if (!clean) return undefined;
  return clean.length > maxChars ? clean.slice(0, maxChars - 1) + '…' : clean;
}

/**
 * DSH validates presentationMeta as lossless JSON before it reaches the UI.
 * Projection code can legitimately produce `undefined` for optional numeric
 * fields (for example `lineStart`/`lineEnd` on read_file without a range).
 * Drop those optional keys instead of allowing real DSH validation to fail.
 */
export function losslessPresentationMeta(meta) {
  const visit = (value) => {
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
    if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
    if (Array.isArray(value)) return value.map(visit).filter((entry) => entry !== undefined);
    if (typeof value === 'object') {
      const result = {};
      for (const [key, child] of Object.entries(value)) {
        const clean = visit(child);
        if (clean !== undefined) result[key] = clean;
      }
      return result;
    }
    return undefined;
  };
  return visit(meta) ?? {};
}

function parseJsonText(text) {
  if (typeof text !== 'string' || text.length === 0 || text.length > 1_000_000) return undefined;
  try { return JSON.parse(text); } catch { return undefined; }
}

function firstTextBlock(value) {
  if (Array.isArray(value?.blocks)) {
    for (const block of value.blocks) if (block && block.type === 'text' && typeof block.text === 'string' && block.text.trim()) return block.text;
  }
  return typeof value?.text === 'string' ? value.text : '';
}

const META_KINDS = Object.freeze({
  coverage_summary: 'coverage', coverage_triage: 'triage', audit_brief: 'coverage', audit_workflow: 'coverage', autopilot: 'coverage',
  get_project_routes: 'routes', explain_route: 'route', assert_verdict: 'assert', get_framework_context: 'routes',
  candidate_chains: 'chains', chain_dossier: 'dossier', assert_chain_step: 'assert', trace_vulnerability_chain: 'chains',
  pr_drift_gate: 'gate', drift_signals: 'drift', scan_code: 'scan', template_sinks: 'surface', authz_candidates: 'surface',
  slice_backward: 'slice', slice_between: 'slice', can_reach: 'slice', trace_params: 'slice',
  payload_viability: 'payload', verify_payload: 'payload', poc_package: 'payload', harness_skeleton: 'payload',
  read_file: 'file', list_files: 'files', report_finding: 'write', finish_analysis: 'write',
  get_project_index: 'index', get_symbol_definition: 'symbol', get_symbol_references: 'symbol', get_call_hierarchy: 'slice', get_dataflow_path: 'slice', get_incremental_status: 'index', get_security_baseline: 'coverage',
});
export function presentationKind(rawName) { return META_KINDS[String(rawName ?? '')] ?? 'generic'; }
const textArg = (args, key, max = 160) => boundedString(args && typeof args === 'object' ? args[key] : undefined, max);
const num = (value, max = 1e12) => typeof value === 'number' && Number.isFinite(value) ? Math.max(0, Math.min(max, Math.floor(value))) : undefined;
const capString = (v, max) => boundedString(v, max);
function compactMetrics(entries, max = 8) {
  const out = [];
  for (const [label, raw] of entries) {
    if (out.length >= max) break;
    const value = typeof raw === 'number' && Number.isFinite(raw) ? Math.max(0, Math.min(1e12, Math.round(raw))) : (typeof raw === 'string' && raw.trim() ? raw.trim().slice(0, 80) : undefined);
    if (value !== undefined) out.push([String(label).slice(0, 40), value]);
  }
  return out;
}
function verdictCounts(obj, max = 8) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return [];
  return Object.entries(obj).filter(([, v]) => typeof v === 'number' && Number.isFinite(v)).slice(0, max).map(([k, v]) => [k.slice(0, 42), Math.max(0, Math.floor(v))]);
}

/**
 * Project one CTX engine result into a bounded, replay-stable tool/result.meta
 * for the browser's specialized cards. Copy only counts, short identifiers and
 * bounded preview rows — never code bodies, evidence prose, secrets or raw
 * args. The raw result stays in the persisted content; this is presentation.
 */
export function buildPresentationMeta(rawName, value, args) {
  const name = typeof rawName === 'string' ? rawName : String(rawName ?? '');
  const meta = { v: 2, tool: name, kind: presentationKind(name), ok: value?.isError !== true };
  try {
    const first = firstTextBlock(value);
    const firstLine = first.split(/\r?\n/).map((line) => line.trim()).find((line) => line.length > 0);
    if (firstLine) meta.headline = boundedString(firstLine, 150);
    let payload;
    if (Array.isArray(value?.blocks)) {
      for (let i = value.blocks.length - 1; i >= 0; i -= 1) {
        const block = value.blocks[i];
        const parsed = block && block.type === 'text' ? parseJsonText(block.text) : undefined;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && (parsed.data !== undefined || parsed.provenance !== undefined || parsed.uncertainty !== undefined)) { payload = parsed; break; }
      }
    }
    if (!payload) { const inline = parseJsonText(typeof value?.text === 'string' ? value.text : ''); if (inline && typeof inline === 'object' && !Array.isArray(inline)) payload = inline; }
    const fileArg = textArg(args, 'file_path') ?? textArg(args, 'file');
    const pathArg = textArg(args, 'path');
    if (fileArg) meta.path = fileArg;
    if (pathArg) meta.dir = pathArg;
    if (meta.kind === 'file') {
      const content = first;
      const slices = content.match(/内容:\n([\s\S]*)$/);
      meta.lines = Math.min(100000, (slices ? slices[1] : content).split(/\r?\n/).length);
      meta.lineStart = num(args?.start_line, 1e8); meta.lineEnd = num(args?.end_line, 1e8);
      return losslessPresentationMeta(meta);
    }
    if (meta.kind === 'files') {
      if (pathArg) meta.path = pathArg;
      meta.entries = Math.min(5000, first.split(/\r?\n/).filter((line) => /^\[(FILE|DIR|OTHER)\]|^\s*\S/.test(line) && line.trim().length > 0).length);
      return meta;
    }
    if (meta.kind === 'write') return meta;
    if (!payload || typeof payload !== 'object') return meta;
    const uncertainty = payload.uncertainty;
    if (uncertainty && typeof uncertainty.level === 'string') meta.level = boundedString(uncertainty.level, 16);
    if (Array.isArray(payload.provenance)) meta.sources = Math.min(payload.provenance.length, 999);
    const data = payload.data && typeof payload.data === 'object' && !Array.isArray(payload.data) ? payload.data : payload;
    if (typeof data.total === 'number' && Number.isFinite(data.total)) meta.total = Math.max(0, Math.min(1e12, Math.floor(data.total)));
    if (typeof data.total_candidates === 'number' && Number.isFinite(data.total_candidates)) meta.total = Math.max(0, Math.min(1e12, Math.floor(data.total_candidates)));
    if (meta.count === undefined) for (const list of [data.items, data.routes, data.chains, data.findings, data.endpoints, data.candidates]) if (Array.isArray(list)) { meta.count = Math.min(list.length, 1e9); break; }
    if (typeof payload.data?.files_indexed === 'number' && Number.isFinite(payload.data.files_indexed)) meta.files = Math.max(0, Math.min(1e12, Math.floor(payload.data.files_indexed)));
    const cov = data.coverage && typeof data.coverage === 'object' && !Array.isArray(data.coverage) ? data.coverage : undefined;
    let metrics = [];
    const rows = [];
    if (meta.kind === 'coverage' || meta.kind === 'triage' || meta.kind === 'routes') {
      if (cov) metrics = compactMetrics([
        ['method routes', num(cov.method_routes)], ['uncovered', num(cov.uncovered)], ['covered', num(cov.covered_method_routes ?? cov.covered)], ['annotated', num(cov.annotation_covered)],
        ['unmodelled files', num(cov.unmodelled_route_files)], ['dynamic', num(cov.dynamic_endpoint_registrations)],
      ]);
      if (num(data.files_indexed) !== undefined) meta.files = num(data.files_indexed);
      if (num(data.worklist_size) !== undefined) metrics.push(['worklist', num(data.worklist_size)]);
      if (Array.isArray(data.blindness)) meta.blind = data.blindness.slice(0, 6).map((v) => String(v).slice(0, 48));
      if (data.total_hits && typeof data.total_hits === 'object' && !Array.isArray(data.total_hits)) metrics.push(['total routes', num(data.total_hits.routes)], ['method routes', num(data.total_hits.method_routes)], ['class declarations', num(data.total_hits.class_declarations)]);

      if (data.route_extraction) metrics.push(['extraction', String(data.route_extraction).slice(0, 40)]);
      const list = Array.isArray(data.items) ? data.items : Array.isArray(data.routes) ? data.routes : undefined;
      if (list) { meta.count = list.length; for (const item of list.slice(0, 5)) if (item && typeof item === 'object') rows.push({ route: boundedString(item.route ?? item.file, 90), method: boundedString(item.http_method ?? item.method, 10), verdict: boundedString(item.verdict ?? item.global_coverage, 30), score: num(item.score, 1e6), file: boundedString(item.file, 80), line: num(item.line, 1e8) }); }
      if (num(data.total) !== undefined) { meta.total = num(data.total); metrics.push(['total', num(data.total)]); }
      if (num(data.returned) !== undefined) metrics.push(['returned', num(data.returned)]);
      if (data.tier && typeof data.tier === 'string') meta.tier = boundedString(data.tier, 24);
      if (data.by_verdict || (cov && cov.by_verdict)) meta.verdicts = verdictCounts(data.by_verdict ?? cov.by_verdict, 8);
    } else if (meta.kind === 'route' || meta.kind === 'assert') {
      if (data.route) metrics.push(['route', String(data.route).slice(0, 80)]); if (data.method) metrics.push(['method', String(data.method).slice(0, 12)]); if (data.verdict) metrics.push(['verdict', String(data.verdict).slice(0, 30)]); if (data.asserted_verdict) metrics.push(['asserted', String(data.asserted_verdict).slice(0, 30)]); if (data.pass !== undefined) metrics.push(['pass', data.pass ? 'yes' : 'no']); if (data.file) metrics.push(['file', String(data.file).slice(0, 100)]);
      if (Array.isArray(data.protected_by)) rows.push({ reason: boundedString(data.protected_by.join(' · '), 120) });
    } else if (meta.kind === 'chains' || meta.kind === 'dossier') {
      const chains = Array.isArray(data.chains) ? data.chains : (data.chain && typeof data.chain === 'object' ? [data.chain] : (typeof data.chain_id === 'string' ? [data] : []));
      if (data.funnel && typeof data.funnel === 'object' && data.funnel.by_tier) meta.tiers = verdictCounts(data.funnel.by_tier, 4);
      if (num(data.files_indexed) !== undefined) meta.files = num(data.files_indexed);
      if (Array.isArray(chains)) { meta.count = chains.length; for (const chain of chains.slice(0, 5)) { const c = chain && typeof chain === 'object' ? chain : {}; const sink = c.sink && typeof c.sink === 'object' ? c.sink : {}; rows.push({ id: boundedString(c.chain_id ?? c.id, 60), sink: boundedString(sink.kind ?? sink.file ?? c.sink, 70), tier: boundedString(c.evidence?.tier ?? c.tier, 24), steps: num(c.steps_total ?? c.steps?.length, 1e5), confirms: c.confirmed_by_engine === true ? 1 : 0 }); } }
      if (rows.length === 1) { const one = chains[0]; const ev = one?.evidence || {}; meta.tier = boundedString(ev.tier ?? one?.tier, 24); if (ev.confirmed_by_engine !== undefined) meta.confirmed = ev.confirmed_by_engine === true; if (Array.isArray(ev.blocking_guards)) metrics.push(['blocking guards', num(ev.blocking_guards.length)]); if (Array.isArray(ev.direct_guards)) metrics.push(['direct guards', num(ev.direct_guards.length)]); if (Array.isArray(one?.steps)) metrics.push(['steps', num(one.steps.length)]); if (ev.entry_auth) metrics.push(['entry auth', String(ev.entry_auth).slice(0, 30)]); }
      if (meta.kind === 'chains') { if (num(data.funnel?.returned) !== undefined) meta.total = num(data.funnel.returned); if (Array.isArray(data.confirmation_summary?.chains)) metrics.push(['reviewed', num(data.confirmation_summary.chains.length)]); }
    } else if (meta.kind === 'gate') {
      const gate = data.summary && typeof data.summary === 'object' ? data.summary : data;
      if (num(gate.blocks) !== undefined) meta.blocks = num(gate.blocks); if (num(gate.warns) !== undefined) meta.warns = num(gate.warns); if (num(gate.infos) !== undefined) meta.infos = num(gate.infos); if (num(gate.waived) !== undefined) meta.waived = num(gate.waived);
      if (num(gate.exit_code) !== undefined) meta.exitCode = num(gate.exit_code);
      meta.decision = (num(gate.blocks) ?? 0) > 0 ? 'block' : 'pass';
      if (Array.isArray(data.verdicts)) { meta.count = data.verdicts.length; for (const v of data.verdicts.slice(0, 6)) rows.push({ severity: boundedString(v.severity, 16), kind: boundedString(v.kind, 40), route: boundedString(v.route ?? v.file, 90) }); }
      if (data.required_checks) {}
    } else if (meta.kind === 'scan' || meta.kind === 'drift') {
      for (const key of ['total', 'after_severity_filter', 'returned', 'preview_limit', 'previewed', 'taint_confirmed']) { const n = num(data[key]); if (n !== undefined) metrics.push([key.replace(/_/g, ' '), n]); }
      if (meta.kind === 'scan') { if (num(data.total) !== undefined) meta.total = num(data.total); if (num(data.returned) !== undefined) meta.count = num(data.returned); meta.severities = verdictCounts(data.by_severity, 6); meta.types = verdictCounts(data.by_type, 6); const list = Array.isArray(data.findings) ? data.findings : []; for (const f of list.slice(0, 5)) rows.push({ severity: boundedString(f.severity, 16), vuln_type: boundedString(f.vuln_type ?? f.type, 38), rule: boundedString(f.rule, 32), file: boundedString(f.file ?? f.file_path, 80), line: num(f.line ?? f.line_start, 1e8), confirmed: f.taint_confirmed === true ? 1 : 0 }); }
      else if (data.counts && typeof data.counts === 'object') { meta.counts = verdictCounts(data.counts, 6); }
      if (data.by_verdict) meta.verdicts = verdictCounts(data.by_verdict, 8);
      if (Array.isArray(data.items)) meta.count = Math.min(data.items.length, 9999);
    } else if (meta.kind === 'surface') {
      for (const key of ['total', 'returned', 'total_candidates', 'truncated_at_limit', 'files_indexed']) { const n = num(data[key]); if (n !== undefined) metrics.push([key.replace(/_/g, ' '), n]); }
      if (num(data.files_indexed) !== undefined) meta.files = num(data.files_indexed);
      let surfaceList; for (const key of ['candidates', 'items', 'leads', 'sinks']) if (Array.isArray(data[key])) { surfaceList = data[key]; break; }
      if (surfaceList) { meta.count = surfaceList.length; for (const item of surfaceList.slice(0, 5)) if (item && typeof item === 'object') rows.push({ file: boundedString(item.file ?? item.file_path, 90), line: num(item.line ?? item.line_start, 1e8), route: boundedString(item.route ?? item.endpoint, 80), vuln_type: boundedString(item.vuln_type ?? item.kind ?? item.type ?? item.rule, 60), severity: boundedString(item.severity ?? item.level, 24) }); }
      if (data.counts && typeof data.counts === 'object') meta.counts = verdictCounts(data.counts, 6);
    } else if (meta.kind === 'slice') {
      if (typeof data.tier === 'string') meta.tier = boundedString(data.tier, 24);
      if (data.file) meta.path = boundedString(data.file, 160); if (data.symbol || data.function) meta.symbol = boundedString(data.symbol ?? data.function, 80);
      if (data.window && typeof data.window === 'object') { meta.lineStart = num(data.window.start_line, 1e8); meta.lineEnd = num(data.window.end_line, 1e8); } if (data.line) meta.line = num(data.line, 1e8);
      if (Array.isArray(data.snippets)) metrics.push(['snippets', num(data.snippets.length)]); if (Array.isArray(data.reachability?.path ?? data.path)) metrics.push(['path nodes', num((data.reachability?.path ?? data.path).length)]);
      if (num(data.steps) !== undefined) metrics.push(['steps', num(data.steps)]); if (num(data.lines) !== undefined) meta.lines = num(data.lines);
      if (data.decision_facts) metrics.push(['decision facts', 'included']);
    } else {
      for (const key of ['files_indexed', 'symbols', 'total', 'returned', 'count', 'candidates', 'blocking', 'confirmed', 'truncated_at_limit']) { const n = num(data[key]); if (n !== undefined) metrics.push([key.replace(/_/g, ' '), n]); }
      if (num(data.files_indexed) !== undefined) meta.files = num(data.files_indexed);
      if (Array.isArray(data.items)) meta.count = Math.min(data.items.length, 9999);
      if (data.tier && typeof data.tier === 'string') meta.tier = boundedString(data.tier, 24);
      if (data.verdict && typeof data.verdict === 'object') metrics.push(...compactMetrics(Object.entries(data.verdict).filter(([, v]) => typeof v === 'number' || typeof v === 'string').slice(0, 4), 4));
    }
    if (metrics.length > 0) meta.metrics = metrics.slice(0, 8);
    if (rows.length > 0) meta.rows = rows.slice(0, 6);
    if (JSON.stringify(meta).length > 2200) {
      delete meta.headline; delete meta.rows; delete meta.types; delete meta.sources; delete meta.metrics;
      if (JSON.stringify(meta).length > 2200) { delete meta.tiers; delete meta.verdicts; delete meta.severities; delete meta.blind; }
    }
  } catch {
    return { v: 2, tool: name, kind: presentationKind(name), ok: value?.isError !== true };
  }
  return meta;
}

/** Human card title; column-free and bounded, useful with no screen reader context. */
export function humanToolLabel(rawName) {
  return String(rawName ?? '').replace(/^mcp__[A-Za-z0-9_]+__/, '').replace(/_/g, ' ');
}

const TITLE_ARG_KEYS = ['file', 'path', 'route', 'url', 'file_path', 'line', 'symbol', 'chain', 'id', 'query'];
export function presentCallTitle(rawName, args) {
  const record = args && typeof args === 'object' ? args : {};
  const label = `CTX-Audit · ${humanToolLabel(rawName)}`;
  for (const key of TITLE_ARG_KEYS) {
    const value = record[key];
    const text = typeof value === 'string' || typeof value === 'number' ? String(value).trim() : '';
    if (text.length > 0) return `${label}: ${text.slice(0, 70)}`;
  }
  return label;
}

export function describeTool(tool) {
  const summary = typeof tool.description === 'string' && tool.description.trim().length > 0
    ? tool.description.trim()
    : `CTX-Audit engine tool "${tool.name}"`;
  return summary.includes(tool.name) ? summary : `${summary}\n(CTX-Audit engine tool: ${tool.name})`;
}

function describeFailure(error) {
  const message = error instanceof Error ? error.message : String(error);
  const line = message.split(/\r?\n/).find((value) => value.trim()) ?? 'CTX-Audit engine call failed';
  return line.slice(0, 500);
}

/**
 * Build native definitions for one engine tools/list generation.
 * Any invalid duplicate or defineTool failure rejects the whole generation; the
 * host then publishes nothing instead of a misleading partial surface.
 */
export function buildToolDefinitions(options) {
  const { tools, serverName, callTool, toolCallTimeoutMs } = options;
  const maxResultChars = options.maxResultChars ?? 0;
  const deferred = options.deferLoading === true;
  const log = typeof options.log === 'function' ? options.log : () => {};
  const built = [];
  const seen = new Set();
  for (const tool of Array.isArray(tools) ? tools : []) {
    if (!tool || typeof tool.name !== 'string' || tool.name.length === 0) continue;
    if (tool.execution?.taskSupport === 'required') {
      log(`ctx-audit: skipping tool ${tool.name}: task-based execution is not supported`);
      continue;
    }
    const publicName = publicToolName(serverName, tool.name);
    if (seen.has(publicName)) throw new Error(`ctx-audit: engine listed tool "${tool.name}" twice (public name ${publicName})`);
    seen.add(publicName);
    const readOnly = !isWriteTool(tool.name);
    const description = describeTool(tool);
    const definition = defineTool({
      name: publicName,
      description,
      parameters: buildParameterSpec(tool.inputSchema),
      output: {
        schema: CALL_RESULT_OUTPUT_SCHEMA,
        render: (_args, value) => renderCallResult(value, maxResultChars),
        presentationMeta: (args, value) => losslessPresentationMeta(buildPresentationMeta(tool.name, value, args)),
      },
      timeoutMs: toolCallTimeoutMs,
      isConcurrencySafe: () => readOnly,
      presentCall: (args) => ({ card: 'generic', kind: readOnly ? 'read' : 'edit', title: presentCallTitle(tool.name, args) }),
      ...(deferred ? { deferLoading: true } : {}),
      execute: async (args, exec) => {
        const value = await callTool(tool.name, args, { signal: exec.signal, exec });
        if (!value || typeof value.text !== 'string') throw new Error(`CTX-Audit tool ${tool.name} returned an invalid result`);
        if (value.isError) throw new Error(value.text.length > 0 ? value.text : `CTX-Audit tool ${tool.name} reported an error`);
        return { text: value.text, blocks: Array.isArray(value.blocks) ? value.blocks : [], isError: false };
      },
    });
    built.push({ publicName, rawName: tool.name, definition, description, readOnly, isWrite: !readOnly });
  }
  return built;
}
