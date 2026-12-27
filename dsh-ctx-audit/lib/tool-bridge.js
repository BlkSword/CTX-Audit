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

/**
 * Project a CTX engine result into a small, replay-stable tool/result.meta for
 * the browser card. Never copies code bodies or evidence text, only bounded UI
 * facts: headline, uncertainty level, a few counts and tier name.
 */
export function buildPresentationMeta(rawName, value) {
  const meta = { v: 1, tool: typeof rawName === 'string' ? rawName : String(rawName ?? ''), ok: value?.isError !== true };
  try {
    const first = firstTextBlock(value);
    const firstLine = first.split(/\r?\n/).map((line) => line.trim()).find((line) => line.length > 0);
    if (firstLine) meta.headline = boundedString(firstLine, 150);
    let payload;
    if (Array.isArray(value?.blocks)) {
      for (let i = value.blocks.length - 1; i >= 0; i -= 1) {
        const block = value.blocks[i];
        const parsed = block && block.type === 'text' ? parseJsonText(block.text) : undefined;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          if (parsed.data !== undefined || parsed.provenance !== undefined || parsed.uncertainty !== undefined) { payload = parsed; break; }
        }
      }
    }
    if (!payload) {
      const inline = parseJsonText(typeof value?.text === 'string' ? value.text : '');
      if (inline && typeof inline === 'object' && !Array.isArray(inline)) payload = inline;
    }
    if (payload && typeof payload === 'object') {
      const uncertainty = payload.uncertainty;
      if (uncertainty && typeof uncertainty.level === 'string') meta.level = boundedString(uncertainty.level, 16);
      const data = payload.data && typeof payload.data === 'object' && !Array.isArray(payload.data) ? payload.data : payload;
      if (typeof data.tier === 'string') meta.tier = boundedString(data.tier, 24);
      if (typeof data.files_indexed === 'number' && Number.isFinite(data.files_indexed)) meta.files = Math.max(0, Math.floor(data.files_indexed));
      if (typeof data.total === 'number' && Number.isFinite(data.total)) meta.total = Math.max(0, Math.floor(data.total));
      const arrays = [data.items, data.routes, data.chains, data.endpoints, data.leads];
      for (const value of arrays) if (Array.isArray(value) && meta.count === undefined) meta.count = value.length;
      if (Array.isArray(payload.provenance)) meta.sources = Math.min(payload.provenance.length, 999);
    }
    if (JSON.stringify(meta).length > 1500) {
      delete meta.headline;
      delete meta.tier;
      delete meta.level;
    }
  } catch {
    return { v: 1, tool: typeof rawName === 'string' ? rawName : '', ok: value?.isError !== true };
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
        presentationMeta: (_args, value) => buildPresentationMeta(tool.name, value),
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
