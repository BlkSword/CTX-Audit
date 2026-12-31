/**
 * CTX-Audit native adapter for DeepSeek Harness.
 *
 * The host discovers a local ctx-audit executable only on explicit manual
 * connect. It owns the MCP subprocess pool and
 * publishes immutable tool generations to the CTX-Audit Auditor preset's
 * scoped companion. A single owner-managed workspace is editable in
 * Settings → CTX-Audit (and /ctx-audit workspace); no composer picker, no
 * per-session scope store and no automatic connection exist.
 */
import z from '@deepseek-ai/schemastery';
import { homedir } from 'node:os';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { join, resolve, isAbsolute } from 'node:path';
import { discoverEngine, engineVersion, EnginePool } from './engine.js';
import { SERVER_NAME_PATTERN, isWriteTool } from './tool-names.js';
import { createToolFilter } from './tool-filter.js';
import { createWritePolicy } from './tool-policy.js';
import { normalizeTarget, normalizeAllowedRoots, isTargetAllowed } from './scope.js';
import { RuntimeSettingsStore } from './settings.js';
import { createToolGeneration } from './hub.js';
import { buildToolDefinitions } from './tool-bridge.js';
import { parseCtxAuditCommand, USAGE } from './command.js';
import { buildPromptText } from './prompt.js';
import { PACKAGE_NAME, VERSION, DEFAULT_SERVER_NAME } from './version.js';

export const name = 'ctx-audit';
export const inject = [];
export { VERSION, PACKAGE_NAME };

/** Validated profile configuration (profile patch also carries the defaults). */
export const Config = z.object({
  /** Explicit ctx-audit binary path; empty = CTX_AUDIT_MCP_CMD / CTX_AUDIT_BIN / Cargo target / PATH. */
  enginePath: z.string().default(''),
  /** Initial workspace; editable in Settings → CTX-Audit. Empty = process.cwd() at apply. */
  workspace: z.string().default(''),
  /** Only directories inside these roots may be used; empty = any existing directory. */
  allowedRoots: z.array(z.string()).default([]),
  /** Tool namespace segment: mcp__<serverName>__<raw>. */
  serverName: z.string().pattern(SERVER_NAME_PATTERN).default(DEFAULT_SERVER_NAME),
  /** Audit preset default: launch mcp --read-only and never publish write tools. */
  readOnly: z.boolean().default(true),
  /** off | dangerous | all; only matters when readOnly is false. */
  writeApproval: z.union(['off', 'dangerous', 'all']).default('off'),
  /** Hide tools from the model; public or raw name, * wildcard. */
  disabledTools: z.array(z.string()).default([]),
  /** Upper bound on published tools; 0 = unlimited. */
  maxTools: z.number().step(1).min(0).default(64),
  /** Include the seven legacy fine-grained CTX tools. */
  legacyTools: z.boolean().default(false),
  /** Per-tool engine deadline in milliseconds. */
  toolCallTimeoutMs: z.number().step(1).min(1000).default(600000),
  /** Maximum characters of a tool result returned to the model; 0 = unlimited. */
  maxResultChars: z.number().step(1).min(0).default(0),
  /** Warm engine sessions kept at once. */
  maxEngineProcesses: z.number().step(1).min(1).default(4),
  /** Publish tools with defer_loading when the route supports it. */
  deferToolLoading: z.boolean().default(false),
  /** Inject the CTX-Audit policy paragraph into the audit-preset system prompt. */
  promptSection: z.boolean().default(true),
  /** Register the bundled auditor skill inside the audit preset scope. */
  publishSkills: z.boolean().default(true),
  /** Private state dir (runtime settings); empty = <DSH_HOME>/ctx-audit. */
  stateDir: z.string().default(''),
});

function homeStateDir() {
  return join(process.env.DSH_HOME || join(homedir(), '.dsh'), 'ctx-audit');
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(payload));
}

async function readJsonBody(req, maxBytes = 64 * 1024) {
  if (req.body !== undefined) return req.body;
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > maxBytes) throw new Error('request body is too large');
    chunks.push(buffer);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (text.length === 0) return {};
  const value = JSON.parse(text);
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('JSON object body is required');
  return value;
}

function samePath(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return a === b;
  return a === b || (process.platform === 'win32' && a.toLowerCase() === b.toLowerCase());
}

/**
 * Host plugin entry.
 * @param {any} ctx Cordis context for this plugin fiber.
 * @param {ReturnType<typeof Config>} config resolved configuration.
 */
export async function apply(ctx, config, runtime = {}) {
  const findEngine = runtime.discoverEngine ?? discoverEngine;
  const readVersion = runtime.engineVersion ?? engineVersion;
  const makePool = runtime.createPool ?? ((options) => new EnginePool(options));
  const info = (message) => ctx.logger?.info?.(message);
  const warn = (message) => ctx.logger?.warn?.(message);
  const configuredWorkspace = resolve(config.workspace?.trim() ? config.workspace.trim() : process.cwd());
  const stateDir = resolve(config.stateDir?.trim() ? config.stateDir.trim() : homeStateDir());
  const writePolicy = createWritePolicy({ readOnly: config.readOnly, writeApproval: config.writeApproval });
  const disabledMatcher = createToolFilter(config.disabledTools);
  // allowedRoots are static admin policy, anchored at the profile workspace.
  const allowedRoots = normalizeAllowedRoots(config.allowedRoots, configuredWorkspace);
  const isAllowedTarget = (target) => isTargetAllowed(target, allowedRoots);
  const settingsStore = new RuntimeSettingsStore(join(stateDir, 'host-settings.json'), {
    workspace: configuredWorkspace,
    enginePath: config.enginePath?.trim() ?? '',
  });
  await settingsStore.load();
  let workspace = normalizeTarget(settingsStore.snapshot.workspace) || normalizeTarget(configuredWorkspace) || configuredWorkspace;
  if (!isAllowedTarget(workspace)) workspace = allowedRoots[0] || configuredWorkspace;
  let engineSetting = settingsStore.snapshot.enginePath ?? '';
  const generation = createToolGeneration();
  // Cordis service getters throw for undeclared optional services; read them defensively.
  const getService = (serviceName) => { try { return typeof ctx.get === 'function' ? ctx.get(serviceName) : undefined; } catch { return undefined; } };

  let disposed = false;
  let pool = null;
  let discovery = { path: null, source: 'none' };
  let versionLine = null;
  let lastError = null;
  let lastSync = null;
  let connected = false;
  let serverInfo = null;
  let protocolVersion = null;
  let published = [];
  let syncPromise = null;
  let operation = Promise.resolve();
  let skillNames = config.publishSkills !== false ? ['ctx-audit-auditor'] : [];

  function serialized(task) {
    const result = operation.then(task, task);
    operation = result.then(() => undefined, () => undefined);
    return result;
  }

  function clearTools() {
    published = [];
    generation.publish([]);
  }

  function statusSnapshot() {
    return {
      ok: true,
      packageName: PACKAGE_NAME,
      version: VERSION,
      connected,
      connecting: syncPromise !== null,
      manualConnect: true,
      engine: {
        path: discovery.path ?? null,
        source: discovery.source ?? 'none',
        note: discovery.note ?? null,
        version: versionLine,
        serverInfo,
        protocolVersion,
      },
      workspace,
      configuredWorkspace,
      configuredEnginePath: config.enginePath ?? '',
      settings: { workspace: settingsStore.snapshot.workspace, enginePath: engineSetting },
      allowedRoots,
      presetOnly: true,
      policy: { readOnly: config.readOnly, writeApproval: config.writeApproval, legacyTools: config.legacyTools, disabledTools: config.disabledTools, maxTools: config.maxTools },
      toolCount: published.length,
      tools: published.map((tool) => ({ publicName: tool.publicName, rawName: tool.rawName, description: tool.description, readOnly: tool.readOnly, write: tool.isWrite })),
      lastSync,
      lastError,
      skills: skillNames,
      command: '/ctx-audit',
      stateDir,
    };
  }

  /** Every native CTX tool is bound to the one editable, owner-managed workspace. */
  async function resolveTargetFromAgent(agent) {
    const header = agent?.session?.header && typeof agent.session.header === 'object' ? agent.session.header : {};
    return {
      sessionId: typeof agent?.id === 'string' ? agent.id : (typeof header.id === 'string' ? header.id : ''),
      target: workspace,
      source: 'workspace',
      viaSessionId: null,
      parentChain: [],
      sessionCwd: normalizeTarget(header.cwd),
    };
  }

  async function executePublished(rawName, args, options = {}) {
    const entry = published.find((tool) => tool.rawName === rawName || tool.publicName === rawName);
    if (!entry) throw new Error(`CTX-Audit tool "${rawName}" is not connected in this session. Use the Connect button in Settings → CTX-Audit or run /ctx-audit connect.`);
    if (config.readOnly && entry.isWrite) throw new Error(`CTX-Audit is in read-only mode; "${entry.publicName}" is not available.`);
    if (!pool || !connected) throw new Error('CTX-Audit engine is not connected. Use the Connect button in Settings → CTX-Audit or run /ctx-audit connect.');
    const resolved = await resolveTargetFromAgent(options.agent);
    if (!resolved.target) throw new Error('CTX-Audit: no active workspace directory');
    const lease = await pool.acquire(resolved.target, { legacy: config.legacyTools });
    try {
      const input = { ...(args && typeof args === 'object' && !Array.isArray(args) ? args : {}), project_path: resolved.target };
      const result = await lease.session.callTool(entry.rawName, input, { signal: options.signal, timeoutMs: config.toolCallTimeoutMs });
      return { text: result.text, blocks: result.content, isError: result.isError === true };
    } finally {
      lease.release();
    }
  }

  function choosePublished(built) {
    let candidates = built;
    if (config.readOnly) candidates = candidates.filter((tool) => tool.isWrite !== true);
    candidates = candidates.filter((tool) => !disabledMatcher({ publicName: tool.publicName, rawName: tool.rawName }));
    if (config.maxTools > 0) candidates = candidates.slice(0, config.maxTools);
    return candidates;
  }

  async function doDisconnect() {
    clearTools();
    connected = false;
    serverInfo = null; protocolVersion = null; discovery = { path: null, source: 'none' }; versionLine = null;
    const current = pool; pool = null;
    if (current) await current.closeAll().catch(() => {});
    lastError = null; lastSync = new Date().toISOString();
    return statusSnapshot();
  }

  async function disconnect(reason = '/ctx-audit disconnect') {
    if (disposed) return statusSnapshot();
    return serialized(async () => {
      const snapshot = await doDisconnect();
      info(`ctx-audit: ${reason}; disconnected`);
      return snapshot;
    });
  }

  async function doSynchronize(reason) {
    if (disposed) return statusSnapshot();
    const found = findEngine({ configured: engineSetting, workspace, env: process.env });
    discovery = found;
    versionLine = found.path ? readVersion(found.path) : null;
    if (!found.path) {
      clearTools();
      if (pool) { const oldPool = pool; pool = null; await oldPool.closeAll().catch(() => {}); }
      connected = false; lastError = found.note || 'ctx-audit binary not found'; lastSync = new Date().toISOString();
      return statusSnapshot();
    }
    const baseArgs = ['mcp', ...(config.readOnly ? ['--read-only'] : [])];
    try {
      let nextPool = pool;
      if (!nextPool || nextPool.binary !== found.path || JSON.stringify(nextPool.args) !== JSON.stringify(baseArgs)) {
        const previous = pool;
        nextPool = makePool({ binary: found.path, args: baseArgs, maxSessions: config.maxEngineProcesses, timeoutMs: config.toolCallTimeoutMs, startupTimeoutMs: 15000, onLog: (message) => warn(`ctx-audit: ${message}`) });
        pool = nextPool;
        if (previous) await previous.closeAll().catch(() => {});
      }
      if (disposed) return statusSnapshot();
      const lease = await nextPool.acquire(workspace, { legacy: config.legacyTools });
      let engineTools;
      try { engineTools = await lease.session.listTools(); } finally { lease.release(); }
      const built = buildToolDefinitions({
        tools: engineTools, serverName: config.serverName, toolCallTimeoutMs: config.toolCallTimeoutMs, maxResultChars: config.maxResultChars, deferLoading: config.deferToolLoading,
        log: (message) => warn(message),
        callTool: (rawName, args, options) => executePublished(rawName, args, { signal: options?.signal, agent: options?.exec?.agent }),
      });
      if (disposed) { await nextPool.closeAll().catch(() => {}); return statusSnapshot(); }
      const bounded = choosePublished(built);
      clearTools(); published = bounded;
      generation.publish(bounded);
      connected = true; serverInfo = lease.session.serverInfo; protocolVersion = lease.session.protocolVersion; lastError = null; lastSync = new Date().toISOString();
      info(`ctx-audit: ${reason}; ${found.path} (${found.source}); published ${published.length} native tools`);
      return statusSnapshot();
    } catch (error) {
      clearTools();
      if (pool) { const failedPool = pool; pool = null; await failedPool.closeAll().catch(() => {}); }
      connected = false; lastError = errorMessage(error); lastSync = new Date().toISOString();
      warn(`ctx-audit: ${reason} failed: ${lastError}`);
      return statusSnapshot();
    }
  }

  /** Explicit manual connection only. No caller discovers or spawns an engine implicitly. */
  function synchronize(reason = 'manual connect') {
    if (disposed) return Promise.resolve(statusSnapshot());
    if (syncPromise) return syncPromise;
    syncPromise = serialized(() => doSynchronize(reason)).finally(() => { syncPromise = null; });
    return syncPromise;
  }

  async function updateSettings(reason) {
    if (disposed) return statusSnapshot();
    return serialized(async () => {
      if (disposed) return statusSnapshot();
      const snapshot = await doDisconnect();
      info(`ctx-audit: settings saved (${reason}); disconnected for manual reconnect`);
      return snapshot;
    });
  }

  async function saveRuntimeSettings(patch) {
    const next = { ...settingsStore.snapshot };
    let workspaceChanged = false; let engineChanged = false;
    if (Object.prototype.hasOwnProperty.call(patch, 'workspace')) {
      const raw = typeof patch.workspace === 'string' ? patch.workspace.trim() : '';
      const normalized = normalizeTarget(isAbsolute(raw) ? raw : resolve(workspace, raw));
      if (!normalized) return { status: 400, error: 'workspace is not an existing directory: ' + raw };
      if (!isAllowedTarget(normalized)) return { status: 403, error: 'workspace is outside configured allowedRoots: ' + normalized };
      workspaceChanged = !samePath(normalized, workspace);
      next.workspace = normalized;
    }
    if (Object.prototype.hasOwnProperty.call(patch, 'enginePath')) {
      if (typeof patch.enginePath !== 'string') return { status: 400, error: 'enginePath must be a string (empty = automatic discovery)' };
      const raw = patch.enginePath.trim();
      if (raw.length > 4096) return { status: 400, error: 'enginePath is too long' };
      if (raw.length > 0) {
        const candidate = isAbsolute(raw) ? raw : resolve(workspace, raw);
        let isFile = false; try { isFile = existsSync(candidate) && statSync(candidate).isFile(); if (isFile && process.platform !== 'win32') { const fsmod = await import('node:fs'); fsmod.accessSync(candidate, fsmod.constants.X_OK); } } catch { isFile = false; }
        if (!isFile) return { status: 400, error: 'enginePath is not an existing executable file: ' + raw };
        next.enginePath = candidate;
      } else next.enginePath = '';
      engineChanged = next.enginePath !== engineSetting;
    }
    if (!workspaceChanged && !engineChanged && next.workspace === settingsStore.snapshot.workspace && next.enginePath === settingsStore.snapshot.enginePath) return { status: 200, snapshot: statusSnapshot() };
    let persisted;
    try { persisted = await settingsStore.update(next); } catch (error) { return { status: 500, error: 'could not save settings: ' + errorMessage(error) }; }
    workspace = persisted.workspace || workspace; engineSetting = persisted.enginePath ?? '';
    if (workspaceChanged || engineChanged) return { status: 200, snapshot: await updateSettings('connect settings changed'), changed: true };
    return { status: 200, snapshot: statusSnapshot(), changed: false };
  }

  const formatStatus = (snapshot) => {
    const lines = [];
    lines.push(`CTX-Audit ${snapshot.connected ? '已连接' : '未连接'} · ${snapshot.toolCount} 个原生工具`);
    lines.push(`引擎: ${snapshot.engine.path ?? '未连接（点击 Settings → CTX-Audit 的连接，或 /ctx-audit connect）'} (${snapshot.engine.source})${snapshot.engine.version ? ` · ${snapshot.engine.version}` : ''}`);
    lines.push(`工作区: ${snapshot.workspace}`);
    lines.push('连接方式: 手动（启动时不会自动连接引擎）');
    lines.push(`策略: readOnly=${snapshot.policy.readOnly} · writeApproval=${snapshot.policy.writeApproval} · legacyTools=${snapshot.policy.legacyTools}`);
    if (snapshot.engine.serverInfo) lines.push(`MCP: ${snapshot.engine.serverInfo.name ?? 'ctx-audit'} ${snapshot.engine.serverInfo.version ?? ''} · protocol ${snapshot.engine.protocolVersion ?? '?'}`);
    if (snapshot.lastError) lines.push(`最后错误: ${snapshot.lastError}`);
    if (snapshot.lastSync) lines.push(`最后同步: ${snapshot.lastSync}`);
    return lines.join('\n');
  };

  const commandHandler = async (invocation) => {
    const intent = parseCtxAuditCommand(invocation?.rawInput);
    if (Array.isArray(invocation?.attachments) && invocation.attachments.length > 0) return { kind: 'error', text: 'CTX-Audit 命令不接受附件。' };
    switch (intent.kind) {
      case 'help': return { kind: 'success', text: USAGE };
      case 'status': return { kind: 'success', text: formatStatus(statusSnapshot()) };
      case 'connect': case 'reload': {
        const snapshot = await synchronize('/ctx-audit connect');
        return { kind: snapshot.connected ? 'success' : 'error', text: formatStatus(snapshot) };
      }
      case 'disconnect': { const snapshot = await disconnect('/ctx-audit disconnect'); return { kind: 'success', text: formatStatus(snapshot) }; }
      case 'workspace': {
        if (typeof intent.workspace === 'string') {
          const result = await saveRuntimeSettings({ workspace: intent.workspace });
          if (result.status !== 200) return { kind: 'error', text: result.error || formatStatus(statusSnapshot()) };
          return { kind: 'success', text: `工作区已保存: ${workspace}\n${result.changed ? '已断开，请手动连接: /ctx-audit connect' : '没有变更。'}` };
        }
        return { kind: 'success', text: `当前工作区: ${workspace}\n修改请用 /ctx-audit workspace <path> 或 Settings → CTX-Audit。` };
      }
      case 'tools': {
        if (published.length === 0) return { kind: 'success', text: '当前没有已发布的 CTX-Audit 工具。请先手动连接（/ctx-audit connect 或 Settings → CTX-Audit 的连接按钮）。' };
        const needle = String(intent.query ?? '').trim().toLowerCase();
        const rows = published.filter((tool) => !needle || `${tool.publicName} ${tool.rawName} ${tool.description}`.toLowerCase().includes(needle));
        if (rows.length === 0) return { kind: 'success', text: `没有匹配 "${intent.query}" 的工具。` };
        return { kind: 'success', text: rows.map((tool) => `  ${tool.publicName} [${tool.readOnly ? '只读' : '写入'}] — ${tool.description.split(/\r?\n/)[0]}`).join('\n') };
      }
      case 'call': {
        const entry = published.find((tool) => tool.rawName === intent.tool || tool.publicName === intent.tool);
        if (!entry) return { kind: 'error', text: `未知或未连接的工具 "${intent.tool}"。先 /ctx-audit connect，再用 /ctx-audit tools 查看可用工具。` };
        if (config.readOnly && entry.isWrite) return { kind: 'error', text: `CTX-Audit 处于只读模式，不能调用写入工具 "${entry.publicName}"。` };
        try {
          const result = await executePublished(entry.rawName, intent.args, { signal: invocation.signal, agent: invocation.agent });
          if (result.isError) return { kind: 'error', text: result.text.length > 0 ? result.text : `CTX-Audit 工具 ${entry.rawName} 返回错误` };
          return { kind: 'success', text: result.text.length > 0 ? result.text : '(CTX-Audit 未返回内容)' };
        } catch (error) { return { kind: 'error', text: errorMessage(error) }; }
      }
      default: return { kind: 'error', text: intent.text || USAGE };
    }
  };

  const promptText = () => buildPromptText(statusSnapshot());
  const hubService = Object.freeze({
    subscribeTools: (listener) => generation.subscribe(listener),
    getPromptText: promptText,
    getOptions: () => Object.freeze({ promptSection: config.promptSection !== false, publishSkills: config.publishSkills !== false, commands: true }),
    commandHandler,
    snapshot: statusSnapshot,
    resolveTarget: resolveTargetFromAgent,
    normalizeAllowed: isAllowedTarget,
    status: { get connected() { return connected; }, get toolCount() { return published.length; }, get skillNames() { return skillNames; } },
  });
  ctx.provide('ctxAuditHost', hubService);

  // Settings API only. No composer picker, scope store, favorites or per-conversation routes.
  ctx.inject(['webServer'], (webCtx) => {
    const guard = (_req, peer) => peer === undefined ? 401 : (peer?.principal?.kind === 'owner' ? undefined : 403);
    const route = (path, method, handler) => {
      webCtx.effect(() => webCtx.webServer.register({
        kind: 'exact', path, auth: 'required',
        handler: async (req, res, peer) => {
          const rejection = guard(req, peer); if (rejection !== undefined) { res.statusCode = rejection; res.end(); return; }
          if (req.method !== method) { res.statusCode = 405; res.setHeader('allow', method); res.end(); return; }
          try { await handler(req, res); } catch (error) { sendJson(res, 500, { ok: false, error: errorMessage(error) }); }
        },
      }), `dsh-ctx-audit: route ${path}`);
    };
    route('/ctx-audit/api/status', 'GET', async (req, res) => { req.resume?.(); sendJson(res, 200, statusSnapshot()); });
    route('/ctx-audit/api/connect', 'POST', async (req, res) => { req.resume?.(); sendJson(res, 200, await synchronize('settings connect')); });
    route('/ctx-audit/api/disconnect', 'POST', async (req, res) => { req.resume?.(); sendJson(res, 200, await disconnect('settings disconnect')); });
    route('/ctx-audit/api/settings', 'POST', async (req, res) => {
      let body; try { body = await readJsonBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorMessage(error) }); return; }
      const patch = {};
      if (Object.prototype.hasOwnProperty.call(body, 'workspace')) patch.workspace = body.workspace;
      if (Object.prototype.hasOwnProperty.call(body, 'enginePath')) patch.enginePath = body.enginePath;
      if (Object.keys(patch).length === 0) { sendJson(res, 400, { ok: false, error: 'workspace or enginePath is required' }); return; }
      const result = await saveRuntimeSettings(patch);
      if (result.status !== 200) sendJson(res, result.status, { ok: false, error: result.error }); else sendJson(res, 200, { ok: true, snapshot: result.snapshot, changed: result.changed === true });
    });
    // Directory metadata only for the Settings workspace chooser (no file contents).
    route('/ctx-audit/api/fs/list', 'GET', async (req, res) => {
      req.resume?.();
      const url = new URL(req.url ?? '/', 'http://localhost');
      const rawPath = url.searchParams.get('path') ?? workspace;
      const normalized = normalizeTarget(rawPath, workspace);
      if (!normalized) { sendJson(res, 400, { ok: false, error: 'not an existing directory: ' + rawPath }); return; }
      if (!isAllowedTarget(normalized)) { sendJson(res, 403, { ok: false, error: 'directory is outside allowedRoots' }); return; }
      try {
        const fsmod = await import('node:fs/promises'); const pathmod = await import('node:path');
        const entries = await fsmod.readdir(normalized, { withFileTypes: true }); const dirs = [];
        for (const entry of entries) {
          if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
          const child = pathmod.join(normalized, entry.name);
          try { if (!(await fsmod.stat(child)).isDirectory()) continue; } catch { continue; }
          dirs.push({ name: entry.name, path: child, allowed: isAllowedTarget(normalizeTarget(child)), selected: samePath(normalizeTarget(child), workspace) });
          if (dirs.length >= 120) break;
        }
        dirs.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
        const parentRaw = pathmod.dirname(normalized);
        const parentNorm = parentRaw !== normalized ? normalizeTarget(parentRaw) : null;
        sendJson(res, 200, { ok: true, directory: normalized, parent: parentNorm && isAllowedTarget(parentNorm) ? parentNorm : null, dirs });
      } catch (error) { sendJson(res, 500, { ok: false, error: errorMessage(error) }); }
    });
    info('ctx-audit: Settings API at /ctx-audit/api/* (owner-only, manual connect)');
  });

  // Write guardrails: readOnly remains a hard backstop at tools/pre-execute.
  const eventHost = ctx;
  if (typeof eventHost.on === 'function' && (writePolicy.readOnly || writePolicy.writeApproval !== 'off')) {
    const listener = async (exec, next) => {
      const continueAllowed = () => (typeof next === 'function' ? next() : { kind: 'allow' });
      if (typeof exec?.name !== 'string' || !exec.name.startsWith(`mcp__${config.serverName}__`)) return continueAllowed();
      const metadata = published.find((tool) => tool.publicName === exec.name);
      const rawName = metadata?.rawName ?? exec.name.slice(`mcp__${config.serverName}__`.length);
      const decision = writePolicy.decide({ publicName: exec.name, rawName, isWrite: metadata?.isWrite === true || isWriteTool(rawName), hasAgent: exec.agent !== undefined });
      if (decision.kind === 'allow') return continueAllowed();
      return decision;
    };
    const disposePolicy = eventHost.on('tools/pre-execute', listener);
    if (typeof disposePolicy === 'function') ctx.effect(() => disposePolicy, 'dsh-ctx-audit: write policy');
  }

  ctx.effect(() => () => {
    disposed = true;
    clearTools();
    skillNames = [];
    const current = pool; pool = null; connected = false;
    return current ? current.closeAll() : undefined;
  }, 'dsh-ctx-audit: lifecycle');

  // There is no startup discovery, engine spawn or MCP connection. The only
  // ways to connect are explicit owner actions: /ctx-audit connect or Settings -> Connect.
}
