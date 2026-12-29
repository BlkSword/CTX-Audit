/**
 * CTX-Audit native adapter for DeepSeek Harness.
 *
 * Unlike a plain MCP row, this host plugin owns the engine process: it discovers
 * a local ctx-audit binary, runs `ctx-audit mcp` over stdio, converts the
 * engine and publishes immutable tool generations to the scoped companion
 * mounted by the CTX-Audit Auditor preset. It enforces conversation targets at
 * the bridge and serves the owner-only Settings API. No independent Web console
 * exists; tools, commands, skill and prompt are registered only by that
 * preset-scoped companion (`audit-tools.js`).
 */
import z from '@deepseek-ai/schemastery';
import { homedir } from 'node:os';
import { join, resolve, isAbsolute } from 'node:path';
import { discoverEngine, engineVersion, EnginePool } from './engine.js';
import { SERVER_NAME_PATTERN, isWriteTool } from './tool-names.js';
import { createToolFilter } from './tool-filter.js';
import { createWritePolicy } from './tool-policy.js';
import { ScopeStore, normalizeTarget } from './scope.js';
import { createToolGeneration } from './hub.js';
import { normalizeAllowedRoots, isTargetAllowed, resolveAuditTarget } from './target.js';
import { TargetPickerPrefs } from './picker.js';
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
  /** Base workspace; empty = process.cwd() when the plugin is applied. */
  workspace: z.string().default(''),
  /** Fallback target when a session has no cwd; relative to workspace. */
  defaultTarget: z.string().default(''),
  /** Only directories inside these roots may be audited; empty = any existing directory (default). */
  allowedRoots: z.array(z.string()).default([]),
  /** Extra quick-pick directories shown by the target picker (relative to workspace). */
  targets: z.array(z.string()).default([]),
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
  /** Discover/connect at plugin startup. */
  autoStart: z.boolean().default(true),
  /** Make a missing/broken engine fail plugin activation. */
  failOnStartupError: z.boolean().default(false),
  /** Per-tool engine deadline in milliseconds. */
  toolCallTimeoutMs: z.number().step(1).min(1000).default(600000),
  /** Maximum characters of a tool result returned to the model; 0 = unlimited. */
  maxResultChars: z.number().step(1).min(0).default(0),
  /** Warm engine sessions kept at once (one per distinct target directory). */
  maxEngineProcesses: z.number().step(1).min(1).default(4),
  /** Publish tools with defer_loading when the route supports it. */
  deferToolLoading: z.boolean().default(false),
  /** Inject the CTX-Audit target/policy paragraph into the system prompt. */
  promptSection: z.boolean().default(true),
  /** Register the bundled auditor skill on ctx.skills. */
  publishSkills: z.boolean().default(true),
  /** Private state dir (per-session target selections); empty = <DSH_HOME>/ctx-audit. */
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
  const workspace = resolve(config.workspace?.trim() ? config.workspace.trim() : process.cwd());
  const stateDir = resolve(config.stateDir?.trim() ? config.stateDir.trim() : homeStateDir());
  const scopeStore = new ScopeStore(join(stateDir, 'scopes.json'));
  const writePolicy = createWritePolicy({ readOnly: config.readOnly, writeApproval: config.writeApproval });
  const disabledMatcher = createToolFilter(config.disabledTools);
  const normalizeCandidate = (value) => normalizeTarget(value, workspace);
  const allowedRoots = normalizeAllowedRoots(config.allowedRoots, workspace);
  const configuredTargets = Array.from(new Set(
    [workspace, config.defaultTarget, ...(Array.isArray(config.targets) ? config.targets : [])]
      .map((entry) => normalizeCandidate(entry)).filter((target) => target && isTargetAllowed(target, allowedRoots)),
  ));
  const generation = createToolGeneration();
  const targetPicker = new TargetPickerPrefs(join(stateDir, 'targets.json'), configuredTargets);
  const isAllowedTarget = (target) => isTargetAllowed(target, allowedRoots);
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
  let skillNames = [];

  function clearTools() {
    published = [];
    if (typeof generation !== 'undefined') generation.publish([]);
  }

  function statusSnapshot() {
    return {
      ok: true,
      packageName: PACKAGE_NAME,
      version: VERSION,
      connected,
      engine: {
        path: discovery.path ?? null,
        source: discovery.source ?? 'none',
        note: discovery.note ?? null,
        version: versionLine,
        serverInfo,
        protocolVersion,
      },
      workspace,
      configuredTargets,
      allowedRoots,
      presetOnly: true,
      policy: { readOnly: config.readOnly, writeApproval: config.writeApproval, legacyTools: config.legacyTools, disabledTools: config.disabledTools, maxTools: config.maxTools },
      toolCount: published.length,
      tools: published.map((tool) => ({
        publicName: tool.publicName,
        rawName: tool.rawName,
        description: tool.description,
        readOnly: tool.readOnly,
        write: tool.isWrite,
      })),
      lastSync,
      lastError,
      skills: skillNames,
      command: '/ctx-audit',
      stateDir,
    };
  }

  function resolveTargetFromAgent(agent) {
    return (async () => {
      const id = agent?.id;
      const sessionId = typeof id === 'string' ? id : (typeof agent?.session?.header?.id === 'string' ? agent.session.header.id : '');
      const header = agent?.session?.header && typeof agent.session.header === 'object' ? agent.session.header : {};
      const getHeader = (sid) => { try { const agents = getService('agents'); const found = agents?.get?.(sid); return found?.session?.header; } catch { return undefined; } };
      return resolveAuditTarget({ sessionId, header, getHeader, forSession: (sid) => scopeStore.forSession(sid), isAllowed: isAllowedTarget, workspace, defaultTarget: config.defaultTarget, allowedRoots });
    })();
  }

  async function executePublished(rawName, args, options = {}) {
    const entry = published.find((tool) => tool.rawName === rawName || tool.publicName === rawName);
    if (!entry) throw new Error(`CTX-Audit tool "${rawName}" is not published in this session. Run /ctx-audit tools to see the current surface.`);
    if (config.readOnly && entry.isWrite) throw new Error(`CTX-Audit is in read-only mode; "${entry.publicName}" is not available.`);
    if (!pool || !connected) throw new Error('CTX-Audit engine is not connected. Run /ctx-audit reload or use Reconnect in Settings → CTX-Audit.');
    const resolved = await resolveTargetFromAgent(options.agent);
    if (!resolved.target) throw new Error('CTX-Audit: ' + (resolved.reason || 'no allowed audit target directory'));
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

  async function synchronize(reason = 'sync') {
    if (disposed) return statusSnapshot();
    if (syncPromise) return syncPromise;
    syncPromise = (async () => {
      if (disposed) return statusSnapshot();
      const found = findEngine({ configured: config.enginePath, workspace, env: process.env });
      discovery = found;
      versionLine = found.path ? readVersion(found.path) : null;
      if (!found.path) {
        clearTools();
        if (pool) { const oldPool = pool; pool = null; await oldPool.closeAll().catch(() => {}); }
        connected = false;
        lastError = found.note || 'ctx-audit binary not found';
        lastSync = new Date().toISOString();
        if (config.failOnStartupError) throw new Error(lastError);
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
        try {
          engineTools = await lease.session.listTools();
        } finally {
          lease.release();
        }
        const built = buildToolDefinitions({
          tools: engineTools,
          serverName: config.serverName,
          toolCallTimeoutMs: config.toolCallTimeoutMs,
          maxResultChars: config.maxResultChars,
          deferLoading: config.deferToolLoading,
          log: (message) => warn(message),
          callTool: (rawName, args, options) => executePublished(rawName, args, { signal: options?.signal, agent: options?.exec?.agent }),
        });
        if (disposed) { await nextPool.closeAll().catch(() => {}); return statusSnapshot(); }
        const bounded = choosePublished(built);
        clearTools();
        published = bounded;
        // Tools are registered by the audit-preset companion, scoped to that
        // preset revision. Publishing a new generation replaces them there.
        generation.publish(bounded);
        connected = true;
        serverInfo = lease.session.serverInfo;
        protocolVersion = lease.session.protocolVersion;
        lastError = null;
        lastSync = new Date().toISOString();
        info(`ctx-audit: ${reason}; ${found.path} (${found.source}); published ${published.length} native tools`);
        return statusSnapshot();
      } catch (error) {
        clearTools();
        if (pool) { const failedPool = pool; pool = null; await failedPool.closeAll().catch(() => {}); }
        connected = false;
        lastError = errorMessage(error);
        lastSync = new Date().toISOString();
        if (config.failOnStartupError) throw error;
        warn(`ctx-audit: ${reason} failed: ${lastError}`);
        return statusSnapshot();
      }
    })().finally(() => { syncPromise = null; });
    return syncPromise;
  }

  const formatStatus = (snapshot) => {
    const lines = [];
    lines.push(`CTX-Audit ${snapshot.connected ? '已连接' : '未连接'} · ${snapshot.toolCount} 个原生工具`);
    lines.push(`引擎: ${snapshot.engine.path ?? '未发现'} (${snapshot.engine.source})${snapshot.engine.version ? ` · ${snapshot.engine.version}` : ''}`);
    lines.push(`工作区: ${snapshot.workspace}`);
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
      case 'status': {
        const resolved = await resolveTargetFromAgent(invocation?.agent);
        return { kind: 'success', text: `${formatStatus(statusSnapshot())}\n会话目标: ${resolved.target}（来源: ${resolved.source}）` };
      }
      case 'reload': {
        const snapshot = await synchronize('/ctx-audit reload');
        return { kind: snapshot.connected ? 'success' : 'error', text: formatStatus(snapshot) };
      }
      case 'tools': {
        if (published.length === 0) return { kind: 'success', text: '当前没有已发布的 CTX-Audit 工具。运行 /ctx-audit reload 或 /ctx-audit status 查看原因。' };
        const needle = String(intent.query ?? '').trim().toLowerCase();
        const rows = published.filter((tool) => !needle || `${tool.publicName} ${tool.rawName} ${tool.description}`.toLowerCase().includes(needle));
        if (rows.length === 0) return { kind: 'success', text: `没有匹配 "${intent.query}" 的工具。` };
        return { kind: 'success', text: rows.map((tool) => `  ${tool.publicName} [${tool.readOnly ? '只读' : '写入'}] — ${tool.description.split(/\r?\n/)[0]}`).join('\n') };
      }
      case 'target': {
        const agent = invocation?.agent;
        const sessionId = typeof agent?.id === 'string' ? agent.id : '';
        if (typeof intent.target === 'string') {
          if (!sessionId) return { kind: 'error', text: '没有可用的会话 id，无法设置目标。' };
          const base = typeof agent?.session?.header?.cwd === 'string' ? agent.session.header.cwd : workspace;
          const target = normalizeTarget(isAbsolute(intent.target) ? intent.target : resolve(base, intent.target));
          if (!target) return { kind: 'error', text: `目标不是已存在目录: ${intent.target}` };
          if (!isAllowedTarget(target)) return { kind: 'error', text: `目标不在 allowedRoots 允许范围内: ${target}` };
          await scopeStore.set(sessionId, target);
          return { kind: 'success', text: `本会话 CTX-Audit 目标已设为: ${target}` };
        }
        if (intent.target === null) {
          if (!sessionId) return { kind: 'error', text: '没有可用的会话 id，无法清除目标。' };
          const removed = await scopeStore.clear(sessionId);
          return { kind: 'success', text: removed ? '已清除本会话目标覆盖，恢复跟随会话 cwd。' : '本会话原本没有目标覆盖。' };
        }
        const resolved = await resolveTargetFromAgent(agent);
        return { kind: 'success', text: `本会话 CTX-Audit 目标: ${resolved.target}（来源: ${resolved.source}）\n用 /ctx-audit target <path> 覆盖，/ctx-audit target auto 清除覆盖。` };
      }
      case 'call': {
        const entry = published.find((tool) => tool.rawName === intent.tool || tool.publicName === intent.tool);
        if (!entry) return { kind: 'error', text: `未知工具 "${intent.tool}"。运行 /ctx-audit tools 查看可用工具。` };
        if (config.readOnly && entry.isWrite) return { kind: 'error', text: `CTX-Audit 处于只读模式，不能调用写入工具 "${entry.publicName}"。` };
        try {
          const result = await executePublished(entry.rawName, intent.args, { signal: invocation.signal, agent: invocation.agent });
          if (result.isError) return { kind: 'error', text: result.text.length > 0 ? result.text : `CTX-Audit 工具 ${entry.rawName} 返回错误` };
          return { kind: 'success', text: result.text.length > 0 ? result.text : '(CTX-Audit 未返回内容)' };
        } catch (error) {
          return { kind: 'error', text: errorMessage(error) };
        }
      }
      default: return { kind: 'error', text: intent.text || USAGE };
    }
  };

  // Shared service consumed by the audit-preset scoped companion. Every tool,
  // command and prompt section contribution is made by that companion on its
  // own preset-scoped context; ordinary sessions cannot see them. Allocation of
  // the settings-page raw tool list and command status uses the same snapshot.
  const promptText = () => buildPromptText(statusSnapshot());
  const hubService = Object.freeze({
    subscribeTools: (listener) => generation.subscribe(listener),
    getPromptText: promptText,
    getOptions: () => Object.freeze({ promptSection: config.promptSection !== false, publishSkills: config.publishSkills !== false, commands: true }),
    commandHandler: async (invocation) => {
      const result = await commandHandler(invocation);
      if (result.kind === 'success' && Array.isArray(result.attachments)) return result;
      return result;
    },
    snapshot: statusSnapshot,
    resolveTarget: resolveTargetFromAgent,
    normalizeAllowed: isAllowedTarget,
    status: { connected, get toolCount() { return published.length; }, get skillNames() { return skillNames; } },
  });
  ctx.provide('ctxAuditHost', hubService);
  skillNames = config.publishSkills !== false ? ['ctx-audit-auditor'] : [];

  // Settings page, composer target chip and reload status are served over the
  // host's existing authenticated WebServer; every route is owner-only.
  ctx.inject(['webServer'], (webCtx) => {
    const guard = (_req, peer) => {
      if (peer === undefined) return 401;
      return peer?.principal?.kind === 'owner' ? undefined : 403;
    };
    const route = (path, method, handler) => {
      webCtx.effect(() => webCtx.webServer.register({
        kind: 'exact', path, auth: 'required',
        handler: async (req, res, peer) => {
          const rejection = guard(req, peer);
          if (rejection !== undefined) { res.statusCode = rejection; res.end(); return; }
          if (req.method !== method) { res.statusCode = 405; res.setHeader('allow', method); res.end(); return; }
          try { await handler(req, res); }
          catch (error) { sendJson(res, 500, { ok: false, error: errorMessage(error) }); }
        },
      }), `dsh-ctx-audit: route ${path}`);
    };
    const candidates = () => configuredTargets.map((target) => ({ path: target, name: target.split(/[\\/]/).filter(Boolean).pop() || target }));

    route('/ctx-audit/api/status', 'GET', async (req, res) => {
      req.resume?.();
      sendJson(res, 200, statusSnapshot());
    });
    route('/ctx-audit/api/reload', 'POST', async (req, res) => {
      req.resume?.();
      sendJson(res, 200, await synchronize('settings page'));
    });
    const preferredTarget = (allow) => {
      for (const value of [config.defaultTarget, workspace, ...allowedRoots]) {
        const normalized = normalizeTarget(value, workspace);
        if (normalized && allow(normalized)) return normalized;
      }
      return workspace;
    };
    const effectiveFor = (sessionId) => {
      const agent = getService('agents')?.get?.(sessionId);
      const header = agent?.session?.header;
      return resolveTargetFromAgent({ id: sessionId, session: { header } });
    };
    // Native DSH preset attribution: only sessions actually composed under the
    // ctx-audit preset see the target picker (and the scoped tools). Unknown
    // (no live Agent/registry, e.g. unit tests) stays optimistic and reports null.
    const auditPresetFor = async (sessionId) => {
      const registry = getService('agentPresets');
      const agent = getService('agents')?.get?.(sessionId);
      if (!registry || !agent) return undefined;
      try {
        if (typeof registry.remoteComposedPreset === 'function') { const id = await registry.remoteComposedPreset(agent); if (typeof id === 'string') return id; }
      } catch { /* fall back below */ }
      try { if (typeof registry.presetForSession === 'function' && agent.session) { const id = registry.presetForSession(agent.session); if (typeof id === 'string') return id; } } catch { /* unknown */ }
      return undefined;
    };
    const scopeSnapshot = async (sessionId) => {
      const selected = sessionId ? await scopeStore.forSession(sessionId) : null;
      const effective = sessionId ? await effectiveFor(sessionId) : null;
      const presetId = sessionId ? await auditPresetFor(sessionId) : undefined;
      return {
        sessionId,
        available: presetId === undefined ? null : presetId === 'ctx-audit' || presetId === 'preset-ctx-audit',
        presetId: presetId ?? null,
        selected: selected && isAllowedTarget(selected) ? selected : null,
        effective: effective?.target ?? null,
        effectiveSource: effective?.source ?? null,
        inheritedFrom: effective && effective.source === 'inherited' ? effective.viaSessionId : null,
        inherited: effective?.source === 'inherited',
        candidates: candidates().filter((candidate) => isAllowedTarget(candidate.path)),
        defaultCwd: effective?.sessionCwd && isAllowedTarget(effective.sessionCwd) ? effective.sessionCwd : null,
        defaultCwdRaw: effective?.sessionCwd ?? null,
        allowedRoots,
        restriction: allowedRoots.length > 0 ? { kind: 'allowedRoots', roots: allowedRoots } : { kind: 'anyExistingDirectory' },
        effectiveHint: effective?.target || selected || preferredTarget(isAllowedTarget),
        effectiveReason: effective?.reason ?? null,
        viaSessionId: effective?.viaSessionId ?? null,
      };
    };
    // Target-picker directory browsing. Metadata only: directory names, never
    // file contents. Any existing directory is browsable for owner; the target
    // itself must still satisfy allowedRoots when set.
    const browseDirectory = async (rawPath) => {
      const normalized = normalizeTarget(rawPath || workspace, workspace);
      if (!normalized) return { ok: false, status: 400, error: 'not an existing directory: ' + rawPath };
      if (!isAllowedTarget(normalized)) return { ok: false, status: 403, error: 'directory is outside allowedRoots' };
      try {
        const fs = await import('node:fs/promises');
        const path = await import('node:path');
        const entries = await fs.readdir(normalized, { withFileTypes: true });
        const dirs = [];
        for (const entry of entries) {
          if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
          const child = path.join(normalized, entry.name);
          try { const st = await fs.stat(child); if (!st.isDirectory()) continue; } catch { continue; }
          dirs.push({ name: entry.name, path: child, allowed: isAllowedTarget(child), anchor: false, favorite: false, recent: false });
          if (dirs.length >= 120) break;
        }
        dirs.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
        for (const entry of dirs) {
          const real = normalizeTarget(entry.path);
          if (real) { entry.anchor = targetPicker.isAnchor(real); entry.favorite = targetPicker.isFavorite(real); entry.recent = targetPicker.isRecent(real); }
        }
        return { ok: true, status: 200, directory: normalized, parent: (() => { const parent = path.dirname(normalized); return parent !== normalized && isAllowedTarget(parent) ? parent : null; })(), dirs };
      } catch (error) { return { ok: false, status: 500, error: errorMessage(error) }; }
    };
    route('/ctx-audit/api/fs/list', 'GET', async (req, res) => {
      req.resume?.();
      const url = new URL(req.url ?? '/', 'http://localhost');
      const result = await browseDirectory(url.searchParams.get('path') ?? workspace);
      sendJson(res, result.status, result.ok ? result : { ok: false, error: result.error });
    });
    route('/ctx-audit/api/picker/prefs', 'GET', async (req, res) => {
      req.resume?.();
      sendJson(res, 200, { ok: true, snapshot: await targetPicker.snapshot() });
    });
    route('/ctx-audit/api/picker/toggle', 'POST', async (req, res) => {
      let body; try { body = await readJsonBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorMessage(error) }); return; }
      const target = typeof body.target === 'string' ? normalizeTarget(body.target, workspace) : null;
      if (!target) { sendJson(res, 400, { ok: false, error: 'target is not an existing directory' }); return; }
      if (body.kind !== 'favorite' && body.kind !== 'recent') { sendJson(res, 400, { ok: false, error: 'kind must be favorite or recent' }); return; }
      const snapshot = await targetPicker.toggle(body.kind, target);
      sendJson(res, 200, { ok: true, snapshot });
    });
    route('/ctx-audit/api/target/validate', 'POST', async (req, res) => {
      let body; try { body = await readJsonBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorMessage(error) }); return; }
      const base = typeof body.base === 'string' && body.base.length > 0 ? body.base : workspace;
      const raw = typeof body.target === 'string' ? body.target.trim() : '';
      const normalized = raw.length > 0 ? normalizeTarget(isAbsolute(raw) ? raw : resolve(base, raw)) : null;
      if (!normalized) { sendJson(res, 200, { ok: true, valid: false, normalized: null, error: 'not an existing directory' }); return; }
      const allowed = isAllowedTarget(normalized);
      sendJson(res, 200, { ok: true, valid: allowed, normalized, allowed, ...(allowed ? {} : { error: 'outside allowedRoots' }) });
    });
    route('/ctx-audit/api/scope', 'GET', async (req, res) => {
      req.resume?.();
      const url = new URL(req.url ?? '/', 'http://localhost');
      const sessionId = url.searchParams.get('sessionId') ?? '';
      if (!sessionId) { sendJson(res, 400, { ok: false, error: 'sessionId is required' }); return; }
      sendJson(res, 200, { ok: true, snapshot: await scopeSnapshot(sessionId) });
    });
    route('/ctx-audit/api/scope/set', 'POST', async (req, res) => {
      let body;
      try { body = await readJsonBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorMessage(error) }); return; }
      const sessionId = typeof body.sessionId === 'string' ? body.sessionId : '';
      const target = typeof body.target === 'string' ? body.target.trim() : '';
      if (!sessionId || !target) { sendJson(res, 400, { ok: false, error: 'sessionId and target are required' }); return; }
      const normalized = normalizeTarget(isAbsolute(target) ? target : resolve(workspace, target));
      if (!normalized) { sendJson(res, 400, { ok: false, error: `target is not an existing directory: ${target}` }); return; }
      if (!isAllowedTarget(normalized)) { sendJson(res, 403, { ok: false, error: `target is outside the configured allowedRoots: ${normalized}` }); return; }
      await scopeStore.set(sessionId, normalized);
      await targetPicker.recordRecent(normalized);
      sendJson(res, 200, { ok: true, snapshot: await scopeSnapshot(sessionId) });
    });
    route('/ctx-audit/api/scope/clear', 'POST', async (req, res) => {
      let body;
      try { body = await readJsonBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorMessage(error) }); return; }
      const sessionId = typeof body.sessionId === 'string' ? body.sessionId : '';
      if (!sessionId) { sendJson(res, 400, { ok: false, error: 'sessionId is required' }); return; }
      await scopeStore.clear(sessionId);
      sendJson(res, 200, { ok: true, snapshot: await scopeSnapshot(sessionId) });
    });
    info('ctx-audit: Settings API at /ctx-audit/api/* (owner-only)');
  });

  // Write guardrails: readOnly remains a hard backstop at tools/pre-execute
  // even though write tools are not published; writeApproval asks via the host
  // approval surface when readOnly is false.
  const eventHost = ctx;
  if (typeof eventHost.on === 'function' && (writePolicy.readOnly || writePolicy.writeApproval !== 'off')) {
    const listener = async (exec, next) => {
      const continueAllowed = () => (typeof next === 'function' ? next() : { kind: 'allow' });
      if (typeof exec?.name !== 'string' || !exec.name.startsWith(`mcp__${config.serverName}__`)) return continueAllowed();
      const metadata = published.find((tool) => tool.publicName === exec.name);
      const rawName = metadata?.rawName ?? exec.name.slice(`mcp__${config.serverName}__`.length);
      const decision = writePolicy.decide({
        publicName: exec.name,
        rawName,
        isWrite: metadata?.isWrite === true || isWriteTool(rawName),
        hasAgent: exec.agent !== undefined,
      });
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

  const initial = config.autoStart ? synchronize('startup') : Promise.resolve(statusSnapshot());
  if (config.failOnStartupError) await initial;
  else await initial.catch((error) => { warn(`ctx-audit: startup failed: ${errorMessage(error)}`); });
}
