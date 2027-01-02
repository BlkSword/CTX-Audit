/**
 * CTX-Audit engine discovery and MCP stdio session.
 *
 * This module knows nothing about DSH: it finds a `ctx-audit` binary, speaks
 * newline-delimited JSON-RPC to `ctx-audit mcp`, and exposes the result as
 * plain values. A session can answer `initialize`, `tools/list` and
 * `tools/call`; it is closed exactly once and never leaks a child process.
 */
import { spawn, spawnSync } from 'node:child_process';
import { accessSync, constants, existsSync, statSync } from 'node:fs';
import { delimiter, extname, isAbsolute, join, relative, resolve } from 'node:path';

const PROTOCOL_VERSION = '2024-11-05';
const ENGINE_NAME = 'ctx-audit';

function isExecutableFile(file) {
  try {
    if (!statSync(file).isFile()) return false;
    accessSync(file, constants.F_OK);
    return true;
  } catch {
    return false;
  }
}

/** Candidates on PATH, including .exe/.cmd duplicates on Windows. */
function pathCandidates(env = process.env) {
  const dirs = String(env.PATH ?? '').split(delimiter).filter(Boolean);
  const names = process.platform === 'win32' ? ['ctx-audit.exe', 'ctx-audit.cmd', 'ctx-audit'] : ['ctx-audit'];
  return dirs.flatMap((dir) => names.map((name) => join(dir, name)));
}

/** Local build outputs, first: a checkout user wants its own binary over PATH. */
function cargoCandidates(workspace) {
  if (!workspace) return [];
  const exe = process.platform === 'win32' ? '.exe' : '';
  const profiles = ['release', 'fast', 'debug'];
  return profiles.flatMap((profile) => [
    join(workspace, 'target', profile, ENGINE_NAME + exe),
    // target/<triple>/<profile>/ layout (some cross builds).
  ]);
}

/**
 * Find the engine without executing it.
 * @param {object} [options]
 * @param {string} [options.configured] explicit path (config enginePath)
 * @param {string} [options.workspace] checkout / session cwd used for cargo builds
 * @param {Record<string,string|undefined>} [options.env]
 * @returns {{path: string|null, source: string, note?: string}}
 */
export function discoverEngine(options = {}) {
  const env = options.env ?? process.env;
  const configured = String(options.configured ?? '').trim();
  if (configured) {
    const candidate = isAbsolute(configured) ? configured : resolve(options.workspace ?? process.cwd(), configured);
    if (isExecutableFile(candidate)) return { path: candidate, source: 'enginePath' };
    return { path: null, source: 'enginePath', note: `enginePath does not exist: ${candidate}` };
  }
  for (const [key, source] of [['CTX_AUDIT_MCP_CMD', 'CTX_AUDIT_MCP_CMD'], ['CTX_AUDIT_BIN', 'CTX_AUDIT_BIN']]) {
    const value = String(env[key] ?? '').trim();
    if (!value) continue;
    const candidate = isAbsolute(value) ? value : resolve(options.workspace ?? process.cwd(), value);
    if (isExecutableFile(candidate)) return { path: candidate, source };
    return { path: null, source, note: `${key} does not exist: ${candidate}` };
  }
  for (const candidate of cargoCandidates(options.workspace)) {
    if (isExecutableFile(candidate)) return { path: candidate, source: 'cargo-build' };
  }
  for (const candidate of pathCandidates(env)) {
    if (isExecutableFile(candidate)) return { path: candidate, source: 'PATH' };
  }
  return { path: null, source: 'none', note: 'ctx-audit binary not found (set enginePath, CTX_AUDIT_MCP_CMD, or build target/release/ctx-audit)' };
}

/** Run `ctx-audit --version` best-effort; returns the trimmed line or null. */
export function engineVersion(binary) {
  if (!binary) return null;
  try {
    const r = spawnSync(binary, ['--version'], { encoding: 'utf8', timeout: 5000, windowsHide: true });
    if (r.status !== 0 || typeof r.stdout !== 'string') return null;
    const text = (r.stdout || r.stderr || '').trim().split(/\r?\n/)[0].trim();
    return text || null;
  } catch {
    return null;
  }
}

/**
 * One MCP engine session (NDJSON over stdio).
 * The server startup timeout applies only to initialize; a tool call uses its
 * own signal/deadline. Pending requests reject when the child exits.
 */
export class MCPEngineSession {
  constructor(options = {}) {
    if (!options.binary) throw new Error('MCPEngineSession requires a binary');
    this.binary = options.binary;
    this.args = Array.isArray(options.args) ? options.args : ['mcp'];
    this.cwd = options.cwd ?? process.cwd();
    this.env = options.env ?? process.env;
    this.startupTimeoutMs = options.startupTimeoutMs ?? 15000;
    this.toolTimeoutMs = options.toolTimeoutMs ?? 600000;
    this.label = options.label ?? 'ctx-audit';
    this.onLog = options.onLog ?? (() => {});
    this.child = null;
    this.buffer = '';
    this.stderr = '';
    this.nextId = 1;
    this.pending = new Map();
    this.abortCleanups = new Set();
    this.serverInfo = null;
    this.protocolVersion = null;
    this.ready = null;
    this.closed = null;
    this.closeReason = null;
    this._resolveClosed = null;
  }

  _emitClosed() {
    if (this._resolveClosed) this._resolveClosed();
  }

  _spawn() {
    const args = this.args;
    this.child = spawn(this.binary, args, {
      cwd: this.cwd,
      env: this.env,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.child.stdin.on('error', (error) => { this._failAll(`engine stdin error: ${error.message || error}`); });
    this.child.stdout.setEncoding('utf8');
    this.child.stderr.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => this._onStdout(chunk));
    this.child.stderr.on('data', (chunk) => {
      if (this.stderr.length < 8000) this.stderr += chunk;
    });
    this.child.on('error', (error) => { this._failAll(`engine spawn error: ${error.message || error}`); this._emitClosed(); });
    this.child.on('exit', (code, signal) => {
      this._failAll(`engine exited (code ${code ?? 'null'}, signal ${signal ?? 'none'})${this.stderr.trim() ? ` — ${this.stderr.trim().slice(-500)}` : ''}`);
      this._emitClosed();
    });
    this.closed = new Promise((resolveClosed) => { this._resolveClosed = resolveClosed; });
  }

  _failAll(message) {
    if (this.closeReason === null) this.closeReason = message;
    for (const entry of this.pending.values()) {
      if (typeof entry.cleanup === 'function') entry.cleanup();
      entry.reject?.(new Error(message));
    }
    this.pending.clear();
    for (const release of this.abortCleanups) { try { release(); } catch {} }
    this.abortCleanups.clear();
  }

  _onStdout(chunk) {
    this.buffer += chunk;
    let idx;
    while ((idx = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, idx).trim();
      this.buffer = this.buffer.slice(idx + 1);
      if (!line) continue;
      let message;
      try { message = JSON.parse(line); } catch { this.onLog(`ignored non-JSON engine line: ${line.slice(0, 160)}`); continue; }
      if (message && message.id !== undefined && this.pending.has(message.id)) {
        const entry = this.pending.get(message.id);
        this.pending.delete(message.id);
        if (entry.timer) clearTimeout(entry.timer);
        if (message.error) entry.reject(new Error(String(message.error.message || 'MCP error')));
        else entry.resolve(message.result ?? {});
      }
    }
  }

  _request(payload, timeoutMs, signal) {
    return new Promise((resolveReq, rejectReq) => {
      if (!this.child || this.child.exitCode !== null) {
        rejectReq(new Error(this.closeReason || 'engine is not running'));
        return;
      }
      let timer = null;
      let onAbort = null;
      const cleanup = () => {
        if (timer) { clearTimeout(timer); timer = null; }
        if (onAbort && signal) { signal.removeEventListener('abort', onAbort); this.abortCleanups.delete(removeAbort); onAbort = null; }
      };
      const removeAbort = () => cleanup();
      const settleReject = (error) => { cleanup(); rejectReq(error); };
      const entry = {
        resolve: (value) => { cleanup(); resolveReq(value); },
        reject: settleReject,
        timer: null,
        cleanup,
      };
      if (signal) {
        if (signal.aborted) { settleReject(new Error('request aborted')); return; }
        onAbort = () => {
          if (!this.pending.delete(payload.id)) return;
          settleReject(new Error('request aborted'));
        };
        signal.addEventListener('abort', onAbort, { once: true });
        this.abortCleanups.add(removeAbort);
      }
      if (timeoutMs) {
        timer = setTimeout(() => {
          if (!this.pending.delete(payload.id)) return;
          settleReject(new Error(`engine request timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        entry.timer = timer;
      }
      this.pending.set(payload.id, entry);
      try {
        this.child.stdin.write(JSON.stringify(payload) + '\n');
      } catch (error) {
        this.pending.delete(payload.id);
        settleReject(new Error(`could not write to engine stdin: ${error.message || error}`));
      }
    });
  }

  /** Start and handshake once; concurrent callers await the same promise. */
  start() {
    if (this.ready) return this.ready;
    this._spawn();
    const id = this.nextId++;
    this.ready = this._request({ jsonrpc: '2.0', id, method: 'initialize', params: { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'dsh-ctx-audit', version: '0.3.0' } } }, this.startupTimeoutMs)
      .then((result) => {
        const negotiated = String(result.protocolVersion || PROTOCOL_VERSION);
        if (negotiated !== PROTOCOL_VERSION) throw new Error(`unsupported MCP protocol version: ${negotiated}`);
        this.serverInfo = result.serverInfo || { name: ENGINE_NAME };
        this.protocolVersion = negotiated;
        try { this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n'); } catch { /* surfaced on next request */ }
        return { serverInfo: this.serverInfo, protocolVersion: negotiated };
      })
      .catch((error) => {
        this.close();
        throw error;
      });
    return this.ready;
  }

  async listTools(signal) {
    await this.start();
    const id = this.nextId++;
    const result = await this._request({ jsonrpc: '2.0', id, method: 'tools/list', params: {} }, 60000, signal);
    return Array.isArray(result.tools) ? result.tools : [];
  }

  async callTool(name, args, options = {}) {
    await this.start();
    if (options.signal?.aborted) throw new Error('request aborted');
    const id = this.nextId++;
    const timeoutMs = options.timeoutMs ?? this.toolTimeoutMs;
    let timer;
    const resultPromise = this._request({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args ?? {} } }, timeoutMs, options.signal);
    const result = await resultPromise;
    if (!result || !Array.isArray(result.content)) throw new Error(`engine returned an invalid tools/call result for ${name}`);
    const text = result.content.filter((block) => block && block.type === 'text' && typeof block.text === 'string').map((block) => block.text).join('\n');
    return { text, content: result.content, isError: result.isError === true };
  }

  /** Close stdin, wait briefly, then terminate; idempotent. */
  close() {
    const child = this.child;
    if (!child) { this._emitClosed(); return Promise.resolve(); }
    this.closeReason ||= 'engine session closed';
    try { child.stdin.end(); } catch { /* already closed */ }
    const wait = new Promise((resolveWait) => {
      if (child.exitCode !== null) return resolveWait();
      const timer = setTimeout(() => {
        try { child.kill(); } catch { /* gone */ }
        resolveWait();
        this._emitClosed();
      }, 1000);
      child.once('exit', () => { clearTimeout(timer); resolveWait(); });
    });
    return wait.then(() => this.closed ?? undefined);
  }
}

/**
 * Pool sessions by binary + args + cwd. Idle sessions stay warm for a short
 * TTL; capacity is bounded so several targets cannot fork unbounded children.
 */
export class EnginePool {
  constructor(options = {}) {
    this.binary = options.binary;
    this.args = options.args ?? ['mcp'];
    this.maxSessions = Math.max(1, Number(options.maxSessions) || 4);
    this.timeoutMs = options.timeoutMs ?? 600000;
    this.startupTimeoutMs = options.startupTimeoutMs ?? 15000;
    this.factory = options.factory ?? ((opts) => new MCPEngineSession(opts));
    this.sessions = new Map();
    this.disposed = false;
    this.onLog = options.onLog ?? (() => {});
  }

  _key(cwd, legacy) {
    return JSON.stringify([this.binary, this.args, cwd, legacy === true]);
  }

  async acquire(cwd, options = {}) {
    if (this.disposed) throw new Error('engine pool is disposed');
    const legacy = options.legacy === true;
    const key = this._key(cwd, legacy);
    let entry = this.sessions.get(key);
    if (!entry || entry.session.closeReason) {
      if (this.sessions.size >= this.maxSessions) {
        // Drop the oldest idle session; an in-flight one is not evicted.
        const idle = [...this.sessions.entries()].find(([, item]) => item.busy === 0);
        if (!idle) throw new Error(`all ${this.maxSessions} engine sessions are busy; retry after current calls finish`);
        this.sessions.delete(idle[0]);
        await idle[1].session.close();
      }
      const args = [...this.args, ...(legacy ? ['--legacy-tools'] : [])];
      const session = this.factory({ binary: this.binary, args, cwd, startupTimeoutMs: this.startupTimeoutMs, toolTimeoutMs: this.timeoutMs, onLog: this.onLog });
      entry = { session, busy: 0, lastUsed: Date.now() };
      this.sessions.set(key, entry);
    }
    entry.busy += 1;
    return {
      session: entry.session,
      release: () => { entry.busy = Math.max(0, entry.busy - 1); entry.lastUsed = Date.now(); },
    };
  }

  async closeAll() {
    this.disposed = true;
    const entries = [...this.sessions.values()];
    this.sessions.clear();
    await Promise.allSettled(entries.map((entry) => entry.session.close()));
  }
}

/** Stable display label for a path relative to a workspace, for UI only. */
export function relativeLabel(root, target) {
  try {
    const rel = relative(resolve(root), resolve(target));
    if (!rel || rel === '.') return '.';
    if (rel.startsWith('..') || isAbsolute(rel)) return target;
    return rel;
  } catch {
    return target;
  }
}

export { PROTOCOL_VERSION, ENGINE_NAME, existsSync };
