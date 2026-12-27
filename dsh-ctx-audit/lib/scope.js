/**
 * Per-conversation target selection for CTX-Audit.
 *
 * A target is an absolute directory. The default scope is the agent session's
 * own cwd (falling back to the plugin workspace). A user may pick another
 * directory for one conversation through the composer chip or /ctx-audit use.
 * Selections live in the host's state file and are normalized by session id;
 * a persisted selection is accepted only if it still exists.
 */
import { mkdir, readFile, writeFile, rename, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';

export function isInsideOrEqual(root, candidate) {
  if (typeof root !== 'string' || typeof candidate !== 'string') return false;
  const rel = relative(resolve(root), resolve(candidate));
  return rel === '' || (!rel.startsWith('..' + sep) && rel !== '..' && !isAbsolute(rel));
}

/** Normalize one target path to an existing directory, or null. */
export function normalizeTarget(value, base = process.cwd()) {
  if (typeof value !== 'string' || value.trim() === '') return null;
  const candidate = isAbsolute(value) ? value : resolve(base, value);
  try {
    const fs = requireFs();
    if (!fs.statSync(candidate).isDirectory()) return null;
    return fs.realpathSync.native(candidate);
  } catch {
    return null;
  }
}

// Late import keeps the module's pure helpers usable in browser-free tests.
function requireFs() {
  return process.getBuiltinModule('node:fs');
}

export class ScopeStore {
  constructor(file) {
    this.file = file;
    this.doc = { version: 1, sessions: {} };
    this.loaded = false;
    this.queue = Promise.resolve();
  }

  async load() {
    if (this.loaded) return this.doc;
    this.loaded = true;
    try {
      const raw = await readFile(this.file, 'utf8');
      const doc = JSON.parse(raw);
      if (doc && doc.version === 1 && doc.sessions && typeof doc.sessions === 'object') {
        this.doc = { version: 1, sessions: { ...doc.sessions } };
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        this.doc = { version: 1, sessions: {}, corrupt: String(error?.message || error) };
      }
    }
    return this.doc;
  }

  /** One session's selected target, or null when it inherits the cwd. */
  async forSession(sessionId) {
    if (typeof sessionId !== 'string' || sessionId === '') return null;
    await this.load();
    const raw = this.doc.sessions[sessionId];
    if (typeof raw !== 'string' || raw === '') return null;
    return normalizeTarget(raw);
  }

  async set(sessionId, target) {
    if (typeof sessionId !== 'string' || sessionId === '') throw new Error('a live session id is required');
    const normalized = normalizeTarget(target);
    if (!normalized) throw new Error(`target is not an existing directory: ${target}`);
    await this.load();
    return this._enqueue(async () => {
      const next = { ...this.doc, sessions: { ...this.doc.sessions, [sessionId]: normalized } };
      await this._write(next);
      this.doc = next;
      return normalized;
    });
  }

  async clear(sessionId) {
    if (typeof sessionId !== 'string' || sessionId === '') return false;
    await this.load();
    return this._enqueue(async () => {
      if (!(sessionId in this.doc.sessions)) return false;
      const sessions = { ...this.doc.sessions };
      delete sessions[sessionId];
      const next = { ...this.doc, sessions };
      await this._write(next);
      this.doc = next;
      return true;
    });
  }

  _enqueue(task) {
    const result = this.queue.then(task, task);
    // A failed write should be reported to its caller, but must not poison the queue.
    this.queue = result.then(() => undefined, () => undefined);
    return result;
  }

  async _write(next) {
    await mkdir(dirname(this.file), { recursive: true });
    const tmp = `${this.file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
    try {
      await writeFile(tmp, JSON.stringify(next, null, 2) + '\n', 'utf8');
      await rename(tmp, this.file);
    } catch (error) {
      try { await unlink(tmp); } catch { /* best effort */ }
      throw error;
    }
  }
}
