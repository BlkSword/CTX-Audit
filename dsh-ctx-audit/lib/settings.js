/**
 * Owner-managed runtime settings for the local CTX-Audit host.
 *
 * These are intentionally separate from the profile's static plugin config:
 * the user can change the active audit workspace and executable location from
 * Settings → CTX-Audit without editing YAML. Nothing here connects an engine;
 * a saved change only affects the next explicit manual connect.
 */
import { mkdir, readFile, writeFile, rename, unlink } from 'node:fs/promises';
import { dirname } from 'node:path';

export class RuntimeSettingsStore {
  constructor(file, defaults = {}) {
    this.file = file;
    this.doc = {
      version: 1,
      workspace: typeof defaults.workspace === 'string' ? defaults.workspace : '',
      enginePath: typeof defaults.enginePath === 'string' ? defaults.enginePath : '',
    };
    this.loaded = false;
    this.loading = null;
    this.queue = Promise.resolve();
  }

  async load() {
    if (this.loaded) return this.doc;
    if (!this.loading) this.loading = (async () => {
      try {
        const parsed = JSON.parse(await readFile(this.file, 'utf8'));
        if (parsed && parsed.version === 1) {
          if (typeof parsed.workspace === 'string' && parsed.workspace.length <= 4096) this.doc = { ...this.doc, workspace: parsed.workspace };
          if (typeof parsed.enginePath === 'string' && parsed.enginePath.length <= 4096) this.doc = { ...this.doc, enginePath: parsed.enginePath };
        }
      } catch (error) {
        if (error?.code !== 'ENOENT') this.corrupt = String(error?.message || error);
      }
      this.loaded = true;
      return this.doc;
    })();
    return this.loading;
  }

  async update(patch) {
    await this.load();
    return this._enqueue(async () => {
      const next = { ...this.doc };
      if (patch && typeof patch.workspace === 'string') next.workspace = patch.workspace;
      if (patch && typeof patch.enginePath === 'string') next.enginePath = patch.enginePath;
      await this._write(next);
      this.doc = next;
      return { ...this.doc };
    });
  }

  get snapshot() { return { ...this.doc }; }

  _enqueue(task) {
    const result = this.queue.then(task, task);
    this.queue = result.then(() => undefined, () => undefined);
    return result;
  }

  async _write(next) {
    await mkdir(dirname(this.file), { recursive: true });
    const tmp = this.file + '.' + process.pid + '.' + Date.now() + '.' + Math.random().toString(36).slice(2) + '.tmp';
    try {
      await writeFile(tmp, JSON.stringify(next, null, 2) + '\n', 'utf8');
      await rename(tmp, this.file);
    } catch (error) {
      try { await unlink(tmp); } catch { /* best effort */ }
      throw error;
    }
  }
}
