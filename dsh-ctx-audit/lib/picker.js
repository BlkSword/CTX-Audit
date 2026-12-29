/** Owner-local target picker preferences: favorites and recent selections. */
import { mkdir, readFile, writeFile, rename, unlink } from 'node:fs/promises';
import { dirname } from 'node:path';
import { normalizeTarget } from './scope.js';

export class TargetPickerPrefs {
  constructor(file, anchors = []) {
    this.file = file;
    this.anchors = new Set(Array.isArray(anchors) ? anchors : []);
    this.doc = { version: 1, favorites: [], recent: [] };
    this.loaded = false;
    this.loading = null;
    this.queue = Promise.resolve();
  }
  async load() {
    if (this.loaded) return this.doc;
    if (!this.loading) this.loading = (async () => {
      try {
        const raw = await readFile(this.file, 'utf8');
        const doc = JSON.parse(raw);
        if (doc && doc.version === 1 && Array.isArray(doc.favorites) && Array.isArray(doc.recent)) {
          this.doc = { version: 1, favorites: this._valid(doc.favorites), recent: this._valid(doc.recent) };
        }
      } catch (error) {
        if (error?.code !== 'ENOENT') this.doc = { version: 1, favorites: [], recent: [], corrupt: String(error?.message || error) };
      }
      this.loaded = true;
      return this.doc;
    })();
    return this.loading;
  }
  _valid(list) {
    const out = [];
    for (const value of list) {
      if (typeof value !== 'string') continue;
      const normalized = normalizeTarget(value);
      if (normalized && !out.includes(normalized)) out.push(normalized);
    }
    return out;
  }
  _normalizeList(list) { return [...new Set(list.map((value) => normalizeTarget(value)).filter(Boolean))]; }
  isAnchor(path) { return this.anchors.has(path); }
  isFavorite(path) { return this.doc.favorites.includes(path); }
  isRecent(path) { return this.doc.recent.includes(path); }
  async snapshot() {
    await this.load();
    return {
      anchors: [...this.anchors].map((path) => ({ path, name: path.split(/[\\/]/).filter(Boolean).pop() || path, anchor: true })),
      favorites: this.doc.favorites.map((path) => ({ path, name: path.split(/[\\/]/).filter(Boolean).pop() || path, favorite: true })),
      recent: this.doc.recent.map((path) => ({ path, name: path.split(/[\\/]/).filter(Boolean).pop() || path, recent: true })),
      persistence: 'per-machine owner preference file (not shared across machines)',
    };
  }
  async toggle(kind, target) {
    const normalized = normalizeTarget(target);
    if (!normalized) throw new Error('target is not an existing directory');
    if (kind !== 'favorite' && kind !== 'recent') throw new Error('kind must be favorite or recent');
    await this.load();
    return this._enqueue(async () => {
      const key = kind === 'favorite' ? 'favorites' : 'recent';
      const current = this.doc[key];
      const nextList = current.includes(normalized) ? current.filter((value) => value !== normalized) : [normalized, ...current.filter((value) => value !== normalized)].slice(0, key === 'favorites' ? 100 : 12);
      const next = { ...this.doc, [key]: nextList, corrupt: undefined };
      await this._write(next);
      this.doc = next;
      return this.snapshot();
    });
  }
  async recordRecent(target) {
    const normalized = normalizeTarget(target);
    if (!normalized) return;
    await this.load();
    return this._enqueue(async () => {
      if (this.doc.recent[0] === normalized) return;
      const next = { ...this.doc, recent: [normalized, ...this.doc.recent.filter((value) => value !== normalized)].slice(0, 12), corrupt: undefined };
      try { await this._write(next); this.doc = next; } catch { /* the selection itself must not fail because recents could not be saved */ }
    });
  }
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
      try { await unlink(tmp); } catch { /* ignore */ }
      throw error;
    }
  }
}
