/** Bundled runtime skill registration for the CTX-Audit audit methodology. */
import { readFileSync } from 'node:fs';

export const SKILL_SOURCE = 'bundled';
const SKILL_ROOT_URL = new URL('../', import.meta.url);
const SKILL_MANIFEST = Object.freeze([{ id: 'ctx-audit-auditor', path: 'skills/ctx-audit-auditor/SKILL.md' }]);
const FALLBACK_DESCRIPTION = 'CTX-Audit 审计执行手册：证据优先的代码审计流程、工具用法与判定契约。';

function unquote(value) {
  if (value.length >= 2) {
    const first = value[0]; const last = value[value.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) return value.slice(1, -1);
  }
  return value;
}

/** Parse the flat YAML frontmatter subset used by the shipped skill. */
export function parseSkillDocument(text) {
  const source = typeof text === 'string' ? text : '';
  const match = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---\r?\n?/u.exec(source);
  if (match === null) return { name: '', description: '', content: source.trim() };
  const fields = {};
  for (const line of match[1].split(/\r?\n/u)) {
    const pair = /^([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(.*)$/u.exec(line);
    if (pair !== null) fields[pair[1]] = unquote(pair[2].trim());
  }
  const whenToUse = fields.whenToUse !== undefined && fields.whenToUse.length > 0 ? fields.whenToUse : undefined;
  return {
    name: fields.name ?? '',
    description: fields.description ?? '',
    ...(whenToUse === undefined ? {} : { whenToUse }),
    content: source.slice(match[0].length).trim(),
  };
}

export function loadBundledSkills(log = () => {}) {
  const documents = [];
  for (const descriptor of SKILL_MANIFEST) {
    try {
      const text = readFileSync(new URL(descriptor.path, SKILL_ROOT_URL), 'utf8');
      const parsed = parseSkillDocument(text);
      if (parsed.content.length === 0) { log(`ctx-audit: bundled skill "${descriptor.id}" has no body; skipped`); continue; }
      documents.push({ id: descriptor.id, document: parsed });
    } catch (error) {
      log(`ctx-audit: bundled skill "${descriptor.id}" could not be read: ${error instanceof Error ? error.message : String(error)}; skipped`);
    }
  }
  return documents;
}

/**
 * Register every bundled skill on ctx.skills. Best effort; returns all names
 * registered and an idempotent disposer.
 */
export function registerCtxSkills(skills, options = {}) {
  const log = options.log ?? (() => {});
  const result = { names: [], errors: [], dispose: () => {} };
  if (!skills || typeof skills.register !== 'function') {
    log('ctx-audit: host exposes no skill registry; bundled auditor skill was not registered');
    return result;
  }
  const disposers = [];
  let disposed = false;
  result.dispose = () => {
    if (disposed) return;
    disposed = true;
    while (disposers.length > 0) {
      const release = disposers.pop();
      try { release?.(); } catch (error) { log(`ctx-audit: releasing bundled skill failed: ${error instanceof Error ? error.message : String(error)}`); }
    }
  };
  for (const { id, document } of loadBundledSkills(log)) {
    const name = /^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(document.name) ? document.name : id;
    const registration = {
      name,
      description: document.description.length > 0 ? document.description : FALLBACK_DESCRIPTION,
      ...(document.whenToUse === undefined ? {} : { whenToUse: document.whenToUse }),
      source: SKILL_SOURCE,
      resourceBase: { kind: 'opaque', description: 'The local CTX-Audit engine, reached through the mcp__ctxaudit__* native tools; no files are relative to this document.' },
      content: document.content,
    };
    try {
      const release = skills.register(registration);
      if (typeof release === 'function') disposers.push(release);
      result.names.push(name);
    } catch (error) {
      const message = `ctx-audit: registering bundled skill "${name}" failed: ${error instanceof Error ? error.message : String(error)}`;
      log(message); result.errors.push(message);
    }
  }
  return result;
}

export { SKILL_MANIFEST, FALLBACK_DESCRIPTION };
