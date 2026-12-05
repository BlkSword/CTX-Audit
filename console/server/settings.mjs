/**
 * Console settings: one document, two levels, four sections.
 *
 * The console has two things worth configuring: the engine's budgets, and its
 * own cache and concurrency. They live in one document with one precedence
 * rule -- global, then the workspace -- because a page that saves settings in
 * two shapes is a page whose settings eventually disagree with themselves.
 *
 * Every writer strips blanks instead of storing them: a form that submits an
 * empty field is clearing nothing, and overwriting a working value with "" is
 * how a working setup becomes a broken one.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

export const SECTIONS = {
  engine: {
    readOnly: true,
    maxToolBytes: 65536,
    indexMaxFiles: 2000,
    verifyDir: '',
    binary: '',
  },
  console: {
    cacheTtlMs: 120000,
    runTimeoutMs: 1800000,
    maxParallelRuns: 4,
  },
}

/** Fields a client may write, per section. Anything else is ignored. */
const WRITABLE = {
  engine: ['readOnly', 'maxToolBytes', 'indexMaxFiles', 'verifyDir', 'binary'],
  console: ['cacheTtlMs', 'runTimeoutMs', 'maxParallelRuns'],
}

const NUMERIC = new Set(['maxToolBytes', 'indexMaxFiles', 'cacheTtlMs', 'runTimeoutMs', 'maxParallelRuns']);

export function createSettingsStore(options) {
  const stateDir = options.stateDir
  const file = join(stateDir, 'settings.json')

  function readDoc() {
    let raw = {}
    try {
      raw = JSON.parse(readFileSync(file, 'utf8'))
    } catch {
      raw = migrateLegacy()
    }
    const doc = { global: {}, workspaces: {} }
    for (const section of Object.keys(SECTIONS)) {
      doc.global[section] = { ...SECTIONS[section], ...(raw.global && raw.global[section]) }
    }
    if (raw.workspaces) doc.workspaces = raw.workspaces
    return doc
  }

  /**
   * Earlier versions stored an LLM route and a runtime launcher here. Neither
   * exists any more -- the console has no LLM and starts no agent -- so the
   * migration only has to ignore the old file, not read it.
   */
  function migrateLegacy() {
    return { global: {}, workspaces: {} }
  }

  function writeDoc(doc) {
    mkdirSync(stateDir, { recursive: true })
    writeFileSync(file, JSON.stringify(doc, null, 2))
  }

  /** Coerce one submitted value to the section field type; null means "drop it". */
  function coerce(section, key, value) {
    if (value === undefined || value === null) return undefined
    const dflt = SECTIONS[section][key]
    if (typeof dflt === 'boolean') return Boolean(value)
    if (NUMERIC.has(key)) {
      const n = Number(value)
      return Number.isFinite(n) ? n : undefined
    }
    const text = String(value).trim()
    if (!text) return ''
    if (key === 'apiKey' && (text === 'null' || text === 'undefined')) return ''
    return text
  }

  function sanitize(section, patch) {
    const out = {}
    for (const key of WRITABLE[section] || []) {
      if (patch[key] === undefined) continue
      const v = coerce(section, key, patch[key])
      if (v === undefined) continue
      if (v === '') continue
      out[key] = v
    }
    return out
  }

  /** Effective settings for a workspace. Secrets are masked by the caller. */
  function effective(workspaceId) {
    const doc = readDoc()
    const override = workspaceId ? doc.workspaces[workspaceId] || {} : {}
    const out = {}
    for (const section of Object.keys(SECTIONS)) {
      out[section] = { ...doc.global[section], ...(override[section] || {}) }
    }
    out.scope = Object.keys(override).length > 0 ? 'workspace' : 'global'
    out.overrides = Object.keys(override);
    return out
  }

  function write(patch, workspaceId, reset) {
    const doc = readDoc()
    if (workspaceId) {
      if (reset) {
        delete doc.workspaces[workspaceId]
      } else {
        const target = { ...(doc.workspaces[workspaceId] || {}) }
        for (const section of Object.keys(SECTIONS)) {
          const clean = sanitize(section, patch[section] || patch);
          if (Object.keys(clean).length > 0) target[section] = { ...(target[section] || {}), ...clean }
        }
        doc.workspaces[workspaceId] = target
      }
    } else {
      for (const section of Object.keys(SECTIONS)) {
        const clean = sanitize(section, patch[section] || patch);
        if (Object.keys(clean).length > 0) doc.global[section] = { ...doc.global[section], ...clean }
      }
    }
    writeDoc(doc)
    return effective(workspaceId)
  }

  /** Environment the engine expects, derived from the engine section. */
  function engineEnv(workspaceId) {
    const e = effective(workspaceId).engine
    const env = {}
    if (e.maxToolBytes) env.CTX_AUDIT_MAX_TOOL_BYTES = String(e.maxToolBytes)
    if (e.indexMaxFiles) env.CTX_AUDIT_INDEX_MAX_FILES = String(e.indexMaxFiles)
    if (e.verifyDir) env.CTX_AUDIT_VERIFY_DIR = e.verifyDir
    return env
  }

  return { effective, write, engineEnv, file };
}
