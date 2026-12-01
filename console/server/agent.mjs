/**
 * Agent bridge for the standalone console.
 *
 * Three facts shape this module.
 *
 *  1. The LLM route lives in the agent runtime, not here, so the console
 *     stores which route to use and hands it to the launcher through the
 *     environment.
 *  2. Configuration has two levels. Global settings are the default for
 *     every workspace; a workspace may override any field. Writing an
 *     override is a deliberate act, so a workspace with no overrides keeps
 *     tracking the global values as they change.
 *  3. An agent run leaves a session log (zstd JSONL), which is the only
 *     faithful record of reasoning, tool calls and injected context. The
 *     console parses it instead of re-deriving anything.
 */
import { execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { zstdDecompressSync } from 'node:zlib'

/**
 * Repetition trip-wire.
 *
 * A model that starts restating its own plan ("let me do the reads. let me
 * go. ok, let me do the reads.") will keep doing it until the output budget
 * is gone. That budget is measured in hundreds of thousands of tokens, so the
 * failure is slow and expensive, and the error it finally produces names the
 * symptom rather than the cause. Watch the stream instead: a long run is
 * normal, the same line over and over is not.
 */
export function createLoopGuard(options = {}) {
  const windowSize = options.windowSize ?? 60
  const distinctFloor = options.distinctFloor ?? 8
  const minLines = options.minLines ?? 40
  const seen = []
  let tripped = null

  function push(chunk) {
    if (tripped) return null
    for (const raw of String(chunk).split(/\r?\n/)) {
      const line = raw.trim()
      // Short interjections carry no information either way, and DSH prefixes
      // its own diagnostics, so only count a line that could be reasoning.
      if (line.length < 6) continue
      seen.push(line)
      if (seen.length > windowSize) seen.shift()
      if (seen.length < minLines) continue
      const distinct = new Set(seen).size
      if (distinct <= distinctFloor) {
        tripped = {
          kind: 'degenerate_loop',
          distinct,
          window: seen.length,
          sample: seen.slice(-6),
        };
        return tripped
      }
    }
    return null
  }

  return {
    push,
    get tripped() {
      return tripped
    },
  }
}
const ZSTD_MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd])
const FIELDS = ['provider', 'model', 'reasoningEffort', 'dshHome', 'profile', 'runner', 'apiKeyEnv']

/**
 * Persona injected ahead of each task.
 *
 * A headless composition never selects an agent preset, so the audit persona
 * declared by the preset is never applied there -- only the skill is offered,
 * and the model has no reason to load it. Both launchers therefore carry the
 * persona as the leading instruction of the task. The text is read from the
 * preset itself so the two cannot drift.
 */
let personaCache
function auditPersona(repoRoot) {
  if (personaCache !== undefined) return personaCache
  personaCache = null
  try {
    const out = execFileSync(process.execPath, [join(repoRoot, 'harness', 'scripts', 'extract-persona.mjs')], {
      encoding: 'utf8',
      timeout: 10000,
    })
    const text = String(out).trim()
    if (text) personaCache = text
  } catch {
    /* a missing persona must not block a run */
  }
  return personaCache
}

/** Decode a file of concatenated zstd frames into UTF-8 text. */
function decodeFrames(buf) {
  const offsets = []
  for (let i = 0; i + 4 <= buf.length; i += 1) {
    if (buf.compare(ZSTD_MAGIC, 0, 4, i, i + 4) === 0) offsets.push(i)
  }
  if (offsets.length === 0) {
    try {
      return zstdDecompressSync(buf).toString('utf8')
    } catch {
      return ''
    }
  }
  const parts = []
  for (let k = 0; k < offsets.length; k += 1) {
    const start = offsets[k]
    for (const end of [offsets[k + 1] ?? buf.length, buf.length]) {
      try {
        parts.push(zstdDecompressSync(buf.subarray(start, end)))
        break
      } catch {
        /* frame boundary inside; try the wider slice */
      }
    }
  }
  return Buffer.concat(parts).toString('utf8')
}

function textOf(content) {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content
    .filter((p) => p && p.type === 'text' && typeof p.text === 'string')
    .map((p) => p.text)
    .join('')
}

/** One-line label for an injected context block, so the timeline stays readable. */
function contextLabel(body) {
  if (body.includes('available_skills')) return '注入：skill 目录'
  if (body.includes('workspace instructions')) return '注入：工作区指令（AGENTS.md 等）'
  if (body.includes('runtime context')) return '注入：运行时上下文（沙箱/审批/时区）'
  if (body.includes('notify_agent')) return '注入：协作通知'
  return '注入：系统提醒'
}

/** Read one session log into a renderable timeline. */
function parseTimeline(text, limit = 400) {
  const events = []
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let ev
    try {
      ev = JSON.parse(line)
    } catch {
      continue
    }
    const at = Number(ev.time ?? 0) || undefined
    if (ev.type === 'user/message') {
      const body = textOf(ev.data && ev.data.content)
      if (!body.trim()) continue
      // Injected context is a user message too. Keeping it is right -- it is
      // what the model actually read -- but it must not look like the request.
      if (body.trimStart().startsWith('<system-reminder>')) {
        const label = contextLabel(body)
        events.push({ kind: 'context', at, text: label + '（' + body.length + ' 字符）' })
        continue
      }
      events.push({ kind: 'user', at, text: body.trim().slice(0, 4000) })
      continue
    }
    if (ev.type === 'assistant/message') {
      const parts = (ev.data && ev.data.message && ev.data.message.content) || []
      for (const part of parts) {
        if (part && part.type === 'text' && part.text && part.text.trim()) {
          events.push({ kind: 'assistant', at, text: part.text.trim() })
        } else if (part && part.type === 'reasoning' && part.text && part.text.trim()) {
          events.push({ kind: 'reasoning', at, text: part.text.trim() })
        }
      }
      continue
    }
    if (ev.type === 'tool/call') {
      const raw = ev.data && ev.data.arguments
      const args = typeof raw === 'string' ? raw : JSON.stringify(raw ?? {})
      events.push({ kind: 'tool', at, tool: String((ev.data && ev.data.name) || ''), text: args.slice(0, 600) })
      continue
    }
    if (ev.type === 'tool/result') {
      const msg = ev.data && ev.data.message
      events.push({ kind: 'result', at, isError: Boolean(msg && msg.isError), text: textOf(msg && msg.content).slice(0, 1200) })
    }
  }
  return events.slice(-limit)
}

/** DSH names a session directory after the cwd; reproduce that mapping. */
function workspaceSlug(dir) {
  return '--' + String(dir).replace(/[:\\/]+/g, '-') + '--'
}
export function createAgentBridge(options) {
  const stateDir = options.stateDir
  const defaultHome = options.dshHome ?? join(homedir(), '.ctxh')
  const configFile = join(stateDir, 'agent.json')
  const defaultRunner = options.runner ?? ''
  const repoRoot = options.repoRoot ?? join(process.cwd(), '..')

  function defaults() {
    return {
      provider: 'commandcode',
      model: 'deepseek/deepseek-v4.1-flash',
      reasoningEffort: 'max',
      dshHome: defaultHome,
      profile: 'ctxh',
      runner: defaultRunner,
      apiKeyEnv: 'COMMANDCODE_API_KEY',
    }
  }

  /** Raw stored document, with a one-time migration from the flat layout. */
  function readDoc() {
    let stored = {}
    try {
      stored = JSON.parse(readFileSync(configFile, 'utf8'))
    } catch {
      /* no config yet */
    }
    if (!stored.global) {
      // Earlier versions stored one flat object; it was the global level.
      const legacy = {}
      for (const k of FIELDS.concat(['apiKey'])) {
        if (stored[k] !== undefined) legacy[k] = stored[k]
      }
      stored = { global: legacy, workspaces: {} }
    }
    if (!stored.workspaces) stored.workspaces = {}
    return stored
  }

  function writeDoc(doc) {
    mkdirSync(stateDir, { recursive: true })
    writeFileSync(configFile, JSON.stringify(doc, null, 2))
  }

  /** Strip fields a client form may send as blanks over a working value. */
  function sanitize(patch) {
    const out = {}
    for (const k of FIELDS) {
      if (patch[k] !== undefined) {
        const v = String(patch[k]).trim()
        if (v) out[k] = v
      }
    }
    if (patch.apiKey !== undefined) {
      const k = String(patch.apiKey).trim()
      if (k && k !== 'null' && k !== 'undefined') out.apiKey = k
    }
    return out
  }

  /** Effective settings for a workspace: defaults, then global, then override. */
  function effective(workspaceId) {
    const doc = readDoc()
    const merged = { ...defaults(), ...doc.global }
    const override = workspaceId ? doc.workspaces[workspaceId] : undefined
    const applied = { ...merged, ...(override || {}) }
    applied.apiKeyPresent = Boolean(applied.apiKey || process.env[applied.apiKeyEnv])
    applied.apiKeyFromEnv = Boolean(process.env[applied.apiKeyEnv])
    applied.apiKeyFromStore = Boolean(applied.apiKey)
    applied.runnerPresent = Boolean(applied.runner) && existsSync(applied.runner)
    applied.sessionsRootPresent = existsSync(join(applied.dshHome, 'sessions'))
    applied.scope = override ? 'workspace' : 'global'
    applied.overrides = override ? Object.keys(override) : []
    delete applied.apiKey
    return applied
  }

  /** The launcher is the only reader of the key. */
  function effectiveWithKey(workspaceId) {
    const doc = readDoc()
    const override = workspaceId ? doc.workspaces[workspaceId] : undefined
    return { ...defaults(), ...doc.global, ...(override || {}) }
  }

  /**
   * Persist a patch.
   *
   * With a workspace id the patch becomes an override for that workspace;
   * without one it changes the global level. Clearing is explicit: pass
   * reset:true to drop the override and go back to inheriting.
   */
  function writeConfig(patch, workspaceId, reset) {
    const doc = readDoc()
    if (workspaceId) {
      if (reset) {
        delete doc.workspaces[workspaceId]
      } else {
        doc.workspaces[workspaceId] = { ...(doc.workspaces[workspaceId] || {}), ...sanitize(patch) }
      }
    } else {
      doc.global = { ...doc.global, ...sanitize(patch) }
    }
    writeDoc(doc)
    return effective(workspaceId)
  }

  function readConfig(workspaceId) {
    return effective(workspaceId)
  }

  function safeReaddir(dir) {
    try {
      return readdirSync(dir, { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => e.name)
    } catch {
      return []
    }
  }

  /** Sessions recorded under the configured home, tagged with their workspace. */
  function listSessions(dshHome) {
    const doc = readDoc()
    const home = dshHome || doc.global.dshHome || defaultHome
    const root = join(home, 'sessions')
    const out = []
    if (!existsSync(root)) return out
    for (const slug of safeReaddir(root)) {
      const slugDir = join(root, slug)
      for (const id of safeReaddir(slugDir)) {
        const dir = join(slugDir, id)
        let files = []
        try {
          files = readdirSync(dir).filter((f) => f.endsWith('.jsonl.zstd'))
        } catch {
          continue
        }
        for (const name of files) {
          const full = join(dir, name)
          let st
          try {
            st = statSync(full)
          } catch {
            continue
          }
          out.push({ sessionId: id, workspace: slug, file: full, bytes: st.size, updatedAt: st.mtime.toISOString() })
        }
      }
    }
    return out.sort((a, b) => (a.updatedAt < b.updatedAt ? 1 : -1))
  }

  function readTrace(sessionId, limit) {
    const hit = listSessions().find((s) => s.sessionId === sessionId)
    if (!hit) return null
    const text = decodeFrames(readFileSync(hit.file))
    return { sessionId, workspace: hit.workspace, updatedAt: hit.updatedAt, events: parseTimeline(text, limit) }
  }
  /**
   * Run one agent turn.
   *
   * cwd comes from the caller's workspace, never from the console process:
   * the agent audits the selected project, and the engine resolves its own
   * project root from that cwd. Passing a session id continues an existing
   * session instead of starting a new one.
   */
  function run({ prompt, cwd, workspaceId, sessionId, timeoutMs = 900000 }) {
    const cfg = effectiveWithKey(workspaceId)
    if (!cfg.runner) return Promise.resolve({ ok: false, error: 'agent runner 未配置' })
    if (!cwd) return Promise.resolve({ ok: false, error: 'cwd 不能为空' })
    const env = { ...process.env, CTXH_HOME: cfg.dshHome, DSH_HOME: cfg.dshHome }
    if (cfg.provider) env.CTXH_PROVIDER = cfg.provider
    if (cfg.model) env.CTXH_MODEL = cfg.model
    if (cfg.reasoningEffort) env.CTXH_EFFORT = cfg.reasoningEffort
    const rawKey = cfg.apiKey || process.env[cfg.apiKeyEnv || 'COMMANDCODE_API_KEY'] || ''
    if (rawKey && cfg.apiKeyEnv) env[cfg.apiKeyEnv] = rawKey
    // Carry the audit persona into the task, unless the caller already did or
    // opted out: a headless run never selects a preset, so nothing else applies it.
    const persona = cfg.auditPersona === false ? null : auditPersona(options.repoRoot)
    const task = persona && !prompt.includes('ctx-audit-auditor')
      ? persona + '\n\n---\n\nTask:\n' + prompt
      : prompt
    const args = sessionId ? ['--session-id', sessionId, task] : [task]
    const before = listSessions(cfg.dshHome).map((s) => s.sessionId)
    return new Promise((resolvePromise) => {
      // Launcher forms, in the order they occur on Windows:
      //   .cmd / .bat  -> let cmd run it (Node needs shell:true for these)
      //   .sh / no ext -> a POSIX script, hand it to bash
      //   otherwise    -> a binary, spawn directly
      const runnable = cfg.runner
      const isCmd = /\.(cmd|bat)$/i.test(runnable)
      const isPosixScript = /\.(sh|bash)$/i.test(runnable) || !/\.[a-z0-9]+$/i.test(runnable)
      let child
      if (isCmd) {
        child = spawn(runnable, args, { cwd, env, windowsHide: true, shell: true })
      } else if (isPosixScript) {
        child = spawn(process.env['CTX_CONSOLE_SHELL'] || 'bash', [runnable, ...args], { cwd, env, windowsHide: true })
      } else {
        child = spawn(runnable, args, { cwd, env, windowsHide: true })
      }
      let stdout = ''
      let stderr = ''
      const guard = createLoopGuard()
      let loopKill = null
      const trip = (info) => {
        if (loopKill) return
        loopKill = info
        try {
          child.kill()
        } catch {
          /* already gone */
        }
      }
      const timer = setTimeout(() => {
        try {
          child.kill()
        } catch {
          /* already gone */
        }
      }, timeoutMs)
      child.stdout.on('data', (b) => {
        const text = b.toString('utf8')
        stdout += text
        const info = guard.push(text)
        if (info) trip(info)
      })
      child.stderr.on('data', (b) => {
        const text = b.toString('utf8')
        stderr += text
        const info = guard.push(text)
        if (info) trip(info)
      })
      child.on('error', (err) => {
        clearTimeout(timer)
        resolvePromise({ ok: false, error: String(err) })
      })
      child.on('close', (code) => {
        clearTimeout(timer)
        const after = listSessions(cfg.dshHome)
        const fresh = sessionId ? after.find((s) => s.sessionId === sessionId) : after.find((s) => !before.includes(s.sessionId))
        resolvePromise({
          ok: code === 0 && !loopKill,
          code,
          sessionId: fresh ? fresh.sessionId : (sessionId || null),
          continued: Boolean(sessionId),
          // A killed run is reported as what it is, not as a mysterious exit
          // code: the caller needs to know the model was restating itself.
          stoppedBy: loopKill ? 'degenerate_loop' : null,
          loop: loopKill,
          error: loopKill
            ? '模型陷入重复推理（窗口 ' + loopKill.window + ' 行里只有 ' + loopKill.distinct + ' 种内容），已中止。建议：缩小任务范围或降低推理强度后重试。'
            : undefined,
          stdout: stdout.slice(-20000),
          stderr: stderr.slice(-8000),
        })
      })
    })
  }

  return { readConfig, writeConfig, listSessions, readTrace, run, workspaceSlug };
}