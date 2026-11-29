/**
 * Agent bridge for the standalone console.
 *
 * Two facts shape this module:
 *   1. the LLM route lives in the agent runtime, not in the console, so the
 *      console stores *which* route to use and hands it to the launcher
 *      through the environment;
 *   2. an agent run leaves a session log (zstd-compressed JSONL) which is the
 *      only faithful record of reasoning and tool calls -- the console
 *      parses it instead of re-deriving anything.
 *
 * Nothing here writes into the audited project.
 */
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { zstdDecompressSync } from 'node:zlib'

const ZSTD_MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd])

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

/** One-line label for an injected context block, so the timeline stays readable. */
function contextLabel(body) {
  if (body.includes('available_skills')) return '注入：skill 目录'
  if (body.includes('workspace instructions')) return '注入：工作区指令（AGENTS.md 等）'
  if (body.includes('runtime context')) return '注入：运行时上下文（沙箱/审批/时区）'
  if (body.includes('notify_agent')) return '注入：协作通知'
  return '注入：系统提醒'
}

function textOf(content) {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content
    .filter((p) => p && p.type === 'text' && typeof p.text === 'string')
    .map((p) => p.text)
    .join('')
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
      // Injected context (workspace instructions, skill catalogue, runtime
      // snapshot) is a user message too. Keeping it in the timeline is right --
      // it is what the model actually read -- but it must not look like the
      // operator's request, and it must not blow up the view.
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

export function createAgentBridge(options) {
  const stateDir = options.stateDir
  const defaultHome = options.dshHome ?? join(homedir(), '.ctxh')
  const configFile = join(stateDir, 'agent.json')
  const defaultRunner = options.runner ?? ''

  function readConfig() {
    const fallback = {
      provider: 'commandcode',
      model: 'deepseek/deepseek-v4.1-flash',
      reasoningEffort: 'max',
      dshHome: defaultHome,
      profile: 'ctxh',
      runner: defaultRunner,
      apiKeyEnv: 'COMMANDCODE_API_KEY',
    }
    let stored = {}
    try {
      stored = JSON.parse(readFileSync(configFile, 'utf8'))
    } catch {
      /* no config yet */
    }
    const merged = { ...fallback, ...stored }
    merged.apiKeyPresent = Boolean(merged.apiKey || process.env[merged.apiKeyEnv])
    merged.apiKeyFromEnv = Boolean(process.env[merged.apiKeyEnv])
    merged.runnerPresent = Boolean(merged.runner) && existsSync(merged.runner)
    merged.sessionsRootPresent = existsSync(join(merged.dshHome, 'sessions'))
    delete merged.apiKey
    return merged
  }

  /** Same merge, but keeps the stored key: only the launcher may see it. */
  function readStoredConfig() {
    const raw = readConfig();
    let stored = {};
    try {
      stored = JSON.parse(readFileSync(configFile, 'utf8'));
    } catch {
      /* no config yet */
    }
    return { ...raw, apiKey: stored.apiKey };
  }

  function writeConfig(patch) {
    mkdirSync(stateDir, { recursive: true })
    const current = readConfig()
    const next = { ...current, ...patch }
    // A blank or literal "null"/"undefined" from a client form must not
    // overwrite a working key with a value the provider will reject.
    if (next.apiKey !== undefined) {
      const k = String(next.apiKey).trim()
      if (!k || k === 'null' || k === 'undefined') delete next.apiKey
      else next.apiKey = k
    }
    for (const k of ['apiKeyPresent', 'apiKeyFromEnv', 'runnerPresent', 'sessionsRootPresent']) delete next[k]
    writeFileSync(configFile, JSON.stringify(next, null, 2))
    return readConfig()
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

  /** Sessions recorded by any agent runtime under the configured home. */
  function listSessions() {
    const home = readConfig().dshHome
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

  /** Run one agent turn through the configured launcher. */
  function run(prompt, cwd, timeoutMs = 600000) {
    const cfg = readStoredConfig()
    if (!cfg.runner) return Promise.resolve({ ok: false, error: 'agent runner 未配置' })
    const env = { ...process.env, CTXH_HOME: cfg.dshHome, DSH_HOME: cfg.dshHome }
    // The route and the credential both come from the console settings, so one
    // console can drive several models without editing any profile file.
    const rawKey = cfg.apiKey || process.env[cfg.apiKeyEnv || 'COMMANDCODE_API_KEY'] || '';
    if (rawKey && cfg.apiKeyEnv) env[cfg.apiKeyEnv] = rawKey
    if (cfg.provider) env.CTXH_PROVIDER = cfg.provider
    if (cfg.model) env.CTXH_MODEL = cfg.model
    if (cfg.reasoningEffort) env.CTXH_EFFORT = cfg.reasoningEffort
    const before = listSessions().map((s) => s.sessionId)
    return new Promise((resolvePromise) => {
      // A script runner (bash/sh, or the ctxh launcher without a suffix) has to
      // go through a shell interpreter; a compiled runner is spawned directly.
      // Launcher forms, in the order they occur on Windows:
      //   .cmd / .bat  -> let cmd run it (Node needs shell:true for these)
      //   .sh / no ext -> a POSIX script, hand it to bash
      //   otherwise    -> a binary, spawn directly
      const runnable = cfg.runner;
      const isCmd = /\.(cmd|bat)$/i.test(runnable);
      const isPosixScript = /\.(sh|bash)$/i.test(runnable) || !/\.[a-z0-9]+$/i.test(runnable);
      let child;
      if (isCmd) {
        child = spawn(runnable, [prompt], { cwd, env, windowsHide: true, shell: true });
      } else if (isPosixScript) {
        child = spawn(process.env['CTX_CONSOLE_SHELL'] || 'bash', [runnable, prompt], { cwd, env, windowsHide: true });
      } else {
        child = spawn(runnable, [prompt], { cwd, env, windowsHide: true });
      }
      let stdout = ''
      let stderr = ''
      const timer = setTimeout(() => {
        try {
          child.kill()
        } catch {
          /* already gone */
        }
      }, timeoutMs)
      child.stdout.on('data', (b) => {
        stdout += b.toString('utf8')
      })
      child.stderr.on('data', (b) => {
        stderr += b.toString('utf8')
      })
      child.on('error', (err) => {
        clearTimeout(timer)
        resolvePromise({ ok: false, error: String(err) })
      })
      child.on('close', (code) => {
        clearTimeout(timer)
        const fresh = listSessions().find((s) => !before.includes(s.sessionId))
        resolvePromise({
          ok: code === 0,
          code,
          sessionId: fresh ? fresh.sessionId : null,
          stdout: stdout.slice(-20000),
          stderr: stderr.slice(-8000),
        })
      })
    })
  }

  return { readConfig, writeConfig, listSessions, readTrace, run }
}
