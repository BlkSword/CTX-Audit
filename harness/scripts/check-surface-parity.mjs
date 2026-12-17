#!/usr/bin/env node
// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0
//
// 三面耦合契约检查：引擎 CLI / MCP 工具面 ↔ 控制台动作与设置 ↔ 插件工具卡 ↔ skill / preset / 公开文档。
//
// 目的：任一面新增/改名/删除了能力，其余面没有跟上时，用一条命令暴露出来，而不是等
// agent 调用不存在的工具或页面点出 404 才发现。它只读源码与二进制接口，不修改项目、
// 不调用会建索引的工具。
//
// 用法：
//   node harness/scripts/check-surface-parity.mjs --bin /path/to/ctx-audit [--json]
//   CTX_AUDIT_BIN=/path/to/ctx-audit npm ...（见 harness/bin/check-surfaces.sh）
//
// 退出码：0 = 全部一致；1 = 有失配（逐项列出 section / check / detail）。

import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const REPO = resolve(__dirname, '../..')
// `spawn` is called with cwd=tmpdir for the MCP handshake, so a relative
// executable path would resolve against tmpdir and fail. Pin it to an absolute
// path once, while bare command names still resolve through PATH.
function pinBin(value) {
  return /[\\/]/.test(value) ? resolve(value) : value
}

// ── 参数 ────────────────────────────────────────────────────────────────
const argv = process.argv.slice(2)
let bin = process.env.CTX_AUDIT_BIN || process.env.CTX_AUDIT_MCP_CMD || 'ctx-audit'
let jsonOut = false
for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === '--bin' && argv[i + 1]) { bin = argv[i + 1]; i += 1 }
  else if (argv[i] === '--json') jsonOut = true
  else if (argv[i] === '--help' || argv[i] === '-h') {
    console.log('usage: node harness/scripts/check-surface-parity.mjs [--bin <ctx-audit>] [--json]')
    process.exit(0)
  }
}

bin = pinBin(bin)

// ── 契约常量（引擎当前默认工具面）────────────────────────────────────────
// 28 个高阶 + 3 个基础 = 31；只读剔除 report_finding / finish_analysis = 29。
const EXPECTED_FULL = [
  'coverage_summary', 'coverage_triage', 'get_project_routes', 'explain_route', 'assert_verdict',
  'slice_backward', 'get_sanitizer_guards', 'get_framework_context', 'candidate_chains',
  'chain_dossier', 'assert_chain_step', 'pr_drift_gate', 'can_reach', 'slice_between',
  'harness_skeleton', 'trace_params', 'payload_viability', 'verify_payload', 'audit_brief',
  'trace_vulnerability_chain', 'audit_workflow', 'autopilot', 'poc_package', 'scan_code',
  'template_sinks', 'authz_candidates', 'drift_signals', 'report_finding',
  'read_file', 'list_files', 'finish_analysis',
]
const WRITE_TOOLS = ['report_finding', 'finish_analysis']
const EXPECTED_READONLY = EXPECTED_FULL.filter((n) => !WRITE_TOOLS.includes(n))
const LEGACY_ONLY = [
  'get_project_index', 'get_symbol_definition', 'get_symbol_references', 'get_call_hierarchy',
  'get_dataflow_path', 'get_incremental_status', 'get_security_baseline',
]
const EXPECTED_CLI = [
  'audit', 'chain', 'explain-route', 'gate', 'payload', 'probe', 'baseline', 'diff-routes',
  'ui', 'authz', 'drift-signals', 'workflow', 'autopilot', 'poc', 'report', 'scan', 'analyze',
  'mcp', 'verify', 'findings', 'rules',
]
const EXPECTED_ACTIONS = [
  'audit', 'chains', 'chain-dossier', 'explain-route', 'payload', 'baseline', 'probe-reach',
  'probe-slice', 'analyze', 'ui', 'authz', 'drift-signals', 'diff-routes', 'gate', 'scan', 'report',
]
const SKILL_KEY_TOOLS = [
  'coverage_summary', 'candidate_chains', 'template_sinks', 'authz_candidates', 'drift_signals',
  'payload_viability', 'audit_workflow',
]

const results = []
function check(section, name, ok, detail = '') {
  results.push({ section, name, ok: Boolean(ok), detail: String(detail ?? '') })
}

function read(rel) {
  try {
    return readFileSync(join(REPO, rel), 'utf8')
  } catch {
    return ''
  }
}

function sha256(rel) {
  return createHash('sha256').update(readFileSync(join(REPO, rel))).digest('hex')
}

// ── 引擎：CLI 子命令表 ──────────────────────────────────────────────────
function cliCommands() {
  const run = spawnSync(bin, ['--help'], { encoding: 'utf8', timeout: 20000 })
  if (run.error || run.status !== 0) return { ok: false, error: run.error?.message || run.stderr || 'exit ' + run.status, cmds: null }
  const cmds = new Set()
  let inCommands = false
  for (const line of (run.stdout || '').split(/\r?\n/)) {
    if (/^Commands:\s*$/.test(line.trim())) { inCommands = true; continue }
    if (inCommands && /^Options:/i.test(line.trim())) break
    if (!inCommands) continue
    const m = line.match(/^\s{2}([a-z][a-z0-9-]+)\s/)
    if (m) cmds.add(m[1])
  }
  return { ok: cmds.size > 0, cmds }
}

// ── 引擎：MCP tools/list ────────────────────────────────────────────────
function mcpTools(extraArgs, timeoutMs = 30000) {
  return new Promise((resolvePromise) => {
    let child
    try {
      child = spawn(bin, ['mcp', ...extraArgs], { cwd: tmpdir(), stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
    } catch (error) {
      resolvePromise({ ok: false, error: String(error?.message || error) })
      return
    }
    let settled = false
    let buffer = ''
    let stderr = ''
    const timer = setTimeout(() => finish({ ok: false, error: 'timeout', stderr: stderr.slice(0, 300) }), timeoutMs)
    const finish = (value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { child.kill() } catch { /* already gone */ }
      resolvePromise(value)
    }
    const write = (obj) => { try { child.stdin.write(JSON.stringify(obj) + '\n') } catch { /* reported by exit */ } }
    child.on('error', (e) => finish({ ok: false, error: 'spawn_error: ' + String(e?.message || e) }))
    child.on('exit', (code) => finish({ ok: false, error: 'exited_early: ' + code, stderr: stderr.slice(0, 300) }))
    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (c) => { if (stderr.length < 2000) stderr += c })
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk) => {
      buffer += chunk
      let idx = buffer.indexOf('\n')
      while (idx >= 0) {
        const line = buffer.slice(0, idx).trim()
        buffer = buffer.slice(idx + 1)
        idx = buffer.indexOf('\n')
        if (!line) continue
        let msg
        try { msg = JSON.parse(line) } catch { continue }
        if (msg.id === 1 && msg.result) {
          write({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} })
          write({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })
        } else if (msg.id === 2) {
          const tools = msg.result?.tools
          finish({ ok: Array.isArray(tools), tools, names: (tools || []).map((t) => t?.name).filter(Boolean) })
          return
        }
      }
    })
    write({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'surface-parity', version: '1' } } })
  })
}

// ── 控制台动作：从 argv 反推 CLI 子命令 ───────────────────────────────
const SAMPLE_ARGS = {
  limit: '50', id: 'CH-abcdef12', route: '/admin', assert: 'any',
  entryFile: 'src/App.java', entryLine: '12', sinkFile: 'src/Db.java', sinkLine: '30', archetype: 'sql',
  fromFile: 'src/A.java', fromLine: '1', toFile: 'src/B.java', toLine: '2', radius: '5',
  file: 'src/App.java', symbols: '1', since: 'baseline.json', base: 'HEAD~1', head: 'HEAD',
  strict: '1', taint: '1', from: 'C:/tmp/artifacts',
}
function sampleFor(spec) {
  if (SAMPLE_ARGS[spec.name] !== undefined && (!spec.pattern || spec.pattern.test(SAMPLE_ARGS[spec.name]))) return SAMPLE_ARGS[spec.name]
  const candidates = ['50', '1', 'x', 'src/App.java', '/admin', 'HEAD~1', 'C:/tmp/artifacts', 'CH-abcdef12']
  return candidates.find((v) => !spec.pattern || spec.pattern.test(v))
}

// ── 检查开始 ────────────────────────────────────────────────────────────
const cli = cliCommands()
check('engine-cli', '--help returns command table', cli.ok, cli.error || '')
if (cli.cmds) {
  for (const name of EXPECTED_CLI) check('engine-cli', 'command: ' + name, cli.cmds.has(name))
}

const [fullSurface, readonlySurface] = await Promise.all([
  mcpTools([]),
  mcpTools(['--read-only']),
])
check('engine-mcp', 'default mcp tools/list', fullSurface.ok, fullSurface.error || '')
check('engine-mcp', 'read-only mcp tools/list', readonlySurface.ok, readonlySurface.error || '')
if (fullSurface.ok) {
  const fullSet = new Set(fullSurface.names)
  check('engine-mcp', 'full surface = 31', fullSurface.names.length === 31, 'got ' + fullSurface.names.length)
  for (const name of EXPECTED_FULL) check('engine-mcp', 'full has ' + name, fullSet.has(name))
  for (const name of LEGACY_ONLY) check('engine-mcp', 'legacy-only absent from default: ' + name, !fullSet.has(name))
  check('engine-mcp', 'no unknown tools beyond contract', fullSurface.names.every((n) => EXPECTED_FULL.includes(n)), fullSurface.names.filter((n) => !EXPECTED_FULL.includes(n)).join(','))
  if (readonlySurface.ok) {
    const ro = new Set(readonlySurface.names)
    check('engine-mcp', 'read-only surface = 29', readonlySurface.names.length === 29, 'got ' + readonlySurface.names.length)
    const dropped = fullSurface.names.filter((n) => !ro.has(n)).sort()
    check('engine-mcp', 'read-only drops exactly report_finding/finish_analysis', JSON.stringify(dropped) === JSON.stringify(['finish_analysis', 'report_finding']), dropped.join(','))
    for (const name of ['template_sinks', 'authz_candidates', 'drift_signals', 'coverage_summary', 'audit_workflow']) {
      check('engine-mcp', 'read-only has ' + name, ro.has(name))
    }
  }
}

// ── 控制台动作 ──────────────────────────────────────────────────────────
let actionsMod = null
try {
  actionsMod = await import(pathToFileURL(join(REPO, 'console/server/actions.mjs')).href)
} catch (error) {
  check('console-actions', 'import console/server/actions.mjs', false, String(error?.message || error))
}
if (actionsMod) {
  const ids = actionsMod.ACTIONS.map((a) => a.id)
  check('console-actions', 'action ids unique', new Set(ids).size === ids.length, ids.join(','))
  for (const id of EXPECTED_ACTIONS) check('console-actions', 'action present: ' + id, ids.includes(id))
  const extra = ids.filter((id) => !EXPECTED_ACTIONS.includes(id))
  check('console-actions', 'no actions outside contract', extra.length === 0, extra.join(','))
  const ws = { path: 'C:/project/demo' }
  for (const action of actionsMod.ACTIONS) {
    const raw = {}
    let missing = null
    for (const spec of action.args) {
      const value = sampleFor(spec)
      if (value === undefined) { missing = spec.name; break }
      raw[spec.name] = value
    }
    if (missing) { check('console-actions', action.id + ' has valid sample args', false, 'no sample for ' + missing); continue }
    const checked = actionsMod.validateActionArgs(action, raw)
    if (!checked.ok) { check('console-actions', action.id + ' sample args validate', false, checked.error); continue }
    let argv
    try { argv = action.build(ws, checked.args, { analysisDir: '<state>/analysis/ws', workspaceId: 'ws' }) } catch (error) {
      check('console-actions', action.id + ' builds argv', false, String(error?.message || error)); continue
    }
    check('console-actions', action.id + ' first argv token is a real CLI command', cli.ok && cli.cmds.has(argv[0]), argv.slice(0, 3).join(' '))
    if (action.id === 'audit') {
      const oi = argv.indexOf('-O')
      check('console-actions', 'audit action writes outside the target project', oi >= 0 && argv[oi + 1] === '<state>/analysis/ws', argv.join(' '))
    }
  }
}

// ── 设置 ↔ 引擎默认值 / 生效路径 ────────────────────────────────────────
let settingsMod = null
try {
  settingsMod = await import(pathToFileURL(join(REPO, 'console/server/settings.mjs')).href)
} catch (error) {
  check('console-settings', 'import console/server/settings.mjs', false, String(error?.message || error))
}
const engineConstSrc = read('tools/src/code_intel_tools.rs')
const maxFilesRaw = (engineConstSrc.match(/const\s+MAX_FILES\s*:\s*usize\s*=\s*([0-9_]+)/) || [])[1] || ''
const defaultMaxFiles = Number(maxFilesRaw.replace(/_/g, ''))
check('console-settings', 'engine DEFAULT_MAX_FILES parsed', defaultMaxFiles > 0)
if (settingsMod) {
  const eng = settingsMod.SECTIONS.engine
  check('console-settings', 'settings indexMaxFiles matches engine default', eng.indexMaxFiles === defaultMaxFiles, 'settings=' + eng.indexMaxFiles + ' engine=' + defaultMaxFiles)
  check('console-settings', 'settings has binary/verifyDir/maxToolBytes', ['binary', 'verifyDir', 'maxToolBytes'].every((k) => k in eng))
  check('console-settings', 'dead readOnly setting removed', !('readOnly' in eng))
}
const apiText = read('console/server/api.mjs')
check('console-settings', 'api passes engineEnv to CLI', /engineEnv/.test(apiText))
check('console-settings', 'api wires runtime timeout from settings', /runTimeoutMs/.test(apiText))
check('console-settings', 'api no dead LLM masking (s.llm)', !/\.llm\b/.test(apiText))
check('console-settings', 'api no dead signal-chain / report leak', !/signal-chain/.test(apiText))

// ── 双份控制台服务端副本一致 ────────────────────────────────────────────
const serverFiles = ['actions.mjs', 'api.mjs', 'index.mjs', 'sessions.mjs', 'settings.mjs']
for (const f of serverFiles) {
  const a = join('console/server', f)
  const b = join('harness/plugins/ctx-audit-web/server', f)
  check('server-copies', 'console/server/' + f + ' exists', existsSync(join(REPO, a)))
  check('server-copies', 'plugin server/' + f + ' identical to console/server/' + f, existsSync(join(REPO, a)) && existsSync(join(REPO, b)) && sha256(a) === sha256(b))
}

// ── 插件工具卡 ↔ MCP 完整工具面 ─────────────────────────────────────────
const clientText = read('harness/plugins/ctx-audit-web/client.js')
check('plugin-cards', 'client.js exists', existsSync(join(REPO, 'harness/plugins/ctx-audit-web/client.js')))
const toolListMatch = clientText.match(/const MCP_TOOL_NAMES = \[([\s\S]*?)\];/)
let cardTools = []
if (toolListMatch) {
  cardTools = [...toolListMatch[1].matchAll(/'([a-z0-9_]+)'/g)].map((m) => m[1])
}
check('plugin-cards', 'MCP_TOOL_NAMES parsed', cardTools.length > 0, 'found ' + cardTools.length)
if (fullSurface.ok && cardTools.length) {
  const cardSet = new Set(cardTools)
  check('plugin-cards', 'toolcard list = full MCP surface', cardTools.length === fullSurface.names.length && fullSurface.names.every((n) => cardSet.has(n)) && cardTools.every((n) => fullSurface.names.includes(n)), 'cards=' + cardTools.length + ' full=' + fullSurface.names.length)
  for (const name of LEGACY_ONLY) check('plugin-cards', 'no legacy-only tool card: ' + name, !cardSet.has(name))
  for (const name of ['coverage_summary', 'candidate_chains', 'template_sinks', 'authz_candidates', 'drift_signals', 'report_finding', 'finish_analysis']) {
    check('plugin-cards', 'card: ' + name, cardSet.has(name))
  }
}
const indexText = read('harness/plugins/ctx-audit-web/index.js')
check('plugin-project', '/project probe calls coverage_summary (default tool)', /tools\/call/.test(indexText) && /name:\s*'coverage_summary'/.test(indexText))
check('plugin-project', '/project no legacy get_project_index call', !/name:\s*'get_project_index'/.test(indexText))
check('plugin-mcp-row', 'MCP row is full surface (mcp) so toolcards line up', /args:\s*\['mcp'\]/.test(read('harness/plugins/ctx-audit-web/cordis.patch.yml')))

// ── skill / preset ──────────────────────────────────────────────────────
const skill = read('harness/skills/ctx-audit-auditor/SKILL.md')
check('skill', 'SKILL.md exists', existsSync(join(REPO, 'harness/skills/ctx-audit-auditor/SKILL.md')))
check('skill', 'no ctxh references', !/ctxh/i.test(skill))
check('skill', 'no old 26-tool count', !/26\s*个(?:只读|工具)/.test(skill) && !/完整\s*28\s*个/.test(skill))
check('skill', 'states read-only 29', /29\s*个只读|只读[^\n]{0,12}29/.test(skill))
check('skill', 'states full 31', /31\s*个|完整[^\n]{0,12}31/.test(skill))
check('skill', 'does not claim ui/authz/drift are not MCP tools', !/不是[^\n]*MCP[^\n]*工具/.test(skill))
for (const name of EXPECTED_FULL) {
  const re = new RegExp('\\b' + name + '\\b')
  check('skill', 'mentions tool: ' + name, re.test(skill))
}
for (const name of SKILL_KEY_TOOLS) check('skill', 'guidance mentions: ' + name, skill.includes(name))
check('skill', 'no legacy-only tool guidance (outside legacy note)', !LEGACY_ONLY.some((n) => skill.split(/\r?\n/).some((line) => line.includes(n) && !/遗留|legacy/i.test(line))))

const preset = read('harness/plugins/ctx-audit-web/presets/ctx-audit.patch.yml')
check('preset', 'preset file exists', existsSync(join(REPO, 'harness/plugins/ctx-audit-web/presets/ctx-audit.patch.yml')))
check('preset', 'no ctxh references', !/ctxh/i.test(preset))
check('preset', 'keeps persona prefix + no complete: true', /prefix: \|/.test(preset) && !/^\s*complete:\s*true/m.test(preset))
check('preset', 'no legacy-only tool guidance', !LEGACY_ONLY.some((n) => preset.split(/\r?\n/).some((line) => line.includes(n) && !/遗留|legacy/i.test(line))))
for (const name of ['coverage_summary', 'candidate_chains', 'template_sinks', 'authz_candidates', 'drift_signals', 'payload_viability', 'audit_workflow']) {
  check('preset', 'persona mentions: ' + name, preset.includes(name))
}

// ── 公开文档 ────────────────────────────────────────────────────────────
const docs = ['README.md', 'README_EN.md', 'harness/README.md', 'harness/plugins/ctx-audit-web/README.md']
for (const rel of docs) {
  const text = read(rel)
  check('docs', rel + ' exists', existsSync(join(REPO, rel)))
  check('docs', rel + ' no ctxh', !/ctxh/i.test(text))
  check('docs', rel + ' no AgentView', !/AgentView/.test(text))
}
for (const rel of ['README.md', 'README_EN.md']) {
  const text = read(rel)
  const missing = EXPECTED_FULL.filter((n) => !text.includes(n))
  check('docs', rel + ' lists all 31 MCP tools', missing.length === 0, missing.join(','))
  check('docs', rel + ' states 29 read-only / 31 full', /29/.test(text) && /31/.test(text))
  check('docs', rel + ' no Agent runtime page references', !/Agent 运行时|Agent runtime/i.test(text))
  check('docs', rel + ' no ctxh installer', !/ctxh-install/i.test(text))
}
// 面向使用者的两份长篇 Skill 指南也必须与工具面一致（中文 / 英文互为镜像）。
for (const rel of ['SKILLS.md', 'SKILL-CN.md']) {
  const text = read(rel)
  check('skill-guides', rel + ' exists', existsSync(join(REPO, rel)))
  check('skill-guides', rel + ' no ctxh', !/ctxh/i.test(text))
  const missing = EXPECTED_FULL.filter((n) => !text.includes(n))
  check('skill-guides', rel + ' lists all 31 MCP tools', missing.length === 0, missing.join(','))
  check('skill-guides', rel + ' states 29 read-only / 31 full', /29/.test(text) && /31/.test(text))
  check('skill-guides', rel + ' no stale 25-high-level/26-read-only counts', !/25\s*(?:个)?\s*(?:high-level|高阶)|26\s*(?:个)?\s*(?:read-only|只读)|28\s*(?:个)?\s*(?:total|工具)（.*26/.test(text))
  for (const name of ['template_sinks', 'authz_candidates', 'drift_signals']) {
    check('skill-guides', rel + ' mentions ' + name, text.includes(name))
  }
}
const versioning = read('VERSIONING.md')
check('skill-guides', 'VERSIONING.md mentions 31 / 29', existsSync(join(REPO, 'VERSIONING.md')) && /31/.test(versioning) && /29/.test(versioning))
check('skill-guides', 'VERSIONING.md no stale 25→28 high-level progression', !/10 个高阶工具 → 25 个 → 28 个/.test(versioning))

const pluginReadme = read('harness/plugins/ctx-audit-web/README.md')
check('docs', 'plugin README uses install-dsh-plugin.sh', /install-dsh-plugin\.sh/.test(pluginReadme))
check('docs', 'plugin README no 13-tool claim', !/13\s*个工具|13 个工具名|×13/.test(pluginReadme))
check('docs', 'plugin README /project uses coverage_summary', /coverage_summary/.test(pluginReadme))
check('docs', 'harness README installs via plugin installer', /install-dsh-plugin\.sh/.test(read('harness/README.md')))

// ── 输出 ────────────────────────────────────────────────────────────────
const failed = results.filter((r) => !r.ok)
if (jsonOut) {
  console.log(JSON.stringify({ ok: failed.length === 0, total: results.length, failed: failed.length, results }, null, 2))
} else {
  const sections = [...new Set(results.map((r) => r.section))]
  for (const section of sections) {
    const rows = results.filter((r) => r.section === section)
    const bad = rows.filter((r) => !r.ok)
    console.log((bad.length ? 'FAIL' : 'ok  ') + '  ' + section.padEnd(18) + ' ' + (rows.length - bad.length) + '/' + rows.length)
    for (const row of bad) console.log('      ✗ ' + row.name + (row.detail ? ' — ' + row.detail : ''))
  }
  console.log('')
  console.log(failed.length === 0 ? 'SURFACE PARITY: OK (' + results.length + ' checks)' : 'SURFACE PARITY: ' + failed.length + ' FAILED of ' + results.length)
}
process.exit(failed.length === 0 ? 0 : 1)
