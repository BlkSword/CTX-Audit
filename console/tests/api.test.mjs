// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0
//! 控制台 API ↔ 引擎的契约测试：设置真的传给 CLI、audit 动作不写目标项目、
//! 新证据面（ui/authz/pipeline）有统一出口。
//!
//! 需要一个可执行 fake engine；Windows 下用不了 POSIX shebang 脚本，故跳过，
//! 在 Linux（或任意 POSIX）环境上由 harness/bin/check-surfaces.sh 执行。
import test from 'node:test'
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createConsoleApi } from '../server/api.mjs'

const posixOnly = process.platform === 'win32' ? 'POSIX shebang fake engine; run on the Linux test box' : false

function makeFakeEngine(dir) {
  const p = join(dir, 'fake-ctx-audit')
  writeFileSync(
    p,
    `#!/usr/bin/env node
const args = process.argv.slice(2)
if (args[0] === '--version') { console.log('ctx-audit 0.0.0-fake'); process.exit(0) }
const out = (value) => { console.log(JSON.stringify(value)); process.exit(0) }
if (args[0] === 'ui') out({ candidates: 1, by_kind: { xss: 1 }, by_tier: { structural: 1 }, files_scanned: 3, items: [{ kind: 'xss', sink: 'v-html', file: 'src/App.vue', line: 10, expr: 'v-html="x"', evidence: { tier: 'structural' } }] })
if (args[0] === 'authz') out({ candidates: 1, files_scanned: 3, items: [{ file: 'src/a.js', line: 2, route: '/u/:id', param: 'id', query_call: 'findById', scoping_present: false, evidence: { tier: 'heuristic' } }], permission_candidates: { schema: 'authz-permission-candidates/v1', total_hits: 3, by_classification: { covered_by_global_config_no_annotation: 2, no_global_guard_no_annotation: 1 }, by_coverage: { covered_by_global_config: 2, no_global_match_found: 1 }, truncated_at_limit: false, items: [{ kind: 'missing_permission_annotation', classification: 'no_global_guard_no_annotation', file: 'src/UserController.java', line: 9, handler: 'list', route: '/users', http_method: 'GET', annotation_state: 'absent', annotations_present: [], global_coverage: 'no_global_match_found', evidence: { tier: 'heuristic' } }] } })
if (args[0] === 'audit') out({ files_indexed: 3, coverage: { method_routes: 4, uncovered: 1 }, worklist: [] })
if (args[0] === 'chain') out({ chains: [], stats: {} })
out({
  argv: args,
  cwd: process.cwd(),
  env: {
    index: process.env.CTX_AUDIT_INDEX_MAX_FILES || '',
    verify: process.env.CTX_AUDIT_VERIFY_DIR || '',
    maxBytes: process.env.CTX_AUDIT_MAX_TOOL_BYTES || '',
  },
})
`,
    'utf8',
  )
  chmodSync(p, 0o755)
  return p
}

test('console settings are wired to the engine, and the new evidence surfaces are exposed', { skip: posixOnly }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'ctx-console-api-'))
  try {
    const stateDir = join(root, 'state')
    const workspaceDir = join(root, 'project')
    mkdirSync(workspaceDir, { recursive: true })
    const fake = makeFakeEngine(root)
    const api = createConsoleApi({ bin: fake, stateDir, timeoutMs: 10000 })

    let captured = null
    const sendJson = (res, status, body) => { captured = { status, body } }
    const readBody = async () => (globalThis.__testBody ?? {})
    async function request(method, pathOnly, query = '', body) {
      globalThis.__testBody = body ?? {}
      const urlStr = pathOnly + (query ? '?' + query : '')
      await api.handle({ method, url: urlStr }, {}, pathOnly, new URL('http://127.0.0.1' + urlStr), readBody, sendJson)
      return captured
    }

    // /health works and speaks the fake engine's version.
    let r = await request('GET', '/health')
    assert.equal(r.status, 200)
    assert.equal(r.body.ok, true)
    assert.equal(r.body.version, 'ctx-audit 0.0.0-fake')
    assert.equal(r.body.binary, fake)

    // /settings must not throw on the removed LLM section, and its default aligns with the engine.
    r = await request('GET', '/settings')
    assert.equal(r.status, 200)
    assert.equal(r.body.ok, true)
    assert.equal(r.body.settings.engine.indexMaxFiles, 20000)
    assert.equal('llm' in r.body.settings, false)
    assert.deepEqual(Object.keys(r.body.settings.engine).sort(), ['binary', 'indexMaxFiles', 'maxToolBytes', 'verifyDir'])

    // Register a workspace, then override engine settings for it.
    r = await request('POST', '/workspaces', '', { path: workspaceDir, name: 'demo' })
    assert.equal(r.status, 200)
    const wsId = r.body.workspace.id
    r = await request('PUT', '/settings', 'workspaceId=' + encodeURIComponent(wsId), {
      patch: {
        engine: { indexMaxFiles: 321, verifyDir: '/tmp/verify-fixtures', maxToolBytes: 12345 },
        console: { cacheTtlMs: 0, runTimeoutMs: 45000 },
      },
    })
    assert.equal(r.status, 200)
    assert.equal(r.body.settings.scope, 'workspace')
    assert.equal(r.body.settings.engine.indexMaxFiles, 321)

    // An action spawns the engine with cwd=workspace and the effective settings env.
    r = await request('POST', '/workspaces/' + wsId + '/action/analyze', '', { args: { file: 'src/App.js' } })
    assert.equal(r.status, 200)
    assert.equal(r.body.ok, true)
    assert.deepEqual(r.body.data.argv.slice(0, 2), ['analyze', 'src/App.js'])
    assert.equal(r.body.data.cwd, workspaceDir)
    assert.equal(r.body.data.env.index, '321')
    assert.equal(r.body.data.env.verify, '/tmp/verify-fixtures')
    assert.equal(r.body.data.env.maxBytes, '12345')

    // The audit action must write into the console state dir, never the audited project.
    r = await request('POST', '/workspaces/' + wsId + '/action/audit', '', { args: { limit: '5' } })
    assert.equal(r.status, 200)
    assert.equal(r.body.ok, true)
    const auditArgv = r.body.argv
    const outIdx = auditArgv.indexOf('-O')
    assert.ok(outIdx > 0, 'audit action must pass -O: ' + auditArgv.join(' '))
    assert.equal(auditArgv[outIdx + 1], join(stateDir, 'analysis', wsId))
    assert.equal(existsSync(join(workspaceDir, 'report')), false)

    // New evidence surfaces: ui + authz + absent pipeline report.
    r = await request('GET', '/workspaces/' + wsId + '/surfaces')
    assert.equal(r.status, 200)
    assert.equal(r.body.ok, true)
    assert.equal(r.body.ui.candidates, 1)
    assert.equal(r.body.ui.byKind.xss, 1)
    assert.equal(r.body.ui.items[0].sink, 'v-html')
    assert.equal(r.body.authz.candidates, 1)
    assert.equal(r.body.authz.items[0].query_call, 'findById')
    // 缺权限注解证据面：独立 section，只呈事实 + 分桶计数。
    assert.equal(r.body.authz.permission.totalHits, 3)
    assert.equal(r.body.authz.permission.byClassification.no_global_guard_no_annotation, 1)
    assert.equal(r.body.authz.permission.items[0].classification, 'no_global_guard_no_annotation')
    assert.equal(r.body.authz.permission.items[0].handler, 'list')
    assert.equal(r.body.pipeline, null)

    // A pipeline report is read from the workspace's .ctx-audit/pipeline/report.json (read-only).
    mkdirSync(join(workspaceDir, '.ctx-audit', 'pipeline'), { recursive: true })
    writeFileSync(
      join(workspaceDir, '.ctx-audit', 'pipeline', 'report.json'),
      JSON.stringify({ schema: 'pipeline-report/v1', stages: { coverage: { exit: 0, files: 3, routes: 4 }, chains: { exit: 0, candidates: 0 } } }),
      'utf8',
    )
    r = await request('GET', '/workspaces/' + wsId + '/surfaces', 'refresh=1')
    assert.equal(r.status, 200)
    assert.ok(r.body.pipeline, 'pipeline report should be found')
    assert.equal(r.body.pipeline.report.stages.coverage.routes, 4)
    assert.match(r.body.pipeline.path.replace(/\\/g, '/'), /\.ctx-audit\/pipeline\/report\.json$/)

    // The pipeline endpoint must not leak a malformed report as a 500.
    writeFileSync(join(workspaceDir, '.ctx-audit', 'pipeline', 'report.json'), '{not json', 'utf8')
    r = await request('GET', '/workspaces/' + wsId + '/surfaces', 'refresh=1')
    assert.equal(r.status, 200)
    assert.equal(r.body.pipeline, null)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
