import test from 'node:test'
import assert from 'node:assert/strict'
import { actionCatalogue, findAction, validateActionArgs } from '../server/actions.mjs'

const ws = { path: 'C:/project/demo' }

test('catalogue exposes every action with typed arguments', () => {
  const catalogue = actionCatalogue()
  assert.ok(catalogue.length >= 10)
  const byId = new Map(catalogue.map((a) => [a.id, a]))
  for (const id of ['audit', 'chains', 'chain-dossier', 'explain-route', 'payload', 'baseline', 'probe-reach', 'probe-slice', 'analyze', 'ui', 'authz', 'drift-signals', 'diff-routes', 'gate', 'scan', 'report']) {
    assert.ok(byId.has(id), `missing action ${id}`)
  }
  // Removed with the old agent runtime: the CLI never had a `signal-chain` command.
  assert.equal(byId.has('signal-chain'), false)
  // catalogue must not leak the argv builder
  for (const action of catalogue) {
    assert.equal(action.build, undefined)
    for (const arg of action.args) assert.equal(typeof arg.name, 'string')
  }
})

test('valid arguments build the expected argv', () => {
  const audit = findAction('audit')
  const checked = validateActionArgs(audit, { limit: '50' })
  assert.equal(checked.ok, true)
  assert.deepEqual(audit.build(ws, checked.args), ['audit', ws.path, '-O', '.ctx-audit/audit', '-o', 'json', '--limit', '50'])
  // With the server's state dir the audit action must write outside the audited project.
  assert.deepEqual(audit.build(ws, checked.args, { analysisDir: '<state>/analysis/ws-1' }), [
    'audit',
    ws.path,
    '-O',
    '<state>/analysis/ws-1',
    '-o',
    'json',
    '--limit',
    '50',
  ])

  const gate = findAction('gate')
  const gateArgs = validateActionArgs(gate, { base: 'HEAD~1', head: 'HEAD', strict: '1' })
  assert.equal(gateArgs.ok, true)
  assert.deepEqual(gate.build(ws, gateArgs.args), [
    'gate',
    '--git',
    ws.path,
    '--base',
    'HEAD~1',
    '--head',
    'HEAD',
    '-o',
    'json',
    '--no-fail-on-block',
    '--strict-sinks',
  ])
})

test('required arguments are enforced', () => {
  const checked = validateActionArgs(findAction('chain-dossier'), {})
  assert.equal(checked.ok, false)
  assert.match(String(checked.error), /missing required argument: id/)
})

test('shape patterns reject traversal and shell-ish values', () => {
  const dossier = findAction('chain-dossier')
  for (const bad of ['../../etc/passwd', 'CH-zzz', '$(rm -rf /)', 'CH-12345;rm']) {
    const checked = validateActionArgs(dossier, { id: bad })
    assert.equal(checked.ok, false, `expected rejection for ${bad}`)
  }
  const route = findAction('explain-route')
  assert.equal(validateActionArgs(route, { route: 'admin' }).ok, false)
  assert.equal(validateActionArgs(route, { route: '/admin' }).ok, true)
})

test('over-long and non-string arguments are rejected', () => {
  const audit = findAction('audit')
  assert.equal(validateActionArgs(audit, { limit: 'x'.repeat(500) }).ok, false)
  assert.equal(validateActionArgs(audit, { limit: 7 }).ok, false)
  assert.equal(validateActionArgs(audit, undefined).ok, true)
})

test('new evidence surfaces build real CLI invocations', () => {
  const ui = findAction('ui')
  const uiArgs = validateActionArgs(ui, { limit: '0' })
  assert.equal(uiArgs.ok, true)
  assert.deepEqual(ui.build(ws, uiArgs.args), ['ui', ws.path, '--limit', '0', '-o', 'json'])

  const authz = findAction('authz')
  const authzArgs = validateActionArgs(authz, {})
  assert.equal(authzArgs.ok, true)
  assert.deepEqual(authz.build(ws, authzArgs.args), ['authz', ws.path, '--limit', '200', '-o', 'json'])

  const drift = findAction('drift-signals')
  assert.equal(validateActionArgs(drift, {}).ok, false)
  const driftArgs = validateActionArgs(drift, { base: 'vuln-tree', head: 'fixed-tree', limit: '5' })
  assert.equal(driftArgs.ok, true)
  assert.deepEqual(drift.build(ws, driftArgs.args), ['drift-signals', 'vuln-tree', 'fixed-tree', '--limit', '5', '-o', 'json'])

  for (const bad of ['../../etc/passwd', '$(rm -rf /)', 'a;b']) {
    assert.equal(validateActionArgs(drift, { base: bad, head: 'fixed-tree' }).ok, false, `expected rejection for ${bad}`)
  }
})

test('every action starts with a real CLI command, not the removed signal-chain', () => {
  const catalogue = actionCatalogue()
  assert.equal(catalogue.some((a) => a.id === 'signal-chain'), false)
  for (const action of catalogue) {
    assert.ok(typeof action.id === 'string' && action.id.length > 0)
  }
})

test('report action requires a directory-shaped source', () => {
  const report = findAction('report')
  assert.equal(validateActionArgs(report, {}).ok, false)
  assert.equal(validateActionArgs(report, { from: 'C:/tmp/artifacts' }).ok, true)
})
