/**
 * Shared console API: workspace registry + ctx-audit CLI bridge.
 *
 * Used by both the standalone server (`server/index.mjs`) and the DSH host
 * plugin (`dsh-host/index.js`), so the two surfaces cannot drift.
 */
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve, sep } from 'node:path'
import { actionCatalogue, findAction, validateActionArgs } from './actions.mjs'
import { createSessionStore } from './sessions.mjs'
import { createAgentBridge } from './agent.mjs'

const DEFAULT_TIMEOUT_MS = 90000

export function createConsoleApi(options) {
  const bin = options.bin
  const stateDir = options.stateDir
  const stateFile = join(stateDir, 'workspaces.json')
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const logger = options.logger ?? { warn: () => {} }

  function loadWorkspaces() {
    try {
      const parsed = JSON.parse(readFileSync(stateFile, 'utf8'))
      if (Array.isArray(parsed)) return parsed
    } catch {
      /* first run */
    }
    return []
  }

  function saveWorkspaces(list) {
    mkdirSync(stateDir, { recursive: true })
    writeFileSync(stateFile, JSON.stringify(list, null, 2), 'utf8')
  }

  let workspaces = loadWorkspaces()
  const sessions = createSessionStore(stateDir)
  const agent = createAgentBridge({
    stateDir,
    dshHome: options.dshHome,
    runner: options.agentRunner,
  })

  const slug = (p) =>
    p
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 40) || 'workspace'

  function addWorkspace(inputPath, name) {
    if (!inputPath) throw new Error('path is required')
    const abs = resolve(inputPath)
    if (!existsSync(abs)) throw new Error('path does not exist')
    if (!statSync(abs).isDirectory()) throw new Error('path is not a directory')
    const real = realpathSync(abs)
    const existing = workspaces.find((w) => w.path === real)
    if (existing) return existing
    const ws = {
      id: `${slug(real.split(sep).pop() ?? 'workspace')}-${Math.random().toString(36).slice(2, 7)}`,
      name: name || real.split(sep).pop() || real,
      path: real,
      addedAt: new Date().toISOString(),
    }
    workspaces = [...workspaces, ws]
    saveWorkspaces(workspaces)
    return ws
  }

  const findWorkspace = (id) => workspaces.find((w) => w.id === id)

  // ── Result cache ────────────────────────────────────────────────────────
  // Every read-only action is a fresh CLI process that rebuilds the project
  // index, so moving between pages cost seconds each time. The console owns no
  // index of its own; what it can do is not ask twice within one editing pause.
  // Entries are keyed by (cwd, argv) and only successful runs are stored.
  const cacheTtlMs = Number(process.env['CTX_CONSOLE_CACHE_TTL_MS'] ?? 120000)
  const resultCache = new Map()
  const cacheKey = (cwd, args) => cwd + '\u0001' + args.join('\u0000')

  function cacheGet(cwd, args) {
    if (cacheTtlMs <= 0) return undefined
    const hit = resultCache.get(cacheKey(cwd, args))
    if (!hit) return undefined
    if (Date.now() - hit.at > cacheTtlMs) {
      resultCache.delete(cacheKey(cwd, args))
      return undefined
    }
    return hit.result
  }

  function cacheSet(cwd, args, result) {
    if (cacheTtlMs <= 0 || !result.ok) return
    // Bound the map: the console only ever asks for a handful of shapes.
    if (resultCache.size > 200) resultCache.clear()
    resultCache.set(cacheKey(cwd, args), { at: Date.now(), result })
  }

  /**
   * Run the engine, reusing a recent identical result unless `refresh` is set.
   * `refresh` is what the "重新分析" button sends; navigating between pages
   * must not.
   */
  async function runCliCached(cwd, args, refresh = false) {
    if (!refresh) {
      const hit = cacheGet(cwd, args)
      if (hit) return { ...hit, cached: true }
    }
    const fresh = await runCli(cwd, args)
    cacheSet(cwd, args, fresh)
    return fresh
  }

  /** Directory the engine may write analysis artifacts into: never the project. */
  function analysisDir(workspaceId) {
    const dir = join(stateDir, 'analysis', workspaceId)
    mkdirSync(dir, { recursive: true })
    return dir
  }

  function runCli(cwd, args) {
    return new Promise((resolvePromise) => {
      const started = Date.now()
      const child = spawn(bin, args, { cwd, windowsHide: true })
      let stdout = ''
      let stderr = ''
      let timedOut = false
      const timer = setTimeout(() => {
        timedOut = true
        child.kill('SIGKILL')
      }, timeoutMs)
      child.stdout.on('data', (b) => {
        stdout += b.toString('utf8')
        if (stdout.length > 16 * 1024 * 1024) child.kill('SIGKILL')
      })
      child.stderr.on('data', (b) => {
        stderr += b.toString('utf8')
      })
      child.on('error', (err) => {
        clearTimeout(timer)
        resolvePromise({ ok: false, error: String(err), durationMs: Date.now() - started })
      })
      child.on('close', (code) => {
        clearTimeout(timer)
        let json
        try {
          json = JSON.parse(stdout)
        } catch {
          json = undefined
        }
        const data = json && typeof json === 'object' && 'data' in json ? json.data : json
        resolvePromise({
          ok: code === 0 && !timedOut,
          exitCode: code,
          timedOut,
          durationMs: Date.now() - started,
          data,
          stdout: json === undefined ? stdout.slice(0, 20000) : undefined,
          stderr: stderr.slice(0, 4000) || undefined,
        })
      })
    })
  }

  function buildOverview(ws, bundle, chainsData, timings) {
    const cov = bundle?.coverage ?? {}
    const worklist = bundle?.worklist ?? []
    const chains = chainsData?.chains ?? []
    const tiers = {}
    for (const c of chains) {
      const t = c?.tier ?? 'unknown'
      tiers[t] = (tiers[t] ?? 0) + 1
    }
    return {
      workspace: ws,
      generatedAt: new Date().toISOString(),
      timings,
      coverage: {
        methodRoutes: cov.method_routes ?? 0,
        filesIndexed: bundle?.files_indexed ?? 0,
        uncovered: cov.uncovered ?? 0,
        annotationCovered: cov.annotation_covered ?? 0,
        notAnEndpoint: cov.not_an_endpoint ?? 0,
        chainCount: cov.chain_count ?? 0,
        ruleCount: cov.rule_count ?? 0,
        containerFilters: cov.container_filters ?? 0,
        hasPathLevelPolicy: cov.has_path_level_policy ?? false,
        confidence: cov.confidence ?? 'unknown',
        reasons: cov.reasons ?? [],
        byVerdict: cov.by_verdict ?? {},
        boundaries: {
          dynamicRegistrations: cov.dynamic_endpoint_registrations ?? 0,
          unmodelledRouteFiles: cov.unmodelled_route_files ?? 0,
          indexTruncated: cov.index_truncated_at_limit ?? false,
          unmodelledStacks: cov.unmodelled_route_stacks ?? null,
        },
      },
      worklist: { total: worklist.length, top: worklist.slice(0, 40) },
      chains: {
        total: chains.length,
        tiers,
        top: chains.slice(0, 20).map((c) => ({
          chainId: c?.chain_id,
          tier: c?.tier,
          controllability: c?.controllability,
          score: c?.score,
          sinkKind: c?.sink?.kind,
          sinkFile: c?.sink?.file,
          sinkLine: c?.sink?.line,
          entryRoute: c?.entry?.route,
          entryMethod: c?.entry?.method,
          steps: Array.isArray(c?.steps) ? c.steps.length : 0,
          guards: Array.isArray(c?.guards) ? c.guards.length : 0,
        })),
        stats: chainsData?.stats ?? {},
      },
    }
  }

  /**
   * Handle one API request. `path` is the path *after* the mount prefix
   * (e.g. `/health`), so the same handler serves `/api/*` standalone and
   * `/api/console/*` inside DSH.
   */
  async function handle(req, res, path, url, readBody, sendJson) {
    if (path === '/health') {
      const probe = await runCli(options.cwd ?? process.cwd(), ['--version'])
      return sendJson(res, 200, {
        ok: probe.ok,
        binary: bin,
        version: (probe.stdout ?? '').trim(),
        workspaces: workspaces.length,
        cache: {
          entries: resultCache.size,
          ttlMs: cacheTtlMs,
        },
      })
    }

    if (path === '/actions' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, actions: actionCatalogue() })
    }

    const act = path.match(/^\/workspaces\/([^/]+)\/action\/([a-z-]+)$/)
    if (act && req.method === 'POST') {
      const ws = findWorkspace(act[1])
      if (!ws) return sendJson(res, 404, { ok: false, error: 'workspace not found' })
      const action = findAction(act[2])
      if (!action) return sendJson(res, 404, { ok: false, error: 'unknown action' })
      const body = await readBody(req)
      const checked = validateActionArgs(action, body.args ?? body)
      if (!checked.ok) return sendJson(res, 400, { ok: false, error: checked.error })
      const argv = action.build(ws, checked.args)
      const result = await runCliCached(ws.path, argv, /[?&]refresh=1\b/.test(req.url ?? ''))
      return sendJson(res, 200, {
        ok: result.ok,
        action: action.id,
        argv,
        exitCode: result.exitCode,
        timedOut: result.timedOut,
        durationMs: result.durationMs,
        data: result.data,
        stdout: result.stdout,
        stderr: result.stderr,
      })
    }

    if (path === '/workspaces' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, workspaces })
    }

    if (path === '/workspaces' && req.method === 'POST') {
      const body = await readBody(req)
      try {
        const ws = addWorkspace(String(body.path ?? ''), body.name ? String(body.name) : undefined)
        return sendJson(res, 200, { ok: true, workspace: ws })
      } catch (e) {
        return sendJson(res, 400, { ok: false, error: String(e?.message ?? e) })
      }
    }

    const del = path.match(/^\/workspaces\/([^/]+)$/)
    if (del && req.method === 'DELETE') {
      const before = workspaces.length
      workspaces = workspaces.filter((w) => w.id !== del[1])
      if (workspaces.length !== before) saveWorkspaces(workspaces)
      return sendJson(res, 200, { ok: true, workspaces })
    }

    // ── Audit sessions (durable per workspace) ───────────────────────────
    const sess = path.match(/^\/workspaces\/([^/]+)\/sessions(?:\/([A-Za-z0-9-]+))?(?:\/([a-z-]+))?$/)
    if (sess) {
      const ws = findWorkspace(sess[1])
      if (!ws) return sendJson(res, 404, { ok: false, error: 'workspace not found' })
      const sessionId = sess[2]
      const sub = sess[3]

      if (!sessionId && req.method === 'GET') {
        return sendJson(res, 200, { ok: true, sessions: sessions.list(ws.id) })
      }
      if (!sessionId && req.method === 'POST') {
        const body = await readBody(req)
        const record = sessions.create(ws.id, {
          kind: body.kind ? String(body.kind) : undefined,
          label: body.label ? String(body.label) : undefined,
          agentSessionId: body.agentSessionId ? String(body.agentSessionId) : undefined,
        })
        return sendJson(res, 200, { ok: true, session: record })
      }
      if (sessionId && !sub && req.method === 'GET') {
        const record = sessions.get(ws.id, sessionId)
        if (!record) return sendJson(res, 404, { ok: false, error: 'session not found' })
        return sendJson(res, 200, { ok: true, session: record })
      }
      if (sessionId && !sub && req.method === 'PATCH') {
        const body = await readBody(req)
        const record = sessions.update(ws.id, sessionId, body)
        if (!record) return sendJson(res, 404, { ok: false, error: 'session not found' })
        return sendJson(res, 200, { ok: true, session: record })
      }
      if (sessionId && !sub && req.method === 'DELETE') {
        const removed = sessions.remove(ws.id, sessionId)
        return sendJson(res, removed ? 200 : 404, { ok: removed })
      }
      if (sessionId && sub === 'evidence' && req.method === 'POST') {
        const body = await readBody(req)
        const entries = Array.isArray(body.evidence) ? body.evidence : []
        const record = sessions.appendEvidence(ws.id, sessionId, entries)
        if (!record) return sendJson(res, 404, { ok: false, error: 'session not found' })
        return sendJson(res, 200, { ok: true, session: record })
      }
      if (sessionId && sub === 'findings' && req.method === 'POST') {
        const body = await readBody(req)
        const record = sessions.get(ws.id, sessionId)
        if (!record) return sendJson(res, 404, { ok: false, error: 'session not found' })
        const finding = {
          id: `F-${record.findings.length + 1}`,
          title: String(body.title ?? ''),
          severity: String(body.severity ?? 'medium'),
          evidenceIds: Array.isArray(body.evidenceIds) ? body.evidenceIds.map(String) : [],
          note: String(body.note ?? ''),
          createdAt: new Date().toISOString(),
        }
        const updated = sessions.update(ws.id, sessionId, { findings: [...record.findings, finding] })
        return sendJson(res, 200, { ok: true, session: updated, finding })
      }
      return sendJson(res, 404, { ok: false, error: 'unknown session action' })
    }

    // ── Append an action result as evidence to the latest session ────────
    const evMatch = path.match(/^\/workspaces\/([^/]+)\/evidence$/)
    if (evMatch && req.method === 'POST') {
      const ws = findWorkspace(evMatch[1])
      if (!ws) return sendJson(res, 404, { ok: false, error: 'workspace not found' })
      const body = await readBody(req)
      const list = sessions.list(ws.id)
      let target = list.find((x) => x.status === 'running') ?? list[0]
      if (!target) {
        target = sessions.create(ws.id, { kind: 'manual', label: '手工取证' })
        sessions.update(ws.id, target.id, { status: 'done', finishedAt: new Date().toISOString() })
      }
      const existing = Array.isArray(target.evidence) ? target.evidence : []
      const id = String(body.id ?? `EV-action-${existing.length + 1}`)
      const entry = {
        id,
        stage: 'action',
        kind: String(body.action ?? 'action'),
        summary: String(body.summary ?? '').slice(0, 500),
        data: body.data ?? null,
      }
      const updated = sessions.appendEvidence(ws.id, target.id, [entry])
      return sendJson(res, 200, { ok: true, sessionId: target.id, evidenceId: id, session: updated })
    }



    // ── Agent: configuration (global + per-workspace), traces, one turn ───
    if (path === '/agent/config' && req.method === 'GET') {
      const ws = url.searchParams.get('workspaceId')
      return sendJson(res, 200, { ok: true, config: agent.readConfig(ws || undefined) })
    }
    if (path === '/agent/config' && req.method === 'PUT') {
      const body = await readBody(req)
      const ws = url.searchParams.get('workspaceId') || body.workspaceId || undefined
      if (ws && !findWorkspace(ws)) return sendJson(res, 404, { ok: false, error: 'workspace not found' })
      const patch = {}
      for (const key of ['provider', 'model', 'reasoningEffort', 'dshHome', 'profile', 'runner', 'apiKeyEnv', 'apiKey']) {
        if (body[key] !== undefined) patch[key] = String(body[key])
      }
      try {
        const config = agent.writeConfig(patch, ws, Boolean(body.reset))
        return sendJson(res, 200, { ok: true, config })
      } catch (e) {
        return sendJson(res, 400, { ok: false, error: String(e && e.message ? e.message : e) })
      }
    }
    if (path === '/agent/sessions' && req.method === 'GET') {
      const ws = url.searchParams.get('workspaceId')
      const workspace = ws ? findWorkspace(ws) : null
      // Attach the workspace each session belongs to. A session is named after
      // the directory it ran in, so the slug is the join key -- and a session
      // may belong to no registered workspace at all, which happens whenever
      // an audit is driven from the command line against the same runtime.
      // Those are shown with registeredWorkspaceId: null rather than hidden: a
      // run you cannot see is worse than one you cannot place.
      const bySlug = new Map()
      for (const w of workspaces) bySlug.set(agent.workspaceSlug(w.path), w)
      let sessions = agent.listSessions().map((s) => {
        const owner = bySlug.get(s.workspace)
        return {
          ...s,
          registeredWorkspaceId: owner ? owner.id : null,
          registeredWorkspaceName: owner ? owner.name : null,
          registeredWorkspacePath: owner ? owner.path : null,
        }
      })
      if (workspace) {
        const slug = agent.workspaceSlug(workspace.path)
        sessions = sessions.filter((s) => s.workspace === slug)
      }
      return sendJson(res, 200, {
        ok: true,
        sessions: sessions.slice(0, 120),
        unregistered: sessions.filter((s) => !s.registeredWorkspaceId).length,
      })
    }
    const traceMatch = path.match(/^\/agent\/sessions\/([A-Za-z0-9-]+)\/trace$/)
    if (traceMatch && req.method === 'GET') {
      const trace = agent.readTrace(traceMatch[1], 400)
      if (!trace) return sendJson(res, 404, { ok: false, error: 'session not found' })
      return sendJson(res, 200, { ok: true, trace })
    }
    if (path === '/agent/run' && req.method === 'POST') {
      const body = await readBody(req)
      const prompt = String(body.prompt ?? '').trim()
      const sessionId = body.sessionId ? String(body.sessionId) : undefined
      const workspaceId = body.workspaceId ? String(body.workspaceId) : undefined
      if (!prompt) return sendJson(res, 400, { ok: false, error: 'prompt 不能为空' })
      // The working directory is the workspace's own path, resolved here rather
      // than trusted from the client: the agent must audit the selected project,
      // not wherever the console happens to live.
      let cwd = workspaceId ? findWorkspace(workspaceId)?.path : String(body.cwd ?? '')
      if (!cwd) return sendJson(res, 400, { ok: false, error: 'workspaceId 或 cwd 必填' })
      const result = await agent.run({ prompt, cwd, workspaceId, sessionId })
      return sendJson(res, 200, { ...result, workspaceId, cwd })
    }
    // ── Workspace ledger (counts + latest sessions) ──────────────────────
    const ledgerMatch = path.match(/^\/workspaces\/([^/]+)\/ledger$/)
    if (ledgerMatch && req.method === 'GET') {
      const ws = findWorkspace(ledgerMatch[1])
      if (!ws) return sendJson(res, 404, { ok: false, error: 'workspace not found' })
      return sendJson(res, 200, { ok: true, ledger: sessions.ledger(ws.id) })
    }

    // ── One-click audit: run the workflow and persist it as a session ────
    const runMatch = path.match(/^\/workspaces\/([^/]+)\/audit-run$/)
    if (runMatch && req.method === 'POST') {
      const ws = findWorkspace(runMatch[1])
      if (!ws) return sendJson(res, 404, { ok: false, error: 'workspace not found' })
      const body = await readBody(req)
      const triageLimit = Number(body.triageLimit ?? 20)
      const chainLimit = Number(body.chainLimit ?? 20)
      const deepLimit = Number(body.deepLimit ?? 3)
      const label = body.label ? String(body.label) : '一键审计'
      const record = sessions.create(ws.id, { kind: 'workflow', label })
      const args = [
        'workflow',
        ws.path,
        '--triage-limit',
        String(triageLimit),
        '--chain-limit',
        String(chainLimit),
        '--deep-limit',
        String(deepLimit),
        '-o',
        'json',
      ]
      const result = await runCli(ws.path, args)
      if (!result.ok) {
        const failed = sessions.update(ws.id, record.id, {
          status: 'failed',
          finishedAt: new Date().toISOString(),
          error: result.stderr ?? result.error ?? 'workflow failed',
        })
        return sendJson(res, 200, { ok: false, session: failed, error: failed?.error })
      }
      const data = result.data ?? {}
      const evidence = Array.isArray(data.evidence) ? data.evidence : []
      const updated = sessions.update(ws.id, record.id, {
        status: 'done',
        finishedAt: new Date().toISOString(),
        durationMs: result.durationMs,
        workflow: {
          stages: data.stages ?? [],
          evidenceCounts: data.evidence_counts ?? {},
          nextActions: data.next_actions ?? [],
          limits: data.limits ?? [],
          stoppedAfter: data.stopped_after ?? null,
        },
        evidence,
      })
      return sendJson(res, 200, {
        ok: true,
        session: updated,
        evidenceCount: evidence.length,
        durationMs: result.durationMs,
      })
    }

    const m = path.match(/^\/workspaces\/([^/]+)\/([a-z-]+)$/)
    if (m) {
      const ws = findWorkspace(m[1])
      if (!ws) return sendJson(res, 404, { ok: false, error: 'workspace not found' })
      const action = m[2]
      // Navigating between pages reuses cached results; the "重新分析" button
      // sends `?refresh=1` and is the only path that pays for a fresh run.
      const refresh = /[?&]refresh=1\b/.test(req.url ?? '')

      if (action === 'overview' && req.method === 'GET') {
        // The `audit` command writes its report into the directory it is told to
      // use, so the console points it at its own state dir: the audited project
      // stays untouched even though the console is only reading it.
      const audit = await runCliCached(
        ws.path,
        ['audit', ws.path, '-O', analysisDir(ws.id), '-o', 'json', '--limit', '200'],
        refresh,
      )
        if (!audit.ok) {
          return sendJson(res, 200, {
            ok: false,
            error: audit.stderr ?? audit.error ?? 'audit failed',
            durationMs: audit.durationMs,
          })
        }
        const chains = await runCliCached(
      ws.path,
      ['chain', ws.path, '--list', '--limit', '40', '-o', 'json'],
      refresh,
    )
        return sendJson(res, 200, {
          ok: true,
          overview: buildOverview(ws, audit.data, chains.data, {
            auditMs: audit.durationMs,
            chainsMs: chains.durationMs,
          }),
        })
      }

      if (action === 'worklist' && req.method === 'GET') {
        const limit = url.searchParams.get('limit') ?? '200'
        const audit = await runCliCached(
        ws.path,
        ['audit', ws.path, '-O', analysisDir(ws.id), '-o', 'json', '--limit', limit],
        refresh,
      )
        return sendJson(res, 200, {
          ok: audit.ok,
          coverage: audit.data?.coverage ?? null,
          worklist: audit.data?.worklist ?? [],
          durationMs: audit.durationMs,
          error: audit.ok ? undefined : (audit.stderr ?? audit.error),
        })
      }

      if (action === 'chains' && req.method === 'GET') {
        const limit = url.searchParams.get('limit') ?? '20'
        const result = await runCliCached(
          ws.path,
          ['chain', ws.path, '--list', '--limit', limit, '-o', 'json'],
          refresh,
        )
        return sendJson(res, 200, {
          ok: result.ok,
          chains: result.data?.chains ?? [],
          stats: result.data?.stats ?? {},
          durationMs: result.durationMs,
          error: result.ok ? undefined : (result.stderr ?? result.error),
        })
      }

      if (action === 'chain' && req.method === 'GET') {
        const chainId = url.searchParams.get('id') ?? ''
        if (!/^CH-[0-9a-f]{6,}$/i.test(chainId)) {
          return sendJson(res, 400, { ok: false, error: 'invalid chain id' })
        }
        const result = await runCliCached(
          ws.path,
          ['chain', ws.path, '--id', chainId, '-o', 'json'],
          refresh,
        )
        return sendJson(res, 200, {
          ok: result.ok,
          dossier: result.data,
          durationMs: result.durationMs,
          error: result.ok ? undefined : (result.stderr ?? result.error),
        })
      }

      if (action === 'gate' && req.method === 'POST') {
        const body = await readBody(req)
        const args = [
          'gate',
          '--git',
          ws.path,
          '--base',
          String(body.base ?? 'HEAD~1'),
          '--head',
          String(body.head ?? 'HEAD'),
          '-o',
          'json',
          '--no-fail-on-block',
        ]
        if (body.strict) args.push('--strict-sinks')
        const result = await runCliCached(ws.path, args, /[?&]refresh=1\b/.test(req.url ?? ''))
        return sendJson(res, 200, {
          ok: result.ok,
          report: result.data,
          durationMs: result.durationMs,
          error: result.ok ? undefined : (result.stderr ?? result.error),
        })
      }

      if (action === 'stream' && req.method === 'GET') {
        res.writeHead(200, {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-store',
          connection: 'keep-alive',
        })
        const send = (event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
        send('open', { workspace: ws.id, at: new Date().toISOString() })
        const steps = [
          ['coverage', ['audit', ws.path, '-O', analysisDir(ws.id), '-o', 'json', '--limit', '200']],
          ['chains', ['chain', ws.path, '--list', '--limit', '40', '-o', 'json']],
        ]
        for (const [name, args] of steps) {
          send('step', { name, status: 'running' })
          const r = await runCli(ws.path, args)
          send('step', {
            name,
            status: r.ok ? 'done' : 'failed',
            durationMs: r.durationMs,
            error: r.ok ? undefined : (r.stderr ?? r.error),
          })
        }
        send('done', { at: new Date().toISOString() })
        res.end()
        return
      }

      return sendJson(res, 404, { ok: false, error: 'unknown action' })
    }

    sendJson(res, 404, { ok: false, error: 'not found' })
  }

  return { handle, runCli, listWorkspaces: () => workspaces, sessions, logger }
}
