/** Typed client for the console API. */

export interface Workspace {
  id: string
  name: string
  path: string
  addedAt: string
}

export interface Coverage {
  methodRoutes: number
  filesIndexed: number
  uncovered: number
  annotationCovered: number
  notAnEndpoint: number
  chainCount: number
  ruleCount: number
  containerFilters: number
  hasPathLevelPolicy: boolean
  confidence: string
  reasons: string[]
  byVerdict: Record<string, number>
  boundaries: {
    dynamicRegistrations: number
    unmodelledRouteFiles: number
    indexTruncated: boolean
    unmodelledStacks: unknown
  }
}

export interface WorklistItem {
  score: number
  signals: string[]
  method: string | null
  route: string | null
  file: string | null
  line: number | null
  verdict: string
  global_match: unknown
  coverage_caveat: string | null
  annotation_covered_by: string | null
  unmodelled_stack: string | null
}

export interface ChainRow {
  chainId: string
  tier: string
  controllability: string
  score: number
  sinkKind: string
  sinkFile: string
  sinkLine: number
  entryRoute: string | null
  entryMethod: string | null
  steps: number
  guards: number
}

export interface Overview {
  workspace: Workspace
  generatedAt: string
  timings: { auditMs: number; chainsMs: number }
  coverage: Coverage
  worklist: { total: number; top: WorklistItem[] }
  chains: { total: number; tiers: Record<string, number>; top: ChainRow[]; stats: Record<string, number> }
}

export interface ChainStep {
  file: string
  line: number
  symbol: string
  role: string
  edge?: string
  certainty?: string
  expr?: string
}

export interface ChainDossier {
  chain_id: string
  tier: string
  score: number
  controllability: string
  controllability_basis?: unknown
  entry: { file?: string; line?: number; route?: string; method?: string } | null
  sink: { file?: string; line?: number; kind?: string; expr?: string }
  steps: ChainStep[]
  guards: Array<{ kind?: string; line?: number; verdict?: string; evidence?: string; file?: string }>
  breakpoints: Array<{ kind?: string; at?: string; confidence?: string }>
  falsify?: unknown
  uncertainty?: unknown
  verdict_candidates?: unknown
}

export interface ActionArgSpec {
  name: string
  required: boolean
  hint: string
}

export interface ActionSpec {
  id: string
  label: string
  description: string
  /** 何时该用它：一句话，显示为列表里的灰字。 */
  when?: string
  args: ActionArgSpec[]
}

export interface ActionResult {
  ok: boolean
  action?: string
  argv?: string[]
  exitCode?: number | null
  timedOut?: boolean
  durationMs?: number
  data?: unknown
  stdout?: string
  stderr?: string
  error?: string
}

export interface AuditEvidence {
  id: string
  stage: string
  kind: string
  summary?: string
  data?: unknown
}

export interface AuditFinding {
  id: string
  title: string
  severity: string
  evidenceIds: string[]
  note: string
  createdAt: string
}

export interface AuditSession {
  id: string
  workspaceId: string
  kind: string
  label: string
  status: 'running' | 'done' | 'failed'
  createdAt: string
  finishedAt: string | null
  durationMs?: number
  agentSessionId: string | null
  workflow: {
    stages: Array<{ stage: string; status: string; ms: number; evidence_ids?: string[] }>
    evidenceCounts: Record<string, number>
    nextActions: Array<{ kind: string; tool: string; hint: string; evidence_id?: string }>
    limits: unknown[]
    stoppedAfter: string | null
  } | null
  evidence: AuditEvidence[]
  findings: AuditFinding[]
  notes: string[]
  error: string | null
}

export interface WorkspaceLedger {
  workspaceId: string
  sessions: number
  byStatus: Record<string, number>
  byKind: Record<string, number>
  evidenceTotal: number
  findingsTotal: number
  latest: Array<{
    id: string
    kind: string
    label: string
    status: string
    createdAt: string
    finishedAt: string | null
    evidence: number
    findings: number
  }>
}

export interface UiSurfaceItem {
  kind?: string
  sink?: string
  file?: string
  line?: number
  context?: string
  controllability?: string
  expr?: string
  guard?: { kind?: string; present?: boolean; scope?: string }
  evidence?: { tier?: string; killed_at?: string | null; tier_basis?: string; passed?: string[] }
}

export interface AuthzSurfaceItem {
  file?: string
  line?: number
  route?: string
  param?: string
  query_call?: string
  scoping_present?: boolean
  evidence?: { tier?: string; note?: string }
}

export interface PermissionCandidateItem {
  kind?: string
  classification?: string
  file?: string
  line?: number
  handler?: string | null
  handler_line?: number | null
  route?: string | null
  http_method?: string | null
  annotation_absent?: boolean
  annotation_state?: string
  annotations_present?: string[]
  global_coverage?: string | null
  evidence?: { tier?: string; note?: string }
}

export interface PermissionSurface {
  schema?: string | null
  totalHits: number
  byClassification: Record<string, number>
  byCoverage: Record<string, number>
  truncatedAtLimit?: boolean
  note?: string | null
  items: PermissionCandidateItem[]
}

export interface SurfacesReport {
  ok: boolean
  ui: {
    ok: boolean
    candidates: number
    byKind: Record<string, number>
    byTier: Record<string, number>
    filesScanned: number | null
    items: UiSurfaceItem[]
    durationMs?: number
    error?: string
  }
  authz: {
    ok: boolean
    candidates: number
    filesScanned: number | null
    note?: string | null
    items: AuthzSurfaceItem[]
    permission?: PermissionSurface | null
    durationMs?: number
    error?: string
  }
  pipeline: { path: string; report: Record<string, unknown> } | null
  durationMs?: number
}

export interface GateVerdict {
  severity: string
  kind: string
  reason: string
  route?: string | null
  evidence?: unknown
}

export interface GateReport {
  schema?: string
  summary?: { blocks?: number; waived?: number; exit_code?: number }
  verdicts?: GateVerdict[]
  duration_ms?: number
}

/**
 * Where the API lives depends on who is serving this page:
 *   /ctx-audit-console  the DSH host plugin's mount
 *   /console            an older plugin mount (redirected by the host)
 *   /                   the standalone server
 * A page served under a prefix owns <prefix>/api; the root server owns /api.
 */
function detectApiBase(): string {
  const path = window.location.pathname
  if (path.startsWith('/ctx-audit-console')) return '/ctx-audit-console/api'
  if (path.startsWith('/console')) return '/api/console'
  return '/api'
}

export const API_BASE = detectApiBase()

async function json<T>(res: Response): Promise<T> {
  const body = await res.json()
  if (!res.ok) throw new Error((body as { error?: string })?.error ?? `HTTP ${res.status}`)
  return body as T
}

export const api = {
  health: () => fetch(`${API_BASE}/health`).then((r) => json<{ ok: boolean; binary: string; version: string; workspaces: number }>(r)),

  listWorkspaces: () => fetch(`${API_BASE}/workspaces`).then((r) => json<{ ok: boolean; workspaces: Workspace[] }>(r)),

  /** Browse directories so a workspace can be opened without typing a path. */
  browse: (path?: string) =>
    fetch(`${API_BASE}/fs/dirs${path ? "?path=" + encodeURIComponent(path) : ""}`).then((r) =>
      json<{ ok: boolean; path: string; parent: string | null; dirs: string[]; error?: string }>(r),
    ),

  addWorkspace: (path: string, name?: string) =>
    fetch(`${API_BASE}/workspaces`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path, name }),
    }).then((r) => json<{ ok: boolean; workspace: Workspace }>(r)),

  removeWorkspace: (id: string) =>
    fetch(`${API_BASE}/workspaces/${id}`, { method: 'DELETE' }).then((r) => json<{ ok: boolean; workspaces: Workspace[] }>(r)),

  overview: (id: string, refresh = false) =>
    fetch(`${API_BASE}/workspaces/${id}/overview${refresh ? '?refresh=1' : ''}`).then((r) =>
      json<{ ok: boolean; overview?: Overview; error?: string; durationMs?: number }>(r),
    ),

  worklist: (id: string, limit = 200, refresh = false) =>
    fetch(`${API_BASE}/workspaces/${id}/worklist?limit=${limit}${refresh ? '&refresh=1' : ''}`).then((r) =>
      json<{ ok: boolean; coverage: Coverage | null; worklist: WorklistItem[]; error?: string }>(r),
    ),

  chains: (id: string, limit = 20) =>
    fetch(`${API_BASE}/workspaces/${id}/chains?limit=${limit}`)
      .then((r) =>
        json<{
          ok: boolean
          chains: Array<Record<string, unknown>>
          stats: Record<string, number>
          error?: string
        }>(r),
      )
      .then((r) => ({
        ...r,
        // The CLI emits chain dossiers in snake_case; the views work in camelCase.
        chains: (r.chains ?? []).map((c) => {
          const entry = (c['entry'] ?? {}) as Record<string, unknown>
          const sink = (c['sink'] ?? {}) as Record<string, unknown>
          return {
            chainId: String(c['chain_id'] ?? ''),
            tier: String(c['tier'] ?? ''),
            controllability: String(c['controllability'] ?? ''),
            score: Number(c['score'] ?? 0),
            sinkKind: String(sink['kind'] ?? ''),
            sinkFile: String(sink['file'] ?? ''),
            sinkLine: Number(sink['line'] ?? 0),
            entryRoute: (entry['route'] as string | null) ?? null,
            entryMethod: (entry['method'] as string | null) ?? null,
            steps: Array.isArray(c['steps']) ? (c['steps'] as unknown[]).length : 0,
            guards: Array.isArray(c['guards']) ? (c['guards'] as unknown[]).length : 0,
          } as ChainRow
        }),
      })),

  chain: (id: string, chainId: string) =>
    fetch(`${API_BASE}/workspaces/${id}/chain?id=${encodeURIComponent(chainId)}`).then((r) =>
      json<{ ok: boolean; dossier?: ChainDossier; error?: string; durationMs?: number }>(r),
    ),

  surfaces: (id: string, refresh = false) =>
    fetch(`${API_BASE}/workspaces/${id}/surfaces${refresh ? '?refresh=1' : ''}`).then((r) =>
      json<SurfacesReport>(r),
    ),

  gate: (id: string, base: string, head: string, strict: boolean) =>
    fetch(`${API_BASE}/workspaces/${id}/gate`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ base, head, strict }),
    }).then((r) => json<{ ok: boolean; report?: GateReport; error?: string; durationMs?: number }>(r)),

  actions: () => fetch(`${API_BASE}/actions`).then((r) => json<{ ok: boolean; actions: ActionSpec[] }>(r)),

  runAction: (id: string, actionId: string, args: Record<string, string>) =>
    fetch(`${API_BASE}/workspaces/${id}/action/${actionId}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ args }),
    }).then((r) => json<ActionResult>(r)),

  addActionEvidence: (
    id: string,
    payload: { action: string; summary: string; data?: unknown; id?: string },
  ) =>
    fetch(`${API_BASE}/workspaces/${id}/evidence`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    }).then((r) =>
      json<{ ok: boolean; sessionId: string; evidenceId: string; error?: string }>(r),
    ),

  sessions: (id: string) =>
    fetch(`${API_BASE}/workspaces/${id}/sessions`).then((r) =>
      json<{ ok: boolean; sessions: AuditSession[] }>(r),
    ),

  session: (id: string, sessionId: string) =>
    fetch(`${API_BASE}/workspaces/${id}/sessions/${sessionId}`).then((r) =>
      json<{ ok: boolean; session: AuditSession }>(r),
    ),

  ledger: (id: string) =>
    fetch(`${API_BASE}/workspaces/${id}/ledger`).then((r) =>
      json<{ ok: boolean; ledger: WorkspaceLedger }>(r),
    ),

  auditRun: (id: string, opts: { triageLimit?: number; chainLimit?: number; deepLimit?: number; label?: string }) =>
    fetch(`${API_BASE}/workspaces/${id}/audit-run`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(opts),
    }).then((r) =>
      json<{ ok: boolean; session?: AuditSession; evidenceCount?: number; durationMs?: number; error?: string }>(r),
    ),

  addEvidence: (id: string, sessionId: string, evidence: AuditEvidence[]) =>
    fetch(`${API_BASE}/workspaces/${id}/sessions/${sessionId}/evidence`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ evidence }),
    }).then((r) => json<{ ok: boolean; session: AuditSession }>(r)),

  addFinding: (
    id: string,
    sessionId: string,
    finding: { title: string; severity: string; evidenceIds: string[]; note: string },
  ) =>
    fetch(`${API_BASE}/workspaces/${id}/sessions/${sessionId}/findings`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(finding),
    }).then((r) => json<{ ok: boolean; session: AuditSession; finding: AuditFinding }>(r)),

  /** Subscribe to the audit stream; returns an unsubscribe function. */
  stream(id: string, onEvent: (event: string, data: unknown) => void): () => void {
    const es = new EventSource(`${API_BASE}/workspaces/${id}/stream`)
    const names = ['open', 'step', 'done']
    for (const name of names) {
      es.addEventListener(name, (ev) => {
        try {
          onEvent(name, JSON.parse((ev as MessageEvent).data))
        } catch {
          onEvent(name, (ev as MessageEvent).data)
        }
      })
    }
    es.onerror = () => onEvent('error', { message: 'stream disconnected' })
    return () => es.close()
  },
}

// ── Settings ─────────────────────────────────────────────────────────────

export interface Settings {
  engine: { maxToolBytes: number; indexMaxFiles: number; verifyDir: string; binary: string }
  console: { cacheTtlMs: number; runTimeoutMs: number }
  scope: string
  overrides: string[]
}

export const settingsApi = {
  get: (workspaceId?: string) =>
    fetch(`${API_BASE}/settings${workspaceId ? "?workspaceId=" + encodeURIComponent(workspaceId) : ""}`).then((r) =>
      json<{ ok: boolean; settings: Settings; sections: string[]; error?: string }>(r),
    ),
  save: (patch: Record<string, unknown>, workspaceId?: string, reset = false) =>
    fetch(`${API_BASE}/settings${workspaceId ? "?workspaceId=" + encodeURIComponent(workspaceId) : ""}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...patch, reset }),
    }).then((r) => json<{ ok: boolean; settings?: Settings; error?: string }>(r)),
}
