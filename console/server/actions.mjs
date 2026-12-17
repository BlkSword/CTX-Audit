/**
 * Action registry: maps CTX-Audit capabilities to console page actions.
 *
 * Every action is a whitelisted CLI invocation with typed arguments; the server
 * validates the action id and argument shapes before spawning, so the browser
 * can never compose an arbitrary command line.
 */

/** @typedef {{ id: string, label: string, description: string, when?: string, args: Array<{name: string, required?: boolean, pattern?: RegExp, hint?: string}>, build: (ws: {path: string}, args: Record<string, string>, options?: {analysisDir?: string, workspaceId?: string}) => string[] }} Action */

/** @type {Action[]} */
export const ACTIONS = [
  {
    id: 'audit',
    when: '先看全貌：哪些端点、哪些没被鉴权覆盖、该从哪儿审起。一次几秒，适合每轮开头跑。',
    label: '审计驾驶舱',
    description: '覆盖率摘要 + 排序待审清单 + 证据包',
    args: [{ name: 'limit', pattern: /^\d{1,4}$/, hint: '待审条数上限' }],
    // The CLI's default `-O report` is relative to the audited project's cwd.
    // The console must not write into the project it is only reading, so it
    // always supplies a state-dir path (the server passes its own stateDir).
    build: (ws, a, opts = {}) => ['audit', ws.path, '-O', opts.analysisDir ?? '.ctx-audit/audit', '-o', 'json', '--limit', a.limit ?? '200'],
  },
  {
    id: 'chains',
    when: '想知道「入口 → 危险汇」有哪些可能路径时用。输出只是候选，不是结论。',
    label: '候选链',
    description: '入口 → 危险汇的可达链',
    args: [{ name: 'limit', pattern: /^\d{1,3}$/, hint: '返回条数' }],
    build: (ws, a) => ['chain', ws.path, '--list', '--limit', a.limit ?? '40', '-o', 'json'],
  },
  {
    id: 'chain-dossier',
    when: '已经选定一条链，要看它每一步、守卫在哪、断点在哪时用。参数 id 从「候选链」页拿。',
    label: '链档',
    description: '单条链的步骤 / 守卫 / 断点 / 证伪',
    args: [{ name: 'id', required: true, pattern: /^CH-[0-9a-f]{6,}$/i, hint: '链 ID' }],
    build: (ws, a) => ['chain', ws.path, '--id', a.id, '-o', 'json'],
  },
  {
    id: 'explain-route',
    when: '只关心一个端点到底要不要登录时用；带 --assert 可以当断言跑，适合回归和 CI。',
    label: '单路由判定',
    description: 'verbatim 证据 + 可机械证伪的断言',
    args: [
      { name: 'route', required: true, pattern: /^\/[A-Za-z0-9_\-./{}]*$/, hint: '路由路径' },
      { name: 'assert', pattern: /^(covered|uncovered|permitted|any)$/, hint: '断言' },
    ],
    build: (ws, a) => {
      const out = ['explain-route', ws.path, a.route, '-o', 'json']
      if (a.assert) out.push('--assert', a.assert)
      return out
    },
  },
  {
    id: 'payload',
    when: '想知道某条链的输入能不能活着到达 sink 时用。给入口与 sink 的 file:line，返回载荷档位。',
    label: '载荷存活判定',
    description: '入口 → 汇的载荷是否被现有守卫杀死（ant 档位）',
    args: [
      { name: 'entryFile', required: true, pattern: /^[A-Za-z0-9_\-./\\]{1,300}$/, hint: '入口文件（相对路径）' },
      { name: 'entryLine', required: true, pattern: /^\d{1,6}$/, hint: '入口行号' },
      { name: 'sinkFile', required: true, pattern: /^[A-Za-z0-9_\-./\\]{1,300}$/, hint: '汇文件（相对路径）' },
      { name: 'sinkLine', required: true, pattern: /^\d{1,6}$/, hint: '汇行号' },
      { name: 'archetype', pattern: /^(sql|path|command|deser|jndi|template|ssrf|xss|xxe|redirect|header)$/, hint: '载荷类型' },
    ],
    build: (ws, a) => [
      'payload',
      'viability',
      ws.path,
      '--entry-file',
      a.entryFile,
      '--entry-line',
      a.entryLine,
      '--sink-file',
      a.sinkFile,
      '--sink-line',
      a.sinkLine,
      '--archetype',
      a.archetype ?? 'command',
      '-o',
      'json',
    ],
  },
  {
    id: 'baseline',
    when: '把已确认的误报写进基线，后续扫描不再重复报同一处。',
    label: '鉴权基线卡',
    description: '链 / 规则 / 过滤器 / 注解消费者 / 被关闭的钩子',
    args: [],
    build: (ws) => ['baseline', ws.path, '-o', 'json'],
  },
  {
    id: 'probe-reach',
    when: '手工指定两个 file:line，问「这两点之间在调用图上通不通」。',
    label: '可达性探针',
    description: '两点之间是否存在调用路径（probe reach）',
    args: [
      { name: 'fromFile', required: true, pattern: /^[A-Za-z0-9_\-./\\]{1,300}$/, hint: '源文件（相对路径）' },
      { name: 'fromLine', pattern: /^\d{1,6}$/, hint: '源行号' },
      { name: 'toFile', required: true, pattern: /^[A-Za-z0-9_\-./\\]{1,300}$/, hint: '目标文件（相对路径）' },
      { name: 'toLine', pattern: /^\d{1,6}$/, hint: '目标行号' },
    ],
    build: (ws, a) => [
      'probe',
      'reach',
      ws.path,
      '--from-file',
      a.fromFile,
      '--from-line',
      a.fromLine ?? '1',
      '--to-file',
      a.toFile,
      '--to-line',
      a.toLine ?? '1',
      '-o',
      'json',
    ],
  },
  {
    id: 'probe-slice',
    when: '手工指定 file:line，取该点所在的函数体切片，用来看上下文。',
    label: '路径切片',
    description: '沿可达路径切出每步代码窗口',
    args: [
      { name: 'fromFile', required: true, pattern: /^[A-Za-z0-9_\-./\\]{1,300}$/, hint: '源文件（相对路径）' },
      { name: 'fromLine', pattern: /^\d{1,6}$/, hint: '源行号' },
      { name: 'toFile', required: true, pattern: /^[A-Za-z0-9_\-./\\]{1,300}$/, hint: '目标文件（相对路径）' },
      { name: 'toLine', pattern: /^\d{1,6}$/, hint: '目标行号' },
      { name: 'radius', pattern: /^\d{1,3}$/, hint: '每步窗口半径' },
    ],
    build: (ws, a) => {
      const out = [
        'probe',
        'slice',
        ws.path,
        '--from-file',
        a.fromFile,
        '--from-line',
        a.fromLine ?? '1',
        '--to-file',
        a.toFile,
        '--to-line',
        a.toLine ?? '1',
        '-o',
        'json',
      ]
      if (a.radius) out.push('--radius', a.radius)
      return out
    },
  },
  {
    id: 'analyze',
    when: '只看单个文件：符号、依赖、可疑模式。适合快速读一个新文件。',
    label: '单文件分析',
    description: 'AST / 符号信息（analyze）',
    args: [
      { name: 'file', required: true, pattern: /^[A-Za-z0-9_\-./\\]{1,300}$/, hint: '文件（相对路径）' },
      { name: 'symbols', pattern: /^(1|0)$/, hint: '显示符号信息' },
    ],
    build: (ws, a) => {
      const out = ['analyze', a.file, '-o', 'json']
      if (a.symbols === '1') out.push('--symbols')
      return out
    },
  },
  {
    id: 'ui',
    when: '项目有 .vue/.html/.tsx 等模板或前端代码时用：找未转义插值、v-html/innerHTML、动态属性绑定。只给证据，不判决。',
    label: '模板/前端 sink',
    description: '模板与前端 sink 证据面（ui）',
    args: [{ name: 'limit', pattern: /^\d{1,4}$/, hint: '条数上限（0=全部）' }],
    build: (ws, a) => ['ui', ws.path, '--limit', a.limit ?? '200', '-o', 'json'],
  },
  {
    id: 'authz',
    when: '想核对「路径参数 × 按 id 取对象 × 未见归属校验」的越权线索时用。启发式证据面，仍需读归属逻辑。',
    label: '越权/IDOR 线索',
    description: '路径参数、按 id 查询与缺归属线索（authz）',
    args: [{ name: 'limit', pattern: /^\d{1,4}$/, hint: '条数上限（0=全部）' }],
    build: (ws, a) => ['authz', ws.path, '--limit', a.limit ?? '200', '-o', 'json'],
  },
  {
    id: 'drift-signals',
    when: '手上有漏洞版与修复版两棵源码树时用：比较候选链信号，看修复到底移除了/新增了哪些汇。参数是相对当前工作区的源码树目录。',
    label: '版本差异信号',
    description: '两棵源码树的候选链信号差异（removed / introduced / persisting）',
    args: [
      // Relative trees inside the workspace only: no `..`, no leading dot/absolute path,
      // no shell metacharacters. The argv is passed directly to spawn (no shell), but a
      // stray `..` would still let the console read outside the selected workspace.
      { name: 'base', required: true, pattern: /^(?!.*\.\.)[A-Za-z0-9_\-][A-Za-z0-9_\-./ :]{0,299}$/, hint: '基准源码树目录（相对工作区，漏洞版）' },
      { name: 'head', required: true, pattern: /^(?!.*\.\.)[A-Za-z0-9_\-][A-Za-z0-9_\-./ :]{0,299}$/, hint: '对比源码树目录（相对工作区，修复版）' },
      { name: 'limit', pattern: /^\d{1,4}$/, hint: '每类样本上限' },
    ],
    build: (_ws, a) => ['drift-signals', a.base, a.head, '--limit', a.limit ?? '20', '-o', 'json'],
  },
  {
    id: 'diff-routes',
    when: '两个版本之间路由有变化时用：新增、删除、鉴权变化。',
    label: '端点基线 diff',
    description: '端点与覆盖判定的基线差异（CI 门禁用）',
    args: [{ name: 'since', pattern: /^[A-Za-z0-9_\-./]{1,200}$/, hint: '基线文件' }],
    build: (ws, a) => {
      const out = ['diff-routes', ws.path, '-o', 'json']
      if (a.since) out.push('--since', a.since)
      return out
    },
  },
  {
    id: 'gate',
    when: 'PR 前的漂移闸门：拿两个 git ref 比较，输出是否拦截。适合进 CI。',
    label: 'PR 漂移闸门',
    description: '对比 base/head 输出漂移判决',
    args: [
      { name: 'base', required: true, pattern: /^[A-Za-z0-9_\-./~^]{1,120}$/, hint: '基线 ref' },
      { name: 'head', required: true, pattern: /^[A-Za-z0-9_\-./~^]{1,120}$/, hint: '变更 ref' },
      { name: 'strict', pattern: /^(1|0)$/, hint: '严格模式' },
    ],
    build: (ws, a) => {
      const out = ['gate', '--git', ws.path, '--base', a.base, '--head', a.head, '-o', 'json', '--no-fail-on-block']
      if (a.strict === '1') out.push('--strict-sinks')
      return out
    },
  },
  {
    id: 'scan',
    when: '按 YAML 规则做模式扫描。适合已知形态的问题，不负责判定。',
    label: '规则扫描',
    description: 'YAML 规则快速扫描',
    args: [{ name: 'taint', pattern: /^(1|0)$/, hint: '启用污点分析' }],
    build: (ws, a) => {
      const out = ['scan', ws.path, '-o', 'json']
      if (a.taint === '1') out.push('--taint')
      return out
    },
  },
  {
    id: 'report',
    when: '把当前工作区的结果导出成报告（Markdown / JSON）。',
    label: '闸门汇总报告',
    description: '汇总多份 gate JSON artifact',
    args: [{ name: 'from', required: true, pattern: /^[A-Za-z0-9_\-./:]{1,300}$/, hint: 'artifact 目录' }],
    build: (_ws, a) => ['report', '--from', a.from, '-o', 'json'],
  },
]

/** Look up an action by id. */
export function findAction(id) {
  return ACTIONS.find((a) => a.id === id)
}

/**
 * Validate action arguments against the declared patterns.
 * @returns {{ ok: true, args: Record<string,string> } | { ok: false, error: string }}
 */
export function validateActionArgs(action, raw) {
  const args = {}
  const input = raw && typeof raw === 'object' ? raw : {}
  for (const spec of action.args) {
    const value = input[spec.name]
    if (value === undefined || value === null || value === '') {
      if (spec.required) return { ok: false, error: `missing required argument: ${spec.name}` }
      continue
    }
    if (typeof value !== 'string') return { ok: false, error: `argument ${spec.name} must be a string` }
    if (value.length > 300) return { ok: false, error: `argument ${spec.name} too long` }
    if (spec.pattern && !spec.pattern.test(value)) {
      return { ok: false, error: `argument ${spec.name} has an invalid shape` }
    }
    args[spec.name] = value
  }
  return { ok: true, args }
}

/** Public action catalogue (no build functions) for the UI. */
export function actionCatalogue() {
  return ACTIONS.map((a) => ({
    id: a.id,
    label: a.label,
    description: a.description,
    when: a.when,
    args: a.args.map((s) => ({ name: s.name, required: Boolean(s.required), hint: s.hint ?? '' })),
  }))
}
