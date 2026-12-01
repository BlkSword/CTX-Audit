<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

const props = defineProps<{ cwd?: string; workspaceId?: string }>()
import { ElMessage } from 'element-plus'
import { API_BASE } from '../api'

interface AgentConfig {
  provider: string
  model: string
  reasoningEffort: string
  dshHome: string
  runner: string
  apiKeyEnv: string
  apiKeyPresent: boolean
  runnerPresent: boolean
  sessionsRootPresent: boolean
  scope: string
  overrides: string[]
}

interface TraceEvent {
  kind: string
  at?: number
  text?: string
  tool?: string
  isError?: boolean
}

interface AgentSession {
  sessionId: string
  workspace: string
  updatedAt: string
  bytes: number
  registeredWorkspaceId?: string | null
  registeredWorkspaceName?: string | null
  registeredWorkspacePath?: string | null
}

const config = ref<AgentConfig | null>(null)
const form = ref({ provider: "", model: "", reasoningEffort: "", dshHome: "", runner: "", apiKey: "" })
const sessions = ref<AgentSession[]>([])
const activeId = ref("")
const trace = ref<TraceEvent[]>([])
const saving = ref(false)
const runPrompt = ref("")
const runBusy = ref(false)
const runResult = ref<{ ok: boolean; text: string } | null>(null)
const scope = ref<"global" | "workspace">("global")
const overrides = ref<string[]>([])
const continueMode = ref(false)

/** Query string for workspace-scoped requests. */
function wsQuery() {
  return props.workspaceId ? "?workspaceId=" + encodeURIComponent(props.workspaceId) : ""
}

async function runAgent() {
  const prompt = runPrompt.value.trim()
  if (!prompt) {
    ElMessage.warning("先写任务")
    return
  }
  runBusy.value = true
  runResult.value = null
  try {
    const body: Record<string, string> = { prompt, cwd: props.cwd || "" }
    if (props.workspaceId) body.workspaceId = props.workspaceId
    if (continueMode.value && activeId.value) body.sessionId = activeId.value
    const r = await getJson(API_BASE + "/agent/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    })
    runResult.value = r.ok
      ? { ok: true, text: (r.continued ? "已续会话 " : "完成 · 会话 ") + (r.sessionId || "?") }
      : { ok: false, text: (r.error || r.stderr || "运行失败").trim() }
    if (r.sessionId) await open(r.sessionId)
    await loadSessions()
  } catch (e) {
    runResult.value = { ok: false, text: String(e) }
  } finally {
    runBusy.value = false
  }
}

const loading = ref(false)
/**
 * Sessions of the selected workspace only. A workspace is a project; mixing
 * every project's runs into one list makes the page a log viewer instead of a
 * place to review this target.
 */
const visibleSessions = computed(() =>
  sessions.value.filter((s) => s.registeredWorkspaceId && s.registeredWorkspaceId === props.workspaceId)
)

const hiddenCount = computed(() => sessions.value.length - visibleSessions.value.length)

/** Rows the reader opened; everything long stays collapsed until asked. */
const expandedRows = ref<Set<number>>(new Set())

/**
 * A row is collapsible when it has more than a few lines of content: a tool
 * result that dumps 1.2KB should not push every later step off screen, but the
 * reader must be able to open it completely rather than see an arbitrary cut.
 */
const CLAMP_LINES = 4

function isLong(e: TraceEvent) {
  const text = e.text ?? ""
  return text.length > 200 || text.split("\n").length > CLAMP_LINES
}

function isOpen(i: number) {
  return expandedRows.value.has(i)
}

function toggleRow(i: number) {
  const next = new Set(expandedRows.value)
  if (next.has(i)) next.delete(i)
  else next.add(i)
  expandedRows.value = next
}

/** First lines only, cut at a line boundary so the preview reads as prose. */
function previewText(e: TraceEvent) {
  const lines = (e.text ?? "").split("\n")
  const head = lines.slice(0, CLAMP_LINES).join("\n")
  return lines.length > CLAMP_LINES ? head + "\n…" : head
}


function apply(c: AgentConfig) {
  config.value = c
  scope.value = (c.scope as "global" | "workspace") || "global"
  overrides.value = c.overrides || []
  form.value = {
    provider: c.provider,
    model: c.model,
    reasoningEffort: c.reasoningEffort,
    dshHome: c.dshHome,
    runner: c.runner,
    apiKey: "",
  }
}

async function getJson(url: string, init?: RequestInit) {
  const res = await fetch(url, init)
  return res.json()
}

async function load() {
  try {
    const r = await getJson(API_BASE + "/agent/config" + wsQuery())
    if (r.ok) apply(r.config)
  } catch (e) {
    ElMessage.error("读取 agent 配置失败: " + String(e))
  }
  await loadSessions()
}

async function loadSessions() {
  try {
    // No workspace filter: a run driven from the command line against this same
    // runtime belongs to no registered workspace, and hiding it would make the
    // page quietly incomplete. Ownership is shown per row instead.
    const r = await getJson(API_BASE + "/agent/sessions")
    if (r.ok) sessions.value = r.sessions || []
    if (!activeId.value && sessions.value.length > 0) await open(sessions.value[0].sessionId)
  } catch {
  }
}

async function open(id: string) {
  activeId.value = id
  loading.value = true
  try {
    const r = await getJson(API_BASE + "/agent/sessions/" + encodeURIComponent(id) + "/trace")
    trace.value = r.ok ? r.trace.events || [] : []
  } finally {
    loading.value = false
  }
}

/**
 * Save the form at the chosen level.
 *
 * '全局' changes the default every workspace inherits; '本工作区' writes an
 * override for this workspace only. Keeping the two explicit is the point:
 * a workspace with no override keeps following global changes, and that is
 * invisible unless the level is shown.
 */
async function save(level: "global" | "workspace") {
  saving.value = true
  try {
    const body: Record<string, string> = {
      provider: form.value.provider,
      model: form.value.model,
      reasoningEffort: form.value.reasoningEffort,
      dshHome: form.value.dshHome,
      runner: form.value.runner,
    }
    if (form.value.apiKey.trim()) body.apiKey = form.value.apiKey.trim()
    const qs = level === "workspace" ? wsQuery() : ""
    const r = await getJson(API_BASE + "/agent/config" + qs, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    })
    if (r.ok) {
      apply(r.config)
      ElMessage.success(level === "workspace" ? "已保存为本工作区覆盖" : "已保存为全局配置")
    } else {
      ElMessage.error(r.error || "保存失败")
    }
  } finally {
    saving.value = false
  }
}

/** Drop this workspace's overrides and go back to inheriting the global level. */
async function resetOverride() {
  if (!props.workspaceId) return
  saving.value = true
  try {
    const r = await getJson(API_BASE + "/agent/config" + wsQuery(), {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ reset: true }),
    })
    if (r.ok) {
      apply(r.config)
      ElMessage.success("已恢复继承全局配置")
    } else {
      ElMessage.error(r.error || "操作失败")
    }
  } finally {
    saving.value = false
  }
}

const status = computed(() => {
  const c = config.value
  if (!c) return { ok: false, text: "未配置" }
  if (!c.runnerPresent) return { ok: false, text: "启动器路径不存在" }
  if (!c.sessionsRootPresent) return { ok: false, text: "会话目录不存在" }
  if (!c.apiKeyPresent) return { ok: false, text: "缺少 API key" }
  return { ok: true, text: c.provider + " / " + c.model + " / " + c.reasoningEffort }
})

function kindLabel(k: string) {
  const map: Record<string, string> = { context: "注入", user: "需求", assistant: "判定", reasoning: "推理", tool: "工具", result: "结果" }
  return map[k] || k
}

function timeOf(at?: number) {
  return at ? new Date(at).toLocaleTimeString("zh-CN", { hour12: false }) : ""
}

onMounted(load)
</script>
<template>
  <div class="agent-view">
    <section class="panel">
      <div class="panel-head">
        <span class="panel-title">发起一轮</span>
        <span class="hint">
          工作目录：{{ cwd || "(未选择工作区)" }} · 单次任务新建会话；勾选「继续所选会话」则接着上一轮说
        </span>
      </div>
      <textarea
        v-model="runPrompt"
        class="run-input"
        rows="3"
        placeholder="例如：按 ctx-audit-auditor skill 对当前目录做一轮审计，Phase 0 体检 + 覆盖 triage + 对最能判的 3 条定向取证，输出 JSON"
      />
      <div class="panel-actions">
        <el-button type="primary" :loading="runBusy" :disabled="!cwd" @click="runAgent">
          {{ continueMode ? "继续会话" : "单次运行" }}
        </el-button>
        <el-checkbox v-model="continueMode" :disabled="!activeId">继续所选会话</el-checkbox>
        <span class="hint" v-if="continueMode && activeId">接续 {{ activeId.slice(8, 20) }}</span>
        <span class="hint" v-else-if="continueMode">先在下方选一个会话</span>
        <span class="hint" v-if="runResult" :class="runResult.ok ? 'ok-text' : 'err-text'">{{ runResult.text }}</span>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head">
        <span class="panel-title">LLM 路由</span>
        <span class="scope" :class="scope === 'workspace' ? 'ws' : ''">
          {{ scope === "workspace" ? "本工作区覆盖（" + overrides.join(", ") + "）" : "继承全局" }}
        </span>
        <span class="status" :class="status.ok ? 'ok' : 'warn'">{{ status.text }}</span>
      </div>
      <div class="form-grid">
        <label>provider<input v-model="form.provider" placeholder="commandcode" /></label>
        <label>model<input v-model="form.model" placeholder="deepseek/deepseek-v4.1-flash" /></label>
        <label>reasoningEffort<input v-model="form.reasoningEffort" placeholder="max" /></label>
        <label>DSH home<input v-model="form.dshHome" placeholder="~/.ctxh" /></label>
        <label class="wide">启动器<input v-model="form.runner" placeholder="harness/bin/ctxh.cmd" /></label>
        <label class="wide">API key<input v-model="form.apiKey" type="password" :placeholder="config && config.apiKeyPresent ? '已配置（留空则不修改）' : '粘贴 key'" /></label>
      </div>
      <div class="panel-actions">
        <el-button type="primary" :loading="saving" @click="save('global')">保存为全局</el-button>
        <el-button :loading="saving" :disabled="!workspaceId" @click="save('workspace')">保存为本工作区</el-button>
        <el-button
          v-if="scope === 'workspace'"
          text
          :loading="saving"
          @click="resetOverride"
        >恢复继承</el-button>
        <span class="hint">key 存于 console/.state/agent.json（已被 .gitignore 排除）</span>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span class="panel-title">Agent 会话过程</span>
        <span class="hint">{{ sessions.length }} 个会话 · 点击查看推理与工具调用</span>
      </div>
      <div class="agent-body">
        <div class="session-pane">
          <ul class="session-list">
            <li
              v-for="s in visibleSessions.slice(0, 60)"
              :key="s.sessionId"
              :class="{ active: s.sessionId === activeId }"
              @click="open(s.sessionId)"
            >
              <div class="sid">{{ s.sessionId.slice(8, 20) }}</div>
              <div class="meta">
                <template v-if="s.registeredWorkspaceName">{{ s.registeredWorkspaceName }}</template>
                <template v-else><span class="orphan">未注册目录</span></template>
                · {{ new Date(s.updatedAt).toLocaleString("zh-CN") }}
              </div>
            </li>
            <li v-if="visibleSessions.length === 0" class="empty">
              本工作区没有会话记录<template v-if="hiddenCount > 0">（其他目录下另有 {{ hiddenCount }} 个）</template>
            </li>
          </ul>
        </div>
        <div class="trace" v-loading="loading">
          <div v-for="(e, i) in trace" :key="i" class="trace-row" :class="e.kind">
            <button
              v-if="isLong(e)"
              class="caret"
              :class="{ open: isOpen(i) }"
              :title="isOpen(i) ? '收起' : '展开全部'"
              @click.stop="toggleRow(i)"
            >▶</button>
            <span v-else class="caret-space" />
            <span class="trace-kind">{{ kindLabel(e.kind) }}</span>
            <span class="trace-time">{{ timeOf(e.at) }}</span>
            <span class="trace-tool" v-if="e.tool">{{ e.tool }}</span>
            <div class="trace-text" :class="{ err: e.isError, clickable: isLong(e) }" @click="isLong(e) && toggleRow(i)">
              {{ isOpen(i) || !isLong(e) ? e.text : previewText(e) }}
            </div>
          </div>
          <div v-if="trace.length === 0" class="empty">选择左侧会话查看过程</div>
        </div>
      </div>
    </section>
  </div>
</template>
<style scoped>
.agent-view { display: flex; flex-direction: column; gap: 14px; padding: 4px 0; }
.panel { background: var(--surface, #12161c); border: 1px solid var(--rule, #232a34); border-radius: 6px; padding: 12px 14px; }
.panel-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 10px; }
.panel-title { font-size: 13px; font-weight: 600; }
.scope {
  font: 11px/1 ui-monospace, monospace;
  padding: 3px 8px;
  border-radius: 3px;
  color: #7d8797;
  background: rgba(125, 135, 151, .12);
}
.scope.ws { color: #d29922; background: rgba(210, 153, 34, .12); }
.status { font: 11px/1 ui-monospace, monospace; padding: 3px 8px; border-radius: 3px; }
.status.ok { color: #3fb950; background: rgba(63, 185, 80, .12); }
.status.warn { color: #d29922; background: rgba(210, 153, 34, .12); }
.hint { font-size: 11px; color: #7d8797; }
.form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 12px; }
.form-grid label { display: flex; flex-direction: column; gap: 4px; font-size: 11px; color: #9aa7bd; }
.form-grid label.wide { grid-column: 1 / -1; }
.form-grid input { background: #0b0e14; border: 1px solid #232a34; color: #e6ebf4; border-radius: 4px; padding: 6px 8px; font: 12px/1.4 ui-monospace, monospace; }
.panel-actions { display: flex; align-items: center; gap: 10px; margin-top: 10px; }
.agent-body { display: grid; grid-template-columns: 260px minmax(0, 1fr); gap: 12px; min-height: 320px; }
.session-pane { display: flex; flex-direction: column; min-height: 0; border-right: 1px solid #1b222c; }
.session-filter { padding: 0 8px 8px; }
.session-list { list-style: none; margin: 0; padding: 0; max-height: 480px; overflow: auto; }
.caret {
  background: none;
  border: none;
  color: #6b7686;
  font-size: 9px;
  line-height: 1;
  padding: 3px 2px;
  cursor: pointer;
  transition: transform .15s ease;
  transform-origin: 50% 50%;
}
.caret.open { transform: rotate(90deg); color: #4c8dff; }
.caret:hover { color: #c9d3e0; }
.caret-space { display: inline-block; width: 13px; }
.trace-text.clickable { cursor: pointer; }
.trace-text.clickable:hover { color: #e6ebf4; }
.session-list li { padding: 7px 8px; border-radius: 4px; cursor: pointer; }
.session-list li:hover { background: #171d26; }
.session-list li.active { background: #1b2431; }
.session-list .sid { font: 12px/1.4 ui-monospace, monospace; color: #4c8dff; }
.session-list .meta { font-size: 11px; color: #7d8797; }
.orphan { color: #d29922; }
.trace { max-height: 520px; overflow: auto; }
.trace-row { display: grid; grid-template-columns: 16px 44px 64px auto; gap: 8px; padding: 5px 0; border-bottom: 1px solid #171d26; font-size: 12px; align-items: start; }
.trace-kind { font: 10px/1.6 ui-monospace, monospace; color: #7d8797; }
.trace-time { font: 10px/1.6 ui-monospace, monospace; color: #5b6675; }
.trace-tool { font: 11px/1.6 ui-monospace, monospace; color: #4c8dff; }
.trace-text { grid-column: 4; color: #c9d3e0; white-space: pre-wrap; word-break: break-word; }
.trace-row.user .trace-text { color: #e6ebf4; }
.trace-row.context .trace-text { color: #6b7686; font-size: 11px; }
.trace-row.reasoning .trace-text { color: #8b98a8; font-style: italic; }
.trace-row.tool .trace-text { color: #9aa7bd; font-family: ui-monospace, monospace; font-size: 11px; }
.trace-text.err { color: #f85149; }
.empty { padding: 16px; color: #6b7686; font-size: 12px; }
.run-input {
  width: 100%;
  box-sizing: border-box;
  background: #0b0e14;
  border: 1px solid #232a34;
  color: #e6ebf4;
  border-radius: 4px;
  padding: 8px 10px;
  font: 12px/1.5 ui-monospace, monospace;
  resize: vertical;
}
.ok-text { color: #3fb950; }
.err-text { color: #f85149; }
</style>