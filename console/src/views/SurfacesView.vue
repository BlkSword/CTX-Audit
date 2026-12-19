<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { api, type SurfacesReport, type UiSurfaceItem, type AuthzSurfaceItem, type PermissionCandidateItem } from '../api'

const route = useRoute()
const workspaceId = computed(() => String(route.params.id ?? ''))
const data = ref<SurfacesReport | null>(null)
const loading = ref(false)
const filter = ref('')

async function load(refresh = false) {
  loading.value = true
  try {
    const r = await api.surfaces(workspaceId.value, refresh)
    if (r.ok) data.value = r
    else ElMessage.error('读取证据面失败')
  } catch (error) {
    ElMessage.error(String((error as Error)?.message ?? error))
  } finally {
    loading.value = false
  }
}

onMounted(() => load())
watch(workspaceId, () => load())

function matches(q: string, parts: Array<string | number | undefined | null>) {
  return parts.map((p) => String(p ?? '')).join(' ').toLowerCase().includes(q)
}

const uiItems = computed<UiSurfaceItem[]>(() => {
  const items = data.value?.ui.items ?? []
  const q = filter.value.trim().toLowerCase()
  return q ? items.filter((i) => matches(q, [i.kind, i.sink, i.file, i.line, i.expr])) : items
})

const authzItems = computed<AuthzSurfaceItem[]>(() => {
  const items = data.value?.authz.items ?? []
  const q = filter.value.trim().toLowerCase()
  return q ? items.filter((i) => matches(q, [i.route, i.param, i.file, i.line, i.query_call])) : items
})

const permission = computed(() => data.value?.authz.permission ?? null)
const permissionItems = computed<PermissionCandidateItem[]>(() => {
  const items = permission.value?.items ?? []
  const q = filter.value.trim().toLowerCase()
  return q ? items.filter((i) => matches(q, [i.route, i.handler, i.file, i.line, i.http_method, i.classification, i.global_coverage])) : items
})
const permissionBuckets = computed<Array<{ key: string; count: number }>>(() => {
  const map = permission.value?.byClassification ?? {}
  return Object.entries(map).map(([key, count]) => ({ key, count }))
})

function bucketLabel(key: string): string {
  if (key === 'no_global_guard_no_annotation') return '未覆盖且无注解'
  if (key === 'annotation_without_consumer') return '写了注解但无消费者'
  if (key === 'covered_by_global_config_no_annotation') return '仅全局门覆盖、无方法级注解'
  if (key === 'explicitly_permitted_no_annotation') return '显式放行'
  return key
}

interface PipelineRow { name: string; exit: number | null; summary: string }

function stageSummary(name: string, value: Record<string, any>): string {
  if (name === 'coverage') return `files=${value.files ?? '?'}/${value.files_cap ?? '?'} routes=${value.routes ?? '?'} truncated=${value.index_truncated ?? '?'}`
  if (name === 'chains') return `${value.candidates ?? 0} 条 · structural ${value.tiers?.structural ?? 0}`
  if (name === 'ui') return `${value.candidates ?? 0} 条`
  if (name === 'authz') return `${value.candidates ?? 0} 条`
  if (name === 'scan') return `${value.hits ?? 0} hits`
  if (name === 'gate') return `exit=${value.exit ?? '?'} · blocks=${value.blocks ?? 0}`
  if (name === 'drift') return `removed=${value.counts?.removed ?? 0} introduced=${value.counts?.introduced ?? 0} persisting=${value.counts?.persisting ?? 0}`
  return JSON.stringify(value)
}

const pipelineRows = computed<PipelineRow[]>(() => {
  const stages = (data.value?.pipeline?.report as Record<string, any> | null | undefined)?.stages
  if (!stages || typeof stages !== 'object') return []
  return Object.entries(stages as Record<string, Record<string, any>>).map(([name, value]) => ({
    name,
    exit: typeof value?.exit === 'number' ? value.exit : null,
    summary: stageSummary(name, value ?? {}),
  }))
})

function tierTone(item: UiSurfaceItem): string {
  const tier = item.evidence?.tier ?? 'heuristic'
  if (tier === 'confirmed') return 'danger'
  if (tier === 'structural') return 'warn'
  return 'info'
}
</script>

<template>
  <div class="stack">
    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">模板 / 前端候选</div>
        <div class="kpi-value num">{{ data ? data.ui.candidates : '—' }}</div>
        <div class="kpi-hint">ui 证据面 · {{ data?.ui.filesScanned ?? '—' }} 文件</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">模板 XSS 候选</div>
        <div class="kpi-value num danger">{{ data?.ui.byKind?.xss ?? 0 }}</div>
        <div class="kpi-hint">动态属性绑定 {{ data?.ui.byKind?.url_binding ?? 0 }}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">越权 / IDOR 线索</div>
        <div class="kpi-value num warn">{{ data ? data.authz.candidates : '—' }}</div>
        <div class="kpi-hint">启发式 · 需人工判定归属</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">流水线阶段</div>
        <div class="kpi-value num">{{ pipelineRows.length }}</div>
        <div class="kpi-hint">{{ pipelineRows.length ? '来自 pipeline report.json' : '尚无报告' }}</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <div class="panel-title">模板 / 前端 sink 证据面</div>
          <div class="panel-sub">来自引擎 <code>ui</code>：只对非逃逸插值与动态绑定报证据；轻量模板解析，不是完整 AST</div>
        </div>
        <div style="display: flex; gap: 8px; align-items: center">
          <el-input v-model="filter" size="small" placeholder="过滤类型 / sink / 文件 / 表达式" style="width: 240px" clearable />
          <el-button size="small" :loading="loading" @click="load(true)">重新扫描</el-button>
        </div>
      </div>
      <div class="panel-body flush">
        <el-alert v-if="data && !data.ui.ok" :title="data.ui.error || 'ui 阶段失败'" type="error" :closable="false" show-icon />
        <el-table :data="uiItems" v-loading="loading" size="small" max-height="460" stripe>
          <el-table-column label="层次" width="104">
            <template #default="{ row }">
              <span class="chip" :class="tierTone(row)">{{ row.evidence?.tier ?? 'heuristic' }}</span>
            </template>
          </el-table-column>
          <el-table-column label="类型" width="118">
            <template #default="{ row }">
              <span class="chip" :class="row.kind === 'xss' ? 'danger' : 'info'">{{ row.kind }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="sink" label="sink" width="120" />
          <el-table-column label="位置" min-width="250" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="mono" style="font-size: 10.5px">{{ row.file }}:{{ row.line }}</span>
            </template>
          </el-table-column>
          <el-table-column label="表达式" min-width="240" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="mono" style="font-size: 10.5px">{{ row.expr }}</span>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="data && data.ui.items.length === 0" class="empty">
          <div class="empty-title">无模板 / 前端候选</div>
          <div class="hint">无命中不等于无问题：引擎只覆盖已识别的模板与前端 sink 形态。</div>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <div class="panel-title">越权 / IDOR 证据面</div>
          <div class="panel-sub">{{ data?.authz.note || '路径参数 × 按 id 取对象 × 未见归属校验；只给线索，不判决' }}</div>
        </div>
      </div>
      <div class="panel-body flush">
        <el-alert v-if="data && !data.authz.ok" :title="data.authz.error || 'authz 阶段失败'" type="error" :closable="false" show-icon />
        <el-table :data="authzItems" v-loading="loading" size="small" max-height="360" stripe>
          <el-table-column prop="route" label="路由" min-width="180" show-overflow-tooltip />
          <el-table-column prop="param" label="参数" width="110" />
          <el-table-column prop="query_call" label="按 id 查询" width="160" show-overflow-tooltip />
          <el-table-column label="位置" min-width="250" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="mono" style="font-size: 10.5px">{{ row.file }}:{{ row.line }}</span>
            </template>
          </el-table-column>
          <el-table-column label="层次" width="100">
            <template #default="{ row }">
              <span class="chip info">{{ row.evidence?.tier ?? 'heuristic' }}</span>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="data && data.authz.items.length === 0" class="empty">
          <div class="empty-title">无越权候选</div>
          <div class="hint">该证据面是启发式锚点；无命中不代表不存在越权问题。</div>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <div class="panel-title">缺权限注解证据面</div>
          <div class="panel-sub">来自引擎 <code>authz</code> 的 <code>permission_candidates</code>：方法级未读到生效权限注解的事实 + 覆盖状态；不是漏洞结论，需结合全局门/业务归属判定</div>
        </div>
      </div>
      <div class="panel-body flush">
        <el-alert v-if="data && !data.authz.ok" :title="data.authz.error || 'authz 阶段失败'" type="error" :closable="false" show-icon />
        <div v-if="permission" style="display: flex; flex-wrap: wrap; gap: 8px; padding: 8px 12px">
          <span class="chip info">合计 {{ permission.totalHits }}</span>
          <span v-for="b in permissionBuckets" :key="b.key" class="chip" :class="b.key === 'no_global_guard_no_annotation' ? 'danger' : b.key === 'annotation_without_consumer' ? 'warn' : 'info'">
            {{ bucketLabel(b.key) }} {{ b.count }}
          </span>
          <span v-if="permission.truncatedAtLimit" class="chip warn">items 已按 limit 截断</span>
        </div>
        <el-table v-if="permissionItems.length" :data="permissionItems" v-loading="loading" size="small" max-height="360" stripe>
          <el-table-column prop="http_method" label="方法" width="78" />
          <el-table-column prop="route" label="路由" min-width="190" show-overflow-tooltip />
          <el-table-column prop="handler" label="handler" width="150" show-overflow-tooltip />
          <el-table-column label="位置" min-width="250" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="mono" style="font-size: 10.5px">{{ row.file }}:{{ row.line }}</span>
            </template>
          </el-table-column>
          <el-table-column label="覆盖状态" min-width="200" show-overflow-tooltip>
            <template #default="{ row }">
              <span class="mono" style="font-size: 10.5px">{{ row.global_coverage }}<template v-if="row.annotations_present && row.annotations_present.length"> · {{ row.annotations_present.join(',') }}</template></span>
            </template>
          </el-table-column>
          <el-table-column label="分桶" min-width="200">
            <template #default="{ row }">
              <span class="chip info">{{ bucketLabel(row.classification || '') }}</span>
            </template>
          </el-table-column>
        </el-table>
        <div v-else-if="data && data.authz.ok" class="empty">
          <div class="empty-title">无缺权限注解候选</div>
          <div class="hint">仅表示引擎在该项目未读到方法级权限注解的缺席证据；不代表不存在细粒度权限控制。</div>
        </div>
        <div v-else></div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <div class="panel-title">流水线报告</div>
          <div class="panel-sub">来自 <code>harness/bin/pipeline.sh</code> 的 <code>report.json</code>（coverage → chains → ui → authz → scan → gate → drift）</div>
        </div>
        <span v-if="data?.pipeline" class="chip ok">已找到</span>
        <span v-else class="chip info">未生成</span>
      </div>
      <div class="panel-body">
        <template v-if="pipelineRows.length">
          <div class="hint" style="margin-bottom: 8px" v-if="data?.pipeline">来源：<span class="mono">{{ data.pipeline.path }}</span></div>
          <el-table :data="pipelineRows" size="small" stripe>
            <el-table-column prop="name" label="阶段" width="140" />
            <el-table-column label="退出码" width="100">
              <template #default="{ row }">
                <span class="chip" :class="row.exit === 0 ? 'ok' : row.exit === 2 ? 'danger' : 'warn'">{{ row.exit ?? '?' }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="summary" label="摘要" min-width="320" show-overflow-tooltip />
          </el-table>
        </template>
        <div v-else class="empty">
          <div class="empty-title">尚无流水线报告</div>
          <div class="hint">
            在目标仓库运行 <code>CTX_AUDIT_BIN=&lt;ctx-audit&gt; bash harness/bin/pipeline.sh &lt;repo&gt; --out .ctx-audit/pipeline</code> 后刷新本页；
            或 Go 到「能力动作」逐项运行。
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
@media (max-width: 1100px) {
  .kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
.empty {
  padding: 18px 16px;
}
</style>
