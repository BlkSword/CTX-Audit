<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { settingsApi, type Settings } from '../api'

const props = defineProps<{ workspaceId?: string }>()

const current = ref<Settings | null>(null)
const saving = ref(false)
// Settings live on the workspace: the page is opened from one, and a config
// that belongs to "everywhere" would need a page of its own to change it.

const form = ref({
  readOnly: true, maxToolBytes: 65536, indexMaxFiles: 2000, verifyDir: "", binary: "",
  cacheTtlMs: 120000, runTimeoutMs: 1800000, maxParallelRuns: 4,
})

function apply(s: Settings) {
  current.value = s
  form.value = {
    readOnly: s.engine.readOnly, maxToolBytes: s.engine.maxToolBytes,
    indexMaxFiles: s.engine.indexMaxFiles, verifyDir: s.engine.verifyDir, binary: s.engine.binary,
    cacheTtlMs: s.console.cacheTtlMs, runTimeoutMs: s.console.runTimeoutMs,
    maxParallelRuns: s.console.maxParallelRuns,
  }
}

async function load() {
  const r = await settingsApi.get(props.workspaceId)
  if (r.ok) apply(r.settings)
  else ElMessage.error(r.error ?? '读取设置失败')
}

async function save() {
  saving.value = true
  try {
    const f = form.value
    const patch: Record<string, unknown> = {
      engine: { readOnly: f.readOnly, maxToolBytes: f.maxToolBytes, indexMaxFiles: f.indexMaxFiles, verifyDir: f.verifyDir, binary: f.binary },
      console: { cacheTtlMs: f.cacheTtlMs, runTimeoutMs: f.runTimeoutMs, maxParallelRuns: f.maxParallelRuns },
    };
    const r = await settingsApi.save(patch, props.workspaceId)
    if (r.ok && r.settings) {
      apply(r.settings)
      ElMessage.success('已保存')
    } else ElMessage.error(r.error ?? '保存失败')
  } finally {
    saving.value = false
  }
}





onMounted(load)
</script>
<template>
  <div class="settings">
    <div class="head">
      <div>
        <div class="title">设置</div>
        <div class="sub">这里的设置只作用于当前工作区。密钥只写不读。</div>
      </div>
      <div class="head-actions">
        <el-button type="primary" size="small" :loading="saving" @click="save">保存</el-button>
      </div>
    </div>

    <section class="block">
      <div class="block-title">引擎 <span class="hint">传给 ctx-audit 的预算与边界。</span></div>
      <div class="grid">
        <label class="wide">引擎二进制（留空用默认）<input v-model="form.binary" placeholder="target/release/ctx-audit" /></label>
        <label>单次工具响应上限（字节）<input v-model.number="form.maxToolBytes" type="number" /></label>
        <label>索引文件上限<input v-model.number="form.indexMaxFiles" type="number" /></label>
        <label class="wide">动态验证目录<input v-model="form.verifyDir" placeholder="留空则不启用" /></label>
        <label class="check"><el-switch v-model="form.readOnly" /> 只读工具面（不注册写回工具）</label>
      </div>
    </section>

    <section class="block">
      <div class="block-title">控制台 <span class="hint">缓存、超时、并发。</span></div>
      <div class="grid">
        <label>结果缓存 TTL（毫秒）<input v-model.number="form.cacheTtlMs" type="number" /></label>
        <label>单次运行超时（毫秒）<input v-model.number="form.runTimeoutMs" type="number" /></label>
        <label>并行运行上限<input v-model.number="form.maxParallelRuns" type="number" min="1" /></label>
      </div>
    </section>
  </div>
</template>
<style scoped>
.settings { display: flex; flex-direction: column; gap: 14px; }
.head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.title { font-size: 15px; font-weight: 600; }
.sub { font-size: 11px; color: #7d8797; margin-top: 3px; }
.scope { color: #d29922; }
.head-actions { display: flex; align-items: center; gap: 8px; }
.block { border: 1px solid #232a34; border-radius: 6px; padding: 12px 14px; background: #12161c; }
.block-title { font-size: 13px; font-weight: 600; margin-bottom: 10px; }
.hint { font-size: 11px; color: #6b7686; font-weight: 400; margin-left: 8px; }
.grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px 14px; }
.grid label { display: flex; flex-direction: column; gap: 4px; font-size: 11px; color: #9aa7bd; }
.grid label.wide { grid-column: 1 / -1; }
.grid label.check { flex-direction: row; align-items: center; gap: 8px; padding-top: 16px; }
.grid input { background: #0b0e14; border: 1px solid #232a34; color: #e6ebf4; border-radius: 4px; padding: 6px 8px; font: 12px/1.4 ui-monospace, monospace; }
</style>
