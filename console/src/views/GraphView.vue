<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api, type ChainRow, type Overview } from '../api'

const route = useRoute()
const workspaceId = computed(() => String(route.params.id ?? ""))

interface Node {
  id: string;
  kind: "endpoint" | "chain" | "sink";
  label: string;
  sub?: string;
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  tone: string;
}

interface Link { source: string; target: string }

const nodes = ref<Node[]>([]);
const links = ref<Link[]>([]);
const overview = ref<Overview | null>(null);
const chains = ref<ChainRow[]>([]);
const selected = ref<Node | null>(null);
const loading = ref(false);
const view = ref({ x: 0, y: 0, k: 1 });

const W = 1200;
const H = 720;

/** Colour carries meaning: endpoints are the surface, chains the suspect, sinks the risk. */
const TONE: Record<string, string> = {
  endpoint: "#4c8dff",
  chain: "#d29922",
  sink: "#f85149",
};

function buildGraph(rows: ChainRow[]) {
  const byId = new Map<string, Node>();
  const edges: Link[] = [];
  let i = 0;
  const place = () => {
    const a = i * 2.399963;
    const rad = 120 + i * 4;
    i += 1;
    return { x: W / 2 + Math.cos(a) * rad, y: H / 2 + Math.sin(a) * rad };
  };
  const add = (id: string, kind: Node["kind"], label: string, sub: string) => {
    if (byId.has(id)) return byId.get(id)!;
    const p = place();
    const node: Node = { id, kind, label, sub, x: p.x, y: p.y, vx: 0, vy: 0, r: kind === "chain" ? 7 : 5, tone: TONE[kind] };
    byId.set(id, node);
    nodes.value.push(node);
    return node;
  };
  for (const row of rows) {
    const chainId = row.chainId;
    const entryRoute = row.entryRoute || row.entryMethod || "入口";
    const entry = add("e:" + entryRoute, "endpoint", entryRoute, row.entryMethod ?? "");
    const chain = add("c:" + chainId, "chain", chainId, (row.sinkKind ?? "") + " · " + (row.tier ?? ""));
    const sink = add("s:" + (row.sinkFile ?? "") + ":" + (row.sinkLine ?? ""), "sink", (row.sinkFile ?? "").split("/").pop() + ":" + (row.sinkLine ?? ""), row.sinkKind ?? "");
    edges.push({ source: entry.id, target: chain.id });
    edges.push({ source: chain.id, target: sink.id });
    chain.r = 7;
    entry.r += 0.6;
  }
  links.value = edges;
}

/** One force step: repulsion between all nodes, springs along links, gentle centre pull. */
function step() {
  const ns = nodes.value;
  for (let a = 0; a < ns.length; a += 1) {
    for (let b = a + 1; b < ns.length; b += 1) {
      const p = ns[a];
      const q = ns[b];
      let dx = q.x - p.x;
      let dy = q.y - p.y;
      let d2 = dx * dx + dy * dy;
      if (d2 < 1) { dx = 0.5; dy = 0.5; d2 = 0.5; }
      const f = 2400 / d2;
      const d = Math.sqrt(d2);
      p.vx -= (dx / d) * f;
      p.vy -= (dy / d) * f;
      q.vx += (dx / d) * f;
      q.vy += (dy / d) * f;
    }
  }
  const byId = new Map(ns.map((n) => [n.id, n]));
  for (const l of links.value) {
    const p = byId.get(l.source);
    const q = byId.get(l.target);
    if (!p || !q) continue;
    const dx = q.x - p.x;
    const dy = q.y - p.y;
    const d = Math.sqrt(dx * dx + dy * dy) || 1;
    const f = (d - 150) * 0.012;
    p.vx += (dx / d) * f;
    p.vy += (dy / d) * f;
    q.vx -= (dx / d) * f;
    q.vy -= (dy / d) * f;
  }
  for (const n of ns) {
    n.vx += (W / 2 - n.x) * 0.0016;
    n.vy += (H / 2 - n.y) * 0.0016;
    n.vx *= 0.86;
    n.vy *= 0.86;
    n.x += n.vx;
    n.y += n.vy;
  }
}

let raf = 0;
let frames = 0;
function loop() {
  step();
  frames += 1;
  if (frames < 420) raf = requestAnimationFrame(loop);
}

function pos(n: Node) {
  return { x: n.x * view.value.k + view.value.x, y: n.y * view.value.k + view.value.y };
}

const lineOf = (l: Link) => {
  const a = nodes.value.find((n) => n.id === l.source);
  const b = nodes.value.find((n) => n.id === l.target);
  if (!a || !b) return null;
  return { a: pos(a), b: pos(b) };
};

async function load() {
  loading.value = true;
  try {
    const [o, c] = await Promise.all([api.overview(workspaceId.value), api.chains(workspaceId.value, 200)]);
    if (o.ok && o.overview) overview.value = o.overview;
    if (c.ok) {
      chains.value = (c.chains ?? []) as unknown as ChainRow[];
      nodes.value = [];
      links.value = [];
      buildGraph(chains.value);
      frames = 0;
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(loop);
    }
  } finally {
    loading.value = false;
  }
}

function onWheel(e: WheelEvent) {
  e.preventDefault();
  const k = Math.min(2.4, Math.max(0.4, view.value.k * (e.deltaY > 0 ? 0.92 : 1.08)));
  view.value = { ...view.value, k };
}

let dragging = false;
let last = { x: 0, y: 0 };
function onDown(e: MouseEvent) {
  dragging = true;
  last = { x: e.clientX, y: e.clientY };
}
function onMove(e: MouseEvent) {
  if (!dragging) return;
  view.value = { ...view.value, x: view.value.x + (e.clientX - last.x), y: view.value.y + (e.clientY - last.y) };
  last = { x: e.clientX, y: e.clientY };
}
function onUp() { dragging = false; }

const stats = computed(() => ({
  endpoints: nodes.value.filter((n) => n.kind === "endpoint").length,
  chains: nodes.value.filter((n) => n.kind === "chain").length,
  sinks: nodes.value.filter((n) => n.kind === "sink").length,
  uncovered: overview.value?.coverage.uncovered ?? 0,
  covered: overview.value?.coverage.methodRoutes ?? 0,
}));

onMounted(load);
watch(workspaceId, load);
onBeforeUnmount(() => cancelAnimationFrame(raf));
</script>
<template>
  <div class="screen">
    <header class="hud-top">
      <div class="brand">
        <span class="brand-mark">CTX</span>
        <span class="brand-text">审计关系图谱</span>
      </div>
      <div class="metrics">
        <div class="metric"><span class="m-label">端点</span><span class="m-value">{{ stats.covered }}</span></div>
        <div class="metric danger"><span class="m-label">未覆盖</span><span class="m-value">{{ stats.uncovered }}</span></div>
        <div class="metric"><span class="m-label">候选链</span><span class="m-value">{{ stats.chains }}</span></div>
        <div class="metric"><span class="m-label">危险汇</span><span class="m-value">{{ stats.sinks }}</span></div>
      </div>
      <button class="reload" :disabled="loading" @click="load">{{ loading ? "分析中…" : "重新分析" }}</button>
    </header>

    <svg class="stage" :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="xMidYMid slice"
         @wheel.prevent="onWheel" @mousedown="onDown" @mousemove="onMove" @mouseup="onUp" @mouseleave="onUp">
      <defs>
        <radialGradient id="glow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#4c8dff" stop-opacity="0.16" />
          <stop offset="100%" stop-color="#4c8dff" stop-opacity="0" />
        </radialGradient>
      </defs>
      <circle :cx="W / 2" :cy="H / 2" r="420" fill="url(#glow)" />
      <g>
        <template v-for="(l, i) in links" :key="i">
          <line v-if="lineOf(l)" :x1="lineOf(l)!.a.x" :y1="lineOf(l)!.a.y" :x2="lineOf(l)!.b.x" :y2="lineOf(l)!.b.y"
                stroke="#22303f" stroke-width="1" />
        </template>
      </g>
      <g>
        <g v-for="n in nodes" :key="n.id" :transform="`translate(${pos(n).x},${pos(n).y})`"
           class="node" :class="n.kind" @click.stop="selected = n">
          <circle :r="n.r + 6" :fill="n.tone" opacity="0.12" />
          <circle :r="n.r" :fill="n.tone" :stroke="selected?.id === n.id ? '#fff' : 'transparent'" stroke-width="1.5" />
          <text class="label" :x="n.r + 6" y="3">{{ n.label }}</text>
        </g>
      </g>
    </svg>

    <aside class="hud-side" v-if="selected">
      <div class="side-kind" :style="{ color: selected.tone }">
        {{ selected.kind === "endpoint" ? "端点" : selected.kind === "chain" ? "候选链" : "危险汇" }}
      </div>
      <div class="side-title">{{ selected.label }}</div>
      <div class="side-sub">{{ selected.sub }}</div>
      <button class="side-close" @click="selected = null">关闭</button>
    </aside>

    <footer class="hud-bottom">
      <span class="legend"><i class="dot ep" />端点</span>
      <span class="legend"><i class="dot ch" />候选链</span>
      <span class="legend"><i class="dot sk" />危险汇</span>
      <span class="hint">滚轮缩放 · 拖拽平移 · 点击节点看详情</span>
    </footer>
  </div>
</template>
<style scoped>
.screen { position: relative; height: calc(100vh - 148px); border: 1px solid #1b2430; border-radius: 8px; overflow: hidden;
  background: radial-gradient(1200px 600px at 50% 40%, #101823 0%, #0a0e14 60%, #070a0f 100%); }
.hud-top { position: absolute; inset: 0 0 auto 0; display: flex; align-items: center; gap: 22px; padding: 14px 20px; z-index: 3;
  background: linear-gradient(#0a0e14dd, #0a0e1400); }
.brand { display: flex; align-items: center; gap: 10px; }
.brand-mark { display: inline-flex; align-items: center; justify-content: center; width: 30px; height: 30px; border-radius: 8px;
  background: #16202c; color: #7fb2ff; font: 600 11px/1 ui-monospace, monospace; letter-spacing: .04em; }
.brand-text { font-size: 13px; color: #c9d3e0; letter-spacing: .06em; }
.metrics { display: flex; gap: 26px; margin-left: 8px; }
.metric { display: flex; flex-direction: column; gap: 2px; }
.m-label { font-size: 10px; color: #5b6675; letter-spacing: .08em; }
.m-value { font: 600 20px/1 ui-monospace, monospace; color: #dbe6f5; }
.metric.danger .m-value { color: #f85149; }
.reload { margin-left: auto; background: #131b25; border: 1px solid #22303f; color: #9fb2c9; border-radius: 6px;
  padding: 7px 14px; font-size: 12px; cursor: pointer; }
.reload:hover { border-color: #35506f; color: #dbe6f5; }
.stage { position: absolute; inset: 0; width: 100%; height: 100%; cursor: grab; }
.stage:active { cursor: grabbing; }
.node { cursor: pointer; }
.node .label { font: 10px/1 ui-monospace, monospace; fill: #7f8ea3; pointer-events: none; }
.node.endpoint .label { fill: #6f83a0; }
.node.sink .label { fill: #a86b6b; }
.hud-side { position: absolute; right: 18px; top: 84px; width: 250px; z-index: 4;
  background: #0d131bdd; border: 1px solid #1e2938; border-radius: 8px; padding: 14px 16px; backdrop-filter: blur(6px); }
.side-kind { font-size: 10px; letter-spacing: .1em; margin-bottom: 6px; }
.side-title { font: 13px/1.4 ui-monospace, monospace; color: #e2eaf5; word-break: break-all; }
.side-sub { font-size: 11px; color: #6b7686; margin-top: 6px; word-break: break-all; }
.side-close { margin-top: 12px; background: none; border: 1px solid #24303f; color: #8fa3bd; border-radius: 5px;
  padding: 4px 10px; font-size: 11px; cursor: pointer; }
.hud-bottom { position: absolute; inset: auto 0 0 0; display: flex; align-items: center; gap: 18px; padding: 12px 20px; z-index: 3;
  background: linear-gradient(#0a0e1400, #0a0e14dd); font-size: 11px; color: #6b7686; }
.legend { display: inline-flex; align-items: center; gap: 6px; }
.dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
.dot.ep { background: #4c8dff; }
.dot.ch { background: #d29922; }
.dot.sk { background: #f85149; }
.hint { margin-left: auto; color: #4d5766; }
</style>