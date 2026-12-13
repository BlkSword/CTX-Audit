#!/usr/bin/env node
// history-digest.mjs — 聚合 audit-history.sh 的 gate 报告
import fs from 'node:fs';
import path from 'node:path';

const [outDir, repo] = process.argv.slice(2);
if (!outDir) { console.error('usage: history-digest.mjs <outDir> <repo>'); process.exit(2); }

const readJson = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; } };
const listDir = (d) => fs.existsSync(d) ? fs.readdirSync(d).filter(f => f.endsWith('.json')).sort() : [];
const blocksOf = (rep) => (rep && rep.verdicts || []).filter(v => v.severity === 'block');

const windows = [];
for (const f of listDir(path.join(outDir, 'windows'))) {
  const rep = readJson(path.join(outDir, 'windows', f));
  if (!rep) continue;
  const bs = blocksOf(rep).map(v => ({ kind: v.kind, route: v.route || v.pattern || v.file || '', evidence: v.evidence }));
  windows.push({ file: f, base: rep.base && rep.base.id, head: rep.head && rep.head.id, blocks: bs, block_count: bs.length, exit_code: rep.summary && rep.summary.exit_code });
}

// 同一 (kind, route) 在多份"修复提交 → HEAD"报告里重复出现，去重后表示"HEAD 现存的漂移"，
// 而不是"该修复被回退"——后者需要更精细的归因，报告里如实区分。
const driftMap = new Map();
for (const f of listDir(path.join(outDir, 'losses'))) {
  const rep = readJson(path.join(outDir, 'losses', f));
  if (!rep) continue;
  for (const v of blocksOf(rep)) {
    const route = v.route || v.pattern || v.file || '';
    const key = v.kind + '|' + route;
    if (!driftMap.has(key)) driftMap.set(key, { kind: v.kind, route, evidence: v.evidence, commits: [] });
    driftMap.get(key).commits.push(f.replace(/\.json$/, ''));
  }
}
const losses = [...driftMap.values()];

const fixes = [];
for (const f of listDir(path.join(outDir, 'fixes'))) {
  const rep = readJson(path.join(outDir, 'fixes', f));
  if (!rep) continue;
  fixes.push({ file: f, verdicts: (rep.verdicts || []).map(v => ({ kind: v.kind, severity: v.severity })) });
}

// 路由首次被标记的窗口
const firstSeen = new Map();
windows.forEach((w, i) => {
  for (const b of w.blocks) {
    if (!b.route) continue;
    if (!firstSeen.has(b.route)) firstSeen.set(b.route, { route: b.route, kind: b.kind, window: w.file, window_index: i, evidence: b.evidence });
  }
});

const report = {
  schema: 'history-report/v1',
  repository: repo || '.',
  generated_at: new Date().toISOString(),
  windows: windows.length,
  fixes: fixes.length,
  losses: losses.length,
  summary: {
    total_blocks: windows.reduce((s, w) => s + w.block_count, 0),
    flagged_routes: firstSeen.size,
    persisting_drift: losses.length
  },
  timeline: windows,
  first_seen: [...firstSeen.values()],
  fix_commits: fixes,
  lost_protections: losses
};
fs.writeFileSync(path.join(outDir, 'history-report.json'), JSON.stringify(report, null, 2), 'utf8');

const md = [];
md.push('# 历史差分挖掘报告', '');
md.push('- 仓库：`' + (repo || '.') + '`');
md.push('- 版本窗口：' + windows.length + '；修复提交：' + fixes.length + '；HEAD 现存漂移：' + losses.length, '');
md.push('## 首次出现的阻断型漂移（按窗口排序）', '');
md.push('| # | 窗口 | kind | 路由/证据 |', '|---|---|---|---|');
[...firstSeen.values()].slice(0, 40).forEach((v, i) => {
  md.push('| ' + (i + 1) + ' | ' + v.window + ' | `' + v.kind + '` | ' + (v.route || '').replace(/\|/g, '\\|') + ' |');
});
if (losses.length) {
  md.push('', '## 自各修复提交以来 HEAD 仍存在的漂移（按 kind+路由去重）', '');
  md.push('| kind | 路由/证据 | 出现于修复数 |', '|---|---|---|');
  for (const l of losses.slice(0, 20)) {
    md.push('| `' + l.kind + '` | ' + (l.route || '').replace(/\|/g, '\\|') + ' | ' + l.commits.length + ' |');
  }
}
md.push('', '> 读法：本条只给"哪次版本窗口新增了未保护入口/回退"，**不是漏洞结论**；每条都要回到该窗口的 diff 人工确认。');
fs.writeFileSync(path.join(outDir, 'history-summary.md'), md.join('\n') + '\n', 'utf8');
console.log('history-report.json / history-summary.md 已生成');
