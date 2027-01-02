#!/usr/bin/env node
// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0
//
// 首屏信噪比基线 / 回归脚本（Phase 0）。
//
// 用法：
//   node scripts/triage_first_screen_bench.cjs --triage baseline.json [--truth truth.json] [--truth-eval truth100.json] [--json out.json]
//
// 输入：
//   --triage       ctx-audit triage --limit 0 产物（或 --limit 800；脚本只看 non-scan 的 leads 全量）。
//   --truth        可选 audit-truth/v1；用于独立做一次 truth 口径的匹配（不替代 CLI 的 --truth-file 产物）。
//   --truth-eval   可选：CLI triage --truth-file 的金 JSON（读取 matched/strong/distinct/leads_returned）。
//                  可在 --truth 口径下核对脚本自己计算的值与 CLI 一致（仅做提示，不修改任何 truth 文件）。
//   --json         可选：完整结果写文件（默认只打印摘要）。
//
// 注意：本脚本不修改仓库/审计目标；不替代人工 Top-20 标注（TP/弱线索/噪声/重复），那是 Phase 0 的人工部分。
// 输出中 "truth_coverage_proxy" 只表示旧 truth 文本模式对展示窗口的覆盖，不能读成独立发现率/精度。
'use strict';
const fs = require('fs');

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--help' || k === '-h') { out.help = true; continue; }
    if (!k.startsWith('--')) throw new Error('unexpected arg: ' + k);
    const v = argv[++i];
    if (!v || v.startsWith('--')) throw new Error('missing value for ' + k);
    out[k.slice(2)] = v;
  }
  return out;
}

function usage() {
  return [
    'Usage: node scripts/triage_first_screen_bench.cjs --triage triage.json [--truth truth.json] [--truth-eval cli-truth-eval.json] [--json out.json]',
    '  --triage       ctx-audit triage --limit 0 output JSON (uses non-scan leads)',
    '  --truth        optional audit-truth/v1 JSON for an independent text-mode coverage proxy',
    '  --truth-eval   optional CLI --truth-file output JSON (logged for audit only; never rewritten)',
    '  --json         optional path to write the complete benchmark JSON',
  ].join('\n');
}

// Lead text blob mirrors evaluate_triage_truth_with_profile in tools/src/code_intel_tools/triage.rs.
const BLOB_FIELDS = ['file', 'route', 'fact', 'kind', 'why', 'sink', 'handler', 'expr', 'severity', 'evidence_class', 'classification', 'context'];
function leadBlob(l) {
  let s = '';
  for (const k of BLOB_FIELDS) if (typeof l[k] === 'string') s += l[k] + ' ';
  if (l.url_scheme_unbounded === true) s += ' url_scheme_unbounded ';
  return s;
}

function matchTruth(leads, truth) {
  const findings = (truth && truth.findings) || [];
  let matched = 0, strong = 0;
  const strongIds = new Set();
  const per = [];
  for (const t of findings) {
    const pats = t.match_any || [];
    const strongAny = t.match_strong_any || [];
    const strongAll = t.match_strong_all || [];
    const hasSpec = Object.prototype.hasOwnProperty.call(t, 'match_strong_any') || Object.prototype.hasOwnProperty.call(t, 'match_strong_all');
    let anyHits = 0, strongHits = 0;
    const ids = [];
    for (const l of leads) {
      const blob = leadBlob(l);
      const any = pats.some((p) => blob.includes(p));
      const strongHit = hasSpec
        ? (strongAny.some((p) => blob.includes(p)) || strongAll.some((g) => g.every((p) => blob.includes(p))))
        : any;
      if (any || strongHit) {
        if (strongHit) { strongHits++; ids.push(l.id); strongIds.add(l.id); if (l.source) strongIds.add(l.source + '|' + l.id); }
        anyHits++;
      }
    }
    if (anyHits) matched++;
    if (strongHits) strong++;
    per.push({ id: t.id, matched: anyHits > 0, matched_strong: strongHits > 0, evidence_expected: t.evidence_expected !== false, hits: anyHits, strong_hits: strongHits, strong_lead_ids: ids });
  }
  return { truth_findings: findings.length, matched_findings: matched, matched_strong_findings: strong, strong_evidence_leads_distinct: strongIds.size, per_finding: per };
}

function tally(arr, fn) {
  const m = {};
  for (const x of arr) { const k = fn(x); m[k] = (m[k] || 0) + 1; }
  return Object.fromEntries(Object.entries(m).sort((a, b) => (b[1] - a[1]) || a[0].localeCompare(b[0])));
}

function topCount(arr, n) { return arr.slice(0, Math.min(n, arr.length)); }

function composition(rows) {
  return {
    rows: rows.length,
    by_priority: tally(rows, (x) => x.priority || '?'),
    by_source: tally(rows, (x) => x.source || '?'),
    by_source_kind: tally(rows, (x) => (x.source || '?') + ':' + (x.kind || '?')),
    by_evidence_class: tally(rows, (x) => x.evidence_class || '?'),
    distinct_files: new Set(rows.map((x) => x.file)).size,
    file_kind_clusters: new Set(rows.map((x) => x.file + '|' + x.kind)).size,
    file_kind_context_clusters: new Set(rows.map((x) => x.file + '|' + x.kind + '|' + (x.context || ''))).size,
    source_file_kind_clusters: new Set(rows.map((x) => (x.source || '') + '|' + x.file + '|' + (x.kind || ''))).size,
  };
}

function firstScreenInvariants(data) {
  const fs = data.first_screen;
  if (!fs || !fs.stats || !Array.isArray(fs.groups)) return { present: false };
  const st = fs.stats; const groups = fs.groups;
  const members = groups.flatMap((g) => g.members || []);
  const ids = members.map((m) => m.id).filter((x) => typeof x === 'string' && x.length > 0);
  const uniqueIds = new Set(ids);
  const rowSum = groups.reduce((a, g) => a + (g.cluster_size || 0), 0);
  const sizeOk = groups.every((g) => !Array.isArray(g.members) || g.members.length === g.cluster_size);
  const memberPriority = tally(members, (m) => m.priority || '?');
  const legacyAll = Array.isArray(data.leads) ? data.leads : [];
  const full = st.groups_returned === st.groups_total;
  const inv = {
    present: true,
    groups_returned_equals_len: groups.length === st.groups_returned,
    groups_returned_is_budgeted: st.groups_returned === Math.min(st.raw_leads_returned, st.groups_total),
    cluster_size_sums_to_rows_represented: rowSum === st.rows_represented,
    members_len_equals_cluster_size: sizeOk,
    rows_folded_identity: st.rows_folded === st.rows_represented - st.groups_returned,
    rows_represented_leads_total_when_full: !full || st.rows_represented === st.leads_total,
    unique_member_ids_equals_rows_when_full: !full || uniqueIds.size === st.rows_represented,
    ids_resolved: ids.length === members.length,
  };
  inv.all_true = Object.entries(inv).every(([k, v]) => typeof v !== 'boolean' || v);
  return inv;
}

function guardrails(data, nonScan) {
  const totals = (data.counts && data.counts.by_priority) || {};
  const computed = tally(nonScan, (x) => x.priority || '?');
  // The report counts.by_priority covers the full lead pool; when --limit truncates leads,
  // first_screen.stats carries full-pool priority counts over the same 433 leads.
  const allLeads = Array.isArray(data.leads) ? data.leads : [];
  const allComputed = tally(allLeads, (x) => x.priority || '?');
  const hasScan = allLeads.some((x) => x.source === 'scan');
  const st = data.first_screen && data.first_screen.stats;
  const fs = data.first_screen;
  // Members of all returned first_screen groups are the full raw pool when groups_returned==groups_total.
  // by_primary_priority is cluster-primary priority, NOT the raw-lead priority tally; never compare it to counts.by_priority.
  const allGroupsShown = !!(st && fs && Array.isArray(fs.groups) && st.groups_returned === st.groups_total && fs.groups.length === st.groups_total);
  const fullMembers = allGroupsShown ? fs.groups.flatMap((g) => g.members || []) : null;
  const fullMemberTally = fullMembers ? tally(fullMembers, (x) => x.priority || '?') : null;
  const priorityTally = fullMemberTally || (hasScan ? allComputed : computed);
  const priorityScope = fullMemberTally ? 'first_screen full-pool members' : (hasScan ? 'leads (returned rows incl scan)' : 'leads (returned rows)');
  const inv = firstScreenInvariants(data);
  return {
    counts_by_priority: totals,
    returned_leads: allLeads.length,
    non_scan_returned_leads: nonScan.length,
    non_scan_returned_priority_tally: computed,
    priority_tally_for_comparison: priorityTally,
    priority_consistency_scope: priorityScope,
    priority_consistent: fullMemberTally ? ['P1', 'P2', 'P3'].every((p) => (totals[p] || 0) === (priorityTally[p] || 0)) : null,
    leads_total_consistent: st ? ((data.counts && data.counts.leads_total) === st.leads_total)
      : (Array.isArray(data.leads) ? (data.counts && data.counts.leads_total) === data.leads.length : null),
    first_screen_invariants: inv,
    // Tier / killed_at / score / confirmed are evidence fields; this script only checks a count projection of chain leads.
    returned_chain_tier: tally(nonScan.filter((x) => x.source === 'chain'), (x) => x.tier || '?'),
    chain_confirmed_engine: nonScan.filter((x) => x.source === 'chain' && x.confirmed_by_engine === true).length,
    chain_reviewed_confirmed: nonScan.filter((x) => x.source === 'chain' && x.reviewed_confirmed === true).length,
    chain_dynamic_verified: nonScan.filter((x) => x.source === 'chain' && x.dynamic_verified === true).length,
  };
}

// Fallback clusterer used only when the input report predates first_screen (legacy baseline JSON).
// It mirrors the production rules for source+file+kind clusters; focus scoring stays conservative.
function fallbackFirstScreen(nonScan, rawReturned) {
  const by = (arr, fn) => { const m = {}; for (const x of arr) { const k = fn(x); m[k] = (m[k] || 0) + 1; } return m; };
  const passed = (l, s) => Array.isArray(l.passed) && l.passed.includes(s);
  // Same template-dataflow index the production module builds from bridge-chain leads.
  const df = new Map();
  for (const l of nonScan) {
    if (l.source !== 'chain' || l.template_xss_candidate !== true) continue;
    const tr = l.template_render || {}; if (typeof tr.ui_file !== 'string' || typeof tr.ui_line !== 'number') continue;
    const td = l.template_dataflow || {}; const rowOk = ((td.datatable_row || {}).variables_resolved || 0) > 0;
    const modelOk = !!(td.read_path && typeof td.read_path === 'object') || (td.variables_resolved_to_mybatis || 0) > 0;
    if (!rowOk && !modelOk) continue;
    const k = tr.ui_file + '|' + tr.ui_line; const e = df.get(k) || { rowOk: false, modelOk: false }; e.rowOk = e.rowOk || rowOk; e.modelOk = e.modelOk || modelOk; df.set(k, e);
  }
  const sigOf = (l) => {
    const out = [];
    if ((l.priority_rank || 3) === 1) out.push('priority_p1');
    if (l.source === 'permission' && l.renders_xss_template === true) out.push('permission_renders_xss_template');
    if (l.source === 'permission' && l.file_has_peer_annotations === true) out.push('permission_class_asymmetry');
    if (l.source === 'ui' && (l.render_links_auth_gap_count || 0) > 0) out.push('ui_render_route_auth_gap');
    if (l.source === 'ui' && l.xss_filter_excluded === true) out.push('ui_xss_filter_excluded');
    if (l.source === 'ui' && l.url_scheme_unbounded === true) out.push('ui_url_scheme_unbounded');
    if (l.source === 'config' && (l.linked_count || 0) > 0) out.push('config_linked_leads');
    if (l.source === 'chain' && l.template_xss_candidate !== true && l.tier === 'structural' && l.entry_kind === 'http'
      && passed(l, 'reach') && passed(l, 'guard') && !(l.evidence && l.evidence.argument_constant === true)) out.push('chain_native_structural_http');
    if (l.source === 'ui') { const e = df.get((l.file || '') + '|' + l.line); if (e) { if (e.modelOk) out.push('ui_dataflow_model_to_mapper_column'); if (e.rowOk) out.push('ui_dataflow_row_to_mapper_column'); } }
    return out;
  };
  const cm = new Map();
  nonScan.forEach((l, idx) => {
    const k = (l.source || '') + '|' + (l.file || '') + '|' + (l.kind || '');
    if (!cm.has(k)) cm.set(k, []);
    cm.get(k).push({ l, idx, s: sigOf(l) });
  });
  const clusters = [];
  for (const rows0 of cm.values()) {
    const rows = rows0.slice().sort((a, b) => ((a.l.priority_rank || 3) - (b.l.priority_rank || 3)) || (b.s.length - a.s.length) || ((a.l.line || 0) - (b.l.line || 0)) || (a.idx - b.idx));
    const p = rows[0];
    const layer = (p.l.priority_rank || 3) === 1 ? 'focus' : ((p.l.priority_rank || 3) === 2 ? (p.s.length ? 'focus' : 'next') : 'rest');
    const signals = FOCUS_SIGNALS.filter((sig) => rows.some((r) => r.s.includes(sig)));
    clusters.push({ layer, size: rows.length, primary: p.l, primary_signals: p.s, signals, file: p.l.file, source: p.l.source, kind: p.l.kind, priority: p.l.priority, evidence_class: p.l.evidence_class, rows });
  }
  const LO = { focus: 0, next: 1, rest: 2 };
  const SR = { permission: 0, config: 0, authz_category: 0, ui: 1, chain: 2, scan: 3 };
  clusters.sort((a, b) => ((a.primary.priority_rank || 3) - (b.primary.priority_rank || 3)) || (LO[a.layer] - LO[b.layer])
    || (b.signals.length - a.signals.length) || (b.primary_signals.length - a.primary_signals.length) || (b.size - a.size) || ((SR[a.source] || 9) - (SR[b.source] || 9))
    || String(a.file || '').localeCompare(String(b.file || '')) || ((a.primary.line || 0) - (b.primary.line || 0)) || String(a.kind || '').localeCompare(String(b.kind || '')));
  const shownN = Math.min(rawReturned, clusters.length);
  const shown = clusters.slice(0, shownN);
  const files = new Set(shown.map((c) => c.file)).size;
  const rowsRep = shown.reduce((a, c) => a + c.size, 0);
  return {
    basis: 'legacy fallback (computed by benchmark script from raw leads; no dataflow linkage)',
    stats: {
      groups_total: clusters.length, groups_returned: shownN, leads_total: nonScan.length, raw_leads_returned: rawReturned,
      rows_represented: rowsRep, rows_folded: rowsRep - shownN, distinct_files_returned: files,
      by_layer: Object.fromEntries(['focus', 'next', 'rest'].map((k) => [k, shown.filter((c) => c.layer === k).length])),
      by_primary_priority: tally(shown, (c) => c.priority || '?'),
    },
    groups: shown.map((c, i) => ({ cluster_id: 'FS' + String(i + 1).padStart(3, '0'), rank: i + 1, layer: c.layer, cluster_size: c.size,
      source: c.source, kind: c.kind, file: c.file, priority: c.priority, evidence_class: c.evidence_class, signals: c.signals, primary_signals: c.primary_signals, primary: c.primary, members: c.rows.map((r) => r.l) })),
  };
}
const FOCUS_SIGNALS = ['priority_p1', 'permission_renders_xss_template', 'permission_class_asymmetry', 'ui_render_route_auth_gap', 'ui_xss_filter_excluded', 'ui_url_scheme_unbounded', 'ui_dataflow_model_to_mapper_column', 'ui_dataflow_row_to_mapper_column', 'chain_native_structural_http', 'config_linked_leads'];

function benchmark(data, truth) {
  const rawReturned = Array.isArray(data.leads) ? data.leads.length : 0;
  const allNonScan = (Array.isArray(data.leads) ? data.leads : []).filter((l) => l.source !== 'scan');
  const fsObj = data.first_screen || fallbackFirstScreen(allNonScan, rawReturned);
  const groups = fsObj.groups || [];
  const Ks = [10, 20, 50, 100, 200];
  const windows = {};
  for (const K of Ks) {
    const top = topCount(groups, K);
    const primary = top.map((g) => g.primary || g);
    const members = top.flatMap((g) => g.members || [g.primary || g]);
    const entry = {
      clusters: top.length,
      primary_rows: primary.length,
      members_rows: members.length,
      folded_rows: members.length - primary.length,
      distinct_files: new Set(top.map((g) => g.file)).size,
      by_layer: tally(top, (g) => g.layer || '?'),
      by_evidence_strength: tally(top, (g) => g.evidence_strength || 'unclassified'),
      by_heuristic_risk: tally(top, (g) => g.heuristic_risk || 'none'),
      primary_composition: composition(primary),
      members_composition: composition(members),
    };
    if (truth) {
      const p = matchTruth(primary, truth); const m = matchTruth(members, truth);
      entry.truth_coverage_proxy = { primary_only: { matched: p.matched_findings, strong: p.matched_strong_findings, distinct: p.strong_evidence_leads_distinct, per_finding: p.per_finding },
        members: { matched: m.matched_findings, strong: m.matched_strong_findings, distinct: m.strong_evidence_leads_distinct, per_finding: m.per_finding } };
    }
    windows[K] = entry;
  }
  // Signals per cluster across all layers (all clusters, not just first 100).
  const allClustersReturned = groups;
  const signalCounts = {};
  for (const g of allClustersReturned) for (const s of (g.signals || [])) signalCounts[s] = (signalCounts[s] || 0) + 1;
  return {
    schema: 'triage-first-screen-bench/v1',
    generated_at: new Date().toISOString(),
    input: {
      schema: data.schema, project: data.project || null,
      raw_leads_returned_in_input: rawReturned,
      non_scan_leads_in_input: allNonScan.length,
      counts_leads_total: data.counts && data.counts.leads_total,
      counts_leads_returned: data.counts && data.counts.leads_returned,
      has_first_screen: !!data.first_screen,
      first_screen_schema: fsObj.schema || null,
    },
    guardrails: guardrails(data, allNonScan),
    raw_composition: {
      top20: composition(topCount(allNonScan, 20)),
      top50: composition(topCount(allNonScan, 50)),
      top100: composition(topCount(allNonScan, 100)),
      top200: composition(topCount(allNonScan, 200)),
    },
    first_screen_stats: fsObj.stats || null,
    first_screen_total_groups: groups.length,
    signal_clusters_returned_topN: signalCounts,
    windows,
    notes: [
      'truth_coverage_proxy is a text-pattern coverage of a display window, not independent discovery or precision.',
      'distinct strong evidence here is per window; legacy distinct means distinct across the returned raw leads.',
      'Raw leads order/count and truth eval input are unchanged by the display-layer grouping; compare guardrails.',
    ],
  };
}

function main() {
  let args;
  try { args = parseArgs(process.argv); } catch (e) { console.error(String(e.message || e)); console.error(usage()); process.exit(2); }
  if (args.help) { console.log(usage()); return 0; }
  if (!args.triage) { console.error('--triage is required'); console.error(usage()); return 2; }
  const data = JSON.parse(fs.readFileSync(args.triage, 'utf8'));
  const truth = args.truth ? JSON.parse(fs.readFileSync(args.truth, 'utf8')) : null;
  const result = benchmark(data, truth);
  if (args['truth-eval']) {
    const te = JSON.parse(fs.readFileSync(args['truth-eval'], 'utf8'));
    result.cli_truth_eval = { file: args['truth-eval'], leads_returned: te.leads_returned, matched_findings: te.matched_findings,
      matched_strong_findings: te.matched_strong_findings, strong_evidence_leads_distinct: te.strong_evidence_leads_distinct,
      returned_precision_against_truth: te.returned_precision_against_truth, returned_precision_against_strong_truth: te.returned_precision_against_strong_truth };
  }
  const text = JSON.stringify(result, null, 2);
  if (args.json) fs.writeFileSync(args.json, text + '\n', 'utf8');
  // concise stdout summary
  console.log('== triage first-screen benchmark ==');
  console.log('input: raw_leads_returned=' + result.input.raw_leads_returned_in_input + ' non_scan=' + result.input.non_scan_leads_in_input
    + ' first_screen=' + result.input.has_first_screen + (result.input.first_screen_schema ? ' (' + result.input.first_screen_schema + ')' : ' (legacy fallback)'));
  console.log('guardrails: ' + JSON.stringify(result.guardrails));
  if (result.first_screen_stats && result.first_screen_stats.by_evidence_strength) console.log('evidence_strength(full groups returned): ' + JSON.stringify(result.first_screen_stats.by_evidence_strength));
  if (result.first_screen_stats && result.first_screen_stats.by_heuristic_risk) console.log('heuristic_risk(full groups returned): ' + JSON.stringify(result.first_screen_stats.by_heuristic_risk));
  if (result.first_screen_stats) console.log('first_screen.stats: ' + JSON.stringify(result.first_screen_stats));
  for (const K of [10, 20, 50, 100]) {
    const w = result.windows[K];
    if (!w) continue;
    console.log('top' + K + ': clusters=' + w.clusters + ' primary_rows=' + w.primary_rows + ' members_rows=' + w.members_rows
      + ' folded=' + w.folded_rows + ' distinct_files=' + w.distinct_files + ' layers=' + JSON.stringify(w.by_layer) + ' strength=' + JSON.stringify(w.by_evidence_strength) + ' risk=' + JSON.stringify(w.by_heuristic_risk));
    if (w.truth_coverage_proxy) console.log('   proxy(primary-only): matched=' + w.truth_coverage_proxy.primary_only.matched + ' strong=' + w.truth_coverage_proxy.primary_only.strong + ' distinct=' + w.truth_coverage_proxy.primary_only.distinct
      + ' | proxy(members): matched=' + w.truth_coverage_proxy.members.matched + ' strong=' + w.truth_coverage_proxy.members.strong + ' distinct=' + w.truth_coverage_proxy.members.distinct);
  }
  if (result.cli_truth_eval) console.log('cli_truth_eval: ' + JSON.stringify(result.cli_truth_eval));
  const inv = result.guardrails.first_screen_invariants || {};
  if (inv.present && inv.all_true !== true) { console.error('FAIL first_screen invariants: ' + JSON.stringify(inv)); return 1; }
  if (inv.present && result.guardrails.priority_consistent === false) { console.error('FAIL priority consistency'); return 1; }
  if (result.guardrails.leads_total_consistent === false) { console.error('FAIL leads_total consistency'); return 1; }
  return 0;
}

if (require.main === module) process.exit(main());
module.exports = { benchmark, matchTruth, leadBlob, composition, fallbackFirstScreen, tally, guardrails, firstScreenInvariants };
