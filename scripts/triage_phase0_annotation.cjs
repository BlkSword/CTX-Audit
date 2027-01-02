#!/usr/bin/env node
// Phase 0 baseline/golden-set annotation queue and validator.
// It only produces an EMPTY label template (not human labels) and validates completeness.
// Usage:
//   node scripts/triage_phase0_annotation.cjs --triage /root/fs-p2f-triage0.json --out /root/phase0-ruoyi-top100.jsonl [--top 100]
//   node scripts/triage_phase0_annotation.cjs --validate /root/phase0-ruoyi-top100.jsonl
'use strict';
const fs = require('fs');
function args(argv){ const o={}; for(let i=2;i<argv.length;i++){ const a=argv[i]; if(!a.startsWith('--')) throw new Error('unexpected '+a); const k=a.slice(2); const v=(argv[i+1]&&!argv[i+1].startsWith('--'))?argv[++i]:'true'; o[k]=v; } return o; }
const LABELS=new Set(['TP','WEAK','NOISE','DUPLICATE','UNDECIDED']);
function queue(data, topN){
  if(!data.first_screen||!Array.isArray(data.first_screen.groups)) throw new Error('input needs first_screen.groups');
  const rows=[];
  for(const g of data.first_screen.groups.slice(0,topN)){
    const p=g.primary||{};
    rows.push({
      schema:'triage-phase0-annotation/v1',
      review_status:'UNLABELED', // human must set one of TP/WEAK/NOISE/DUPLICATE/UNDECIDED and fill reviewer
      annotation:{ reviewer:'', reviewed_at:'', verdict:'UNDECIDED', note:'', evidence_checked:'', verdict_for_members:'' },
      cluster_id:g.cluster_id, rank:g.rank, layer:g.layer, evidence_strength:g.evidence_strength||null,
      source:g.source, kind:g.kind, priority:g.priority, evidence_class:g.evidence_class,
      file:g.file, primary_line:p.line, primary_id:p.id||g.lead_id||null,
      cluster_size:g.cluster_size, member_ids:(g.members||[]).map(m=>m.id),
      context:p.context||null, sink:p.sink||null, expr:p.expr||null, why:p.why||null,
      signals:g.signals||[],
      // pre-existing truth-file finding ids that the engine text matches for this row (not a human label).
      truth_proxy_hint: null,
      // Required review checklist: claim/evidence locator, controller return site, template sink line, config facts, data-source.
      review_checklist:['open primary file line','check controller return/view link if UI template','check data source / write path if claimed','record what branch(s) or members are same issue','set verdict and one-line evidence_checked ref'],
    });
  }
  return rows;
}
function kPrecisionAt(rows,k){
  const top=rows.slice(0,k); const tp=top.filter(r=>r.annotation.verdict==='TP').length;
  const indic=top.filter(r=>r.annotation.verdict==='TP'||r.annotation.verdict==='WEAK').length;
  return {k, rows:top.length, tp, weak:top.filter(r=>r.annotation.verdict==='WEAK').length, noise:top.filter(r=>r.annotation.verdict==='NOISE').length, duplicate:top.filter(r=>r.annotation.verdict==='DUPLICATE').length, precision_tp:top.length?Number((tp/top.length).toFixed(4)):null, precision_tp_or_weak:top.length?Number((indic/top.length).toFixed(4)):null, distinct_actionable:top.filter(r=>r.annotation.verdict==='TP'||r.annotation.verdict==='WEAK').length};
}
function metricsFromLabels(rows, order){
  // order: array of cluster_ids in the candidate display order to evaluate. Labels are the human source of truth.
  const byId=new Map(rows.map(r=>[r.cluster_id,r])); const ordered=order.map(id=>byId.get(id)).filter(Boolean);
  const at={}; for(const k of [10,20,50,100]) at['K'+k]=kPrecisionAt(ordered,k);
  const layer={}; for(const r of rows){const L=r.layer;(layer[L]=layer[L]||{TP:0,WEAK:0,NOISE:0,DUPLICATE:0}); layer[L][r.annotation.verdict]++;}
  return {precision_at_k:at, by_layer:layer, labels_total:rows.length, distinct_actionable_ids:rows.filter(r=>r.annotation.verdict==='TP'||r.annotation.verdict==='WEAK').map(r=>r.cluster_id)};
}
function validate(file){
  const txt=fs.readFileSync(file,'utf8').trim().split(/\r?\n/); const rows=txt.map(l=>JSON.parse(l));
  const bad={missing:0,invalid:0,unlabeled:0}; let labeled=0;
  for(const r of rows){ if(!r.annotation||!LABELS.has(r.annotation.verdict)) bad.invalid++; else if(r.review_status!=='LABELED'||!r.annotation.reviewer||!r.annotation.reviewed_at||!r.annotation.evidence_checked) bad.unlabeled++; else if(r.annotation.verdict==='UNDECIDED') bad.unlabeled++; else labeled++; }
  const verdicts={}; for(const r of rows){ const v=(r.annotation&&r.annotation.verdict)||'INVALID'; verdicts[v]=(verdicts[v]||0)+1; }
  const out={rows:rows.length,labeled,unlabeled:bad.unlabeled,invalid:bad.invalid,verdicts,complete:rows.length>0&&labeled===rows.length};
  if(out.complete){
    const groups=rows.reduce((m,r)=>{(m[r.layer]=(m[r.layer]||0)+1);return m},{});
    out.by_layer=groups;
    out.by_verdict_by_layer=rows.reduce((m,r)=>{const k=r.layer+'/'+r.annotation.verdict;m[k]=(m[k]||0)+1;return m},{});
    out.duplicate_clusters=rows.filter(r=>r.annotation.verdict==='DUPLICATE').map(r=>r.cluster_id);
    out.metrics=metricsFromLabels(rows, rows.slice().sort((x,y)=>x.rank-y.rank).map(r=>r.cluster_id));
  }
  return out;
}
function main(){ const a=args(process.argv); if(a.metrics){ const txt=fs.readFileSync(a.metrics,'utf8').trim().split(/\r?\n/).map(l=>JSON.parse(l)); const missing=txt.filter(r=>r.review_status!=='LABELED'||r.annotation.verdict==='UNDECIDED').length; if(missing){console.log(JSON.stringify({mode:'metrics',file:a.metrics,error:'not all rows are human-LABELED',unlabeled:missing})); return 1;} console.log(JSON.stringify({mode:'metrics',file:a.metrics,...metricsFromLabels(txt, txt.slice().sort((x,y)=>x.rank-y.rank).map(r=>r.cluster_id))})); return 0; } if(a.validate){ const r=validate(a.validate); console.log(JSON.stringify({mode:'validate',file:a.validate,...r})); return r.complete?0:1; } if(!a.triage||!a.out) { console.error('need --triage input --out queue.jsonl, or --validate file'); return 2; } const data=JSON.parse(fs.readFileSync(a.triage,'utf8')); const top=Number(a.top||100); const rows=queue(data,top); fs.writeFileSync(a.out,rows.map(r=>JSON.stringify(r)).join('\n')+'\n','utf8'); console.log(JSON.stringify({mode:'queue',out:a.out,rows:rows.length,note:'UNLABELED template only; not a golden set until human labels are filled and validated.'})); return 0; }
if(require.main===module) process.exit(main());
module.exports={queue,validate,kPrecisionAt,metricsFromLabels};
