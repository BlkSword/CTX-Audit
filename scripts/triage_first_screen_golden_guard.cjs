#!/usr/bin/env node
'use strict';
// Mechanical golden guard for triage first_screen (baseline snapshot, NOT human truth/labels).
// Checks byte hashes of pinned artifacts + internal first_screen invariants. Exit 1 on any mismatch.
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const args = {}; for (let i=2;i<process.argv.length;i++){ const a=process.argv[i]; if(a.startsWith('--')){ const k=a.slice(2); const v=(process.argv[i+1]&&!process.argv[i+1].startsWith('--'))?process.argv[++i]:'true'; args[k]=v; } }
const manifestPath = args.manifest || path.join('/root','triage_first_screen_golden.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath,'utf8'));
function sha256(p){ return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'); }
function canon(x){ if(Array.isArray(x)) return '['+x.map(canon).join(',')+']'; if(x&&typeof x==='object'){ return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canon(x[k])).join(',')+'}'; } return JSON.stringify(x); }
const failures=[]; const checks=[];
function check(name, ok, detail){ checks.push({name, ok:!!ok, detail: detail===undefined?null:detail}); if(!ok) failures.push(name); }
for(const f of manifest.files||[]){
  if(!fs.existsSync(f.path)){ check('file_exists:'+f.path, false, 'missing'); continue; }
  const size=fs.statSync(f.path).size; const hash=sha256(f.path);
  check('hash:'+f.path, hash===f.sha256, hash===f.sha256?null:{expected:f.sha256,actual:hash});
  if(f.size!=null) check('size:'+f.path, size===f.size, {expected:f.size,actual:size});
}
for(const d of manifest.deterministicPairs||[]){
  if(!fs.existsSync(d.a)||!fs.existsSync(d.b)){ check('det_pair_exists:'+d.a, false); continue; }
  const same=sha256(d.a)===sha256(d.b); check('deterministic_same:'+d.a+'=='+d.b, same);
}
for(const a of manifest.artifacts||[]){
  if(a.type==='triage'){
    if(!fs.existsSync(a.path)){ check('artifact_exists:'+a.path,false); continue; }
    let d; try{ d=JSON.parse(fs.readFileSync(a.path,'utf8')); }catch(e){ check('json_parse:'+a.path,false,String(e)); continue; }
    const fs0=d.first_screen; if(!fs0||!Array.isArray(fs0.groups)){ check('has_first_screen:'+a.path,false); continue; }
    const gs=fs0.groups, st=fs0.stats;
    check('groups_len_eq_stats_returned:'+a.label, gs.length===st.groups_returned, {groups:gs.length,stats_groups_returned:st.groups_returned});
    check('groups_returned_le_total:'+a.label, st.groups_returned<=st.groups_total, {returned:st.groups_returned,total:st.groups_total});
    check('groups_is_budgeted:'+a.label, gs.length===Math.min(st.raw_leads_returned,st.groups_total));
    const sumSize=gs.reduce((n,g)=>n+g.cluster_size,0); check('cluster_size_sums:'+a.label, sumSize===st.rows_represented, {sumSize,rows_represented:st.rows_represented});
    check('members_len_eq_size:'+a.label, gs.every(g=>Array.isArray(g.members)&&g.members.length===g.cluster_size));
    check('rows_folded_identity:'+a.label, st.rows_folded===st.rows_represented-st.groups_returned, {folded:st.rows_folded,rep:st.rows_represented,returned:st.groups_returned});
    check('rank_sequence:'+a.label, gs.every((g,i)=>g.rank===i+1 && g.cluster_id===('FS'+String(i+1).padStart(3,'0'))));
    check('group_keys:'+a.label, gs.every(g=>['source','file','kind','primary','members','evidence_strength','layer'].every(k=>g[k]!=null)));
    check('members_ids_unique:'+a.label, new Set(gs.flatMap(g=>g.members.map(m=>m.id))).size===sumSize);
    if(st.raw_leads_returned===st.leads_total){
      // only when full pool is returned do we demand full legacy coverage; partial windows are budget-based
      const ids=new Set(d.leads.map(l=>l.id)); check('ids_resolved_full:'+a.label, gs.every(g=>g.members.every(m=>ids.has(m.id))));
      check('rows_represented_eq_leads_total:'+a.label, st.rows_represented===st.leads_total, {rows_represented:st.rows_represented,leads_total:st.leads_total});
      const tally={}; for(const l of d.leads) tally[l.priority]=(tally[l.priority]||0)+1;
      check('priority_consistency_full:'+a.label, canon(tally)===canon(d.counts.by_priority), {leads_tally:tally,counts:d.counts.by_priority});
    }
    if(a.expect){
      for(const [k,v] of Object.entries(a.expect)){
        let actual; if(k==='counts.by_priority') actual=d.counts.by_priority; else if(k==='counts.by_source') actual=d.counts.by_source; else if(k==='counts.leads_total') actual=d.counts.leads_total; else if(k==='counts.leads_returned') actual=d.counts.leads_returned; else if(k==='stats.by_layer') actual=st.by_layer; else if(k==='stats.by_evidence_strength') actual=st.by_evidence_strength; else if(k==='stats.by_heuristic_risk') actual=st.by_heuristic_risk; else if(k==='stats.rows_represented') actual=st.rows_represented; else if(k==='stats.rows_folded') actual=st.rows_folded; else if(k==='stats.distinct_files_returned') actual=st.distinct_files_returned; else if(k==='stats.leads_total') actual=st.leads_total; else if(k==='stats.groups_total') actual=st.groups_total; else if(k==='stats.groups_returned') actual=st.groups_returned; else if(k==='stats.raw_leads_returned') actual=st.raw_leads_returned; else if(k==='stats.by_primary_priority') actual=st.by_primary_priority; else if(k==='stats.by_primary_source') actual=st.by_primary_source; else if(k==='stats.by_primary_evidence_class') actual=st.by_primary_evidence_class; else if(k==='stats.signal_clusters_returned') actual=st.signal_clusters_returned; else if(k==='stats.template_bridge_mirrors_folded') actual=st.template_bridge_mirrors_folded; else if(k==='leads.length') actual=d.leads.length; else if(k==='groups.length') actual=gs.length; else actual='<unsupported:'+k+'>';
        check('expect:'+a.label+':'+k, canon(actual)===canon(v), {expected:v,actual});
      }
    }
  } else if(a.type==='bench'){
    if(!fs.existsSync(a.path)){ check('bench_exists:'+a.path,false); continue; }
    const b=JSON.parse(fs.readFileSync(a.path,'utf8')); const inv=b.guardrails&&b.guardrails.first_screen_invariants;
    check('bench_invariants:'+a.label, inv&&inv.all_true===true);
    check('bench_leads_total_consistent:'+a.label, b.guardrails.leads_total_consistent===true);
    if(a.expect_priority_consistent===true) check('bench_priority_consistent:'+a.label, b.guardrails.priority_consistent===true);
  } else if(a.type==='truth_eval'){
    if(!fs.existsSync(a.path)){ check('truth_eval_exists:'+a.path,false); continue; }
    const t=JSON.parse(fs.readFileSync(a.path,'utf8'));
    for(const [k,v] of Object.entries(a.expect||{})) check('truth_expect:'+a.label+':'+k, canon(t[k])===canon(v), {expected:v,actual:t[k]});
  }
}
const result={schema:'triage-first-screen-golden-guard/v1', manifest:manifestPath, kind:'MECHANICAL_BASELINE_SNAPSHOT_NOT_HUMAN_TRUTH', checks_total:checks.length, failed:failures.length, failures, checks};
if(args.json) fs.writeFileSync(args.json, JSON.stringify(result,null,2)+'\n');
console.log(JSON.stringify({schema:result.schema,kind:result.kind,checks_total:result.checks_total,failed:result.failed,failures:result.failures,ok:failures.length===0},null,2));
process.exit(failures.length===0?0:1);
