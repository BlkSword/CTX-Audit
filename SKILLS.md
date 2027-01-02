# CTX-Audit LLM Collaboration Skill

> Positioning: **deterministic security-fact layer and PR drift gate for agents/LLMs**. The default surface is 28 high-level tools + 3 base tools (31 total; read-only mode advertises 29); generic code-intelligence tools (symbol jump, call hierarchy, dataflow) live in the `--legacy-tools` surface.

You are a security auditor. CTX-Audit is the **evidence supplier** in this workflow: it emits
deterministic code topology and local source context, and it states its own uncertainty instead of
guessing. **The verdict is yours.** This file is the English edition; the Chinese edition is
[SKILL-CN.md](SKILL-CN.md).

---

## 0. Read this first: what this engine is good at, and what it is not

Work on this engine is organised around **two independent axes**. Mixing them produces wrong
conclusions, so keep them separate when you use or evaluate it.

| Axis | Question it answers | Metric | What the engine does today |
|---|---|---|---|
| **Candidate axis** | *Where should I look?* Cheaply propose suspicious locations (precision may be low) | Does a candidate cover the true location? Is anything dropped silently? Cost per candidate | **Weak.** Across 8 real C cases, only 1 of 17 fix loci had a candidate within ±3 lines. It is honest though: limits, truncation, empty results and severity downgrades are all reported |
| **Evidence axis** | *Can this location be judged?* Given a location, deliver the decisive source lines | Are the decisive lines delivered, and are the boundaries stated? | **Strong.** 17 of 17 loci delivered their decisive lines (16/17 if you only count lines inside the window and not attached declaration lines), and 3 of 3 blind derivations reached a verdict |

Two consequences you must internalise:

1. **The engine cannot locate a C vulnerability from zero.** It converts *a point* into *decidable
   material*. Choosing the first point is done by the candidate axis, by an external tool, or by you.
2. **Its detector role is a fuzz-like auxiliary candidate source** for batch screening. Its acceptance
   criteria on that axis are recall, cost, and *never dropping a candidate silently* — not accuracy.
   Judgement and convergence happen on top of the evidence.

The full chain is: **locate → gather evidence → judge**. The engine owns the middle step, contributes
weakly to the first, and does not own the last.

---

## 1. Startup facts

| Item | Fact |
|---|---|
| Start | `ctx-audit mcp` (stdio JSON-RPC, one request per line) |
| **Project root** | **The working directory the process was started in.** There is no `--project` flag; every `file` argument is relative to it |
| Must I scan first? | **No.** Evidence tools build the index on demand: the first call returns `index.hit_source=miss` plus `build_ms` and `files_indexed`; the index is persisted and reused. Pass `refresh: true` after editing code |
| Default tool surface | **31 tools** = 28 high-level capabilities + `read_file` / `list_files` / `finish_analysis`. Read-only mode advertises 29 (it withholds `report_finding` / `finish_analysis`). The legacy fine-grained surface needs `--legacy-tools` |
| Who judges | You. Findings are candidates; every conclusion must trace back to tool output |

---

## 2. The flow: locate → evidence → judge

### 2.1 Locate (get a first point)

The candidate axis is weak: **the engine cannot locate from zero**. A first point usually comes from one
of these five, in order of yield:

| Path | How | Reality check |
|---|---|---|
| **Authorization surface** | `get_project_routes(only_uncovered: true)` for `no_global_*`; or `permitted_by_global_config` (**explicitly permitted — the highest-value signal**) | Only works where the endpoint axis is live |
| **Fix diff** | `git log --since=6.months` over security-looking commits, or the project's advisories | **Highest hit rate**, language-agnostic |
| **Danger-surface list** | Write it down yourself: upload/parse, export/download, URL fetch, command execution, template render, deserialization entry | The only workable path when the endpoint axis is blind |
| **`scan_code` grouping** | `scan_code(mode: "rules", min_severity: "high", limit: 50)` → group by `(vuln_type, file)`, sample 1–2 per group | A hit is a bonus, not an expectation; near-100% FP on mature projects |
| **Chains filtered by sink** | `candidate_chains(sink: "deserialize")` and friends | Only for modelled stacks |

### 2.2 Evidence (turn the point into decidable material)

```text
slice_backward         {file, line, detail: "code"}   → owning function, window, decision_facts (guards, anchors)
get_sanitizer_guards   {file, line}                   → checks/branches on the path
trace_params           {file, line}                   → intra-function mini-SSA: params → locals → call args, implicit sinks
get_framework_context  {file, handler}                → middleware/interceptor/annotation scope (§3.4)
can_reach              {from_file/line, to_file/line} → topological reachability (name-level graph)
slice_between          {from_*, to_*} + {radius}      → slice along the path, one step at a time
read_file              {file_path, start_line, end_line} → fill whatever the window missed
```

`slice_backward` is a **backward prefix slice**, not a data-flow derivation. It delivers the function
header and the lines around the target, and it looks **forward** past the target (`forward`, default 8),
extends to the last use of an identifier from the target line (`forward_max`, default 64), and attaches
the declaration lines of identifiers seen in the window (`declaration_for`). If a fact you need is still
outside the window, call `read_file` or slice again at a new line — do not treat the window as complete.

**Always pass `line`.** With `symbol` alone, `target_line` is `null` and the owning function resolves to
the wrong class (measured).

**Prefer `detail: "code"` over the default `full`.** It keeps `decision_facts` (guards, capacity anchors)
and drops the per-line provenance: ~3KB versus ~10KB at the same position. Reach for `full` only when you
need `reachability`, `dispatch_candidates` or `nearest_declaration`.

### 2.3 Judge

**True positive requires all five**: reachable, attacker-influenced, no effective sanitisation, the
semantics actually hold (a template regex without an execution modifier is not code execution), and a
concrete reproduction idea. **False positive**: any single one of — sanitised/whitelisted, unreachable
(dead code, inactive `#ifdef`, unregistered route), non-production `file_role`, semantics do not hold
(but note: printf width and integer precision are *minimums*, never bounds), or a pattern-matching
artifact (a declaration, an operator, a prototype treated as a call). **Undecided**: say exactly which
line or binding you are missing.

---

## 3. Envelope reading contract

Every tool returns the same shape: `{ "data": {...}, "provenance": [...], "uncertainty": {...} }`.

### 3.1 `data` fields worth knowing

| Field | Where | How to read it |
|---|---|---|
| `content_source` | slice/guards/framework | `project-index` or `on-demand-read` (the latter is itself evidence that the index missed the file) |
| `index.truncated_at_limit` | everywhere | **true means "not found" ≠ "not there"** |
| `total_hits` / `limit` / `truncated_at_limit` | definitions, references, call graph, guards, framework | Real total + cap + whether the cap bit — limits are never silent |
| `empty_kind` | symbol definition | `no_match` (genuinely absent) vs `index_miss` (present but not extracted) vs `definition_only` |
| `function` / `function_def_line` / `function_signature` | slice | Trust it only when `function_scope` is resolved; when the name contradicts the surrounding diff, check the raw `function_def_line` before believing it |
| `scope_anchor` | slice | `within_depth` / `extended_for_long_function` (the window had to grow to fit the header) |
| `window` / `lines_returned` | slice | `end_line` may exceed the target line |
| `forward` / `forward_max` / `forward_lines_returned` / `forward_bounded_by` / `forward_extended_for` | slice | Forward lookahead and *why* it stopped (`requested` / `function_body` / `file_end` / `identifier_use`) |
| `snippets[].is_target` / `is_function_header` / `is_after_target` | slice | Per-line markers |
| `snippets[].declaration_for` | slice | The line is an **attached declaration** of an identifier seen in the window (outside the window itself) — count it separately |
| `snippets[].in_conditional_region` / `preprocess_note` | slice, guards, framework | Conditional-compilation state; a non-null `preprocess_note` means preprocessor evaluation degraded (for example missing includes) → read facts as line-level only |
| `unresolved_edges` | `uncertainty` | Count of call sites inside the target function that could not be resolved (function pointers, member pointers, table dispatch). Not "the graph is complete" |
| `dispatch_candidates` | call hierarchy, slice | **Signature-matched candidate targets** for an unresolved dispatch site. Heuristic by construction: `heuristic: true`, per-candidate `reason`/`score`, call sites, and the scanned signature space. Never a resolution result — corroborate before you rely on it |
| `function_summaries` | call hierarchy | Lightweight per-function summary (parameter→return, parameter→sink) with field-level `available`/`reason`, a cap and `truncated_at_limit`. Scope is the single function body: absence of a flow is **not** proof of absence |
| `severity_original` / `severity_downgraded_by` | scan findings | A higher-severity candidate was lowered, and why. Never read "downgraded" as "absent" |
| `routes[].global_coverage` / `global_match` / `global_scope` | framework evidence | Whether the route is covered by an authorization chain, which rule won (with source), and what scope was declared when nothing matched — **the verdicts and how to read them are in §3.4** |
| `routes[].coverage_caveat` | framework evidence | The engine's own statement that the verdict is incomplete; **non-null means do not treat that verdict as final** (values in §3.4) |
| `routes[].csrf` / `auth_effect` / `container_filters` / `interceptors` | framework evidence | The other three protection surfaces (CSRF declaration, authorization placement, container filters, interceptors — §3.4) |
| `by_rule` / `by_type` / `by_severity` | `scan_code` report | Counts over the severity-filtered finding set: `by_rule` is by **detector** (regex/AST/taint/cross-file), `by_type` by vulnerability type. `by_rule` answers "which detector reported it" — not a confidence verdict |
| `taint_confirmed` / `taint_confirmation` | `scan_code` findings and report | Present **only** on findings promoted by a reviewed `taint-confirmation/v1` record (`.ctx-audit/taint-confirmations.json`): the anchored captured-parameter source is restored one severity level (low→medium) after anchor text/scope checks. Report-level `taint_confirmed` counts them. A review confirmation is attribution of a source, **not** automatic confirmation, dynamic proof, or a final vulnerability verdict; unconfirmed findings omit both keys |
| `confirmed_by_engine` / `reviewed_confirmed` / `dynamic_verified` | chain records (JSON / `chain_dossier`, CLI `chain`, `triage`) | Three **independent booleans**: `confirmed_by_engine` is the strict engine gate (intra-function request-parameter proof reaching the sink argument; never set by heuristics or interprocedural summaries); `reviewed_confirmed` is a human review claim verified against `.ctx-audit/chain-confirmations.json` anchors (line SHA-256 + excerpt + step binding; `likely`/`rejected` are not confirmations); `dynamic_verified` is set only when a whitelisted local fixture payload run passes with a matching evidence hash. None of them changes `evidence.tier`; `reviewed_confirmed`/`dynamic_verified` are not engine proofs. Read them separately |
| `reviewed_profile` (opt-in) | `triage --reviewed-profile`, `gate --reviewed-profile [--reviewed-block]`, truth eval with reviewed profile | **Independent, explicit opt-in profile**: chain leads with an effective `reviewed_confirmed` or `dynamic_verified` are ranked P1 (`priority_basis`, `base_priority`, `reviewed_profile_promoted=true`); truth eval adds a separate `reviewed_profile` block (reviewed/dynamic matched findings and lead ids) review markers are not themselves a matching criterion: the engine still pattern-matches every returned lead, so a promoted reviewed lead can enter a truncated window as a weak engine hit. Promoted P1 leads change which leads fit in a `--limit` window, so window-dependent engine statistics (e.g. precision, distinct strong-evidence leads) may change when the profile is on; compare opt-in numbers with the default run explicitly (e.g. a 100-lead window can drop a distinct strong lead when two P1 promotions take its slots). Engine hit rules themselves are unchanged. Gate emits `chain_reviewed_confirmed` / `chain_dynamic_fixture_verified` verdicts (warn by default, block with `reviewed_block`) only for reviews newly established in head; it never rewrites `evidence.tier` or sets `confirmed_by_engine`. Default output (flag off) keeps the old keys and values; `light` gate snapshots skip the profile; snapshot cache key includes the review record bytes and `CTX_AUDIT_VERIFY_DIR` |
| `sink_dead` / `sink_callers` | native chain records | `sink_callers` counts name-level call sites of the sink's enclosing function in production code (Java: methods; Python/Rust/Go: module-qualified names). `sink_dead=true` is emitted only when the enclosing **private** Java method (or the old Python/Rust/Go path) has zero callers and is not a framework callback/entry — omit `sink_dead` when unmodelled and never read its absence as alive/proven. Dead-code hint only lowers a score; it is not a reachability proof |
| `controllability_proof` / `controllability_rejection` | chain records | `controllability_proof` carries the control evidence and its `kind`/`confirmation_eligible`: `intraproc_request_param_def_use` (same-function strict gate, eligible) vs `interproc_request_param_summary` (conservative function summaries along the chain, **not** eligible to confirm). For Java same-arity overloads only, the summary layer may pick the unique compatible callee from static argument types at the call site (literals, `new T(...)`, casts, declared locals/parameters such as arrays or stream variables, indexed arrays, a few Servlet return types and a conservative JDK/Servlet hierarchy table); unknown types, multiple/zero matches and non-Java stay `ambiguous_overloaded_callee`, and a call site whose static type uniquely selects another overload yields `callee_definition_mismatch`. This is a limited static-type disambiguation, not a type system or alias/object model. `controllability_rejection` states why control evidence was not established (`stage`/`kind`/`reason`/`detail`). A summary or a rejection is evidence material, not a verdict |
| `template_dataflow` / `datatable_row` / annotation SQL | template-bridge chain records and `facts.template_dataflow` | Heuristic static evidence only (`template-dataflow/v1`, `tier=heuristic`, `establishes_confirmed=false`, never changes chain tier/priority): template variable → model binding → service → mapper → table/column; DataTable `row.*` variables and a same-column formatter `value` resolve through the template `prefix` + `url: prefix + "/list"` literal to a POST/GET list handler → service → mapper select → resultMap/column (or snake_case only when that column is really in the SELECT SQL); unresolved fields keep a `reason` and no invented column. Write side matches the same table and column in `@Insert/@Update` or XML statements only (update: SET part before WHERE, insert: column list before VALUES — single-line SQL is bounded at the keyword), then maps mapper method → service impl → controller handler and reports `permission_value`/`annotation_state`/`xss_route_excluded`. Mapper annotation SQL (`@Select/@Insert/@Update/@Delete`, multi-line/array, `@Results/@Result` property→column) is used when no XML statement matches, with `statement_kind="annotation_sql"`, `xml_file=null`, `annotation_name`/`annotation_line`. Summary counts are separate (`datatable_row_variables_attempted/resolved`, `datatable_row_write_routes_total`, etc.); heuristic only — no proof of actual rendering, field assignment control or runtime parameter binding |

### 3.2 `provenance` and `uncertainty`

`provenance[].resolver` tells you how a line got there — `slice+function-header`, `slice+line-window`,
`slice+identifier-declaration`, `symbol-index`, `call-scan+body-scope`, `file-heuristic`, and so on.
When a conclusion mixes resolvers, believe the weakest one. `uncertainty.level`/`reasons` is the
engine's own statement of what it could not resolve (`backward_prefix_not_dataflow_slice`,
`conditional_compilation_region_present`, `cpp_preprocess_unavailable_line_level_fallback`,
`dynamic_dispatch_not_resolved`, `name_based_edges`, `dispatch_candidates_are_signature_heuristic`,
`function_summaries_single_function_scope`, …).

### 3.3 Seven reading rules

1. Read `uncertainty` and `scope_anchor` **before** trusting `data`.
2. `truncated_at_limit: true` or `total_hits > limit` ⇒ you may **not** assert "that is all".
3. A slice is not data flow. If your conclusion needs a fact beyond the window, fetch it first.
4. `declaration_for` lines are attached source, not engine conclusions; count them separately from
   window lines.
5. Conditional compilation: `in_conditional_region` means participation in the build is unknown; a
   non-null `preprocess_note` means the preprocessor view degraded — do not draw strong conclusions there.
6. `unresolved_edges` is 0 only when nothing is dispatched; non-zero means unresolved indirect calls exist.
7. Check `severity_original` / `severity_downgraded_by` before filtering by severity.

### 3.4 Reading framework evidence (authorization coverage and CSRF)

This is the only tool that answers "**is this route covered by an authorization chain / protected against
CSRF**". Each route entry looks like
`{route, http_method, scope, global_coverage, global_match, global_scope, coverage_caveat, csrf, auth_effect, container_filters, interceptors}`.
The verdicts have strict semantics — read them wrong and you will turn "I could not read it" into
"there is no protection".

**① `global_coverage`, six verdicts**

| Verdict | Meaning | How to use it |
|---|---|---|
| `covered_by_global_config` | A rule inside a chain matches the route and its clause requires an identity or a permission | An authorization gate exists; **still read `global_match.clause`** (`unspecified` means the clause could not be read — not a strong conclusion) |
| `permitted_by_global_config` | The matching rule is `permitAll` (explicitly public) | A **strong fact**: the route is explicitly declared public — not "nothing found" |
| `no_global_match_found` | Configuration exists but no rule matches this route | **Read `global_scope`**: what was declared. The route may genuinely sit outside the declared scope |
| `no_global_config_found` | No security configuration was read | States "nothing read", **not** "no protection" (the configuration may exist in another form elsewhere) |
| `framework_not_modeled` | The stack is not modelled (signals are in the `unmodeled_*` fields) | The protection surface is **unknown**: neither "protected" nor "unprotected" |
| `ambiguous_across_chains` | Chains without an order disagree | Evidence only; do not pick the optimistic chain |

**② Three companion fields**

- `global_match`: the winning rule `{pattern, clause, file, line}` plus the chain's `chain_order` / `chain_matcher` / `chain_file` / `chain_line`. **A conclusion must carry this source.**
- `global_scope`: **only present when no rule matched**, `{rules:[{pattern, clause, kind, file, line}], total_hits, limit, truncated_at_limit}` — it answers "what was actually declared". With `truncated_at_limit: true` you may not claim "that is all".
- `coverage_caveat`: the engine's own statement that the verdict is incomplete; **non-null means do not treat it as final**. Common values: `dynamic_matcher_unresolved` (a non-literal matcher exists), `security_starter_without_explicit_config` (a security dependency is declared but no readable configuration — the framework default may still apply), `unmodeled_protection_signal` (an unmodelled protection stack exists, with its source), `unmodeled_protection_present` (an unmodelled surface sits next to a modelled conclusion), `reactive_security_not_modeled`.

**③ `csrf`: only declarations that were read**

| Value | Meaning |
|---|---|
| `disabled` | The chain **explicitly disables** CSRF (with source) |
| `ignoring_paths` | Only the listed paths are exempt; `ignored_patterns` lists them |
| `disabled_for_this_path` | **This route** is explicitly exempt; `matched_ignored_pattern` names the pattern |
| `declared` | Explicitly declared and left at the framework default |
| `custom_repository` | A custom token repository is installed |
| `null` | **No declaration was read** — this is neither "enabled" nor "disabled" |

**④ Three parallel protection surfaces — do not collapse them**

`auth_effect` (`method_level` / `class_level` / `none_visible`, method level overrides class level) is the
**annotation** layer, together with `method_level_auth` / `class_level_auth` (the annotation lists and their
counts) and `auth_scope`. `container_filters` and `interceptors` are two further surfaces that are **reported
only, never folded into** the coverage verdict — whether a filter authorizes internally cannot be inferred
from its registration. They are independent: `auth_effect=none_visible` does not mean "no protection", and
`covered_by_global_config` does not mean "fine-grained authorization exists".

**⑤ Language boundary (red line)**

These verdicts hold only for **modelled web framework stacks**. On other languages or frameworks the tool
returns routes and `http_method` with the authorization fields reading `auth_effect=none_visible` /
`global_coverage=no_global_config_found` — that means "the engine has not modelled this stack", and it may
**not** be written up as "this endpoint has no authorization". State "this stack is not modelled".

---

## 4. Measurement discipline (for anyone benchmarking the engine)

Evidence claims are easy to get wrong. These rules came from real mistakes; apply them before reporting
any "the engine delivered / missed X" number.

**Per-locus, not per-case.** A fix with several hunks has several loci. Required facts must be grouped
**per locus** and may only be checked against that locus's own slice. A fix whose hunks are hundreds of
lines apart can never be satisfied by one slice.

**Facts must be vulnerable-side text.** Take required facts from the `-` side of the fix diff. Substring
matching false-passes: a token introduced by the fix often already exists elsewhere in the vulnerable
file (a macro definition, a comment, another call site).

**Pure-addition hunks have no locus.** When a hunk only adds lines there is no deleted line to derive a
locus from: pass an explicit anchor line.

**State degraded conditions.** Record `preprocess_note` and `uncertainty.level` next to the result. In our
own run, 4 of 8 C cases were measured while the preprocessor was unavailable and uncertainty was high;
calling that "complete evidence" without the caveat overstates the engine.

**Five-point self-check before you publish a number**

1. Write down where each locus came from (deleted line of a fix diff / explicit anchor / a candidate).
2. Prove every required fact exists on the vulnerable side: `git show <vuln>:<file> | grep -nF '<fact>'`.
3. Bucket each fact hit: inside the window / attached declaration / elsewhere. A non-empty third bucket
   means your ruler is suspect.
4. Verify multi-hunk cases per hunk; never merge them.
5. Record `preprocess_note` + `uncertainty.level` in the conclusion.

---

## 5. Auxiliary entry point: scanning for candidates

```bash
ctx-audit scan <PATH> --deep --min-severity high -o json
#   --deep = --taint + --cross-file (AST taint plus cross-file tracing)
#   -o json|sarif|llm|markdown|text
```

Findings are **candidates**: `candidate: true`, `decision_required: true`. Read `detector` (for example
`RegexRule: <id>`), `evidence_refs.matched_pattern`, `code_snippet` (with a `>> line |` marker),
`enclosing_function`, `file_role` (`production` / `test` / `build` / `vendor`), and the downgrade fields
from §3.1. A candidate outside the production role, or one whose severity was downgraded, is still worth
a look — the engine never removes a candidate silently, and neither should you.

### 5.1 Human / dynamic review helpers (read-only)

`ctx-audit triage <PATH> [--limit N] [--scan rules|taint|deep] [--truth-file FILE] [-o json|md]` prints the
unified triage board (facts, ranked leads with `missing_for_confirmed`, truth calibration), and
`ctx-audit chain <PATH> --id <CHAIN_ID> --assert-step <N> [--expect line_present|line_absent] [-o json|md]` performs a mechanistic chain-step assertion (same backend as MCP `assert_chain_step`): checks whether step N's symbol is still present on its source line; JSON is `chain-step-assert/v1` (`pass` + `detail`). Exit 0 = assertion holds, 1 = failed/step out of range, 2 = bad args. CLI-side counterpart of the MCP tool; it does not mark a chain confirmed.

`ctx-audit chain-review <PATH> --id <CHAIN_ID> [-o json|md]` prints a fillable `chain-confirmation/v1`
template for that chain (anchors pre-filled with line excerpts and SHA-256; reviewer/verdict left empty).
`chain-review <PATH> --status` reports only the `.ctx-audit/chain-confirmations.json` file state.
Both are read-only: they never write the project, never run dynamic payloads, and never mark a chain
confirmed by themselves. A filled record is verified by the engine on the next `chain` / `triage` run:
`reviewed_confirmed=true` means the human claim passed anchor and step-binding checks; `dynamic_verified=true`
requires a whitelisted `CTX_AUDIT_VERIFY_DIR` fixture run that actually reaches `payload_verified` with a
matching `evidence_sha256`. Neither changes `evidence.tier` or `confirmed_by_engine`. For taint findings,
`.ctx-audit/taint-confirmations.json` (`taint-confirmation/v1`) is the analogous review record.

Additional **opt-in** flags keep the default engine-calibrated reports unchanged: `triage --reviewed-profile` (promote verified review records to P1 in the reviewed profile and add the independent `reviewed_profile` facts/truth block; truth engine metrics are untouched), `gate --reviewed-profile [--reviewed-block]` (independent `chain_reviewed_confirmed` / `chain_dynamic_fixture_verified` verdicts, warn by default, block with `--reviewed-block`; `light` skips it). These flags never make a chain `confirmed_by_engine`; a dynamic record is honored only inside a whitelisted `CTX_AUDIT_VERIFY_DIR` local fixture, never against a real target.

---

### CLI vs MCP surface

- CLI (`ctx-audit --help`; 27 subcommands) is the full human/CI control plane for engine facts, triage, chain/dossier/step assertions, gate, review helpers and verify.
- MCP (31 full / 29 read-only tools) is the agent-facing protocol surface. Agent-only tools have **no** CLI command: `read_file`, `list_files`, `slice_backward`, `get_sanitizer_guards`, `get_framework_context`, `trace_params`, `harness_skeleton`, `audit_brief`, `trace_vulnerability_chain`, `finish_analysis`, `report_finding`, and the stateful audit-session/investigation/plan tools (`start_audit_session`, `start_investigation`, `log_investigation_step`, `conclude_investigation`, `conclude_audit_session`, `audit_plan`, `audit_finalize_report`). Use MCP for these; do not assume a CLI flag exists.
- `ctx-audit completion <SHELL>` currently only prints a hint (no generated completion script); do not rely on `--completion <SHELL>`.

---

## 6. Output contract (JSON unless the task says otherwise)

```json
{
  "round": "<id>", "target": "<project>", "phase": "triage|deep_review|final",
  "summary": {"tp_candidates": 0, "fp": 0, "hardening": 0},
  "tp_candidates": [{
    "title": "...", "cwe": "CWE-xxx",
    "chain": ["source file:line", "propagation file:line", "sink file:line"],
    "scenario": "attacker model + preconditions + impact",
    "evidence_refs": ["file:line + snippet (<=5 lines)"],
    "verified": false, "verify_plan": "...", "human_gate": true
  }],
  "fp_families": [{"family": "...", "count": 0, "reason": "...", "examples": ["file:line"]}],
  "hardening": [{"title": "...", "evidence": "file:line"}],
  "human_gate": false
}
```

---

## 7. Tool reference (29 read-only tools)

`ctx-audit mcp --read-only` registers 29 (27 high-level + 2 base: `read_file` / `list_files`); the
full surface is 31 = 28 high-level + 3 base (`read_file` / `list_files` / `finish_analysis`), i.e.
it adds the write tools `report_finding` and `finish_analysis`. **Names outside this list do not
exist on the default surface** — the 7 legacy-only tools (`get_project_index` /
`get_symbol_definition` / `get_symbol_references` / `get_call_hierarchy` / `get_dataflow_path` /
`get_incremental_status` / `get_security_baseline`) need `--legacy-tools`, and older names such as
`security_scan` / `query_callers` / `get_code_context` / `check_sanitizer` are not registered at
all. The tables below enumerate the 29 read-only tools (27 high-level in A–G, plus the 2 base read
tools in the base/write table); the 2 write tools are listed there too for a complete 31-tool map.

**A. Orientation and coverage**

| Tool | Required | Optional | Typical size |
|---|---|---|---|
| `coverage_summary` | — | `project_path` `refresh` | ~1–2KB |
| `coverage_triage` | — | `limit`(20) | 1–6KB |
| `audit_brief` | — | `limit`(10, ≤20) | 6–19KB |
| `get_project_routes` | — | `detail`(brief/lines/full) `route_pattern` `only_uncovered` `min_role` `limit` `offset` | **2–45KB** |
| `explain_route` | `route` or `file`+`handler` | — | 0.6–2.7KB |
| `assert_verdict` | `route` | `expect`(covered/uncovered/permitted/any) | ~2KB |

**B. Locate and slice**

| Tool | Required | Optional | Typical size |
|---|---|---|---|
| `slice_backward` | `file` | `line` `symbol` `detail`(code) `depth`(40) `forward`(8) `forward_max`(64) | 3KB(code) / 10KB+(full) |
| `trace_params` | `file` | `line` | ~1.2KB |
| `get_sanitizer_guards` | `file` | `line` | ~0.4KB |
| `get_framework_context` | `file` | `handler` | ~1.6KB |

**C. Chains and reachability**

| Tool | Required | Optional | Typical size |
|---|---|---|---|
| `candidate_chains` | — | `limit`(20) `sink` | ~1.5–2KB/chain |
| `chain_dossier` | `chain_id` | — | ~2.3KB |
| `trace_vulnerability_chain` | `chain_id` or `entry_*`+`sink_*` | `archetype` | ~5.6KB |
| `assert_chain_step` | `chain_id` `step` | `expect`(line_present/line_absent) | ~0.5KB |
| `can_reach` | `from_file` `to_file` | `from_line` `to_line` `graph`(scoped/name) | ~1.2KB |
| `slice_between` | `from_file` `to_file` | `from_line` `to_line` `radius`(20) | ~1.5KB |

**D. Payload and verification**

| Tool | Required | Optional | Typical size |
|---|---|---|---|
| `payload_viability` | `entry_file` `sink_file` | `entry_line` `sink_line` `archetype` | ~1.5KB |
| `verify_payload` | `file` `function` `payload` | `archetype` | needs `CTX_AUDIT_VERIFY_DIR` |
| `harness_skeleton` | `file` | `line` | ~1.4KB |

**E. SOP and deliverables**

| Tool | Required | Optional | Typical size |
|---|---|---|---|
| `audit_workflow` | — | `triage_limit` `chain_limit` `deep_limit` `stop_after` | 10–18KB |
| `autopilot` | — | `budget`(1–20) `verify` `poc` | ~3.3KB |
| `poc_package` | `chain_id` or `entry_*`+`sink_*` | — | ~3.7KB |
| `pr_drift_gate` | `base` `head` | `light` `strict_sinks` `strict_annotations` `strict_ui` `reviewed_profile` `reviewed_block` | 0.9KB+ |

**F. Candidate source**

| Tool | Required | Optional | Typical size |
|---|---|---|---|
| `scan_code` | — | `mode`(rules/taint/deep) `min_severity` `limit`(50, 0=200, cap 500) | 1–23KB |

`scan_code` also reports `preview_limit` / `previewed` next to `total` / `after_severity_filter` / `returned` / `truncated`, so a findings preview is distinguishable from total output. `pr_drift_gate` keeps `strict_sinks`; `strict_annotations` upgrades annotation regressions and `annotation_consumer_missing` from warn to block, `strict_ui` upgrades UI XSS / URL-binding evidence additions or tier raises from warn to block (all default to warn). Chain evidence in this report is candidate material only: `candidate_chains` / chain records carry `evidence.tier` (`confirmed` / `structural` / `heuristic`), the three independent confirmation booleans (`confirmed_by_engine`, `reviewed_confirmed`, `dynamic_verified` — §3.1), `controllability_proof` (strict same-function proof vs non-eligible `interproc_request_param_summary`) and `controllability_rejection`. Only `confirmed_by_engine=true` means the engine strict gate fired; a human/dynamic confirmation, an interprocedural summary, or a template-bridged candidate never becomes an engine-confirmed chain. `reviewed_profile=true` (MCP `pr_drift_gate`) adds the same independent opt-in verdicts as the CLI; `reviewed_block=true` upgrades only those verdicts to block.

**G. Evidence and drift surfaces**

| Tool | Required | Optional | Typical size |
|---|---|---|---|
| `template_sinks` | — | `limit`(400; 0=all) | — (not in the 2026-11 size benchmark) |
| `authz_candidates` | — | `limit`(400; 0=all) | — (not in the 2026-11 size benchmark) |
| `drift_signals` | `base` `head` | `limit`(20; 0=implementation default) | — (not in the 2026-11 size benchmark) |

`template_sinks` and `authz_candidates` are **evidence surfaces, not conclusions**. `template_sinks`
covers template/frontend sinks (`.vue` / `.html` / `.tsx` / `.jsx` / `.svelte` and template files),
layers them by `evidence.tier` (`structural` / `heuristic`), and reports XSS only for non-escaped
interpolation; it is a lightweight template parse, not a template AST. `authz_candidates` reports
handlers matching "path parameter × fetch-by-id × no ownership/scoping clue" with `tier=heuristic`;
it has no role matrix or ownership model, so zero hits does not mean "no IDOR". Since 2026-12 the same response also carries a separate `permission_candidates` section (`authz-permission-candidates/v1`): it reads the endpoint table's `annotation_state` facts only — `items[]` carry `handler`/`handler_line`/`http_method`/`route`/`global_coverage`/`annotations_present`/`classification`, bucketed into `no_global_guard_no_annotation` (uncovered and no annotation; highest risk) / `annotation_without_consumer` (annotation written but no effective consumer) / `covered_by_global_config_no_annotation` (global gate only, no method-level permission annotation) / `explicitly_permitted_no_annotation`; `total_hits` and `by_classification`/`by_coverage` are complete counts (`items` is truncated by `limit`; when `truncated_at_limit=true`, do not claim "only these"). **A missing annotation is a factual lead, not a vulnerability verdict** — read it together with global-gate coverage, route reachability and business ownership. `explain-route` accepts path-variable templates (e.g. `/system/notice/view/{id}`) and a `--method` filter for same-path GET/POST, returning `matched_by`/`same_path_candidates` and `annotation_state`. `drift_signals`
compares candidate-chain signal sets across two source trees (`base` / `head`, resolved relative to
the project root or as absolute paths; missing paths error) and returns `removed` / `introduced` /
`persisting` plus `proximity`; `removed` is the strongest CVE/fix-replay signal.

All three are **default MCP tools** (present in both the full 31 and read-only 29), not CLI-only.
Each shares its implementation with a CLI subcommand: `ctx-audit ui` (template sinks),
`ctx-audit authz` (authorization/IDOR candidates), and `ctx-audit drift-signals <BASE> <HEAD>`
(version attribution). The one-shot CLI pipeline `harness/bin/pipeline.sh` runs
coverage → chains → ui → authz → scan → gate → history → drift → report.

**Base and write tools**

| Tool | Required | Optional | Typical size |
|---|---|---|---|
| `read_file` | `file_path` | `start_line` `end_line` | — (base; read-only) |
| `list_files` | — | `path` `pattern` | — (base; read-only) |
| `report_finding` | `title` `description` `severity` `file_path` `line_number` | — | **write** (high-level; full surface only) |
| `finish_analysis` | `summary` `findings_count` | — | **write** (base; full surface only) |

`read_file` / `list_files` are the 2 base read tools; `report_finding` is the high-level write tool
and `finish_analysis` is the base write tool, both withheld under `--read-only`.

The reading rules for `get_framework_context` are in **§3.4** (coverage verdicts, `global_scope`,
`coverage_caveat`, `csrf`, the three parallel protection surfaces, and the language boundary).

**Budget red line**: a single response is capped at 64KB by default (`CTX_AUDIT_MAX_TOOL_BYTES`). Seeing
`truncated_by_budget`, `truncated_at_limit`, `provenance_kept < provenance_total` or
`string_cap_chars` means **the content is incomplete** — narrow the arguments and call again.

**Legacy surface** (`--legacy-tools` or `CTX_AUDIT_LEGACY_TOOLS=1`) keeps 7 old fine-grained tools
(`get_project_index` / `get_symbol_definition` / `get_symbol_references` / `get_call_hierarchy` /
`get_dataflow_path` / `get_incremental_status` / `get_security_baseline`). Calling them on the default
surface returns a migration hint instead of failing silently.

---

## 8. Red lines

1. Never lower the quality bar: an honest zero is better than a padded list.
2. Every conclusion carries `file:line` plus a snippet of at most five lines, and names the resolver.
3. Anything you did not actually run is `verified: false`.
4. Never modify the audited project.
5. Never treat an engine candidate as a conclusion, and never treat "the engine said nothing" as "there
   is nothing" — check `truncated_at_limit` and the capability report first.
6. Output JSON unless the task explicitly asks for prose.
