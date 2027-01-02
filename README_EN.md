> **⚠️ Version status: `0.x` (initial development line)**
>
> The public API is **not stable**: CLI commands, the MCP tool surface and output
> schemas may change within a minor release. Breaking changes bump `0.MINOR`
> only; fixes bump `0.MINOR.PATCH`. See [VERSIONING.md](VERSIONING.md).
> Pin the version you depend on and expect minor upgrades to need adaptation;
> validate in a test/staging environment before production.

# CTX-Audit

<div align="center">

**Deterministic evidence layer for human-led security audits · PR drift gate · MCP surface for agents · DSH-native plugin (preset / tool cards)**

Answers four questions deterministically: **does this PR introduce security drift**, **which endpoints are authenticated**, **is the entry-to-sink path real**, **can a payload survive to the sink**.

It is not a general vulnerability scanner: candidates and facts are for human/agent judgement; every result carries `provenance` and `uncertainty`, and strict `confirmed` is only granted by a narrow intra-handler proof gate (often 0 on real targets).

[![Rust](https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square&logo=apache)](LICENSE)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-blue?style=flat-square)](.github/workflows/ci.yml)

[中文](README.md) · [Release Notes v0.3.0](RELEASE_NOTES_0.3.0.md)

</div>

> **Current release: `v0.3.0` (2027-01-02)**. Consolidates the evidence surfaces, human/dynamic review channel, interprocedural summaries, template-side dataflow and DSH-native plugin work since 0.2.1, plus the additive `first_screen` triage view and `chain --assert-step`. See [RELEASE_NOTES_0.3.0.md](RELEASE_NOTES_0.3.0.md).

---

## Contents

- [What it is](#what-it-is)
- [Capabilities](#capabilities)
- [Quick start](#quick-start)
- [One-command audit workflow](#one-command-audit-workflow)
- [Autopilot (budgeted)](#autopilot-budgeted)
- [PoC packaging](#poc-packaging)
- [PR security drift gate](#pr-security-drift-gate)
- [MCP surface](#mcp-surface)
- [CLI vs MCP surface](#cli-vs-mcp-surface)
- [Remote deployment (DSH web + nginx, optional)](#remote-deployment-dsh-web--nginx-optional)
- [Measured results](#measured-results)
- [Boundaries](#boundaries)
- [Architecture](#architecture)
- [Development](#development)
- [License](#license)

---

## What it is

CTX-Audit is a **deterministic evidence layer for human-led security audits and agent-assisted evidence gathering**, not an automatic vulnerability scanner. **Humans make the final judgement; the engine enumerates, reduces noise, preserves evidence, records falsifiable rejections and enforces gates.** It answers deterministically: does this PR introduce security drift, which endpoints are authenticated, is the entry-to-sink path real, can a payload survive to the sink, where do template variables and write-side data come from, and which conclusions have been reviewed by a human.

| It does | It does not |
|---|---|
| Enumerate endpoints and auth coverage (declarative + middleware), each with provenance | Claim "there is a vulnerability here" |
| Diff base/head and emit PR drift verdicts (block/warn/info by default; opt-in strict/reviewed profiles) | Full SAST / rule stacks |
| Build entry-to-sink reachability, dossiers and falsifiable rejection reasons | Execute target code (dynamic verification is opt-in and fixture-only) |
| Walk payload state per hop (killed / may_survive / taint_lost) | Full type/alias-aware CPG dataflow |
| Model template variables → model → mapper columns, DataTable row fields and write-side same-table statements → write-route annotations as heuristic static evidence | Claim template render ownership or field-assignment control is proven |
| Fold same-source/same-kind neighbours into clusters, stratify and rank by evidence strength (`first_screen`, display-only) | Treat heuristic ranking as vulnerability confirmation or default truth |
| Verify human/local-dynamic review records read-only (anchor excerpts + full-line SHA-256 + step binding) and expose independent booleans/profiles | Equate a review declaration or local fixture run with strict engine proof |
| Emit reproducible curl/MockMvc skeleton evidence | Auto-generate PoCs or attack targets |
| Chain a whole audit pass into a workflow with stable evidence ids | Replace human judgement |

**Evidence tiers (never mixed):**

| Field / tier | Meaning |
|---|---|
| `confirmed` / `confirmed_by_engine` | Only a strict intra-handler request-param taint proof (`controllability_proof.kind=intraproc_request_param_def_use` with `confirmation_eligible=true`) passing the funnel; criteria are never relaxed, so real targets may still yield **0** |
| `structural` | Path/sink/guard structure is present but confirmation is not reached |
| `heuristic` | Name-level/text/static heuristics; **every template-bridge chain is heuristic/candidate/killed_at=reach** |
| `reviewed_confirmed` | A human review declaration whose anchors, full-line SHA-256 and entry/sink/step coordinates pass verification; independent boolean, **not** engine proof or a final vulnerability verdict |
| `dynamic_verified` | A local fixture run inside `CTX_AUDIT_VERIFY_DIR` actually reached `payload_verified` with a matching digest; **not** a new dynamic test against a real target |

**Design goals**: deterministic (identical output for identical input), no build step, every fact carries `provenance` and `uncertainty`, default behaviour kept stable where possible (new review/first-screen behaviour is additive or opt-in and does not rewrite legacy `leads`/truth/ordinary gate verdicts).

There are three current parts:

| Part | Entry point | Responsibility |
|---|---|---|
| **Engine** | `ctx-audit` CLI / `ctx-audit mcp` (31 tools full, 29 read-only) | Deterministic facts: routes/coverage, candidate chains/dossiers, payload tiers, evidence surfaces (template sinks, authz candidates, drift signals) |
| **Verdict layer** | `ctx-audit-auditor` skill (v3) + the `ctx-audit` auditor agent preset injected by DSH | Makes an agent gather evidence, judge and output structured JSON; the engine itself never judges |
| **DSH plugin** | standalone bundle `@local/dsh-ctx-audit` (`dsh-ctx-audit/`, version 0.3.0) | **Manual-connect** local engine adapter: no discovery/spawn at startup; Settings → CTX-Audit saves one global workspace and engine path, explicit Connect publishes 29 read-only native `ctx.tools` in the optional CTX-Audit Auditor preset (full surface 31 incl. 2 write tools when `readOnly:false`); adds `/ctx-audit` command, bundled skill, 31 specialized cards and bilingual UI |

---

## Capabilities

### 1. PR security drift gate

Looks only at what this change introduced: "does a previously protected path now run unprotected".

- **Blocking verdicts**: `new_unauthenticated_route`, `auth_regression`, `auth_config_regression`, `guard_removed`, `dangerous_sink_added`
- **Info verdicts**: `new_route_covered`, `guard_added`, `new_sink_candidate`
- Directory comparison and git-ref comparison (`--git <repo>`); exit code 2 on block
- Waivers (`--allow` / `<head>/.ctx-audit/gate-allow.json`), strict modes (`--strict-sinks` also blocks new dangerous sinks on covered endpoints; `--strict-annotations` also blocks method-level permission annotation regressions or an annotation whose consumer disappeared; `--strict-ui` also blocks new/raised structural XSS or URL-binding evidence in templates/front-end), snapshot cache (`--cache-dir`), light mode (`--light`)
- Opt-in review profile: `--reviewed-profile` emits independent `chain_reviewed_confirmed` / `chain_dynamic_fixture_verified` warn verdicts for review chains newly established in head (`--reviewed-block` upgrades them to block, exit 2); it never turns human/local-fixture review into `confirmed_by_engine` and never rewrites `evidence.tier`; default verdicts and `--light` are unchanged.
- CI integration: workflow example + **composite one-step Action** (downloads the release binary, PR comment, artifact, required check); the PR comment leads with three lines "verdict / reason / evidence" and folds the detail table

### 2. Endpoint & auth coverage

- Declarative: Spring Security (`SecurityFilterChain`/`requestMatchers`), Sa-Token, Shiro, servlet filters, interceptors
- Middleware: Express `app.use([prefix,] authMw)`, Flask `before_request`, Next.js `middleware.ts` + `config.matcher`
- Coverage labels such as `covered_by_global_config` / `covered_by_middleware` / `permitted_by_global_config` / `no_global_match_found` / `coverage_unknown`, each pointing to the rule that produced it

### 3. Chains, dossiers, falsification

- Reverse reachability (sink → entry) plus weighting (construction / dataflow / payload hop / indirect call)
- **Candidates share the probe's yardstick**: every candidate is validated for reachability before it is emitted, so a chain the probe cannot confirm is never returned
- Dossiers (≤12KB): per-step line, symbol, guards, breakpoints, uncertainty, falsification commands; the chain's **payload verdict** is attached automatically
- `assert_chain_step` (MCP) / `chain --id <ID> --assert-step <N> [--expect line_present|line_absent]` (CLI) re-checks step by step whether the chain is still in the source; CLI exit codes: 0=holds, 1=failed/out-of-range, 2=bad arguments
- Interprocedural parameter summaries (`interproc_request_param_summary`, `confirmation_eligible=false`): conservatively compose param→return / pure local transforms / record stores / sink arguments along existing name-level steps; emit non-confirming control evidence or explicit rejections (`controllability_rejection` with reason/detail)
- Java same-arity overload disambiguation by limited static argument types at the call site (literals, `new`, casts, declared locals/params, array indexing, a small conservative Servlet return/subtype table); unknown/multiple/non-Java stays `ambiguous_overloaded_callee`; selecting another overload gives `callee_definition_mismatch`
- Java `sink_dead_hint`: a helper called by another method in the same file is no longer reported as dead (only private non-entry zero-caller methods are marked dead)
- `chain --compare` prints guard deltas before/after a fix; `chain --learn` derives vocabulary from fix diffs

### 4. On-demand probes

- `can_reach`: name-level BFS between two points (≤20 hops, explicit uncertainty)
- `slice_between`: code windows along the path on demand (≤12KB) instead of one large dossier

### 5. Intra-procedural mini-SSA

- `trace_params`: parameter → local variable → call argument binding, with implicit-sink tagging (reflection, property access, expression, JNDI, deserialization, ...)
- Response-body rebinding (`execute().body()` / `httpResponse` / `requests.get`, ...) cuts the taint

### 6. Payload viability

- `payload_viability`: walks an archetype (sql / path / jndi / template / deser / command / ssrf / xss) along the reachable path
- A guard means kill (allowlist / sanitize / path_check / ssrf_check / template_escape / parameterized query / input filtering, ...); decode/parse means mutation
- Tiers: `payload_killed` / `guard_ineffective_token` / `taint_lost` / `payload_may_survive`
- The result is attached to the dossier's `payload` field automatically (no extra call)

### 7. Verification skeleton and opt-in dynamic verification

- `harness_skeleton`: builds route/params/guards/curl (`MARKER` placeholder)/MockMvc/manual verification plan for a handler
- `verify_payload` (**off by default, must be enabled explicitly**): runs only inside the `CTX_AUDIT_VERIFY_DIR` whitelist, returns `payload_verified` / `verified_killed`
  - **Python**: fake DB cursor / requests / open / os.system / jinja2 / pickle
  - **Node**: fake `require` (child_process / http / https / fs) + fake `document`
  - **Java**: dangerous APIs are rewritten to stubs that record their arguments (Statement / Http / Parser / ObjectInputStream / Runtime.exec / JNDI), compiled with `javac` and invoked reflectively
  - Not a network/filesystem sandbox; local fixtures only

### 8. One-command audit workflow

Five fixed SOP stages; every step yields a **stable evidence id** that an agent can cite, a report can export and a reviewer can re-check.

### 9. Autopilot (budgeted)

A fixed decision loop inside a budget: workflow → rank → dynamic verification → PoC packaging → conclusion, with every step written to a trace.

### 10. DSH-native adaptation plugin

`dsh-ctx-audit/` is a standalone DSH package (`@local/dsh-ctx-audit`); there is no standalone console. The plugin **never discovers, spawns or connects an engine at startup**: only clicking **Connect** in **Settings → CTX-Audit** or running `/ctx-audit connect` manually attaches `ctx-audit mcp --read-only`. Only the scoped companion inside the optional **CTX-Audit Auditor** preset registers 29/31 tools (29 read-only by default), `/ctx-audit`, bundled `ctx-audit-auditor` skill and prompt in its own scope; standard or other presets never see CTX tools.

- **No composer target picker**: `conversation.input.left`, `CtxTargetPicker`, per-session scopes, parent-session inheritance, quick picks, favorites/recents and target validation are removed.
- **One editable global audit workspace**, shared by all sessions/subagents. In Settings, type an existing directory or browse directory metadata with “Choose workspace…” (allowedRoots enforced), then Save; or `/ctx-audit workspace <path>`. Saving atomically writes `<stateDir>/host-settings.json` and disconnects the old engine; **click Connect manually again**. No automatic reconnect. The bridge passes this current workspace as `project_path` (hidden from model) and uses it as the engine cwd.
- **Editable engine path**: save an existing executable or leave blank to discover via `CTX_AUDIT_MCP_CMD`, `CTX_AUDIT_BIN`, workspace Cargo targets, PATH on manual connect. Changing it disconnects the old engine; no auto reconnect.
- **Settings → CTX-Audit**: status, manual Connect/Disconnect, workspace and engine-path editors, directory metadata browser, tool list, preset-only/allowedRoots notices; complete English/Chinese dictionaries.
- **31 specialized cards** from bounded lossless meta v2 with expandable raw output.
- **Owner-only manual API**: `status`, `connect`, `disconnect`, `settings`, `fs/list` (metadata only). Removed `/scope*`, `/picker/*`, `/target/validate`, global `/reload` route. Command `/ctx-audit status | connect | disconnect | workspace [path] | tools [query] | call <tool> [json] | help`; reload/refresh alias connect; no target/use. Tool generation is empty before connect/disconnect.

See the [plugin README](dsh-ctx-audit/README.md) for full configuration defaults, API and validation boundaries.

### 11. Unified triage board and first-screen readability view (`triage` / `first_screen`)

`ctx-audit triage <PATH> [--limit N] [--scan rules|taint|deep] [--truth-file FILE] [--reviewed-profile] [-o json|md]` ranks coverage / missing-permission facts and chain/ui/optional scan leads as P1–P3 without judging. `facts` reports full counts before truncation; `leads` is the ranked worklist.

- **`first_screen` (display layer; never replaces legacy `leads`)**: folds same `source+file+kind` neighbour rows into one cluster (`cluster_id=FS###`, `members` keeps every original row; template-bridge mirror rows fold into the same-file UI cluster), then stratifies `focus` (P1, or P2 with existing cross-reference/dataflow focus signals) → `next` (other P2) → `rest` (P3). Inside a layer it orders by `evidence_strength` (`p1 > corroborated > structural > heuristic`) then `heuristic_risk` (numeric id onclick is demoted). All 10 focus signals read existing fields only.
- **Legacy semantics unchanged**: order, row count, `T###` ids, `priority`, `evidence.tier`, `score`, `confirmed_*` of the original `leads` array and truth-eval inputs are untouched. `first_screen` is an additive field; Markdown shows the first-screen table first and keeps the legacy leads table collapsed. **The first-screen ordering is not switched on as the default legacy leads order** (no new default flag).
- **Conservative candidate-noise filters (generation layer, static false positives only)**: `ui_sinks` skips complete static-literal `.html("<div>...</div>")` arguments, static-only `onerror` fallback expressions and literal-only Vue `v-html="$t('literal')"` translation calls; dynamic variables, concatenation, interpolation and other sinks remain. Variant tests and a versioned mechanical golden guard cover the first-screen behaviour.
- **Two meanings of "default"**: `triage --limit 100 -o json` keeps the legacy `leads` order/count; clusters, layers and strength ordering appear only in `first_screen` (or the Markdown first-screen table). `--reviewed-profile` is a separate opt-in profile (below).

### 12. Human/dynamic review and independent review profiles (`chain-confirmation/v1` / `reviewed_profile`)

- `ctx-audit chain-review <PATH> --id <CHAIN_ID> [-o json|md]` read-only prints a fillable template: prefilled anchor `excerpt`, whitespace-collapsed full-line SHA-256, `file:line` and role (entry/sink/step) for each chain step; `--status` reports only the `.ctx-audit/chain-confirmations.json` file state.
- On the next `chain`/`triage` run the engine re-verifies each record's anchor text, digests, coordinates and step binding and exposes three independent booleans: `confirmed_by_engine` (strict gate as-is) / `reviewed_confirmed` (a human declaration that passed verification; reviewer is declarative, not authenticated) / `dynamic_verified` (a local fixture run inside `CTX_AUDIT_VERIFY_DIR` actually reached `payload_verified` and the `evidence_sha256` matches). Missing/likely/rejected records do not confirm; records live in the target project `.ctx-audit/`, never in this repository.
- The analogous review record for captured-parameter sources is `.ctx-audit/taint-confirmations.json` (`taint-confirmation/v1`); it restores one severity step for that finding after anchor/scope/binding checks and never widens speculative sources in general.
- **Independent opt-in `reviewed_profile`**: `triage --reviewed-profile` promotes verified review chains to P1 for that view and adds independent `reviewed_profile` facts; `gate --reviewed-profile [--reviewed-block]` emits independent verdicts (`chain_reviewed_confirmed` / `chain_dynamic_fixture_verified`, warn by default, block/exit 2 only with `--reviewed-block`) for review chains newly established in head; `--truth-file` adds independent reviewed coverage counts. **Default reports contain none of these keys**; enabling only affects review-chain ranking/independent fields, never `evidence.tier`/`confirmed_by_engine`/legacy truth metrics. Under a `--limit` window, promoting review chains changes the truncation-window composition, so opt-in window statistics (distinct/precision) must be read separately from the default run.
- Gate snapshot cache salt is **v8 / light-v5**, and the cache key includes review-record bytes and `CTX_AUDIT_VERIFY_DIR` so different record/environment states cannot reuse a stale snapshot; `--light` does not project or evaluate reviews.

### 13. Template-side dataflow and write-side provenance (`template-dataflow/v1`, heuristic static evidence)

- Template-bridge chains (structural XSS candidates in `.html/.ftl/.jsp` heuristically linked through controller view literals) carry `template-dataflow/v1`: template variable → `mmap.put`/`model.addAttribute` → service → mapper → MyBatis XML/annotation SQL resultMap/column; same-table write statements → mapper method → service implementation → controller handler call site → `annotation_state`/`permission_value`/`xss_route_excluded`.
- **DataTable row fields**: `row.*` and a same-column formatter `value` are resolved through template `prefix = ctx + "/x"` + `url: prefix + "/list"` literals to the list-endpoint handler → `List<Domain> xs = service.list(...)` → implementation → mapper select → resultMap/column (or a camelCase→snake_case column that actually appears in the SQL). Unmapped/SQL-less fields keep a `reason`; no column or route is invented.
- **Mapper annotation SQL**: when XML has no matching statement, `@Select/@Insert/@Update/@Delete` on the interface method is used (multi-line parens/arrays, `@Results/@Result` property→column, snake_case fallback); output uses `statement_kind="annotation_sql"`, `xml_file=null`, `annotation_name/annotation_line`. Write-side scans annotations `@Insert/@Update` too. Annotation SQL is currently proven by unit fixtures only and had 0 matches in real sample repositories.
- **Write-side rules**: `update` looks only before `WHERE` (SET section); `insert` only before `VALUES` (column list) — a primary-key column appearing only in `WHERE` is not considered written; single-line SQL is cut at the keyword. Everything stays `tier=heuristic`, `establishes_confirmed=false`, never changes priority/tier; unresolved DataTable fields keep a `reason`; summary reports separate `datatable_row_*` counters.

---

---

## Quick start

### Build

```bash
git clone https://github.com/BlkSword/CTX-Audit.git
cd CTX-Audit
cargo build --release
# artifacts: target/release/ctx-audit, target/release/ctx-audit-daemon
```

### Engine only (CI / scripts)

The binaries above are the complete deterministic analysis capability and need no agent environment.

### Audit agent (DSH native plugin + skill + MCP)

Install as a DSH native plugin into an existing profile. Its optional **CTX-Audit Auditor** preset scopes the bundled skill, 29 read-only `mcp__ctxaudit__*` tools (31 on the full surface, including 2 write tools) and 31 specialized cards. **Requirements**: DSH **0.3.0-rc.4** (requires Node **24.22.3+** or >=26.13.1; old DSH 0.1 cannot load this plugin). Plugin package version **0.3.0**. **Startup never auto-connects**: open Settings → CTX-Audit and click Connect after install. Edit the one global workspace and executable path in the same page; saving disconnects and waits for manual Connect. No composer picker or per-session target exists. **Startup behaviour was verified with real `ctx-audit 0.3.0` + DSH 0.3.0-rc.4 on Linux**; for remote use see "Remote deployment" below (nginx Basic Auth in front, keep DSH token login). No standalone Web console or SPA build exists; details in [harness/README.md](harness/README.md).

### Common commands

```bash
# 1) PR drift gate: two directories
ctx-audit gate --base ./old-tree --head ./new-tree -o md

# 2) PR drift gate: git refs (recommended in CI, with cache)
ctx-audit gate --git . --base <base-sha> --head <head-sha> \
  --cache-dir .ctx-audit/gate-cache -o md

# 3) Single route verdict (mechanically falsifiable)
ctx-audit explain-route ./myproject /admin/users --assert uncovered

# 4) Candidate chains / dossiers
ctx-audit chain ./myproject --list
ctx-audit chain ./myproject --id <chain-id>
# 4b) mechanistic chain-step assertion (CI-friendly): exit 0=assertion holds, 1=failed/out-of-range, 2=bad args
ctx-audit chain ./myproject --id <chain-id> --assert-step 2 --expect line_present -o json

# 5) On-demand probes
ctx-audit probe reach ./myproject \
  --from-file src/Controller.java --from-line 37 \
  --to-file   src/Service.java    --to-line   243 -o json

# 6) Payload viability (entry -> sink)
ctx-audit payload viability . --entry-file src/App.java --entry-line 12 \
  --sink-file src/App.java --sink-line 30 --archetype command -o json

# 7) One-command audit workflow (five stages + evidence ids)
ctx-audit workflow ./myproject --triage-limit 20 --chain-limit 20 --deep-limit 3 -o json

# 8) Autopilot (budgeted loop)
ctx-audit autopilot ./myproject --budget 3 -o json

# 9) PoC packaging (Mermaid + remediation)
ctx-audit poc ./myproject --chain-id <chain-id> -o md

# 10) Unified triage board: coverage / missing-permission facts + chain/ui/optional scan leads, priority-ranked (no verdicts)
ctx-audit triage ./myproject --limit 100 -o md
ctx-audit triage ./myproject --limit 100 --scan taint -o json
ctx-audit triage ./myproject --limit 100 --truth-file truth.json -o json   # truth text-coverage calibration
ctx-audit triage ./myproject --limit 100 --reviewed-profile -o json      # independent reviewed profile (opt-in; defaults unchanged)

# 11) Human/dynamic review (chain-confirmation/v1): print a fill-in template; blank reviewer/basis/verdict is ignored
ctx-audit chain-review ./myproject --id <chain-id>
ctx-audit chain-review ./myproject --status

# 12) MCP server (stdio)
ctx-audit mcp
```

> `--help`: start with `ctx-audit --help`, then `ctx-audit <CMD> --help` (clap-generated; root help is a Chinese positioning summary). `chain --id <ID> --assert-step <N>` is the CLI counterpart of MCP `assert_chain_step`; other agent-only MCP tools (`read_file`, `list_files`, `slice_backward`, `trace_params`, `harness_skeleton`, `audit_brief`, `trace_vulnerability_chain`, session/investigation state tools) are MCP-only (see "CLI vs MCP surface" and SKILLS.md). `completion <SHELL>` prints a placeholder hint only (no completion script generator; `--completion <SHELL>` does not exist).

#### All 27 CLI subcommands (`ctx-audit --help`)

| Subcommand | Purpose |
|---|---|
| `scan` | rules / taint / cross-file scan (`--deep`, `--daemon`, `--sca`, `--dispatch-candidates`); `--help` lists XFile env knobs |
| `analyze` | single-file window / AST / symbol view |
| `findings` | findings records (list/view/update/delete/export) |
| `config` | config show/set/remove/list/validate/reset |
| `completion` | shell-completion hint (placeholder; not generated) |
| `daemon` | daemon start/status/incremental/stop |
| `watch` | watch files and emit incremental SARIF |
| `mcp` | MCP server over stdio (`--read-only`, `--legacy-tools`) |
| `baseline` | authorization baseline card |
| `chain` | candidate chains / dossiers / step assertion (`--assert-step`) / guard delta (`--compare`) / vocab learning (`--learn`) |
| `chain-review` | read-only human review template (`--id`) or file status (`--status`) |
| `verify` | opt-in local dynamic verification (`CTX_AUDIT_VERIFY_DIR`; whitelisted fixture) |
| `payload` | payload viability (`payload viability`) |
| `probe` | on-demand probes (`probe reach` / `probe slice`) |
| `gate` | PR drift gate (`--strict-*`, `--reviewed-profile/--reviewed-block`, `--suggest-waivers`, ...) |
| `report` | aggregate gate JSON reports |
| `audit` | audit cockpit: coverage summary + ranked worklist + evidence bundle |
| `autopilot` | budgeted loop (workflow → rank → dynamic verify → PoC → conclusion) |
| `poc` | PoC package (Mermaid + remediation) |
| `workflow` | one-command audit workflow (five stages + evidence ids) |
| `explain-route` | single-route verdict + mechanically falsifiable `--assert` |
| `diff-routes` | route/coverage baseline diff (CI gate) |
| `drift-signals` | candidate-chain signal diff between two trees |
| `authz` | IDOR / privilege evidence surface |
| `ui` | template / front-end sink surface |
| `triage` | unified triage board (`first_screen`, `--reviewed-profile`, `--truth-file`, `--scan`) |
| `rules` | rule management (list/validate) |

### GitHub Actions (example)

```yaml
name: security-drift-gate
on: [pull_request]
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: actions/cache@v4
        with:
          path: .ctx-audit/gate-cache
          key: gate-${{ github.event.pull_request.base.sha }}
      - run: cargo build --release
      - run: ./target/release/ctx-audit gate --git . \
          --base ${{ github.event.pull_request.base.sha }} \
          --head ${{ github.event.pull_request.head.sha }} \
          --cache-dir .ctx-audit/gate-cache -o md
```

### Composite one-step Action

```yaml
- uses: BlkSword/CTX-Audit/.github/actions/pr-gate@v1
  with:
    base: ${{ github.event.pull_request.base.sha }}
    head: ${{ github.event.pull_request.head.sha }}
    strict: "false"          # true = also block dangerous sinks on protected endpoints
    comment: "true"          # three-line evidence PR comment
    fail-on-block: "true"    # required check fails on block
```

---

## One-command audit workflow

`ctx-audit workflow` chains the individual capabilities into one reproducible, interruptible pipeline with evidence ids.

### Five stages

| Stage | Output | Evidence ids |
|---|---|---|
| `coverage` | endpoint count, uncovered count, confidence, boundaries (dynamic registration / unmodelled routes / index truncation) | `EV-coverage-1` |
| `triage` | risk-ranked review worklist (score + signals) | `EV-triage-1..N` |
| `chains` | candidate chains (entry → dangerous sink, tier and score) | `EV-chain-1..N` |
| `dossier` | dossiers for the top N chains (steps / guards / breakpoints / falsification) | `EV-dossier-1..N` |
| `payload` | payload viability for the top N chains (tier + evidence) | `EV-payload-1..N` |

### Design constraints

- **Deterministic**: identical input yields the same stage order, the same evidence ids and the same ranking (timing fields are excluded from the output)
- **Bounded**: every stage has a cap and records what it dropped in `limits`
- **Interruptible**: `--stop-after` runs only a prefix of the pipeline for stepwise review
- **Non-judgemental**: it emits evidence and tiers; the final conclusion stays with a human or an agent

```bash
# stop after the candidate-chain stage
ctx-audit workflow ./myproject --stop-after chains -o json

# full five stages
ctx-audit workflow ./myproject --triage-limit 30 --chain-limit 30 --deep-limit 5 -o json
```

---

## Autopilot (budgeted)

`ctx-audit autopilot` decides the next step itself inside a budget and executes until the budget is spent or nothing is left to do.

### Loop body (fixed decision rules, not random, not an LLM)

1. run one workflow pass;
2. pick the chains that still need a verdict from the payload evidence, ranked by priority;
3. attempt dynamic verification for as many as the budget allows;
4. package PoC artifacts for the confirmed / surviving chains;
5. conclude (`has_verified_payload` / `all_candidates_killed` / `undecided` / `no_candidate_chains`).

### Output

```jsonc
{
  "schema": "autopilot/v1",
  "verdict": "has_verified_payload",
  "counts": { "candidates": 3, "attempted": 3, "verified": 1, "killed": 2, "packaged": 3 },
  "findings": [ /* confirmed chains with verification evidence */ ],
  "packages": [ /* PoC artifact summaries */ ],
  "trace": [ /* per-step decision and timing, so a reviewer sees why it stopped */ ]
}
```

```bash
# budget 3 chains, with dynamic verification
CTX_AUDIT_VERIFY_DIR=/path/to/fixtures ctx-audit autopilot ./myproject --budget 3 --verify -o json
```

---

## PoC packaging

`ctx-audit poc` turns one chain into a deliverable artifact:

| Part | Content |
|---|---|
| **Mermaid topology** | entry → intermediate steps → sink, with guards attached as dashed annotations |
| **Request skeleton** | method / route / curl / MockMvc when the entry is an HTTP route |
| **Guard gap** | guards split into effective / ineffective / unknown (breakpoints count as unknown, so an unresolved boundary never reads as "no gap") |
| **Remediation** | concrete steps per sink archetype (12 kinds: SQL / command / path / deserialization / JNDI / template / SSRF / XSS / XXE / redirect / header injection, ...) |
| **Reproduction** | the complete command sequence from static evidence to dynamic verification |

```bash
ctx-audit poc ./myproject --chain-id <chain-id> -o md
```

---

## PR security drift gate

### Verdict semantics

| Verdict | Severity | Meaning |
|---|---|---|
| `new_unauthenticated_route` | block | a new entry has no declarative or middleware auth coverage |
| `auth_regression` | block | a previously protected endpoint lost its auth |
| `auth_config_regression` | block | security configuration became looser (e.g. a rule removed / changed to permitAll) |
| `guard_removed` | block | a guard on the endpoint / call path was removed |
| `dangerous_sink_added` | block | a new path reaches a dangerous sink (strict mode includes covered endpoints) |
| `new_route_covered` | info | new entry, already covered |
| `guard_added` | info | a guard was added (positive change) |
| `new_sink_candidate` | info | a new candidate sink (not confirmed exploitable) |

### Waivers and strict mode

```jsonc
// .ctx-audit/gate-allow.json
{
  "rules": [
    { "kind": "new_unauthenticated_route", "route": "/api/share/**", "reason": "public share endpoint by design" }
  ]
}
```

```bash
ctx-audit gate --base A --head B --allow .ctx-audit/gate-allow.json   # waived -> exit code 0
ctx-audit gate --base A --head B --strict-sinks                       # also block dangerous sinks on covered endpoints
ctx-audit gate --base A --head B --strict-annotations                 # also block method-level annotation regressions / missing annotation consumer (default warn)
ctx-audit gate --base A --head B --strict-ui                          # also block new or tier-raised structural XSS / URL-binding evidence (default warn)
```

### Waiver generator (first-time onboarding)

```bash
# observe results -> gate-allow.json draft (route-level candidates only; dangerous classes are only counted, never auto-waived)
ctx-audit gate --git . --base <base> --head <head> \
  --no-fail-on-block --suggest-waivers .ctx-audit/gate-allow.waivers.json
```

### Aggregate report (CI artifact)

```bash
ctx-audit report --from .ctx-audit/gate-artifacts -o md    # runs / block rate / type distribution / top routes / latency
ctx-audit report --from .ctx-audit/gate-artifacts -o json  # machine-readable gate-report/v1
```

---

## MCP surface

Default: **28 high-level tools + 3 base tools (`read_file` / `list_files` / `finish_analysis`, 31 in total; read-only mode 29)**. The legacy fine-grained surface (7 tools: project index / symbol jump / call hierarchy / dataflow / incremental status / baseline) needs `--legacy-tools` or `CTX_AUDIT_LEGACY_TOOLS=1`. Every response uses the same envelope: `data` + `provenance` + `uncertainty`. Under the DSH plugin the default is `readOnly: true`, publishing 29 read-only tools natively; `legacyTools: false` excludes the 7 legacy fine-grained tools by default.

### Read-only mode

`ctx-audit mcp --read-only` does not register the two write tools (`report_finding` / `finish_analysis`), which suits an unattended agent session: the agent can gather evidence but cannot record findings or close an analysis.

### Tool list

| Tool | Purpose |
|---|---|
| `get_project_routes` | project endpoint table (with coverage labels and provenance) |
| `template_sinks` | template / front-end sink surface (.vue/.html/.tsx etc.; lightweight template parsing, reports only unescaped interpolation for XSS) |
| `authz_candidates` | privilege-escalation / IDOR clues (path param × fetch-by-id × missing ownership clue; heuristic, evidence only) |
| `drift_signals` | candidate-chain signal diff between two source trees (removed / introduced / persisting) |
| `scan_code` | rule / taint / cross-file scan (mode: rules/taint/deep); reports `total`/`after_severity_filter`/`returned`/`truncated` plus preview limits `preview_limit`/`previewed`; if the 64KB payload budget trims it further, `truncated_by_budget`/`items_removed_by_key` tell how many findings were dropped |
| `coverage_summary` | coverage summary (ratio, uncovered list, caveats, blindness) |
| `coverage_triage` | risk-ranked review worklist |
| `explain_route` | single-route verdict + `--assert` falsifiability |
| `assert_verdict` | coverage-verdict assertion (CI / scripted re-check) |
| `slice_backward` | backward slice |
| `get_sanitizer_guards` | guard identification |
| `get_framework_context` | framework / middleware context |
| `candidate_chains` | candidate chain list |
| `chain_dossier` | single-chain dossier (includes the `payload` verdict) |
| `assert_chain_step` | chain-step falsification (CLI counterpart: `chain --id <ID> --assert-step <N>`) |
| `pr_drift_gate` | PR drift verdict (base/head; optional `light` `strict_sinks` `strict_annotations` `strict_ui` `reviewed_profile` `reviewed_block`; no review evaluation by default) |
| `can_reach` | reachability between two points (path + uncertainty) |
| `slice_between` | on-demand slice along the path |
| `harness_skeleton` | route / params / guards / curl / MockMvc skeleton |
| `trace_params` | intra-procedural mini-SSA (argument binding + implicit sinks) |
| `payload_viability` | payload survival walk (four evidence tiers) |
| `verify_payload` | opt-in dynamic verification (off by default; whitelisted fixtures) |
| `audit_brief` | one-shot audit brief: triage queue + top dossiers + payload tiers (bounded) |
| `trace_vulnerability_chain` | SOP-level trace: dossier + payload tier + SSA + minimal slice + next actions |
| **`audit_workflow`** | **run the five-stage SOP and return evidence with stable ids** |
| **`autopilot`** | **budgeted loop: workflow → rank → dynamic verification → PoC → conclusion** |
| **`poc_package`** | **package one chain into a deliverable artifact (Mermaid + remediation)** |
| `report_finding` | result write-back for agent workflows (not registered in read-only mode; no CLI counterpart) |
| `read_file` | read a file by range (base tool; no CLI counterpart) |
| `list_files` | list files and subdirectories in a directory (base tool; no CLI counterpart) |
| `finish_analysis` | close the analysis (base tool; not registered in read-only mode; no CLI counterpart) |

### Connection example

```jsonc
// DSH / Claude Code and other MCP clients
{
  "mcpServers": {
    "ctx-audit": {
      "command": "/path/to/ctx-audit",
      "args": ["mcp", "--read-only"],
      "cwd": "/path/to/project"
    }
  }
}
```

With a raw MCP client (e.g. Claude Code), tools accept an optional `project_path` to override the index root. **Through the DSH plugin** that parameter is hidden from the model and bound by the host to the directory selected for the conversation (see Quick start and the plugin README).

---

## CLI vs MCP surface

| Surface | Entry | Scope |
|---|---|---|
| **CLI (27 subcommands)** | `ctx-audit --help`, `ctx-audit <CMD> --help` | Full human/CI control plane: engine facts, triage, chain/dossier/step assertion, gate, review helpers, opt-in verify; stateless per call |
| **MCP (31 full / 29 read-only)** | `ctx-audit mcp [--read-only]`, DSH audit preset | Agent-facing evidence protocol (uniform `data+provenance+uncertainty` envelope); DSH bridges it as native tools only after manual connect (29 read-only tools) |
| **DSH `/ctx-audit` command** | audit preset session | Plugin lifecycle/wiring: `status | connect | disconnect | workspace [path] | tools [query] | call <tool> [jsonArgs] | help`; **does not run CLI subcommands**; `call` uses the same MCP tool surface |

- **MCP high-level tools with a CLI counterpart (examples)**: `coverage_summary`/`coverage_triage` ↔ `audit`/`triage`; `get_project_routes` ↔ `diff-routes`; `explain_route`/`assert_verdict` ↔ `explain-route`; `candidate_chains`/`chain_dossier` ↔ `chain --list`/`--id`; `assert_chain_step` ↔ `chain --assert-step`; `pr_drift_gate` ↔ `gate`; `can_reach`/`slice_between` ↔ `probe`; `payload_viability` ↔ `payload viability`; `verify_payload` ↔ `verify`; `audit_workflow`/`autopilot`/`poc_package` ↔ `workflow`/`autopilot`/`poc`; `scan_code` ↔ `scan`; `template_sinks`/`authz_candidates`/`drift_signals` ↔ `ui`/`authz`/`drift-signals`.
- **MCP-only (no CLI counterpart) — agent primitives**: `read_file`, `list_files`, `slice_backward`, `get_sanitizer_guards`, `get_framework_context`, `trace_params`, `harness_skeleton`, `audit_brief`, `trace_vulnerability_chain`, `finish_analysis`, `report_finding`; plus stateful audit-session/investigation/plan tools (`start_audit_session`, `start_investigation`, `log_investigation_step`, `conclude_investigation`, `conclude_audit_session`, `audit_plan`, `audit_finalize_report`). Use MCP (or the Rust library) for these; the CLI does not pretend to have them.
- **`completion <SHELL>`**: placeholder hint only (no `clap_complete` generator bundled; `--completion <SHELL>` is not supported); `--help` is clap-generated with a Chinese root positioning summary.

---

## No standalone Web console

Independent `console/` app, shared API, Vue sources, dependencies, state and screenshots were removed from the repository. The only CTX-Audit UI inside DSH is the plugin-native **Settings → CTX-Audit** (manual Connect/Disconnect, editable global workspace and executable path, tool list, bilingual) and in-session tool cards; no composer target picker, no DSH centre page/sidebar/iframe, no second Web UI.

---

## Remote deployment (DSH web + nginx, optional)

The built-in `dsh --profile web` serves the browser UI; **never expose an unauthenticated DSH port to the public internet**. Recommended shape:

```text
browser ──HTTPS/HTTP──▶ nginx (Basic Auth) ──▶ 127.0.0.1:3080 dsh --profile web (own token login)
```

1. Install Node **24.22.3+** and DSH **0.3.0-rc.4** (`npm i -g @deepseek-ai/dsh@0.3.0-rc.4`), install this repo's `dsh-ctx-audit/` into the `web` profile with `harness/bin/install-dsh-plugin.sh`, and verify with `dsh --profile web --dump-config` (`ctx-audit`, `preset-ctx-audit`).
2. Bind DSH to loopback only and declare the public URL plus explicit trusted hosts:
   `DSH_HOME=$HOME/.dsh CTX_AUDIT_BIN=<abs ctx-audit> dsh --profile web --host 127.0.0.1 --port 3080 --no-open --public-url http://<public-host> --trusted-host <public-host> --trusted-host localhost --trusted-host 127.0.0.1`
   DSH prints a login URL containing `?token=…`; the token changes on restart (read the startup log).
3. Put nginx on 80/443 with `auth_basic` (the htpasswd file must be readable by the worker user, e.g. `root:www-data 0640`), reverse-proxying `http://127.0.0.1:3080` with `Host`/`X-Forwarded-*`/`Upgrade`/`Connection` headers, buffering off and long read timeouts for WebSocket. Minimal snippet:

```nginx
server {
  listen 80; server_name your-host;
  auth_basic "CTX-Audit DSH"; auth_basic_user_file /etc/nginx/.htpasswd_ctx;
  location / {
    proxy_pass http://127.0.0.1:3080; proxy_http_version 1.1;
    proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";
    proxy_buffering off; proxy_read_timeout 3600s;
  }
}
```
4. Browser passes nginx Basic Auth first, then the DSH login URL/token exchanges a session cookie. No credentials at nginx → **401**; wrong Basic Auth → 401; valid Basic Auth + token → 200 page.
5. **Connect the engine**: Settings → CTX-Audit → save the global workspace and `ctx-audit` executable path → click Connect (or `/ctx-audit connect`). Expect `connected:true`, `toolCount:29`, matching `engine.version`; `GET /ctx-audit/api/status` returns `connected:true`.
6. **Ops caveat**: an engine binary under an ephemeral directory (e.g. `/dev/shm/...`) disappears on reboot — copy it to persistent disk and update `enginePath` in Settings. Auto-start of the DSH process/nginx behind the proxy depends on your systemd/container setup; README does not assume it restarts itself.

---
## Measured results

> All numbers come from reproducible benchmarks; evaluation scripts and corpora live in a private evaluation set, and the tables below are the public summary.

### Gate

| Item | Result |
|---|---|
| Seeded PR scenarios (block/pass/strict/waiver, 14) | **7/7 blocks, 0/7 false positives** |
| Real CVE fix PR replay (5) | **0/5 false positives** |
| Real repository history (68 runs) | 6 blocks (8.8%), all explainable/waivable |
| Latency | 590-file repo **772 ms**; 3357-file repo light steady state **2.82 s wall** (base cache), warm 4 ms |
| Light/heavy verdicts | identical |
| Quick external observation (3 public app repos, 60 PRs + 43 existing PRs) | **0 blocks** on public repos; **4 blocked runs / 14 verdicts** (all explainable/waivable) on existing corpora; 3.9% total block rate; **43–79 ms** per check |

### Facts and payload verdicts

| Item | Result |
|---|---|
| Endpoint auth verdicts (historical corpus) | 398 records, **0 false-safe** |
| Candidate/probe consistency | **120/128 = 93.75%** (candidates are validated against the probe report, so this is a constructive consistency figure, **not a recall metric**; the old 128/128 figure is retired) |
| Payload viability, fixture corpus (10 chains) | **10/10**, zero false shown |
| Payload viability, real repository chains (10) | **9/10 = 90%**, zero false flows (one 12-hop chain still lost) |
| Dead-chain pruning (8 guarded chains + 5 real chains) | **13/13 = 100%** |
| Determinism | five runs produce identical payload JSON (sha256) |
| Opt-in dynamic verification (Python / Node / Java fixtures) | **12/12 + 5/5 + 11/11** (`payload_verified` / `verified_killed`) |
| Cached probe latency | `can_reach` **15 ms**, `payload_viability` **39 ms** |

### Workflow and autopilot

| Item | Result |
|---|---|
| Five-stage workflow (mid-size repo) | **13.1 s**, 18 evidence entries, every `--stop-after` prefix returns the expected stage count |
| Workflow determinism | two runs hash identically once wall-clock fields are excluded |
| Autopilot (fixtures, budget 3) | `has_verified_payload`: **1 verified / 2 killed / 3 packaged** |
| Autopilot determinism | same input, same conclusion on a repeat run |

### DSH native plugin (local validation)

| 项目 | 结果 |
|---|---|
| New plugin unit/integration tests (`dsh-ctx-audit`, Windows Node v24 / 2026-12-31 this revision) | **47/47 pass, 0 fail, 0 skipped** — no startup discovery/spawn; explicit connect/disconnect; editable persisted global workspace/engine path and allowedRoots; Settings-only bilingual UI with no picker/scope APIs; strict metadata; fake-engine real-spawn e2e with workspace switch/disconnect/manual reconnect. |
| Real DSH Config schema check (`dsh-ctx-audit/scripts/verify-schema.mjs`) | **31 rows checked: 26 ok, 5 skipped, 0 failed** |
| Real DSH 0.3.0-rc.4 isolated scope verification (temporary `DSH_HOME` + fake engine) | Live standard-preset Agent: 33 tools, no CTX; audit-preset Agent: 56 tools with 29 `mcp__ctxaudit__*`; root `ctx.tools`: only 4 built-in `team_task_*`; scope API `available:true` only for audit preset. |
| Real Linux test machine re-verification (2027-01-01, manual-connect revision) | **Passed** with real DSH 0.3.0-rc.4 + real ctx-audit 0.3.0: default disconnected/0 tools/no engine child; manual POST connect yields 29 read-only tools and real engine child; audit/child scopes gain 29 CTX tools only after connect; read_file markers change with global workspace (fixture→targetA→targetB) and both parent/child use it; settings change disconnects to zero tools with no auto reconnect; saved targetB persists across restart still disconnected without child; manual connect restores 29 tools. Temp DSH/node/probe removed, live Windows DSH untouched. |
| Isolated install check (temporary `DSH_HOME`, live profile untouched) | Installer succeeds; `dsh --profile web --dump-config` confirms `ctx-audit` and `preset-ctx-audit`, with no `ctx-audit-mcp` row and no registry override |
| Real Rust engine in Linux environment (2027-01-02) | **Verified**: real DSH 0.3.0-rc.4 + real ctx-audit 0.3.0 through nginx Basic Auth + DSH token: no/wrong credentials 401, valid Basic Auth + token gives 200 page; manual connect gives `connected:true`, `toolCount:29`, real `ctx-audit mcp --read-only` child process, workspace switch/persistence/restart behave as designed. Plugin unit tests: **47/47 pass**. |

### v0.3.0 release regression (summary)

| Item | Result |
|---|---|
| Build & tests | `cargo test -p ctx-audit-tools --lib` **323 passed / 0 failed**; `cargo test --workspace --release --offline --locked` **797 passed / 0 failed / 1 ignored**; release build **BUILD_EXIT=0** (4m02s), `ctx-audit --version` → `ctx-audit 0.3.0` |
| CLI help & subcommands | `ctx-audit --help` lists 27 top-level subcommands with descriptions; root `about/long_about` states positioning and MCP boundary; `completion` is an honest placeholder; `verify --archetype`/`triage --limit` descriptions corrected |
| `chain --assert-step` | On a real chain step1: `line_present` pass=true rc0; `line_absent` rc1; out-of-range step rc1; `-o md` rc0; step=0 / invalid `--expect` / missing `--id` rc2; never changes tier/confirmed |
| `first_screen` | Tests cover clustering/layers/folding invariants/ID alignment/mirror rows/determinism; mechanical golden p2g guard **225 checks / 0 failed** (byte/structure snapshot, not a human gold set); default `leads` ordering/tier/truth unchanged |
| Human/dynamic review | Local test-box review records (not in product repo) verified in `chain/triage/gate/truth`: accept/reject/no-record/cold/warm cache/`--reviewed-profile`/`--reviewed-block`; `dynamic_verified` is true only when a whitelisted local fixture run reaches `payload_verified` with matching digest; no new dynamic test against a real target |

---

## Boundaries

1. **Name-level graph**: no type/alias resolution; `reachable=true` means "topologically possible".
2. **Heuristic guards**: guard attribution is function-body/token based; middleware execution order is not modelled.
3. **`taint_lost` is not "not exploitable"**: it only means the entry parameters do not reach the sink; other entries may exist.
4. **Payload verdicts are static**: `payload_may_survive` is not "exploitable"; `payload_verified` requires opt-in dynamic verification and whitelisted fixtures only.
5. **Dynamic verification is not a sandbox**: only injected dependencies are faked; never point it at production code.
6. **Java dynamic verification only handles self-contained fixtures**: real controllers depend on sibling modules, and without a module-level classpath the verifier reports `compile_failed`.
7. **Candidate chains may include test files**: dangerous calls in test code are recognised as sinks and need filtering by `min_role`.
8. **Not a general vulnerability finder**: the fact layer serves LLM and human judgement; generic injection discovery is limited and explicitly downgraded to an evidence layer.
9. **No external CI pilot data yet**: real-repository observations come from internal validation runs; Next.js app-router endpoints are not enumerated yet (one pilot repo showed 0 routes, which must not be read as safe).
10. **`confirmed_by_engine` is not guaranteed to be > 0**: strict confirmed criteria are never relaxed; heuristic/template/candidate chains are never called confirmed. Human `reviewed_confirmed`, whitelisted-local-fixture `dynamic_verified` and AI first-pass annotation are not engine proof or vulnerability confirmation; the reviewer field is declarative, not authenticated.
11. **`reviewed_profile` is opt-in**: default triage/truth/gate outputs do not contain it; enabling only changes review-chain P1 display/independent verdicts/independent truth coverage, never `evidence.tier`/`confirmed_by_engine`/legacy truth metrics. Under a `--limit` window, promoting review chains changes window composition (distinct/precision may change) and must be read separately from the default run.
12. **`first_screen` is an additive display view**: it does not change original `leads` order/ids/priority or truth-eval inputs, does not switch the default legacy leads ordering, and `focus`/`evidence_strength`/`heuristic_risk` are reading-order hints, not confirmation or new criteria. Tests cover mechanical golden/invariants (byte/structure, not a human gold set); there is no double-blind human or independent holdout truth (AI first-pass annotation is not human, not blind; do not claim human accuracy).
13. **Template dataflow / DataTable / annotation SQL remain heuristic**: `template-dataflow/v1`, `datatable_row` and `@Select/@Insert/@Update` fallback are text/lightweight structural parsing and do not prove render ownership, field-assignment control or runtime parameter binding; annotation SQL is currently unit-fixture only with zero matches in real samples; unresolved fields carry `reason`, no column/route is invented.
14. **Agent-only MCP tools have no CLI entry**: `read_file`/`list_files`/`slice_backward`/`trace_params`/`harness_skeleton`/`audit_brief`/`trace_vulnerability_chain`/`get_sanitizer_guards`/`get_framework_context`/`finish_analysis`/`report_finding` and stateful session tools are MCP-only (or call the Rust library); `completion <SHELL>` is a placeholder hint and does not generate scripts.
15. **Performance and external validation**: performance was not an optimisation target in this release; real-world timing depends on target limits; no external-team long-term usage/false-positive statistics exist.

---

## Architecture

```
cli/      CLI (ctx-audit): 27 subcommands (gate / chain [--assert-step] / chain-review / triage / probe / payload / verify / explain-route / workflow / autopilot / poc / mcp ...)
core/     base analysis engine (AST, rules, indexing, diff)
daemon/   resident daemon and incremental cache
tools/    high-level code-intelligence tool surface (MCP; 31 tools / 29 read-only); code_intel_tools/{triage,triage_first_screen,ui_sinks,template_dataflow,template_chain,chain_confirmation,interproc,gate,verify,workflow,poc,autopilot,...}
scripts/  reproducible bench/guards: triage_first_screen_bench.cjs / triage_first_screen_golden_guard.cjs / triage_phase0_annotation.cjs
dsh-ctx-audit/   independent DSH-native adaptation plugin package (@local/dsh-ctx-audit, 0.3.0)
  lib/index.js       host: manual-connect engine, ctxAuditHost service, tool generations, write policy, owner-only HTTP API, disposal (no startup discovery/connect)
  lib/audit-tools.js preset-scoped companion: tools, /ctx-audit, skill and prompt only in the preset scope
  lib/hub.js         immutable tool-generation publish/subscribe
  lib/engine.js      ctx-audit discovery + MCP stdio NDJSON session + cwd-scoped engine pool
  lib/tool-bridge.js JSON Schema → DSH parameter/output DSL conversion, presentation meta, result cap
  lib/scope.js       path normalization and allowedRoots containment
  lib/client.js      Settings manual Connect/Disconnect and editable global workspace/cards; no composer target picker
  skills/ctx-audit-auditor/SKILL.md   bundled runtime-registered auditor skill
  presets/ctx-audit.patch.yml  audit preset (native tools, no duplicate MCP row)
  tests/, scripts/   47 tests; real DSH schema + runtime link scripts
harness/
  bin/pipeline.sh          one-command audit pipeline
  bin/install-dsh-plugin.sh  installs dsh-ctx-audit into an existing DSH profile and checks composition
  bin/cve-replay.sh        7-CVE replay benchmark
```

---

## Development

```bash
cargo build --release
cargo test --workspace --release --offline --locked   # currently 797 passed / 0 failed / 1 ignored (doc-test example ignored)
cargo test -p ctx-audit-tools --lib                   # currently 323 passed
cargo fmt
cargo clippy --workspace -- -D warnings               # advisory; currently blocked by existing deepaudit-core clippy::eq_op (trimmed == "]"); legacy warnings not cleaned

# standalone DSH plugin (inside dsh-ctx-audit/; Node >=22 for tests, real DSH 0.3.0-rc.4 + Node 24.22.3+ for runtime)
cd dsh-ctx-audit && npm test                          # node --test tests/*.test.js: 47 tests
node scripts/verify-schema.mjs --dsh <path to @deepseek-ai/dsh>
```

Unit and integration tests cover the tool surface, auth coverage, middleware modelling, dossiers, the gate, SSA, payload viability, all three dynamic verifiers, the workflow, autopilot, PoC packaging, template dataflow/annotation SQL, first-screen clustering/layers and guards, and human/dynamic review records with independent reviewed profiles. The plugin suite covers manual Connect/Disconnect, global workspace/enginePath, write guard, owner-only API, client components and real spawning. `scripts/triage_first_screen_*` provides repeatable benchmarks and versioned mechanical snapshots (bytes/structure, not a human gold set). Private evaluation sets (not in the repository) hold seeded PR scenarios, real-repository chains, dead-chain labels, dynamic-verification fixtures and human/AI first-pass annotations.

---

## License

Apache-2.0, see [LICENSE](LICENSE).
