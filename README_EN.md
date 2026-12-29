> **⚠️ Version status: `0.x` (initial development line)**
>
> The public API is **not stable**: CLI commands, the MCP tool surface and output
> schemas may change within a minor release. Breaking changes bump `0.MINOR`
> only; fixes bump `0.MINOR.PATCH`. See [VERSIONING.md](VERSIONING.md).
> Pin the version you depend on and expect minor upgrades to need adaptation;
> validate in a test/staging environment before production.

# CTX-Audit

<div align="center">

**Deterministic code-security fact engine · PR drift gate · MCP surface for agents · DSH plugin (preset / tool cards)**

Answers four questions deterministically: **does this PR introduce security drift**, **which endpoints are authenticated**, **is the entry-to-sink path real**, **can a payload survive to the sink**.

It is not a general vulnerability scanner: candidates and facts are for LLM/human judgement; every result carries `provenance` and `uncertainty`.

[![Rust](https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square&logo=apache)](LICENSE)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-blue?style=flat-square)](.github/workflows/ci.yml)

[中文](README.md)

</div>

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
- [Measured results](#measured-results)
- [Boundaries](#boundaries)
- [Architecture](#architecture)
- [Development](#development)
- [License](#license)

---

## What it is

CTX-Audit is a **fact engine**, not a vulnerability scanner:

| It does | It does not |
|---|---|
| Enumerate endpoints and auth coverage (declarative + middleware) | Claim "there is a vulnerability here" |
| Diff base/head and emit PR drift verdicts | Full SAST / rule stacks |
| Build entry-to-sink reachability and chain dossiers | Execute target code (dynamic verification is opt-in only) |
| Walk payload state per hop (killed / may_survive / taint_lost) | Full type/alias-aware CPG dataflow |
| Emit reproducible curl/MockMvc skeletons | Auto-generate PoCs or attack targets |
| Chain a whole audit pass into a workflow with evidence ids | Replace human judgement |

**Design goals**: no build step, sub-second where possible, deterministic (identical output for identical input), every fact with provenance and uncertainty.

There are three current parts:

| Part | Entry point | Responsibility |
|---|---|---|
| **Engine** | `ctx-audit` CLI / `ctx-audit mcp` (31 tools full, 29 read-only) | Deterministic facts: routes/coverage, candidate chains/dossiers, payload tiers, evidence surfaces (template sinks, authz candidates, drift signals) |
| **Verdict layer** | `ctx-audit-auditor` skill (v3) + the `ctx-audit` auditor agent preset injected by DSH | Makes an agent gather evidence, judge and output structured JSON; the engine itself never judges |
| **DSH plugin** | standalone bundle `@local/dsh-ctx-audit` (`dsh-ctx-audit/`) | Discovers and launches the local engine over stdio and publishes its tools as native `ctx.tools` (29 read-only by default); adds the `ctx-audit` preset, bundled skill, `/ctx-audit`, Settings page, composer target picker, 31 tool cards and a short prompt section. There is no standalone console or DSH console page. |

---

## Capabilities

### 1. PR security drift gate

Looks only at what this change introduced: "does a previously protected path now run unprotected".

- **Blocking verdicts**: `new_unauthenticated_route`, `auth_regression`, `auth_config_regression`, `guard_removed`, `dangerous_sink_added`
- **Info verdicts**: `new_route_covered`, `guard_added`, `new_sink_candidate`
- Directory comparison and git-ref comparison (`--git <repo>`); exit code 2 on block
- Waivers (`--allow` / `<head>/.ctx-audit/gate-allow.json`), strict modes (`--strict-sinks` also blocks new dangerous sinks on covered endpoints; `--strict-annotations` also blocks method-level permission annotation regressions or an annotation whose consumer disappeared; `--strict-ui` also blocks new/raised structural XSS or URL-binding evidence in templates/front-end), snapshot cache (`--cache-dir`), light mode (`--light`)
- CI integration: workflow example + **composite one-step Action** (downloads the release binary, PR comment, artifact, required check); the PR comment leads with three lines "verdict / reason / evidence" and folds the detail table

### 2. Endpoint & auth coverage

- Declarative: Spring Security (`SecurityFilterChain`/`requestMatchers`), Sa-Token, Shiro, servlet filters, interceptors
- Middleware: Express `app.use([prefix,] authMw)`, Flask `before_request`, Next.js `middleware.ts` + `config.matcher`
- Coverage labels such as `covered_by_global_config` / `covered_by_middleware` / `permitted_by_global_config` / `no_global_match_found` / `coverage_unknown`, each pointing to the rule that produced it

### 3. Chains, dossiers, falsification

- Reverse reachability (sink → entry) plus weighting (construction / dataflow / payload hop / indirect call)
- **Candidates share the probe's yardstick**: every candidate is validated for reachability before it is emitted, so a chain the probe cannot confirm is never returned
- Dossiers (≤12KB): per-step line, symbol, guards, breakpoints, uncertainty, falsification commands; the chain's **payload verdict** is attached automatically
- `assert_chain_step` re-checks step by step whether "the chain is still in the source"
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

`dsh-ctx-audit/` is a standalone DSH package (`@local/dsh-ctx-audit`); there is no standalone `console/` app and no console page. The host plugin discovers and spawns the local `ctx-audit mcp` engine over stdio. **Only the scoped companion inside the optional audit preset registers the tool definitions** (`mcp__ctxaudit__*`, default 29 read-only) into its own DSH preset scope; ordinary sessions and other presets cannot see them. It adds:

- the opt-in `ctx-audit` audit preset (**CTX-Audit Auditor**) and its scoped companion (`@local/dsh-ctx-audit/audit-tools`): CTX tools, `/ctx-audit` (`status | reload | tools | target | call | help`), the bundled `ctx-audit-auditor` skill and a short prompt section — all registered in the preset's own scope only;
- **Settings → CTX-Audit** (engine status, reconnect, published tool list, preset-only and allowedRoots notices);
- a **preset-only composer target chip** showing explicit vs. inherited selection: per-conversation audit directory, quick picks, favorites, recent targets, directory browsing (metadata only), live path validation and follow-cwd / clear override (or `/ctx-audit target <path>`);
- **31 keyed specialized tool cards**: coverage/triage, routes, candidate chains/dossiers, PR drift gate, scan candidates, slices, file evidence, etc. receive bounded `presentationMeta` v2 summaries and expandable raw output; full English and Chinese dictionaries;
- **target resolution**: own explicit override → nearest explicit override on the `parentSession` lineage (subagents inherit) → own cwd → defaultTarget/workspace/allowedRoot fallbacks. Optional `allowedRoots` restricts every override and fallback; out-of-scope targets are rejected, never silently escaped.

It registers no `main` page, no `sidebar.panellist` entry, no iframe/SPA/static assets. The only HTTP routes are owner-only `/ctx-audit/api/*`: status, reload, scope read/set/clear, directory-metadata listing, favorites/recents preferences, and target validation.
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

When you want an agent that reads evidence and decides, install CTX-Audit as a **DSH native plugin** into an existing DSH profile (default `web`). It brings the opt-in auditor preset **CTX-Audit Auditor** (`ctx-audit`), with the `ctx-audit-auditor` skill and native `mcp__ctxaudit__*` tools (**29 read-only by default**) scoped inside that preset, plus 31 specialized tool cards:

```bash
cargo build --release                        # engine
./harness/bin/install-dsh-plugin.sh          # install @local/dsh-ctx-audit into the selected profile; never builds a console

# reopen DSH (web profile): new session -> preset CTX-Audit Auditor
# Settings -> CTX-Audit shows engine status; the composer target chip appears only in audit-preset sessions
```

- The host plugin **discovers** `ctx-audit` itself: `enginePath` → `CTX_AUDIT_MCP_CMD` / `CTX_AUDIT_BIN` → Cargo `target/{release,fast,debug}/ctx-audit(.exe)` under its workspace → PATH. It starts `ctx-audit mcp --read-only` (stdio JSON-RPC) and publishes immutable tool generations through the `ctxAuditHost` service. The audit-preset companion subscribes on its scoped `ctx.tools`; no second `dsh-mcp-client` row is mounted.
- **Targets are bound per conversation and inherited by descendants**: own explicit override → nearest parent override on the `parentSession` chain → conversation cwd → default/workspace/allowed-root fallback. The bridge starts/reuses an engine session in the effective directory and sets `project_path` itself (the model cannot see or control it). Optional `allowedRoots` limits override and fallback targets to the configured roots. Clear an override with `/ctx-audit target auto`. The picker supports quick picks, favorites/recents, directory metadata browsing, live validation and follow-cwd.
- **Default read-only**: the engine runs with `mcp --read-only` and `report_finding` / `finish_analysis` are not published: **29 read-only tools**. With `readOnly: false`, all 31 are published; `writeApproval` can be `off | dangerous | all`.
- The bundled **`ctx-audit-auditor` skill**, `/ctx-audit` command and prompt section are registered by the scoped companion inside the audit preset — no global skill or command exists. The preset persona's first action is to load the skill.
- Inside an audit-preset session: `/ctx-audit status` / `reload` / `tools` / `call <tool> [json]` / `help`. `/ctx-audit reload` rediscovers/reconnects the engine and replaces the scoped tool generation.
- No standalone Web console, no second host framework, no SPA build. See [harness/README.md](harness/README.md) and the [plugin README](dsh-ctx-audit/README.md) for details.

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

# 11) Human/dynamic review (chain-confirmation/v1): print a fill-in template; blank reviewer/basis/verdict is ignored
ctx-audit chain-review ./myproject --id <chain-id>
ctx-audit chain-review ./myproject --status

# 12) MCP server (stdio)
ctx-audit mcp
```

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
| `assert_chain_step` | chain-step falsification |
| `pr_drift_gate` | PR drift verdict (base/head; optional `light` `strict_sinks` `strict_annotations` `strict_ui`) |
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
| `report_finding` | result write-back for agent workflows (not registered in read-only mode) |
| `read_file` | read a file by range (base tool) |
| `list_files` | list files and subdirectories in a directory (base tool) |
| `finish_analysis` | close the analysis (base tool; not registered in read-only mode) |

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

## No standalone Web console

The standalone `console/` app, its shared API, Vue sources, dependencies, state and screenshots were removed from the repository. The only CTX-Audit UI inside DSH is the plugin-native **Settings → CTX-Audit** page, the composer **CTX-Audit target** chip and in-session tool cards; there is no DSH center page, sidebar entry, iframe or second Web UI. To inspect evidence or pick a project, use the DSH session and the plugin controls (`/ctx-audit status | tools | target`).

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
| New plugin unit/integration tests (`dsh-ctx-audit`, Windows Node v24 / 2026-12-29) | **54/54 pass, 0 fail, 0 skipped** — real DSH defineTool/preset checks, scoped companion unit, parent-session inheritance/allowedRoots, tool generations, favorites/recents, meta v2 specialized cards, full bilingual UI, fake-engine stdio e2e, host commands/write guard/HTTP auth/disposal, client probe. |
| Real DSH Config schema check (`dsh-ctx-audit/scripts/verify-schema.mjs`) | **31 rows checked: 26 ok, 5 skipped, 0 failed** |
| Real DSH 0.3.0-rc.4 isolated scope verification (temporary `DSH_HOME` + fake engine) | Live standard-preset Agent: 33 tools, no CTX; audit-preset Agent: 56 tools with 29 `mcp__ctxaudit__*`; root `ctx.tools`: only 4 built-in `team_task_*`; scope API `available:true` only for audit preset. |
| Isolated install check (temporary `DSH_HOME`, live profile untouched) | Installer succeeds; `dsh --profile web --dump-config` confirms `ctx-audit` and `preset-ctx-audit`, with no `ctx-audit-mcp` row and no registry override |
| 真实 Rust 引擎 | 当前环境无可用的已编译 `ctx-audit` 二进制；新插件的真实 spawn 端到端用编译的假引擎 MCP 服务器验证，**不是**真实 Rust 引擎测试 |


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

---

## Architecture

```
cli/      CLI (ctx-audit): gate / chain / probe / explain-route / workflow / autopilot / poc / mcp ...
core/     base analysis engine (AST, rules, indexing, diff)
daemon/   resident daemon and incremental cache
tools/    high-level code-intelligence tool surface (MCP; 31 tools / 29 read-only)
dsh-ctx-audit/   independent DSH-native adaptation plugin package (@local/dsh-ctx-audit)
  lib/index.js       host: engine discovery/start, ctxAuditHost service, tool generations, write policy, owner-only HTTP API, disposal
  lib/audit-tools.js preset-scoped companion: tools, /ctx-audit, skill and prompt only in the preset scope
  lib/hub.js         immutable tool-generation publish/subscribe
  lib/target.js      session override → parentSession inheritance → cwd → allowedRoots fallback
  lib/picker.js      favorites/recents persistence (bounded, serial, corruption-tolerant)
  lib/engine.js      ctx-audit discovery + MCP stdio NDJSON session + cwd-scoped engine pool
  lib/tool-bridge.js JSON Schema → DSH parameter/output DSL conversion, presentation meta, result cap
  lib/scope.js       per-conversation target directory store (existing directories only)
  lib/client.js      browser: Settings page, composer target chip, 31 tool.call.toolview cards
  skills/ctx-audit-auditor/SKILL.md   bundled runtime-registered auditor skill
  presets/ctx-audit.patch.yml  audit preset (native tools, no duplicate MCP row)
  tests/, scripts/   54 tests; real DSH schema + runtime link scripts
harness/
  bin/pipeline.sh          one-command audit pipeline
  bin/install-dsh-plugin.sh  installs dsh-ctx-audit into an existing DSH profile and checks composition
  bin/cve-replay.sh        7-CVE replay benchmark
```

---

## Development

```bash
cargo build --release
cargo test --workspace
cargo fmt
cargo clippy --workspace -- -D warnings   # advisory, converging

# standalone DSH plugin (inside dsh-ctx-audit/)
cd dsh-ctx-audit && npm test                 # node --test tests/*.test.js: 54 tests
node scripts/verify-schema.mjs --dsh <path to @deepseek-ai/dsh>
```

Unit and integration tests cover the tool surface, auth coverage, middleware modelling, dossiers, the gate, SSA, payload viability, all three dynamic verifiers, the workflow, autopilot and PoC packaging. The plugin suite covers engine discovery / stdio sessions, target isolation, write guard, HTTP authorization, client components and real spawning. Private evaluation sets (not in the repository) hold seeded PR scenarios, real-repository chains, dead-chain labels and dynamic-verification fixtures.

---

## License

Apache-2.0, see [LICENSE](LICENSE).
