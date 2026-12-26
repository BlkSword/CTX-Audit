> **⚠️ Version status: `0.x` (initial development line)**
>
> The public API is **not stable**: CLI commands, the MCP tool surface and output
> schemas may change within a minor release. Breaking changes bump `0.MINOR`
> only; fixes bump `0.MINOR.PATCH`. See [VERSIONING.md](VERSIONING.md).
> Pin the version you depend on and expect minor upgrades to need adaptation;
> validate in a test/staging environment before production.

# CTX-Audit

<div align="center">

**Deterministic code-security fact engine · PR drift gate · MCP surface for agents · audit console**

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
- [Audit console](#audit-console)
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
| **Console** | DSH plugin `@local/ctx-audit-web` | Sidebar entry **CTX-Audit**; center page embeds the built console SPA; read-only host endpoints and the console API |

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

### 10. Audit console

Provided by the DSH plugin `@local/ctx-audit-web`: sidebar entry **CTX-Audit**, center page embeds the console SPA (`/ctx-audit-console/`). View groups: **Audit** (relationship graph · coverage & triage · candidate chains ↔ payload tiers · evidence surfaces · audit sessions), **CI / PR** (drift gate ↔ reports), **Runtime** (settings · capability actions). Data comes from the plugin host half's read-only endpoints `/ctx-audit/api/*` and the shared console API `/ctx-audit-console/api`; there is no separate agent-runtime page.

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

### Audit agent (DSH plugin + skill + MCP)

When you want an agent that reads evidence and decides, install CTX-Audit as a **DSH plugin** into an existing DSH profile (default `web`). It brings the console, the auditor preset `CTX-Audit Auditor` (`ctx-audit`) and the MCP server row:

```bash
cargo build --release                        # engine
cd console && npm install && npm run build   # console SPA (writes console/dist)
cd .. && ./harness/bin/install-dsh-plugin.sh # install into a DSH profile; verifies all three rows enter the composition

# reopen DSH (web profile): new session -> preset CTX-Audit Auditor; sidebar CTX-Audit opens the console
CTX_AUDIT_MCP_CMD=/abs/path/to/ctx-audit dsh web --no-open
```

- **Preset `ctx-audit`**: audit persona (evidence first, hard rules, "use the whole machine") + the skill tool + MCP tools (`mcp --read-only`, 29 tools). Calls to `mcp__ctxaudit__*` render dedicated tool cards in the session.
- **Skill `ctx-audit-auditor`**: the installer copies it to `$DSH_HOME/skills/`; the persona's first action is to load it.
- **Standalone console** (without DSH): `cd console && CTX_AUDIT_BIN=/abs/ctx-audit node server/index.mjs` (default port 4317).

There is no separate agent-runtime page and no second host framework: engine, verdict layer (skill/preset) and console (plugin) are the three parts. See [harness/README.md](harness/README.md) and the [plugin README](harness/plugins/ctx-audit-web/README.md) for details.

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

Default: **28 high-level tools + 3 base tools (`read_file` / `list_files` / `finish_analysis`, 31 in total; read-only mode 29)**. The legacy fine-grained surface (7 tools: project index / symbol jump / call hierarchy / dataflow / incremental status / baseline) needs `--legacy-tools` or `CTX_AUDIT_LEGACY_TOOLS=1`. Every response uses the same envelope: `data` + `provenance` + `uncertainty`.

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

Every tool accepts an optional `project_path`, so one session can audit several repositories.

---

## Audit console

The console is served by the DSH plugin `@local/ctx-audit-web`: a sidebar entry **CTX-Audit** selects the center page, which embeds the built SPA at `/ctx-audit-console/`. The same build also runs standalone (`console/`, `node server/index.mjs`, default 4317), so one implementation has two mounts. Each audit project is one workspace.

### Views

Views are grouped by who opens them, and views that only re-slice the same data are tabs rather than peer entries:

| Group | Views |
|---|---|
| **Audit** | relationship graph · coverage and triage · candidate chains (↔ payload tiers) · evidence surfaces · audit sessions |
| **CI / PR** | drift gate (↔ reports) |
| **Runtime** | settings · capability actions |

![Workspaces](assets/console/workspaces.png)

![Overview](assets/console/overview.png)

![Coverage and triage](assets/console/coverage.png)

![Chains](assets/console/chains.png)

![Audit sessions](assets/console/sessions.png)

> Screenshots come from a synthetic example project (5 endpoints, 1 candidate chain) and predate the relationship-graph overview rename. They show the interface, not any real audit target.

### Where one-click audit stops

One-click audit runs the deterministic pipeline: five fixed, bounded, interruptible stages.

```
coverage → triage → chains → dossier → payload
```

It **produces evidence, not verdicts**:

| It does | It does not |
|---|---|
| Coverage, ranked triage list, candidate chains, chain dossier, payload tiers | Decide TP/FP — it reports tiers such as `payload_may_survive` |
| Give every fact a stable id (`EV-coverage-1`, `EV-payload-1`, …) | Call an LLM; no model is involved |
| Record each stage's limits and truncation explicitly | Verify dynamically (that needs `verify_payload` plus a runtime) |

A verdict is given by a person or an agent on top of the evidence — which is why the console counts engine evidence and verdicts separately.

### Evidence surfaces

The **evidence surfaces** view reads the engine's `ui` and `authz` surfaces (plus the CLI `pipeline.sh` report when present): template/front-end sinks such as `v-html` or unescaped interpolation, and path-param × fetch-by-id × missing-ownership clues. Both are heuristic evidence, never verdicts. The same capability is exposed in the MCP surface as `template_sinks` and `authz_candidates`; version diff signals are `drift_signals` / `drift-signals`.

### Audit sessions

- **one-click audit** — run the full SOP on the sessions page and store the result as a session;
- **ledger** — session count, evidence count, finding (verdict) count, done/failed;
- **evidence table** — every entry carries a stable id that an agent can cite;
- **multiple sessions** — a workspace keeps its audit history across restarts.

### Working directory semantics

"Where is the project" has these layers, all resolving to the same absolute path:

| Layer | Decided by |
|---|---|
| **Engine project root** | the **cwd of the `ctx-audit mcp` / CLI process** — there is no `--project` flag |
| **Per-tool project root** | the layer above, overridable per call via `project_path` (one MCP process can serve several projects) |
| **Console workspace** | the absolute path registered for it, normalised with `realpath` so one directory cannot be registered twice |
| **Plugin target** | the target selected in the plugin panel, constrained to the current root / workspace (out-of-root → 400) |

The chain:

```
workspace path → engine child process cwd → engine project root
```

Worth knowing:

- **relative paths resolve against the cwd, not the project root** — `-O report` lands under the cwd. The console therefore writes absolute paths under its own state directory (`-O <state>/analysis/<workspace>`), so **reading a project leaves nothing behind in it**;
- **large build directories in a workspace slow everything down**: the index has a file cap (default 20000), and crawling `target/` or `node_modules/` means parsing a lot of nothing before truncating;
- **the daemon matches projects by normalised absolute path**, so `./proj` and `/abs/proj` are the same project.

### Runtime: plugin and standalone

```bash
# standalone
cd console && ./scripts/start-console.ps1     # build + typecheck + tests + serve (add -Check for check-only)

# or inside DSH: install the plugin, then open the sidebar entry CTX-Audit
./harness/bin/install-dsh-plugin.sh
```

- **16 validated actions**: `audit` / `chains` / `chain-dossier` / `explain-route` / `payload` / `baseline` / `probe-reach` / `probe-slice` / `analyze` / `ui` / `authz` / `drift-signals` / `diff-routes` / `gate` / `scan` / `report`; arguments are shape-checked server-side and rejected with 400;
- **settings** are per workspace: engine (`maxToolBytes`, `indexMaxFiles`, `verifyDir`, `binary`) and console (`cacheTtlMs`, `runTimeoutMs`), wired to the engine calls and child-process timeout;
- **safety**: loopback only, no shell (argv spawn), bounded request body / output / duration, read-only analysis.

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

### Console

| Item | Result |
|---|---|
| Console unit tests (session store / action validation / loop guard) | **7/7 + 8/8 + 4/4** (Windows, 2026-12); the API test is POSIX-only and skipped here |
| Plugin schema check (`verify-ctx-audit-web.mjs`) | **34 rows checked: 26 ok, 8 skipped, 0 failed** |
| Plugin component probe (`probe-ctx-audit-web.mjs`) | **32 slots exercised, 2 components, no component threw** |
| Browser smoke script | shipped (`console/scripts/browser-smoke.mjs`, headless Chrome over CDP); no fresh result is claimed for this release |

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
cli/       CLI (ctx-audit): gate / chain / probe / explain-route / workflow / autopilot / poc / mcp ...
core/      base analysis engine (AST, rules, indexing, diff)
daemon/    resident daemon and incremental cache
tools/     high-level code-intelligence tool surface (MCP)
  code_intel_tools.rs      tool surface and envelope
  framework.rs/routes.rs   endpoint enumeration, auth coverage, middleware modelling
  chain.rs/chain_scan.rs   candidates, dossiers, falsification, fix deltas
  gate.rs                  PR drift verdicts
  ssa.rs                   mini-SSA (trace_params)
  ant.rs                   payload viability (payload_viability)
  verify.rs                opt-in dynamic verification (verify_payload)
  verify_java.rs           Java dynamic verification (stub injection + javac/java)
  probe.rs                 can_reach / slice_between
  harness.rs               verification skeleton
  workflow.rs              one-command audit workflow (five stages + evidence ids)
  autopilot.rs             budgeted decision loop
  poc.rs                   PoC packaging (Mermaid + remediation)
  ui_sinks.rs / authz.rs / drift.rs  evidence surfaces (template_sinks / authz_candidates / drift_signals)
  file_cache.rs            file/parse table caches
console/   audit console (Vue 3 + Element Plus + Vite SPA + zero-dependency Node API)
  server/api.mjs            shared API (standalone server and DSH plugin)
  server/sessions.mjs       audit session persistence and ledger
  server/actions.mjs        16 validated actions
  server/settings.mjs       per-workspace settings (engine budgets, console cache/timeout)
  scripts/browser-smoke.mjs headless browser smoke (CDP, no dependencies)
harness/   public harness: profiles, pipeline/benchmark scripts, skill, DSH plugin
  bin/install-dsh-plugin.sh installs the console plugin into an existing DSH profile
  plugins/ctx-audit-web/    @local/ctx-audit-web: browser half (sidebar entry + tool cards),
                            host half (/ctx-audit/api/* + /ctx-audit-console/*), preset ctx-audit
  skills/ctx-audit-auditor/ the v3 auditor skill
  scripts/check-surface-parity.mjs  cross-surface contract check
```

---

## Development

```bash
cargo build --release
cargo test --workspace
cargo fmt
cargo clippy --workspace -- -D warnings   # advisory, converging

# console
cd console
node --test tests/*.test.mjs   # session store, action validation, loop guard, API (POSIX)
node scripts/e2e.mjs            # end-to-end API checks
node scripts/browser-smoke.mjs  # headless browser smoke
```

Unit and integration tests cover the tool surface, auth coverage, middleware modelling, dossiers, the gate, SSA, payload viability, all three dynamic verifiers, the workflow, autopilot, PoC packaging and the session store. Private evaluation sets (not in the repository) hold seeded PR scenarios, real-repository chains, dead-chain labels and dynamic-verification fixtures.

---

## License

Apache-2.0, see [LICENSE](LICENSE).
