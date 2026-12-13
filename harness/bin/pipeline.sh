#!/usr/bin/env bash
# pipeline.sh — 一次审计流水线（覆盖率 → 候选链 → 模板 → 越权 → 规则 → 闸门 → 历史 → 版本归因 → 汇总）
#
# 用法:
#   CTX_AUDIT_BIN=/path/to/ctx-audit bash harness/bin/pipeline.sh <REPO> \
#       [--base REF --head REF] [--out DIR] [--min-tier structural] [--with-history] \
#       [--skip-scan] [--skip-ui] [--skip-authz] [--no-fail-on-block]
#
# 退出码: 0=全部阶段执行完成; 2=gate 阻断（可用 --no-fail-on-block 关闭）; 3=前置条件失败
set -uo pipefail

BIN="${CTX_AUDIT_BIN:-ctx-audit}"
REPO="${1:-}"
[[ -n "$REPO" ]] || { echo "usage: pipeline.sh <REPO> [--base REF --head REF] [--out DIR]" >&2; exit 3; }
shift || true
BASE=""
HEAD=""; OUT=".ctx-audit/pipeline"; MIN_TIER="structural"; WITH_HISTORY=0; SKIP_SCAN=0; SKIP_UI=0; SKIP_AUTHZ=0; FAIL_ON_BLOCK=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --base) BASE="$2"; shift 2 ;;
    --head) HEAD="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --min-tier) MIN_TIER="$2"; shift 2 ;;
    --with-history) WITH_HISTORY=1; shift ;;
    --skip-scan) SKIP_SCAN=1; shift ;;
    --skip-ui) SKIP_UI=1; shift ;;
    --skip-authz) SKIP_AUTHZ=1; shift ;;
    --no-fail-on-block) FAIL_ON_BLOCK=0; shift ;;
    *) echo "unknown arg: $1" >&2; exit 3 ;;
  esac
done

command -v "$BIN" >/dev/null 2>&1 || { echo "missing binary: $BIN" >&2; exit 3; }
[[ -d "$REPO" ]] || { echo "not a directory: $REPO" >&2; exit 3; }
command -v python3 >/dev/null 2>&1 || { echo "missing python3" >&2; exit 3; }
# 对比模式前置校验：ref 必须真实存在，避免 gate/drift 静默失败。
if [[ -n "$BASE" || -n "$HEAD" ]]; then
  git -C "$REPO" rev-parse --verify --quiet "$BASE^{commit}" >/dev/null || { echo "invalid --base ref: $BASE" >&2; exit 3; }
  git -C "$REPO" rev-parse --verify --quiet "$HEAD^{commit}" >/dev/null || { echo "invalid --head ref: $HEAD" >&2; exit 3; }
fi
mkdir -p "$OUT"; OUT_ABS="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

run_stage() {
  local name="$1"; shift
  local start; start=$(date +%s)
  echo "==> $name"
  "$@" > "$OUT_ABS/$name.out" 2> "$OUT_ABS/$name.err"
  local rc=$?
  local dur=$(( $(date +%s) - start ))
  echo "$rc $dur" > "$OUT_ABS/$name.rc"
  if [[ $rc -ne 0 ]]; then echo "    exit=$rc (see $name.err)"; else echo "    ok ${dur}s"; fi
  return $rc
}

# 1) 覆盖率摘要
run_stage coverage "$BIN" audit "$REPO" -o json --limit 5 || true
# 2) 候选链（证据分层过滤）
run_stage chains "$BIN" chain "$REPO" --list --limit 200 --min-tier "$MIN_TIER" -o json || true
# 3) 模板/前端 sink
if [[ $SKIP_UI -eq 0 ]]; then run_stage ui "$BIN" ui "$REPO" --limit 0 -o json || true; fi
# 4) 越权/IDOR 证据
if [[ $SKIP_AUTHZ -eq 0 ]]; then run_stage authz "$BIN" authz "$REPO" --limit 0 -o json || true; fi
# 5) 规则/污点扫描
if [[ $SKIP_SCAN -eq 0 ]]; then
  echo "==> scan"
  "$BIN" scan "$REPO" --taint > "$OUT_ABS/scan.txt" 2> "$OUT_ABS/scan.err"; echo "$? 0" > "$OUT_ABS/scan.rc"
fi
# 6) PR 漂移闸门（git refs）
if [[ -n "$BASE" && -n "$HEAD" ]]; then
  echo "==> gate ($BASE..$HEAD)"
  "$BIN" gate --git "$REPO" --base "$BASE" --head "$HEAD" -o json > "$OUT_ABS/gate.json" 2> "$OUT_ABS/gate.err"
  GATE_RC=$?; echo "$GATE_RC 0" > "$OUT_ABS/gate.rc"
  echo "    gate exit=$GATE_RC"
# 7) 历史窗口挖掘
  if [[ $WITH_HISTORY -eq 1 ]]; then
    echo "==> history"
    CTX_AUDIT_BIN="$BIN" bash "$(dirname "$0")/audit-history.sh" "$REPO" --max-windows 4 --out .ctx-audit/history > "$OUT_ABS/history.log" 2>&1 || true
    node "$(dirname "$0")/history-digest.mjs" "$REPO/.ctx-audit/history" . >> "$OUT_ABS/history.log" 2>&1 || true
  fi
# 8) 版本归因（drift-signals，需两棵树）
  echo "==> drift"; mkdir -p "$WORK/base" "$WORK/head"
  git -C "$REPO" archive "$BASE" | tar -x -C "$WORK/base" 2>/dev/null
  git -C "$REPO" archive "$HEAD" | tar -x -C "$WORK/head" 2>/dev/null
  "$BIN" drift-signals "$WORK/base" "$WORK/head" -o json > "$OUT_ABS/drift.json" 2> "$OUT_ABS/drift.err"; echo "$? 0" > "$OUT_ABS/drift.rc"
fi

# 9) 汇总
python3 - "$OUT_ABS" "$REPO" "$BASE" "$HEAD" <<'PY'
import json, os, sys
out, repo, base, head = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def load(name):
    try:
        return json.load(open(os.path.join(out, name), encoding="utf-8"))
    except Exception:
        return {}

def rc(name):
    try:
        return int(open(os.path.join(out, name + ".rc"), encoding="utf-8").read().split()[0])
    except Exception:
        return None

au, ch, ui, az, gt, dr = load("coverage.out"), load("chains.out"), load("ui.out"), load("authz.out"), load("gate.json"), load("drift.json")
scan_hits = 0
try:
    import re
    for line in open(os.path.join(out, "scan.txt"), errors="replace"):
        if re.search(r"\[(?:critical|high|medium|low|info)\]\s+.+\s+at\s+", line):
            scan_hits += 1
except FileNotFoundError:
    pass
chains = (ch.get("chains") or [])
tiers = {}
for c in chains:
    t = (c.get("evidence") or {}).get("tier", "?")
    tiers[t] = tiers.get(t, 0) + 1
cov = au.get("coverage") or {}
summary = {
    "schema": "pipeline-report/v1",
    "repo": repo, "base": base or None, "head": head or None,
    "stages": {
        "coverage": {"exit": rc("coverage"), "files": au.get("files_indexed"), "routes": cov.get("method_routes")},
        "chains": {"exit": rc("chains"), "candidates": len(chains), "tiers": tiers, "funnel": ch.get("funnel")},
        "ui": {"exit": rc("ui"), "candidates": ui.get("candidates"), "tiers": ui.get("by_tier")},
        "authz": {"exit": rc("authz"), "candidates": az.get("candidates")},
        "scan": {"exit": rc("scan"), "hits": scan_hits},
        "gate": {
            "exit": rc("gate"),
            "blocks": sum(1 for v in (gt.get("verdicts") or []) if v.get("severity") == "block") if isinstance(gt, dict) else None,
            "block_kinds": sorted({v.get("kind") for v in (gt.get("verdicts") or []) if v.get("severity") == "block"}),
            "block_routes": [v.get("route") for v in (gt.get("verdicts") or []) if v.get("severity") == "block"][:10],
        },
        "drift": {"exit": rc("drift"), "counts": (dr.get("counts") or {}), "by_kind": (dr.get("by_kind") or {})},
    },
}
open(os.path.join(out, "report.json"), "w", encoding="utf-8").write(json.dumps(summary, ensure_ascii=False, indent=2))
lines = ["# 审计流水线报告", "", "- 仓库: " + repo]
if base: lines.append("- 对比: " + base + " .. " + head)
lines += ["", "| 阶段 | 结果 |", "|---|---|"]
s = summary["stages"]
lines.append("| coverage | files=%s routes=%s |" % (s["coverage"]["files"], s["coverage"]["routes"]))
lines.append("| chains | %s (structural=%s) |" % (s["chains"]["candidates"], s["chains"]["tiers"].get("structural", 0)))
lines.append("| ui | %s |" % s["ui"]["candidates"])
lines.append("| authz | %s |" % s["authz"]["candidates"])
lines.append("| scan | %s hits |" % s["scan"]["hits"])
if base:
    lines.append("| gate | exit=%s blocks=%s |" % (s["gate"]["exit"], s["gate"]["blocks"]))
    lines.append("| drift | removed=%s introduced=%s persisting=%s |" % (s["drift"]["counts"].get("removed"), s["drift"]["counts"].get("introduced"), s["drift"]["counts"].get("persisting")))
open(os.path.join(out, "report.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("\n".join(lines))
PY

echo "report: $OUT_ABS/report.json / report.md"
if [[ -n "$BASE" && ${GATE_RC:-0} -eq 2 && $FAIL_ON_BLOCK -eq 1 ]]; then
  echo "gate blocked (exit 2)" >&2; exit 2
fi
exit 0
