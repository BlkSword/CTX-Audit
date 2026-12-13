#!/usr/bin/env bash
# audit-metric.sh — 修复 diff 回放的候选精度基线（scan 命中集合的增删）
#
# 用法: CTX_AUDIT_BIN=<bin> ./audit-metric.sh <repo> [--max-commits 10] [--out .ctx-audit/metric]
# 产出: <out>/pairs.ndjson（每次修复前后对比）、<out>/summary.json
set -uo pipefail

BIN="${CTX_AUDIT_BIN:-ctx-audit}"
REPO="${1:?usage: audit-metric.sh <repo> [--max-commits N] [--out DIR]}"
shift || true
MAX=10
OUT=".ctx-audit/metric"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --max-commits) MAX="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
command -v "$BIN" >/dev/null 2>&1 || { echo "missing binary: $BIN" >&2; exit 3; }
git -C "$REPO" rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "not a git repo: $REPO" >&2; exit 3; }
OUT_ABS="$(cd "$REPO" && mkdir -p "$OUT" && cd "$OUT" && pwd)"
TMP="$OUT_ABS/tmp"
mkdir -p "$TMP"
: > "$OUT_ABS/pairs.ndjson"

mapfile -t COMMITS < <(git -C "$REPO" log --format=%H -n "$MAX" --regexp-ignore-case \
  --grep=security --grep=CVE- --grep=XSS --grep=SSRF --grep=auth --grep=traversal --grep=injection)
echo "commits: ${#COMMITS[@]}"
i=0
for c in "${COMMITS[@]}"; do
  i=$((i+1)); echo "[$i/${#COMMITS[@]}] ${c:0:8}"
  base="$(git -C "$REPO" rev-parse "$c^")"
  rm -rf "$TMP/$i"; mkdir -p "$TMP/$i/base" "$TMP/$i/fix"
  git -C "$REPO" archive "$base" | tar -x -C "$TMP/$i/base" 2>/dev/null
  git -C "$REPO" archive "$c" | tar -x -C "$TMP/$i/fix" 2>/dev/null
  "$BIN" scan "$TMP/$i/base" --taint > "$TMP/$i/base.txt" 2>/dev/null
  "$BIN" scan "$TMP/$i/fix" --taint > "$TMP/$i/fix.txt" 2>/dev/null
  python3 - "$TMP/$i/base.txt" "$TMP/$i/fix.txt" "$TMP/$i/base" "$TMP/$i/fix" "$c" "$i" >> "$OUT_ABS/pairs.ndjson" <<'PY'
import json, re, sys
pat = re.compile(r"\[(?:critical|high|medium|low|info)\]\s+(.+?)\s+at\s+(.+):(\d+)")
def parse(p, root):
    out = set()
    try:
        for line in open(p, encoding="utf-8", errors="replace"):
            m = pat.search(line)
            if m:
                path = m.group(2)
                if path.startswith(root):
                    path = path[len(root):].lstrip("/")
                out.add((m.group(1).strip(), path, int(m.group(3))))
    except FileNotFoundError:
        pass
    return out
base_dir, fix_dir = sys.argv[3], sys.argv[4]
base = parse(sys.argv[1], base_dir); fix = parse(sys.argv[2], fix_dir)
def key(t): return (t[0], t[1])
fk = {key(t) for t in fix}
bk = {key(t) for t in base}
removed = sorted([list(t) for t in base if key(t) not in fk])
introduced = sorted([list(t) for t in fix if key(t) not in bk])
print(json.dumps({"commit": sys.argv[5], "index": int(sys.argv[6]), "base_hits": len(base), "fix_hits": len(fix), "removed": removed[:20], "removed_total": len(removed), "introduced": introduced[:20], "introduced_total": len(introduced)}))
PY
done

python3 - "$OUT_ABS/pairs.ndjson" "$OUT_ABS/summary.json" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
total_removed = sum(r["removed_total"] for r in rows)
total_introduced = sum(r["introduced_total"] for r in rows)
summary = {
    "schema": "audit-metric/v1",
    "pairs": len(rows),
    "removed_total": total_removed,
    "introduced_total": total_introduced,
    "pairs_with_removed": sum(1 for r in rows if r["removed_total"] > 0),
    "pairs_with_introduced": sum(1 for r in rows if r["introduced_total"] > 0),
    "note": "removed = 修复后消失的规则命中（候选命中真值的机会）；introduced = 修复后新增命中（噪声/回归观察）",
    "rows": rows,
}
open(sys.argv[2], "w", encoding="utf-8").write(json.dumps(summary, ensure_ascii=False, indent=2))
print(json.dumps({k: summary[k] for k in ("pairs", "removed_total", "introduced_total", "pairs_with_removed")}, ensure_ascii=False))
PY
echo "done: $OUT_ABS/summary.json"
