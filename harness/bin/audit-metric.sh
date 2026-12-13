#!/usr/bin/env bash
# audit-metric.sh — 修复 diff 回放的候选精度基线（scan 命中集合的增删）
#
# 用法: CTX_AUDIT_BIN=<bin> ./audit-metric.sh <repo> [--max-commits 10] [--out .ctx-audit/metric]
# 产出: <out>/pairs.ndjson（每次修复前后对比）、<out>/summary.json、<out>/summary.md
#
# 兼容面（audit-metric/v1，原字段只增不改）:
#   pairs / removed_total / introduced_total / pairs_with_removed / pairs_with_introduced /
#   note / rows（pairs 明细：每次提交保留 removed/introduced 前 20 条）
# 扩展面:
#   rule_families.removed|introduced.{rules,total,top10[]}  按 rule 名聚合的全量计数与 top10
#   top_removed_families / top_introduced_families          同一 top10 的平铺副本，便于直接读取
#   rows[].removed_by_rule / rows[].introduced_by_rule      每个 pair 的全量按规则计数
#   elapsed_sec / max_commits / commits_found               运行元信息
set -uo pipefail

START_TS="$(date +%s)"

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
  base="$(git -C "$REPO" rev-parse "$c^" 2>/dev/null)" || { echo "skip (no parent): ${c:0:8}"; continue; }
  i=$((i+1)); echo "[$i/${#COMMITS[@]}] ${c:0:8}"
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
def by_rule(items):
    # 全量按 rule 名计数（不受下面 20 条截断影响，供 summary 的家族聚合使用）
    out = {}
    for t in items:
        out[t[0]] = out.get(t[0], 0) + 1
    return out
print(json.dumps({
    "commit": sys.argv[5], "index": int(sys.argv[6]),
    "base_hits": len(base), "fix_hits": len(fix),
    "removed": removed[:20], "removed_total": len(removed), "removed_by_rule": by_rule(removed),
    "introduced": introduced[:20], "introduced_total": len(introduced), "introduced_by_rule": by_rule(introduced),
}))
PY
done

python3 - "$OUT_ABS/pairs.ndjson" "$OUT_ABS/summary.json" "$OUT_ABS/summary.md" "$MAX" "$START_TS" "$REPO" <<'PY'
import json, sys, time
pairs_path, summary_path, md_path = sys.argv[1], sys.argv[2], sys.argv[3]
max_commits, start_ts, repo = int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
rows = [json.loads(l) for l in open(pairs_path, encoding="utf-8") if l.strip()]

def row_counts(r, field, list_field):
    # 新格式优先用全量 removed_by_rule；兼容旧 pairs.ndjson 时退化为截断列表计数
    c = r.get(field)
    if isinstance(c, dict) and c:
        return {str(k): int(v) for k, v in c.items()}
    out = {}
    for t in (r.get(list_field) or []):
        if isinstance(t, (list, tuple)) and t:
            out[str(t[0])] = out.get(str(t[0]), 0) + 1
    return out

def family(rows, field, list_field):
    counts = {}
    for r in rows:
        for rule, n in row_counts(r, field, list_field).items():
            counts[rule] = counts.get(rule, 0) + n
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return {
        "rules": len(counts),
        "total": sum(counts.values()),
        "top10": [{"rule": k, "count": v} for k, v in top],
    }

families = {
    "removed": family(rows, "removed_by_rule", "removed"),
    "introduced": family(rows, "introduced_by_rule", "introduced"),
}
total_removed = sum(int(r["removed_total"]) for r in rows)
total_introduced = sum(int(r["introduced_total"]) for r in rows)
pairs_with_removed = sum(1 for r in rows if int(r["removed_total"]) > 0)
pairs_with_introduced = sum(1 for r in rows if int(r["introduced_total"]) > 0)
elapsed = max(0, int(time.time()) - start_ts)

summary = {
    "schema": "audit-metric/v1",
    "pairs": len(rows),
    "max_commits": max_commits,
    "commits_found": len(rows),
    "elapsed_sec": elapsed,
    "removed_total": total_removed,
    "introduced_total": total_introduced,
    "pairs_with_removed": pairs_with_removed,
    "pairs_with_introduced": pairs_with_introduced,
    "top_removed_families": families["removed"]["top10"],
    "top_introduced_families": families["introduced"]["top10"],
    "rule_families": families,
    "note": "removed = 修复后消失的规则命中（候选命中真值的机会）；introduced = 修复后新增命中（噪声/回归观察）",
    "rows": rows,
}
open(summary_path, "w", encoding="utf-8").write(json.dumps(summary, ensure_ascii=False, indent=2))

# summary.md：与 summary.json 同源，便于人工阅读（top 家族 + pairs 明细）
md = []
md.append("# 精度基线度量（audit-metric）")
md.append("")
md.append("- 仓库: `%s`" % repo)
md.append("- 请求提交数 (--max-commits): %d；实际 pairs: %d" % (max_commits, len(rows)))
md.append("- 总耗时: %ds" % elapsed)
md.append("- removed_total: %d；introduced_total: %d" % (total_removed, total_introduced))
md.append("- pairs_with_removed: %d；pairs_with_introduced: %d" % (pairs_with_removed, pairs_with_introduced))
md.append("")
md.append("## 按 rule 家族聚合（top 10）")
md.append("")
md.append("| 方向 | rule | count |")
md.append("| --- | --- | --- |")
for direction, key in (("removed", "removed"), ("introduced", "introduced")):
    for item in families[key]["top10"]:
        md.append("| %s | `%s` | %d |" % (direction, item["rule"], item["count"]))
md.append("")
md.append("## pairs 明细")
md.append("")
md.append("| # | commit | base_hits | fix_hits | removed | introduced |")
md.append("| --- | --- | --- | --- | --- | --- |")
for r in rows:
    md.append("| %d | %s | %d | %d | %d | %d |" % (
        int(r["index"]), str(r["commit"])[:8], int(r["base_hits"]), int(r["fix_hits"]),
        int(r["removed_total"]), int(r["introduced_total"])))
md.append("")
open(md_path, "w", encoding="utf-8").write("\n".join(md))

print(json.dumps({k: summary[k] for k in ("pairs", "removed_total", "introduced_total", "pairs_with_removed")}, ensure_ascii=False))
print(json.dumps({"elapsed_sec": elapsed, "removed_families": families["removed"]["top10"],
                  "introduced_families": families["introduced"]["top10"]}, ensure_ascii=False))
PY
echo "done: $OUT_ABS/summary.json (+ summary.md)"
