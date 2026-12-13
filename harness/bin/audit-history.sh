#!/usr/bin/env bash
# audit-history.sh — CTX-Audit 历史差分挖掘（路由时间线 + 修复丢失检测）
#
# 用法:
#   CTX_AUDIT_BIN=/path/ctx-audit ./audit-history.sh <repo> [--max-windows 30] [--since 2025-01-01] [--out .ctx-audit/history]
#
# 产出: <out>/windows/*.json  <out>/fixes/*.json  <out>/losses/*.json
#       <out>/history-report.json  <out>/history-summary.md
set -uo pipefail

BIN="${CTX_AUDIT_BIN:-ctx-audit}"
REPO="${1:?usage: audit-history.sh <repo> [--max-windows N] [--since DATE] [--out DIR]}"
shift || true

MAX_WINDOWS=30
SINCE=""
OUT=".ctx-audit/history"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --max-windows) MAX_WINDOWS="$2"; shift 2 ;;
    --since) SINCE="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

command -v "$BIN" >/dev/null 2>&1 || { echo "找不到 ctx-audit 二进制: $BIN（设 CTX_AUDIT_BIN）" >&2; exit 3; }
git -C "$REPO" rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "不是 git 仓库: $REPO" >&2; exit 3; }

# Windows 上 worktree 导出可能触发 260 字符路径限制
if [[ "$OSTYPE" == msys* || "$OSTYPE" == cygwin* ]]; then git -C "$REPO" config core.longpaths true; fi
OUT_ABS="$(cd "$REPO" && mkdir -p "$OUT" && cd "$OUT" && pwd)"
mkdir -p "$OUT_ABS/windows" "$OUT_ABS/fixes" "$OUT_ABS/losses" "$OUT_ABS/tmp"
# Windows 上 git worktree 默认写 %TEMP%，常被沙箱拒绝
export TMPDIR="$OUT_ABS/tmp" TEMP="$OUT_ABS/tmp" TMP="$OUT_ABS/tmp"

run_gate() { "$BIN" gate --git "$REPO" --base "$1" --head "$2" --light -o json > "$3" 2>"$3.err" || true; }

echo "== 版本窗口 =="
mapfile -t TAGS < <(git -C "$REPO" tag --sort=creatordate | tail -n $((MAX_WINDOWS + 1)))
WINDOWS=()
if [[ ${#TAGS[@]} -lt 2 ]]; then
  echo "（tag 少于 2 个，退化为最近 $((MAX_WINDOWS+1)) 个提交）"
  mapfile -t COMMITS < <(git -C "$REPO" log --format=%H -n $((MAX_WINDOWS + 1)) | tac)
  for ((i=1;i<${#COMMITS[@]};i++)); do WINDOWS+=("${COMMITS[i-1]}:${COMMITS[i]}"); done
else
  for ((i=1;i<${#TAGS[@]};i++)); do WINDOWS+=("${TAGS[i-1]}:${TAGS[i]}"); done
fi
echo "窗口数: ${#WINDOWS[@]}"
n=0
for w in "${WINDOWS[@]}"; do
  base="${w%%:*}"; head="${w##*:}"
  n=$((n+1)); safe=$(printf "w%02d" $n)
  echo "  [$n/${#WINDOWS[@]}] $base..$head"
  run_gate "$base" "$head" "$OUT_ABS/windows/$safe.json"
done

echo "== 安全修复提交（修复形态 + 是否丢失）=="
COMMITS_FIX=()
while IFS= read -r c; do [[ -n "$c" ]] && COMMITS_FIX+=("$c"); done < <(
  git -C "$REPO" log --format=%H -n 20 --regexp-ignore-case \
    --grep=security --grep=CVE- --grep=XSS --grep=SSRF \
    --grep=authz --grep=authorization --grep=traversal --grep=injection
)
echo "候选修复提交: ${#COMMITS_FIX[@]}"
i=0
for c in "${COMMITS_FIX[@]}"; do
  i=$((i+1)); safe="c$(printf "%02d" $i)-${c:0:8}"
  echo "  [$i/${#COMMITS_FIX[@]}] $c"
  run_gate "$c^" "$c" "$OUT_ABS/fixes/$safe.json"
  run_gate "$c" HEAD "$OUT_ABS/losses/$safe.json"
done

NODE_BIN="$(command -v node || true)"
DIGEST="$(dirname "$0")/history-digest.mjs"
if [[ -n "$NODE_BIN" && -f "$DIGEST" ]]; then
  "$NODE_BIN" "$DIGEST" "$OUT_ABS" "$REPO"
else
  echo "（跳过聚合：需要 node 与 history-digest.mjs）"
fi
echo "完成：$OUT_ABS/history-report.json"
