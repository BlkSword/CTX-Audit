#!/usr/bin/env bash
# 把 CTX-Audit 装成一个 DSH 插件（审计控制台 + 审计预设 + 引擎工具面）。
#
# 三条纪律（都是踩坑换来的）：
#   1. 装到 profile 的 node_modules 并注册进该 profile 的 bundles，
#      不写 home patch —— 它对每个 profile 生效，缺依赖的 profile 会组合失败。
#   2. 引擎命令写绝对路径。裸名 ctx-audit 在 PATH 里没有时，报错会被
#      failOnStartupError 吞掉。
#   3. 改完先 dump-config 验证，失败自动回滚。
#
# 用法：
#   ./harness/bin/install-dsh-plugin.sh
#   DSH_PROFILE=tui ./harness/bin/install-dsh-plugin.sh
#   CTX_AUDIT_MCP_CMD=/usr/local/bin/ctx-audit ./harness/bin/install-dsh-plugin.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export DSH_HOME="${DSH_HOME:-$HOME/.dsh}"
PROFILE="${DSH_PROFILE:-web}"
PROFILE_DIR="$DSH_HOME/profiles/$PROFILE"
BUNDLE_NAME="@local/ctx-audit-web"
TARGET="$PROFILE_DIR/node_modules/$BUNDLE_NAME"
MANIFEST="$PROFILE_DIR/package.json"

[ -d "$PROFILE_DIR" ] || { echo "error: profile $PROFILE not found" >&2; exit 1; }
# The SPA is a build product (ignored by git). Accept either the plugin's own
# dist or console/dist (what `npm run build` in console/ writes); if only the
# latter exists, refresh the plugin copy here instead of failing the install.
if [ ! -f "$REPO_ROOT/harness/plugins/ctx-audit-web/dist/index.html" ] && [ -f "$REPO_ROOT/console/dist/index.html" ]; then
  rm -rf "$REPO_ROOT/harness/plugins/ctx-audit-web/dist"
  cp -R "$REPO_ROOT/console/dist" "$REPO_ROOT/harness/plugins/ctx-audit-web/dist"
  echo "dist    -> copied console/dist into the plugin bundle"
fi
[ -f "$REPO_ROOT/harness/plugins/ctx-audit-web/dist/index.html" ] || {
  echo "error: 控制台未构建。先执行：cd console && npm install && npm run build" >&2
  exit 1
}

BIN="${CTX_AUDIT_MCP_CMD:-}"
if [ -z "$BIN" ]; then
  for c in "$REPO_ROOT/target/release/ctx-audit.exe" "$REPO_ROOT/target/release/ctx-audit"; do
    [ -x "$c" ] && { BIN="$c"; break; }
  done
fi
[ -n "$BIN" ] || { echo "error: 找不到 ctx-audit" >&2; exit 1; }
echo "engine  -> $BIN"

STAMP="$(date +%Y%m%d%H%M%S)"
cp "$MANIFEST" "$MANIFEST.bak.$STAMP"
echo "backup  -> $MANIFEST.bak.$STAMP"

rm -rf "$TARGET"
mkdir -p "$(dirname "$TARGET")"
cp -R "$REPO_ROOT/harness/plugins/ctx-audit-web" "$TARGET"
rm -rf "$TARGET/.state"

python3 - "$TARGET/presets/ctx-audit.patch.yml" "$BIN" <<'PY'
import re, sys
path, binary = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8").read()
text = re.sub(r"command:\s*!!js[^\n]*", "command: '" + binary + "'", text)
open(path, "w", encoding="utf-8").write(text)
PY
echo "bundle  -> $TARGET"

mkdir -p "$DSH_HOME/skills/ctx-audit-auditor"
cp "$REPO_ROOT/harness/skills/ctx-audit-auditor/SKILL.md" "$DSH_HOME/skills/ctx-audit-auditor/SKILL.md"
echo "skill   -> $DSH_HOME/skills/ctx-audit-auditor/SKILL.md"

python3 - "$MANIFEST" "$BUNDLE_NAME" <<'PY'
import json, sys
path, name = sys.argv[1], sys.argv[2]
data = json.load(open(path, encoding="utf-8"))
profile = data.setdefault("dsh", {}).setdefault("profile", {})
bundles = profile.setdefault("bundles", [])
if name not in bundles:
    try:
        idx = bundles.index("@deepseek-ai/dsh-web-app") + 1
    except ValueError:
        idx = len(bundles)
    bundles.insert(idx, name)
deps = data.setdefault("dependencies", {})
deps.setdefault(name, "link:./node_modules/" + name)
json.dump(data, open(path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
open(path, "a", encoding="utf-8").write("\n")
print("registered:", name)
PY

echo "验证组合…"
if ! dsh --profile "$PROFILE" --dump-config > /tmp/ctx-audit-compose.log 2>&1; then
  echo "组合失败，回滚" >&2
  cp "$MANIFEST.bak.$STAMP" "$MANIFEST"
  rm -rf "$TARGET"
  tail -20 /tmp/ctx-audit-compose.log >&2
  exit 1
fi
for want in preset-ctx-audit ctx-audit-mcp ctx-audit-web; do
  if ! grep -q "$want" /tmp/ctx-audit-compose.log; then
    echo "组合里没有 $want，回滚" >&2
    cp "$MANIFEST.bak.$STAMP" "$MANIFEST"
    rm -rf "$TARGET"
    exit 1
  fi
done
echo "verified: 预设 / MCP 行 / 控制台 bundle 都进入了 $PROFILE 的组合"

echo ""
echo "下一步："
echo "  1) 重开 dsh"
echo "  2) agent 预设里选 CTX-Audit Auditor；侧边栏出现 CTX-Audit 面板"
