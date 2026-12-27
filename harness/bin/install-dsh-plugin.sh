#!/usr/bin/env bash
# Install @local/dsh-ctx-audit into an existing DeepSeek Harness (DSH) profile.
#
# The package is self-contained JS (no build step, no console SPA, no runtime
# npm dependencies): it discovers the local ctx-audit binary itself at startup,
# or uses CTX_AUDIT_MCP_CMD / CTX_AUDIT_BIN / an explicit enginePath in its patch.
#
# Usage:
#   ./harness/bin/install-dsh-plugin.sh
#   DSH_HOME=/tmp/dsh-home DSH_PROFILE=web ./harness/bin/install-dsh-plugin.sh
#   DSH_PROFILE=web CTX_AUDIT_MCP_CMD=/abs/path/ctx-audit ./harness/bin/install-dsh-plugin.sh
#
# Notes:
#   * This edits ONLY the selected profile's package.json / node_modules copy.
#   * It never writes the home-wide patch and never touches running sessions.
#   * A backup of package.json is kept beside it; a failed composition check
#     restores both the manifest and the previous plugin copy when one exists.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PACKAGE_NAME="@local/dsh-ctx-audit"
PACKAGE_SRC="$REPO_ROOT/dsh-ctx-audit"

if [[ ! -f "$PACKAGE_SRC/package.json" ]]; then
  echo "error: plugin package not found at $PACKAGE_SRC" >&2; exit 1
fi
if [[ ! -f "$PACKAGE_SRC/lib/index.js" || ! -f "$PACKAGE_SRC/cordis.patch.yml" ]]; then
  echo "error: $PACKAGE_SRC is missing lib/index.js or cordis.patch.yml" >&2; exit 1
fi
command -v node >/dev/null 2>&1 || { echo "error: node (>=22) is required" >&2; exit 1; }
DSH_CLI="${DSH_BIN:-}"
if [[ -z "$DSH_CLI" ]]; then
  if command -v dsh >/dev/null 2>&1; then DSH_CLI="$(command -v dsh)"; else echo "error: dsh CLI not found (set DSH_BIN)" >&2; exit 1; fi
fi
# On Windows Git Bash a .ps1 shim is not directly executable; prefer the .cmd sibling when present.
if [[ "$DSH_CLI" == *.ps1 && -f "${DSH_CLI%.ps1}.cmd" ]]; then DSH_CLI="${DSH_CLI%.ps1}.cmd"; fi

export DSH_HOME="${DSH_HOME:-$HOME/.dsh}"
PROFILE="${DSH_PROFILE:-web}"
PROFILE_DIR="$DSH_HOME/profiles/$PROFILE"
TARGET="$PROFILE_DIR/node_modules/$PACKAGE_NAME"
MANIFEST="$PROFILE_DIR/package.json"
if [[ ! -f "$MANIFEST" ]]; then
  echo "error: DSH profile '$PROFILE' not found at $PROFILE_DIR" >&2
  echo "       create it first (e.g. dsh --profile $PROFILE --dump-config) or pick DSH_PROFILE" >&2
  exit 1
fi

STAMP="$(date +%Y%m%d%H%M%S)"
BACKUP_MANIFEST="$MANIFEST.bak.$STAMP"
BACKUP_TARGET="$TARGET.bak.$STAMP"
COMPOSE_LOG="${TMPDIR:-/tmp}/ctx-audit-compose-$PROFILE-$STAMP.log"

cp "$MANIFEST" "$BACKUP_MANIFEST"
HAD_OLD=0
if [[ -d "$TARGET" ]]; then
  HAD_OLD=1
  cp -pR "$TARGET" "$BACKUP_TARGET"
fi
restore() {
  cp "$BACKUP_MANIFEST" "$MANIFEST"
  rm -rf "$TARGET"
  if [[ "$HAD_OLD" == "1" ]]; then cp -pR "$BACKUP_TARGET" "$TARGET"; fi
  rm -rf "$TARGET.bak.$STAMP"
  echo "rolled back profile '$PROFILE'" >&2
}
trap 'status=$?; if [[ $status -ne 0 && -f "$BACKUP_MANIFEST" ]]; then restore; fi' EXIT

# Copy only the publishable package files: no local node_modules links, no tests,
# no scratch state. This is what `npm pack` would ship for this package.
rm -rf "$TARGET"
mkdir -p "$TARGET"
for item in package.json cordis.patch.yml icon.svg README.md lib locale presets skills; do
  if [[ -e "$PACKAGE_SRC/$item" ]]; then cp -pR "$PACKAGE_SRC/$item" "$TARGET/"; fi
done
# Never ship local developer links or scratch state inside the profile copy.
rm -rf "$TARGET/node_modules" "$TARGET/.git" "$TARGET/tests" "$TARGET/state"

# Register the bundle after dsh-base/dsh-web-app and point dependencies at the local copy.
node - "$MANIFEST" "$PACKAGE_NAME" <<'NODE'
const fs = require('node:fs');
const [manifestPath, name] = process.argv.slice(2);
const data = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
data.dsh ??= {}; data.dsh.profile ??= {}; const bundles = data.dsh.profile.bundles ??= [];
if (!Array.isArray(bundles)) throw new Error('dsh.profile.bundles must be an array');
if (!bundles.includes(name)) {
  // After dsh-web-app when present, otherwise append; never reorder existing bundles.
  const at = bundles.indexOf('@deepseek-ai/dsh-web-app');
  if (at >= 0) bundles.splice(at + 1, 0, name); else bundles.push(name);
}
data.dependencies ??= {}; data.dependencies[name] = 'link:./node_modules/' + name;
fs.writeFileSync(manifestPath, JSON.stringify(data, null, 2) + '\n', 'utf8');
NODE
echo "profile -> $PROFILE_DIR"
echo "bundle  -> $TARGET"
echo "backup  -> $BACKUP_MANIFEST"

# A composed config check does not boot or touch the running web UI.
set +e
"$DSH_CLI" --profile "$PROFILE" --dump-config >"$COMPOSE_LOG" 2>&1
status=$?
set -e
if [[ $status -ne 0 ]]; then
  echo "error: dsh --dump-config failed for profile '$PROFILE' (see below)" >&2
  tail -30 "$COMPOSE_LOG" >&2 || true
  echo "full composition log: $COMPOSE_LOG" >&2
  exit 1
fi
for want in 'id: ctx-audit' 'id: preset-ctx-audit' 'id: agent-preset-registry'; do
  if ! grep -q "$want" "$COMPOSE_LOG"; then
    echo "error: composition is missing $want" >&2; exit 1
  fi
done
if grep -q 'id: ctx-audit-mcp' "$COMPOSE_LOG"; then
  echo "error: old ctx-audit-mcp row is still in the composition; remove it from your profile patch/package before using the native plugin" >&2
  exit 1
fi
echo "verified: ctx-audit native tools row, preset and registry entered profile '$PROFILE'"
echo "composition log: $COMPOSE_LOG"
rm -rf "$BACKUP_TARGET"
trap - EXIT

echo ""
echo "Next steps:"
echo "  1) Restart DSH before using the plugin; no live profile was restarted or hot-reloaded by this installer. Avoid hot-installing while PTC sessions are running."
echo "  2) In a new session, choose preset CTX-Audit Auditor; the installer does not override the host's default preset."
echo "  3) Settings -> CTX-Audit shows engine status; the composer target chip picks a directory per conversation."
echo "  4) No ctx-audit binary? Build with cargo build --release, or set enginePath in the ctx-audit row / CTX_AUDIT_MCP_CMD, then run /ctx-audit reload."
