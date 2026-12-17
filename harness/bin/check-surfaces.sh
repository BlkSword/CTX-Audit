#!/usr/bin/env bash
# Copyright 2026 CTX-Audit
# SPDX-License-Identifier: Apache-2.0
#
# 三面耦合的一键回归：CLI/MCP 契约 + 插件工具卡 + 控制台动作/设置/API + skill/preset/文档。
# 在仓库任意目录可调用；把 CTX_AUDIT_BIN 指向已构建的 ctx-audit 二进制。
#
#   CTX_AUDIT_BIN=/abs/path/to/ctx-audit bash harness/bin/check-surfaces.sh
#
# 退出码：0 全部通过；非 0 有失配/测试失败（逐段输出）。
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT" || exit 1

BIN="${CTX_AUDIT_BIN:-}"
if [[ -z "$BIN" ]]; then
  if [[ -n "${CTX_AUDIT_MCP_CMD:-}" ]]; then
    BIN="$CTX_AUDIT_MCP_CMD"
  elif [[ -x "$REPO_ROOT/target/release/ctx-audit" ]]; then
    BIN="$REPO_ROOT/target/release/ctx-audit"
  elif [[ -x "$REPO_ROOT/target/release/ctx-audit.exe" ]]; then
    BIN="$REPO_ROOT/target/release/ctx-audit.exe"
  elif command -v ctx-audit >/dev/null 2>&1; then
    BIN="$(command -v ctx-audit)"
  fi
fi
[[ -n "$BIN" ]] || { echo "check-surfaces: no ctx-audit binary (set CTX_AUDIT_BIN)" >&2; exit 3; }
echo "binary: $BIN"
echo "repo:   $REPO_ROOT"

fail=0
section() { echo ""; echo "== $1 =="; }

section "node syntax"
for f in \
  harness/scripts/check-surface-parity.mjs \
  harness/scripts/probe-ctx-audit-web.mjs \
  harness/plugins/ctx-audit-web/index.js \
  harness/plugins/ctx-audit-web/client.js \
  harness/plugins/ctx-audit-web/server/actions.mjs \
  harness/plugins/ctx-audit-web/server/api.mjs \
  harness/plugins/ctx-audit-web/server/index.mjs \
  harness/plugins/ctx-audit-web/server/sessions.mjs \
  harness/plugins/ctx-audit-web/server/settings.mjs \
  console/server/actions.mjs console/server/api.mjs console/server/index.mjs \
  console/server/sessions.mjs console/server/settings.mjs; do
  if node --check "$f" >/dev/null 2>&1; then
    echo "ok   $f"
  else
    echo "FAIL $f"; fail=1
  fi
done

section "surface parity (engine ↔ MCP ↔ console ↔ plugin ↔ skill/preset/docs)"
if node harness/scripts/check-surface-parity.mjs --bin "$BIN"; then
  echo "surface parity: ok"
else
  echo "surface parity: FAILED"; fail=1
fi

section "console / plugin unit tests"
if node --test \
  console/tests/actions.test.mjs \
  console/tests/sessions.test.mjs \
  console/tests/loop-guard.test.mjs \
  console/tests/api.test.mjs; then
  echo "console tests: ok"
else
  echo "console tests: FAILED"; fail=1
fi

section "plugin client probe"
if node harness/scripts/probe-ctx-audit-web.mjs; then
  echo "plugin probe: ok"
else
  echo "plugin probe: FAILED"; fail=1
fi

echo ""
if [[ $fail -eq 0 ]]; then
  echo "CHECK SURFACES: OK"
else
  echo "CHECK SURFACES: FAILED"
fi
exit $fail
