// Regression checks for the bundle-owned preset declaration.
// It must add only the optional audit preset, never redeclare a host service row
// or list an export the installed dsh-tool-subagent-control does not provide.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { test } from 'node:test';

const root = resolve(import.meta.dirname, '..');

test('preset patch only adds ctx-audit and does not override host registry or use removed export', async () => {
  const source = await readFile(join(root, 'presets', 'ctx-audit.patch.yml'), 'utf8');
  const declared = source.split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith('#'))
    .join('\n');
  assert.match(declared, /^- insert:\s*$/m, 'patch must only insert rows');
  assert.match(declared, /^\s+- id: preset-ctx-audit\s*$/m, 'adds the audit preset');
  assert.match(declared, /^\s+id: ctx-audit\s*$/m);
  assert.doesNotMatch(declared, /^\s+- id: agent-preset-registry\s*$/m,
    'bundle must not redeclare the host preset registry (hot reload can dispose a live PTC root)');
  assert.doesNotMatch(declared, /dsh-tool-subagent-control\/list-agents/,
    'installed dsh-tool-subagent-control exports only its package root');
  assert.match(declared, /^\s+- id: tool-subagent-control\s*$/m,
    'keeps the supported subagent control row');
});
