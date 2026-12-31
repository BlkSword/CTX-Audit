import assert from 'node:assert/strict';
import { test } from 'node:test';
import { publicToolName, SERVER_NAME_PATTERN, isWriteTool, WRITE_TOOL_NAMES } from '../lib/tool-names.js';
import { createToolFilter } from '../lib/tool-filter.js';
import { createWritePolicy, normalizeWriteApproval, CTX_READ_ONLY_CODE, CTX_WRITE_APPROVAL_CODE, WRITE_APPROVAL_MODES } from '../lib/tool-policy.js';
import { parseCtxAuditCommand, USAGE } from '../lib/command.js';
import { buildPromptText } from '../lib/prompt.js';
test('public names use the mcp__<server>__<raw> namespace and server segment validation', () => {
  assert.equal(publicToolName('ctxaudit', 'read_file'), 'mcp__ctxaudit__read_file'); assert.equal(SERVER_NAME_PATTERN.test('ctxaudit'), true); assert.equal(SERVER_NAME_PATTERN.test('ctx-audit'), false); assert.equal(SERVER_NAME_PATTERN.test('Ctx'), false);
  assert.deepEqual([...WRITE_TOOL_NAMES], ['report_finding', 'finish_analysis']); assert.equal(isWriteTool('report_finding'), true); assert.equal(isWriteTool('finish_analysis'), true); assert.equal(isWriteTool('read_file'), false); assert.equal(isWriteTool(undefined), false);
});
test('createToolFilter matches public or raw names with wildcard and ignores blank entries', () => {
  const f = createToolFilter(['report_finding', 'mcp__ctxaudit__scan_*', '', null, '  ']);
  assert.equal(f({ publicName: 'mcp__ctxaudit__report_finding', rawName: 'coverage_summary' }), false);
  assert.equal(f({ publicName: 'mcp__ctxaudit__coverage_summary', rawName: 'report_finding' }), true);
  assert.equal(f({ publicName: 'mcp__ctxaudit__scan_code', rawName: 'scan_code' }), true);
  assert.equal(f({ publicName: 'other', rawName: 'report_finding' }), true);
  assert.equal(f({ publicName: 'mcp__ctxaudit__slice_backward', rawName: 'slice_backward' }), false);
  assert.equal(createToolFilter()('x'), false);
});
test('write policy: readOnly hard-denies writes, allows reads and foreign tools', () => {
  const p = createWritePolicy({ readOnly: true, writeApproval: 'all' }); assert.equal(p.readOnly, true);
  const deny = p.decide({ publicName: 'mcp__ctxaudit__report_finding', rawName: 'report_finding', hasAgent: true }); assert.equal(deny.kind, 'deny'); assert.equal(deny.info.code, CTX_READ_ONLY_CODE); assert.match(deny.reason, /read-only/);
  assert.equal(p.decide({ publicName: 'mcp__ctxaudit__finish_analysis', rawName: 'finish_analysis', hasAgent: true }).kind, 'deny');
  assert.equal(p.decide({ publicName: 'mcp__ctxaudit__slice_backward', rawName: 'slice_backward', hasAgent: true }).kind, 'allow');
  assert.equal(p.decide({ publicName: 'bash', rawName: 'bash', hasAgent: true }).kind, 'allow');
});
test('write policy: writeApproval controls ask only when readOnly is false', () => {
  for (const mode of WRITE_APPROVAL_MODES) {
    const p = createWritePolicy({ readOnly: false, writeApproval: mode });
    const d = p.decide({ publicName: 'mcp__ctxaudit__report_finding', rawName: 'report_finding', hasAgent: true });
    if (mode === 'off') assert.equal(d.kind, 'allow'); else { assert.equal(d.kind, 'ask'); assert.equal(d.info.code, CTX_WRITE_APPROVAL_CODE); assert.equal(typeof d.displayReason.en, 'string'); assert.equal(typeof d.displayReason.zh, 'string'); }
    assert.equal(p.decide({ publicName: 'mcp__ctxaudit__report_finding', rawName: 'report_finding', hasAgent: false }).kind, 'allow', 'no-agent calls cannot ask');
    assert.equal(p.decide({ publicName: 'mcp__ctxaudit__read_file', rawName: 'read_file', hasAgent: true }).kind, 'allow');
  }
  assert.equal(normalizeWriteApproval('bad'), 'off'); assert.equal(normalizeWriteApproval('dangerous'), 'dangerous'); assert.equal(normalizeWriteApproval('all'), 'all');
});
test('command parser handles status, help, manual connect/disconnect, workspace with quotes, tools, call JSON and errors', () => {
  assert.deepEqual(parseCtxAuditCommand(''), { kind: 'status' }); assert.deepEqual(parseCtxAuditCommand('  status '), { kind: 'status' }); assert.deepEqual(parseCtxAuditCommand('help'), { kind: 'help' });
  assert.deepEqual(parseCtxAuditCommand('connect'), { kind: 'connect' }); assert.deepEqual(parseCtxAuditCommand('reload'), { kind: 'connect' }); assert.deepEqual(parseCtxAuditCommand('refresh'), { kind: 'connect' }); assert.deepEqual(parseCtxAuditCommand('disconnect'), { kind: 'disconnect' }); assert.deepEqual(parseCtxAuditCommand('tools slice'), { kind: 'tools', query: 'slice' });
  assert.deepEqual(parseCtxAuditCommand('workspace'), { kind: 'workspace' }); assert.equal(parseCtxAuditCommand('workspace').workspace, undefined);
  assert.deepEqual(parseCtxAuditCommand('workspace "/tmp/my project"'), { kind: 'workspace', workspace: '/tmp/my project' }); assert.deepEqual(parseCtxAuditCommand('workspace /tmp/a b'), { kind: 'workspace', workspace: '/tmp/a b' }); assert.deepEqual(parseCtxAuditCommand('project /x'), { kind: 'workspace', workspace: '/x' });
  assert.equal(parseCtxAuditCommand('target /tmp/x').kind, 'error'); assert.equal(parseCtxAuditCommand('use auto').kind, 'error');
  assert.deepEqual(parseCtxAuditCommand('call slice_backward {"file":"a.java","line":3}'), { kind: 'call', tool: 'slice_backward', args: { file: 'a.java', line: 3 } });
  assert.deepEqual(parseCtxAuditCommand('call coverage_summary'), { kind: 'call', tool: 'coverage_summary', args: {} });
  assert.equal(parseCtxAuditCommand('call slice_backward [1]').kind, 'error'); assert.equal(parseCtxAuditCommand('call slice_backward nope').kind, 'error'); assert.equal(parseCtxAuditCommand('nonsense').kind, 'error'); assert.match(USAGE, /connect/); assert.match(USAGE, /workspace/); assert.doesNotMatch(USAGE, /target <path>|target auto/);
});
test('prompt text reports disconnected state honestly and connected state with policy', () => {
  const down = buildPromptText({ connected: false, toolCount: 0, readOnly: true }); assert.match(down, /not available/); assert.match(down, /Do not invent audit evidence/); assert.match(down, /Connect/); assert.match(down, /manual/i);
  const up = buildPromptText({ connected: true, toolCount: 29, readOnly: true, legacyTools: false }); assert.match(up, /29 native tool/); assert.match(up, /not published/); assert.match(up, /project_path/); assert.match(up, /one owner-managed workspace/i); assert.match(up, /workspace <path>/); assert.doesNotMatch(up, /composer target chip/); assert.doesNotMatch(up, /Legacy fine-grained/);
  const writable = buildPromptText({ connected: true, toolCount: 31, readOnly: false, legacyTools: true }); assert.match(writable, /available/); assert.match(writable, /Legacy fine-grained/); assert.match(writable, /approval/);
});