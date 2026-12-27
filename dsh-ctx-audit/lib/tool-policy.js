/**
 * CTX-Audit tool guardrails.
 *
 * Two independent knobs mirror the FlowUs integration pattern:
 *  - readOnly: hide write tools (report_finding, finish_analysis) and deny any
 *    write call that still reaches the pre-execute hook;
 *  - writeApproval: off | dangerous | all asks the DSH approval surface before
 *    an agent executes a write tool when readOnly is off.
 * CTX writes are audit artifacts (.ctx-audit/), never source edits.
 */
import { isWriteTool, WRITE_TOOL_NAMES } from './tool-names.js';

export const WRITE_APPROVAL_MODES = Object.freeze(['off', 'dangerous', 'all']);
export const CTX_READ_ONLY_CODE = 'CTX_AUDIT_READ_ONLY';
export const CTX_WRITE_APPROVAL_CODE = 'CTX_AUDIT_WRITE_APPROVAL';

export function normalizeWriteApproval(value) {
  return value === 'dangerous' || value === 'all' ? value : 'off';
}

export function createWritePolicy(options = {}) {
  const readOnly = options.readOnly !== false;
  const writeApproval = normalizeWriteApproval(options.writeApproval);
  const decide = (input) => {
    const publicName = String(input?.publicName ?? '');
    const rawName = String(input?.rawName ?? '');
    const toolIsWrite = input?.isWrite === true || isWriteTool(rawName);
    if (readOnly && toolIsWrite) {
      return {
        kind: 'deny',
        reason: `CTX-Audit is in read-only mode; "${publicName}" writes audit artifacts. Disable readOnly in the ctx-audit configuration to allow it.`,
        info: { name: 'CtxAuditWritePolicy', code: CTX_READ_ONLY_CODE },
      };
    }
    if (!toolIsWrite || writeApproval === 'off' || input?.hasAgent !== true) return { kind: 'allow' };
    if (writeApproval === 'all' || (writeApproval === 'dangerous' && isWriteTool(rawName))) {
      return {
        kind: 'ask',
        reason: `CTX-Audit write approval: "${publicName}" writes audit artifacts under .ctx-audit/. Approve only if it matches the user's request.`,
        info: { name: 'CtxAuditWritePolicy', code: CTX_WRITE_APPROVAL_CODE },
        displayReason: { en: 'Approve this CTX-Audit write?', zh: '允许这次 CTX-Audit 写入吗？' },
      };
    }
    return { kind: 'allow' };
  };
  return { readOnly, writeApproval, writeToolNames: [...WRITE_TOOL_NAMES], decide };
}
