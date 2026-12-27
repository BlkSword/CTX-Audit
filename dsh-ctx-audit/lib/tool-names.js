/** Tool naming and write classification shared by the host bridge. */

/** Same namespace form the DSH MCP bridge uses. */
export function publicToolName(serverName, rawName) {
  return `mcp__${serverName}__${rawName}`;
}

/** Server-name segment accepted in a CTX tool namespace. */
export const SERVER_NAME_PATTERN = /^[a-z][a-z0-9_]*$/;

/**
 * CTX-Audit's state-changing tools. The engine's JSON schema carries no
 * readOnlyHint annotation, so the adapter owns this classification.
 * report_finding writes .ctx-audit/audit_log.json and baseline.json;
 * finish_analysis concludes a recorded session/report. Neither edits source
 * code, both write project-local audit artifacts.
 */
export const WRITE_TOOL_NAMES = Object.freeze(['report_finding', 'finish_analysis']);

/** Whether a raw CTX-Audit tool can write audit artifacts. */
export function isWriteTool(rawName) {
  return WRITE_TOOL_NAMES.includes(String(rawName ?? ''));
}
