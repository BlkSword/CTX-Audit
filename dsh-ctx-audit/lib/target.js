/**
 * Pure target resolution for one conversation.
 *
 * Rules, in order:
 *   1. The session's own stored target (if it still exists and is allowed).
 *   2. The nearest ancestor session in the parentSession lineage with a stored
 *      target — subagents, their descendants, rewind/side lineage inherit it.
 *   3. The session's own cwd (when allowed).
 *   4. Configured defaultTarget, workspace, allowed roots.
 *
 * The function is host-agnostic: callers inject header lookup and the stored
 * session reader, so it is deterministic and easily tested.
 */
import { normalizeTarget } from './scope.js';
import { isInsideOrEqual } from './scope.js';

/** Resolve allowedRoots config entries to deduplicated existing directories. */
export function normalizeAllowedRoots(values, base = process.cwd()) {
  if (!Array.isArray(values)) return [];
  const out = [];
  for (const value of values) {
    const normalized = normalizeTarget(value, base);
    if (normalized && !out.includes(normalized)) out.push(normalized);
  }
  return out;
}

/** An unrestricted config has an empty allowed list. */
export function isTargetAllowed(target, allowedRoots) {
  if (typeof target !== 'string' || target.length === 0) return false;
  if (!Array.isArray(allowedRoots) || allowedRoots.length === 0) return true;
  return allowedRoots.some((root) => isInsideOrEqual(root, target));
}

export async function resolveAuditTarget(options) {
  const {
    sessionId = '',
    header = {},
    getHeader = () => undefined,
    forSession = async () => null,
    isAllowed,
    workspace = process.cwd(),
    defaultTarget = '',
    allowedRoots = [],
    fallbacks,
  } = options;
  const allow = typeof isAllowed === 'function' ? isAllowed : (candidate) => isTargetAllowed(candidate, allowedRoots);
  const firstId = typeof sessionId === 'string' ? sessionId : '';
  const ownCwd = normalizeTarget(header?.cwd);
  const visited = new Set();
  const lineage = [];
  let cursorId = firstId;
  let cursorHeader = header;
  while (typeof cursorId === 'string' && cursorId.length > 0 && !visited.has(cursorId) && visited.size < 64) {
    visited.add(cursorId);
    if (cursorId !== firstId) lineage.push(cursorId);
    let stored = null;
    try { stored = await forSession(cursorId); } catch { stored = null; }
    const normalized = normalizeTarget(stored);
    if (normalized && allow(normalized)) {
      return { sessionId: firstId, target: normalized, source: cursorId === firstId ? 'session' : 'inherited', viaSessionId: cursorId, parentChain: lineage, sessionCwd: ownCwd };
    }
    let nextHeader = cursorHeader;
    if (cursorId !== firstId && !nextHeader) {
      try { nextHeader = getHeader(cursorId); } catch { nextHeader = undefined; }
    }
    const parentId = typeof nextHeader?.parentSession === 'string' && nextHeader.parentSession.length > 0 ? nextHeader.parentSession : undefined;
    if (!parentId) break;
    cursorId = parentId;
    try { cursorHeader = getHeader(parentId); } catch { cursorHeader = undefined; }
  }
  if (ownCwd && allow(ownCwd)) return { sessionId: firstId, target: ownCwd, source: 'cwd', viaSessionId: firstId, parentChain: lineage, sessionCwd: ownCwd };
  const candidates = Array.isArray(fallbacks) ? fallbacks : [
    ...(typeof defaultTarget === 'string' && defaultTarget.length > 0 ? [{ value: defaultTarget, source: 'defaultTarget' }] : []),
    { value: workspace, source: 'workspace' },
    ...allowedRoots.map((root) => ({ value: root, source: 'allowedRoot' })),
  ];
  for (const candidate of candidates) {
    const normalized = normalizeTarget(candidate?.value);
    if (normalized && allow(normalized)) return { sessionId: firstId, target: normalized, source: candidate.source ?? 'fallback', viaSessionId: null, parentChain: lineage, sessionCwd: ownCwd };
  }
  return { sessionId: firstId, target: null, source: 'none', viaSessionId: null, parentChain: lineage, sessionCwd: ownCwd, reason: 'no existing directory is allowed as the CTX-Audit target' };
}
