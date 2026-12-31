/**
 * Existing-directory normalization and containment helpers.
 * Runtime audit workspace management lives in settings.js.
 */
import { existsSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, relative, resolve, sep } from 'node:path';

export function isInsideOrEqual(root, candidate) {
  if (typeof root !== 'string' || typeof candidate !== 'string') return false;
  const rel = relative(resolve(root), resolve(candidate));
  return rel === '' || (!rel.startsWith('..' + sep) && rel !== '..' && !isAbsolute(rel));
}

/** Normalize one path to an existing directory, or null. */
export function normalizeTarget(value, base = process.cwd()) {
  if (typeof value !== 'string' || value.trim() === '') return null;
  const candidate = isAbsolute(value) ? value : resolve(base, value);
  try {
    if (!existsSync(candidate) || !statSync(candidate).isDirectory()) return null;
    return realpathSync.native(candidate);
  } catch {
    return null;
  }
}

/** Deduplicate allowed roots, resolving relative entries against a base dir. */
export function normalizeAllowedRoots(values, base = process.cwd()) {
  if (!Array.isArray(values)) return [];
  const out = [];
  for (const value of values) {
    const normalized = normalizeTarget(value, base);
    if (normalized && !out.includes(normalized)) out.push(normalized);
  }
  return out;
}

/** Empty allowedRoots means any existing directory is permitted. */
export function isTargetAllowed(target, allowedRoots) {
  if (typeof target !== 'string' || target.length === 0) return false;
  if (!Array.isArray(allowedRoots) || allowedRoots.length === 0) return true;
  return allowedRoots.some((root) => isInsideOrEqual(root, target));
}
