/** Glob-like filters used for disabledTools and dangerousTools (public or raw names). */
function escapeRegex(text) {
  return text.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
}
function globToRegExp(pattern) {
  return new RegExp('^' + String(pattern).split('*').map(escapeRegex).join('.*') + '$');
}
/** Build a matcher over public and raw tool names. */
export function createToolFilter(patterns = []) {
  const regexes = (Array.isArray(patterns) ? patterns : []).filter((p) => typeof p === 'string' && p.trim()).map((p) => globToRegExp(p.trim()));
  return (names) => {
    const publicName = typeof names === 'string' ? names : (names?.publicName ?? '');
    const rawName = typeof names === 'string' ? '' : (names?.rawName ?? '');
    return regexes.some((rx) => rx.test(publicName) || (rawName !== '' && rx.test(rawName)));
  };
}
