/** Parser for the human /ctx-audit command. */

export const USAGE = [
  '用法: /ctx-audit [status|reload|tools [query]|target [path|auto]|call <tool> [jsonArgs]|help]',
  '  status            引擎发现、连接、目标与已发布工具状态',
  '  reload            重新发现本机 ctx-audit 并重连、重扫工具面',
  '  tools [query]     列出当前已发布工具（可按名称/描述过滤）',
  '  target            显示本次会话的有效审计目标',
  '  target <path>     仅为本次会话选择另一个已存在目录（绝对或相对会话目录）',
  '  target auto      清除会话覆盖，恢复跟随会话工作目录',
  '  call <tool> [json] 人工直接调用一个已发布工具（readOnly 仍为硬开关）',
  '  help              显示本帮助',
].join('\n');

function stripQuotes(text) {
  const value = text.trim();
  if (value.length >= 2 && ((value[0] === '"' && value[value.length - 1] === '"') || (value[0] === "'" && value[value.length - 1] === "'"))) return value.slice(1, -1);
  return value;
}

/**
 * @param {string} rawInput text after the /ctx-audit command name
 * @returns {{kind:'status'|'reload'|'tools'|'target'|'call'|'help'|'error', tool?:string, args?:object, query?:string, target?:string|null, text?:string}}
 */
export function parseCtxAuditCommand(rawInput) {
  const input = typeof rawInput === 'string' ? rawInput.trim() : '';
  if (input.length === 0) return { kind: 'status' };
  const match = /^(\S+)(?:\s+([\s\S]*))?$/.exec(input);
  const verb = (match?.[1] ?? '').toLowerCase();
  const rest = (match?.[2] ?? '').trim();
  switch (verb) {
    case 'help': case '?': return { kind: 'help' };
    case 'status': return { kind: 'status' };
    case 'reload': case 'refresh': return { kind: 'reload' };
    case 'tools': return { kind: 'tools', query: rest };
    case 'target': case 'use': {
      if (rest.length === 0) return { kind: 'target', target: undefined };
      if (/^(auto|clear|reset|自动)$/i.test(rest)) return { kind: 'target', target: null };
      return { kind: 'target', target: stripQuotes(rest) };
    }
    case 'call': {
      if (rest.length === 0) return { kind: 'error', text: '用法: /ctx-audit call <tool> [jsonArgs]' };
      const split = /^(\S+)(?:\s+([\s\S]*))?$/.exec(rest);
      const tool = split?.[1] ?? '';
      const json = (split?.[2] ?? '').trim();
      let args = {};
      if (json.length > 0) {
        try {
          const parsed = JSON.parse(json);
          if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return { kind: 'error', text: 'call 的 jsonArgs 必须是 JSON 对象' };
          args = parsed;
        } catch (error) {
          return { kind: 'error', text: `jsonArgs 不是合法 JSON: ${error instanceof Error ? error.message : String(error)}` };
        }
      }
      return { kind: 'call', tool, args };
    }
    default:
      return { kind: 'error', text: `未知子命令 "${verb}"。\n\n${USAGE}` };
  }
}
