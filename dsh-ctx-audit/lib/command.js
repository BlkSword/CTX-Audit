/** Parser for the human /ctx-audit command. */
export const USAGE = [
  '用法: /ctx-audit [status|connect|disconnect|workspace [path]|tools [query]|call <tool> [jsonArgs]|help]',
  '  status              发现、连接、工作区与已发布工具状态',
  '  connect（reload/refresh）  手动发现本机 ctx-audit 并连接、重扫工具面；启动时不会自动连接',
  '  disconnect          断开引擎并撤回 CTX 工具（保留已保存的工作区）',
  '  workspace           显示当前审计工作区（全局、Settings → CTX-Audit 可更换）',
  '  workspace <path>    更换审计工作区；必须是已存在目录，保存后断开，需再 /ctx-audit connect',
  '  tools [query]       列出当前已连接工具（可按名称/描述过滤）',
  '  call <tool> [json]  人工直接调用一个已连接工具（readOnly 仍为硬开关）',
  '  help                显示本帮助',
].join('\n');

function stripQuotes(text) {
  const value = text.trim();
  if (value.length >= 2 && ((value[0] === '"' && value[value.length - 1] === '"') || (value[0] === "'" && value[value.length - 1] === "'"))) return value.slice(1, -1);
  return value;
}
/**
 * @param {string} rawInput text after the /ctx-audit command name
 * @returns {{kind:'status'|'connect'|'disconnect'|'workspace'|'tools'|'call'|'help'|'error', tool?:string, args?:object, query?:string, workspace?:string, text?:string}}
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
    case 'connect': case 'reload': case 'refresh': return { kind: 'connect' };
    case 'disconnect': return { kind: 'disconnect' };
    case 'workspace': case 'project': return rest.length === 0 ? { kind: 'workspace' } : { kind: 'workspace', workspace: stripQuotes(rest) };
    case 'tools': return { kind: 'tools', query: rest };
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
        } catch (error) { return { kind: 'error', text: `jsonArgs 不是合法 JSON: ${error instanceof Error ? error.message : String(error)}` }; }
      }
      return { kind: 'call', tool, args };
    }
    default: return { kind: 'error', text: `未知子命令 "${verb}"。\n\n${USAGE}` };
  }
}
