/**
 * Scoped companion row of the ctx-audit preset.
 *
 * This module is loaded INSIDE `preset-ctx-audit` and therefore inside the
 * preset revision's `dsh-scope` context. Everything it registers — tools,
 * prompt section, /ctx-audit command and runtime skill — is contributed to
 * that scope only. Ordinary/non-audit sessions never see the CTX tools.
 * Subagents composed from their parent join the exact same preset revision
 * through `composeFrom`, so they inherit the same scoped tool layer.
 */
import { registerCtxSkills } from './skill.js';

export const name = 'ctx-audit-tools';
export const inject = ['ctxAuditHost', 'tools'];

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Register a generation of definitions on the preset-scoped tools service.
 * Exported for tests with a fake scoped tools registry.
 */
export function installToolGeneration(toolsRegistry, generation, log = () => {}) {
  const releases = [];
  const clear = () => {
    while (releases.length > 0) {
      const release = releases.pop();
      try { if (typeof release === 'function') release(); } catch (error) { log('ctx-audit: releasing a preset tool failed: ' + errorMessage(error)); }
    }
  };
  const list = Array.isArray(generation?.tools) ? generation.tools : Array.isArray(generation) ? generation : [];
  try {
    for (const tool of list) {
      if (!tool || !tool.definition || typeof tool.definition.name !== 'string') continue;
      releases.push(toolsRegistry.register(tool.definition));
    }
  } catch (error) {
    log('ctx-audit: could not register the preset tool generation: ' + errorMessage(error));
    clear();
    throw error;
  }
  return clear;
}

/** Host plugin body for the preset companion. */
export function apply(ctx) {
  const hub = ctx.ctxAuditHost;
  const log = (message) => ctx.logger?.warn?.(message);
  if (!hub) return;

  // All registrations below execute on this preset-scoped context. The effect
  // disposers belong to this companion fiber and withdraw everything when the
  // preset revision unloads or the bundle is recomposed.
  ctx.effect(() => {
    let clear = () => {};
    const unsubscribe = hub.subscribeTools((generation) => {
      clear();
      clear = installToolGeneration(ctx.tools, generation, log);
    });
    return () => {
      unsubscribe?.();
      clear();
      clear = () => {};
    };
  }, 'ctx-audit-tools: scoped tools');

  const options = typeof hub.getOptions === 'function' ? hub.getOptions() : {};
  if (options.promptSection !== false) {
    ctx.inject(['systemPrompt'], (inner) => {
      inner.systemPrompt.section({
        name: 'ctx-audit:tools',
        order: inner.systemPrompt.getSectionOrder('MCP_SERVERS'),
        interpolate: false,
        text: () => hub.getPromptText(),
      });
    });
  }
  if (options.publishSkills !== false) {
    ctx.inject(['skills'], (inner) => {
      const registration = registerCtxSkills(inner.skills, { log: (message) => ctx.logger?.info?.(message) });
      ctx.effect(() => registration.dispose, 'ctx-audit-tools: bundled skill');
    });
  }
  if (options.commands !== false) {
    ctx.inject(['commands'], (inner) => {
      inner.commands.register({
        name: 'ctx-audit',
        description: '检查本机 CTX-Audit 引擎、重新连接、列出工具、设置本次会话目标，或人工直接调用一个工具',
        input: { hint: '[status|reload|tools [query]|target [path|auto]|call <tool> [jsonArgs]|help]' },
        handler: (invocation) => hub.commandHandler(invocation),
      });
    });
  }
}
