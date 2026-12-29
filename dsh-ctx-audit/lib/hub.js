/**
 * Shared host <-> audit-preset service.
 *
 * The host plugin owns the engine and exposes a plain Cordis service named
 * `ctxAuditHost`. The audit preset mounts a scoped companion plugin that
 * registers `ctx.tools` only inside that preset's scope. Tool/registration
 * generations are pushed through this hub so /ctx-audit reload and settings
 * reconnect update exactly the existing preset scopes.
 */
export function createToolGeneration() {
  let current = Object.freeze({ seq: 0, tools: Object.freeze([]) });
  const listeners = new Set();
  const log = (listener, generation) => {
    try { listener(generation); }
    catch (error) { /* listeners are contained; the host's logger is optional */ }
  };
  return {
    get current() { return current; },
    publish(tools) {
      current = Object.freeze({ seq: current.seq + 1, tools: Object.freeze(Array.isArray(tools) ? tools.slice() : []) });
      for (const listener of [...listeners]) log(listener, current);
      return current;
    },
    subscribe(listener) {
      if (typeof listener !== 'function') throw new TypeError('subscribe requires a listener function');
      listeners.add(listener);
      try { listener(current); } catch { /* initial publish failure is isolated */ }
      return () => { listeners.delete(listener); };
    },
    get subscriberCount() { return listeners.size; },
  };
}
