import { m } from '#lib/paraglide/messages.js';

/** The name of what a transform program works on, as its form names it. */
export function transformScopeLabel(scope: string): string {
  switch (scope) {
    case 'global':        return m.transform_scope_global();
    case 'system_prompt': return m.transform_scope_system_prompt();
    case 'messages':      return m.transform_scope_messages();
    case 'tools':         return m.common_tools();
    case 'text':          return m.transform_scope_text();
    case 'tool':          return m.common_tool();
    case 'thinking':      return m.transform_scope_thinking();
    default:              return scope;
  }
}
