// Domain → tag-palette mapping for audit kinds. Used by <TagBadge> so the
// same logical category renders the same hue across every surface that
// shows kind chips (audit list, session breadcrumbs, future analytics).

import type { TagColor } from '#lib/components/TagBadge.svelte';
import { m } from '#lib/paraglide/messages.js';

export type AuditKind = 'llm' | 'decision' | 'mcp' | 'web' | 'a2a';

export const auditKindColor: Record<AuditKind, TagColor> = {
  llm: 'blue',
  decision: 'pink',
  mcp: 'teal',
  web: 'amber',
  a2a: 'violet',
};

export function auditKindLabel(k: AuditKind): string {
  switch (k) {
    case 'llm': return 'LLM';
    case 'decision': return m.browse_kind_decision();
    case 'mcp': return 'MCP';
    case 'web': return m.browse_kind_web();
    case 'a2a': return 'A2A';
  }
}
