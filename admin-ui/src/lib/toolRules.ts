// The list of a profile's tool rules: how a condition reads, and what a filter keeps.
import type { components } from '#lib/generated/api-types.js';

type Rule = components['schemas']['Rule'];
type Condition = components['schemas']['MatchCondition'];

/** A condition's value as a list of texts: the operators take one or several. */
function values(c: Condition): string[] {
  const v: unknown = c.value;
  return (Array.isArray(v) ? v : [v ?? '']).map(String);
}

export function conditionText(c: Condition): string {
  return `${c.target} ${c.op} ${values(c).join(',')}`;
}

export interface RuleFilters {
  q: string;
  risk: string;
  action: string;
  source: '' | 'builtin' | 'custom';
  state: '' | 'enabled' | 'disabled';
}

/** Whether a rule is shown under these filters; an empty one keeps every rule. */
export function matchesRule(r: Rule, f: RuleFilters): boolean {
  if (f.risk && r.risk !== f.risk) return false;
  if (f.action && r.action.kind !== f.action) return false;
  if (f.source && (f.source === 'builtin') !== !!r.is_builtin) return false;
  if (f.state && (f.state === 'enabled') !== (r.enabled ?? true)) return false;
  const needle = f.q.trim().toLowerCase();
  if (!needle) return true;
  return [r.id, r.title, r.description, ...(r.match ?? []).flatMap((c) => [c.target, ...values(c)])].some((t) => t?.toLowerCase().includes(needle));
}
