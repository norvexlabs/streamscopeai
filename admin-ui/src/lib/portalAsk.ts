/** The Ask form of the portal: what each kind of request needs. */
import type { components } from '#lib/generated/api-types.js';
import { isBudget, type LimitMetric } from '#lib/portalAccess.js';

type AskedFor = components['schemas']['AskedFor'];

/** What a person can ask for in the portal. A skill and a local MCP server are
 *  asked for with `ssai`, which reads their files and command. */
export type AskKind = 'model' | 'mcp_server' | 'client' | 'network' | 'limit' | 'automation_key';

/** What the Ask form offers: also what only `ssai` can ask for. */
export type AskChoice = AskKind | 'skill' | 'local_server';

/** The command that asks for it, where the form cannot. */
export const ASK_COMMAND: Partial<Record<AskChoice, string>> = {
  skill: 'ssai request skill <name>',
  local_server: 'ssai request mcp <name>',
};

/** In a list of names: the choice that is typed instead. */
export const ANOTHER = 'another';

/** The name asked for: the one picked (by its place in `list`), or the one
 *  typed where there is no list or it does not have it. */
export function nameOf(list: { name: string }[], picked: string, typed: string): string {
  if (list.length === 0 || picked === ANOTHER) return typed;
  return picked === '' ? '' : (list[Number(picked)]?.name ?? '');
}

export interface AskFields {
  name: string;
  metric: LimitMetric;
  amount: number | undefined;
  days: number | undefined;
  reason: string;
}

export const needsReason = (kind: AskKind): boolean => kind === 'mcp_server' || kind === 'network' || kind === 'automation_key';

/** The destinations typed, between spaces, lines or commas. A comma before a
 *  port belongs to the entry it is in: `git.example.com:22,443` is one. */
function networkOf(typed: string): AskedFor | null {
  const entries = typed
    .replace(/\s*,\s*/g, ',')
    .split(/\s+|,(?!\d+(?:-\d+)?(?:[\s,]|$))/)
    .filter(Boolean);
  return entries.length ? { kind: 'network', entries } : null;
}

/** What is sent, or null while a field is missing or cannot be right. */
export function askedOf(kind: AskKind, f: AskFields): AskedFor | null {
  const name = f.name.trim();
  if (needsReason(kind) && !f.reason.trim()) return null;
  if (kind === 'limit') {
    const { metric, amount } = f;
    if (amount == null || !(amount > 0) || (!isBudget(metric) && !Number.isInteger(amount))) return null;
    return { kind, metric, amount };
  }
  if (!name) return null;
  if (kind === 'automation_key') {
    if (f.days == null || !Number.isInteger(f.days) || f.days < 1 || f.days > 365) return null;
    return { kind, name, days: f.days };
  }
  return kind === 'network' ? networkOf(name) : { kind, name };
}
