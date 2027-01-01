/** What the rule editor offers, from what the engine says a rule can be made of. */
import type { components } from '#lib/generated/api-types.js';

type Schemas = components['schemas'];
export type RulePlace = Schemas['RuleChoices'];
type Op = Schemas['Op'];

/** The scopes a rule of this phase can have. */
export function scopesOf(places: readonly RulePlace[], phase: Schemas['Phase']): Schemas['Scope'][] {
  return places.filter((p) => p.phase === phase).map((p) => p.scope);
}

/** What a rule takes at this phase and scope. */
export function placeOf(places: readonly RulePlace[], phase: Schemas['Phase'], scope: Schemas['Scope']): RulePlace | undefined {
  return places.find((p) => p.phase === phase && p.scope === scope);
}

/** Whether `target`, as typed, is one of those `form` stands for. */
function isOf(form: string, target: string): boolean {
  if (form === 'arg.<field>') return target.startsWith('arg.') && target.length > 4;
  if (form === 'argv[<n>]') return /^argv\[\d+\]$/.test(target);
  return form === target;
}

/** The operators a target takes. One still being typed, or that is none, keeps every
 *  operator of the place: the server says what is wrong with it. */
export function opsOf(place: RulePlace | undefined, target: string): Op[] {
  const targets = place?.targets ?? [];
  return targets.find((t) => isOf(t.target, target))?.ops ?? [...new Set(targets.flatMap((t) => t.ops))];
}
