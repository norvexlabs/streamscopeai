/** The words of a tool rule's closed sets: how risky a tool is, and what a rule does. */
import type { components } from '#lib/generated/api-types.js';
import { m } from '#lib/paraglide/messages.js';

type ActionKind = components['schemas']['Rule']['action']['kind'];

/** Every risk a rule can give, each with its words. */
export const RISKS: readonly { value: string; label: string }[] = [
  { value: 'safe', get label() { return m.tool_rule_risk_safe(); } },
  { value: 'caution', get label() { return m.tool_rule_risk_caution(); } },
  { value: 'danger', get label() { return m.tool_rule_risk_danger(); } },
  { value: 'unknown', get label() { return m.tool_rule_risk_unknown(); } },
];

/** The word for a risk, or the raw one a newer server may send. */
export function riskLabel(risk: string): string {
  return RISKS.find((r) => r.value === risk)?.label ?? risk;
}

/** Every action of a rule, each with its words. */
export const RULE_ACTIONS: Record<ActionKind, string> = {
  get classify() { return m.tool_rule_action_classify(); },
  get ask() { return m.tool_rule_action_ask(); },
  get block() { return m.common_block(); },
  get replace() { return m.tool_rule_action_replace(); },
  get substitute() { return m.tool_rule_action_substitute(); },
  get intercept_only() { return m.tool_rule_action_intercept(); },
};
