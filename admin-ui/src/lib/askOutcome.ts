// How a tool rule that asks ended on one MCP call, in the reader's language.
import type { components } from '#lib/generated/api-types.js';
import { m } from '#lib/paraglide/messages.js';

export type AskOutcome = components['schemas']['AskOutcome'];

const LABELS: Record<AskOutcome, () => string> = {
  pending: m.ask_outcome_pending,
  approved: m.ask_outcome_approved,
  refused: m.ask_outcome_refused,
  cancelled: m.ask_outcome_cancelled,
  cannot_ask: m.ask_outcome_cannot_ask,
  not_applied: m.ask_outcome_not_applied,
};

/** The badge's text: the outcome in two or three words. */
const CHIPS: Record<AskOutcome, () => string> = {
  pending: m.ask_chip_pending,
  approved: m.ask_chip_approved,
  refused: m.ask_chip_refused,
  cancelled: m.ask_chip_cancelled,
  cannot_ask: m.ask_chip_cannot_ask,
  not_applied: m.ask_chip_not_applied,
};

export function askOutcomeChip(outcome: AskOutcome): string {
  return CHIPS[outcome]();
}

export function askOutcomeLabel(outcome: AskOutcome): string {
  return LABELS[outcome]();
}
