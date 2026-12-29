import { m } from '#lib/paraglide/messages.js';
import type { TagColor } from '#lib/components/TagBadge.svelte';

/** How an expert's input or output type is shown: a chip colour, a short
 *  label, and the sentence its tooltip carries. */
export type ExpertTypeInfo = { color: TagColor; label: string; hint: string };

const INPUT_TYPES: Record<string, ExpertTypeInfo> = {
  session: { color: 'teal', get label() { return m.expert_input_session(); }, get hint() { return m.expert_input_session_hint(); } },
  session_cluster: {
    color: 'cyan',
    get label() { return m.expert_input_cluster(); },
    get hint() { return m.expert_input_cluster_hint(); },
  },
  session_question: {
    color: 'teal',
    get label() { return m.expert_input_finished(); },
    get hint() { return m.expert_input_finished_hint(); },
  },
};

/** What an expert that asks a question is stored with, in place of what a prompt is given. */
const QUESTION_TYPES = ['session_question'];

/** What an expert that runs a prompt can be given. */
export const PROMPT_INPUT_TYPES: readonly string[] = Object.keys(INPUT_TYPES).filter((t) => !QUESTION_TYPES.includes(t));

const OUTPUT_TYPES: Record<string, ExpertTypeInfo> = {
  alert: { color: 'amber', get label() { return m.expert_output_alerts(); }, get hint() { return m.expert_output_alerts_hint(); } },
  session_label: {
    color: 'indigo',
    get label() { return m.expert_output_links(); },
    get hint() { return m.expert_output_links_hint(); },
  },
};

/** Every input type, in display order: the agent's `ExpertInput`, held to it
 *  by `lint-expert-types.sh`. */
export const EXPERT_INPUT_TYPES: readonly string[] = Object.keys(INPUT_TYPES);

/** Every output type, in display order: the agent's `ExpertOutput`, held to
 *  it by `lint-expert-types.sh`. */
export const EXPERT_OUTPUT_TYPES: readonly string[] = Object.keys(OUTPUT_TYPES);

function fallback(t: string): ExpertTypeInfo {
  return { color: 'neutral', label: t.replace(/_/g, ' '), hint: t };
}

/** Display info for an expert input type (what it reads). */
export function inputTypeInfo(t: string): ExpertTypeInfo {
  return INPUT_TYPES[t] ?? fallback(t);
}

/** Display info for an expert output type (what it can produce). */
export function outputTypeInfo(t: string): ExpertTypeInfo {
  return OUTPUT_TYPES[t] ?? fallback(t);
}

/** An expert's display title from its axis: `cost_efficiency` → "Cost efficiency".
 *  The axis itself stays the identifier shown beside it. */
export function expertTitle(axis: string): string {
  const words = axis.replace(/[_-]+/g, ' ').trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}
