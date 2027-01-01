/**
 * The setup of a new organisation: what each step is called, and where it is done. What
 * is done is the server's to say.
 */
import type { components } from './generated/api-types.js';
import type { AgentModelOption } from './api-types.js';
import { m } from './paraglide/messages.js';

export type SetupStep = components['schemas']['SetupStep'];
export type StepName = SetupStep['step'];
export type ModelStep = Extract<StepName, 'llm' | 'decision_model'>;

export const STEP_TEXT: Record<StepName, { label: () => string; help: () => string }> = {
	provider: { label: m.org_setup_provider, help: m.org_setup_provider_help },
	person: { label: m.org_setup_person, help: m.org_setup_person_help },
	llm: { label: m.org_setup_llm, help: m.org_setup_llm_help },
	decision_model: { label: m.org_setup_decision, help: m.org_setup_decision_help },
	classifier: { label: m.org_setup_classifier, help: m.org_setup_classifier_help },
	search_engine: { label: m.org_setup_search, help: m.org_setup_search_help },
};

/** The page a step is done on; the two models are chosen in the card's own dialog. */
export const STEP_PAGE: Record<Exclude<StepName, ModelStep>, string> = {
	provider: '/gateways/llm?tab=upstream',
	person: '/auth?tab=accounts',
	classifier: '/guardrail?tab=definitions',
	search_engine: '/gateways/mcp?tab=web',
};

export const isModelStep = (step: StepName): step is ModelStep => step === 'llm' || step === 'decision_model';

/** Whether people can work: ending the setup is then the next thing to do. */
export const peopleCanWork = (steps: readonly SetupStep[]): boolean => steps.length > 0 && steps.every((s) => s.done || !s.required);

/** The name of a model and of what serves it, for a list of choices. */
export function modelLabel(option: AgentModelOption): string {
	const servers = [...new Set(option.targets.map((t) => t.server_name))].join(', ');
	return servers ? `${option.alias} · ${servers}` : option.alias;
}
