/**
 * Which model an expert asks: its own, else the one of the profile that runs it
 * (an LLM only), else the organisation's default. The server resolves it the same way.
 */
import type { AgentExpert, AgentModelOption } from './api-types.js';

/** The models the Agent workspace can be given, by what they answer with. */
export type AgentModels = {
	llm: AgentModelOption[];
	decision: AgentModelOption[];
	/** False until the list is read: a stored model is then not called unserved. */
	loaded: boolean;
	/** Why it could not be read; empty otherwise. */
	error: string;
};

/** The organisation's defaults; an empty decision model while none is chosen. */
export type DefaultModels = { llm: string; decision: string };

/** Whether there is no decision model to choose, and none stored: the page then
 *  says how to get one. */
export function nothingToChoose(models: Pick<AgentModels, 'decision' | 'loaded'>, stored: string): boolean {
	return models.loaded && models.decision.length === 0 && !stored;
}

/** Whether the agent can call what is stored: an alias, else the name of a model
 *  that an alias serves, given to the Agent workspace. */
export function canCall(options: readonly AgentModelOption[], stored: string): boolean {
	const alias = options.find((m) => m.alias === stored);
	if (alias) return alias.granted_to_agent;
	return options.some((m) => m.targets.some((t) => t.upstream_model === stored && t.granted_to_agent));
}

/** The LLM an expert that writes findings asks. */
export type AskedLlm = {
	model: string;
	/** Who names it. */
	from: 'expert' | 'profile' | 'default';
	/** Known not to answer; false while the list of models is not read. */
	unusable: boolean;
};

export function askedLlm(expert: Pick<AgentExpert, 'model_override'>, ofProfile: string, ofOrganisation: string, models: Pick<AgentModels, 'llm' | 'loaded'>): AskedLlm {
	const own = expert.model_override?.trim() ?? '';
	const profile = ofProfile.trim();
	const model = own || profile || ofOrganisation;
	return { model, from: own ? 'expert' : profile ? 'profile' : 'default', unusable: models.loaded && !canCall(models.llm, model) };
}

/** Whether a chosen expert can do its work: it is on, and its model answers. */
export function canRun(expert: Pick<AgentExpert, 'enabled' | 'question' | 'model_override'>, llm: Pick<AskedLlm, 'unusable'>): boolean {
	return expert.enabled && (expert.question ? !expert.question.needs_model : !llm.unusable);
}
