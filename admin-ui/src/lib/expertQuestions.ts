/**
 * An expert as the console edits it: the question it asks about each finished
 * session, or the prompt an LLM follows over it. The server decides each again.
 */
import type { components } from '#lib/generated/api-types.js';
import type { AgentExpert } from './api-types.js';
import { expertTitle } from './colormaps/experts.js';
import { blankQuestion, MAX_NAME, questionBody, questionFormOf, questionProblem, type QuestionForm } from './questions.js';

type Level = components['schemas']['FindingLevel'];

/** The bounds of what is sent of a session, in KB. */
export const KB = { least: 1, most: 1024, suggested: 32 } as const;

/** One form for both: what it holds of the other one is kept, never sent. */
export type ExpertForm = QuestionForm & {
	name: string;
	description: string;
	gives: 'score' | 'findings';

	// It gives a score.
	/** How serious what it finds is. */
	level: Level;
	maxKb: number | undefined;

	// It writes findings.
	prompt: string;
	inputs: string[];
	outputs: string[];
	/** Its own model; empty: the one of the profile that runs it. */
	llm: string;
	color: string;
	pooled: boolean;
};

/** An empty expert: a question about each finished session. */
export function blankForm(): ExpertForm {
	return {
		...blankQuestion(),
		name: '',
		description: '',
		gives: 'score',
		level: 'minor',
		maxKb: KB.suggested,
		prompt: '',
		inputs: ['session'],
		outputs: ['alert'],
		llm: '',
		color: '',
		pooled: true,
	};
}

/** The form over a stored expert. */
export function formOf(saved: AgentExpert): ExpertForm {
	const { question } = saved;
	return {
		...blankForm(),
		name: saved.axis,
		description: saved.description ?? '',
		gives: question ? 'score' : 'findings',
		prompt: saved.prompt,
		inputs: [...saved.input_types],
		outputs: [...saved.output_types],
		llm: saved.model_override ?? '',
		color: saved.color ?? '',
		pooled: saved.merge_enabled,
		...(question ? { ...questionFormOf(question), level: question.level, maxKb: question.max_bytes / 1024 } : {}),
	};
}

// ── Saving ───────────────────────────────────────────────────────────────

/** The name an expert is stored under. One that writes findings is known to its
 *  prompts by an identifier: "Legal advice" is `legal_advice`. */
export function storedName(form: Pick<ExpertForm, 'name' | 'gives'>): string {
	const name = form.name.trim();
	return form.gives === 'score' ? name : name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
}

/** What is sent for a form without a problem, the name apart: it is given once. */
export function expertBody(form: ExpertForm) {
	const description = form.description.trim() || null;
	if (form.gives === 'score') {
		return { description, question: { ...questionBody(form), max_bytes: Math.round((form.maxKb ?? 0) * 1024), level: form.level } };
	}
	return {
		description,
		prompt: form.prompt,
		input_types: form.inputs,
		output_types: form.outputs,
		model_override: form.llm || null,
		color: form.color || null,
		merge_enabled: form.pooled,
	};
}

/** Why the form cannot be saved, or `null`. */
export function expertProblem(form: ExpertForm): string | null {
	const name = storedName(form);
	if (!name) return form.name.trim() ? 'The name needs a letter from a to z, or a digit' : 'Give the expert a name';
	if ([...name].length > MAX_NAME) return 'The name is over 100 characters';
	if (form.gives === 'score') {
		const { maxKb } = form;
		const sized = maxKb !== undefined && maxKb >= KB.least && maxKb <= KB.most;
		return questionProblem(form) ?? (sized ? null : 'The size is between 1 and 1,024 KB');
	}
	if (!form.prompt.trim()) return 'Write the prompt';
	if (form.inputs.length === 0) return 'Choose at least one thing it is given';
	return form.outputs.length === 0 ? 'Choose at least one thing it can propose' : null;
}

// ── Showing ──────────────────────────────────────────────────────────────

/** The page of an expert profile, where an expert can be taken out. */
export function profileHref(id: string): string {
	return `/experts/profiles/${id}`;
}

/** The name to show for an expert: the one it was given, or the title of its identifier. */
export function expertName(expert: Pick<AgentExpert, 'axis' | 'question'>): string {
	return expert.question ? expert.axis : expertTitle(expert.axis);
}
