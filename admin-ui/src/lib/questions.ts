/**
 * A question put to a decision model, as the console edits it: a detector of the
 * guardrail and an expert that gives a score share this form. The server decides
 * each value again.
 */
import type { components } from '#lib/generated/api-types.js';
import { formatDecimal } from '#lib/formatters.js';
import { m } from '#lib/paraglide/messages.js';

type Schemas = components['schemas'];
type Answers = Schemas['Answers'];
export type AnswerType = Answers['type'];

/** The three kinds of question, each with when to use it. */
export const ANSWER_TYPES: readonly { value: AnswerType; label: string; help: (noun: string) => string }[] = [
	{ value: 'noul', get label() { return m.question_type_yes_no(); }, help: (noun) => m.question_type_yes_no_help({ noun }) },
	{ value: 'choice', get label() { return m.question_type_list(); }, help: () => m.question_type_list_help() },
	{ value: 'score', get label() { return m.question_type_scale(); }, help: () => m.question_type_scale_help() },
];

/** The fewest and the most answers of a type that lists them. */
export const LIMITS: Record<'choice' | 'score', { least: number; most: number }> = {
	choice: { least: 2, most: 26 },
	score: { least: 2, most: 10 },
};

/** The most characters of a question, its answers included, and of a name. */
const MAX_CHARS = 2000;
export const MAX_NAME = 100;

/** The limit that a new answer starts with. */
const FIRST_FROM = 0.85;

/** One answer of the form: one of a list, or a step of a scale at its place. */
export type AnswerRow = {
	text: string;
	description: string;
	/** It is a problem from the probability `from` on. The number stays while the
	 *  box is not ticked, so ticking it again loses nothing. */
	problem: boolean;
	/** `undefined` while the field is empty. */
	from: number | undefined;
};

export type QuestionForm = {
	instructions: string;
	answer: AnswerType;
	/** The limit of "yes"; `undefined` while the field is empty. */
	yesFrom: number | undefined;
	options: AnswerRow[];
	levels: AnswerRow[];
	/** Its own model; empty: the default. */
	decisionModel: string;
};

/** A stored question, whoever asks it. */
type Stored = { instructions: string; answer: Answers | null; model: string | null };

export function emptyRow(): AnswerRow {
	return { text: '', description: '', problem: false, from: FIRST_FROM };
}

export function blankQuestion(): QuestionForm {
	return {
		instructions: '',
		answer: 'noul',
		yesFrom: FIRST_FROM,
		options: [emptyRow(), emptyRow()],
		levels: [emptyRow(), emptyRow()],
		decisionModel: '',
	};
}

/** A limit as it was typed: a stored one can be a 32-bit float, where 0.7 comes
 *  back as 0.699999988. */
export function typed(limit: number): number {
	return Number(limit.toFixed(4));
}

/** Whether a limit can be one. No 0: every text would be a problem. */
export function isLimit(limit: number | undefined): limit is number {
	return limit !== undefined && limit > 0 && limit <= 1;
}
export function limitRule(): string {
	return m.question_limit_rule();
}

function rowOf(text: string, description: string, from: number | null | undefined): AnswerRow {
	return { text, description, problem: from != null, from: from == null ? FIRST_FROM : typed(from) };
}

/** The form over a stored question. Answers this version cannot read start as yes
 *  or no: saving is what repairs them. */
export function questionFormOf(stored: Stored): QuestionForm {
	const { answer } = stored;
	const blank = blankQuestion();
	return {
		instructions: stored.instructions,
		answer: answer?.type ?? 'noul',
		yesFrom: answer?.type === 'noul' ? typed(answer.problem_from) : blank.yesFrom,
		options: answer?.type === 'choice' ? answer.options.map((o) => rowOf(o.name, o.description ?? '', o.problem_from)) : blank.options,
		levels: answer?.type === 'score' ? answer.levels.map((l) => rowOf(l.text, '', l.problem_from)) : blank.levels,
		decisionModel: stored.model ?? '',
	};
}

function answersOf(form: QuestionForm): Answers {
	const from = (row: AnswerRow) => (row.problem ? (row.from ?? 0) : null);
	switch (form.answer) {
		case 'noul': return { type: 'noul', problem_from: form.yesFrom ?? 0 };
		case 'choice': return {
			type: 'choice',
			options: form.options.map((o) => ({ name: o.text.trim(), description: o.description.trim() || null, problem_from: from(o) })),
		};
		case 'score': return { type: 'score', levels: form.levels.map((l) => ({ text: l.text.trim(), problem_from: from(l) })) };
	}
}

/** What is sent for a form without a problem. */
export function questionBody(form: QuestionForm): Schemas['QuestionBody'] {
	return {
		instructions: form.instructions.trim(),
		answer: answersOf(form),
		model: form.decisionModel || null,
	};
}

/** Why the question cannot be asked, or `null`. */
export function questionProblem(form: QuestionForm): string | null {
	const instructions = form.instructions.trim();
	if (!instructions) return m.question_problem_empty();
	const rows = form.answer === 'choice' ? form.options : form.answer === 'score' ? form.levels : [];
	if (rows.length > 0) {
		const texts = rows.map((r) => r.text.trim());
		if (texts.includes('') || new Set(texts).size !== texts.length) return m.question_problem_same();
		const problems = rows.filter((r) => r.problem).length;
		if (problems === 0) return m.question_problem_none();
		if (problems === rows.length) return m.question_problem_all();
	}
	const described = form.answer === 'choice' ? rows.map((r) => r.description.trim()) : [];
	const chars = [instructions, ...rows.map((r) => r.text.trim()), ...described].reduce((sum, text) => sum + [...text].length, 0);
	if (chars > MAX_CHARS) return m.question_problem_long();
	const limits = form.answer === 'noul' ? [form.yesFrom] : rows.filter((r) => r.problem).map((r) => r.from);
	return limits.every(isLimit) ? null : limitRule();
}

/** The answers that are a problem, each with its limit: "“legal” from 0.45 or
 *  “medical” from 0.40"; empty when this version cannot read them. */
export function problemAnswers(question: Pick<Stored, 'answer'>): string {
	const { answer } = question;
	if (!answer) return '';
	const of: [string, number | null | undefined][] =
		answer.type === 'noul' ? [[m.question_yes(), answer.problem_from]]
		: answer.type === 'choice' ? answer.options.map((o) => [o.name, o.problem_from])
		: answer.levels.map((l) => [l.text.split(':')[0], l.problem_from]);
	const texts = of.flatMap(([text, from]) => (from == null ? [] : [m.question_answer_from({ answer: text, from: formatDecimal(from, 2) })]));
	return texts.length === 0 ? '' : texts.reduce((first, next) => m.question_answers_or({ first, next }));
}
