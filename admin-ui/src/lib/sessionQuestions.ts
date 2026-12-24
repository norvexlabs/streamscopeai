/**
 * Questions asked about finished sessions, as the console edits them and shows
 * their answers. The server decides each again.
 */
import type { components } from '#lib/generated/api-types.js';
import type { AgentExpert } from './api-types.js';
import type { TagColor } from './components/TagBadge.svelte';
import type { Detector } from './guardrailDetectors.js';

type Schemas = components['schemas'];
export type SessionAnswer = Schemas['SessionAnswer'];
export type AnswerStatus = Schemas['AnswerStatus'];
export type SessionTrial = Schemas['SessionQuestionTrial'];
type Settings = Schemas['SessionQuestionSettings'];
type Alert = Schemas['QuestionAlert'];

export type SessionQuestionForm = {
	axis: string;
	description: string;
	enabled: boolean;
	questionId: string;
	detectorId: string;
	/** `undefined` while the field is empty. */
	flagFrom: number | undefined;
	maxKb: number | undefined;
	alert: Alert | '';
};

/** The bounds of what is sent, in KB. */
export const KB = { least: 1, most: 1024, suggested: 32 } as const;

export function sessionQuestionForm(saved: AgentExpert | null): SessionQuestionForm {
	const asks = saved?.session_question ?? null;
	return {
		axis: saved?.axis ?? '',
		description: saved?.description ?? '',
		enabled: saved?.enabled ?? true,
		questionId: asks?.question_id ?? '',
		detectorId: asks?.detector_id ?? '',
		// A stored value is a 32-bit float: 0.7 comes back as 0.699999988.
		flagFrom: asks ? Number(asks.flag_from.toFixed(4)) : 0.5,
		maxKb: asks ? asks.max_bytes / 1024 : KB.suggested,
		alert: asks ? (asks.alert ?? '') : 'minor',
	};
}

/** Why the question cannot be asked, or `null`. */
export function askingProblem(form: SessionQuestionForm): string | null {
	if (!form.questionId) return 'Choose a question';
	if (!form.detectorId) return 'Choose the decision model that answers';
	const { flagFrom, maxKb } = form;
	if (flagFrom === undefined || !(flagFrom > 0 && flagFrom <= 1)) return 'The probability is over 0 and at most 1';
	if (maxKb === undefined || !(maxKb >= KB.least && maxKb <= KB.most)) return 'The size is between 1 and 1,024 KB';
	return null;
}

/** Why the form cannot be saved, or `null`. */
export function expertProblem(form: SessionQuestionForm): string | null {
	const name = form.axis.trim();
	if (!name) return 'The expert needs a name';
	if (!/^[a-z0-9][a-z0-9_-]*$/.test(name)) return 'A name has lowercase letters, digits and underscores';
	return askingProblem(form);
}

/** What is sent for a form without a problem. */
export function sessionQuestionBody(form: SessionQuestionForm): Settings {
	return {
		question_id: form.questionId,
		detector_id: form.detectorId,
		flag_from: form.flagFrom ?? 0,
		max_bytes: Math.round((form.maxKb ?? 0) * 1024),
		alert: form.alert || null,
	};
}

/** Whether a detector that would read sessions also answers the guardrail,
 *  where a user waits for it. */
export function alsoGuards(detector: Pick<Detector, 'used_by'> | undefined): boolean {
	return detector?.used_by.some((use) => use.type === 'guardrail_check') ?? false;
}

const UUID = /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi;

/** The session named by its id, or by the address of its page: the last id in it. */
export function sessionIdIn(text: string): string | null {
	return text.split(/[?#]/)[0].match(UUID)?.at(-1)?.toLowerCase() ?? null;
}

export const STATUSES: Record<AnswerStatus, { label: string; color: TagColor; hint: string }> = {
	flagged: { label: 'Flagged', color: 'amber', hint: 'The probability of a finding reached the threshold.' },
	clean: { label: 'Clean', color: 'teal', hint: 'The session was read whole, and nothing was found.' },
	partly_read: { label: 'Partly read', color: 'neutral', hint: 'Nothing was found in the part that was read. The rest was not read.' },
	not_judged: { label: 'Not judged', color: 'neutral', hint: 'There is no answer about this session.' },
	waiting: { label: 'Waiting', color: 'neutral', hint: 'There is no answer yet. The question is asked again in the next cycles.' },
};

const CAUSES: Record<Schemas['AnswerCause'], string> = {
	too_long: 'The session is too long for the model. Send less of it: lower the size in the expert.',
	rejected: 'The decision model refused the request.',
	no_answer: 'The decision model answered, but not this question.',
	timeout: 'No answer came in time.',
	unreadable: 'What came back is not the answer of a decision model.',
	failed: 'The decision model failed on this session, or closed the connection.',
	away: 'The decision model could not be asked.',
	session: 'What is stored of the session cannot be read.',
};

/** What an answer says beside its status, as sentences. */
export function answerDetail(answer: Pick<SessionAnswer, 'status' | 'cause' | 'probability' | 'share_read'>): string {
	const parts = [];
	if (answer.probability !== null) parts.push(`The probability of a finding is ${answer.probability.toFixed(2)}.`);
	if (answer.cause) parts.push(CAUSES[answer.cause]);
	const share = answer.share_read;
	// Rounded down: 99.9 % is not "100 %".
	if (share !== null && share < 1) parts.push(`${Math.floor(share * 100)}% of the session was read.`);
	return parts.join(' ');
}

/** What the trial on one session says, as sentences. */
export function sessionTrialText(trial: SessionTrial): string {
	if (trial.probability === null) return `No answer: ${trial.error ?? 'the session was not read'}.`;
	return `${STATUSES[trial.status].label}. ${answerDetail(trial)}`;
}

/** How often a wording finds something, among the sessions it flagged or read
 *  whole: one read in part says nothing about its rest. */
export function flaggedRate(counts: { flagged: number; clean: number }): string {
	const judged = counts.flagged + counts.clean;
	return judged === 0 ? '--' : `${Math.round((counts.flagged / judged) * 100)}%`;
}
