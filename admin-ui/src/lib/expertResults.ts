/**
 * What the experts that give a score answered about finished sessions, as the
 * console words it.
 */
import type { components } from '#lib/generated/api-types.js';
import { scoreText, type ResultBadge } from './detectorResults.js';

type Schemas = components['schemas'];
export type SessionAnswer = Schemas['SessionAnswer'];
type AnswerStatus = Schemas['AnswerStatus'];

/** What a list can be narrowed to, each with its words. `checked` is any answer. */
export const RESULT_IS: Record<Schemas['ExpertResultIs'], string> = {
	flagged: 'Problem found',
	clean: 'Clean',
	checked: 'Checked (problem or clean)',
	not_checked: 'Could not check',
};
export const RESULT_FILTERS = Object.keys(RESULT_IS) as Schemas['ExpertResultIs'][];

/** One expert on the dashboard, over the shown period. */
export type ExpertFigures = {
	id: string;
	name: string;
	/** No profile runs it. */
	nowhere: boolean;
	checked: number;
	flagged: number;
	not_checked: number;
};

/** The share of what was read that is a problem; what could not be read says
 *  nothing of either. */
export function flaggedShare(counts: { checked: number; flagged: number }): string {
	return counts.checked === 0 ? '--' : `${Math.round((counts.flagged / counts.checked) * 100)}%`;
}

/** The figures of an expert over every wording it had. A session read in part and
 *  without a problem was checked; one that waits is not checked yet, as in the Sessions
 *  list. */
export function sessionFigures(wordings: readonly Schemas['WordingSummary'][]): Pick<ExpertFigures, 'checked' | 'flagged' | 'not_checked'> {
	const sum = (of: (row: Schemas['WordingSummary']) => number) => wordings.reduce((total, row) => total + of(row), 0);
	const flagged = sum((w) => w.flagged);
	return { checked: flagged + sum((w) => w.clean + w.partly_read), flagged, not_checked: sum((w) => w.not_judged + w.waiting) };
}

export const STATUSES: Record<AnswerStatus, ResultBadge> = {
	flagged: { label: 'Problem', color: 'amber', hint: 'An answer that is a problem reached its limit.' },
	clean: { label: 'Clean', color: 'teal', hint: 'The session was read whole, and no problem reached its limit.' },
	partly_read: { label: 'Partly read', color: 'neutral', hint: 'Nothing was found in the part that was read. The rest was not read.' },
	not_judged: { label: 'Could not check', color: 'neutral', hint: 'There is no answer about this session.' },
	waiting: { label: 'Waiting', color: 'neutral', hint: 'There is no answer yet. The expert asks again in the next cycles.' },
};

const SESSION_CAUSES: Record<Schemas['AnswerCause'], string> = {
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
export function answerDetail(answer: Pick<SessionAnswer, 'cause' | 'answer' | 'probability' | 'flag_from' | 'share_read'>): string {
	const parts = [];
	if (answer.probability !== null) parts.push(`${scoreText(answer.answer, answer.probability, answer.flag_from)}.`);
	if (answer.cause) parts.push(SESSION_CAUSES[answer.cause]);
	const share = answer.share_read;
	// Rounded down: 99.9 % is not "100 %".
	if (share !== null && share < 1) parts.push(`${Math.floor(share * 100)}% of the session was read.`);
	return parts.join(' ');
}
