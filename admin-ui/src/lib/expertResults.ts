/**
 * What the experts that give a score answered about finished sessions, as the
 * console words it.
 */
import { m } from '#lib/paraglide/messages.js';
import type { components } from '#lib/generated/api-types.js';
import { scoreText, type ResultBadge } from './detectorResults.js';
import { formatPercent } from './formatters.js';

type Schemas = components['schemas'];
export type SessionAnswer = Schemas['SessionAnswer'];
type AnswerStatus = Schemas['AnswerStatus'];

/** What a list can be narrowed to, each with its words. `checked` is any answer. */
export const RESULT_IS: Record<Schemas['ExpertResultIs'], string> = {
	get flagged() { return m.detector_result_found(); },
	get clean() { return m.detector_result_clean(); },
	get checked() { return m.detector_result_checked(); },
	get not_checked() { return m.detector_result_not_checked(); },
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
	return counts.checked === 0 ? '--' : formatPercent((counts.flagged / counts.checked) * 100, 0);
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
	flagged: { get label() { return m.detector_result_problem(); }, color: 'amber', get hint() { return m.expert_result_problem_hint(); } },
	clean: { get label() { return m.detector_result_clean(); }, color: 'teal', get hint() { return m.expert_result_clean_hint(); } },
	partly_read: { get label() { return m.expert_result_partly_read(); }, color: 'neutral', get hint() { return m.expert_result_partly_read_hint(); } },
	not_judged: { get label() { return m.detector_result_not_checked(); }, color: 'neutral', get hint() { return m.expert_result_not_judged_hint(); } },
	waiting: { get label() { return m.expert_result_waiting(); }, color: 'neutral', get hint() { return m.expert_result_waiting_hint(); } },
};

const SESSION_CAUSES: Record<Schemas['AnswerCause'], string> = {
	get too_long() { return m.expert_cause_too_long(); },
	get rejected() { return m.expert_cause_rejected(); },
	get no_answer() { return m.expert_cause_no_answer(); },
	get timeout() { return m.expert_cause_timeout(); },
	get unreadable() { return m.expert_cause_unreadable(); },
	get failed() { return m.expert_cause_failed(); },
	get away() { return m.expert_cause_away(); },
	get session() { return m.expert_cause_session(); },
};

/** What an answer says beside its status, as sentences. */
export function answerDetail(answer: Pick<SessionAnswer, 'cause' | 'answer' | 'probability' | 'flag_from' | 'share_read'>): string {
	const parts = [];
	if (answer.probability !== null) parts.push(`${scoreText(answer.answer, answer.probability, answer.flag_from)}.`);
	if (answer.cause) parts.push(SESSION_CAUSES[answer.cause]);
	const share = answer.share_read;
	// Rounded down: 99.9 % is not "100 %".
	if (share !== null && share < 1) parts.push(m.expert_share_read({ share: Math.floor(share * 100) }));
	return parts.join(' ');
}
