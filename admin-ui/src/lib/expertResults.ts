/**
 * What the experts that give a score answered, as the console words it: about a
 * text or a tool call while a request passed, and about a finished session.
 */
import type { components } from '#lib/generated/api-types.js';
import type { TagColor } from './components/TagBadge.svelte';
import { m } from './paraglide/messages.js';
import type { Locale } from './paraglide/runtime.js';

type Schemas = components['schemas'];
export type ExpertResult = Schemas['ExpertResultEntry'];
export type Verdict = Schemas['ExpertVerdict'];
export type SessionAnswer = Schemas['SessionAnswer'];
type AnswerStatus = Schemas['AnswerStatus'];

type Badge = { label: string; color: TagColor; hint: string };

export const VERDICTS: Record<Verdict, Badge> = {
	flagged: { label: 'Flagged', color: 'amber', hint: 'The score reached the limit of the expert.' },
	clean: { label: 'Clean', color: 'teal', hint: 'It was read, and the score is under the limit.' },
	not_checked: { label: 'Could not check', color: 'neutral', hint: 'No model answered: nothing is known of it.' },
};

export const VERDICT_VALUES = ['flagged', 'clean', 'not_checked'] as const satisfies readonly Verdict[];

/** What a list can be narrowed to: one result, or `checked`, any that is an answer. */
export const RESULT_FILTERS = ['checked', ...VERDICT_VALUES] as const satisfies readonly Schemas['ExpertResultIs'][];

/** A closed set of words, and the raw one a newer server may send. */
function worded(words: Readonly<Record<string, string>>, value: string): string {
	return Object.hasOwn(words, value) ? words[value] : value;
}

const CAUSES: Readonly<Record<string, typeof m.event_cause_none>> = {
	timeout: m.event_cause_timeout,
	failed: m.event_cause_failed,
	no_model: m.event_cause_no_model,
	no_access: m.event_cause_no_access,
	rate_limited: m.event_cause_rate_limited,
	over_budget: m.event_cause_over_budget,
	too_long: m.event_cause_too_long,
	too_many: m.event_cause_too_many,
	busy: m.event_cause_busy,
	incomplete: m.event_cause_incomplete,
	no_request: m.event_cause_no_request,
	settings: m.event_cause_settings,
	// Those of a detector.
	transport: m.event_cause_transport,
	parse: m.event_cause_parse,
	invalid_url: m.event_cause_invalid_url,
	round_budget: m.event_cause_round_budget,
	refused: m.event_cause_refused,
	incomplete_scan: m.event_cause_incomplete,
	pii_incomplete: m.event_cause_pii_incomplete,
	pii_unfinished: m.event_cause_pii_unfinished,
	credential: m.event_cause_credential,
	credential_refused: m.event_cause_credential_refused,
};

/** Why nothing was answered. In English, as the pages of the console are; a
 *  part that both planes show passes the reader's language. */
export function causeText(cause: string | null, locale: Locale = 'en'): string {
	if (cause === null) return m.event_cause_none({}, { locale });
	return Object.hasOwn(CAUSES, cause) ? CAUSES[cause]({}, { locale }) : cause;
}

const ACTIONS: Readonly<Record<string, string>> = {
	passed: 'Let through',
	recorded: 'Recorded only',
	refused: 'Refused',
	replaced: 'Replaced by a notice',
	not_checked: 'Could not check',
	repeated: 'Recorded on an earlier request',
	replaced_again: 'Replaced again',
};

/** What the gateway did with what the expert said. */
export function actionText(action: string): string {
	return worded(ACTIONS, action);
}

/** The score beside its limit: "0.98, flags from 0.85". */
export function scoreText(result: Pick<ExpertResult, 'probability' | 'flag_from'>): string {
	return result.probability === null ? '--' : `${result.probability.toFixed(2)}, flags from ${result.flag_from.toFixed(2)}`;
}

/** The share of what was read that is flagged; what could not be read says
 *  nothing of either. */
export function flaggedShare(counts: { checked: number; flagged: number }): string {
	return counts.checked === 0 ? '--' : `${Math.round((counts.flagged / counts.checked) * 100)}%`;
}

/** One expert on the dashboard, over the shown period. */
export type ExpertFigures = {
	id: string;
	name: string;
	/** What it reads, in words. */
	reads: string;
	/** It reads while a request passes; else finished sessions. */
	live: boolean;
	/** No profile runs it. */
	nowhere: boolean;
	checked: number;
	flagged: number;
	not_checked: number;
	causes: { cause: string; count: number }[];
};

/** The figures of a live expert: one row of the summary for each model it asked. */
export function liveFigures(rows: readonly Schemas['ExpertCounts'][], id: string): Pick<ExpertFigures, 'checked' | 'flagged' | 'not_checked' | 'causes'> {
	const mine = rows.filter((row) => row.expert_id === id);
	const causes = new Map<string, number>();
	// Every row of an expert carries the causes of the expert, not of its model.
	for (const { cause, count } of mine[0]?.causes ?? []) causes.set(cause, count);
	const sum = (of: (row: Schemas['ExpertCounts']) => number) => mine.reduce((total, row) => total + of(row), 0);
	return {
		checked: sum((row) => row.checked),
		flagged: sum((row) => row.flagged),
		not_checked: sum((row) => row.not_checked),
		causes: [...causes].map(([cause, count]) => ({ cause, count })),
	};
}

/** The figures of an expert that reads finished sessions, over every wording it
 *  had. A session read in part and not flagged was checked; one that waits
 *  is not checked yet, as in the Sessions list. */
export function sessionFigures(wordings: readonly Schemas['WordingSummary'][]): Pick<ExpertFigures, 'checked' | 'flagged' | 'not_checked' | 'causes'> {
	const sum = (of: (row: Schemas['WordingSummary']) => number) => wordings.reduce((total, row) => total + of(row), 0);
	const flagged = sum((w) => w.flagged);
	return { checked: flagged + sum((w) => w.clean + w.partly_read), flagged, not_checked: sum((w) => w.not_judged + w.waiting), causes: [] };
}

// ── A finished session ───────────────────────────────────────────────────

export const STATUSES: Record<AnswerStatus, Badge> = {
	flagged: { label: 'Flagged', color: 'amber', hint: 'The score reached the limit of the expert.' },
	clean: { label: 'Clean', color: 'teal', hint: 'The session was read whole, and the score is under the limit.' },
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
export function answerDetail(answer: Pick<SessionAnswer, 'cause' | 'probability' | 'flag_from' | 'share_read'>): string {
	const parts = [];
	if (answer.probability !== null) parts.push(`Score ${scoreText(answer)}.`);
	if (answer.cause) parts.push(SESSION_CAUSES[answer.cause]);
	const share = answer.share_read;
	// Rounded down: 99.9 % is not "100 %".
	if (share !== null && share < 1) parts.push(`${Math.floor(share * 100)}% of the session was read.`);
	return parts.join(' ');
}
