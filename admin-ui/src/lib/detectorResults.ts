/**
 * What the detectors of the guardrail said while requests passed, as the console
 * words it: the result, what became of the text, and why nothing was said.
 */
import type { components } from '#lib/generated/api-types.js';
import { categoryText } from './findings.js';
import { formatDecimal } from './formatters.js';
import type { TagColor } from './components/TagBadge.svelte';
import { m } from './paraglide/messages.js';
import type { Locale } from './paraglide/runtime.js';

type Schemas = components['schemas'];
export type DetectorResult = Schemas['DetectorResultEntry'];
export type Verdict = Schemas['DetectorVerdict'];

export type ResultBadge = { label: string; color: TagColor; hint: string };

export const VERDICTS: Record<Verdict, ResultBadge> = {
	flagged: { get label() { return m.detector_result_problem(); }, color: 'amber', get hint() { return m.detector_result_problem_hint(); } },
	clean: { get label() { return m.detector_result_clean(); }, color: 'teal', get hint() { return m.detector_result_clean_hint(); } },
	not_checked: { get label() { return m.detector_result_not_checked(); }, color: 'neutral', get hint() { return m.detector_result_not_checked_hint(); } },
};

/** What a list can be narrowed to, each with its words. `checked` is any answer. */
export const RESULT_IS: Record<Schemas['DetectorResultIs'], string> = {
	get flagged() { return m.detector_result_found(); },
	get blocked() { return m.detector_result_stopped(); },
	get clean() { return m.detector_result_clean(); },
	get checked() { return m.detector_result_checked(); },
	get not_checked() { return m.detector_result_not_checked(); },
};
export const RESULT_FILTERS = Object.keys(RESULT_IS) as Schemas['DetectorResultIs'][];

/** What a classifier took a text for; `null` where the detector's name says it. */
export function takenFor(result: Pick<DetectorResult, 'detector' | 'detector_kind' | 'category'>): string | null {
	if (result.detector_kind !== 'classifier' || !result.category) return null;
	const what = categoryText(result.category);
	return what.toLowerCase() === result.detector.trim().toLowerCase() ? null : what;
}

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
	transport: m.event_cause_transport,
	parse: m.event_cause_parse,
	invalid_url: m.event_cause_invalid_url,
	out_of_time: m.event_cause_timeout,
	too_much_text: m.event_cause_too_many,
	// What an earlier release said of either.
	round_budget: m.event_cause_round_budget,
	refused: m.event_cause_refused,
	incomplete_scan: m.event_cause_incomplete,
	pii_incomplete: m.event_cause_pii_incomplete,
	pii_unfinished: m.event_cause_pii_unfinished,
	credential: m.event_cause_credential,
	credential_refused: m.event_cause_credential_refused,
};

/** Why nothing was answered, in the reader's language unless another is named. */
export function causeText(cause: string | null, locale?: Locale): string {
	if (cause === null) return m.event_cause_none({}, { locale });
	return Object.hasOwn(CAUSES, cause) ? CAUSES[cause]({}, { locale }) : cause;
}

const ACTIONS: Readonly<Record<string, string>> = {
	get passed() { return m.detector_action_passed(); },
	get recorded() { return m.detector_action_recorded(); },
	get refused() { return m.detector_action_refused(); },
	get replaced() { return m.detector_action_replaced(); },
	get not_checked() { return m.detector_result_not_checked(); },
	get repeated() { return m.detector_action_repeated(); },
	get replaced_again() { return m.detector_action_replaced_again(); },
};

/** What the gateway did with what the detector said. */
export function actionText(action: string): string {
	return worded(ACTIONS, action);
}

/** The answer that decided, its score and its limit: "legal: 0.50 (a problem
 *  from 0.45)". A classifier has no answer to name, and a hosted one no limit. */
export function scoreText(answer: string | null, score: number | null, from: number | null): string {
	if (score === null) return '--';
	const shown = from === null ? formatDecimal(score, 2) : m.detector_score_from({ score: formatDecimal(score, 2), from: formatDecimal(from, 2) });
	return answer === null ? shown : m.detector_score_answer({ answer, score: shown });
}
