import { describe, expect, it } from 'vitest';
import {
	CATEGORIES,
	chosenRaisers,
	newRule,
	newTrigger,
	parseHeaders,
	raiserOptions,
	ruleProblem,
	triggerText,
	TRIGGERS,
	withDestination,
	withSends,
	withTrigger,
	type Destination,
	type ExportRaiser,
	type ExportRule,
} from './exportRules.js';

const rule = (over: Partial<ExportRule> = {}): ExportRule => ({ ...newRule('d1'), ...over });

const expert = (id: string, name: string): ExportRaiser => ({ kind: 'expert', id, name });

describe('export rules', () => {
	it('a_new_rule_sends_nothing_by_itself_and_is_redacted', () => {
		expect(rule()).toMatchObject({ trigger: { type: 'manual' }, sends: 'session', content_level: 'redacted' });
	});

	it('a_trigger_that_detects_nothing_drops_the_event_and_the_haste', () => {
		const alert = rule({ trigger: newTrigger('alert'), sends: 'both', at_once: true });
		expect(withTrigger(alert, 'guardrail')).toMatchObject({ sends: 'both', at_once: true });
		for (const plain of ['sample', 'manual'] as const) {
			expect(withTrigger(alert, plain), plain).toMatchObject({ sends: 'session', at_once: false });
		}
	});

	it('a_destination_that_takes_no_events_is_sent_none', () => {
		const alert = rule({ trigger: newTrigger('alert'), sends: 'event' });
		const takes = (accepts_events: boolean) => ({ accepts_events }) as Destination;
		expect(withDestination(alert, takes(true), 'd2')).toMatchObject({ destination_id: 'd2', sends: 'event' });
		expect(withDestination(alert, takes(false), 'd2').sends).toBe('session');
		expect(withDestination(alert, undefined, 'd2').sends).toBe('session');
	});

	it('a_rule_that_sends_only_events_keeps_no_hidden_level', () => {
		const full = rule({ trigger: newTrigger('alert'), content_level: 'full', at_once: true });
		expect(withSends(full, 'event')).toMatchObject({ sends: 'event', content_level: 'redacted', at_once: false });
		expect(withSends(full, 'both')).toMatchObject({ sends: 'both', content_level: 'full', at_once: true });
	});

	it('every_trigger_reads_as_a_sentence', () => {
		for (const { value } of TRIGGERS) expect(triggerText(newTrigger(value)), value).not.toBe('');
		expect(triggerText({ type: 'alert', min_level: 'major', raisers: [expert('e1', 'quality'), expert('e2', 'security')] })).toBe(
			'“Quality” or “Security” raises an alert (major)',
		);
		expect(triggerText({ type: 'guardrail', categories: ['pii'], blocked_only: true })).toBe('the guardrail blocks personal data');
	});

	it('a_raiser_that_no_longer_exists_is_shown_and_can_be_taken_out', () => {
		const [quality, rude, old] = [expert('e1', 'quality'), { kind: 'question' as const, id: 'q1', name: 'quality' }, expert('e9', 'old_one')];
		const all = [quality, rude];
		// An expert and a question of one name are two chips.
		expect(raiserOptions(all, []).map((o) => o.value)).toEqual(['e1', 'q1']);
		const options = raiserOptions(all, [quality, old]);
		expect(options.map((o) => o.value)).toEqual(['e1', 'q1', 'e9']);
		expect(options[2].label).toContain('no longer exists');
		expect(chosenRaisers(all, [quality, old], ['e9', 'q1'])).toEqual([old, rude]);
		expect(chosenRaisers(all, [quality, old], ['e1'])).toEqual([quality]);
	});

	it('every_category_has_its_own_name', () => {
		expect(new Set(CATEGORIES.map((c) => c.label)).size).toBe(CATEGORIES.length);
		expect(CATEGORIES.map((c) => c.value)).toContain('policy');
	});

	it('a_share_is_over_0_and_at_most_100', () => {
		const at = (percent: number) => ruleProblem(rule({ trigger: { type: 'sample', percent } }));
		expect([0, 0.1, 100, 100.1, NaN].map((p) => at(p) === null)).toEqual([false, true, true, false, false]);
		expect(ruleProblem(rule({ destination_id: '' }))).not.toBeNull();
	});
});

describe('parseHeaders', () => {
	it('reads_a_name_and_a_value_per_line', () => {
		expect(parseHeaders('Authorization: Bearer a:b\n\n X-Key :  1 ')).toEqual({ headers: { Authorization: 'Bearer a:b', 'X-Key': '1' } });
		expect(parseHeaders('')).toEqual({ headers: {} });
		expect(parseHeaders('Authorization Bearer')).toEqual({ bad: 'Authorization Bearer' });
		expect(parseHeaders(': x')).toEqual({ bad: ': x' });
	});
});
