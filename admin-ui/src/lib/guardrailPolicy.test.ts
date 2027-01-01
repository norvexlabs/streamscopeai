import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
	addable, addTo, bandOf, BANDS, changesText, checkKey, checkLabel, confirmText, draftOf, follows, heldBand, heldEntities, linesOf, lineView,
	offRefusal, patchOf, piiProblem, rebase, removeFrom, runs, TEXTS, thresholdOf, whyFindsNothing,
	type Check, type CheckView, type Draft, type Place, type Policy, type Saved,
} from './guardrailPolicy.js';

const OFF: Check = { mode: 'off', on_error: 'open', level: 'major', notify: false, spotlight: false };
const OBSERVE: Check = { ...OFF, mode: 'observe' };
const BLOCK: Check = { ...OFF, mode: 'enforce' };
/** A lock of Observe, stopping what goes unread. */
const HELD: Check = { ...OBSERVE, on_error: 'closed' };

const C = 'classifier:c1';
const Q = 'question:q1';
const NAMES: Record<string, string> = { [C]: 'Injection', [Q]: 'Too rude?' };

/** A line with no value of its own: what it inherits is what runs. */
const row = (check: CheckView['check'], kind: string, over: Partial<CheckView> = {}): CheckView => {
	const inherited = over.inherited ?? OFF;
	return {
		check, kind, detector: NAMES[kind] ?? null, mode: null, on_error: null, level: null, notify: null, spotlight: null,
		inherited, locked: false, floor: null, effective: inherited, ...over,
	};
};
/** A line the profile runs in Observe. */
const on = (check: CheckView['check'], kind: string, over: Partial<CheckView> = {}) => row(check, kind, { mode: 'observe', effective: OBSERVE, ...over });

type Text = Policy['texts'][number];
const reader = (kind: Text['readers'][number]['kind'], over: Partial<Text['readers'][number]> = {}): Text['readers'][number] => ({
	kind, built_in: { ...OFF, level: kind === 'classifier' ? 'major' : 'minor' }, can_stop: true, can_fail: kind !== 'pii', takes_spotlight: false, ...over,
});
const BOTH = [reader('classifier'), reader('question')];
/** What the server says of each text. */
const TEXT_READERS: Text[] = [
	{ check: 'user_messages', readers: [...BOTH, reader('pii')] },
	{ check: 'client_tool_results', readers: BOTH },
	{ check: 'mcp_results', readers: BOTH },
	{ check: 'web_pages', readers: [reader('classifier', { takes_spotlight: true }), reader('question')] },
	{ check: 'agent_content', readers: [...BOTH, reader('pii')] },
	{ check: 'tool_descriptions', readers: [reader('classifier')] },
	{ check: 'tool_calls', readers: [reader('question', { can_stop: false, can_fail: false })] },
	{ check: 'tool_arguments', readers: [reader('pii')] },
	{ check: 'model_responses', readers: [reader('pii')] },
];

const policy = (checks: CheckView[], over: Partial<Policy> = {}): Policy => ({
	checks,
	texts: TEXT_READERS,
	pii: {
		entities: null, threshold: null, redaction_placeholder: null,
		inherited: { entities: ['EMAIL_ADDRESS', 'CREDIT_CARD'], threshold: 0.5, redaction_placeholder: '[REDACTED:{entity}]' },
		effective: { entities: ['EMAIL_ADDRESS', 'CREDIT_CARD'], threshold: 0.5, redaction_placeholder: '[REDACTED:{entity}]' },
	},
	pii_entity_types: ['EMAIL_ADDRESS', 'CREDIT_CARD', 'FR_NIR'],
	pii_argument_entity_types: ['CREDIT_CARD', 'FR_NIR'],
	...over,
});
const saved = (place: Place, checks: CheckView[], over: Partial<Policy> = {}): Saved => ({ policy: policy(checks, over), place });

const MCP = checkKey({ check: 'mcp_results', kind: C });
const values = (options: { value: string }[]) => options.map((o) => o.value);
/** The view of the first line, as saved. */
const first = (s: Saved) => lineView(s, s.policy.checks[0], draftOf(s.policy).checks[checkKey(s.policy.checks[0])]);
const names = (s: Saved, draft: Draft, text: CheckView['check']) => linesOf(s, draft, text).map((v) => v.kind);
/** A line held by the Default's lock, with this value of the profile's own. */
const lockedAt = (place: 'layered' | 'standalone', own: Partial<CheckView> = {}) =>
	saved(place, [row('mcp_results', C, { inherited: place === 'layered' ? HELD : OFF, floor: HELD, effective: HELD, ...own })]);

describe('which detectors read a text', () => {
	it('those_the_profile_owns_a_value_of_and_those_the_default_runs_for_a_layered_one', () => {
		const checks = [on('mcp_results', C), row('mcp_results', Q, { inherited: OBSERVE }), row('web_pages', C)];
		const at = (place: Place) => { const s = saved(place, checks); return names(s, draftOf(s.policy), 'mcp_results'); };
		expect(at('layered')).toEqual([C, Q]);
		// The two others do not take the Default's: only what they own is there.
		expect([at('standalone'), at('default')]).toEqual([[C], [C]]);
		const s = saved('layered', checks);
		expect(names(s, draftOf(s.policy), 'web_pages')).toEqual([]);
	});

	it('a_lock_puts_a_line_on_every_profile', () => {
		const s = lockedAt('standalone');
		expect(names(s, draftOf(s.policy), 'mcp_results')).toEqual([C]);
	});

	it('personal_information_shows_while_it_runs_whether_or_not_the_profile_owns_a_value', () => {
		const at = (view: CheckView) => { const s = saved('standalone', [view]); return names(s, draftOf(s.policy), 'user_messages'); };
		expect(at(row('user_messages', 'pii', { inherited: OBSERVE }))).toEqual(['pii']);
		expect(at(row('user_messages', 'pii', { inherited: OBSERVE, mode: 'off', effective: OFF }))).toEqual([]);
	});

	it('every_text_takes_a_detector_and_an_unknown_one_keeps_its_raw_name', () => {
		const s = saved('default', []);
		const all = [{ id: 'c1', name: 'Injection', kind: 'classifier' as const }, { id: 'q1', name: 'Too rude?', kind: 'question' as const }];
		const offered = Object.fromEntries(TEXTS.map((text) => [text, addable(s, draftOf(s.policy), text, all).map((d) => d.kind)]));
		expect(offered).toEqual({
			user_messages: [C, Q, 'pii'], client_tool_results: [C, Q], mcp_results: [C, Q], web_pages: [C, Q], agent_content: [C, Q, 'pii'],
			tool_descriptions: [C], tool_calls: [Q], tool_arguments: ['pii'], model_responses: ['pii'],
		});
		expect(checkLabel('a_later_text')).toBe('a_later_text');
	});
});

describe('adding and removing', () => {
	const add = (s: Saved, draft: Draft, text: CheckView['check'], kind: string) => {
		const found = addable(s, draft, text, [{ id: 'c1', name: 'Injection', kind: 'classifier' }, { id: 'q1', name: 'Too rude?', kind: 'question' }]).find((d) => d.kind === kind);
		if (!found) throw new Error(`${kind} is not offered`);
		addTo(s, draft, text, found);
	};

	it('a_new_line_starts_in_observe_and_is_taken_back_without_a_trace', () => {
		const s = saved('standalone', []);
		const draft = draftOf(s.policy);
		add(s, draft, 'mcp_results', Q);
		expect(names(s, draft, 'mcp_results')).toEqual([Q]);
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: Q, mode: 'observe' }]);
		// It is there: not offered twice.
		expect(() => add(s, draft, 'mcp_results', Q)).toThrow('not offered');
		removeFrom(draft, linesOf(s, draft, 'mcp_results')[0]);
		expect(patchOf(s, draft)).toBeNull();
		expect(names(s, draft, 'mcp_results')).toEqual([]);
	});

	it('a_classifier_on_a_web_page_tells_the_model_from_the_start_and_no_other_does', () => {
		const s = saved('standalone', []);
		const draft = draftOf(s.policy);
		add(s, draft, 'web_pages', C);
		add(s, draft, 'web_pages', Q);
		expect(patchOf(s, draft)?.checks).toEqual([
			{ check: 'web_pages', kind: C, mode: 'observe', spotlight: true },
			{ check: 'web_pages', kind: Q, mode: 'observe' },
		]);
	});

	it('removing_a_detector_gives_up_every_value_it_had_and_its_lock', () => {
		const s = saved('default', [on('mcp_results', C, { on_error: 'closed', notify: true, locked: true })]);
		const draft = draftOf(s.policy);
		removeFrom(draft, s.policy.checks[0]);
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: C, mode: null, on_error: null, notify: null, locked: false }]);
		expect(names(s, draft, 'mcp_results')).toEqual([]);
	});

	it('removing_personal_information_turns_it_off_where_it_runs_unasked', () => {
		const s = saved('standalone', [row('user_messages', 'pii', { inherited: OBSERVE })]);
		const draft = draftOf(s.policy);
		removeFrom(draft, s.policy.checks[0]);
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'user_messages', kind: 'pii', mode: 'off' }]);
		expect(names(s, draft, 'user_messages')).toEqual([]);
		// And it can be put back.
		add(s, draft, 'user_messages', 'pii');
		expect(names(s, draft, 'user_messages')).toEqual(['pii']);
		expect(patchOf(s, draft)).toBeNull();
	});
});

describe('what a line offers', () => {
	it('off_and_follow_only_over_a_line_the_default_runs', () => {
		const checks = [on('mcp_results', C, { inherited: OBSERVE })];
		const layered = first(saved('layered', checks));
		expect(values(layered.modes)).toEqual(['follow', 'off', 'observe', 'enforce']);
		expect(layered.modes[0].label).toBe('Follow the Default (Observe)');
		expect(values(layered.levels)).toEqual(['follow', 'minor', 'major']);
		// Elsewhere it is taken off the text instead.
		for (const s of [saved('standalone', checks), saved('default', checks), saved('layered', [on('mcp_results', C)])]) {
			expect(values(first(s).modes)).toEqual(['observe', 'enforce']);
			expect(first(s).follow).toBeNull();
		}
	});

	it('a_line_that_is_off_shows_off', () => {
		const view = first(saved('standalone', [row('mcp_results', C, { mode: 'off', notify: true })]));
		expect([view.mode, values(view.modes)]).toEqual(['off', ['off', 'observe', 'enforce']]);
	});

	it('what_to_do_without_an_answer_only_where_something_is_stopped', () => {
		const onErrors = (check: CheckView['check'], kind: string, mode: Check['mode']) => values(first(saved('standalone', [row(check, kind, { mode })])).onErrors);
		expect(onErrors('mcp_results', C, 'enforce')).toEqual(['open', 'closed']);
		expect(onErrors('mcp_results', C, 'observe')).toEqual([]);
		expect(onErrors('user_messages', 'pii', 'enforce')).toEqual([]);
	});

	it('a_tool_call_is_only_recorded', () => {
		expect(values(first(saved('standalone', [on('tool_calls', Q)])).modes)).toEqual(['observe']);
		expect(values(first(saved('layered', [row('tool_calls', Q, { inherited: OBSERVE })])).modes)).toEqual(['follow', 'off', 'observe']);
		expect(values(first(saved('standalone', [row('tool_calls', Q, { floor: OBSERVE })])).modes)).toEqual(['follow', 'observe']);
	});

	it.each([
		['below', { mode: 'off', on_error: 'open', level: 'minor' }, 'observe'],
		['at', { mode: 'observe', on_error: 'closed', level: 'major' }, 'observe'],
		['above', { mode: 'enforce', on_error: 'closed', level: 'major' }, 'enforce'],
	] as const)('under_a_lock_nothing_below_it: own value %s the lock', (_, own, mode) => {
		for (const place of ['layered', 'standalone'] as const) {
			const view = first(lockedAt(place, own));
			expect(values(view.modes), place).toEqual(['follow', 'observe', 'enforce']);
			expect(values(view.levels), place).toEqual(['follow', 'major']);
			expect(view.held, place).toBe(true);
			expect(view.runs, place).toMatchObject({ mode, on_error: 'closed', level: 'major' });
			expect(values(view.modes)).toContain(view.mode);
			expect(values(view.levels)).toContain(view.level);
		}
	});

	it('a_held_line_takes_from_the_default_what_the_profile_does_not_own_on_a_standalone_one_too', () => {
		const floor: Check = { ...HELD, notify: true };
		const s = saved('standalone', [row('mcp_results', C, { floor, effective: floor })]);
		expect(first(s).runs).toEqual(floor);
		expect(first(s).follow?.notify).toBe('Follow the Default (On)');
		// To be told of nothing is no weakness: the lock leaves it.
		expect(first(saved('standalone', [row('mcp_results', C, { floor, notify: false })])).runs.notify).toBe(false);
	});

	it('a_weaker_value_is_named_with_what_the_lock_makes_of_it', () => {
		expect(first(lockedAt('layered', { mode: 'off' })).note).toBe('Mode: this profile says Off, the lock makes it Observe.');
		expect(first(lockedAt('standalone', { mode: 'enforce', on_error: 'open' })).note).toBe('Without an answer: this profile says Send it anyway, the lock makes it Stop it.');
		expect(first(lockedAt('standalone', { level: 'minor' })).note).toBe('Level: this profile says Minor, the lock makes it Major.');
		// Nothing to say at the lock, above it, or without a value.
		for (const own of [{ mode: 'observe' }, { mode: 'enforce', on_error: 'closed' }, {}] as const) expect(first(lockedAt('layered', own)).note).toBeNull();
	});

	it('the_default_must_unlock_before_off', () => {
		const s = saved('default', [row('user_messages', 'pii', { mode: 'off', locked: true })]);
		expect(values(first(s).modes)).toEqual(['observe', 'enforce']);
		expect(first(s).held).toBe(false);
	});
});

describe('what a save sends', () => {
	it('nothing_when_nothing_changed_and_only_the_changed_value_otherwise', () => {
		for (const place of ['default', 'standalone', 'layered'] as const) {
			const s = saved(place, [on('user_messages', C), on('mcp_results', C)]);
			const draft = draftOf(s.policy);
			expect(patchOf(s, draft), place).toBeNull();
			draft.checks[MCP].level = 'minor';
			expect(patchOf(s, draft), place).toEqual({ checks: [{ check: 'mcp_results', kind: C, level: 'minor' }], pii: null });
		}
	});

	it('following_the_default_again_is_null_and_not_left_out', () => {
		const s = saved('layered', [row('mcp_results', C, { inherited: OBSERVE, mode: 'enforce', level: 'minor' })]);
		const draft = draftOf(s.policy);
		Object.assign(draft.checks[MCP], { mode: null, level: null });
		expect(patchOf(s, draft)).toEqual({ checks: [{ check: 'mcp_results', kind: C, mode: null, level: null }], pii: null });
	});

	it('a_value_of_personal_information_equal_to_the_built_in_one_is_a_choice_on_a_layered_profile_only', () => {
		for (const [place, sent] of [['layered', true], ['standalone', false], ['default', false]] as const) {
			const s = saved(place, [row('user_messages', 'pii', { inherited: OBSERVE })]);
			const draft = draftOf(s.policy);
			draft.checks['pii@user_messages'].mode = 'observe';
			expect(patchOf(s, draft) !== null, place).toBe(sent);
		}
	});

	it('personal_information_values_go_one_by_one_and_the_order_of_types_is_no_change', () => {
		const s = saved('standalone', []);
		const draft = draftOf(s.policy);
		draft.pii.entities = ['CREDIT_CARD', 'EMAIL_ADDRESS'];
		expect(patchOf(s, draft)).toBeNull();
		draft.pii.entities = ['CREDIT_CARD'];
		expect(patchOf(s, draft)?.pii).toEqual({ entities: ['CREDIT_CARD'] });
		draft.pii = { ...draftOf(s.policy).pii, redaction_placeholder: '<{entity}>' };
		expect(patchOf(s, draft)?.pii).toEqual({ redaction_placeholder: '<{entity}>' });
	});

	it('a_lock_is_sent_from_the_default_alone_and_states_its_mode', () => {
		const checks = [row('user_messages', 'pii', { inherited: OBSERVE })];
		const s = saved('default', checks);
		const draft = draftOf(s.policy);
		draft.checks['pii@user_messages'].locked = true;
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'user_messages', kind: 'pii', locked: true, mode: 'observe' }]);
		expect(patchOf(saved('standalone', checks), draft)).toBeNull();
	});

	it('a_value_the_lock_raises_is_shown_raised_and_never_written', () => {
		const s = lockedAt('standalone', { mode: 'off', on_error: 'open' });
		const draft = draftOf(s.policy);
		expect(patchOf(s, draft)).toBeNull();
		draft.checks[MCP].mode = 'enforce';
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: C, mode: 'enforce' }]);
	});

	it('the_save_bar_names_each_part_that_changed_once', () => {
		const s = saved('standalone', [on('mcp_results', C), on('mcp_results', Q)]);
		const draft = draftOf(s.policy);
		for (const cell of Object.values(draft.checks)) cell.notify = true;
		draft.pii = { entities: [], threshold: 0.4, redaction_placeholder: '{entity}' };
		const patch = patchOf(s, draft);
		expect(patch && changesText(patch)).toBe('MCP results, what to find, sensitivity, mask text');
	});
});

describe('sensitivity', () => {
	it.each([
		[0.7, 'low'], [0.6999, 'medium'], [0.45, 'medium'], [0.4499, 'high'],
	] as const)('%d is %s', (threshold, band) => {
		expect(bandOf(threshold)).toBe(band);
	});

	it('a_picked_band_reads_back_as_itself_whatever_was_stored', () => {
		fc.assert(
			fc.property(
				fc.constantFrom(...BANDS),
				fc.option(fc.double({ min: 0, max: 1, noNaN: true })),
				(band, stored) => bandOf(thresholdOf(band, stored)) === band,
			),
		);
	});

	it('a_threshold_set_by_the_api_is_kept_by_picking_its_own_band', () => {
		expect(thresholdOf('medium', 0.6)).toBe(0.6);
		expect(thresholdOf('high', 0.6)).toBe(0.4);
	});

	it('what_the_lock_makes_of_personal_information_is_said_where_it_differs_and_only_for_the_saved_value', () => {
		const view = { own: 0.7, inherited: 0.5, effective: 0.5 };
		expect(heldBand(view, 0.7)).toBe('medium');
		expect(heldBand(view, 0.4)).toBeNull();
		expect(heldBand({ ...view, own: 0.6 }, 0.6)).toBeNull();
		expect(heldBand({ ...view, own: null }, null)).toBeNull();
	});

	it('the_types_a_lock_adds_are_those_the_profile_does_not_name', () => {
		const pii = policy([]).pii;
		const own = { ...pii, entities: ['FR_NIR'], effective: { ...pii.effective, entities: ['FR_NIR', 'EMAIL_ADDRESS', 'CREDIT_CARD'] } };
		const draft = { entities: ['FR_NIR'], threshold: null, redaction_placeholder: null };
		expect(heldEntities(own, draft)).toEqual(['EMAIL_ADDRESS', 'CREDIT_CARD']);
		expect(heldEntities(own, { ...draft, entities: ['EMAIL_ADDRESS'] })).toEqual(['CREDIT_CARD']);
		expect(heldEntities({ ...own, effective: { ...pii.effective, entities: ['FR_NIR'] } }, draft)).toEqual([]);
	});
});

describe('what is asked before a save', () => {
	it('a_line_that_starts_to_block_warns_and_one_that_already_does_not', () => {
		const start = saved('standalone', [on('mcp_results', C)]);
		const draft = draftOf(start.policy);
		expect(confirmText(start, draft)).toBeNull();
		draft.checks[MCP].mode = 'enforce';
		expect(confirmText(start, draft)).toEqual({
			title: 'Start blocking?',
			message: 'What “Injection” finds in MCP results will be stopped, in every workspace that uses this profile. A detector can be wrong: look first at what it finds in Observe.',
		});
		const already = saved('layered', [row('mcp_results', C, { inherited: BLOCK })]);
		const own = draftOf(already.policy);
		own.checks[MCP].mode = 'enforce';
		expect([patchOf(already, own) !== null, confirmText(already, own)]).toEqual([true, null]);
	});

	it('following_a_default_that_blocks_starts_to_block', () => {
		const s = saved('layered', [row('mcp_results', C, { mode: 'off', inherited: BLOCK, effective: OFF })]);
		const draft = draftOf(s.policy);
		draft.checks[MCP].mode = null;
		expect(confirmText(s, draft)?.title).toBe('Start blocking?');
	});

	it('a_new_lock_says_what_it_does_to_everyone_else', () => {
		const s = saved('default', [on('mcp_results', C), on('web_pages', C, { locked: true }), on('user_messages', 'pii')]);
		const draft = draftOf(s.policy);
		// A lock that is there already is not asked about again.
		expect(confirmText(s, draft)).toBeNull();
		draft.checks[MCP].locked = true;
		const asked = confirmText(s, draft);
		expect(asked?.title).toBe('Lock 1 detector?');
		expect(asked?.message).toContain('Every other profile will use at least these settings.');
		expect(asked?.message).not.toContain('types of personal information');
		draft.checks['pii@user_messages'].locked = true;
		expect(confirmText(s, draft)?.message).toContain('the same types of personal information');
	});

	it('a_locked_line_that_starts_to_block_reaches_every_workspace', () => {
		const s = saved('default', [on('mcp_results', C, { locked: true }), on('web_pages', C)]);
		const draft = draftOf(s.policy);
		for (const cell of Object.values(draft.checks)) cell.mode = 'enforce';
		const message = confirmText(s, draft)?.message;
		expect(message).toContain('in Web pages will be stopped, in every workspace that uses this profile, and in every profile that follows it.');
		expect(message).toContain('in MCP results will be stopped, in every workspace, whatever its profile and also when its guardrail is Off, except the Agent workspace.');
	});

	it('tool_call_arguments_are_said_to_be_refused_never_hidden', () => {
		const s = saved('standalone', [row('tool_arguments', 'pii'), row('user_messages', 'pii')]);
		const draft = draftOf(s.policy);
		draft.checks['pii@tool_arguments'].mode = 'enforce';
		const alone = confirmText(s, draft)?.message;
		expect(alone).toContain('A call to an MCP server will be refused');
		expect(alone).not.toContain('hidden');
		draft.checks['pii@user_messages'].mode = 'enforce';
		expect(confirmText(s, draft)?.message).toContain('Personal information in User messages will be hidden');
	});
});

describe('after_a_refused_save', () => {
	it('an_edit_is_kept_on_an_open_line_and_dropped_where_a_new_lock_forbids_it', () => {
		const checks = [on('mcp_results', C, { inherited: OBSERVE }), on('web_pages', C, { inherited: OBSERVE })];
		const was = saved('layered', checks);
		const draft = draftOf(was.policy);
		const WEB = checkKey(checks[1]);
		Object.assign(draft.checks[MCP], { mode: 'off', on_error: 'closed', notify: true });
		draft.checks[WEB].mode = 'enforce';
		const next = rebase(draft, was, saved('layered', checks.map((c) => ({ ...c, floor: OBSERVE }))));
		expect(next.checks[MCP]).toMatchObject({ mode: 'observe', on_error: 'closed', notify: true });
		// Stricter than the new lock: allowed, so kept.
		expect(next.checks[WEB].mode).toBe('enforce');
		// Control: with no lock the same edit stays.
		expect(rebase(draft, was, was).checks[MCP]).toMatchObject({ mode: 'off', on_error: 'closed' });
	});

	it('an_added_line_and_a_removed_one_are_kept_on_a_profile_of_any_place', () => {
		const was = saved('standalone', [on('mcp_results', C)]);
		const draft = draftOf(was.policy);
		removeFrom(draft, was.policy.checks[0]);
		addTo(was, draft, 'web_pages', { kind: Q, name: 'Too rude?', type: 'question' });
		const next = rebase(draft, was, was);
		expect(patchOf(was, next)).toEqual(patchOf(was, draft));
		// Another administrator added the same one meanwhile: it is there once.
		const fresh = saved('standalone', [on('mcp_results', C), on('web_pages', Q)]);
		expect(names(fresh, rebase(draft, was, fresh), 'web_pages')).toEqual([Q]);
		expect(patchOf(fresh, rebase(draft, was, fresh))?.checks).toEqual([{ check: 'mcp_results', kind: C, mode: null }]);
	});

	it('what_was_not_edited_takes_the_servers_value', () => {
		const was = saved('standalone', [on('mcp_results', C)]);
		const fresh = saved('standalone', [row('mcp_results', C, { mode: 'enforce', level: 'minor' })]);
		expect(rebase(draftOf(was.policy), was, fresh)).toEqual(draftOf(fresh.policy));
	});

	it('a_profile_that_is_no_longer_the_default_keeps_no_lock_edit', () => {
		const checks = [on('mcp_results', C)];
		const was = saved('default', checks);
		const draft = draftOf(was.policy);
		draft.checks[MCP].locked = true;
		expect(rebase(draft, was, saved('standalone', checks)).checks[MCP].locked).toBe(false);
		expect(rebase(draft, was, was).checks[MCP].locked).toBe(true);
	});

	it('off_and_locked_never_meet', () => {
		const was = saved('default', [on('user_messages', 'pii')]);
		const draft = draftOf(was.policy);
		draft.checks['pii@user_messages'].locked = true;
		const off = saved('default', [row('user_messages', 'pii', { mode: 'off' })]);
		expect(rebase(draft, was, off).checks['pii@user_messages']).toMatchObject({ mode: 'off', locked: false });
	});
});

describe('beside_the_page', () => {
	it('a_mask_text_must_keep_the_type', () => {
		const pii = (redaction_placeholder: string | null) => piiProblem({ entities: null, threshold: null, redaction_placeholder });
		expect(pii('***')).toContain('{entity}');
		expect(pii('')).not.toBeNull();
		expect([pii('<{entity}>'), pii(null)]).toEqual([null, null]);
	});

	it('a_search_that_can_find_nothing_says_so_and_only_while_it_runs', () => {
		const why = (view: CheckView, entities: string[] | null, over: Partial<Policy> = {}) => {
			const s = saved('standalone', [view], over);
			const draft = draftOf(s.policy);
			draft.pii.entities = entities;
			return whyFindsNothing(s, draft, view);
		};
		const args = on('tool_arguments', 'pii');
		expect(why(on('user_messages', 'pii'), [])).toContain('No type is chosen');
		expect(why(row('user_messages', 'pii'), [])).toBeNull();
		expect(why(on('user_messages', C), [])).toBeNull();
		expect(why(args, ['EMAIL_ADDRESS'])).toContain('looked for here');
		expect([why(args, ['EMAIL_ADDRESS', 'FR_NIR']), why(args, null), why(on('user_messages', 'pii'), ['EMAIL_ADDRESS'])]).toEqual([null, null, null]);
		// A lock brings types of its own.
		const base = policy([]).pii;
		const held = { ...base, entities: ['EMAIL_ADDRESS'], effective: { ...base.effective, entities: ['EMAIL_ADDRESS', 'CREDIT_CARD'] } };
		expect(why(args, ['EMAIL_ADDRESS'], { pii: held })).toBeNull();
	});

	it('a_line_follows_the_default_where_it_runs_it_or_locks_it', () => {
		expect(follows(saved('layered', []), row('mcp_results', C, { inherited: OBSERVE }))).toBe(true);
		expect(follows(saved('layered', []), row('mcp_results', C))).toBe(false);
		expect(follows(saved('standalone', []), row('mcp_results', C, { inherited: OBSERVE }))).toBe(false);
		expect(follows(saved('standalone', []), row('mcp_results', C, { floor: OBSERVE }))).toBe(true);
	});

	it('what_runs_without_a_lock_is_the_own_value_or_the_inherited_one', () => {
		const view = row('mcp_results', C, { inherited: BLOCK });
		expect(runs(view, { ...view, mode: 'observe', level: 'minor' })).toEqual({ ...BLOCK, mode: 'observe', level: 'minor' });
	});

	it('off_is_refused_for_a_workspace_while_the_default_holds_a_lock', () => {
		const locked = [{ is_default: false }, { is_default: true, locked: true }];
		expect(offRefusal(locked, 'standard')).toContain('Off is not available');
		expect(offRefusal(locked, 'agent')).toBeUndefined();
		expect(offRefusal([{ is_default: true, locked: false }], 'standard')).toBeUndefined();
		expect(offRefusal([{ is_default: true, locked: false }, { is_default: false, locked: true }], 'standard')).toBeUndefined();
		expect(offRefusal([], 'standard')).toBeUndefined();
	});
});
