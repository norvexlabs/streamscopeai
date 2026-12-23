import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
	askProblem,
	bandOf,
	BANDS,
	canLock,
	cellView,
	changesText,
	checkKey,
	CHECK_INFO,
	checkWords,
	confirmText,
	detectorChoice,
	draftOf,
	draftProblem,
	findsNothing,
	flaggedFrom,
	heldBand,
	heldEntities,
	kindOfQuestion,
	looksForNoneOf,
	offRefusal,
	patchOf,
	questionOf,
	rebase,
	saveWarnings,
	stepsOf,
	thresholdOf,
	unreadChecks,
	type Cell,
	type Check,
	type CheckView,
	type DetectorName,
	type Kind,
	type Place,
	type Policy,
	type Saved,
} from './guardrailPolicy.js';

const OFF: Check = { mode: 'off', on_error: 'open' };
const OBSERVE: Check = { mode: 'observe', on_error: 'open' };
const HELD: Check = { mode: 'observe', on_error: 'closed' };

/** A check with no value of its own: what it inherits is what runs. */
const row = (check: CheckView['check'], kind: string, over: Partial<CheckView> = {}): CheckView => {
	const inherited = over.inherited ?? OFF;
	return {
		check, kind, mode: null, on_error: null, inherited, locked: false, floor: null, effective: inherited,
		steps: null, inherited_steps: [], effective_steps: [], ...over,
	};
};

const policy = (checks: CheckView[], over: Partial<Policy> = {}): Policy => ({
	checks,
	injection: { threshold: null, inherited_threshold: 0.9, effective_threshold: 0.9 },
	pii: {
		entities: null,
		threshold: null,
		redaction_placeholder: null,
		inherited: { entities: ['EMAIL_ADDRESS', 'CREDIT_CARD'], threshold: 0.5, redaction_placeholder: '[REDACTED:{entity}]' },
		effective: { entities: ['EMAIL_ADDRESS', 'CREDIT_CARD'], threshold: 0.5, redaction_placeholder: '[REDACTED:{entity}]' },
	},
	pii_entity_types: ['EMAIL_ADDRESS', 'CREDIT_CARD', 'FR_NIR'],
	pii_argument_entity_types: ['CREDIT_CARD', 'FR_NIR'],
	...over,
});

const saved = (place: Place, checks: CheckView[], over: Partial<Policy> = {}): Saved => ({ policy: policy(checks, over), place });

const MCP = 'injection:mcp_results';
const values = (options: { value: string }[]) => options.map((o) => o.value);
/** The MCP row's view on a profile, as saved. */
const mcpView = (s: Saved) => cellView(s, s.policy.checks[0], draftOf(s.policy).checks[MCP]);

/** A locked MCP row on a profile that is not the Default, whose lock is Observe
 *  and Withhold, with this value of its own. */
function lockedAt(place: 'layered' | 'standalone', own: Partial<Pick<CheckView, 'mode' | 'on_error'>>): Saved {
	const inherited = place === 'layered' ? HELD : OFF;
	return saved(place, [row('mcp_results', 'injection', { inherited, locked: true, floor: HELD, effective: HELD, ...own })]);
}

describe('what a save sends', () => {
	it('nothing_when_nothing_changed_and_only_the_changed_check_otherwise', () => {
		for (const place of ['default', 'standalone', 'layered'] as const) {
			const s = saved(place, [row('user_messages', 'injection'), row('mcp_results', 'injection')]);
			const draft = draftOf(s.policy);
			expect(patchOf(s, draft), place).toBeNull();
			draft.checks[MCP].mode = 'observe';
			expect(patchOf(s, draft), place).toEqual({ checks: [{ check: 'mcp_results', kind: 'injection', mode: 'observe' }], injection: null, pii: null });
		}
	});

	it('following_the_default_again_is_null_and_not_left_out', () => {
		const s = saved('layered', [row('mcp_results', 'injection', { mode: 'enforce', on_error: 'closed' })], {
			injection: { threshold: 0.8, inherited_threshold: 0.9, effective_threshold: 0.8 },
		});
		const draft = draftOf(s.policy);
		draft.checks[MCP].mode = null;
		draft.threshold = null;
		expect(patchOf(s, draft)).toEqual({ checks: [{ check: 'mcp_results', kind: 'injection', mode: null }], injection: { threshold: null }, pii: null });
	});

	it('a_threshold_set_by_the_api_is_not_sent_with_another_change', () => {
		const s = saved('standalone', [row('mcp_results', 'injection')], {
			injection: { threshold: 0.92, inherited_threshold: 0.9, effective_threshold: 0.92 },
		});
		const draft = draftOf(s.policy);
		draft.checks[MCP].mode = 'observe';
		expect(patchOf(s, draft)?.injection).toBeNull();
		// Control: another band is sent.
		draft.threshold = thresholdOf('injection', 'high', 0.92);
		expect(patchOf(s, draft)?.injection).toEqual({ threshold: 0.5 });
		// The band it is in already gives the stored number back.
		draft.threshold = thresholdOf('injection', 'medium', 0.92);
		expect(patchOf(s, draft)?.injection).toBeNull();
	});

	it('a_value_equal_to_the_inherited_one_is_a_choice_on_a_layered_profile_only', () => {
		const checks = [row('mcp_results', 'injection', { inherited: OBSERVE })];
		for (const [place, sent] of [['layered', true], ['standalone', false], ['default', false]] as const) {
			const s = saved(place, checks);
			const draft = draftOf(s.policy);
			draft.checks[MCP].mode = 'observe';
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
		const checks = [row('mcp_results', 'injection', { inherited: OBSERVE })];
		const s = saved('default', checks);
		const draft = draftOf(s.policy);
		draft.checks[MCP].locked = true;
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: 'injection', locked: true, mode: 'observe' }]);
		expect(patchOf(saved('standalone', checks), draft)).toBeNull();
	});

	it('a_value_the_lock_raises_is_shown_raised_and_never_written', () => {
		const s = lockedAt('standalone', { mode: 'off', on_error: 'open' });
		const draft = draftOf(s.policy);
		expect(patchOf(s, draft)).toBeNull();
		draft.checks[MCP].mode = 'enforce';
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: 'injection', mode: 'enforce' }]);
	});

	it('the_save_bar_names_each_part_that_changed', () => {
		const s = saved('standalone', [row('user_messages', 'injection'), row('mcp_results', 'injection')]);
		const draft = draftOf(s.policy);
		draft.checks[MCP].mode = 'observe';
		draft.pii = { entities: [], threshold: 0.4, redaction_placeholder: '{entity}' };
		const patch = patchOf(s, draft);
		expect(patch && changesText(patch)).toBe('1 check, sensitivity, what to find, mask text');
		draft.checks['injection:user_messages'].mode = 'observe';
		const two = patchOf(s, draft);
		expect(two && changesText(two)).toMatch(/^2 checks/);
	});
});

describe('what a row offers', () => {
	it('every_mode_without_a_lock_and_follow_to_a_layered_profile_only', () => {
		const checks = [row('mcp_results', 'injection', { inherited: OBSERVE })];
		expect(values(mcpView(saved('default', checks)).modes)).toEqual(['off', 'observe', 'enforce']);
		expect(values(mcpView(saved('standalone', checks)).modes)).toEqual(['off', 'observe', 'enforce']);
		const layered = mcpView(saved('layered', checks));
		expect(values(layered.modes)).toEqual(['follow', 'off', 'observe', 'enforce']);
		expect(values(layered.onErrors)).toEqual(['follow', 'open', 'closed']);
		expect([layered.mode, layered.modes[0].label, layered.onErrors[0].label]).toEqual([
			'follow', 'Default (Observe)', 'Default (Send it anyway)',
		]);
		// The two others show the built-in value they run with.
		expect(mcpView(saved('standalone', checks)).mode).toBe('observe');
	});

	it.each([
		['below', { mode: 'off', on_error: 'open' }, 'observe', 'closed'],
		['at', { mode: 'observe', on_error: 'closed' }, 'observe', 'closed'],
		['above', { mode: 'enforce', on_error: 'closed' }, 'enforce', 'closed'],
	] as const)('under_a_lock_nothing_below_it: own value %s the lock', (_, own, mode, onError) => {
		for (const place of ['layered', 'standalone'] as const) {
			const view = mcpView(lockedAt(place, own));
			const follow = place === 'layered' ? ['follow'] : [];
			expect(values(view.modes), place).toEqual([...follow, 'observe', 'enforce']);
			expect(values(view.onErrors), place).toEqual([...follow, 'closed']);
			expect(view, place).toMatchObject({ held: true, mode, onError, runs: { mode, on_error: onError } });
			// What is shown is always one of the choices.
			expect(values(view.modes)).toContain(view.mode);
			expect(values(view.onErrors)).toContain(view.onError);
		}
	});

	it('a_weaker_value_is_named_with_what_the_lock_makes_of_it', () => {
		expect(mcpView(lockedAt('layered', { mode: 'off', on_error: 'closed' })).note).toBe('This profile says Off. The lock makes it Observe.');
		expect(mcpView(lockedAt('standalone', { mode: 'enforce', on_error: 'open' })).note).toBe(
			'When the check fails, this profile says Send it anyway. The lock makes it Withhold it.',
		);
		// Nothing to say at the lock, above it, or without a value.
		for (const own of [{ mode: 'observe', on_error: 'closed' }, { mode: 'enforce', on_error: 'closed' }, {}] as const) {
			expect(mcpView(lockedAt('layered', own)).note).toBeNull();
		}
	});

	it('the_default_is_not_held_by_its_own_lock_but_must_unlock_before_off', () => {
		const s = saved('default', [row('mcp_results', 'injection', { mode: 'enforce', locked: true, effective: { mode: 'enforce', on_error: 'open' } })]);
		const view = mcpView(s);
		expect(view.held).toBe(false);
		expect(values(view.modes)).toEqual(['observe', 'enforce']);
		expect(values(view.onErrors)).toEqual(['open', 'closed']);
		expect(values(cellView(s, s.policy.checks[0], { mode: 'enforce', on_error: null, locked: false, steps: null }).modes)).toEqual(['off', 'observe', 'enforce']);
	});

	it('the_floor_is_the_least_offered_whatever_runs', () => {
		// What runs is stricter than the lock: going back down to it is allowed.
		const strict: Check = { mode: 'enforce', on_error: 'closed' };
		const own = row('mcp_results', 'injection', { ...strict, locked: true, floor: OBSERVE, effective: strict });
		const view = mcpView(saved('standalone', [own]));
		expect(values(view.modes)).toEqual(['observe', 'enforce']);
		expect(values(view.onErrors)).toEqual(['open', 'closed']);
	});

	it('a_personal_information_check_has_no_failure_choice', () => {
		const s = saved('layered', [row('user_messages', 'pii')]);
		expect(cellView(s, s.policy.checks[0], draftOf(s.policy).checks['pii:user_messages']).onErrors).toEqual([]);
	});

	it('only_a_check_that_is_on_can_be_locked', () => {
		const view = row('mcp_results', 'injection');
		const cell = (mode: CheckView['mode']) => ({ mode, on_error: null, locked: false, steps: null });
		expect([null, 'off', 'observe', 'enforce'].map((m) => canLock(view, cell(m as CheckView['mode'])))).toEqual([false, false, true, true]);
		expect(canLock(row('web_pages', 'injection', { inherited: OBSERVE }), cell(null))).toBe(true);
	});

	it('every_check_has_words_for_a_kind_it_exists_for_and_an_unknown_one_its_raw_name', () => {
		for (const [name, info] of Object.entries(CHECK_INFO)) {
			expect(info.label, name).not.toBe('');
			expect(Object.keys(info.enforce).length, name).toBeGreaterThan(0);
		}
		expect(checkWords({ check: 'a_later_check' as CheckView['check'], kind: 'injection' })).toEqual({ label: 'a_later_check', help: '', enforce: '' });
	});
});

describe('who reads', () => {
	const DETECTORS: DetectorName[] = [
		{ id: 'a', name: 'Ours', protocol: 'guardrail_check', is_guardrail_default: true },
		{ id: 'b', name: 'Hosted', protocol: 'openai_moderations', is_guardrail_default: false },
	];
	const pick = (id: string) => [{ step: 1, detector_id: id }];
	const choice = (s: Saved, all = DETECTORS) => detectorChoice(s, s.policy.checks[0], draftOf(s.policy).checks[checkKey(s.policy.checks[0])], all);
	const on = (over: Partial<CheckView> = {}) => row('mcp_results', 'injection', { mode: 'observe', effective: OBSERVE, ...over });

	it('a_check_that_picks_none_names_the_default_detector', () => {
		expect(choice(saved('standalone', [on()]))).toEqual({
			value: 'follow',
			options: [
				{ value: 'follow', label: 'Default (Ours)' },
				{ value: 'a', label: 'Ours' },
				{ value: 'b', label: 'Hosted' },
			],
			held: null,
			overridden: null,
			flagFrom: undefined,
		});
		// A Layered profile follows the Default profile's pick.
		const layered = choice(saved('layered', [on({ inherited_steps: pick('b'), effective_steps: pick('b') })]));
		expect(layered?.options[0].label).toContain('Hosted');
	});

	it('nothing_is_offered_where_there_is_nothing_to_choose', () => {
		expect(choice(saved('standalone', [row('mcp_results', 'injection')]))).toBeNull();
		expect(choice(saved('standalone', [row('mcp_results', 'pii', { mode: 'observe' })]))).toBeNull();
		expect(choice(saved('standalone', [on()]), DETECTORS.slice(0, 1))).toBeNull();
		// Control: a stored pick is shown, whatever the number of detectors.
		expect(choice(saved('standalone', [on({ steps: pick('a'), effective_steps: pick('a') })]), DETECTORS.slice(0, 1))?.value).toBe('a');
	});

	it('a_stored_pick_can_be_removed_from_a_check_that_is_off', () => {
		for (const all of [DETECTORS, DETECTORS.slice(1)]) {
			const s = saved('standalone', [row('mcp_results', 'injection', { steps: pick('b'), effective_steps: pick('b') })]);
			const draft = draftOf(s.policy);
			const now = () => detectorChoice(s, s.policy.checks[0], draft.checks[MCP], all);
			expect(now()?.value).toBe('b');
			draft.checks[MCP].steps = stepsOf('follow', draft.checks[MCP], []);
			expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: 'injection', steps: null }]);
			// Shown until it is saved: it can still be put back.
			expect(now()?.value).toBe('follow');
		}
		// Control: a pick the Default made holds nothing of this profile's.
		const followed = row('mcp_results', 'injection', { inherited_steps: pick('b'), effective_steps: pick('b') });
		expect(choice(saved('layered', [followed]))).toBeNull();
	});

	it('a_stored_pick_can_be_removed_under_a_lock', () => {
		const held = on({ steps: pick('b'), floor: OBSERVE, effective_steps: [] });
		const s = saved('standalone', [held]);
		expect(choice(s)?.overridden).toBe('Hosted');
		const draft = draftOf(s.policy);
		draft.checks[MCP].steps = null;
		expect(detectorChoice(s, held, draft.checks[MCP], DETECTORS)?.overridden).toBeNull();
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: 'injection', steps: null }]);
		// Controls: with no pick there is nothing to remove, and with no lock the list does it.
		expect(choice(saved('standalone', [on({ floor: OBSERVE })]))?.overridden).toBeNull();
		expect(choice(saved('standalone', [on({ steps: pick('b'), effective_steps: pick('b') })]))?.overridden).toBeNull();
	});

	it('a_lock_shows_the_detector_it_imposes', () => {
		const held = on({ steps: pick('a'), locked: true, floor: OBSERVE, inherited_steps: pick('b'), effective_steps: pick('b') });
		expect(choice(saved('layered', [held]))?.held).toBe('Hosted');
		expect(choice(saved('layered', [{ ...held, effective_steps: [] }]))?.held).toBe('Default (Ours)');
	});

	it('what_a_newer_version_stored_is_shown_and_never_rewritten', () => {
		const newer = [
			[{ step: 1, detector_id: 'a' }, { step: 2, detector_id: 'b' }],
			[{ step: 1, detector_id: 'a', clean_below: 0.2 }],
			[{ step: 1, detector_id: 'a', flag_from: 0.2 }],
			[{ step: 2, detector_id: 'a' }],
		];
		for (const steps of newer) {
			const s = saved('standalone', [on({ steps, effective_steps: steps })]);
			const shown = choice(s);
			expect(shown?.options.find((o) => o.value === shown.value)?.label).toBe('Set by a newer version');
			const draft = draftOf(s.policy);
			draft.checks[MCP].steps = stepsOf(shown?.value ?? '', draft.checks[MCP], DETECTORS);
			expect(patchOf(s, draft)).toBeNull();
			// Control: another detector replaces it.
			draft.checks[MCP].steps = stepsOf('b', draft.checks[MCP], DETECTORS);
			expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: 'injection', steps: pick('b') }]);
		}
	});

	it('a_deleted_detector_is_named_as_such', () => {
		const shown = choice(saved('standalone', [on({ steps: pick('gone'), effective_steps: pick('gone') })]));
		expect(shown?.options.find((o) => o.value === 'gone')?.label).toBe('A deleted detector');
	});

	it('picking_the_default_again_is_null', () => {
		const s = saved('standalone', [on({ steps: pick('b'), effective_steps: pick('b') })]);
		const draft = draftOf(s.policy);
		draft.checks[MCP].steps = stepsOf('follow', draft.checks[MCP], DETECTORS);
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: 'injection', steps: null }]);
	});

	it('after_a_refused_save_a_pick_is_kept_unless_a_new_lock_holds_the_check', () => {
		const was = saved('standalone', [on()]);
		const draft = draftOf(was.policy);
		draft.checks[MCP].steps = pick('b');
		expect(rebase(draft, was, was).checks[MCP].steps).toEqual(pick('b'));
		const locked = saved('standalone', [on({ locked: true, floor: OBSERVE })]);
		expect(rebase(draft, was, locked).checks[MCP].steps).toBeNull();
		// The removal of a pick is kept: no lock refuses it.
		const picked = { steps: pick('b'), effective_steps: pick('b') };
		const removal = draftOf(saved('standalone', [on(picked)]).policy);
		removal.checks[MCP].steps = null;
		const held = saved('standalone', [on({ ...picked, effective_steps: [], floor: OBSERVE })]);
		expect(rebase(removal, saved('standalone', [on(picked)]), held).checks[MCP].steps).toBeNull();
	});
});

describe('sensitivity', () => {
	it.each([
		['injection', 0.95, 'low'], ['injection', 0.9499, 'medium'], ['injection', 0.7, 'medium'], ['injection', 0.6999, 'high'],
		['pii', 0.7, 'low'], ['pii', 0.6999, 'medium'], ['pii', 0.45, 'medium'], ['pii', 0.4499, 'high'],
	] as const)('%s at %d is %s', (kind, threshold, band) => {
		expect(bandOf(kind, threshold)).toBe(band);
	});

	it('a_picked_band_reads_back_as_itself_whatever_was_stored', () => {
		fc.assert(
			fc.property(
				fc.constantFrom<Kind>('injection', 'pii'),
				fc.constantFrom(...BANDS),
				fc.option(fc.double({ min: 0, max: 1, noNaN: true })),
				(kind, band, stored) => bandOf(kind, thresholdOf(kind, band, stored)) === band,
			),
		);
	});

	it('a_threshold_near_medium_is_medium_and_picking_high_moves_it', () => {
		// 0.8 was once saved as High; it finds hardly more than Medium.
		expect(bandOf('injection', 0.8)).toBe('medium');
		expect(thresholdOf('injection', 'high', 0.8)).toBe(0.5);
	});

	it('what_the_lock_makes_of_it_is_said_where_it_differs_and_only_for_the_saved_value', () => {
		const view = { own: 0.95, inherited: 0.9, effective: 0.9 };
		expect(heldBand('injection', view, 0.95)).toBe('medium');
		expect(heldBand('injection', view, 0.5)).toBeNull();
		expect(heldBand('injection', { ...view, own: 0.92 }, 0.92)).toBeNull();
		expect(heldBand('injection', { ...view, own: null }, null)).toBeNull();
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
	it('a_check_that_starts_to_enforce_warns_and_one_that_already_does_not', () => {
		const start = saved('standalone', [row('mcp_results', 'injection', { mode: 'observe', effective: OBSERVE })]);
		const draft = draftOf(start.policy);
		expect(confirmText(start, draft)).toBeNull();
		draft.checks[MCP].mode = 'enforce';
		expect(saveWarnings(start, draft).enforces.map((c) => c.check)).toEqual(['mcp_results']);
		expect(confirmText(start, draft)).toEqual({
			title: 'Start enforcing?',
			message: 'MCP results will be withheld when they are flagged, in every workspace that uses this profile.',
		});

		const enforcing: Check = { mode: 'enforce', on_error: 'open' };
		const stop = saved('standalone', [row('mcp_results', 'injection', { mode: 'enforce', effective: enforcing })]);
		const weaker = draftOf(stop.policy);
		weaker.checks[MCP].mode = 'observe';
		expect(confirmText(stop, weaker)).toBeNull();

		// From following an enforcing Default to an Enforce of its own.
		const follows = saved('layered', [row('mcp_results', 'injection', { inherited: enforcing })]);
		const own = draftOf(follows.policy);
		own.checks[MCP].mode = 'enforce';
		expect(patchOf(follows, own)).not.toBeNull();
		expect(confirmText(follows, own)).toBeNull();
	});

	it('following_an_enforcing_default_starts_to_enforce', () => {
		const s = saved('layered', [row('mcp_results', 'injection', { mode: 'off', inherited: { mode: 'enforce', on_error: 'open' }, effective: OFF })]);
		const draft = draftOf(s.policy);
		draft.checks[MCP].mode = null;
		expect(saveWarnings(s, draft).enforces).toHaveLength(1);
	});

	it('a_new_lock_says_what_it_does_to_everyone_else', () => {
		const s = saved('default', [
			row('mcp_results', 'injection', { mode: 'observe', effective: OBSERVE }),
			row('web_pages', 'injection', { mode: 'observe', effective: OBSERVE, locked: true }),
			row('user_messages', 'pii', { mode: 'observe', effective: OBSERVE }),
		]);
		const draft = draftOf(s.policy);
		// A lock that is there already is not asked about again.
		expect(confirmText(s, draft)).toBeNull();
		draft.checks[MCP].locked = true;
		const asked = confirmText(s, draft);
		expect(asked?.title).toBe('Lock 1 check?');
		expect(asked?.message).toContain('Every other profile will use at least these settings.');
		expect(asked?.message).toContain('It also sets the lowest sensitivity for every check of this kind.');
		draft.checks['pii:user_messages'].mode = 'enforce';
		const both = confirmText(s, draft);
		expect(both?.title).toBe('Start enforcing?');
		expect(both?.message).toContain('Personal information in User messages will be masked, in every workspace that uses this profile, and in every profile that follows it.');
		expect(both?.message).toContain('Lock 1 check?');
	});

	it('a_locked_check_that_starts_to_enforce_reaches_every_workspace', () => {
		const s = saved('default', [
			row('mcp_results', 'injection', { mode: 'observe', locked: true, effective: OBSERVE }),
			row('web_pages', 'injection', { mode: 'observe', effective: OBSERVE }),
		]);
		const draft = draftOf(s.policy);
		draft.checks[MCP].mode = 'enforce';
		expect(confirmText(s, draft)).toEqual({
			title: 'Start enforcing?',
			message:
				'MCP results will be withheld when they are flagged, in every workspace, whatever its profile and also when its guardrail is Off, except the Agent workspace.',
		});
		// One that is not locked reaches the profile's own, beside it.
		draft.checks['injection:web_pages'].mode = 'enforce';
		expect(confirmText(s, draft)?.message).toMatch(/^Web pages will be withheld when they are flagged, in every workspace that uses this profile, .*MCP results/);
	});

	it('tool_call_arguments_are_said_to_be_refused_never_masked', () => {
		const s = saved('standalone', [row('tool_arguments', 'pii'), row('user_messages', 'pii')]);
		const draft = draftOf(s.policy);
		draft.checks['pii:tool_arguments'].mode = 'enforce';
		const alone = confirmText(s, draft)?.message;
		expect(alone).toContain('A call to an MCP server will be refused');
		expect(alone).not.toContain('masked');
		draft.checks['pii:user_messages'].mode = 'enforce';
		const both = confirmText(s, draft)?.message;
		expect(both).toContain('Personal information in User messages will be masked');
		expect(both).toContain('A call to an MCP server will be refused');
		draft.checks['pii:tool_arguments'].mode = 'observe';
		expect(confirmText(s, draft)?.message).not.toContain('refused');
		const onDefault = saved('default', [row('tool_arguments', 'pii', { mode: 'observe', locked: true, effective: OBSERVE })]);
		const held = draftOf(onDefault.policy);
		held.checks['pii:tool_arguments'].mode = 'enforce';
		expect(confirmText(onDefault, held)?.message).toMatch(/^A call to an MCP server will be refused .*, in every workspace, whatever its profile/);
		expect(checkWords(s.policy.checks[0]).enforce).toBe('The call is refused. Nothing is masked.');
	});
});

describe('a question', () => {
	const ALL: DetectorName[] = [
		{ id: 'a', name: 'Ours', protocol: 'guardrail_check', is_guardrail_default: true },
		{ id: 'm', name: 'Judge', protocol: 'decision', is_guardrail_default: false },
	];
	const TONE = kindOfQuestion('q1');
	const KEY = `${TONE}:mcp_results`;
	const asked = (over: Partial<CheckView> = {}) => row('mcp_results', TONE, over);
	const judge = (flag_from: number | null) => [{ step: 1, detector_id: 'm', flag_from }];

	it('is_named_by_the_kind_of_its_checks', () => {
		expect([questionOf(TONE), questionOf('injection'), questionOf('pii')]).toEqual(['q1', null, null]);
		expect(checkWords(asked())).toEqual({ ...checkWords(row('mcp_results', 'injection')) });
		expect(checkWords(row('agent_content', TONE)).help).toContain('not asked about the card');
		expect(checkWords(row('mcp_results', 'a_later_kind')).enforce).toBe('');
	});

	it('is_answered_by_a_decision_model_that_is_chosen', () => {
		const s = saved('standalone', [asked({ mode: 'observe', effective: OBSERVE })]);
		const offer = (from: Saved, all = ALL) => detectorChoice(from, from.policy.checks[0], draftOf(from.policy).checks[KEY], all);
		expect(offer(s)).toMatchObject({ value: 'follow', options: [{ label: 'Choose a decision model' }, { value: 'm' }], flagFrom: undefined });
		expect(offer(s, ALL.slice(1))?.options).toHaveLength(2);
		const layered = saved('layered', [asked({ inherited: OBSERVE })]);
		expect(offer(layered)?.options[0].label).toBe('Default (nobody)');
		const held = saved('layered', [asked({ inherited: OBSERVE, locked: true, floor: OBSERVE })]);
		expect(offer(held)?.held).toBe('Nobody');
		// Control: prompt injection may ask either, and has a default.
		const injection = saved('standalone', [row('mcp_results', 'injection', { mode: 'observe', effective: OBSERVE })]);
		expect(detectorChoice(injection, injection.policy.checks[0], draftOf(injection.policy).checks[MCP], ALL)?.options).toHaveLength(3);
	});

	it('a_decision_model_alone_can_be_chosen_for_prompt_injection_and_reads_nothing_until_then', () => {
		const only = ALL.slice(1);
		const injection = (over: Partial<CheckView> = {}) => row('mcp_results', 'injection', { mode: 'observe', effective: OBSERVE, ...over });
		const unread = (s: Saved, all: DetectorName[], edit?: (cell: Cell) => void) => {
			const draft = draftOf(s.policy);
			edit?.(draft.checks[MCP]);
			return unreadChecks(s, draft, all);
		};
		const label = checkWords({ check: 'mcp_results', kind: 'injection' }).label;
		const s = saved('standalone', [injection()]);
		const offered = detectorChoice(s, s.policy.checks[0], draftOf(s.policy).checks[MCP], only);
		expect(offered).toMatchObject({ value: 'follow', options: [{ label: 'No detector' }, { value: 'm' }] });
		expect(unread(s, only)).toEqual([label]);
		// Chosen here, or by the profile it follows, or off, or with a default.
		expect(unread(s, only, (cell) => (cell.steps = judge(0.5)))).toEqual([]);
		expect(unread(s, only, (cell) => (cell.mode = 'off'))).toEqual([]);
		expect(unread(saved('layered', [injection({ inherited_steps: judge(0.5) })]), only)).toEqual([]);
		expect(unread(s, ALL)).toEqual([]);
		// Under a lock the Default's choice counts, not this profile's.
		const held = saved('layered', [injection({ steps: judge(0.5), floor: OBSERVE })]);
		expect(unread(held, only)).toEqual([label]);
		// A question is not prompt injection; with no detector at all the page says so once.
		expect(unreadChecks(saved('standalone', [asked({ mode: 'observe' })]), draftOf(saved('standalone', [asked({ mode: 'observe' })]).policy), only)).toEqual([]);
		expect(unread(s, [])).toEqual([]);
	});

	it('is_saved_with_the_probability_from_which_its_answer_counts', () => {
		const s = saved('standalone', [asked()]);
		const draft = draftOf(s.policy);
		const cell = draft.checks[KEY];
		cell.mode = 'observe';
		expect(askProblem(s, draft, ALL)).toContain('choose the decision model');
		cell.steps = stepsOf('m', cell, ALL);
		expect(cell.steps).toEqual(judge(0.5));
		expect(askProblem(s, draft, ALL)).toBeNull();
		for (const [from, taken] of [[0, true], [1, true], [1.01, false], [-0.01, false], [null, false]] as const) {
			cell.steps = flaggedFrom(cell, from);
			expect(askProblem(s, draft, ALL) === null, `${from}`).toBe(taken);
		}
		cell.steps = flaggedFrom(cell, 0.8);
		// Another decision model starts with the same number.
		const two: DetectorName[] = [...ALL, { id: 'n', name: 'Second', protocol: 'decision', is_guardrail_default: false }];
		expect(stepsOf('n', cell, two)).toEqual([{ step: 1, detector_id: 'n', flag_from: 0.8 }]);
		expect(stepsOf('a', cell, ALL)).toEqual([{ step: 1, detector_id: 'a' }]);
		expect(patchOf(s, draft)?.checks).toEqual([{ check: 'mcp_results', kind: TONE, mode: 'observe', steps: judge(0.8) }]);
	});

	it('needs_nobody_while_it_is_off_or_was_already_so', () => {
		const s = saved('standalone', [asked({ mode: 'observe', effective: OBSERVE })]);
		const draft = draftOf(s.policy);
		expect(askProblem(s, draft, ALL)).toBeNull();
		draft.checks[KEY].on_error = 'closed';
		expect(askProblem(s, draft, ALL)).not.toBeNull();
		draft.checks[KEY].mode = 'off';
		expect(askProblem(s, draft, ALL)).toBeNull();
	});

	it('is_confirmed_in_words_that_do_not_promise_it_is_right', () => {
		const s = saved('default', [asked({ steps: judge(0.5) }), row('mcp_results', kindOfQuestion('q2'), { steps: judge(0.5) })]);
		const draft = draftOf(s.policy);
		for (const cell of Object.values(draft.checks)) Object.assign(cell, { mode: 'enforce', locked: true });
		const message = confirmText(s, draft)?.message;
		expect(message).toMatch(/^MCP results will be withheld when the answer to a question counts, .*Observe\./);
		expect(message).not.toContain('lowest sensitivity');
	});
});

describe('after a refused save', () => {
	it('an_edit_is_kept_on_an_open_check_and_dropped_where_a_new_lock_forbids_it', () => {
		const checks = [row('mcp_results', 'injection', { mode: 'observe', effective: OBSERVE }), row('web_pages', 'injection', { mode: 'observe', effective: OBSERVE })];
		const was = saved('layered', checks);
		const draft = draftOf(was.policy);
		draft.checks[MCP].mode = 'off';
		draft.checks['injection:web_pages'].mode = 'enforce';
		draft.threshold = 0.8;
		const fresh = saved('layered', [{ ...checks[0], locked: true, floor: OBSERVE, inherited: OBSERVE }, { ...checks[1], locked: true, floor: OBSERVE, inherited: OBSERVE }]);
		const next = rebase(draft, was, fresh);
		expect(next.checks[MCP].mode).toBe('observe');
		// Stricter than the new lock: allowed, so kept.
		expect(next.checks['injection:web_pages'].mode).toBe('enforce');
		expect(next.threshold).toBe(0.8);
		// Control: with no lock the same edit stays.
		expect(rebase(draft, was, was).checks[MCP].mode).toBe('off');
	});

	it('what_was_not_edited_takes_the_servers_value', () => {
		const was = saved('standalone', [row('mcp_results', 'injection')]);
		const fresh = saved('standalone', [row('mcp_results', 'injection', { mode: 'enforce' })], {
			injection: { threshold: 0.8, inherited_threshold: 0.9, effective_threshold: 0.8 },
		});
		expect(rebase(draftOf(was.policy), was, fresh)).toEqual(draftOf(fresh.policy));
	});

	it('a_profile_that_is_no_longer_the_default_keeps_no_lock_edit', () => {
		const checks = [row('mcp_results', 'injection', { mode: 'observe', effective: OBSERVE })];
		const was = saved('default', checks);
		const draft = draftOf(was.policy);
		draft.checks[MCP].locked = true;
		expect(rebase(draft, was, saved('standalone', checks)).checks[MCP].locked).toBe(false);
		expect(rebase(draft, was, was).checks[MCP].locked).toBe(true);
	});

	it('off_and_locked_never_meet', () => {
		const checks = [row('mcp_results', 'injection', { mode: 'observe', effective: OBSERVE })];
		const was = saved('default', checks);
		const draft = draftOf(was.policy);
		draft.checks[MCP].locked = true;
		const off = saved('default', [row('mcp_results', 'injection', { mode: 'off' })]);
		expect(rebase(draft, was, off).checks[MCP]).toEqual({ mode: 'off', on_error: null, locked: false, steps: null });
	});
});

describe('beside the table', () => {
	it('a_mask_text_must_keep_the_type', () => {
		const s = saved('standalone', []);
		const draft = draftOf(s.policy);
		draft.pii.redaction_placeholder = '***';
		expect(draftProblem(patchOf(s, draft))).toContain('{entity}');
		draft.pii.redaction_placeholder = '';
		expect(draftProblem(patchOf(s, draft))).not.toBeNull();
		draft.pii.redaction_placeholder = '<{entity}>';
		expect(draftProblem(patchOf(s, draft))).toBeNull();
		expect(draftProblem(null)).toBeNull();
	});

	it('no_type_is_a_warning_only_while_a_check_runs_and_no_lock_brings_types', () => {
		const at = (view: CheckView, place: Place = 'standalone') => {
			const s = saved(place, [view]);
			const draft = draftOf(s.policy);
			draft.pii.entities = [];
			return findsNothing(s, draft);
		};
		expect(at(row('user_messages', 'pii', { inherited: OBSERVE }))).toBe(true);
		expect(at(row('user_messages', 'pii'))).toBe(false);
		expect(at(row('user_messages', 'pii', { inherited: OBSERVE, locked: true, floor: OBSERVE }), 'layered')).toBe(false);
	});

	it('the_check_of_arguments_says_when_it_looks_for_none_of_the_chosen_types', () => {
		const says = (view: CheckView, entities: string[] | null, over: Partial<Policy> = {}) => {
			const s = saved('standalone', [view], over);
			const draft = draftOf(s.policy);
			draft.pii.entities = entities;
			return looksForNoneOf(s, draft, view);
		};
		const on = row('tool_arguments', 'pii', { mode: 'observe', effective: OBSERVE });
		expect(says(on, ['EMAIL_ADDRESS'])).toBe(true);
		expect(says(on, ['EMAIL_ADDRESS', 'FR_NIR'])).toBe(false);
		expect(says(on, null)).toBe(false);
		// No type at all is another warning's to give.
		expect(says(on, [])).toBe(false);
		expect(says(row('tool_arguments', 'pii'), ['EMAIL_ADDRESS'])).toBe(false);
		expect(says(row('user_messages', 'pii', { mode: 'observe', effective: OBSERVE }), ['EMAIL_ADDRESS'])).toBe(false);
		// A lock brings a type of its own.
		const base = policy([on]).pii;
		const held = { ...base, entities: ['EMAIL_ADDRESS'], effective: { ...base.effective, entities: ['EMAIL_ADDRESS', 'CREDIT_CARD'] } };
		expect(says(on, ['EMAIL_ADDRESS'], { pii: held })).toBe(false);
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
