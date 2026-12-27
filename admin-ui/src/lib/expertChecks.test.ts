import { describe, expect, it } from 'vitest';
import { addExpert, canRemove, expertChecks, isListed, isUniform, removeExpert, setEverywhere } from './expertChecks.js';
import { checkKey, draftOf, kindOfExpert, patchOf, rebase, type Check, type CheckView, type Place, type Policy, type Saved } from './guardrailPolicy.js';

const OFF: Check = { mode: 'off', on_error: 'open' };
const OBSERVE: Check = { mode: 'observe', on_error: 'open' };

const row = (check: CheckView['check'], id: string, over: Partial<CheckView> = {}): CheckView => {
	const inherited = over.inherited ?? OFF;
	return {
		check, kind: kindOfExpert(id), expert: `Expert ${id}`, mode: null, on_error: null, inherited, locked: false, floor: null, effective: inherited,
		steps: null, inherited_steps: [], effective_steps: [], ...over,
	};
};

const PII = { entities: [], threshold: 0.5, redaction_placeholder: '[{entity}]' };

const saved = (place: Place, checks: CheckView[]): Saved => {
	const policy: Policy = {
		checks,
		injection: { threshold: null, inherited_threshold: 0.9, effective_threshold: 0.9 },
		pii: { entities: null, threshold: null, redaction_placeholder: null, inherited: PII, effective: PII },
		pii_entity_types: [],
		pii_argument_entity_types: [],
	};
	return { policy, place };
};

describe('the experts of a guardrail profile', () => {
	it('are_one_line_each_over_all_they_read_and_never_a_check_of_the_gateways_own', () => {
		const own = { ...row('mcp_results', 'x'), kind: 'injection', expert: null };
		const s = saved('standalone', [own, row('mcp_results', 'a'), row('tool_calls', 'b'), row('web_pages', 'a')]);
		expect(expertChecks(s).map((e) => [e.id, e.name, e.checks.map((c) => c.check)])).toEqual([
			['a', 'Expert a', ['mcp_results', 'web_pages']],
			['b', 'Expert b', ['tool_calls']],
		]);
	});

	it('are_added_in_observe_at_each_place_and_taken_out_whole', () => {
		const s = saved('standalone', [row('mcp_results', 'a'), row('web_pages', 'a'), row('tool_calls', 'b')]);
		const [a, b] = expertChecks(s);
		const draft = draftOf(s.policy);
		expect([isListed(a, draft), isListed(b, draft)]).toEqual([false, false]);
		addExpert(a, draft);
		expect([isListed(a, draft), isListed(b, draft)]).toEqual([true, false]);
		expect(patchOf(s, draft)?.checks).toEqual(a.checks.map(({ check, kind }) => ({ check, kind, mode: 'observe' })));
		removeExpert(a, draft);
		expect(isListed(a, draft)).toBe(false);
		expect(patchOf(s, draft)).toBeNull();
	});

	it('one_that_was_off_is_taken_out_at_every_place', () => {
		for (const place of ['default', 'standalone', 'layered'] as const) {
			const s = saved(place, [row('mcp_results', 'a', { mode: 'off', on_error: 'open' })]);
			const [a] = expertChecks(s);
			const draft = draftOf(s.policy);
			expect(patchOf(s, draft)).toBeNull();
			removeExpert(a, draft);
			expect(patchOf(s, draft)?.checks, place).toEqual([{ check: 'mcp_results', kind: kindOfExpert('a'), mode: null, on_error: null }]);
			// And after a save that someone else's came before.
			expect(isListed(a, rebase(draft, s, s)), place).toBe(false);
		}
	});

	it('an_expert_that_is_off_by_the_profiles_own_word_stays_listed', () => {
		const s = saved('layered', [row('mcp_results', 'a', { mode: 'off' })]);
		expect(isListed(expertChecks(s)[0], draftOf(s.policy))).toBe(true);
	});

	it('are_taken_out_only_where_the_default_gives_or_locks_nothing', () => {
		const removable = (over: Partial<CheckView>) => canRemove(expertChecks(saved('layered', [row('mcp_results', 'a'), row('web_pages', 'a', over)]))[0]);
		expect(removable({ mode: 'observe' })).toBe(true);
		expect(removable({ inherited: OBSERVE })).toBe(false);
		expect(removable({ floor: OBSERVE })).toBe(false);
	});

	it('are_said_in_one_line_until_a_place_differs', () => {
		const s = saved('default', [row('mcp_results', 'a', { mode: 'observe' }), row('web_pages', 'a', { mode: 'observe' })]);
		const [a] = expertChecks(s);
		const draft = draftOf(s.policy);
		const web = draft.checks[checkKey(a.checks[1])];
		expect(isUniform(a, s, draft)).toBe(true);
		for (const edit of [{ mode: 'enforce' }, { on_error: 'closed' }, { locked: true }] as const) {
			const before = { ...web };
			Object.assign(web, edit);
			expect(isUniform(a, s, draft), JSON.stringify(edit)).toBe(false);
			Object.assign(web, before);
		}
		// What a place inherits shows too.
		const mixed = saved('layered', [row('mcp_results', 'a', { inherited: OBSERVE }), row('web_pages', 'a')]);
		expect(isUniform(expertChecks(mixed)[0], mixed, draftOf(mixed.policy))).toBe(false);
	});

	it('one_edit_reaches_every_place_and_each_keeps_a_cell_of_its_own', () => {
		const s = saved('standalone', [row('mcp_results', 'a'), row('web_pages', 'a')]);
		const [a] = expertChecks(s);
		const draft = draftOf(s.policy);
		setEverywhere(a, draft, { mode: 'enforce', on_error: 'closed', locked: false, steps: null });
		const [mcp, web] = a.checks.map((view) => draft.checks[checkKey(view)]);
		mcp.mode = 'observe';
		expect([mcp.mode, web.mode, web.on_error]).toEqual(['observe', 'enforce', 'closed']);
	});
});
