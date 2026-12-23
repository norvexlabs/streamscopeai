import { describe, expect, it } from 'vitest';
import {
	canBeDefault,
	credentialNote,
	detectorBody,
	detectorState,
	dropsCredential,
	formOf,
	formProblem,
	TYPES,
	typeLabel,
	usesText,
	whyNotDeletable,
	type Detector,
} from './guardrailDetectors.js';

const detector = (over: Partial<Detector> = {}): Detector => ({
	id: 'a',
	name: 'Hosted',
	protocol: 'azure_prompt_shields',
	url: 'https://acme.cognitiveservices.azure.com',
	model: null,
	timeout_ms: 1500,
	max_windows: 4,
	max_windows_content: 8,
	is_guardrail_default: false,
	unreadable: false,
	credential_state: 'set',
	credential_project_id: null,
	used_by: [],
	...over,
});

const use = (profile_name: string, check: string, question: string | null = null) => ({ type: 'guardrail_check' as const, profile_id: 'p', profile_name, check, question });

describe('detectorBody', () => {
	it('an_unchanged_detector_keeps_every_value_and_its_credential', () => {
		const saved = detector();
		expect(detectorBody(formOf(saved), saved)).toEqual({
			name: 'Hosted',
			protocol: 'azure_prompt_shields',
			url: 'https://acme.cognitiveservices.azure.com',
			model: null,
			timeout_ms: 1500,
			max_windows: 4,
			max_windows_content: 8,
			credential: undefined,
		});
	});

	it('a_typed_key_sets_the_credential_and_the_switch_removes_it', () => {
		const saved = detector();
		expect(detectorBody({ ...formOf(saved), apiKey: 'k' }, saved)?.credential).toEqual({ api_key: 'k' });
		expect(detectorBody({ ...formOf(saved), clearCredential: true }, saved)?.credential).toBe('');
	});

	it('a_type_that_takes_none_gives_up_the_stored_credential', () => {
		const saved = detector();
		const moved = { ...formOf(saved), protocol: 'guardrail_check' as const, apiKey: 'typed before' };
		expect(detectorBody(moved, saved)?.credential).toBe('');
		// Control: with none stored there is nothing to remove.
		const bare = detector({ credential_state: 'absent' });
		expect(detectorBody({ ...moved }, bare)?.credential).toBeUndefined();
		expect(detectorBody({ ...moved }, null)?.credential).toBeUndefined();
	});

	it('a_detector_of_an_unknown_type_is_not_saved_until_one_is_chosen', () => {
		const saved = detector({ protocol: null, unreadable: true, credential_state: 'other_endpoint' });
		const form = { ...formOf(saved), name: 'New name' };
		expect(form.protocol).toBe('');
		expect(detectorBody(form, saved)).toBeNull();
		expect(formProblem(form, saved)).toContain('Choose the type');
		expect(dropsCredential(form, saved)).toBe(false);
		// Chosen, it is said when that gives up the stored credential, and only then.
		const own = { ...form, protocol: 'guardrail_check' as const };
		expect(dropsCredential(own, saved)).toBe(true);
		expect(formProblem(own, saved)).toBeNull();
		expect(dropsCredential({ ...form, protocol: 'azure_prompt_shields' as const }, saved)).toBe(false);
		expect(formProblem({ ...form, protocol: 'azure_prompt_shields' as const }, saved)).toContain('again');
		expect(dropsCredential(own, { ...saved, credential_state: 'absent' })).toBe(false);
		expect(formOf(null).protocol).toBe('guardrail_check');
	});

	it('a_model_goes_to_a_self_hosted_type_only', () => {
		const form = { ...formOf(null), name: ' Ours ', url: ' https://classifier.example.com ', model: ' guard-2 ' };
		expect(detectorBody(form, null)).toMatchObject({ name: 'Ours', url: 'https://classifier.example.com', model: 'guard-2' });
		expect(detectorBody({ ...form, model: '  ' }, null)?.model).toBeNull();
		expect(detectorBody({ ...form, protocol: 'aws_bedrock_guardrails' }, null)?.model).toBeNull();
	});
});

describe('a decision model', () => {
	it('takes_a_model_and_a_key_it_may_not_need', () => {
		const form = { ...formOf(null), name: 'Judge', protocol: 'decision' as const, url: 'https://models.example.com', model: 'judge-1' };
		expect(detectorBody(form, null)).toMatchObject({ protocol: 'decision', model: 'judge-1', credential: undefined });
		expect(formProblem(form, null)).toBeNull();
		expect(detectorBody({ ...form, apiKey: ' k ' }, null)?.credential).toEqual({ api_key: 'k' });
		// A stored key stays, until the address is another host's.
		const saved = detector({ protocol: 'decision', url: 'https://models.example.com' });
		expect(detectorBody(formOf(saved), saved)?.credential).toBeUndefined();
		expect(formProblem({ ...formOf(saved), url: 'https://other.example.com' }, saved)).toContain('again');
	});

	it('is_never_the_default_nor_the_reason_to_keep_one', () => {
		const model = detector({ id: 'm', protocol: 'decision' });
		const byDefault = detector({ id: 'd', is_guardrail_default: true });
		expect([canBeDefault(model), canBeDefault(byDefault), canBeDefault({ protocol: null })]).toEqual([false, true, true]);
		expect(whyNotDeletable(byDefault, [byDefault, model])).toBeNull();
		expect(whyNotDeletable(byDefault, [byDefault, detector({ id: 'e' })])).not.toBeNull();
		const asked = detector({ ...model, used_by: [use('Strict', 'mcp_results', 'Refund tone')] });
		expect(whyNotDeletable(asked, [asked])).toMatch(/^Used by: Strict \/ .+ \/ Refund tone\./);
		expect(detectorState([model])).toBe('set');
	});
});

describe('formProblem', () => {
	it('a_name_and_an_address_are_needed', () => {
		const form = { ...formOf(null), name: 'Ours', url: 'https://classifier.example.com' };
		expect(formProblem(form, null)).toBeNull();
		expect(formProblem({ ...form, name: ' ' }, null)).not.toBeNull();
		expect(formProblem({ ...form, url: '' }, null)).not.toBeNull();
	});

	it('another_host_or_type_asks_for_the_credential_again', () => {
		const saved = detector();
		const moved = { ...formOf(saved), url: 'https://other.cognitiveservices.azure.com' };
		expect(formProblem(moved, saved)).toContain('again');
		expect(formProblem({ ...moved, apiKey: 'k' }, saved)).toBeNull();
		expect(formProblem({ ...moved, clearCredential: true }, saved)).toBeNull();
		expect(formProblem({ ...formOf(saved), protocol: 'aws_bedrock_guardrails' }, saved)).toContain('again');
		expect(formProblem({ ...formOf(saved), protocol: 'guardrail_check' }, saved)).toBeNull();
		// Control: another path on the same host keeps it.
		expect(formProblem({ ...formOf(saved), url: `${saved.url}/x` }, saved)).toBeNull();
	});
});

describe('credentialNote', () => {
	it('says_what_the_stored_credential_is_good_for', () => {
		const saved = detector();
		expect(credentialNote(formOf(saved), saved)).toBe('Set');
		expect(credentialNote(formOf(null), null)).toBe('Not set');
		expect(credentialNote({ ...formOf(saved), url: 'https://other.example.com' }, saved)).toContain('Enter one');
		for (const credential_state of ['other_endpoint', 'unreadable'] as const) {
			const bad = detector({ credential_state });
			expect(credentialNote(formOf(bad), bad)).toContain('Enter it again');
		}
	});
});

describe('the list', () => {
	it('names_every_type_and_one_it_does_not_know', () => {
		expect(TYPES[0].value).toBe('guardrail_check');
		expect(TYPES).toHaveLength(7);
		for (const t of TYPES) expect(t.label).not.toBe(t.value);
		expect(typeLabel(null)).toBe('Unknown type');
	});

	it('a_detector_in_use_or_the_default_among_others_is_not_deleted', () => {
		const [a, b] = [detector(), detector({ id: 'b', is_guardrail_default: true })];
		expect(whyNotDeletable(a, [a, b])).toBeNull();
		expect(whyNotDeletable(b, [a, b])).toContain('default');
		// The last one can go.
		expect(whyNotDeletable(b, [b])).toBeNull();
		const used = detector({ used_by: [use('Default', 'mcp_results'), use('Strict', 'a_later_check')] });
		const why = whyNotDeletable(used, [used]);
		expect(why).toMatch(/^Used by: Default \/ .+, Strict \/ a_later_check\. Choose another detector there first\.$/);
		expect(usesText(used)).toBe('chosen for 2 checks');
		expect(usesText(detector({ used_by: [use('Default', 'mcp_results')] }))).toBe('chosen for 1 check');
		expect(usesText(b)).toBe('');
		expect(usesText(a)).toBe('not used');
	});

	it('an_unreadable_detector_counts_only_where_a_check_asks_it', () => {
		expect(detectorState(undefined)).toBe('unknown');
		expect(detectorState([])).toBe('missing');
		expect(detectorState([detector()])).toBe('set');
		expect(detectorState([detector({ unreadable: true })])).toBe('set');
		expect(detectorState([detector({ unreadable: true, is_guardrail_default: true })])).toBe('unreadable');
		expect(detectorState([detector({ unreadable: true, used_by: [use('Default', 'web_pages')] })])).toBe('unreadable');
	});
});
