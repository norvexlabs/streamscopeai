import { describe, expect, it } from 'vitest';
import {
	createBody, credentialNote, dropsCredential, formOf, formProblem, TYPES, typeLabel, updateBody, usedIn, whyNotReading,
	type ClassifierForm, type Detector, type DetectorForm,
} from './guardrailDetectors.js';

type Classifier = NonNullable<Detector['classifier']>;
type Question = NonNullable<Detector['question']>;

const classifier = (over: Partial<Classifier> = {}): Classifier => ({
	protocol: 'azure_prompt_shields', url: 'https://acme.cognitiveservices.azure.com', model: null, timeout_ms: 1500, max_windows: 4,
	max_windows_content: 8, unreadable: false, problem_from: null, credential_state: 'set', credential_project_id: null, ...over,
});
const detector = (over: Partial<Classifier> = {}): Detector => ({ id: 'a', name: 'Hosted', kind: 'classifier', classifier: classifier(over), question: null, used_by: [] });
const question = (over: Partial<Question> = {}): Detector => ({
	id: 'q', name: 'Too rude?', kind: 'question', classifier: null, used_by: [],
	question: { instructions: 'Is it rude?', answer: { type: 'noul', problem_from: 0.85 }, model: null, asks: 'judge', needs_model: false, ...over },
});

/** The form over `saved`, its classifier changed. */
const edited = (saved: Detector | null, over: Partial<ClassifierForm> = {}): DetectorForm => {
	const form = formOf(saved);
	return { ...form, kind: 'classifier', classifier: { ...form.classifier, ...over } };
};
const detectorBody = (form: DetectorForm, saved: Detector | null) => (saved ? updateBody(form, saved) : createBody(form));
const sent = (form: DetectorForm, saved: Detector | null) => detectorBody(form, saved)?.classifier;

describe('detectorBody', () => {
	it('an_unchanged_classifier_sends_no_value_and_a_changed_one_only_that', () => {
		const saved = detector();
		expect(updateBody(formOf(saved), saved)).toEqual({ name: 'Hosted', classifier: {} });
		expect(updateBody(edited(saved, { timeoutMs: 900 }), saved)).toEqual({ name: 'Hosted', classifier: { timeout_ms: 900 } });
		// A new one states them all.
		expect(createBody(edited(null, { url: 'https://c.example.com' }))?.classifier).toMatchObject({
			protocol: 'guardrail_check', url: 'https://c.example.com', timeout_ms: 2000, max_windows: 6, max_windows_content: 32, problem_from: 0.9,
		});
	});

	it('a_question_sends_its_own_half_alone', () => {
		const saved = question();
		const body = { name: 'Too rude?', question: { instructions: 'Is it rude?', answer: { type: 'noul', problem_from: 0.85 }, model: null } };
		expect(detectorBody(formOf(saved), saved)).toEqual(body);
		expect(formProblem(formOf(saved), saved)).toBeNull();
		// What was typed for the other kind is not sent, nor held against it.
		expect(detectorBody({ ...edited(saved, { url: 'typed before' }), kind: 'question' }, null)).toEqual(body);
		expect(formProblem({ ...formOf(null), name: 'New' }, null)).toBe('Write the question');
	});

	it('a_typed_key_sets_the_credential_and_the_switch_removes_it', () => {
		const saved = detector();
		expect(sent(edited(saved, { apiKey: 'k' }), saved)?.credential).toEqual({ api_key: 'k' });
		expect(sent(edited(saved, { clearCredential: true }), saved)?.credential).toBe('');
	});

	it('a_type_that_takes_none_gives_up_the_stored_credential', () => {
		const saved = detector();
		const moved = edited(saved, { protocol: 'guardrail_check', apiKey: 'typed before' });
		expect(sent(moved, saved)?.credential).toBe('');
		// Control: with none stored there is nothing to remove.
		expect(sent(moved, detector({ credential_state: 'absent' }))?.credential).toBeUndefined();
		expect(sent(moved, null)?.credential).toBeUndefined();
	});

	it('a_classifier_of_an_unknown_type_is_not_saved_until_one_is_chosen', () => {
		const saved = detector({ protocol: null, unreadable: true, credential_state: 'other_endpoint' });
		const form = formOf(saved);
		expect(form.classifier.protocol).toBe('');
		expect(detectorBody(form, saved)).toBeNull();
		expect(formProblem(form, saved)).toContain('Choose the type');
		expect(dropsCredential(form.classifier, saved.classifier)).toBe(false);
		// Chosen, it is said when that gives up the stored credential, and only then.
		const own = edited(saved, { protocol: 'guardrail_check' });
		expect(dropsCredential(own.classifier, saved.classifier)).toBe(true);
		expect(formProblem(own, saved)).toBeNull();
		const hosted = edited(saved, { protocol: 'azure_prompt_shields' });
		expect(dropsCredential(hosted.classifier, saved.classifier)).toBe(false);
		expect(formProblem(hosted, saved)).toContain('again');
		expect(dropsCredential(own.classifier, classifier({ credential_state: 'absent' }))).toBe(false);
	});

	it('a_model_goes_to_a_self_hosted_type_only', () => {
		const form = { ...edited(null, { url: ' https://classifier.example.com ', model: ' guard-2 ' }), name: ' Ours ' };
		expect(detectorBody(form, null)).toMatchObject({ name: 'Ours', classifier: { url: 'https://classifier.example.com', model: 'guard-2' } });
		expect(sent(edited(null, { model: '  ' }), null)?.model).toBeNull();
		expect(sent(edited(null, { model: 'guard-2', protocol: 'aws_bedrock_guardrails' }), null)?.model).toBeNull();
	});
});

describe('the limit of a classifier', () => {
	const url = 'https://classifier.example.com';

	it('goes_with_a_type_that_gives_a_score_and_starts_at_0_9', () => {
		expect(sent(edited(null, { url }), null)?.problem_from).toBe(0.9);
		expect(sent(edited(null, { url, protocol: 'azure_prompt_shields', problemFrom: 0.5 }), null)?.problem_from).toBeNull();
		// The stored one is shown as it was typed.
		expect(formOf(detector({ protocol: 'guardrail_check', problem_from: Math.fround(0.7) })).classifier.problemFrom).toBe(0.7);
	});

	it.each([[undefined, false], [0, false], [0.01, true], [1, true], [1.01, false]])('of %s: %s', (problemFrom, taken) => {
		const named = (over: Partial<ClassifierForm>) => ({ ...edited(null, { url, problemFrom, ...over }), name: 'Ours' });
		expect(formProblem(named({}), null) === null).toBe(taken);
		// A hosted one has none to be wrong.
		expect(formProblem(named({ protocol: 'azure_prompt_shields' }), null)).toBeNull();
	});
});

describe('formProblem', () => {
	it('a_name_and_an_address_are_needed', () => {
		const form = { ...edited(null, { url: 'https://classifier.example.com' }), name: 'Ours' };
		expect(formProblem(form, null)).toBeNull();
		expect(formProblem({ ...form, name: ' ' }, null)).toBe('Give the detector a name');
		expect([formProblem({ ...form, name: 'a'.repeat(100) }, null), formProblem({ ...form, name: 'a'.repeat(101) }, null)]).toEqual([null, 'The name is over 100 characters']);
		expect(formProblem({ ...edited(null), name: 'Ours' }, null)).toContain('address');
	});

	it('another_host_or_type_asks_for_the_credential_again', () => {
		const saved = detector();
		const url = 'https://other.cognitiveservices.azure.com';
		expect(formProblem(edited(saved, { url }), saved)).toContain('again');
		expect(formProblem(edited(saved, { url, apiKey: 'k' }), saved)).toBeNull();
		expect(formProblem(edited(saved, { url, clearCredential: true }), saved)).toBeNull();
		expect(formProblem(edited(saved, { protocol: 'aws_bedrock_guardrails' }), saved)).toContain('again');
		expect(formProblem(edited(saved, { protocol: 'guardrail_check' }), saved)).toBeNull();
		// Control: another path on the same host keeps it.
		expect(formProblem(edited(saved, { url: `${saved.classifier?.url}/x` }), saved)).toBeNull();
	});
});

it('the_note_says_what_the_stored_credential_is_good_for', () => {
	const saved = classifier();
	const note = (over: Partial<ClassifierForm>, of: Classifier | null) => credentialNote({ ...formOf(of && detector(of)).classifier, ...over }, of);
	expect(note({}, saved)).toBe('Set');
	expect(note({}, null)).toBe('Not set');
	expect(note({ url: 'https://other.example.com' }, saved)).toContain('Enter one');
	for (const credential_state of ['other_endpoint', 'unreadable'] as const) expect(note({}, classifier({ credential_state }))).toContain('Enter it again');
});

describe('the list', () => {
	it('names_every_type_and_one_it_does_not_know', () => {
		expect(TYPES[0].value).toBe('guardrail_check');
		expect(TYPES).toHaveLength(6);
		for (const t of TYPES) expect(t.label).not.toBe(t.value);
		expect(typeLabel(null)).toBe('Unknown type');
	});

	it('a_profile_that_uses_a_detector_twice_is_named_once_with_both_texts', () => {
		const use = (profile_id: string, check: string) => ({ profile_id, profile_name: `Profile ${profile_id}`, check, mode: 'observe' });
		expect(usedIn({ used_by: [use('1', 'mcp_results'), use('2', 'a_later_check'), use('1', 'web_pages')] })).toEqual([
			{ id: '1', name: 'Profile 1', texts: ['MCP results', 'Web pages'] },
			{ id: '2', name: 'Profile 2', texts: ['a_later_check'] },
		]);
	});

	it('one_that_reads_nothing_says_why', () => {
		expect([whyNotReading(detector()), whyNotReading(question())]).toEqual([null, null]);
		expect(whyNotReading(detector({ unreadable: true }))).toContain('cannot be read');
		expect(whyNotReading(question({ answer: null }))).toContain('cannot be read');
		expect(whyNotReading(question({ needs_model: true, asks: null }))).toContain('needs a decision model');
		expect(whyNotReading(question({ needs_model: true, model: 'judge' }))).toContain('Agent workspace');
		expect(whyNotReading(question({ needs_model: true }))).toContain('default decision model');
	});
});
