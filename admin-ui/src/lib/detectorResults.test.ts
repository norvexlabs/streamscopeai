import { describe, expect, it } from 'vitest';
import { actionText, causeText, RESULT_FILTERS, scoreText, takenFor, VERDICTS } from './detectorResults.js';

describe('a result in words', () => {
	it('a_missing_answer_is_never_a_low_score', () => {
		expect(scoreText('yes', null, 0.85)).toBe('--');
		expect(scoreText('yes', 0, 0.85)).toBe('yes: 0.00 (a problem from 0.85)');
	});

	it('a_classifier_names_no_answer_and_a_hosted_one_no_limit', () => {
		expect(scoreText(null, 0.98, 0.9)).toBe('0.98 (a problem from 0.90)');
		expect(scoreText(null, 0.98, null)).toBe('0.98');
	});

	it('a_word_of_a_newer_server_is_shown_as_it_is', () => {
		expect([actionText('recorded'), actionText('a_later_action')]).toEqual(['Recorded only', 'a_later_action']);
		expect([causeText('timeout'), causeText('a_later_cause'), causeText(null)]).toEqual(['no answer came in time', 'a_later_cause', 'no reason was given']);
		expect(causeText('timeout', 'fr')).toBe('aucune réponse n’est arrivée à temps');
		// An inherited property is not a word.
		expect(causeText('constructor')).toBe('constructor');
	});

	it('every_verdict_can_be_filtered_on', () => {
		expect(RESULT_FILTERS).toEqual(expect.arrayContaining(Object.keys(VERDICTS)));
	});

	it('says_what_a_classifier_found_unless_its_name_does', () => {
		const found = (detector: string, detector_kind: 'classifier' | 'question') => takenFor({ detector, detector_kind, category: 'prompt_injection' });
		expect(found('Acme shield', 'classifier')).toBe('Prompt injection');
		expect(found('prompt injection', 'classifier')).toBeNull();
		expect(found('Legal advice?', 'question')).toBeNull();
		expect(takenFor({ detector: 'Acme shield', detector_kind: 'classifier', category: null })).toBeNull();
	});
});
