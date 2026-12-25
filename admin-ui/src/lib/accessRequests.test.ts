import { describe, expect, it } from 'vitest';
import { alsoOpens, askedFor, proposed } from './accessRequests.js';

it('names_three_destinations_and_counts_the_rest', () => {
	const of = (n: number) => askedFor({ kind: 'network', entries: Array.from({ length: n }, (_, i) => `h${i}`) }, 'EUR');
	expect(of(1)).toBe('h0');
	expect(of(3)).toBe('h0, h1, h2');
	expect(of(5)).toBe('h0, h1, h2 and 2 more');
});

it('names_a_kind_of_a_later_version', () => {
	expect(askedFor({ kind: 'other' }, 'EUR')).toMatch(/newer version/);
});

it('names_every_kind', () => {
	const doc = { allow: ['a.example'] };
	expect(askedFor({ kind: 'model', name: 'x' }, 'EUR')).toBe('Model x');
	expect(askedFor({ kind: 'mcp_server', name: 'x' }, 'EUR')).toBe('Remote MCP server x');
	expect(askedFor({ kind: 'client', name: 'x' }, 'EUR')).toBe('AI client x');
	expect(askedFor({ kind: 'network_profile', name: 'x', document: doc }, 'EUR')).toBe('Network profile x');
});

const offered = (id: string, asked: boolean) => ({ id, name: id, asked, granted: false });

it('proposes_only_what_was_named_without_a_doubt', () => {
	expect(proposed([offered('a', true), offered('b', false)])).toBe('a');
	expect(proposed([offered('a', false)])).toBe('');
	expect(proposed([offered('a', true), offered('b', true)])).toBe('');
});

it('says_which_other_models_a_provider_brings', () => {
	const of = (models: string[], model_count = models.length) => alsoOpens({ ...offered('p', true), models, model_count }, 'GPT');
	expect(of(['gpt'])).toBe('');
	expect(of(['gpt', 'a', 'b'])).toBe('a, b');
	expect(of(['a', 'b', 'c', 'd', 'gpt'])).toBe('a, b, c and 1 more');
	expect(of(['a', 'b'], 30)).toBe('a, b and 28 more');
});

describe('what is for one person', () => {
	it('says the limit and the amount, the program and its days', () => {
		expect(askedFor({ kind: 'limit', metric: 'tokens_per_minute', amount: 200000 }, 'EUR')).toBe('Tokens per minute: 200,000');
		expect(askedFor({ kind: 'limit', metric: 'daily_budget', amount: 20 }, 'EUR')).toBe('Daily budget: 20 EUR');
		expect(askedFor({ kind: 'automation_key', name: 'nightly', days: 1 }, 'EUR')).toBe('Automation key for nightly, 1 day');
		expect(askedFor({ kind: 'automation_key', name: 'nightly', days: 90 }, 'EUR')).toBe('Automation key for nightly, 90 days');
	});
});
