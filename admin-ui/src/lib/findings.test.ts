import { describe, expect, it } from 'vitest';
import { findingsOfCall, scoreText, signalClasses, signalOfSteps, signalTitle, signalWord, whatText, whereText, type Finding, type Signal } from './findings.js';

const finding = (f: Partial<Finding> = {}): Finding => ({
	level: 'major', blocked: false, by: 'expert', name: 'Outside the request?', category: null, tools: [], request_id: 'r1',
	kind: 'llm', at: null, place: null, tool_use_id: null, answer: null, score: null, flag_from: null, reason: null, note: null, times: 1, ...f,
});
const ALL: Signal[] = [
	{ level: 'major', blocked: true }, { level: 'major', blocked: false },
	{ level: 'minor', blocked: true }, { level: 'minor', blocked: false },
];

describe('the badge of what the guardrail found on one text', () => {
	const step = (outcome: 'flagged' | 'blocked' | 'error', level?: 'major' | 'minor') => ({ outcome, level });
	it('is the most serious of its steps: the level first, then whether it was stopped', () => {
		expect(signalOfSteps([step('blocked', 'minor'), step('flagged', 'major')])).toEqual({ level: 'major', blocked: false });
		expect(signalOfSteps([step('flagged', 'major'), step('blocked', 'major')])).toEqual({ level: 'major', blocked: true });
		expect(signalOfSteps([step('blocked', 'minor'), step('flagged', 'minor')])).toEqual({ level: 'minor', blocked: true });
	});
	it('is none for a text that was not read, unless it was withheld for it', () => {
		expect(signalOfSteps([step('error')])).toBeNull();
		expect(signalOfSteps([])).toBeNull();
		expect(signalOfSteps([step('blocked')])).toEqual({ level: 'minor', blocked: true });
		expect(signalOfSteps([step('error'), step('flagged', 'minor')])).toEqual({ level: 'minor', blocked: false });
	});
});

describe('the badge', () => {
	it('is one word: what was stopped, else how serious it is', () => {
		expect(ALL.map(signalWord)).toEqual(['Blocked', 'Major', 'Blocked', 'Minor']);
	});

	it('looks different in each of the four states, and says the whole in its tooltip', () => {
		expect(new Set(ALL.map(signalClasses)).size).toBe(4);
		expect(new Set(ALL.map(signalTitle)).size).toBe(4);
	});
});

describe('a finding in words', () => {
	it('names who found it, or says that it is not told', () => {
		expect(whatText(finding())).toBe('Outside the request?');
		expect(whatText(finding({ name: null }))).not.toBe('');
		// As the page of the definitions names it: an identifier as words, a given name as it is.
		expect(whatText(finding({ name: 'cost_efficiency', note: 'Asked twice.' }))).toBe('Cost efficiency');
		// A member is not told the score of one that gives a score: its name is the console's all the same.
		expect(whatText(finding({ name: 'off-topic_v2', score: null }))).toBe('off-topic_v2');
		expect(whatText(finding({ name: 'legal_advice', score: 0.9 }))).toBe('legal_advice');
		expect(whatText(finding({ by: 'admin', name: 'dana@example.com' }))).toContain('dana@example.com');
		expect(whatText(finding({ by: 'admin', name: null }))).not.toContain('null');
	});

	it('names each category apart, and a text that could not be read', () => {
		const by = 'guardrail' as const;
		const said = (['prompt_injection', 'jailbreak', 'pii', 'policy', null] as const).map((category) => whatText(finding({ by, category, name: null })));
		expect(new Set(said).size).toBe(5);
		// An administrator is told which detector it was, whatever it took the text for.
		expect(whatText(finding({ by, category: 'policy', name: 'Too rude?' }))).toBe('Too rude?');
	});

	it('says that a text could not be read, never that something was found in it', () => {
		const unread = { by: 'guardrail', reason: 'timeout', blocked: true, category: 'policy' } as const;
		expect(whatText(finding(unread))).toMatch(/^Outside the request\?: .*could not be checked/);
		// A member is told no detector's name.
		expect(whatText(finding({ ...unread, name: null }))).toBe(whatText(finding({ ...unread, category: null, name: null })));
		expect(whatText(finding())).toBe('Outside the request?');
	});

	it('says where, and keeps a place it does not know as it is stored', () => {
		expect(whereText(finding({ place: 'tool_calls', tools: ['Bash'] }))).toMatch(/: Bash$/);
		expect(whereText(finding({ place: 'toString' }))).toBe('toString');
		expect(whereText(finding({ request_id: null }))).toBe(whereText(finding({ place: 'session' })));
		// An administrator flags a session: its line says so already.
		expect(whereText(finding({ by: 'admin', request_id: null }))).toBe('');
	});

	it('shows a score with its limit when it has one, zero included', () => {
		expect(scoreText(finding())).toBe('');
		expect(scoreText(finding({ score: 0 }))).toContain('0.00');
		expect(scoreText(finding({ score: 0.912, flag_from: 0.85 }))).toMatch(/^Score 0\.91.*0\.85/);
		expect(scoreText(finding({ answer: 'legal', score: 0.5, flag_from: 0.45 }))).toMatch(/^legal .*0\.50.*0\.45/);
	});

	it('gives a tool call its own findings, in the order they came', () => {
		const of = (id: string, over: Partial<Finding> = {}) => finding({ place: 'tool_calls', tool_use_id: id, ...over });
		const mine = [of('c1', { level: 'major' }), of('c1', { level: 'minor' })];
		// Some models name the first call of every turn the same; a result has its call's id.
		const others = [of('c2'), of('c1', { request_id: 'r2' }), finding(), of('c1', { place: null, by: 'guardrail', category: 'prompt_injection' }), of('c1', { place: 'client_tool_results' })];
		expect(findingsOfCall([mine[0], ...others, mine[1]], 'r1', 'c1')).toEqual(mine);
		expect(findingsOfCall([of('c1', { request_id: null })], null, 'c1')).toEqual([]);
	});
});
