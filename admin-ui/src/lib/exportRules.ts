/**
 * The rules of an export profile as the console edits them: what a new one
 * starts as, what each says in words, and what keeps one from being saved.
 */
import type { components } from '#lib/generated/api-types.js';
import { expertTitle } from './colormaps/experts.js';

export type ExportRule = components['schemas']['ExportRule'];
export type ExportTrigger = components['schemas']['ExportTrigger'];
export type TriggerType = ExportTrigger['type'];
export type ContentLevel = components['schemas']['ExportLevel'];
export type Destination = components['schemas']['ExportDestination'];

export const TRIGGERS: readonly { value: TriggerType; label: string }[] = [
	{ value: 'alert', label: 'An expert or a question raises an alert' },
	{ value: 'guardrail', label: 'The guardrail finds something' },
	{ value: 'tool_blocked', label: 'The tool policy blocks a call' },
	{ value: 'sample', label: 'A share of all sessions' },
	{ value: 'manual', label: 'An administrator sends it by hand' },
];

export const CATEGORIES: readonly { value: components['schemas']['GuardrailCategory']; label: string }[] = [
	{ value: 'prompt_injection', label: 'Prompt injection' },
	{ value: 'jailbreak', label: 'Jailbreak' },
	{ value: 'pii', label: 'Personal data' },
];

export const LEVELS: readonly { value: ContentLevel; label: string; note: string }[] = [
	{
		value: 'redacted',
		label: 'Redacted',
		note: 'Names and credentials become pseudonyms. Personal data the gateway recognises (emails, card and ID numbers) is masked. Names and addresses written in the text are not recognised.',
	},
	{ value: 'metadata', label: 'Metadata only', note: 'No text: structure, timing, models, tokens, cost and alerts.' },
	{ value: 'full', label: 'Full', note: 'Everything, as it was sent. Personal data and confidential text leave the gateway.' },
];

/** The settings a trigger starts with. */
export function newTrigger(type: TriggerType): ExportTrigger {
	switch (type) {
		case 'alert':
			return { type, min_level: 'minor', experts: [] };
		case 'guardrail':
			return { type, categories: [], blocked_only: false };
		case 'sample':
			return { type, percent: 10 };
		case 'tool_blocked':
		case 'manual':
			return { type };
	}
}

/** Whether a rule on this trigger can send a security event: one is about a
 *  detection. */
export function detects(type: TriggerType): boolean {
	return type === 'alert' || type === 'guardrail' || type === 'tool_blocked';
}

/** `rule` on another trigger, keeping what still means something on it. */
export function withTrigger(rule: ExportRule, type: TriggerType): ExportRule {
	const plain = type === 'manual' || type === 'sample';
	return {
		...rule,
		trigger: newTrigger(type),
		sends: detects(type) ? rule.sends : 'session',
		at_once: plain ? false : rule.at_once,
	};
}

/** `rule` to another destination: one that takes no events is sent none. */
export function withDestination(rule: ExportRule, destination: Destination | undefined, id: string): ExportRule {
	return { ...rule, destination_id: id, sends: destination?.accepts_events ? rule.sends : 'session' };
}

/** `rule` sending something else. One that sends no session has no level to
 *  choose: it goes back to the safe one, which the page no longer shows. */
export function withSends(rule: ExportRule, sends: ExportRule['sends']): ExportRule {
	return sends === 'event' ? { ...rule, sends, content_level: 'redacted', at_once: false } : { ...rule, sends };
}

/** A new rule to `destination`: the least surprising one, which sends nothing
 *  by itself. */
export function newRule(destination: string): ExportRule {
	return { destination_id: destination, trigger: newTrigger('manual'), sends: 'session', content_level: 'redacted', at_once: false };
}

const list = (words: string[]): string =>
	words.length < 2 ? (words[0] ?? '') : `${words.slice(0, -1).join(', ')} or ${words[words.length - 1]}`;

/** What a trigger says, after "When ". */
export function triggerText(t: ExportTrigger): string {
	switch (t.type) {
		case 'alert': {
			const who = t.experts?.length ? list(t.experts.map((e) => `“${expertTitle(e)}”`)) : 'an expert or a question of the guardrail';
			const level = t.min_level === 'major' ? 'major' : `${t.min_level} or more severe`;
			return `${who} raises an alert (${level})`;
		}
		case 'guardrail': {
			const what = list((t.categories ?? []).map((c) => CATEGORIES.find((k) => k.value === c)?.label.toLowerCase() ?? c));
			return `the guardrail ${t.blocked_only ? 'blocks' : 'finds'} ${what || 'something'}`;
		}
		case 'tool_blocked':
			return 'the tool policy blocks a call';
		case 'sample':
			return `a session is in a random ${t.percent} % of all`;
		case 'manual':
			return 'an administrator sends it by hand';
	}
}

/** What keeps `rule` from being saved; `null` when nothing does. */
export function ruleProblem(rule: ExportRule): string | null {
	if (!rule.destination_id) return 'Choose a destination';
	if (rule.trigger.type === 'sample' && !(rule.trigger.percent > 0 && rule.trigger.percent <= 100)) {
		return 'The share is over 0 and at most 100 percent';
	}
	return null;
}

/** Whether two rule lists say the same. */
export function sameRules(a: readonly ExportRule[], b: readonly ExportRule[]): boolean {
	return JSON.stringify(a) === JSON.stringify(b);
}

/** Header lines (`Name: value`) as the API takes them; the first line that is
 *  not one. Empty lines are skipped. */
export function parseHeaders(text: string): { headers: Record<string, string> } | { bad: string } {
	const headers: Record<string, string> = {};
	for (const line of text.split('\n')) {
		if (!line.trim()) continue;
		const at = line.indexOf(':');
		const name = line.slice(0, Math.max(at, 0)).trim();
		if (!name) return { bad: line.trim() };
		headers[name] = line.slice(at + 1).trim();
	}
	return { headers };
}
