/**
 * The rules of an export profile as the console edits them: what a new one
 * starts as, what each says in words, and what keeps one from being saved.
 */
import { m } from '#lib/paraglide/messages.js';
import type { components } from '#lib/generated/api-types.js';
import { expertTitle } from './colormaps/experts.js';
import { formatNumber } from './formatters.js';

export type ExportRule = components['schemas']['ExportRule'];
export type ExportTrigger = components['schemas']['ExportTrigger'];
export type TriggerType = ExportTrigger['type'];
export type ContentLevel = components['schemas']['ExportLevel'];
export type Destination = components['schemas']['ExportDestination'];

export const TRIGGERS: readonly { value: TriggerType; label: string }[] = [
	{ value: 'alert', get label() { return m.export_trigger_alert(); } },
	{ value: 'guardrail', get label() { return m.export_trigger_guardrail(); } },
	{ value: 'tool_blocked', get label() { return m.export_trigger_tool_blocked(); } },
	{ value: 'sample', get label() { return m.export_trigger_sample(); } },
	{ value: 'manual', get label() { return m.export_trigger_manual(); } },
];

export const CATEGORIES: readonly { value: components['schemas']['GuardrailCategory']; label: string }[] = [
	{ value: 'prompt_injection', get label() { return m.export_category_injection(); } },
	{ value: 'jailbreak', get label() { return m.export_category_jailbreak(); } },
	{ value: 'pii', get label() { return m.export_category_pii(); } },
];

export const LEVELS: readonly { value: ContentLevel; label: string; note: string }[] = [
	{
		value: 'redacted',
		get label() { return m.export_level_redacted(); },
		get note() { return m.export_level_redacted_note(); },
	},
	{ value: 'metadata', get label() { return m.export_level_metadata(); }, get note() { return m.export_level_metadata_note(); } },
	{ value: 'full', get label() { return m.export_level_full(); }, get note() { return m.export_level_full_note(); } },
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
	words.length < 2 ? (words[0] ?? '') : m.export_list_or({ items: words.slice(0, -1).join(', '), last: words[words.length - 1] });

/** What a trigger says, after "When ". */
export function triggerText(t: ExportTrigger): string {
	switch (t.type) {
		case 'alert': {
			const who = t.experts?.length ? list(t.experts.map((e) => m.export_quoted({ name: expertTitle(e) }))) : m.export_when_any_expert();
			const level = t.min_level === 'major' ? m.export_severity_major() : t.min_level === 'minor' ? m.export_severity_minor_up() : m.export_severity_info_up();
			return m.export_when_alert({ who, level });
		}
		case 'guardrail': {
			const what = list((t.categories ?? []).map((c) => CATEGORIES.find((k) => k.value === c)?.label.toLowerCase() ?? c));
			if (!what) return t.blocked_only ? m.export_when_guardrail_blocks_any() : m.export_when_guardrail_finds_any();
			return t.blocked_only ? m.export_when_guardrail_blocks({ what }) : m.export_when_guardrail_finds({ what });
		}
		case 'tool_blocked':
			return m.export_when_tool_blocked();
		case 'sample':
			return m.export_when_sample({ percent: formatNumber(t.percent) });
		case 'manual':
			return m.export_when_manual();
	}
}

/** What keeps `rule` from being saved; `null` when nothing does. */
export function ruleProblem(rule: ExportRule): string | null {
	if (!rule.destination_id) return m.export_rule_no_destination();
	if (rule.trigger.type === 'sample' && !(rule.trigger.percent > 0 && rule.trigger.percent <= 100)) {
		return m.export_rule_bad_share();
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
