/**
 * What the console says and does per profile kind — one entry per kind, so a
 * kind added to `ProfileListKind` without its entry does not compile.
 */
import { m } from '#lib/paraglide/messages.js';
import type { ProfileListKind } from '#lib/scope.svelte.js';

export type ProfileKindInfo = {
	/** The feature page: its profile list, and the root of its editors. */
	root: string;
	/** The feature's name in the console. */
	label: string;
	/** What one profile is called ("tool profile"), and several of them. */
	noun: string;
	nouns: string;
	/** What a profile gives a workspace of its own ("tool policy"). In French the
	 *  text carries its possessive: the gender is the word's. */
	distinct: string;
	/** What a workspace turned Off runs ("no tool policy"); unused where the
	 *  kind has no Off (`standaloneOnly`). */
	offRuns: string;
	/** Where to go from the list ("Open a profile to edit its rules."). */
	openHint: string;
	/** A sample name for a new profile. */
	placeholder: string;
	/** The "seed" start in the create form; `null` where it is the blank one. */
	seedOption: string | null;
	/** What a reset does to a profile of this kind, asked before it. */
	resetAsk: (isDefault: boolean) => string;
	/** What a delete does to what the profile holds, besides the workspaces' fallback. */
	deleteTells: ((count: number) => string) | null;
	/** The "blank" start; `null` where it reads by the mode chosen. */
	blankOption: string | null;
	/** What a profile's content count counts; `null` for a kind with none. */
	count: { text: (n: number) => string; title: string } | null;
	/** A Layered profile's count is its own additions, on top of the Default. */
	countsOwnAdditions: boolean;
	/** Every profile is an independent copy: no Layered, no Blank, no Off —
	 *  and the list names the workspaces each profile applies to. */
	standaloneOnly: boolean;
};

const items = (n: number) => (n === 1 ? m.profile_count_item_one() : m.profile_count_item_other({ count: n }));

export const PROFILE_KINDS: Record<ProfileListKind, ProfileKindInfo> = {
	tools: {
		root: '/policy',
		get label() { return m.profile_tools_label(); },
		get noun() { return m.profile_tools_noun(); },
		get nouns() { return m.profile_tools_nouns(); },
		get distinct() { return m.profile_tools_distinct(); },
		get offRuns() { return m.profile_tools_off(); },
		get openHint() { return m.profile_tools_open(); },
		get placeholder() { return m.profile_tools_placeholder(); },
		get seedOption() { return m.profile_seed_builtin(); },
		blankOption: null,
		count: { text: items, get title() { return m.profile_items_title(); } },
		countsOwnAdditions: true,
		standaloneOnly: false,
		resetAsk: m.profile_reset_tools,
		deleteTells: (count) => (count === 0 ? '' : count === 1 ? m.profile_delete_rules_one() : m.profile_delete_rules_other({ count })),
	},
	guardrail: {
		root: '/guardrail',
		get label() { return m.profile_guardrail_label(); },
		get noun() { return m.profile_guardrail_noun(); },
		get nouns() { return m.profile_guardrail_nouns(); },
		get distinct() { return m.profile_guardrail_distinct(); },
		get offRuns() { return m.profile_guardrail_off(); },
		get openHint() { return m.profile_guardrail_open(); },
		get placeholder() { return m.profile_guardrail_placeholder(); },
		get seedOption() { return m.profile_seed_guardrail(); },
		get blankOption() { return m.profile_blank_guardrail(); },
		count: null,
		countsOwnAdditions: false,
		standaloneOnly: false,
		resetAsk: (isDefault) => (isDefault ? m.profile_reset_default_locks() : m.profile_reset_copy()),
		deleteTells: null,
	},
	transform: {
		root: '/transforms',
		get label() { return m.common_transforms(); },
		get noun() { return m.profile_transform_noun(); },
		get nouns() { return m.profile_transform_nouns(); },
		get distinct() { return m.profile_transform_distinct(); },
		get offRuns() { return m.profile_transform_off(); },
		get openHint() { return m.profile_transform_open(); },
		get placeholder() { return m.profile_transform_placeholder(); },
		seedOption: null,
		blankOption: null,
		count: { text: (n) => (n === 1 ? m.profile_count_program_one() : m.profile_count_program_other({ count: n })), get title() { return m.profile_programs_title(); } },
		countsOwnAdditions: false,
		standaloneOnly: false,
		resetAsk: m.profile_reset_programs,
		deleteTells: m.profile_delete_programs,
	},
	expert: {
		root: '/experts',
		get label() { return m.common_experts(); },
		get noun() { return m.profile_expert_noun(); },
		get nouns() { return m.profile_expert_nouns(); },
		get distinct() { return m.profile_expert_distinct(); },
		get offRuns() { return m.profile_expert_off(); },
		get openHint() { return m.profile_expert_open(); },
		get placeholder() { return m.profile_expert_placeholder(); },
		get seedOption() { return m.profile_seed_expert(); },
		blankOption: null,
		count: { text: (n) => (n === 1 ? m.profile_count_expert_one() : m.profile_count_expert_other({ count: n })), get title() { return m.profile_experts_title(); } },
		countsOwnAdditions: false,
		standaloneOnly: false,
		resetAsk: m.profile_reset_experts,
		deleteTells: m.profile_delete_experts,
	},
	client_access: {
		root: '/client-access',
		get label() { return m.profile_clients_label(); },
		get noun() { return m.profile_clients_noun(); },
		get nouns() { return m.profile_clients_nouns(); },
		get distinct() { return m.profile_clients_distinct(); },
		offRuns: '',
		get openHint() { return m.profile_clients_open(); },
		get placeholder() { return m.profile_finance_placeholder(); },
		get seedOption() { return m.profile_seed_clients(); },
		blankOption: null,
		count: { text: (n) => (n === 1 ? m.profile_count_client_one() : m.profile_count_client_other({ count: n })), get title() { return m.profile_clients_title(); } },
		countsOwnAdditions: false,
		standaloneOnly: true,
		resetAsk: m.profile_reset_clients,
		deleteTells: null,
	},
	export: {
		root: '/export',
		get label() { return m.profile_export_label(); },
		get noun() { return m.profile_export_noun(); },
		get nouns() { return m.profile_export_nouns(); },
		get distinct() { return m.profile_export_distinct(); },
		get offRuns() { return m.profile_export_off(); },
		get openHint() { return m.profile_export_open(); },
		get placeholder() { return m.profile_export_placeholder(); },
		get seedOption() { return m.profile_seed_export(); },
		get blankOption() { return m.profile_blank_export(); },
		count: { text: (n) => (n === 1 ? m.profile_count_rule_one() : m.profile_count_rule_other({ count: n })), get title() { return m.profile_rules_title(); } },
		countsOwnAdditions: true,
		standaloneOnly: false,
		resetAsk: (isDefault) => (isDefault ? m.profile_reset_default() : m.profile_reset_copy()),
		deleteTells: (count) => (count === 0 ? '' : count === 1 ? m.profile_delete_rules_one() : m.profile_delete_rules_other({ count })),
	},
	skills_mcp: {
		root: '/skills',
		get label() { return m.profile_skills_label(); },
		get noun() { return m.profile_skills_noun(); },
		get nouns() { return m.profile_skills_nouns(); },
		get distinct() { return m.profile_skills_distinct(); },
		offRuns: '',
		get openHint() { return m.profile_skills_open(); },
		get placeholder() { return m.profile_finance_placeholder(); },
		get seedOption() { return m.profile_seed_skills(); },
		blankOption: null,
		count: { text: (n) => (n === 1 ? m.profile_count_approved_one() : m.profile_count_approved_other({ count: n })), get title() { return m.profile_skills_title(); } },
		countsOwnAdditions: false,
		standaloneOnly: true,
		resetAsk: m.profile_reset_skills,
		deleteTells: null,
	},
};

/** A profile's content count as its list line shows it, with its tooltip. */
export function profileCount(
	info: ProfileKindInfo,
	profile: { rule_count: number; is_default: boolean; standalone: boolean },
): { text: string; title: string } | null {
	if (!info.count) return null;
	const n = profile.rule_count;
	if (info.countsOwnAdditions && !profile.is_default && !profile.standalone) {
		return { text: m.profile_count_own({ count: n }), title: m.profile_count_own_title() };
	}
	return { text: info.count.text(n), title: info.count.title };
}
