/** What the console says of a skill, and what a profile's editor sends. */
import { m } from '#lib/paraglide/messages.js';
import type { components } from '#lib/generated/api-types.js';

type Skill = components['schemas']['LibrarySkill'];
type Version = components['schemas']['SkillVersion'];
type Fact = components['schemas']['SkillFact'];
type Content = components['schemas']['SkillsMcpProfile'];
type Update = components['schemas']['UpdateSkillsMcpContent'];
type Mode = components['schemas']['TrustMode'];

/** Each fact of a file, in the order of how much a reader should care. */
export const SKILL_FACTS: Record<Fact, { label: string; means: string }> = {
	hooks: { get label() { return m.skills_fact_hooks(); }, get means() { return m.skills_fact_hooks_means(); } },
	inline_command: { get label() { return m.skills_fact_inline(); }, get means() { return m.skills_fact_inline_means(); } },
	allowed_tools: { get label() { return m.skills_fact_tools(); }, get means() { return m.skills_fact_tools_means(); } },
	hidden_characters: { get label() { return m.skills_fact_hidden(); }, get means() { return m.skills_fact_hidden_means(); } },
	binary: { get label() { return m.skills_fact_binary(); }, get means() { return m.skills_fact_binary_means(); } },
	script: { get label() { return m.skills_fact_script(); }, get means() { return m.skills_fact_script_means(); } },
	link: { get label() { return m.skills_fact_link(); }, get means() { return m.skills_fact_link_means(); } },
};

const FACT_ORDER = Object.keys(SKILL_FACTS) as Fact[];

/** The facts of a file or of a whole skill, once each, the heaviest first. */
export function orderedFacts(facts: readonly Fact[]): Fact[] {
	return FACT_ORDER.filter((f) => facts.includes(f));
}

export const TRUST_MODES: { id: Mode; label: string; means: string }[] = [
	{ id: 'open', get label() { return m.skills_mode_open(); }, get means() { return m.skills_mode_open_means(); } },
	{ id: 'guided', get label() { return m.skills_mode_guided(); }, get means() { return m.skills_mode_guided_means(); } },
	{ id: 'locked', get label() { return m.skills_mode_locked(); }, get means() { return m.skills_mode_locked_means(); } },
];

/** Where a skill comes from, in a few words. */
export function sourceLabel(skill: { source: string }): string {
	return skill.source || m.skills_source_file();
}

/** A version's name on the page: the commit it is of, else its hash. */
export function versionLabel(v: Pick<Version, 'hash' | 'source_commit'>): string {
	return v.source_commit ? v.source_commit.slice(0, 7) : v.hash.replace(/^sha256:/, '').slice(0, 7);
}

/** The version to compare `version` with: the one a profile approves, else
 *  the one before it. `null` when there is none whose files are here. */
export function comparedWith(skill: Skill, version: string): string | null {
	const here = (id: string) => id !== version && skill.versions.some((v) => v.id === id && v.fetched);
	const approved = skill.approved_in.map((a) => a.version_id).find(here);
	if (approved) return approved;
	const at = skill.versions.findIndex((v) => v.id === version);
	return skill.versions.slice(at + 1).find((v) => here(v.id))?.id ?? null;
}

/** Whether it is one `.md` file, such as a command of a project: it is approved
 *  where it is, and never installed for everyone. */
export function isSingleFile(name: string): boolean {
	return name.toLowerCase().endsWith('.md');
}

/** A profile's content as its editor sends it: the sections that changed, and
 *  the state they were made from. Empty when nothing did. */
export function contentUpdate(now: Content, stored: Content): Update {
	const skills = (c: Content) => c.skills.map((s) => ({ version_id: s.version_id, installed: s.installed }));
	const servers = (c: Content) => c.servers.map((s) => ({ server_id: s.server_id, installed: s.installed }));
	const differs = (a: unknown, b: unknown) => JSON.stringify(a) !== JSON.stringify(b);
	const update: Update = {};
	if (now.skills_mode !== stored.skills_mode) update.skills_mode = now.skills_mode;
	if (now.local_mcp_mode !== stored.local_mcp_mode) update.local_mcp_mode = now.local_mcp_mode;
	if (differs(skills(now), skills(stored))) update.skills = skills(now);
	if (differs(servers(now), servers(stored))) update.servers = servers(now);
	if (Object.keys(update).length > 0) update.revision = stored.revision;
	return update;
}
