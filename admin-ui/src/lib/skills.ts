/** What the console says of a skill, and what a profile's editor sends. */
import type { components } from '#lib/generated/api-types.js';

type Skill = components['schemas']['LibrarySkill'];
type Version = components['schemas']['SkillVersion'];
type Fact = components['schemas']['SkillFact'];
type Content = components['schemas']['SkillsMcpProfile'];
type Update = components['schemas']['UpdateSkillsMcpContent'];
type Mode = components['schemas']['TrustMode'];

/** Each fact of a file, in the order of how much a reader should care. */
export const SKILL_FACTS: Record<Fact, { label: string; means: string }> = {
	hooks: { label: 'Hooks', means: 'Its header sets commands the client runs by itself.' },
	inline_command: { label: 'Inline command', means: 'It holds a command the client runs while it loads the text.' },
	allowed_tools: { label: 'Allowed tools', means: 'Its header names tools the client then runs without asking.' },
	hidden_characters: { label: 'Hidden characters', means: 'It holds characters a reader does not see.' },
	binary: { label: 'Not text', means: 'It cannot be read here.' },
	script: { label: 'Script', means: 'A program the agent can run.' },
	link: { label: 'Link', means: 'It names an address on the network.' },
};

const FACT_ORDER = Object.keys(SKILL_FACTS) as Fact[];

/** The facts of a file or of a whole skill, once each, the heaviest first. */
export function orderedFacts(facts: readonly Fact[]): Fact[] {
	return FACT_ORDER.filter((f) => facts.includes(f));
}

export const TRUST_MODES: { id: Mode; label: string; means: string }[] = [
	{ id: 'open', label: 'Open', means: 'Everything runs, except what you blocked.' },
	{ id: 'guided', label: 'Guided', means: 'Everything runs, except what you blocked. ssai names what you did not approve, until the developer trusts it.' },
	{ id: 'locked', label: 'Locked', means: 'Only what you approve here runs. Developers can ask you for more.' },
];

/** Where a skill comes from, in a few words. */
export function sourceLabel(skill: { source: string }): string {
	return skill.source || 'Sent as a file: its origin is not checked';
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
