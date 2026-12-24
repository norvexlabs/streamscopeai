import { describe, expect, it } from 'vitest';
import type { components } from '#lib/generated/api-types.js';
import { comparedWith, contentUpdate, isSingleFile, orderedFacts, versionLabel } from './skills.js';

type Skill = components['schemas']['LibrarySkill'];
type Content = components['schemas']['SkillsMcpProfile'];

const version = (id: string, fetched = true) => ({ id, hash: `sha256:${id}`, fetched, created_at: '' });
const skill = (versions: ReturnType<typeof version>[], approved: string[] = []) =>
	({ versions, approved_in: approved.map((version_id) => ({ version_id })) }) as unknown as Skill;

describe('comparedWith', () => {
	it('is_the_approved_version_then_the_one_before_then_none', () => {
		const all = [version('c'), version('b'), version('a')];
		expect(comparedWith(skill(all, ['a']), 'c')).toBe('a');
		expect(comparedWith(skill(all), 'c')).toBe('b');
		expect(comparedWith(skill(all), 'a')).toBeNull();
		// Never itself, and never one whose files are not here.
		expect(comparedWith(skill(all, ['c']), 'c')).toBe('b');
		expect(comparedWith(skill([version('c'), version('b', false), version('a')], ['b']), 'c')).toBe('a');
	});
});

describe('contentUpdate', () => {
	const stored = {
		skills_mode: 'guided',
		local_mcp_mode: 'guided',
		skills: [{ version_id: 'v1', installed: false, name: 'a' }],
		servers: [{ server_id: 's1', installed: true, name: 'b' }],
		revision: 'r1',
	} as unknown as Content;

	it('sends_only_the_sections_that_changed', () => {
		expect(contentUpdate(structuredClone(stored), stored)).toEqual({});
		expect(contentUpdate({ ...stored, skills_mode: 'locked' }, stored)).toEqual({ skills_mode: 'locked', revision: 'r1' });
		expect(contentUpdate({ ...stored, skills: [] }, stored)).toEqual({ skills: [], revision: 'r1' });
		const servers = [{ ...stored.servers[0], installed: false }];
		expect(contentUpdate({ ...stored, servers }, stored)).toEqual({ servers: [{ server_id: 's1', installed: false }], revision: 'r1' });
	});
});

it('tells_one_file_from_a_folder', () => {
	expect(['ship.md', 'SHIP.MD', 'pdf', 'md'].map(isSingleFile)).toEqual([true, true, false, false]);
});

it('names_a_version_by_its_commit_else_its_hash', () => {
	expect(versionLabel({ hash: 'sha256:0123456789', source_commit: 'abcdef0123' })).toBe('abcdef0');
	expect(versionLabel({ hash: 'sha256:0123456789', source_commit: null })).toBe('0123456');
});

it('orders_facts_once_each', () => {
	expect(orderedFacts(['link', 'script', 'hooks', 'link'])).toEqual(['hooks', 'script', 'link']);
});
