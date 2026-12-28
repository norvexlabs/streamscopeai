import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import {
	detailBadges,
	BADGE_REGISTRY,
	badgeFilterGroups,
	cycleBadgeFilter,
	dedupeBadgesByCode,
	guardrailsOfCall,
	isAttentionCode,
	isToolDescription,
	needsAttention,
	offeredBadgeFilter,
	parseBadgeFilter,
	sentBadgeFilter,
	turnScopedBadges,
	type AuditBadge,
	type BadgeCode,
	foundTexts,
} from '#lib/badges.js';

/**
 * The two badge collapsers decide what an operator sees on an audit row.
 *
 * Their failure modes are both silent: `dedupeBadgesByCode` exists because a
 * repeated code throws `each_key_duplicate` in the keyed `{#each}` and blanks
 * the WHOLE chip list, and `turnScopedBadges` drops session-level facts from a
 * per-turn view — one code too many and every row repeats the session's alert,
 * one too few and the signal disappears from the plane that needs it.
 *
 * Registry completeness is deliberately NOT tested here: `BADGE_REGISTRY` is
 * typed `Record<AuditBadge['code'], BadgeRegistryEntry>` and `iconName` is
 * typed `IconName`, so a missing variant or a bogus icon fails `svelte-check`
 * already. A runtime test would only restate the compiler.
 */

const alert = (level: 'major' | 'minor' | 'info', axis: string): AuditBadge =>
	({ code: 'agent_alert', level, axis }) as AuditBadge;

const modified: AuditBadge = { code: 'modified' } as AuditBadge;
const compressed: AuditBadge = { code: 'compressed' } as AuditBadge;

describe('dedupeBadgesByCode', () => {
	it('keeps one chip per distinct code', () => {
		const out = dedupeBadgesByCode([modified, compressed, modified]);
		expect(out.map((b) => b.code)).toEqual(['modified', 'compressed']);
	});

	it('preserves first-seen order', () => {
		const out = dedupeBadgesByCode([compressed, modified]);
		expect(out.map((b) => b.code)).toEqual(['compressed', 'modified']);
	});

	it('keeps the most severe agent_alert as the representative', () => {
		const out = dedupeBadgesByCode([
			alert('info', 'cost'),
			alert('major', 'security'),
			alert('minor', 'quality'),
		]);
		expect(out).toHaveLength(1);
		expect(out[0]).toMatchObject({ level: 'major', axis: 'security' });
	});

	it('does not let a later equal-severity alert displace the first', () => {
		// The comparison is strictly greater-than; ties keep first-seen so the
		// collapsed chip is stable across re-renders of the same row.
		const out = dedupeBadgesByCode([alert('major', 'first'), alert('major', 'second')]);
		expect(out[0]).toMatchObject({ axis: 'first' });
	});

	it('promotes severity without moving the code out of its original slot', () => {
		const out = dedupeBadgesByCode([
			modified,
			alert('info', 'cost'),
			compressed,
			alert('major', 'security'),
		]);
		expect(out.map((b) => b.code)).toEqual(['modified', 'agent_alert', 'compressed']);
		expect(out[1]).toMatchObject({ level: 'major' });
	});

	it('treats null and undefined as an empty list', () => {
		expect(dedupeBadgesByCode(null)).toEqual([]);
		expect(dedupeBadgesByCode(undefined)).toEqual([]);
		expect(dedupeBadgesByCode([])).toEqual([]);
	});
});

describe('turnScopedBadges', () => {
	it('drops the session-scoped agent_alert', () => {
		expect(turnScopedBadges([modified, alert('major', 'security')])).toEqual([modified]);
	});

	it('keeps every request-scoped badge — the positive control', () => {
		// Without this, the filter could drop everything and the "drops
		// agent_alert" assertion above would still pass.
		const out = turnScopedBadges([modified, compressed]);
		expect(out.map((b) => b.code)).toEqual(['modified', 'compressed']);
	});

	it('treats null and undefined as an empty list', () => {
		expect(turnScopedBadges(null)).toEqual([]);
		expect(turnScopedBadges(undefined)).toEqual([]);
	});
});

describe('needsAttention', () => {
  const loop = (action: 'detected' | 'nudged' | 'stopped', streak: number): AuditBadge => ({
    code: 'tool_loop',
    streak,
    call_streak: 4,
    cycle_len: 1,
    tools: ['bash'],
    action,
  });

  it('flags a loop that repeated with the same results, or that the gateway acted on', () => {
    expect(needsAttention(loop('detected', 2))).toBe(true);
    expect(needsAttention(loop('nudged', 3))).toBe(true);
    expect(needsAttention(loop('stopped', 8))).toBe(true);
  });

  it('does not flag the same calls with results that changed', () => {
    expect(needsAttention(loop('detected', 1))).toBe(false);
  });

  it('flags other attention codes and nothing else', () => {
    // The row shows no cost in its place.
    expect(needsAttention({ code: 'unpriced' })).toBe(false);
    expect(needsAttention({ code: 'spilled' })).toBe(false);
    expect(needsAttention({ code: 'over_limit_admitted', bucket: 'member' })).toBe(false);
  });
});

const CODES = Object.keys(BADGE_REGISTRY) as BadgeCode[];

describe('the chips of a list row', () => {
	it('never_repeat_what_a_check_found: the one badge of the row says it', () => {
		const found = CODES.filter((c) => ['guardrail', 'alert'].includes(BADGE_REGISTRY[c].family) || c.startsWith('tool_block'));
		expect(found).toEqual(expect.arrayContaining(['guardrail', 'guardrail_error', 'tool_blocked', 'tool_block_not_applied', 'session_alert']));
		expect(found.filter(isAttentionCode)).toEqual([]);
		// The positive control: a failure of the gateway's own is still shown.
		expect(isAttentionCode('script_error')).toBe(true);
	});
});

describe('detailBadges', () => {
	const badges = [{ code: 'tool_block_not_applied' }, { code: 'guardrail' }, { code: 'unpriced' }, { code: 'spilled' }] as never;
	it('says once what was found, and keeps the rest', () => {
		const row = { badges, finding: { level: 'major', blocked: false } };
		expect(detailBadges(row, { listed: true }).map((b) => b.code)).toEqual(['spilled']);
		// Where "What was found" is not shown, the chips are all that says it.
		expect(detailBadges(row, { listed: false }).map((b) => b.code)).toEqual(['tool_block_not_applied', 'guardrail', 'spilled']);
	});
	it('keeps a tool only taken out of a turn, which is no finding', () => {
		const removed = [
			{ code: 'tool_blocked', phase: 'response', count: 1, names: ['Bash'] },
			{ code: 'tool_blocked', phase: 'request', count: 1, names: ['Write'] },
		] as never;
		const of = (turn: boolean) => detailBadges({ badges: removed, finding: { level: 'major', blocked: true } }, { listed: true, turn });
		expect(of(true)).toMatchObject([{ phase: 'request' }]);
		expect(of(false)).toEqual([]);
	});
	it('keeps a check of a row with no finding: nothing else says it', () => {
		expect(detailBadges({ badges, finding: null }, { listed: true }).map((b) => b.code)).toEqual(['tool_block_not_applied', 'guardrail', 'spilled']);
	});
});

const FILTERABLE = CODES.filter((c) => BADGE_REGISTRY[c].family !== 'alert');

const ALL = ['llm', 'mcp', 'web', 'a2a'] as const;
const OFFERED = badgeFilterGroups(ALL).flatMap((g) => g.codes);

describe('parseBadgeFilter', () => {
	it('reads the codes asked for and those ruled out, in order, once each', () => {
		expect(parseBadgeFilter(' cache_hit,,!tool_blocked,cache_hit,sandbox,!tool_blocked ')).toEqual({ with: ['cache_hit', 'sandbox'], without: ['tool_blocked'], unknown: [] });
		for (const none of ['', undefined]) expect(parseBadgeFilter(none)).toEqual({ with: [], without: [], unknown: [] });
	});

	it('keeps apart what the filter never offers: an unknown code, an alert, a prototype key', () => {
		const odd = 'nope,session_alert,!agent_alert,constructor,toString,__proto__,!,guardrail';
		expect(parseBadgeFilter(`${odd},tool_loop`)).toEqual({ with: ['tool_loop'], without: [], unknown: odd.split(',') });
	});

	// The value comes from the URL: whatever it holds, each token is in exactly
	// one of the three, once (positive control: an offered code is never unknown).
	it('puts every token of a value in one place', () => {
		const token = fc.oneof(fc.constantFrom(...CODES, 'sandbox'), fc.constantFrom(...CODES, 'sandbox').map((c) => `!${c}`), fc.string());
		fc.assert(
			fc.property(fc.array(token), (tokens) => {
				const value = tokens.join(',');
				const out = parseBadgeFilter(value);
				const placed = [...out.with, ...out.without.map((c) => `!${c}`), ...out.unknown];
				expect(new Set(placed).size).toBe(placed.length);
				expect(new Set(placed)).toEqual(new Set(value.split(',').map((t) => t.trim()).filter((t) => t !== '')));
				expect(out.unknown.filter((t) => (OFFERED as string[]).includes(t.replace(/^!/, '')))).toEqual([]);
			}),
		);
	});
});

describe('cycleBadgeFilter', () => {
	it('goes from not asked to with, to without, and back', () => {
		const one = cycleBadgeFilter('', 'sandbox');
		const two = cycleBadgeFilter(one, 'sandbox');
		expect([one, two, cycleBadgeFilter(two, 'sandbox')]).toEqual(['sandbox', '!sandbox', '']);
	});

	it('changes no other token', () => {
		expect(cycleBadgeFilter('cache_hit,!spilled,nope', 'cache_hit')).toBe('!spilled,!cache_hit,nope');
		expect(cycleBadgeFilter('cache_hit,!spilled,nope', 'spilled')).toBe('cache_hit,nope');
	});
});

describe('badgeFilterGroups', () => {
	it('offers the sandbox and every badge once, but an alert, what `Found` says and one no longer recorded', () => {
		expect(new Set(OFFERED).size).toBe(OFFERED.length);
		expect(OFFERED).toContain('sandbox');
		expect(FILTERABLE.filter((c) => !OFFERED.includes(c)).sort()).toEqual(['guardrail', 'unattested']);
	});

	it('narrows to the codes a kind can carry', () => {
		const mcp = badgeFilterGroups(['mcp']).flatMap((g) => g.codes);
		expect(mcp).toContain('mcp_rpc_error');
		expect(mcp).toContain('tool_blocked');
		expect(mcp).not.toContain('cache_hit');
		const llm = badgeFilterGroups(['llm']).flatMap((g) => g.codes);
		expect(llm).toContain('cache_hit');
		expect(llm).not.toContain('mcp_rpc_error');
	});
});

describe('offeredBadgeFilter', () => {
	it('keeps only the codes the listed kinds can carry', () => {
		const both = 'cache_hit,!mcp_rpc_error,nope';
		expect(offeredBadgeFilter(both, ['mcp'])).toEqual({ with: [], without: ['mcp_rpc_error'], unknown: ['nope'] });
		expect(offeredBadgeFilter(both, ['llm'])).toEqual({ with: ['cache_hit'], without: [], unknown: ['nope'] });
		expect(offeredBadgeFilter(both, ['llm', 'mcp'])).toEqual({ with: ['cache_hit'], without: ['mcp_rpc_error'], unknown: ['nope'] });
	});
});

describe('a tool description', () => {
	it('is told from a message by the anchor of its step', () => {
		expect(isToolDescription({ tool_use_id: 'tool:4' })).toBe(true);
		for (const other of ['0', '', 'toolu_01']) expect(isToolDescription({ tool_use_id: other }), other).toBe(false);
	});

	it('that comes back is said to be withheld, another text only counted before', () => {
		const said = (described?: boolean) =>
			BADGE_REGISTRY.guardrail_repeat.tooltip({ code: 'guardrail_repeat', categories: ['prompt_injection'], max_confidence: 0.9, described });
		expect(said(true)).toContain('withheld again');
		expect(said()).toContain('on an earlier call');
		expect(said()).not.toContain('withheld');
		expect(said(false)).toBe(said());
	});
});

describe('guardrail_error tooltip', () => {
	const tooltip = (reason: string) =>
		BADGE_REGISTRY.guardrail_error.tooltip({ code: 'guardrail_error', reason } as AuditBadge);

	it('tells what reads the same every time from what is read again', () => {
		expect(tooltip('incomplete_scan')).toContain('did not read all');
		expect(tooltip('incomplete_scan')).not.toContain('read again');
		expect(tooltip('round_budget')).toContain('read again with the next request');
		expect(tooltip('refused')).toContain('read again with the next request');
	});

	it('names_any_other_reason_as_a_detector_that_gave_no_answer', () => {
		expect(tooltip('timeout')).toContain('gave no answer (timeout)');
		expect(tooltip('transport')).toContain('gave no answer (transport)');
	});

	it('says_of_a_personal_information_check_that_no_fail_mode_decided', () => {
		expect(tooltip('pii_incomplete')).toContain('too long or too deep');
		expect(tooltip('pii_unfinished')).toContain('did not finish');
		for (const reason of ['pii_incomplete', 'pii_unfinished']) {
			expect(tooltip(reason)).not.toMatch(/classifier|If there is no answer/);
		}
	});

	it('sends an unreadable classifier setting to where it is saved again', () => {
		expect(tooltip('settings')).toContain('Save them again under Guardrail → Definitions');
		expect(tooltip('settings')).not.toContain('gave no answer');
	});

	it('tells a missing credential from one the vendor refused', () => {
		expect(tooltip('credential')).toContain('no credential that can be used');
		expect(tooltip('credential_refused')).toContain('refused the credential');
		expect(tooltip('credential')).not.toContain('gave no answer');
	});
});

describe('the two guardrail badges of an MCP call', () => {
	const badge = (category: string, action: string) =>
		({ code: 'guardrail', categories: [category], max_confidence: 1, action }) as AuditBadge;
	const pii = badge('pii', 'flag');
	const injection = badge('prompt_injection', 'block');

	it('keeps_the_answers_whose_only_place_is_the_chip', () => {
		expect(dedupeBadgesByCode([pii, injection])).toEqual([injection]);
		expect(dedupeBadgesByCode([injection, pii])).toEqual([injection]);
		expect(dedupeBadgesByCode([pii])).toEqual([pii]);
		const error = (reason: string) => ({ code: 'guardrail_error', reason }) as AuditBadge;
		expect(dedupeBadgesByCode([error('pii_incomplete'), error('timeout')])).toEqual([error('timeout')]);
	});

	it('never_calls_personal_information_an_injection', () => {
		const { tooltip } = BADGE_REGISTRY.guardrail;
		expect(tooltip(pii)).toContain('only recorded');
		expect(tooltip(badge('pii', 'block'))).toContain('refused');
		expect(tooltip(injection)).toContain('The guardrail found something and stopped it: prompt injection');
	});
});

describe('sentBadgeFilter', () => {
	it('sends a code no badge has, for the server to refuse, never nothing', () => {
		expect(sentBadgeFilter('unatested', ['llm'])).toBe('unatested');
		expect(sentBadgeFilter(' nope, spilled,!nope,,constructor', ['llm'])).toBe('spilled,nope,!nope,constructor');
		expect(sentBadgeFilter('session_alert', ['llm'])).toBe('session_alert');
	});

	it('keeps every code a dashboard’s Blocked figure counts', () => {
		const web = 'web_blocked,web_ssrf_refused,web_scheme_refused,web_url_filtered,web_all_results_filtered,web_rate_limited';
		expect(sentBadgeFilter(web, ['web']).split(',').sort()).toEqual(web.split(',').sort());
		expect(sentBadgeFilter('tool_blocked', ['a2a'])).toBe('tool_blocked');
	});

	it('leaves out a known code the listed kinds cannot carry', () => {
		expect(sentBadgeFilter('cache_hit,mcp_rpc_error', ['mcp'])).toBe('mcp_rpc_error');
		expect(sentBadgeFilter('!cache_hit', ['mcp'])).toBe('');
		expect(sentBadgeFilter('', ['llm'])).toBe('');
	});
});

describe("the guardrail findings of an MCP call", () => {
	it('are one per finding or detector error, with what was done', () => {
		const badges: AuditBadge[] = [
			{ code: 'modified' },
			{ code: 'guardrail', action: 'block', categories: ['prompt_injection'], max_confidence: 0.9 },
			{ code: 'guardrail', action: 'flag', categories: ['prompt_injection'], max_confidence: 0.5 },
			{ code: 'guardrail_error', reason: 'timeout', withheld: true },
			{ code: 'guardrail_error', reason: 'timeout' },
		];
		expect(guardrailsOfCall(null, badges, 't').map((g) => g.outcome)).toEqual(['blocked', 'flagged', 'blocked', 'error']);
		expect(guardrailsOfCall(null, badges, 't')[0]).toMatchObject({ target: 't', category: 'prompt_injection', confidence: 0.9 });
	});
	it('are its steps first, each told once', () => {
		const step = {
			name: 'guardrail:classifier', phase: 'request' as const, target: 'post', tool_use_id: 'tool:3',
			category: 'prompt_injection' as const, confidence: 0.99, outcome: 'flagged' as const,
		};
		const badges: AuditBadge[] = [
			{ code: 'guardrail', action: 'flag', categories: ['prompt_injection'], max_confidence: 0.99 },
			{ code: 'guardrail_error', reason: 'timeout' },
		];
		const all = guardrailsOfCall([step], badges, '');
		expect(all).toHaveLength(2);
		expect(all[0]).toEqual(step);
		expect(all[1]).toMatchObject({ error: 'timeout', outcome: 'error' });

		const both: AuditBadge[] = [
			{ code: 'guardrail', action: 'flag', categories: ['prompt_injection', 'jailbreak'], max_confidence: 0.99 },
		];
		const other = { ...step, category: 'jailbreak' as const };
		expect(guardrailsOfCall([step, other], both, '')).toEqual([step, other]);
		expect(guardrailsOfCall([step], both, '')).toHaveLength(2);
	});
	it('are the steps of its arguments first, each told once', () => {
		const step = { name: 'guardrail:pii', phase: 'request' as const, target: 't', tool_use_id: '' };
		const refused = { ...step, category: 'pii' as const, entities: ['card'], outcome: 'blocked' as const };
		const unread = { ...step, error: 'pii_incomplete', outcome: 'error' as const };
		const badges: AuditBadge[] = [
			{ code: 'guardrail', action: 'block', categories: ['pii'], max_confidence: 1 },
			{ code: 'guardrail_error', reason: 'pii_incomplete' },
			{ code: 'guardrail', action: 'flag', categories: ['prompt_injection'], max_confidence: 0.9 },
			{ code: 'guardrail_error', reason: 'timeout' },
		];
		const all = guardrailsOfCall([refused, unread], badges, 't');
		expect(all.slice(0, 2)).toEqual([refused, unread]);
		expect(all.slice(2)).toMatchObject([
			{ phase: 'response', category: 'prompt_injection', outcome: 'flagged' },
			{ phase: 'response', error: 'timeout', outcome: 'error' },
		]);
	});
	it('never call a refused number an injection, also where the steps are withheld', () => {
		const badges: AuditBadge[] = [
			{ code: 'guardrail', action: 'block', categories: ['pii'], max_confidence: 1 },
			{ code: 'guardrail_error', reason: 'pii_incomplete' },
		];
		expect(guardrailsOfCall(null, badges, 't')).toMatchObject([
			{ name: 'guardrail:pii', phase: 'request', outcome: 'blocked' },
			{ name: 'guardrail:pii', phase: 'request', outcome: 'error' },
		]);
	});
	it('are none for other badges, or none at all', () => {
		expect(guardrailsOfCall(null, [{ code: 'modified' }], 't')).toEqual([]);
		expect(guardrailsOfCall(null, null, 't')).toEqual([]);
	});
});

describe('foundTexts', () => {
	const at = (of: number, ...spans: [number, number][]) => ({
		found_at: { of, spans: spans.map(([start, end]) => ({ start, end, entity: 'US_SSN' })) },
	});

	it('cuts the places out by character, each text once', () => {
		expect(foundTexts(at(9, [2, 5], [6, 9]), '😀 abc abc')).toEqual(['abc']);
	});

	it('quotes nothing from another text, or without a place', () => {
		expect(foundTexts(at(8, [0, 3]), 'abc abc')).toEqual([]);
		expect(foundTexts({}, 'abc')).toEqual([]);
	});
});
