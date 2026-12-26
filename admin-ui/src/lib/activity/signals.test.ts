import { describe, expect, it } from 'vitest';
import { BADGE_REGISTRY, isAttentionCode, type BadgeCode } from '#lib/badges.js';
import { isAlert, signalOf } from './signals.js';

describe('signalOf', () => {
  it('points out what a guardrail or a rule did, and nothing that only informs', () => {
    expect(['guardrail', 'guardrail_error', 'tool_blocked', 'web_ssrf_refused'].map((c) => signalOf(c as BadgeCode))).toEqual(['guardrail', 'guardrail', 'policy', 'policy']);
    expect(['guardrail_repeat', 'unattested', 'modified_not_applied', 'cache_hit', 'session_alert'].map((c) => signalOf(c as BadgeCode))).toEqual([null, null, null, null, null]);
  });

  it('names no code that the audit log does not point out on a closed row', () => {
    const codes = Object.keys(BADGE_REGISTRY) as BadgeCode[];
    expect(codes.filter((c) => signalOf(c) && !isAttentionCode(c))).toEqual([]);
  });
});

it('takes a major or a minor alert, not a note', () => {
  expect(['major', 'minor', 'info', null, undefined].map(isAlert)).toEqual([true, true, false, false, false]);
});
