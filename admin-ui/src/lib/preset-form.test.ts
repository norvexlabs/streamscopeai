import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import { deletePath, draftFromSettings, getPath, setPath, settingsFromDraft, type PresetParameter } from './preset-form';

const params: PresetParameter[] = [
  {
    knob: 'reasoning',
    required: false,
    fields: [
      { path: 'thinking.type', kind: { type: 'choice', options: ['adaptive', 'enabled', 'disabled'] } },
      { path: 'thinking.budget_tokens', kind: { type: 'integer', min: 1024 } },
    ],
  },
  { knob: 'temperature', required: false, fields: [{ path: 'temperature', kind: { type: 'number', min: 0, max: 1 } }] },
  { knob: 'reasoning_display', required: false, fields: [{ path: 'generationConfig.thinkingConfig.includeThoughts', kind: { type: 'boolean' } }] },
];

describe('preset form', () => {
  it('splits stored settings into field values and extras', () => {
    const { values, extras } = draftFromSettings(params, {
      thinking: { type: 'enabled', budget_tokens: 4096, vendor: 1 },
      temperature: 0.2,
      metadata: { a: 1 },
    });
    expect(values['thinking.type']).toBe('enabled');
    expect(values['thinking.budget_tokens']).toBe('4096');
    expect(values['temperature']).toBe('0.2');
    expect(values['generationConfig.thinkingConfig.includeThoughts']).toBe('');
    expect(extras).toEqual({ thinking: { vendor: 1 }, metadata: { a: 1 } });
  });

  it('writes non-empty fields over the extras with their kinds', () => {
    const out = settingsFromDraft(
      params,
      { 'thinking.type': 'adaptive', 'thinking.budget_tokens': '', temperature: '0.5', 'generationConfig.thinkingConfig.includeThoughts': 'true' },
      { metadata: { a: 1 } },
    );
    expect(out).toEqual({
      settings: { metadata: { a: 1 }, thinking: { type: 'adaptive' }, temperature: 0.5, generationConfig: { thinkingConfig: { includeThoughts: true } } },
    });
  });

  it('refuses a malformed value and a field stated in the extras', () => {
    expect(settingsFromDraft(params, { 'thinking.budget_tokens': '1.5' }, {})).toEqual({ error: 'thinking.budget_tokens must be a whole number' });
    expect(settingsFromDraft(params, { temperature: 'warm' }, {})).toEqual({ error: 'temperature must be a number' });
    expect('error' in settingsFromDraft(params, {}, { temperature: 1 })).toBe(true);
    // Positive control: the same value in its row is accepted.
    expect(settingsFromDraft(params, { temperature: '1' }, {})).toEqual({ settings: { temperature: 1 } });
  });

  it('reads settings held as a proxy, as reactive state holds them', () => {
    const proxied = new Proxy({ temperature: 0.2, metadata: { a: 1 } }, {});
    expect(() => structuredClone(proxied)).toThrow();
    const { values, extras } = draftFromSettings(params, proxied as Record<string, unknown>);
    expect(values['temperature']).toBe('0.2');
    expect(extras).toEqual({ metadata: { a: 1 } });
  });

  it('deletePath prunes emptied parents only', () => {
    const o = { a: { b: { c: 1 }, d: 2 } };
    deletePath(o, 'a.b.c');
    expect(o).toEqual({ a: { d: 2 } });
  });

  it('round-trips any settings the form can express (property)', () => {
    const value = fc.oneof(fc.constant(''), fc.constantFrom('adaptive', 'enabled', 'disabled'));
    fc.assert(
      fc.property(value, fc.option(fc.integer({ min: 1024, max: 100000 }), { nil: undefined }), fc.option(fc.double({ min: 0, max: 1, noNaN: true }).map((x) => (x === 0 ? 0 : x)), { nil: undefined }), (type, budget, temp) => {
        const settings: Record<string, unknown> = {};
        if (type) setPath(settings, 'thinking.type', type);
        if (budget !== undefined) setPath(settings, 'thinking.budget_tokens', budget);
        if (temp !== undefined) setPath(settings, 'temperature', temp);
        const { values, extras } = draftFromSettings(params, settings);
        const back = settingsFromDraft(params, values, extras);
        expect(back).toEqual({ settings });
        expect(getPath(settings, 'thinking.type')).toBe(type || undefined);
      }),
    );
  });
});
