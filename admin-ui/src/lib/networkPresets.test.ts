import { describe, expect, it } from 'vitest';
import { draftsOf, presetsOf } from '#lib/networkPresets.js';

describe('presetsOf', () => {
  it('reads each document, trims names, and takes an empty document as {}', () => {
    expect(presetsOf([
      { name: ' corp ', text: '{"extends": "workspace", "allow_lists": ["github"]}' },
      { name: 'empty', text: '  ' },
    ])).toEqual({ presets: [
      { name: 'corp', document: { extends: 'workspace', allow_lists: ['github'] } },
      { name: 'empty', document: {} },
    ] });
    expect(presetsOf([])).toEqual({ presets: [] });
  });

  it('names the first draft whose document is not a JSON object', () => {
    for (const text of ['{', '[]', '"x"', '3', 'null']) {
      const r = presetsOf([{ name: 'ok', text: '{}' }, { name: 'bad', text }]);
      expect(r).toHaveProperty('error');
      expect('error' in r && r.error.startsWith('bad:')).toBe(true);
    }
    const unnamed = presetsOf([{ name: '', text: '[' }]);
    expect('error' in unnamed && unnamed.error.startsWith('preset 1:')).toBe(true);
  });

  it('reads back what draftsOf writes', () => {
    const stored = [{ name: 'p', document: { allow: ['a.lan'], block_lists: ['paste-sites'] } }];
    expect(presetsOf(draftsOf(stored))).toEqual({ presets: stored });
  });
});
