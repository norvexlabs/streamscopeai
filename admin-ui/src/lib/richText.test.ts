import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { richParts } from './richText';

describe('richParts', () => {
  it('reads each mark, in the order of the text', () => {
    expect(richParts('Set `A_B` to **on**, see [the guide](guide).', { guide: '/x' })).toEqual([
      { kind: 'text', text: 'Set ' },
      { kind: 'code', text: 'A_B' },
      { kind: 'text', text: ' to ' },
      { kind: 'strong', text: 'on' },
      { kind: 'text', text: ', see ' },
      { kind: 'link', text: 'the guide', href: '/x' },
      { kind: 'text', text: '.' },
    ]);
  });

  it('leaves a mark that is not closed, and a link with no address, as text', () => {
    for (const text of ['a ` b', 'a ** b', '2 * 3 * 4', '[a](b)', '[a](constructor)', '[a] (b)', '']) {
      expect(richParts(text)).toEqual(text ? [{ kind: 'text', text }] : []);
    }
  });

  it('loses no text without marks', () => {
    fc.assert(
      fc.property(fc.string(), (s) => {
        const bare = s.replace(/[`*[\]]/g, '');
        expect(richParts(bare).map((p) => p.text).join('')).toBe(bare);
      }),
    );
  });
});
