import { describe, expect, it } from 'vitest';
import { optionSpoken, sectionsOf, type SelectOption, type SelectRow } from '#lib/selectList.js';

const option = (index: number, label: string, group = '', disabled = false): SelectOption => ({
  kind: 'option', index, label, disabled, title: '', group
});
const rows: SelectRow[] = [
  option(0, 'Any'),
  { kind: 'group', label: 'Citrus' },
  option(1, 'Lemon', 'Citrus'),
  option(2, 'Lime', 'Citrus', true),
  { kind: 'group', label: 'Stone' },
  option(3, ' Plum ', 'Stone'),
  option(4, 'None')
];
const words = { position: (p: number, c: number) => `${p} of ${c}`, selected: 'selected' };
const spoken = (active: number, from: number, selected = 0) => optionSpoken(rows, active, from, selected, words);

describe('sectionsOf', () => {
  it('keeps the order, an option after a group outside it', () => {
    expect(sectionsOf(rows).map((s) => [s.group, s.options.map((o) => o.index)])).toEqual([
      ['', [0]], ['Citrus', [1, 2]], ['Stone', [3]], ['', [4]]
    ]);
  });
  it('keeps two neighbouring groups of one name apart, and an empty group', () => {
    const twice: SelectRow[] = [
      { kind: 'group', label: 'A' }, option(0, 'x', 'A'), { kind: 'group', label: 'A' }, option(1, 'y', 'A'), { kind: 'group', label: 'B' }
    ];
    expect(sectionsOf(twice).map((s) => [s.group, s.options.length])).toEqual([['A', 1], ['A', 1], ['B', 0]]);
  });
});

describe('optionSpoken', () => {
  it('names the group on entering it, and not again inside it', () => {
    expect(spoken(1, 0)).toBe('Citrus, Lemon, 2 of 5');
    expect(spoken(2, 1)).toBe('Lime, 3 of 5');
    expect(spoken(3, 1)).toBe('Stone, Plum, 4 of 5');
    expect(spoken(4, 3)).toBe('None, 5 of 5');
  });
  it('names the group as the list opens on one of its options', () => {
    expect(spoken(1, -1, 1)).toBe('Citrus, Lemon, selected, 2 of 5');
  });
  it('says which option is the selected one', () => {
    expect(spoken(0, 1)).toBe('Any, selected, 1 of 5');
    expect(spoken(0, 1, 4)).toBe('Any, 1 of 5');
  });
  it('says nothing when no option can be chosen', () => {
    expect(spoken(-1, -1)).toBe('');
    expect(optionSpoken([], 0, -1, 0, words)).toBe('');
  });
});
