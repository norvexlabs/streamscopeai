import { describe, expect, it } from 'vitest';
import { hourChoices } from './sandboxRequirement';

describe('hourChoices', () => {
  it('offers the hours in order, in words', () => {
    expect(hourChoices([1, 24, 168], 24)).toEqual([
      { value: '1', label: '1 hour' },
      { value: '24', label: '24 hours' },
      { value: '168', label: '7 days' },
    ]);
  });

  it('keeps a stored value it does not offer', () => {
    expect(hourChoices([8, 24], 30).map((c) => c.value)).toEqual(['8', '24', '30']);
  });
});
