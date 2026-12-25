import { describe, expect, it } from 'vitest';
import { changesTo, valueLabel, type WorkspaceAccessLevel } from './accessLevel';

type Line = WorkspaceAccessLevel['lines'][number];

const skills: Line = {
  line: 'skills', value: 'guided', changed: false, not_granted: 0, none_offered: false,
  targets: { by_user: 'open', balanced: 'guided', by_request: 'locked' },
};
const models: Line = {
  line: 'models', value: 'granted', changed: false, not_granted: 2, none_offered: false,
  targets: { by_user: 'everything', balanced: 'granted', by_request: 'granted' },
};
const allModels: Line = { ...models, value: 'everything', not_granted: 0 };

describe('changesTo', () => {
  it('names each line the level changes', () => {
    expect(changesTo('by_request', [skills, models]).map((c) => c.line)).toEqual(['skills']);
    expect(changesTo('by_user', [skills, models]).map((c) => c.line)).toEqual(['skills', 'models']);
    expect(changesTo('balanced', [skills, models])).toEqual([]);
  });

  it('never says a grant is taken away', () => {
    expect(changesTo('balanced', [allModels])).toEqual([]);
    expect(changesTo('by_request', [allModels])).toEqual([]);
    expect(changesTo('by_user', [allModels])).toEqual([]);
  });
});

describe('valueLabel', () => {
  it('says how much is not granted', () => {
    expect(valueLabel(models)).toBe('What is granted: 2 not granted');
    expect(valueLabel(allModels)).toBe('All the organisation offers');
  });

  it('says when there is nothing to grant yet', () => {
    expect(valueLabel({ ...allModels, none_offered: true })).toBe('None is set up yet');
  });
});
