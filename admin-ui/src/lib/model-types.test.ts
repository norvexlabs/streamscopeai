import { describe, expect, it } from 'vitest';
import { MODEL_TYPES, isModelType, modelTypeLabel } from './model-types';

describe('model types', () => {
  it('has a label for every type', () => {
    for (const type of MODEL_TYPES) expect(modelTypeLabel(type)).not.toBe('');
  });

  it('shows a value it does not know as it is stored', () => {
    expect(isModelType('hologram')).toBe(false);
    expect(modelTypeLabel('hologram')).toBe('hologram');
  });

  it('does not take an object member for a type', () => {
    expect(isModelType('toString')).toBe(false);
    expect(isModelType(null)).toBe(false);
  });
});
