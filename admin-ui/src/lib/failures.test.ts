import { describe, expect, it } from 'vitest';
import {
  ERROR_CATEGORIES,
  FAILURE_CLASSES,
  errorCategoryColor,
  failureColor,
  failureFilter,
  formatErrorCategory,
  refusalText,
} from './failures';

describe('failures', () => {
  it('give every category and class a label and a colour', () => {
    const labels = ERROR_CATEGORIES.map(formatErrorCategory);
    expect(labels.every((l) => l.length > 0)).toBe(true);
    expect(new Set(labels).size).toBe(ERROR_CATEGORIES.length);
    expect(new Set(FAILURE_CLASSES.map(failureColor)).size).toBe(FAILURE_CLASSES.length);
    expect(FAILURE_CLASSES.map(failureFilter)).toEqual(['_failed', '_refused', '_invalid', '_tool', '_retried', '_stopped']);
  });
  it('read a category of a newer gateway as a failure under its own name', () => {
    expect(formatErrorCategory('new_thing')).toBe('new thing');
    expect(errorCategoryColor('new_thing')).toBe(failureColor('failed'));
    expect(errorCategoryColor('client_disconnect')).toBe(failureColor('stopped'));
    expect(formatErrorCategory('constructor')).toBe('constructor');
    expect(formatErrorCategory(null)).toBe('--');
  });

  it('says a refusal of the guardrail in a sentence, and any other cause as it was recorded', () => {
    expect(refusalText('guardrail: policy')).toContain('not sent to the model');
    expect(refusalText('guardrail: classifier_unavailable')).toBe(refusalText('guardrail: incomplete_scan'));
    expect(refusalText('upstream status 500')).toBe('upstream status 500');
    expect(refusalText('constructor')).toBe('constructor');
    expect(refusalText(null)).toBeUndefined();
  });
});
