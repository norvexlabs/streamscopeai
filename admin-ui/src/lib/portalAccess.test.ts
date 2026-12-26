import { describe, expect, it } from 'vitest';
import { itemText, requestsFirst } from './portalAccess.js';

const row = (id: number, over: object = {}) => ({ id, status: 'approved' as const, unseen: false, key_ready: false, ...over });

describe('requestsFirst', () => {
  it('puts what waits, what is new and a key to take first, each part in its order', () => {
    const got = requestsFirst([row(1), row(2, { status: 'open' }), row(3), row(4, { unseen: true }), row(5, { key_ready: true })]);
    expect(got.rows.map((r) => r.id)).toEqual([2, 4, 5, 1, 3]);
    expect(got.first).toBe(5);
  });
  it('shows at first every one to look at', () => {
    const rows = Array.from({ length: 8 }, (_, i) => row(i, { unseen: i < 6 }));
    expect(requestsFirst(rows).first).toBe(6);
    expect(requestsFirst(rows.slice(5)).first).toBe(5);
  });
});

describe('itemText', () => {
  const item = (models: string[], model_count = models.length) => itemText({ name: 'P', description: '', models, model_count });
  it('names a provider with its first models and counts the others', () => {
    expect([item([]), item(['a', 'b'])]).toEqual(['P', 'P (a, b)']);
    expect(item(['a', 'b', 'c', 'd', 'e'])).toBe('P (a, b, c, d, e)');
    expect(item(['a', 'b', 'c', 'd', 'e', 'f'], 9)).toContain('4');
  });
});
