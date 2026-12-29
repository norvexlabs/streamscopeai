import { describe, expect, it } from 'vitest';
import { fetchAllPages, orphanedRoutesText, restoredText, revokedKeysText, serverDeleteText } from '#lib/api-helpers.js';

/** A paged endpoint over `rows`. */
function pager<T>(rows: T[]) {
  return async (offset: number, limit: number) => ({
    data: { items: rows.slice(offset, offset + limit), has_more: offset + limit < rows.length },
  });
}

describe('fetchAllPages', () => {
  it('returns every row across pages', async () => {
    const rows = [1, 2, 3, 4, 5].map((n) => ({ id: `r${n}` }));
    expect(await fetchAllPages(pager(rows), 2)).toEqual(rows);
  });

  it('throws on an error page rather than returning a partial list', async () => {
    const failing = async () => ({ data: null, error: { error: { message: 'boom' } } });
    await expect(fetchAllPages(failing)).rejects.toThrow();
  });
});

const impact = (keys_revoked: number) => ({ impact: { keys_revoked } }) as Parameters<typeof revokedKeysText>[0];

describe('revokedKeysText', () => {
  it('says nothing when no key was revoked', () => {
    expect(revokedKeysText(undefined)).toBeUndefined();
    expect(revokedKeysText({ impact: null })).toBeUndefined();
    expect(revokedKeysText(impact(0))).toBeUndefined();
  });

  it('counts the keys, one or more', () => {
    expect(revokedKeysText(impact(1))).toMatch(/\bkey\b/);
    expect(revokedKeysText(impact(3))).toMatch(/3.*\bkeys\b/);
  });
});

describe('restoredText', () => {
  it('says nothing when the answer has no count', () => {
    expect(restoredText(undefined)).toBeUndefined();
    expect(restoredText({ impact: null })).toBeUndefined();
    expect(restoredText({ impact: {} })).toBeUndefined();
  });

  it('counts what came back, zero and one included, and what was kept', () => {
    expect(restoredText({ impact: { items_restored: 0 } })).toMatch(/^0 /);
    expect(restoredText({ impact: { builtins_restored: 1, custom_preserved: 0 } })).toMatch(/^1 built-in item restored$/);
    expect(restoredText({ impact: { builtins_restored: 5, custom_preserved: 1 } })).toMatch(/^5 .*items restored · 1 custom item kept$/);
    expect(restoredText({ impact: { builtins_restored: 5, custom_preserved: 2 } })).toMatch(/2 custom items kept$/);
  });
});

describe('orphanedRoutesText', () => {
  it('names the providers of the routes left, and says nothing when there is none', () => {
    expect(orphanedRoutesText(undefined)).toBeUndefined();
    expect(orphanedRoutesText({ impact: { orphaned_routes: 0, downstreams: [] } })).toBeUndefined();
    expect(orphanedRoutesText({ impact: { orphaned_routes: 2, downstreams: ['a', 'b'] } })).toMatch(/: 2, in a, b\./);
  });
});

describe('serverDeleteText', () => {
  it('names both the routes left and the keys revoked', () => {
    const both = serverDeleteText({ impact: { orphaned_routes: 1, downstreams: ['a'], keys_revoked: 2 } });
    expect(both.orphaned).toBe(true);
    expect(both.text).toMatch(/: 1, in a\..*2 keys revoked$/);
  });

  it('is no warning when only keys were revoked, and is empty when nothing was', () => {
    expect(serverDeleteText({ impact: { keys_revoked: 1 } })).toEqual({ orphaned: false, text: '1 key revoked' });
    expect(serverDeleteText({ impact: {} })).toEqual({ orphaned: false, text: undefined });
  });
});
