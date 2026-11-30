import { describe, expect, it } from 'vitest';
import { KEY_EXPIRY_WINDOW_DAYS } from './constants.js';
import { PER_RUN_KEY_DAYS, isExpiring } from './keyComingDue.js';

const now = Date.UTC(2026, 10, 29, 12);
const day = 86_400_000;
const at = (ms: number) => new Date(ms).toISOString();
// A key made long ago, expiring at `expires`.
const key = (expires: number, extra: Partial<{ revoked_at: string; created_at: string }> = {}) => ({
  created_at: at(now - 60 * day),
  expires_at: at(expires),
  ...extra,
});

describe('isExpiring', () => {
  it('holds a key on both sides of the window', () => {
    const edge = now + KEY_EXPIRY_WINDOW_DAYS * day;
    expect(isExpiring(key(edge - 1), now)).toBe(true);
    expect(isExpiring(key(edge), now)).toBe(false);
  });

  it('holds a key already expired', () => {
    expect(isExpiring(key(now - 365 * day, { created_at: at(now - 400 * day) }), now)).toBe(true);
  });

  it('never holds a per-run key, on both sides of its bound', () => {
    const expires = now + 2 * day;
    const bound = expires - PER_RUN_KEY_DAYS * day;
    expect(isExpiring(key(expires, { created_at: at(bound - 1) }), now)).toBe(true);
    expect(isExpiring(key(expires, { created_at: at(bound) }), now)).toBe(false);
  });

  it('never holds a revoked key or one that never expires', () => {
    expect(isExpiring(key(now + day, { revoked_at: at(now - day) }), now)).toBe(false);
    expect(isExpiring({ created_at: at(now - 60 * day), expires_at: null }, now)).toBe(false);
  });
});
