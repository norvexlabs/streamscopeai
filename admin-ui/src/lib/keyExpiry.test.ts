import { describe, expect, it } from 'vitest';
import { resolveExpiry } from './keyExpiry';

const now = new Date(2027, 0, 15, 12, 0);

describe('resolveExpiry', () => {
  it('has no end only when "never" is chosen', () => {
    expect(resolveExpiry('never', '', now)).toEqual({ ok: true, expiresAt: undefined });
    for (const choice of ['30d', '90d', '1y'] as const) {
      const r = resolveExpiry(choice, '', now);
      expect(r.ok && r.expiresAt, choice).toBeTruthy();
    }
  });

  it('refuses a custom choice with no readable date: it is never "never"', () => {
    for (const typed of ['', 'soon', '2027-13-45T00:00']) {
      expect(resolveExpiry('custom', typed, now), typed).toEqual({ ok: false, problem: 'missing' });
    }
  });

  it('refuses the present minute and takes the next one', () => {
    expect(resolveExpiry('custom', '2027-01-15T11:59', now)).toEqual({ ok: false, problem: 'past' });
    expect(resolveExpiry('custom', '2027-01-15T12:00', now)).toEqual({ ok: false, problem: 'past' });
    expect(resolveExpiry('custom', '2027-01-15T12:01', now)).toEqual({
      ok: true,
      expiresAt: new Date(2027, 0, 15, 12, 1).toISOString(),
    });
  });

  it('ignores a date typed before another choice was made', () => {
    expect(resolveExpiry('never', '2020-01-01T00:00', now)).toEqual({ ok: true, expiresAt: undefined });
  });
});
