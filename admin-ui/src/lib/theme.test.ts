import { describe, expect, it } from 'vitest';
import { nextTheme, THEMES, themeCookie, themeOf } from './theme';

describe('themeOf', () => {
  it('reads each theme back', () => {
    expect(THEMES.map(themeOf)).toEqual([...THEMES]);
  });
  it('is dark without a choice, and for a value that is none', () => {
    for (const v of [undefined, null, '', 'LIGHT', 'light"><script>', 'constructor']) expect(themeOf(v)).toBe('dark');
  });
});

describe('nextTheme', () => {
  it('goes round all three', () => {
    expect(nextTheme('dark')).toBe('light');
    expect(nextTheme('light')).toBe('system');
    expect(nextTheme('system')).toBe('dark');
  });
});

describe('themeCookie', () => {
  it('is for the whole origin, and secure only over TLS', () => {
    expect(themeCookie('light', true)).toMatch(/^theme=light; path=\/; max-age=31536000; SameSite=Lax; Secure$/);
    expect(themeCookie('light', false)).not.toContain('Secure');
  });
});
