/** The colour theme a person picked, kept in a cookie the server reads: the
 *  page arrives in its theme, with no flash of the other. */
export const THEME_COOKIE = 'theme';

export const THEMES = ['dark', 'light', 'system'] as const;
export type Theme = (typeof THEMES)[number];

/** Dark until a person picks another; an unknown value is no choice. */
export function themeOf(cookie: string | undefined | null): Theme {
  return THEMES.find((t) => t === cookie) ?? 'dark';
}

/** The one a press of the theme button goes to. */
export function nextTheme(now: Theme): Theme {
  return THEMES[(THEMES.indexOf(now) + 1) % THEMES.length];
}

/** The cookie that keeps a choice for a year, for every page of the origin. */
export function themeCookie(theme: Theme, secure: boolean): string {
  return `${THEME_COOKIE}=${theme}; path=/; max-age=${60 * 60 * 24 * 365}; SameSite=Lax${secure ? '; Secure' : ''}`;
}
