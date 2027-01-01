// The client apps the gateway recognises (Clients, Detection).
import type { AppInfo } from '#lib/api-types.js';

/** The patterns typed in a field, one on each line. */
export function patternLines(text: string): string[] {
  return text.split('\n').map((line) => line.trim()).filter(Boolean);
}

/** The app the gateway names for this User-Agent: the first one, in the order of
 *  their ids, that has a pattern in the text, in any letter case. */
export function appForUserAgent(apps: readonly AppInfo[], userAgent: string): AppInfo | undefined {
  const ua = userAgent.toLowerCase();
  const matches = apps.filter((app) =>
    app.ua_patterns?.some((pattern) => pattern.trim() !== '' && ua.includes(pattern.trim().toLowerCase())));
  return matches.reduce<AppInfo | undefined>((first, app) => (first && first.id < app.id ? first : app), undefined);
}

/** Whether a search finds the app: by name, id, description or a pattern. */
export function appMatches(app: AppInfo, search: string): boolean {
  const q = search.trim().toLowerCase();
  return !q || [app.name, app.id, app.description, ...(app.ua_patterns ?? []), ...(app.referer_patterns ?? []), ...(app.prompt_patterns ?? [])]
    .some((text) => text?.toLowerCase().includes(q));
}
