// Whether a key is coming due — what the Dashboard's "Expiring keys" tile
// counts (its SQL in the admin API) and the Keys page's "Expired or expiring
// keys" status lists. Keep the two rules in step: the tile opens on this list.

import { KEY_EXPIRY_WINDOW_DAYS } from '#lib/constants.js';

/** A key made to last this many days or less is a per-run key (the CLI's CI
 *  keys): expiring is its design, so it is never "coming due". The expiry
 *  notifications leave it out by the same bound. */
export const PER_RUN_KEY_DAYS = 7;

const DAY_MS = 86_400_000;

export interface KeyDates {
  revoked_at?: string | null;
  expires_at?: string | null;
  created_at: string;
}

/** Unrevoked, past or within KEY_EXPIRY_WINDOW_DAYS of its expiry, and not a
 *  per-run key. `now` is epoch milliseconds. */
export function isExpiring(key: KeyDates, now: number): boolean {
  if (key.revoked_at || !key.expires_at) return false;
  const expires = new Date(key.expires_at).getTime();
  const created = new Date(key.created_at).getTime();
  return expires < now + KEY_EXPIRY_WINDOW_DAYS * DAY_MS && created < expires - PER_RUN_KEY_DAYS * DAY_MS;
}
