// What a group of keys did together, from the `usage` of each key of the list.
import type { KeyListItem } from '#lib/api-types.js';

export type KeyTraffic = NonNullable<KeyListItem['usage']>;

/** The sum over `keys`, or `null` when the list carried no usage. The spend is
 *  `null` as soon as two keys spent in different currencies, or one says so itself. */
export function totalTraffic(keys: readonly Pick<KeyListItem, 'usage'>[]): KeyTraffic | null {
  let total: KeyTraffic | null = null;
  for (const { usage } of keys) {
    if (!usage) continue;
    if (!total) {
      total = { ...usage };
      continue;
    }
    const a: KeyTraffic['spend'] = total.spend;
    const b = usage.spend;
    total = {
      requests: total.requests + usage.requests,
      spend: a && b && a.currency === b.currency ? { currency: a.currency, amount: a.amount + b.amount } : null,
    };
  }
  return total;
}
