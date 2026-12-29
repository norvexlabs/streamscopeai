/** What the portal says of an access request, in the reader's language. */
import type { components } from '#lib/generated/api-types.js';
import { formatAmount, formatNumber } from '#lib/formatters.js';
import { m } from '#lib/paraglide/messages.js';

type Content = components['schemas']['AccessRequestContent'];
type Request = components['schemas']['AccessRequest'];
type Item = components['schemas']['AccessItem'];
export type LimitMetric = components['schemas']['LimitMetric'];

const NAMED = {
  skill: m.portal_access_skill,
  local_server: m.portal_access_server,
  model: m.portal_access_model,
  mcp_server: m.portal_access_mcp_server,
  client: m.portal_access_client,
  network_profile: m.portal_access_network_profile,
};

export const LIMIT_NAMES: Record<LimitMetric, (currency: string) => string> = {
  requests_per_minute: () => m.limits_rpm(),
  requests_per_minute_mcp: () => m.limits_rpm_mcp(),
  requests_per_minute_a2a: () => m.limits_rpm_a2a(),
  tokens_per_minute: () => m.limits_tpm(),
  daily_budget: (currency) => m.limits_daily({ currency }),
  monthly_budget: (currency) => m.limits_monthly({ currency }),
};

export const isBudget = (metric: LimitMetric): boolean => metric === 'daily_budget' || metric === 'monthly_budget';

/** An amount of `metric`: money for a budget, else a plain number. */
export function limitAmount(metric: LimitMetric, amount: number, currency: string): string {
  return isBudget(metric) ? formatAmount(amount, currency) : formatNumber(amount);
}

/** What was asked for, on one line. */
export function askedText(content: Content, currency: string): string {
  switch (content.kind) {
    case 'network': return content.entries.join(', ');
    case 'other': return m.portal_access_other();
    case 'limit':
      return m.portal_access_limit({
        limit: LIMIT_NAMES[content.metric](currency),
        amount: limitAmount(content.metric, content.amount, currency),
      });
    case 'automation_key': return m.portal_access_automation_key({ name: content.name, days: content.days });
    default: return NAMED[content.kind]({ name: content.name });
  }
}

const REQUESTS = 5;

/** The requests with those to look at first (waiting, just answered, or with a
 *  key to take), each part in the order given; and how many to show at first:
 *  every one to look at, and at least five. */
export function requestsFirst<R extends Pick<Request, 'status' | 'unseen' | 'key_ready'>>(requests: R[]): { rows: R[]; first: number } {
  const live = (r: R) => r.status === 'open' || r.unseen || r.key_ready;
  const waiting = requests.filter(live);
  return { rows: [...waiting, ...requests.filter((r) => !live(r))], first: Math.max(REQUESTS, waiting.length) };
}

const MODELS = 5;

/** An item by its name; a provider with its first models. */
export function itemText(item: Item): string {
  if (item.models.length === 0) return item.name;
  const names = item.models.slice(0, MODELS).join(', ');
  const more = item.model_count - Math.min(MODELS, item.models.length);
  return `${item.name} (${more > 0 ? m.portal_my_access_more({ names, count: more }) : names})`;
}
