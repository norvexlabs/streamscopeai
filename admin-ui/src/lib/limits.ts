// Limit fields and the effective-limit stack: the decisions behind every limits
// surface (workspace pool, member default, member exception, portal My limits).
// The API says each limit in words: inherit, unlimited, or a value.

import type { components } from './generated/api-types';
import { m } from './paraglide/messages.js';
import { formatAmount, formatKeyLabel, formatNumber, formatTokens } from './formatters.js';

/** What a limit says. */
export type LimitState = components['schemas']['Limit_i32'];

/** The limits of a pool, a default or an exception, whole. */
export type LimitSet = components['schemas']['LimitSet'];

/** Whose limits a set is; it decides which of them can be inherited. */
export type LimitScope = 'pool' | 'member_default' | 'exception';

export type LimitField = Exclude<keyof LimitSet, 'budget_mode'>;

interface LimitMetric {
  field: LimitField;
  budget: boolean;
  label: (currency: string) => string;
  short: () => string;
  format: (n: number, currency?: string) => string;
}

/** The six limits, in the order every form and table shows them. */
export const LIMIT_METRICS: readonly LimitMetric[] = [
  { field: 'requests_per_minute', budget: false, label: () => m.limits_rpm(), short: () => m.limits_rpm_short(), format: (n) => formatNumber(n) },
  { field: 'requests_per_minute_mcp', budget: false, label: () => m.limits_rpm_mcp(), short: () => m.limits_rpm_mcp_short(), format: (n) => formatNumber(n) },
  { field: 'requests_per_minute_a2a', budget: false, label: () => m.limits_rpm_a2a(), short: () => m.limits_rpm_a2a_short(), format: (n) => formatNumber(n) },
  { field: 'tokens_per_minute', budget: false, label: () => m.limits_tpm(), short: () => m.limits_tpm_short(), format: (n) => formatTokens(n) },
  { field: 'daily_budget', budget: true, label: (currency) => m.limits_daily({ currency }), short: () => m.limits_daily_short(), format: (n, currency) => formatAmount(n, currency) },
  { field: 'monthly_budget', budget: true, label: (currency) => m.limits_monthly({ currency }), short: () => m.limits_monthly_short(), format: (n, currency) => formatAmount(n, currency) },
];

/** Whether something stands above the limit: the organisation's default budget
 *  for a pool, the workspace's default for an exception. */
export function allowsInherit(scope: LimitScope, metric: Pick<LimitMetric, 'budget'>): boolean {
  return scope === 'exception' || (scope === 'pool' && metric.budget);
}

/** A set where every limit says the same. */
export function everyLimit(state: LimitState): LimitSet {
  return {
    requests_per_minute: state,
    requests_per_minute_mcp: state,
    requests_per_minute_a2a: state,
    tokens_per_minute: state,
    daily_budget: state,
    monthly_budget: state,
    budget_mode: 'enforce',
  };
}

/** What applies of each limit; null = no limit. */
export type LimitCaps = Record<LimitField, number | null>;

/** The caps of a set, given what an inherited limit takes. */
export function capsOf(set: LimitSet, inherited: Partial<Record<LimitField, number | null>> = {}): LimitCaps {
  const cap = (f: LimitField) => effectiveCap(set[f], inherited[f]);
  return {
    requests_per_minute: cap('requests_per_minute'),
    requests_per_minute_mcp: cap('requests_per_minute_mcp'),
    requests_per_minute_a2a: cap('requests_per_minute_a2a'),
    tokens_per_minute: cap('tokens_per_minute'),
    daily_budget: cap('daily_budget'),
    monthly_budget: cap('monthly_budget'),
  };
}

/** Whether a form over a set can be saved. */
export const isValidSet = (set: LimitSet): boolean => LIMIT_METRICS.every(({ field }) => isValidLimit(set[field]));

/** Whether a field can be saved: a value must be a positive number. A field
 *  showing "Set a limit" with an empty or zero input is NOT saved as unlimited
 *  or as its previous value — Save stays blocked until it says something. */
export function isValidLimit(state: LimitState): boolean {
  return state.mode !== 'value' || (Number.isFinite(state.value) && state.value > 0);
}

/** The cap that applies (null = unlimited), given what an `inherit` resolves to. */
export function effectiveCap(state: LimitState, inherited: number | null | undefined): number | null {
  switch (state.mode) {
    case 'inherit':
      return inherited != null && inherited > 0 ? inherited : null;
    case 'unlimited':
      return null;
    case 'value':
      // A half-typed field (empty, 0) caps nothing yet.
      return state.value > 0 ? state.value : null;
  }
}

/** Whether an exception field lets the member past the workspace pool's cap
 *  (null = the pool has none). An inherited field is the default's business,
 *  not this exception's, so it never warns; a half-typed value neither. */
export function exceedsPool(state: LimitState, poolCap: number | null | undefined): boolean {
  if (poolCap == null || poolCap <= 0) return false;
  switch (state.mode) {
    case 'inherit':
      return false;
    case 'unlimited':
      return true;
    case 'value':
      return state.value > poolCap;
  }
}

/** How a member exception compares with the workspace default, for the ▲/▼ chip. */
export type Comparison = 'inherits' | 'raised' | 'lowered' | 'same';

export function compareToDefault(exception: LimitState, defaultCap: number | null | undefined): Comparison {
  if (exception.mode === 'inherit') return 'inherits';
  const def = defaultCap != null && defaultCap > 0 ? defaultCap : null;
  const own = exception.mode === 'unlimited' ? null : exception.value;
  if (own === def) return 'same';
  if (own === null) return 'raised';
  if (def === null) return 'lowered';
  return own > def ? 'raised' : 'lowered';
}

/** Whether an exception raises and/or lowers ANY limit against the workspace
 *  default — the ▲/▼ chips of an exception row (both can hold at once). */
export function exceptionDirections(exception: LimitSet, defaults: LimitCaps): { raised: boolean; lowered: boolean } {
  const rel = LIMIT_METRICS.map(({ field }) => compareToDefault(exception[field], defaults[field]));
  return { raised: rel.includes('raised'), lowered: rel.includes('lowered') };
}

/** use / cap, or null when there is no cap. */
export function meterRatio(used: number, cap: number | null | undefined): number | null {
  if (cap == null || cap <= 0) return null;
  return Math.max(0, used) / cap;
}

/** The meter's severity: a warning from `warnFrom` percent of the cap. For a
 *  budget that is the organisation's alert level, as in its notifications. */
export function meterTone(ratio: number | null, warnFrom = 80): 'ok' | 'warning' | 'error' {
  if (ratio == null) return 'ok';
  if (ratio >= 1) return 'error';
  if (ratio >= warnFrom / 100) return 'warning';
  return 'ok';
}

/** Which limit refused a request (the typed `bucket` of a 429 / audit row). */
export type LimitBucket = 'organisation' | 'workspace' | 'member' | 'key';

const BUCKETS: readonly LimitBucket[] = ['organisation', 'workspace', 'member', 'key'];

export function asLimitBucket(v: string | null | undefined): LimitBucket | null {
  return BUCKETS.find((b) => b === v) ?? null;
}

/** How a limit bucket is named to its reader — the limits stack and the portal Home. */
export function limitBucketLabel(bucket: LimitBucket, keyName?: string | null, keyPrefix?: string | null): string {
  switch (bucket) {
    case 'organisation': return m.limits_bucket_organisation();
    case 'workspace': return m.limits_bucket_workspace();
    case 'member': return m.limits_bucket_member();
    case 'key': return m.limits_bucket_key({ name: formatKeyLabel(keyName, keyPrefix) });
  }
}

/** Where the caps of a layer come from. */
export function limitSourceLabel(source: string): string {
  switch (source) {
    case 'tenant_default': return m.limits_source_tenant_default();
    case 'member_default': return m.limits_source_member_default();
    case 'exception': return m.limits_source_exception();
    default: return m.limits_source_own();
  }
}

/** Where one meter of a layer comes from, when the layer mixes its own caps with
 *  its default's; a layer wholly from its default says so in its heading. */
export function inheritedNote(layer: { bucket: string; source: string }, meter: { inherited: boolean }): string | undefined {
  if (!meter.inherited) return undefined;
  if (layer.bucket === 'workspace' && layer.source !== 'tenant_default') return m.limits_source_tenant_default();
  if (layer.bucket === 'member' && layer.source !== 'member_default') return m.limits_source_member_default();
  return undefined;
}
