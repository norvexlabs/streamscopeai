/**
 * Why a request failed and what became of it: the console's one table.
 *
 * Both lists are the API's (`ErrorCategory`, `FailureClass`), and the maps are
 * typed by them: a category or a class the gateway adds, or moves to another
 * kind, stops the type check here until it has its label.
 */
import type { components } from './generated/api-types';
import { m } from './paraglide/messages.js';

type Schemas = components['schemas'];
export type ErrorCategory = Schemas['ErrorCategory'];
export type FailureClass = Schemas['FailureClass'];
/** A category's class when nothing was served after it. */
type FailureKind = Exclude<FailureClass, 'retried'>;

type Of<Category extends string, Kind extends FailureKind> = Record<Category, { kind: Kind; label: () => string }>;

const CATEGORIES: Of<Schemas['StoppedCategory'], 'stopped'> &
  Of<Schemas['RefusedCategory'], 'refused'> &
  Of<Schemas['InvalidCategory'], 'invalid'> &
  Of<Schemas['ToolCategory'], 'tool'> &
  Of<Schemas['FailedCategory'], 'failed'> = {
  client_disconnect: { kind: 'stopped', label: m.browse_error_client_disconnect },
  cancelled: { kind: 'stopped', label: m.browse_error_cancelled },
  auth: { kind: 'refused', label: m.browse_error_auth },
  rate_limit: { kind: 'refused', label: m.browse_error_rate_limit },
  budget_exceeded: { kind: 'refused', label: m.browse_error_budget_exceeded },
  capacity: { kind: 'refused', label: m.browse_error_capacity },
  policy: { kind: 'refused', label: m.browse_error_policy },
  egress_refused: { kind: 'refused', label: m.browse_error_egress_refused },
  policy_blocked: { kind: 'refused', label: m.browse_error_policy_blocked },
  ssrf_refused: { kind: 'refused', label: m.browse_error_ssrf_refused },
  scheme_refused: { kind: 'refused', label: m.browse_error_scheme_refused },
  url_filter_denied: { kind: 'refused', label: m.browse_error_url_filter_denied },
  max_uses_exceeded: { kind: 'refused', label: m.browse_error_max_uses_exceeded },
  fetch_memory_busy: { kind: 'refused', label: m.browse_error_fetch_memory_busy },
  fetch_memory_exceeded: { kind: 'refused', label: m.browse_error_fetch_memory_exceeded },
  bad_request: { kind: 'invalid', label: m.browse_error_bad_request },
  model_not_found: { kind: 'invalid', label: m.browse_error_model_not_found },
  invalid_arguments: { kind: 'invalid', label: m.browse_error_invalid_arguments },
  invalid_url: { kind: 'invalid', label: m.browse_error_invalid_url },
  tool_error: { kind: 'tool', label: m.browse_error_tool_error },
  oversized: { kind: 'tool', label: m.browse_error_oversized },
  unsupported_content_type: { kind: 'tool', label: m.browse_error_unsupported_content_type },
  bot_challenge: { kind: 'tool', label: m.browse_error_bot_challenge },
  upstream: { kind: 'failed', label: m.browse_error_upstream },
  upstream_truncated: { kind: 'failed', label: m.browse_error_upstream_truncated },
  upstream_error: { kind: 'failed', label: m.browse_error_upstream_error },
  rate_limited: { kind: 'failed', label: m.browse_error_rate_limited },
  transport_error: { kind: 'failed', label: m.browse_error_transport_error },
  timeout: { kind: 'failed', label: m.browse_error_timeout },
  stream_error: { kind: 'failed', label: m.browse_error_stream_error },
  rpc_error: { kind: 'failed', label: m.browse_error_rpc_error },
  intercept_failed: { kind: 'failed', label: m.browse_error_intercept_failed },
  guardrail_unavailable: { kind: 'failed', label: m.browse_error_guardrail_unavailable },
  config_missing: { kind: 'failed', label: m.browse_error_config_missing },
  config_invalid: { kind: 'failed', label: m.browse_error_config_invalid },
  internal: { kind: 'failed', label: m.browse_error_internal },
  internal_error: { kind: 'failed', label: m.browse_error_internal_error },
};

export const ERROR_CATEGORIES = Object.keys(CATEGORIES) as ErrorCategory[];

const FAILURES: Record<FailureClass, { label: () => string; hint: () => string; color: string }> = {
  failed: { label: m.failure_failed, hint: m.failure_failed_hint, color: 'var(--error)' },
  refused: { label: m.failure_refused, hint: m.failure_refused_hint, color: 'var(--chart-8)' },
  invalid: { label: m.failure_invalid, hint: m.failure_invalid_hint, color: 'var(--chart-4)' },
  tool: { label: m.failure_tool, hint: m.failure_tool_hint, color: 'var(--chart-5)' },
  retried: { label: m.failure_retried, hint: m.failure_retried_hint, color: 'var(--chart-3)' },
  stopped: { label: m.failure_stopped, hint: m.failure_stopped_hint, color: 'var(--text-tertiary)' },
};

/** Every class, the ones that need a person first. */
export const FAILURE_CLASSES = Object.keys(FAILURES) as FailureClass[];

export const failureLabel = (c: FailureClass): string => FAILURES[c].label();
export const failureHint = (c: FailureClass): string => FAILURES[c].hint();
export const failureColor = (c: FailureClass): string => FAILURES[c].color;

/** The audit list's filter for the requests of one class. */
export const failureFilter = (c: FailureClass): string => `_${c}`;

/** The audit list's filter for the requests that failed for good, which the
 *  API's error figures count. */
export const FINAL_FAILURES = '_final';

const known = (category: string): category is ErrorCategory => Object.hasOwn(CATEGORIES, category);

/** The guardrail's refusals, by what the row records of each. */
const REFUSALS: Readonly<Record<string, () => string>> = {
  'guardrail: injection': m.refused_injection,
  'guardrail: policy': m.refused_policy,
  'guardrail: incomplete_scan': m.refused_unread,
  'guardrail: classifier_unavailable': m.refused_unread,
};

/** What a request failed for: a refusal of the guardrail in a sentence, any
 *  other as it was recorded. */
export const refusalText = (detail: string | null | undefined): string | undefined =>
  detail ? (Object.hasOwn(REFUSALS, detail) ? REFUSALS[detail]() : detail) : undefined;

/** The label of a stored category; a row of a newer gateway reads as its name. */
export function formatErrorCategory(category: string | null | undefined): string {
  if (!category) return '--';
  return known(category) ? CATEGORIES[category].label() : category.replace(/_/g, ' ');
}

/** The colour of a category: its class's. */
export function errorCategoryColor(category: string): string {
  return failureColor(known(category) ? CATEGORIES[category].kind : 'failed');
}
