// Audit-badge registry. Single source of truth for label/icon/color/tooltip
// per `AuditBadge` code. Extends with each new variant added to the enum
// in `streamscope_core::audit::AuditBadge` — codes are append-only.

import { askOutcomeChip, askOutcomeLabel } from '#lib/askOutcome.js';
import { formatCost, formatDecimal, formatDuration, formatNumber, formatPercent, withUnit } from './formatters';
import type { components } from './generated/api-types';
import type { IconName } from './icons';
import { m } from './paraglide/messages.js';

export type AuditBadge = components['schemas']['AuditBadge'];

/** Optional extra context the chip tooltip can use to add concrete detail. */
export type BadgeContext = {
  /** Distinct transform/program names that touched the content (drives the
   *  Modified tooltip). Pull from `transform_diff.injection_blocks[].transform`. */
  modifyingTransforms?: string[];
  /** Message count before/after compression (drives the Compressed tooltip).
   *  Pull from `transform_diff.messages_original_count` / `messages_after_count`. */
  messageCount?: { before: number; after: number };
  /** Catch-all request path + method (drives the Catchall tooltip). Pull from
   *  the audit record's `catchall_method` / `catchall_path` columns. */
  catchall?: { method?: string | null; path?: string | null };
};

/** Whether `b` is surfaced on the collapsed audit row: its code is an
 *  attention code, and a tool loop only once it repeated with the same results
 *  or the gateway acted on it — the same calls with results that changed (a
 *  poll still moving) are recorded, not flagged. */
export function needsAttention(b: AuditBadge): boolean {
  if (!ATTENTION_BADGE_CODES.has(b.code)) return false;
  // Refused because nobody could be asked: the row's `Blocked` says it.
  if (b.code === 'tool_asked') return b.outcome !== 'cannot_ask';
  if (b.code === 'tool_loop') return b.action !== 'detected' || b.streak >= 2;
  return true;
}

/** The audit row kinds the badge filter offers a badge for: those it can be
 *  recorded on, or none for a badge that is not filtered by. Inclusive: a kind
 *  listed that never carries the badge only yields an empty filter, while a kind
 *  left out would hide a badge that exists. */
export type BadgeSurface = 'llm' | 'mcp' | 'web' | 'a2a';

/** The picker's group a badge is listed under. `alert` is never offered: a
 *  session's alert is filtered by its alert level. */
type BadgeFamily =
  | 'policy'
  | 'guardrail'
  | 'translation'
  | 'cache'
  | 'capacity'
  | 'web'
  | 'mcp'
  | 'record'
  | 'alert';

type BadgeRegistryEntry = {
  /** Short user-facing label rendered in the chip. */
  label: string;
  /** The chip's text when it depends on this badge's own detail. A filter, which
   *  names the code alone, keeps `label`. */
  chip?: (badge: AuditBadge) => string;
  /** What the badge means and what to do about it, in the viewer's language.
   *  Required: a badge the server adds does not compile until it has one. */
  help: () => string;
  family: BadgeFamily;
  surfaces: readonly BadgeSurface[];
  /** Single-line tooltip. Receives the badge + optional context so variants
   *  can interpolate concrete detail (program names, etc.). */
  tooltip: (badge: AuditBadge, context?: BadgeContext) => string;
  /** Tailwind utility classes for the chip. */
  classes: string;
  /** Registry icon name (rendered by `<Icon>` with currentColor). */
  iconName: IconName;
};

const PROTOCOL_LABELS: Record<string, string> = {
  chat_completions: 'OpenAI Chat Completions',
  responses: 'OpenAI Responses',
  anthropic_messages: 'Anthropic Messages',
  google_gemini: 'Google Gemini',
  systemone: 'System One',
};

function prettyProtocol(p: string): string {
  return PROTOCOL_LABELS[p] ?? p;
}

export const GUARDRAIL_CATEGORY_LABELS: Record<string, string> = {
  get prompt_injection() {
    return m.guardrail_category_prompt_injection();
  },
  get jailbreak() {
    return m.guardrail_category_jailbreak();
  },
  get pii() {
    return m.guardrail_category_pii();
  },
  get policy() {
    return m.guardrail_category_policy();
  },
};

/** One inline-guardrail finding attached to a rendered conversation event — a
 *  web tool-result (`phase: response`) or an inbound message (`phase: request`).
 *  Carries the category, the score and the outcome; the score is shown beside its
 *  limit, in what was found. */
export type GuardrailInfo = components['schemas']['GuardrailStepDiff'];

/** Tone for a guardrail finding: an enforce-mode block is the strongest signal
 *  (error tone); an observe-mode flag and a detector error are advisory
 *  (warning tone). Single source for the banner, badge, and bubble border. */
export function guardrailTone(g: Pick<GuardrailInfo, 'outcome'>): 'error' | 'warning' {
  return g.outcome === 'blocked' ? 'error' : 'warning';
}

/** Strongest tone across a set of guardrail findings on one message — an
 *  enforce-mode block anywhere in the set dominates. Drives the single bubble
 *  border when several banners stack on one event. */
export function guardrailsTone(gs: Pick<GuardrailInfo, 'outcome'>[]): 'error' | 'warning' {
  return gs.some((g) => g.outcome === 'blocked') ? 'error' : 'warning';
}

/** The distinct texts a finding is about, cut out of the `shown` one. None
 *  where it names no place, or names places of another text than this one. */
export function foundTexts(g: Pick<GuardrailInfo, 'found_at'>, shown: string): string[] {
  const at = g.found_at;
  if (!at) return [];
  // The places count characters, not UTF-16 units.
  const chars = [...shown];
  if (chars.length !== at.of) return [];
  return [...new Set(at.spans.map((s) => chars.slice(s.start, s.end).join('')))];
}

/** An MCP call's guardrail findings, as a session's timeline carries them: the
 *  row's own `steps`, then those its badges alone tell. */
export function guardrailsOfCall(
  steps: readonly GuardrailInfo[] | null | undefined,
  badges: readonly AuditBadge[] | null | undefined,
  target: string,
): GuardrailInfo[] {
  const own = steps ?? [];
  // A step says more than the badge of the same finding, which is left out.
  const told = (b: AuditBadge) =>
    (b.code === 'guardrail' && b.categories.length > 0 && b.categories.every((c) => own.some((s) => s.category === c))) ||
    (b.code === 'guardrail_error' && own.some((s) => s.error === b.reason));
  return [...own, ...guardrailsOfBadges((badges ?? []).filter((b) => !told(b)), target)];
}

/** The guardrail findings an audit row's badges state, in the shape a session's
 *  timeline carries them. */
function guardrailsOfBadges(badges: readonly AuditBadge[], target: string): GuardrailInfo[] {
  return badges.flatMap((b): GuardrailInfo[] => {
    // Personal information is looked for in a call's arguments alone.
    const of = isPersonalInformation(b)
      ? { name: 'guardrail:pii', phase: 'request' as const, target, tool_use_id: '' }
      : { name: 'guardrail:classifier', phase: 'response' as const, target, tool_use_id: '' };
    if (b.code === 'guardrail') {
      return [{ ...of, category: b.categories[0], confidence: b.max_confidence, outcome: b.action === 'block' ? 'blocked' : 'flagged' }];
    }
    if (b.code === 'guardrail_error') {
      return [{ ...of, error: b.reason, outcome: b.withheld ? 'blocked' : 'error' }];
    }
    return [];
  });
}

/** The finding is about what a tool of the request says of itself, not about a
 *  message: the step is anchored by `tool:` and names the tool in `target`. */
export function isToolDescription(g: Pick<GuardrailInfo, 'tool_use_id'>): boolean {
  return g.tool_use_id.startsWith('tool:');
}

/** Category-distinct glyph for a guardrail finding, so a stack of findings on
 *  one message (injection + PII + jailbreak can all fire) is legible at a
 *  glance: PII renders a person, a jailbreak verdict a lock, everything else
 *  (prompt injection, no-verdict detector errors) the shield. The outcome
 *  stays on the tone (`guardrailTone`), never on the glyph — single source
 *  for the pill and the banner. */
export function guardrailIcon(g: Pick<GuardrailInfo, 'name' | 'category'>): IconName {
  if (g.name === 'guardrail:pii') return 'user';
  if (g.category === 'jailbreak') return 'lock';
  return 'shield';
}

/** Badge codes worth surfacing on the collapsed audit row — the security,
 *  policy, and failure signals an operator scanning the list must spot at a
 *  glance (an SSRF refusal, a loop, a script error). What a check found is not
 *  here: the row's `finding` says it, in one badge.
 *  Informational / benign badges (protocol translation, cache, sanitised tool
 *  names, …) stay in the expanded detail only so the list keeps scanning fast.
 *  Append-only alongside the registry — every code here MUST exist in
 *  BADGE_REGISTRY below. */
const ATTENTION_BADGE_CODES: ReadonlySet<AuditBadge['code']> = new Set([
  // A cost the gateway estimated: the provider counted nothing it could bill.
  'cost_estimated',
  // An agent stuck repeating the same tool calls burns turns until something
  // stops it.
  'tool_loop',
  'modified_not_applied',
  'tool_asked',
  'block_overflow',
  'script_error',
  // The row is missing what it was too large to deliver.
  'record_stripped',
  // The row names a body (a message, tool set, system prompt, media) that
  // never reached the console.
  'content_unavailable',
  'mcp_rpc_error',
  'web_blocked',
  'web_url_filtered',
  'web_rate_limited',
  'web_ssrf_refused',
  'web_scheme_refused',
  'web_substitution_tool_error',
  'web_substitution_forward_failed',
  'web_substitution_serialize_failed',
  'web_substitution_mixed_pending_splice_failed',
]);

/** Human-readable elapsed time from a second count. The cache badges carry how
 *  long an entry had been resident, which is a duration — not a timestamp, so
 *  `formatTimeAgo` does not apply. */
function formatCacheAge(seconds: number): string {
  if (seconds < 60) return withUnit(Math.round(seconds), 's');
  if (seconds < 3600) return m.duration_minutes({ minutes: formatNumber(Math.round(seconds / 60)) });
  return withUnit(formatDecimal(seconds / 3600, 1), 'h');
}

/** Severity rank for `agent_alert` levels, so the collapsed chip keeps the
 *  MOST-severe instance's payload (axis/level/tooltip) rather than whichever
 *  happened to be emitted first — a later `major` must never hide behind an
 *  earlier `minor`. Keyed to the exact `AlertLevel` wire union so any enum
 *  drift is a compile error; the `?? 0` guard below stays as belt-and-braces. */
const AGENT_ALERT_LEVEL_RANK: Record<components['schemas']['AlertLevel'], number> = {
  major: 3,
  minor: 2,
  info: 1,
};

export type BadgeCode = AuditBadge['code'];

/** Whether a code is an attention code: what a collapsed row (and a session
 *  row's chips) surface, the rest staying in the detail. */
export function isAttentionCode(code: BadgeCode): boolean {
  return ATTENTION_BADGE_CODES.has(code);
}

/** What the badge filter can ask of a row: a badge it carries, or the sandbox it
 *  was sent from, which is no recorded badge and has a tag of its own. */
export type FilterCode = BadgeCode | 'sandbox';
type FilterFamily = Exclude<BadgeFamily, 'alert'> | 'origin';

/** The families the badge filter lists, in display order. */
const BADGE_FILTER_FAMILIES: readonly FilterFamily[] = [
  'origin',
  'policy',
  'guardrail',
  'translation',
  'cache',
  'capacity',
  'web',
  'mcp',
  'record',
];

const SANDBOX = { label: 'Sandbox', help: () => m.browse_badge_help_sandbox(), family: 'origin', surfaces: ['llm', 'mcp', 'web', 'a2a'] } as const;

/** A choice of the badge filter: its name, what it means, and where it is listed. */
export function filterEntry(code: FilterCode): { label: string; help: () => string; family: FilterFamily | 'alert'; surfaces: readonly BadgeSurface[] } {
  return code === 'sandbox' ? SANDBOX : BADGE_REGISTRY[code];
}

/** Whether the badge filter offers it on some list. */
export function isFilterable(code: FilterCode): boolean {
  return filterEntry(code).family !== 'alert' && filterEntry(code).surfaces.length > 0;
}

/** The badge filter's choices for rows of `surfaces`: every code one of them
 *  can carry, grouped by family in display order, each group by label; the
 *  alert family never (alerts are filtered by level). */
export function badgeFilterGroups(surfaces: readonly BadgeSurface[]): { family: FilterFamily; codes: FilterCode[] }[] {
  const codes = FILTER_CODES.filter((c) => filterEntry(c).surfaces.some((sf) => surfaces.includes(sf)));
  return BADGE_FILTER_FAMILIES.map((family) => ({
    family,
    codes: codes
      .filter((c) => filterEntry(c).family === family)
      .sort((a, b) => filterEntry(a).label.localeCompare(filterEntry(b).label)),
  })).filter((g) => g.codes.length > 0);
}

/** A `badges` filter value: comma-separated codes, each one the rows have (any
 *  of them) or, after `!`, one they have not (none of them). `unknown`: the
 *  tokens the filter never offers, as they are written. */
export interface BadgeFilterValue {
  with: FilterCode[];
  without: FilterCode[];
  unknown: string[];
}

export function parseBadgeFilter(value: string | undefined): BadgeFilterValue {
  const out = { with: new Set<FilterCode>(), without: new Set<FilterCode>(), unknown: new Set<string>() };
  for (const raw of (value ?? '').split(',')) {
    const token = raw.trim();
    if (token === '') continue;
    const not = token.startsWith('!');
    const code = FILTER_CODES.find((c) => c === (not ? token.slice(1) : token));
    if (code && isFilterable(code)) out[not ? 'without' : 'with'].add(code);
    else out.unknown.add(token);
  }
  return { with: [...out.with], without: [...out.without], unknown: [...out.unknown] };
}

function formatBadgeFilter(v: BadgeFilterValue): string {
  return [...v.with, ...v.without.map((c) => `!${c}`), ...v.unknown].join(',');
}

/** A filter value without the codes that rows of `surfaces` cannot carry: they
 *  were picked for another kind. The unknown tokens stay. */
export function offeredBadgeFilter(value: string | undefined, surfaces: readonly BadgeSurface[]): BadgeFilterValue {
  const offered = (c: FilterCode) => filterEntry(c).surfaces.some((sf) => surfaces.includes(sf));
  const v = parseBadgeFilter(value);
  return { with: v.with.filter(offered), without: v.without.filter(offered), unknown: v.unknown };
}

/** Everything the badge filter asks of a list of `surfaces`, in words. */
export function badgeFilterWords(value: string | undefined, surfaces: readonly BadgeSurface[]): string[] {
  const asked = offeredBadgeFilter(value, surfaces);
  return [
    ...asked.with.map((c) => filterEntry(c).label),
    ...asked.without.map((c) => m.browse_badge_without({ badge: filterEntry(c).label })),
    ...asked.unknown,
  ];
}

/** What a list of `surfaces` sends for a `badges` filter value: the offered
 *  codes, and the unknown tokens too, for the server to refuse by name: dropped,
 *  they would list everything as if it matched. */
export function sentBadgeFilter(value: string | undefined, surfaces: readonly BadgeSurface[]): string {
  return formatBadgeFilter(offeredBadgeFilter(value, surfaces));
}

/** The filter value after a click on `code`: not asked → with → without → not
 *  asked. Every other token stays. */
export function cycleBadgeFilter(value: string | undefined, code: FilterCode): string {
  const v = parseBadgeFilter(value);
  const [has, not] = [v.with.includes(code), v.without.includes(code)];
  const rest = { ...v, with: v.with.filter((c) => c !== code), without: v.without.filter((c) => c !== code) };
  if (not) return formatBadgeFilter(rest);
  return formatBadgeFilter(has ? { ...rest, without: [...rest.without, code] } : { ...rest, with: [...rest.with, code] });
}

/** A guardrail badge that only a personal-information check can have raised. */
function isPersonalInformation(b: AuditBadge): boolean {
  if (b.code === 'guardrail') return b.categories.every((c) => c === 'pii');
  return b.code === 'guardrail_error' && b.reason.startsWith('pii_');
}

/** Collapse badges to one per code, preserving first-seen order. Several audit
 *  badges legitimately repeat on a single row — e.g. one `tool_blocked` per
 *  blocked call — but the chips are at-a-glance indicators and the
 *  keyed `{#each … (badge.code)}` renders require unique keys, so a repeated code
 *  would throw `each_key_duplicate` and blank the whole list. Render each distinct
 *  code once here; the full per-instance breakdown lives in the kind-specific
 *  detail body. For `agent_alert` the representative kept is the highest-severity
 *  instance (by `level`), so the collapsed chip's tooltip names the worst alert.
 *  An MCP call can carry one guardrail badge for its arguments and one for the
 *  server's answer: the answer's is kept, since the arguments' has a banner of its
 *  own in the detail and the answer's has only the chip. */
export function dedupeBadgesByCode(badges: readonly AuditBadge[] | null | undefined): AuditBadge[] {
  const order: AuditBadge['code'][] = [];
  const repr = new Map<AuditBadge['code'], AuditBadge>();
  for (const b of badges ?? []) {
    const existing = repr.get(b.code);
    if (!existing) {
      order.push(b.code);
      repr.set(b.code, b);
      continue;
    }
    // Every code not named here keeps first-seen (its repeated instances are
    // equivalent for the collapsed chip).
    if (b.code === 'agent_alert' && existing.code === 'agent_alert') {
      const better = (AGENT_ALERT_LEVEL_RANK[b.level] ?? 0) > (AGENT_ALERT_LEVEL_RANK[existing.level] ?? 0);
      if (better) repr.set(b.code, b);
    } else if (isPersonalInformation(existing) && !isPersonalInformation(b)) {
      repr.set(b.code, b);
    }
  }
  return order.map((c) => repr.get(c) as AuditBadge);
}

/** Badge codes that state a fact about the SESSION rather than the individual
 *  request. The `/audit` feed adds the session's alert to each of its rows, so
 *  the row-oriented feed — which has no session column — can surface it; a
 *  view that already renders the session-level signal in its own right must
 *  not repeat the same fact once per turn. Append-only alongside the registry. */
const SESSION_SCOPED_BADGE_CODES: ReadonlySet<AuditBadge['code']> = new Set([
  'agent_alert',
  'session_alert',
]);

/** Drop the session-scoped badges from a row's list, leaving only what the
 *  pipeline established while serving that one request, and `unpriced`, which
 *  the missing cost says already. For the conversation renderer, whose page
 *  tells the session's alert itself. */
export function turnScopedBadges(badges: readonly AuditBadge[] | null | undefined): AuditBadge[] {
  return (badges ?? []).filter((b) => b.code !== 'unpriced' && !SESSION_SCOPED_BADGE_CODES.has(b.code));
}

/** What `finding` says of a row already, with its place, in "What was found". */
const FOUND_CODES: ReadonlySet<BadgeCode> = new Set([
  'guardrail',
  'tool_blocked',
  'tool_blocked_overflow',
  'tool_block_not_applied',
]);

/** The chips of a request's own page: what neither its cost line nor "What was
 *  found" says. A row with no finding (one from before they were recorded)
 *  keeps them all, and so does a page without that list (`listed`). `turn`: the
 *  request is a model's turn, not a call. */
export function detailBadges(
  row: { badges?: readonly AuditBadge[] | null; finding?: unknown },
  { listed, turn = false }: { listed: boolean; turn?: boolean },
): AuditBadge[] {
  // A tool a rule took out of a model's request was called by nobody: no
  // finding (`Signal::of_badges`), so only its chip says it.
  const onlyRemoved = (b: AuditBadge) => turn && b.code !== 'guardrail' && 'phase' in b && b.phase === 'request';
  const said = (b: AuditBadge) => b.code === 'unpriced' || (listed && !!row.finding && FOUND_CODES.has(b.code) && !onlyRemoved(b));
  return dedupeBadgesByCode((row.badges ?? []).filter((b) => !said(b)));
}

/** Why a text was not read, and what became of it. */
function guardrailErrorText(reason: string): string {
  switch (reason) {
    // Personal information is looked for in the gateway: it asks nobody, and what it did not read passes.
    case 'pii_incomplete':
      return m.guardrail_error_pii_incomplete();
    case 'pii_unfinished':
      return m.guardrail_error_pii_unfinished();
    default:
      return `${(UNREAD.get(reason) ?? m.guardrail_error_no_answer)({ reason })} ${m.guardrail_error_decided()}`;
  }
}

/** Why a detector did not read a text; any other reason: it gave no answer. */
const UNREAD = new Map<string, (inputs: { reason: string }) => string>([
  // No failure of the detector: it reads the same every time (a limit, no readable text, a cut stream).
  ['incomplete_scan', m.guardrail_error_incomplete_scan],
  ['refused', m.guardrail_error_refused],
  // What fits depends on what else was read with it.
  ['round_budget', m.guardrail_error_round_budget],
  ['credential', m.guardrail_error_credential],
  ['credential_refused', m.guardrail_error_credential_refused],
  ['settings', m.guardrail_error_settings],
]);

/** A text and the names it is about, when there are any: "2 tool calls: a, b". */
function listed(text: string, names: readonly string[]): string {
  return names.length > 0 ? m.text_with_names({ text, names: names.join(', ') }) : text;
}

function toolCalls(b: { count: number; names: readonly string[] }): string {
  return listed(b.count === 1 ? m.badge_tip_calls_one() : m.badge_tip_calls_other({ count: formatNumber(b.count) }), b.names);
}

function categoryNames(categories: readonly string[]): string {
  return categories.map((c) => GUARDRAIL_CATEGORY_LABELS[c] ?? c).join(', ');
}

const ALERT_LEVELS: Record<components['schemas']['AlertLevel'], () => string> = {
  major: m.badge_alert_level_major,
  minor: m.badge_alert_level_minor,
  info: m.badge_alert_level_info,
};

function alertLevel(level: components['schemas']['AlertLevel']): string {
  return ALERT_LEVELS[level]?.() ?? level;
}

// Authoritative list lives in `crates/streamscope-proxy/src/mcp/jsonrpc.rs`
// — keep this map in sync with the constants there.
const RPC_ERRORS = new Map<number, () => string>([
  [-32001, m.rpc_error_route_not_found],
  [-32002, m.rpc_error_resource_not_found],
  [-32003, m.rpc_error_upstream],
  [-32004, m.rpc_error_tool_not_found],
  [-32401, m.rpc_error_auth_required],
  [-32403, m.rpc_error_scope],
  [-32429, m.rpc_error_rate_limited],
  [-32500, m.rpc_error_upstream_credential],
  [-32501, m.rpc_error_user_credential_missing],
  [-32502, m.rpc_error_user_credential_expired],
  [-32503, m.rpc_error_oauth_refresh],
  [-32504, m.rpc_error_oauth_client],
  [-32505, m.rpc_error_ssrf],
  [-32506, m.rpc_error_blocked],
  [-32507, m.rpc_error_session_lost],
  [-32508, m.rpc_error_upstream_config],
  [-32509, m.rpc_error_upstream_input],
  [-32600, m.rpc_error_invalid_request],
  [-32601, m.rpc_error_method_not_found],
  [-32602, m.rpc_error_invalid_params],
  [-32603, m.rpc_error_internal],
  [-32700, m.rpc_error_parse],
]);

/** Why an answer was not stored in the cache. */
const STORE_SKIPPED = new Map<string, () => string>([
  ['tool_calls', m.cache_skip_tool_calls],
  ['generated_media', m.cache_skip_generated_media],
  ['citations', m.cache_skip_citations],
  ['refusal', m.cache_skip_refusal],
  ['error_status', m.cache_skip_error_status],
  ['incomplete_response', m.cache_skip_incomplete],
  ['paused_turn', m.cache_skip_paused],
  ['several_calls', m.cache_skip_several_calls],
  ['zero_completion', m.cache_skip_zero_completion],
  ['empty_response', m.cache_skip_empty],
  ['unrenderable_response', m.cache_skip_unrenderable],
  ['multi_choice', m.cache_skip_multi_choice],
  ['entry_too_large', m.cache_skip_entry_too_large],
  ['cache_full', m.cache_skip_full],
  ['client_bypass', m.cache_skip_client_bypass],
]);

/** Why two prompts could not be compared by meaning. */
const SEMANTIC_SKIPPED = new Map<string, () => string>([
  ['no_embedding_alias', m.cache_semantic_no_alias],
  ['embedding_alias_unresolved', m.cache_semantic_unresolved],
  ['embedding_failed', m.cache_semantic_failed],
  ['embedding_timeout', m.cache_semantic_timeout],
]);

type LimitBucket = Extract<AuditBadge, { code: 'over_limit_admitted' }>['bucket'];
const LIMIT_OF: Record<LimitBucket, () => string> = {
  organisation: m.badge_limit_of_organisation,
  workspace: m.badge_limit_of_workspace,
  member: m.badge_limit_of_member,
  key: m.badge_limit_of_key,
};

type LoopAction = Exclude<Extract<AuditBadge, { code: 'tool_loop' }>['action'], 'detected'>;
const LOOP_DID: Record<LoopAction, () => string> = {
  nudged: m.badge_loop_nudged,
  stopped: m.badge_loop_stopped,
  stop_skipped: m.badge_loop_stop_skipped,
};
/** What the gateway would have done, had it acted. */
const LOOP_WOULD: Partial<Record<string, () => string>> = {
  nudged: m.badge_loop_would_nudge,
  stopped: m.badge_loop_would_stop,
  stop_skipped: m.badge_loop_would_skip,
};

export const BADGE_REGISTRY: Record<AuditBadge['code'], BadgeRegistryEntry> = {
  modified: {
    get label() {
      return m.badge_label_modified();
    },
    help: () => m.badge_help_modified(),
    family: 'policy',
    surfaces: ['llm', 'mcp', 'a2a'],
    tooltip: (_b, ctx) => {
      const names = ctx?.modifyingTransforms ?? [];
      return names.length === 0 ? m.badge_tip_modified() : m.badge_tip_modified_by({ names: names.join(', ') });
    },
    classes: 'bg-(--success-bg) text-(--success-text) border border-(--success-border)',
    iconName: 'pencil',
  },
  modified_not_applied: {
    get label() {
      return m.badge_label_modified_not_applied();
    },
    help: () => m.badge_help_modified_not_applied(),
    family: 'policy',
    surfaces: ['llm', 'mcp', 'a2a'],
    tooltip: () => m.badge_tip_modified_not_applied(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'pencil',
  },
  compressed: {
    get label() {
      return m.badge_label_compressed();
    },
    help: () => m.badge_help_compressed(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (_b, ctx) => {
      const mc = ctx?.messageCount;
      if (mc && mc.before !== mc.after) {
        return m.badge_tip_compressed_count({ before: formatNumber(mc.before), after: formatNumber(mc.after) });
      }
      return m.badge_tip_compressed();
    },
    classes: 'bg-(--warning)/10 text-(--warning) border border-(--warning)',
    iconName: 'arrowDown',
  },
  refusal: {
    get label() {
      return m.badge_label_refusal();
    },
    help: () => m.badge_help_refusal(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_refusal(),
    classes: 'bg-(--warning)/10 text-(--warning) border border-(--warning)',
    iconName: 'shield',
  },
  json_healed: {
    get label() {
      return m.badge_label_json_healed();
    },
    help: () => m.badge_help_json_healed(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_json_healed(),
    classes: 'bg-(--success)/10 text-(--success) border border-(--success)',
    iconName: 'checkCircle',
  },
  tool_blocked: {
    get label() {
      return m.badge_label_tool_blocked();
    },
    help: () => m.badge_help_tool_blocked(),
    family: 'policy',
    surfaces: ['llm', 'mcp', 'a2a'],
    tooltip: (b) => {
      if (b.code !== 'tool_blocked') return '';
      const calls = toolCalls(b);
      return b.phase === 'request' ? m.badge_tip_tool_blocked_request({ calls }) : m.badge_tip_tool_blocked_response({ calls });
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'policy',
  },
  tool_block_not_applied: {
    get label() {
      return m.badge_label_tool_block_not_applied();
    },
    help: () => m.badge_help_tool_block_not_applied(),
    family: 'policy',
    surfaces: ['llm', 'mcp', 'a2a'],
    tooltip: (b) => {
      if (b.code !== 'tool_block_not_applied') return '';
      const calls = toolCalls(b);
      return b.phase === 'request' ? m.badge_tip_would_block_request({ calls }) : m.badge_tip_would_block_response({ calls });
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'policy',
  },
  tool_blocked_overflow: {
    get label() {
      return m.badge_label_tool_blocked_overflow();
    },
    help: () => m.badge_help_tool_blocked_overflow(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'tool_blocked_overflow') return '';
      return m.badge_tip_tool_overflow({ calls: toolCalls(b) });
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  block_overflow: {
    get label() {
      return m.badge_label_block_overflow();
    },
    help: () => m.badge_help_block_overflow(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'block_overflow') return '';
      const count = formatNumber(b.count);
      if (b.kind === 'text') return b.count === 1 ? m.badge_tip_text_overflow_one() : m.badge_tip_text_overflow_other({ count });
      return b.count === 1 ? m.badge_tip_thinking_overflow_one() : m.badge_tip_thinking_overflow_other({ count });
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  script_error: {
    get label() {
      return m.badge_label_script_error();
    },
    help: () => m.badge_help_script_error(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'script_error') return '';
      const count = formatNumber(b.count);
      const one = b.count === 1;
      const failed =
        b.phase === 'request'
          ? one ? m.badge_tip_script_request_one() : m.badge_tip_script_request_other({ count })
          : one ? m.badge_tip_script_response_one() : m.badge_tip_script_response_other({ count });
      return listed(failed, b.programs);
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  protocol_translated: {
    get label() {
      return m.badge_label_protocol_translated();
    },
    help: () => m.badge_help_protocol_translated(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'protocol_translated') return '';
      const base = m.badge_tip_protocol({ from: prettyProtocol(b.from), to: prettyProtocol(b.to) });
      const dropped = b.not_carried ?? [];
      return dropped.length ? `${base}. ${m.badge_tip_not_carried({ parts: dropped.join('; ') })}` : base;
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'arrowsLR',
  },
  upstream_adapted: {
    get label() {
      return m.badge_label_upstream_adapted();
    },
    help: () => m.badge_help_upstream_adapted(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'upstream_adapted') return '';
      const api =
        b.dialect === 'mistral' ? 'Mistral' : b.dialect === 'anthropic' ? 'Anthropic' : m.badge_tip_adapted_compatible();
      const parts = [m.badge_tip_adapted({ api })];
      const adapted = b.adapted ?? [];
      const dropped = b.not_carried ?? [];
      if (adapted.length) parts.push(m.badge_tip_rewritten({ parts: adapted.join('; ') }));
      if (dropped.length) parts.push(m.badge_tip_not_carried({ parts: dropped.join('; ') }));
      return parts.join('. ');
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'arrowsLR',
  },
  capability_rerouted: {
    get label() {
      return m.badge_label_capability_rerouted();
    },
    help: () => m.badge_help_capability_rerouted(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'capability_rerouted') return '';
      return m.badge_tip_rerouted({ model: b.from, reason: b.reason });
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'compass',
  },
  catchall: {
    get label() {
      return m.badge_label_catchall();
    },
    help: () => m.badge_help_catchall(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (_b, ctx) => {
      const c = ctx?.catchall;
      if (c && (c.method || c.path)) {
        return m.badge_tip_catchall_path({ method: c.method ?? '?', path: c.path ?? '?' });
      }
      return m.badge_tip_catchall();
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'compass',
  },
  sanitized_tool_names: {
    get label() {
      return m.badge_label_sanitized_tool_names();
    },
    help: () => m.badge_help_sanitized_tool_names(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'sanitized_tool_names') return '';
      return b.count === 1 ? m.badge_tip_names_one() : m.badge_tip_names_other({ count: formatNumber(b.count) });
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'broom',
  },
  response_sanitized_tool_names: {
    get label() {
      return m.badge_label_response_sanitized_tool_names();
    },
    help: () => m.badge_help_response_sanitized_tool_names(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'response_sanitized_tool_names') return '';
      return b.count === 1 ? m.badge_tip_response_names_one() : m.badge_tip_response_names_other({ count: formatNumber(b.count) });
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'broom',
  },
  agent_alert: {
    get label() {
      return m.badge_label_agent_alert();
    },
    help: () => m.badge_help_agent_alert(),
    family: 'alert',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'agent_alert') return '';
      return m.badge_tip_agent_alert({ expert: b.axis, level: alertLevel(b.level) });
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'bell',
  },
  session_alert: {
    get label() {
      return m.badge_label_session_alert();
    },
    help: () => m.badge_help_session_alert(),
    family: 'alert',
    surfaces: ['llm', 'mcp', 'web', 'a2a'],
    tooltip: (b) => {
      if (b.code !== 'session_alert') return '';
      // The session's most severe level and every expert that raised an alert
      // on it; the per-expert breakdown is in the session detail.
      return m.badge_tip_session_alert({ level: alertLevel(b.level), experts: b.experts.join(', ') });
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'bell',
  },
  // MCP-specific signals. Both share the operator-attention treatment so
  // they show up alongside `tool_blocked` etc. with the same visual weight.
  mcp_rpc_error: {
    get label() {
      return m.badge_label_mcp_rpc_error();
    },
    help: () => m.badge_help_mcp_rpc_error(),
    family: 'mcp',
    surfaces: ['mcp'],
    tooltip: (b) => {
      if (b.code !== 'mcp_rpc_error') return '';
      // Recorded only: the tool ran and its result said it failed
      // (`isError`), which the client received as a result, not an error.
      if (b.rpc_code === -32510) return m.badge_tip_rpc_tool_failed();
      const meaning = RPC_ERRORS.get(b.rpc_code)?.() ?? m.rpc_error_code({ code: b.rpc_code });
      return m.badge_tip_rpc({ code: b.rpc_code, meaning });
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  mcp_legacy_sse: {
    get label() {
      return m.badge_label_mcp_legacy_sse();
    },
    help: () => m.badge_help_mcp_legacy_sse(),
    family: 'mcp',
    surfaces: ['mcp'],
    tooltip: () => m.badge_tip_legacy_sse(),
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'arrowsLR',
  },
  mcp_sampling_intercepted: {
    get label() {
      return m.badge_label_mcp_sampling_intercepted();
    },
    help: () => m.badge_help_mcp_sampling_intercepted(),
    family: 'mcp',
    surfaces: ['mcp'],
    tooltip: () => m.badge_tip_sampling_intercepted(),
    classes: 'bg-(--accent)/15 text-(--accent) border border-(--accent)',
    iconName: 'shield',
  },
  tool_asked: {
    get label() {
      return m.badge_label_tool_asked();
    },
    chip: (b) => (b.code === 'tool_asked' ? askOutcomeChip(b.outcome) : ''),
    help: () => m.badge_help_tool_asked(),
    family: 'policy',
    surfaces: ['mcp'],
    tooltip: (b) => (b.code === 'tool_asked' ? askOutcomeLabel(b.outcome) : ''),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'user',
  },
  mcp_tool_search: {
    get label() {
      return m.badge_label_mcp_tool_search();
    },
    help: () => m.badge_help_mcp_tool_search(),
    family: 'mcp',
    surfaces: ['mcp'],
    tooltip: () => m.badge_tip_tool_search(),
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'search',
  },
  llm_synthetic_sampling: {
    get label() {
      return m.badge_label_llm_synthetic_sampling();
    },
    help: () => m.badge_help_llm_synthetic_sampling(),
    family: 'mcp',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_synthetic_sampling(),
    classes: 'bg-(--accent)/15 text-(--accent) border border-(--accent)',
    iconName: 'shield',
  },
  // Web-search signals — emitted by the built-in `/mcp/web` virtual server
  // and (when enabled) the cross-protocol substitution loop.
  web_blocked: {
    get label() {
      return m.badge_label_web_blocked();
    },
    help: () => m.badge_help_web_blocked(),
    family: 'web',
    surfaces: ['mcp', 'web'],
    tooltip: () => m.badge_tip_web_blocked(),
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'policy',
  },
  web_url_filtered: {
    get label() {
      return m.badge_label_web_url_filtered();
    },
    help: () => m.badge_help_web_url_filtered(),
    family: 'web',
    surfaces: ['web'],
    tooltip: (b) => {
      if (b.code !== 'web_url_filtered') return '';
      return b.count === 1 ? m.badge_tip_url_filtered_one() : m.badge_tip_url_filtered_other({ count: formatNumber(b.count) });
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'shield',
  },
  web_all_results_filtered: {
    get label() {
      return m.badge_label_web_all_results_filtered();
    },
    help: () => m.badge_help_web_all_results_filtered(),
    family: 'web',
    surfaces: ['web'],
    tooltip: () => m.badge_tip_web_all_filtered(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'shield',
  },
  web_rate_limited: {
    get label() {
      return m.badge_label_web_rate_limited();
    },
    help: () => m.badge_help_web_rate_limited(),
    family: 'web',
    surfaces: ['web'],
    tooltip: () => m.badge_tip_web_rate_limited(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_content_stripped: {
    get label() {
      return m.badge_label_web_content_stripped();
    },
    help: () => m.badge_help_web_content_stripped(),
    family: 'web',
    surfaces: ['web'],
    tooltip: (b) => {
      if (b.code !== 'web_content_stripped') return '';
      const reason =
        b.reason === 'oversized' ? m.badge_web_stripped_oversized() : b.reason === 'fetch_memory' ? m.badge_web_stripped_memory() : b.reason;
      return m.badge_tip_web_stripped({ reason });
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'broom',
  },
  record_stripped: {
    get label() {
      return m.badge_label_record_stripped();
    },
    help: () => m.badge_help_record_stripped(),
    family: 'record',
    surfaces: ['llm', 'mcp', 'web', 'a2a'],
    tooltip: (b) => {
      if (b.code !== 'record_stripped') return '';
      return b.reason === 'too_deep' ? m.badge_tip_record_too_deep() : m.badge_tip_record_too_large();
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'broom',
  },
  content_unavailable: {
    get label() {
      return m.badge_label_content_unavailable();
    },
    help: () => m.badge_help_content_unavailable(),
    family: 'record',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_content_unavailable(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_ssrf_refused: {
    get label() {
      return m.badge_label_web_ssrf_refused();
    },
    help: () => m.badge_help_web_ssrf_refused(),
    family: 'web',
    surfaces: ['web'],
    tooltip: () => m.badge_tip_ssrf(),
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'shield',
  },
  web_scheme_refused: {
    get label() {
      return m.badge_label_web_scheme_refused();
    },
    help: () => m.badge_help_web_scheme_refused(),
    family: 'web',
    surfaces: ['web'],
    tooltip: () => m.badge_tip_scheme(),
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'shield',
  },
  web_substituted_server: {
    get label() {
      return m.badge_label_web_substituted_server();
    },
    help: () => m.badge_help_web_substituted_server(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_substituted_server') return '';
      const base = m.badge_tip_substituted_server({ tool: b.server_type });
      // Absent on a row with none, and on rows written before it was recorded.
      const notApplied = b.not_honoured ?? [];
      return notApplied.length > 0
        ? `${base}. ${m.badge_tip_substituted_not_applied({ settings: notApplied.join(', ') })}`
        : base;
    },
    classes: 'bg-(--accent)/15 text-(--accent) border border-(--accent)',
    iconName: 'arrowsLR',
  },
  web_substituted_client: {
    get label() {
      return m.badge_label_web_substituted_client();
    },
    help: () => m.badge_help_web_substituted_client(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_substituted_client') return '';
      return m.badge_tip_substituted_client({ tool: b.client_label });
    },
    classes: 'bg-(--accent)/15 text-(--accent) border border-(--accent)',
    iconName: 'arrowsLR',
  },
  web_substitution_max_iter: {
    get label() {
      return m.badge_label_web_substitution_max_iter();
    },
    help: () => m.badge_help_web_substitution_max_iter(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_max_iter(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_tool_error: {
    get label() {
      return m.badge_label_web_substitution_tool_error();
    },
    help: () => m.badge_help_web_substitution_tool_error(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_error(),
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  web_substitution_truncated_stream: {
    get label() {
      return m.badge_label_web_substitution_truncated_stream();
    },
    help: () => m.badge_help_web_substitution_truncated_stream(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_truncated(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_mixed_pending: {
    get label() {
      return m.badge_label_web_substitution_mixed_pending();
    },
    help: () => m.badge_help_web_substitution_mixed_pending(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_mixed(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_mixed_pending_spliced: {
    get label() {
      return m.badge_label_web_substitution_mixed_pending_spliced();
    },
    help: () => m.badge_help_web_substitution_mixed_pending_spliced(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_substitution_mixed_pending_spliced') return '';
      return b.count === 1 ? m.badge_tip_sub_spliced_one() : m.badge_tip_sub_spliced_other({ count: formatNumber(b.count) });
    },
    classes: 'bg-(--success-bg) text-(--success-text) border border-(--success-border)',
    iconName: 'alert',
  },
  web_substitution_mixed_pending_splice_failed: {
    get label() {
      return m.badge_label_web_substitution_mixed_pending_splice_failed();
    },
    help: () => m.badge_help_web_substitution_mixed_pending_splice_failed(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_substitution_mixed_pending_splice_failed') return '';
      return b.count === 1 ? m.badge_tip_sub_splice_failed_one() : m.badge_tip_sub_splice_failed_other({ count: formatNumber(b.count) });
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  web_replay_folded: {
    get label() {
      return m.badge_label_web_replay_folded();
    },
    help: () => m.badge_help_web_replay_folded(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_replay_folded') return '';
      return b.count === 1 ? m.badge_tip_replay_folded_one() : m.badge_tip_replay_folded_other({ count: formatNumber(b.count) });
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_withheld: {
    get label() {
      return m.badge_label_web_substitution_withheld();
    },
    help: () => m.badge_help_web_substitution_withheld(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_withheld(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_forward_failed: {
    get label() {
      return m.badge_label_web_substitution_forward_failed();
    },
    help: () => m.badge_help_web_substitution_forward_failed(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_forward_failed(),
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  web_substitution_serialize_failed: {
    get label() {
      return m.badge_label_web_substitution_serialize_failed();
    },
    help: () => m.badge_help_web_substitution_serialize_failed(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_serialize_failed(),
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  web_substitution_non_streaming: {
    get label() {
      return m.badge_label_web_substitution_non_streaming();
    },
    help: () => m.badge_help_web_substitution_non_streaming(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_non_streaming(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_history_cap: {
    get label() {
      return m.badge_label_web_substitution_history_cap();
    },
    help: () => m.badge_help_web_substitution_history_cap(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_history_cap(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_cancelled: {
    get label() {
      return m.badge_label_web_substitution_cancelled();
    },
    help: () => m.badge_help_web_substitution_cancelled(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_sub_cancelled(),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  // What a detector of the guardrail found while the request passed.
  guardrail: {
    get label() {
      return m.badge_label_guardrail();
    },
    help: () => m.badge_help_guardrail(),
    family: 'guardrail',
    // Not in the filter: what the guardrail found is the row's finding (`Found`).
    surfaces: [],
    tooltip: (b) => {
      if (b.code !== 'guardrail') return '';
      if (isPersonalInformation(b)) {
        return b.action === 'block' ? m.badge_tip_pii_blocked() : m.badge_tip_pii_flagged();
      }
      const categories = categoryNames(b.categories);
      return b.action === 'block' ? m.badge_tip_guardrail_blocked({ categories }) : m.badge_tip_guardrail_flagged({ categories });
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'shield',
  },
  cache_hit: {
    get label() {
      return m.badge_label_cache_hit();
    },
    help: () => m.badge_help_cache_hit(),
    family: 'cache',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'cache_hit') return '';
      const said = [m.badge_tip_cache_hit()];
      if (b.avoided_cost > 0) said.push(m.badge_tip_cache_saved({ amount: formatCost(b.avoided_cost) }));
      if (b.similarity != null) said.push(m.badge_tip_cache_similarity({ share: formatPercent(b.similarity * 100) }));
      said.push(m.badge_tip_cache_age({ age: formatCacheAge(b.age_seconds) }));
      return said.join(' ');
    },
    classes: 'bg-(--tag-teal-bg) text-(--tag-teal-text) border border-(--success)/30',
    iconName: 'bolt',
  },
  cache_observe_hit: {
    get label() {
      return m.badge_label_cache_observe_hit();
    },
    help: () => m.badge_help_cache_observe_hit(),
    family: 'cache',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'cache_observe_hit') return '';
      const age = formatCacheAge(b.age_seconds);
      return b.similarity != null
        ? m.badge_tip_cache_observe_similarity({ age, share: formatPercent(b.similarity * 100) })
        : m.badge_tip_cache_observe({ age });
    },
    classes: 'bg-(--tag-blue-bg) text-(--tag-blue-text) border border-(--tag-blue-mark)/30',
    iconName: 'search',
  },
  cache_store_skipped: {
    get label() {
      return m.badge_label_cache_store_skipped();
    },
    help: () => m.badge_help_cache_store_skipped(),
    family: 'cache',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'cache_store_skipped') return '';
      return m.badge_tip_store_skipped({ why: STORE_SKIPPED.get(b.reason)?.() ?? b.reason });
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'info',
  },
  cache_semantic_skipped: {
    get label() {
      return m.badge_label_cache_semantic_skipped();
    },
    help: () => m.badge_help_cache_semantic_skipped(),
    family: 'cache',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'cache_semantic_skipped') return '';
      return m.badge_tip_semantic_skipped({ why: SEMANTIC_SKIPPED.get(b.reason)?.() ?? b.reason });
    },
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'alert',
  },
  queued: {
    get label() {
      return m.badge_label_queued();
    },
    help: () => m.badge_help_queued(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'queued') return '';
      return m.badge_tip_queued({ waited: formatDuration(b.wait_ms) });
    },
    classes: 'bg-(--tag-blue-bg) text-(--tag-blue-text) border border-(--accent)/30',
    iconName: 'clock',
  },
  spilled: {
    get label() {
      return m.badge_label_spilled();
    },
    help: () => m.badge_help_spilled(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_spilled(),
    classes: 'bg-(--tag-blue-bg) text-(--tag-blue-text) border border-(--accent)/30',
    iconName: 'refresh',
  },
  over_limit_admitted: {
    get label() {
      return m.badge_label_over_limit_admitted();
    },
    help: () => m.badge_help_over_limit_admitted(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'over_limit_admitted') return '';
      return m.badge_tip_over_limit({ whose: LIMIT_OF[b.bucket]() });
    },
    classes: 'bg-(--tag-blue-bg) text-(--tag-blue-text) border border-(--accent)/30',
    iconName: 'trendingUp',
  },
  unpriced: {
    get label() {
      return m.badge_label_unpriced();
    },
    help: () => m.badge_help_unpriced(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: () => m.badge_tip_unpriced(),
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'alert',
  },
  cost_estimated: {
    get label() {
      return m.badge_label_cost_estimated();
    },
    help: () => m.badge_help_cost_estimated(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: () => m.badge_help_cost_estimated(),
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'alert',
  },
  unattested: {
    get label() {
      return m.badge_label_unattested();
    },
    help: () => m.badge_help_unattested(),
    family: 'policy',
    // No longer recorded: `sandbox` says where a request was sent from.
    surfaces: [],
    tooltip: () => m.badge_help_unattested(),
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'sandboxOff',
  },
  tool_loop: {
    get label() {
      return m.badge_label_tool_loop();
    },
    help: () => m.badge_help_tool_loop(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'tool_loop') return '';
      const tools = b.tools.length ? ` (${b.tools.join(', ')})` : '';
      const times = (n: number) => {
        const count = formatNumber(n);
        return b.capped ? m.badge_loop_times_at_least({ count }) : m.badge_loop_times({ count });
      };
      const step = b.cycle_len > 1 ? m.badge_loop_cycle({ count: b.cycle_len }) : m.badge_loop_same_step();
      const what =
        b.streak >= 2
          ? m.badge_loop_same_results({ step, tools, times: times(b.streak) })
          : m.badge_loop_new_results({ tools, times: times(b.call_streak) });
      const tail = b.action === 'detected' ? (b.would ? LOOP_WOULD[b.would] : undefined) ?? m.badge_loop_recorded : LOOP_DID[b.action];
      return `${what} ${tail()}`;
    },
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'refresh',
  },
  guardrail_repeat: {
    get label() {
      return m.badge_label_guardrail_repeat();
    },
    help: () => m.badge_help_guardrail_repeat(),
    family: 'guardrail',
    surfaces: ['llm', 'mcp'],
    tooltip: (b) => {
      if (b.code !== 'guardrail_repeat') return '';
      const categories = categoryNames(b.categories);
      return b.described ? m.badge_tip_repeat_described({ categories }) : m.badge_tip_repeat({ categories });
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'shield',
  },
  guardrail_error: {
    get label() {
      return m.badge_label_guardrail_error();
    },
    help: () => m.badge_help_guardrail_error(),
    family: 'guardrail',
    surfaces: ['llm', 'web', 'a2a', 'mcp'],
    tooltip: (b) => {
      if (b.code !== 'guardrail_error') return '';
      const said = guardrailErrorText(b.reason);
      return b.withheld ? `${said} ${m.guardrail_error_withheld()}` : said;
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
};

/** Every choice of the badge filter, those of no list included. */
const FILTER_CODES: readonly FilterCode[] = ['sandbox', ...(Object.keys(BADGE_REGISTRY) as BadgeCode[])];
