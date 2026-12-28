// Audit-badge registry. Single source of truth for label/icon/color/tooltip
// per `AuditBadge` code. Extends with each new variant added to the enum
// in `streamscope_core::audit::AuditBadge` — codes are append-only.

import { askOutcomeChip, askOutcomeLabel } from '#lib/askOutcome.js';
import { formatCost } from './formatters';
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
  prompt_injection: 'prompt injection',
  jailbreak: 'jailbreak',
  pii: 'personal information',
  policy: 'a rule of your organization',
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
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`;
  return `${(seconds / 3600).toFixed(1)}h`;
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

/** What becomes of a text that a detector did not read. */
const DECIDED = 'In the profile, "If there is no answer" says if it passes.';

/** Why a text was not read, and what became of it. */
function guardrailErrorText(reason: string): string {
  switch (reason) {
    // No failure of the detector: it reads the same every time (a limit, no readable text, a cut stream).
    case 'incomplete_scan':
      return `A detector did not read all of the text: it is too long, has no readable text, or was only recorded in part. ${DECIDED}`;
    case 'refused':
      return `A classifier could not read a part of the text: the part is too long for it, or it had an error. It is read again with the next request. ${DECIDED}`;
    // What fits depends on what else was read with it.
    case 'round_budget':
      return `A classifier had no time left to read all of the text. It is read again with the next request. ${DECIDED}`;
    case 'credential':
      return `A hosted classifier has no credential that can be used. Enter it under Guardrail → Definitions. ${DECIDED}`;
    case 'credential_refused':
      return `A hosted classifier refused the credential (HTTP 401 or 403), or its quota is used up. Check it under Guardrail → Definitions. ${DECIDED}`;
    case 'settings':
      return `The saved settings of a classifier cannot be read. Save them again under Guardrail → Definitions. ${DECIDED}`;
    // Personal information is looked for in the gateway: it asks nobody, and what it did not read passes.
    case 'pii_incomplete':
      return 'The arguments of this tool call were too long or too deep to be read in full for personal information. The part that was not read was not checked, and the call was not refused for it.';
    case 'pii_unfinished':
      return 'The search for personal information did not finish. The text was not checked, and it was not withheld for it.';
    default:
      return `A detector gave no answer (${reason}). ${DECIDED}`;
  }
}

export const BADGE_REGISTRY: Record<AuditBadge['code'], BadgeRegistryEntry> = {
  modified: {
    label: 'Modified',
    help: () => m.badge_help_modified(),
    family: 'policy',
    surfaces: ['llm', 'mcp', 'a2a'],
    tooltip: (_b, ctx) => {
      const names = ctx?.modifyingTransforms ?? [];
      if (names.length === 0) {
        return 'Transforms modified the request or response (system prompt injection or content change)';
      }
      return `Modified by: ${names.join(', ')}`;
    },
    classes: 'bg-(--success-bg) text-(--success-text) border border-(--success-border)',
    iconName: 'pencil',
  },
  modified_not_applied: {
    label: 'Would change',
    help: () => m.badge_help_modified_not_applied(),
    family: 'policy',
    surfaces: ['llm', 'mcp', 'a2a'],
    tooltip: () =>
      'Policy produced a rewrite or a refusal that did not reach the wire — the tool policy observes, the submitting enforcement point is verdict-only, the analyzed answer had already reached the client, the block was a signed thinking block the provider requires back unchanged, a request script made an edit the request has no place for, or a script reshaping the conversation rebuilt a turn without content it could not see (an image, thinking, a signature)',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'pencil',
  },
  compressed: {
    label: 'Compressed',
    help: () => m.badge_help_compressed(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (_b, ctx) => {
      const mc = ctx?.messageCount;
      if (mc && mc.before !== mc.after) {
        return `Context compressed: ${mc.before} → ${mc.after} messages (new session baseline)`;
      }
      return 'Context-window compression engaged — turn was treated as a new session baseline';
    },
    classes: 'bg-(--warning)/10 text-(--warning) border border-(--warning)',
    iconName: 'arrowDown',
  },
  refusal: {
    label: 'Refusal',
    help: () => m.badge_help_refusal(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: () => 'The model refused: the answer is its refusal, not a reply',
    classes: 'bg-(--warning)/10 text-(--warning) border border-(--warning)',
    iconName: 'shield',
  },
  json_healed: {
    label: 'JSON Healed',
    help: () => m.badge_help_json_healed(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: () => 'Upstream returned malformed JSON; the gateway repaired it before forwarding',
    classes: 'bg-(--success)/10 text-(--success) border border-(--success)',
    iconName: 'checkCircle',
  },
  tool_blocked: {
    label: 'Tool Blocked',
    help: () => m.badge_help_tool_blocked(),
    family: 'policy',
    surfaces: ['llm', 'mcp', 'a2a'],
    tooltip: (b) => {
      if (b.code !== 'tool_blocked') return '';
      const phase = b.phase === 'request' ? 'Request' : 'Response';
      const list = b.names.length > 0 ? `: ${b.names.join(', ')}` : '';
      return `${phase}-phase tool policy blocked ${b.count} tool call(s)${list}`;
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'policy',
  },
  tool_block_not_applied: {
    label: 'Would block',
    help: () => m.badge_help_tool_block_not_applied(),
    family: 'policy',
    surfaces: ['llm', 'mcp', 'a2a'],
    tooltip: (b) => {
      if (b.code !== 'tool_block_not_applied') return '';
      const phase = b.phase === 'request' ? 'Request' : 'Response';
      const list = b.names.length > 0 ? `: ${b.names.join(', ')}` : '';
      return `${phase}-phase tool policy would have blocked ${b.count} tool call(s)${list}, and they were not stopped: the tool policy observes, the submitting enforcement point is verdict-only, or the analyzed answer had already reached the client`;
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'policy',
  },
  tool_blocked_overflow: {
    label: 'Tool Block Overflow',
    help: () => m.badge_help_tool_blocked_overflow(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'tool_blocked_overflow') return '';
      const list = b.names.length > 0 ? `: ${b.names.join(', ')}` : '';
      return `Tool block exceeded the analysis window — fail-closed dropped ${b.count} call(s)${list}`;
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  block_overflow: {
    label: 'Block Overflow',
    help: () => m.badge_help_block_overflow(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'block_overflow') return '';
      return `${b.kind === 'text' ? 'Text' : 'Thinking'} block exceeded the buffered-event cap — ${b.count} block(s) dropped (fail-closed)`;
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  script_error: {
    label: 'Script Error',
    help: () => m.badge_help_script_error(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'script_error') return '';
      const phase = b.phase === 'request' ? 'request' : 'response';
      const progs = b.programs.length > 0 ? `: ${b.programs.join(', ')}` : '';
      return `${b.count} ${phase}-phase script(s) failed in fail-closed mode${progs}`;
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  protocol_translated: {
    label: 'Protocol Translated',
    help: () => m.badge_help_protocol_translated(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'protocol_translated') return '';
      const base = `Cross-protocol translation: ${prettyProtocol(b.from)} → ${prettyProtocol(b.to)}`;
      const dropped = b.not_carried ?? [];
      return dropped.length ? `${base}. Not carried to the upstream: ${dropped.join('; ')}` : base;
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'arrowsLR',
  },
  upstream_adapted: {
    label: 'Adapted to upstream',
    help: () => m.badge_help_upstream_adapted(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'upstream_adapted') return '';
      const api =
        b.dialect === 'mistral' ? 'Mistral' : b.dialect === 'anthropic' ? 'Anthropic' : 'OpenAI-compatible';
      const parts = [`The request was adapted to the ${api} API`];
      const adapted = b.adapted ?? [];
      const dropped = b.not_carried ?? [];
      if (adapted.length) parts.push(`Rewritten: ${adapted.join('; ')}`);
      if (dropped.length) parts.push(`Not carried to the upstream: ${dropped.join('; ')}`);
      return parts.join('. ');
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'arrowsLR',
  },
  capability_rerouted: {
    label: 'Rerouted',
    help: () => m.badge_help_capability_rerouted(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'capability_rerouted') return '';
      return `${b.from} cannot serve this request — ${b.reason} The gateway forwarded it to the next model on this alias that can.`;
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'compass',
  },
  catchall: {
    label: 'Catchall',
    help: () => m.badge_help_catchall(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (_b, ctx) => {
      const c = ctx?.catchall;
      if (c && (c.method || c.path)) {
        const m = c.method ?? '?';
        const p = c.path ?? '?';
        return `Catch-all: ${m} ${p}`;
      }
      return 'Hit the catch-all proxy — request path did not match a dedicated handler';
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'compass',
  },
  sanitized_tool_names: {
    label: 'Tool Names Sanitized',
    help: () => m.badge_help_sanitized_tool_names(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'sanitized_tool_names') return '';
      return `${b.count} tool name(s) rewritten before forwarding upstream`;
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'broom',
  },
  response_sanitized_tool_names: {
    label: 'Response Tool Names Sanitized',
    help: () => m.badge_help_response_sanitized_tool_names(),
    family: 'translation',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'response_sanitized_tool_names') return '';
      return `${b.count} tool name(s) emitted by the model rewritten before delivery to the client (see transform_diff.injection_blocks for the original→sanitized mapping)`;
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'broom',
  },
  agent_alert: {
    label: 'Agent Alert',
    help: () => m.badge_help_agent_alert(),
    family: 'alert',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'agent_alert') return '';
      return `Agent expert "${b.axis}" raised a ${b.level} alert`;
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'bell',
  },
  session_alert: {
    label: 'Session Alert',
    help: () => m.badge_help_session_alert(),
    family: 'alert',
    surfaces: ['llm', 'mcp', 'web', 'a2a'],
    tooltip: (b) => {
      if (b.code !== 'session_alert') return '';
      // The session's most severe level and every expert that raised an alert
      // on it; the per-expert breakdown is in the session detail.
      return `Session alert (${b.level}, the most severe) raised by ${b.experts.join(', ')} — open the session for the per-expert breakdown`;
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'bell',
  },
  // MCP-specific signals. Both share the operator-attention treatment so
  // they show up alongside `tool_blocked` etc. with the same visual weight.
  mcp_rpc_error: {
    label: 'RPC Error',
    help: () => m.badge_help_mcp_rpc_error(),
    family: 'mcp',
    surfaces: ['mcp'],
    tooltip: (b) => {
      if (b.code !== 'mcp_rpc_error') return '';
      // Authoritative list lives in `crates/streamscope-proxy/src/mcp/jsonrpc.rs`
      // — keep this map in sync with the constants there.
      const codeMap: Record<number, string> = {
        [-32001]: 'route not found',
        [-32002]: 'resource not found',
        [-32003]: 'upstream error',
        [-32004]: 'tool not found',
        [-32401]: 'auth required',
        [-32403]: 'insufficient scope',
        [-32429]: 'rate limited',
        [-32500]: 'upstream credential unavailable',
        [-32501]: 'user credential missing',
        [-32502]: 'user credential expired',
        [-32503]: 'user oauth refresh failed',
        [-32504]: 'oauth client not configured',
        [-32505]: 'ssrf refused',
        [-32506]: 'blocked by a tool rule or by the guardrail',
        [-32507]: 'upstream session lost',
        [-32508]: 'upstream configuration unsupported',
        [-32509]: 'upstream input unsupported',
        [-32600]: 'invalid request',
        [-32601]: 'method not found',
        [-32602]: 'invalid params',
        [-32603]: 'internal error',
        [-32700]: 'parse error',
      };
      // Recorded only: the tool ran and its result said it failed
      // (`isError`), which the client received as a result, not an error.
      if (b.rpc_code === -32510) return 'The tool reported an error in its result (isError)';
      const label = codeMap[b.rpc_code] ?? `code ${b.rpc_code}`;
      return `JSON-RPC error ${b.rpc_code} — ${label}`;
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  mcp_legacy_sse: {
    label: 'Legacy SSE',
    help: () => m.badge_help_mcp_legacy_sse(),
    family: 'mcp',
    surfaces: ['mcp'],
    tooltip: () =>
      'Upstream is using the legacy text/event-stream GET transport — has not migrated to Streamable HTTP (MCP spec 2025-03-26+)',
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'arrowsLR',
  },
  mcp_sampling_intercepted: {
    label: 'Sampling Intercepted',
    help: () => m.badge_help_mcp_sampling_intercepted(),
    family: 'mcp',
    surfaces: ['mcp'],
    tooltip: () =>
      'Upstream sampling/createMessage was answered by the gateway via the LLM pipeline (auth, budgets, audit, transforms) instead of being forwarded to the agent',
    classes: 'bg-(--accent)/15 text-(--accent) border border-(--accent)',
    iconName: 'shield',
  },
  tool_asked: {
    label: 'Ask rule',
    chip: (b) => (b.code === 'tool_asked' ? askOutcomeChip(b.outcome) : ''),
    help: () => m.badge_help_tool_asked(),
    family: 'policy',
    surfaces: ['mcp'],
    tooltip: (b) => (b.code === 'tool_asked' ? askOutcomeLabel(b.outcome) : ''),
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'user',
  },
  mcp_tool_search: {
    label: 'Via search',
    help: () => m.badge_help_mcp_tool_search(),
    family: 'mcp',
    surfaces: ['mcp'],
    tooltip: () => "Found and called through the workspace's shared MCP connection (search, then call)",
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'search',
  },
  llm_synthetic_sampling: {
    label: 'Synthetic Sampling',
    help: () => m.badge_help_llm_synthetic_sampling(),
    family: 'mcp',
    surfaces: ['llm'],
    tooltip: () =>
      'LLM call synthesized by the gateway in response to an MCP sampling/createMessage interception (not initiated by an upstream client)',
    classes: 'bg-(--accent)/15 text-(--accent) border border-(--accent)',
    iconName: 'shield',
  },
  // Web-search signals — emitted by the built-in `/mcp/web` virtual server
  // and (when enabled) the cross-protocol substitution loop.
  web_blocked: {
    label: 'Web Blocked',
    help: () => m.badge_help_web_blocked(),
    family: 'web',
    surfaces: ['mcp', 'web'],
    tooltip: () =>
      'Web-search request was blocked by tool policy before reaching the upstream search engine',
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'policy',
  },
  web_url_filtered: {
    label: 'URL Filtered',
    help: () => m.badge_help_web_url_filtered(),
    family: 'web',
    surfaces: ['web'],
    tooltip: (b) => {
      if (b.code !== 'web_url_filtered') return '';
      return `${b.count} URL(s) dropped by a URL filter: the Web tool's destination lists, or the client's own domain list (the web audit row names which)`;
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'shield',
  },
  web_all_results_filtered: {
    label: 'All Results Filtered',
    help: () => m.badge_help_web_all_results_filtered(),
    family: 'web',
    surfaces: ['web'],
    tooltip: () =>
      'Every result returned by the upstream search engine was filtered out by tenant policy — empty result list returned to the model',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'shield',
  },
  web_rate_limited: {
    label: 'Rate Limited',
    help: () => m.badge_help_web_rate_limited(),
    family: 'web',
    surfaces: ['web'],
    tooltip: () => 'Web-search call rejected: per-tenant rate limit exceeded',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_content_stripped: {
    label: 'Content Stripped',
    help: () => m.badge_help_web_content_stripped(),
    family: 'web',
    surfaces: ['web'],
    tooltip: (b) => {
      if (b.code !== 'web_content_stripped') return '';
      return `Web-fetch content stripped before reaching the model: ${b.reason}`;
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'broom',
  },
  record_stripped: {
    label: 'Record Stripped',
    help: () => m.badge_help_record_stripped(),
    family: 'record',
    surfaces: ['llm', 'mcp', 'web', 'a2a'],
    tooltip: (b) => {
      if (b.code !== 'record_stripped') return '';
      const why = b.reason === 'too_deep' ? 'nested too deep' : 'too large';
      return `This record was ${why} for the gateway to deliver whole: its structured payloads (parameters, results, diffs) were not stored and long text may be replaced by a size note — identity, status, tokens and cost were kept`;
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'broom',
  },
  content_unavailable: {
    label: 'Content Unavailable',
    help: () => m.badge_help_content_unavailable(),
    family: 'record',
    surfaces: ['llm'],
    tooltip: () =>
      'Some content this request named — a conversation message, its tool definitions, its system prompt or a media file — never reached the console: the gateway could not deliver it, or the console could not store it. The request is recorded and its conversation renders without that content',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_ssrf_refused: {
    label: 'SSRF Refused',
    help: () => m.badge_help_web_ssrf_refused(),
    family: 'web',
    surfaces: ['web'],
    tooltip: () =>
      'Web-fetch URL pointed at a private / link-local / loopback address — refused by the SSRF guard before any network call',
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'shield',
  },
  web_scheme_refused: {
    label: 'Scheme Refused',
    help: () => m.badge_help_web_scheme_refused(),
    family: 'web',
    surfaces: ['web'],
    tooltip: () =>
      'Web-fetch URL used a non-http(s) scheme (file:, gopher:, javascript:, …) — refused by the scheme allowlist',
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'shield',
  },
  web_substituted_server: {
    label: 'Server Tool Substituted',
    help: () => m.badge_help_web_substituted_server(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_substituted_server') return '';
      const base = `Native server-tool ${b.server_type} replaced with the gateway's filtered web executor`;
      // Absent on a row with none, and on rows written before it was recorded.
      const notApplied = b.not_honoured ?? [];
      return notApplied.length > 0
        ? `${base}. The client's own settings on that tool were not applied: ${notApplied.join(', ')}`
        : base;
    },
    classes: 'bg-(--accent)/15 text-(--accent) border border-(--accent)',
    iconName: 'arrowsLR',
  },
  web_substituted_client: {
    label: 'Client Tool Substituted',
    help: () => m.badge_help_web_substituted_client(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_substituted_client') return '';
      return `Client tool ${b.client_label} routed through the gateway's filtered web executor`;
    },
    classes: 'bg-(--accent)/15 text-(--accent) border border-(--accent)',
    iconName: 'arrowsLR',
  },
  web_substitution_max_iter: {
    label: 'Substitution Max Iter',
    help: () => m.badge_help_web_substitution_max_iter(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'Substitution loop hit the per-request iteration cap and stopped — final upstream output was forwarded as-is',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_tool_error: {
    label: 'Substitution Error',
    help: () => m.badge_help_web_substitution_tool_error(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'Substituted web call returned an executor error — the model received the error and continued',
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  web_substitution_truncated_stream: {
    label: 'Substitution Truncated',
    help: () => m.badge_help_web_substitution_truncated_stream(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'Upstream stream ended without a Done event while pending intercepts were queued — the loop forwarded the last bytes as-is and dropped the pending intercepts',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_mixed_pending: {
    label: 'Substitution Mixed-Pending',
    help: () => m.badge_help_web_substitution_mixed_pending(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'One upstream turn emitted both intercepted and real tool_use blocks. The agent loop dispatched the intercepted call for audit and parked the result; the next request in the same session splices it back into history.',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_mixed_pending_spliced: {
    label: 'Substitution Mixed-Pending Spliced',
    help: () => m.badge_help_web_substitution_mixed_pending_spliced(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_substitution_mixed_pending_spliced') return '';
      return `${b.count} parked mixed-pending result${b.count === 1 ? '' : 's'} from a prior request in this session were folded into the conversation as synthesised assistant tool_use → user tool_result pairs before forwarding upstream`;
    },
    classes: 'bg-(--success-bg) text-(--success-text) border border-(--success-border)',
    iconName: 'alert',
  },
  web_substitution_mixed_pending_splice_failed: {
    label: 'Substitution Mixed-Pending Splice Failed',
    help: () => m.badge_help_web_substitution_mixed_pending_splice_failed(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_substitution_mixed_pending_splice_failed') return '';
      return `${b.count} parked mixed-pending result${b.count === 1 ? '' : 's'} were drained from the cross-request cache but could not be folded into the upstream request (translation or re-parse failed) and were dropped — see injection_blocks for the underlying error`;
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  web_replay_folded: {
    label: 'Web Replay Folded',
    help: () => m.badge_help_web_replay_folded(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'web_replay_folded') return '';
      return `${b.count} web tool result${b.count === 1 ? '' : 's'} the client sent back could not be restored as the call the gateway ran and ${b.count === 1 ? 'was' : 'were'} forwarded as marked text instead`;
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_withheld: {
    label: 'Substitution Withheld',
    help: () => m.badge_help_web_substitution_withheld(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'The model called a web tool beside a call the client runs, in one turn: the web call was withheld and not run (the model asks again once it has the client\'s results)',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_forward_failed: {
    label: 'Substitution Forward Failed',
    help: () => m.badge_help_web_substitution_forward_failed(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'Re-issuing the upstream call after a substitution round failed (transport / HTTP error / closure missing); the agent loop stopped and yielded a synthetic error marker to the client',
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  web_substitution_serialize_failed: {
    label: 'Substitution Serialize Failed',
    help: () => m.badge_help_web_substitution_serialize_failed(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'Re-serializing the cumulative DomainRequest for the next substitution round failed; the agent loop stopped and yielded a synthetic error marker',
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
  web_substitution_non_streaming: {
    label: 'Substitution Non-Streaming',
    help: () => m.badge_help_web_substitution_non_streaming(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'A non-streaming request matched a substitution rule, but the agent loop is streaming-only — the upstream tool_use was forwarded to the client unchanged',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_history_cap: {
    label: 'Substitution History Cap',
    help: () => m.badge_help_web_substitution_history_cap(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'Cumulative DomainRequest body for the next substitution round exceeded web.substitution_history_max_bytes — the loop dropped its oldest tool_use/tool_result splices to bring the body under cap',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  web_substitution_cancelled: {
    label: 'Substitution Cancelled',
    help: () => m.badge_help_web_substitution_cancelled(),
    family: 'web',
    surfaces: ['llm'],
    tooltip: () =>
      'Substitution agent loop was cancelled mid-flight (client SSE disconnect or upstream timeout) — pending intercepted calls were dropped without dispatching, no further upstream egress was incurred',
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'alert',
  },
  // What a detector of the guardrail found while the request passed.
  guardrail: {
    label: 'Guardrail',
    help: () => m.badge_help_guardrail(),
    family: 'guardrail',
    // Not in the filter: what the guardrail found is the row's finding (`Found`).
    surfaces: [],
    tooltip: (b) => {
      if (b.code !== 'guardrail') return '';
      const cats = b.categories
        .map((c) => GUARDRAIL_CATEGORY_LABELS[c] ?? c)
        .join(', ');
      if (isPersonalInformation(b)) {
        return b.action === 'block'
          ? 'Personal information was found, and the guardrail acted on it: the values were masked, or the tool call was refused.'
          : 'Personal information was found and only recorded. The content was not changed.';
      }
      const verb =
        b.action === 'block'
          ? 'found something and stopped it'
          : 'found something and only recorded it';
      return `The guardrail ${verb}: ${cats}`;
    },
    classes: 'bg-(--warning-bg) text-(--warning-text) border border-(--warning-border)',
    iconName: 'shield',
  },
  cache_hit: {
    label: 'Cached',
    help: () => m.badge_help_cache_hit(),
    family: 'cache',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'cache_hit') return '';
      const saved = b.avoided_cost > 0
        ? ` Saved ${formatCost(b.avoided_cost)} of upstream spend.`
        : '';
      const sim = b.similarity != null
        ? ` Matched at ${(b.similarity * 100).toFixed(1)}% similarity.`
        : '';
      return `Answered from the response cache — no upstream call was made, so this request cost nothing.${saved}${sim} The stored answer was ${formatCacheAge(b.age_seconds)} old.`;
    },
    classes: 'bg-(--tag-teal-bg) text-(--tag-teal-text) border border-(--success)/30',
    iconName: 'bolt',
  },
  cache_observe_hit: {
    label: 'Cache Observed',
    help: () => m.badge_help_cache_observe_hit(),
    family: 'cache',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'cache_observe_hit') return '';
      const sim = b.similarity != null
        ? ` at ${(b.similarity * 100).toFixed(1)}% similarity`
        : '';
      return `The cache held a ${formatCacheAge(b.age_seconds)}-old answer that would have matched this request${sim}, but the preset is in observe mode — the request went upstream and was billed normally. Switch the preset to Exact or Semantic to start serving these.`;
    },
    classes: 'bg-(--tag-blue-bg) text-(--tag-blue-text) border border-(--tag-blue-mark)/30',
    iconName: 'search',
  },
  cache_store_skipped: {
    label: 'Answer not saved',
    help: () => m.badge_help_cache_store_skipped(),
    family: 'cache',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'cache_store_skipped') return '';
      const why: Record<string, string> = {
        tool_calls: 'the response contains tool calls, which the cache does not store',
        generated_media: 'the response contains generated media, which the cache does not store',
        citations: 'the response cites sources, which the cache does not store',
        refusal: 'the response is the model\'s refusal, which the cache does not store',
        error_status: 'the request ended in an error',
        incomplete_response: 'the response was cut short (client disconnect or stream timeout)',
        paused_turn: 'the upstream paused the turn before it was done, to be continued by the client',
        several_calls:
          'the upstream made the answer in several calls (a context compaction first), which a replay could not reproduce',
        zero_completion: 'the upstream returned no completion tokens',
        empty_response: 'the response had no text content',
        unrenderable_response:
          'the response text could not be read back reliably, so replaying it could have altered it',
        multi_choice:
          'the response contains more than one alternative answer, which the cache does not store',
        entry_too_large: 'the response exceeds the tenant\'s maximum cached entry size',
        cache_full: 'this edge replica\'s cache is at its memory ceiling',
        client_bypass: 'the client sent Cache-Control: no-cache',
      };
      return `This response was not stored in the cache because ${why[b.reason] ?? b.reason}.`;
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'info',
  },
  cache_semantic_skipped: {
    label: 'No Similarity Match',
    help: () => m.badge_help_cache_semantic_skipped(),
    family: 'cache',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'cache_semantic_skipped') return '';
      const why: Record<string, string> = {
        no_embedding_alias:
          'no embedding alias is configured — set one under Settings → Response Cache',
        embedding_alias_unresolved:
          'the configured embedding alias is not one this key can reach',
        embedding_failed: 'the embedding model did not return a usable vector',
        embedding_timeout: 'the embedding model did not answer within the time limit',
      };
      return `This alias is set to Semantic, but prompts could not be compared by meaning because ${why[b.reason] ?? b.reason}. The request was answered normally, and word-for-word cache matching still applied.`;
    },
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'alert',
  },
  queued: {
    label: 'Queued',
    help: () => m.badge_help_queued(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'queued') return '';
      const seconds = b.wait_ms / 1000;
      const waited = seconds >= 1 ? `${seconds.toFixed(1)}s` : `${b.wait_ms}ms`;
      return `The model had no capacity free, so the gateway held this request for ${waited} before sending it. For a request then served, that wait is part of its latency; it is never the model's own time — it is time spent waiting for a turn, ahead of other callers or behind them depending on the request's priority class.`;
    },
    classes: 'bg-(--tag-blue-bg) text-(--tag-blue-text) border border-(--accent)/30',
    iconName: 'clock',
  },
  spilled: {
    label: 'Moved replica',
    help: () => m.badge_help_spilled(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: () =>
      'The replica this request was routed to had no room — under gateway-managed QoS, not even after the few seconds a request waits for its own replica — so the gateway sent it to another replica of the same model instead. The answer is the same — this is not a failover to a different provider — but a session pinned to a replica for its prompt cache loses that cache for this turn, and a fleet doing this constantly is a fleet that needs more capacity.',
    classes: 'bg-(--tag-blue-bg) text-(--tag-blue-text) border border-(--accent)/30',
    iconName: 'refresh',
  },
  over_limit_admitted: {
    label: 'Over limit, spare capacity',
    help: () => m.badge_help_over_limit_admitted(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'over_limit_admitted') return '';
      const whose = { organisation: "the organisation's", workspace: "the workspace pool's", member: "the member's", key: "the key's" }[b.bucket];
      return `This request was over ${whose} requests or tokens per minute. The workspace uses spare capacity, and the model had room nobody within their limit wanted, so the request was served instead of refused. It does not count toward the per-minute limit; its cost counts toward every budget.`;
    },
    classes: 'bg-(--tag-blue-bg) text-(--tag-blue-text) border border-(--accent)/30',
    iconName: 'trendingUp',
  },
  unpriced: {
    label: 'Unpriced',
    help: () => m.badge_help_unpriced(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: () =>
      'Something this request consumed had no rate, or its cost could not be stated in the accounting currency — so the recorded cost is a floor of zero, which is not the same as free. A zero-cost request never accrues against a budget, so any budget covering it will not enforce. Set a price list on the model under its provider (or link it to a catalog entry), and add a conversion rate under Settings → Accounting for any currency it is priced in.',
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'alert',
  },
  cost_estimated: {
    label: 'Estimated cost',
    help: () => m.badge_help_cost_estimated(),
    family: 'capacity',
    surfaces: ['llm'],
    tooltip: () => m.badge_help_cost_estimated(),
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'alert',
  },
  unattested: {
    label: 'Sandbox not confirmed',
    help: () => m.badge_help_unattested(),
    family: 'policy',
    // No longer recorded: `sandbox` says where a request was sent from.
    surfaces: [],
    tooltip: () => m.badge_help_unattested(),
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'sandboxOff',
  },
  tool_loop: {
    label: 'Tool loop',
    help: () => m.badge_help_tool_loop(),
    family: 'policy',
    surfaces: ['llm'],
    tooltip: (b) => {
      if (b.code !== 'tool_loop') return '';
      const tools = b.tools.length ? ` (${b.tools.join(', ')})` : '';
      const cycle = b.cycle_len > 1 ? `a cycle of ${b.cycle_len} steps` : 'the same step';
      const floor = b.capped ? 'at least ' : '';
      const what =
        b.streak >= 2
          ? `The agent ran ${cycle}${tools} ${floor}${b.streak} times in a row with the same results`
          : `The agent made the same calls${tools} ${floor}${b.call_streak} times in a row, with results that changed`;
      const did: Record<string, string> = {
        nudged: 'The gateway added a note to the last tool result asking the model to change approach.',
        stopped: 'The gateway refused tool calls for this reply and asked the model to answer in text.',
        stop_skipped:
          'The stop was due, but the client required a tool call, so the gateway added a note to the last tool result instead.',
      };
      const would: Record<string, string> = {
        nudged: 'A note asking the model to change approach would have been added.',
        stopped: 'Tool calls would have been refused for this reply.',
        stop_skipped: 'A note would have been added (the client required a tool call, so no stop).',
      };
      const tail =
        b.action === 'detected'
          ? b.would
            ? `Recorded only — ${would[b.would] ?? ''}`
            : 'Recorded only.'
          : (did[b.action] ?? '');
      return `${what}. ${tail}`;
    },
    classes: 'bg-(--tag-amber-bg) text-(--tag-amber-text) border border-(--warning)/30',
    iconName: 'refresh',
  },
  guardrail_repeat: {
    label: 'Already Reported',
    help: () => m.badge_help_guardrail_repeat(),
    family: 'guardrail',
    surfaces: ['llm', 'mcp'],
    tooltip: (b) => {
      if (b.code !== 'guardrail_repeat') return '';
      const cats = b.categories.map((c) => GUARDRAIL_CATEGORY_LABELS[c] ?? c).join(', ');
      if (b.described) {
        return `A tool's description was withheld again: ${cats}. The finding is counted on the request that had it first, not here.`;
      }
      return `The guardrail already reported this on an earlier call: ${cats}. It is counted there, not here.`;
    },
    classes: 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)',
    iconName: 'shield',
  },
  guardrail_error: {
    label: 'Guardrail Error',
    help: () => m.badge_help_guardrail_error(),
    family: 'guardrail',
    surfaces: ['llm', 'web', 'a2a', 'mcp'],
    tooltip: (b) => {
      if (b.code !== 'guardrail_error') return '';
      return guardrailErrorText(b.reason).replace(/\.?$/, '.') + (b.withheld ? ' The content was withheld.' : '');
    },
    classes: 'bg-(--error-bg) text-(--error-text) border border-(--error-border)',
    iconName: 'alert',
  },
};

/** Every choice of the badge filter, those of no list included. */
const FILTER_CODES: readonly FilterCode[] = ['sandbox', ...(Object.keys(BADGE_REGISTRY) as BadgeCode[])];
