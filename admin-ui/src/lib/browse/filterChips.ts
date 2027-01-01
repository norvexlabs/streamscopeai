// What narrows a list now, in words: one chip for each filter the list was asked
// with, whether its field is in the bar, in the Filters box or, set by a
// dashboard's link alone, in no field at all. Read from the values that were
// sent, never from a field still being typed in.

import type { AuditKind } from '#lib/api-types.js';
import { badgeFilterWords, type BadgeSurface } from '#lib/badges.js';
import { A2A_TASK_STATES, FINISH_REASONS } from '#lib/constants.js';
import { RESULT_IS as DETECTOR_RESULT } from '#lib/detectorResults.js';
import { RESULT_IS as EXPERT_RESULT } from '#lib/expertResults.js';
import { FAILURE_CLASSES, FINAL_FAILURES, failureFilter, failureLabel, formatErrorCategory } from '#lib/failures.js';
import { foundWords, levelWord } from '#lib/findings.js';
import { foundOf } from '#lib/filter-values.js';
import { appName } from '#lib/formatters.js';
import { m } from '#lib/paraglide/messages.js';

type Values = Readonly<Record<string, string | undefined>>;
type Named = { id: string; name: string };

/** The names of what a filter holds by its id; one that is missing shows the id. */
export interface FilterNames {
  apps?: Map<string, { name?: string }>;
  detectors?: Named[];
  experts?: Named[];
  keys?: Named[];
  virtualServers?: Named[];
  upstreamServers?: Named[];
  a2aAgents?: Named[];
}

export interface FilterChip {
  /** The filters it says, which removing it clears. */
  keys: readonly string[];
  label: string;
  text: string;
}

interface Asked {
  values: Values;
  kind: AuditKind | undefined;
  names: FilterNames;
  surfaces: readonly BadgeSurface[];
}

/** One filter, or two that are one choice for the reader. */
interface Entry {
  keys: readonly string[];
  label: (a: Asked) => string;
  /** Absent: the value as it is. */
  text?: (value: string, a: Asked) => string;
}

const named = (list: readonly Named[] | undefined, id: string): string => list?.find((x) => x.id === id)?.name ?? id;
const worded = (words: Readonly<Record<string, () => string>>) => (v: string) => (Object.hasOwn(words, v) ? words[v]() : v);

const PROTOCOLS: Record<string, () => string> = {
  // i18n-ok: names of protocols
  chat_completions: () => 'Chat Completions', responses: () => 'Responses', anthropic_messages: () => 'Anthropic Messages', google_gemini: () => 'Google Gemini',
};
export const CACHE_WORDS = { not_hit: m.browse_cache_not_hit, looked_up: m.browse_cache_looked_up } as const;
export const CACHE_MODE_WORDS = { exact: m.browse_cache_mode_exact, semantic: m.browse_cache_mode_semantic, observe: m.browse_cache_mode_observe } as const;
/** The kinds a viewer picks, then the narrower ones a dashboard figure links. */
export const MEDIA_WORDS: Record<string, () => string> = {
  _any: m.browse_filter_media_any,
  image: m.browse_filter_media_image,
  audio: m.browse_filter_media_audio,
  embedding: m.browse_filter_media_embedding,
  video: m.browse_filter_media_video,
  document: m.browse_filter_media_document,
  embeddings: m.browse_media_embeddings,
  image_generation: m.browse_media_image_generation,
  image_edit: m.browse_media_image_edit,
  image_variation: m.browse_media_image_variation,
  image_input: m.browse_media_image_input,
  image_output: m.browse_media_image_output,
  audio_speech: m.browse_media_audio_speech,
  audio_transcription: m.browse_media_audio_transcription,
  audio_translation: m.browse_media_audio_translation,
  audio_input: m.browse_media_audio_input,
  video_generation: m.browse_media_video_generation,
  video_input: m.browse_media_video_input,
  document_input: m.browse_media_document_input,
  unknown: m.browse_media_unknown,
};
const SORT_WORDS: Record<string, () => string> = {
  oldest: m.browse_sort_oldest, alerts: m.browse_sort_alerts, turns: m.browse_sort_turns, cost: m.browse_sort_cost, tokens: m.browse_sort_tokens, latency: m.browse_sort_latency,
};
const ERROR_WORDS: Record<string, () => string> = {
  _any: m.browse_filter_error_any,
  _none: m.browse_filter_error_succeeded,
  [FINAL_FAILURES]: m.browse_filter_error_final,
  ...Object.fromEntries(FAILURE_CLASSES.map((c) => [failureFilter(c), () => failureLabel(c)])),
};

/** Who found something, and what it said when that is not "a problem". */
function reader(by: 'detector' | 'expert', people: (n: FilterNames) => Named[] | undefined, results: Readonly<Record<string, string>>, any: () => string, gone: () => string): Entry {
  const [id, result] = [`${by}_id`, `${by}_result`];
  return {
    keys: [id, result],
    label: m.result_filter_found_by,
    text: (_, { values, names }) => {
      const who = values[id] ? (people(names)?.find((x) => x.id === values[id])?.name ?? gone()) : any();
      const said = values[result];
      return said && said !== 'flagged' ? `${who} · ${Object.hasOwn(results, said) ? results[said] : said}` : who;
    },
  };
}

const ENTRIES: readonly Entry[] = [
  { keys: ['request_id'], label: m.admin_audit_request_id },
  { keys: ['user_id'], label: m.browse_filter_user },
  { keys: ['jti'], label: m.browse_filter_jti },
  { keys: ['key_id'], label: m.browse_filter_key, text: (v, a) => named(a.names.keys, v) },
  { keys: ['app_id'], label: m.browse_filter_app },
  { keys: ['app'], label: m.browse_filter_app_exact, text: (v, a) => (a.names.apps ? appName(a.names.apps, v) : v) },
  { keys: ['run_id'], label: m.browse_filter_run },
  { keys: ['session_id'], label: m.browse_filter_session },
  { keys: ['client_ip'], label: m.audit_detail_client_ip },
  { keys: ['end_user'], label: m.audit_detail_end_user },
  { keys: ['error_category'], label: m.browse_filter_error, text: (v) => (Object.hasOwn(ERROR_WORDS, v) ? ERROR_WORDS[v]() : formatErrorCategory(v)) },
  { keys: ['level', 'blocked'], label: m.finding_filter_found, text: (_, a) => foundWords(foundOf(a.values)) },
  { keys: ['has_blocked'], label: (a) => (a.kind === 'a2a' ? m.browse_filter_blocked() : m.browse_filter_blocked_tools()), text: () => m.browse_filter_blocked_only() },
  { keys: ['badges'], label: m.browse_filter_badges, text: (v, a) => badgeFilterWords(v, a.surfaces).join(', ') },
  reader('detector', (n) => n.detectors, DETECTOR_RESULT, m.result_filter_any_detector, m.result_filter_deleted_detector),
  reader('expert', (n) => n.experts, EXPERT_RESULT, m.result_filter_any_expert, m.result_filter_deleted_expert),
  { keys: ['expert_found'], label: m.result_filter_found_by_experts, text: (v) => (v === 'major' || v === 'minor' ? levelWord(v) : m.result_filter_anything()) },
  { keys: ['linked'], label: m.browse_filter_linked, text: worded({ has_children: m.browse_linked_has_children, has_parent: m.browse_linked_has_parent, unlinked: m.browse_linked_unlinked }) },
  { keys: ['model'], label: m.browse_filter_model },
  { keys: ['model_used'], label: m.browse_filter_model_used },
  { keys: ['model_requested'], label: m.browse_filter_model_requested },
  { keys: ['upstream_server'], label: m.browse_filter_upstream },
  {
    keys: ['upstream_server_id'],
    label: (a) => (a.kind === 'mcp' ? m.browse_filter_upstream() : m.browse_filter_server_id()),
    text: (v, a) => (a.kind === 'mcp' ? named(a.names.upstreamServers, v) : v),
  },
  { keys: ['cache'], label: m.browse_filter_cache, text: worded(CACHE_WORDS) },
  { keys: ['cache_mode'], label: m.browse_filter_cache_mode, text: worded(CACHE_MODE_WORDS) },
  { keys: ['finish_reason'], label: m.browse_filter_result, text: (v) => FINISH_REASONS.find((r) => r.value === v)?.label() ?? v },
  { keys: ['api_version'], label: m.browse_filter_protocol, text: worded(PROTOCOLS) },
  { keys: ['media_type'], label: m.browse_filter_media, text: worded(MEDIA_WORDS) },
  { keys: ['tool_name'], label: m.common_tool },
  { keys: ['tool'], label: m.tool_calls_tool_exact },
  { keys: ['risk'], label: m.tool_rule_risk, text: worded({ safe: m.tool_rule_risk_safe, caution: m.tool_rule_risk_caution, danger: m.tool_rule_risk_danger, unknown: m.tool_rule_risk_unknown, blocked: m.browse_filter_blocked }) },
  {
    keys: ['outcome'],
    label: m.tool_calls_outcome,
    text: worded({ ok: m.tool_calls_ok, blocked: m.browse_filter_blocked, redacted: m.tool_calls_redacted, args_modified: m.tool_calls_args_modified, would_block: m.tool_calls_would_block, not_applied: m.tool_calls_would_change }),
  },
  { keys: ['operation'], label: m.browse_filter_operation, text: worded({ search: m.browse_filter_web_search, fetch: m.browse_filter_web_fetch }) },
  { keys: ['surface'], label: m.browse_filter_surface, text: worded({ mcp: () => 'MCP', substitution: m.browse_filter_surface_substitution, admin_test: m.browse_filter_surface_admin_test }) },
  { keys: ['host'], label: m.browse_filter_web_host },
  { keys: ['web_query'], label: m.browse_filter_web_query },
  { keys: ['tool_id'], label: m.browse_filter_tool_id },
  { keys: ['resource_uri'], label: m.browse_filter_resource_uri },
  { keys: ['resource'], label: m.browse_filter_resource_exact },
  { keys: ['prompt_id'], label: m.browse_filter_prompt_id },
  { keys: ['virtual_server_id'], label: m.browse_filter_endpoint, text: (v, a) => named(a.names.virtualServers, v) },
  { keys: ['agent_slug'], label: m.browse_filter_agent, text: (v, a) => named(a.names.a2aAgents, v) },
  { keys: ['task_state'], label: m.browse_filter_task_state, text: (v) => A2A_TASK_STATES.find((s) => s.value === v)?.label() ?? v },
  { keys: ['methods'], label: (a) => (a.kind === 'a2a' ? m.browse_filter_operation() : m.browse_filter_methods()) },
  { keys: ['sort'], label: m.browse_sort, text: worded(SORT_WORDS) },
];

/**
 * @param sent what the list was asked with: a value it did not send narrows nothing.
 * @param surfaces the row kinds listed, which decide the badges that are asked.
 */
export function filterChips(sent: Readonly<Record<string, unknown>>, names: FilterNames = {}, kind?: AuditKind, surfaces: readonly BadgeSurface[] = ['llm']): FilterChip[] {
  const values: Values = Object.fromEntries(
    Object.entries(sent).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [k, String(v)]),
  );
  const asked: Asked = { values, kind, names, surfaces };
  return ENTRIES.flatMap((e) => {
    const first = e.keys.map((k) => values[k]).find((v) => v !== undefined);
    if (first === undefined) return [];
    return [{ keys: e.keys, label: e.label(asked), text: e.text ? e.text(first, asked) : first }];
  });
}
