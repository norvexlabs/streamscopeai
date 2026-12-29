// The provider catalog (labels, brand icons, default URLs, native protocols) is
// the single-source provider seed, exposed to the frontend as the generated
// module `#lib/generated/providers.js` (PROVIDER_DEFAULTS / PROVIDERS / getProvider /
// providerDefaultUrl). Do not re-add a hand-maintained provider list here.

import { m } from '#lib/paraglide/messages.js';

export const API_FORMATS = [
  { value: 'chat_completions', label: 'Chat Completions' },
  { value: 'responses', label: 'Responses' }, // i18n-ok: the protocol's name
  { value: 'anthropic_messages', label: 'Anthropic Messages' },
  { value: 'google_gemini', label: 'Gemini' },
];

/** The wire of a decision model: it answers questions about a text, never a
 *  conversation, so no client protocol is translated onto it. */
export const DECISION_FORMAT = 'systemone';

/** What an upstream server, or one model of it, speaks. */
export const UPSTREAM_FORMATS = [...API_FORMATS, { value: DECISION_FORMAT, get label() { return m.format_decision_model(); } }];

/** How the gateway carries a request to an upstream server — the URL shape and
 *  the header its credential rides in. Orthogonal to the protocol above: the
 *  transport decides addressing, `API_FORMATS` decides the body. */
export const UPSTREAM_TRANSPORTS = [
  { value: 'default', get label() { return m.transport_standard(); } },
  { value: 'azure_openai', get label() { return m.transport_azure_key(); } },
  { value: 'azure_openai_entra', label: 'Azure OpenAI — Microsoft Entra ID' },
  { value: 'aws_bedrock', get label() { return m.transport_bedrock(); } },
  { value: 'google_vertex', get label() { return m.transport_vertex(); } },
  { value: 'chatgpt_codex', get label() { return m.transport_chatgpt(); } },
];

// Labels are message functions: the browse views render on the portal too.
export const FINISH_REASONS = [
  { value: 'stop', label: m.browse_finish_stop },
  { value: 'length', label: m.browse_finish_length },
  { value: 'tool_calls', label: m.browse_finish_tool_calls },
  { value: 'content_filter', label: m.browse_finish_content_filter },
  { value: 'error', label: m.browse_finish_error },
  { value: 'paused', label: m.browse_finish_paused },
];

/** The A2A 1.0 operations a caller addresses — the audit filter's choices. */
export const A2A_METHODS = [
  'SendMessage', 'SendStreamingMessage', 'GetTask', 'ListTasks', 'CancelTask',
  'SubscribeToTask', 'GetExtendedAgentCard',
];

/** The A2A 1.0 task lifecycle — the audit filter's choices. */
export const A2A_TASK_STATES = [
  { value: 'TASK_STATE_SUBMITTED', label: m.browse_task_submitted },
  { value: 'TASK_STATE_WORKING', label: m.browse_task_working },
  { value: 'TASK_STATE_COMPLETED', label: m.browse_task_completed },
  { value: 'TASK_STATE_FAILED', label: m.browse_task_failed },
  { value: 'TASK_STATE_CANCELED', label: m.browse_task_canceled },
  { value: 'TASK_STATE_REJECTED', label: m.browse_task_rejected },
  { value: 'TASK_STATE_INPUT_REQUIRED', label: m.browse_task_input_required },
  { value: 'TASK_STATE_AUTH_REQUIRED', label: m.browse_task_auth_required },
];

export const EXPERT_COLORS = [
  { value: '#6366f1', get label() { return m.color_indigo(); } },
  { value: '#ec4899', get label() { return m.color_pink(); } },
  { value: '#14b8a6', get label() { return m.color_teal(); } },
  { value: '#f97316', get label() { return m.color_orange(); } },
  { value: '#8b5cf6', get label() { return m.color_violet(); } },
  { value: '#06b6d4', get label() { return m.color_cyan(); } },
  { value: '#f43f5e', get label() { return m.color_rose(); } },
  { value: '#10b981', get label() { return m.color_emerald(); } },
  { value: '#eab308', get label() { return m.color_yellow(); } },
  { value: '#3b82f6', get label() { return m.color_blue(); } },
  { value: '#a855f7', get label() { return m.color_purple(); } },
  { value: '#ef4444', get label() { return m.color_red(); } }
];

// Fixed lookback for the incidental usage stats on config/management pages
// (LLM gateway, transforms, keys). These pages aren't analytics surfaces — the
// header period/workspace lens lives on dashboards only — so their usage panels
// render over a constant recent window with no interactive control.
export const CONFIG_USAGE_WINDOW_DAYS = 30;

/** How far ahead a key counts as expiring: the Dashboard's "Expiring keys"
 *  tile counts over it, and the Keys page's "Expiring" status lists over it —
 *  keep the two on this one value, or the tile opens on a different list. */
export const KEY_EXPIRY_WINDOW_DAYS = 7;

/** Where this build's source is offered (AGPL-3.0 §13: every user of the console
 *  is offered the source of the version it runs — `SourceLink` links the
 *  release's tag, `v<version>`). A modified build points this at its own
 *  repository. */
export const SOURCE_REPOSITORY = 'https://github.com/norvexlabs/streamscopeai';
