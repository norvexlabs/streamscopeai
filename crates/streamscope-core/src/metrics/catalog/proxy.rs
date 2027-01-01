//! The gateway's families (`streamscope_proxy_*`).

use super::Component::*;
use super::{BASE, Family, Kind, Label, Page, Presence, STATUS_CLASSES, Samples, Service};

const P: Family = Family { service: Service::Proxy, ..BASE };

// ── Request lifecycle ───────────────────────────────────────────────────────

pub const PROXY_BUILD_INFO: Family = Family {
    name: "streamscope_proxy_build_info",
    help: "Build information (constant 1).",
    labels: &[Label { name: "version", values: &[] }],
    component: Gateway,
    canonical: "Prometheus: <component>_build_info",
    ..P
};
/// The surfaces a request is served on (`outcome::Surface`): the model
/// protocols, the media and pass-through routes, the MCP gateway (the built-in
/// Web server included: it is an upstream of an MCP virtual server, reached on
/// the same mount) and the A2A gateway.
pub const SURFACES: [&str; 4] = ["llm", "media", "mcp", "a2a"];
/// Whose doing a request's end was (`outcome::Origin`).
pub const OUTCOME_ORIGINS: [&str; 4] = ["none", "gateway", "upstream", "client"];
/// Why a request ended as it did (`outcome::Reason`), in the audit's spelling
/// where the audit has one: its error categories (`auth`, `rate_limit`,
/// `budget_exceeded`, `bad_request`, `model_not_found`, `egress_refused`,
/// `internal`) and the dispatch gate's refusals (`gate_refusal`).
pub const OUTCOME_REASONS: [&str; 22] = [
    "ok",
    "auth",
    "rate_limit",
    "budget_exceeded",
    "shed",
    "queue_timeout",
    "gateway_saturated",
    "shutting_down",
    "superseded",
    "no_route",
    "egress_refused",
    "policy_block",
    "internal",
    "unclassified",
    "bad_request",
    "model_not_found",
    "client_cancelled",
    "upstream_error",
    "upstream_timeout",
    "upstream_unreachable",
    "tool_error",
    "guardrail_unavailable",
];
pub const PROXY_REQUESTS_TOTAL: Family = Family {
    name: "streamscope_proxy_requests_total",
    kind: Kind::Counter,
    unit: "requests",
    help: "Requests received, by surface, counted on arrival; each is counted again once in request_outcomes_total when it ends, so the difference is the requests in flight.",
    labels: &[Label { name: "surface", values: &SURFACES }],
    component: Gateway,
    canonical: "Envoy: downstream_rq_total",
    page: Page::Debug,
    ..P
};
pub const PROXY_REQUEST_OUTCOMES_TOTAL: Family = Family {
    name: "streamscope_proxy_request_outcomes_total",
    kind: Kind::Counter,
    unit: "requests",
    help: "Requests the gateway served, each counted once when it ended (a stream at its last byte), by surface, the HTTP status class the client got (other: the client left before any status), whose doing the end was (none: served; gateway: refused or failed in the gateway; upstream: the provider or server answered an error, timed out or could not be reached; client: a malformed request, or the client went away) and why. A JSON-RPC error rides a 2xx and is counted with its own origin and reason. A series appears on its first count, except the gateway's own 5xx (origin gateway, class 5xx, each of its reasons on each surface), present at 0 from start-up so a rate counts its first error.",
    labels: &[
        Label { name: "surface", values: &SURFACES },
        Label { name: "class", values: &STATUS_CLASSES },
        Label { name: "origin", values: &OUTCOME_ORIGINS },
        Label { name: "reason", values: &OUTCOME_REASONS },
    ],
    component: Gateway,
    canonical: "Envoy: downstream_rq_xx{envoy_response_code_class} + response flags",
    samples: Samples::OnUse,
    ..P
};
pub const PROXY_REQUEST_MEMORY_HELD_BYTES: Family = Family {
    name: "streamscope_proxy_request_memory_held_bytes",
    unit: "bytes",
    help: "Memory the model request bodies being handled hold together (each body times what its handling holds, estimated), out of the request memory budget.",
    component: Gateway,
    canonical: "Envoy overload manager: overload.<resource>.pressure",
    page: Page::Debug,
    ..P
};
pub const PROXY_REQUEST_MEMORY_LIMIT_BYTES: Family = Family {
    name: "streamscope_proxy_request_memory_limit_bytes",
    unit: "bytes",
    help: "The budget the model request bodies being handled share (REQUEST_MEMORY_MIB, else a share of the memory limit).",
    component: Gateway,
    canonical: "Envoy overload manager: resource monitor max",
    page: Page::Debug,
    ..P
};
/// The vendor side channels a client's own sign-in reaches through the gateway
/// (`proxy::vendor_channel::CHANNELS`, same order).
pub const VENDOR_CHANNELS: [&str; 1] = ["chatgpt"];
/// How a vendor channel request ended (`proxy::vendor_channel::Outcome`, same
/// order).
pub const VENDOR_CHANNEL_OUTCOMES: [&str; 5] = ["forwarded", "stubbed", "refused", "unmatched", "upstream_error"];
pub const PROXY_VENDOR_CHANNEL_REQUESTS_TOTAL: Family = Family {
    name: "streamscope_proxy_vendor_channel_requests_total",
    kind: Kind::Counter,
    unit: "requests",
    help: "Requests a client's own vendor sign-in sent to the vendor side channel instead of the vendor, by channel and outcome: forwarded (a listed call relayed to the vendor and answered), stubbed (answered by the gateway itself), refused (a call the gateway lists as refused, an unusable key or a malformed request; answered 403 or 400), unmatched (a call the gateway does not list; answered 403 — a client release calling its vendor for something new), upstream_error (the vendor failed or refused a relayed call).",
    labels: &[
        Label { name: "channel", values: &VENDOR_CHANNELS },
        Label { name: "outcome", values: &VENDOR_CHANNEL_OUTCOMES },
    ],
    component: Gateway,
    canonical: "Envoy: cluster.<name>.upstream_rq_total, with RBAC's denied counts (rbac.denied)",
    page: Page::Debug,
    ..P
};
pub const PROXY_ACTIVE_STREAMS: Family = Family {
    name: "streamscope_proxy_active_streams",
    unit: "streams",
    help: "Streaming responses currently in flight.",
    component: Gateway,
    canonical: "Envoy: downstream_rq_active",
    page: Page::Debug,
    ..P
};
pub const PROXY_OVERHEAD_SECONDS: Family = Family {
    name: "streamscope_proxy_overhead_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Gateway processing overhead (auth + transforms + routing), excluding the upstream call and the guardrail classifier's.",
    component: Gateway,
    canonical: "OTel GenAI: gen_ai.server.request.duration minus the upstream call",
    ..P
};
/// How a guardrail check ended: the classifier read what it was sent, or
/// failed or ran out of time on some of it.
pub const GUARDRAIL_SCAN_OUTCOMES: [&str; 2] = ["read", "unread"];
pub const PROXY_GUARDRAIL_SCAN_SECONDS: Family = Family {
    name: "streamscope_proxy_guardrail_scan_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time the prompt-injection classifier took to read a model request's new messages, by whether it read all it was sent. Only a profile in Enforce holds the request for it. Not part of proxy_overhead_seconds.",
    labels: &[Label { name: "outcome", values: &GUARDRAIL_SCAN_OUTCOMES }],
    component: Tools,
    canonical: "gateway-specific",
    samples: Samples::OnUse,
    ..P
};
pub const PROXY_REQUEST_DURATION_SECONDS: Family = Family {
    name: "streamscope_proxy_request_duration_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Request duration from its arrival at the gateway to the last byte the client was sent (a stream's end), by surface; observed with the request's outcome. A notification channel an MCP client holds open (a GET stream, subscriptions/listen) is counted in request_outcomes_total but not timed here.",
    labels: &[Label { name: "surface", values: &SURFACES }],
    component: Gateway,
    canonical: "OTel GenAI: gen_ai.server.request.duration",
    samples: Samples::OnUse,
    page: Page::Debug,
    ..P
};
// ── Providers: the OpenTelemetry GenAI client metrics ───────────────────────
//
// To a provider the gateway is a client, so these are the `gen_ai.client.*`
// metrics of the OpenTelemetry semantic conventions for generative AI
// (repository semantic-conventions-genai, status Development), written the
// Prometheus way: dots as underscores, the unit and `_total` in the name.
// Two differences, both on purpose: no model or server address label (the
// endpoint names no tenant data), and buckets above the advised 60 s (an agent
// turn runs for minutes).

/// `gen_ai.operation.name` of a call the inference metrics time: `chat` for
/// every conversation, whatever its protocol; `generate_content` for the
/// media a model makes or reads (images, audio, video, decisions).
pub const INFERENCE_OPERATIONS: [&str; 2] = ["chat", "generate_content"];
pub const EMBEDDINGS_OPERATIONS: [&str; 1] = ["embeddings"];
/// `gen_ai.provider.name` (`config::model_map::Provider`): the convention's
/// value where it names the provider, our configuration's word where it does
/// not, and `other` for a provider that enum does not name.
pub const PROVIDERS: [&str; 16] = [
    "openai",
    "anthropic",
    "groq",
    "together",
    "fireworks",
    "deepseek",
    "mistral",
    "openrouter",
    "nvidia",
    "ollama",
    "vllm",
    "azure.ai.openai",
    "aws.bedrock",
    "gcp.vertex_ai",
    "gcp.gemini",
    "other",
];
/// `error.type` of a call that failed (`proxy::provider_call::CallError`): the
/// status the provider answered, `timeout`, `connection_error` (no answer), or
/// `_OTHER` (another status, an answer that broke off or could not be read).
pub const PROVIDER_ERROR_TYPES: [&str; 17] = [
    "400",
    "401",
    "402",
    "403",
    "404",
    "408",
    "413",
    "422",
    "429",
    "500",
    "502",
    "503",
    "504",
    "529",
    "timeout",
    "connection_error",
    "_OTHER",
];
pub const GEN_AI_INFERENCE_DURATION_SECONDS: Family = Family {
    name: "gen_ai_client_inference_duration_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time a provider took to answer one model call, from when the gateway sent it to the last byte, by operation and provider. Each target a request was sent to is one call, its retries there included, so a failure that a fallback hid is counted and one that a retry repaired is not; the wait for capacity before it is not timed. When the gateway searches or fetches for the model, each time it goes back to the model is one more call. A call that failed carries error_type: the provider's status, timeout, connection_error or _OTHER; one that succeeded has no such label. Not observed: an answer from the response cache, a call whose client left before its end, and a call the provider refused (401, 402, 403, 429) with the caller's own credential.",
    labels: &[
        Label { name: "gen_ai_operation_name", values: &INFERENCE_OPERATIONS },
        Label { name: "gen_ai_provider_name", values: &PROVIDERS },
        Label { name: "error_type", values: &PROVIDER_ERROR_TYPES },
    ],
    component: Providers,
    canonical: "OTel GenAI: gen_ai.client.inference.duration",
    samples: Samples::OnUse,
    ..P
};
pub const GEN_AI_EMBEDDINGS_DURATION_SECONDS: Family = Family {
    name: "gen_ai_client_embeddings_duration_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time a provider took to answer one embeddings call of a client, counted as gen_ai_client_inference_duration_seconds counts a model call.",
    labels: &[
        Label { name: "gen_ai_operation_name", values: &EMBEDDINGS_OPERATIONS },
        Label { name: "gen_ai_provider_name", values: &PROVIDERS },
        Label { name: "error_type", values: &PROVIDER_ERROR_TYPES },
    ],
    component: Providers,
    canonical: "OTel GenAI: gen_ai.client.embeddings.duration",
    samples: Samples::OnUse,
    ..P
};
pub const GEN_AI_TIME_TO_FIRST_CHUNK_SECONDS: Family = Family {
    name: "gen_ai_client_inference_time_to_first_chunk_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time from when the gateway sent a streamed model call to the first piece of its answer, for the calls that succeeded, by operation and provider.",
    labels: &[
        Label { name: "gen_ai_operation_name", values: &INFERENCE_OPERATIONS },
        Label { name: "gen_ai_provider_name", values: &PROVIDERS },
    ],
    component: Providers,
    canonical: "OTel GenAI: gen_ai.client.inference.time_to_first_chunk",
    samples: Samples::OnUse,
    ..P
};
pub const GEN_AI_TIME_PER_OUTPUT_CHUNK_SECONDS: Family = Family {
    name: "gen_ai_client_inference_time_per_output_chunk_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time between one piece of a streamed answer and the next, for each piece after the first of the calls that succeeded, by operation and provider: how fast a model writes.",
    labels: &[
        Label { name: "gen_ai_operation_name", values: &INFERENCE_OPERATIONS },
        Label { name: "gen_ai_provider_name", values: &PROVIDERS },
    ],
    component: Providers,
    canonical: "OTel GenAI: gen_ai.client.inference.time_per_output_chunk",
    samples: Samples::OnUse,
    ..P
};
/// `gen_ai.token.modality`: a provider's headline counts mix modalities, so
/// the convention's word for one not told apart.
pub const TOKEN_MODALITIES: [&str; 1] = ["unknown"];
pub const GEN_AI_INPUT_TOKENS_TOTAL: Family = Family {
    name: "gen_ai_client_inference_usage_input_tokens_total",
    kind: Kind::Counter,
    unit: "tokens",
    help: "Input tokens the providers counted, those read from or written to a provider's own cache included, by operation and provider. An answer from the response cache adds none.",
    labels: &[
        Label { name: "gen_ai_operation_name", values: &INFERENCE_OPERATIONS },
        Label { name: "gen_ai_provider_name", values: &PROVIDERS },
        Label { name: "gen_ai_token_modality", values: &TOKEN_MODALITIES },
    ],
    component: Providers,
    canonical: "OTel GenAI: gen_ai.client.inference.usage.input_tokens",
    samples: Samples::OnUse,
    ..P
};
pub const GEN_AI_OUTPUT_TOKENS_TOTAL: Family = Family {
    name: "gen_ai_client_inference_usage_output_tokens_total",
    kind: Kind::Counter,
    unit: "tokens",
    help: "Output tokens the providers counted, reasoning tokens included, by operation and provider. An answer from the response cache adds none.",
    labels: &[
        Label { name: "gen_ai_operation_name", values: &INFERENCE_OPERATIONS },
        Label { name: "gen_ai_provider_name", values: &PROVIDERS },
        Label { name: "gen_ai_token_modality", values: &TOKEN_MODALITIES },
    ],
    component: Providers,
    canonical: "OTel GenAI: gen_ai.client.inference.usage.output_tokens",
    samples: Samples::OnUse,
    ..P
};
pub const BREAKER_STATES: [&str; 2] = ["open", "half_open"];
pub const PROXY_UPSTREAM_BREAKERS: Family = Family {
    name: "streamscope_proxy_upstream_breakers",
    unit: "targets",
    help: "Provider endpoints this replica holds out of rotation and tried within the last ten minutes, by provider and breaker state: open (cooling down), half_open (one trial request in flight). A provider with none has no series.",
    labels: &[
        Label { name: "gen_ai_provider_name", values: &PROVIDERS },
        Label { name: "state", values: &BREAKER_STATES },
    ],
    component: Providers,
    canonical: "Envoy: cluster.outlier_detection.ejections_active",
    samples: Samples::OnUse,
    ..P
};

// ── Dispatch gate ───────────────────────────────────────────────────────────

pub const PROXY_DISPATCH_HELD_TOTAL: Family = Family {
    name: "streamscope_proxy_dispatch_held_total",
    kind: Kind::Counter,
    unit: "requests",
    help: "Requests held for upstream capacity since this replica started.",
    component: Capacity,
    canonical: "Envoy: upstream_rq_pending_total",
    page: Page::Debug,
    ..P
};
/// The refusal reasons, in the audit's `gate_refusal` spelling
/// (`GateRefusal::as_str`).
pub const DISPATCH_REFUSAL_REASONS: [&str; 5] =
    ["shed", "queue_timeout", "gateway_saturated", "shutting_down", "superseded"];
pub const PROXY_DISPATCH_REFUSED_TOTAL: Family = Family {
    name: "streamscope_proxy_dispatch_refused_total",
    kind: Kind::Counter,
    unit: "requests",
    help: "Requests the dispatch gate refused, by reason: shed (a sheddable class on a saturated pool), queue_timeout (held to its deadline), gateway_saturated (this replica holds as many as it may), shutting_down, superseded (replaced by the same request sent again).",
    labels: &[Label { name: "reason", values: &DISPATCH_REFUSAL_REASONS }],
    component: Capacity,
    canonical: "Envoy: upstream_rq_pending_overflow",
    ..P
};
pub const PROXY_DISPATCH_OVER_LIMIT_TOTAL: Family = Family {
    name: "streamscope_proxy_dispatch_over_limit_total",
    kind: Kind::Counter,
    unit: "requests",
    help: "Requests over their caller's rate limit that the gate sent on spare capacity (the workspace's setting), since this replica started. Those it does not send are rate-limit refusals, and neither their refusals nor their waits are in the other dispatch figures.",
    component: Capacity,
    canonical: "none (a soft rate limit served from spare capacity)",
    page: Page::Debug,
    ..P
};
pub const PROXY_DISPATCH_QUEUE_DEPTH: Family = Family {
    name: "streamscope_proxy_dispatch_queue_depth",
    unit: "requests",
    help: "Requests waiting for capacity right now.",
    component: Capacity,
    canonical: "vLLM: vllm:num_requests_waiting",
    page: Page::Debug,
    ..P
};
pub const PROXY_DISPATCH_IN_FLIGHT: Family = Family {
    name: "streamscope_proxy_dispatch_in_flight",
    unit: "requests",
    help: "Requests this replica currently has in flight at capacity-limited endpoints.",
    component: Capacity,
    canonical: "Envoy: upstream_rq_active",
    page: Page::Debug,
    ..P
};
/// How a request the dispatch gate decided on left it.
pub const DISPATCH_WAIT_OUTCOMES: [&str; 2] = ["dispatched", "refused"];
pub const PROXY_DISPATCH_WAIT_SECONDS: Family = Family {
    name: "streamscope_proxy_dispatch_wait_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time a request to a capacity-limited endpoint spent at the dispatch gate, observed once when the gate decided, by outcome: dispatched (sent upstream; 0 when a slot was free on arrival) or refused (any refusal reason, dispatch_refused_total says which; 0 when refused on arrival). A held request whose client left before the gate decided is not observed.",
    labels: &[Label { name: "outcome", values: &DISPATCH_WAIT_OUTCOMES }],
    component: Capacity,
    canonical: "vLLM: vllm:request_queue_time_seconds",
    ..P
};

/// The limits that protect one gateway replica's memory
/// (`stats::LimitsReached`).
pub const LIMITS: [&str; 7] = [
    "request_memory",
    "request_too_large",
    "web_fetch_memory",
    "mcp_sessions",
    "run_code",
    "conversations",
    "audit_queue",
];
pub const PROXY_LIMIT_REACHED_TOTAL: Family = Family {
    name: "streamscope_proxy_limit_reached_total",
    kind: Kind::Counter,
    unit: "events",
    help: "Times this replica met one of the limits that protect its memory, by limit: request_memory (the requests in progress hold the whole budget; the new one is answered 429), request_too_large (one request needs more than the whole budget; answered 413), web_fetch_memory (a web fetch refused), mcp_sessions (a new MCP session or its state not kept), run_code (a program found no place, or was stopped because the programs held all the memory they may), conversations (a user's recent turns forgotten, so the next turn starts a new session), audit_queue (a request waited for room for its audit record).",
    labels: &[Label { name: "limit", values: &LIMITS }],
    component: Capacity,
    canonical: "Envoy: overload manager, envoy.overload_actions.*.active",
    ..P
};

// ── Engine readings ─────────────────────────────────────────────────────────

pub const ENGINE_READ_RESULTS: [&str; 3] = ["answered", "not_engine", "failed"];
pub const PROXY_ENGINE_READS_TOTAL: Family = Family {
    name: "streamscope_proxy_engine_reads_total",
    kind: Kind::Counter,
    unit: "reads",
    help: "Reads of an engine's own metrics, by result: answered (a reading), not_engine (a document carrying none of the load gauges), failed (no answer, refused, or unreadable).",
    labels: &[Label { name: "result", values: &ENGINE_READ_RESULTS }],
    component: Providers,
    canonical: "Prometheus: up / scrape_samples_scraped",
    page: Page::Debug,
    ..P
};
pub const PROXY_ENGINE_QUIET_ENDPOINTS: Family = Family {
    name: "streamscope_proxy_engine_quiet_endpoints",
    unit: "endpoints",
    help: "Endpoints this replica reads whose last reading is too old to act on: a waiting-queue bound there is not being applied.",
    component: Providers,
    canonical: "Prometheus: count(up == 0)",
    page: Page::Debug,
    ..P
};

// ── Adaptive concurrency ────────────────────────────────────────────────────

/// `AdaptiveState`'s spellings.
pub const ADAPTIVE_STATES: [&str; 9] = [
    "starting",
    "steady",
    "probing",
    "memory_bound",
    "at_ceiling",
    "latency_bound",
    "engine_queueing",
    "backing_off",
    "no_reading",
];
pub const PROXY_ADAPTIVE_WINDOWS: Family = Family {
    name: "streamscope_proxy_adaptive_windows",
    unit: "windows",
    help: "Learned in-flight limits this replica runs, by the state of each: starting, steady, probing (growing), memory_bound, at_ceiling, latency_bound (token latency above target), engine_queueing, backing_off (preemption or full KV cache), no_reading.",
    labels: &[Label { name: "state", values: &ADAPTIVE_STATES }],
    component: Capacity,
    canonical: "Envoy adaptive concurrency: gradient_controller.concurrency_limit",
    page: Page::Debug,
    ..P
};
pub const ADAPTIVE_DECISIONS: [&str; 5] = ["grew", "stepped_down", "cut_preemption", "cut_kv_full", "idle_restart"];
pub const PROXY_ADAPTIVE_DECISIONS_TOTAL: Family = Family {
    name: "streamscope_proxy_adaptive_decisions_total",
    kind: Kind::Counter,
    unit: "decisions",
    help: "Changes the learned in-flight limits made since the process started, summed over this replica's windows: grew, stepped_down (token latency above target), cut_preemption, cut_kv_full, idle_restart (a window unused for 30 s back to its initial size — no cut). A window that is removed keeps its counts in the total.",
    labels: &[Label { name: "decision", values: &ADAPTIVE_DECISIONS }],
    component: Capacity,
    canonical: "Envoy adaptive concurrency: gradient_controller.rq_blocked",
    page: Page::Debug,
    ..P
};

// ── Upstream health ─────────────────────────────────────────────────────────

pub const BREAKER_TRANSITIONS: [&str; 3] = ["opened", "closed", "trial_failed"];
pub const PROXY_UPSTREAM_BREAKER_TRANSITIONS_TOTAL: Family = Family {
    name: "streamscope_proxy_upstream_breaker_transitions_total",
    kind: Kind::Counter,
    unit: "transitions",
    help: "Breaker transitions: opened (a target taken out of rotation), closed (back in rotation), trial_failed (a trial after the cooldown failed and the breaker opened again).",
    labels: &[Label { name: "transition", values: &BREAKER_TRANSITIONS }],
    component: Providers,
    canonical: "Envoy outlier detection: ejections_enforced_total",
    page: Page::Debug,
    ..P
};

// ── Response cache ──────────────────────────────────────────────────────────

pub const PROXY_CACHE_ENTRIES: Family = Family {
    name: "streamscope_proxy_cache_entries",
    unit: "entries",
    help: "Responses currently held in the in-memory response cache.",
    component: Gateway,
    canonical: "Varnish: n_object",
    page: Page::Debug,
    ..P
};
pub const PROXY_CACHE_BYTES: Family = Family {
    name: "streamscope_proxy_cache_bytes",
    unit: "bytes",
    help: "Bytes those cached responses account for.",
    component: Gateway,
    canonical: "Varnish: SMA.s0.g_bytes",
    page: Page::Debug,
    ..P
};
pub const PROXY_CACHE_MAX_BYTES: Family = Family {
    name: "streamscope_proxy_cache_max_bytes",
    unit: "bytes",
    help: "Global byte ceiling the cache enforces: RESPONSE_CACHE_MAX_MB, or by default a share of the replica's memory limit.",
    component: Gateway,
    canonical: "Varnish: SMA.s0.g_space + g_bytes",
    page: Page::Debug,
    ..P
};
pub const PROXY_CACHE_EVICTIONS_TOTAL: Family = Family {
    name: "streamscope_proxy_cache_evictions_total",
    kind: Kind::Counter,
    unit: "entries",
    help: "Entries dropped to make room for a new one — the cache is undersized for its traffic when this rises against flat cache_entries.",
    component: Gateway,
    canonical: "Varnish: n_lru_nuked",
    page: Page::Debug,
    ..P
};
/// `CacheOutcome`'s spellings.
pub const CACHE_OUTCOMES: [&str; 4] = ["hit", "observe_hit", "miss", "bypass"];
pub const PROXY_CACHE_LOOKUPS_TOTAL: Family = Family {
    name: "streamscope_proxy_cache_lookups_total",
    kind: Kind::Counter,
    unit: "requests",
    help: "Finalized LLM requests under a cache policy, by what the cache did: hit (served from the cache), observe_hit (matched, not served under observe), miss, bypass (the client opted out).",
    labels: &[Label { name: "outcome", values: &CACHE_OUTCOMES }],
    component: Gateway,
    canonical: "Varnish: cache_hit / cache_miss",
    page: Page::Debug,
    ..P
};

// ── Session tracking ────────────────────────────────────────────────────────

pub const PROXY_SESSION_DETECTOR_HELD_BYTES: Family = Family {
    name: "streamscope_proxy_session_detector_held_bytes",
    unit: "bytes",
    help: "Bytes the session detector's recorded turns hold (capped by SESSION_DETECTOR_MAX_MB, or a share of the memory limit).",
    component: Gateway,
    canonical: "none (bounded in-memory map size)",
    page: Page::Debug,
    ..P
};
pub const PROXY_SESSION_DETECTOR_TURNS: Family = Family {
    name: "streamscope_proxy_session_detector_turns",
    unit: "turns",
    help: "Turns the session detector holds, across every user.",
    component: Gateway,
    canonical: "none (bounded in-memory map size)",
    page: Page::Debug,
    ..P
};
pub const PROXY_SESSION_DETECTOR_USERS: Family = Family {
    name: "streamscope_proxy_session_detector_users",
    unit: "users",
    help: "User-and-key pairs the session detector holds turns for.",
    component: Gateway,
    canonical: "none (bounded in-memory map size)",
    page: Page::Debug,
    ..P
};

// ── Budget and rate counters ────────────────────────────────────────────────

pub const PROXY_USAGE_COUNTERS: Family = Family {
    name: "streamscope_proxy_usage_counters",
    unit: "counters",
    help: "Fleet usage counters this gateway holds, by map: its own cumulatives, what admin-api last answered for them, and the fleet totals it received.",
    labels: &[Label { name: "map", values: &["cumulative", "reported", "authoritative"] }],
    component: Gateway,
    canonical: "none (bounded in-memory map size)",
    page: Page::Debug,
    ..P
};

// ── Audit pipeline ──────────────────────────────────────────────────────────

/// Why an audit record never reached the control plane.
pub const AUDIT_LOST_CAUSES: [&str; 2] = ["queue_full", "buffer_full"];
pub const PROXY_AUDIT_RECORDS_LOST_TOTAL: Family = Family {
    name: "streamscope_proxy_audit_records_lost_total",
    kind: Kind::Counter,
    unit: "records",
    help: "Audit records lost for good, by cause: queue_full (no room in the in-memory queue: a request's record under AUDIT_FAIL_MODE=open, an upstream MCP event's in either mode), buffer_full (the on-disk buffer was at its ceiling and its oldest records were removed).",
    labels: &[Label { name: "cause", values: &AUDIT_LOST_CAUSES }],
    component: Audit,
    canonical: "OTel Collector: otelcol_exporter_enqueue_failed_log_records",
    ..P
};
pub const PROXY_OUTBOX_OLDEST_RECORD_AGE_SECONDS: Family = Family {
    name: "streamscope_proxy_outbox_oldest_record_age_seconds",
    unit: "seconds",
    help: "Age of the oldest audit record this gateway has not yet handed to the control plane; 0 when none waits.",
    component: Audit,
    canonical: "Prometheus remote write: prometheus_remote_storage_highest_timestamp_in_seconds minus ..._queue_highest_sent_timestamp_seconds",
    samples: Samples::WhenRead,
    ..P
};
pub const PROXY_PENDING_AUDIT_RECORDS: Family = Family {
    name: "streamscope_proxy_pending_audit_records",
    unit: "records",
    help: "Audit records buffered locally, not yet flushed to the control plane.",
    component: Audit,
    canonical: "Vector: buffer_events",
    samples: Samples::WhenRead,
    page: Page::Debug,
    ..P
};
pub const PROXY_OUTBOX_BYTES: Family = Family {
    name: "streamscope_proxy_outbox_bytes",
    unit: "bytes",
    help: "Bytes the on-disk audit buffer holds (records and the content they carry).",
    component: Audit,
    canonical: "Vector: buffer_byte_size",
    samples: Samples::WhenRead,
    ..P
};
pub const PROXY_OUTBOX_MAX_BYTES: Family = Family {
    name: "streamscope_proxy_outbox_max_bytes",
    unit: "bytes",
    help: "The on-disk audit buffer's ceiling (EDGE_OUTBOX_MAX_MB; 0 for none): past it the oldest records are evicted.",
    component: Audit,
    canonical: "Vector: buffer_max_byte_size",
    ..P
};
pub const PROXY_OUTBOX_SHIPPED_RECORDS_TOTAL: Family = Family {
    name: "streamscope_proxy_outbox_shipped_records_total",
    kind: Kind::Counter,
    unit: "records",
    help: "Audit records admin-api answered for (stored, or refused for their data) and removed from the outbox.",
    component: Audit,
    canonical: "Vector: component_sent_events_total",
    page: Page::Debug,
    ..P
};
pub const PROXY_CONTENT_SHIPPED_BYTES_TOTAL: Family = Family {
    name: "streamscope_proxy_content_shipped_bytes_total",
    kind: Kind::Counter,
    unit: "bytes",
    help: "Bytes of the content bodies sent to admin-api as they travel (inside an ingest request, or a media file sent up by itself), every attempt counted.",
    component: Audit,
    canonical: "Vector: component_sent_event_bytes_total",
    page: Page::Debug,
    ..P
};
pub const PROXY_KNOWN_BODIES: Family = Family {
    name: "streamscope_proxy_known_bodies",
    unit: "bodies",
    help: "Conversation messages and tool sets this gateway knows the content store holds: named by key in an audit record, not carried again.",
    component: Audit,
    canonical: "none (deduplication index size)",
    page: Page::Debug,
    ..P
};
pub const PROXY_KNOWN_BODY_LOOKUPS_TOTAL: Family = Family {
    name: "streamscope_proxy_known_body_lookups_total",
    kind: Kind::Counter,
    unit: "lookups",
    help: "Captured history messages and tool sets looked up among the known bodies, by result.",
    labels: &[Label { name: "result", values: &["hit", "miss"] }],
    component: Audit,
    canonical: "Varnish: cache_hit / cache_miss",
    page: Page::Debug,
    ..P
};

// ── Configuration sync ──────────────────────────────────────────────────────

pub const PROXY_CONFIG_SYNCED_TIMESTAMP_SECONDS: Family = Family {
    name: "streamscope_proxy_config_synced_timestamp_seconds",
    unit: "seconds",
    help: "Unix time of the last config sync answer that left this gateway nothing more to receive; 0 from its start until the first.",
    component: Audit,
    canonical: "Prometheus: prometheus_config_last_reload_success_timestamp_seconds",
    ..P
};
pub const PROXY_CONFIG_REFUSED_BODIES_TOTAL: Family = Family {
    name: "streamscope_proxy_config_refused_bodies_total",
    kind: Kind::Counter,
    unit: "bodies",
    help: "Configuration bodies the control plane sent that this gateway refused because they did not parse: the configuration they carry is not applied here.",
    component: Audit,
    canonical: "Envoy xDS: update_rejected",
    ..P
};
/// What a gateway has of a secret that a secret store holds: the value the store gave;
/// the last value, while the store does not answer; none, for that reason; or none,
/// because the store has no usable value under that name.
pub const SECRET_STATES: [&str; 4] = ["current", "last_value", "unavailable", "missing"];

pub const PROXY_STORED_SECRETS: Family = Family {
    name: "streamscope_proxy_stored_secrets",
    unit: "secrets",
    help: "Secrets this gateway reads from secret stores, by what it has of each.",
    labels: &[Label { name: "state", values: &SECRET_STATES }],
    component: Audit,
    canonical: "External Secrets Operator: externalsecret_status_condition",
    ..P
};
pub const PROXY_CONFIG_RESTART_PENDING: Family = Family {
    name: "streamscope_proxy_config_restart_pending",
    help: "1 when the central setting overrides this gateway last received differ from those it loaded at start, so they take effect only on its next restart; 0 otherwise, and until it first receives them.",
    component: Audit,
    canonical: "Prometheus: prometheus_config_last_reload_successful (inverted: a configuration not in force)",
    page: Page::Debug,
    ..P
};

// ── MCP gateway ─────────────────────────────────────────────────────────────

pub const PROXY_MCP_SESSIONS: Family = Family {
    name: "streamscope_proxy_mcp_sessions",
    unit: "sessions",
    help: "MCP client sessions this gateway holds.",
    component: Tools,
    canonical: "OTel MCP: mcp.server.session.duration (count of open sessions)",
    page: Page::Debug,
    ..P
};
pub const PROXY_MCP_UPSTREAM_SESSIONS: Family = Family {
    name: "streamscope_proxy_mcp_upstream_sessions",
    unit: "sessions",
    help: "Upstream MCP session ids held for client sessions, one per upstream a session reached.",
    component: Tools,
    canonical: "OTel MCP: mcp.client.session.duration (count of open sessions)",
    page: Page::Debug,
    ..P
};
pub const PROXY_MCP_UPSTREAM_HANDSHAKES: Family = Family {
    name: "streamscope_proxy_mcp_upstream_handshakes",
    unit: "connections",
    help: "Upstream MCP connections the gateway opened on its own behalf, one per user, upstream and protocol era.",
    component: Tools,
    canonical: "Envoy: upstream_cx_active",
    page: Page::Debug,
    ..P
};
pub const PROXY_MCP_UPSTREAM_LISTENERS: Family = Family {
    name: "streamscope_proxy_mcp_upstream_listeners",
    unit: "streams",
    help: "Long-lived upstream MCP notification streams this gateway holds open.",
    component: Tools,
    canonical: "Envoy: upstream_rq_active (long-lived streams)",
    page: Page::Debug,
    ..P
};
/// The MCP methods the gateway answers (`outcome::McpMethod`); every
/// notification is one value, anything else `other`.
pub const MCP_METHODS: [&str; 13] = [
    "initialize",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "resources/templates/list",
    "prompts/list",
    "prompts/get",
    "completion/complete",
    "logging/setLevel",
    "ping",
    "notifications/*",
    "other",
];
/// `error.type` of an MCP operation that failed (`outcome::McpErrorType`): a
/// JSON-RPC error, a tool's own reported failure, an upstream failure, an
/// upstream timeout, a refusal by the gateway, or the client went away.
pub const MCP_ERROR_TYPES: [&str; 6] = ["jsonrpc_error", "tool_error", "upstream", "timeout", "refused", "cancelled"];
pub const MCP_SERVER_OPERATION_DURATION_SECONDS: Family = Family {
    name: "mcp_server_operation_duration_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "MCP requests that answered a method, each observed once when it ended: from its arrival to its final answer (a streamed answer's end), by method. One that failed carries error_type: jsonrpc_error, tool_error (the tool reported its own failure), upstream, timeout, refused (by the gateway) or cancelled (the client left); one that succeeded has no such label. A notification channel held open is not timed.",
    labels: &[
        Label { name: "mcp_method_name", values: &MCP_METHODS },
        Label { name: "error_type", values: &MCP_ERROR_TYPES },
    ],
    component: Tools,
    canonical: "OTel MCP: mcp.server.operation.duration",
    samples: Samples::OnUse,
    ..P
};
/// How one connection of a gateway-owned upstream notification stream ended
/// (`upstream_listen::AttemptEnd`).
pub const MCP_LISTENER_RESULTS: [&str; 4] = ["ended", "failed", "egress_refused", "settled_unsupported"];
pub const PROXY_MCP_LISTENER_RECONNECTS_TOTAL: Family = Family {
    name: "streamscope_proxy_mcp_listener_reconnects_total",
    kind: Kind::Counter,
    unit: "connections",
    help: "Connections of the upstream MCP notification streams this gateway holds that ended, by what the listener made of it: ended (the stream closed cleanly), failed (refused, unreachable or broken) and egress_refused (the upstream's address is not on the egress list) are retried after a backoff; settled_unsupported (the upstream offers no stream) is not retried.",
    labels: &[Label { name: "result", values: &MCP_LISTENER_RESULTS }],
    component: Tools,
    canonical: "Envoy: upstream_cx_destroy / upstream_cx_connect_fail",
    page: Page::Debug,
    ..P
};

/// How a program of `run_code` ended (`mcp::run_code`): it gave a result, it
/// raised, it met one of its limits, it ran out of time, it found no place, the
/// sandbox failed, the gateway stopped, its client went away, or the memory for
/// programs was full.
pub const MCP_PROGRAM_RESULTS: [&str; 9] =
    ["ok", "program_error", "limit", "timeout", "busy", "unavailable", "restarting", "client_left", "memory"];
pub const PROXY_MCP_PROGRAMS_TOTAL: Family = Family {
    name: "streamscope_proxy_mcp_programs_total",
    kind: Kind::Counter,
    unit: "programs",
    help: "Programs that models sent to run_code, by how they ended: ok; program_error (the program raised or does not compile); limit (too much work, memory or running time); timeout (45 s, its tools included); busy (no place came free: nothing ran); unavailable (the sandbox failed); restarting (the gateway stopped); client_left; memory (stopped: programs held all the memory they may).",
    labels: &[Label { name: "result", values: &MCP_PROGRAM_RESULTS }],
    component: Tools,
    canonical: "OTel MCP: mcp.server.operation.duration (count)",
    page: Page::Debug,
    ..P
};
pub const PROXY_MCP_PROGRAMS_RUNNING: Family = Family {
    name: "streamscope_proxy_mcp_programs_running",
    unit: "programs",
    help: "Programs of run_code this gateway holds now, those waiting for a tool included.",
    component: Tools,
    canonical: "Envoy: upstream_rq_active",
    page: Page::Debug,
    ..P
};

pub const PROXY_MCP_PROGRAM_MEMORY_HELD_BYTES: Family = Family {
    name: "streamscope_proxy_mcp_program_memory_held_bytes",
    unit: "bytes",
    help: "Memory the programs of run_code hold together (estimated), out of their own budget.",
    component: Tools,
    canonical: "Envoy overload manager: envoy.resource_monitors.fixed_heap (used)",
    page: Page::Debug,
    ..P
};
pub const PROXY_MCP_PROGRAM_MEMORY_LIMIT_BYTES: Family = Family {
    name: "streamscope_proxy_mcp_program_memory_limit_bytes",
    unit: "bytes",
    help: "The budget the programs of run_code share (MCP_PROGRAM_MEMORY_MB, else 20% of the memory limit), 0 when this gateway offers none.",
    component: Tools,
    canonical: "Envoy overload manager: envoy.resource_monitors.fixed_heap (max_heap_size_bytes)",
    page: Page::Debug,
    ..P
};

// ── Web tools ───────────────────────────────────────────────────────────────

pub const PROXY_WEB_FETCH_MEMORY_HELD_BYTES: Family = Family {
    name: "streamscope_proxy_web_fetch_memory_held_bytes",
    unit: "bytes",
    help: "Memory the built-in web fetches in flight hold together (their bodies and extraction, estimated), out of the budget.",
    component: Tools,
    canonical: "Envoy overload manager: overload.<resource>.pressure",
    page: Page::Debug,
    ..P
};
pub const PROXY_WEB_FETCH_MEMORY_LIMIT_BYTES: Family = Family {
    name: "streamscope_proxy_web_fetch_memory_limit_bytes",
    unit: "bytes",
    help: "The budget the built-in web fetches share (WEB_FETCH_MEMORY_MIB).",
    component: Tools,
    canonical: "Envoy overload manager: resource monitor max",
    page: Page::Debug,
    ..P
};
/// The built-in web operations (`web_audit.operation`).
pub const WEB_OPERATIONS: [&str; 2] = ["search", "fetch"];
/// How a web operation ended: `ok`, or its `web_audit.error_category`
/// (`WebError::category`) — every category the vocabulary has.
pub const WEB_OPERATION_RESULTS: [&str; 20] = [
    "ok",
    "config_missing",
    "config_invalid",
    "invalid_arguments",
    "invalid_url",
    "ssrf_refused",
    "scheme_refused",
    "url_filter_denied",
    "upstream_error",
    "rate_limited",
    "oversized",
    "transport_error",
    "internal_error",
    "cancelled",
    "policy_blocked",
    "unsupported_content_type",
    "bot_challenge",
    "max_uses_exceeded",
    "fetch_memory_busy",
    "fetch_memory_exceeded",
];
pub const PROXY_WEB_OPERATIONS_TOTAL: Family = Family {
    name: "streamscope_proxy_web_operations_total",
    kind: Kind::Counter,
    unit: "operations",
    help: "Built-in web searches and fetches this gateway ran (on the Web MCP server or for a model's web tool), each counted once with its audit record, by operation and result: ok, or the audit's error category (bot_challenge: a bot wall answered for the page; url_filter_denied or ssrf_refused: the address is not allowed; oversized or fetch_memory_exceeded: the page is too large; fetch_memory_busy: the fetch memory budget was held by other fetches; …).",
    labels: &[
        Label { name: "operation", values: &WEB_OPERATIONS },
        Label { name: "result", values: &WEB_OPERATION_RESULTS },
    ],
    component: Tools,
    canonical: "OTel: http.client.request.duration{error.type} (count)",
    page: Page::Debug,
    ..P
};

// ── Process resources ───────────────────────────────────────────────────────

pub const PROXY_PROCESS_START_TIME_SECONDS: Family = Family {
    name: "process_start_time_seconds",
    unit: "seconds",
    help: "Start time of the process since the Unix epoch, in seconds.",
    component: Resources,
    canonical: "Prometheus process collector: process_start_time_seconds",
    ..P
};
pub const PROXY_CPU_SECONDS_TOTAL: Family = Family {
    name: "streamscope_proxy_cpu_seconds_total",
    kind: Kind::Counter,
    unit: "seconds",
    help: "Cumulative cgroup CPU time.",
    component: Resources,
    canonical: "cAdvisor: container_cpu_usage_seconds_total",
    presence: Presence::Cgroup,
    ..P
};
pub const PROXY_MEMORY_WORKING_SET_BYTES: Family = Family {
    name: "streamscope_proxy_memory_working_set_bytes",
    unit: "bytes",
    help: "Cgroup memory working set.",
    component: Resources,
    canonical: "cAdvisor: container_memory_working_set_bytes",
    presence: Presence::Cgroup,
    ..P
};
pub const PROXY_MEMORY_LIMIT_BYTES: Family = Family {
    name: "streamscope_proxy_memory_limit_bytes",
    unit: "bytes",
    help: "Cgroup memory limit (memory.max).",
    component: Resources,
    canonical: "cAdvisor: container_spec_memory_limit_bytes",
    presence: Presence::Cgroup,
    ..P
};
pub const PROXY_PROCESS_RSS_BYTES: Family = Family {
    name: "streamscope_proxy_process_rss_bytes",
    unit: "bytes",
    help: "The process's resident set now.",
    component: Resources,
    canonical: "Prometheus process collector: process_resident_memory_bytes",
    presence: Presence::Feature("alloc-stats"),
    page: Page::Debug,
    ..P
};
pub const PROXY_PROCESS_PEAK_RSS_BYTES: Family = Family {
    name: "streamscope_proxy_process_peak_rss_bytes",
    unit: "bytes",
    help: "The largest resident set the process has had.",
    component: Resources,
    canonical: "Linux: VmHWM",
    presence: Presence::Feature("alloc-stats"),
    page: Page::Debug,
    ..P
};

/// Every gateway family, in catalog order.
pub const PROXY_FAMILIES: &[Family] = &[
    PROXY_BUILD_INFO,
    PROXY_REQUESTS_TOTAL,
    PROXY_REQUEST_OUTCOMES_TOTAL,
    PROXY_REQUEST_MEMORY_HELD_BYTES,
    PROXY_REQUEST_MEMORY_LIMIT_BYTES,
    PROXY_VENDOR_CHANNEL_REQUESTS_TOTAL,
    PROXY_ACTIVE_STREAMS,
    PROXY_OVERHEAD_SECONDS,
    PROXY_GUARDRAIL_SCAN_SECONDS,
    PROXY_REQUEST_DURATION_SECONDS,
    GEN_AI_INFERENCE_DURATION_SECONDS,
    GEN_AI_EMBEDDINGS_DURATION_SECONDS,
    GEN_AI_TIME_TO_FIRST_CHUNK_SECONDS,
    GEN_AI_TIME_PER_OUTPUT_CHUNK_SECONDS,
    GEN_AI_INPUT_TOKENS_TOTAL,
    GEN_AI_OUTPUT_TOKENS_TOTAL,
    PROXY_UPSTREAM_BREAKERS,
    PROXY_DISPATCH_HELD_TOTAL,
    PROXY_DISPATCH_REFUSED_TOTAL,
    PROXY_DISPATCH_OVER_LIMIT_TOTAL,
    PROXY_DISPATCH_QUEUE_DEPTH,
    PROXY_DISPATCH_IN_FLIGHT,
    PROXY_DISPATCH_WAIT_SECONDS,
    PROXY_LIMIT_REACHED_TOTAL,
    PROXY_ENGINE_READS_TOTAL,
    PROXY_ENGINE_QUIET_ENDPOINTS,
    PROXY_ADAPTIVE_WINDOWS,
    PROXY_ADAPTIVE_DECISIONS_TOTAL,
    PROXY_UPSTREAM_BREAKER_TRANSITIONS_TOTAL,
    PROXY_CACHE_ENTRIES,
    PROXY_CACHE_BYTES,
    PROXY_CACHE_MAX_BYTES,
    PROXY_CACHE_EVICTIONS_TOTAL,
    PROXY_CACHE_LOOKUPS_TOTAL,
    PROXY_SESSION_DETECTOR_HELD_BYTES,
    PROXY_SESSION_DETECTOR_TURNS,
    PROXY_SESSION_DETECTOR_USERS,
    PROXY_USAGE_COUNTERS,
    PROXY_AUDIT_RECORDS_LOST_TOTAL,
    PROXY_OUTBOX_OLDEST_RECORD_AGE_SECONDS,
    PROXY_PENDING_AUDIT_RECORDS,
    PROXY_OUTBOX_BYTES,
    PROXY_OUTBOX_MAX_BYTES,
    PROXY_OUTBOX_SHIPPED_RECORDS_TOTAL,
    PROXY_CONTENT_SHIPPED_BYTES_TOTAL,
    PROXY_KNOWN_BODIES,
    PROXY_KNOWN_BODY_LOOKUPS_TOTAL,
    PROXY_CONFIG_SYNCED_TIMESTAMP_SECONDS,
    PROXY_CONFIG_REFUSED_BODIES_TOTAL,
    PROXY_STORED_SECRETS,
    PROXY_CONFIG_RESTART_PENDING,
    PROXY_MCP_SESSIONS,
    PROXY_MCP_UPSTREAM_SESSIONS,
    PROXY_MCP_UPSTREAM_HANDSHAKES,
    PROXY_MCP_UPSTREAM_LISTENERS,
    MCP_SERVER_OPERATION_DURATION_SECONDS,
    PROXY_MCP_LISTENER_RECONNECTS_TOTAL,
    PROXY_MCP_PROGRAMS_TOTAL,
    PROXY_MCP_PROGRAMS_RUNNING,
    PROXY_MCP_PROGRAM_MEMORY_HELD_BYTES,
    PROXY_MCP_PROGRAM_MEMORY_LIMIT_BYTES,
    PROXY_WEB_FETCH_MEMORY_HELD_BYTES,
    PROXY_WEB_FETCH_MEMORY_LIMIT_BYTES,
    PROXY_WEB_OPERATIONS_TOTAL,
    PROXY_PROCESS_START_TIME_SECONDS,
    PROXY_CPU_SECONDS_TOTAL,
    PROXY_MEMORY_WORKING_SET_BYTES,
    PROXY_MEMORY_LIMIT_BYTES,
    PROXY_PROCESS_RSS_BYTES,
    PROXY_PROCESS_PEAK_RSS_BYTES,
];
