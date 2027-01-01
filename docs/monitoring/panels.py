"""The monitoring dashboard, defined once for every tool: its rows, its panels and the limit of each.

The Grafana, Kibana and Zabbix generators read this file, so the three dashboards show the same
panels, under the same titles, with the same limits; `prometheus/generate.py` reads the limits for its
alerts, and names in each alert the panel that shows what it found. `Panel.expr` is the panel's
definition, in PromQL over the metric catalog: Grafana runs it as it is, the other two write the same
figure in their own language.

To add a panel, take one away: the dashboard holds at most 36 (held by a test of the metric catalog).
A panel answers one of two questions: "is this part healthy?" (a tile, first row) or "why is it not?"
(a chart, in its component's row).
"""
from dataclasses import dataclass, field

# ── Limits, shared by the alerts and the panels ─────────────────────────────
AVAILABILITY_BUDGET = 0.001      # share of the requests that may end as the gateway's own 5xx
BURN_FAST = 14.4                 # burn rate that pages over one hour
OVERHEAD_LE = "0.065536"         # a request is slow past this many seconds in the gateway: a bucket bound
OVERHEAD_BUDGET = 0.01           # share of the requests that may be slow
FEWEST = 5                       # an alert on a share needs this many: one failed request at night wakes nobody
PROVIDER_FAILING = 0.10          # share of a provider's calls that fail
REFUSED_SHARE = 0.05             # share of the model requests refused for want of capacity
NO_CAPACITY = ("shed", "queue_timeout", "gateway_saturated")
SLOT_WAIT_SECONDS = 30           # p95 wait for a free slot
LIMIT_TIMES = 5                  # times one limit is reached in 15 minutes
AUDIT_DELAY_SECONDS = 900        # age of the oldest audit record not sent
OUTBOX_FULL = 0.95               # share of the audit buffer's ceiling
CONFIG_STALE_SECONDS = 300       # age of a gateway's configuration
GUARDRAIL_UNREAD = 0.10          # share of the guardrail checks with no answer
ADMIN_ERRORS = 0.05              # share of the admin API's answers that are 5xx
SIGN_IN_REFUSED = 1              # refused sign-ins a second
WORKER_RUNS = 3                  # a job is overdue after this many times its own interval
MEMORY_NEAR = 0.90               # share of the container's memory limit

OUTCOMES = "streamscope_proxy_request_outcomes_total"
OVERHEAD = "streamscope_proxy_overhead_seconds"
CALLS = "gen_ai_client_inference_duration_seconds"
EMBEDDINGS = "gen_ai_client_embeddings_duration_seconds"
# The failures that are the provider's, or the operator's account with it: not a request the client
# made wrongly (400, 404, 413, 422).
PROVIDER_FAULTS = "401|402|403|408|429|500|502|503|504|529|timeout|connection_error|_OTHER"
# When a gateway last held current configuration: since it started, for one that never did.
CONFIG_AGE = (
    "time() - (\n"
    "  streamscope_proxy_config_synced_timestamp_seconds > 0\n"
    "  or on (job, instance) (process_start_time_seconds and on (job, instance) streamscope_proxy_config_synced_timestamp_seconds)\n"
    ")")
WORKER_LAST = "max by (job, worker) (streamscope_admin_worker_last_success_timestamp_seconds)"
WORKER_INTERVAL = "max by (job, worker) (streamscope_admin_worker_interval_seconds)"
MEMORY_SHARE = ("(streamscope_proxy_memory_working_set_bytes / streamscope_proxy_memory_limit_bytes)\n"
                "or (streamscope_admin_memory_working_set_bytes / streamscope_admin_memory_limit_bytes)")


def calls(match, window, by):
    """Calls to providers a second, embeddings included."""
    m = f"{{{match}}}" if match else ""
    return f"sum by ({by}) (rate({CALLS}_count{m}[{window}]) or rate({EMBEDDINGS}_count{m}[{window}]))"


def refused_share(window, by=""):
    """How many of the model requests ended refused for want of capacity: one that a fallback answered did not."""
    by, models = f" by ({by})" if by else "", 'surface=~"llm|media"'
    return (f'sum{by} (rate({OUTCOMES}{{{models},reason=~"{"|".join(NO_CAPACITY)}"}}[{window}]))\n/\n'
            f'sum{by} (rate({OUTCOMES}{{{models}}}[{window}]))')


def slot_wait(window, by):
    return (f"histogram_quantile(0.95, sum by ({by}le) (\n"
            f'  rate(streamscope_proxy_dispatch_wait_seconds_bucket{{outcome="dispatched"}}[{window}])\n))')


def p95(name, by, window="5m", match=""):
    m = f"{{{match}}}" if match else ""
    return f"histogram_quantile(0.95, sum by ({by}le) (rate({name}_bucket{m}[{window}])))"


# ── Panels ──────────────────────────────────────────────────────────────────
# Units: count, per_second, share (0..1), seconds, cores.
RED, AMBER = "critical", "warning"
# The colour of a chart's lines, in the order the chart names them.
COLOURS = ("#257DE0", "#F47230", "#00A888", "#F2A600", "#EE7FAC", "#7A5CD6", "#3AA6C9", "#9A7B1F", "#C23B5E",
           "#5B8C3E", "#B05FC1", "#4A6FA5", "#D98C5F", "#2F7F79", "#8A8F98", "#9E9E5A")


@dataclass(frozen=True)
class Limit:
    """Where a panel stops being healthy: past `value` (`below`: under it), as serious as the alert it
    belongs to."""
    value: float
    severity: str
    below: bool = False


@dataclass(frozen=True)
class Series:
    """One query of a chart. `legend` names its lines: a text, or {label} for a label's value."""
    expr: str
    legend: str


@dataclass(frozen=True)
class Panel:
    id: str
    title: str
    # What it shows and what to do when it is past its limit, for a reader who opens it for the first time.
    description: str
    unit: str
    series: tuple
    limit: Limit | None = None
    # Which service's metrics it reads: gateway, admin, both. Zabbix, which has a template for each, splits by it.
    service: str = "gateway"
    stacked: bool = False
    # A chart that compares the present values instead of drawing them over time.
    bars: bool = False
    # Tiles: the limit in words, shown with the figure.
    note: str = ""
    # Tiles: how many there are in all ("2 of 3"), in PromQL.
    total: str = ""
    # Tiles: words for a value that says more than its number, and a word after any other number.
    words: dict = field(default_factory=dict, hash=False)
    suffix: str = ""
    # What to say when there is nothing to show.
    empty: str = "no data"
    # Charts: the words for each value of a label. Their order is the order of COLOURS.
    names: dict = field(default_factory=dict, hash=False)

    @property
    def expr(self):
        return self.series[0].expr


NO_TRAFFIC = "no traffic"
NONE = "none"        # a chart that shows only what went wrong, when nothing did
NO_ALERT = "No alert is firing"

PROVIDERS = {
    "anthropic": "Anthropic", "openai": "OpenAI", "vllm": "vLLM", "gcp.gemini": "Gemini", "gcp.vertex_ai": "Vertex AI",
    "azure.ai.openai": "Azure OpenAI", "aws.bedrock": "Bedrock", "mistral": "Mistral", "groq": "Groq",
    "together": "Together", "fireworks": "Fireworks", "deepseek": "DeepSeek", "openrouter": "OpenRouter",
    "nvidia": "NVIDIA", "ollama": "Ollama", "other": "Other"}
REASONS = {
    "internal": "Internal", "queue_timeout": "Queue timed out", "gateway_saturated": "Saturated", "shed": "Shed",
    "shutting_down": "Shutting down", "no_route": "No route", "guardrail_unavailable": "Guardrail not available",
    "superseded": "Replaced by a newer request", "egress_refused": "Address refused", "unclassified": "Not classified"}
QUEUE = {"queue_timeout": "Timed out", "shed": "Shed", "gateway_saturated": "Saturated",
         "shutting_down": "Shutting down", "superseded": "Replaced by a newer request"}
LIMITS = {"request_memory": "Request memory", "web_fetch_memory": "Web fetch memory", "mcp_sessions": "MCP sessions",
          "run_code": "Programs", "request_too_large": "Request too large", "conversations": "Conversations",
          "audit_queue": "Audit queue"}
MCP_METHODS = {"tools/call": "tools/call", "tools/list": "tools/list", "resources/read": "resources/read",
               "initialize": "initialize", "resources/list": "resources/list", "prompts/get": "prompts/get",
               "prompts/list": "prompts/list", "resources/templates/list": "resources/templates/list",
               "completion/complete": "completion/complete", "logging/setLevel": "logging/setLevel", "ping": "ping",
               "notifications/*": "notifications", "other": "Other"}
MCP_CAUSES = {"tool_error": "Tool error", "upstream": "Upstream", "timeout": "Timeout", "jsonrpc_error": "Protocol error",
              "refused": "Refused", "cancelled": "Cancelled"}
JOBS = {"retention": "Retention", "alerts": "Alerts", "agent": "Expert analysis", "model_autosync": "Model sync",
        "usage_janitor": "Usage clean-up", "export": "Export", "mcp_oauth_cleanup": "MCP sign-in clean-up",
        "idp_keys": "Identity provider keys", "appliance_upgrade": "Appliance upgrade", "seed_sync": "Seed sync",
        "reseal": "Encryption key change"}


def tile(id, title, note, description, unit, expr, limit, *, service="gateway", total="", words=None, suffix="",
         empty="no data"):
    return Panel(id, title, description, unit, (Series(expr, title),), limit, service, note=note, total=total,
                 words=words or {}, suffix=suffix, empty=empty)


def chart(id, title, description, unit, *series, limit=None, service="gateway", stacked=False, bars=False, names=None,
          empty="no data"):
    return Panel(id, title, description, unit, tuple(Series(e, l) for e, l in series), limit, service, stacked, bars,
                 names=names or {}, empty=empty)


def seen(build):
    """The replicas that reported in the last hour."""
    return f"count(count by (job, instance) (count_over_time({build}[1h])))"


@dataclass(frozen=True)
class Row:
    id: str
    title: str
    question: str
    panels: tuple


BY_PROVIDER = "gen_ai_provider_name"
FAILING = (calls(f'error_type=~"{PROVIDER_FAULTS}"', "10m", BY_PROVIDER) + "\n  /\n  " + calls("", "10m", BY_PROVIDER))

TILES = Row("health", "Is everything healthy?", "", (
    tile("gateways", "Gateways", "Red at 0",
         "Gateway replicas that report, of those that reported in the last hour. Red at 0: no gateway answers, or none "
         "is scraped.",
         "count", "count(streamscope_proxy_build_info) or vector(0)", Limit(1, RED, below=True),
         total=seen("streamscope_proxy_build_info")),
    tile("gateway_errors", "Gateway errors, 1 h", "Red from 1.44 %",
         "Share of the requests of the last hour that failed because of the gateway itself. A provider's errors and "
         "refusals by policy do not count. If red, open Gateway errors by reason.",
         "share",
         f'(sum(increase({OUTCOMES}{{origin="gateway",class="5xx"}}[1h])) or vector(0))\n/\nsum(increase({OUTCOMES}[1h]))',
         Limit(BURN_FAST * AVAILABILITY_BUDGET, RED), empty=NO_TRAFFIC),
    tile("slowed", "Slowed by the gateway", "Over 65 ms. Limit 1 %",
         "Share of the requests of the last hour that spent more than 65 ms in the gateway itself, the provider's time "
         "not counted. If amber, open Time spent in the gateway and CPU cores used.",
         "share",
         f'1 - sum(increase({OVERHEAD}_bucket{{le="{OVERHEAD_LE}"}}[1h])) / sum(increase({OVERHEAD}_count[1h]))',
         Limit(OVERHEAD_BUDGET, AMBER), empty=NO_TRAFFIC),
    tile("providers", "Providers", "Limit 10 % failed",
         "Providers with more than 10 % of their calls failed in the last 10 minutes. If amber, open Failed calls by "
         "provider to see which.",
         "count", f"count(\n  {FAILING}\n  > {PROVIDER_FAILING:g}\n)\nor 0 * count({calls('', '10m', BY_PROVIDER)} > 0)",
         Limit(0, AMBER), words={0: "All answer"}, suffix="failing", empty=NO_TRAFFIC),
    tile("refused", "Refused, no capacity", "Limit 5 %",
         "Share of the model requests of the last 10 minutes refused because every server that could answer was busy, "
         "or the gateway itself was full. If amber, open the Capacity row.",
         "share", f"(\n{refused_share('10m')}\n)\nor 0 * (sum(rate({OUTCOMES}{{surface=~\"llm|media\"}}[10m])) > 0)",
         Limit(REFUSED_SHARE, AMBER), empty=NO_TRAFFIC),
    tile("audit_lost", "Audit records lost", "Red above 0",
         "Audit records of the last hour that are lost for good: dropped at the gateway, or refused by the control "
         "plane. Anything above 0 needs attention.",
         "count",
         "sum(\n  increase(streamscope_proxy_audit_records_lost_total[1h])\n"
         "  or increase(streamscope_admin_audit_rows_lost_total[1h])\n"
         '  or increase(streamscope_admin_edge_ingest_shares_total{outcome="rejected"}[1h])\n)',
         Limit(0, RED), service="both"),
    tile("audit_delay", "Audit delay", "Limit 15 min",
         "Age of the oldest audit record a gateway has not yet handed to the control plane. If amber, the gateway does "
         "not reach the control plane: nothing is lost until the audit buffer is full.",
         "seconds", "max(streamscope_proxy_outbox_oldest_record_age_seconds)", Limit(AUDIT_DELAY_SECONDS, AMBER)),
    tile("config_age", "Configuration age", "Red from 5 min",
         "How long the gateway that is furthest behind has not held the current configuration. If red, revoked keys "
         "and removed providers may still be served there.",
         "seconds", f"max({CONFIG_AGE})", Limit(CONFIG_STALE_SECONDS, RED)),
    tile("control_plane", "Control plane", "Red if degraded or 0",
         "Admin API replicas that serve, of those that reported in the last hour. Red at 0: none reports, or one "
         "started degraded and answers every request with an error.",
         "count",
         "(count(streamscope_admin_build_info) or vector(0)) * (1 - (max(streamscope_admin_degraded) or vector(0)))",
         Limit(1, RED, below=True), service="admin", total=seen("streamscope_admin_build_info")),
    tile("db_waits", "Database waits failed", "Limit 0",
         "Requests of the last 15 minutes that got no database connection in time. If amber, open Connections in use.",
         "count", "sum(increase(streamscope_admin_db_pool_acquire_timeouts_total[15m]))", Limit(0, AMBER),
         service="admin"),
    tile("jobs_overdue", "Jobs overdue", f"Limit {WORKER_RUNS} missed runs",
         f"Background jobs that have not succeeded for {WORKER_RUNS} times their own interval. If amber, look at Time "
         "since each job last succeeded.",
         "count",
         f"count(time() - {WORKER_LAST} > {WORKER_RUNS} * {WORKER_INTERVAL})\nor 0 * count({WORKER_LAST})",
         Limit(0, AMBER), service="admin", total=f"count({WORKER_LAST} and {WORKER_INTERVAL})"),
    tile("memory", "Fullest memory", "Limit 90 %",
         "Memory of the process that is nearest to its container's limit; past the limit it is killed. If amber, open "
         "Memory, share of limit.",
         "share", f"max({MEMORY_SHARE})", Limit(MEMORY_NEAR, AMBER), service="both"),
))

ROWS = (
    Row("gateway", "Gateway", "Are callers served, and is the gateway itself the cause when they are not?", (
        chart("requests", "Requests by result",
              "Requests a second. Client error: refused for what the client asked or may do (a bad request, a key, a "
              "budget, a policy), or ended by the client.",
              "per_second",
              (f'sum(rate({OUTCOMES}{{origin="none"}}[5m]))', "Served"),
              (f'sum(rate({OUTCOMES}{{origin="upstream"}}[5m]))', "Provider error"),
              (f'sum(rate({OUTCOMES}{{origin="client"}}[5m]) or rate({OUTCOMES}{{origin="gateway",class!="5xx"}}[5m]))',
               "Client error"),
              (f'sum(rate({OUTCOMES}{{origin="gateway",class="5xx"}}[5m]))', "Gateway error"),
              stacked=True, empty=NO_TRAFFIC),
        chart("errors_by_reason", "Gateway errors by reason",
              "The gateway's own server errors a minute, by reason. The log line of the request says more.",
              "per_minute",
              (f'60 * sum by (reason) (rate({OUTCOMES}{{origin="gateway",class="5xx"}}[5m])) > 0', "{reason}"),
              stacked=True, names=REASONS, empty=NONE),
        chart("overhead", "Time spent in the gateway",
              "Time the gateway itself adds to a request, the provider's not counted. p50: half of the requests take "
              "less. p99: all but the slowest 1 % take less.",
              "seconds",
              (f"histogram_quantile(0.5, sum by (le) (rate({OVERHEAD}_bucket[5m])))", "p50"),
              (f"histogram_quantile(0.99, sum by (le) (rate({OVERHEAD}_bucket[5m])))", "p99"),
              limit=Limit(float(OVERHEAD_LE), AMBER), empty=NO_TRAFFIC),
        chart("tokens", "Tokens",
              "Tokens a minute the providers counted, cached input and reasoning included.", "per_minute",
              ("60 * sum(rate(gen_ai_client_inference_usage_input_tokens_total[5m]))", "Input"),
              ("60 * sum(rate(gen_ai_client_inference_usage_output_tokens_total[5m]))", "Output"), empty=NO_TRAFFIC),
    )),
    Row("providers", "Providers", "Which provider fails or is slow?", (
        chart("provider_failures", "Failed calls by provider",
              "Share of each provider's calls that failed because of the provider or your account with it (key, quota, "
              "payment). A failure that a fallback hid from the client is counted. A request the client made wrongly "
              "is not.", "share",
              # A provider with no failed call is on the chart, at 0.
              ("(\n  " + calls(f'error_type=~"{PROVIDER_FAULTS}"', "5m", BY_PROVIDER) + "\n  or 0 * "
               + calls("", "5m", BY_PROVIDER) + "\n)\n/\n" + calls("", "5m", BY_PROVIDER), f"{{{BY_PROVIDER}}}"),
              limit=Limit(PROVIDER_FAILING, AMBER), names=PROVIDERS, empty=NO_TRAFFIC),
        chart("provider_time", "Response time by provider, p95",
              "95 % of the calls end within this time, from when the gateway sent them to the last byte.", "seconds",
              (p95(CALLS, f"{BY_PROVIDER}, "), f"{{{BY_PROVIDER}}}"), names=PROVIDERS, empty=NO_TRAFFIC),
        chart("first_chunk", "Time to first chunk, p95",
              "How long a streamed answer takes to start.", "seconds",
              (p95("gen_ai_client_inference_time_to_first_chunk_seconds", f"{BY_PROVIDER}, "), f"{{{BY_PROVIDER}}}"),
              names=PROVIDERS, empty=NO_TRAFFIC),
        chart("output_chunk", "Time per output chunk, p95",
              "Time between two pieces of a streamed answer. It rises when the model writes slowly.", "seconds",
              (p95("gen_ai_client_inference_time_per_output_chunk_seconds", f"{BY_PROVIDER}, "), f"{{{BY_PROVIDER}}}"),
              names=PROVIDERS, empty=NO_TRAFFIC),
    )),
    Row("capacity", "Capacity", "Do requests wait or get refused because something is full?", (
        chart("slot_wait", "Wait for a free slot, p95",
              "How long a request waits for a server of its model to be free.", "seconds",
              (slot_wait("5m", ""), "Wait"), limit=Limit(SLOT_WAIT_SECONDS, AMBER), empty=NO_TRAFFIC),
        chart("refusals", "Refused by the queue",
              "How often a minute a request found no room at a server or in the gateway, by reason. A fallback may "
              "still have answered it.", "per_minute",
              ("60 * sum by (reason) (rate(streamscope_proxy_dispatch_refused_total[5m])) > 0", "{reason}"),
              stacked=True, names=QUEUE, empty=NONE),
        chart("limits", "Limits reached",
              "How often a minute a gateway met one of the limits that protect its memory. If one is met again and "
              "again, give the gateway more memory or add a replica.", "per_minute",
              ("60 * sum by (limit) (rate(streamscope_proxy_limit_reached_total[5m])) > 0", "{limit}"),
              stacked=True, names=LIMITS, empty=NONE),
    )),
    Row("audit", "Audit and configuration", "Is every record on its way, and do the gateways hold current settings?", (
        chart("oldest_record", "Oldest record not sent yet",
              "Age of the oldest audit record each gateway still holds.", "seconds",
              ("max by (instance) (streamscope_proxy_outbox_oldest_record_age_seconds)", "{instance}"),
              limit=Limit(AUDIT_DELAY_SECONDS, AMBER)),
        chart("buffer", "Audit buffer used",
              "How full each gateway's audit buffer is. When it is full, the oldest records are lost.", "share",
              ("max by (instance) (streamscope_proxy_outbox_bytes / (streamscope_proxy_outbox_max_bytes > 0))",
               "{instance}"), limit=Limit(OUTBOX_FULL, RED)),
        chart("config_ages", "Age of the configuration",
              "How long each gateway has not held the current configuration. It stays at a few seconds while the "
              "gateway reaches the control plane.", "seconds",
              (f"max by (instance) ({CONFIG_AGE})", "{instance}"), limit=Limit(CONFIG_STALE_SECONDS, RED)),
    )),
    Row("tools", "Tools and guardrail", "Do MCP tools and safety checks answer?", (
        chart("mcp_time", "MCP duration by method, p95",
              "95 % of the MCP requests end within this time.", "seconds",
              (p95("mcp_server_operation_duration_seconds", "mcp_method_name, "), "{mcp_method_name}"),
              names=MCP_METHODS, empty=NO_TRAFFIC),
        chart("mcp_failures", "MCP failures by cause",
              "MCP requests a minute that failed, by cause: a tool's own error, the MCP server, a refusal by policy.",
              "per_minute",
              ('60 * sum by (error_type) (rate(mcp_server_operation_duration_seconds_count{error_type!=""}[5m])) > 0',
               "{error_type}"), stacked=True, names=MCP_CAUSES, empty=NONE),
        chart("guardrail_unread", "Guardrail checks with no answer",
              "Share of the guardrail checks that got no answer in time: those messages were not checked.", "share",
              ('sum(rate(streamscope_proxy_guardrail_scan_seconds_count{outcome="unread"}[5m]))\n/\n'
               "sum(rate(streamscope_proxy_guardrail_scan_seconds_count[5m]))", "Not answered"),
              limit=Limit(GUARDRAIL_UNREAD, AMBER), empty=NO_TRAFFIC),
    )),
    Row("control_plane", "Control plane", "Do the console and its API work?", (
        chart("admin_responses", "Responses by class",
              "Answers of the admin API a second, by HTTP status class. A 5xx is an error of the control plane.",
              "per_second",
              ("sum by (class) (rate(streamscope_admin_http_responses_total[5m])) > 0", "{class}"), service="admin",
              stacked=True, names={c: c for c in ("2xx", "4xx", "5xx", "3xx", "1xx", "other")}),
        chart("admin_time", "Response time, p95",
              "95 % of the admin API's requests are answered within this time.", "seconds",
              (p95("streamscope_admin_http_request_duration_seconds", ""), "Admin API"), service="admin"),
        chart("sign_ins", "Sign-ins that did not succeed",
              "Sign-in attempts a minute that were refused, rate limited, or could not be checked.", "per_minute",
              ('60 * sum by (result) (rate(streamscope_admin_auth_attempts_total{result!="ok"}[5m]))', "{result}"),
              service="admin", stacked=True,
              names={"refused": "Refused", "rate_limited": "Rate limited", "error": "Error"}),
    )),
    Row("database", "Database and background jobs", "Is the database reachable, and does each job still succeed?", (
        chart("db_connections", "Connections in use",
              "Database connections each admin API replica uses now, and the most a replica may open.", "count",
              ("sum by (instance) (streamscope_admin_db_pool_connections)"
               " - sum by (instance) (streamscope_admin_db_pool_idle_connections)", "{instance}"),
              ("max(streamscope_admin_db_pool_max_connections)", "Most allowed"), service="admin"),
        chart("jobs", "Time since each job last succeeded",
              f"Each background job: the time since it last succeeded, of the time it may take. It may take "
              f"{WORKER_RUNS} of its own intervals; a full bar is overdue.",
              "share", (f"(time() - {WORKER_LAST}) / ({WORKER_RUNS} * {WORKER_INTERVAL})", "{worker}"),
              limit=Limit(1, AMBER), service="admin", bars=True, names=JOBS),
    )),
    Row("resources", "Resources", "Is a process close to its limit?", (
        chart("memory_used", "Memory, share of limit",
              "Memory of the fullest replica of each service, as a share of its container's limit. A drop to near 0 is "
              "a restart.", "share",
              ("max(streamscope_proxy_memory_working_set_bytes / streamscope_proxy_memory_limit_bytes)", "Gateway (fullest)"),
              ("max(streamscope_admin_memory_working_set_bytes / streamscope_admin_memory_limit_bytes)", "Admin API (fullest)"),
              limit=Limit(MEMORY_NEAR, AMBER), service="both"),
        chart("cpu", "CPU cores used",
              "Processor cores the replicas of each service use together.", "cores",
              ("sum(rate(streamscope_proxy_cpu_seconds_total[5m]))", "Gateways"),
              ("sum(rate(streamscope_admin_cpu_seconds_total[5m]))", "Admin API"), service="both"),
    )),
)

# Above the tiles: the alerts that fire now. Below the charts: where the other figures are.
ALERTS_TITLE = "Alerts that fire now"
FOOTER = ("Not on this dashboard: the debug page",
          "Detailed figures stay available at `/metrics/debug` for support work: memory held by each part, requests in "
          "flight, engine reads, MCP sessions, the response cache. They have no chart and no alert.")

# The chart that says why a tile is not green.
OPENS = {"gateways": "requests", "gateway_errors": "errors_by_reason", "slowed": "overhead", "providers": "provider_failures",
         "refused": "refusals", "audit_lost": "buffer", "audit_delay": "oldest_record", "config_age": "config_ages",
         "control_plane": "admin_responses", "db_waits": "db_connections", "jobs_overdue": "jobs", "memory": "memory_used"}

ALL_ROWS = (TILES, *ROWS)
PANELS = {p.id: p for row in ALL_ROWS for p in row.panels}
assert len(PANELS) == sum(len(r.panels) for r in ALL_ROWS) <= 36
assert len({p.title for p in PANELS.values()}) == len(PANELS)


def title(panel_id):
    return PANELS[panel_id].title


def colours(panel):
    """The colour of each line a chart names, by its words."""
    words = list(panel.names.values()) or [s.legend for s in panel.series if not s.legend.startswith("{")]
    return dict(zip(words, COLOURS))
