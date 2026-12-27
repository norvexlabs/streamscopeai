//! The admin API's families (`streamscope_admin_*`).

use super::Category::*;
use super::{BASE, Family, Kind, Label, Presence, STATUS_CLASSES, Samples, Service};

const A: Family = Family { service: Service::Admin, ..BASE };

// ── Admin API traffic ───────────────────────────────────────────────────────

pub const ADMIN_BUILD_INFO: Family = Family {
    name: "streamscope_admin_build_info",
    help: "Build information (constant 1).",
    labels: &[Label { name: "version", values: &[] }],
    category: AdminHttp,
    canonical: "Prometheus: <component>_build_info",
    ..A
};
pub const ADMIN_DEGRADED: Family = Family {
    name: "streamscope_admin_degraded",
    help: "1 when this replica booted degraded (a start-up step such as a migration failed with the database reachable): it answers every API request 503 MIGRATION_FAILED and reports only its build, its process figures and this gauge. 0 on a normal boot.",
    category: AdminHttp,
    canonical: "kube-state-metrics: kube_pod_status_ready (inverted: 1 = up but not serving)",
    ..A
};
pub const ADMIN_HTTP_RESPONSES_TOTAL: Family = Family {
    name: "streamscope_admin_http_responses_total",
    kind: Kind::Counter,
    unit: "requests",
    help: "Responses served on the main API listener, by HTTP status class.",
    labels: &[Label { name: "class", values: &STATUS_CLASSES }],
    category: AdminHttp,
    canonical: "OTel HTTP: http.server.request.duration count by http.response.status_code",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_HTTP_REQUEST_DURATION_SECONDS: Family = Family {
    name: "streamscope_admin_http_request_duration_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time from a request's arrival on the main API listener to its response headers, for every route but the gateways' own protocol (configuration sync holds a quiet answer for seconds; ingest has its own histogram), whose responses are still counted by class.",
    category: AdminHttp,
    canonical: "OTel HTTP: http.server.request.duration",
    presence: Presence::NormalBoot,
    ..A
};

// ── Sign-in ─────────────────────────────────────────────────────────────────

/// How a caller authenticated (`middleware::AuthMethod`'s spellings): a
/// console or portal password, the OpenID Connect callback, the trusted claim
/// exchange, an `ak-` automation key, or an OAuth token request of the CLI or
/// of an MCP client.
pub const AUTH_METHODS: [&str; 7] =
    ["console_password", "portal_password", "oidc", "claim_exchange", "automation_key", "cli_token", "mcp_token"];
/// What became of one authentication attempt.
pub const AUTH_RESULTS: [&str; 4] = ["ok", "refused", "rate_limited", "error"];
pub const ADMIN_AUTH_ATTEMPTS_TOTAL: Family = Family {
    name: "streamscope_admin_auth_attempts_total",
    kind: Kind::Counter,
    unit: "attempts",
    help: "Authentication attempts, by method and result: ok (the credential was accepted), refused (a wrong, unknown, revoked or expired credential, or a malformed request), rate_limited (refused by a per-address or per-account limit before it was checked) or error (the server could not check it: the database or the identity provider did not answer). An automation key counts every request that presents one; an OAuth device still waiting for its user is not an attempt. No label names who tried, from where, or for which organisation.",
    labels: &[Label { name: "method", values: &AUTH_METHODS }, Label { name: "result", values: &AUTH_RESULTS }],
    category: AdminHttp,
    canonical: "Keycloak: keycloak_logins / keycloak_failed_login_attempts",
    presence: Presence::NormalBoot,
    ..A
};

// ── Database ────────────────────────────────────────────────────────────────

pub const ADMIN_DB_POOL_CONNECTIONS: Family = Family {
    name: "streamscope_admin_db_pool_connections",
    unit: "connections",
    help: "Open PostgreSQL connections, across the admin API's two pools (the tenant-scoped one and the global-role one).",
    category: Database,
    canonical: "HikariCP: hikaricp_connections",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_DB_POOL_IDLE_CONNECTIONS: Family = Family {
    name: "streamscope_admin_db_pool_idle_connections",
    unit: "connections",
    help: "Idle PostgreSQL connections, across the admin API's two pools.",
    category: Database,
    canonical: "HikariCP: hikaricp_connections_idle",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_DB_POOL_MAX_CONNECTIONS: Family = Family {
    name: "streamscope_admin_db_pool_max_connections",
    unit: "connections",
    help: "The most connections the admin API's two PostgreSQL pools may open together.",
    category: Database,
    canonical: "HikariCP: hikaricp_connections_max",
    presence: Presence::NormalBoot,
    ..A
};

/// The runtime pools a connection is acquired from: `tenant` (every
/// tenant-scoped connection and transaction, the gateway ingest's and the
/// maintenance connections) and `global` (the global-role pool).
pub const DB_POOLS: [&str; 2] = ["tenant", "global"];
pub const ADMIN_DB_POOL_ACQUIRE_SECONDS: Family = Family {
    name: "streamscope_admin_db_pool_acquire_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time to get a connection from a PostgreSQL pool, for each acquire that got one, by pool: tenant (tenant-scoped requests, the gateway ingest, maintenance work) or global (sign-in, gateway sync, platform tables).",
    labels: &[Label { name: "pool", values: &DB_POOLS }],
    category: Database,
    canonical: "HikariCP: hikaricp_connections_acquire_seconds",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_DB_POOL_ACQUIRE_TIMEOUTS_TOTAL: Family = Family {
    name: "streamscope_admin_db_pool_acquire_timeouts_total",
    kind: Kind::Counter,
    unit: "acquires",
    help: "Acquires that got no connection within the pool's acquire timeout (every connection busy, or the database unreachable), by pool. The request that asked fails.",
    labels: &[Label { name: "pool", values: &DB_POOLS }],
    category: Database,
    canonical: "HikariCP: hikaricp_connections_timeout_total",
    presence: Presence::NormalBoot,
    ..A
};
/// The control-plane audit trails (`middleware::audit_common::Trail`'s spellings).
pub const AUDIT_TRAILS: [&str; 3] = ["admin", "portal", "security"];
pub const ADMIN_AUDIT_ROWS_LOST_TOTAL: Family = Family {
    name: "streamscope_admin_audit_rows_lost_total",
    kind: Kind::Counter,
    unit: "rows",
    help: "Audit rows of the console's own trails that were never stored, by trail (admin, portal, security): the database refused the row, did not take it for a minute, or too many security rows were waiting. The change or the sign-in attempt itself was answered.",
    labels: &[Label { name: "trail", values: &AUDIT_TRAILS }],
    category: Database,
    canonical: "Vector: component_discarded_events_total",
    presence: Presence::NormalBoot,
    ..A
};

// ── Gateway fleet ───────────────────────────────────────────────────────────

/// `ShareOutcome`'s spellings.
pub const INGEST_SHARE_OUTCOMES: [&str; 4] = ["committed", "rejected", "tenant_deleted", "retry"];
pub const ADMIN_EDGE_INGEST_SHARES_TOTAL: Family = Family {
    name: "streamscope_admin_edge_ingest_shares_total",
    kind: Kind::Counter,
    unit: "shares",
    help: "Audit shares the gateways sent, by what became of each: committed, rejected (stored without rows the database refused for their data), tenant_deleted, retry (nothing written; the gateway sends it again).",
    labels: &[Label { name: "outcome", values: &INGEST_SHARE_OUTCOMES }],
    category: EdgeFleet,
    canonical: "Vector: component_received_events_total / component_errors_total",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_EDGE_INGEST_DURATION_SECONDS: Family = Family {
    name: "streamscope_admin_edge_ingest_duration_seconds",
    kind: Kind::Histogram,
    unit: "seconds",
    help: "Time to answer one gateway ingest request (its shares, usage and events).",
    category: EdgeFleet,
    canonical: "OTel HTTP: http.server.request.duration (ingest route)",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_EDGE_INSTANCES: Family = Family {
    name: "streamscope_admin_edge_instances",
    unit: "instances",
    help: "Gateway replicas, read from the database at scrape: live (synced recently), synced (live and holding the current configuration). Every admin replica reports the fleet: aggregate with max, never sum.",
    labels: &[Label { name: "state", values: &["live", "synced"] }],
    category: EdgeFleet,
    canonical: "Consul: consul_health_service_status (count passing)",
    presence: Presence::NormalBoot,
    samples: Samples::WhenRead,
    ..A
};

// ── Background workers ──────────────────────────────────────────────────────

/// The leader-elected workers' locks (`leader::WorkerLock`), by name.
pub const LEADER_LOCKS: [&str; 10] = [
    "retention",
    "agent",
    "mcp_oauth_cleanup",
    "model_autosync",
    "usage_janitor",
    "alerts",
    "appliance_upgrade",
    "seed_sync",
    "idp_keys",
    "export",
];
pub const ADMIN_LEADER_HELD: Family = Family {
    name: "streamscope_admin_leader_held",
    unit: "1",
    help: "1 only while this replica holds the worker's lock, which it takes for one run and releases before it sleeps: a healthy worker reads 0 most of the time. A run's lock is checked against the database at scrape (at most every few seconds): once the database no longer holds it for the connection that took it (that connection's session died mid-run), the gauge reads 0 though the run goes on; when the check cannot be read it follows the run. Read a worker's liveness from streamscope_admin_leader_acquisitions_total{result=\"won\"} and the age of streamscope_admin_leader_last_release_timestamp_seconds, not from this gauge.",
    labels: &[Label { name: "lock", values: &LEADER_LOCKS }],
    category: LeaderWorkers,
    canonical: "client-go: leader_election_master_status",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_LEADER_ACQUISITIONS_TOTAL: Family = Family {
    name: "streamscope_admin_leader_acquisitions_total",
    kind: Kind::Counter,
    unit: "attempts",
    help: "Attempts to take a worker's lock, by result: won, held_elsewhere (another replica runs it), error (the database could not answer).",
    labels: &[
        Label { name: "lock", values: &LEADER_LOCKS },
        Label { name: "result", values: &["won", "held_elsewhere", "error"] },
    ],
    category: LeaderWorkers,
    canonical: "client-go: leader_election_slowpath_total",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_LEADER_LAST_RELEASE_TIMESTAMP_SECONDS: Family = Family {
    name: "streamscope_admin_leader_last_release_timestamp_seconds",
    unit: "seconds",
    help: "Unix time this replica last released a worker's lock after a run, completed or not (a shutdown or a run whose steps failed release it too); 0 until it first has.",
    labels: &[Label { name: "lock", values: &LEADER_LOCKS }],
    category: LeaderWorkers,
    canonical: "Kubernetes CronJob: kube_cronjob_status_last_successful_time",
    presence: Presence::NormalBoot,
    ..A
};

/// What became of one call the analysis agent made to its model (after the
/// retries and the one forced-tool-choice fallback the call itself makes).
pub const AGENT_CALL_RESULTS: [&str; 4] = ["ok", "refused", "model_unavailable", "failed"];
pub const ADMIN_AGENT_CALLS_TOTAL: Family = Family {
    name: "streamscope_admin_agent_calls_total",
    kind: Kind::Counter,
    unit: "calls",
    help: "Calls the analysis agent made to the LLM of the experts through the gateway, by result: ok, refused (the gateway answered a client error that a retry would repeat; the input is skipped), model_unavailable (the model is not served) or failed (a timeout, a refused key, or a server error left after the retries; the input is tried again next cycle). Counted by the replica that ran the call.",
    labels: &[Label { name: "result", values: &AGENT_CALL_RESULTS }],
    category: LeaderWorkers,
    canonical: "OTel GenAI: gen_ai.client.operation.duration count by error.type",
    presence: Presence::NormalBoot,
    ..A
};
pub const ADMIN_AGENT_BACKLOG_SESSIONS: Family = Family {
    name: "streamscope_admin_agent_backlog_sessions",
    unit: "sessions",
    help: "Sessions the analysis agent has yet to read, summed over the organisations the agent runs now (the agent on, its key set, inside its run window): each organisation's sessions whose latest turn landed after the position of its slowest expert in use (enabled, and in an expert profile that reaches a workspace), in any of its workspaces — an upper bound where profiles split the workspaces, since that expert reads only its profile's — those still in their cooldown included, counted up to 10000 per organisation. Read from the database at scrape (at most every 30 s) and left out when the read does not finish in time. Every admin replica reports it: aggregate with max, never sum.",
    category: LeaderWorkers,
    canonical: "Kafka: kafka_consumergroup_lag",
    presence: Presence::NormalBoot,
    samples: Samples::WhenRead,
    ..A
};
pub const ADMIN_AGENT_BACKLOG_OLDEST_SECONDS: Family = Family {
    name: "streamscope_admin_agent_backlog_oldest_seconds",
    unit: "seconds",
    help: "Age of the oldest session activity the analysis agent has yet to read, across the organisations the agent runs now (the agent on, its key set, inside its run window); 0 when nothing waits. A session waits at least its organisation's cooldown and up to its interval by design, so read it against those settings. Read with streamscope_admin_agent_backlog_sessions, and left out with it.",
    category: LeaderWorkers,
    canonical: "Amazon SQS: ApproximateAgeOfOldestMessage",
    presence: Presence::NormalBoot,
    samples: Samples::WhenRead,
    ..A
};
pub const NOTIFICATION_RESULTS: [&str; 2] = ["delivered", "failed"];
pub const ADMIN_NOTIFICATIONS_DISPATCHED_TOTAL: Family = Family {
    name: "streamscope_admin_notifications_dispatched_total",
    kind: Kind::Counter,
    unit: "notifications",
    help: "Notifications the alert dispatcher handed to their delivery channel, by result: delivered or failed. Counted by the replica that ran the dispatch.",
    labels: &[Label { name: "result", values: &NOTIFICATION_RESULTS }],
    category: LeaderWorkers,
    canonical: "Alertmanager: alertmanager_notifications_total / alertmanager_notifications_failed_total",
    presence: Presence::NormalBoot,
    ..A
};

pub const EXPORT_RESULTS: [&str; 3] = ["sent", "retried", "given_up"];
pub const ADMIN_EXPORT_DELIVERIES_TOTAL: Family = Family {
    name: "streamscope_admin_export_deliveries_total",
    kind: Kind::Counter,
    unit: "deliveries",
    help: "Attempts to send a session or a security event to a destination an organisation set, by result: sent, retried (the destination failed or could not be reached; tried again for 24 hours) or given_up (it failed for 24 hours, the destination refuses the data, or the session is over the export limit; an administrator can retry it). Counted by the replica that ran the send.",
    labels: &[Label { name: "result", values: &EXPORT_RESULTS }],
    category: LeaderWorkers,
    canonical: "OpenTelemetry Collector: otelcol_exporter_sent_spans / otelcol_exporter_send_failed_spans",
    presence: Presence::NormalBoot,
    ..A
};

pub const ADMIN_WORKER_INTERVAL_SECONDS: Family = Family {
    name: "streamscope_admin_worker_interval_seconds",
    unit: "seconds",
    help: "The wait a background worker's loop last chose before its next attempt at its lock, as its settings (or, for the agent, the organisations' configured intervals) decide it: a worker whose streamscope_admin_leader_last_release_timestamp_seconds, taken as the max across replicas, is older than a few of these has stalled. Absent until the loop first chooses one on this replica, and for a worker with no cadence (the startup seed reconcile, and the appliance upgrade check off the VM appliance). Every replica runs each loop: aggregate with max.",
    labels: &[Label { name: "lock", values: &LEADER_LOCKS }],
    category: LeaderWorkers,
    canonical: "kube-state-metrics: kube_cronjob_spec_* (a schedule as a series); Prometheus: the scrape interval as a series",
    presence: Presence::NormalBoot,
    samples: Samples::WhenRead,
    ..A
};

// ── Process resources ───────────────────────────────────────────────────────

pub const ADMIN_PROCESS_START_TIME_SECONDS: Family = Family {
    name: "process_start_time_seconds",
    unit: "seconds",
    help: "Start time of the process since the Unix epoch, in seconds.",
    category: Process,
    canonical: "Prometheus process collector: process_start_time_seconds",
    ..A
};
pub const ADMIN_CPU_SECONDS_TOTAL: Family = Family {
    name: "streamscope_admin_cpu_seconds_total",
    kind: Kind::Counter,
    unit: "seconds",
    help: "Cumulative cgroup CPU time.",
    category: Process,
    canonical: "cAdvisor: container_cpu_usage_seconds_total",
    presence: Presence::Cgroup,
    ..A
};
pub const ADMIN_MEMORY_WORKING_SET_BYTES: Family = Family {
    name: "streamscope_admin_memory_working_set_bytes",
    unit: "bytes",
    help: "Cgroup memory working set.",
    category: Process,
    canonical: "cAdvisor: container_memory_working_set_bytes",
    presence: Presence::Cgroup,
    ..A
};
pub const ADMIN_MEMORY_LIMIT_BYTES: Family = Family {
    name: "streamscope_admin_memory_limit_bytes",
    unit: "bytes",
    help: "Cgroup memory limit (memory.max).",
    category: Process,
    canonical: "cAdvisor: container_spec_memory_limit_bytes",
    presence: Presence::Cgroup,
    ..A
};

/// Every admin family, in catalog order.
pub const ADMIN_FAMILIES: &[Family] = &[
    ADMIN_BUILD_INFO,
    ADMIN_DEGRADED,
    ADMIN_HTTP_RESPONSES_TOTAL,
    ADMIN_HTTP_REQUEST_DURATION_SECONDS,
    ADMIN_AUTH_ATTEMPTS_TOTAL,
    ADMIN_DB_POOL_CONNECTIONS,
    ADMIN_DB_POOL_IDLE_CONNECTIONS,
    ADMIN_DB_POOL_MAX_CONNECTIONS,
    ADMIN_DB_POOL_ACQUIRE_SECONDS,
    ADMIN_DB_POOL_ACQUIRE_TIMEOUTS_TOTAL,
    ADMIN_AUDIT_ROWS_LOST_TOTAL,
    ADMIN_EDGE_INGEST_SHARES_TOTAL,
    ADMIN_EDGE_INGEST_DURATION_SECONDS,
    ADMIN_EDGE_INSTANCES,
    ADMIN_LEADER_HELD,
    ADMIN_LEADER_ACQUISITIONS_TOTAL,
    ADMIN_LEADER_LAST_RELEASE_TIMESTAMP_SECONDS,
    ADMIN_WORKER_INTERVAL_SECONDS,
    ADMIN_AGENT_CALLS_TOTAL,
    ADMIN_AGENT_BACKLOG_SESSIONS,
    ADMIN_AGENT_BACKLOG_OLDEST_SECONDS,
    ADMIN_NOTIFICATIONS_DISPATCHED_TOTAL,
    ADMIN_EXPORT_DELIVERIES_TOTAL,
    ADMIN_PROCESS_START_TIME_SECONDS,
    ADMIN_CPU_SECONDS_TOTAL,
    ADMIN_MEMORY_WORKING_SET_BYTES,
    ADMIN_MEMORY_LIMIT_BYTES,
];
