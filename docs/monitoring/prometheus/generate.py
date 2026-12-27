#!/usr/bin/env python3
"""Prometheus recording and alerting rules for the services' metrics, generated from the metric catalog.

Reads the published catalog (`docs/monitoring/metrics.json`) and writes `rules.yaml` beside this
script, and the same rules into the Helm chart (`deploy/helm/streamscopeai/files/prometheus-rules.yaml`),
which renders them as a `PrometheusRule` when `metrics.prometheusRule.enabled` is set.

Every expression of the Streamscope groups reads catalog families only (the generator refuses to
write otherwise, and refuses a label value the catalog does not list); the PostgreSQL groups read
the metrics of the exporter they name and are marked so. The output is deterministic: an unchanged
catalog regenerates byte-identical.

    python3 -I docs/monitoring/prometheus/generate.py [--catalog PATH] [--check]

The alerts are unit-tested with `promtool test rules tests.yaml` (see README.md).
"""
import argparse
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
DEFAULT_CATALOG = HERE.parent / "metrics.json"
OUTPUTS = [HERE / "rules.yaml", ROOT / "deploy/helm/streamscopeai/files/prometheus-rules.yaml"]
RUNBOOK = "https://github.com/norvexlabs/streamscopeai/blob/main/docs/OPERATOR_GUIDE.md#"

# ── Objectives ──────────────────────────────────────────────────────────────
# Availability: at most 0.1 % of the requests a gateway ends may be its own server errors
# (origin "gateway", class 5xx). Refusals it owes a client by policy — a bad key, a rate limit, a
# budget, a policy block (4xx) — are the gateway doing its job, and spend no budget; neither do the
# provider's errors (origin "upstream") or the client's (origin "client").
AVAILABILITY_OBJECTIVE = 0.999
# Overhead: 99 % of requests spend at most OVERHEAD_LE seconds in the gateway itself, provider time
# excluded. The bound must be one of the histogram's own bucket bounds, spelled as it is rendered.
OVERHEAD_OBJECTIVE = 0.99
OVERHEAD_LE = "0.065536"
# Multiwindow, multi-burn-rate alerts (Google SRE workbook, "Alerting on SLOs"): a burn-rate factor,
# the long and the short window, the severity and how long it must hold.
BURNS = [
    ("Fast", 14.4, "1h", "5m", "critical", "2m"),
    ("Medium", 6, "6h", "30m", "critical", "15m"),
    ("Slow", 1, "3d", "6h", "warning", "1h"),
]
WINDOWS = ["5m", "30m", "1h", "6h", "3d"]
AVAILABILITY_RATIO = "streamscope:gateway_availability_errors:ratio_rate{}"
OVERHEAD_SLOW_RATIO = "streamscope:gateway_overhead_slow:ratio_rate{}"

# Limits of the gateway's critical and warning alerts. The Grafana, Kibana and Zabbix generators
# import these (and the objectives and BURNS above) for their Essential tiles, and Zabbix for its
# triggers, so a tile's limit is the alert's. Kibana's alerting rules carry limits of their own.
OUTBOX_NEAR, OUTBOX_FULL = 0.8, 0.95   # audit buffer share of its ceiling: warning, critical
CONFIG_STALE_SECONDS = 300             # gateway configuration older than this: critical
CONFIG_AGE_EARLY_SECONDS = 120         # dashboards' early sign (amber) for configuration age; no alert
ABSENT_FOR = "10m"                     # no replica of a service reporting for this long: critical
MEMORY_NEAR = 0.9                      # working set share of the container limit: warning
RESTARTS_PER_HOUR = 2                  # process starts within an hour: warning
# The dashboards and alert texts state these second counts in whole minutes.
assert CONFIG_STALE_SECONDS % 60 == 0 and CONFIG_AGE_EARLY_SECONDS % 60 == 0


# The dashboards' Essential error-budget tiles read the last hour and turn red at the factor of the
# critical burn alert whose long window is that hour (the fast burn); the 6-hour burns are alerts only.
TILE_WINDOW = "1h"
TILE_BURN = next(f for _, f, long_w, _, sev, _ in BURNS if long_w == TILE_WINDOW and sev == "critical")

# Shared by the Grafana, Kibana and Zabbix dashboards, so the three tools group and colour alike.
# The gateway's detail rows, by question: (title, catalog category ids).
GATEWAY_GROUPS = [
    ("Traffic & errors", ["request_lifecycle"]),
    ("Latency & queueing", ["dispatch_gate", "engine_readings", "adaptive_concurrency"]),
    ("Providers", ["upstream_health", "response_cache"]),
    ("Audit & sync", ["audit_pipeline", "config_sync", "session_detector", "usage_counters"]),
    ("Tools", ["mcp_gateway", "web_tools"]),
    ("Resources", ["process"]),
]
# "Failures by kind": (title, outcome reasons, colour meaning). A colour meaning is one of warn
# (yellow), alert (orange), odd (purple), bad (red), muted (grey); each tool maps it to its palette.
FAILURE_KINDS = [
    ("Access", ["auth"], "warn"),
    ("Limits & load", ["rate_limit", "budget_exceeded", "shed", "queue_timeout", "gateway_saturated", "superseded",
                       "shutting_down"], "alert"),
    ("Request refused", ["policy_block", "egress_refused", "no_route", "model_not_found", "bad_request",
                         "guardrail_unavailable"], "odd"),
    ("Provider", ["upstream_error", "upstream_timeout", "upstream_unreachable"], "bad"),
    ("Other", ["internal", "unclassified", "client_cancelled", "tool_error"], "muted"),
]


def duration_words(d):
    """A Prometheus duration of one unit ("10m", "1h") in words ("10 minutes", "1 hour")."""
    n, unit = int(d[:-1]), {"s": "second", "m": "minute", "h": "hour", "d": "day"}[d[-1]]
    return f"{n} {unit}{'' if n == 1 else 's'}"


ABSENT_WORDS = duration_words(ABSENT_FOR)

# A background worker has stalled when no replica has released its lock after a run for this many
# times the wait its loop chose (streamscope_admin_worker_interval_seconds: its settings, or for the
# agent the organisations' intervals). A worker with no cadence (the startup seed sync, the appliance
# upgrade check off the VM) records no interval, so it never matches.
STALL_FACTOR = 3

OUTCOMES = "streamscope_proxy_request_outcomes_total"
OVERHEAD = "streamscope_proxy_overhead_seconds"


GUIDE = ROOT / "docs/OPERATOR_GUIDE.md"


def guide_anchors(path):
    """The anchors a Markdown renderer (GitHub's) gives the guide's headings."""
    if not path.exists():
        raise SystemExit(f"generate.py: {path} is missing: the runbooks the alerts link to are its sections")
    out = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"#{1,6} (.+)", line)
        if m:
            text = re.sub(r"[^\w\- ]", "", m.group(1).strip().lower())
            out.add(text.replace(" ", "-"))
    return out


def check_runbooks(urls):
    anchors = guide_anchors(GUIDE)
    missing = sorted({u for u in urls if u.split("#", 1)[1] not in anchors})
    if missing:
        raise SystemExit(f"generate.py: runbooks with no Operator Guide section: {missing}")


class Catalog:
    def __init__(self, data):
        self.families = {}
        for f in data["families"]:
            self.families.setdefault(f["name"], []).append(f)

    def labels(self, name):
        out = {}
        for f in self.families[name]:
            for lab in f["labels"]:
                out.setdefault(lab["name"], set()).update(lab["values"])
        return out


def rule_alert(name, expr, *, severity, summary, description, anchor, for_=None, extra_labels=None):
    r = {"alert": name, "expr": expr}
    if for_:
        r["for"] = for_
    labels = {"severity": severity}
    labels.update(extra_labels or {})
    r["labels"] = labels
    r["annotations"] = {"summary": summary, "description": description, "runbook_url": RUNBOOK + anchor}
    return r


def record(name, expr):
    return {"record": name, "expr": expr}


# ── Groups ──────────────────────────────────────────────────────────────────


def slo_recording():
    rules = []
    for w in WINDOWS:
        rules.append(record(
            AVAILABILITY_RATIO.format(w),
            f'sum by (job) (rate({OUTCOMES}{{origin="gateway",class="5xx"}}[{w}]))\n'
            f"/\nsum by (job) (rate({OUTCOMES}[{w}]))"))
    for w in WINDOWS:
        rules.append(record(
            OVERHEAD_SLOW_RATIO.format(w),
            f'1 - (\n  sum by (job) (rate({OVERHEAD}_bucket{{le="{OVERHEAD_LE}"}}[{w}]))\n'
            f"  /\n  sum by (job) (rate({OVERHEAD}_count[{w}]))\n)"))
    return rules


def burn_alerts(sli, title, budget, anchor, what):
    out = []
    for speed, factor, long_w, short_w, severity, hold in BURNS:
        bound = f"{factor} * {budget:g}" if factor != 1 else f"{budget:g}"
        expr = (f"streamscope:{sli}:ratio_rate{long_w} > ({bound})\n"
                f"and\nstreamscope:{sli}:ratio_rate{short_w} > ({bound})")
        out.append(rule_alert(
            f"StreamscopeGateway{title}Burn{speed}", expr, for_=hold, severity=severity, anchor=anchor,
            summary=f"Gateway {what} error budget burning at {factor}x the sustainable rate",
            description=(f"Over the last {long_w} and {short_w}, {{{{ $labels.job }}}} spent its {what} error budget "
                         f"at {factor} times the rate the objective allows ({{{{ $value | humanizePercentage }}}} "
                         f"of requests over the last {long_w} against a budget of {budget:.2%})."),
            extra_labels={"slo": f"gateway-{what}"}))
    return out


def slo_alerts():
    return (burn_alerts("gateway_availability_errors", "Availability", 1 - AVAILABILITY_OBJECTIVE,
                        "streamscopegatewayavailabilityburn", "availability")
            + burn_alerts("gateway_overhead_slow", "Overhead", 1 - OVERHEAD_OBJECTIVE,
                          "streamscopegatewayoverheadburn", "overhead"))


OURS = 'on (job, instance) (streamscope_proxy_build_info or streamscope_admin_build_info)'


def gateway_alerts():
    return [
        rule_alert(
            "StreamscopeGatewayMetricsAbsent", "absent(streamscope_proxy_build_info)", for_=ABSENT_FOR,
            severity="critical", anchor="streamscopemetricsabsent",
            summary="No gateway is reporting metrics",
            description=f"Prometheus has scraped no gateway for {ABSENT_WORDS}: every gateway is down, or none is scraped."),
        rule_alert(
            "StreamscopeAuditRecordsLost",
            "increase(streamscope_proxy_outbox_evicted_records_total[10m])\n"
            "+ increase(streamscope_proxy_audit_dropped_records_total[10m])\n> 0",
            severity="critical", anchor="streamscopeauditrecordslost",
            summary="Audit records lost on {{ $labels.instance }}",
            description="{{ $value | humanize }} audit records will never reach the control plane: evicted at the "
                        "gateway's audit buffer ceiling, or dropped with AUDIT_FAIL_MODE=open."),
        rule_alert(
            "StreamscopeAuditOutboxNearCeiling",
            f"streamscope_proxy_outbox_bytes / (streamscope_proxy_outbox_max_bytes > 0) > {OUTBOX_NEAR:g}",
            for_="10m", severity="warning", anchor="streamscopeauditoutboxnearceiling",
            summary="Audit buffer on {{ $labels.instance }} is {{ $value | humanizePercentage }} full",
            description="The gateway's audit buffer is near its ceiling (EDGE_OUTBOX_MAX_MB); past it the oldest "
                        "records are evicted and lost."),
        rule_alert(
            "StreamscopeAuditOutboxFull",
            f"streamscope_proxy_outbox_bytes / (streamscope_proxy_outbox_max_bytes > 0) > {OUTBOX_FULL:g}",
            for_="5m", severity="critical", anchor="streamscopeauditoutboxnearceiling",
            summary="Audit buffer on {{ $labels.instance }} is {{ $value | humanizePercentage }} full",
            description="The gateway's audit buffer is at its ceiling: the oldest records are about to be evicted."),
        rule_alert(
            "StreamscopeAuditOutboxNotDraining",
            "min_over_time(streamscope_proxy_pending_audit_records[15m]) > 0\n"
            "and\nincrease(streamscope_proxy_outbox_shipped_records_total[15m]) == 0",
            for_="5m", severity="warning", anchor="streamscopeauditoutboxnotdraining",
            summary="Audit records on {{ $labels.instance }} have not been delivered for 20 minutes",
            description="Audit records have waited in the gateway's buffer for 20 minutes while the control "
                        "plane answered for none: the gateway cannot reach the admin API, or every share is refused."),
        rule_alert(
            "StreamscopeConfigSyncStale",
            f"time() - streamscope_proxy_config_synced_timestamp_seconds > {CONFIG_STALE_SECONDS}",
            for_="5m", severity="critical", anchor="streamscopeconfigsyncstale",
            summary="Gateway {{ $labels.instance }} has not held current configuration for {{ $value | humanizeDuration }}",
            description=f"For over {duration_words(f'{CONFIG_STALE_SECONDS // 60}m')} (or since it started) the gateway has not been told it holds everything "
                        "the control plane has for it: revoked keys and removed providers may still be served."),
        rule_alert(
            "StreamscopeConfigRefused",
            "increase(streamscope_proxy_config_refused_bodies_total[15m]) > 0",
            severity="warning", anchor="streamscopeconfigrefused",
            summary="Gateway {{ $labels.instance }} refused configuration it could not read",
            description="{{ $value | humanize }} configuration bodies from the control plane did not parse on this "
                        "gateway in 15 minutes: the configuration they carry is not applied here."),
        rule_alert(
            "StreamscopeConfigRestartPending",
            "max by (job, instance) (streamscope_proxy_config_restart_pending) == 1",
            for_="1h", severity="warning", anchor="streamscopeconfigrestartpending",
            summary="Gateway {{ $labels.instance }} has settings waiting for a restart",
            description="Central settings changed since this gateway started take effect only when it restarts."),
        rule_alert(
            "StreamscopeUpstreamBreakersOpen",
            'max by (job, instance) (streamscope_proxy_upstream_breakers{state="open"}) > 0',
            for_="5m", severity="warning", anchor="streamscopeupstreambreakersopen",
            summary="{{ $value }} upstream target(s) out of rotation on {{ $labels.instance }}",
            description="The gateway has taken upstream targets out of rotation after repeated failures: a "
                        "provider, server or engine is down."),
        rule_alert(
            "StreamscopeDispatchRefusalsRising",
            'sum by (job, instance) (rate(streamscope_proxy_dispatch_refused_total{reason!="shutting_down"}[5m]))\n'
            '/\nsum by (job, instance) (rate(streamscope_proxy_requests_total{surface=~"llm|media"}[5m]))\n> 0.05',
            for_="10m", severity="warning", anchor="streamscopedispatchrefusalsrising",
            summary="{{ $value | humanizePercentage }} of requests on {{ $labels.instance }} refused for capacity",
            description="The dispatch gate is shedding, timing out or refusing requests because every endpoint "
                        "that could serve them is busy."),
        rule_alert(
            "StreamscopeDispatchWaitHigh",
            "histogram_quantile(0.95, sum by (job, instance, le) (\n"
            '  rate(streamscope_proxy_dispatch_wait_seconds_bucket{outcome="dispatched"}[10m])\n)) > 30',
            for_="15m", severity="warning", anchor="streamscopedispatchwaithigh",
            summary="Requests on {{ $labels.instance }} wait {{ $value | humanizeDuration }} for capacity (p95)",
            description="The slowest 5 % of the requests the dispatch gate sent upstream waited more than 30 seconds "
                        "for a free slot, for 15 minutes: the capacity in front of the models is the bottleneck."),
        rule_alert(
            "StreamscopeGuardrailScansUnread",
            'sum by (job, instance) (rate(streamscope_proxy_guardrail_scan_seconds_count{outcome="unread"}[5m]))\n/\n'
            "sum by (job, instance) (rate(streamscope_proxy_guardrail_scan_seconds_count[5m]))\n> 0.1",
            for_="10m", severity="warning", anchor="streamscopeguardrailscansunread",
            summary="{{ $value | humanizePercentage }} of guardrail checks on {{ $labels.instance }} not completed",
            description="The prompt-injection classifier fails or does not answer in time: messages go to the model "
                        "unchecked, or are withheld where a guardrail profile says so."),
        rule_alert(
            "StreamscopeEngineQuiet",
            "max by (job, instance) (streamscope_proxy_engine_quiet_endpoints) > 0",
            for_="10m", severity="warning", anchor="streamscopeenginequiet",
            summary="{{ $value }} inference endpoint(s) quiet on {{ $labels.instance }}",
            description="The gateway reads no fresh load from these engines, so their waiting-queue bound is not "
                        "applied."),
        rule_alert(
            "StreamscopeMcpSessionCapDrops",
            "sum by (job, instance, map) (increase(streamscope_proxy_mcp_session_cap_drops_total[15m])) > 0",
            severity="warning", anchor="streamscopemcpsessioncapdrops",
            summary="MCP {{ $labels.map }} map full on {{ $labels.instance }}",
            description="{{ $value | humanize }} entries were refused at the map's limit in 15 minutes "
                        "(MCP_SESSION_MAX_ENTRIES): calls still succeed, some slower."),
        rule_alert(
            "StreamscopeRequestMemoryRefusals",
            "sum by (job, instance, reason) (increase(streamscope_proxy_request_memory_refusals_total[15m])) > 5",
            severity="warning", anchor="streamscoperequestmemoryrefusals",
            summary="Requests refused for memory on {{ $labels.instance }} ({{ $labels.reason }})",
            description="{{ $value | humanize }} requests were refused in 15 minutes because the request memory "
                        "budget was busy (429) or smaller than the body (413)."),
        rule_alert(
            "StreamscopeWebFetchMemoryRefusals",
            "sum by (job, instance, reason) (increase(streamscope_proxy_web_fetch_memory_refusals_total[15m])) > 5",
            severity="warning", anchor="streamscopewebfetchmemoryrefusals",
            summary="Web fetches refused for memory on {{ $labels.instance }} ({{ $labels.reason }})",
            description="{{ $value | humanize }} web fetches were refused in 15 minutes because the fetch memory "
                        "budget (WEB_FETCH_MEMORY_MIB) was busy or too small for the page."),
        rule_alert(
            "StreamscopeProgramsRefused",
            'sum by (job, instance, result) (increase(streamscope_proxy_mcp_programs_total{result=~"busy|memory"}[15m])) > 5',
            severity="warning", anchor="streamscopeprogramsrefused",
            summary="Models' programs refused or stopped on {{ $labels.instance }} ({{ $labels.result }})",
            description="{{ $value | humanize }} programs of models were refused (busy) or stopped (memory) in 15 "
                        "minutes: the gateway or one person had as many as they can, or held all the memory programs may."),
        rule_alert(
            "StreamscopeVendorChannelUnmatched",
            'sum by (job, instance, channel) (increase(streamscope_proxy_vendor_channel_requests_total{outcome="unmatched"}[15m])) > 0',
            severity="warning", anchor="streamscopevendorchannelunmatched",
            summary="Unlisted {{ $labels.channel }} vendor calls on {{ $labels.instance }}",
            description="{{ $value | humanize }} calls on the {{ $labels.channel }} vendor side channel named a path "
                        "the gateway does not list, in 15 minutes: a client release calls its vendor for something "
                        "new. They were refused (403)."),
        rule_alert(
            "StreamscopeGatewayMemoryNearLimit",
            f"streamscope_proxy_memory_working_set_bytes / streamscope_proxy_memory_limit_bytes > {MEMORY_NEAR:g}",
            for_="10m", severity="warning", anchor="streamscopememorynearlimit",
            summary="Gateway {{ $labels.instance }} uses {{ $value | humanizePercentage }} of its memory limit",
            description="The gateway's working set is near its container limit; past it the container is killed."),
    ]


def worker_stall_expr():
    last = "max by (job, lock) (streamscope_admin_leader_last_release_timestamp_seconds)"
    interval = "max by (job, lock) (streamscope_admin_worker_interval_seconds)"
    return (f"time() - {last}\n> on (job, lock) {STALL_FACTOR} * {interval}\n"
            f"and on (job, lock) (\n  {STALL_FACTOR} * {interval}\n"
            f"  < on (job) group_left () max by (job) (time() - process_start_time_seconds)\n)")


def admin_alerts():
    return [
        rule_alert(
            "StreamscopeAdminMetricsAbsent", "absent(streamscope_admin_build_info)", for_=ABSENT_FOR,
            severity="critical", anchor="streamscopemetricsabsent",
            summary="No admin API is reporting metrics",
            description=f"Prometheus has scraped no admin API for {ABSENT_WORDS}: every replica is down, or none is scraped."),
        rule_alert(
            "StreamscopeAdminDegraded", "max by (job, instance) (streamscope_admin_degraded) == 1",
            for_="2m", severity="critical", anchor="streamscopeadmindegraded",
            summary="Admin API {{ $labels.instance }} booted degraded",
            description="A start-up step failed (a migration, most often): the replica answers every request 503 "
                        "MIGRATION_FAILED."),
        rule_alert(
            "StreamscopeAdminServerErrors",
            'sum by (job, instance) (rate(streamscope_admin_http_responses_total{class="5xx"}[5m]))\n'
            "/\nsum by (job, instance) (rate(streamscope_admin_http_responses_total[5m]))\n> 0.05",
            for_="10m", severity="warning", anchor="streamscopeadminservererrors",
            summary="{{ $value | humanizePercentage }} of admin API responses on {{ $labels.instance }} are server errors",
            description="The admin API answers more than 5 % of its requests with a 5xx."),
        rule_alert(
            "StreamscopeSignInFailuresHigh",
            'sum by (job) (rate(streamscope_admin_auth_attempts_total{result=~"refused|rate_limited"}[5m])) > 1',
            for_="10m", severity="warning", anchor="streamscopesigninfailureshigh",
            summary="{{ $value | humanize }} refused sign-in attempts per second",
            description="More than one sign-in attempt a second has been refused or rate-limited for 10 minutes: "
                        "a credential-guessing run, or a client retrying a revoked credential."),
        rule_alert(
            "StreamscopeSignInErrors",
            'sum by (job, method) (increase(streamscope_admin_auth_attempts_total{result="error"}[10m])) > 0',
            severity="warning", anchor="streamscopesigninerrors",
            summary="Sign-in ({{ $labels.method }}) could not be checked",
            description="{{ $value | humanize }} sign-in attempts in 10 minutes failed because the server could not "
                        "check them: the database or the identity provider did not answer."),
        rule_alert(
            "StreamscopeDbPoolAcquireTimeouts",
            "sum by (job, instance, pool) (increase(streamscope_admin_db_pool_acquire_timeouts_total[10m])) > 0",
            severity="warning", anchor="streamscopedbpoolacquiretimeouts",
            summary="Database connection waits timing out on {{ $labels.instance }} ({{ $labels.pool }} pool)",
            description="{{ $value | humanize }} requests gave up waiting for a database connection in 10 minutes: "
                        "every connection was busy, or the database was unreachable."),
        rule_alert(
            "StreamscopeDbPoolExhausted",
            "streamscope_admin_db_pool_connections - streamscope_admin_db_pool_idle_connections\n"
            ">= streamscope_admin_db_pool_max_connections",
            for_="10m", severity="warning", anchor="streamscopedbpoolacquiretimeouts",
            summary="Database pool on {{ $labels.instance }} fully checked out",
            description="Every connection of the admin API's pool has been in use for 10 minutes."),
        rule_alert(
            "StreamscopeAuditRowsLost",
            "sum by (job, instance, trail) (increase(streamscope_admin_audit_rows_lost_total[10m])) > 0",
            severity="warning", anchor="streamscopeauditrowslost",
            summary="Audit rows lost on {{ $labels.instance }} ({{ $labels.trail }} trail)",
            description="{{ $value | humanize }} changes or sign-in attempts of the last 10 minutes are missing from "
                        "this audit trail: the database refused their rows, or did not take them for a minute."),
        rule_alert(
            "StreamscopeEdgeIngestRejected",
            'sum by (job, instance) (increase(streamscope_admin_edge_ingest_shares_total{outcome="rejected"}[15m])) > 0',
            severity="warning", anchor="streamscopeedgeingestrejected",
            summary="Audit shares refused by {{ $labels.instance }}",
            description="{{ $value | humanize }} audit shares from the gateways were refused in 15 minutes; the "
                        "console's notifications name what was refused."),
        rule_alert(
            "StreamscopeGatewaysNotSynced",
            'max by (job) (streamscope_admin_edge_instances{state="synced"})\n'
            '< max by (job) (streamscope_admin_edge_instances{state="live"})',
            for_="10m", severity="warning", anchor="streamscopegatewaysnotsynced",
            summary="Live gateways not holding the current configuration",
            description="Fewer gateway replicas hold the current configuration than are live, for 10 minutes."),
        rule_alert(
            "StreamscopeWorkerStalled", worker_stall_expr(), severity="warning",
            anchor="streamscopeworkerstalled",
            summary="Background worker {{ $labels.lock }} has not completed a run for {{ $value | humanizeDuration }}",
            description=f"No admin API replica has released the {{{{ $labels.lock }}}} lock after a run for "
                        f"{STALL_FACTOR} times the wait its loop chose: the worker is stuck or not running."),
        rule_alert(
            "StreamscopeAgentCallsFailing",
            'sum by (job) (increase(streamscope_admin_agent_calls_total{result=~"failed|model_unavailable"}[1h]))\n'
            "/\nsum by (job) (increase(streamscope_admin_agent_calls_total[1h]))\n> 0.5",
            for_="15m", severity="warning", anchor="streamscopeagentcallsfailing",
            summary="{{ $value | humanizePercentage }} of the calls to the LLM of the experts fail",
            description="Most of the agent's calls to the LLM of the experts failed or found the model unavailable in the "
                        "last hour; sessions are not being analysed."),
        rule_alert(
            "StreamscopeNotificationsFailing",
            'sum by (job) (increase(streamscope_admin_notifications_dispatched_total{result="failed"}[30m])) > 0',
            severity="warning", anchor="streamscopenotificationsfailing",
            summary="Notifications failed to reach their channel",
            description="{{ $value | humanize }} notifications could not be delivered to their channel in 30 minutes."),
        rule_alert(
            "StreamscopeSessionExportsGivenUp",
            'sum by (job) (increase(streamscope_admin_export_deliveries_total{result="given_up"}[1h])) > 0',
            severity="warning", anchor="streamscopesessionexportsgivenup",
            summary="Sessions could not be sent to an organisation's destination",
            description="{{ $value | humanize }} sessions or security events were given up in an hour: their destination "
                        "failed for 24 hours or refuses them."),
        rule_alert(
            "StreamscopeAdminMemoryNearLimit",
            f"streamscope_admin_memory_working_set_bytes / streamscope_admin_memory_limit_bytes > {MEMORY_NEAR:g}",
            for_="10m", severity="warning", anchor="streamscopememorynearlimit",
            summary="Admin API {{ $labels.instance }} uses {{ $value | humanizePercentage }} of its memory limit",
            description="The admin API's working set is near its container limit; past it the container is killed."),
        rule_alert(
            "StreamscopeProcessRestarting",
            f"changes(process_start_time_seconds[1h]) >= {RESTARTS_PER_HOUR}\nand {OURS}",
            severity="warning", anchor="streamscopeprocessrestarting",
            summary="{{ $labels.job }} {{ $labels.instance }} restarted {{ $value }} times in an hour",
            description="The process started again at least twice in the last hour: it is crashing, or being "
                        "killed (memory limit, failed liveness)."),
    ]


CNPG_NOTE = "Requires CloudNativePG's metrics exporter, scraped through its PodMonitor."
PGEXP_NOTE = "Requires the Prometheus community postgres_exporter, scraped beside the services."


def cnpg_alerts():
    a = "postgresql-alerts"
    return [
        rule_alert("StreamscopeCnpgInstanceDown", "cnpg_collector_up == 0", for_="2m", severity="critical", anchor=a,
                   summary="PostgreSQL instance {{ $labels.instance }} is down",
                   description="CloudNativePG's exporter cannot reach its PostgreSQL instance. " + CNPG_NOTE),
        rule_alert("StreamscopeCnpgConnectionsNearMax",
                   "sum by (job, instance) (cnpg_backends_total)\n"
                   '/\nmax by (job, instance) (cnpg_pg_settings_setting{name="max_connections"})\n> 0.8',
                   for_="10m", severity="warning", anchor=a,
                   summary="PostgreSQL {{ $labels.instance }} uses {{ $value | humanizePercentage }} of max_connections",
                   description="Connections are near max_connections; new ones will be refused. " + CNPG_NOTE),
        rule_alert("StreamscopeCnpgReplicationLag", "max by (job, instance) (cnpg_pg_replication_lag) > 30",
                   for_="5m", severity="warning", anchor=a,
                   summary="Replica {{ $labels.instance }} is {{ $value | humanizeDuration }} behind",
                   description="A standby replays the primary's WAL more than 30 seconds late; a failover now "
                               "would lose recent writes. " + CNPG_NOTE),
        rule_alert("StreamscopeCnpgArchivingFailing",
                   "increase(cnpg_pg_stat_archiver_failed_count[15m]) > 0", severity="warning", anchor=a,
                   summary="WAL archiving failing on {{ $labels.instance }}",
                   description="WAL segments fail to reach the backup object store: point-in-time recovery is "
                               "falling behind and pg_wal grows. " + CNPG_NOTE),
        rule_alert("StreamscopeCnpgXidAgeHigh", "max by (job, instance) (cnpg_pg_database_xid_age) > 1000000000",
                   for_="1h", severity="warning", anchor=a,
                   summary="Transaction ID age {{ $value | humanize }} on {{ $labels.instance }}",
                   description="A database approaches transaction ID wraparound: vacuum is not freezing. " + CNPG_NOTE),
    ]


def pg_exporter_alerts():
    a = "postgresql-alerts"
    return [
        rule_alert("StreamscopePostgresDown", "pg_up == 0", for_="2m", severity="critical", anchor=a,
                   summary="PostgreSQL behind {{ $labels.instance }} is unreachable",
                   description="postgres_exporter cannot connect to the database. " + PGEXP_NOTE),
        rule_alert("StreamscopePostgresConnectionsNearMax",
                   "sum by (job, instance) (pg_stat_activity_count)\n"
                   "/\nmax by (job, instance) (pg_settings_max_connections)\n> 0.8",
                   for_="10m", severity="warning", anchor=a,
                   summary="PostgreSQL {{ $labels.instance }} uses {{ $value | humanizePercentage }} of max_connections",
                   description="Connections are near max_connections; new ones will be refused. " + PGEXP_NOTE),
        rule_alert("StreamscopePostgresDeadlocks",
                   "sum by (job, instance) (increase(pg_stat_database_deadlocks[15m])) > 0",
                   severity="warning", anchor=a,
                   summary="Deadlocks on PostgreSQL {{ $labels.instance }}",
                   description="{{ $value | humanize }} deadlocks in 15 minutes; each aborted a transaction. "
                               + PGEXP_NOTE),
    ]


def groups():
    return [
        {"name": "streamscope-slo-recording", "rules": slo_recording()},
        {"name": "streamscope-slo", "rules": slo_alerts()},
        {"name": "streamscope-gateway", "rules": gateway_alerts()},
        {"name": "streamscope-control-plane", "rules": admin_alerts()},
        {"name": "streamscope-postgres-cloudnativepg", "rules": cnpg_alerts()},
        {"name": "streamscope-postgres-exporter", "rules": pg_exporter_alerts()},
    ]


EXPORTER_GROUPS = {"streamscope-postgres-cloudnativepg": "cnpg_", "streamscope-postgres-exporter": "pg_"}


# ── Checks ──────────────────────────────────────────────────────────────────

FUNCS = {"sum", "max", "min", "rate", "increase", "time", "absent", "changes", "min_over_time", "by", "on",
         "histogram_quantile",
         "and", "or", "group_left", "humanize", "unless"}


def check(cat, gs):
    # A grouping clause's label names: the catalog's, the scrape target's, and the exporters' own.
    label_names = {lab for name in cat.families for lab in cat.labels(name)} | {"job", "instance", "le", "name"}
    names = {}
    for g in gs:
        for r in g["rules"]:
            key = r.get("alert") or r.get("record")
            if key in names and "record" in r:
                raise SystemExit(f"generate.py: recording rule {key} defined twice")
            names[key] = True
            expr = r["expr"]
            prefix = EXPORTER_GROUPS.get(g["name"])
            for sel in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_:]*)\s*(\{[^}]*\})?", expr):
                ident, matchers = sel.group(1), sel.group(2) or ""
                if ident in FUNCS or ident.startswith("streamscope:") or re.fullmatch(r"\d.*", ident):
                    continue
                if ident in label_names:
                    continue
                if prefix:
                    if ident == "process_start_time_seconds" or not ident.startswith(prefix):
                        raise SystemExit(f"generate.py: {g['name']} reads {ident}, not a {prefix}* metric")
                    continue
                base = re.sub(r"_(bucket|sum|count)$", "", ident)
                fam = ident if ident in cat.families else base
                if fam not in cat.families:
                    raise SystemExit(f"generate.py: {r.get('alert') or r.get('record')} reads {ident}, not a catalog family")
                if fam != ident and cat.families[fam][0]["type"] != "histogram":
                    raise SystemExit(f"generate.py: {ident}: {fam} is not a histogram")
                known = cat.labels(fam)
                for m in re.finditer(r'([a-z_]+)\s*(=~|!=|!~|=)\s*"([^"]*)"', matchers):
                    lab, op, val = m.groups()
                    if lab == "le" and fam != ident:
                        continue
                    if lab not in known:
                        raise SystemExit(f"generate.py: {fam} has no label {lab}")
                    vals = val.split("|") if op in ("=~", "!~") else [val]
                    if known[lab] and any(v not in known[lab] for v in vals):
                        raise SystemExit(f"generate.py: {fam}{{{lab}}} has no value among {vals}")
    used = {m for g in gs for r in g["rules"] for m in re.findall(r"streamscope:[a-z_]+:[a-z0-9_]+", r["expr"])}
    recorded = {r["record"] for g in gs for r in g["rules"] if "record" in r}
    if used - recorded:
        raise SystemExit(f"generate.py: alerts read unrecorded series {sorted(used - recorded)}")


# ── YAML ────────────────────────────────────────────────────────────────────


def scalar(v, indent):
    if isinstance(v, str) and "\n" in v:
        pad = " " * (indent + 2)
        return "|-\n" + "\n".join(pad + line if line else "" for line in v.split("\n"))
    return json.dumps(v, ensure_ascii=False)


def emit(v, indent=0):
    pad = " " * indent
    lines = []
    if isinstance(v, dict):
        for k, x in v.items():
            if isinstance(x, (dict, list)) and x:
                lines.append(f"{pad}{k}:")
                lines.append(emit(x, indent + 2))
            else:
                lines.append(f"{pad}{k}: {scalar(x, indent)}")
    else:
        for x in v:
            body = emit(x, indent + 2) if isinstance(x, (dict, list)) else pad + "  " + scalar(x, indent)
            lines.append(pad + "- " + body.lstrip(" "))
    return "\n".join(lines)


HEADER = """\
# Prometheus rules for Streamscope AI, generated from the metric catalog (metrics.json) by
# generate.py beside this file; do not edit by hand. Load it with `rule_files:` in prometheus.yml,
# or through the Helm chart's metrics.prometheusRule.enabled. Each alert's runbook_url is a section
# of the Operator Guide. The two PostgreSQL groups read the metrics of the exporter each names and
# stay silent without it.
"""


def build(catalog_data):
    cat = Catalog(catalog_data)
    gs = groups()
    check(cat, gs)
    check_runbooks(r["annotations"]["runbook_url"] for g in gs for r in g["rules"] if "alert" in r)
    return HEADER + emit({"groups": gs}) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--catalog", type=pathlib.Path, default=DEFAULT_CATALOG)
    ap.add_argument("--check", action="store_true", help="exit 1 if an output differs from what would be written")
    a = ap.parse_args()
    text = build(json.loads(a.catalog.read_text(encoding="utf-8")))
    stale = 0
    for out in OUTPUTS:
        if a.check:
            if not out.exists() or out.read_text(encoding="utf-8") != text:
                print(f"generate.py: {out} is stale; run python3 -I docs/monitoring/prometheus/generate.py",
                      file=sys.stderr)
                stale = 1
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    return stale


if __name__ == "__main__":
    sys.exit(main())
