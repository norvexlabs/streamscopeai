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
import importlib.util
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
DEFAULT_CATALOG = HERE.parent / "metrics.json"
OUTPUTS = [HERE / "rules.yaml", ROOT / "deploy/helm/streamscopeai/files/prometheus-rules.yaml"]
RUNBOOK = "https://github.com/norvexlabs/streamscopeai/blob/main/docs/OPERATOR_GUIDE.md#"



def panels_module():
    """`../panels.py`: the dashboard's panels and the limits they share with the alerts."""
    spec = importlib.util.spec_from_file_location("monitoring_panels", HERE.parent / "panels.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


P = panels_module()

# ── Objectives ──────────────────────────────────────────────────────────────
# Availability: at most 0.1 % of the requests a gateway ends may be its own server errors
# (origin "gateway", class 5xx). Refusals it owes a client by policy (a bad key, a rate limit, a
# budget, a policy block: 4xx) are the gateway doing its job, and spend no budget; neither do the
# provider's errors (origin "upstream") or the client's (origin "client").
# Multiwindow, multi-burn-rate alerts (Google SRE workbook, "Alerting on SLOs"): a burn-rate factor,
# the long and the short window, the severity, how long it must hold, and the fewest errors in the
# long window: on a quiet gateway one error is a large share, and nothing to wake someone for.
BURNS = [
    ("Fast", P.BURN_FAST, "1h", "5m", "critical", "2m", 5),
    ("Medium", 6, "6h", "30m", "critical", "15m", 10),
    ("Slow", 1, "3d", "6h", "warning", "1h", 10),
]
WINDOWS = ["5m", "30m", "1h", "6h", "3d"]
AVAILABILITY_RATIO = "streamscope:gateway_availability_errors:ratio_rate{}"
ABSENT_FOR = "10m"                     # no replica of a service reporting for this long: critical
RESTARTS_PER_HOUR = 2                  # process starts within an hour: warning


def duration_words(d):
    """A Prometheus duration of one unit ("10m", "1h") in words ("10 minutes", "1 hour")."""
    n, unit = int(d[:-1]), {"s": "second", "m": "minute", "h": "hour", "d": "day"}[d[-1]]
    return f"{n} {unit}{'' if n == 1 else 's'}"


ABSENT_WORDS = duration_words(ABSENT_FOR)
OUTCOMES = P.OUTCOMES
OURS_FAILED = f'{OUTCOMES}{{origin="gateway",class="5xx"}}'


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


def rule_alert(name, expr, *, severity, summary, description, panel=None, anchor=None, for_=None, extra_labels=None):
    """One alert. `panel` is the dashboard's panel that shows what it found; an alert
    on metrics that no panel draws has none. Its runbook is the Operator Guide section of its own name."""
    r = {"alert": name, "expr": expr}
    if for_:
        r["for"] = for_
    labels = {"severity": severity}
    labels.update(extra_labels or {})
    r["labels"] = labels
    r["annotations"] = {"summary": summary, "description": description}
    if panel:
        r["annotations"]["panel"] = P.title(panel)
    r["annotations"]["runbook_url"] = RUNBOOK + (anchor or name.lower())
    return r


def record(name, expr):
    return {"record": name, "expr": expr}


# ── Groups ──────────────────────────────────────────────────────────────────


def slo_recording():
    return [record(AVAILABILITY_RATIO.format(w),
                   f"sum by (job) (rate({OURS_FAILED}[{w}]))\n/\nsum by (job) (rate({OUTCOMES}[{w}]))")
            for w in WINDOWS]


def slo_alerts():
    out = []
    for speed, factor, long_w, short_w, severity, hold, fewest in BURNS:
        bound = f"{factor} * {P.AVAILABILITY_BUDGET:g}" if factor != 1 else f"{P.AVAILABILITY_BUDGET:g}"
        out.append(rule_alert(
            f"StreamscopeGatewayAvailabilityBurn{speed}",
            f"{AVAILABILITY_RATIO.format(long_w)} > ({bound})\n"
            f"and\n{AVAILABILITY_RATIO.format(short_w)} > ({bound})\n"
            f"and\nsum by (job) (increase({OURS_FAILED}[{long_w}])) >= {fewest}",
            for_=hold, severity=severity, panel="gateway_errors", anchor="streamscopegatewayavailabilityburn",
            summary="The gateway fails {{ $value | humanizePercentage }} of its requests",
            description=f"Over the last {long_w} and the last {short_w}, {{{{ $labels.job }}}} itself failed requests at "
                        f"{factor} times the rate the objective allows ({P.AVAILABILITY_BUDGET:.1%} of the requests). "
                        "Provider errors and refusals by policy are not counted.",
            extra_labels={"slo": "gateway-availability"}))
    return out


# The services whose process metrics the rules read: `process_start_time_seconds` is every
# exporter's, so it counts only where one of ours answers beside it.
OURS = 'on (job, instance) (streamscope_proxy_build_info or streamscope_admin_build_info)'


def replica_down():
    return ("up == 0\nand on (job, instance) (\n"
            "  last_over_time(streamscope_proxy_build_info[6h]) or last_over_time(streamscope_admin_build_info[6h])\n)")


SLOT_WAIT = "streamscope_proxy_dispatch_wait_seconds"


def provider_failing():
    by = "job, gen_ai_provider_name"
    failed = P.calls(f'error_type=~"{P.PROVIDER_FAULTS}"', "10m", by)
    return f"{failed}\n/\n{P.calls('', '10m', by)}\n> {P.PROVIDER_FAILING:g}\nand\n10 * 60 * {failed} >= {P.FEWEST}"


def gateway_alerts():
    return [
        rule_alert(
            "StreamscopeGatewayMetricsAbsent", "absent(streamscope_proxy_build_info)", for_=ABSENT_FOR,
            severity="critical", panel="gateways", anchor="streamscopemetricsabsent",
            summary="No gateway is reporting metrics",
            description=f"Prometheus has scraped no gateway for {ABSENT_WORDS}: every gateway is down, or none is scraped."),
        rule_alert(
            "StreamscopeGatewayOverheadSlow",
            f'1 - (\n  sum by (job) (rate({P.OVERHEAD}_bucket{{le="{P.OVERHEAD_LE}"}}[1h]))\n'
            f"  /\n  sum by (job) (rate({P.OVERHEAD}_count[1h]))\n) > {P.OVERHEAD_BUDGET:g}\n"
            f"and\nsum by (job) (increase({P.OVERHEAD}_count[1h]))\n"
            f'- sum by (job) (increase({P.OVERHEAD}_bucket{{le="{P.OVERHEAD_LE}"}}[1h])) >= {P.FEWEST}',
            for_="15m", severity="warning", panel="slowed",
            summary="{{ $value | humanizePercentage }} of the requests are slowed by the gateway",
            description=f"In the last hour, more than {P.OVERHEAD_BUDGET:.0%} of the requests spent over 65 ms in "
                        "{{ $labels.job }} itself. The provider's time is not counted."),
        rule_alert(
            "StreamscopeProviderFailing", provider_failing(), for_="5m", severity="warning", panel="provider_failures",
            summary="{{ $value | humanizePercentage }} of the calls to {{ $labels.gen_ai_provider_name }} fail",
            description=f"More than {P.PROVIDER_FAILING:.0%} of the calls to this provider failed in 10 minutes: errors of "
                        "the provider, no answer in time, or a refusal of your account (key, quota, payment). Requests "
                        "with a fallback may still succeed."),
        rule_alert(
            "StreamscopeUpstreamBreakersOpen",
            'sum by (job, instance, gen_ai_provider_name) (streamscope_proxy_upstream_breakers{state="open"}) > 0',
            for_="5m", severity="warning", panel="provider_failures",
            summary="{{ $value }} {{ $labels.gen_ai_provider_name }} server(s) out of rotation on {{ $labels.instance }}",
            description="The gateway stopped sending requests to these servers because they do not answer. It tries them "
                        "again by itself."),
        rule_alert(
            "StreamscopeCapacityShort",
            f"(\n({P.refused_share('10m', 'job')}) > {P.REFUSED_SHARE:g}\nand\n"
            f'sum by (job) (increase({P.OUTCOMES}{{surface=~"llm|media",reason=~"{"|".join(P.NO_CAPACITY)}"}}[10m])) '
            f">= {P.FEWEST}\n)\nor\n(\n{P.slot_wait('10m', 'job, ')} > {P.SLOT_WAIT_SECONDS}\nand\n"
            f'sum by (job) (increase({SLOT_WAIT}_count{{outcome="dispatched"}}[10m]))\n'
            f'- sum by (job) (increase({SLOT_WAIT}_bucket{{outcome="dispatched",le="{P.SLOT_WAIT_SECONDS}"}}[10m])) '
            f">= {P.FEWEST}\n)",
            for_="10m", severity="warning", panel="refused",
            summary="Not enough capacity for the model requests of {{ $labels.job }}",
            description=f"For 10 minutes, more than {P.REFUSED_SHARE:.0%} of the model requests were refused because every "
                        f"server was busy or the gateway was full, or the slowest 5 % waited more than {P.SLOT_WAIT_SECONDS} seconds for a free one."),
        rule_alert(
            "StreamscopeLimitReached",
            f"sum by (job, instance, limit) (increase(streamscope_proxy_limit_reached_total[15m])) > {P.LIMIT_TIMES}",
            severity="warning", panel="limits",
            summary="Limit {{ $labels.limit }} reached {{ $value | humanize }} times on {{ $labels.instance }}",
            description="In the last 15 minutes the gateway met this limit again and again. It protects the gateway's "
                        "memory: requests or tool calls were refused, or run slower."),
        rule_alert(
            "StreamscopeAuditRecordsLost",
            "sum by (job, instance, cause) (increase(streamscope_proxy_audit_records_lost_total[10m])) > 0",
            severity="critical", panel="audit_lost",
            summary="Audit records lost on {{ $labels.instance }}",
            description="{{ $value | humanize }} audit records will never reach the control plane. Cause buffer_full: the "
                        "gateway's audit buffer is full. Cause queue_full: AUDIT_FAIL_MODE=open let requests pass with "
                        "no record."),
        rule_alert(
            "StreamscopeAuditOutboxFull",
            f"streamscope_proxy_outbox_bytes / (streamscope_proxy_outbox_max_bytes > 0) > {P.OUTBOX_FULL:g}",
            for_="5m", severity="critical", panel="buffer",
            summary="Audit buffer on {{ $labels.instance }} is {{ $value | humanizePercentage }} full",
            description="The gateway's audit buffer (EDGE_OUTBOX_MAX_MB) is almost full. When it is full, the oldest "
                        "records are lost."),
        rule_alert(
            "StreamscopeAuditDeliveryLate",
            f"streamscope_proxy_outbox_oldest_record_age_seconds > {P.AUDIT_DELAY_SECONDS}",
            for_="5m", severity="warning", panel="audit_delay",
            summary="Audit records on {{ $labels.instance }} are {{ $value | humanizeDuration }} late",
            description="The gateway holds audit records it cannot hand to the control plane: it does not reach the admin "
                        "API, or the admin API refuses them. Nothing is lost until the audit buffer is full."),
        rule_alert(
            "StreamscopeConfigSyncStale", f"{P.CONFIG_AGE} > {P.CONFIG_STALE_SECONDS}",
            for_="5m", severity="critical", panel="config_age",
            summary="Gateway {{ $labels.instance }} has not held current configuration for {{ $value | humanizeDuration }}",
            description=f"For over {duration_words(f'{P.CONFIG_STALE_SECONDS // 60}m')} the gateway has not been told it "
                        "holds everything the control plane has for it: revoked keys and removed providers may still be "
                        "served."),
        rule_alert(
            "StreamscopeConfigRefused",
            "sum by (job, instance) (increase(streamscope_proxy_config_refused_bodies_total[15m])) > 0",
            severity="warning", panel="config_age",
            summary="Gateway {{ $labels.instance }} refused configuration it could not read",
            description="{{ $value | humanize }} parts of the configuration could not be read by this gateway in 15 "
                        "minutes, and are not applied there."),
        rule_alert(
            "StreamscopeSecretStoreFailing",
            'sum by (job, instance) (streamscope_proxy_stored_secrets{state=~"last_value|unavailable"}) > 0',
            for_="10m", severity="warning",
            summary="Gateway {{ $labels.instance }} gets no answer from a secret store",
            description="{{ $value | humanize }} secrets could not be read again. The gateway uses the last value of each for a "
                        "day, then the requests that need it are refused."),
        rule_alert(
            "StreamscopeGuardrailScansUnread",
            'sum by (job) (rate(streamscope_proxy_guardrail_scan_seconds_count{outcome="unread"}[5m]))\n/\n'
            f"sum by (job) (rate(streamscope_proxy_guardrail_scan_seconds_count[5m]))\n> {P.GUARDRAIL_UNREAD:g}\n"
            f'and\nsum by (job) (increase(streamscope_proxy_guardrail_scan_seconds_count{{outcome="unread"}}[10m])) >= {P.FEWEST}',
            for_="10m", severity="warning", panel="guardrail_unread",
            summary="{{ $value | humanizePercentage }} of the guardrail checks get no answer",
            description="A detector fails or does not answer in time: messages go to the model unchecked, or are withheld "
                        "where a guardrail profile says so."),
    ]


def admin_alerts():
    return [
        rule_alert(
            "StreamscopeAdminMetricsAbsent", "absent(streamscope_admin_build_info)", for_=ABSENT_FOR,
            severity="critical", panel="control_plane", anchor="streamscopemetricsabsent",
            summary="No admin API is reporting metrics",
            description=f"Prometheus has scraped no admin API for {ABSENT_WORDS}: every replica is down, or none is scraped."),
        rule_alert(
            "StreamscopeAdminDegraded", "max by (job, instance) (streamscope_admin_degraded) == 1",
            for_="2m", severity="critical", panel="control_plane",
            summary="Admin API {{ $labels.instance }} started degraded",
            description="A start-up step failed (a migration, most often): the replica answers every request 503 "
                        "MIGRATION_FAILED."),
        rule_alert(
            "StreamscopeAdminServerErrors",
            'sum by (job) (rate(streamscope_admin_http_responses_total{class="5xx"}[5m]))\n'
            f"/\nsum by (job) (rate(streamscope_admin_http_responses_total[5m]))\n> {P.ADMIN_ERRORS:g}\n"
            f'and\nsum by (job) (increase(streamscope_admin_http_responses_total{{class="5xx"}}[10m])) >= {P.FEWEST}',
            for_="10m", severity="warning", panel="admin_responses",
            summary="{{ $value | humanizePercentage }} of the admin API's answers are server errors",
            description=f"The admin API answers more than {P.ADMIN_ERRORS:.0%} of its requests with a 5xx."),
        rule_alert(
            "StreamscopeSignInFailuresHigh",
            'sum by (job) (rate(streamscope_admin_auth_attempts_total{result=~"refused|rate_limited"}[5m])) '
            f"> {P.SIGN_IN_REFUSED}",
            for_="10m", severity="warning", panel="sign_ins",
            summary="{{ $value | humanize }} refused sign-in attempts per second",
            description="More than one sign-in attempt a second has been refused or rate-limited for 10 minutes: "
                        "someone guesses credentials, or a client repeats a revoked one."),
        rule_alert(
            "StreamscopeSignInErrors",
            'sum by (job, method) (increase(streamscope_admin_auth_attempts_total{result="error"}[10m])) > 0',
            severity="warning", panel="sign_ins",
            summary="Sign-in ({{ $labels.method }}) could not be checked",
            description="{{ $value | humanize }} sign-in attempts in 10 minutes failed because the server could not "
                        "check them: the database or the identity provider did not answer."),
        rule_alert(
            "StreamscopeDbPoolAcquireTimeouts",
            "sum by (job, instance, pool) (increase(streamscope_admin_db_pool_acquire_timeouts_total[10m])) > 0",
            severity="warning", panel="db_waits",
            summary="No free database connection on {{ $labels.instance }} ({{ $labels.pool }} pool)",
            description="{{ $value | humanize }} requests gave up waiting for a database connection in 10 minutes: "
                        "every connection was busy, or the database did not answer."),
        rule_alert(
            "StreamscopeAuditRowsRefused",
            "sum by (job, instance) (\n  increase(streamscope_admin_audit_rows_lost_total[15m])\n"
            '  or increase(streamscope_admin_edge_ingest_shares_total{outcome="rejected"}[15m])\n) > 0',
            severity="warning", panel="audit_lost",
            summary="Audit rows refused on {{ $labels.instance }}",
            description="In 15 minutes, audit rows did not reach the database: a change or a sign-in in the console "
                        "whose row was refused, or a gateway's records that were refused. The console's notifications and "
                        "the admin API's log name them."),
        rule_alert(
            "StreamscopeWorkerFailing",
            f"time() - {P.WORKER_LAST}\n> {P.WORKER_RUNS} * {P.WORKER_INTERVAL}",
            for_="5m", severity="warning", panel="jobs",
            summary="Background job {{ $labels.worker }} has not succeeded for {{ $value | humanizeDuration }}",
            description=f"No admin API replica has completed this job for {P.WORKER_RUNS} times its own interval: it fails "
                        "each time, or does not run."),
        rule_alert(
            "StreamscopeAgentCallsFailing",
            'sum by (job) (increase(streamscope_admin_agent_calls_total{result=~"failed|model_unavailable"}[1h]))\n'
            "/\nsum by (job) (increase(streamscope_admin_agent_calls_total[1h]))\n> 0.5\nand\n"
            'sum by (job) (increase(streamscope_admin_agent_calls_total{result=~"failed|model_unavailable"}[1h])) '
            f">= {P.FEWEST}",
            for_="15m", severity="warning",
            summary="{{ $value | humanizePercentage }} of the calls to the experts' model fail",
            description="Most calls of the experts to their model failed in the last hour: sessions are not analysed."),
        rule_alert(
            "StreamscopeDeliveriesFailing",
            "sum by (job) (\n"
            '  increase(streamscope_admin_notifications_dispatched_total{result="failed"}[1h])\n'
            '  or increase(streamscope_admin_export_deliveries_total{result="given_up"}[1h])\n) > 0',
            severity="warning",
            summary="Notifications or exports do not reach their destination",
            description="{{ $value | humanize }} notifications could not be delivered, or sessions and security events were "
                        "given up, in an hour. The console names the channel or the destination."),
    ]


def process_alerts():
    return [
        rule_alert(
            "StreamscopeReplicaDown", replica_down(), for_="5m", severity="warning", panel="gateways",
            summary="{{ $labels.job }} {{ $labels.instance }} is down",
            description="This replica answered in the last 6 hours and has not answered for 5 minutes. The others still "
                        "serve. A replica you removed on purpose is silent after it leaves the scrape configuration."),
        rule_alert(
            "StreamscopeMemoryNearLimit", f"({P.MEMORY_SHARE})\n> {P.MEMORY_NEAR:g}",
            for_="10m", severity="warning", panel="memory",
            summary="{{ $labels.job }} {{ $labels.instance }} uses {{ $value | humanizePercentage }} of its memory limit",
            description="The process is near its container's memory limit; past it the container is killed."),
        rule_alert(
            "StreamscopeProcessRestarting",
            f"changes(process_start_time_seconds[1h]) >= {RESTARTS_PER_HOUR}\nand {OURS}",
            severity="warning", panel="memory_used",
            summary="{{ $labels.job }} {{ $labels.instance }} restarted {{ $value }} times in an hour",
            description="The process started again at least twice in the last hour: it crashes, or it is killed "
                        "(memory limit, failed liveness check)."),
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
    ]


def groups():
    return [
        {"name": "streamscope-slo-recording", "rules": slo_recording()},
        {"name": "streamscope-slo", "rules": slo_alerts()},
        {"name": "streamscope-gateway", "rules": gateway_alerts()},
        {"name": "streamscope-control-plane", "rules": admin_alerts()},
        {"name": "streamscope-processes", "rules": process_alerts()},
        {"name": "streamscope-postgres-cloudnativepg", "rules": cnpg_alerts()},
        {"name": "streamscope-postgres-exporter", "rules": pg_exporter_alerts()},
    ]


EXPORTER_GROUPS = {"streamscope-postgres-cloudnativepg": "cnpg_", "streamscope-postgres-exporter": "pg_"}


# ── Checks ──────────────────────────────────────────────────────────────────

FUNCS = {"count", "vector", "sum", "max", "min", "rate", "increase", "time", "absent", "changes", "min_over_time", "by", "on",
         "histogram_quantile", "last_over_time",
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
                if ident in label_names or ident == "up":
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
                    if val == "" and op in ("=", "!="):     # the label's absence
                        continue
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
