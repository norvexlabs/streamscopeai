#!/usr/bin/env python3
"""Grafana dashboards for the services' Prometheus metrics, generated from the metric catalog.

Reads the published catalog (`docs/monitoring/metrics.json`) and writes three dashboards beside this
script — Essential, Gateway (one row per operator question, each gathering gateway categories) and
Control plane (one row per admin API category) — and the same files into the Helm chart (`deploy/helm/streamscopeai/files/grafana/`),
which renders them as ConfigMaps for Grafana's dashboard sidecar when
`metrics.grafanaDashboards.enabled` is set. They chart what the Kibana dashboards chart, in PromQL.

Every query reads catalog families only, by their exposition names (a histogram through its
`_bucket`, `_sum` or `_count` series) and with label values the catalog lists; a family the catalog
lists is charted unless it carries `dashboard_omitted` (the generator refuses to write otherwise).
The output is deterministic: an unchanged catalog regenerates byte-identical.

    python3 -I docs/monitoring/grafana/generate.py [--catalog PATH] [--check]
"""
import argparse
import importlib.util
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent


def _rules_module():
    """The Prometheus rules generator beside this one: the single source of the alerts' limits."""
    spec = importlib.util.spec_from_file_location("prometheus_rules", HERE.parent / "prometheus/generate.py")
    module = importlib.util.module_from_spec(spec)
    saved, sys.dont_write_bytecode = sys.dont_write_bytecode, True   # no bytecode cache in the published tree
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = saved
    return module


RULES = _rules_module()
ROOT = HERE.parent.parent.parent
DEFAULT_CATALOG = HERE.parent / "metrics.json"
OUT_DIRS = [HERE, ROOT / "deploy/helm/streamscopeai/files/grafana"]
DASH = {
    "overview": ("streamscope-overview", "Streamscope AI — Essential"),
    "gateway": ("streamscope-gateway", "Streamscope AI — Gateway"),
    "admin": ("streamscope-control-plane", "Streamscope AI — Control plane"),
}
DS = {"type": "prometheus", "uid": "${datasource}"}
SEL = 'job=~"$job",instance=~"$instance"'
RI = "$__rate_interval"

# Colour by meaning, as on the Kibana dashboards.
GOOD, INFO, WARN, ALERT, BAD, MUTED, ODD = "green", "blue", "yellow", "orange", "red", "#B9A888", "purple"
VALUE_COLOURS = {
    "class": {"1xx": MUTED, "2xx": GOOD, "3xx": INFO, "4xx": ALERT, "5xx": BAD, "other": ODD},
    "origin": {"gateway": BAD, "upstream": ALERT, "client": WARN},
    "reason": {"shed": WARN, "queue_timeout": ALERT, "gateway_saturated": BAD, "shutting_down": ODD,
               "superseded": INFO, "busy": ALERT, "exceeded": BAD},
    "result": {"answered": GOOD, "not_engine": WARN, "failed": BAD, "hit": GOOD, "miss": WARN,
               "won": GOOD, "held_elsewhere": INFO, "error": BAD, "ok": GOOD, "refused": ALERT,
               "rate_limited": WARN, "model_unavailable": ODD, "delivered": GOOD, "ended": INFO,
               "egress_refused": ALERT, "settled_unsupported": MUTED},
    "outcome": {"hit": GOOD, "observe_hit": INFO, "miss": WARN, "bypass": MUTED, "committed": GOOD,
                "rejected": BAD, "tenant_deleted": MUTED, "retry": ALERT, "dispatched": GOOD, "refused": BAD},
    "state": {"open": BAD, "half_open": ALERT, "live": INFO, "synced": GOOD, "steady": GOOD,
              "probing": INFO, "starting": MUTED, "memory_bound": ALERT, "at_ceiling": WARN,
              "latency_bound": "#CA8EAE", "engine_queueing": ODD, "backing_off": BAD, "no_reading": "#AA6556"},
    "transition": {"opened": BAD, "closed": GOOD, "trial_failed": ALERT},
    "decision": {"grew": GOOD, "stepped_down": WARN, "cut_preemption": ALERT, "cut_kv_full": BAD},
}


class Catalog:
    def __init__(self, data):
        self.categories = data["categories"]
        self.families = data["families"]
        self.by_key = {(f["service"], f["name"]): f for f in self.families}

    def fam(self, service, name):
        f = self.by_key.get((service, name))
        if f is None:
            raise SystemExit(f"generate.py: no catalog family {service}/{name}")
        return f

    def label_values(self, service, name, label):
        for lab in self.fam(service, name)["labels"]:
            if lab["name"] == label:
                return lab["values"]
        raise SystemExit(f"generate.py: {name} has no label {label}")


def s(name, extra="", fleet=False):
    """A selector of one exposition series, scoped by the dashboard's job and instance unless `fleet`."""
    matchers = [m for m in ("" if fleet else SEL, extra) if m]
    return f"{name}{{{','.join(matchers)}}}" if matchers else name


def eq(label, value):
    return f'{label}="{value}"'


# ── Panels ───────────────────────────────────────────────────────────────────


class Panel:
    def __init__(self, title, kind, targets, *, unit="short", w=8, h=8, description="", overrides=None,
                 options=None, field_config=None, transformations=None):
        self.title, self.kind, self.targets, self.unit, self.w, self.h = title, kind, targets, unit, w, h
        self.description = description
        self.overrides = overrides or []
        self.options = options
        self.field_config = field_config or {}
        self.transformations = transformations

    def render(self, pid, x, y):
        defaults = {"unit": self.unit}
        defaults.update(self.field_config)
        p = {
            "datasource": DS,
            "description": self.description,
            "fieldConfig": {"defaults": defaults, "overrides": self.overrides},
            "gridPos": {"h": self.h, "w": self.w, "x": x, "y": y},
            "id": pid,
            "targets": [dict(t, datasource=DS, refId=chr(65 + i)) for i, t in enumerate(self.targets)],
            "title": self.title,
            "type": self.kind,
        }
        if self.options is not None:
            p["options"] = self.options
        if self.transformations:
            p["transformations"] = self.transformations
        return p


class Row:
    def __init__(self, title, collapsed=False):
        self.title, self.collapsed, self.w, self.h = title, collapsed, 24, 1


class Text:
    """A transparent markdown panel with no title, full width on a line of its own."""
    def __init__(self, text, h=2):
        self.text, self.w, self.h = text, 24, h


def tgt(expr, legend, *, instant=False, fmt=None):
    t = {"editorMode": "code", "expr": expr, "legendFormat": legend, "range": not instant, "instant": instant}
    if fmt:
        t["format"] = fmt
    return t


def colour_overrides(pairs):
    return [{"matcher": {"id": "byName", "options": name},
             "properties": [{"id": "color", "value": {"fixedColor": colour, "mode": "fixed"}}]}
            for name, colour in pairs if colour]


def ts_config(*, stack=False, bars=False, min0=True, thresholds=None, soft_max=None):
    custom = {"drawStyle": "bars" if bars else "line", "fillOpacity": 60 if bars else (25 if stack else 0),
              "lineWidth": 1, "showPoints": "never", "spanNulls": False,
              "stacking": {"group": "A", "mode": "normal" if stack or bars else "none"}}
    cfg = {"custom": custom}
    if soft_max is not None:
        custom["axisSoftMax"] = soft_max
    if min0:
        cfg["min"] = 0
    if thresholds:
        custom["thresholdsStyle"] = {"mode": "line+area" if len(thresholds) > 1 else "line"}
        cfg["thresholds"] = {"mode": "absolute", "steps": [{"color": "transparent", "value": None}]
                             + [{"color": c, "value": v} for v, c in thresholds]}
    return cfg


def ts(title, targets, *, unit="short", stack=False, bars=False, colours=None, w=8, h=8, description="",
       thresholds=None, min0=True, legend="bottom", soft_max=None):
    return Panel(title, "timeseries", targets, unit=unit, w=w, h=h, description=description,
                 overrides=colour_overrides(colours or []),
                 field_config=ts_config(stack=stack, bars=bars, min0=min0, thresholds=thresholds, soft_max=soft_max),
                 options={"legend": {"displayMode": "list", "placement": legend, "showLegend": True},
                          "tooltip": {"mode": "multi", "sort": "desc"}})


def stat(title, expr, *, unit="short", thresholds=None, w=4, h=4, description="", decimals=None, colour=None,
         mappings=None, no_value=None, targets=None, overrides=None, text_mode="value"):
    """A stat. With `thresholds` it is a status: `colour` is its base step and the background follows the
    thresholds alone. Without, it is a plain count, in the neutral text colour."""
    if thresholds is None:
        cfg = {"color": {"mode": "fixed", "fixedColor": "text"}}
        colour_mode = "none"
    else:
        steps = [{"color": colour or GOOD, "value": None}] + [{"color": c, "value": v} for v, c in thresholds]
        cfg = {"thresholds": {"mode": "absolute", "steps": steps}, "color": {"mode": "thresholds"}}
        colour_mode = "background"
    if decimals is not None:
        cfg["decimals"] = decimals
    if mappings:
        cfg["mappings"] = mappings
    if no_value is not None:
        cfg["noValue"] = no_value
    return Panel(title, "stat", targets or [tgt(expr, "", instant=True)], unit=unit, w=w, h=h,
                 description=description, field_config=cfg, overrides=overrides,
                 options={"colorMode": colour_mode, "graphMode": "none", "justifyMode": "center",
                          "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                          "textMode": text_mode, "wideLayout": True, "showPercentChange": False})


# ── Recipes ──────────────────────────────────────────────────────────────────


def by_label(cat, svc, name, label, expr_fn, legend=None):
    vals = cat.label_values(svc, name, label)
    colours = [(v, VALUE_COLOURS.get(label, {}).get(v)) for v in vals]
    return [tgt(expr_fn(v), legend or v) for v in vals], colours


def counter(cat, svc, name, title, *, label=None, per_replica=False, unit="reqps", bars=False, w=8, h=8):
    f = cat.fam(svc, name)
    if label:
        targets = [tgt(f"sum by ({label}) (rate({s(name)}[{RI}]))", f"{{{{{label}}}}}")]
        colours = [(v, VALUE_COLOURS.get(label, {}).get(v)) for v in cat.label_values(svc, name, label)]
        return ts(title, targets, unit=unit, stack=not bars, bars=bars, colours=colours, w=w, h=h,
                  description=f["help"])
    if per_replica:
        return ts(title, [tgt(f"sum by (instance) (rate({s(name)}[{RI}]))", "{{instance}}")], unit=unit, w=w, h=h,
                  description=f["help"])
    return ts(title, [tgt(f"sum(rate({s(name)}[{RI}]))", "per second")], unit=unit, w=w, h=h,
              description=f["help"])


def gauge(cat, svc, name, title, *, unit="short", label=None, fleet=False, stack=False, w=8, h=8):
    f = cat.fam(svc, name)
    if label:
        agg = "sum" if fleet else "max"
        colours = [(v, VALUE_COLOURS.get(label, {}).get(v)) for v in cat.label_values(svc, name, label)]
        return ts(title, [tgt(f"{agg} by ({label}) ({s(name)})", f"{{{{{label}}}}}")], unit=unit,
                  stack=stack or fleet, colours=colours, w=w, h=h, description=f["help"])
    return ts(title, [tgt(f"max by (instance) ({s(name)})", "{{instance}}")], unit=unit, w=w, h=h,
              description=f["help"])


def q(p, name, by="", extra="", fleet=False):
    grp = f"{by}, le" if by else "le"
    return f"histogram_quantile({p}, sum by ({grp}) (rate({s(name + '_bucket', extra, fleet)}[{RI}])))"


def latency(cat, svc, name, title, *, extra="", w=8, h=8):
    f = cat.fam(svc, name)
    return ts(title, [tgt(q(0.5, name, extra=extra), "p50"), tgt(q(0.95, name, extra=extra), "p95"),
                      tgt(q(0.99, name, extra=extra), "p99")], unit="s",
              colours=[("p50", GOOD), ("p95", WARN), ("p99", BAD)], w=w, h=h, description=f["help"])


def latency_by(cat, svc, name, title, by, *, p=0.95, w=8, h=8, description=None):
    f = cat.fam(svc, name)
    return ts(title, [tgt(q(p, name, by=by), f"{{{{{by}}}}}")], unit="s", w=w, h=h,
              description=description or f["help"])


def share(cat, svc, used, ceiling, title, *, w=8, h=8):
    cat.fam(svc, used)
    cat.fam(svc, ceiling)
    return ts(title, [tgt(f"max by (instance) ({s(used)}) / max by (instance) ({s(ceiling)} > 0)", "{{instance}}")],
              unit="percentunit", w=w, h=h, thresholds=[(0.8, WARN), (0.9, BAD)],
              description=f"{title}: {used} / {ceiling}, per replica.")


OUTCOMES = "streamscope_proxy_request_outcomes_total"
WAIT = "streamscope_proxy_dispatch_wait_seconds"
WEB_OPS = "streamscope_proxy_web_operations_total"
AUTH = "streamscope_admin_auth_attempts_total"
MCP_OP = "streamscope_proxy_mcp_operation_duration_seconds"
DEGRADED = "streamscope_admin_degraded"
ACQ = "streamscope_admin_db_pool_acquire_seconds"
ORIGINS = ["gateway", "upstream", "client"]


def origin_share(origin):
    return (f"sum(rate({s(OUTCOMES, eq('origin', origin))}[{RI}]))\n/\n"
            f"sum(rate({s(OUTCOMES)}[{RI}]))")


def failures_by_origin(cat, w=8, h=8):
    f = cat.fam("proxy", OUTCOMES)
    return ts("Failed requests by origin",
              [tgt(f"sum(rate({s(OUTCOMES, eq('origin', o))}[{RI}]))", o) for o in ORIGINS], unit="reqps",
              bars=True, colours=[(o, VALUE_COLOURS["origin"][o]) for o in ORIGINS], w=w, h=h,
              description="Requests that did not end served, by whose doing: the gateway's own refusals and failures, "
                          "the upstream's errors and timeouts, the client's malformed requests and departures. "
                          + f["help"])


def failure_share(cat, w=8, h=8):
    cat.fam("proxy", OUTCOMES)
    return ts("Failure share by origin", [tgt(origin_share(o), o) for o in ORIGINS], unit="percentunit",
              colours=[(o, VALUE_COLOURS["origin"][o]) for o in ORIGINS], w=w, h=h,
              description="Share of finished requests that failed, by whose doing the end was.")


def why_failed(cat, w=16, h=9):
    f = cat.fam("proxy", OUTCOMES)
    return ts("Why requests failed",
              [tgt(f"sum by (reason) (rate({s(OUTCOMES, 'reason!=\"ok\"')}[{RI}]))", "{{reason}}")],
              unit="reqps", bars=True, w=w, h=h, legend="right",
              description="Requests that did not end served, by reason. " + f["help"])


# The five kinds the "Failures by kind" graph sorts the outcome reasons into, and their colours, are the
# rules generator's, shared with the Kibana and Zabbix dashboards. Every reason the catalog lists but `ok`
# is in exactly one (the generator refuses otherwise, so a new reason cannot vanish).
MEANING_COLOURS = {"warn": WARN, "alert": ALERT, "odd": ODD, "bad": BAD, "muted": MUTED}
FAILURE_KINDS = [(title, reasons, MEANING_COLOURS[meaning]) for title, reasons, meaning in RULES.FAILURE_KINDS]


def failures_by_kind(cat, w=8, h=9):
    f = cat.fam("proxy", OUTCOMES)
    reasons = [r for r in cat.label_values("proxy", OUTCOMES, "reason") if r != "ok"]
    placed = [r for _, rs, _ in FAILURE_KINDS for r in rs]
    unplaced = sorted(set(reasons) - set(placed))
    unknown = sorted(set(placed) - set(reasons))
    twice = sorted({r for r in placed if placed.count(r) > 1})
    if unplaced or unknown or twice:
        raise SystemExit(f"generate.py: FAILURE_KINDS out of step with the catalog's reasons: in no kind {unplaced}, "
                         f"no catalog reason {unknown}, in two kinds {twice}")
    return ts("Failures by kind",
              [tgt(f"sum(rate({s(OUTCOMES, 'reason=~' + chr(34) + '|'.join(rs) + chr(34))}[{RI}]))", kind)
               for kind, rs, _ in FAILURE_KINDS],
              unit="reqps", bars=True, colours=[(k, c) for k, _, c in FAILURE_KINDS], w=w, h=h,
              description="Requests that did not end served, sorted into five kinds of reason. "
                          + "; ".join(f"{k}: {', '.join(rs)}" for k, rs, _ in FAILURE_KINDS) + ". " + f["help"])


def proxy_sections(cat):
    P = "proxy"
    sec = {}
    dur, ups = "streamscope_proxy_request_duration_seconds", "streamscope_proxy_upstream_duration_seconds"
    ttft, tok = "streamscope_proxy_time_to_first_token_seconds", "streamscope_proxy_tokens_total"
    ovh = "streamscope_proxy_overhead_seconds"
    sec["request_lifecycle"] = [
        counter(cat, P, OUTCOMES, "Requests by status class", label="class"),
        failures_by_origin(cat),
        failure_share(cat),
        why_failed(cat),
        failures_by_kind(cat),
        counter(cat, P, OUTCOMES, "Requests by surface", label="surface", h=9),
        counter(cat, P, "streamscope_proxy_requests_total", "Requests received per replica", per_replica=True),
        latency(cat, P, ovh, "Gateway overhead"),
        latency_by(cat, P, ovh, "Overhead p95 per replica", "instance"),
        latency_by(cat, P, "streamscope_proxy_guardrail_scan_seconds", "Guardrail check p95 by outcome", "outcome"),
        latency_by(cat, P, dur, "Request duration p95 by surface", "surface"),
        latency(cat, P, dur, "Request duration (arrival to last byte)"),
        latency_by(cat, P, dur, "Request duration p95 per replica", "instance"),
        latency_by(cat, P, ups, "Upstream duration p95 by provider", "provider"),
        latency(cat, P, ttft, "Time to first token"),
        latency_by(cat, P, ttft, "Time to first token p95 by provider", "provider"),
        latency_by(cat, P, ttft, "First token p95 per replica", "instance"),
        gauge(cat, P, "streamscope_proxy_active_streams", "Active streams"),
        counter(cat, P, "streamscope_proxy_http_requests_total", "Client HTTP protocol", label="proto"),
        share(cat, P, "streamscope_proxy_request_memory_held_bytes", "streamscope_proxy_request_memory_limit_bytes",
              "Request memory held (of budget)"),
        counter(cat, P, "streamscope_proxy_request_memory_refusals_total", "Requests refused for memory",
                label="reason", unit="reqps", bars=True),
        counter(cat, P, "streamscope_proxy_vendor_channel_requests_total", "Vendor side-channel calls by outcome",
                label="outcome", unit="reqps", bars=True),
        counter(cat, P, tok, "Tokens by type", label="token_type", unit="short"),
        ts("Tokens by provider", [tgt(f"sum by (provider) (rate({s(tok)}[{RI}]))", "{{provider}}")], unit="short",
           stack=True, description=cat.fam(P, tok)["help"]),
    ]
    sec["dispatch_gate"] = [
        gauge(cat, P, "streamscope_proxy_dispatch_queue_depth", "Held now (queue depth)"),
        gauge(cat, P, "streamscope_proxy_dispatch_in_flight", "In flight at gated endpoints"),
        counter(cat, P, "streamscope_proxy_dispatch_held_total", "Requests held", per_replica=True),
        counter(cat, P, "streamscope_proxy_dispatch_over_limit_total", "Over their limit, sent on spare capacity", per_replica=True),
        counter(cat, P, "streamscope_proxy_dispatch_refused_total", "Refusals by reason", label="reason", bars=True),
        latency(cat, P, WAIT, "Time at the gate, dispatched", extra=eq("outcome", "dispatched")),
        latency(cat, P, WAIT, "Time at the gate, refused", extra=eq("outcome", "refused")),
    ]
    sec["engine_readings"] = [
        counter(cat, P, "streamscope_proxy_engine_reads_total", "Engine reads by result", label="result",
                unit="ops", w=12),
        gauge(cat, P, "streamscope_proxy_engine_quiet_endpoints", "Quiet endpoints", w=12),
    ]
    sec["adaptive_concurrency"] = [
        gauge(cat, P, "streamscope_proxy_adaptive_windows", "Learned windows by state (fleet)", label="state",
              fleet=True, w=12),
        counter(cat, P, "streamscope_proxy_adaptive_decisions_total", "Window decisions", label="decision",
                unit="ops", bars=True, w=12),
    ]
    sec["upstream_health"] = [
        gauge(cat, P, "streamscope_proxy_upstream_breakers", "Breakers out of rotation (busiest replica)",
              label="state", stack=True, w=12),
        counter(cat, P, "streamscope_proxy_upstream_breaker_transitions_total", "Breaker transitions",
                label="transition", unit="ops", bars=True, w=12),
    ]
    lk = "streamscope_proxy_cache_lookups_total"
    sec["response_cache"] = [
        counter(cat, P, lk, "Lookups by outcome", label="outcome"),
        ts("Hit ratio", [tgt(f"sum(rate({s(lk, eq('outcome', 'hit'))}[{RI}]))\n/\nsum(rate({s(lk)}[{RI}]))",
                             "served from cache")], unit="percentunit", colours=[("served from cache", GOOD)],
           description="Share of the requests under a cache policy that were served from the cache."),
        share(cat, P, "streamscope_proxy_cache_bytes", "streamscope_proxy_cache_max_bytes", "Occupancy (of ceiling)"),
        gauge(cat, P, "streamscope_proxy_cache_entries", "Entries"),
        ts("Stores, evictions, expiries",
           [tgt(f"sum(rate({s('streamscope_proxy_cache_stores_total')}[{RI}]))", "stored"),
            tgt(f"sum(rate({s('streamscope_proxy_cache_evictions_total')}[{RI}]))", "evicted"),
            tgt(f"sum(rate({s('streamscope_proxy_cache_expired_total')}[{RI}]))", "expired")],
           unit="ops", colours=[("stored", GOOD), ("evicted", BAD), ("expired", MUTED)],
           description=cat.fam(P, "streamscope_proxy_cache_evictions_total")["help"]),
        ts("Semantic index",
           [tgt(f"max({s('streamscope_proxy_cache_semantic_vectors')})", "vectors"),
            tgt(f"max({s('streamscope_proxy_cache_semantic_buckets')})", "buckets"),
            tgt(f"max({s('streamscope_proxy_cache_entries')})", "entries")],
           colours=[("vectors", INFO), ("buckets", ODD), ("entries", MUTED)],
           description=cat.fam(P, "streamscope_proxy_cache_semantic_vectors")["help"]),
    ]
    for n in ("cache_stores_total", "cache_expired_total", "cache_semantic_buckets"):
        cat.fam(P, f"streamscope_proxy_{n}")
    sec["session_detector"] = [
        gauge(cat, P, "streamscope_proxy_session_detector_held_bytes", "Held", unit="bytes", w=6),
        gauge(cat, P, "streamscope_proxy_session_detector_turns", "Turns", w=6),
        gauge(cat, P, "streamscope_proxy_session_detector_users", "Users", w=6),
        counter(cat, P, "streamscope_proxy_session_detector_evicted_users_total", "Users evicted at the limit",
                per_replica=True, unit="short", w=6),
    ]
    sec["usage_counters"] = [
        gauge(cat, P, "streamscope_proxy_usage_counters", "Counters held by map (busiest replica)", label="map",
              w=24, h=7),
    ]
    ev, dr, hd = ("streamscope_proxy_outbox_evicted_records_total", "streamscope_proxy_audit_dropped_records_total",
                  "streamscope_proxy_audit_held_requests_total")
    sh, cb = "streamscope_proxy_outbox_shipped_records_total", "streamscope_proxy_content_bodies_shipped_total"
    for n in (ev, dr, hd, sh, cb):
        cat.fam(P, n)
    sec["audit_pipeline"] = [
        gauge(cat, P, "streamscope_proxy_pending_audit_records", "Records waiting in the outbox"),
        share(cat, P, "streamscope_proxy_outbox_bytes", "streamscope_proxy_outbox_max_bytes", "Outbox size (of ceiling)"),
        ts("Outbox bytes", [tgt(f"max({s('streamscope_proxy_outbox_bytes')})", "held (busiest replica)"),
                            tgt(f"max({s('streamscope_proxy_outbox_max_bytes')})", "ceiling")],
           unit="bytes", colours=[("held (busiest replica)", INFO), ("ceiling", BAD)],
           description=cat.fam(P, "streamscope_proxy_outbox_bytes")["help"]),
        ts("Audit records lost or held",
           [tgt(f"sum(rate({s(ev)}[{RI}]))", "evicted at the ceiling"),
            tgt(f"sum(rate({s(dr)}[{RI}]))", "dropped (channel full)"),
            tgt(f"sum(rate({s(hd)}[{RI}]))", "requests held for room")],
           unit="ops", bars=True,
           colours=[("evicted at the ceiling", BAD), ("dropped (channel full)", ALERT), ("requests held for room", WARN)],
           description=cat.fam(P, ev)["help"]),
        ts("Shipped to the control plane",
           [tgt(f"sum(rate({s(sh)}[{RI}]))", "records"), tgt(f"sum(rate({s(cb)}[{RI}]))", "content bodies")],
           unit="ops", colours=[("records", GOOD), ("content bodies", INFO)], description=cat.fam(P, sh)["help"]),
        counter(cat, P, "streamscope_proxy_content_shipped_bytes_total", "Content bytes shipped", per_replica=True,
                unit="Bps"),
        gauge(cat, P, "streamscope_proxy_known_bodies", "Known bodies"),
        counter(cat, P, "streamscope_proxy_known_body_lookups_total", "Known-body lookups", label="result", unit="ops"),
        counter(cat, P, "streamscope_proxy_known_bodies_removed_total", "Known bodies removed", per_replica=True,
                unit="ops"),
    ]
    sync = "streamscope_proxy_config_synced_timestamp_seconds"
    sec["config_sync"] = [
        ts("Time since the last complete sync", [tgt(f"time() - max by (instance) ({s(sync)} > 0)", "{{instance}}")],
           unit="s", thresholds=[(300, BAD)],
           description=cat.fam(P, sync)["help"] + " Charted as the current time minus that time."),
        counter(cat, P, "streamscope_proxy_config_refused_bodies_total", "Configuration bodies refused",
                per_replica=True, unit="short"),
        gauge(cat, P, "streamscope_proxy_config_restart_pending", "Settings waiting for a restart"),
    ]
    mcp = ["mcp_sessions", "mcp_upstream_sessions", "mcp_upstream_handshakes", "mcp_upstream_listeners",
           "mcp_upstream_eras"]
    names = ["client sessions", "upstream sessions", "gateway handshakes", "notification streams",
             "upstream eras known"]
    for n in mcp:
        cat.fam(P, f"streamscope_proxy_{n}")
    sec["mcp_gateway"] = [
        ts("Sessions and upstream connections (busiest replica)",
           [tgt(f"max({s('streamscope_proxy_' + n)})", label) for n, label in zip(mcp, names)],
           description=cat.fam(P, "streamscope_proxy_mcp_sessions")["help"]),
        counter(cat, P, "streamscope_proxy_mcp_session_cap_drops_total", "Entries refused at the cap", label="map",
                unit="ops", bars=True),
        counter(cat, P, "streamscope_proxy_mcp_listener_reconnects_total", "Notification streams ended", label="result",
                unit="ops", bars=True),
        share(cat, P, "streamscope_proxy_mcp_programs_running", "streamscope_proxy_mcp_program_places",
              "Places taken by programs"),
        share(cat, P, "streamscope_proxy_mcp_program_memory_held_bytes", "streamscope_proxy_mcp_program_memory_limit_bytes",
              "Program memory held (of budget)"),
        counter(cat, P, "streamscope_proxy_mcp_programs_total", "Programs run for models, by how they ended",
                label="result", unit="ops", bars=True),
        counter(cat, P, "streamscope_proxy_mcp_program_calls_total", "Tool calls made by programs", unit="ops"),
        latency(cat, P, MCP_OP, "MCP operation duration"),
        latency_by(cat, P, MCP_OP, "MCP operation p95 by method", "mcp_method"),
        latency_by(cat, P, MCP_OP, "MCP operation p95 by how it ended", "error_type",
                   description="How long MCP operations took, by how they ended (none: answered successfully). "
                               "How many ended each way is on the request outcomes, surface mcp."),
    ]
    sec["web_tools"] = [
        share(cat, P, "streamscope_proxy_web_fetch_memory_held_bytes", "streamscope_proxy_web_fetch_memory_limit_bytes",
              "Fetch memory held (of budget)"),
        counter(cat, P, "streamscope_proxy_web_fetch_memory_refusals_total", "Fetches refused for memory",
                label="reason", unit="ops", bars=True),
        gauge(cat, P, "streamscope_proxy_web_extractions_queued", "Pages waiting for extraction"),
        counter(cat, P, WEB_OPS, "Searches and fetches", label="operation", unit="ops"),
        ts("Searches and fetches that failed, by result",
           [tgt(f"sum by (result) (rate({s(WEB_OPS, 'result!=\"ok\"')}[{RI}])) > 0", "{{result}}")], unit="ops",
           bars=True, w=16, legend="right", description=cat.fam(P, WEB_OPS)["help"]),
    ]
    sec["process"] = process_panels(cat, P, "streamscope_proxy")
    return sec


def process_panels(cat, svc, prefix):
    cpu, ws, lim = f"{prefix}_cpu_seconds_total", f"{prefix}_memory_working_set_bytes", f"{prefix}_memory_limit_bytes"
    info, start = f"{prefix}_build_info", "process_start_time_seconds"
    cat.fam(svc, info)
    cat.fam(svc, start)
    # process_start_time_seconds is the standard name every exporter uses: keep this service's own.
    own = f"and on (job, instance) {s(info)}"
    return [
        counter(cat, svc, cpu, "CPU (cores)", per_replica=True, unit="short"),
        share(cat, svc, ws, lim, "Memory (of limit)"),
        ts("Memory working set", [tgt(f"max by (instance) ({s(ws)})", "{{instance}}")], unit="bytes",
           description=cat.fam(svc, ws)["help"]),
        ts("Restarts", [tgt(f"changes({s(start)}[{RI}]) {own}", "{{instance}}")], bars=True, soft_max=1,
           description="Process starts in each interval, per replica (from process_start_time_seconds)."),
        ts("Uptime", [tgt(f"time() - ({s(start)} {own})", "{{instance}}")], unit="s",
           description="The current time minus process_start_time_seconds."),
        Panel("Running version", "table", [tgt(f"max by (instance, version) ({s(info)})", "", instant=True,
                                               fmt="table")],
              description=cat.fam(svc, info)["help"] + " One row per replica and the version it runs.",
              transformations=[{"id": "organize", "options": {
                  "excludeByName": {"Time": True, "Value": True},
                  "renameByName": {"instance": "Replica", "version": "Version"}}}],
              options={"showHeader": True, "cellHeight": "sm"}),
    ]


def worker_runs(cat, w=12, h=8):
    acq = "streamscope_admin_leader_acquisitions_total"
    f = cat.fam("admin", acq)
    return ts("Worker runs started", [tgt(f"sum by (lock) (increase({s(acq, eq('result', 'won'))}[{RI}]))",
                                          "{{lock}}")],
              bars=True, w=w, h=h,
              description="Runs each background worker started in the interval, across the replicas (its lock "
                          "attempts won). A worker with no run for longer than its period is not running. " + f["help"])


def worker_age(cat, w=12, h=8):
    rel = "streamscope_admin_leader_last_release_timestamp_seconds"
    f = cat.fam("admin", rel)
    return ts("Time since each worker last released its lock after a run",
              [tgt(f"time() - max by (lock) ({s(rel)} > 0)", "{{lock}}")], unit="s", w=w, h=h,
              description="The current time minus the most recent release of each worker's lock after a run, on any "
                          "replica. It climbs until the worker's next run; one climbing past its period has stopped. "
                          + f["help"])


def pool_in_use(cat, title, w=8, h=8):
    o, i, m = ("streamscope_admin_db_pool_connections", "streamscope_admin_db_pool_idle_connections",
               "streamscope_admin_db_pool_max_connections")
    for n in (o, i, m):
        cat.fam("admin", n)
    return ts(title, [tgt(f"(max by (instance) ({s(o)}) - max by (instance) ({s(i)}))\n/ max by (instance) ({s(m)})",
                          "{{instance}}")], unit="percentunit", w=w, h=h, thresholds=[(0.8, WARN), (0.95, BAD)],
              description="Connections checked out of the pool (open minus idle) against its ceiling, per replica.")


def admin_sections(cat):
    A = "admin"
    sec = {}
    sec["admin_http"] = [
        stat("Admin API degraded", f"max(max_over_time({s(DEGRADED)}[$__range]))", thresholds=[(1, BAD)], colour=GOOD,
             w=4, h=8, description=cat.fam(A, DEGRADED)["help"] + " 1: a replica booted degraded in the period."),
        ts("Degraded boot per replica", [tgt(f"max by (instance) ({s(DEGRADED)})", "{{instance}}")], w=8,
           thresholds=[(1, BAD)], description=cat.fam(A, DEGRADED)["help"]),
        counter(cat, A, "streamscope_admin_http_responses_total", "Responses by status class", label="class", w=12),
        latency(cat, A, "streamscope_admin_http_request_duration_seconds", "Response time", w=12),
        latency_by(cat, A, "streamscope_admin_http_request_duration_seconds", "Response time p95 per replica",
                   "instance", w=12),
        counter(cat, A, AUTH, "Sign-in attempts by result", label="result", unit="ops", bars=True, w=12),
        ts("Sign-in attempts refused, by method",
           [tgt(f"sum by (method) (rate({s(AUTH, 'result=~\"refused|rate_limited\"')}[{RI}]))", "{{method}}")],
           unit="ops", bars=True, w=12, description=cat.fam(A, AUTH)["help"]),
    ]
    sec["database"] = [
        pool_in_use(cat, "Pool in use (of ceiling)"),
        ts("Pool connections (busiest replica)",
           [tgt(f"max({s('streamscope_admin_db_pool_connections')})", "open"),
            tgt(f"max({s('streamscope_admin_db_pool_idle_connections')})", "idle"),
            tgt(f"max({s('streamscope_admin_db_pool_max_connections')})", "ceiling")],
           colours=[("open", INFO), ("idle", GOOD), ("ceiling", BAD)],
           description=cat.fam(A, "streamscope_admin_db_pool_connections")["help"]),
        gauge(cat, A, "streamscope_admin_db_pool_idle_connections", "Idle connections"),
        latency(cat, A, ACQ, "Connection wait, tenant pool", extra=eq("pool", "tenant")),
        latency(cat, A, ACQ, "Connection wait, global pool", extra=eq("pool", "global")),
        counter(cat, A, "streamscope_admin_db_pool_acquire_timeouts_total", "Connection waits that timed out",
                label="pool", unit="ops", bars=True),
        counter(cat, A, "streamscope_admin_audit_rows_lost_total", "Audit rows lost", label="trail", unit="ops",
                bars=True),
    ]
    sec["edge_fleet"] = [
        gauge(cat, A, "streamscope_admin_edge_instances", "Gateway replicas live and synced", label="state"),
        counter(cat, A, "streamscope_admin_edge_ingest_shares_total", "Ingest shares by outcome", label="outcome",
                unit="ops"),
        latency(cat, A, "streamscope_admin_edge_ingest_duration_seconds", "Ingest duration"),
    ]
    held = "streamscope_admin_leader_held"
    cat.fam(A, held)
    sec["leader_workers"] = [
        worker_runs(cat, w=12, h=9),
        worker_age(cat, w=12, h=9),
        gauge(cat, A, "streamscope_admin_worker_interval_seconds", "Each worker's wait between runs", unit="s",
              label="lock", h=9),
        Panel("Running now (lock held)", "state-timeline", [tgt(f"max by (lock) ({s(held)})", "{{lock}}")], w=8, h=9,
              description="1 where a replica is running the worker. A worker takes its lock for one run and releases "
                          "it before it sleeps, so a healthy fleet reads 0 almost everywhere: whether a worker runs is "
                          "shown by its runs started and the time since its last release.",
              field_config={"color": {"mode": "thresholds"},
                            "thresholds": {"mode": "absolute", "steps": [{"color": "transparent", "value": None},
                                                                          {"color": INFO, "value": 1}]},
                            "mappings": [{"type": "value", "options": {"0": {"text": "idle"}, "1": {"text": "running"}}}]},
              options={"showValue": "never", "rowHeight": 0.8, "mergeValues": True,
                       "legend": {"showLegend": False, "displayMode": "list", "placement": "bottom"}}),
        counter(cat, A, "streamscope_admin_leader_acquisitions_total", "Lock attempts by result", label="result",
                unit="ops", bars=True, w=8, h=9),
        ts("Analysis agent backlog", [tgt(f"max({s('streamscope_admin_agent_backlog_sessions')})", "sessions waiting")],
           w=6, description=cat.fam(A, "streamscope_admin_agent_backlog_sessions")["help"]),
        ts("Oldest activity the agent has yet to read",
           [tgt(f"max({s('streamscope_admin_agent_backlog_oldest_seconds')})", "age")], unit="s", w=6,
           thresholds=[(10800, WARN)], description=cat.fam(A, "streamscope_admin_agent_backlog_oldest_seconds")["help"]),
        counter(cat, A, "streamscope_admin_agent_calls_total", "Calls to the LLM of the experts by result", label="result",
                unit="ops", bars=True, w=6),
        counter(cat, A, "streamscope_admin_notifications_dispatched_total", "Notifications dispatched", label="result",
                unit="ops", bars=True, w=6),
        counter(cat, A, "streamscope_admin_export_deliveries_total", "Sessions sent to destinations", label="result",
                unit="ops", bars=True, w=6),
    ]
    sec["process"] = process_panels(cat, A, "streamscope_admin")
    return sec


# The Essential tiles' limits, from the Prometheus rules generator (prometheus/generate.py): a tile turns
# red at the limit of the critical alert it names; amber is an early sign below it. The tiles apply none
# of the alerts' `for:` holds or short windows.
AVAILABILITY_BUDGET = round(1 - RULES.AVAILABILITY_OBJECTIVE, 10)
OVERHEAD_BUDGET = round(1 - RULES.OVERHEAD_OBJECTIVE, 10)
# The burn factor of the critical alert whose long window is the tiles' window (the fast burn): a tile is
# red at this many times its budget over that window.
TILE_BURN, TILE_WINDOW = RULES.TILE_BURN, RULES.TILE_WINDOW
OUTBOX_NEAR, OUTBOX_FULL = RULES.OUTBOX_NEAR, RULES.OUTBOX_FULL
SYNC_STALE = RULES.CONFIG_STALE_SECONDS
SYNC_EARLY = RULES.CONFIG_AGE_EARLY_SECONDS   # amber: an early sign below the stale limit
# A counter's increase() is 0 or at least about 1, so "above 0" is a step at a half.
ABOVE_ZERO = 0.5
# The value the control-plane tile's state query falls back to when no admin API reports.
NOT_REPORTING = 2

AVAILABILITY_RULE = RULES.AVAILABILITY_RATIO.format(TILE_WINDOW)
OVERHEAD_RULE = RULES.OVERHEAD_SLOW_RATIO.format(TILE_WINDOW)


def pct(v):
    return f"{v * 100:g} %"


def essential_items(cat):
    P, A = "proxy", "admin"
    ovh, ttft = "streamscope_proxy_overhead_seconds", "streamscope_proxy_time_to_first_token_seconds"
    sync, ob, obmax = ("streamscope_proxy_config_synced_timestamp_seconds", "streamscope_proxy_outbox_bytes",
                       "streamscope_proxy_outbox_max_bytes")
    ev, dr = "streamscope_proxy_outbox_evicted_records_total", "streamscope_proxy_audit_dropped_records_total"
    tmo = "streamscope_admin_db_pool_acquire_timeouts_total"
    pinfo, ainfo = "streamscope_proxy_build_info", "streamscope_admin_build_info"
    start = "process_start_time_seconds"
    for svc, n in ((P, OUTCOMES), (P, ovh), (P, ttft), (P, sync), (P, ob), (P, obmax), (P, ev), (P, dr),
                   (P, pinfo), (A, ainfo), (A, DEGRADED), (A, tmo), (P, start)):
        cat.fam(svc, n)
    def f(name, extra=""):
        return s(name, extra, fleet=True)

    rules = (" Read from the Prometheus recording rule {rule}: without the published rules loaded the tile "
             "reads No data.")
    # An hour with no request reads NaN (0/0): no traffic, nothing over the limit.
    no_traffic = [{"type": "special", "options": {"match": "nan", "result": {"text": "no traffic", "color": GOOD,
                                                                               "index": 0}}}]
    av_red, ov_red = round(TILE_BURN * AVAILABILITY_BUDGET, 10), round(TILE_BURN * OVERHEAD_BUDGET, 10)
    overhead_ms = f"{float(RULES.OVERHEAD_LE) * 1000:g} ms"
    tiles = [
        (stat("Gateways reporting", f"count({f(pinfo)}) or vector(0)", colour=BAD, thresholds=[(1, GOOD)],
              decimals=0,
              description="Gateway replicas whose metrics Prometheus scrapes. Red at 0: no gateway is reporting "
                          "(StreamscopeGatewayMetricsAbsent)."),
         "red at 0"),
        (stat("Server errors we cause (1h)", f"max({AVAILABILITY_RULE})", unit="percentunit",
              thresholds=[(AVAILABILITY_BUDGET, WARN), (av_red, BAD)], decimals=2, mappings=no_traffic,
              description="Share of requests over the last hour that ended in a 5xx the gateway itself caused "
                          f"(origin gateway). Amber at the budget, {pct(AVAILABILITY_BUDGET)}; red at {pct(av_red)}, "
                          f"{TILE_BURN:g}× the budget over the last hour (the fast-burn alert's limit, "
                          "StreamscopeGatewayAvailabilityBurnFast)." + rules.format(rule=AVAILABILITY_RULE)),
         f"budget {pct(AVAILABILITY_BUDGET)} · red at {pct(av_red)} ({TILE_BURN:g}× budget)"),
        (stat("Requests slowed by the gateway (1h)", f"max({OVERHEAD_RULE})", unit="percentunit",
              thresholds=[(OVERHEAD_BUDGET, WARN), (ov_red, BAD)], decimals=2, mappings=no_traffic,
              description=f"Share of requests over the last hour whose gateway overhead exceeded {overhead_ms}. "
                          f"Amber at the budget, {pct(OVERHEAD_BUDGET)}; red at {pct(ov_red)}, {TILE_BURN:g}"
                          "× the budget over the last hour (the fast-burn alert's limit, "
                          "StreamscopeGatewayOverheadBurnFast)." + rules.format(rule=OVERHEAD_RULE)),
         f"budget {pct(OVERHEAD_BUDGET)} · red at {pct(ov_red)} ({TILE_BURN:g}× budget)"),
        (stat("Audit records lost (10m)",
              f"(sum(increase({f(ev)}[10m])) or vector(0))\n+ (sum(increase({f(dr)}[10m])) or vector(0))",
              thresholds=[(ABOVE_ZERO, BAD)], decimals=0,
              description="Audit records evicted at a gateway's buffer ceiling or dropped over the last ten minutes, "
                          "across the gateways: they will never reach the control plane. Red above 0 "
                          "(StreamscopeAuditRecordsLost)."),
         "red above 0"),
        (stat("Audit buffer (fullest)",
              f"max(max by (job, instance) ({f(ob)})\n/ (max by (job, instance) ({f(obmax)}) > 0)) or vector(0)",
              unit="percentunit", thresholds=[(OUTBOX_NEAR, WARN), (OUTBOX_FULL, BAD)], decimals=1,
              description="The fullest gateway's audit buffer against its ceiling (0 where no ceiling is set). "
                          f"Amber at {pct(OUTBOX_NEAR)} (StreamscopeAuditOutboxNearCeiling), red at "
                          f"{pct(OUTBOX_FULL)} (StreamscopeAuditOutboxFull)."),
         f"amber at {pct(OUTBOX_NEAR)} · red at {pct(OUTBOX_FULL)}"),
        # A replica that has not synced since it started (timestamp 0) is measured from its start, so a
        # restart reads its age since then; `and on` keeps the start of the gateways alone.
        (stat("Config age (oldest)",
              f"max(time() - (\n  max by (job, instance) ({f(sync)}) > 0\n  or (max by (job, instance) "
              f"({f(start)})\n      and on (job, instance) max by (job, instance) ({f(sync)}))\n))",
              unit="s", thresholds=[(SYNC_EARLY, WARN), (SYNC_STALE, BAD)], decimals=0,
              description="Time since the gateway furthest behind last held the complete current configuration; "
                          "a gateway that has not held it since it started counts from its start. Amber at "
                          f"{SYNC_EARLY // 60} min, an early sign; red at {SYNC_STALE // 60} min "
                          "(StreamscopeConfigSyncStale)."),
         f"amber at {SYNC_EARLY // 60} min · red at {SYNC_STALE // 60} min"),
        (stat("Control plane", "", colour=GOOD, thresholds=[(1, BAD)], text_mode="value_and_name",
              targets=[tgt(f"max({f(DEGRADED)}) or vector({NOT_REPORTING})", "state", instant=True),
                       tgt(f"count({f(ainfo)}) or vector(0)", "replicas", instant=True)],
              overrides=[
                  {"matcher": {"id": "byFrameRefID", "options": "A"}, "properties": [
                      {"id": "displayName", "value": "red when degraded"},
                      {"id": "mappings", "value": [{"type": "value", "options": {
                          "0": {"text": "OK", "index": 0},
                          "1": {"text": "Degraded", "index": 1},
                          str(NOT_REPORTING): {"text": "Not reporting", "index": 2}}}]}]},
                  {"matcher": {"id": "byFrameRefID", "options": "B"}, "properties": [
                      {"id": "displayName", "value": "replicas · red at 0"},
                      {"id": "decimals", "value": 0},
                      {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                          {"color": BAD, "value": None}, {"color": GOOD, "value": 1}]}}]}],
              description="Whether an admin API replica booted degraded (StreamscopeAdminDegraded), and how many "
                          "admin API replicas Prometheus scrapes (StreamscopeAdminMetricsAbsent at 0). Red when "
                          "degraded or when none reports."),
         None),
        (stat("Database waits timed out (10m)", f"sum(increase({f(tmo)}[10m])) or vector(0)",
              thresholds=[(ABOVE_ZERO, WARN)], decimals=0,
              description="Requests that gave up waiting for a database connection over the last ten minutes, "
                          "across the admin API replicas and both pools. Amber above 0: its alert "
                          "(StreamscopeDbPoolAcquireTimeouts) is a warning, so it never turns this tile red."),
         "amber above 0"),
    ]
    results = [("OK", "none", GOOD), ("client error", "client", WARN), ("provider error", "upstream", ALERT),
               ("gateway error", "gateway", BAD)]
    charts = [
        ts("Requests by result", [tgt(f"sum(rate({f(OUTCOMES, eq('origin', o))}[{RI}]))", name)
                                  for name, o, _ in results],
           unit="reqps", stack=True, colours=[(n, c) for n, _, c in results], w=12, h=9,
           description="Requests per second across the gateways, by how they ended: served, or failed by the "
                       "client's, the provider's or the gateway's doing. " + cat.fam(P, OUTCOMES)["help"]),
        ts("Latency", [tgt(q(0.99, ovh, fleet=True), "gateway overhead p99"),
                       tgt(q(0.95, ttft, fleet=True), "time to first token p95")],
           unit="s", colours=[("gateway overhead p99", BAD), ("time to first token p95", INFO)], w=12, h=9,
           description="What the gateway adds to a request (p99, left axis) beside what a user waits for the "
                       "first token (p95, right axis). " + cat.fam(P, ovh)["help"]),
    ]
    charts[1].overrides.append({"matcher": {"id": "byName", "options": "time to first token p95"},
                                "properties": [{"id": "custom.axisPlacement", "value": "right"}]})
    # Two lines of four, so every title fits its header; the limit is written inside the tile, above
    # its value, where the stat panel shows a field's name.
    for tile, limit in tiles:
        tile.w, tile.h = 6, 4
        tile.options["textMode"] = "value_and_name"
        tile.options["wideLayout"] = False
        if tile.title != "Control plane":
            tile.field_config["displayName"] = limit
    return [Text(ESSENTIAL_TEXT, h=2)] + [tile for tile, _ in tiles] + charts


ESSENTIAL_TEXT = (
    "**Needs action now?** Across every gateway and admin API replica, each tile turns red at a critical alert's "
    "limit; amber is an early sign below it. Details on the Gateway and Control plane dashboards."
)


# ── Dashboards ───────────────────────────────────────────────────────────────


def sections_items(cat, sections):
    items = []
    for c in sorted(cat.categories, key=lambda c: c["id"] == "process"):
        panels = sections.get(c["id"])
        if not panels:
            continue
        items.append(Row(c["title"]))
        items.append(Text(c["description"], h=2))
        items.extend(panels)
    known = {c["id"] for c in cat.categories}
    if set(sections) - known:
        raise SystemExit(f"generate.py: sections with no catalog category: {sorted(set(sections) - known)}")
    return items


# The gateway dashboard's rows, one per operator question, are the rules generator's, shared with the
# Kibana and Zabbix dashboards. The first row is open, the rest collapsed.
GATEWAY_GROUPS = RULES.GATEWAY_GROUPS


def grouped_items(cat, sections, groups):
    """One row per group, each category under it introduced by its title and description. Refuses a
    gateway category of the catalog or a section in no group, a group category with no section, and a
    category in two groups."""
    titles = {c["id"]: c for c in cat.categories}
    grouped = [c for _, cs in groups for c in cs]
    ungrouped = sorted(c["id"] for c in cat.categories if c["service"] == "proxy" and c["id"] not in grouped)
    if ungrouped:
        raise SystemExit(f"generate.py: gateway categories on no row: {ungrouped}")
    if set(sections) - set(grouped):
        raise SystemExit(f"generate.py: sections on no row: {sorted(set(sections) - set(grouped))}")
    if set(grouped) - set(sections):
        raise SystemExit(f"generate.py: rows name categories with no panels: {sorted(set(grouped) - set(sections))}")
    if len(grouped) != len(set(grouped)):
        raise SystemExit("generate.py: a category is on two rows")
    if set(sections) - set(titles):
        raise SystemExit(f"generate.py: sections with no catalog category: {sorted(set(sections) - set(titles))}")
    items = []
    for i, (title, cats) in enumerate(groups):
        items.append(Row(title, collapsed=i > 0))
        for c in cats:
            items.append(Text(f"**{titles[c]['title']}** — {titles[c]['description']}", h=2))
            items.extend(sections[c])
    return items


def variables(fleet=False):
    """The data source control, and unless `fleet` the Service and Replica controls."""
    ours = '{__name__=~"streamscope_(proxy|admin)_build_info"'
    controls = [
        {"current": {}, "hide": 0, "includeAll": False, "label": "Data source", "multi": False, "name": "datasource",
         "options": [], "query": "prometheus", "refresh": 1, "regex": "", "type": "datasource"},
        {"current": {}, "datasource": DS, "definition": f"label_values({ours}}}, job)", "hide": 0,
         "includeAll": True, "label": "Service", "multi": True, "name": "job", "options": [],
         "query": {"qryType": 1, "query": f"label_values({ours}}}, job)", "refId": "PrometheusVariableQueryEditor-VariableQuery"},
         "refresh": 2, "regex": "", "sort": 1, "type": "query"},
        {"current": {}, "datasource": DS, "definition": f'label_values({ours},job=~"$job"}}, instance)', "hide": 0,
         "includeAll": True, "label": "Replica", "multi": True, "name": "instance", "options": [],
         "query": {"qryType": 1, "query": f'label_values({ours},job=~"$job"}}, instance)',
                   "refId": "PrometheusVariableQueryEditor-VariableQuery"},
         "refresh": 2, "regex": "", "sort": 1, "type": "query"},
    ]
    return {"list": controls[:1] if fleet else controls}


def dashboard(key, description, items):
    uid, title = DASH[key]
    panels = []
    x = y = row_h = 0
    pid = 0
    out = panels      # where the next panel goes: the dashboard, or a collapsed row's own list
    row_y = None      # the y of the collapsed row being filled
    for it in items:
        if isinstance(it, (Row, Text)) or x + it.w > 24:
            x, y, row_h = 0, y + row_h, 0
        pid += 1
        if isinstance(it, Row):
            if row_y is not None:
                y = row_y + 1     # a collapsed row takes one line on the page
            row = {"collapsed": it.collapsed, "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}, "id": pid,
                   "panels": [], "title": it.title, "type": "row"}
            panels.append(row)
            out, row_y = (row["panels"], y) if it.collapsed else (panels, None)
            y += 1
            continue
        if isinstance(it, Text):
            out.append({"gridPos": {"h": it.h, "w": it.w, "x": 0, "y": y}, "id": pid,
                        "options": {"content": it.text, "mode": "markdown"}, "title": "", "type": "text",
                        "transparent": True})
            y += it.h
            continue
        out.append(it.render(pid, x, y))
        x += it.w
        row_h = max(row_h, it.h)
    return {
        "annotations": {"list": []},
        "description": description,
        "editable": True,
        "fiscalYearStartMonth": 0,
        "graphTooltip": 1,
        "links": [{"asDropdown": False, "icon": "dashboard", "includeVars": True, "keepTime": True,
                   "tags": ["streamscope"], "targetBlank": False, "title": "Streamscope AI", "type": "dashboards"}],
        "panels": panels,
        "refresh": "30s",
        "schemaVersion": 39,
        "tags": ["streamscope"],
        "templating": variables(fleet=key == "overview"),
        "time": {"from": "now-3h", "to": "now"},
        "timepicker": {},
        "timezone": "browser",
        "title": title,
        "uid": uid,
        "version": 1,
    }


def build(catalog_data):
    cat = Catalog(catalog_data)
    dashboards = {
        "overview": dashboard("overview", "Whether anything needs action now, across every replica: eight tiles, "
                                          "each red at a critical alert's limit, and two context graphs.",
                              essential_items(cat)),
        "gateway": dashboard("gateway", "Every gateway metric, in six sections by operator question.",
                             grouped_items(cat, proxy_sections(cat), GATEWAY_GROUPS)),
        "admin": dashboard("admin", "Every admin API metric, one section per subsystem.",
                           sections_items(cat, admin_sections(cat))),
    }
    files = {f"{DASH[k][0]}.json": json.dumps(d, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
             for k, d in dashboards.items()}
    check_queries(cat, files)
    return files


SERIES = re.compile(r"\b(streamscope_(?:proxy|admin)_[a-z0-9_]+|process_start_time_seconds)\b")


def exprs(node):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("expr", "definition") and isinstance(v, str):
                yield v
            else:
                yield from exprs(v)
    elif isinstance(node, list):
        for v in node:
            yield from exprs(v)


def check_queries(cat, files):
    """Every series a query reads is a catalog family (a histogram through its exposition suffixes), every
    matcher's label and value are the catalog's, and every family not marked `dashboard_omitted` is read."""
    types = {}
    labels = {}
    for f in cat.families:
        types.setdefault(f["name"], set()).add(f["type"])
        for lab in f["labels"]:
            labels.setdefault(f["name"], {}).setdefault(lab["name"], set()).update(lab["values"])
    read = set()
    for fname, text in files.items():
        for expr in exprs(json.loads(text)):
            for m in SERIES.finditer(expr):
                ident = m.group(1)
                base = re.sub(r"_(bucket|sum|count)$", "", ident)
                if ident in types and "histogram" not in types[ident]:
                    fam = ident
                elif base != ident and base in types and "histogram" in types[base]:
                    fam = base
                else:
                    raise SystemExit(f"generate.py: {fname} reads {ident}, not a catalog series")
                read.add(fam)
                after = expr[m.end():]
                if after.startswith("{"):
                    for lab, op, val in re.findall(r'([a-z_]+)\s*(=~|!=|!~|=)\s*"([^"]*)"', after[:after.index("}")]):
                        if lab in ("job", "instance") or (lab == "le" and fam != ident):
                            continue
                        known = labels.get(fam, {})
                        if lab not in known:
                            raise SystemExit(f"generate.py: {fname}: {fam} has no label {lab}")
                        if op in ("=", "!=") and known[lab] and val not in known[lab]:
                            raise SystemExit(f"generate.py: {fname}: {fam}{{{lab}}} has no value {val}")
    missing = sorted(f"{f['service']}/{f['name']}" for f in cat.families
                     if f["name"] not in read and not f.get("dashboard_omitted"))
    if missing:
        raise SystemExit("generate.py: catalog families charted nowhere (chart them or set dashboard_omitted): "
                         + ", ".join(missing))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--catalog", type=pathlib.Path, default=DEFAULT_CATALOG)
    ap.add_argument("--check", action="store_true", help="exit 1 if an output differs from what would be written")
    a = ap.parse_args()
    files = build(json.loads(a.catalog.read_text(encoding="utf-8")))
    stale = 0
    for d in OUT_DIRS:
        present = {p.name for p in d.glob("streamscope-*.json")} if d.exists() else set()
        for name, text in files.items():
            path = d / name
            if a.check:
                if not path.exists() or path.read_text(encoding="utf-8") != text:
                    print(f"generate.py: {path} is stale; run python3 -I docs/monitoring/grafana/generate.py",
                          file=sys.stderr)
                    stale = 1
            else:
                d.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
        for extra in sorted(present - set(files)):
            if a.check:
                print(f"generate.py: {d / extra} is no dashboard the generator writes", file=sys.stderr)
                stale = 1
            else:
                (d / extra).unlink()
    return stale


if __name__ == "__main__":
    sys.exit(main())
