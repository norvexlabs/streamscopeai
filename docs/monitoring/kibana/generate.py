#!/usr/bin/env python3
"""Kibana dashboards for the services' Prometheus metrics, generated from the metric catalog.

Reads the published catalog (`docs/monitoring/metrics.json`) and writes the saved objects an
operator imports (`docs/monitoring/kibana/streamscope-dashboards.ndjson`): one data view over the
Elastic Prometheus collector's data streams and three dashboards — Overview, Gateway (one section per
gateway category) and Control plane (one per admin API category). Lens panels only, by value.

Every chart reads literal `prometheus.<family>.<rate|value|histogram>` fields; a family the catalog
lists is charted somewhere unless it carries `dashboard_omitted` (the generator refuses to write
otherwise). The output is deterministic: ids derive from names, keys are sorted, nothing reads the
clock — an unchanged catalog regenerates byte-identical.

It also writes `alert-rules.json`: Kibana alerting rules (Elasticsearch query rules in ES|QL) for the
Overview's critical tiles, created through Kibana's alerting API by `install-rules.py`.

    python3 -I docs/monitoring/kibana/generate.py [--catalog PATH] [--out PATH] [--rules-out PATH] [--check]
"""
import argparse
import json
import pathlib
import re
import sys
import uuid

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_CATALOG = HERE.parent / "metrics.json"
DEFAULT_OUT = HERE / "streamscope-dashboards.ndjson"
RULES_OUT = HERE / "alert-rules.json"
RUNBOOK = "https://github.com/norvexlabs/streamscopeai/blob/main/docs/OPERATOR_GUIDE.md#"

NS = uuid.UUID("0b6a4d0e-7d0f-5c1e-9a57-2f6f6c1b5e11")
DATA_VIEW_ID = "streamscope-prometheus"
# Elastic Agent's Prometheus integration writes metrics-prometheus.collector-<namespace>;
# Metricbeat's prometheus module writes metricbeat-<version>. Same field mapping.
DATA_VIEW_TITLE = "metrics-prometheus.collector-*,metricbeat-*"
INSTANCE = "prometheus.labels.instance"
JOB = "prometheus.labels.job"
DASH = {
    "overview": "streamscope-overview",
    "gateway": "streamscope-gateway",
    "admin": "streamscope-control-plane",
}
# The model versions Kibana 8.19 stamps on what it exports; a newer Kibana migrates them forward.
CORE_MIGRATION = "8.8.0"
TYPE_MIGRATION = {"dashboard": "10.3.0", "index-pattern": "8.0.0"}

# Colour-blind-safe categorical palette (Elastic's own), and the meaning given to each colour.
PALETTE = ["#54B399", "#6092C0", "#D36086", "#9170B8", "#CA8EAE", "#D6BF57", "#B9A888", "#DA8B45", "#AA6556", "#E7664C"]
GOOD, INFO, WARN, ALERT, BAD, MUTED, ODD = "#54B399", "#6092C0", "#D6BF57", "#DA8B45", "#E7664C", "#B9A888", "#9170B8"
VALUE_COLOURS = {
    "class": {"1xx": MUTED, "2xx": GOOD, "3xx": INFO, "4xx": ALERT, "5xx": BAD, "other": ODD},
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

# Lens column formats.
F_RATE = {"id": "number", "params": {"decimals": 2, "compact": True}}  # Lens appends "/s" to a time-scaled column
F_COUNT = {"id": "number", "params": {"decimals": 0, "compact": True}}
F_DEC = {"id": "number", "params": {"decimals": 1, "compact": True}}
F_SMALL = {"id": "number", "params": {"decimals": 3}}  # rates of rare events, a few per hour
F_BYTES = {"id": "bytes", "params": {"decimals": 1}}
F_BYTES_RATE = {"id": "bytes", "params": {"decimals": 1}}
F_PCT = {"id": "percent", "params": {"decimals": 1}}
F_CORES = {"id": "number", "params": {"decimals": 2}}
F_SECONDS = {"id": "duration", "params": {"decimals": 1, "fromUnit": "seconds", "toUnit": "humanizePrecise", "compact": True}}
F_MS = {"id": "duration", "params": {"decimals": 1, "fromUnit": "seconds", "toUnit": "asMilliseconds", "compact": True}}

# Runtime fields on the data view: an age is the scrape time minus a timestamp gauge.
RUNTIME_AGES = {
    "streamscope.uptime_seconds": "prometheus.process_start_time_seconds.value",
    "streamscope.config_sync_age_seconds": "prometheus.streamscope_proxy_config_synced_timestamp_seconds.value",
    "streamscope.leader_release_age_seconds": "prometheus.streamscope_admin_leader_last_release_timestamp_seconds.value",
}


def sid(*parts):
    return str(uuid.uuid5(NS, "/".join(parts)))


def field(name, suffix):
    return f"prometheus.{name}.{suffix}"


def kql_eq(label, value):
    return f'prometheus.labels.{label} : "{value}"'


def exists(*fields):
    return " or ".join(f"{f} : *" for f in fields)


class Catalog:
    def __init__(self, data):
        self.categories = data["categories"]
        self.families = data["families"]
        self.by_key = {(f["service"], f["name"]): f for f in self.families}
        self.used = set()

    def fam(self, service, name):
        f = self.by_key.get((service, name))
        if f is None:
            raise SystemExit(f"generate.py: no catalog family {service}/{name}")
        self.used.add((service, name))
        return f

    def label_values(self, service, name, label):
        for lbl in self.fam(service, name)["labels"]:
            if lbl["name"] == label:
                return lbl["values"]
        raise SystemExit(f"generate.py: {name} has no label {label}")


# ── Lens columns ─────────────────────────────────────────────────────────────


def col_metric(op, source, label, fmt=None, kql=None, time_scale=False, extra_params=None):
    c = {
        "customLabel": True,
        "dataType": "number",
        "isBucketed": False,
        "label": label,
        "operationType": op,
        "params": {"emptyAsNull": True} if op not in ("percentile", "last_value") else {},
        "scale": "ratio",
        "sourceField": source,
    }
    if extra_params:
        c["params"].update(extra_params)
    if fmt:
        c["params"]["format"] = fmt
    if kql:
        c["filter"] = {"language": "kuery", "query": kql}
    if time_scale:
        c["timeScale"] = "s"
    return c


def rate(name, label, kql=None, fmt=F_RATE):
    """A counter's per-second rate: the collector's per-scrape delta, summed and normalised."""
    return ("col", col_metric("sum", field(name, "rate"), label, fmt, kql, time_scale=True))


def gauge(name, label, op="max", kql=None, fmt=F_COUNT):
    return ("col", col_metric(op, field(name, "value"), label, fmt, kql))


def pct(name, p, label=None, fmt=F_SECONDS, kql=None):
    return ("col", col_metric("percentile", field(name, "histogram"), label or f"p{p}", fmt, kql,
                              extra_params={"percentile": p}))


def runtime(name, label, op="max", fmt=F_SECONDS, kql=None):
    return ("col", col_metric(op, name, label, fmt, kql))


def uniq(source, label, kql=None, fmt=F_COUNT):
    return ("col", col_metric("unique_count", source, label, fmt, kql))


def formula(text, label, parts, ast, fmt):
    """A Lens formula: `parts` are the leaf columns (as returned by rate()/gauge()/…, in the order
    the formula names them), `ast` the tinymath tree over their indices."""
    return ("formula", {"text": text, "label": label, "parts": [p[1] for p in parts], "ast": ast, "fmt": fmt})


def leaf_text(c):
    op = {"average": "average"}.get(c["operationType"], c["operationType"])
    args = [c["sourceField"]]
    if op == "percentile":
        args.append(f"percentile={c['params']['percentile']}")
    if c.get("filter"):
        q = c["filter"]["query"].replace("'", "\\'")
        args.append(f"kql='{q}'")
    return f"{op}({', '.join(args)})"


def ratio(a, b, label, fmt=F_PCT):
    """a / b, both leaf columns."""
    return formula(f"{leaf_text(a[1])} / {leaf_text(b[1])}", label, [a, b], ("divide", 0, 1), fmt)


def product(a, b, label, fmt=F_COUNT):
    return formula(f"{leaf_text(a[1])} * {leaf_text(b[1])}", label, [a, b], ("multiply", 0, 1), fmt)


def summed(parts, label, fmt):
    ast = 0
    for i in range(1, len(parts)):
        ast = ("add", ast, i)
    return formula(" + ".join(leaf_text(p[1]) for p in parts), label, parts, ast, fmt)


def fleet_gauge(name, label_name, value, title_label=None, fmt=F_COUNT):
    """A labelled gauge summed over the replicas: the average sample times the replicas reporting it."""
    kql = kql_eq(label_name, value)
    a = gauge(name, value, op="average", kql=kql)
    b = uniq(INSTANCE, value, kql=f"{kql} and {field(name, 'value')} : *")
    return product(a, b, title_label or value, fmt)


def expand(col_id, item):
    """Lens columns for one metric item: {id: column}, and the id charted."""
    kind, spec = item
    if kind == "col":
        return {col_id: spec}, [col_id]
    cols = {}
    leaf_ids = []
    for i, part in enumerate(spec["parts"]):
        c = dict(part)
        c["label"] = f"Part of {spec['label']}"
        c["customLabel"] = True
        c["params"] = {k: v for k, v in c["params"].items() if k != "format"}
        cid = f"{col_id}X{i}"
        cols[cid] = c
        leaf_ids.append(cid)

    def tree(node):
        if isinstance(node, int):
            return leaf_ids[node]
        if node[0] == "const":
            return node[1]
        op, a, b = node
        return {"type": "function", "name": op, "args": [tree(a), tree(b)]}

    math_id = f"{col_id}X{len(leaf_ids)}"
    t = tree(spec["ast"])
    if isinstance(t, str):
        t = {"type": "function", "name": "add", "args": [t, 0]}
    t["text"] = spec["text"]
    t["location"] = {"min": 0, "max": len(spec["text"])}
    cols[math_id] = {
        "customLabel": True,
        "dataType": "number",
        "isBucketed": False,
        "label": f"Part of {spec['label']}",
        "operationType": "math",
        "params": {"tinymathAst": t},
        "references": leaf_ids,
        "scale": "ratio",
    }
    cols[col_id] = {
        "customLabel": True,
        "dataType": "number",
        "isBucketed": False,
        "label": spec["label"],
        "operationType": "formula",
        "params": {"format": spec["fmt"], "formula": spec["text"], "isFormulaBroken": False},
        "references": [math_id],
        "scale": "ratio",
    }
    order = leaf_ids + [math_id, col_id]
    return cols, order


def col_date():
    return {
        "dataType": "date",
        "isBucketed": True,
        "label": "@timestamp",
        "operationType": "date_histogram",
        "params": {"dropPartials": True, "includeEmptyRows": True, "interval": "auto"},
        "scale": "interval",
        "sourceField": "@timestamp",
    }


def col_terms(source, label, size=20):
    return {
        "customLabel": True,
        "dataType": "string",
        "isBucketed": True,
        "label": label,
        "operationType": "terms",
        "params": {
            "missingBucket": False,
            "orderBy": {"fallback": True, "type": "alphabetical"},
            "orderDirection": "asc",
            "otherBucket": False,
            "parentFormat": {"id": "terms"},
            "size": size,
        },
        "scale": "ordinal",
        "sourceField": source,
    }


# ── Lens panels ──────────────────────────────────────────────────────────────


class Panel:
    """A Lens panel by value: its attributes and the grid size it asks for."""

    def __init__(self, key, title, vis_type, layer_cols, layer_order, visualization, query, w, h, description=""):
        self.key, self.title, self.w, self.h = key, title, w, h
        self.layer_id = sid(key, "layer")
        self.attributes = {
            "description": description,
            "references": [
                {"id": DATA_VIEW_ID, "name": f"indexpattern-datasource-layer-{self.layer_id}", "type": "index-pattern"}
            ],
            "state": {
                "adHocDataViews": {},
                "datasourceStates": {
                    "formBased": {
                        "layers": {
                            self.layer_id: {
                                "columnOrder": layer_order,
                                "columns": layer_cols,
                                "incompleteColumns": {},
                                "sampling": 1,
                            }
                        }
                    }
                },
                "filters": [],
                "internalReferences": [],
                "query": {"language": "kuery", "query": query},
                "visualization": visualization,
            },
            "title": title,
            "type": "lens",
            "visualizationType": vis_type,
        }


def xy(key, title, metrics, *, query, split=None, series="line", fmt_axis=None, w=16, h=10, description="",
       y_min_zero=True, colours=None, legend="bottom"):
    """Time on x; one column per metric item, or one metric split by `split` (a terms column)."""
    x_id = sid(key, "x")
    cols = {x_id: col_date()}
    order = [x_id]
    accessors = []
    split_id = None
    if split is not None:
        split_id = sid(key, "split")
        cols[split_id] = split
        order.append(split_id)
    for i, item in enumerate(metrics):
        c, o = expand(sid(key, "m", str(i)), item)
        cols.update(c)
        order.extend(o)
        accessors.append(o[-1])
    y_config = []
    if colours:
        for acc, colour in zip(accessors, colours):
            if colour:
                y_config.append({"axisMode": "left", "color": colour, "forAccessor": acc})
    layer = {
        "accessors": accessors,
        "layerId": None,
        "layerType": "data",
        "palette": {"name": "default", "type": "palette"},
        "position": "top",
        "seriesType": series,
        "showGridlines": False,
        "xAccessor": x_id,
        "yConfig": y_config,
    }
    if split_id:
        layer["splitAccessor"] = split_id
    vis = {
        "axisTitlesVisibilitySettings": {"x": False, "yLeft": False, "yRight": False},
        "curveType": "CURVE_MONOTONE_X",
        "emphasizeFitting": True,
        "endValue": "None",
        "fillOpacity": 0.35 if "area" in series else 0,
        "fittingFunction": "Linear",
        "gridlinesVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
        "hideEndzones": True,
        "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": 0},
        "layers": [layer],
        "legend": {"isVisible": True, "position": legend, "showSingleSeries": True, "maxLines": 1, "shouldTruncate": True},
        "preferredSeriesType": series,
        "tickLabelsVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
        "valueLabels": "hide",
        "yLeftExtent": {"mode": "full"} if y_min_zero else {"mode": "dataBounds"},
        "yLeftScale": "linear",
    }
    p = Panel(key, title, "lnsXY", cols, order, vis, query, w, h, description)
    layer["layerId"] = p.layer_id
    return p


def flag_palette(ok=GOOD, bad=BAD):
    """A metric colour by value: `ok` below 0.5, `bad` from 0.5 up (a 0/1 flag)."""
    stops = [{"color": ok, "stop": 0.5}, {"color": bad, "stop": 1}]
    return {
        "name": "custom",
        "params": {
            "colorStops": [{"color": ok, "stop": 0}, {"color": bad, "stop": 0.5}],
            "continuity": "above",
            "maxSteps": 5,
            "name": "custom",
            "progression": "fixed",
            "rangeMax": None,
            "rangeMin": 0,
            "rangeType": "number",
            "reverse": False,
            "steps": 2,
            "stops": stops,
        },
        "type": "palette",
    }


def metric_tile(key, title, item, *, query, colour=INFO, w=6, h=5, subtitle="", description="", palette=None):
    m_id = sid(key, "m")
    cols, order = expand(m_id, item)
    vis = {"color": colour, "layerId": None, "layerType": "data", "metricAccessor": m_id, "showBar": False}
    if palette:
        vis["palette"] = palette
        del vis["color"]
    if subtitle:
        vis["subtitle"] = subtitle
    p = Panel(key, title, "lnsMetric", cols, order, vis, query, w, h, description)
    vis["layerId"] = p.layer_id
    return p


def heatmap(key, title, item, *, query, w=16, h=10, description=""):
    """Time on x, one row per replica, the value as colour."""
    x_id, y_id, v_id = sid(key, "x"), sid(key, "y"), sid(key, "v")
    cols = {x_id: col_date(), y_id: col_terms(INSTANCE, "Replica")}
    c, o = expand(v_id, item)
    cols.update(c)
    vis = {
        "gridConfig": {
            "isCellLabelVisible": False,
            "isXAxisLabelVisible": True,
            "isXAxisTitleVisible": False,
            "isYAxisLabelVisible": True,
            "isYAxisTitleVisible": False,
            "type": "heatmap_grid",
        },
        "layerId": None,
        "layerType": "data",
        "legend": {"isVisible": True, "position": "right", "type": "heatmap_legend"},
        "shape": "heatmap",
        "valueAccessor": v_id,
        "xAccessor": x_id,
        "yAccessor": y_id,
    }
    p = Panel(key, title, "lnsHeatmap", cols, [x_id, y_id] + o, vis, query, w, h, description)
    vis["layerId"] = p.layer_id
    return p


def table(key, title, rows, split, item, *, query, transpose=True, w=24, h=10, description=""):
    """Rows by one terms column, one column per value of another, the metric in each cell."""
    r_id, s_id, m_id = sid(key, "rows"), sid(key, "split"), sid(key, "m")
    cols = {r_id: rows, s_id: split}
    c, o = expand(m_id, item)
    cols.update(c)
    vis = {
        "columns": [
            {"columnId": r_id, "isTransposed": False, "width": 260},
            {"columnId": s_id, "isTransposed": transpose},
            {"columnId": m_id, "isTransposed": False},
        ],
        "layerId": None,
        "layerType": "data",
        "rowHeight": "single",
        "headerRowHeight": "single",
    }
    p = Panel(key, title, "lnsDatatable", cols, [r_id, s_id] + o, vis, query, w, h, description)
    vis["layerId"] = p.layer_id
    return p


class Markdown:
    def __init__(self, key, text, w=48, h=4):
        self.key, self.text, self.w, self.h = key, text, w, h


class Links:
    def __init__(self, key, current, w=48, h=2):
        self.key, self.current, self.w, self.h = key, current, w, h


# ── Chart recipes per family ─────────────────────────────────────────────────


def by_replica():
    return col_terms(INSTANCE, "Replica")


def label_split(cat, svc, name, label, item_fn):
    vals = cat.label_values(svc, name, label)
    colours = [VALUE_COLOURS.get(label, {}).get(v) or PALETTE[i % len(PALETTE)] for i, v in enumerate(vals)]
    return [item_fn(v) for v in vals], colours


def counter_chart(cat, svc, name, title, *, label=None, per_replica=False, series=None, fmt=F_RATE, w=16, h=10, key=None,
                  legend="bottom"):
    """A counter as a per-second rate: one series per label value, or per replica. A label with more values
    than a one-line bottom legend shows takes `legend="right"`."""
    f = cat.fam(svc, name)
    key = key or f"{svc}/{name}/rate"
    q = exists(field(name, "rate"))
    if label:
        items, colours = label_split(cat, svc, name, label, lambda v: rate(name, v, kql_eq(label, v), fmt))
        return xy(key, title, items, query=q, series=series or "area_stacked", colours=colours, w=w, h=h,
                  legend=legend, description=f["help"])
    if per_replica:
        return xy(key, title, [rate(name, "per second", fmt=fmt)], query=q, split=by_replica(), series=series or "line",
                  w=w, h=h, description=f["help"])
    return xy(key, title, [rate(name, "per second", fmt=fmt)], query=q, series=series or "line", w=w, h=h,
              colours=[INFO], description=f["help"])


def gauge_chart(cat, svc, name, title, *, fmt=F_COUNT, op="max", label=None, fleet=False, series=None, w=16, h=10, key=None):
    """A gauge per replica (the max of each interval), or per label value."""
    f = cat.fam(svc, name)
    key = key or f"{svc}/{name}/gauge"
    q = exists(field(name, "value"))
    if label and fleet:
        items, colours = label_split(cat, svc, name, label, lambda v: fleet_gauge(name, label, v, fmt=fmt))
        return xy(key, title, items, query=q, series=series or "area_stacked", colours=colours, w=w, h=h,
                  description=f["help"])
    if label:
        items, colours = label_split(cat, svc, name, label, lambda v: gauge(name, v, op, kql_eq(label, v), fmt))
        return xy(key, title, items, query=q, series=series or "line", colours=colours, w=w, h=h, description=f["help"])
    return xy(key, title, [gauge(name, title, op, fmt=fmt)], query=q, split=by_replica(), series=series or "line",
              w=w, h=h, description=f["help"])


def latency_chart(cat, svc, name, title, *, fmt=F_SECONDS, w=16, h=10, key=None, kql=None):
    f = cat.fam(svc, name)
    q = exists(field(name, "histogram")) if not kql else f"{field(name, 'histogram')} : * and {kql}"
    items = [pct(name, 50, "p50", fmt), pct(name, 95, "p95", fmt), pct(name, 99, "p99", fmt)]
    return xy(key or f"{svc}/{name}/pct", title, items, query=q, colours=[GOOD, WARN, BAD], w=w, h=h,
              description=f["help"])


def latency_heatmap(cat, svc, name, title, *, fmt=F_SECONDS, p=95, w=16, h=10):
    f = cat.fam(svc, name)
    return heatmap(f"{svc}/{name}/heat", title, pct(name, p, f"p{p}", fmt), query=exists(field(name, "histogram")),
                   w=w, h=h, description=f["help"])


def share_of_ceiling(cat, svc, used, ceiling, title, *, w=16, h=10, key=None):
    """used / ceiling per replica, as a percentage (both gauges of one scrape document)."""
    cat.fam(svc, used)
    cat.fam(svc, ceiling)
    item = ratio(gauge(used, "used"), gauge(ceiling, "ceiling"), "of ceiling")
    return xy(key or f"{svc}/{used}/share", title, [item], query=f"{field(used, 'value')} : * and {field(ceiling, 'value')} > 0",
              split=by_replica(), w=w, h=h, description=f"{title}: {used} / {ceiling}, per replica.")


def bytes_vs_ceiling(cat, svc, used, ceiling, title, *, w=16, h=10):
    """Fleet view of used and ceiling bytes, the busiest replica's figures."""
    fu, fc = cat.fam(svc, used), cat.fam(svc, ceiling)
    items = [gauge(used, "held (busiest replica)", fmt=F_BYTES), gauge(ceiling, "ceiling", fmt=F_BYTES)]
    return xy(f"{svc}/{used}/bytes", title, items, query=exists(field(used, "value"), field(ceiling, "value")),
              colours=[INFO, BAD], w=w, h=h, description=f"{fu['help']} / {fc['help']}")


# ── Sections ─────────────────────────────────────────────────────────────────


OUTCOMES = "streamscope_proxy_request_outcomes_total"
WAIT = "streamscope_proxy_dispatch_wait_seconds"
WEB_OPS = "streamscope_proxy_web_operations_total"
AUTH = "streamscope_admin_auth_attempts_total"
MCP_OP = "streamscope_proxy_mcp_operation_duration_seconds"
DEGRADED = "streamscope_admin_degraded"
ACQ = "streamscope_admin_db_pool_acquire_seconds"


def degraded_tile(cat, key, w=8, h=5):
    f = cat.fam("admin", DEGRADED)
    return metric_tile(key, "Admin API degraded", gauge(DEGRADED, "degraded boot", "max", fmt=F_COUNT),
                       query=exists(field(DEGRADED, "value")), palette=flag_palette(), w=w, h=h,
                       subtitle="1: a replica booted degraded in the period", description=f["help"])
ORIGIN_COLOURS = {"gateway": BAD, "upstream": ALERT, "client": WARN}


def outcome_share(origin, label=None):
    """The share of finished requests whose end was `origin`'s doing."""
    return ratio(rate(OUTCOMES, origin, kql_eq("origin", origin)), rate(OUTCOMES, "all"), label or origin)


def outcomes_by_class(cat, key, title, w=16, h=10):
    return counter_chart(cat, "proxy", OUTCOMES, title, label="class", w=w, h=h, key=key, legend="right")


def failures_by_origin(cat, key, w=16, h=10):
    f = cat.fam("proxy", OUTCOMES)
    origins = ["gateway", "upstream", "client"]
    return xy(key, "Failed requests by origin", [rate(OUTCOMES, o, kql_eq("origin", o)) for o in origins],
              query=exists(field(OUTCOMES, "rate")), series="bar_stacked", w=w, h=h,
              colours=[ORIGIN_COLOURS[o] for o in origins],
              description="Requests that did not end served, by whose doing: the gateway's own refusals and failures, "
              "the upstream's errors and timeouts, the client's malformed requests and departures. " + f["help"])


def failure_share_by_origin(cat, key, w=16, h=10, split_replica=False):
    cat.fam("proxy", OUTCOMES)
    origins = ["gateway", "upstream", "client"]
    if split_replica:
        return xy(key, "Gateway-caused failure share", [outcome_share("gateway", "gateway")],
                  query=exists(field(OUTCOMES, "rate")), split=by_replica(), w=w, h=h,
                  description="Share of finished requests the gateway itself refused or failed, per replica.")
    return xy(key, "Failure share by origin", [outcome_share(o) for o in origins],
              query=exists(field(OUTCOMES, "rate")), w=w, h=h, colours=[ORIGIN_COLOURS[o] for o in origins],
              description="Share of finished requests that failed, by whose doing the end was.")


def why_failed(cat, key, w=32, h=12):
    f = cat.fam("proxy", OUTCOMES)
    reasons = cat.label_values("proxy", OUTCOMES, "reason")
    return xy(key, "Why requests failed", [rate(OUTCOMES, "failed")],
              query=f'{field(OUTCOMES, "rate")} : * and not {kql_eq("reason", "ok")}',
              split=col_terms("prometheus.labels.reason", "Reason", len(reasons)), series="bar_stacked", w=w, h=h,
              legend="right", description="Requests that did not end served, by reason. " + f["help"])


def by_label(name, label, title, size):
    return col_terms(f"prometheus.labels.{label}", title, size)


def proxy_sections(cat):
    P = "proxy"
    s = {}
    dur, ups = "streamscope_proxy_request_duration_seconds", "streamscope_proxy_upstream_duration_seconds"
    ttft, tok = "streamscope_proxy_time_to_first_token_seconds", "streamscope_proxy_tokens_total"
    surfaces = cat.label_values(P, dur, "surface")
    providers = cat.label_values(P, ups, "provider")
    s["request_lifecycle"] = [
        outcomes_by_class(cat, "proxy/outcomes/class", "Requests by status class"),
        failures_by_origin(cat, "proxy/outcomes/origin"),
        failure_share_by_origin(cat, "proxy/outcomes/share"),
        why_failed(cat, "proxy/outcomes/reason"),
        counter_chart(cat, P, OUTCOMES, "Requests by surface", label="surface", w=16, h=12, key="proxy/outcomes/surface"),
        counter_chart(cat, P, "streamscope_proxy_requests_total", "Requests received per replica",
                      per_replica=True, w=16, key="proxy/requests/replica"),
        latency_chart(cat, P, "streamscope_proxy_overhead_seconds", "Gateway overhead", fmt=F_MS),
        latency_heatmap(cat, P, "streamscope_proxy_overhead_seconds", "Overhead p95 per replica", fmt=F_MS),
        xy("proxy/duration/surface", "Request duration p95 by surface",
           [pct(dur, 95, su, kql=kql_eq("surface", su)) for su in surfaces],
           query=exists(field(dur, "histogram")), w=16, description=cat.fam(P, dur)["help"]),
        latency_chart(cat, P, dur, "Request duration (arrival to last byte)"),
        latency_heatmap(cat, P, dur, "Request duration p95 per replica"),
        xy("proxy/upstream/provider", "Upstream duration p95 by provider", [pct(ups, 95, "p95")],
           query=exists(field(ups, "histogram")), split=by_label(ups, "provider", "Provider", len(providers)),
           w=16, description=cat.fam(P, ups)["help"]),
        latency_chart(cat, P, ttft, "Time to first token"),
        xy("proxy/ttft/provider", "Time to first token p95 by provider", [pct(ttft, 95, "p95")],
           query=exists(field(ttft, "histogram")), split=by_label(ttft, "provider", "Provider", len(providers)),
           w=16, description=cat.fam(P, ttft)["help"]),
        latency_heatmap(cat, P, ttft, "First token p95 per replica"),
        gauge_chart(cat, P, "streamscope_proxy_active_streams", "Active streams", w=16),
        counter_chart(cat, P, "streamscope_proxy_http_requests_total", "Client HTTP protocol", label="proto", w=16),
        counter_chart(cat, P, tok, "Tokens by type", label="token_type", w=24),
        xy("proxy/tokens/provider", "Tokens by provider", [rate(tok, "tokens")], query=exists(field(tok, "rate")),
           split=by_label(tok, "provider", "Provider", len(providers)), series="area_stacked", w=24,
           description=cat.fam(P, tok)["help"]),
    ]
    s["dispatch_gate"] = [
        gauge_chart(cat, P, "streamscope_proxy_dispatch_queue_depth", "Held now (queue depth)"),
        gauge_chart(cat, P, "streamscope_proxy_dispatch_in_flight", "In flight at gated endpoints"),
        counter_chart(cat, P, "streamscope_proxy_dispatch_held_total", "Requests held", per_replica=True),
        counter_chart(cat, P, "streamscope_proxy_dispatch_refused_total", "Refusals by reason", label="reason",
                      series="bar_stacked", w=16),
        latency_chart(cat, P, WAIT, "Time at the gate, dispatched", key="proxy/dispatch/wait-dispatched",
                      kql=kql_eq("outcome", "dispatched")),
        latency_chart(cat, P, WAIT, "Time at the gate, refused", key="proxy/dispatch/wait-refused",
                      kql=kql_eq("outcome", "refused")),
    ]
    s["engine_readings"] = [
        counter_chart(cat, P, "streamscope_proxy_engine_reads_total", "Engine reads by result", label="result", w=24),
        gauge_chart(cat, P, "streamscope_proxy_engine_quiet_endpoints", "Quiet endpoints", w=24),
    ]
    s["adaptive_concurrency"] = [
        gauge_chart(cat, P, "streamscope_proxy_adaptive_windows", "Learned windows by state (fleet)", label="state",
                    fleet=True, w=24),
        counter_chart(cat, P, "streamscope_proxy_adaptive_decisions_total", "Window decisions", label="decision",
                      series="bar_stacked", w=24),
    ]
    s["upstream_health"] = [
        gauge_chart(cat, P, "streamscope_proxy_upstream_breakers", "Breakers out of rotation (busiest replica)",
                    label="state", series="bar_stacked", fmt=F_DEC, w=24),
        counter_chart(cat, P, "streamscope_proxy_upstream_breaker_transitions_total", "Breaker transitions",
                      label="transition", series="bar_stacked", w=24),
    ]
    s["response_cache"] = [
        counter_chart(cat, P, "streamscope_proxy_cache_lookups_total", "Lookups by outcome", label="outcome"),
        xy("proxy/cache/hit-ratio", "Hit ratio",
           [ratio(rate("streamscope_proxy_cache_lookups_total", "hit", kql_eq("outcome", "hit")),
                  rate("streamscope_proxy_cache_lookups_total", "all"), "served from cache")],
           query=exists(field("streamscope_proxy_cache_lookups_total", "rate")), colours=[GOOD],
           description="Share of the requests under a cache policy that were served from the cache."),
        share_of_ceiling(cat, P, "streamscope_proxy_cache_bytes", "streamscope_proxy_cache_max_bytes",
                         "Occupancy (of ceiling)"),
        gauge_chart(cat, P, "streamscope_proxy_cache_entries", "Entries"),
        xy("proxy/cache/churn", "Stores, evictions, expiries",
           [rate("streamscope_proxy_cache_stores_total", "stored"),
            rate("streamscope_proxy_cache_evictions_total", "evicted"),
            rate("streamscope_proxy_cache_expired_total", "expired")],
           query=exists(field("streamscope_proxy_cache_stores_total", "rate")), colours=[GOOD, BAD, MUTED],
           description=cat.fam(P, "streamscope_proxy_cache_evictions_total")["help"]),
        xy("proxy/cache/semantic", "Semantic index",
           [gauge("streamscope_proxy_cache_semantic_vectors", "vectors"),
            gauge("streamscope_proxy_cache_semantic_buckets", "buckets"),
            gauge("streamscope_proxy_cache_entries", "entries")],
           query=exists(field("streamscope_proxy_cache_semantic_vectors", "value")), colours=[INFO, ODD, MUTED],
           description=cat.fam(P, "streamscope_proxy_cache_semantic_vectors")["help"]),
    ]
    cat.fam(P, "streamscope_proxy_cache_semantic_buckets")
    s["session_detector"] = [
        gauge_chart(cat, P, "streamscope_proxy_session_detector_held_bytes", "Held", fmt=F_BYTES, w=12),
        gauge_chart(cat, P, "streamscope_proxy_session_detector_turns", "Turns", w=12),
        gauge_chart(cat, P, "streamscope_proxy_session_detector_users", "Users", w=12),
        counter_chart(cat, P, "streamscope_proxy_session_detector_evicted_users_total", "Users evicted at the limit",
                      per_replica=True, w=12),
    ]
    s["usage_counters"] = [
        gauge_chart(cat, P, "streamscope_proxy_usage_counters", "Counters held by map (busiest replica)",
                    label="map", w=48, h=8),
    ]
    s["audit_pipeline"] = [
        gauge_chart(cat, P, "streamscope_proxy_pending_audit_records", "Records waiting in the outbox"),
        share_of_ceiling(cat, P, "streamscope_proxy_outbox_bytes", "streamscope_proxy_outbox_max_bytes",
                         "Outbox size (of ceiling)"),
        bytes_vs_ceiling(cat, P, "streamscope_proxy_outbox_bytes", "streamscope_proxy_outbox_max_bytes", "Outbox bytes"),
        xy("proxy/audit/loss", "Audit records lost or held",
           [rate("streamscope_proxy_outbox_evicted_records_total", "evicted at the ceiling"),
            rate("streamscope_proxy_audit_dropped_records_total", "dropped (channel full)"),
            rate("streamscope_proxy_audit_held_requests_total", "requests held for room")],
           query=exists(field("streamscope_proxy_outbox_evicted_records_total", "rate")), series="bar_stacked",
           colours=[BAD, ALERT, WARN],
           description=cat.fam(P, "streamscope_proxy_outbox_evicted_records_total")["help"]),
        xy("proxy/audit/shipped", "Shipped to the control plane",
           [rate("streamscope_proxy_outbox_shipped_records_total", "records"),
            rate("streamscope_proxy_content_bodies_shipped_total", "content bodies")],
           query=exists(field("streamscope_proxy_outbox_shipped_records_total", "rate")), colours=[GOOD, INFO],
           description=cat.fam(P, "streamscope_proxy_outbox_shipped_records_total")["help"]),
        counter_chart(cat, P, "streamscope_proxy_content_shipped_bytes_total", "Content bytes shipped",
                      per_replica=True, fmt=F_BYTES_RATE),
        gauge_chart(cat, P, "streamscope_proxy_known_bodies", "Known bodies"),
        counter_chart(cat, P, "streamscope_proxy_known_body_lookups_total", "Known-body lookups", label="result"),
        counter_chart(cat, P, "streamscope_proxy_known_bodies_removed_total", "Known bodies removed", per_replica=True),
    ]
    cat.fam(P, "streamscope_proxy_outbox_evicted_records_total")
    cat.fam(P, "streamscope_proxy_audit_dropped_records_total")
    cat.fam(P, "streamscope_proxy_audit_held_requests_total")
    cat.fam(P, "streamscope_proxy_content_bodies_shipped_total")
    sync = "streamscope_proxy_config_synced_timestamp_seconds"
    cat.fam(P, sync)
    s["config_sync"] = [
        xy("proxy/config/age", "Time since the last complete sync",
           [runtime("streamscope.config_sync_age_seconds", "age", kql=f"{field(sync, 'value')} > 0")],
           query=exists(field(sync, "value")), split=by_replica(), w=16, h=10,
           description=cat.fam(P, sync)["help"] + " Charted as the scrape time minus that time."),
        counter_chart(cat, P, "streamscope_proxy_config_refused_bodies_total", "Configuration bodies refused",
                      per_replica=True, series="bar_stacked", fmt=F_SMALL),
        gauge_chart(cat, P, "streamscope_proxy_config_restart_pending", "Settings waiting for a restart", fmt=F_DEC),
    ]
    s["mcp_gateway"] = [
        xy("proxy/mcp/sessions", "Sessions and upstream connections (busiest replica)",
           [gauge("streamscope_proxy_mcp_sessions", "client sessions"),
            gauge("streamscope_proxy_mcp_upstream_sessions", "upstream sessions"),
            gauge("streamscope_proxy_mcp_upstream_handshakes", "gateway handshakes"),
            gauge("streamscope_proxy_mcp_upstream_listeners", "notification streams"),
            gauge("streamscope_proxy_mcp_upstream_eras", "upstream eras known")],
           query=exists(field("streamscope_proxy_mcp_sessions", "value")), w=16,
           colours=[INFO, ODD, "#CA8EAE", GOOD, MUTED],
           description=cat.fam(P, "streamscope_proxy_mcp_sessions")["help"]),
        counter_chart(cat, P, "streamscope_proxy_mcp_session_cap_drops_total", "Entries refused at the cap",
                      label="map", series="bar_stacked", w=16),
        counter_chart(cat, P, "streamscope_proxy_mcp_listener_reconnects_total", "Notification streams ended",
                      label="result", series="bar_stacked", w=16, h=10),
        latency_chart(cat, P, MCP_OP, "MCP operation duration", w=16),
        xy("proxy/mcp/op-method", "MCP operation p95 by method", [pct(MCP_OP, 95, "p95")],
           query=exists(field(MCP_OP, "histogram")),
           split=by_label(MCP_OP, "mcp_method", "Method", len(cat.label_values(P, MCP_OP, "mcp_method"))),
           w=16, description=cat.fam(P, MCP_OP)["help"]),
        xy("proxy/mcp/op-end", "MCP operation p95 by how it ended", [pct(MCP_OP, 95, "p95")],
           query=exists(field(MCP_OP, "histogram")),
           split=by_label(MCP_OP, "error_type", "How it ended", len(cat.label_values(P, MCP_OP, "error_type"))),
           w=16, description="How long MCP operations took, by how they ended (none: answered successfully). "
           "How many ended each way is on the request outcomes, surface mcp."),
    ]
    for n in ("mcp_sessions", "mcp_upstream_sessions", "mcp_upstream_handshakes", "mcp_upstream_listeners",
              "mcp_upstream_eras"):
        cat.fam(P, f"streamscope_proxy_{n}")
    s["web_tools"] = [
        share_of_ceiling(cat, P, "streamscope_proxy_web_fetch_memory_held_bytes",
                         "streamscope_proxy_web_fetch_memory_limit_bytes", "Fetch memory held (of budget)"),
        counter_chart(cat, P, "streamscope_proxy_web_fetch_memory_refusals_total", "Fetches refused for memory",
                      label="reason", series="bar_stacked"),
        gauge_chart(cat, P, "streamscope_proxy_web_extractions_queued", "Pages waiting for extraction"),
        counter_chart(cat, P, WEB_OPS, "Searches and fetches", label="operation", w=16, h=10),
        xy("proxy/web/ops-failed", "Searches and fetches that failed, by result", [rate(WEB_OPS, "failed")],
           query=f'{field(WEB_OPS, "rate")} > 0 and not {kql_eq("result", "ok")}',
           split=col_terms("prometheus.labels.result", "Result", len(cat.label_values(P, WEB_OPS, "result"))),
           series="bar_stacked", w=32, h=10, legend="right", description=cat.fam(P, WEB_OPS)["help"]),
    ]
    s["process"] = process_panels(cat, P, "streamscope_proxy", "streamscope_proxy_active_streams", "value")
    return s


def process_panels(cat, svc, prefix, own_family, own_suffix):
    cpu, ws, lim = f"{prefix}_cpu_seconds_total", f"{prefix}_memory_working_set_bytes", f"{prefix}_memory_limit_bytes"
    # The collector puts every unlabelled family of one scrape in one document, so a family only this
    # service renders, always, picks its process start time out from the other service's.
    cat.fam(svc, own_family)
    own = f"{field(own_family, own_suffix)} : *"
    info = f"{prefix}_build_info"
    cat.fam(svc, info)
    start = "process_start_time_seconds"
    cat.fam(svc, start)
    cat.fam(svc, ws)
    return [
        counter_chart(cat, svc, cpu, "CPU (cores)", per_replica=True, fmt=F_CORES, key=f"{svc}/cpu"),
        share_of_ceiling(cat, svc, ws, lim, "Memory (of limit)", key=f"{svc}/mem-share"),
        xy(f"{svc}/mem-bytes", "Memory working set", [gauge(ws, "working set", fmt=F_BYTES)],
           query=exists(field(ws, "value")), split=by_replica(), description=cat.fam(svc, ws)["help"]),
        xy(f"{svc}/restarts", "Restarts", [formula(
            f"unique_count({field(start, 'value')}) - 1", "restarts",
            [uniq(field(start, "value"), "starts", kql=own)], ("subtract", 0, ("const", 1)), F_COUNT)],
           query=f"{field(start, 'value')} : * and {own}", split=by_replica(), series="bar_stacked",
           description="Process starts seen in each interval beyond the first, per replica (from process_start_time_seconds)."),
        xy(f"{svc}/uptime", "Uptime", [runtime("streamscope.uptime_seconds", "uptime", op="min")],
           query=f"{field(start, 'value')} : * and {own}", split=by_replica(),
           description="Scrape time minus process_start_time_seconds."),
        table(f"{svc}/version", "Running version", col_terms(INSTANCE, "Replica"),
              col_terms("prometheus.labels.version", "Version", 5), gauge(info, "replicas", "max"),
              query=exists(field(info, "value")), transpose=False, w=16, h=10,
              description=cat.fam(svc, info)["help"] + " One row per replica and the version it runs."),
    ]


def worker_runs(cat, key, w=24, h=10):
    """Runs started per lock in each interval: the lock attempts this replica won (each run takes it once)."""
    acq = "streamscope_admin_leader_acquisitions_total"
    f = cat.fam("admin", acq)
    locks = cat.label_values("admin", acq, "lock")
    items = [("col", col_metric("sum", field(acq, "rate"), lk, F_DEC,
                                f'{kql_eq("lock", lk)} and {kql_eq("result", "won")}')) for lk in locks]
    return xy(key, "Worker runs started", items, query=exists(field(acq, "rate")), series="bar_stacked", w=w, h=h,
              colours=[PALETTE[i % len(PALETTE)] for i in range(len(locks))],
              description="Runs each background worker started in the interval, across the replicas (its lock attempts "
              "won). A worker with no run for longer than its period is not running. " + f["help"])


def worker_release_age(cat, key, w=24, h=10):
    """Per lock, the time since any replica last released its lock after a run."""
    rel = "streamscope_admin_leader_last_release_timestamp_seconds"
    f = cat.fam("admin", rel)
    locks = cat.label_values("admin", rel, "lock")
    items = [runtime("streamscope.leader_release_age_seconds", lk,
                     kql=f'{kql_eq("lock", lk)} and {field(rel, "value")} > 0', op="min") for lk in locks]
    return xy(key, "Time since each worker last released its lock after a run", items,
              query=exists(field(rel, "value")), w=w, h=h,
              colours=[PALETTE[i % len(PALETTE)] for i in range(len(locks))],
              description="The scrape time minus the most recent release of each worker's lock after a run, on any "
              "replica. It climbs until the worker's next run; one climbing past its period has stopped. " + f["help"])


def pool_in_use(cat, key, title, w=16, h=10):
    """(open - idle) / ceiling per replica: the connections checked out of the pool."""
    o, i, m = ("streamscope_admin_db_pool_connections", "streamscope_admin_db_pool_idle_connections",
               "streamscope_admin_db_pool_max_connections")
    for n in (o, i, m):
        cat.fam("admin", n)
    a, b, c = gauge(o, "open", "average"), gauge(i, "idle", "average"), gauge(m, "ceiling", "average")
    item = formula(f"({leaf_text(a[1])} - {leaf_text(b[1])}) / {leaf_text(c[1])}", "in use", [a, b, c],
                   ("divide", ("subtract", 0, 1), 2), F_PCT)
    return xy(key, title, [item], query=f"{field(o, 'value')} : * and {field(m, 'value')} : *", split=by_replica(),
              w=w, h=h, description="Connections checked out of the pool (open minus idle) against its ceiling, per replica.")


def admin_sections(cat):
    A = "admin"
    s = {}
    s["admin_http"] = [
        degraded_tile(cat, "admin/degraded-tile", w=8, h=10),
        xy("admin/degraded", "Degraded boot per replica", [gauge(DEGRADED, "degraded", fmt=F_DEC)],
           query=exists(field(DEGRADED, "value")), split=by_replica(), series="line", w=16, h=10,
           description=cat.fam(A, DEGRADED)["help"]),
        counter_chart(cat, A, "streamscope_admin_http_responses_total", "Responses by status class", label="class",
                      w=24, legend="right"),
        latency_chart(cat, A, "streamscope_admin_http_request_duration_seconds", "Response time", w=24),
        latency_heatmap(cat, A, "streamscope_admin_http_request_duration_seconds", "Response time p95 per replica",
                        w=24),
        counter_chart(cat, A, AUTH, "Sign-in attempts by result", label="result", series="bar_stacked", w=24),
        xy("admin/auth/method", "Sign-in attempts refused, by method", [rate(AUTH, "refused or limited")],
           query=f'{field(AUTH, "rate")} > 0 and ({kql_eq("result", "refused")} or {kql_eq("result", "rate_limited")})',
           split=col_terms("prometheus.labels.method", "Method", len(cat.label_values(A, AUTH, "method"))),
           series="bar_stacked", w=24, description=cat.fam(A, AUTH)["help"]),
    ]
    s["database"] = [
        pool_in_use(cat, "admin/db/in-use", "Pool in use (of ceiling)"),
        xy("admin/db/pool", "Pool connections (busiest replica)",
           [gauge("streamscope_admin_db_pool_connections", "open"),
            gauge("streamscope_admin_db_pool_idle_connections", "idle"),
            gauge("streamscope_admin_db_pool_max_connections", "ceiling")],
           query=exists(field("streamscope_admin_db_pool_connections", "value")), colours=[INFO, GOOD, BAD], w=16,
           description=cat.fam(A, "streamscope_admin_db_pool_connections")["help"]),
        gauge_chart(cat, A, "streamscope_admin_db_pool_idle_connections", "Idle connections", w=16),
        latency_chart(cat, A, ACQ, "Connection wait, tenant pool", fmt=F_MS, key="admin/db/acq-tenant",
                      kql=kql_eq("pool", "tenant")),
        latency_chart(cat, A, ACQ, "Connection wait, global pool", fmt=F_MS, key="admin/db/acq-global",
                      kql=kql_eq("pool", "global")),
        counter_chart(cat, A, "streamscope_admin_db_pool_acquire_timeouts_total", "Connection waits that timed out",
                      label="pool", series="bar_stacked", w=16),
    ]
    s["edge_fleet"] = [
        gauge_chart(cat, A, "streamscope_admin_edge_instances", "Gateway replicas live and synced", label="state",
                    w=16),
        counter_chart(cat, A, "streamscope_admin_edge_ingest_shares_total", "Ingest shares by outcome",
                      label="outcome", w=16),
        latency_chart(cat, A, "streamscope_admin_edge_ingest_duration_seconds", "Ingest duration", w=16),
    ]
    held = "streamscope_admin_leader_held"
    locks = cat.label_values(A, held, "lock")
    s["leader_workers"] = [
        worker_runs(cat, "admin/leader/runs", w=24, h=12),
        worker_release_age(cat, "admin/leader/age", w=24, h=12),
        gauge_chart(cat, A, "streamscope_admin_worker_interval_seconds", "Each worker's wait between runs", label="lock",
                    fmt=F_SECONDS, w=16, h=12),
        table("admin/leader/running", "Running now (lock held)", col_terms("prometheus.labels.lock", "Lock", len(locks)),
              col_terms(INSTANCE, "Replica"), ("col", col_metric(
                  "last_value", field(held, "value"), "held", F_COUNT, extra_params={"sortField": "@timestamp", "showArrayValues": False})),
              query=exists(field(held, "value")), w=16, h=12,
              description="1 where a replica is running the worker right now, at the last scrape. A worker takes its lock "
              "for one run and releases it before it sleeps, so a healthy fleet reads 0 almost everywhere: "
              "whether a worker runs is shown by its runs started and the time since its last release."),
        counter_chart(cat, A, "streamscope_admin_leader_acquisitions_total", "Lock attempts by result",
                      label="result", series="bar_stacked", w=16, h=12),
        xy("admin/agent/backlog", "Analysis agent backlog",
           [gauge("streamscope_admin_agent_backlog_sessions", "sessions waiting")],
           query=exists(field("streamscope_admin_agent_backlog_sessions", "value")), colours=[INFO], w=12, h=10,
           description=cat.fam(A, "streamscope_admin_agent_backlog_sessions")["help"]),
        xy("admin/agent/oldest", "Oldest activity the agent has yet to read",
           [gauge("streamscope_admin_agent_backlog_oldest_seconds", "age", fmt=F_SECONDS)],
           query=exists(field("streamscope_admin_agent_backlog_oldest_seconds", "value")), colours=[WARN], w=12, h=10,
           description=cat.fam(A, "streamscope_admin_agent_backlog_oldest_seconds")["help"]),
        counter_chart(cat, A, "streamscope_admin_agent_calls_total", "Agent judge calls by result", label="result",
                      series="bar_stacked", w=12, h=10),
        counter_chart(cat, A, "streamscope_admin_notifications_dispatched_total", "Notifications dispatched",
                      label="result", series="bar_stacked", w=12, h=10, fmt=F_SMALL),
    ]
    s["process"] = process_panels(cat, A, "streamscope_admin", "streamscope_admin_db_pool_connections", "value")
    return s


def overview_panels(cat):
    P, A = "proxy", "admin"
    ovh, ttft = "streamscope_proxy_overhead_seconds", "streamscope_proxy_time_to_first_token_seconds"
    for n in (OUTCOMES, ovh, ttft):
        cat.fam(P, n)
    sync = "streamscope_proxy_config_synced_timestamp_seconds"
    tiles = [
        metric_tile("ov/rps", "Requests", rate("streamscope_proxy_requests_total", "per second"),
            query=exists(field("streamscope_proxy_requests_total", "rate")), colour=INFO, subtitle="per second, fleet"),
        metric_tile("ov/fail-gateway", "Gateway failures", outcome_share("gateway"),
                    query=exists(field(OUTCOMES, "rate")), colour=BAD, subtitle="of requests: the gateway's doing"),
        metric_tile("ov/fail-upstream", "Upstream failures", outcome_share("upstream"),
                    query=exists(field(OUTCOMES, "rate")), colour=ALERT, subtitle="of requests: provider or server"),
        metric_tile("ov/fail-client", "Client failures", outcome_share("client"),
                    query=exists(field(OUTCOMES, "rate")), colour=WARN, subtitle="of requests: malformed or left"),
        metric_tile("ov/tile-overhead", "Gateway overhead", pct(ovh, 99, "p99", F_MS), query=exists(field(ovh, "histogram")),
                    colour=ODD, subtitle="p99"),
        metric_tile("ov/tile-ttft", "First token", pct(ttft, 95, "p95"), query=exists(field(ttft, "histogram")),
                    colour=ODD, subtitle="p95"),
        metric_tile("ov/tile-lost", "Audit records lost", summed(
            [("col", col_metric("sum", field("streamscope_proxy_outbox_evicted_records_total", "rate"), "evicted")),
             ("col", col_metric("sum", field("streamscope_proxy_audit_dropped_records_total", "rate"), "dropped"))],
            "lost", F_COUNT),
            query=exists(field("streamscope_proxy_outbox_evicted_records_total", "rate")), colour=BAD,
            subtitle="in the period, evicted + dropped"),
        metric_tile("ov/tile-breakers", "Breakers open", gauge("streamscope_proxy_upstream_breakers", "open", "max",
                                                          kql_eq("state", "open")),
                    query=exists(field("streamscope_proxy_upstream_breakers", "value")), colour=ALERT,
                    subtitle="most on one replica"),
        metric_tile("ov/tile-sync", "Config sync age", runtime("streamscope.config_sync_age_seconds", "age",
                                                          kql=f"{field(sync, 'value')} > 0"),
                    query=exists(field(sync, "value")), colour=WARN, subtitle="oldest replica"),
        metric_tile("ov/tile-fleet", "Gateways synced", ratio(
            gauge("streamscope_admin_edge_instances", "synced", "min", kql_eq("state", "synced")),
            gauge("streamscope_admin_edge_instances", "live", "max", kql_eq("state", "live")), "synced", F_PCT),
            query=exists(field("streamscope_admin_edge_instances", "value")), colour=GOOD, subtitle="of live, lowest"),
    ]
    tiles.insert(6, degraded_tile(cat, "ov/tile-degraded"))
    tiles.append(metric_tile("ov/tile-pool", "Database pool wait", pct(ACQ, 95, "p95", F_MS),
                             query=exists(field(ACQ, "histogram")), colour=ODD, subtitle="p95, both pools"))
    for t in tiles:
        t.w, t.h = 8, 5
    charts = [
        outcomes_by_class(cat, "ov/outcomes", "Gateway requests by status class"),
        failures_by_origin(cat, "ov/origin"),
        failure_share_by_origin(cat, "ov/gw-share", split_replica=True),
        xy("ov/overhead", "Gateway overhead", [pct(ovh, 50, "p50", F_MS), pct(ovh, 99, "p99", F_MS)],
           query=exists(field(ovh, "histogram")), colours=[GOOD, BAD], w=16,
           description=cat.fam(P, ovh)["help"]),
        xy("ov/ttft", "Time to first token", [pct(ttft, 50, "p50"), pct(ttft, 95, "p95")],
           query=exists(field(ttft, "histogram")), colours=[GOOD, WARN], w=16,
           description=cat.fam(P, ttft)["help"]),
        gauge_chart(cat, P, "streamscope_proxy_active_streams", "Active streams", w=16, key="ov/streams"),
        gauge_chart(cat, P, "streamscope_proxy_dispatch_queue_depth", "Dispatch queue depth", w=16, key="ov/queue"),
        counter_chart(cat, P, "streamscope_proxy_dispatch_refused_total", "Dispatch refusals", label="reason",
                      series="bar_stacked", w=16, key="ov/refused"),
        gauge_chart(cat, P, "streamscope_proxy_upstream_breakers", "Breakers out of rotation", label="state",
                    series="bar_stacked", fmt=F_DEC, w=16, key="ov/breakers-chart"),
        gauge_chart(cat, P, "streamscope_proxy_pending_audit_records", "Audit outbox depth", w=16, key="ov/outbox"),
        xy("ov/audit-loss", "Audit records evicted or dropped",
           [rate("streamscope_proxy_outbox_evicted_records_total", "evicted at the ceiling"),
            rate("streamscope_proxy_audit_dropped_records_total", "dropped (channel full)")],
           query=exists(field("streamscope_proxy_outbox_evicted_records_total", "rate")), series="bar_stacked",
           colours=[BAD, ALERT], w=16, description="Audit records that will never reach the control plane."),
        xy("ov/sync-age", "Config sync age",
           [runtime("streamscope.config_sync_age_seconds", "age", kql=f"{field(sync, 'value')} > 0")],
           query=exists(field(sync, "value")), split=by_replica(), w=16,
           description=cat.fam(P, sync)["help"] + " Charted as the scrape time minus that time."),
        share_of_ceiling(cat, P, "streamscope_proxy_memory_working_set_bytes", "streamscope_proxy_memory_limit_bytes",
                         "Gateway memory (of limit)", w=16, key="ov/proxy-mem"),
        counter_chart(cat, P, "streamscope_proxy_cpu_seconds_total", "Gateway CPU (cores)", per_replica=True, fmt=F_CORES,
                      w=16, key="ov/proxy-cpu"),
        share_of_ceiling(cat, A, "streamscope_admin_memory_working_set_bytes", "streamscope_admin_memory_limit_bytes",
                         "Admin API memory (of limit)", w=16, key="ov/admin-mem"),
        counter_chart(cat, A, "streamscope_admin_cpu_seconds_total", "Admin API CPU (cores)", per_replica=True, fmt=F_CORES,
                      w=16, key="ov/admin-cpu"),
        counter_chart(cat, A, "streamscope_admin_http_responses_total", "Admin API responses by status class",
                      label="class", w=16, key="ov/admin-resp", legend="right"),
        pool_in_use(cat, "ov/db", "Database pool in use (of ceiling)"),
        gauge_chart(cat, A, "streamscope_admin_edge_instances", "Gateway replicas live and synced", label="state",
                    w=16, key="ov/fleet-chart"),
        worker_runs(cat, "ov/worker-runs", w=16, h=10),
        worker_release_age(cat, "ov/worker-age", w=16, h=10),
    ]
    return [Markdown("ov/intro", OVERVIEW_TEXT, h=3)] + tiles + charts


OVERVIEW_TEXT = (
    "**Is it up, fast, complete and current?** Gateway traffic and latency, admission and upstream health, "
    "the audit trail, configuration freshness, and the control plane — per replica where it matters. "
    "Pick a service or replica above; every section has its detail on the Gateway and Control plane dashboards."
)


# ── Saved objects ────────────────────────────────────────────────────────────


def layout(items):
    """Flow panels left to right in rows of 48 columns; a row is as tall as its tallest panel."""
    x = y = row_h = 0
    placed = []
    for it in items:
        if x + it.w > 48:
            x, y, row_h = 0, y + row_h, 0
        placed.append((it, {"x": x, "y": y, "w": it.w, "h": it.h}))
        x += it.w
        row_h = max(row_h, it.h)
        if isinstance(it, (Markdown, Links)):
            x, y, row_h = 0, y + it.h, 0
    return placed


def dashboard(dash_key, title, description, items, cat):
    did = DASH[dash_key]
    items = [Links(f"{dash_key}/links", did)] + items
    panels, refs = [], []
    keys = [it.key for it in items]
    if len(keys) != len(set(keys)):
        raise SystemExit(f"generate.py: duplicate panel keys on {did}: {sorted(k for k in keys if keys.count(k) > 1)}")
    for it, grid in layout(items):
        pid = sid(did, it.key)
        grid["i"] = pid
        if isinstance(it, Markdown):
            panels.append({
                "embeddableConfig": {
                    "enhancements": {},
                    "hidePanelTitles": True,
                    "savedVis": {
                        "data": {"aggs": [], "searchSource": {}},
                        "description": "",
                        "params": {"fontSize": 12, "markdown": it.text, "openLinksInNewTab": False},
                        "title": "",
                        "type": "markdown",
                        "uiState": {},
                    },
                },
                "gridData": grid,
                "panelIndex": pid,
                "type": "visualization",
            })
        elif isinstance(it, Links):
            links = []
            for order, key in enumerate(("overview", "gateway", "admin")):
                lid = sid(did, "link", key)
                ref = f"link_{lid}_dashboard"
                links.append({"destinationRefName": ref, "id": lid, "order": order, "type": "dashboardLink",
                              "options": {"openInNewTab": False, "useCurrentDateRange": True, "useCurrentFilters": True}})
                refs.append({"id": DASH[key], "name": f"{pid}:{ref}", "type": "dashboard"})
            panels.append({
                "embeddableConfig": {"attributes": {"layout": "horizontal", "links": links}, "enhancements": {},
                                     "hidePanelTitles": True},
                "gridData": grid,
                "panelIndex": pid,
                "type": "links",
            })
        else:
            panels.append({
                "embeddableConfig": {"attributes": it.attributes, "enhancements": {}},
                "gridData": grid,
                "panelIndex": pid,
                "title": it.title,
                "type": "lens",
            })
            refs.append({"id": DATA_VIEW_ID, "name": f"{pid}:indexpattern-datasource-layer-{it.layer_id}",
                         "type": "index-pattern"})
    controls = {}
    for order, (fname, ctitle) in enumerate(((JOB, "Service"), (INSTANCE, "Replica"))):
        cid = sid(did, "control", fname)
        controls[cid] = {
            "explicitInput": {"enhancements": {}, "fieldName": fname, "id": cid, "title": ctitle,
                              "searchTechnique": "wildcard", "selectedOptions": []},
            "grow": True,
            "order": order,
            "type": "optionsListControl",
            "width": "medium",
        }
        refs.append({"id": DATA_VIEW_ID, "name": f"controlGroup_{cid}:optionsListDataView", "type": "index-pattern"})
    attrs = {
        "controlGroupInput": {
            "chainingSystem": "HIERARCHICAL",
            "controlStyle": "oneLine",
            "ignoreParentSettingsJSON": json.dumps({"ignoreFilters": False, "ignoreQuery": False,
                                                    "ignoreTimerange": False, "ignoreValidations": False},
                                                   sort_keys=True, separators=(",", ":")),
            "panelsJSON": json.dumps(controls, sort_keys=True, separators=(",", ":")),
            "showApplySelections": False,
        },
        "description": description,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"filter": [], "query": {"language": "kuery", "query": ""}}, sort_keys=True, separators=(",", ":"))},
        "optionsJSON": json.dumps({"hidePanelTitles": False, "syncColors": True, "syncCursor": True,
                                   "syncTooltips": True, "useMargins": True}, sort_keys=True, separators=(",", ":")),
        "panelsJSON": json.dumps(panels, sort_keys=True, separators=(",", ":")),
        "refreshInterval": {"pause": False, "value": 30000},
        "timeFrom": "now-3h",
        "timeRestore": True,
        "timeTo": "now",
        "title": title,
        "version": 1,
    }
    return {"attributes": attrs, "coreMigrationVersion": CORE_MIGRATION, "id": did, "managed": False,
            "references": refs, "type": "dashboard", "typeMigrationVersion": TYPE_MIGRATION["dashboard"]}


def sections_items(cat, service, sections):
    items = []
    seen = set()
    # The service's own subsystems first, its process resources last.
    for c in sorted(cat.categories, key=lambda c: c["id"] == "process"):
        panels = sections.get(c["id"])
        if not panels or c["id"] in seen:
            continue
        seen.add(c["id"])
        text = f"**{c['title']}** — {c['description']}"
        items.append(Markdown(f"{service}/{c['id']}/intro", text, h=3))
        items.extend(panels)
    missing = set(sections) - seen
    if missing:
        raise SystemExit(f"generate.py: sections with no catalog category: {sorted(missing)}")
    return items


def data_view():
    runtime_map = {}
    for name, src in sorted(RUNTIME_AGES.items()):
        script = (
            f"if (doc.containsKey('{src}') && doc['{src}'].size() > 0 && doc['{src}'].value > 0) "
            f"{{ emit(doc['@timestamp'].value.toInstant().toEpochMilli() / 1000.0 - doc['{src}'].value); }}"
        )
        runtime_map[name] = {"script": {"source": script}, "type": "double"}
    formats = {name: {"id": "duration", "params": {"inputFormat": "seconds", "outputFormat": "humanizePrecise",
                                                    "outputPrecision": 1, "useShortSuffix": True}}
               for name in RUNTIME_AGES}
    attrs = {
        "allowNoIndex": True,
        "fieldAttrs": json.dumps({k: {"customLabel": k.split(".", 1)[1].replace("_", " ")} for k in RUNTIME_AGES},
                                 sort_keys=True, separators=(",", ":")),
        "fieldFormatMap": json.dumps(formats, sort_keys=True, separators=(",", ":")),
        "fields": "[]",
        "name": "Streamscope AI metrics",
        "runtimeFieldMap": json.dumps(runtime_map, sort_keys=True, separators=(",", ":")),
        "sourceFilters": "[]",
        "timeFieldName": "@timestamp",
        "title": DATA_VIEW_TITLE,
    }
    return {"attributes": attrs, "coreMigrationVersion": CORE_MIGRATION, "id": DATA_VIEW_ID, "managed": False,
            "references": [], "type": "index-pattern", "typeMigrationVersion": TYPE_MIGRATION["index-pattern"]}


def build(catalog_data):
    cat = Catalog(catalog_data)
    overview = dashboard("overview", "Streamscope AI — Overview",
                         "The few signals that say whether the gateways and the control plane are healthy.",
                         overview_panels(cat), cat)
    gateway = dashboard("gateway", "Streamscope AI — Gateway",
                        "Every gateway metric, one section per subsystem.",
                        sections_items(cat, "proxy", proxy_sections(cat)), cat)
    admin = dashboard("admin", "Streamscope AI — Control plane",
                      "Every admin API metric, one section per subsystem.",
                      sections_items(cat, "admin", admin_sections(cat)), cat)
    objects = [data_view(), overview, gateway, admin]
    text = "".join(json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n" for o in objects)
    check_fields(cat, text)
    return text


SUFFIXES = {"counter": ("counter", "rate"), "gauge": ("value",), "histogram": ("histogram",)}


def check_fields(cat, text):
    """Every field the dashboards read is a catalog family read through its type's suffix, and every
    family not marked `dashboard_omitted` is read somewhere."""
    types = {}
    for f in cat.families:
        types.setdefault(f["name"], set()).add(f["type"])
    read = set()
    for name, suffix in re.findall(r"prometheus\.([a-z0-9_]+)\.(counter|rate|value|histogram)", text):
        if name not in types:
            raise SystemExit(f"generate.py: dashboards read prometheus.{name}, not a catalog family")
        if not any(suffix in SUFFIXES[t] for t in types[name]):
            raise SystemExit(f"generate.py: prometheus.{name}.{suffix} does not match its type {types[name]}")
        read.add(name)
    missing = sorted(f"{f['service']}/{f['name']}" for f in cat.families
                     if f["name"] not in read and not f.get("dashboard_omitted"))
    if missing:
        raise SystemExit("generate.py: catalog families charted nowhere (chart them or set dashboard_omitted): "
                         + ", ".join(missing))


# ── Alerting rules ───────────────────────────────────────────────────────────

ESQL_FROM = "FROM " + DATA_VIEW_TITLE


def esql_rule(rule_id, name, esql, *, window_min, anchor, cat, families):
    for svc, fam in families:
        cat.fam(svc, fam)
    return {
        "id": rule_id,
        "runbook_url": RUNBOOK + anchor,
        "rule": {
            "name": name,
            "rule_type_id": ".es-query",
            "consumer": "stackAlerts",
            "tags": ["streamscope"],
            "schedule": {"interval": "1m"},
            "params": {
                "searchType": "esqlQuery",
                "esqlQuery": {"esql": esql},
                "timeField": "@timestamp",
                "timeWindowSize": window_min,
                "timeWindowUnit": "m",
                "size": 100,
                "threshold": [0],
                "thresholdComparator": ">",
                "groupBy": "all",
            },
            "actions": [],
        },
    }


def alert_rules(cat):
    """One rule per critical Overview tile. Each ES|QL query returns a row per replica in breach, and
    the rule raises an alert while it returns any."""
    lost_e, lost_d = (field("streamscope_proxy_outbox_evicted_records_total", "rate"),
                      field("streamscope_proxy_audit_dropped_records_total", "rate"))
    deg = field(DEGRADED, "value")
    sync = field("streamscope_proxy_config_synced_timestamp_seconds", "value")
    out = field(OUTCOMES, "rate")
    return [
        esql_rule(
            "streamscope-audit-records-lost", "Streamscope AI: audit records lost",
            f"{ESQL_FROM}\n| WHERE {lost_e} IS NOT NULL OR {lost_d} IS NOT NULL\n"
            f"| STATS lost = COALESCE(SUM({lost_e}), 0) + COALESCE(SUM({lost_d}), 0) BY {INSTANCE}\n"
            f"| WHERE lost > 0",
            window_min=10, anchor="streamscopeauditrecordslost", cat=cat,
            families=[("proxy", "streamscope_proxy_outbox_evicted_records_total"),
                      ("proxy", "streamscope_proxy_audit_dropped_records_total")]),
        esql_rule(
            "streamscope-admin-degraded", "Streamscope AI: admin API booted degraded",
            f"{ESQL_FROM}\n| WHERE {deg} IS NOT NULL\n"
            f"| STATS degraded = MIN({deg}) BY {INSTANCE}\n| WHERE degraded >= 1",
            window_min=2, anchor="streamscopeadmindegraded", cat=cat, families=[("admin", DEGRADED)]),
        esql_rule(
            "streamscope-config-sync-stale", "Streamscope AI: gateway configuration stale",
            f"{ESQL_FROM}\n| WHERE {sync} IS NOT NULL\n"
            f"| EVAL age = TO_DOUBLE(TO_LONG(@timestamp)) / 1000 - {sync}\n"
            f"| STATS age = MIN(age) BY {INSTANCE}\n| WHERE age > 300",
            window_min=5, anchor="streamscopeconfigsyncstale", cat=cat,
            families=[("proxy", "streamscope_proxy_config_synced_timestamp_seconds")]),
        esql_rule(
            "streamscope-gateway-server-errors", "Streamscope AI: gateway server errors above 1 %",
            f"{ESQL_FROM}\n| WHERE {out} IS NOT NULL\n"
            f'| EVAL own = CASE(prometheus.labels.origin == "gateway" AND prometheus.labels.class == "5xx", {out}, 0.0)\n'
            f"| STATS own = SUM(own), total = SUM({out}) BY {JOB}\n"
            f"| EVAL share = own / total\n| WHERE total > 0 AND share > 0.01",
            window_min=15, anchor="streamscopegatewayavailabilityburn", cat=cat, families=[("proxy", OUTCOMES)]),
    ]


GUIDE = HERE.parent.parent.parent / "docs/OPERATOR_GUIDE.md"


def guide_anchors(path):
    """The anchors a Markdown renderer (GitHub's) gives the guide's headings."""
    if not path.exists():
        raise SystemExit(f"generate.py: {path} is missing: the runbooks the rules link to are its sections")
    out = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"#{1,6} (.+)", line)
        if m:
            text = re.sub(r"[^\w\- ]", "", m.group(1).strip().lower())
            out.add(text.replace(" ", "-"))
    return out


def build_rules(catalog_data):
    cat = Catalog(catalog_data)
    rules = alert_rules(cat)
    anchors = guide_anchors(GUIDE)
    missing = sorted(r["runbook_url"] for r in rules if r["runbook_url"].split("#", 1)[1] not in anchors)
    if missing:
        raise SystemExit(f"generate.py: runbooks with no Operator Guide section: {missing}")
    return json.dumps({"rules": rules}, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--catalog", type=pathlib.Path, default=DEFAULT_CATALOG)
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    ap.add_argument("--rules-out", type=pathlib.Path, default=RULES_OUT)
    ap.add_argument("--check", action="store_true", help="exit 1 if an output differs from what would be written")
    a = ap.parse_args()
    data = json.loads(a.catalog.read_text(encoding="utf-8"))
    outputs = [(a.out, build(data)), (a.rules_out, build_rules(data))]
    if a.check:
        stale = 0
        for path, text in outputs:
            current = path.read_text(encoding="utf-8") if path.exists() else None
            if current != text:
                print(f"generate.py: {path} is stale; run python3 -I docs/monitoring/kibana/generate.py", file=sys.stderr)
                stale = 1
        return stale
    for path, text in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
