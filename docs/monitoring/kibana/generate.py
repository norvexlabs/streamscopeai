#!/usr/bin/env python3
"""The Kibana dashboard and alerting rules for the services' Prometheus metrics.

Draws the panels of `../panels.py` (the rows, titles and limits every tool shares) from the documents
the Elastic Prometheus integration writes, and writes beside this script:

- `streamscope-dashboards.ndjson`: the saved objects to import, a data view and the dashboard;
- `alert-rules.json`: an Elasticsearch query rule for each critical alert of `../prometheus/`, with its
  limit, its waiting time and its runbook, for `install-rules.py` to create.

`FIGURES` holds each panel's figure as a Lens formula, by the panel's id; `Panel.expr` is the same
figure in PromQL. The generator refuses to write when the two lists differ, when a field is no key
metric of the catalog (`../metrics.json`), and when a runbook is no section of the Operator Guide. An
unchanged catalog regenerates byte-identical.

    python3 -I docs/monitoring/kibana/generate.py [--catalog PATH] [--check]
"""
import argparse
import ast
import importlib.util
import json
import pathlib
import re
import sys
import uuid

sys.dont_write_bytecode = True   # no bytecode cache in the published tree
HERE = pathlib.Path(__file__).resolve().parent


def beside(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


P = beside("monitoring_panels", "panels.py")
RULES = beside("prometheus_rules", "prometheus/generate.py")
DEFAULT_CATALOG = HERE.parent / "metrics.json"
DASHBOARD_ID, DATA_VIEW_ID = "streamscope", "streamscope-prometheus"
# Elastic Agent's Prometheus integration writes metrics-prometheus.collector-<namespace>;
# Metricbeat's prometheus module writes metricbeat-<version>. Same field mapping.
INDICES = "metrics-prometheus.collector-*,metricbeat-*"
# The model versions Kibana 8.19 stamps on what it exports; a newer Kibana migrates them forward.
CORE_MIGRATION, DASHBOARD_MIGRATION, DATA_VIEW_MIGRATION = "8.8.0", "10.3.0", "8.0.0"
NS = uuid.UUID("0b6a4d0e-7d0f-5c1e-9a57-2f6f6c1b5e11")
INSTANCE, JOB = "prometheus.labels.instance", "prometheus.labels.job"

# A tile is a plain card while it is healthy, and wears a light tint of its limit's colour past it.
CALM, TINT = "#FFFFFF00", {P.AMBER: "#FBB31540", P.RED: "#DC3C3D40"}
LIMIT_COLOUR, PALE, OVERDUE_COLOUR = "#DC3C3D", "#DC3C3D60", P.COLOURS[1]
RULES_PAGE = "management/insightsAndAlerting/triggersActions/rules"    # from the dashboard's own address: it keeps the space


def number(decimals, suffix=""):
    return {"id": "number", "params": {"decimals": decimals, "compact": False, "suffix": suffix}}


def unit(panel):
    return FORMATS["tokens" if panel.id == "tokens" else panel.unit]


FORMATS = {
    "count": number(0), "per_second": number(1, " /s"), "per_minute": number(1, " /min"), "cores": number(2),
    "share": {"id": "percent", "params": {"decimals": 1}},
    # Kibana writes a million as "m", which reads as milli: tokens stay in thousands.
    "tokens": number(1, "k /min"),
    "seconds": {"id": "duration", "params": {"decimals": 1, "fromUnit": "seconds", "toUnit": "humanizePrecise",
                                             "compact": True}},
}

# ── Fields ───────────────────────────────────────────────────────────────────
# The collector writes one document for each label set of a scrape. A counter's `.rate` is its increase
# since the scrape before; a histogram's `.histogram` holds the observations since the scrape before.


def counter(name):
    return f"prometheus.{name}.rate"


def gauge(name):
    return f"prometheus.{name}.value"


def histogram(name):
    return f"prometheus.{name}.histogram"


def label(name, *values):
    return f"prometheus.labels.{name} : " + (f"({' or '.join(json.dumps(v) for v in values)})" if values else "*")


OUTCOMES, OVERHEAD = counter(P.OUTCOMES), histogram(P.OVERHEAD)
CALLS, EMBEDDINGS = histogram(P.CALLS), histogram(P.EMBEDDINGS)
SYNCED, STARTED = gauge("streamscope_proxy_config_synced_timestamp_seconds"), gauge("process_start_time_seconds")
REFUSED, LIMITS = counter("streamscope_proxy_dispatch_refused_total"), counter("streamscope_proxy_limit_reached_total")
AUDIT_LOST, AUDIT_ROWS, SHARES = (counter(f"streamscope_{n}_total") for n in (
    "proxy_audit_records_lost", "admin_audit_rows_lost", "admin_edge_ingest_shares"))
OLDEST = gauge("streamscope_proxy_outbox_oldest_record_age_seconds")
BUFFER, BUFFER_MAX = gauge("streamscope_proxy_outbox_bytes"), gauge("streamscope_proxy_outbox_max_bytes")
WAIT, SCANS = histogram("streamscope_proxy_dispatch_wait_seconds"), histogram("streamscope_proxy_guardrail_scan_seconds")
MCP = histogram("mcp_server_operation_duration_seconds")
GATEWAY_UP, ADMIN_UP = gauge("streamscope_proxy_build_info"), gauge("streamscope_admin_build_info")
DEGRADED = gauge("streamscope_admin_degraded")
RESPONSES, SIGN_INS = counter("streamscope_admin_http_responses_total"), counter("streamscope_admin_auth_attempts_total")
DB_TIMEOUTS = counter("streamscope_admin_db_pool_acquire_timeouts_total")
DB_OPEN, DB_IDLE, DB_MAX = (gauge(f"streamscope_admin_db_pool_{n}connections") for n in ("", "idle_", "max_"))
JOB_LAST = gauge("streamscope_admin_worker_last_success_timestamp_seconds")
JOB_INTERVAL = gauge("streamscope_admin_worker_interval_seconds")
JOB_AGE = "streamscope.job_age"
CPU = [counter(f"streamscope_{s}_cpu_seconds_total") for s in ("proxy", "admin")]
MEMORY = [(gauge(f"streamscope_{s}_memory_working_set_bytes"), gauge(f"streamscope_{s}_memory_limit_bytes"))
          for s in ("proxy", "admin")]

NOW = "doc['@timestamp'].value.toInstant().toEpochMilli() / 1000.0"


def emit(value, *fields, where=""):
    """Painless: `value`, with {0}, {1}… for the fields' values, where the document has them all."""
    has = " && ".join(f"doc.containsKey('{f}') && doc['{f}'].size() > 0" for f in fields)
    values = [f"doc['{f}'].value" for f in fields]
    return f"if ({has}{' && ' + where.format(*values) if where else ''}) {{ emit({value.format(*values)}); }}"


# Figures of one document that no Lens formula can take from its fields: name -> (the fields that tell
# the documents to read, the script).
RUNTIME = {
    # Since a gateway last held current configuration: since it started, for one that never did.
    "streamscope.config_age": ([SYNCED], emit(f"{NOW} - ({{0}} > 0 ? {{0}} : {{1}})", SYNCED, STARTED)),
    "streamscope.audit_buffer_used": ([BUFFER_MAX], emit("{0} / {1}", BUFFER, BUFFER_MAX, where="{1} > 0")),
    # Of the time a job may take: 1 is overdue.
    JOB_AGE: ([JOB_LAST], emit(f"({NOW} - {{0}}) / ({P.WORKER_RUNS} * {{1}})", JOB_LAST, JOB_INTERVAL, where="{1} > 0")),
    "streamscope.memory_used": ([used for used, _ in MEMORY],
                                " ".join(emit("{0} / {1}", *pair, where="{1} > 0") for pair in MEMORY)),
    # Elasticsearch would guess inside a bucket of the histogram; the limit is a bound, so this is exact.
    "streamscope.slowed_requests": ([OVERHEAD], (
        f"def h = params['_source']?.prometheus?.{P.OVERHEAD}?.histogram; "
        "if (h != null && h.counts != null) { double n = 0; for (int i = 0; i < h.counts.size(); i++) "
        f"{{ if (h.values[i] > {P.OVERHEAD_LE}) {{ n += h.counts[i]; }} }} emit(n); }}")),
}
# The queue has its own words for a reason, and a field has one set of words: this is the queue's field.
QUEUE_REASON = "streamscope.queue_reason"
KEYWORDS = {QUEUE_REASON: emit("{0}", "prometheus.labels.reason")}

# Kibana writes an alert of a rule here. Our rules' alerts that fire now: their name and their start. These are
# fields of our own, so that the list is empty, and no error, for a user who may not read the index.
ALERTS_INDEX = ".alerts-stack.alerts-*"
FIRING = "doc['kibana.alert.status'].value == 'active' && doc['kibana.alert.rule.tags'].contains('streamscope')"
ALERTS = {
    "streamscope.alert": ("keyword", "if (doc.containsKey('kibana.alert.status') && doc['kibana.alert.status'].size() > 0 && "
                          f"{FIRING}) {{ emit(doc['kibana.alert.rule.name'].value.replace('Streamscope AI: ', '')); }}"),
    "streamscope.alert_start": ("date", "if (doc.containsKey('kibana.alert.start') && doc['kibana.alert.start'].size() > 0) "
                                "{ emit(doc['kibana.alert.start'].value.toInstant().toEpochMilli()); }"),
}

# ── Each panel's figure ──────────────────────────────────────────────────────
LAST = "2m"     # a gauge's present value: its last scrapes


def call(function, field, kql="", window="", **more):
    """One term of a Lens formula."""
    args = [field, *(f"{k}={v}" for k, v in more.items())]
    if kql:
        args.append(f"kql='{kql}'")
    if window:
        args.append(f"reducedTimeRange='{window}'")
    return f"{function}({', '.join(args)})"


def p95(field):
    return call("percentile", field, percentile=95)


def replicas(field, window=""):
    return call("unique_count", INSTANCE, f"{field} : *", window)


def observed(field, kql="", window=""):
    """How many observations a histogram holds: Lens counts documents only, and a sum over its mean is that
    count. A division by 0 has no value in Lens, so a mean of nothing is taken for 1."""
    return f"{call('sum', field, kql, window)} / defaults({call('average', field, kql, window)}, 1)"


def failed_calls(window=""):
    """Failed calls / calls, embeddings included; no value where there was no call."""
    faults = label("error_type", *P.PROVIDER_FAULTS.split("|"))
    failed, made = (" + ".join(observed(f, kql, window) for f in (CALLS, EMBEDDINGS)) for kql in (faults, ""))
    return f"({failed}) / ({made})"


def per(unit, term):
    """A counter's increase as a rate: `unit` is s or m."""
    return f"normalize_by_unit({term}, unit='{unit}')"


def when(condition, value=1):
    """`value` while the condition holds, and no value otherwise: a division by 0 has none."""
    return f"{value} / ifelse({condition}, 1, 0)"


def figure(*lines, where="", each="", total="", by="", near=""):
    """`lines`: a formula for each series of the panel. `where`: the documents read, in KQL. `each`: a
    tile's figure is the sum of its values for each value of this label. `total`: how many there are in
    all. `by`: the field a chart splits by, where it is not the label of its legend. `near`: the chart's
    limit is drawn only while this formula, over the whole time range, is past a quarter of it: far below
    its limit, a line would be pressed flat."""
    return {"lines": lines, "where": where, "each": each, "total": total, "by": by, "near": near}


FIGURES = {
    "gateways": figure(replicas(GATEWAY_UP, LAST), total=replicas(GATEWAY_UP, "1h")),
    "gateway_errors": figure(call("sum", OUTCOMES, f"{label('origin', 'gateway')} and {label('class', '5xx')}", "1h")
                             + " / " + call("sum", OUTCOMES, window="1h")),
    "slowed": figure(call("sum", "streamscope.slowed_requests", window="1h") + f" / ({observed(OVERHEAD, window='1h')})"),
    # A provider with no call has no share, and adds none to the tile.
    "providers": figure(f"ifelse({failed_calls('10m')} > {P.PROVIDER_FAILING:g}, 1, 0) + 0 * {failed_calls('10m')}",
                        each="gen_ai_provider_name"),
    "refused": figure(call("sum", OUTCOMES, f"{label('surface', 'llm', 'media')} and {label('reason', *P.NO_CAPACITY)}", "10m")
                      + " / " + call("sum", OUTCOMES, label("surface", "llm", "media"), "10m")),
    "audit_lost": figure(" + ".join((call("sum", AUDIT_LOST, window="1h"), call("sum", AUDIT_ROWS, window="1h"),
                                     call("sum", SHARES, label("outcome", "rejected"), "1h")))),
    "audit_delay": figure(call("max", OLDEST, window=LAST)),
    "config_age": figure(call("max", "streamscope.config_age", window=LAST)),
    "control_plane": figure(f"{replicas(ADMIN_UP, LAST)} * (1 - defaults({call('max', DEGRADED, window=LAST)}, 0))",
                            total=replicas(ADMIN_UP, "1h")),
    # A sum of nothing is 0 in Lens; the maximum of nothing has no value, and gives none to the tile.
    "db_waits": figure(f"{call('sum', DB_TIMEOUTS, window='15m')} + 0 * {call('max', DB_TIMEOUTS, window='15m')}"),
    "jobs_overdue": figure(f"ifelse({call('min', JOB_AGE, window=LAST)} > 1, 1, 0)", each="worker",
                           total=f"ifelse({call('min', JOB_AGE, window=LAST)} >= 0, 1, 0)"),
    "memory": figure(call("max", "streamscope.memory_used", window=LAST)),

    "requests": figure(*(per("s", call("sum", OUTCOMES, kql)) for kql in (
        label("origin", "none"), label("origin", "upstream"),
        f"{label('origin', 'client')} or ({label('origin', 'gateway')} and not {label('class', '5xx')})",
        f"{label('origin', 'gateway')} and {label('class', '5xx')}"))),
    "errors_by_reason": figure(per("m", call("sum", OUTCOMES)), where=f"{label('origin', 'gateway')} and "
                               f"{label('class', '5xx')} and {OUTCOMES} > 0"),
    "overhead": figure(call("percentile", OVERHEAD, percentile=50), call("percentile", OVERHEAD, percentile=99)),
    "tokens": figure(*(per("m", call("sum", counter(f"gen_ai_client_inference_usage_{n}_tokens_total"))) + " / 1000"
                       for n in ("input", "output"))),
    "provider_failures": figure(failed_calls()),
    "provider_time": figure(p95(CALLS)),
    "first_chunk": figure(p95(histogram("gen_ai_client_inference_time_to_first_chunk_seconds"))),
    "output_chunk": figure(p95(histogram("gen_ai_client_inference_time_per_output_chunk_seconds"))),
    "slot_wait": figure(p95(WAIT), where=label("outcome", "dispatched"), near=call("max", WAIT)),
    "refusals": figure(per("m", call("sum", REFUSED)), where=f"{REFUSED} > 0", by=QUEUE_REASON),
    "limits": figure(per("m", call("sum", LIMITS)), where=f"{LIMITS} > 0"),
    "oldest_record": figure(call("max", OLDEST), near=call("max", OLDEST)),
    "buffer": figure(call("max", "streamscope.audit_buffer_used"), near=call("max", "streamscope.audit_buffer_used")),
    "config_ages": figure(call("max", "streamscope.config_age"), near=call("max", "streamscope.config_age")),
    "mcp_time": figure(p95(MCP)),
    "mcp_failures": figure(f"{per('m', call('sum', MCP))} / {call('average', MCP)}", where=label("error_type")),
    "guardrail_unread": figure(f"({observed(SCANS, label('outcome', 'unread'))}) / ({observed(SCANS)})"),
    "admin_responses": figure(per("s", call("sum", RESPONSES)), where=f"{RESPONSES} > 0"),
    "admin_time": figure(p95(histogram("streamscope_admin_http_request_duration_seconds"))),
    "sign_ins": figure(per("m", call("sum", SIGN_INS)), where=f"not {label('result', 'ok')}"),
    "db_connections": figure(f"{call('average', DB_OPEN)} - {call('average', DB_IDLE)}", call("max", DB_MAX)),
    "jobs": figure(call("min", JOB_AGE, window=LAST), where=f"{JOB_AGE} : *"),
    "memory_used": figure(*(call("max", "streamscope.memory_used", f"{used} : *") for used, _ in MEMORY)),
    "cpu": figure(*(per("s", call("sum", f)) for f in CPU)),
}

# ── Lens ─────────────────────────────────────────────────────────────────────


def sid(*parts):
    return str(uuid.uuid5(NS, "/".join(parts)))


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def column(operation, name, **more):
    return {"customLabel": True, "dataType": "number", "isBucketed": False, "label": name, "operationType": operation,
            "params": {}, "scale": "ratio", **more}


def bucket(operation, name, field, kind, scale, params):
    return column(operation, name, sourceField=field, isBucketed=True, dataType=kind, scale=scale, params=params)


def over_time(whole):
    """The time axis, in the intervals the PromQL reads: Kibana's own choice can be shorter than a scrape. It
    widens this one over a long time range. `whole`: no interval that is still filling, where a rate would
    read too low."""
    return bucket("date_histogram", "Time", "@timestamp", "date", "interval",
                  {"dropPartials": whole, "includeEmptyRows": True, "interval": "5m"})


def terms(field):
    return bucket("terms", field, field, "string", "ordinal", {
        "missingBucket": False, "orderBy": {"fallback": True, "type": "alphabetical"}, "orderDirection": "asc",
        "otherBucket": False, "parentFormat": {"id": "terms"}, "secondaryFields": [], "size": 50})


def leaf(node):
    """The Lens column of a formula's call on a field."""
    args = {k.arg: k.value.value for k in node.keywords}
    out = column(node.func.id, "part", sourceField=ast.unparse(node.args[0]))
    if "percentile" in args:
        out["params"]["percentile"] = args["percentile"]
    elif node.func.id in ("sum", "unique_count"):
        out["params"]["emptyAsNull"] = False
    if "kql" in args:
        out["filter"] = {"language": "kuery", "query": args["kql"]}
    if "reducedTimeRange" in args:
        out["reducedTimeRange"] = args["reducedTimeRange"]
    return out


MATH = {ast.Add: "add", ast.Sub: "subtract", ast.Mult: "multiply", ast.Div: "divide", ast.Gt: "gt", ast.GtE: "gte", ast.LtE: "lte"}
FUNCTIONS = ("ifelse", "defaults")


def columns(key, name, formula, fmt):
    """The Lens columns of a formula, by id, in order; the last is the one to draw. A formula of one
    call on a field is that column itself. Lens's formula language reads as Python does."""
    body, out = ast.parse(formula, mode="eval").body, {}
    own = {"label": name}

    def part(col):
        cid = f"{key}X{len(out)}"
        out[cid] = col
        return cid

    def walk(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.BinOp):
            return {"type": "function", "name": MATH[type(node.op)], "args": [walk(node.left), walk(node.right)]}
        if isinstance(node, ast.Compare):
            return {"type": "function", "name": MATH[type(node.ops[0])], "args": [walk(node.left), walk(node.comparators[0])]}
        if node.func.id in FUNCTIONS:
            return {"type": "function", "name": node.func.id, "args": [walk(a) for a in node.args]}
        if node.func.id == "overall_max":       # of a chart's intervals
            return part(column("overall_max", "part", references=[walk(node.args[0])]))
        if node.func.id == "normalize_by_unit":
            return part(column("normalize_by_unit", "part", references=[walk(node.args[0])],
                               params={"unit": node.keywords[0].value.value}))
        return part(leaf(node))

    if isinstance(body, ast.Call) and body.func.id not in (*FUNCTIONS, "overall_max", "normalize_by_unit"):
        out[key] = {**leaf(body), **own}
    else:
        tree = walk(body)
        if isinstance(tree, dict):
            tree |= {"text": formula, "location": {"min": 0, "max": len(formula)}}
        parts = list(out)
        math = part(column("math", "part", params={"tinymathAst": tree}, references=parts))
        out[key] = column("formula", name, params={"formula": formula, "isFormulaBroken": False}, references=[math])
    out[key]["params"]["format"] = fmt
    return out


def documents(spec):
    """The KQL that keeps the documents a figure reads: each of its fields' own."""
    fields = []
    for text in (*spec["lines"], spec["total"]):
        for name in re.findall(r"\b(?:prometheus\.\w+\.(?:rate|value|histogram)|streamscope\.\w+)\b", text):
            fields += RUNTIME[name][0] if name in RUNTIME else [name]
    read = " or ".join(f"{f} : *" for f in dict.fromkeys(fields))
    return f"({read}) and {spec['where']}" if spec["where"] else read


def lens(panel, kind, layers, visualization):
    """A Lens panel by value. `layers`: {layer id: its columns}."""
    return {
        "description": panel.description, "title": panel.title, "type": "lens", "visualizationType": kind,
        "references": [{"id": DATA_VIEW_ID, "name": f"indexpattern-datasource-layer-{i}", "type": "index-pattern"} for i in layers],
        "state": {
            "adHocDataViews": {}, "filters": [], "internalReferences": [], "visualization": visualization,
            "datasourceStates": {"formBased": {"layers": {
                i: {"columnOrder": list(cols), "columns": cols, "incompleteColumns": {}, "sampling": 1}
                for i, cols in layers.items()}}},
            "query": {"language": "kuery", "query": documents(FIGURES[panel.id])}}}


def tile(panel):
    """One figure with its limit in words, tinted past the limit. A limit is passed above it, not at it; Kibana
    colours from a stop's value on, so a limit of 0 stands just above it."""
    spec, layer, key = FIGURES[panel.id], sid(panel.id, "layer"), sid(panel.id, "value")
    fmt = number(0, f" {panel.suffix}") if panel.suffix else unit(panel)
    cols = columns(key, panel.title, spec["lines"][0], fmt)
    tint, at = TINT[panel.limit.severity], round(panel.limit.value, 9) or 1e-9
    low, high = (tint, CALM) if panel.limit.below else (CALM, tint)
    vis = {"layerId": layer, "layerType": "data", "metricAccessor": key, "showBar": False, "subtitle": panel.note,
           "titlesTextAlign": "left", "valuesTextAlign": "left",
           "palette": {"type": "palette", "name": "custom", "params": {
               "name": "custom", "colorStops": [{"color": low, "stop": 0}, {"color": high, "stop": at}],
               "stops": [{"color": low, "stop": at}, {"color": high, "stop": at + 1}], "continuity": "all", "maxSteps": 5,
               "progression": "fixed", "rangeMax": None, "rangeMin": None, "rangeType": "number", "reverse": False, "steps": 2}}}
    if spec["total"]:       # "2 of 3"
        vis |= {"secondaryMetricAccessor": sid(panel.id, "total"), "secondaryPrefix": "of"}
        cols |= columns(vis["secondaryMetricAccessor"], "of", spec["total"], FORMATS["count"])
    if spec["each"]:
        vis |= {"breakdownByAccessor": sid(panel.id, "by"), "collapseFn": "sum"}
        cols = {vis["breakdownByAccessor"]: terms(f"prometheus.labels.{spec['each']}"), **cols}
    return lens(panel, "lnsMetric", {layer: cols}, vis)


def xy(panel, layers, drawings, *, kind, labels="hide", legend=("currentAndLastValue",)):
    # A stacked chart counts what went wrong: an interval with nothing is a 0.
    gaps = {"fittingFunction": "Zero", "endValue": "Zero", "emphasizeFitting": True} if panel.stacked else {"fittingFunction": "None"}
    shown = {"x": True, "yLeft": True, "yRight": True}
    return lens(panel, "lnsXY", layers, {
        "axisTitlesVisibilitySettings": dict.fromkeys(shown, False), "gridlinesVisibilitySettings": shown | {"x": False},
        "tickLabelsVisibilitySettings": shown, "labelsOrientation": dict.fromkeys(shown, 0), "curveType": "LINEAR",
        **gaps, "hideEndzones": True, "layers": drawings, "preferredSeriesType": kind, "fillOpacity": 0.8,
        "legend": {"isVisible": bool(legend), "position": "bottom", "showSingleSeries": True, "maxLines": 1, "shouldTruncate": False,
                   "legendStats": legend},
        "valueLabels": labels, "yLeftExtent": {"mode": "full"}, "yLeftScale": "linear"})


def reference(panel, name, formula=""):
    """A dashed red line across the chart, at the panel's limit or at `formula`, and its columns."""
    layer, line = sid(panel.id, "reference"), sid(panel.id, "reference", "value")
    if formula:
        cols = columns(line, name, formula, unit(panel))
    else:
        cols = {line: column("static_value", name, isStaticValue=True, references=[], params={"value": f"{panel.limit.value:.10g}"})}
    return {layer: cols}, {"layerId": layer, "layerType": "referenceLine", "accessors": [line], "yConfig": [
        {"forAccessor": line, "axisMode": "left", "color": LIMIT_COLOUR, "lineStyle": "dashed", "lineWidth": 2, "fill": "none"}]}


def bound(panel, name, near=""):
    """A line no other should pass, named in the legend. Kibana draws a dashed line only as a reference, and
    its legend names only series: so this is both, a pale series under the dashes."""
    value = f"{panel.limit.value:.10g}" if panel.limit else FIGURES[panel.id]["lines"][1]
    dashed, pale = value, f"{value} + 0 * {call('unique_count', INSTANCE)}"     # a formula of a series reads a field
    if near:
        past = f"> {panel.limit.value / 4:.10g}"
        dashed, pale = when(f"{near} {past}", value), when(f"overall_max({near}) {past}", value)
    layer, line, axis = sid(panel.id, "bound"), sid(panel.id, "bound", "value"), sid(panel.id, "bound", "x")
    more, drawing = reference(panel, f"{name} (dashes)", dashed if near or not panel.limit else "")
    return ({layer: {axis: over_time(False), **columns(line, name, pale, unit(panel))}, **more},
            [{"layerId": layer, "layerType": "data", "seriesType": "line", "xAccessor": axis, "accessors": [line],
              "position": "top", "showGridlines": False, "yConfig": [{"forAccessor": line, "axisMode": "left", "color": PALE}]},
             drawing])


def series(panel, x, lines, kind, split=""):
    """The data layer: `lines` are (name, formula, colour)."""
    layer, by, colours = sid(panel.id, "layer"), sid(panel.id, "by"), P.colours(panel)
    axis = sid(panel.id, "x")
    cols, drawn, config = {axis: x}, [], []
    if split:
        cols[by] = terms(split)
    for i, (name, text, colour) in enumerate(lines):
        drawn.append(sid(panel.id, "line", str(i)))
        cols |= columns(drawn[-1], name, text, unit(panel))
        config.append({"forAccessor": drawn[-1], "axisMode": "left", **({"color": colour} if colour else {})})
    data = {"layerId": layer, "layerType": "data", "seriesType": kind, "xAccessor": axis, "accessors": drawn, "position": "top",
            "showGridlines": False, "yConfig": config}
    if split:       # a colour for each value the chart names; the other ones take Kibana's own, in turn
        known = [([value], colours[words]) for value, words in panel.names.items()]
        data |= {"splitAccessor": by, "colorMapping": {
            "assignments": [{"rule": {"type": "matchExactly", "values": v}, "color": {"type": "colorCode", "colorCode": c},
                             "touched": True} for v, c in known]
            or [{"rule": {"type": "auto"}, "color": {"type": "colorCode", "colorCode": c}, "touched": True} for c in P.COLOURS],
            "specialAssignments": [{"rule": {"type": "other"}, "color": {"type": "loop"}, "touched": False}],
            "paletteId": "default", "colorMode": {"type": "categorical"}}}
    return {layer: cols}, data


def chart(panel):
    spec, colours = FIGURES[panel.id], P.colours(panel)
    if panel.bars:      # a bar for each value of the label, with a colour of its own past the limit
        value, limit = spec["lines"][0], f"{panel.limit.value:g}"
        kind = "bar_horizontal_stacked"
        layers, data = series(panel, terms(f"prometheus.labels.{panel.series[0].legend[1:-1]}"), [
            ("In time", f"{value} * {when(f'{value} <= {limit}')}", P.COLOURS[0]),
            ("Overdue", f"{value} * {when(f'{value} > {limit}')}", OVERDUE_COLOUR)], kind)
        more, line = reference(panel, "Overdue")
        return xy(panel, layers | more, [data, line], kind=kind, labels="show", legend=())
    split = re.fullmatch(r"\{(\w+)\}", panel.series[0].legend)
    pairs = list(zip(panel.series, spec["lines"], strict=True))
    most = [one.legend for one, _ in pairs if split and not one.legend.startswith("{")]
    lines = [("" if split else one.legend, text, colours.get(one.legend)) for one, text in pairs if one.legend not in most]
    kind = "area_stacked" if panel.stacked else "line"
    layers, data = series(panel, over_time(panel.unit in ("per_second", "per_minute", "cores")), lines, kind,
                          (spec["by"] or f"prometheus.labels.{split[1]}") if split else "")
    drawings = [data]
    for name in most or ["Alert limit"] * bool(panel.limit):
        more, drawn = bound(panel, name, spec["near"])
        layers |= more
        drawings += drawn
    # Kibana gives a legend under a chart two rows, side by side. Where a name is long, the address of a replica for
    # one, the chart has a table instead, with a line for each name: a
    # second figure, the highest value, is what makes Kibana draw one.
    long = split and (split[1] == "instance" or any(len(words) > 20 for words in panel.names.values()))
    return xy(panel, layers, drawings, kind=kind, legend=("currentAndLastValue", *("max",) * bool(long)))


def firing():
    """The alerts of our rules that fire now. The dashboard's Service and Replica do not filter them."""
    view, layer, name, start = (sid("alerts", part) for part in ("view", "layer", "name", "start"))
    cols = {name: {**terms("streamscope.alert"), "label": "Critical"},
            start: column("min", "Since", sourceField="streamscope.alert_start", dataType="date", params={"emptyAsNull": True})}
    return {
        "description": "", "title": P.ALERTS_TITLE, "type": "lens", "visualizationType": "lnsDatatable", "references": [],
        "state": {
            "filters": [], "query": {"language": "kuery", "query": ""},
            "internalReferences": [{"id": view, "name": f"indexpattern-datasource-layer-{layer}", "type": "index-pattern"}],
            "adHocDataViews": {view: {
                "id": view, "title": ALERTS_INDEX, "name": P.ALERTS_TITLE, "timeFieldName": "@timestamp", "allowNoIndex": True,
                "allowHidden": True, "sourceFilters": [], "fieldFormats": {}, "fieldAttrs": {},
                "runtimeFieldMap": {f: {"type": kind, "script": {"source": script}} for f, (kind, script) in ALERTS.items()}}},
            "datasourceStates": {"formBased": {"layers": {layer: {
                "columnOrder": list(cols), "columns": cols, "incompleteColumns": {}, "sampling": 1, "ignoreGlobalFilters": True}}}},
            "visualization": {"layerId": layer, "layerType": "data", "density": "compact", "columns": [{"columnId": name}, {"columnId": start}]}}}


# ── Saved objects ────────────────────────────────────────────────────────────


def markdown(text):
    return {"enhancements": {}, "hidePanelTitles": True, "savedVis": {
        "data": {"aggs": [], "searchSource": {}}, "description": "", "title": "", "type": "markdown", "uiState": {},
        "params": {"fontSize": 12, "markdown": text, "openLinksInNewTab": False}}}


def saved(kind, sid_, migration, attributes, references):
    return {"attributes": attributes, "coreMigrationVersion": CORE_MIGRATION, "id": sid_, "managed": False,
            "references": references, "type": kind, "typeMigrationVersion": migration}


def dashboard():
    panels, references, y = [], [], 0

    def add(key, kind, config, x, w, h, **more):
        pid = sid("panel", key)
        panels.append({"embeddableConfig": config, "gridData": {"i": pid, "x": x, "y": y, "w": w, "h": h},
                       "panelIndex": pid, "type": kind, **more})
        for ref in config.get("attributes", {}).get("references", []):
            references.append({**ref, "name": f"{pid}:{ref['name']}"})

    def text(key, content, h, x=0, w=48):
        add(key, "visualization", markdown(content), x, w, h)

    add("alerts", "lens", {"attributes": firing(), "enhancements": {}, "hidePanelTitles": False}, 0, 36, 7, title=P.ALERTS_TITLE)
    text("alerts/about", f"An empty list means: **{P.NO_ALERT.lower()}**.\n\nThe list needs the alerting rules of this dashboard. "
         f"[Open the rules]({RULES_PAGE})", 7, 36, 12)
    y += 7
    for row in P.ALL_ROWS:
        tiles = row is P.TILES
        if not tiles:
            text(row.id + "/row", f"**{row.title}**  \n{row.question}", 3)
            y += 3
        across = 6 if tiles else len(row.panels)
        w, h = 48 // across, 5 if tiles else 14
        for i, panel in enumerate(row.panels):
            if i and i % across == 0:
                y += h
            # A tile writes its own title, larger than a panel's.
            add(panel.id, "lens", {"attributes": tile(panel) if tiles else chart(panel), "description": panel.description,
                                   "enhancements": {}, "hidePanelTitles": tiles},
                i % across * w, w, h, title=panel.title)
        y += h
    text("footer", f"**{P.FOOTER[0]}**\n\n{P.FOOTER[1]}", 4)
    controls = {}
    for order, (field, name) in enumerate(((JOB, "Service"), (INSTANCE, "Replica"))):
        cid = sid("control", field)
        controls[cid] = {"grow": True, "order": order, "type": "optionsListControl", "width": "medium", "explicitInput": {
            "enhancements": {}, "fieldName": field, "id": cid, "searchTechnique": "wildcard", "selectedOptions": [], "title": name}}
        references.append({"id": DATA_VIEW_ID, "name": f"controlGroup_{cid}:optionsListDataView", "type": "index-pattern"})
    return saved("dashboard", DASHBOARD_ID, DASHBOARD_MIGRATION, {
        "title": "Streamscope AI", "version": 1,
        "description": "Is every part of the gateway healthy, and if one is not, why. Each tile has the limit of an alert.",
        "timeRestore": True, "timeFrom": "now-6h", "timeTo": "now", "refreshInterval": {"pause": False, "value": 30000},
        "controlGroupInput": {
            "chainingSystem": "HIERARCHICAL", "controlStyle": "oneLine", "panelsJSON": compact(controls),
            "showApplySelections": False, "ignoreParentSettingsJSON": compact(dict.fromkeys(
                ("ignoreFilters", "ignoreQuery", "ignoreTimerange", "ignoreValidations"), False))},
        "kibanaSavedObjectMeta": {"searchSourceJSON": compact({"filter": [], "query": {"language": "kuery", "query": ""}})},
        "optionsJSON": compact({"hidePanelTitles": False, "syncColors": False, "syncCursor": True, "syncTooltips": True,
                                "useMargins": True}),
        "panelsJSON": compact(panels)}, references)


def words():
    """The words of each label's values, by field: Kibana writes them wherever it shows the field."""
    out = {}
    for panel in P.PANELS.values():
        if panel.names:
            field = FIGURES[panel.id]["by"] or "prometheus.labels." + panel.series[0].legend[1:-1]
            if out.setdefault(field, panel.names) != panel.names:
                raise SystemExit(f"generate.py: {panel.title} has other words for {field}")
    return {field: {"id": "static_lookup", "params": {"lookupEntries": [{"key": k, "value": v} for k, v in names.items()],
                                                      "unknownKeyValue": ""}} for field, names in out.items()}


def data_view():
    runtime = {name: {"script": {"source": script}, "type": "double"} for name, (_, script) in RUNTIME.items()}
    runtime |= {name: {"script": {"source": script}, "type": "keyword"} for name, script in KEYWORDS.items()}
    return saved("index-pattern", DATA_VIEW_ID, DATA_VIEW_MIGRATION, {
        "allowNoIndex": True, "fields": "[]", "name": "Streamscope AI metrics", "sourceFilters": "[]",
        "timeFieldName": "@timestamp", "title": INDICES, "fieldFormatMap": compact(words()),
        "runtimeFieldMap": compact(runtime)}, [])


# ── Alerting rules ───────────────────────────────────────────────────────────


def absent(field):
    # A count with no grouping gives a row, 0, when no document came.
    return f"| STATS reports = COUNT({field})\n| WHERE reports == 0"


def burn(factor, long, short, fewest):
    def within(value, window):
        n, unit = int(window[:-1]), {"m": "minutes", "h": "hours"}[window[-1]]
        return f"SUM(CASE(@timestamp > NOW() - {n} {unit}, {value}, 0.0))"
    limit = f"{factor * P.AVAILABILITY_BUDGET:g}"
    return (f"| WHERE {OUTCOMES} IS NOT NULL\n"
            f'| EVAL failed = CASE(prometheus.labels.origin == "gateway" AND prometheus.labels.class == "5xx", {OUTCOMES}, 0.0)\n'
            f"| STATS failed_{long} = {within('failed', long)}, all_{long} = {within(OUTCOMES, long)},\n"
            f"        failed_{short} = {within('failed', short)}, all_{short} = {within(OUTCOMES, short)} BY {JOB}\n"
            f"| WHERE failed_{long} > {limit} * all_{long} AND failed_{short} > {limit} * all_{short} AND failed_{long} >= {fewest}")


# The critical alerts on our metrics: each one's name in Kibana, the minutes its query reads, and the
# query, which returns a row while the alert holds.
QUERIES = {
    **{f"StreamscopeGatewayAvailabilityBurn{speed}": (
        f"the gateway fails too many requests ({long})", int(long[:-1]) * 60, burn(factor, long, short, fewest))
       for speed, factor, long, short, severity, _, fewest in RULES.BURNS if severity == P.RED},
    "StreamscopeGatewayMetricsAbsent": ("no gateway reports", 10, absent(GATEWAY_UP)),
    "StreamscopeAuditRecordsLost": (
        "audit records lost", 10, f"| STATS lost = SUM({AUDIT_LOST}) BY {INSTANCE}\n| WHERE lost > 0"),
    "StreamscopeAuditOutboxFull": (
        "an audit buffer is almost full", 2, f"| WHERE {BUFFER_MAX} > 0\n"
        f"| STATS used = MAX(TO_DOUBLE({BUFFER}) / {BUFFER_MAX}) BY {INSTANCE}\n| WHERE used > {P.OUTBOX_FULL:g}"),
    "StreamscopeConfigSyncStale": (
        "a gateway's configuration is out of date", 2, f"| WHERE {SYNCED} IS NOT NULL\n"
        f"| EVAL held = CASE({SYNCED} > 0, {SYNCED}, {STARTED}), age = TO_DOUBLE(TO_LONG(@timestamp)) / 1000 - held\n"
        f"| STATS age = MIN(age) BY {INSTANCE}\n| WHERE age > {P.CONFIG_STALE_SECONDS}"),
    "StreamscopeAdminMetricsAbsent": ("no admin API reports", 10, absent(ADMIN_UP)),
    "StreamscopeAdminDegraded": (
        "an admin API started degraded", 2, f"| STATS degraded = MIN({DEGRADED}) BY {INSTANCE}\n| WHERE degraded >= 1"),
}


def alert_rules():
    """A Kibana rule for each critical alert of the Prometheus rules. A rule runs each minute and waits
    as many runs as its alert waits minutes; an absence is waited for by the query's own window."""
    exporters = tuple(RULES.EXPORTER_GROUPS)
    alerts = {r["alert"]: r for g in RULES.groups() if g["name"] not in exporters for r in g["rules"]
              if r.get("labels", {}).get("severity") == P.RED}
    same_keys("alerting rules", QUERIES, alerts, "the critical alerts")
    out = []
    for name, (title, minutes, query) in QUERIES.items():
        waits = int(alerts[name].get("for", "0m").removesuffix("m"))
        out.append({"id": re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower(), "runbook_url": alerts[name]["annotations"]["runbook_url"], "rule": {
            "name": f"Streamscope AI: {title}", "rule_type_id": ".es-query", "consumer": "stackAlerts", "tags": ["streamscope", P.RED],
            "schedule": {"interval": "1m"}, "actions": [], "alert_delay": {"active": 1 if "Absent" in name else max(waits, 1)},
            "params": {"searchType": "esqlQuery", "esqlQuery": {"esql": f"FROM {INDICES}\n{query}"}, "timeField": "@timestamp",
                       "timeWindowSize": minutes, "timeWindowUnit": "m", "size": 100, "threshold": [0],
                       "thresholdComparator": ">", "groupBy": "all"}}})
    return out


# ── Checks ───────────────────────────────────────────────────────────────────


def same_keys(what, ours, theirs, where):
    if set(ours) != set(theirs):
        raise SystemExit(f"generate.py: {what} differ from {where}: {sorted(set(ours) ^ set(theirs))}")


def check(catalog, text):
    """Every field read is a key metric, by its type's own suffix; every label and label value is one of theirs; and
    every key metric no panel reads is read by an alert."""
    suffixes = {"counter": "rate", "gauge": "value", "histogram": "histogram"}
    families = {f["name"]: f for f in catalog["families"]}
    read = set(re.findall(r"\bprometheus\.(?!labels\.)(\w+)\.(\w+)", text))
    for name, suffix in sorted(read):
        if name not in families:
            raise SystemExit(f"generate.py: prometheus.{name}.{suffix} is no catalog metric")
        if families[name]["page"] != "key":
            raise SystemExit(f"generate.py: {name} is on the debug page, which no collector reads")
        if suffixes[families[name]["type"]] != suffix:
            raise SystemExit(f"generate.py: {name} is a {families[name]['type']}: it has no field .{suffix}")
    labels = {"job": set(), "instance": set()}
    for name, _ in read:
        for lab in families[name]["labels"]:
            labels.setdefault(lab["name"], set()).update(lab["values"])
    for name, values in re.findall(r'\bprometheus\.labels\.(\w+)(?: (?::|==) (\([^)]*\)|"[^"]*"))?', re.sub(r'\\+"', '"', text)):
        if name not in labels:
            raise SystemExit(f"generate.py: no metric read has the label {name}")
        unknown = set(re.findall(r'"([^"]+)"', values)) - labels[name]
        if unknown:
            raise SystemExit(f"generate.py: the label {name} has no value {sorted(unknown)}")
    alerts = " ".join(r["expr"] for g in RULES.groups() for r in g["rules"])
    unread = [n for n, f in families.items() if f["page"] == "key" and n not in {r for r, _ in read} and n not in alerts]
    if unread:
        raise SystemExit(f"generate.py: key metrics that no panel and no alert reads: {unread}")


def build(catalog):
    same_keys("figures", FIGURES, P.PANELS, "panels.py")
    rules = alert_rules()
    RULES.check_runbooks(r["runbook_url"] for r in rules)
    objects = "".join(compact(o) + "\n" for o in (data_view(), dashboard()))
    alerts = json.dumps({"rules": rules}, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    check(catalog, objects + alerts)
    return {"streamscope-dashboards.ndjson": objects, "alert-rules.json": alerts}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--catalog", type=pathlib.Path, default=DEFAULT_CATALOG)
    ap.add_argument("--check", action="store_true", help="exit 1 if an output differs from what would be written")
    a = ap.parse_args()
    stale = 0
    for name, text in build(json.loads(a.catalog.read_text(encoding="utf-8"))).items():
        path = HERE / name
        if not a.check:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"generate.py: {path} is stale; run python3 -I docs/monitoring/kibana/generate.py", file=sys.stderr)
            stale = 1
    return stale


if __name__ == "__main__":
    sys.exit(main())
