#!/usr/bin/env python3
"""The Grafana dashboard for the services' Prometheus metrics.

Draws the panels of `../panels.py` (the rows, titles, queries and limits every tool shares) and writes
`streamscope.json` beside this script, and the same file into the Helm chart
(`deploy/helm/streamscopeai/files/grafana/`), which renders it as a ConfigMap for Grafana's dashboard
sidecar when `metrics.grafanaDashboards.enabled` is set.

Every query reads families of the metric catalog (`../metrics.json`) only, with labels and label
values the catalog lists: the generator refuses to write otherwise. An unchanged catalog regenerates
byte-identical.

    python3 -I docs/monitoring/grafana/generate.py [--catalog PATH] [--check]
"""
import argparse
import importlib.util
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True   # no bytecode cache in the published tree
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent


def beside(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


P = beside("monitoring_panels", "panels.py")
RULES = beside("prometheus_rules", "prometheus/generate.py")
DEFAULT_CATALOG = HERE.parent / "metrics.json"
OUT_DIRS = [HERE, ROOT / "deploy/helm/streamscopeai/files/grafana"]
FILE = "streamscope.json"
DS = {"type": "prometheus", "uid": "${datasource}"}
SCOPE = 'job=~"$job",instance=~"$instance"'
# A number a minute can be large (tokens) or under 1: only the large ones are shortened.
UNITS = {"count": "none", "per_second": "suffix: /s", "per_minute": "suffix: /min", "share": "percentunit", "seconds": "s",
         "cores": "none"}
# A tile is a plain card while it is healthy, and wears a light tint of its limit's colour past it.
CALM, TINT = "transparent", {P.AMBER: "rgba(251, 179, 21, 0.25)", P.RED: "rgba(220, 60, 61, 0.25)"}
OK, STATUS = "✔ OK", {P.AMBER: "▲ Warning", P.RED: "✖ Critical"}
COLOUR = {P.AMBER: "orange", P.RED: "red"}
LIMIT, MOST = "Alert limit", "Most allowed"     # the lines that are a limit: red and dashed


def scoped(cat, expr):
    """`expr` with every series held to the dashboard's Service and Replica."""
    def one(m):
        name, matchers = m.group(1), m.group(2)
        if cat.family(name) is None:
            return m.group(0)
        inner = matchers[1:-1] if matchers else ""
        return f"{name}{{{SCOPE}{',' if inner else ''}{inner}}}"
    return re.sub(r"\b([a-z_][a-z0-9_]*)(\{[^}]*\})?", one, expr)


class Catalog(RULES.Catalog):
    def family(self, series):
        """The family a series belongs to (a histogram's through its suffixes), or None."""
        if series in self.families:
            return series
        base = re.sub(r"_(bucket|sum|count)$", "", series)
        return base if base in self.families and self.families[base][0]["type"] == "histogram" else None


# ── Panels ───────────────────────────────────────────────────────────────────


def thresholds(limit, calm, colour):
    """`calm` up to the limit, then `colour`. A limit is passed above it, not at it: Grafana colours from a
    step's value on, so the step of a limit of 0 stands just past it."""
    if limit.below:
        steps = [{"color": colour, "value": None}, {"color": calm, "value": limit.value}]
    else:
        steps = [{"color": calm, "value": None}, {"color": colour, "value": limit.value or 1e-9}]
    return {"mode": "absolute", "steps": steps}


def with_status(panel):
    """The tile's figure, with its state in the label `status`."""
    limit, value = panel.limit, f"(\n{panel.expr}\n)"
    well, ill = (">=", "<") if limit.below else ("<=", ">")
    return (f'label_replace({value} {well} {limit.value:.10g}, "status", "{OK}", "", "")\nor\n'
            f'label_replace({value} {ill} {limit.value:.10g}, "status", "{STATUS[limit.severity]}", "", "")')


def tile(cat, panel, ids):
    mappings = [{"type": "value", "options": {str(value): {"text": text}}} for value, text in panel.words.items()]
    unit = f"suffix: {panel.suffix}" if panel.suffix else UNITS[panel.unit]
    opens = {"title": f"Open {P.title(P.OPENS[panel.id])}",
             "url": f"/d/streamscope?viewPanel={ids[P.OPENS[panel.id]]}&${{__url_time_range}}&${{__all_variables}}"}
    targets, transformations = [{"expr": scoped(cat, with_status(panel)), "legendFormat": panel.note + " · {{status}}",
                                 "instant": True, "range": False}], []
    if panel.total:     # "2 of 3": the second number comes as the first one's unit
        count = f'count_values("total", {panel.total} or vector(0))'
        targets.append({"expr": scoped(cat, f'label_replace({count}, "unit", "suffix: of $1", "total", "(.*)")'),
                        "format": "table", "instant": True, "range": False})
        transformations.append({"id": "configFromData", "options": {"configRefId": "B", "mappings": [
            {"fieldName": "unit", "handlerKey": "unit"},
            *({"fieldName": name, "handlerKey": "__ignore"} for name in ("Time", "Value", "total"))]}})
    return {
        "type": "stat",
        "fieldConfig": {"defaults": {"unit": unit, "mappings": mappings, "noValue": panel.empty, "links": [opens],
                                     "decimals": 0 if panel.unit == "count" else 1,
                                     "thresholds": thresholds(panel.limit, CALM, TINT[panel.limit.severity])},
                        "overrides": []},
        "options": {"colorMode": "background_solid", "graphMode": "none", "justifyMode": "auto", "textMode": "value_and_name",
                    "orientation": "auto", "wideLayout": False, "text": {"titleSize": 13, "valueSize": 28},
                    "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}},
        "targets": targets, "transformations": transformations,
    }


def by_name(name, **properties):
    return {"matcher": {"id": "byName", "options": name}, "properties": [{"id": k, "value": v} for k, v in properties.items()]}


def fixed(colour):
    return {"mode": "fixed", "fixedColor": colour}


def limit_query(panel):
    """The limit as a line of its own, so that the legend names it: only while a line comes near it, or it
    would press every healthy line flat."""
    near = "\n  or ".join(f"max({one.expr}) > {panel.limit.value / 4:.10g}" for one in panel.series)
    return f"vector({panel.limit.value:.10g})\nand on () (\n  {near}\n)"


def chart(cat, panel):
    colours = P.colours(panel)
    custom = {"drawStyle": "line", "lineWidth": 0 if panel.stacked else 2, "fillOpacity": 80 if panel.stacked else 0,
              "showPoints": "never", "spanNulls": 120000, "stacking": {"mode": "normal" if panel.stacked else "none", "group": "A"},
              "axisSoftMin": 0}
    defaults = {"unit": "si:/min" if panel.id == "tokens" else UNITS[panel.unit], "custom": custom,
                "color": {"mode": "palette-classic"}, "min": 0, "noValue": panel.empty,
                "mappings": [{"type": "special", "options": {"match": "nan", "result": {"text": panel.empty}}}]}
    if panel.unit == "share":
        custom["axisSoftMax"] = 0.02        # a chart of zeros has an axis of its own size
    if panel.unit in ("count", "per_second", "per_minute", "cores"):
        defaults["decimals"] = {"count": 0, "cores": 2}.get(panel.unit, 1)
    overrides = [by_name(limit, color=fixed("red"), **{"custom.lineStyle": {"fill": "dash", "dash": [6, 5]}, "custom.lineWidth": 1})
                 for limit in (LIMIT, MOST)]
    for name in line_names(cat, panel):
        words = panel.names.get(name, name)
        if words in colours and words != MOST:
            overrides.append(by_name(name, displayName=words, color=fixed(colours[words])))
    queries = [(one.expr, re.sub(r"\{(\w+)\}", r"{{\1}}", one.legend)) for one in panel.series]
    if panel.limit:
        queries.append((limit_query(panel), LIMIT))
    return {
        "type": "timeseries",
        "fieldConfig": {"defaults": defaults, "overrides": overrides},
        "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True, "calcs": ["last"]},
                    "tooltip": {"mode": "multi", "sort": "desc"}},
        "targets": [{"expr": scoped(cat, expr), "range": True, "legendFormat": legend} for expr, legend in queries],
    }


def table(targets, transformations, overrides, *, header, empty):
    return {"type": "table",
            "fieldConfig": {"defaults": {"noValue": empty, "custom": {"align": "left"}}, "overrides": overrides},
            "options": {"showHeader": header, "cellHeight": "sm", "footer": {"show": False}},
            "transformations": transformations,
            "targets": [{**t, "format": "table", "instant": True, "range": False} for t in targets]}


def jobs(cat, panel):
    """A line for each job: its name, a bar that is full when it is overdue, and the two times behind it."""
    label = panel.series[0].legend[1:-1]
    since, allowed = f"time() - {P.WORKER_LAST}", f"{P.WORKER_RUNS} * {P.WORKER_INTERVAL}"
    order = [label, "Value #A", "Value #B", "Value #C"]
    known = f"max by ({label}) ({{}})"
    return table(
        [{"expr": scoped(cat, known.format(e))} for e in (panel.expr, f"({since}) and {P.WORKER_INTERVAL}", allowed)],
        [{"id": "joinByField", "options": {"byField": label, "mode": "outer"}},
         {"id": "organize", "options": {"indexByName": {name: i for i, name in enumerate(order)},
                                        "excludeByName": {f"Time{n}": True for n in ("", " 1", " 2", " 3")},
                                        "renameByName": dict(zip(order, ("Job", "Of the time allowed", "Last success", "Allowed")))}}],
        [by_name("Job", **{"mappings": [{"type": "value", "options": {v: {"text": t} for v, t in panel.names.items()}}],
                           "custom.width": 190}),
         by_name("Of the time allowed", unit="percentunit", min=0, max=1, thresholds=thresholds(panel.limit, P.COLOURS[0], COLOUR[panel.limit.severity]),
                 color={"mode": "thresholds"},
                 **{"custom.cellOptions": {"type": "gauge", "mode": "basic", "valueDisplayMode": "hidden"}}),
         by_name("Last success", unit="s", decimals=1, **{"custom.width": 110}),
         by_name("Allowed", unit="s", decimals=1, **{"custom.width": 110})],
        header=True, empty=panel.empty)


def firing():
    """The alerts of the published rules that fire now."""
    named = 'label_replace(ALERTS{alertstate="firing",alertname=~"Streamscope.+"}, "alert", "$1", "alertname", "Streamscope(.+)")'
    where = ", ".join(f'"{name}"' for name in ("gen_ai_provider_name", "worker", "limit", "instance", "job"))
    order = ("severity", "alert", "where")
    words = {s: {"text": t, "color": COLOUR[s], "index": i} for i, (s, t) in enumerate(STATUS.items())}
    return table(
        [{"expr": f'max by (severity, alert, where) (label_join({named}, "where", " ", {where}))'}],
        [{"id": "organize", "options": {"indexByName": {name: i for i, name in enumerate(order)},
                                        "excludeByName": {"Time": True, "Value": True}}},
         # "critical" comes before "warning": what is worst is at the top of the list.
         {"id": "sortBy", "options": {"fields": {}, "sort": [{"field": "severity"}]}}],
        [by_name("severity", **{"mappings": [{"type": "value", "options": words}], "custom.width": 130,
                                "custom.cellOptions": {"type": "color-text"}}),
         by_name("alert", **{"custom.width": 330})],
        header=False, empty=P.NO_ALERT)


def line_names(cat, panel):
    """The names a panel's lines can have: its fixed legends, and the listed values of a label."""
    for one in panel.series:
        m = re.fullmatch(r"\{(\w+)\}", one.legend)
        if not m:
            yield one.legend
            continue
        for series in re.findall(r"\b[a-z_][a-z0-9_]*", one.expr):
            family = cat.family(series)
            if family and m.group(1) in cat.labels(family):
                yield from sorted(cat.labels(family)[m.group(1)])
                break


# ── The dashboard ────────────────────────────────────────────────────────────


def variables():
    ours = '{__name__=~"streamscope_(proxy|admin)_build_info"'

    def of(name, label, query):
        return {"current": {"selected": True, "text": ["All"], "value": ["$__all"]}, "datasource": DS,
                "definition": query, "hide": 0, "includeAll": True, "label": label, "multi": True, "name": name,
                "options": [], "query": {"qryType": 1, "query": query, "refId": "PrometheusVariableQueryEditor-VariableQuery"},
                "refresh": 2, "regex": "", "sort": 1, "type": "query", "allValue": ".*"}
    return {"list": [
        {"current": {}, "hide": 0, "includeAll": False, "label": "Data source", "multi": False, "name": "datasource",
         "options": [], "query": "prometheus", "refresh": 1, "regex": "", "type": "datasource"},
        of("job", "Service", f"label_values({ours}}}, job)"),
        of("instance", "Replica", f'label_values({ours},job=~"$job"}}, instance)'),
    ]}


def alerts_of():
    """Panel title -> the alerts that name it."""
    out = {}
    for group in RULES.groups():
        for rule in group["rules"]:
            if panel := rule.get("annotations", {}).get("panel"):
                out.setdefault(panel, []).append(rule["alert"])
    return out


def dashboard(cat):
    panels, y, alerts = [], 0, alerts_of()
    # The number of each panel, for the links from the tiles.
    ids = {id: i for i, id in enumerate(P.PANELS, start=1)}

    def add(id, body, title, x, w, h, description=""):
        targets = [dict(t, datasource=DS, refId=chr(65 + i)) for i, t in enumerate(body.get("targets", []))]
        panels.append({"id": id, "title": title, "description": description, "gridPos": {"x": x, "y": y, "w": w, "h": h},
                       **body, **({"datasource": DS, "targets": targets} if targets else {})})

    add(101, firing(), P.ALERTS_TITLE, 0, 24, 5, "The alerts of the published Prometheus rules. The list stays empty if this "
                                                 "Prometheus does not load them.")
    y += 5
    for n, row in enumerate(P.ALL_ROWS):
        tiles = row is P.TILES
        if not tiles:
            panels.append({"id": 200 + n, "type": "row", "title": f"{row.title}  ·  {row.question}", "collapsed": False,
                           "panels": [], "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}})
            y += 1
        across = 6 if tiles else len(row.panels)
        w, h = 24 // across, 4 if tiles else 11 if any(p.bars for p in row.panels) else 8
        for i, panel in enumerate(row.panels):
            if i and i % across == 0:
                y += h
            body = tile(cat, panel, ids) if tiles else (jobs if panel.bars else chart)(cat, panel)
            named = alerts.get(panel.title, [])
            text = panel.description + (f"\n\nAlert: {', '.join(named)}." if named else "")
            add(ids[panel.id], body, panel.title, i % across * w, w, h, text)
        y += h
    add(102, {"type": "text", "options": {"mode": "markdown", "content": P.FOOTER[1]}}, P.FOOTER[0], 0, 24, 3)
    return {
        "annotations": {"list": []},
        "description": "Is every part of the gateway healthy, and if one is not, why. Each tile has the limit of an alert.",
        "editable": True, "fiscalYearStartMonth": 0, "graphTooltip": 1, "links": [], "panels": panels,
        "refresh": "30s", "schemaVersion": 39, "tags": ["streamscope"], "templating": variables(),
        "time": {"from": "now-6h", "to": "now"}, "timepicker": {}, "timezone": "browser",
        "title": "Streamscope AI", "uid": "streamscope", "version": 1,
    }


def build(catalog_data):
    cat = Catalog(catalog_data)
    RULES.check(cat, [{"name": "panels", "rules": [
        {"alert": panel.title, "expr": one.expr} for panel in P.PANELS.values() for one in panel.series]}])
    return json.dumps(dashboard(cat), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--catalog", type=pathlib.Path, default=DEFAULT_CATALOG)
    ap.add_argument("--check", action="store_true", help="exit 1 if an output differs from what would be written")
    a = ap.parse_args()
    text = build(json.loads(a.catalog.read_text(encoding="utf-8")))
    stale = 0
    for path in (d / FILE for d in OUT_DIRS):
        if a.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(f"generate.py: {path} is stale; run python3 -I docs/monitoring/grafana/generate.py", file=sys.stderr)
                stale = 1
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return stale


if __name__ == "__main__":
    sys.exit(main())
