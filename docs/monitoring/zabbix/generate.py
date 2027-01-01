#!/usr/bin/env python3
"""The Zabbix templates for the services' Prometheus metrics.

Writes `streamscope-templates.yaml` beside this script: two Zabbix 7.0 templates, one for a gateway
replica and one for an admin API replica, each with one dashboard and its triggers. The dashboard
draws the panels of `../panels.py` (the rows, titles and limits every tool shares) that the
template's service answers for; `figures_gateway` and `figures_admin` hold the Zabbix form of each
panel's figure, under the panel's id. The triggers are the alerts of `../prometheus/generate.py`:
their severity, runbook and text are read from there.

One HTTP agent item reads the metrics address; every other item is cut from that read or calculated.
A counter is stored as what it gained since the last read, so an increase over a window is a sum.

The generator refuses to write when a pattern reads no series of the metric catalog's key page, when
a panel has no figure or an alert no trigger, and when a runbook is no section of the Operator Guide.
An unchanged catalog regenerates byte-identical.

    python3 -I docs/monitoring/zabbix/generate.py [--catalog PATH] [--check]
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import sys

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
OUTPUT = HERE / "streamscope-templates.yaml"
GROUP = "Templates/Applications"
URL, INTERVAL, FLEET = "{$STREAMSCOPE.METRICS.URL}", "{$STREAMSCOPE.METRICS.INTERVAL}", "{$STREAMSCOPE.FLEET.GROUP}"
FRESH = "3m"        # a replica with no reading for this long is not reporting: its gauges are not repeated
V, LE = "{#V}", "{#LE}"
NAME = "{#NAME}"    # the words of `Panel.names` for a discovered value
# A tile is a plain card while it is healthy, and wears a light tint of its limit's colour past it. Its colours are
# all stated, so that it reads the same in Zabbix's light and dark themes.
CARD, INK, QUIET, TINT = "FFFFFF", "1F2328", "667080", {P.AMBER: "FDEBC0", P.RED: "F9D3D3"}
LIMIT, MOST, LIMIT_COLOUR = "Alert limit", "Most allowed", "D92D3A"     # the lines that are a limit
UNITS = {"count": "", "per_second": "/s", "per_minute": "/min", "share": "%", "seconds": "s", "cores": ""}
THIS = "This replica"   # the line of a chart that has one for each replica
IDLE, SILENT = -1, -2   # what a tile with words holds when there was nothing to measure, and when nothing is read


def shown(panel, value):
    """A panel's value as Zabbix holds it: a share in percent."""
    return f"{value * (100 if panel.unit == 'share' else 1):.10g}"


LIMITS = {id: shown(p, p.limit.value) for id, p in P.PANELS.items() if p.limit}


def uuid_for(*parts):
    """A stable version-4-shaped UUID (Zabbix's import requires one) for a template object."""
    h = bytearray(hashlib.sha256("\x00".join(parts).encode()).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    return h.hex()


def short(name):
    return re.sub(r"^streamscope_(proxy|admin)_|_total$", "", name)


# ── A template's items, discovery rules and triggers ─────────────────────────


class Template:
    def __init__(self, cat, side, name, dashboard, replica):
        self.cat, self.side, self.name, self.dashboard, self.replica = cat, side, name, dashboard, replica
        self.items, self.rules, self.triggers, self.reads = {}, {}, [], []
        self.master = self.key("metrics")
        self.add({"name": "Get metrics", "type": "HTTP_AGENT", "key": self.master, "delay": INTERVAL, "history": "0",
                  "value_type": "TEXT", "trends": "0", "timeout": "10s", "url": URL,
                  "description": "This replica's metrics page. Every other item is cut from it, or calculated."})

    def key(self, name, *params):
        return f"streamscope.{self.side}.{name}" + (f"[{','.join(json.dumps(p) for p in params)}]" if params else "")

    def add(self, item, rule=None):
        """`item` in the template, or as a prototype of `rule`. Asked twice for one key, it is one item."""
        items = self.items if rule is None else rule["item_prototypes"]
        item = {"uuid": uuid_for(self.name, item["key"]), **item}
        if items.setdefault(item["key"], item) != item:
            raise SystemExit(f"generate.py: item {item['key']} defined twice, differently")
        return item["key"]

    def selector(self, names, matchers, suffix=""):
        """The Prometheus pattern for the series of one family or several, noted for `check_patterns`."""
        self.reads += [(name, suffix, matchers) for name in names]
        text = ",".join(f'{label}{op}"{value}"' for label, op, value in matchers)
        if len(names) == 1:
            return names[0] + suffix + (f"{{{text}}}" if text else "")
        either = "|".join(name + suffix for name in names)
        return f'{{__name__=~"{either}"' + (f",{text}" if text else "") + "}"

    def raw(self, kind, names, matchers, suffix, steps, rule, **more):
        """An item cut from the metrics page: the sum of the series the matchers leave."""
        names = [names] if isinstance(names, str) else names
        if names[0] not in self.cat.families:
            raise SystemExit(f"generate.py: {names[0]} is not in the catalog")
        family = self.cat.families[names[0]][0]
        # A series a use creates, and a counter a degraded admin API leaves out, is absent until then: 0,
        # so that its first events count. Any other series must be there.
        absent = family["samples"] == "on_use" or family["presence"] == "normal_boot" and family["type"] == "counter"
        handler = {"error_handler": "CUSTOM_VALUE", "error_handler_params": "0"} if absent else {"error_handler": "DISCARD_VALUE"}
        what = " ".join(f"{label}{op}{value}" for label, op, value in matchers)
        return self.add({
            "name": f"Raw {kind}: {short(names[0])}{suffix} {what}".strip(), "type": "DEPENDENT",
            "key": self.key(f"{short(names[0])}{suffix}.{kind}", *("!" * (op == "!=") + value for _, op, value in matchers)),
            "delay": "0",
            "value_type": "FLOAT", **more, "description": family["help"],
            "preprocessing": [{"type": "PROMETHEUS_PATTERN",
                               "parameters": [self.selector(names, matchers, suffix), "function", "sum"], **handler}, *steps],
            "master_item": {"key": self.master}}, rule)

    def gained(self, names, *matchers, suffix="", rule=None):
        """What a counter gained since the last read. A restart takes a counter back: that read gains 0."""
        return self.raw("gained", names, matchers, suffix, [
            {"type": "SIMPLE_CHANGE", "parameters": [""]},
            {"type": "IN_RANGE", "parameters": ["0", ""], "error_handler": "CUSTOM_VALUE", "error_handler_params": "0"}], rule)

    def gauge(self, name, *matchers, rule=None):
        return self.raw("value", name, matchers, "", [], rule)

    def calc(self, key, name, formula, unit, description, *, idle=None, silent=None, rule=None):
        """A calculated item. `idle`: what it holds when there was nothing to measure (a share of nothing
        divides by zero, a percentile of nothing is -1): a value, or None to hold none. `silent`: what it
        holds when it cannot be calculated, as while the replica does not answer; None is an error."""
        step = None
        if "bucket_percentile(" in formula:
            step = {"type": "IN_RANGE", "parameters": ["0", ""]}
        elif re.search(r"[^/*(]/[^/*\d]", formula):
            step = {"type": "CHECK_NOT_SUPPORTED", "parameters": ["0", "division by zero"]}
        if step:
            step |= ({"error_handler": "DISCARD_VALUE"} if idle is None else
                     {"error_handler": "CUSTOM_VALUE", "error_handler_params": idle})
        item = {"name": name, "type": "CALCULATED", "key": key, "delay": INTERVAL, "value_type": "FLOAT",
                "units": UNITS.get(unit, unit), "params": formula, "description": description,
                "preprocessing": ([step] if step else []) + ([] if silent is None else [
                    {"type": "CHECK_NOT_SUPPORTED", "parameters": ["-1"], "error_handler": "CUSTOM_VALUE", "error_handler_params": silent}])}
        return self.add({k: v for k, v in item.items() if v not in ("", [])}, rule)

    def discover(self, names, label, *, matchers=(), suffix="", used=False, words=None):
        """A discovery rule: the values `label` has on this replica's page (`used`: with a count above 0), and
        with `words` the name of each."""
        names = [names] if isinstance(names, str) else names
        what = names[0] + suffix
        key = self.key("discover", what, label, *(value for _, _, value in matchers))
        macros = {LE: "le"} if suffix == "_bucket" else {}
        if label != "le":
            macros[V] = label
        fields = ", ".join(f'"{macro}": s.labels["{name}"]' for macro, name in macros.items())
        listed = ""
        if words:
            listed = f"var words = {json.dumps(words, ensure_ascii=False)};\n"
            fields += f', "{NAME}": words[s.labels["{label}"]] || s.labels["{label}"]'
        skip = "    if (Number(s.value) <= 0) { return; }\n" if used else ""
        return self.rules.setdefault(key, {
            "uuid": uuid_for(self.name, key), "name": f"{what} by {label}", "type": "DEPENDENT", "key": key, "delay": "0",
            "lifetime": "14d", "enabled_lifetime_type": "DISABLE_NEVER",
            "item_prototypes": {}, "trigger_prototypes": [], "master_item": {"key": self.master},
            "preprocessing": [
                {"type": "PROMETHEUS_TO_JSON", "parameters": [self.selector(names, matchers, suffix)]},
                {"type": "JAVASCRIPT", "parameters": [
                    f"{listed}var rows = {{}};\nJSON.parse(value).forEach(function (s) {{\n{skip}"
                    f"    if (s.labels[\"{label}\"] === undefined) {{ return; }}\n"
                    f"    rows[JSON.stringify({{{fields}}})] = true;\n}});\n"
                    "return '[' + Object.keys(rows).sort().join(',') + ']';"]},
                {"type": "DISCARD_UNCHANGED_HEARTBEAT", "parameters": ["10m"]}]})

    def percentile(self, name, q, window="5m", *, matchers=(), by=None):
        """The formula of a histogram's percentile, over buckets that discovery finds (`by`: a set for each value of a label)."""
        rule = self.discover(name, by or "le", matchers=matchers, suffix="_bucket")
        split = ((by, "=", V),) if by else ()
        self.raw("count", name, (("le", "=", LE), *split, *matchers), "_bucket", [], rule, history="1d", trends="0")
        params = ",".join(["*", *(json.dumps(value) for _, _, value in (*split, *matchers))])
        return f"bucket_percentile(//{self.key(short(name) + '_bucket.count')}[{params}],{window},{q})"

    def trigger(self, alert, text, expression, rule=None):
        """The trigger of a Prometheus alert. `//key` in the expression is an item of this template."""
        if alert not in ALERTS:
            raise SystemExit(f"generate.py: trigger {alert}: no such Prometheus alert")
        severity, notes = ALERTS[alert]["labels"]["severity"], ALERTS[alert]["annotations"]
        body = re.sub(r"\{\{ \$value[^}]*\}\} ?", "", notes["description"])
        body = re.sub(r"\{\{ \$labels\.\w+ \}\}", "{HOST.NAME}", body).replace("Prometheus", "Zabbix")
        (self.triggers if rule is None else rule["trigger_prototypes"]).append({
            "uuid": uuid_for(self.name, "trigger", alert, text), "expression": expression.replace("//", f"/{self.name}/"),
            "name": f"{alert}: {text}", "url": notes["runbook_url"],
            "priority": {"critical": "HIGH", "warning": "WARNING"}[severity],
            "description": f"{body[0].upper()}{body[1:]}" + (f"\n\nPanel: {notes['panel']}" if "panel" in notes else ""),
            "tags": [{"tag": "alert", "value": alert}, {"tag": "service", "value": self.side}]})


# The alerts on the services' own metrics; PostgreSQL's come with Zabbix's own templates.
ALERTS = {r["alert"]: r for g in RULES.groups() if g["name"] not in RULES.EXPORTER_GROUPS for r in g["rules"] if "alert" in r}


# ── Formulas ─────────────────────────────────────────────────────────────────


def total(key, window):
    return f"sum(//{key},{window})"


def per_second(*keys):
    return "+".join(f"{total(key, '5m')}/300" for key in keys)


def per_minute(key):
    return f"{total(key, '5m')}/5"


def share(part, whole, window):
    return f"100*{total(part, window)}/{total(whole, window)}"


def reporting(key):
    return f"(count(//{key},{FRESH})>0)"


def fresh(key):
    """A gauge's last value; an error once the replica stopped reporting."""
    return f"(last(//{key})/{reporting(key)})"


# ── The figures, one for each panel ──────────────────────────────────────────


class Figures(dict):
    """Panel id → a tile's item key, or a chart's lines: (name, item name, item key or None for a discovered one)."""

    def __init__(self, t):
        super().__init__()
        self.t = t

    def item(self, id, formula, *, line=None, name=None, idle=None, silent=None, rule=None):
        """The calculated item of a panel, or of one line of it."""
        panel = P.PANELS[id]
        return self.t.calc(self.t.key(f"panel.{id}", *([line] if line else [])), self.name(panel, name or line) if line else panel.title,
                           formula, panel.unit, panel.description, idle=idle, silent=silent, rule=rule)

    @staticmethod
    def name(panel, line):
        """The name of a line's item. A stacked chart's legend shows it: only the line's own words."""
        if panel.stacked:
            return f"{line} (queue)" if panel.id == "refusals" else line    # its reasons are also those of the gateway's errors
        return f"{panel.title}: {line}"

    def tile(self, id, formula):
        """A tile's figure. One with words always holds a value, so that it always has a word to show."""
        self[id] = self.item(id, formula, **({"idle": IDLE, "silent": 0 if id in UP else SILENT} if id in WORDS else {}))
        return self[id]

    def lines(self, id, formulas, *, idle=None):
        """A chart with a line for each named formula; returns their items' keys."""
        keys = [self.item(id, formula, line=name, idle=idle) for name, formula in formulas.items()]
        self[id] = [(name, self.t.items[key]["name"], key) for name, key in zip(formulas, keys)]
        return keys

    def by_label(self, id, values, formula, *, rule=None):
        """A chart with a line for each value of a label; with a rule, for each value the rule discovers."""
        panel = P.PANELS[id]
        words = {v: panel.names.get(v, v) for v in values}
        for v in [V] if rule else values:
            self.item(id, formula(v), line=v, name=NAME if rule else words[v], rule=rule)
        listed = sorted(values, key=lambda v: [*panel.names, v].index(v))
        self[id] = [(words[v], self.name(panel, words[v]), None if rule else self.t.key(f"panel.{id}", v)) for v in listed]

    def counts(self, id, name, label, *, suffix="", matchers=(), formula=per_minute, without=(), used=True):
        """A chart of a counter by a label. `used`: a value has a line once it counted something."""
        t = self.t
        values = [v for v in t.cat.values(name, label) if v not in without]
        keys = {v: t.gained(name, (label, "=", v), *matchers, suffix=suffix) for v in values}
        keys[V] = t.key(f"{short(name)}{suffix}.gained", V, *(value for _, _, value in matchers))
        rule = t.discover(name, label, matchers=matchers, suffix=suffix, used=True, words=P.PANELS[id].names) if used else None
        self.by_label(id, values, lambda v: formula(keys[v]), rule=rule)
        return rule, keys[V]


def figures_process(f, prefix, build):
    """What every process has: its memory, its processor, its restarts, and whether it reports."""
    t = f.t
    memory = f.tile("memory", f"100*{fresh(t.gauge(prefix + '_memory_working_set_bytes'))}"
                              f"/{fresh(t.gauge(prefix + '_memory_limit_bytes'))}")
    f["memory_used"] = [(THIS, t.items[memory]["name"], memory)]
    f.lines("cpu", {THIS: per_second(t.gained(prefix + "_cpu_seconds_total"))})
    t.trigger("StreamscopeMemoryNearLimit", "the memory limit is near", f"min(//{memory},10m)>{LIMITS['memory']}")
    start = t.gauge("process_start_time_seconds")
    t.trigger("StreamscopeProcessRestarting", "the process restarted again and again",
              f"changecount(//{start},1h)>={RULES.RESTARTS_PER_HOUR}")
    reports = t.calc(t.key("alert.reporting"), "Replicas of this service that report",
                     f'count(last_foreach(/*/{build}?[group="{FLEET}"],{RULES.ABSENT_FOR}))', "count",
                     f"Hosts of the group {FLEET} that were read in the last {RULES.ABSENT_WORDS}.")
    t.trigger("StreamscopeReplicaDown", "this replica does not report", f"nodata(//{build},5m)=1")
    t.trigger(f"Streamscope{t.side.capitalize()}MetricsAbsent", "no replica of this service reports",
              f"nodata(//{build},{RULES.ABSENT_FOR})=1 and last(//{reports})=0")
    return start


def figures_gateway(t):
    f = Figures(t)
    build = t.gauge("streamscope_proxy_build_info")
    f.tile("gateways", reporting(build))
    start = figures_process(f, "streamscope_proxy", build)

    # Requests, and the gateway's own part in how they end
    ours = (("origin", "=", "gateway"), ("class", "=", "5xx"))
    ended, failed = t.gained(P.OUTCOMES), t.gained(P.OUTCOMES, *ours)
    f.tile("gateway_errors", share(failed, ended, "1h"))
    f.lines("requests", {"Served": per_second(t.gained(P.OUTCOMES, ("origin", "=", "none"))),
                         "Provider error": per_second(t.gained(P.OUTCOMES, ("origin", "=", "upstream"))),
                         "Client error": per_second(t.gained(P.OUTCOMES, ("origin", "=", "client")),
                                                    t.gained(P.OUTCOMES, ("origin", "=", "gateway"), ("class", "!=", "5xx"))),
                         "Gateway error": per_second(failed)})
    f.counts("errors_by_reason", P.OUTCOMES, "reason", matchers=ours, without=("ok",))
    for speed, factor, long, brief, _, _, fewest in RULES.BURNS:
        # Three days are read from the hourly trends, of which a host has none in its first hour.
        trends = long == "3d"
        bound, period = f"{factor * P.AVAILABILITY_BUDGET:.10g}", "72h:now/h"
        bad, every = (f"trendsum(//{k},{period})" if trends else total(k, long) for k in (failed, ended))
        guard = f"trendcount(//{failed},{period})>0 and trendcount(//{ended},{period})>0\nand " if trends else ""
        t.trigger(f"StreamscopeGatewayAvailabilityBurn{speed}", f"the gateway itself fails too many requests ({long})",
                  f"{guard}{bad}>{bound}*{every}\nand {total(failed, brief)}>{bound}*{total(ended, brief)}\nand {bad}>={fewest}")
    handled = t.gained(P.OVERHEAD, suffix="_count")
    quick = t.gained(P.OVERHEAD, ("le", "=", P.OVERHEAD_LE), suffix="_bucket")
    slowed = f.tile("slowed", f"100-{share(quick, handled, '1h')}")
    f.lines("overhead", {"p50": t.percentile(P.OVERHEAD, 50), "p99": t.percentile(P.OVERHEAD, 99)})
    t.trigger("StreamscopeGatewayOverheadSlow", "the gateway slows too many requests", 
              f"min(//{slowed},15m)>{LIMITS['slowed']} and {total(handled, '1h')}-{total(quick, '1h')}>={P.FEWEST}")
    f.lines("tokens", {way.capitalize(): per_minute(t.gained(f"gen_ai_client_inference_usage_{way}_tokens_total"))
                       for way in ("input", "output")})

    # Providers
    by, families = "gen_ai_provider_name", [P.CALLS, P.EMBEDDINGS]
    names = t.cat.values(P.CALLS, by)
    each = t.discover(families, by, suffix="_count", words=P.PROVIDERS)
    calls = t.gained(families, (by, "=", V), suffix="_count", rule=each)
    faults = t.gained(families, (by, "=", V), ("error_type", "=~", P.PROVIDER_FAULTS), suffix="_count", rule=each)
    f.by_label("provider_failures", names, lambda v: share(faults, calls, "5m"), rule=each)
    one = t.calc(t.key("alert.provider", V), f"Failed calls over 10 minutes: {NAME}", share(faults, calls, "10m"), "share",
                 P.PANELS["provider_failures"].description, idle=IDLE, rule=each)
    limit = shown(P.PANELS["provider_failures"], P.PROVIDER_FAILING)
    every = f"last_foreach(//{t.key('alert.provider')}[*],{FRESH})"
    f.tile("providers", f'{reporting(build)}*count({every},"gt",{limit})/(count({every},"ge",0)>0)')
    t.trigger("StreamscopeProviderFailing", f"calls to {NAME} fail",
              f"min(//{one},5m)>{limit} and {total(faults, '10m')}>={P.FEWEST}", each)
    breakers = t.discover("streamscope_proxy_upstream_breakers", by, words=P.PROVIDERS)
    opened = t.gauge("streamscope_proxy_upstream_breakers", (by, "=", V), ("state", "=", "open"), rule=breakers)
    t.trigger("StreamscopeUpstreamBreakersOpen", f"servers of {NAME} are out of rotation", f"min(//{opened},5m)>0", breakers)
    for id, name in (("provider_time", P.CALLS), ("first_chunk", "gen_ai_client_inference_time_to_first_chunk_seconds"),
                     ("output_chunk", "gen_ai_client_inference_time_per_output_chunk_seconds")):
        f.by_label(id, names, lambda v: t.percentile(name, 95, by=by), rule=t.discover(name, by, suffix="_count", words=P.PROVIDERS))

    # Capacity
    refused, wait = "streamscope_proxy_dispatch_refused_total", "streamscope_proxy_dispatch_wait_seconds"
    models = ("surface", "=~", "llm|media")
    without_room = t.gained(P.OUTCOMES, models, ("reason", "=~", "|".join(P.NO_CAPACITY)))
    no_room = f.tile("refused", share(without_room, t.gained(P.OUTCOMES, models), "10m"))
    sent = (("outcome", "=", "dispatched"),)
    f.lines("slot_wait", {"Wait": t.percentile(wait, 95, matchers=sent)})
    wait_10m = t.calc(t.key("alert.slot_wait"), "Wait for a free slot over 10 minutes (p95)",
                      t.percentile(wait, 95, "10m", matchers=sent), "seconds", P.PANELS["slot_wait"].description, idle=IDLE)
    waited = t.gained(wait, *sent, suffix="_count")
    within = t.gained(wait, *sent, ("le", "=", str(P.SLOT_WAIT_SECONDS)), suffix="_bucket")
    t.trigger("StreamscopeCapacityShort", "not enough capacity for the model requests",
              f"(min(//{no_room},10m)>{LIMITS['refused']} and {total(without_room, '10m')}>={P.FEWEST})\n"
              f"or (min(//{wait_10m},10m)>{LIMITS['slot_wait']} and {total(waited, '10m')}-{total(within, '10m')}>={P.FEWEST})")
    f.counts("refusals", refused, "reason")
    reached, times = f.counts("limits", "streamscope_proxy_limit_reached_total", "limit")
    often = t.calc(t.key("alert.limit", V), f"Times reached in 15 minutes: {NAME}", total(times, "15m"), "count",
                   P.PANELS["limits"].description, rule=reached)
    t.trigger("StreamscopeLimitReached", f"a limit is reached again and again: {NAME}",
              f"last(//{often})>{P.LIMIT_TIMES}", reached)

    # Audit and configuration
    lost = t.gained("streamscope_proxy_audit_records_lost_total")
    f.tile("audit_lost", total(lost, "1h"))
    t.trigger("StreamscopeAuditRecordsLost", "audit records are lost", f"{total(lost, '10m')}>0")
    waiting = f.tile("audit_delay", fresh(t.gauge("streamscope_proxy_outbox_oldest_record_age_seconds")))
    f["oldest_record"] = [(THIS, t.items[waiting]["name"], waiting)]
    t.trigger("StreamscopeAuditDeliveryLate", "audit records wait too long", f"min(//{waiting},5m)>{LIMITS['audit_delay']}")
    held, ceiling = t.gauge("streamscope_proxy_outbox_bytes"), t.gauge("streamscope_proxy_outbox_max_bytes")
    [full] = f.lines("buffer", {THIS: f"100*{fresh(held)}/{fresh(ceiling)}"})   # no ceiling (0): no share
    t.trigger("StreamscopeAuditOutboxFull", "the audit buffer is almost full", f"min(//{full},5m)>{LIMITS['buffer']}")
    synced = t.gauge("streamscope_proxy_config_synced_timestamp_seconds")
    age = f.tile("config_age", f"now()-{fresh(synced)}-(last(//{synced})=0)*last(//{start})")
    f["config_ages"] = [(THIS, t.items[age]["name"], age)]
    t.trigger("StreamscopeConfigSyncStale", "the configuration is too old", f"min(//{age},5m)>{LIMITS['config_age']}")
    unread = t.gained("streamscope_proxy_config_refused_bodies_total")
    t.trigger("StreamscopeConfigRefused", "configuration could not be read", f"{total(unread, '15m')}>0")

    unanswered = t.gauge("streamscope_proxy_stored_secrets", ("state", "=~", "last_value|unavailable"))
    t.trigger("StreamscopeSecretStoreFailing", "a secret store does not answer", f"min(//{unanswered},10m)>0")

    # Tools and guardrail
    mcp, method = "mcp_server_operation_duration_seconds", "mcp_method_name"
    f.by_label("mcp_time", t.cat.values(mcp, method), lambda v: t.percentile(mcp, 95, by=method),
               rule=t.discover(mcp, method, suffix="_count", words=P.MCP_METHODS))
    f.counts("mcp_failures", mcp, "error_type", suffix="_count")
    scan = "streamscope_proxy_guardrail_scan_seconds"
    unread, scans = t.gained(scan, ("outcome", "=", "unread"), suffix="_count"), t.gained(scan, suffix="_count")
    [unanswered] = f.lines("guardrail_unread", {"Not answered": share(unread, scans, "5m")}, idle=0)
    t.trigger("StreamscopeGuardrailScansUnread", "guardrail checks get no answer",
              f"min(//{unanswered},10m)>{LIMITS['guardrail_unread']} and {total(unread, '10m')}>={P.FEWEST}")
    return f


def figures_admin(t):
    f = Figures(t)
    build, degraded = t.gauge("streamscope_admin_build_info"), t.gauge("streamscope_admin_degraded")
    figures_process(f, "streamscope_admin", build)
    f.tile("control_plane", f"{reporting(build)}*(1-last(//{degraded}))")
    t.trigger("StreamscopeAdminDegraded", "the admin API started degraded", f"min(//{degraded},2m)=1")

    # The admin API and sign-in
    answers = "streamscope_admin_http_responses_total"
    f.counts("admin_responses", answers, "class", formula=per_second)
    failed = t.gained(answers, ("class", "=", "5xx"))
    errors = t.calc(t.key("alert.server_errors"), "Admin API answers that are server errors",
                    share(failed, t.gained(answers), "5m"), "share",
                    "Share of the admin API's answers that are 5xx.", idle=0)
    t.trigger("StreamscopeAdminServerErrors", "the admin API answers with errors",
              f"min(//{errors},10m)>{P.ADMIN_ERRORS * 100:g} and {total(failed, '10m')}>={P.FEWEST}")
    f.lines("admin_time", {"Admin API": t.percentile("streamscope_admin_http_request_duration_seconds", 95)})
    attempts = "streamscope_admin_auth_attempts_total"
    f.counts("sign_ins", attempts, "result", without=("ok",), used=False)
    denied = t.calc(t.key("alert.sign_ins_refused"), "Sign-ins refused or rate limited",
                    per_second(t.gained(attempts, ("result", "=~", "refused|rate_limited"))), "per_second",
                    "Sign-in attempts a second that were refused or rate limited.")
    t.trigger("StreamscopeSignInFailuresHigh", "many sign-in attempts are refused", f"min(//{denied},10m)>{P.SIGN_IN_REFUSED}")
    unchecked = t.gained(attempts, ("result", "=", "error"))
    t.trigger("StreamscopeSignInErrors", "sign-ins could not be checked", f"{total(unchecked, '10m')}>0")

    # The database, and the rows that did not reach it
    pool = "streamscope_admin_db_pool_"
    waits = t.gained(pool + "acquire_timeouts_total")
    f.tile("db_waits", total(waits, "15m"))
    t.trigger("StreamscopeDbPoolAcquireTimeouts", "no free database connection", f"{total(waits, '10m')}>0")
    f.lines("db_connections", {THIS: f"{fresh(t.gauge(pool + 'connections'))}-last(//{t.gauge(pool + 'idle_connections')})",
                               MOST: fresh(t.gauge(pool + "max_connections"))})
    rows = t.gained("streamscope_admin_audit_rows_lost_total")
    shares = t.gained("streamscope_admin_edge_ingest_shares_total", ("outcome", "=", "rejected"))
    f.tile("audit_lost", f"{total(rows, '1h')}+{total(shares, '1h')}")
    t.trigger("StreamscopeAuditRowsRefused", "audit rows are refused", f"{total(rows, '15m')}+{total(shares, '15m')}>0")

    # Background work. One replica runs a job at a time, so a job's last success is the newest of the host group's.
    # Its interval is read from the group too: a replica that started degraded runs no job, and states none.
    waits_for = "streamscope_admin_worker_interval_seconds"
    each = t.discover(waits_for, "worker", words=P.JOBS)
    interval = t.gauge(waits_for, ("worker", "=", V), rule=each)
    here = t.gauge("streamscope_admin_worker_last_success_timestamp_seconds", ("worker", "=", V), rule=each)
    newest = f'max(last_foreach(/*/{here}?[group="{FLEET}"]))'
    every = f'max(last_foreach(/*/{interval}?[group="{FLEET}"],{FRESH}))'
    f.by_label("jobs", t.cat.values(waits_for, "worker"), lambda v: f"100*(now()-{newest})/({P.WORKER_RUNS}*{every})", rule=each)
    waits = f"last_foreach(//{t.key('panel.jobs')}[*],{FRESH})"
    # The tile shows "2 of 8", which is one number to Zabbix: 2.081, the overdue ones, then all of them in two digits and a 1.
    f.tile("jobs_overdue", f'count({waits},"gt",{LIMITS["jobs"]})/(count({waits})>0)+count({waits})/100+0.001')
    t.trigger("StreamscopeWorkerFailing", f"a background job does not succeed: {NAME}",
              f"min(//{t.key('panel.jobs', V)},5m)>{LIMITS['jobs']}", each)
    asked = "streamscope_admin_agent_calls_total"
    unanswered = t.gained(asked, ("result", "=~", "failed|model_unavailable"))
    unsent = t.gained("streamscope_admin_notifications_dispatched_total", ("result", "=", "failed"))
    given_up = t.gained("streamscope_admin_export_deliveries_total", ("result", "=", "given_up"))
    failing = t.calc(t.key("alert.agent_calls"), "Calls to the experts' model that fail", share(unanswered, t.gained(asked), "1h"),
                     "share", "Share of the calls of the last hour that failed.", idle=0)
    t.trigger("StreamscopeAgentCallsFailing", "calls to the experts' model fail", f"min(//{failing},15m)>50 and {total(unanswered, '1h')}>={P.FEWEST}")
    t.trigger("StreamscopeDeliveriesFailing", "notifications or exports do not arrive",
              f"{total(unsent, '1h')}+{total(given_up, '1h')}>0")
    return f


# ── The dashboard ────────────────────────────────────────────────────────────

WIDTH, TILES_ACROSS = 72, 5
PERCENT = {"^([0-9]+([.][0-9]{1,2})?)[0-9]*$": r"\1 %", "E-": "0 %"}
NO_WORD = {f"^{IDLE}$": P.NO_TRAFFIC, f"^{SILENT}$": "No data"}
# The tiles that show words: what each value of the item becomes, by the pattern it matches.
WORDS = {"gateways": {"^0$": "Not reporting", "^1$": "Reporting"},
         "control_plane": {"^0$": "Down or degraded", "^1$": "Serving"},
         "gateway_errors": {**NO_WORD, **PERCENT}, "slowed": {**NO_WORD, **PERCENT}, "refused": {**NO_WORD, **PERCENT},
         "providers": {**NO_WORD, **{f"^{value}$": word for value, word in P.PANELS["providers"].words.items()},
                       "^([1-9][0-9]*)$": r"\1 " + P.PANELS["providers"].suffix},
         "jobs_overdue": {**dict.fromkeys(NO_WORD, "No data"), "^([0-9]+)[.]0?([0-9]+)1$": r"\1 of \2"}}
UP = ("gateways", "control_plane")      # these hold 0 while the replica does not answer


def field(name, value):
    if isinstance(value, dict):
        return {"type": "ITEM", "name": name, "value": value}
    return {"type": "INTEGER" if isinstance(value, int) else "STRING", "name": name, "value": value}


def text(t, item, words, size, **more):
    """A line of text: Zabbix 7.0 has no text widget, so it is the description of an item."""
    return "item", {"itemid.0": {"host": t.name, "key": item}, "show.0": 1, "description": words, "desc_h_pos": 0, "desc_v_pos": 1,
                    "desc_size": size, **more}


def tile(t, panel, key):
    """An item value widget: the figure, the limit in words under it, and the tint of a passed limit."""
    limit, tint = panel.limit, TINT[panel.limit.severity]
    steps = [("1", CARD)] if limit.below else [(LIMITS[panel.id] if limit.value else "1", tint)]    # the first event passes a limit of 0
    # The last value of the last minutes: a replica that stopped reporting shows none, not its last one for ever.
    fields = {"itemid.0": {"host": t.name, "key": key}, "show.0": 1, "show.1": 2, "aggregate_function": 7,
              "time_period.from": f"now-{FRESH}", "time_period.to": "now", "decimal_places": 1 if panel.unit == "share" else 0,
              "desc_h_pos": 0, "value_h_pos": 0, "bg_color": tint if limit.below else CARD}
    for i, (value, one) in enumerate(steps):
        fields |= {f"thresholds.{i}.color": one, f"thresholds.{i}.threshold": value}
    big, small = 34, 18
    if panel.id in WORDS:   # the word is the description; the note is the unit of a value too small to see
        words = "".join(f'{{{{ITEM.LASTVALUE}}.regsub("{pattern}","{word}")}}' for pattern, word in WORDS[panel.id].items())
        fields |= {"description": words, "desc_v_pos": 1, "desc_size": big, "desc_bold": 1, "desc_color": INK, "value_v_pos": 2,
                   "value_size": 1, "decimal_size": 1, "value_color": CARD, "units": panel.note, "units_pos": 3, "units_size": small, "units_bold": 0,
                   "units_color": QUIET}
    else:
        fields |= {"description": panel.note, "desc_v_pos": 2, "desc_size": small, "desc_color": QUIET, "value_v_pos": 1,
                   "value_size": big, "decimal_size": big, "units_size": big, "value_color": INK, "units_color": INK}
    return "item", fields


def limit_line(t, panel, lines):
    """The limit as a line of its own, so that the legend names it: only while a line comes near it, or it
    would press every healthy line flat."""
    keys = [key for _, _, key in lines]
    near = f"max(//{keys[0]},{FRESH})" if keys[0] and "[" not in keys[0] else \
        f"max(last_foreach(//{t.key('panel.' + panel.id)}[*],{FRESH}))"
    key = t.calc(t.key("limit", panel.id), f"{panel.title}: {LIMIT}", f"{LIMITS[panel.id]}/({near}>{float(LIMITS[panel.id]) / 4:.10g})",
                 panel.unit, "The limit the chart draws. It has a value only while a line of the chart is above a quarter of it.")
    # Nothing to compare with, as before the first use, is not an error either.
    t.items[key]["preprocessing"] = [{"type": "CHECK_NOT_SUPPORTED", "parameters": ["-1"], "error_handler": "DISCARD_VALUE"}]
    return LIMIT, t.items[key]["name"], key


def chart(t, panel, lines, width):
    """A graph widget: a data set for each line, and one for the limit."""
    colours = {name: colour.lstrip("#") for name, colour in P.colours(panel).items()}
    colours |= {LIMIT: LIMIT_COLOUR, MOST: LIMIT_COLOUR}
    if panel.limit:
        lines = [*lines, limit_line(t, panel, lines)]
    sets = [(name, item, key, colours.get(name) or P.COLOURS[i % len(P.COLOURS)].lstrip("#")) for i, (name, item, key) in enumerate(lines)]
    fields = {"lefty_min": "0", "righty": 0, "legend_lines_mode": 1, "legend_lines": 6,
              "legend_columns": (1 if width < 24 else 2) if panel.stacked else 2 if width < 24 else 3}
    average = {"aggregate_function": 3, "aggregate_interval": "1m"}
    # A value never seen has no item, so no line and no name in the legend.
    if panel.stacked:   # Zabbix stacks the items of one data set only
        fields |= {f"ds.0.{k}": v for k, v in {**average, "stacked": 1, "fill": 8, "width": 0, "transparency": 1}.items()}
        if all(key for _, _, key, _ in sets):
            fields["ds.0.dataset_type"] = 0
            for i, (_, _, key, colour) in enumerate(sets):
                fields |= {f"ds.0.itemids.{i}": {"host": t.name, "key": key}, f"ds.0.color.{i}": colour}
        else:           # discovered: found by name, and coloured apart by overrides
            fields["ds.0.color"] = sets[0][3]
            for i, (_, item, _, colour) in enumerate(sets):
                fields |= {f"ds.0.items.{i}": item, f"or.{i}.items.0": item, f"or.{i}.color": colour}
    else:               # grouped by data set, a line is named by its label alone
        for i, (name, item, _, colour) in enumerate(sets):
            fields |= {f"ds.{i}.{k}": v for k, v in {
                "items.0": item, "color": colour, "data_set_label": name, **average, "aggregate_grouping": 1, "fill": 0,
                "width": 1 if name in (LIMIT, MOST) else 2, "transparency": 0}.items()}
    return "svggraph", fields


def cells(panel):
    """A honeycomb: a cell for each line of the panel, with its present value, tinted past the limit."""
    # A name has two lines, as the edge of the cell cuts a long one. A space without width keeps an
    # empty second line, so that every name has the same size.
    return "honeycomb", {
        "items.0": f"{panel.title}: *", "primary_label": '{{ITEM.NAME}.regsub("^[^:]*: (.{1,15})( (.*))?$","\\1\n\\3\u200b")}', "primary_label_bold": 1, "primary_label_size_type": 1, "primary_label_size": 42,
        "secondary_label_type": 1, "secondary_label_size_type": 1, "secondary_label_size": 26, "secondary_label_decimal_places": 0, "secondary_label_bold": 0, "primary_label_color": INK,
        "secondary_label_color": INK, "bg_color": "D3E5F9", "thresholds.0.color": TINT[panel.limit.severity],
        "thresholds.0.threshold": LIMITS[panel.id]}


def dashboard(t, figures, anchor):
    """The panels this template's service answers for. `anchor`: an item that lines of text hang on."""
    ours = [(row, [p for p in row.panels if p.service in (t.side, "both")]) for row in P.ALL_ROWS]
    wanted = {p.id for _, panels in ours for p in panels}
    if wanted != set(figures):
        raise SystemExit(f"generate.py: {t.name}: panels with no figure, or figures of no panel: {sorted(wanted ^ set(figures))}")
    widgets, y = [], 0

    def add(kind, fields, title, x, width, height, **more):
        widgets.append({"type": kind, "name": title, "x": x, "y": y, "width": width, "height": height, **more,
                        "fields": [field(k, v) for k, v in fields.items()]})

    add("problems", {"show": 3, "sort_triggers": 1, "show_timeline": 0, "show_lines": 100}, P.ALERTS_TITLE, 0, WIDTH, 3)
    y += 3
    for row, panels in ours:
        tiles = row is P.TILES
        if panels and not tiles:
            add(*text(t, anchor, f"{row.title}  ·  {row.question}", 45, desc_bold=1), "", 0, WIDTH, 1, hide_header="YES")
            y += 1
        across, height = (TILES_ACROSS, 2) if tiles else (len(panels) or 1, 5 if any(p.id == "jobs" for p in panels) else 4)
        for start in range(0, len(panels), across):
            line = panels[start:start + across]
            for i, panel in enumerate(line):
                left, right = WIDTH * i // len(line), WIDTH * (i + 1) // len(line)
                figure = figures[panel.id]
                body = tile(t, panel, figure) if tiles else cells(panel) if panel.bars else chart(t, panel, figure, right - left)
                add(*body, panel.title, left, right - left, height)
            y += height
    title, words = P.FOOTER
    add(*text(t, anchor, words.replace("`", "").replace(": ", ":\n", 1), 20), title, 0, WIDTH, 2)
    return {"uuid": uuid_for(t.name, "dashboard"), "name": t.dashboard, "display_period": 60, "auto_start": "NO",
                  "pages": [{"widgets": widgets}]}


# ── Checks and output ────────────────────────────────────────────────────────


class Catalog(RULES.Catalog):
    def values(self, name, label):
        return next(lab["values"] for lab in self.families[name][0]["labels"] if lab["name"] == label)


def check_patterns(cat, t):
    """Every pattern reads a family of the catalog's key page, with its labels and their listed values."""
    rules = []
    for name, suffix, matchers in t.reads:
        if any(f["page"] != "key" for f in cat.families.get(name, [{"page": None}])):
            raise SystemExit(f"generate.py: {name} is not on the key page of the catalog")
        known = cat.labels(name)
        for label, op, value in matchers:
            if label not in known and (label, suffix) != ("le", "_bucket"):
                raise SystemExit(f"generate.py: {name} has no label {label}")
            # Zabbix finds a pattern anywhere in a value.
            if op == "=~" and {v for v in known[label] if re.search(value, v)} != set(value.split("|")):
                raise SystemExit(f"generate.py: {name}: {label}=~{value} does not match the values it lists, and them alone")
        text = ",".join(f'{label}{op}"{value}"' for label, op, value in matchers if value not in (V, LE))
        rules.append({"alert": t.name, "expr": f"{name}{suffix}{{{text}}}"})
    RULES.check(cat, [{"name": t.name, "rules": rules}])


def check_references(t):
    """Every item that a formula or a trigger names is one the template has, or discovers."""
    known = {**t.items, **{k: i for r in t.rules.values() for k, i in r["item_prototypes"].items()}}
    triggers = [*t.triggers, *(p for r in t.rules.values() for p in r["trigger_prototypes"])]
    for text in [i.get("params", "") for i in known.values()] + [x["expression"] for x in triggers]:
        for key in re.findall(r"/(streamscope\.[\w.]+(?:\[[^\]]*\])?)", text):
            some = re.escape(key).replace(re.escape(V), "[^\"]*").replace(r"\[\*", r"\[.*")
            if key not in known and not any(re.fullmatch(some, k) for k in known):
                raise SystemExit(f"generate.py: {t.name} has no item {key}")


def template(t, figures):
    board = dashboard(t, figures, t.key("alert.reporting"))
    check_patterns(t.cat, t)
    check_references(t)
    rules = [{k: v for k, v in {**r, "item_prototypes": list(r["item_prototypes"].values())}.items() if v} for r in t.rules.values()]
    return {"uuid": uuid_for(t.name), "template": t.name, "name": t.name,
            "description": f"One {t.replica} replica of Streamscope AI, read from its metrics address. Link it to one host for "
                           f"each replica, set {URL} on that host, and put the host in the group that {FLEET} names.",
            "groups": [{"name": GROUP}], "items": list(t.items.values()), "discovery_rules": rules,
            "tags": [{"tag": "class", "value": "application"}, {"tag": "target", "value": "streamscope"}],
            "macros": [{"macro": macro, "value": value, "description": text} for macro, value, text in (
                (FLEET, "Streamscope AI", "The host group that holds every replica of this installation, and no other."),
                (INTERVAL, "30s", "How often the metrics address is read. At most 1m."),
                (URL, "<SET METRICS URL>", "This replica's own metrics address, for example http://10.0.0.5:9464/metrics."))],
            "dashboards": [board]}


def build(data):
    cat = Catalog(data)
    gateway = Template(cat, "gateway", "Streamscope AI Gateway by HTTP", "Streamscope AI — Gateway", "gateway")
    admin = Template(cat, "admin", "Streamscope AI Control plane by HTTP", "Streamscope AI — Control plane", "admin API")
    templates = [template(gateway, figures_gateway(gateway)), template(admin, figures_admin(admin))]
    triggers = [x for t in (gateway, admin) for x in (*t.triggers, *(p for r in t.rules.values() for p in r["trigger_prototypes"]))]
    missing = sorted(set(ALERTS) - {x["tags"][0]["value"] for x in triggers})
    if missing:
        raise SystemExit(f"generate.py: Prometheus alerts with no trigger: {missing}")
    RULES.check_runbooks(x["url"] for x in triggers)
    return HEADER + emit({"zabbix_export": {
        "version": "7.0", "template_groups": [{"uuid": uuid_for("group", GROUP), "name": GROUP}],
        "templates": templates, "triggers": gateway.triggers + admin.triggers}}) + "\n"


def emit(v, indent=0):
    """YAML, every value a quoted string. A list's member with no list and no uuid, a widget's field say, takes one line."""
    pad, lines = " " * indent, []
    for k, x in v.items() if isinstance(v, dict) else ((None, x) for x in v):
        lead = f"{pad}-" if k is None else f"{pad}{k}:"
        if k is None and isinstance(x, dict) and "uuid" not in x and not any(isinstance(y, list) for y in x.values()):
            lines.append(f"{lead} {flow(x)}")
        elif isinstance(x, (dict, list)):
            body = emit(x, indent + 2)
            lines.append(f"{lead} {body.lstrip(' ')}" if k is None else f"{lead}\n{body}")
        else:
            lines.append(f"{lead} {flow(x)}")
    return "\n".join(lines)


def flow(x):
    if isinstance(x, dict):
        return "{" + ", ".join(f"{k}: {flow(v)}" for k, v in x.items()) + "}"
    return json.dumps(str(x), ensure_ascii=False)


HEADER = """\
# Zabbix 7.0 templates for Streamscope AI, generated from the metric catalog (metrics.json), the
# dashboard's panels (panels.py) and the Prometheus alerts by generate.py beside this file; do not
# edit by hand. README.md says how to import them.
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--catalog", type=pathlib.Path, default=DEFAULT_CATALOG)
    ap.add_argument("--check", action="store_true", help="exit 1 if the output differs from what would be written")
    a = ap.parse_args()
    text = build(json.loads(a.catalog.read_text(encoding="utf-8")))
    if not a.check:
        OUTPUT.write_text(text, encoding="utf-8")
    elif not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != text:
        print(f"generate.py: {OUTPUT} is stale; run python3 -I docs/monitoring/zabbix/generate.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
