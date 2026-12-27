#!/usr/bin/env python3
"""Zabbix templates for the services' Prometheus metrics, generated from the metric catalog.

Reads the published catalog (`docs/monitoring/metrics.json`) and writes `streamscope-templates.yaml`
beside this script: two Zabbix 7.0 templates, one per service (gateway, admin API), each meant for
one Zabbix host per replica. A template scrapes the replica's metrics address with one HTTP agent
item; every metric is a dependent item cut from that scrape by a Prometheus pattern, summed over the
label values a chart does not split by; a counter is stored as its rate. A histogram's buckets are
found by low-level discovery, and its percentiles are calculated items over them
(`bucket_percentile`). Each template carries a dashboard — an Essential page of status tiles coloured
by the limits their triggers share, then detail pages (the gateway's grouped by operator question,
GATEWAY_GROUPS) — charting what the Grafana and Kibana dashboards chart, and triggers for the alerts
the Prometheus rules raise (each tagged with the Prometheus alert it follows).

Every Prometheus pattern reads catalog families only, by their exposition names (a histogram through
its `_bucket` or `_count` series), with label values the catalog lists; a family the catalog lists
is charted on a dashboard page unless it carries `dashboard_omitted`; every alert of the Prometheus rules' Streamscope
groups has a trigger or a stated reason (the generator refuses to write otherwise). The output is
deterministic: an unchanged catalog regenerates byte-identical.

    python3 -I docs/monitoring/zabbix/generate.py [--catalog PATH] [--check]
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
DEFAULT_CATALOG = HERE.parent / "metrics.json"
OUTPUT = HERE / "streamscope-templates.yaml"
PROM_RULES = HERE.parent / "prometheus" / "rules.yaml"
GUIDE = ROOT / "docs/OPERATOR_GUIDE.md"
RUNBOOK = "https://github.com/norvexlabs/streamscopeai/blob/main/docs/OPERATOR_GUIDE.md#"
TEMPLATE_GROUP = "Templates/Applications"

SERVICES = {
    # service: (template, dashboard, key prefix)
    "proxy": ("Streamscope AI Gateway by HTTP", "Streamscope AI — Gateway", "streamscope.proxy"),
    "admin": ("Streamscope AI Control plane by HTTP", "Streamscope AI — Control plane", "streamscope.admin"),
}
URL_MACRO = "{$STREAMSCOPE.METRICS.URL}"
INTERVAL_MACRO = "{$STREAMSCOPE.METRICS.INTERVAL}"
WINDOW_MACRO = "{$STREAMSCOPE.PERCENTILE.WINDOW}"
FLEET_MACRO = "{$STREAMSCOPE.FLEET.GROUP}"
# How recent a calculated item's inputs must be. A share of two rates averages them over it (as the
# Prometheus rules read `rate(…[5m])`); a gauge is read at its last value, guarded to have one in
# it. Either way a calculated item goes unsupported once its inputs have no value in it: a replica
# that stops answering stops its calculated items instead of having its last values repeated (a
# timestamp's age growing for ever). The read interval must stay well under it.
RECENT = "5m"
# `bucket_percentile` answers -1 when no observation fell in its window (an idle replica). Stored as
# 0 instead: a value, never a discarded one — an item whose every value is discarded stays
# unsupported once an evaluation failed (an outage), until traffic returns.
ZERO_IF_NEGATIVE = {"type": "IN_RANGE", "parameters": ["0", ""], "error_handler": "CUSTOM_VALUE",
                    "error_handler_params": "0"}


def _prometheus_rules():
    """The Prometheus rules' generator, the one source of the objectives and alert limits."""
    spec = importlib.util.spec_from_file_location("prometheus_rules", HERE.parent / "prometheus" / "generate.py")
    module = importlib.util.module_from_spec(spec)
    saved = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # leave no bytecode cache in the published tree
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = saved
    return module


PROM = _prometheus_rules()
# The availability and overhead objectives, per replica here: the error budget is what the
# objective leaves (rounded: 1 - 0.999 is not 0.001 in binary). OVERHEAD_LE is one of the
# histogram's own bounds, spelled as it is rendered.
AVAILABILITY_BUDGET = round(1 - PROM.AVAILABILITY_OBJECTIVE, 9)
OVERHEAD_BUDGET = round(1 - PROM.OVERHEAD_OBJECTIVE, 9)
OVERHEAD_LE = PROM.OVERHEAD_LE
# (speed, factor, long window, short window, trigger priority): a critical burn is HIGH.
BURNS = [(name.lower(), factor, long_w, short_w, "HIGH" if severity == "critical" else "WARNING")
         for name, factor, long_w, short_w, severity, _ in PROM.BURNS]
# An error-budget tile reads the last TILE_WINDOW and turns red at TILE_BURN × the budget: the
# critical burn alert whose long window that is (the fast burn).
TILE_WINDOW, TILE_BURN = PROM.TILE_WINDOW, PROM.TILE_BURN
STALL_FACTOR = 3
# The limits the Essential tiles and the triggers share, read from the Prometheus rules. A tile
# turns red at a critical alert's limit; amber is an early sign below it. Literal numbers in the
# output, not user macros: Zabbix reads a widget threshold as a number only, and a host-level macro
# would then let a trigger move away from its tile.
OUTBOX_WARN, OUTBOX_CRIT = round(PROM.OUTBOX_NEAR * 100), round(PROM.OUTBOX_FULL * 100)  # % of the ceiling
CONFIG_AGE_CRIT = PROM.CONFIG_STALE_SECONDS  # seconds without a complete configuration sync
CONFIG_AGE_WARN = PROM.CONFIG_AGE_EARLY_SECONDS  # the Config age tile's early sign; no alert reads it
MEMORY_NEAR = round(PROM.MEMORY_NEAR * 100)  # % of the container's memory limit: warning
RESTARTS = PROM.RESTARTS_PER_HOUR            # process starts within an hour: warning
METRICS_ABSENT = PROM.ABSENT_FOR             # no exposition read for this long: the replica is not reporting
ABSENT_WORDS = PROM.ABSENT_WORDS             # the same, in words

# Colour by meaning, as on the Grafana and Kibana dashboards.
GOOD, INFO, WARN, ALERT, BAD, MUTED, ODD = "56A64B", "3274D9", "F2CC0C", "FF9830", "E02F44", "B9A888", "A352CC"
PALETTE = ["3274D9", "56A64B", "FF9830", "A352CC", "F2CC0C", "8AB8FF", "E02F44", "73BF69", "CA95E5", "FADE2A",
           "FFB357", "5794F2", "B877D9", "96D98D", "FF7383", "B9A888"]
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
              "latency_bound": "CA8EAE", "engine_queueing": ODD, "backing_off": BAD, "no_reading": "AA6556"},
    "transition": {"opened": BAD, "closed": GOOD, "trial_failed": ALERT},
    "decision": {"grew": GOOD, "stepped_down": WARN, "cut_preemption": ALERT, "cut_kv_full": BAD},
}
QUANTILE_COLOURS = {50: GOOD, 95: WARN, 99: BAD}

GRID = 72  # a Zabbix dashboard page is 72 columns wide

INTRO = ("Needs action now?", "Each tile turns red at a critical alert's limit; amber is an early sign below it. "
                                 "Details on the other pages.")
# The gateway's detail pages, one per operator question, and the five kinds "Failures by kind" sums
# (title, reasons, colour meaning): shared with the Grafana and Kibana dashboards, read from the
# Prometheus rules' generator. Every reason the catalog lists but `ok` is in exactly one kind.
GATEWAY_GROUPS = PROM.GATEWAY_GROUPS
FAILURE_KINDS = PROM.FAILURE_KINDS
MEANING_COLOURS = {"warn": WARN, "alert": ALERT, "odd": ODD, "bad": BAD, "muted": MUTED}


def uuid_for(*parts):
    """A stable version-4-shaped UUID (Zabbix's import requires one) for a template object."""
    h = bytearray(hashlib.sha256("\x00".join(parts).encode()).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    return h.hex()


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


# ── Dashboard widgets ────────────────────────────────────────────────────────


class Pattern(str):
    """An item-name pattern a graph data set matches (`*` a wildcard): the items a discovery rule makes."""


class Graph:
    def __init__(self, title, series, *, stack=False, bars=False, w=24, h=5, staircase=False, right=()):
        """`right`: the indexes of the series read on the right Y axis (a scale of their own)."""
        self.title, self.series, self.stack, self.bars, self.w, self.h = title, series, stack, bars, w, h
        self.staircase, self.right = staircase, set(right)


class Tile:
    """One item's last value. A status tile (thresholds given) is coloured by them alone, from `base`
    up, and its `limit` line says where the colours change; any other tile keeps the theme's colour."""

    def __init__(self, title, key, *, limit=None, base=None, thresholds=None, decimals=None, w=12, h=3):
        if bool(thresholds) != bool(base):
            raise SystemExit(f"generate.py: tile {title}: a status tile needs both a base colour and thresholds")
        self.title, self.key, self.limit, self.base, self.w, self.h = title, key, limit, base, w, h
        self.thresholds, self.decimals = thresholds or [], decimals


class Note:
    """A titled line of text across the page (an item value widget showing only its description).
    Its header stays shown: a hidden one pops up over the page tabs above it on hover."""

    def __init__(self, text, key, *, w=GRID, h=2):
        (self.title, self.text), self.key, self.w, self.h = text, key, w, h


class Row:
    """Starts a new row on the page."""
    w = h = 0


# Item names: the word a family's series are named by, per label it is split by (None: unsplit),
# where the family's own name reads poorly in a legend.
LABEL_WORDS = {
    ("streamscope_proxy_request_outcomes_total", None): "Requests ended",
    ("streamscope_proxy_request_outcomes_total", "class"): "Requests",
    ("streamscope_proxy_request_outcomes_total", "origin"): "Requests",
    ("streamscope_proxy_request_outcomes_total", "surface"): "Requests",
    ("streamscope_proxy_request_outcomes_total", "reason"): "Failed",
    ("streamscope_proxy_requests_total", None): "Requests received",
    ("streamscope_proxy_requests_total", "surface"): "Requests received",
    ("streamscope_proxy_outbox_bytes", None): "Outbox size",
    ("streamscope_proxy_outbox_max_bytes", None): "Outbox ceiling",
    ("streamscope_proxy_cache_bytes", None): "Cache size",
    ("streamscope_proxy_cache_max_bytes", None): "Cache ceiling",
    ("streamscope_proxy_cpu_seconds_total", None): "CPU cores",
    ("streamscope_admin_cpu_seconds_total", None): "CPU cores",
}
# Label values spelled for an operator, where the value itself is not plain English.
VALUE_WORDS = {
    ("origin", "none"): "OK", ("origin", "client"): "client error", ("origin", "upstream"): "provider error",
    ("origin", "gateway"): "gateway error",
}


def value_words(label, value):
    if value.startswith("{#"):
        return value
    words = VALUE_WORDS.get((label, value)) or value.replace("_", " ")
    return " ".join(Template.ACRONYMS.get(w, w) for w in words.split(" "))


def field(kind, name, value):
    return {"type": kind, "name": name, "value": value}


# ── Template builder ─────────────────────────────────────────────────────────


class Template:
    def __init__(self, cat, svc):
        self.cat, self.svc = cat, svc
        self.host, self.dashboard_name, self.prefix = SERVICES[svc]
        self.items = {}
        self.rules = {}
        self.triggers = []
        self.read = set()
        # What each item and data set reads, for the dashboard coverage check: a dependent item's
        # family, a calculated item's formula, a bucket stem's and a percentile name pattern's family.
        self.family_of, self.formula_of, self.stem_family, self.pattern_family = {}, {}, {}, {}
        self.proto_names = {}
        self.pattern_protos = {}  # a percentile name pattern: the prototype name it is to match
        self.shown_refs = []
        self.valuemaps = {}
        self.master = f"{self.prefix}.metrics"
        self.items[self.master] = {
            "uuid": uuid_for(self.host, self.master),
            "name": "Get metrics",
            "type": "HTTP_AGENT",
            "key": self.master,
            "delay": INTERVAL_MACRO,
            "history": "0",
            "value_type": "TEXT",
            "trends": "0",
            "description": "The replica's Prometheus exposition, from its metrics listener. Every other item is cut "
                           "from this one.",
            "timeout": "10s",
            "url": URL_MACRO,
            "tags": [{"tag": "component", "value": "raw"}],
        }

    # Prometheus selectors, held to the catalog.

    def selector(self, name, matchers=(), series_suffix=""):
        """`name<suffix>{label="value",…}`; each matcher is (label, op, value) with op one of =, !=, =~."""
        f = self.cat.fam(self.svc, name)
        if series_suffix and f["type"] != "histogram":
            raise SystemExit(f"generate.py: {name}{series_suffix}: {name} is not a histogram")
        if f.get("dashboard_omitted"):
            raise SystemExit(f"generate.py: {name} is marked dashboard_omitted but read")
        self.read.add(name)
        parts = []
        for label, op, value in matchers:
            if label == "le" and series_suffix == "_bucket":
                parts.append(f'{label}{op}"{value}"')
                continue
            known = self.cat.label_values(self.svc, name, label)
            for v in (value.split("|") if op == "=~" else [value]):
                if known and v not in known and not v.startswith("{#"):
                    raise SystemExit(f"generate.py: {name}{{{label}}} has no value {v}")
            parts.append(f'{label}{op}"{value}"')
        return f"{name}{series_suffix}" + ("{" + ",".join(parts) + "}" if parts else "")

    def short(self, name):
        return re.sub(r"_total$", "", re.sub(r"^streamscope_(proxy|admin)_", "", name))

    ACRONYMS = {"mcp": "MCP", "http": "HTTP", "db": "DB", "cpu": "CPU"}

    def pretty(self, name):
        words = re.sub(r"_(seconds|bytes)$", "", self.short(name)).split("_")
        s = " ".join(self.ACRONYMS.get(w, w) for w in words)
        return s[:1].upper() + s[1:]

    def series_name(self, name, matchers, suffix=""):
        """A short item name for a series: the family's word (or its label's, from LABEL_WORDS), then
        the matched values in plain words — `Failed: rate limit /s`. Item names are what a graph's
        legend shows after the host name, so they stay short; the key keeps the label names."""
        word = self.pretty(name)
        if len(matchers) == 1:
            word = LABEL_WORDS.get((name, matchers[0][0]), word)
        elif not matchers:
            word = LABEL_WORDS.get((name, None), word)
        parts = []
        for label, op, value in matchers:
            spelled = [value_words(label, v) for v in value.split("|")]
            text = " or ".join(spelled)
            parts.append(("not " if op == "!=" else "") + text)
        return word + (": " + ", ".join(parts) if parts else "") + suffix

    def fam(self, name):
        return self.cat.fam(self.svc, name)

    def on_use(self, name):
        return self.fam(name)["samples"] == "on_use"

    def item_units(self, name):
        f = self.fam(name)
        if name.endswith("_timestamp_seconds") or name == "process_start_time_seconds":
            return "unixtime"
        return {"seconds": "s", "bytes": "B"}.get(f["unit"], "")

    def add_item(self, key, item):
        if key in self.items:
            if {k: v for k, v in self.items[key].items() if k not in ("uuid", "key")} != item:
                raise SystemExit(f"generate.py: item {key} defined twice, differently")
            return key
        if any(i["name"] == item["name"] for i in self.items.values()):
            raise SystemExit(f"generate.py: two items named {item['name']!r}")
        item.update(uuid=uuid_for(self.host, key), key=key)
        self.items[key] = item
        return key

    def dependent(self, key, name, sel, *, family, function="sum", rate=False, units="", description="", category,
                  zero_when_absent=False, value_type="FLOAT", samples="every"):
        self.family_of[key] = family
        handler = ({"error_handler": "CUSTOM_VALUE", "error_handler_params": "0"} if zero_when_absent
                   else {"error_handler": "DISCARD_VALUE"})
        pre = [dict({"type": "PROMETHEUS_PATTERN",
                     "parameters": [sel, "label" if function == "label" else "function",
                                    "version" if function == "label" else function]}, **handler)]
        if rate:
            pre.append({"type": "CHANGE_PER_SECOND", "parameters": [""]})
        if function == "label":
            pre.append({"type": "DISCARD_UNCHANGED_HEARTBEAT", "parameters": ["1d"]})
        item = {"name": name, "type": "DEPENDENT", "delay": "0", "value_type": value_type}
        if value_type == "CHAR":
            item["trends"] = "0"
        if units:
            item["units"] = units
        item["description"] = description
        item["preprocessing"] = pre
        item["master_item"] = {"key": self.master}
        item["tags"] = [{"tag": "component", "value": category}]
        if samples != "every":
            # what the services render only when used or read: a series may stay absent for good
            item["tags"].append({"tag": "samples", "value": samples})
        return self.add_item(key, item)

    @staticmethod
    def params(matchers):
        if not matchers:
            return ""
        return "[" + ",".join(f'"{label}{op}{value}"' for label, op, value in matchers) + "]"

    def rate(self, name, *matchers, title=None, zero_when_absent=False):
        """A counter's per-second rate on this replica, summed over every label a matcher leaves free
        (`title` names it where the matched values make a poor name; `zero_when_absent` reads a
        family the replica does not render, as on a degraded boot, as 0)."""
        f = self.fam(name)
        if f["type"] != "counter":
            raise SystemExit(f"generate.py: {name} is not a counter")
        units = {"bytes": "Bps", "seconds": ""}.get(f["unit"], "/s")
        suffix = {"Bps": " B/s", "/s": " /s"}.get(units, "")
        return self.dependent(f"{self.prefix}.{self.short(name)}.rate{self.params(matchers)}",
                              (title + suffix) if title else self.series_name(name, matchers, suffix),
                              self.selector(name, matchers), family=name, rate=True, units=units, description=f["help"],
                              category=f["category"], zero_when_absent=zero_when_absent or self.on_use(name),
                              samples=f["samples"])

    def gauge(self, name, *matchers, zero_when_absent=False):
        """A gauge on this replica, summed over every label a matcher leaves free."""
        f = self.fam(name)
        if f["type"] != "gauge":
            raise SystemExit(f"generate.py: {name} is not a gauge")
        # a cgroup limit is left out where the cgroup sets none: read as 0, "no ceiling"
        zero_when_absent = zero_when_absent or (f["presence"] == "cgroup" and name.endswith("_limit_bytes"))
        return self.dependent(f"{self.prefix}.{self.short(name)}{self.params(matchers)}",
                              self.series_name(name, matchers), self.selector(name, matchers),
                              family=name, units=self.item_units(name), description=f["help"], category=f["category"],
                              samples=f["samples"], zero_when_absent=zero_when_absent)

    def version(self, name):
        f = self.fam(name)
        return self.dependent(f"{self.prefix}.version", "Running version", self.selector(name), family=name,
                              function="label",
                              description=f["help"] + " The version label of this replica's build.",
                              category=f["category"], value_type="CHAR")

    def hist_rate(self, name, series, *matchers):
        """A histogram's `_bucket` or `_count` series as a per-second rate (for an objective's share)."""
        f = self.fam(name)
        return self.dependent(f"{self.prefix}.{self.short(name)}{series}.rate{self.params(matchers)}",
                              f"{self.pretty(name)} {series[1:]}"
                              + "".join(f" {label} {value}" for label, _, value in matchers) + " /s",
                              self.selector(name, matchers, series), family=name, rate=True, units="/s",
                              description=f["help"],
                              category=f["category"], zero_when_absent=self.on_use(name))

    def calc(self, short, name, formula, *, units="", description="", category, valuemap=None):
        item = {"name": name, "type": "CALCULATED", "delay": INTERVAL_MACRO, "value_type": "FLOAT"}
        if units:
            item["units"] = units
        item["params"] = formula
        item["description"] = description
        if valuemap:
            item["valuemap"] = {"name": self.valuemap(*valuemap)}
        if formula.startswith("bucket_percentile("):
            item["preprocessing"] = [ZERO_IF_NEGATIVE]
        item["tags"] = [{"tag": "component", "value": category}]
        key = self.add_item(f"{self.prefix}.calc.{short}", item)
        self.formula_of[key] = formula
        return key

    @staticmethod
    def recent(key):
        """A rate input of a calculated item: its average over RECENT, none once it has no value there."""
        return f"avg(//{key},{RECENT})"

    @staticmethod
    def fresh(key):
        """A gauge input of a calculated item: its last value, an error (dividing by 0) once it has had
        no value for RECENT."""
        return f"(last(//{key})/(count(//{key},{RECENT})>0))"

    def share(self, short, name, num, den, *, description, category, gauges=False):
        """num / den as a percentage, 0 while den is 0: of two rates over RECENT, or of two gauges' last values."""
        read = self.fresh if gauges else self.recent
        n, d = read(num), read(den)
        return self.calc(short, name, f"100*{n}/({d}+({d}=0))", units="%",
                         description=description if gauges else f"{description} Over the last {RECENT}.",
                         category=category)

    def of_ceiling(self, short, name, used, ceiling, *, category):
        u, c = self.fresh(self.gauge(used)), self.fresh(self.gauge(ceiling))
        return self.calc(short, name, f"100*{u}*({c}>0)/({c}+({c}=0))", units="%",
                         description=f"{used} against {ceiling}; 0 while no ceiling is set.",
                         category=category)

    def age(self, short, name, ts_key, *, description, category):
        """The current time minus a timestamp gauge's last value, or minus the process start while the
        timestamp is older (0 until the event first happens in this process: read as the epoch it
        would chart decades)."""
        since = self.fresh(ts_key)
        if ts_key != self.gauge("process_start_time_seconds"):
            since = f"max({since},{self.fresh(self.gauge('process_start_time_seconds'))})"
        return self.calc(short, name, f"now()-{since}", units="s", description=description, category=category)

    def valuemap(self, name, mappings):
        if self.valuemaps.setdefault(name, mappings) != mappings:
            raise SystemExit(f"generate.py: value map {name} defined twice, differently")
        return name

    # Histograms.

    def bucket_rule(self, name, by=None):
        """A discovery rule finding the histogram's buckets (per value of `by`), and its bucket item
        prototype; returns the prototype key's stem, which `bucket_percentile` filters on."""
        f = self.fam(name)
        stem = f"{self.prefix}.{self.short(name)}.bucket" + (f"_by_{by}" if by else "")
        rule_key = f"{self.prefix}.{self.short(name)}.buckets" + (f"[{by}]" if by else "")
        if rule_key in self.rules:
            return stem
        self.stem_family[stem] = name
        series = self.selector(name, (), "_bucket")
        if by:
            proto_key = f'{stem}["{{#LE}}","{{#V}}"]'
            sel = self.selector(name, (("le", "=", "{#LE}"), (by, "=", "{#V}")), "_bucket")
            pname = f"{self.pretty(name)} bucket le {{#LE}}: {{#V}}"
            key_js = f's.labels.le + "\\u0000" + s.labels.{by}'
            row_js = f"{{le: s.labels.le, v: s.labels.{by}}}"
            paths = [{"lld_macro": "{#LE}", "path": "$.le"}, {"lld_macro": "{#V}", "path": "$.v"}]
        else:
            proto_key = f'{stem}["{{#LE}}"]'
            sel = self.selector(name, (("le", "=", "{#LE}"),), "_bucket")
            pname = f"{self.pretty(name)} bucket le {{#LE}}"
            key_js = "s.labels.le"
            row_js = "{le: s.labels.le}"
            paths = [{"lld_macro": "{#LE}", "path": "$.le"}]
        js = ("var seen = {}, rows = [];\n"
              "JSON.parse(value).forEach(function (s) {\n"
              f"    var k = {key_js};\n"
              f"    if (!seen[k]) {{ seen[k] = true; rows.push({row_js}); }}\n"
              "});\n"
              "return JSON.stringify(rows);")
        self.rules[rule_key] = {
            "uuid": uuid_for(self.host, rule_key),
            "name": f"{self.pretty(name)} buckets" + (f" by {by}" if by else ""),
            "type": "DEPENDENT",
            "key": rule_key,
            "delay": "0",
            "lifetime": "14d",
            "description": f"The buckets of {name} this replica renders"
                           + (f", one set per {by}" if by else "") + ", for its percentiles.",
            "item_prototypes": [{
                "uuid": uuid_for(self.host, proto_key),
                "name": pname,
                "type": "DEPENDENT",
                "key": proto_key,
                "delay": "0",
                "history": "1d",
                "value_type": "FLOAT",
                "trends": "0",
                "description": "Cumulative count of observations at or under the bound.",
                "preprocessing": [{"type": "PROMETHEUS_PATTERN", "parameters": [sel, "function", "sum"],
                                   "error_handler": "DISCARD_VALUE"}],
                "master_item": {"key": self.master},
                "tags": [{"tag": "component", "value": f["category"]}],
            }],
            "master_item": {"key": self.master},
            "lld_macro_paths": paths,
            "preprocessing": [{"type": "PROMETHEUS_TO_JSON", "parameters": [series]},
                              {"type": "JAVASCRIPT", "parameters": [js]}],
        }
        return stem

    def percentile_formula(self, stem, q, value=None, window=WINDOW_MACRO):
        filt = "[*]" if value is None else f'[*,"{value}"]'
        return f"bucket_percentile(//{stem}{filt},{window},{q})"

    def percentiles(self, name, qs=(50, 95, 99), *, by=None, value=None):
        """Static percentile items of a histogram whose every series is always rendered
        (or of its series for one value of `by`); returns {q: key}."""
        f = self.fam(name)
        if f["samples"] != "every":
            raise SystemExit(f"generate.py: {name} renders a series only once used: discover its percentiles")
        stem = self.bucket_rule(name, by)
        out = {}
        for q in qs:
            suffix = f'["{by}={value}"]' if by else ""
            out[q] = self.calc(f"{self.short(name)}.p{q}{suffix}",
                               f"{self.pretty(name)} p{q}" + (f": {value_words(by, value)}" if by else ""),
                               self.percentile_formula(stem, q, value), units="s",
                               description=f"The {q}th percentile over {WINDOW_MACRO}. {f['help']}",
                               category=f["category"])
        return out

    def discovered_percentiles(self, name, qs=(50, 95, 99), *, by=None):
        """Percentile item prototypes of a histogram that renders a series only once used: one set
        once any series exists (by=None), or one set per value of `by` seen; returns {q: name pattern}."""
        f = self.fam(name)
        stem = self.bucket_rule(name, by)
        rule_key = f"{self.prefix}.{self.short(name)}.scopes" + (f"[{by}]" if by else "")
        out = {}
        protos = []
        for q in qs:
            if by:
                key = f'{self.prefix}.calc.{self.short(name)}.p{q}["{by}={{#V}}"]'
                # the label stays in the name: two rules of one histogram split it by different labels
                pname = f"{self.pretty(name)} p{q} by {value_words('', by)}: {{#V}}"
                out[q] = Pattern(f"{self.pretty(name)} p{q} by {value_words('', by)}: *")
                formula = self.percentile_formula(stem, q, "{#V}")
            else:
                key = f'{self.prefix}.calc.{self.short(name)}.p{q}["{{#SCOPE}}"]'
                pname = f"{self.pretty(name)} p{q}"
                out[q] = Pattern(pname)
                formula = self.percentile_formula(stem, q)
            self.pattern_family[str(out[q])] = name
            self.pattern_protos[str(out[q])] = pname
            protos.append({"uuid": uuid_for(self.host, key), "name": pname, "type": "CALCULATED", "key": key,
                           "delay": INTERVAL_MACRO, "value_type": "FLOAT", "units": "s", "params": formula,
                           "description": f"The {q}th percentile over {WINDOW_MACRO}. {f['help']}",
                           "preprocessing": [ZERO_IF_NEGATIVE],
                           "tags": [{"tag": "component", "value": f["category"]}]})
        if rule_key in self.rules:
            made = self.proto_names[rule_key]
            if any(p["name"] not in made for p in protos):
                raise SystemExit(f"generate.py: {rule_key}: percentiles asked of a rule made without them")
        else:
            self.proto_names[rule_key] = {p["name"] for p in protos}
            if by:
                js = ("var seen = {}, rows = [];\n"
                      "JSON.parse(value).forEach(function (s) {\n"
                      f"    var v = s.labels.{by};\n"
                      "    if (!seen[v]) { seen[v] = true; rows.push({v: v}); }\n"
                      "});\nreturn JSON.stringify(rows);")
                paths = [{"lld_macro": "{#V}", "path": "$.v"}]
            else:
                js = 'return JSON.stringify(JSON.parse(value).length ? [{scope: "all"}] : []);'
                paths = [{"lld_macro": "{#SCOPE}", "path": "$.scope"}]
            self.rules[rule_key] = {
                "uuid": uuid_for(self.host, rule_key),
                "name": f"{self.pretty(name)} percentiles" + (f" by {by}" if by else ""),
                "type": "DEPENDENT",
                "key": rule_key,
                "delay": "0",
                "lifetime": "14d",
                "description": f"{name} renders a series only once used: its percentiles"
                               + (f" per {by}" if by else "") + " are made once one exists.",
                "item_prototypes": protos,
                "master_item": {"key": self.master},
                "lld_macro_paths": paths,
                "preprocessing": [{"type": "PROMETHEUS_TO_JSON", "parameters": [self.selector(name, (), "_count")]},
                                  {"type": "JAVASCRIPT", "parameters": [js]}],
            }
        return out

    # Triggers.

    def ref(self, key):
        return f"/{self.host}/{key}"

    def trigger(self, alert, name, expression, *, priority, anchor, description, scope="availability"):
        """`scope` is Zabbix's standard trigger scope tag: availability, performance, capacity or security."""
        self.triggers.append({
            "uuid": uuid_for(self.host, "trigger", name),
            "expression": expression,
            "name": f"Streamscope: {name}",
            "priority": priority,
            "description": description,
            "url": RUNBOOK + anchor,
            "tags": [{"tag": "alert", "value": alert}, {"tag": "scope", "value": scope}],
        })


# ── Recipes (each returns a widget) ──────────────────────────────────────────


def colour_of(label, value, i):
    return VALUE_COLOURS.get(label, {}).get(value) or PALETTE[i % len(PALETTE)]


def rates_by(t, title, name, label, *, values=None, extra=(), bars=False, stack=True, w=24, h=5):
    vals = values or t.cat.label_values(t.svc, name, label)
    series = [(t.rate(name, (label, "=", v), *extra), colour_of(label, v, i)) for i, v in enumerate(vals)]
    return Graph(title, series, stack=stack and not bars, bars=bars, w=w, h=h)


def gauges_by(t, title, name, label, *, stack=False, staircase=False, w=24, h=5):
    vals = t.cat.label_values(t.svc, name, label)
    series = [(t.gauge(name, (label, "=", v)), colour_of(label, v, i)) for i, v in enumerate(vals)]
    return Graph(title, series, stack=stack, staircase=staircase, w=w, h=h)


def one(t, title, key, colour=INFO, *, bars=False, w=24, h=5):
    return Graph(title, [(key, colour)], bars=bars, w=w, h=h)


def quantiles(title, keys, w=24, h=5):
    return Graph(title, [(k, QUANTILE_COLOURS[q]) for q, k in keys.items()], w=w, h=h)


OUTCOMES = "streamscope_proxy_request_outcomes_total"
ORIGINS = ["gateway", "upstream", "client"]


def origin_shares(t):
    total = t.rate(OUTCOMES)
    return {o: t.share(f"failure_share[{o}]", f"Failure share: {o}", t.rate(OUTCOMES, ("origin", "=", o)), total,
                       description=f"Share of finished requests that failed by the {o}'s doing.",
                       category="request_lifecycle") for o in ORIGINS}


def process_widgets(t, prefix):
    cpu, ws, lim = f"{prefix}_cpu_seconds_total", f"{prefix}_memory_working_set_bytes", f"{prefix}_memory_limit_bytes"
    start = t.gauge("process_start_time_seconds")
    mem = t.of_ceiling("memory_share", "Memory of limit", ws, lim, category="process")
    restarts = t.calc("restarts", "Process starts in the last hour", f"changecount(//{start},1h)",
                      description="How often process_start_time_seconds changed in the last hour.", category="process")
    uptime = t.age("uptime", "Uptime", start, description="The current time minus process_start_time_seconds.",
                   category="process")
    version = t.version(f"{prefix}_build_info")
    return [
        Tile("Running version", version, w=12),
        Tile("Uptime", uptime, w=12),
        Tile("Restarts (1h)", restarts, limit=f"amber at {RESTARTS} (warning alert)", base=GOOD,
             thresholds=[(RESTARTS, WARN)],
             decimals=0, w=12),
        Tile("Memory of limit", mem, limit=f"amber at {MEMORY_NEAR} % (warning alert)", base=GOOD,
             thresholds=[(MEMORY_NEAR, WARN)], w=12),
        Graph("CPU (cores)", [(t.rate(cpu), INFO)]),
        Graph("Memory of limit", [(mem, ALERT)]),
        Graph("Memory working set", [(t.gauge(ws), INFO), (t.gauge(lim), BAD)]),
    ]


def proxy_sections(t):
    P = t.svc
    sec = {}
    dur, ups = "streamscope_proxy_request_duration_seconds", "streamscope_proxy_upstream_duration_seconds"
    ttft, tok = "streamscope_proxy_time_to_first_token_seconds", "streamscope_proxy_tokens_total"
    ovh, mcp_op = "streamscope_proxy_overhead_seconds", "streamscope_proxy_mcp_operation_duration_seconds"
    shares = origin_shares(t)
    reasons = [r for r in t.cat.label_values(P, OUTCOMES, "reason") if r != "ok"]
    ttft_q = t.discovered_percentiles(ttft)
    sec["request_lifecycle"] = [
        rates_by(t, "Requests by status class", OUTCOMES, "class"),
        rates_by(t, "Failed requests by origin", OUTCOMES, "origin", values=ORIGINS, bars=True),
        Graph("Failure share by origin", [(shares[o], VALUE_COLOURS["origin"][o]) for o in ORIGINS]),
        failure_kinds(t, reasons),
        rates_by(t, "Why requests failed", OUTCOMES, "reason", values=reasons, bars=True, w=48, h=6),
        rates_by(t, "Requests by surface", OUTCOMES, "surface", h=6),
        one(t, "Requests received", t.rate("streamscope_proxy_requests_total")),
        quantiles("Gateway overhead", t.percentiles(ovh)),
        quantiles("Guardrail check", t.discovered_percentiles("streamscope_proxy_guardrail_scan_seconds")),
        quantiles("Request duration (arrival to last byte)", t.discovered_percentiles(dur)),
        Graph("Request duration p95 by surface", [(t.discovered_percentiles(dur, (95,), by="surface")[95], INFO)]),
        Graph("Upstream duration p95 by provider", [(t.discovered_percentiles(ups, (95,), by="provider")[95], INFO)]),
        quantiles("Time to first token", ttft_q),
        Graph("Time to first token p95 by provider", [(t.discovered_percentiles(ttft, (95,), by="provider")[95], ODD)]),
        one(t, "Active streams", t.gauge("streamscope_proxy_active_streams")),
        rates_by(t, "Client HTTP protocol", "streamscope_proxy_http_requests_total", "proto"),
        one(t, "Request memory held (of budget)",
            t.of_ceiling("request_memory_share", "Request memory of budget",
                         "streamscope_proxy_request_memory_held_bytes", "streamscope_proxy_request_memory_limit_bytes",
                         category="request_lifecycle"), ALERT),
        rates_by(t, "Requests refused for memory", "streamscope_proxy_request_memory_refusals_total", "reason",
                 bars=True),
        rates_by(t, "Vendor side-channel calls by outcome", "streamscope_proxy_vendor_channel_requests_total",
                 "outcome", bars=True),
        rates_by(t, "Tokens by type", tok, "token_type", w=36),
        rates_by(t, "Tokens by provider", tok, "provider", w=36),
    ]
    wait = "streamscope_proxy_dispatch_wait_seconds"
    sec["dispatch_gate"] = [
        one(t, "Held now (queue depth)", t.gauge("streamscope_proxy_dispatch_queue_depth")),
        one(t, "In flight at gated endpoints", t.gauge("streamscope_proxy_dispatch_in_flight")),
        one(t, "Requests held", t.rate("streamscope_proxy_dispatch_held_total")),
        one(t, "Over their limit, sent on spare capacity", t.rate("streamscope_proxy_dispatch_over_limit_total")),
        rates_by(t, "Refusals by reason", "streamscope_proxy_dispatch_refused_total", "reason", bars=True),
        quantiles("Time at the gate, dispatched", t.percentiles(wait, by="outcome", value="dispatched")),
        quantiles("Time at the gate, refused", t.percentiles(wait, by="outcome", value="refused")),
    ]
    sec["engine_readings"] = [
        rates_by(t, "Engine reads by result", "streamscope_proxy_engine_reads_total", "result", w=36),
        one(t, "Quiet endpoints", t.gauge("streamscope_proxy_engine_quiet_endpoints"), w=36),
    ]
    sec["adaptive_concurrency"] = [
        gauges_by(t, "Learned windows by state", "streamscope_proxy_adaptive_windows", "state", stack=True, w=36),
        rates_by(t, "Window decisions", "streamscope_proxy_adaptive_decisions_total", "decision", bars=True, w=36),
    ]
    sec["upstream_health"] = [
        gauges_by(t, "Breakers out of rotation", "streamscope_proxy_upstream_breakers", "state", stack=True, w=36),
        rates_by(t, "Breaker transitions", "streamscope_proxy_upstream_breaker_transitions_total", "transition",
                 bars=True, w=36),
    ]
    lk = "streamscope_proxy_cache_lookups_total"
    hit = t.share("cache_hit_ratio", "Cache hit ratio", t.rate(lk, ("outcome", "=", "hit")), t.rate(lk),
                  description="Share of the requests under a cache policy that were served from the cache.",
                  category="response_cache")
    sec["response_cache"] = [
        rates_by(t, "Lookups by outcome", lk, "outcome"),
        one(t, "Hit ratio", hit, GOOD),
        one(t, "Occupancy (of ceiling)",
            t.of_ceiling("cache_share", "Cache occupancy of ceiling", "streamscope_proxy_cache_bytes",
                         "streamscope_proxy_cache_max_bytes", category="response_cache"), ALERT),
        one(t, "Entries", t.gauge("streamscope_proxy_cache_entries")),
        Graph("Stores, evictions, expiries", [(t.rate("streamscope_proxy_cache_stores_total"), GOOD),
                                              (t.rate("streamscope_proxy_cache_evictions_total"), BAD),
                                              (t.rate("streamscope_proxy_cache_expired_total"), MUTED)]),
        Graph("Semantic index", [(t.gauge("streamscope_proxy_cache_semantic_vectors"), INFO),
                                 (t.gauge("streamscope_proxy_cache_semantic_buckets"), ODD)]),
    ]
    sec["session_detector"] = [
        one(t, "Held", t.gauge("streamscope_proxy_session_detector_held_bytes"), w=18),
        one(t, "Turns", t.gauge("streamscope_proxy_session_detector_turns"), w=18),
        one(t, "Users", t.gauge("streamscope_proxy_session_detector_users"), w=18),
        one(t, "Users evicted at the limit", t.rate("streamscope_proxy_session_detector_evicted_users_total"),
            BAD, w=18),
    ]
    sec["usage_counters"] = [
        gauges_by(t, "Counters held by map", "streamscope_proxy_usage_counters", "map", w=72, h=6),
    ]
    ev, dr, hd = ("streamscope_proxy_outbox_evicted_records_total", "streamscope_proxy_audit_dropped_records_total",
                  "streamscope_proxy_audit_held_requests_total")
    outbox = t.of_ceiling("outbox_share", "Audit outbox of ceiling", "streamscope_proxy_outbox_bytes",
                          "streamscope_proxy_outbox_max_bytes", category="audit_pipeline")
    sec["audit_pipeline"] = [
        one(t, "Records waiting in the outbox", t.gauge("streamscope_proxy_pending_audit_records")),
        one(t, "Outbox size (of ceiling)", outbox, ALERT),
        Graph("Outbox bytes", [(t.gauge("streamscope_proxy_outbox_bytes"), INFO),
                               (t.gauge("streamscope_proxy_outbox_max_bytes"), BAD)]),
        Graph("Audit records lost or held", [(t.rate(ev), BAD), (t.rate(dr), ALERT), (t.rate(hd), WARN)], bars=True),
        Graph("Shipped to the control plane", [(t.rate("streamscope_proxy_outbox_shipped_records_total"), GOOD),
                                               (t.rate("streamscope_proxy_content_bodies_shipped_total"), INFO)]),
        one(t, "Content bytes shipped", t.rate("streamscope_proxy_content_shipped_bytes_total")),
        one(t, "Known bodies", t.gauge("streamscope_proxy_known_bodies")),
        rates_by(t, "Known-body lookups", "streamscope_proxy_known_body_lookups_total", "result"),
        one(t, "Known bodies removed", t.rate("streamscope_proxy_known_bodies_removed_total")),
    ]
    sync = sync_age(t)
    sec["config_sync"] = [
        one(t, "Time since the last complete sync", sync, ALERT),
        one(t, "Configuration bodies refused", t.rate("streamscope_proxy_config_refused_bodies_total"), BAD),
        one(t, "Settings waiting for a restart", t.gauge("streamscope_proxy_config_restart_pending"), WARN),
    ]
    mcp_names = ["mcp_sessions", "mcp_upstream_sessions", "mcp_upstream_handshakes", "mcp_upstream_listeners",
                 "mcp_upstream_eras"]
    sec["mcp_gateway"] = [
        Graph("Sessions and upstream connections",
              [(t.gauge(f"streamscope_proxy_{n}"), PALETTE[i]) for i, n in enumerate(mcp_names)]),
        rates_by(t, "Entries refused at the cap", "streamscope_proxy_mcp_session_cap_drops_total", "map", bars=True),
        rates_by(t, "Notification streams ended", "streamscope_proxy_mcp_listener_reconnects_total", "result",
                 bars=True),
        one(t, "Places taken by programs",
            t.of_ceiling("mcp_program_places_share", "Places taken by programs",
                         "streamscope_proxy_mcp_programs_running", "streamscope_proxy_mcp_program_places",
                         category="mcp_gateway"), ALERT),
        one(t, "Program memory of budget",
            t.of_ceiling("mcp_program_memory_share", "Program memory of budget",
                         "streamscope_proxy_mcp_program_memory_held_bytes", "streamscope_proxy_mcp_program_memory_limit_bytes",
                         category="mcp_gateway"), ALERT),
        rates_by(t, "Programs run for models, by how they ended", "streamscope_proxy_mcp_programs_total", "result",
                 bars=True),
        one(t, "Tool calls made by programs", t.rate("streamscope_proxy_mcp_program_calls_total")),
        quantiles("MCP operation duration", t.discovered_percentiles(mcp_op)),
        Graph("MCP operation p95 by method", [(t.discovered_percentiles(mcp_op, (95,), by="mcp_method")[95], INFO)]),
        Graph("MCP operation p95 by how it ended",
              [(t.discovered_percentiles(mcp_op, (95,), by="error_type")[95], ODD)]),
    ]
    web_ops = "streamscope_proxy_web_operations_total"
    failed = [r for r in t.cat.label_values(P, web_ops, "result") if r != "ok"]
    sec["web_tools"] = [
        one(t, "Fetch memory held (of budget)",
            t.of_ceiling("web_fetch_memory_share", "Web fetch memory of budget",
                         "streamscope_proxy_web_fetch_memory_held_bytes", "streamscope_proxy_web_fetch_memory_limit_bytes",
                         category="web_tools"), ALERT),
        rates_by(t, "Fetches refused for memory", "streamscope_proxy_web_fetch_memory_refusals_total", "reason",
                 bars=True),
        one(t, "Pages waiting for extraction", t.gauge("streamscope_proxy_web_extractions_queued")),
        rates_by(t, "Searches and fetches", web_ops, "operation", w=24),
        rates_by(t, "Searches and fetches that failed, by result", web_ops, "result", values=failed, bars=True, w=48),
    ]
    sec["process"] = process_widgets(t, "streamscope_proxy")
    return sec


def sync_age(t):
    sync = t.gauge("streamscope_proxy_config_synced_timestamp_seconds")
    return t.age("config_sync_age", "Time without a complete configuration sync", sync,
                 description="The current time minus the last time the gateway was told it holds everything the "
                             "control plane has for it, or minus the process start while it has not been since.",
                 category="config_sync")


def failure_kinds(t, reasons):
    """Failed requests in the five FAILURE_KINDS; refuses a catalog reason in no kind, or in two."""
    placed = [r for _, rs, _ in FAILURE_KINDS for r in rs]
    missing = sorted(set(reasons) - set(placed))
    twice = sorted({r for r in placed if placed.count(r) > 1})
    if missing or twice or "ok" in placed:
        raise SystemExit(f"generate.py: failure reasons in no kind: {missing}; in two: {twice}"
                         + ("; ok is not a failure" if "ok" in placed else ""))
    unknown = sorted({m for _, _, m in FAILURE_KINDS} - set(MEANING_COLOURS))
    if unknown:
        raise SystemExit(f"generate.py: failure kinds with a colour meaning this palette lacks: {unknown}")
    return Graph("Failures by kind", [(t.rate(OUTCOMES, ("reason", "=~", "|".join(rs)), title=f"Failed: {kind}"),
                                       MEANING_COLOURS[meaning]) for kind, rs, meaning in FAILURE_KINDS],
                 bars=True, w=24, h=6)


def server_errors_we_cause(t):
    """The availability objective's errors: server errors the gateway itself caused."""
    return t.rate(OUTCOMES, ("origin", "=", "gateway"), ("class", "=", "5xx"), title="Server errors we cause")


def overhead_slow(t):
    """(requests over OVERHEAD_LE of overhead per second, every request per second), for the overhead objective."""
    ovh = "streamscope_proxy_overhead_seconds"
    fast = t.hist_rate(ovh, "_bucket", ("le", "=", OVERHEAD_LE))
    count = t.hist_rate(ovh, "_count")
    slow = t.calc("overhead_slow_rate", f"Requests over {float(OVERHEAD_LE) * 1000:g} ms of overhead /s",
                  f"(last(//{count})-last(//{fast}))/(count(//{count},{RECENT})>0)", units="/s",
                  description=f"Requests that spent more than {OVERHEAD_LE} s in the gateway itself (provider time "
                              "excluded), for the overhead objective.", category="request_lifecycle")
    return slow, count


def window_share(t, short, name, num, den, *, description, category):
    """100 × num / den, each a rate averaged over TILE_WINDOW; none once den has had no value for RECENT."""
    n, d = f"avg(//{num},{TILE_WINDOW})", f"avg(//{den},{TILE_WINDOW})"
    return t.calc(short, name, f"100*{n}/({d}+({d}=0))/(count(//{den},{RECENT})>0)", units="%",
                  description=f"{description} Over the last {PROM.duration_words(TILE_WINDOW)}.", category=category)


def reporting(t, prefix):
    """1 while the replica's exposition has been read in the last METRICS_ABSENT, else 0."""
    info = t.gauge(prefix + "_build_info")
    return t.calc("reporting", "Metrics arriving", f"count(//{info},{METRICS_ABSENT})>0",
                  description=f"1 while this replica's metrics have been read in the last {ABSENT_WORDS}, else 0.",
                  category="process",
                  valuemap=("Streamscope yes or no", [("0", "No"), ("1", "Yes")]))


def proxy_essential(t):
    """The gateway's Essential page: the status tiles of the alerts that page, and two context graphs."""
    info = t.gauge("streamscope_proxy_build_info")
    total = t.rate(OUTCOMES)
    errors = window_share(t, "server_error_share_1h", f"Server errors we cause ({TILE_WINDOW})", server_errors_we_cause(t), total,
                          description="Share of finished requests that were server errors the gateway itself caused.",
                          category="request_lifecycle")
    slow, count = overhead_slow(t)
    slowed = window_share(t, "overhead_slow_share_1h", f"Requests slowed by the gateway ({TILE_WINDOW})", slow, count,
                          description=f"Share of requests that spent more than {OVERHEAD_LE} s in the gateway itself.",
                          category="request_lifecycle")
    ev, dr = "streamscope_proxy_outbox_evicted_records_total", "streamscope_proxy_audit_dropped_records_total"
    lost = t.calc("audit_lost_10m", "Audit records lost in the last 10 minutes",
                  f"600*(avg(//{t.rate(ev)},10m)+avg(//{t.rate(dr)},10m))/(count(//{t.rate(ev)},{RECENT})>0)",
                  description="Audit records evicted at the buffer ceiling or dropped, over the last 10 minutes (the "
                              "window of the audit-records-lost trigger).",
                  category="audit_pipeline")
    outbox = t.of_ceiling("outbox_share", "Audit outbox of ceiling", "streamscope_proxy_outbox_bytes",
                          "streamscope_proxy_outbox_max_bytes", category="audit_pipeline")
    avail, over = AVAILABILITY_BUDGET * 100, OVERHEAD_BUDGET * 100
    tiles = [
        Note(INTRO, info),
        Row(),
        Tile("Metrics arriving", reporting(t, "streamscope_proxy"),
             # one replica of several going quiet warns: the fleet-wide absence is what pages
             limit=f"amber after {ABSENT_WORDS} silent", base=WARN, thresholds=[(1, GOOD)], decimals=0),
        Tile(f"Server errors we cause ({TILE_WINDOW})", errors,
             limit=f"budget {avail:g} % · red at {TILE_BURN:g}× (fast burn)",
             base=GOOD, thresholds=[(avail, WARN), (round(avail * TILE_BURN, 9), BAD)], decimals=2),
        Tile(f"Slowed by the gateway ({TILE_WINDOW})", slowed,
             limit=f"budget {over:g} % · red at {TILE_BURN:g}× (fast burn)",
             base=GOOD, thresholds=[(over, WARN), (round(over * TILE_BURN, 9), BAD)], decimals=2),
        Tile("Audit records lost (10m)", lost, limit="red above 0", base=GOOD, thresholds=[(0.5, BAD)], decimals=0),
        Tile("Audit buffer", outbox, limit=f"amber at {OUTBOX_WARN} % · red at {OUTBOX_CRIT} %", base=GOOD,
             thresholds=[(OUTBOX_WARN, WARN), (OUTBOX_CRIT, BAD)], decimals=1),
        Tile("Config age", sync_age(t), limit=f"amber at {CONFIG_AGE_WARN // 60} min · red at {CONFIG_AGE_CRIT // 60} min",
             base=GOOD, thresholds=[(CONFIG_AGE_WARN, WARN), (CONFIG_AGE_CRIT, BAD)], decimals=0),
    ]
    results = [("none", GOOD), ("client", WARN), ("upstream", ALERT), ("gateway", BAD)]
    ovh = t.percentiles("streamscope_proxy_overhead_seconds")
    ttft = t.discovered_percentiles("streamscope_proxy_time_to_first_token_seconds")
    charts = [
        Graph("Requests by result", [(t.rate(OUTCOMES, ("origin", "=", o)), c) for o, c in results], stack=True, w=36),
        # overhead in milliseconds, time to first token in seconds: each on an axis of its own
        Graph("Latency: overhead p99 (left), time to first token p95 (right)", [(ovh[99], BAD), (ttft[95], WARN)],
              w=36, right=(1,)),
    ]
    return tiles + charts


AUTH = "streamscope_admin_auth_attempts_total"
ACQ = "streamscope_admin_db_pool_acquire_seconds"
LOCK_ACQ = "streamscope_admin_leader_acquisitions_total"
RELEASE = "streamscope_admin_leader_last_release_timestamp_seconds"


def pool_in_use(t):
    o, i, m = (t.gauge("streamscope_admin_db_pool_connections"), t.gauge("streamscope_admin_db_pool_idle_connections"),
               t.gauge("streamscope_admin_db_pool_max_connections"))
    return t.calc("db_pool_in_use", "Database pool in use (of ceiling)",
                  f"100*({t.fresh(o)}-{t.fresh(i)})/({t.fresh(m)}+({t.fresh(m)}=0))", units="%",
                  description="Connections checked out of the pool (open minus idle) against its ceiling.",
                  category="database")


def worker_ages(t):
    out = {}
    for lock in t.cat.label_values(t.svc, RELEASE, "lock"):
        rel = t.gauge(RELEASE, ("lock", "=", lock))
        out[lock] = t.age(f'worker_age["{lock}"]', f"Time since worker {lock} last released its lock", rel,
                          description="The current time minus this replica's last release of the worker's lock after "
                                      "a run, or minus the process start while it has not run it since. It climbs "
                                      "until the worker's next run here.",
                          category="leader_workers")
    return out


def admin_sections(t):
    A = t.svc
    sec = {}
    degraded = t.gauge("streamscope_admin_degraded")
    refused_by_method = [(t.rate(AUTH, ("method", "=", m), ("result", "=~", "refused|rate_limited")), PALETTE[i])
                         for i, m in enumerate(t.cat.label_values(A, AUTH, "method"))]
    sec["admin_http"] = [
        Tile("Degraded boot", degraded, limit="red at 1", base=GOOD, thresholds=[(1, BAD)], decimals=0),
        Graph("Degraded boot", [(degraded, BAD)], w=12, staircase=True),
        rates_by(t, "Responses by status class", "streamscope_admin_http_responses_total", "class", w=48),
        quantiles("Response time", t.percentiles("streamscope_admin_http_request_duration_seconds"), w=36),
        rates_by(t, "Sign-in attempts by result", AUTH, "result", bars=True, w=36),
        Graph("Sign-in attempts refused, by method", refused_by_method, bars=True, w=72),
    ]
    sec["database"] = [
        one(t, "Pool in use (of ceiling)", pool_in_use(t), ALERT),
        Graph("Pool connections", [(t.gauge("streamscope_admin_db_pool_connections"), INFO),
                                   (t.gauge("streamscope_admin_db_pool_idle_connections"), GOOD),
                                   (t.gauge("streamscope_admin_db_pool_max_connections"), BAD)]),
        rates_by(t, "Connection waits that timed out", "streamscope_admin_db_pool_acquire_timeouts_total", "pool",
                 bars=True),
        rates_by(t, "Audit rows lost", "streamscope_admin_audit_rows_lost_total", "trail", bars=True),
        quantiles("Connection wait, tenant pool", t.percentiles(ACQ, by="pool", value="tenant"), w=36),
        quantiles("Connection wait, global pool", t.percentiles(ACQ, by="pool", value="global"), w=36),
    ]
    sec["edge_fleet"] = [
        gauges_by(t, "Gateway replicas live and synced", "streamscope_admin_edge_instances", "state"),
        rates_by(t, "Ingest shares by outcome", "streamscope_admin_edge_ingest_shares_total", "outcome"),
        quantiles("Ingest duration", t.percentiles("streamscope_admin_edge_ingest_duration_seconds")),
    ]
    locks = t.cat.label_values(A, LOCK_ACQ, "lock")
    ages = worker_ages(t)
    sec["leader_workers"] = [
        Graph("Worker runs started here", [(t.rate(LOCK_ACQ, ("lock", "=", lk), ("result", "=", "won")), PALETTE[i])
                                           for i, lk in enumerate(locks)], bars=True, w=36, h=6),
        Graph("Time since each worker last released its lock here", [(ages[lk], PALETTE[i]) for i, lk in enumerate(locks)],
              w=36, h=6),
        Graph("Each worker's wait between runs (0: no cadence)",
              [(t.gauge("streamscope_admin_worker_interval_seconds", ("lock", "=", lk), zero_when_absent=True),
                PALETTE[i]) for i, lk in enumerate(locks)], h=6),
        gauges_by(t, "Running now (lock held)", "streamscope_admin_leader_held", "lock", staircase=True, h=6),
        rates_by(t, "Lock attempts by result", LOCK_ACQ, "result", bars=True, h=6),
        one(t, "Analysis agent backlog", t.gauge("streamscope_admin_agent_backlog_sessions"), w=18),
        one(t, "Oldest activity the agent has yet to read", t.gauge("streamscope_admin_agent_backlog_oldest_seconds"),
            ALERT, w=18),
        rates_by(t, "Calls to the LLM of the experts by result", "streamscope_admin_agent_calls_total", "result", bars=True, w=18),
        rates_by(t, "Notifications dispatched", "streamscope_admin_notifications_dispatched_total", "result",
                 bars=True, w=18),
        rates_by(t, "Sessions sent to destinations", "streamscope_admin_export_deliveries_total", "result",
                 bars=True, w=18),
    ]
    sec["process"] = process_widgets(t, "streamscope_admin")
    return sec


def admin_essential(t):
    """The control plane's Essential page: the status tiles of the alerts that page."""
    degraded = t.gauge("streamscope_admin_degraded")
    state = t.calc("control_plane_state", "Control plane state",
                   f"2*(count(//{degraded},{METRICS_ABSENT})=0)"
                   f"+(count(//{degraded},2m)>0 and count(//{degraded},2m,\"eq\",\"1\")=count(//{degraded},2m))",
                   description=f"0 when the replica serves, 1 when it booted degraded (for 2 minutes), 2 when no "
                               f"metrics were read from it for {ABSENT_WORDS}.", category="admin_http",
                   valuemap=("Streamscope control plane state", [("0", "OK"), ("1", "Degraded"), ("2", "No metrics")]))
    # rendered only on a normal boot: a degraded replica reads 0 here, not an unsupported tile
    timeouts = t.rate("streamscope_admin_db_pool_acquire_timeouts_total", zero_when_absent=True)
    waits = t.calc("db_waits_timed_out_10m", "Database waits timed out (10m)",
                   f"600*avg(//{timeouts},10m)/(count(//{timeouts},{RECENT})>0)",
                   description="Requests that gave up waiting for a database connection, over the last 10 minutes.",
                   category="database")
    return [
        Note(INTRO, t.gauge("streamscope_admin_build_info")),
        Row(),
        # 1 Degraded is critical (red); 2 No metrics is this replica alone going quiet (amber): the
        # fleet-wide absence is what pages
        Tile("Control plane", state, limit=f"red when degraded · amber after {ABSENT_WORDS} without metrics",
             base=GOOD, thresholds=[(1, BAD), (2, WARN)], decimals=0, w=24),
        # its trigger is a warning: amber, never red
        Tile("Database waits timed out (10m)", waits, limit="amber above 0", base=GOOD, thresholds=[(0.5, WARN)],
             decimals=0, w=24),
        Tile("Gateways not in sync", gateways_behind(t), limit="live gateways without the current configuration · "
             "amber above 0", base=GOOD, thresholds=[(1, WARN)], decimals=0, w=24),
    ]


def gateways_behind(t):
    inst = "streamscope_admin_edge_instances"
    live, synced = t.gauge(inst, ("state", "=", "live")), t.gauge(inst, ("state", "=", "synced"))
    return t.calc("gateways_not_synced", "Live gateways not holding the current configuration",
                  f"{t.fresh(live)}-{t.fresh(synced)}",
                  description="Live gateway replicas that do not hold the current configuration.",
                  category="edge_fleet")


# ── Triggers ────────────────────────────────────────────────────────────────


# A burn window this long is read from the hourly trends, up to the last full hour: from raw
# history, every gateway's value cache would hold days of 30-second values per item. Spelled in
# hours: Zabbix refuses a period in a larger unit than the `now/h` it is shifted to.
TREND_WINDOWS = {"6h": "6h", "3d": "72h"}


def window_text(window):
    return f"{window} (up to the last full hour)" if window in TREND_WINDOWS else window


def ratio_over(t, num, den, window):
    """num / den over the window. Over a trend window it is guarded: trendavg fails ("not enough
    data") until an item has its first hourly trend, so the ratio is preceded by `trendcount(…)>0 and`
    for both items — `0 and <unknown>` is 0, so a host too new to have trends evaluates OK instead
    of in error, and from its first trend on the expression is the unguarded one."""
    def mean(key):
        if window in TREND_WINDOWS:
            return f"trendavg({t.ref(key)},{TREND_WINDOWS[window]}:now/h)"
        return f"avg({t.ref(key)},{window})"
    ratio = f"{mean(num)}/({mean(den)}+({mean(den)}=0))"
    if window not in TREND_WINDOWS:
        return ratio
    guard = " and ".join(f"trendcount({t.ref(k)},{TREND_WINDOWS[window]}:now/h)>0" for k in (num, den))
    return f"{guard} and {ratio}"


def burn_triggers(t, alert_stem, what, num, den, budget, anchor):
    for speed, factor, long_w, short_w, priority in BURNS:
        bound = f"{factor * budget:g}"
        t.trigger(f"StreamscopeGateway{alert_stem}Burn{speed.capitalize()}",
                  f"Gateway {what} error budget burning at {factor:g}x ({long_w} and {short_w})",
                  f"{ratio_over(t, num, den, long_w)}>{bound}\nand\n{ratio_over(t, num, den, short_w)}>{bound}",
                  priority=priority, anchor=anchor, scope="performance" if alert_stem == "Overhead" else "availability",
                  description=f"Over the last {window_text(long_w)} and {window_text(short_w)}, this gateway "
                              f"spent its {what} error budget at "
                              f"{factor:g} times the rate the objective allows (a budget of {budget:.2%} of requests).")


def common_triggers(t, svc_word, prefix):
    info = t.gauge("process_start_time_seconds")
    # build_info is rendered on every boot, degraded included, and stored on every read.
    t.trigger(f"Streamscope{'Gateway' if t.svc == 'proxy' else 'Admin'}MetricsAbsent",
              f"No metrics from this {svc_word} for {ABSENT_WORDS}",
              f"nodata({t.ref(t.gauge(prefix + '_build_info'))},{METRICS_ABSENT})=1",
              # WARNING per host: Prometheus pages only when no replica of the service reports at all
              priority="WARNING", anchor="streamscopemetricsabsent",
              description=f"Zabbix has read no exposition from this {svc_word} replica for "
                          f"{ABSENT_WORDS}: it is down, "
                          "or its metrics address is not reachable from Zabbix.")
    mem = t.of_ceiling("memory_share", "Memory of limit", f"{prefix}_memory_working_set_bytes",
                       f"{prefix}_memory_limit_bytes", category="process")
    t.trigger(f"Streamscope{'Gateway' if t.svc == 'proxy' else 'Admin'}MemoryNearLimit",
              f"{svc_word.capitalize()} uses over {MEMORY_NEAR}% of its memory limit",
              f"min({t.ref(mem)},10m)>{MEMORY_NEAR}", priority="WARNING", anchor="streamscopememorynearlimit", scope="capacity",
              description=f"The {svc_word}'s working set is near its container limit; past it the container is killed.")
    times = {1: "once", 2: "twice"}.get(RESTARTS, f"{RESTARTS} times")
    t.trigger("StreamscopeProcessRestarting", f"{svc_word.capitalize()} restarted at least {times} in an hour",
              f"changecount({t.ref(info)},1h)>={RESTARTS}", priority="WARNING", anchor="streamscopeprocessrestarting",
              description=f"The process started again at least {times} in the last hour: it is crashing, or being "
                          "killed (memory limit, failed liveness).")


def proxy_triggers(t):
    gw5xx = server_errors_we_cause(t)
    total = t.rate(OUTCOMES)
    burn_triggers(t, "Availability", "availability", gw5xx, total, AVAILABILITY_BUDGET,
                  "streamscopegatewayavailabilityburn")
    slow, count = overhead_slow(t)
    burn_triggers(t, "Overhead", "overhead", slow, count, OVERHEAD_BUDGET, "streamscopegatewayoverheadburn")
    common_triggers(t, "gateway", "streamscope_proxy")
    ev, dr = t.rate("streamscope_proxy_outbox_evicted_records_total"), t.rate("streamscope_proxy_audit_dropped_records_total")
    t.trigger("StreamscopeAuditRecordsLost", "Audit records lost",
              f"max({t.ref(ev)},10m)>0 or max({t.ref(dr)},10m)>0", priority="HIGH",
              anchor="streamscopeauditrecordslost",
              description="Audit records will never reach the control plane: evicted at the gateway's audit buffer "
                          "ceiling, or dropped with AUDIT_FAIL_MODE=open.")
    outbox = t.of_ceiling("outbox_share", "Audit outbox of ceiling", "streamscope_proxy_outbox_bytes",
                          "streamscope_proxy_outbox_max_bytes", category="audit_pipeline")
    t.trigger("StreamscopeAuditOutboxFull", f"Audit buffer over {OUTBOX_CRIT}% full", f"min({t.ref(outbox)},5m)>{OUTBOX_CRIT}",
              priority="HIGH", anchor="streamscopeauditoutboxnearceiling", scope="capacity",
              description="The gateway's audit buffer is at its ceiling: the oldest records are about to be evicted.")
    t.trigger("StreamscopeAuditOutboxNearCeiling", f"Audit buffer over {OUTBOX_WARN}% full", f"min({t.ref(outbox)},10m)>{OUTBOX_WARN}",
              priority="WARNING", anchor="streamscopeauditoutboxnearceiling", scope="capacity",
              description="The gateway's audit buffer is near its ceiling (EDGE_OUTBOX_MAX_MB); past it the oldest "
                          "records are evicted and lost.")
    pending = t.gauge("streamscope_proxy_pending_audit_records")
    shipped = t.rate("streamscope_proxy_outbox_shipped_records_total")
    t.trigger("StreamscopeAuditOutboxNotDraining", "Audit records not delivered for 20 minutes",
              f"min({t.ref(pending)},20m)>0 and max({t.ref(shipped)},20m)=0", priority="WARNING",
              anchor="streamscopeauditoutboxnotdraining",
              description="Audit records have waited in the gateway's buffer for 20 minutes while the control plane "
                          "answered for none: the gateway cannot reach the admin API, or every share is refused.")
    # The age counts from the process start, so restarts keep it low. The second term reads the
    # timestamp itself, 0 until a process first syncs: every read of the window is 0, and one of them
    # is over CONFIG_AGE_CRIT old. Without that older read, the first read after a long silence, taken
    # before the gateway had time to sync, would be the whole window and open the problem.
    stale, hold = PROM.duration_words(f"{CONFIG_AGE_CRIT // 60}m"), "5m"
    synced = t.ref(t.gauge("streamscope_proxy_config_synced_timestamp_seconds"))
    t.trigger("StreamscopeConfigSyncStale", f"Gateway has not held current configuration for {stale}",
              f"min({t.ref(sync_age(t))},{hold})>{CONFIG_AGE_CRIT} or "
              f"(max({synced},{CONFIG_AGE_CRIT + 120}s)=0 and count({synced},120s:now-{CONFIG_AGE_CRIT}s)>0)",
              priority="HIGH", anchor="streamscopeconfigsyncstale",
              description=f"Throughout the last {PROM.duration_words(hold)}, the gateway's configuration has been over "
                          f"{stale} old, or the gateway has not synced once in over {stale}, restarts included: it has "
                          "not been told it holds everything the control plane has for it, so revoked keys and removed "
                          "providers may still be served.")
    t.trigger("StreamscopeConfigRefused", "Gateway refused configuration it could not read",
              f"max({t.ref(t.rate('streamscope_proxy_config_refused_bodies_total'))},15m)>0", priority="WARNING",
              anchor="streamscopeconfigrefused",
              description="Configuration bodies from the control plane did not parse on this gateway in the last 15 "
                          "minutes: the configuration they carry is not applied here.")
    t.trigger("StreamscopeConfigRestartPending", "Gateway has settings waiting for a restart",
              f"min({t.ref(t.gauge('streamscope_proxy_config_restart_pending'))},1h)=1", priority="WARNING",
              anchor="streamscopeconfigrestartpending",
              description="Central settings changed since this gateway started take effect only when it restarts.")
    t.trigger("StreamscopeUpstreamBreakersOpen", "Upstream targets out of rotation",
              f"min({t.ref(t.gauge('streamscope_proxy_upstream_breakers', ('state', '=', 'open')))},5m)>0",
              priority="WARNING", anchor="streamscopeupstreambreakersopen",
              description="The gateway has taken upstream targets out of rotation after repeated failures: a provider, "
                          "server or engine is down.")
    refused = t.rate("streamscope_proxy_dispatch_refused_total", ("reason", "!=", "shutting_down"))
    gated = t.rate("streamscope_proxy_requests_total", ("surface", "=~", "llm|media"))
    refusal_share = t.share("dispatch_refusal_share", "Dispatch refusal share", refused, gated,
                            description="Requests the dispatch gate refused for capacity, of model and media requests.",
                            category="dispatch_gate")
    t.trigger("StreamscopeDispatchRefusalsRising", "Over 5% of requests refused for capacity",
              f"min({t.ref(refusal_share)},10m)>5", priority="WARNING", anchor="streamscopedispatchrefusalsrising", scope="capacity",
              description="The dispatch gate is shedding, timing out or refusing requests because every endpoint that "
                          "could serve them is busy.")
    wait = "streamscope_proxy_dispatch_wait_seconds"
    stem = t.bucket_rule(wait, "outcome")
    wait95 = t.calc('dispatch_wait.p95_10m["outcome=dispatched"]', "Dispatch wait p95 over 10 minutes: dispatched",
                    t.percentile_formula(stem, 95, "dispatched", "10m"), units="s",
                    description="The 95th percentile over 10 minutes of the time dispatched requests waited at the gate.",
                    category="dispatch_gate")
    t.trigger("StreamscopeDispatchWaitHigh", "Requests wait over 30 seconds for capacity (p95)",
              f"min({t.ref(wait95)},15m)>30", priority="WARNING", anchor="streamscopedispatchwaithigh", scope="performance",
              description="The slowest 5% of the requests the dispatch gate sent upstream waited more than 30 seconds "
                          "for a free slot, for 15 minutes: the capacity in front of the models is the bottleneck.")
    scan = "streamscope_proxy_guardrail_scan_seconds"
    unread = t.share("guardrail_unread_share", "Guardrail checks not completed",
                     t.hist_rate(scan, "_count", ("outcome", "=", "unread")), t.hist_rate(scan, "_count"),
                     description="Guardrail checks the prompt-injection classifier failed or did not finish in time.",
                     category="request_lifecycle")
    t.trigger("StreamscopeGuardrailScansUnread", "Over 10% of guardrail checks not completed",
              f"min({t.ref(unread)},10m)>10", priority="WARNING", anchor="streamscopeguardrailscansunread",
              scope="performance",
              description="The prompt-injection classifier fails or does not answer in time: messages go to the model "
                          "unchecked, or are withheld where a guardrail profile says so.")
    t.trigger("StreamscopeEngineQuiet", "Inference endpoints quiet",
              f"min({t.ref(t.gauge('streamscope_proxy_engine_quiet_endpoints'))},10m)>0", priority="WARNING",
              anchor="streamscopeenginequiet",
              description="The gateway reads no fresh load from these engines, so their waiting-queue bound is not "
                          "applied.")
    drops = "streamscope_proxy_mcp_session_cap_drops_total"
    for m in t.cat.label_values(t.svc, drops, "map"):
        t.trigger("StreamscopeMcpSessionCapDrops", f"MCP {m} map full",
                  f"max({t.ref(t.rate(drops, ('map', '=', m)))},15m)>0", priority="WARNING",
                  anchor="streamscopemcpsessioncapdrops", scope="capacity",
                  description="Entries were refused at the map's limit in the last 15 minutes (MCP_SESSION_MAX_ENTRIES): "
                              "calls still succeed, some slower.")
    refusals = "streamscope_proxy_request_memory_refusals_total"
    for r in t.cat.label_values(t.svc, refusals, "reason"):
        t.trigger("StreamscopeRequestMemoryRefusals", f"Requests refused for memory ({r})",
                  f"avg({t.ref(t.rate(refusals, ('reason', '=', r)))},15m)*900>5", priority="WARNING",
                  anchor="streamscoperequestmemoryrefusals", scope="capacity",
                  description="More than 5 requests were refused in 15 minutes because the request memory budget "
                              "was busy (429) or smaller than the body (413).")
    refusals = "streamscope_proxy_web_fetch_memory_refusals_total"
    for r in t.cat.label_values(t.svc, refusals, "reason"):
        t.trigger("StreamscopeWebFetchMemoryRefusals", f"Web fetches refused for memory ({r})",
                  f"avg({t.ref(t.rate(refusals, ('reason', '=', r)))},15m)*900>5", priority="WARNING",
                  anchor="streamscopewebfetchmemoryrefusals", scope="capacity",
                  description="More than 5 web fetches were refused in 15 minutes because the fetch memory budget "
                              "(WEB_FETCH_MEMORY_MIB) was busy or too small for the page.")
    programs = "streamscope_proxy_mcp_programs_total"
    for r in ("busy", "memory"):
        t.trigger("StreamscopeProgramsRefused", f"Models' programs refused or stopped ({r})",
                  f"avg({t.ref(t.rate(programs, ('result', '=', r)))},15m)*900>5", priority="WARNING",
                  anchor="streamscopeprogramsrefused", scope="capacity",
                  description="More than 5 programs of models were refused (busy) or stopped (memory) in 15 minutes: the "
                              "gateway or one person had as many as they can, or held all the memory programs may.")
    vendor = "streamscope_proxy_vendor_channel_requests_total"
    for ch in t.cat.label_values(t.svc, vendor, "channel"):
        t.trigger("StreamscopeVendorChannelUnmatched", f"Unlisted {ch} vendor calls",
                  f"max({t.ref(t.rate(vendor, ('channel', '=', ch), ('outcome', '=', 'unmatched')))},15m)>0",
                  priority="WARNING", anchor="streamscopevendorchannelunmatched", scope="security",
                  description="Calls on the vendor side channel named a path the gateway does not list, in the last "
                              "15 minutes: a client release calls its vendor for something new. They were refused "
                              "(403).")


def admin_triggers(t):
    common_triggers(t, "admin API", "streamscope_admin")
    t.trigger("StreamscopeAdminDegraded", "Admin API booted degraded",
              f"min({t.ref(t.gauge('streamscope_admin_degraded'))},2m)=1", priority="HIGH",
              anchor="streamscopeadmindegraded",
              description="A start-up step failed (a migration, most often): the replica answers every request 503 "
                          "MIGRATION_FAILED.")
    resp = "streamscope_admin_http_responses_total"
    server_errors = t.share("server_error_share", "Admin API server error share", t.rate(resp, ("class", "=", "5xx")),
                            t.rate(resp), description="Share of admin API responses that are server errors.",
                            category="admin_http")
    t.trigger("StreamscopeAdminServerErrors", "Over 5% of admin API responses are server errors",
              f"min({t.ref(server_errors)},10m)>5", priority="WARNING", anchor="streamscopeadminservererrors",
              description="The admin API answers more than 5% of its requests with a 5xx.")
    refused = t.calc("signin_refused_rate", f"Refused sign-in attempts per second ({RECENT})",
                     t.recent(t.rate(AUTH, ("result", "=~", "refused|rate_limited"))), units="/s",
                     description=f"Sign-in attempts refused or rate-limited, per second over the last {RECENT}.",
                     category="admin_http")
    t.trigger("StreamscopeSignInFailuresHigh", "Over one refused sign-in attempt per second",
              f"min({t.ref(refused)},10m)>1", priority="WARNING", anchor="streamscopesigninfailureshigh",
              scope="security",
              description="More than one sign-in attempt a second has been refused or rate-limited on this replica for "
                          "10 minutes: a credential-guessing run, or a client retrying a revoked credential.")
    for m in t.cat.label_values(t.svc, AUTH, "method"):
        t.trigger("StreamscopeSignInErrors", f"Sign-in ({m}) could not be checked",
                  f"max({t.ref(t.rate(AUTH, ('method', '=', m), ('result', '=', 'error')))},10m)>0",
                  priority="WARNING", anchor="streamscopesigninerrors",
                  description="Sign-in attempts in the last 10 minutes failed because the server could not check them: "
                              "the database or the identity provider did not answer.")
    timeouts = "streamscope_admin_db_pool_acquire_timeouts_total"
    for p in t.cat.label_values(t.svc, timeouts, "pool"):
        t.trigger("StreamscopeDbPoolAcquireTimeouts", f"Database connection waits timing out ({p} pool)",
                  f"max({t.ref(t.rate(timeouts, ('pool', '=', p)))},10m)>0", priority="WARNING",
                  anchor="streamscopedbpoolacquiretimeouts", scope="capacity",
                  description="Requests gave up waiting for a database connection in the last 10 minutes: every "
                              "connection was busy, or the database was unreachable.")
    t.trigger("StreamscopeDbPoolExhausted", "Database pool fully checked out for 10 minutes",
              f"min({t.ref(pool_in_use(t))},10m)>=100", priority="WARNING", anchor="streamscopedbpoolacquiretimeouts", scope="capacity",
              description="Every connection of the admin API's pool has been in use for 10 minutes.")
    lost = "streamscope_admin_audit_rows_lost_total"
    for trail in t.cat.label_values(t.svc, lost, "trail"):
        t.trigger("StreamscopeAuditRowsLost", f"Audit rows lost ({trail} trail)",
                  f"max({t.ref(t.rate(lost, ('trail', '=', trail)))},10m)>0", priority="WARNING",
                  anchor="streamscopeauditrowslost", scope="security",
                  description="Changes or sign-in attempts of the last 10 minutes are missing from this audit trail: "
                              "the database refused their rows, or did not take them for a minute.")
    t.trigger("StreamscopeEdgeIngestRejected", "Audit shares refused",
              f"max({t.ref(t.rate('streamscope_admin_edge_ingest_shares_total', ('outcome', '=', 'rejected')))},15m)>0",
              priority="WARNING", anchor="streamscopeedgeingestrejected",
              description="Audit shares from the gateways were refused in the last 15 minutes; the console's "
                          "notifications name what was refused.")
    behind = gateways_behind(t)
    t.trigger("StreamscopeGatewaysNotSynced", "Live gateways not holding the current configuration",
              f"min({t.ref(behind)},10m)>0", priority="WARNING", anchor="streamscopegatewaysnotsynced",
              description="Fewer gateway replicas hold the current configuration than are live, for 10 minutes.")
    start = t.gauge("process_start_time_seconds")
    for lock in t.cat.label_values(t.svc, RELEASE, "lock"):
        rel = t.gauge(RELEASE, ("lock", "=", lock))
        # A worker with no cadence (the startup seed sync, the appliance upgrade check off the VM)
        # renders no interval: stored as 0, it never matches. Read over RECENT, a read that briefly
        # misses the series does not end the problem, and a replica that stops answering leaves the
        # trigger unknown rather than reading its last values.
        interval = t.gauge("streamscope_admin_worker_interval_seconds", ("lock", "=", lock), zero_when_absent=True)
        fleet = t.calc(f'worker_fleet_release["{lock}"]', f"Last release of worker {lock} on any replica",
                       f'max(last_foreach(/*/{rel}?[group="{FLEET_MACRO}"]))', units="unixtime",
                       description=f"The latest release of the worker's lock after a run on any host of the "
                                   f"{FLEET_MACRO} host group.", category="leader_workers")
        t.trigger("StreamscopeWorkerStalled", f"Background worker {lock} has not completed a run",
                  f"max({t.ref(interval)},{RECENT})>0\n"
                  f"and now()-last({t.ref(fleet)})>{STALL_FACTOR}*max({t.ref(interval)},{RECENT})\n"
                  f"and {STALL_FACTOR}*max({t.ref(interval)},{RECENT})<now()-max({t.ref(start)},{RECENT})",
                  priority="WARNING", anchor="streamscopeworkerstalled",
                  description=f"No admin API replica in the {FLEET_MACRO} host group has released the worker's lock "
                              f"after a run for {STALL_FACTOR} times the wait its loop chose: the worker is stuck or "
                              "not running.")
    calls = "streamscope_admin_agent_calls_total"
    failing = t.calc("agent_calls_failing_share", "Calls to the LLM of the experts failing (1h)",
                     f"100*(avg(//{t.rate(calls, ('result', '=~', 'failed|model_unavailable'))},1h))"
                     f"/(avg(//{t.rate(calls)},1h)+(avg(//{t.rate(calls)},1h)=0))"
                     f"/(count(//{t.rate(calls)},{RECENT})>0)", units="%",
                     description="Share of the calls to the LLM of the experts in the last hour that failed or found the model "
                                 "unavailable.", category="leader_workers")
    t.trigger("StreamscopeAgentCallsFailing", "Most calls to the LLM of the experts fail",
              f"min({t.ref(failing)},15m)>50", priority="WARNING", anchor="streamscopeagentcallsfailing",
              description="Most of the agent's calls to the LLM of the experts failed or found the model unavailable in the "
                          "last hour; sessions are not being analysed.")
    t.trigger("StreamscopeNotificationsFailing", "Notifications failed to reach their channel",
              f"max({t.ref(t.rate('streamscope_admin_notifications_dispatched_total', ('result', '=', 'failed')))},30m)>0",
              priority="WARNING", anchor="streamscopenotificationsfailing",
              description="Notifications could not be delivered to their channel in the last 30 minutes.")
    t.trigger("StreamscopeSessionExportsGivenUp", "Sessions could not be sent to an organisation's destination",
              f"max({t.ref(t.rate('streamscope_admin_export_deliveries_total', ('result', '=', 'given_up')))},1h)>0",
              priority="WARNING", anchor="streamscopesessionexportsgivenup",
              description="Sessions or security events were given up in the last hour: their destination failed for 24 "
                          "hours or refuses them.")


# Prometheus alerts with no Zabbix trigger, and why.
NOT_TRANSLATED = {}


# ── Assembly ────────────────────────────────────────────────────────────────


def widget(t, w, x, y):
    base = {"x": str(x), "y": str(y), "width": str(w.w), "height": str(w.h)}
    if isinstance(w, Note):
        # description only (show 1), left-aligned and vertically centred
        fields = [field("ITEM", "itemid.0", {"host": t.host, "key": w.key}), field("INTEGER", "show.0", "1"),
                  field("STRING", "description", w.text), field("INTEGER", "desc_h_pos", "0"),
                  field("INTEGER", "desc_v_pos", "1"), field("INTEGER", "desc_size", "25")]
        return dict({"type": "item", "name": w.title}, **base, fields=fields)
    if isinstance(w, Tile):
        t.shown_refs.append(w.key)
        if t.items[w.key].get("value_type") == "CHAR" and w.base:
            raise SystemExit(f"generate.py: tile {w.title}: a text item cannot be a status tile")
        # the value (show 2), and under it the line naming the limits (show 1, the description)
        fields = [field("ITEM", "itemid.0", {"host": t.host, "key": w.key}), field("INTEGER", "show.0", "2")]
        if w.limit:
            fields += [field("INTEGER", "show.1", "1"), field("STRING", "description", w.limit),
                       field("INTEGER", "desc_size", "11"), field("INTEGER", "desc_v_pos", "2")]
        if w.decimals is not None:
            fields.append(field("INTEGER", "decimal_places", str(w.decimals)))
        if t.items[w.key].get("value_type") == "CHAR":
            fields.append(field("INTEGER", "value_size", "20"))  # a version string is wider than a number
        if w.base:
            fields.append(field("STRING", "bg_color", w.base))
        for i, (value, colour) in enumerate(w.thresholds):
            fields += [field("STRING", f"thresholds.{i}.color", colour),
                       field("STRING", f"thresholds.{i}.threshold", f"{value:g}")]
        return dict({"type": "item", "name": w.title}, **base, fields=fields)
    fields = []
    for i, (ref, colour) in enumerate(w.series):
        t.shown_refs.append(ref)
        if isinstance(ref, Pattern):
            # the name an item of the prototype gets, a discovered value standing for its macro
            made = re.sub(r"\{#[A-Z]+\}", "value", t.pattern_protos.get(str(ref), ""))
            # as Zabbix matches a data set's item pattern: `*` any text, everything else as itself
            if not made or not re.fullmatch(re.escape(str(ref)).replace(r"\*", ".*"), made):
                raise SystemExit(f"generate.py: {w.title}: no percentile prototype makes items named {ref}")
            pattern = str(ref)
        else:
            if ref not in t.items:
                raise SystemExit(f"generate.py: {w.title}: no item {ref}")
            pattern = t.items[ref]["name"]
        fields += [field("STRING", f"ds.{i}.items.0", pattern), field("STRING", f"ds.{i}.color", colour)]
        if i in w.right:
            fields.append(field("INTEGER", f"ds.{i}.axisy", "1"))
        kind = 3 if w.bars else (2 if w.staircase else 0)
        if kind:
            fields.append(field("INTEGER", f"ds.{i}.type", str(kind)))
        if w.stack or w.bars:
            fields.append(field("INTEGER", f"ds.{i}.stacked", "1"))
        if w.stack:
            fields.append(field("INTEGER", f"ds.{i}.fill", "5"))
        elif not w.bars:
            fields.append(field("INTEGER", f"ds.{i}.fill", "0"))
    # Zabbix prefixes each legend entry with the host name: a column needs about 16 grid units to show
    # "host: item name" whole, so a column is added only where the widget is that wide, and only to
    # keep a long list short. A pattern data set names as many items as discovery made: give it room.
    entries = sum(8 if isinstance(ref, Pattern) else 1 for ref, _ in w.series)
    columns = 1 if entries <= 4 else max(1, min(w.w // 16, -(-entries // 4)))
    lines = max(1, min(10, -(-entries // columns)))
    if w.right:
        fields.append(field("STRING", "righty_min", "0"))
    fields += [field("STRING", "lefty_min", "0"), field("INTEGER", "simple_triggers", "1"),
               field("INTEGER", "legend_lines", str(lines)), field("INTEGER", "legend_columns", str(columns))]
    return dict({"type": "svggraph", "name": w.title}, **base, fields=fields)


def page(t, name, widgets):
    out, x, y, row_h = [], 0, 0, 0
    for w in widgets:
        if isinstance(w, Row) or x + w.w > GRID:
            x, y, row_h = 0, y + row_h, 0
        if isinstance(w, Row):
            continue
        out.append(widget(t, w, x, y))
        x += w.w
        row_h = max(row_h, w.h)
    return {"name": name, "widgets": out}


def titled(category, widgets):
    """A category's widgets on a page it shares: each title prefixed by the category's, each category
    starting a row of its own."""
    for w in widgets:
        w.title = f"{category} · {w.title}"
    return [Row()] + widgets


def dashboard(t, essential, sections):
    pages = [page(t, "Essential", essential)]
    known = {c["id"]: c for c in t.cat.categories}
    if set(sections) - set(known):
        raise SystemExit(f"generate.py: sections with no catalog category: {sorted(set(sections) - set(known))}")
    if t.svc == "proxy":
        groups = GATEWAY_GROUPS
    else:
        # the control plane's few categories keep a page each, its process resources last
        own = sorted((c["id"] for c in t.cat.categories if c["service"] == t.svc), key=lambda c: c == "process")
        groups = [(known[c]["title"], [c]) for c in own + (["process"] if "process" not in own else [])]
    grouped = [c for _, cs in groups for c in cs]
    if set(grouped) - set(known):
        raise SystemExit(f"generate.py: groups naming no catalog category: {sorted(set(grouped) - set(known))}")
    service_categories = {c["id"] for c in t.cat.categories if c["service"] == t.svc} | {"process"}
    if (service_categories | set(sections)) - set(grouped):
        raise SystemExit(f"generate.py: sections on no page: {sorted((service_categories | set(sections)) - set(grouped))}")
    for title, cids in groups:
        cids = [c for c in cids if c in sections]
        if len(cids) == 1:
            pages.append(page(t, title, sections[cids[0]]))
        elif cids:
            pages.append(page(t, title, [w for c in cids for w in titled(known[c]["title"], sections[c])]))
    return {"uuid": uuid_for(t.host, "dashboard"), "name": t.dashboard_name, "display_period": "60",
            "auto_start": "NO", "pages": pages}


DESCRIPTIONS = {
    "proxy": "Streamscope AI gateway replica, read from its Prometheus metrics address. Link it to one host per "
             "gateway replica and set {$STREAMSCOPE.METRICS.URL} on the host. Generated from the metric catalog.",
    "admin": "Streamscope AI admin API replica, read from its Prometheus metrics address. Link it to one host per "
             "admin API replica, set {$STREAMSCOPE.METRICS.URL} on the host, and put every admin API host of one "
             "deployment in the host group {$STREAMSCOPE.FLEET.GROUP} names (the worker-stall triggers read the "
             "fleet through it). Generated from the metric catalog.",
}


def macros(svc):
    out = [
        {"macro": FLEET_MACRO, "value": "Streamscope AI",
         "description": "The host group holding every admin API host of this deployment, and only those: a "
                        "worker's last run is read across it."},
        {"macro": INTERVAL_MACRO, "value": "30s", "description": "How often the metrics address is read."},
        {"macro": URL_MACRO, "value": "<SET METRICS URL>",
         "description": "This replica's own metrics address, e.g. https://10.0.0.5:9090/metrics (never one behind "
                        "a load balancer)."},
        {"macro": WINDOW_MACRO, "value": "5m", "description": "The window the percentiles are calculated over; at most 1d, the history the buckets keep."},
    ]
    return [m for m in out if svc == "admin" or m["macro"] != FLEET_MACRO]


def template_object(t, essential, sections):
    items = [t.items[k] for k in sorted(t.items)]
    ordered = []
    for i in items:
        o = {"uuid": i["uuid"], "name": i["name"], "type": i["type"], "key": i["key"]}
        for k in ("delay", "history", "value_type", "trends", "units", "params", "description", "timeout", "url",
                  "preprocessing", "master_item", "tags", "valuemap"):
            if i.get(k) not in (None, ""):
                o[k] = i[k]
        ordered.append(o)
    rules = [t.rules[k] for k in sorted(t.rules)]
    return {
        "uuid": uuid_for(t.host),
        "template": t.host,
        "name": t.host,
        "description": DESCRIPTIONS[t.svc],
        "groups": [{"name": TEMPLATE_GROUP}],
        "items": ordered,
        "discovery_rules": rules,
        "tags": [{"tag": "class", "value": "application"}, {"tag": "target", "value": "streamscope"}],
        "macros": macros(t.svc),
        "dashboards": [dashboard(t, essential, sections)],
        "valuemaps": [{"uuid": uuid_for(t.host, "valuemap", name), "name": name,
                       "mappings": [{"value": v, "newvalue": text} for v, text in mappings]}
                      for name, mappings in sorted(t.valuemaps.items())],
    }


def shown_families(t):
    """The families a template's dashboard charts: read by an item or data set of a widget, or by
    an input of a calculated item one charts, transitively."""
    out, seen, todo = set(), set(), list(t.shown_refs)
    while todo:
        ref = todo.pop()
        if ref in seen:
            continue
        seen.add(ref)
        if isinstance(ref, Pattern):
            out.add(t.pattern_family[str(ref)])
        elif ref in t.family_of:
            out.add(t.family_of[ref])
        elif ref in t.formula_of:
            formula = t.formula_of[ref]
            todo += [k for k in t.items if re.search(re.escape("//" + k) + r"[,)]", formula)]
            out |= {fam for stem, fam in t.stem_family.items() if f"//{stem}[" in formula}
    return out


def check_coverage(cat, templates):
    shown = {(t.svc, n) for t in templates for n in shown_families(t)}
    missing = sorted(f"{f['service']}/{f['name']}" for f in cat.families
                     if (f["service"], f["name"]) not in shown and not f.get("dashboard_omitted"))
    if missing:
        raise SystemExit("generate.py: catalog families no dashboard page charts (chart them or set "
                         "dashboard_omitted): " + ", ".join(missing))


def check_alerts(templates):
    """Every alert of the Prometheus rules' Streamscope groups has a trigger, or a reason it has none."""
    if not PROM_RULES.exists():
        raise SystemExit(f"generate.py: {PROM_RULES} is missing")
    alerts, group = set(), None
    for line in PROM_RULES.read_text(encoding="utf-8").splitlines():
        m = re.match(r'\s*- name: "([^"]+)"', line)
        if m:
            group = m.group(1)
        m = re.match(r'\s*- alert: "([^"]+)"', line)
        if m and group and not group.startswith("streamscope-postgres"):
            alerts.add(m.group(1))
    if not alerts:
        raise SystemExit("generate.py: no alert read from the Prometheus rules")
    tagged = {tag["value"] for t in templates for tr in t.triggers for tag in tr["tags"] if tag["tag"] == "alert"}
    missing = sorted(alerts - tagged - set(NOT_TRANSLATED))
    unknown = sorted(tagged - alerts)
    if missing or unknown:
        raise SystemExit(f"generate.py: Prometheus alerts with no trigger: {missing}; triggers following no "
                         f"Prometheus alert: {unknown}")


def check_runbooks(urls):
    if not GUIDE.exists():
        raise SystemExit(f"generate.py: {GUIDE} is missing: the runbooks the triggers link to are its sections")
    anchors = set()
    for line in GUIDE.read_text(encoding="utf-8").splitlines():
        m = re.match(r"#{1,6} (.+)", line)
        if m:
            anchors.add(re.sub(r"[^\w\- ]", "", m.group(1).strip().lower()).replace(" ", "-"))
    missing = sorted({u for u in urls if u.split("#", 1)[1] not in anchors})
    if missing:
        raise SystemExit(f"generate.py: runbooks with no Operator Guide section: {missing}")


def call_args(expr, start):
    """The text between the parenthesis opening at `start` and its balanced closing one, and the index
    after it; quoted text (an item key's parameters) is skipped whole."""
    depth, i, quoted = 0, start, False
    while i < len(expr):
        c = expr[i]
        if quoted:
            if c == "\\":
                i += 1
            elif c == '"':
                quoted = False
        elif c == '"':
            quoted = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return expr[start + 1:i], i + 1
        i += 1
    raise SystemExit(f"generate.py: unbalanced parenthesis in {expr!r}")


def check_trend_guards(t):
    """Every trendavg in a trigger is preceded by `trendcount(<same item and period>)>0 and`: without
    it the trigger is in error ("not enough data") on a host with no hourly trend yet. Each call is
    read to its balanced closing parenthesis, so a key holding one is checked like any other."""
    for tr in t.triggers:
        expr = tr["expression"]
        for m in re.finditer(r"trendavg\(", expr):
            args, _ = call_args(expr, m.end() - 1)
            guard = f"trendcount({args})>0 and "
            at = expr.find(guard)
            if at < 0 or at > m.start():
                raise SystemExit(f"generate.py: trigger {tr['name']}: trendavg({args}) without its {guard.strip()} guard")


def check_references(t):
    """Every item a trigger or calculated item names is one the template defines (or discovers)."""
    keys = set(t.items)
    for tr in t.triggers:
        for host, key in re.findall(r"/([^/]+)/(streamscope\.[a-z_.0-9]+(?:\[[^\]]*\])?)", tr["expression"]):
            if host != t.host or key not in keys:
                raise SystemExit(f"generate.py: trigger {tr['name']} names {host}/{key}, not an item of {t.host}")
    for i in t.items.values():
        for key in re.findall(r"//(streamscope\.[a-z_.0-9]+(?:\[[^\]]*\])?)", i.get("params", "")):
            if key not in keys and "*" not in key:
                raise SystemExit(f"generate.py: {i['key']} reads {key}, not an item of {t.host}")


def build(catalog_data):
    cat = Catalog(catalog_data)
    proxy, admin = Template(cat, "proxy"), Template(cat, "admin")
    p_essential, p_sections = proxy_essential(proxy), proxy_sections(proxy)
    proxy_triggers(proxy)
    a_essential, a_sections = admin_essential(admin), admin_sections(admin)
    admin_triggers(admin)
    templates = [proxy, admin]
    check_alerts(templates)
    check_runbooks(tr["url"] for t in templates for tr in t.triggers)
    for t in templates:
        check_references(t)
        check_trend_guards(t)
    triggers = sorted((tr for t in templates for tr in t.triggers), key=lambda tr: (tr["name"], tr["expression"]))
    names = [tr["name"] for tr in triggers]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise SystemExit(f"generate.py: triggers sharing a name: {dupes}")
    objects = [template_object(proxy, p_essential, p_sections), template_object(admin, a_essential, a_sections)]
    check_coverage(cat, templates)  # after the dashboards are laid out: it reads what their widgets chart
    doc = {"zabbix_export": {
        "version": "7.0",
        "template_groups": [{"uuid": uuid_for("group", TEMPLATE_GROUP), "name": TEMPLATE_GROUP}],
        "templates": objects,
        "triggers": triggers,
    }}
    return HEADER + emit(doc) + "\n"


# ── YAML ────────────────────────────────────────────────────────────────────


def scalar(v, indent):
    if isinstance(v, str) and "\n" in v:
        pad = " " * (indent + 2)
        return "|-\n" + "\n".join(pad + line if line else "" for line in v.split("\n"))
    return json.dumps(v if isinstance(v, str) else str(v), ensure_ascii=False)


def emit(v, indent=0):
    pad = " " * indent
    lines = []
    if isinstance(v, dict):
        for k, x in v.items():
            if isinstance(x, (dict, list)) and x:
                lines.append(f"{pad}{k}:")
                lines.append(emit(x, indent + 2))
            elif isinstance(x, (dict, list)):
                continue
            else:
                lines.append(f"{pad}{k}: {scalar(x, indent)}")
    else:
        for x in v:
            body = emit(x, indent + 2) if isinstance(x, (dict, list)) else pad + "  " + scalar(x, indent)
            lines.append(pad + "- " + body.lstrip(" "))
    return "\n".join(lines)


HEADER = """\
# Zabbix 7.0 templates for Streamscope AI, generated from the metric catalog (metrics.json) by
# generate.py beside this file; do not edit by hand. Import it in Zabbix (Data collection →
# Templates → Import), then link "Streamscope AI Gateway by HTTP" to one host per gateway replica and
# "Streamscope AI Control plane by HTTP" to one host per admin API replica. See README.md.
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--catalog", type=pathlib.Path, default=DEFAULT_CATALOG)
    ap.add_argument("--check", action="store_true", help="exit 1 if the output differs from what would be written")
    a = ap.parse_args()
    text = build(json.loads(a.catalog.read_text(encoding="utf-8")))
    if a.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != text:
            print(f"generate.py: {OUTPUT} is stale; run python3 -I docs/monitoring/zabbix/generate.py",
                  file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
