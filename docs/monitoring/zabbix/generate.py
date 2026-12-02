#!/usr/bin/env python3
"""Zabbix templates for the services' Prometheus metrics, generated from the metric catalog.

Reads the published catalog (`docs/monitoring/metrics.json`) and writes `streamscope-templates.yaml`
beside this script: two Zabbix 7.0 templates, one per service (gateway, admin API), each meant for
one Zabbix host per replica. A template scrapes the replica's metrics address with one HTTP agent
item; every metric is a dependent item cut from that scrape by a Prometheus pattern, summed over the
label values a chart does not split by; a counter is stored as its rate. A histogram's buckets are
found by low-level discovery, and its percentiles are calculated items over them
(`bucket_percentile`). Each template carries a dashboard — an Overview page and one page per catalog
category — charting what the Grafana and Kibana dashboards chart, and triggers for the alerts the
Prometheus rules raise (each tagged with the Prometheus alert it follows).

Every Prometheus pattern reads catalog families only, by their exposition names (a histogram through
its `_bucket` or `_count` series), with label values the catalog lists; a family the catalog lists
is charted on a dashboard page unless it carries `dashboard_omitted`; every alert of the Prometheus rules' Streamscope
groups has a trigger or a stated reason (the generator refuses to write otherwise). The output is
deterministic: an unchanged catalog regenerates byte-identical.

    python3 -I docs/monitoring/zabbix/generate.py [--catalog PATH] [--check]
"""
import argparse
import hashlib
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

# The availability and overhead objectives of the Prometheus rules (prometheus/generate.py), per
# replica here: 0.1 % of the requests a gateway ends may be its own server errors, and 99 % of
# requests spend at most OVERHEAD_LE seconds in the gateway (one of the histogram's own bounds,
# spelled as it is rendered).
AVAILABILITY_BUDGET = 0.001
OVERHEAD_BUDGET = 0.01
OVERHEAD_LE = "0.065536"
BURNS = [("fast", 14.4, "1h", "5m", "HIGH"), ("medium", 6, "6h", "30m", "HIGH"), ("slow", 1, "3d", "6h", "WARNING")]
STALL_FACTOR = 3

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
    def __init__(self, title, series, *, stack=False, bars=False, w=24, h=5, staircase=False):
        self.title, self.series, self.stack, self.bars, self.w, self.h = title, series, stack, bars, w, h
        self.staircase = staircase


class Tile:
    def __init__(self, title, key, *, thresholds=None, colour=INFO, decimals=None, w=12, h=3):
        self.title, self.key, self.thresholds, self.colour, self.w, self.h = title, key, thresholds or [], colour, w, h
        self.decimals = decimals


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

    @staticmethod
    def label_text(matchers):
        return (" [" + ", ".join(f"{label}{op}{value}" for label, op, value in matchers) + "]") if matchers else ""

    def rate(self, name, *matchers):
        """A counter's per-second rate on this replica, summed over every label a matcher leaves free."""
        f = self.fam(name)
        if f["type"] != "counter":
            raise SystemExit(f"generate.py: {name} is not a counter")
        units = {"bytes": "Bps", "seconds": ""}.get(f["unit"], "/s")
        return self.dependent(f"{self.prefix}.{self.short(name)}.rate{self.params(matchers)}",
                              f"{self.pretty(name)}{self.label_text(matchers)} per second",
                              self.selector(name, matchers), family=name, rate=True, units=units, description=f["help"],
                              category=f["category"], zero_when_absent=self.on_use(name),
                              samples=f["samples"])

    def gauge(self, name, *matchers, zero_when_absent=False):
        """A gauge on this replica, summed over every label a matcher leaves free."""
        f = self.fam(name)
        if f["type"] != "gauge":
            raise SystemExit(f"generate.py: {name} is not a gauge")
        # a cgroup limit is left out where the cgroup sets none: read as 0, "no ceiling"
        zero_when_absent = zero_when_absent or (f["presence"] == "cgroup" and name.endswith("_limit_bytes"))
        return self.dependent(f"{self.prefix}.{self.short(name)}{self.params(matchers)}",
                              f"{self.pretty(name)}{self.label_text(matchers)}", self.selector(name, matchers),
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
                              f"{self.pretty(name)} {series[1:]}{self.label_text(matchers)} per second",
                              self.selector(name, matchers, series), family=name, rate=True, units="/s",
                              description=f["help"],
                              category=f["category"], zero_when_absent=self.on_use(name))

    def calc(self, short, name, formula, *, units="", description="", category):
        item = {"name": name, "type": "CALCULATED", "delay": INTERVAL_MACRO, "value_type": "FLOAT"}
        if units:
            item["units"] = units
        item["params"] = formula
        item["description"] = description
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
            pname = f"{self.pretty(name)} bucket le={{#LE}} [{by}={{#V}}]"
            key_js = f's.labels.le + "\\u0000" + s.labels.{by}'
            row_js = f"{{le: s.labels.le, v: s.labels.{by}}}"
            paths = [{"lld_macro": "{#LE}", "path": "$.le"}, {"lld_macro": "{#V}", "path": "$.v"}]
        else:
            proto_key = f'{stem}["{{#LE}}"]'
            sel = self.selector(name, (("le", "=", "{#LE}"),), "_bucket")
            pname = f"{self.pretty(name)} bucket le={{#LE}}"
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
                               f"{self.pretty(name)} p{q}" + (f" [{by}={value}]" if by else ""),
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
                pname = f"{self.pretty(name)} p{q} [{by}={{#V}}]"
                out[q] = Pattern(f"{self.pretty(name)} p{q} [{by}=*]")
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
        Tile("Restarts (1h)", restarts, colour=GOOD, thresholds=[(1, WARN), (2, BAD)], decimals=0, w=12),
        Tile("Memory of limit", mem, colour=GOOD, thresholds=[(80, WARN), (90, BAD)], w=12),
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
        rates_by(t, "Why requests failed", OUTCOMES, "reason", values=reasons, bars=True, w=48, h=6),
        rates_by(t, "Requests by surface", OUTCOMES, "surface", h=6),
        one(t, "Requests received", t.rate("streamscope_proxy_requests_total")),
        quantiles("Gateway overhead", t.percentiles(ovh)),
        quantiles("Request duration (arrival to last byte)", t.discovered_percentiles(dur)),
        Graph("Request duration p95 by surface", [(t.discovered_percentiles(dur, (95,), by="surface")[95], INFO)]),
        Graph("Upstream duration p95 by provider", [(t.discovered_percentiles(ups, (95,), by="provider")[95], INFO)]),
        quantiles("Time to first token", ttft_q),
        Graph("Time to first token p95 by provider", [(t.discovered_percentiles(ttft, (95,), by="provider")[95], ODD)]),
        one(t, "Active streams", t.gauge("streamscope_proxy_active_streams")),
        rates_by(t, "Client HTTP protocol", "streamscope_proxy_http_requests_total", "proto"),
        rates_by(t, "Tokens by type", tok, "token_type", w=36),
        rates_by(t, "Tokens by provider", tok, "provider", w=36),
    ]
    wait = "streamscope_proxy_dispatch_wait_seconds"
    sec["dispatch_gate"] = [
        one(t, "Held now (queue depth)", t.gauge("streamscope_proxy_dispatch_queue_depth")),
        one(t, "In flight at gated endpoints", t.gauge("streamscope_proxy_dispatch_in_flight")),
        one(t, "Requests held", t.rate("streamscope_proxy_dispatch_held_total")),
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


def proxy_overview(t):
    shares = origin_shares(t)
    ovh = t.percentiles("streamscope_proxy_overhead_seconds")
    ttft = t.discovered_percentiles("streamscope_proxy_time_to_first_token_seconds")
    ev, dr = "streamscope_proxy_outbox_evicted_records_total", "streamscope_proxy_audit_dropped_records_total"
    lost = t.calc("audit_lost_1h", "Audit records lost in the last hour",
                  f"3600*(avg(//{t.rate(ev)},1h)+avg(//{t.rate(dr)},1h))/(count(//{t.rate(ev)},{RECENT})>0)",
                  description="Audit records evicted at the buffer ceiling or dropped, over the last hour.",
                  category="audit_pipeline")
    mem = t.of_ceiling("memory_share", "Memory of limit", "streamscope_proxy_memory_working_set_bytes",
                       "streamscope_proxy_memory_limit_bytes", category="process")
    open_ = t.gauge("streamscope_proxy_upstream_breakers", ("state", "=", "open"))
    sync = sync_age(t)
    tiles = [
        Tile("Requests", t.rate("streamscope_proxy_requests_total")),
        Tile("Gateway failures", shares["gateway"], colour=GOOD, thresholds=[(1, WARN), (5, BAD)]),
        Tile("Upstream failures", shares["upstream"], colour=GOOD, thresholds=[(2, WARN), (10, ALERT)]),
        Tile("Client failures", shares["client"], colour=GOOD, thresholds=[(5, WARN)]),
        Tile("Gateway overhead p99", ovh[99], colour=GOOD, thresholds=[(0.05, WARN), (0.25, BAD)]),
        Tile("Audit records lost (1h)", lost, colour=GOOD, thresholds=[(1, BAD)], decimals=0),
        Tile("Breakers open", open_, colour=GOOD, thresholds=[(1, ALERT)], decimals=0),
        Tile("Config sync age", sync, colour=GOOD, thresholds=[(60, WARN), (300, BAD)]),
        Tile("Memory of limit", mem, colour=GOOD, thresholds=[(80, WARN), (90, BAD)]),
        Tile("Active streams", t.gauge("streamscope_proxy_active_streams"), decimals=0),
        Tile("Dispatch queue depth", t.gauge("streamscope_proxy_dispatch_queue_depth"), decimals=0),
        Tile("Audit outbox depth", t.gauge("streamscope_proxy_pending_audit_records"), decimals=0),
    ]
    charts = [
        rates_by(t, "Requests by status class", OUTCOMES, "class"),
        rates_by(t, "Failed requests by origin", OUTCOMES, "origin", values=ORIGINS, bars=True),
        Graph("Failure share by origin", [(shares[o], VALUE_COLOURS["origin"][o]) for o in ORIGINS]),
        Graph("Gateway overhead", [(ovh[50], GOOD), (ovh[99], BAD)]),
        Graph("Time to first token", [(ttft[50], GOOD), (ttft[95], WARN)]),
        rates_by(t, "Dispatch refusals", "streamscope_proxy_dispatch_refused_total", "reason", bars=True),
        gauges_by(t, "Breakers out of rotation", "streamscope_proxy_upstream_breakers", "state", stack=True),
        Graph("Audit records evicted or dropped", [(t.rate(ev), BAD), (t.rate(dr), ALERT)], bars=True),
        one(t, "Config sync age", sync, ALERT),
        Graph("CPU (cores)", [(t.rate("streamscope_proxy_cpu_seconds_total"), INFO)]),
        Graph("Memory of limit", [(mem, ALERT)]),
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
        Tile("Admin API degraded", degraded, colour=GOOD, thresholds=[(1, BAD)], decimals=0),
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
        rates_by(t, "Agent judge calls by result", "streamscope_admin_agent_calls_total", "result", bars=True, w=18),
        rates_by(t, "Notifications dispatched", "streamscope_admin_notifications_dispatched_total", "result",
                 bars=True, w=18),
    ]
    sec["process"] = process_widgets(t, "streamscope_admin")
    return sec


def synced_share(t):
    inst = "streamscope_admin_edge_instances"
    return t.share("gateways_synced", "Gateways synced (of live)", t.gauge(inst, ("state", "=", "synced")),
                   t.gauge(inst, ("state", "=", "live")),
                   description="Of the live gateway replicas, those holding the current configuration.",
                   category="edge_fleet", gauges=True)


def admin_overview(t):
    degraded = t.gauge("streamscope_admin_degraded")
    resp = "streamscope_admin_http_responses_total"
    server_errors = t.share("server_error_share", "Admin API server error share",
                            t.rate(resp, ("class", "=", "5xx")), t.rate(resp),
                            description="Share of admin API responses that are server errors.", category="admin_http")
    mem = t.of_ceiling("memory_share", "Memory of limit", "streamscope_admin_memory_working_set_bytes",
                       "streamscope_admin_memory_limit_bytes", category="process")
    wait = t.percentiles(ACQ, by="pool", value="tenant")
    tiles = [
        Tile("Admin API degraded", degraded, colour=GOOD, thresholds=[(1, BAD)], decimals=0),
        Tile("Server errors", server_errors, colour=GOOD, thresholds=[(1, WARN), (5, BAD)]),
        Tile("Database pool in use", pool_in_use(t), colour=GOOD, thresholds=[(80, WARN), (95, BAD)]),
        Tile("Pool wait p95 (tenant)", wait[95], colour=GOOD, thresholds=[(0.05, WARN), (0.5, BAD)]),
        Tile("Gateways synced", synced_share(t), colour=BAD, thresholds=[(99, GOOD)]),
        Tile("Memory of limit", mem, colour=GOOD, thresholds=[(80, WARN), (90, BAD)]),
    ]
    locks = t.cat.label_values(t.svc, LOCK_ACQ, "lock")
    ages = worker_ages(t)
    charts = [
        rates_by(t, "Responses by status class", resp, "class"),
        one(t, "Database pool in use (of ceiling)", pool_in_use(t), ALERT),
        gauges_by(t, "Gateway replicas live and synced", "streamscope_admin_edge_instances", "state"),
        Graph("Worker runs started here", [(t.rate(LOCK_ACQ, ("lock", "=", lk), ("result", "=", "won")), PALETTE[i])
                                           for i, lk in enumerate(locks)], bars=True, w=36),
        Graph("Time since each worker last released its lock here", [(ages[lk], PALETTE[i]) for i, lk in enumerate(locks)],
              w=36),
        Graph("CPU (cores)", [(t.rate("streamscope_admin_cpu_seconds_total"), INFO)], w=36),
        Graph("Memory of limit", [(mem, ALERT)], w=36),
    ]
    return tiles + charts


# ── Triggers ────────────────────────────────────────────────────────────────


# A burn window this long is read from the hourly trends, up to the last full hour: from raw
# history, every gateway's value cache would hold days of 30-second values per item. Spelled in
# hours: Zabbix refuses a period in a larger unit than the `now/h` it is shifted to.
TREND_WINDOWS = {"6h": "6h", "3d": "72h"}


def window_text(window):
    return f"{window} (up to the last full hour)" if window in TREND_WINDOWS else window


def ratio_over(t, num, den, window):
    def mean(key):
        if window in TREND_WINDOWS:
            return f"trendavg({t.ref(key)},{TREND_WINDOWS[window]}:now/h)"
        return f"avg({t.ref(key)},{window})"
    return f"{mean(num)}/({mean(den)}+({mean(den)}=0))"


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
              f"No metrics from this {svc_word} for 10 minutes",
              f"nodata({t.ref(t.gauge(prefix + '_build_info'))},10m)=1",
              priority="WARNING", anchor="streamscopemetricsabsent",
              description=f"Zabbix has read no exposition from this {svc_word} replica for 10 minutes: it is down, "
                          "or its metrics address is not reachable from Zabbix.")
    mem = t.of_ceiling("memory_share", "Memory of limit", f"{prefix}_memory_working_set_bytes",
                       f"{prefix}_memory_limit_bytes", category="process")
    t.trigger(f"Streamscope{'Gateway' if t.svc == 'proxy' else 'Admin'}MemoryNearLimit",
              f"{svc_word.capitalize()} uses over 90% of its memory limit",
              f"min({t.ref(mem)},10m)>90", priority="WARNING", anchor="streamscopememorynearlimit", scope="capacity",
              description=f"The {svc_word}'s working set is near its container limit; past it the container is killed.")
    t.trigger("StreamscopeProcessRestarting", f"{svc_word.capitalize()} restarted at least twice in an hour",
              f"changecount({t.ref(info)},1h)>=2", priority="WARNING", anchor="streamscopeprocessrestarting",
              description="The process started again at least twice in the last hour: it is crashing, or being "
                          "killed (memory limit, failed liveness).")


def proxy_triggers(t):
    gw5xx = t.rate(OUTCOMES, ("origin", "=", "gateway"), ("class", "=", "5xx"))
    total = t.rate(OUTCOMES)
    burn_triggers(t, "Availability", "availability", gw5xx, total, AVAILABILITY_BUDGET,
                  "streamscopegatewayavailabilityburn")
    ovh = "streamscope_proxy_overhead_seconds"
    fast = t.hist_rate(ovh, "_bucket", ("le", "=", OVERHEAD_LE))
    count = t.hist_rate(ovh, "_count")
    slow = t.calc("overhead_slow_rate", f"Requests over {OVERHEAD_LE}s of overhead per second",
                  f"(last(//{count})-last(//{fast}))/(count(//{count},{RECENT})>0)", units="/s",
                  description=f"Requests that spent more than {OVERHEAD_LE} s in the gateway itself (provider time "
                              "excluded), for the overhead objective.", category="request_lifecycle")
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
    t.trigger("StreamscopeAuditOutboxFull", "Audit buffer over 95% full", f"min({t.ref(outbox)},5m)>95",
              priority="HIGH", anchor="streamscopeauditoutboxnearceiling", scope="capacity",
              description="The gateway's audit buffer is at its ceiling: the oldest records are about to be evicted.")
    t.trigger("StreamscopeAuditOutboxNearCeiling", "Audit buffer over 80% full", f"min({t.ref(outbox)},10m)>80",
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
    t.trigger("StreamscopeConfigSyncStale", "Gateway has not held current configuration for 5 minutes",
              f"min({t.ref(sync_age(t))},5m)>300", priority="HIGH", anchor="streamscopeconfigsyncstale",
              description="For over 5 minutes (or, when it has not synced since it started, for 5 minutes past its "
                          "fifth) the gateway has not been told it holds everything the control plane has for it: "
                          "revoked keys and removed providers may still be served.")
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
    wait95 = t.calc('dispatch_wait.p95_10m["outcome=dispatched"]', "Dispatch wait p95 over 10 minutes [outcome=dispatched]",
                    t.percentile_formula(stem, 95, "dispatched", "10m"), units="s",
                    description="The 95th percentile over 10 minutes of the time dispatched requests waited at the gate.",
                    category="dispatch_gate")
    t.trigger("StreamscopeDispatchWaitHigh", "Requests wait over 30 seconds for capacity (p95)",
              f"min({t.ref(wait95)},15m)>30", priority="WARNING", anchor="streamscopedispatchwaithigh", scope="performance",
              description="The slowest 5% of the requests the dispatch gate sent upstream waited more than 30 seconds "
                          "for a free slot, for 15 minutes: the capacity in front of the models is the bottleneck.")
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
    refusals = "streamscope_proxy_web_fetch_memory_refusals_total"
    for r in t.cat.label_values(t.svc, refusals, "reason"):
        t.trigger("StreamscopeWebFetchMemoryRefusals", f"Web fetches refused for memory ({r})",
                  f"avg({t.ref(t.rate(refusals, ('reason', '=', r)))},15m)*900>5", priority="WARNING",
                  anchor="streamscopewebfetchmemoryrefusals", scope="capacity",
                  description="More than 5 web fetches were refused in 15 minutes because the fetch memory budget "
                              "(WEB_FETCH_MEMORY_MIB) was busy or too small for the page.")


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
    t.trigger("StreamscopeEdgeIngestRejected", "Audit shares refused",
              f"max({t.ref(t.rate('streamscope_admin_edge_ingest_shares_total', ('outcome', '=', 'rejected')))},15m)>0",
              priority="WARNING", anchor="streamscopeedgeingestrejected",
              description="Audit shares from the gateways were refused in the last 15 minutes; the console's "
                          "notifications name what was refused.")
    inst = "streamscope_admin_edge_instances"
    live, synced = t.gauge(inst, ("state", "=", "live")), t.gauge(inst, ("state", "=", "synced"))
    behind = t.calc("gateways_not_synced", "Live gateways not holding the current configuration",
                    f"{t.fresh(live)}-{t.fresh(synced)}",
                    description="Live gateway replicas that do not hold the current configuration.",
                    category="edge_fleet")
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
    failing = t.calc("agent_calls_failing_share", "Analysis agent judge calls failing (1h)",
                     f"100*(avg(//{t.rate(calls, ('result', '=~', 'failed|model_unavailable'))},1h))"
                     f"/(avg(//{t.rate(calls)},1h)+(avg(//{t.rate(calls)},1h)=0))"
                     f"/(count(//{t.rate(calls)},{RECENT})>0)", units="%",
                     description="Share of the agent's judge calls in the last hour that failed or found the model "
                                 "unavailable.", category="leader_workers")
    t.trigger("StreamscopeAgentCallsFailing", "Most of the analysis agent's judge calls fail",
              f"min({t.ref(failing)},15m)>50", priority="WARNING", anchor="streamscopeagentcallsfailing",
              description="Most of the agent's calls to its judge model failed or found the model unavailable in the "
                          "last hour; sessions are not being analysed.")
    t.trigger("StreamscopeNotificationsFailing", "Notifications failed to reach their channel",
              f"max({t.ref(t.rate('streamscope_admin_notifications_dispatched_total', ('result', '=', 'failed')))},30m)>0",
              priority="WARNING", anchor="streamscopenotificationsfailing",
              description="Notifications could not be delivered to their channel in the last 30 minutes.")


# Prometheus alerts with no Zabbix trigger, and why.
NOT_TRANSLATED = {}


# ── Assembly ────────────────────────────────────────────────────────────────


def widget(t, w, x, y):
    base = {"x": str(x), "y": str(y), "width": str(w.w), "height": str(w.h)}
    if isinstance(w, Tile):
        t.shown_refs.append(w.key)
        item = t.items[w.key]
        fields = [field("ITEM", "itemid.0", {"host": t.host, "key": w.key}),
                  field("INTEGER", "show.0", "1"), field("INTEGER", "show.1", "2"),
                  field("STRING", "description", w.title), field("STRING", "bg_color", w.colour)]
        if w.decimals is not None:
            fields.append(field("INTEGER", "decimal_places", str(w.decimals)))
        for i, (value, colour) in enumerate(w.thresholds):
            fields += [field("STRING", f"thresholds.{i}.color", colour),
                       field("STRING", f"thresholds.{i}.threshold", f"{value:g}")]
        if item.get("value_type") == "CHAR":
            fields = [f for f in fields if f["name"] != "bg_color"]
        return dict({"type": "item", "name": w.title, "hide_header": "YES"}, **base, fields=fields)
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
        kind = 3 if w.bars else (2 if w.staircase else 0)
        if kind:
            fields.append(field("INTEGER", f"ds.{i}.type", str(kind)))
        if w.stack or w.bars:
            fields.append(field("INTEGER", f"ds.{i}.stacked", "1"))
        if w.stack:
            fields.append(field("INTEGER", f"ds.{i}.fill", "5"))
        elif not w.bars:
            fields.append(field("INTEGER", f"ds.{i}.fill", "0"))
    # Zabbix prefixes each legend entry with the host name: one column keeps the item name readable
    # for a few series, more columns keep a long list short.
    # A pattern data set names as many items as discovery made: give it room for a long list.
    entries = sum(8 if isinstance(ref, Pattern) else 1 for ref, _ in w.series)
    columns = 1 if entries <= 4 else (2 if entries <= 8 else 3)
    lines = max(1, min(10, -(-entries // columns)))
    fields += [field("STRING", "lefty_min", "0"), field("INTEGER", "simple_triggers", "1"),
               field("INTEGER", "legend_lines", str(lines)), field("INTEGER", "legend_columns", str(columns))]
    return dict({"type": "svggraph", "name": w.title}, **base, fields=fields)


def page(t, name, widgets):
    out, x, y, row_h = [], 0, 0, 0
    for w in widgets:
        if x + w.w > GRID:
            x, y, row_h = 0, y + row_h, 0
        out.append(widget(t, w, x, y))
        x += w.w
        row_h = max(row_h, w.h)
    return {"name": name, "widgets": out}


def dashboard(t, overview, sections):
    pages = [page(t, "Overview", overview)]
    known = {c["id"]: c for c in t.cat.categories}
    order = [c["id"] for c in sorted((c for c in t.cat.categories if c["service"] == t.svc),
                                     key=lambda c: c["id"] == "process")]
    if set(sections) - set(known):
        raise SystemExit(f"generate.py: sections with no catalog category: {sorted(set(sections) - set(known))}")
    if "process" not in order:
        order.append("process")  # the catalog lists the process category once, under the gateway
    if set(sections) - set(order):
        raise SystemExit(f"generate.py: sections on no page: {sorted(set(sections) - set(order))}")
    for cid in order:
        if cid in sections:
            pages.append(page(t, known[cid]["title"], sections[cid]))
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


def template_object(t, overview, sections):
    items = [t.items[k] for k in sorted(t.items)]
    ordered = []
    for i in items:
        o = {"uuid": i["uuid"], "name": i["name"], "type": i["type"], "key": i["key"]}
        for k in ("delay", "history", "value_type", "trends", "units", "params", "description", "timeout", "url",
                  "preprocessing", "master_item", "tags"):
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
        "dashboards": [dashboard(t, overview, sections)],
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
    p_overview, p_sections = proxy_overview(proxy), proxy_sections(proxy)
    proxy_triggers(proxy)
    a_overview, a_sections = admin_overview(admin), admin_sections(admin)
    admin_triggers(admin)
    templates = [proxy, admin]
    check_alerts(templates)
    check_runbooks(tr["url"] for t in templates for tr in t.triggers)
    for t in templates:
        check_references(t)
    triggers = sorted((tr for t in templates for tr in t.triggers), key=lambda tr: (tr["name"], tr["expression"]))
    names = [tr["name"] for tr in triggers]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise SystemExit(f"generate.py: triggers sharing a name: {dupes}")
    objects = [template_object(proxy, p_overview, p_sections), template_object(admin, a_overview, a_sections)]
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
