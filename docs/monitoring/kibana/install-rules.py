#!/usr/bin/env python3
"""Create or update the Streamscope AI alerting rules in Kibana, through its alerting API.

Reads `alert-rules.json` beside this script and, for each rule, creates it under its fixed id
(`POST /api/alerting/rule/<id>`), or updates it when it exists (`PUT`), so running it again after an
upgrade brings the rules up to date. A rule raises an alert while its ES|QL query returns a row; add
the actions (connectors) you want on each rule in Kibana afterwards — an update keeps them.

    python3 -I install-rules.py --kibana https://kibana.example.com [--space SPACE]
        [--index PATTERN] [--ca FILE] [--insecure] [--dry-run]

Credentials come from the environment, never the command line: KIBANA_API_KEY (an encoded API key),
or KIBANA_USER and KIBANA_PASSWORD. The account needs the "Rules" privilege of Stack Management
(Kibana privilege `alerting` all, or the built-in `editor` role) in the space. `--index` replaces
the indices the rules read (default: the Elastic Agent and Metricbeat Prometheus indices).
Standard library only.
"""
import argparse
import base64
import json
import os
import pathlib
import ssl
import sys
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_INDEX = "metrics-prometheus.collector-*,metricbeat-*"
UPDATABLE = ("name", "tags", "schedule", "params", "alert_delay")
ACTION_FIELDS = ("group", "id", "params", "frequency", "uuid", "alerts_filter", "use_alert_data_for_template")


def request(base, method, path, auth, ctx, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("kbn-xsrf", "streamscope-install-rules")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {"message": text[:500]}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--kibana", required=True, help="Kibana base URL")
    ap.add_argument("--space", default="", help="Kibana space id (default: the default space)")
    ap.add_argument("--rules", type=pathlib.Path, default=HERE / "alert-rules.json")
    ap.add_argument("--index", default=DEFAULT_INDEX, help="indices the rules read, comma-separated")
    ap.add_argument("--ca", help="CA bundle that signs Kibana's certificate")
    ap.add_argument("--insecure", action="store_true", help="do not verify Kibana's certificate")
    ap.add_argument("--dry-run", action="store_true", help="print the requests, send nothing")
    a = ap.parse_args()

    if os.environ.get("KIBANA_API_KEY"):
        auth = "ApiKey " + os.environ["KIBANA_API_KEY"]
    elif os.environ.get("KIBANA_USER") and os.environ.get("KIBANA_PASSWORD"):
        auth = "Basic " + base64.b64encode(
            f"{os.environ['KIBANA_USER']}:{os.environ['KIBANA_PASSWORD']}".encode()).decode()
    elif a.dry_run:
        auth = ""
    else:
        print("install-rules.py: set KIBANA_API_KEY, or KIBANA_USER and KIBANA_PASSWORD", file=sys.stderr)
        return 2
    ctx = ssl.create_default_context(cafile=a.ca)
    if a.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    base = a.kibana.rstrip("/") + (f"/s/{a.space}" if a.space else "")

    rules = json.loads(a.rules.read_text(encoding="utf-8"))["rules"]
    failed = 0
    for entry in rules:
        rid, rule = entry["id"], json.loads(json.dumps(entry["rule"]))
        esql = rule["params"]["esqlQuery"]["esql"]
        if not esql.startswith("FROM " + DEFAULT_INDEX):
            print(f"install-rules.py: {rid}: unexpected query start", file=sys.stderr)
            return 1
        rule["params"]["esqlQuery"]["esql"] = "FROM " + a.index + esql[len("FROM " + DEFAULT_INDEX):]
        path = f"/api/alerting/rule/{rid}"
        if a.dry_run:
            print(f"PUT-or-POST {base}{path}\n{json.dumps(rule, indent=2)}")
            continue
        status, current = request(base, "GET", path, auth, ctx)
        if status == 404:
            status, body = request(base, "POST", path, auth, ctx, rule)
            verb = "created"
        elif status == 200:
            update = {k: rule[k] for k in UPDATABLE}
            # Keep the actions added in Kibana, in the shape an update takes.
            update["actions"] = [{k: v for k, v in act.items() if k in ACTION_FIELDS}
                                 for act in current.get("actions", [])]
            status, body = request(base, "PUT", path, auth, ctx, update)
            verb = "updated"
        else:
            body = current
        if status == 200:
            print(f"{verb} {rid}: {rule['name']} (runbook: {entry['runbook_url']})")
        else:
            failed += 1
            print(f"install-rules.py: {rid}: HTTP {status}: {body.get('message', body)}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
