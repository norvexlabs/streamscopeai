# Prometheus rules

`rules.yaml` has the alerts for the gateway and the admin API, and the recording rules they need.

Each alert has:

- a `severity`: `critical` means "act now", `warning` means "look today";
- a `runbook_url`: the section of the Operator Guide that says what to check and what to do;
- a `panel`: the title of the dashboard panel that shows the problem, if there is one.

| Group | What it watches |
|---|---|
| `streamscope-slo` | the gateway's own errors (at most 0.1 % of requests) and the delay it adds (99 % of requests at most 65.5 ms). An alert fires when the errors come too fast for this objective: over one hour, six hours or three days |
| `streamscope-gateway` | providers that fail, capacity, limits, lost or late audit records, configuration, the guardrail |
| `streamscope-control-plane` | the admin API, its database connections, refused audit records, background jobs, notifications, exports, sign-ins |
| `streamscope-processes` | memory near its limit, restarts, a service that does not answer |
| `streamscope-postgres-cloudnativepg`, `streamscope-postgres-exporter` | PostgreSQL, from the metrics of CloudNativePG (`cnpg_*`) or of `postgres_exporter` (`pg_*`). A group is silent when you do not have its exporter |

An alert on a share of requests (for example "10 % of the calls failed") also needs at least 5
failures. One failed request at night does not wake anybody.

## Load the rules

```yaml
# prometheus.yml
rule_files:
  - /etc/prometheus/streamscope/rules.yaml
```

Scrape each service as a job of its own, and each replica as a target of its own.

On Kubernetes with the Prometheus Operator, the chart renders the same rules as a `PrometheusRule`:
set `metrics.prometheusRule.enabled: true`, and in `metrics.prometheusRule.labels` the labels that
your Prometheus selects rules by.

To change a limit, copy the file and edit the copy.

## Test the rules

In `tests.yaml`, each alert fires on one input and stays silent on another:

```sh
docker run --rm -v "$PWD":/w -w /w --entrypoint promtool prom/prometheus:v3.16.0 check rules rules.yaml
docker run --rm -v "$PWD":/w -w /w --entrypoint promtool prom/prometheus:v3.16.0 test rules tests.yaml
```

## Change the rules

Do not edit `rules.yaml`. The limits that an alert shares with a tile of the dashboard are in
[`../panels.py`](../panels.py); the alerts are in `generate.py`. From the repository root:

```sh
python3 -I docs/monitoring/prometheus/generate.py          # write rules.yaml and the chart's copy
python3 -I docs/monitoring/prometheus/generate.py --check  # exit 1 if one is out of date
```

The generator refuses an expression that reads a metric, a label or a label value that the
[metric catalog](../metrics.json) does not have, and a runbook that the Operator Guide does not have.
