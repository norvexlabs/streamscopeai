# Prometheus rules

`rules.yaml` holds recording rules and alerts for the metrics the gateway and the admin API publish
on their metrics listener. Every alert has a `severity` (`critical` pages, `warning` opens a ticket)
and a `runbook_url`: a section of the Operator Guide (§ E, *Monitoring — Prometheus metrics*).

- **Objectives** (`streamscope-slo-recording`, `streamscope-slo`): the gateway's own server errors
  (at most 0.1 % of the requests it ends: `request_outcomes_total{origin="gateway",class="5xx"}`)
  and its overhead (99 % of requests at most 65.5 ms in the gateway). Each is watched by the
  multi-window, multi-burn-rate alerts of the SRE workbook: 14.4× over 1 h and 5 min, 6× over 6 h
  and 30 min (critical), 1× over 3 days and 6 h (warning).
- **Gateway** (`streamscope-gateway`) and **control plane** (`streamscope-control-plane`):
  symptoms — audit records lost, the audit buffer near its ceiling or not draining, stale
  configuration, open breakers, capacity refusals, quiet engines, full MCP session maps, web fetches
  refused for memory, a degraded admin API, server errors, database connection waits, audit shares
  refused, gateways behind on configuration, a stalled background worker, memory near the limit,
  restarts, and services absent from the scrape.
- **PostgreSQL** (`streamscope-postgres-cloudnativepg`, `streamscope-postgres-exporter`): read the
  metrics of CloudNativePG's exporter (`cnpg_*`) or the community `postgres_exporter` (`pg_*`);
  each group stays silent without its exporter.

The expressions group by `job` and `instance` and assume each service is scraped as a job of its
own, every replica as its own target.

## Load the rules

```yaml
# prometheus.yml
rule_files:
  - /etc/prometheus/streamscope/rules.yaml
```

On Kubernetes with the Prometheus Operator, the chart renders the same rules as a `PrometheusRule`
(`metrics.prometheusRule.enabled: true`, with the labels your Prometheus selects rules by in
`metrics.prometheusRule.labels`).

The objectives are fixed in the file; to change one, copy it and edit the expressions. A background
worker is held to the wait its own loop reports (`streamscope_admin_worker_interval_seconds`), so a
changed setting needs no edit.

## Test the rules

`tests.yaml` holds `promtool` unit tests: each alert fires on one input and stays silent on
another. Run them with the Prometheus image's own `promtool`:

```sh
docker run --rm -v "$PWD":/w -w /w --entrypoint promtool prom/prometheus:v3.16.0 check rules rules.yaml
docker run --rm -v "$PWD":/w -w /w --entrypoint promtool prom/prometheus:v3.16.0 test rules tests.yaml
```

## Regenerating

`rules.yaml` is generated from the metric catalog (`../metrics.json`); do not edit it by hand. From
the repository root:

```sh
python3 -I docs/monitoring/prometheus/generate.py          # rewrite rules.yaml and the chart's copy
python3 -I docs/monitoring/prometheus/generate.py --check  # exit 1 if either is out of date
```

The generator refuses an expression that reads a series, a label or a label value the catalog does
not declare, and a runbook link to no section of the Operator Guide.
