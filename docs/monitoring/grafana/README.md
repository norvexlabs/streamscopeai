# Grafana dashboards

Three dashboards for the Prometheus metrics the gateway and the admin API publish on their metrics
listener, charting what the Kibana dashboards beside them chart:

- **Streamscope AI — Overview** (`streamscope-overview.json`): the few signals that say healthy or
  not — request rate, the share of requests that failed by whose doing, gateway overhead, time to
  first token, the dispatch gate, the audit buffer, configuration sync age, open breakers, CPU and
  memory against the limit, a degraded admin API boot, database pool use and wait, gateway
  replicas live and synced, and the background workers.
- **Streamscope AI — Gateway** (`streamscope-gateway.json`): every gateway metric, one row per
  subsystem.
- **Streamscope AI — Control plane** (`streamscope-control-plane.json`): every admin API metric, one
  row per subsystem.

Each has a **Data source**, a **Service** (`job`) and a **Replica** (`instance`) control, and links
to the other two. The metric catalog the dashboards are built from is [`../metrics.json`](../metrics.json).

**Minimum version:** Grafana 10.4.

## Scrape the metrics

Scrape **every replica's own metrics address**, the gateway and the admin API as two jobs: the
Service control lists the jobs that report the services' build information.

```yaml
scrape_configs:
  - job_name: streamscope-gateway
    scheme: https
    static_configs:
      - targets: [metrics-gateway-1.example.com, metrics-gateway-2.example.com]
  - job_name: streamscope-api
    scheme: https
    static_configs:
      - targets: [metrics-api-1.example.com, metrics-api-2.example.com]
```

On Kubernetes, the chart's `metrics.serviceMonitor.enabled` does this for the Prometheus Operator.

## Import the dashboards

**Dashboards → New → Import**, upload each JSON file, and pick the Prometheus data source. Or
provision them from a directory (a dashboard provider whose `path` holds the three files). On
Kubernetes, the chart's `metrics.grafanaDashboards.enabled` renders them as ConfigMaps for Grafana's
dashboard sidecar (the label it watches is `metrics.grafanaDashboards.labels`, by default
`grafana_dashboard: "1"`).

## Regenerating

The JSON is generated from the catalog; do not edit it by hand. From the repository root:

```sh
python3 -I docs/monitoring/grafana/generate.py          # rewrite the dashboards and the chart's copies
python3 -I docs/monitoring/grafana/generate.py --check  # exit 1 if any is out of date
```

The generator refuses a query that reads a series, a label or a label value the catalog does not
declare, and a catalog family charted nowhere without a stated reason.
