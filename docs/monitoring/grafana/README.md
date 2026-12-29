# Grafana dashboard

`streamscope.json` is one dashboard for the gateway and the admin API. It answers one question first:
does something need attention?

- **The list at the top** has the alerts that fire now. It reads them from Prometheus, so load
  [the alert rules](../prometheus/README.md) there first: without them, the list is always empty.
- **The twelve tiles** show a figure, its limit, and **OK**, **Warning** or **Critical**. A plain tile is
  healthy. Amber means "look today", red means "act now". The limit of a tile is the limit of its alert.
  Select a tile to open the chart that says why.
- **The charts below** show why. They are in rows: Gateway, Providers, Capacity, Audit and
  configuration, Tools and guardrail, Control plane, Database and background jobs, Resources. A red
  dashed line is the limit of an alert. It appears when the figure comes near it.

Each panel has a description: put the pointer on its **i**. A chart that shows only failures says
"none" when there is nothing to show.

**Minimum version:** Grafana 10.4.

## Scrape the metrics

Scrape **every replica at its own metrics address**. Use one job for the gateway and one job for the
admin API:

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

`/metrics` has everything the dashboard and the alerts read. There is a second page,
`/metrics/debug`, for support. Do not scrape it every day.

## Import the dashboard

1. In Grafana, open **Dashboards → New → Import**.
2. Upload `streamscope.json`.
3. Choose your Prometheus data source at the top of the dashboard.

Or provision it from a directory. On Kubernetes, the chart's `metrics.grafanaDashboards.enabled`
renders it as a ConfigMap for Grafana's dashboard sidecar. The label that the sidecar watches is
`metrics.grafanaDashboards.labels` (by default `grafana_dashboard: "1"`).

At the top of the dashboard, **Service** and **Replica** limit every panel to the replicas that you
choose. Leave them on **All** to read the tiles: with one service only, the tiles of the other one
have no data.

## Change the dashboard

Do not edit the JSON file. The panels are defined in [`../panels.py`](../panels.py), once for
Grafana, Kibana and Zabbix. From the repository root:

```sh
python3 -I docs/monitoring/grafana/generate.py          # write the dashboard and the chart's copy
python3 -I docs/monitoring/grafana/generate.py --check  # exit 1 if one is out of date
```

The generator refuses a query that reads a metric, a label or a label value that the
[metric catalog](../metrics.json) does not have.
