# Grafana dashboards

Three dashboards for the Prometheus metrics the gateway and the admin API publish on their metrics
listener, charting what the Kibana dashboards beside them chart:

- **Streamscope AI — Essential** (`streamscope-overview.json`): does anything need action now? Eight
  tiles across every gateway and admin API replica, each green, amber or red from its limit alone,
  with the limit written inside the tile. A tile turns red at a critical alert's limit (from the
  published Prometheus rules); amber is an early sign below it. The tiles apply none of the alerts'
  `for:` holds or short windows, so a tile can turn red a little before its alert fires:

  | Tile | Green | Amber | Red |
  |---|---|---|---|
  | Gateways reporting | 1 or more | | 0 |
  | Server errors we cause (1h): 5xx the gateway caused, of all requests | under 0.1 % | 0.1 % (the budget) | 1.44 % (14.4× the budget over the last hour: the fast-burn alert's limit) |
  | Requests slowed by the gateway (1h): overhead over 65.536 ms | under 1 % | 1 % (the budget) | 14.4 % (14.4× the budget) |
  | Audit records lost (10m) | 0 | | above 0 |
  | Audit buffer (fullest replica, of its ceiling) | under 80 % | 80 % | 95 % |
  | Config age (oldest replica; one that has not synced since it started counts from its start) | under 2 min | 2 min | 5 min |
  | Control plane: degraded, and admin API replicas reporting | OK, 1 or more | | degraded, or none reporting |
  | Database waits timed out (10m) | 0 | above 0 (its alert is a warning) | |

  Below them, two graphs give the context: requests by result (OK, client error, provider error,
  gateway error) and latency (gateway overhead p99 beside time to first token p95). The two
  error-budget tiles read recording rules of the published Prometheus rules
  (`streamscope:gateway_availability_errors:ratio_rate1h`, `streamscope:gateway_overhead_slow:ratio_rate1h`),
  so **load the rules** (on Kubernetes, the chart's `metrics.prometheusRule.enabled`): without them those
  two tiles read No data. An hour without a request reads "no traffic". Essential has no Service or Replica control: it always reads
  the whole fleet.
- **Streamscope AI — Gateway** (`streamscope-gateway.json`): every gateway metric, in six rows by the
  question they answer — Traffic & errors (open), then Latency & queueing, Providers, Audit & sync,
  Tools and Resources (collapsed: click a row to open it). Each subsystem in a row is introduced by
  its name and what it measures. Traffic & errors includes **Failures by kind**, the failed requests
  in five kinds of reason: access, limits & load, request refused, provider, other.
- **Streamscope AI — Control plane** (`streamscope-control-plane.json`): every admin API metric, one
  row per subsystem.

A tile coloured green, amber or red states a status; a plain count is shown in the neutral text
colour. Series colours follow their meaning (5xx and gateway failures red, upstream orange, served
green) on every dashboard.

Each has a **Data source** control and links to the other two; Gateway and Control plane also have
a **Service** (`job`) and a **Replica** (`instance`) control. The metric catalog the dashboards are built from is [`../metrics.json`](../metrics.json).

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
declare, a catalog family charted nowhere without a stated reason, a gateway category on no row of
the Gateway dashboard, and an outcome reason in no kind of **Failures by kind**.
