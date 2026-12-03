# Kibana dashboards

`streamscope-dashboards.ndjson` holds a data view and three dashboards for the Prometheus metrics the
gateway and the admin API publish on their metrics listener (and `alert-rules.json` alerting rules, § 3):

- **Streamscope AI — Essential**: does anything need action now? Eight fleet-wide status tiles: each
  turns red at a critical alert's limit; amber is an early sign below it (its subtitle states the
  limit). Then requests by result and latency for context:

  | Tile | Reads | Amber | Red |
  |---|---|---|---|
  | Gateways reporting | gateway replicas whose metrics arrived in the last 10 minutes | — | 0 |
  | Server errors we cause (1h) | the gateways' own server errors (5xx) among the requests they ended (0 % with no request) | 0.1 % (the budget) | 1.44 % (14.4× the budget) |
  | Requests slowed by the gateway (1h) | requests that spent over 65.536 ms in the gateway itself (approximate near the bound: Elasticsearch interpolates within the histogram's buckets; 0 % with no request) | 1 % (the budget) | 14.4 % (14.4× the budget) |
  | Audit records lost (10m) | audit records evicted or dropped | — | above 0 |
  | Audit buffer (fullest) | the fullest audit buffer against its ceiling (0 where no ceiling is set) | 80 % | 95 % |
  | Config age (oldest) | time since the most out-of-date gateway held current configuration, each at its last scrape (one that has not synced since it started reads the time since it started, so a gateway that cannot sync turns red 5 minutes after it starts) | 2 min | 5 min |
  | Control plane | 1 when an admin API replica booted degraded or none reports; replicas reporting beside it | — | 1 |
  | Database waits timed out (10m) | requests that gave up waiting for a database connection | above 0 (its alert is a warning) | — |

  The two share tiles turn red at 14.4× the budget over the last hour (the fast-burn alert's
  limit). A tile reads its own window — the last hour, the last 10
  minutes, or the last scrapes — at the end of the picked time range; the window holds only when the
  range is at least that long (a shorter range shortens it).
- **Streamscope AI — Gateway**: every gateway metric, in six groups — Traffic & errors (with
  failures in five kinds: access, limits and load, request refused, provider, other), Latency &
  queueing, Providers, Audit & sync, Tools, Resources — one section per subsystem within.
- **Streamscope AI — Control plane**: every admin API metric, one section per subsystem.

The Gateway and Control plane dashboards have a **Service** and a **Replica** control; Essential has
none, being fleet-wide. Each dashboard links to the other two. The metric
catalog the dashboards are built from — every family, its type, unit, labels and meaning — is
[`../metrics.json`](../metrics.json).

**Minimum version:** Kibana and Elasticsearch **8.19**. The saved objects import unchanged into 9.x.

## 1. Ingest the metrics

The dashboards read the documents the Elastic **Prometheus integration** (`collector` metricset)
writes, with **Use Types** and **Rate Counters** on: a counter arrives as
`prometheus.<name>.counter` and `prometheus.<name>.rate` (the increase since the previous scrape), a
gauge as `prometheus.<name>.value`, a histogram as `prometheus.<name>.histogram`, and each label as
`prometheus.labels.<label>`, beside `prometheus.labels.instance` (the scraped host and port).

Scrape **every replica's own metrics address**, not one address behind a load balancer: the
dashboards show one series per replica, and counters from replicas taking turns behind one address
would not add up. Scrape the gateway and the admin API as two inputs, each setting the `job` label
the Service control lists.

### Elastic Agent (standalone policy)

Install the Prometheus integration's assets first (Kibana → Integrations → Prometheus → Settings →
Install Prometheus assets), so its index template maps the histograms. Then, in `elastic-agent.yml`:

```yaml
inputs:
  - id: streamscope-gateway
    type: prometheus/metrics
    use_output: default
    data_stream:
      namespace: default
    streams:
      - id: streamscope-gateway-collector
        data_stream:
          dataset: prometheus.collector
          type: metrics
        metricsets: [collector]
        hosts:
          - https://metrics-gateway-1.example.com
          - https://metrics-gateway-2.example.com
        metrics_path: /metrics
        period: 10s
        use_types: true
        rate_counters: true
        ssl.certificate_authorities: ["/etc/elastic-agent/ca.pem"]
        processors:
          - add_fields:
              target: prometheus.labels
              fields:
                job: streamscope-gateway
  - id: streamscope-api
    type: prometheus/metrics
    use_output: default
    data_stream:
      namespace: default
    streams:
      - id: streamscope-api-collector
        data_stream:
          dataset: prometheus.collector
          type: metrics
        metricsets: [collector]
        hosts:
          - https://metrics-api-1.example.com
          - https://metrics-api-2.example.com
        metrics_path: /metrics
        period: 10s
        use_types: true
        rate_counters: true
        ssl.certificate_authorities: ["/etc/elastic-agent/ca.pem"]
        processors:
          - add_fields:
              target: prometheus.labels
              fields:
                job: streamscope-api
```

With a Fleet-managed agent, add the Prometheus integration to the policy twice (gateway, admin
API), set the hosts, turn on **Use Types** and **Rate Counters**, and add the `add_fields`
processor above under the integration's advanced options.

### Metricbeat

The `prometheus` module produces the same fields (in `metricbeat-*` indices, which the data view
also covers):

```yaml
metricbeat.modules:
  - module: prometheus
    metricsets: [collector]
    hosts: ["https://metrics-gateway-1.example.com", "https://metrics-gateway-2.example.com"]
    metrics_path: /metrics
    period: 10s
    use_types: true
    rate_counters: true
    ssl.certificate_authorities: ["/etc/metricbeat/ca.pem"]
    processors:
      - add_fields: {target: prometheus.labels, fields: {job: streamscope-gateway}}
  - module: prometheus
    metricsets: [collector]
    hosts: ["https://metrics-api-1.example.com", "https://metrics-api-2.example.com"]
    metrics_path: /metrics
    period: 10s
    use_types: true
    rate_counters: true
    ssl.certificate_authorities: ["/etc/metricbeat/ca.pem"]
    processors:
      - add_fields: {target: prometheus.labels, fields: {job: streamscope-api}}
```

The metrics endpoint is unauthenticated and carries no tenant data; keep it on a network only your
collector reaches.

## 2. Import the dashboards

In Kibana: **Stack Management → Saved Objects → Import**, choose `streamscope-dashboards.ndjson`,
and allow it to overwrite objects with the same id when updating. Or through the API:

```sh
curl -u <user> -H 'kbn-xsrf: true' \
  -X POST 'https://<kibana>/api/saved_objects/_import?overwrite=true' \
  --form file=@streamscope-dashboards.ndjson
```

The data view (`Streamscope AI metrics`, over `metrics-prometheus.collector-*,metricbeat-*`) carries
four runtime fields the dashboards chart — uptime, configuration sync age and time since each
background worker last released its lock after a run, each the scrape time minus a timestamp the
services publish, and the audit buffer's share of its ceiling.
If your collector writes to other indices, edit the data view's index pattern after the import.

## 3. Alerting rules

`alert-rules.json` holds four Kibana alerting rules for conditions the Essential dashboard also
shows, as Elasticsearch query rules in ES|QL, each raising an alert while a replica is in breach. The
server-errors rule has a limit of its own (1 % over 15 minutes), not the tile's:

| Rule | Fires when |
|---|---|
| audit records lost | a gateway evicted or dropped an audit record in the last 10 minutes |
| admin API booted degraded | an admin API replica reported a degraded boot for 2 minutes |
| gateway configuration stale | a gateway has not held current configuration for over 5 minutes, for 5 minutes |
| gateway server errors above 1 % | over 15 minutes, more than 1 % of the requests a gateway job ended were its own server errors |

Saved Objects import takes rules only in Kibana's own export format, and an imported rule arrives
disabled, to be enabled by hand. `install-rules.py` (Python 3, standard library only) instead
creates them enabled through Kibana's alerting API, under fixed ids, and updates them on a later
run, keeping the actions you have added:

```sh
KIBANA_API_KEY=<encoded API key> python3 -I install-rules.py --kibana https://<kibana> [--space <space>]
```

(or `KIBANA_USER` and `KIBANA_PASSWORD`). The account needs the Rules privilege in that space. Add
an action (an email, a Slack or a webhook connector) to each rule in **Stack Management → Rules** to
be notified; without one, the alerts show only on the rule's page. If your
collector writes to other indices, pass them with `--index`. Each rule's runbook is the Operator
Guide section `install-rules.py` prints beside it.

## Regenerating

The NDJSON is generated from the catalog; do not edit it by hand. After a change to `metrics.json`,
from the repository root:

```sh
python3 -I docs/monitoring/kibana/generate.py          # rewrite streamscope-dashboards.ndjson and alert-rules.json
python3 -I docs/monitoring/kibana/generate.py --check  # exit 1 if it is out of date
```

The generator refuses to write dashboards that read a field the catalog does not list, or that
leave a catalog family uncharted without a stated reason.
