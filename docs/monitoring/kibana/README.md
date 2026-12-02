# Kibana dashboards

`streamscope-dashboards.ndjson` holds a data view and three dashboards for the Prometheus metrics the
gateway and the admin API publish on their metrics listener (and `alert-rules.json` alerting rules, § 3):

- **Streamscope AI — Overview**: the few signals that say healthy or not — request rate, the
  share of requests that failed by whose doing (the gateway's, the upstream's, the client's),
  gateway overhead, time to first token, active streams, dispatch queue and refusals, the audit
  outbox (depth, evictions, drops), configuration sync age, open breakers, CPU and memory against
  the limit per replica, a degraded admin API boot, admin API responses, database pool use and
  wait, gateway replicas live and synced, and the background workers' runs.
- **Streamscope AI — Gateway**: every gateway metric, one section per subsystem.
- **Streamscope AI — Control plane**: every admin API metric, one section per subsystem.

Each dashboard has a **Service** and a **Replica** control and links to the other two. The metric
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
three runtime fields the dashboards chart — uptime, configuration sync age and time since each
background worker last released its lock after a run — each the scrape time minus a timestamp the services publish.
If your collector writes to other indices, edit the data view's index pattern after the import.

## 3. Alerting rules

`alert-rules.json` holds Kibana alerting rules for the Overview's critical tiles, as Elasticsearch
query rules in ES|QL, each raising an alert while a replica is in breach:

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
