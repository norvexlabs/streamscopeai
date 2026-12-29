# Kibana dashboard and alerts

These files show in Kibana if your Streamscope AI installation is healthy. Streamscope AI has two services: the
**gateway**, which carries the requests of your users to the AI providers, and the **admin API**, which runs the
console and stores the audit trail. Each service publishes numbers about itself, called metrics. Elastic Agent
collects them, and this dashboard draws them.

| File | What it is |
|---|---|
| `streamscope-dashboards.ndjson` | The dashboard **Streamscope AI**, and the data view it reads |
| `alert-rules.json` | The alerting rules |
| `install-rules.py` | The script that creates the rules in Kibana |

The dashboard answers two questions:

1. **Is everything healthy?** Twelve tiles, one for each part. A tile with no colour is healthy. An amber tile needs a
   look today. A red tile needs action now. The small text under the title is the limit.
   [Read the tiles](../../OPERATOR_GUIDE.md#read-the-tiles) explains each one.
2. **Why not?** Under the tiles, each part has a row with two to four charts. Each row starts with the question that it
   answers. A dashed red line is the limit.

Above the tiles, a list shows the alerts that fire now. It needs the alerting rules of [step 3](#3-create-the-alerting-rules),
and it shows the critical alerts only.

Hold the mouse over a panel and select **ⓘ** to read what it shows and what to do.

You need Kibana and Elasticsearch **8.19** or later.

## 1. Collect the metrics

Use the **Prometheus integration** of Elastic Agent, with its `collector` data stream. Three settings matter:

- **Use Types** and **Rate Counters** are on. Without them, the panels find no data.
- **Each replica has its own address** in `hosts`. Do not use one address in front of several replicas: their
  counters would mix.
- **The gateway and the admin API are two inputs**, and each sets the label `job`. The dashboard's **Service**
  menu lists these names.

The path is `/metrics`. A period of 10 seconds is right. Do not use more than one minute.

### Elastic Agent (standalone policy)

First install the integration's assets in Kibana: **Integrations → Prometheus → Settings → Install Prometheus
assets**. Elasticsearch then knows how to store the histograms. Then write this in `elastic-agent.yml`:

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
              target: prometheus
              fields:
                labels:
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
              target: prometheus
              fields:
                labels:
                  job: streamscope-api
```

If Fleet manages your agent, add the Prometheus integration to the policy twice: once for the gateway, once for
the admin API. Set the hosts, turn on **Use Types** and **Rate Counters**, and add the `add_fields` processor above
in the advanced options.

### Metricbeat

Metricbeat writes the same fields, in the indices `metricbeat-*`. The dashboard reads them too.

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
      - add_fields: {target: prometheus, fields: {labels: {job: streamscope-gateway}}}
  - module: prometheus
    metricsets: [collector]
    hosts: ["https://metrics-api-1.example.com", "https://metrics-api-2.example.com"]
    metrics_path: /metrics
    period: 10s
    use_types: true
    rate_counters: true
    ssl.certificate_authorities: ["/etc/metricbeat/ca.pem"]
    processors:
      - add_fields: {target: prometheus, fields: {labels: {job: streamscope-api}}}
```

The metrics address needs no sign-in, and holds no data of your organisations. Let only your collector reach it.

## 2. Import the dashboard

In Kibana, open **Stack Management → Saved Objects → Import** and choose `streamscope-dashboards.ndjson`. To update,
import the new file and let it replace the objects. You can also use the API:

```sh
curl -u <user> -H 'kbn-xsrf: true' \
  -X POST 'https://<kibana>/api/saved_objects/_import?overwrite=true' \
  --form file=@streamscope-dashboards.ndjson
```

Then open **Dashboards → Streamscope AI**.

If your collector writes to other indices, change the index pattern of the data view **Streamscope AI metrics**.

### Good to know

- **N/A**, or a tile with no number, means that there was nothing to measure: no request, or no metrics.
- **"of 2" above a number** is how many there are in all. The tile **Gateways** with *of 2* and *1* means that 1 of
  2 gateways reports. A gateway that reported in the last hour counts.
- **The tile Providers** counts the providers that fail. *0 failing* means that all of them answer.
- **Time since each job last succeeded** compares each job with the time it may take. At 100 % the job is overdue, and
  its bar is orange.
- **The list of alerts is also empty** if the rules are not installed, or if your role cannot read the indices
  `.alerts-stack.alerts-*`. The role `viewer` of Elasticsearch can read them.
- **If a chart has many lines**, scroll in its legend to see all the names. In a narrow window, a legend shows two names.
- **Some charts show their limit only when a line comes near it.** Far below the limit, the line would be flat.
- **No results found** on a chart of failures means that nothing failed.
- **Before the first request**, some panels have a small red mark: Elasticsearch does not know these fields yet. The
  mark goes away with the first request.
- **Keep the time range at one hour or more.** Several tiles read the last hour, and a shorter range cuts
  them. The time range must end now.
- **A point of a chart covers 5 minutes**, or more on a long time range. A chart of a number per second or per minute,
  or of the processor, waits until the 5 minutes are complete. The tiles do not wait.
- **A problem that is over** stays on a tile for up to two minutes.
- **Response times are approximate.** The metrics count the requests in steps, for example from 5 to 10 seconds, and
  Kibana shows the middle of a step. Use these charts to see a change, not to read an exact time.
- **If you choose one service**, the tiles of the other one have no data, and can turn red.

## 3. Create the alerting rules

`alert-rules.json` has one rule for each **critical** alert of Streamscope AI: a problem that affects your users or
your audit trail now. A rule reads the metrics each minute.

| Rule | It fires when | What to do |
|---|---|---|
| the gateway fails too many requests (1h) | Over the last hour and the last 5 minutes, the gateway itself failed more than 1.44 % of the requests | [Instructions](../../OPERATOR_GUIDE.md#streamscopegatewayavailabilityburn) |
| the gateway fails too many requests (6h) | Over the last 6 hours and the last 30 minutes, it failed more than 0.6 % | [Instructions](../../OPERATOR_GUIDE.md#streamscopegatewayavailabilityburn) |
| no gateway reports | No metrics of a gateway came for 10 minutes | [Instructions](../../OPERATOR_GUIDE.md#streamscopemetricsabsent) |
| audit records lost | A gateway lost an audit record in the last 10 minutes | [Instructions](../../OPERATOR_GUIDE.md#streamscopeauditrecordslost) |
| an audit buffer is almost full | The audit buffer of a gateway is more than 95 % full for 5 minutes | [Instructions](../../OPERATOR_GUIDE.md#streamscopeauditoutboxfull) |
| a gateway's configuration is out of date | For 5 minutes, the configuration of a gateway is more than 5 minutes old | [Instructions](../../OPERATOR_GUIDE.md#streamscopeconfigsyncstale) |
| no admin API reports | No metrics of an admin API came for 10 minutes | [Instructions](../../OPERATOR_GUIDE.md#streamscopemetricsabsent) |
| an admin API started degraded | An admin API replica reports for 2 minutes that its start failed | [Instructions](../../OPERATOR_GUIDE.md#streamscopeadmindegraded) |

The warnings of the [Operator Guide](../../OPERATOR_GUIDE.md#find-an-alert) have no rule in Kibana. You see them as
amber tiles and as lines above their limit.

Create the rules after the metrics of both services arrive and after the gateway answers its first request. Before
that, a rule shows an error, because Elasticsearch does not know its fields yet. The error goes away by itself. The
script needs Python 3 and nothing else:

```sh
KIBANA_API_KEY=<encoded API key> python3 -I install-rules.py --kibana https://<kibana> [--space <space>]
```

You can set `KIBANA_USER` and `KIBANA_PASSWORD` instead of the key. The account needs the privilege **Rules** in
that space. If your collector writes to other indices, name them with `--index`. After an update of Streamscope AI,
run the script again: it updates the rules and keeps your actions.

A rule calls nobody by itself. Open **Stack Management → Rules** and add an action to each rule: an email, a chat
message or a webhook.

## Regenerate the files

`generate.py` writes the dashboard and the rules. Do not edit them by hand. The panels, their titles and their limits
are in [`../panels.py`](../panels.py), for all the monitoring tools. The metrics are in
[`../metrics.json`](../metrics.json). After a change, run this from the root of the repository:

```sh
python3 -I docs/monitoring/kibana/generate.py          # write the two files
python3 -I docs/monitoring/kibana/generate.py --check  # exit 1 if they are out of date
```

The script stops if a panel has no figure for Kibana, if a figure reads a metric that does not exist or that
`/metrics` does not serve, or if a rule has no section in the Operator Guide.
