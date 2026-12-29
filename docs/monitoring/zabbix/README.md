# Zabbix templates

These two templates let [Zabbix](https://www.zabbix.com/) watch Streamscope AI. Each one brings a dashboard and
the alerts.

| Template | Link it to |
|---|---|
| **Streamscope AI Gateway by HTTP** | one host for each gateway replica. The gateway is the part that passes requests to the AI providers. |
| **Streamscope AI Control plane by HTTP** | one host for each admin API replica. The admin API is the part behind the web console. |

You need Zabbix **7.0** or later. A *replica* is one running copy of a service. A *host* is the name Zabbix gives
to one thing it watches.

## 1. Before you start

- Turn on the metrics of Streamscope: see [Set up monitoring](../../OPERATOR_GUIDE.md#set-up-monitoring).
- The Zabbix server, or the Zabbix proxy that watches the hosts, must reach the metrics address of every replica.
- With a certificate from a private authority, the operating system of the Zabbix server or proxy must trust that
  authority.

## 2. Import the templates

1. In Zabbix, open **Data collection → Templates** and select **Import**.
2. Choose `streamscope-templates.yaml`.
3. For an update, also tick **Update existing** and **Delete missing** for every kind of object.
4. Select **Import**.

## 3. Create the hosts

1. Create a host group named `Streamscope AI`.
2. Create **one host for each replica**. It needs no interface.
3. Put every host in the group `Streamscope AI`, and link the template of its service.
4. On each host, set the macro `{$STREAMSCOPE.METRICS.URL}`.

| Macro | Default | What it is |
|---|---|---|
| `{$STREAMSCOPE.METRICS.URL}` | none, you must set it | The replica's own metrics address, for example `http://10.0.0.5:9464/metrics`. Never the address of a load balancer: each read would reach another replica. |
| `{$STREAMSCOPE.FLEET.GROUP}` | `Streamscope AI` | The host group of this installation. Two installations need two groups. |
| `{$STREAMSCOPE.METRICS.INTERVAL}` | `30s` | How often Zabbix reads the address. Use at most `1m`. |

The group matters for two things. A background job runs on one replica at a time, so Zabbix looks for its last
success on all the hosts of the group. The alert "no replica of this service reports" also looks at all of them.

On **Kubernetes**, replicas come and go, and a host for each replica does not follow them. Use the Grafana
dashboard and the Prometheus alerts there.

## 4. Read the dashboard

Open **Monitoring → Hosts**, find a host and select **Dashboards**.

- **Alerts that fire now** lists the alerts of this host. `No data found` means that no alert fires.
- The tiles answer "is everything healthy?". Each one shows a figure, and its limit in small text. A plain tile is
  healthy. An amber tile needs attention. A red tile needs action now. `no traffic` means that there was nothing to
  measure.
- The charts say why a tile has a colour. A heading above each row says which question its charts answer.
- The red line on a chart is the limit. It appears only when a value comes near the limit.
- **Time since each job last succeeded** has one cell for each background job. The figure is a share of the time
  allowed since its last success. At 100 % the job is overdue, and the cell turns amber.
- Some charts show only what went wrong. They stay empty while nothing does.

[Read the tiles](../../OPERATOR_GUIDE.md#read-the-tiles) says what each tile measures, its limit, and the alert
that goes with it.

The panels are the same as on the Grafana and Kibana dashboards, with these differences:

- **One replica.** The dashboard shows the host it is opened on, not all replicas together. The tile **Gateways**
  says whether this gateway reports. The background jobs are the exception: they are read from the whole group.
- **A replica that stops.** After 3 minutes the tile **Gateways** or **Control plane** turns red, and the other
  tiles show `No data`. When no replica of the admin API reports, the cells of the jobs keep their last figures.
- **The jobs are cells**, not bars.
- **Names on some charts.** Where the areas are stacked, Zabbix writes the name of the host before each name.
- **A new host.** A figure over one hour covers only the time since Zabbix first read the host, and
  a figure per second climbs during the first 5 minutes. A provider, or a
  reason of failure, appears on its chart a minute or two after its first use.

## 5. Act on an alert

Each trigger has the name of the alert, for example `StreamscopeConfigSyncStale`. Its description names the panel to
open when there is one, and its link opens the section of the Operator Guide that says what to do. All sections are listed in
[Find an alert](../../OPERATOR_GUIDE.md#find-an-alert).

| Severity in Zabbix | Meaning |
|---|---|
| High | Requests fail, records are lost, or a service is down. Act now. |
| Warning | Something needs attention soon. |

Each trigger has the tags `alert` (the name) and `service` (`gateway` or `admin`), for your actions and filters.

- A trigger looks at one replica. So one problem can open a trigger on several hosts.
- When a replica stops, `StreamscopeReplicaDown` opens after 5 minutes. When every replica of the service is
  silent for 10 minutes, `StreamscopeGatewayMetricsAbsent` or `StreamscopeAdminMetricsAbsent` opens too.
- A trigger that was already open when a replica stopped stays open until the replica reports again.
- When you remove a replica for good, delete or disable its host.
- PostgreSQL has no trigger here. Link the PostgreSQL template that comes with Zabbix to your database.

## Regenerate the templates

This part is for contributors. `streamscope-templates.yaml` is generated: do not edit it. Its sources are the list
of metrics ([`metrics.json`](../metrics.json)), the panels that all the dashboards share
([`panels.py`](../panels.py)) and the Prometheus alerts ([`generate.py`](../prometheus/generate.py)). From the root
of the repository:

```sh
python3 -I docs/monitoring/zabbix/generate.py          # write streamscope-templates.yaml
python3 -I docs/monitoring/zabbix/generate.py --check  # exit 1 if it is out of date
```

The generator stops with an error when:

- it reads a metric, a label or a value that the list of metrics does not have on its key page;
- a panel has no figure for Zabbix;
- a Prometheus alert has no trigger, except the PostgreSQL ones;
- a trigger links to a section that the Operator Guide does not have.
