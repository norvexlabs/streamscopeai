# Zabbix templates

`streamscope-templates.yaml` holds two templates for the Prometheus metrics the gateway and the
admin API publish on their metrics listener. They chart what the Grafana and Kibana dashboards beside
them chart, and raise what the Prometheus rules alert on:

- **Streamscope AI Gateway by HTTP**: one host per gateway replica.
- **Streamscope AI Control plane by HTTP**: one host per admin API replica.

Each template reads its replica's metrics address with one HTTP agent item. Every metric is a
dependent item cut from that read. A counter is stored as its rate per second. A histogram's buckets
are found by low-level discovery, and its p50, p95 and p99 are calculated over them
(`bucket_percentile`, over `{$STREAMSCOPE.PERCENTILE.WINDOW}`). Each template carries a dashboard
(see [the dashboards](#the-dashboards) below). Its
triggers follow the Prometheus rules' Streamscope alerts, each tagged `alert: <the Prometheus alert's
name>` and `scope` (`availability`, `performance`, `capacity` or `security`), with a link to the alert's section of the Operator Guide. For PostgreSQL, link Zabbix's own
PostgreSQL template to the database host instead of the rules' PostgreSQL alerts. The metric catalog the templates are built
from is [`../metrics.json`](../metrics.json).

**Minimum version:** Zabbix **7.0** (LTS). The file imports unchanged into later versions.

## The dashboards

Each template's dashboard opens on **Essential**: a line saying what the page is for, then status
tiles that answer "does this replica need action now?". A tile's colour comes from its limits alone:
it turns red at a critical alert's limit; amber is an early sign below it. The line under its value
states those limits. A tile and the trigger it mirrors read the same limit, taken from the
Prometheus rules.

| Gateway tile | Value | Amber | Red |
|---|---|---|---|
| Metrics arriving | whether this replica's metrics were read in the last 10 minutes | no | — |
| Server errors we cause (1h) | share of requests that ended in a server error the gateway caused | 0.1 % (the budget) | 1.44 % |
| Slowed by the gateway (1h) | share of requests that spent more than 65.536 ms in the gateway itself | 1 % (the budget) | 14.4 % |
| Audit records lost (10m) | audit records evicted at the buffer ceiling or dropped | — | above 0 |
| Audit buffer | the audit buffer's size, of its ceiling | 80 % | 95 % |
| Config age | time since the gateway last held the current configuration | 2 min | 5 min |

| Control plane tile | Value | Amber | Red |
|---|---|---|---|
| Control plane | OK, Degraded (a start-up step failed) or No metrics (none read for 10 minutes) | No metrics | Degraded |
| Database waits timed out (10m) | requests that gave up waiting for a database connection | above 0 | — |
| Gateways not in sync | live gateways not holding the current configuration | above 0 | — |

The two error-budget tiles are amber at the budget and red at 14.4× the budget over the last hour
(the fast-burn alert's limit). The burn-rate triggers themselves read their own pairs of windows.

A replica whose metrics stop arriving is amber, and its "No metrics" trigger a warning: one replica of
several going quiet (a rollout, a scale-down) is no page. The Prometheus rules page when no replica
of a service reports at all; Zabbix warns per host.

Under the gateway's tiles, two graphs give the context: **Requests by result** (OK, client error,
provider error, gateway error) and **Latency** (gateway overhead p99, time to first token p95).

The gateway's detail pages each answer one question, with every metric on one of them:

| Page | What it charts |
|---|---|
| Traffic & errors | requests by status, origin, surface and reason (beside the full list of reasons, **Failures by kind** sums them as access, limits & load, request refused, provider and other), durations, tokens |
| Latency & queueing | the dispatch gate, engine readings, adaptive concurrency |
| Providers | upstream health (circuit breakers), the response cache |
| Audit & sync | the audit pipeline, configuration sync, session tracking, budget and rate counters |
| Tools | the MCP gateway, web search and fetch |
| Resources | version, uptime, restarts, CPU and memory |

A page holding several subsystems prefixes each widget's title with its subsystem. The control
plane's detail pages are its subsystems: admin API traffic, database, gateway fleet, background
workers and process resources. A graph's legend names each series by the host, then a short name —
`Failed: rate limit /s`, `Requests: provider error /s`; the item's key keeps the label names
(`streamscope.proxy.request_outcomes.rate["reason=rate_limit"]`).

## 1. Import the templates

**Data collection → Templates → Import**, choose `streamscope-templates.yaml`, and tick **Update
existing** and **Delete missing** when updating to a newer file. Or through the API
(`configuration.import` with `format: yaml`).

## 2. Create one host per replica

Read **every replica's own metrics address**, never one address behind a load balancer: each host
charts one replica, and readings from replicas taking turns behind one address do not add up.

For each replica, create a host (no interface is needed: the HTTP agent item carries the address),
link the template of its service, and set the host macro:

| Macro | Value |
|---|---|
| `{$STREAMSCOPE.METRICS.URL}` | the replica's metrics address, e.g. `https://10.0.0.5:9090/metrics` |

The templates' other macros, which you may override on the template or a host:

| Macro | Default | What it sets |
|---|---|---|
| `{$STREAMSCOPE.METRICS.INTERVAL}` | `30s` | how often the address is read; keep it under a minute (the shares and ages read the last 5 minutes) |
| `{$STREAMSCOPE.PERCENTILE.WINDOW}` | `5m` | the window the percentiles are calculated over; at most `1d`, the history the buckets keep |
| `{$STREAMSCOPE.FLEET.GROUP}` | `Streamscope AI` | Control plane only: the host group holding every admin API host of this deployment, and only those |

Put every admin API host of one deployment in the host group `{$STREAMSCOPE.FLEET.GROUP}` names. A
background worker runs on one replica at a time, so whether it stalled is read across that group:
a host outside it, or a group holding another deployment's hosts, makes the worker triggers wrong.

The address must be reachable from the Zabbix server (or the Zabbix proxy that monitors the host),
and that address must be allowed to read it: on the VM appliance and Docker, add the Zabbix server's
or proxy's address to `METRICS_ALLOW`. For an address served over TLS with a private certificate
authority, the server's or proxy's operating system must trust it (or set the items' SSL settings).

On **Kubernetes** the metrics port stays inside the cluster and replicas come and go with their pods,
which a host per replica does not follow. Use the Grafana dashboards and the Prometheus rules there
(the chart renders both), or run a Zabbix proxy inside the cluster and keep the hosts in step with
the pods yourself.

## 3. What differs from the Grafana dashboards

- **One replica per dashboard.** A template dashboard shows the host it is opened on. For a view of
  every replica side by side, build a global dashboard whose Graph widgets select the hosts of your
  Streamscope host group and the item names the template defines (for example
  `Requests: 5xx /s`).
- **Percentiles appear once a histogram has data.** A family that renders a series only once used
  (request duration, upstream duration, time to first token, MCP operations) gets its percentile
  items from discovery, when the first request of its kind arrives; until then its graphs are empty.
  A window with no observation (an idle replica) stores a percentile of 0. An age (since the last
  configuration sync, since a worker last ran here) counts from the process start while the event
  has not happened since.
- **A gateway that never syncs is found through its restarts.** A restart sets the age of the
  configuration back to zero, so the stale-configuration trigger also reads the time of the last sync
  itself, which is 0 until a gateway first syncs. It opens when every reading of the last 7 minutes
  is 0 and one of them is at least 5 minutes old: 5 to 7 minutes after the first reading of 0, where
  the Prometheus rule fires at 5. It closes at the first reading after a sync.
- **Calculated items need a reading of the last 5 minutes.** A share of two rates is averaged over
  5 minutes, as the Prometheus rules read a rate; a share of a ceiling or an age reads the last
  value. When a replica stops answering, these items stop too: its triggers go unknown instead of
  reading the last values for ever, and the "No metrics" trigger says why. A problem already open
  then stays open, unknown, until the replica answers again.
- **The slow burn windows (6 hours, 3 days) are read from Zabbix's hourly trends**, up to the last
  full hour, which keeps days of readings out of the server's value cache. On a new host, until the
  first full hour of trends is stored, those triggers stay OK (the windows have nothing to read
  yet); from then on they read whatever the window holds.
- **Triggers are per replica.** A trigger reads its own host: the availability and overhead
  budgets, refused sign-ins and the other rates are held per replica, where some Prometheus rules
  sum a service's replicas. The worker-stall triggers are the exception: they read the fleet's
  host group. What every admin API replica reports alike (the gateways live and synced, a stalled
  worker) opens one problem per admin API host: correlate them in your actions, or link the
  fleet-wide triggers' actions to one host.
- **Burn-rate triggers fire as soon as both windows burn.** The Prometheus burn alerts also wait
  (`for:` 2 minutes, 15 minutes, 1 hour); Zabbix opens the problem at the first read past the
  bound in both windows.
- **Increases are read from rates.** A counter that goes down (a restart) yields no rate for that
  read, so a restart never reads as a burst.

## Regenerating

The YAML is generated from the catalog; do not edit it by hand. From the repository root:

```sh
python3 -I docs/monitoring/zabbix/generate.py          # rewrite streamscope-templates.yaml
python3 -I docs/monitoring/zabbix/generate.py --check  # exit 1 if it is out of date
```

The generator refuses a Prometheus pattern that reads a series, a label or a label value the catalog
does not declare, a catalog family no dashboard page charts without a stated reason, a catalog
category on no dashboard page, a request failure reason in none (or two) of the kinds **Failures by
kind** sums, a Prometheus alert with no trigger, and a trigger whose runbook is not a section of the
Operator Guide.
