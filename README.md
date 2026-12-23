<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-dark.svg">
    <img src="docs/img/logo-light.svg" alt="Streamscope AI" width="392">
  </picture>
</p>

<p align="center">
  <b>The security, audit and cost-control gateway for LLM and agentic workloads.<br>
  One endpoint for every model and every agent: see every call, govern every tool, pay for every
  token, without changing a line of application code.</b>
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-2b78a8"></a>
  <a href="COMMERCIAL.md"><img alt="Commercial licence available" src="https://img.shields.io/badge/commercial-licence%20available-2b78a8"></a>
  <a href="CHANGELOG.md"><img alt="Status: beta" src="https://img.shields.io/badge/status-beta-2f6fb6"></a>
  <img alt="Protocols: OpenAI, Anthropic, Gemini, MCP, A2A" src="https://img.shields.io/badge/speaks-OpenAI%20%C2%B7%20Anthropic%20%C2%B7%20Gemini%20%C2%B7%20MCP%20%C2%B7%20A2A-2b78a8">
  <img alt="Shapes: Docker, Kubernetes, VM appliance" src="https://img.shields.io/badge/runs%20on-Docker%20%C2%B7%20Kubernetes%20%C2%B7%20VM-2b78a8">
  <a href="https://github.com/norvexlabs/stowage"><img alt="packed with Stowage" src="https://raw.githubusercontent.com/norvexlabs/stowage/main/docs/img/packed-with-stowage.svg" height="20"></a>
</p>

<p align="center">
  <img src="docs/img/how-it-works.svg" alt="A coding agent in a sandbox on Linux, macOS or Windows reaches only the Streamscope AI gateway, which applies tool policy, budgets, QoS and audit, checks the request to the model for PII and the web content coming back for prompt injection, and forwards to the Anthropic API, to internal vLLM endpoints (translating between their protocols) and to the web" width="100%">
</p>

Coding agents, chatbots and autonomous pipelines make hundreds of model calls per task, across
several providers, and run tools on your machines and your SaaS accounts. Without a control
point you cannot see what is sent, who sent it, what it cost, or which tool an agent ran.

Streamscope sits between your AI applications and the providers they call. Every request, every
MCP tool call and every agent-to-agent task passes through it, so you get **one place** for
credentials, audit, policy and spend. Point a client at Streamscope instead of the provider; nothing
else changes.

> **Beta.** Core features are stable and in use; the product is still maturing: a release may change
> behaviour (breaking changes are marked in the [CHANGELOG](CHANGELOG.md)), and it has not yet had an
> independent security audit. Not yet recommended for production, security-critical or regulated
> workloads; see [Disclaimer](#disclaimer).

<p align="center">
  <a href="docs/img/console-activity.png"><img src="docs/img/console-activity.png" alt="Explore activity in the console: a few minutes of one developer's work as a graph, from the coding agents they used, through their sessions, to the models and the MCP servers those sessions called, with a timeline of every request below" width="100%"></a>
  <br><sub>A few minutes of one developer's work: four coding agents, their sessions, and the models and MCP
  tools those sessions called, on one page. Demo data.</sub>
</p>

## Why Streamscope

**Any client, any model.** The gateway speaks OpenAI Chat Completions, OpenAI Responses, Anthropic
Messages and Google Gemini, and **translates between any pair**: streaming, tool calls, reasoning,
images, documents and video clips included. Run Claude Code against a Gemini model, or an OpenAI SDK against a
local vLLM. Where a target has no channel for part of a request, the gateway says so on the audit
record instead of dropping it silently. Embeddings, audio, images and video are gatewayed too.

**35+ providers, built in.** OpenAI, Anthropic, Google, Mistral, AWS Bedrock, Azure OpenAI, Vertex,
Groq, DeepSeek, xAI, OpenRouter, Ollama, vLLM and more, with failover, load balancing and
per-workspace routing. A model served by several replicas keeps each conversation on one of them, so
its prompt cache keeps working across turns, and moves it only when that replica fails. An alias
names a model and an invocation preset — a reasoning level, a temperature, any setting in the
model's own protocol — applied after translation, to every target the alias fails over to. Model capabilities and prices come from a maintained catalog; a price the
catalog does not know is reported as unknown, never guessed.

**Every call on the record.** Each request is recorded with its user, workspace, client
application, model, tokens, cost, latency and outcome, including refusals, rate limits and upstream
errors, with optional full content capture and a retention you set. Agentic work is grouped into
**sessions** and replayed turn by turn: tool calls, reasoning, sub-agents, and the MCP and A2A calls
they made, each under the answer that asked for it when the client says which. **Explore** shows what
happened around any session or request: people, clients, models, MCP servers and tools in one graph,
with a timeline. A conversation resends its whole history on
every turn; each message is stored once however often it is resent, so full capture stays
affordable on long agent sessions. A session exports as one file — in full, redacted with stable
pseudonyms, or as metadata only — and each export is on the record. The gateway recognises which
application made each call — from a header, its user agent or its system prompt — so you see what
every tool drives.

**Sent to the tools your SOC and your quality team already use.** The gateway sends the sessions that
matter, as standard OpenTelemetry, to a product such as Phoenix or to an OpenTelemetry Collector. You
choose the rules for each workspace:

| Team | What it can receive | When |
|---|---|---|
| **Security (SOC)** | a small security event with no text of the conversation — what was found, how severe, in which session, with a link to it — and, if you want, the session itself. A Collector can pass the events on to your SIEM | an expert raises an alert, the guardrail finds a prompt injection or personal data, or the tool policy blocks a call |
| **Quality** | whole sessions, one trace per question: the model calls, the tools with their results, and the final answer | an expert raises an alert, or the session is in a random share of all sessions, so you can measure a rate and not only see the bad ones |
| **Anyone investigating** | one session or one request | an administrator sends it by hand |

Nothing leaves until you add a rule. Each rule says how much is sent: redacted (people and credentials
replaced, recognised personal data masked), metadata only, or full. A failed send is tried again for 24
hours, and every send is in the audit.

**Govern what agents do, not only what they say.** One tool-policy engine classifies, blocks or
rewrites the tool calls agents make, on the model's output and on MCP traffic alike: a `rm -rf`, a
force-push or a call to a cloud metadata address. It reads what a tool is asked to do, not only its
name: ten built-in detectors recognise a reverse shell, a cloud-metadata request, destructive SQL, a
credential in the arguments, a container escape, a package install, downloaded or decoded code being
run, lookalike characters and more, and over fifty ready-made rules put them to work. Its matchers
normalise the many ways a shell command or a path can be written, and are property-tested against
the spellings that would bypass them.

<p align="center">
  <a href="docs/img/console-session-blocked.png"><img src="docs/img/console-session-blocked.png" alt="A coding-agent session replayed in the console: the agent's attempts to read /etc/passwd and /etc/shadow are blocked by the tool policy, with the rule that fired" width="100%"></a>
  <br><sub>A coding agent's session, replayed: it asked for <code>/etc/passwd</code>, then tried the shell.
  Each call was blocked by the tool policy before it ran, and the rule that fired is on the record.</sub>
</p>

**Guardrails on what goes in and comes out.** Web pages and tool content an agent reads are screened
for prompt injection and handed to the model as untrusted data; in enforce mode a flagged page is
withheld. What your MCP servers answer can be checked the same way, before the client gets it. The
classifier is your choice: the classifier extension, self-hosted and fully offline
(Horizon-Labs prompt-injection-guard base or small, or ProtectAI deberta-v3 v2), any
OpenAI-moderations-compatible service, or a hosted detector — Lakera Guard, Azure AI Content Safety
Prompt Shields, Google Cloud Model Armor or AWS Bedrock Guardrails. PII — email addresses,
cards, IBANs, phone numbers, and the national ID and tax numbers of France, Germany, Italy, Spain and
the United Kingdom, checksums verified — is found in prompts and answers, and masked in an answer
that is not streamed; a streamed answer's findings are recorded. Request and response transforms,
written in Python and run in a sandbox, sit on the same path, each change with its before/after on the
record. Already inspect AI
traffic at your network edge? An external analyzer can send what it intercepts to the gateway's
analyze API and enforce the verdict, under the same policy and the same audit.

**Your coding agents, provisioned in one command, run in a sandbox.** The `ssai` CLI (Linux, macOS,
Windows, FreeBSD) configures Claude Code, Codex CLI, Gemini CLI, OpenCode, Goose, Cline, Aider, Cursor, Zed,
Crush, Qwen Code, Mistral Vibe, Open Code Review, FreeHand, Pi and more against the gateway: models, keys and MCP servers, merged
into each tool's own config with your other settings kept. What each tool is given comes from a
client template the admin can edit, preview and add to in the console, and the portal's quickstart
renders the same templates. `ssai sync` keeps every tool current as the admin changes models or
servers, and gives a tool whose key was revoked a new one. `ssai run --sandbox` then confines the agent to its project (on Linux, macOS, Windows and FreeBSD). Inside, it reaches the gateway plus
only what the admin's destination lists allow, and it can commit, from a linked worktree too. The
admin chooses which clients the portal and the CLI offer — one a new release adds arrives switched
off until enabled — and can require the sandbox, so `ssai run` will not launch an agent unconfined. The gateway can check it too:
each run gets its own short-lived key, and a request from outside the sandbox is marked, or refused.
A tool rule can also block only what comes from outside. A web app the agent starts, or OpenCode's own
web UI, opens in your browser while the agent stays confined.
Each run is one row in the list of sessions: who ran which tool, in which sandbox, and what it cost.

| Sandbox | How it confines the agent | Git hooks, git config and `.streamscopeai/` |
|---|---|---|
| Linux, native | Landlock | writable — `ssai run` says so when it starts |
| Linux, container (`--sandbox docker`, unless an admin turns it off) | a rootless Podman container built from the project's own image or dev container — a compose dev container's database, cache or queue started beside the agent — with a Docker engine inside if the project needs one | read-only |
| macOS | Seatbelt | read-only |
| Windows | a dedicated local account that reads nothing in your profile but what a run grants it (the tool's folder and configuration, trusted roots, files an `--env` names); `ssai sandbox setup` creates it once, and a project stays granted to it until `ssai sandbox revoke`. Claude Code, Codex, Gemini CLI, OpenCode and Goose run there | read-only |
| FreeBSD | a jail for each run, built by a service `sudo ssai sandbox setup` installs once: the system read-only, the project and the tool's own folders, a network of its own whose only way out is the gateway route | read-only |

**Provider keys stay on the server.** Provider keys are stored encrypted on the gateway, never
handed to a laptop. People and automations get scoped gateway keys that can be revoked at once.
Clients that must use their own provider key can pass it through, and Codex can run on the
developer's own ChatGPT sign-in; both are governed and audited just the same.

**The apps people already use move behind the gateway, and nobody notices.** An application that signs its
people in with AD FS or Keycloak, such as LibreChat, sends each person's own access token to the gateway
instead of a gateway key. The administrator does one short setup and copies three values. The people do
nothing: the gateway checks the token against the provider's published signing keys, adds each person on
their first request, and every chat, media request and MCP tool call is recorded, budgeted and governed as
that person — or, if you choose, as one service account. Your company directory decides who may come, and
turning an app off takes effect within seconds.

**Budgets that hold across a fleet.** Budgets and RPM/TPM limits per workspace, member and key,
enforced at the edge and converged across every gateway replica, so ten replicas never grant ten
times a budget. Spend is kept in your accounting currency: a price quoted in another is converted
at a rate you set, never fetched, and a cost with no rate is flagged rather than guessed. A
response cache, exact or semantic, serves repeated questions at no model cost, and an observe mode
shows what it would serve on your own traffic before you turn it on. A budget nearing or
reaching its limit, a key about to expire and an MCP server every call fails on show in the
console's notifications.

**MCP and A2A, governed.** Publish Model Context Protocol servers to your users through virtual
servers, with per-user OAuth, per-method scopes and both protocol eras served side by side. A
catalog of 100+ remote MCP servers is a click away, and an MCP server that runs on the developer's
own machine is defined once by the admin and written into each tool's configuration. A team with many
servers can put them behind two tools, **search and call**, so their tool lists do not fill the model's
context. For work that needs many calls, it can also let the model **run code**: a short Python program,
in a sandbox on the gateway, makes the calls and gives the model only the result. Each of its calls passes
the same rules and has its own audit record. A built-in web MCP server fetches pages
behind an SSRF guard, and searches the web through the backend you choose: your own SearXNG, or
Staan, a European web search API. Agent2Agent traffic gets the same authentication, policy and
audit.

**Multi-tenant from the database up.** Serve many isolated organisations from one deployment, each
with its own users, sign-in (local accounts or any OIDC provider, Entra ID and AD FS included),
configuration and audit. Console accounts carry a role, read-only included, checked on every
request, and service accounts with automation keys provision CI pipelines. With an identity
provider, the console role follows its groups — admin or read-only, re-checked at every sign-in, so
someone who leaves the group loses it — and members join their workspaces from a group claim. You can
limit the addresses administrators connect from.
Isolation is enforced by PostgreSQL row-level security on a role that cannot bypass it, so a query
without a tenant scope reads nothing. A self-service portal serves each organisation's members.

**Workspaces, each with its own posture.** Inside an organisation, a workspace is where access,
budget, priority and keys come together: it grants the providers, MCP servers and A2A agents its
keys may reach, holds its members and their roles, and picks a profile for each policy — tool
policy, guardrail, transforms, AI experts, and portal and clients: which tools a team is offered,
whether they must run sandboxed, and whether its conversations show in the portal. The Default profile is the shared base; a workspace's
own profile either layers on it, adding only what differs, or stands alone, and any policy can be
turned off for one workspace. The tool rules, guardrail recognisers, transforms, experts, client
templates, MCP catalog, model catalog, priority classes and destination lists ship built in and are
updated with each release; a built-in you edit becomes yours and is never overwritten, one you delete
stays deleted, and a reset brings the shipped versions back. A workspace manager — a team lead,
not an admin — runs the team from the portal: mints and revokes members' keys, puts a budget on
each, and raises or lowers one member's limit inside the pool the admin set.

**Agents stuck in a loop, caught.** An agent can call the same tool and get the same result, turn
after turn, burning tokens without progress. The gateway recognises the cycle and flags the request;
it can also nudge the model to change approach, or stop its tool calls so it says what it needs.

**AI experts on your own traffic.** Seven experts (security, compliance, cost efficiency, quality,
anomaly, tool policy, session linkage) read live traffic with a model you choose, raise alerts on
sessions and propose rules and transforms for an admin to accept.

**The web tools agents bring, run by the gateway.** A provider's own server-side web search
(Anthropic's, OpenAI's) and the web fetch and search tools of Claude Code, OpenCode,
Gemini CLI and Continue can each be replaced, by a rule you turn on, with the gateway's: the model
calls the same tool, and the gateway runs it — through the destination lists, the SSRF guard, your
tool rules and the prompt-injection screening, on the record like any other call — instead of the
provider or the laptop reaching the web unseen.

**One list of destinations, allowed or blocked.** Destination lists name hosts, wildcard domains,
addresses and ports, and each is attached as **allow** or **block** — to the developers' sandbox
(what an agent on a laptop may reach besides the gateway) and to the web tool (what a search may
return and a fetch may open). A block always wins, and the cloud metadata address is never
reachable whatever a list says. Package registries, Git hosts, container registries and paste
sites come as ready-made lists to attach.

**Fair shares of your own GPUs.** A self-hosted model saturates long before a cloud API does. For
vLLM and other self-hosted servers the gateway can hold the overflow itself instead of letting the
engine queue it: requests go by priority class (a person waiting before a CI job), fairly between
callers of the same class weighted by each workspace's share, and a request whose wait runs out is
refused with a `Retry-After`. Each engine is capped at what it sustains, and the gateway reads its
queue from the engine's own metrics; vLLM's priority scheduling can be driven from the same classes.
A workspace over its rate limit can be served from capacity nobody else wants, always after everyone
within their limit, instead of being refused.
A model served by several replicas keeps each conversation on the replica that has it cached. The
Servers dashboard shows each engine's load, waits and refusals by class.

## For admins: one console for every model, tool and agent

In a dark or a light theme, and every chart can also be read as a table.

<table>
  <tr>
    <td width="50%"><a href="docs/img/console-dashboard.png"><img src="docs/img/console-dashboard.png" alt="Overview dashboard: upstream health, alerts, blocked tools, guardrail hits, errors and budget breaches across LLM, MCP and A2A traffic"></a></td>
    <td width="50%"><a href="docs/img/console-session-alert.png"><img src="docs/img/console-session-alert.png" alt="A session carrying a major alert raised by the AI experts, each finding labelled with the axis that raised it"></a></td>
  </tr>
  <tr>
    <td><b>Health at a glance.</b> Upstreams, alerts, blocked tool calls, guardrail hits, errors and
    budget breaches, across LLM, MCP and A2A traffic.</td>
    <td><b>Experts that read the traffic.</b> The AI experts raised a major alert on this session,
    each finding labelled with its axis and pointing at the turn it came from.</td>
  </tr>
  <tr>
    <td><a href="docs/img/console-tool-calls.png"><img src="docs/img/console-tool-calls.png" alt="Tool calls across protocols: LLM tool calls, MCP tools/call and built-in web search and fetch, each with its user, latency and outcome"></a></td>
    <td><a href="docs/img/console-llm.png"><img src="docs/img/console-llm.png" alt="LLM dashboard: tokens, cost by unit, latency percentiles, reliability, cost and requests over time, and the top models, users and workspaces"></a></td>
  </tr>
  <tr>
    <td><b>Every tool call, one list.</b> LLM tool calls, MCP <code>tools/call</code> and the built-in
    web search and fetch, each with who made it, how long it took and how it ended.</td>
    <td><b>Spend and performance.</b> Tokens, cost by unit, latency percentiles and time to first
    token, reliability, and what the response cache saved.</td>
  </tr>
</table>

## For users: self-service, from the browser or the terminal

Members sign in to a **self-service portal** of their own: a Home page with what needs their
attention, their sessions, requests, usage and limits, their keys, and a quickstart that generates
the configuration for their tool, MCP servers included.

<p align="center">
  <a href="docs/img/portal-quickstart.png"><img src="docs/img/portal-quickstart.png" alt="Portal quickstart: a ready-to-paste Claude Code configuration pointing at the gateway, with two MCP servers wired in" width="100%"></a>
</p>

Or skip the copy-paste: **`ssai`** does it from the terminal. Sign in with a device code, let it
detect your tools and write their configuration, check what it manages, then launch the agent in
the sandbox. A new organization's sandbox may reach public internet sites, and nothing private;
`--network gateway` limits a run to the gateway alone. Here Claude Code runs that way, with its
permission prompts turned off. It cannot reach the internet or touch your shell profile, and the
gateway's tool policy, switched from Observe to Enforce, blocks its read of an SSH key:

<p align="center">
  <img src="docs/img/ssai.gif" alt="Terminal recording: ssai login with a device code, ssai provision detecting Claude Code and wiring two MCP servers, ssai status, then ssai run --network gateway claude: inside the sandbox, limited to the gateway, the agent's curl to the internet and its write to ~/.bashrc are refused, and its read of the SSH key is blocked by the gateway's tool policy" width="100%">
</p>

## Built for production

- **Rust** on the request path, with an edge/control-plane split: gateway replicas hold no shared
  state, keep only a local queue of records still to deliver, and pick up a configuration change
  within seconds; the control plane scales horizontally.
- **Bounded by design**: every upstream call has a timeout, every response body a size cap, and
  liveness is separate from readiness, so a database blip never restarts the fleet.
- **Every change audited**: every mutation in the console and the API writes an audit record, with
  secrets redacted from the diff.
- **A typed REST API** with an OpenAPI spec and an interactive reference at `/api/docs`; the
  console is built on the same API.
- **Signed and scanned releases**: every image, chart, installer and VM disk is signed and carries
  its SBOM (the Windows `ssai` CLI is Authenticode-signed too), and is scanned for known vulnerabilities before it is published — a fixable high or
  critical finding stops the release, unless a dated, reasoned exception accepts it for a while.
  Every install and upgrade verifies the signature before it runs anything, and `ssai-stow audit`
  checks a release against today's advisories.
- **Backups**: encrypted to public keys whose private halves stay with you, on the VM appliance and
  the Docker deployment — sent off-host to a destination, or kept on the host for your own tool to
  pull over SSH; on Kubernetes, the database platform's
  continuous archive.
- **Prometheus metrics** for the gateway and the admin API, on hostnames of their own, open only to
  the sources you allow, with ready-made Grafana, Kibana and Zabbix dashboards and tested alert
  rules.

## Performance

One gateway process on **a single CPU core**, serving a coding agent's session as it really grows:
each request carries the conversation so far plus one new message, is translated between providers'
protocols (Anthropic in, an OpenAI-compatible model out), streamed back, scanned for PII, and
recorded in full — every message kept, each stored once however often it is resent.

| Conversation length | Requests per second, one core | Time the gateway adds to a request |
| --- | ---: | ---: |
| 16K tokens (a session's start) | ~900 | ~1 ms |
| 64K tokens (mid-session) | ~440 | ~2 ms |
| 160K tokens (a long session) | ~210 | ~5 ms |

A **second core gives 1.85×** the throughput (16K: ~1,660 requests per second): the gateway scales
with the cores it is given. The time added is what a client waits through the gateway beyond the same
request sent straight to the model, with two requests in flight. Measured with a stand-in model that
answers instantly, so the figures are the gateway's own cost; a real model's response time comes on
top. The model, the load generator and the database ran on other cores of the same machine (a
desktop-class x86 processor).

## Get started

Streamscope ships in **three form factors**, all running the **same container images** and installed
by the same installer, `ssai-stow`. Nothing needs to be built to install it:

- **Docker** — one command on any machine with Docker. It generates the secrets, starts the stack
  and creates the platform administrator and an organisation with its administrator; providers,
  users and keys are then added in the console. The fastest way to try it, and enough to run it.
- **VM appliance** — a ready-to-boot disk image (OS + apps + database in one box), with atomic
  upgrades that fall back on their own when a new release fails its health check, off-host
  backups, and a mirror path for sites without internet. It is operated from the console: upgrade
  or roll back with the release notes in front of you, change its network on a timer that restores
  the old settings unless you confirm, and set up and run its backups.
- **Kubernetes** — a Helm chart wrapping the same images, installed with `ssai-stow k8s
  install`: an external (PostgreSQL 18 or later), embedded or operator-managed
  Postgres, horizontal autoscaling, and Ingress + cert-manager for TLS. Hardened by default.

Full step-by-step for all three is in the **[Operator Guide](docs/OPERATOR_GUIDE.md)** (VM appliance
in sections A–E, Kubernetes in section F, Docker in section G).

## Quickstart

On your own machine, with Docker and its Compose plugin, in about five minutes. The release is public
on `ghcr.io`, so nothing needs an account, and this setup serves on your loopback address only — no
domain, no certificate:

```bash
docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh
sh streamscopeai.sh
```

1. **Answer the questions** — type your email (the platform administrator) and press Enter at the
   others: the install goes in `./streamscopeai`, serves only on this machine over plain HTTP, and
   creates an organisation `Default`, administered from your own address.
2. **Sign in** at <http://127.0.0.1:3000/admin> as the organisation administrator. The installer saved
   both accounts' generated passwords to `streamscopeai/credentials.txt`, readable only by you.
3. **Set up the organisation in the console**, following the Admin Guide's
   **[Getting started](docs/ADMIN_GUIDE.md#getting-started)**: connect a model provider, allow the
   Default workspace to use it, create an API key, and send a request to the gateway at
   `http://127.0.0.1:8080/v1`. It appears under **Audit Log** a moment later.
4. **Connect a coding agent** with the `ssai` CLI, as a user you added to the workspace — install
   it from the console (`curl http://127.0.0.1:3000/api/v1/cli/install.sh | sh`; on Windows, in
   PowerShell, `irm http://127.0.0.1:3000/api/v1/cli/install.ps1 | iex`), then
   `ssai login http://127.0.0.1:3000/portal/t/default` and `ssai provision`. On this loopback setup
   clients run unsandboxed; `ssai run --sandbox` needs the gateway served over HTTPS.

A model server on your own network (vLLM, Ollama) is a private address, which the platform refuses
until you allow it: sign in at <http://127.0.0.1:3000/system> as the platform administrator and
list it under **Settings → Egress**.

For everything beyond a personal machine — real hostnames and TLS, upgrades, backups, the VM
appliance, Kubernetes, and installing without internet from a mirror — see the
**[Operator Guide](docs/OPERATOR_GUIDE.md)**: Docker in
[section G](docs/OPERATOR_GUIDE.md#g-docker-deployment), the VM appliance in
[sections B–D](docs/OPERATOR_GUIDE.md#b-install-the-vm-appliance), Kubernetes in
[section F](docs/OPERATOR_GUIDE.md#f-kubernetes-deployment) and mirrors in
[section A](docs/OPERATOR_GUIDE.md#a-how-streamscope-is-delivered).

## Documentation

- **[Operator Guide](docs/OPERATOR_GUIDE.md)** — **deploy and run the infrastructure** with
  `ssai-stow`: install, TLS, backup and restore, upgrades and rollback, recovery, and the
  settings reference.
- **[Admin Guide](docs/ADMIN_GUIDE.md)** — **configure the product through the web console.** Opens
  with how Streamscope works and a half-hour
  **[Getting started](docs/ADMIN_GUIDE.md#getting-started)**, then walks through sign-in and OIDC, apps,
  providers, workspaces, users and keys, automation, MCP, web search, tool policy, experts,
  observability, and handing the portal to your users.
- **[Portal Guide](docs/PORTAL_GUIDE.md)** — **for the people who use the gateway**: sign in to the
  portal, install the `ssai` CLI, set up AI tools and run them in the sandbox (natively or in a
  container), connect MCP accounts, follow your activity, and run a team as a workspace manager.

## Build from source

Every image builds with Docker alone, and the application images run their checks (clippy with
warnings fatal, the unit and workspace tests, the dependency audits) as part of the build: no green
checks, no image. The commands, the
rules a contribution is reviewed against and the Contributor Licence Agreement are in
**[CONTRIBUTING.md](CONTRIBUTING.md)**.

Releases (images, installer, Helm chart, VM disks, OpenTofu roots) are packaged, signed and published by
**[Stowage](https://github.com/norvexlabs/stowage)** from one spec, `stowage.yaml`.

## License

Streamscope AI is free software under the **[GNU Affero General Public License v3.0](LICENSE)**. If
you run a modified version as a network service, the AGPL requires you to offer its source to its
users. A **commercial licence** is available for uses the AGPL does not fit; see
[COMMERCIAL.md](COMMERCIAL.md). Third-party attributions and the trademark policy are in
[NOTICE](NOTICE).

## Disclaimer

THIS SOFTWARE IS A BETA RELEASE AND IS NOT YET RECOMMENDED FOR PRODUCTION USE. IT IS PROVIDED "AS IS",
WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE AND NON-INFRINGEMENT. THE ENTIRE RISK AS TO
THE QUALITY, PERFORMANCE AND SECURITY OF THE SOFTWARE IS WITH YOU.

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, IN NO EVENT SHALL THE AUTHORS, CONTRIBUTORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY OR CONSEQUENTIAL (INCLUDING BUT NOT LIMITED TO LOSS OF DATA, LOSS OF
PROFITS, BUSINESS INTERRUPTION, SECURITY INCIDENTS, DISCLOSURE OF INFORMATION, OR CHARGES INCURRED
WITH MODEL PROVIDERS OR OTHER THIRD-PARTY SERVICES), HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE), ARISING IN ANY WAY
OUT OF THE USE OF OR INABILITY TO USE THE SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Policy, guardrail, budget and audit features reduce risk; they do not guarantee that any request,
tool call, data disclosure or cost is prevented or recorded. You are responsible for evaluating the
software for your use, for your configuration and deployment, and for your compliance with the laws
and third-party terms that apply to you. This disclaimer complements sections 15 and 16 of the
[AGPL-3.0](LICENSE), which govern; a separate written commercial licence may provide otherwise.
