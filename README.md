<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-dark.svg">
    <img src="docs/img/logo-light.svg" alt="Streamscope AI" width="392">
  </picture>
</p>

<p align="center">
  <b>One safe door between your people, their AI agents, and every AI model.<br>
  See what they do, decide what they may do, and know what it costs.</b>
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-2b78a8"></a>
  <a href="COMMERCIAL.md"><img alt="Commercial licence available" src="https://img.shields.io/badge/commercial-licence%20available-2b78a8"></a>
  <a href="CHANGELOG.md"><img alt="Status: beta" src="https://img.shields.io/badge/status-beta-2f6fb6"></a>
  <img alt="Protocols: OpenAI, Anthropic, Gemini, MCP, A2A" src="https://img.shields.io/badge/speaks-OpenAI%20%C2%B7%20Anthropic%20%C2%B7%20Gemini%20%C2%B7%20MCP%20%C2%B7%20A2A-2b78a8">
  <img alt="Shapes: Docker, Kubernetes, VM appliance" src="https://img.shields.io/badge/runs%20on-Docker%20%C2%B7%20Kubernetes%20%C2%B7%20VM-2b78a8">
  <a href="https://github.com/norvexlabs/stowage"><img alt="packed with Stowage" src="https://raw.githubusercontent.com/norvexlabs/stowage/main/docs/img/packed-with-stowage.svg" height="20"></a>
</p>

## What it is

AI assistants no longer only answer questions. They read files, run commands, open web pages and use your
company's tools. Most companies cannot see this, cannot limit it, and learn the price at the end of the month.

Streamscope AI is a **gateway**: a server that you install between your people's AI tools and the AI models.
Every request goes through it.

1. **Your people keep their tools.** Claude Code, Codex, Cursor, a chat application or your own program: only the
   address and the key change.
2. **The gateway checks each request** against your rules, your limits and your budgets, then sends it to the model.
3. **Everything is on record**: who asked, what the agent did, what it cost.

<p align="center">
  <img src="docs/img/how-it-works.svg" alt="A coding agent in a sandbox on Linux, macOS or Windows reaches only the Streamscope AI gateway, which applies tool policy, budgets, QoS and audit, checks the request to the model for PII and the web content coming back for prompt injection, and forwards to the Anthropic API, to internal vLLM endpoints (translating between their protocols) and to the web" width="100%">
</p>

You run it on your own machines. The keys of your model providers stay on the gateway, never on a laptop.

> **Beta.** The main features are stable and in use, but the product still changes from one release to the next
> (see the [CHANGELOG](CHANGELOG.md)), and it has not yet had an independent security audit. We do not yet recommend
> it for production, or for security-critical or regulated work. See the [Disclaimer](#disclaimer).

<p align="center">
  <a href="docs/img/console-activity.png"><img src="docs/img/console-activity.png" alt="Explore activity in the console: a few minutes of one developer's work as a graph, from the coding agents they used, through their sessions, to the models and the MCP servers those sessions called, with a timeline of every request below" width="100%"></a>
  <br><sub>A few minutes of one developer's work: four coding agents, their sessions, and the models and tools they
  used. Demo data.</sub>
</p>

## What you can do with it

| You want to… | Streamscope AI… |
|---|---|
| use any model from any tool | [connects them and translates between them](#use-any-model-from-any-tool) |
| know what your agents do | [records each session, and replays it](#see-what-your-agents-do) |
| stop dangerous actions | [blocks them, or asks the user first](#stop-what-is-dangerous) |
| let agents work on a laptop without fear | [runs them in a sandbox](#run-coding-agents-safely) |
| control the cost | [sets budgets and limits, and avoids waste](#control-the-cost) |
| give agents your company's tools | [connects tools under your rules](#give-agents-the-right-tools) |
| serve many teams or customers | [gives each its own access, rules and keys](#serve-many-teams) |

### Use any model from any tool

- **More than 35 providers** are ready to use: OpenAI, Anthropic, Google, Mistral, Azure, AWS and others, and the
  models you run yourself.
- **The gateway translates.** Run Claude Code with a Gemini model, or an OpenAI program with a model on your own
  server. No code changes.
- **If a provider fails, another one can answer.**

Learn more: [Providers](docs/ADMIN_GUIDE.md#2-providers--llm-gateway-page) ·
[Protocol translation](docs/ADMIN_GUIDE.md#protocol-translation)

### See what your agents do

- **Replay a session** step by step: the questions, the answers, each tool the agent used and what came back.
- **Explore what happened around it**: people, agents, models and tools in one picture, with a timeline.
- **Let AI experts read for you.** They look at the sessions for security, compliance, cost and quality problems,
  and raise an alert when they find one.
- **Send what matters to the tools you already have**: a short alert to your security team, whole sessions to your
  quality team. Nothing leaves until you decide it.

Learn more: [Sessions](docs/ADMIN_GUIDE.md#request-and-session-history) ·
[Explore](docs/ADMIN_GUIDE.md#explore-activity) · [Experts](docs/ADMIN_GUIDE.md#experts) ·
[Send sessions](docs/ADMIN_GUIDE.md#send-sessions-to-another-product)

### Stop what is dangerous

- **Rules for actions.** More than 50 ready-made rules recognise risky actions, such as deleting files or reading a
  password. First watch what a rule finds, then turn blocking on.
- **Ask first.** Some of your company's tools are useful but sensitive, for example one that sends a message. The user
  sees the call in their own AI tool and decides: allow once, or do not run. If their AI tool cannot ask, the call does
  not run.
- **A guardrail for text.** Web pages and tool results can hide instructions for the agent. The guardrail looks for
  them, and for personal data such as card numbers. You choose what happens then: only record it, or act.
- **Your own rules.** Write in plain words what you want to know, for example "Does this text ask for legal
  advice?". A small model of your choice checks for it, and you see what it found.

<p align="center">
  <a href="docs/img/console-session-blocked.png"><img src="docs/img/console-session-blocked.png" alt="A coding-agent session replayed in the console: the agent's attempts to read /etc/passwd and /etc/shadow are blocked by the tool policy, with the rule that fired" width="100%"></a>
  <br><sub>An agent tried to read the system's password files. Each attempt was blocked before it ran, and the session
  shows which rule did it.</sub>
</p>

Learn more: [Tool rules](docs/ADMIN_GUIDE.md#tool-rules) ·
[Ask the user](docs/ADMIN_GUIDE.md#ask-the-user-before-a-tool-runs) ·
[Guardrail](docs/ADMIN_GUIDE.md#screen-content) · [Your own rules](docs/ADMIN_GUIDE.md#questions-to-a-decision-model)

### Run coding agents safely

- **One command sets up a developer's tools.** `ssai` finds Claude Code, Codex, Gemini CLI, Cursor and many others,
  and connects them to the gateway.
- **One command runs an agent in a sandbox**, a closed space on the computer. The agent works in its project. Your
  other projects, your passwords and your private network stay out of its reach.
- **It works on Linux, macOS, Windows and FreeBSD**, or in the project's own container on Linux.
- **You can require it.** The gateway sees whether a request comes from the sandbox, and can refuse the others.
- **You decide what an agent may load.** People add skills (ready-made instructions) and small tool programs to their
  agents. You approve the ones you trust, block the others, and choose how much each team decides alone. A
  developer who needs one more asks with one command.

Learn more: [Quick start for users](docs/PORTAL_GUIDE.md#quick-start-your-first-session) ·
[The sandbox](docs/PORTAL_GUIDE.md#5-run-an-agent-in-the-sandbox) ·
[Skills and local servers](docs/ADMIN_GUIDE.md#skills-and-local-servers-you-trust)

### Control the cost

- **Budgets and limits** for a team, a person or a key. When a budget is used up, it can stop requests, or only warn.
- **No runaway agents.** An agent that repeats the same step again and again is noticed, and can be stopped.
- **Do not pay twice.** A repeated question can be answered from a cache, without calling the model.
- **Use your own GPUs well.** When a model is busy, people go before background jobs, and each team gets its share.

Learn more: [Budgets and limits](docs/ADMIN_GUIDE.md#budgets-and-rate-limits) ·
[Caching](docs/ADMIN_GUIDE.md#response-caching) · [Priority](docs/ADMIN_GUIDE.md#priority-under-load)

### Give agents the right tools

- **Connect your company's tools** with MCP, the common way to give tools to an AI. Pick from a catalog of more than
  100 servers. Each person can sign in with their own account.
- **Many tools, without confusing the model.** The agent searches for the tool it needs, or writes one short program
  that does many calls at once.
- **Safe web access.** Agents can search the web and read pages through the gateway, only where you allow it.
- **Agents that call other agents** (A2A) follow the same rules.

Learn more: [Connect tools](docs/ADMIN_GUIDE.md#5-connect-tools-and-agents) ·
[Search and call](docs/ADMIN_GUIDE.md#search-and-call-many-mcp-tools-in-one-connection) ·
[Run code](docs/ADMIN_GUIDE.md#run-code-one-program-for-many-tool-calls) ·
[Web](docs/ADMIN_GUIDE.md#web-search-and-fetch)

### Serve many teams

- **Each team has a workspace**, with its own models, tools, budget, keys and rules. A team lead can manage it without
  being an administrator.
- **Each organization is separate.** One installation can serve several companies: each has its own users, settings and
  data.
- **People sign in as they do today**, with your company's sign-in, such as Entra ID, AD FS or Keycloak.
- **Keys stay where your company keeps them.** The gateway can read them from your secret store, such as OpenBao, HashiCorp Vault or
  Azure Key Vault.
- **Applications can join too.** People go on using an application such as LibreChat, and the gateway knows who each
  request is from.

Learn more: [Workspaces](docs/ADMIN_GUIDE.md#3-workspaces--governance--workspaces-page) ·
[Single sign-on](docs/ADMIN_GUIDE.md#single-sign-on) ·
[Secret stores](docs/ADMIN_GUIDE.md#keep-keys-in-your-own-secret-store) ·
[Apps](docs/ADMIN_GUIDE.md#3c-apps-applications-your-people-already-sign-in-to)

## How it looks

**Administrators** work in a web console.

<table>
  <tr>
    <td width="50%"><a href="docs/img/console-dashboard.png"><img src="docs/img/console-dashboard.png" alt="Overview dashboard: what was found in sessions, upstream health, blocked tools, guardrail hits, errors and budget breaches across LLM, MCP and A2A traffic"></a></td>
    <td width="50%"><a href="docs/img/console-session-alert.png"><img src="docs/img/console-session-alert.png" alt="A session with what was found in it at the top: a stopped tool call and what the experts found, each with how serious it is"></a></td>
  </tr>
  <tr>
    <td><b>Is everything fine?</b> Problems, alerts, blocked actions and budgets on one page.</td>
    <td><b>An expert found something.</b> The alert shows what it is, and where in the session.</td>
  </tr>
  <tr>
    <td><a href="docs/img/console-tool-calls.png"><img src="docs/img/console-tool-calls.png" alt="Tool calls across protocols: LLM tool calls, MCP tools/call and built-in web search and fetch, each with its user, latency and outcome"></a></td>
    <td><a href="docs/img/console-llm.png"><img src="docs/img/console-llm.png" alt="LLM dashboard: tokens, cost by unit, latency percentiles, reliability, cost and requests over time, and the top models, users and workspaces"></a></td>
  </tr>
  <tr>
    <td><b>Every tool call in one list.</b> Who made it, how long it took and how it ended.</td>
    <td><b>Cost and speed.</b> For each model, person and team.</td>
  </tr>
</table>

**Users** have a portal of their own, with their sessions, their keys, their limits, and help to set up their tools.

<p align="center">
  <a href="docs/img/portal-quickstart.png"><img src="docs/img/portal-quickstart.png" alt="Portal quickstart: a ready-to-paste Claude Code configuration pointing at the gateway, with two MCP servers wired in" width="100%"></a>
</p>

**Developers** can do it all from the terminal. Here `ssai` signs in, sets up Claude Code and runs it in the sandbox.
The agent tries to reach the internet, to change the settings of the user's terminal and to read a secret key. All three
are refused:

<p align="center">
  <img src="docs/img/ssai.gif" alt="Terminal recording: ssai login with a device code, ssai provision detecting Claude Code and wiring two MCP servers, ssai status, then ssai run --network gateway claude: inside the sandbox, limited to the gateway, the agent's curl to the internet and its write to ~/.bashrc are refused, and its read of the SSH key is blocked by the gateway's tool policy" width="100%">
</p>

## Try it

You need a computer with Docker (and its Compose plugin) and about five minutes. You need no account, no domain name
and no certificate: this installation answers only on your own computer.

```bash
docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh
sh streamscopeai.sh
```

1. **Answer the questions.** Type your email address, then press Enter for the others.
2. **Sign in** at <http://localhost:3000/admin>. Your password is in the file `streamscopeai/credentials.txt`: use the
   organization administrator's.
3. **Send your first request.** The Admin Guide's **[Getting started](docs/ADMIN_GUIDE.md#getting-started)** shows each
   step: connect a provider, add a person, start an AI tool, and see its session in the console.
4. **Connect a coding agent.** The Portal Guide's
   **[Quick start](docs/PORTAL_GUIDE.md#quick-start-your-first-session)** shows how. The tool runs in a sandbox: it
   changes only your project, and reaches only what you allow.

Is your model on your own network, for example with Ollama or vLLM? The gateway refuses private addresses until you
[allow them](docs/ADMIN_GUIDE.md#allow-private-destinations).

## Install it for your team

The same product comes in three forms. Choose the one that fits what you have:

| Form | Good for |
|---|---|
| **[Docker](docs/OPERATOR_GUIDE.md#g-docker-deployment)** | a first try, or one server you already have |
| **[Virtual machine](docs/OPERATOR_GUIDE.md#b-install-the-vm-appliance)** | a complete system in one box, updated from the console |
| **[Kubernetes](docs/OPERATOR_GUIDE.md#f-kubernetes-deployment)** | a company that already runs Kubernetes, and growth |

You can install all three [without internet access](docs/OPERATOR_GUIDE.md#a-how-streamscope-is-delivered). Every release
is signed, and the installer checks the signature before it installs anything. The
[Operator Guide](docs/OPERATOR_GUIDE.md) also explains updates, backups and monitoring.

## Is it fast?

Yes. The gateway adds a few milliseconds to a request, and a model usually needs seconds. On **one processor core**,
with everything recorded and personal data searched for:

| Length of the conversation | Requests per second | Time added to a request |
| --- | ---: | ---: |
| Short (16,000 tokens) | about 900 | about 1 ms |
| Medium (64,000 tokens) | about 440 | about 2 ms |
| Long (160,000 tokens) | about 210 | about 5 ms |

A second core gives 1.85 times as much. We measured this on a desktop computer, with a stand-in model that answers at
once, so these figures are the gateway's own work. The other checks you turn on can add time.

## Documentation

| You are… | Read |
|---|---|
| a user of the gateway, or a team lead | the **[Portal Guide](docs/PORTAL_GUIDE.md)** |
| an administrator who sets up models, people and rules | the **[Admin Guide](docs/ADMIN_GUIDE.md)** |
| the person who installs and operates it | the **[Operator Guide](docs/OPERATOR_GUIDE.md)** |

Each guide starts with the basics. A running installation also has a reference of its API at `/api/docs`.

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
