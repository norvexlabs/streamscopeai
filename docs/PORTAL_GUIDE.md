# Portal Guide

How to **use Streamscope as a member of a team**: sign in to your organization's portal, install the
`ssai` command-line tool, set your AI tools up to go through the gateway, run them in the sandbox, and
follow what they do.

The guide follows the path most people take: the portal's **Quickstart** page hands you the CLI, the
CLI sets up your tools, and the portal is where you come back to see your activity, connect your own
accounts to MCP servers and — as a workspace manager — run your team. Details you need only in
particular setups are gathered at the end, under [Advanced topics](#advanced-topics).

What is around you is configured by others: your organization's administrators set up the
providers, workspaces, policies and what the portal offers you ([Admin Guide](ADMIN_GUIDE.md)), and
the infrastructure is run by its operators ([Operator Guide](OPERATOR_GUIDE.md)). This guide covers
what you do yourself.

## Contents

- [Before you start](#before-you-start) — [your workspace](#your-workspace),
  [your workspace's manager](#your-workspaces-manager)
- [1. Sign in to the portal](#1-sign-in-to-the-portal)
- [2. Install the `ssai` CLI](#2-install-the-ssai-cli)
- [3. Log in from the terminal](#3-log-in-from-the-terminal)
- [4. Provision your tools](#4-provision-your-tools) — [global or project](#global-or-project-provisioning),
  [per-client notes](#per-client-notes)
- [5. Run an agent in the sandbox](#5-run-an-agent-in-the-sandbox) — [what each platform needs](#what-each-platform-needs),
  [network sandboxing](#network-sandboxing), [natively](#the-native-sandbox),
  [on Windows](#the-windows-sandbox), [on FreeBSD](#the-freebsd-sandbox)
- [6. Keep your setup current](#6-keep-your-setup-current) — [command reference](#command-reference)
- [7. Home — your dashboard](#7-home--your-dashboard)
- [8. Connect your accounts to MCP servers](#8-connect-your-accounts-to-mcp-servers)
- [9. Keys, and tools set up without the CLI](#9-keys-and-tools-set-up-without-the-cli)
- [10. Review your activity](#10-review-your-activity)
- [11. Run your team (workspace managers)](#11-run-your-team-workspace-managers)
- [12. CI and pipelines](#12-ci-and-pipelines)
- [13. Troubleshooting](#13-troubleshooting)
- [Advanced topics](#advanced-topics) — [private certificate](#a-gateway-with-a-private-certificate),
  [FreeBSD clients](#ai-clients-on-freebsd), [provisioning in depth](#provisioning-in-depth),
  [OpenCode](#opencode-and-your-home-directory-config), [native sandbox in depth](#the-native-sandbox-in-depth),
  [Windows sandbox in depth](#the-windows-sandbox-in-depth),
  [the container sandbox](#the-container-sandbox-linux)

## Before you start

Three things come from your administrator:

- **The portal's address** — the console host's root, `/`, or `…/portal/login/<organization>`.
- **An account** — a password your administrator set (one password covers every place you sign in),
  or your organization's single sign-on, which creates your account on its first sign-in.
- **A workspace** — a new account joins no workspace on its own. Until an administrator adds you to
  one (or your single-sign-on groups do), the portal tells you that you are not a member of any
  workspace yet, and you cannot mint a key.

**Keys.** A key is the credential your tools send in place of a provider's:

- an `sk-` key uses the credentials the gateway holds for the provider;
- a `vk-` (BYOK) key forwards your own provider credential.

The gateway keeps only a hash of a key, so a key is shown once, when it is made.

### Your workspace

A **workspace** is your team's unit of access, budget and keys inside your organization. Every key
belongs to exactly one workspace and reaches what that workspace allows. Your administrator decides,
per workspace:

- **What its keys reach** — the model providers, the MCP servers and the A2A agents it is granted,
  each separately: a workspace can reach models and no MCP server. A change reaches every existing
  key within seconds; a provider taken away does not revoke your key, which simply stops reaching it.
- **Its limits** — see below.
- **Whether members see one another's activity** — off by default: you see only your own sessions
  and requests. A workspace that shares shows a **Me / Team** switch on the activity pages, and then
  every member sees the full text of the others' requests and responses there.
- **What your tools may do** — its tool policy, the clients the portal and the CLI offer, and what
  the sandbox may reach ([Network sandboxing](#network-sandboxing)).

**Limits.** Four can apply to each request, and the tightest wins:

- the organisation's ceiling;
- the workspace **pool** every member shares;
- your own **member** limit (the workspace's default for each member, or an exception set for you);
- a key's own budget.

Rates are counted per surface (models, MCP, A2A); budgets run over the UTC day or a 30-day period. A
refused request names the limit that refused it (`bucket`: `organisation`, `workspace`, `member` or
`key`), and Home's **My limits** shows each one with what you have used
([section 7](#7-home--your-dashboard)).

You can belong to several workspaces: each has its own limits and usage for you, and the portal
header's workspace picker sets the one you work in. Leaving a workspace (an administrator removes
you) revokes your keys in it; they stay listed as revoked, so past requests still name them.

### Your workspace's manager

A workspace has **members** and may have **managers**, both named by your administrator. A member
mints and revokes their own keys and sees their own usage. A **manager** is a member with team
controls — still an end user, never an administrator — who, for that workspace only:

- mints and revokes keys for any member (optionally with a budget on the key);
- sees the roster with each member's usage and limits;
- gives a plain member an exception to the member limit;
- runs the workspace's automation accounts ([section 11](#11-run-your-team-workspace-managers)).

Who to ask:

- **your manager** — a key with a budget, an exception to your limit, or an automation key for a
  pipeline ([section 12](#12-ci-and-pipelines));
- **your administrator** — joining a workspace, a provider or MCP server the workspace does not
  reach, the pool or the member default, a destination the sandbox refuses, or becoming a manager.

## 1. Sign in to the portal

Open the portal's address. With a single organization it goes straight to its sign-in page; with
several it asks which one, and remembers it in that browser. Sign in with your email and password,
or with **Sign in with SSO**. You land on **Home** ([section 7](#7-home--your-dashboard)).

- Portal pages live under `…/portal/t/<organization>/…`, so bookmark a page from the address bar.
- Each organization keeps its own session: you can be signed in to several organizations at once in
  the same browser, one per window. Signing out ends only the organization you signed out of.
- The portal needs a current browser: Chrome or Edge 111+, Safari 16.4+ or Firefox 128+.

To set up your tools, open **Set up → Quickstart**. It opens on **Set up via CLI**: the commands of
the next three sections, filled in for your portal. The **Web wizard** tab is the copy-paste
alternative ([section 9](#the-web-wizard)).

## 2. Install the `ssai` CLI

The `ssai` command-line tool automates the whole Quickstart flow: instead of copy-pasting a snippet
per tool, it writes each AI client's configuration directly. The gateway itself serves the CLI, the
same version as the gateway and part of its signed release (your operator's software bill of
materials lists what each build is made of), and the installers and `ssai update` verify each
download against the checksum the gateway publishes:

- Linux x86_64;
- Windows x86_64;
- FreeBSD amd64, 14.4 and newer;
- macOS Apple Silicon, when your gateway ships a macOS build.

The Quickstart page's **Set up via CLI** tab shows these commands pre-filled for your portal:

```bash
curl -fsSL https://<portal-host>/api/v1/cli/install.sh | sh   # installs to ~/.local/bin
ssai login https://<portal-host>/portal/t/<org>   # any portal URL works — opens your browser
ssai provision                                     # detects installed tools, mints one workspace key, writes configs
```

On Windows, install from PowerShell (Windows PowerShell 5.1 or PowerShell 7) instead; the rest is
the same:

```powershell
irm https://<portal-host>/api/v1/cli/install.ps1 | iex   # installs to %LOCALAPPDATA%\Programs\ssai, adds it to your PATH
```

Before you install:

- **FreeBSD** — a fresh system has neither `curl` nor `sudo` (the installer uses `sudo` only to add a
  private gateway root to the system trust store): `pkg install curl sudo` first. Most AI clients
  publish no FreeBSD build: see [AI clients on FreeBSD](#ai-clients-on-freebsd).
- **A gateway with a private or self-signed certificate** — the installer must first trust it:
  see [A gateway with a private certificate](#a-gateway-with-a-private-certificate).
- **Windows** — `ssai.exe` is signed by **Norvex Labs** with a self-signed certificate, so Windows
  reports it as untrusted until your organization deploys that certificate
  ([The Windows CLI's signature](#the-windows-clis-signature)). Where the CLI keeps its files on
  Windows: [The CLI on Windows](#the-cli-on-windows).

## 3. Log in from the terminal

`ssai login` sends you through the same sign-in the portal uses (password or SSO) plus a one-click
device approval; the CLI never sees your password.

- **No browser on this machine** (an SSH session, a remote box): use `ssai login --device` — the CLI
  also falls back to it on its own. It shows a short `XXXX-XXXX` code and a portal link: open the
  link on any device, sign in, check the code matches, and approve. The terminal completes the login
  by itself within a few seconds.
- **No URL given**: `ssai login` asks for one, and refuses an address that names no organization.

The CLI's questions are interactive: arrow keys move, space toggles, Enter answers. **Esc or Ctrl+C
cancels the command before it writes any tool config, mints a key, or restores a file.** How the
questions behave in a script: [The CLI's questions in a terminal and in scripts](#the-clis-questions-in-a-terminal-and-in-scripts).

### The approval page

`ssai login` opens the portal on **Authorize Streamscope CLI**, naming the machine that asks. It
says what the CLI can do — mint gateway keys in your workspaces and read the client-config catalog —
and what it cannot: manage teams, budgets, or anything in the admin console. **Approve** or **Deny**.

With `ssai login --device`, the portal's **Approve a device** page first asks for the code your
terminal shows: approve only if the code matches. An approved device signs in within a few seconds;
a denied one stops at its next poll, with nothing granted. Revoke a device at any time with
`ssai logout` on it ([section 6](#6-keep-your-setup-current)).

## 4. Provision your tools

`ssai provision`:

1. asks which workspace to bill to, then offers only **that workspace's** providers;
2. shows the tools it detected and asks which to provision, in a single multiple choice;
3. writes each tool's configuration, then prints, per tool, the file it wrote and the command to
   start it (e.g. `Run: claude`). `--verbose` prints the full per-tool setup notes.

What to know:

- **Each tool gets its own gateway key**, named after the tool (`opencode`, `claude-code`, …,
  `-byok` appended for a BYOK provider), so usage and audit show which tool made each request. The
  same tool reuses its key in every project on this machine; a revoked one is replaced by the next
  `provision` or `sync`.
- **Your settings are kept.** The CLI merges into the tool's existing config file: your themes,
  options and other providers stay, and a re-run updates only the entries the gateway manages.
- **Supported tools**: Claude Code, Codex, Gemini CLI, OpenCode 2, Mistral Vibe, Qwen Code, Goose,
  Zed, Cursor, Cline, Continue, Aider, Crush, Claude Desktop, Open Code Review, FreeHand, Pi, and the
  curl/SDK snippets (printed to the terminal). Cursor is configured through its own UI: `provision` prints
  the steps instead of writing a file.

How a tool counts as installed, how merging treats comments and lists, and what each tool is given:
[Provisioning in depth](#provisioning-in-depth).

### Global or project provisioning

Decide first **where** `provision` writes:

| | Global (the default) | Project (`--local`, or `--dir <path>`) |
|---|---|---|
| Writes | each tool's configuration in your home directory | the tool's project-local configuration in the project, tracked in its `./.streamscopeai/` folder |
| Applies to | the tool wherever you start it | that project only |
| Tools | every detected tool | only tools with a project-local configuration; a global-only tool (Codex, Continue, Crush, Goose, Qwen Code, Mistral Vibe, Open Code Review, FreeHand, Pi) is skipped unless you name it, and is then written globally |
| Your key and git | a home directory that is a git repository gets the files in its `.git/info/exclude` | the files are added to the project's `.gitignore` |
| `sync`, `status`, `forget`, `restore` | run anywhere outside a provisioned project | run from inside the project (`restore --global` reaches the home-directory runs) |
| `ssai run` | confines the tool to the folder you start it in | confines the tool to the project, from any folder in it |
| Claude Code's MCP servers | printed as `claude mcp add-json` commands to run once; no local MCP server | written into `./.mcp.json`, local MCP servers included |

- Choose a project provisioning for a project with a setup of its own — and on Windows for Claude
  Code, whose home-directory MCP servers the sandbox account does not see
  ([The Windows sandbox](#the-windows-sandbox)).
- `ssai run` looks for the tool in the project's provisioning first, then in your home directory's,
  so a tool provisioned globally runs from any folder.
- Inside a project that has a `./.streamscopeai/` folder, the project is picked on its own;
  `ssai provision --global` forces the home directory.

### Picking a variant

A tool that speaks both the OpenAI and the Anthropic protocol (OpenCode, Crush, Continue, Cline,
Aider, Open Code Review, FreeHand, Pi) is provisioned with its **OpenAI-compatible** variant, which works with
every model:

- **For Claude models** on a gateway provider, choose `anthropic`: extended thinking and prompt
  caching then pass through unchanged.
- **On a BYOK provider** the tool gets the variant speaking that provider's own protocol, when it
  has one, since a credential a vendor issues for its own protocol works on nothing else.

Pick with `--template <tool>=<variant>` — `chat`, `responses`, `anthropic` or `gemini` for the
protocol, `mcp` for an MCP-only config, `instructions` for UI-setup notes, and an `-oauth` suffix for
the variant whose MCP servers sign in by OAuth (e.g. `--template opencode=anthropic`,
`--template claude-code=anthropic-oauth`). A tool keeps
its variant until you pass another ([Variants in depth](#variants-in-depth)).

### MCP servers

When a tool can use MCP (every one except Aider, Zed and the curl/SDK snippets), `provision`
proposes the MCP virtual servers your workspace can reach — the same choice the Quickstart page
offers.

- **Choose** in the list, or with `--mcp <slug>` (repeatable), `--all-mcp` or `--no-mcp`. With
  `--yes` (or in CI) and none of those flags, no MCP server is wired.
- **On or off.** A server can be written *off*: the tool lists it, and you turn it on in the tool
  itself when you need it. After the list, `provision` asks which of the servers you picked are
  written off; on the command line, `--mcp-disabled <slug>` (repeatable) selects a server and writes
  it off, beside the ones `--mcp` / `--all-mcp` name. Once you turn a server on or off in the tool's
  config file, a later `sync` or `provision` keeps your choice and names what it kept — while the
  server itself is still in that file as `ssai` wrote it. A config file you delete, or reset to a
  version without the server, is written again as provisioned: the server comes back off. Where each
  tool keeps that state:

  | Tool | A server written off | Where |
  |---|---|---|
  | Claude Code | listed in `disabledMcpjsonServers` in `.claude/settings.json` (still defined in the project's `.mcp.json`): off in every session, `claude -p` and Agent SDK runs included; take it out of the list to turn it on — Claude Code then asks you to approve it | in a project only; outside one the server is written on, with a warning |
  | Gemini CLI | listed in `mcp.excluded` | the settings file written (`.gemini/settings.json` in a project) |
  | Qwen Code | listed in `mcp.excluded` (added to a project's own list, never replaced by it) | `~/.qwen/settings.json`: every project |
  | OpenCode | `"disabled": true` on the server | the config written (`.opencode/opencode.json` in a project) |
  | Cline, Crush | `"disabled": true` on the server | their MCP settings file in your home: every project |
  | Mistral Vibe | `disabled = true` on the server | `~/.vibe/config.toml`: every project |
  | Codex | `enabled = false` on the server | `~/.codex/config.toml`: every project |
  | Pi | `"enabled": false` on the server | `~/.pi/agent/mcp.json`: every project |
  | Goose | `enabled: false` on the extension | `~/.config/goose/config.yaml`: every project |

  Continue, Cursor, Claude Desktop, Open Code Review and FreeHand have no setting that keeps a server off: a
  server you ask for off is written on, with a warning naming the tool and the server.

  - **Claude Code**: a server in `disabledMcpjsonServers` is refused in every mode, headless runs
    included, and the `/mcp` panel cannot turn it on: take it out of the list in
    `.claude/settings.json`. `ssai` keeps it out on later runs while the server is still in the
    project's `.mcp.json` as `ssai` wrote it. Once out of the list, a `claude -p` run, an Agent SDK
    session, or a session in `bypassPermissions` mode with `skipDangerousModePermissionPrompt` set
    loads it without asking; an interactive session asks you to approve it first.
  - **Gemini CLI**: a project's `mcp.excluded` *replaces* the one in `~/.gemini/settings.json`, it
    is not added to it. So a server you hold off in your home settings is on in a project that has a
    list of its own, and the reverse; `provision` warns, naming the servers, when the other settings
    file already holds such a list. And `gemini mcp enable` refuses a server `mcp.excluded` names:
    turning one on means taking it out of the list in the settings file by hand.
  - **Starting over**: while `ssai` keeps a choice you made in the tool, naming the server again
    (`--mcp-disabled <slug>`, or `--mcp <slug>`) does not change it — the run names what it kept. To
    have the server written as you ask again, provision the tool with `--no-mcp` (which takes its
    servers out), then with the flags you want.
- **A server tagged *connect first*** uses per-user OAuth: it is written into your config, and starts
  working the moment you link your account under **Portal → Sign-ins** (nothing to re-run).
- **A server the tool's setup cannot reach** is left out, with a warning naming the tool and the
  server: a sign-in (OAuth) setup cannot reach a server that takes your client's own
  `Authorization` header, and a pass-through key reaches only a server that carries nothing but
  what your client sends. The portal Quickstart shows the same warnings for the same choice.

**Local MCP servers** are servers your administrator hands your workspace for your own machine to
start. `provision` proposes them with the command line each runs (`--local-mcp <slug>` selects one,
`--local-mcp-disabled <slug>` selects one written off), and before writing it prints that command line and the environment variables you must fill in
yourself. Claude Code gets one only in a project. Re-running and withdrawal:
[Local MCP servers in depth](#local-mcp-servers-in-depth).

### Your key stays out of git

A provisioned config can hold your gateway key, so the `./.streamscopeai/` folder and each written
tool config are added to the project's `.gitignore` automatically: a `git add .` never commits a
credential. A file git already tracks (a team's committed `.claude/settings.json`) cannot be
ignored, so the CLI refuses to write your key into it and names the file: keep that file out of git,
or provision the tool in the other scope. Edge cases:
[Keeping your key out of git](#keeping-your-key-out-of-git).

### Model slots and provider names

Clients with more than one model setting get the gateway's **default**, **fast** and **plan**
models — each the default model unless your administrator fills that client slot on a route
([Admin Guide § 2](ADMIN_GUIDE.md#2-providers--llm-gateway-page), *Client slots*):

| Client | Default model | Fast model | Plan model |
|---|---|---|---|
| Claude Code | `ANTHROPIC_MODEL`, the `sonnet` model | the `haiku` model, background tasks | the `opus` model, `opusplan`'s plan phase |
| OpenCode | `model`; agents `build`, `general`, `summary`, `compaction` | agents `title`, `explore` | agent `plan` |
| Crush | `models.large` | `models.small` | — |
| Zed | your pick in the Agent Panel | commit messages, thread summaries | — |
| Aider | `model` | `weak-model` | — |
| Goose | `GOOSE_MODEL` | — | the `/plan` planner |

Claude Code takes one context window and one output cap for its conversation. When the gateway
knows them, its settings state the smaller window of the default and plan models and, when it is
below Claude Code's own 32,000, an output cap — the models' own, at most a quarter of that window —
so every call leaves room for the conversation: for a model it does not know, Claude Code otherwise
assumes a 1M-token window and asks for 32,000 output tokens. The fast model is not counted, so a
fast model smaller than the default one can still overrun its own window (Claude Code also runs
sub-agents on it), and a model your administrator advertises to Claude Code with a larger window
than its own gets neither.

The other clients have one model setting, which gets the default model.

Clients that list providers by name (OpenCode, Crush, Codex) get the gateway under a provider named
for your organisation and the provider you chose — `streamscope_<org>_<provider>`, e.g.
`streamscope_acme_nvidia` — so OpenCode's model is addressed as `streamscope_acme_nvidia/<alias>`.
Configs for different organisations or providers therefore never blend into one entry (OpenCode
merges your home-directory config into a project's, and one name would send every request with one
key).

### Per-client notes

What is particular to each tool. Every tool not listed here needs nothing beyond `ssai provision`
and `ssai run`.

| Tool | Notes |
|---|---|
| Claude Code | Globally, its MCP servers are printed as `claude mcp add-json` commands to run once; in a project they go in `./.mcp.json`, local MCP servers included ([Global or project provisioning](#global-or-project-provisioning)). Under the Windows sandbox, provision it for the project ([The Windows sandbox](#the-windows-sandbox)). |
| OpenCode | Version 2 or later. A provider rule or an agent pin in your home-directory config can take it off the gateway; `provision` and `status` name the file and the line ([OpenCode and your home-directory config](#opencode-and-your-home-directory-config)). In a script, close its input (`< /dev/null`); its terminal panes and its desktop app are not available in the sandbox ([OpenCode under `ssai run`](#opencode-under-ssai-run)). |
| Gemini CLI | Trust the project folder in Gemini (or pass it `--skip-trust`) so it reads the project's `.gemini/.env`. Node.js 22.21 or newer. |
| Qwen Code | Home-directory configuration only. Node.js 22.21 or newer. |
| Continue | Home-directory configuration only (its editor extension and its CLI read one file). Node.js 22.21 or newer, or the CLI stops with "MCP server(s) failed to load". Its YAML configuration keeps your settings but not your comments. |
| Codex | Home-directory configuration only. On a BYOK provider for ChatGPT, Codex runs on your own ChatGPT sign-in through the gateway: sign in to Codex with ChatGPT as usual, there is nothing to paste ([What the configs turn off](#what-the-configs-turn-off) says what Codex then sends where). Under the Windows sandbox its own sandbox is turned off; the sandbox account confines it instead. |
| Crush | Home-directory configuration only. |
| Aider | Its YAML configuration keeps your settings but not your comments. Under the Windows sandbox it needs a git identity, global or the project's own (or `--no-git`). In the container sandbox it must already be in the image, and it needs a git identity, yours (which the sandbox gives it) or the project's own (or `--no-git`). No MCP servers. |
| Goose | Home-directory configuration only; its YAML keeps your settings but not your comments. In the container sandbox it must already be in the image. |
| Mistral Vibe | Home-directory configuration only. It stops at its first session under the Windows sandbox, and must already be in the image for the container sandbox. |
| Open Code Review | Home-directory configuration only. `ssai run` turns its update check off. |
| FreeHand | Home-directory configuration only (`~/.freehand`, or `$FREEHAND_HOME`): its key goes in `auth.json`, beside any sign-in or other key you keep there. Its model reaches MCP servers through its one `bash` tool, so the conversation shows a `bash` call while the MCP audit shows the server's call. It names each conversation with one small call to the same model, which appears as a session of its own. On Windows it runs only inside WSL2. In the container sandbox it must already be in the image. |
| Pi | Home-directory configuration only (`~/.pi/agent`, or `$PI_CODING_AGENT_DIR`). `provision` finds Pi by its own installer or its npm package; installed through Volta, or a pnpm, mise or asdf shim before Pi's first start, name it (`--client pi`): the gateway is one provider in `models.json`, every model your key reaches listed under it and its key in `apiKey`, beside your own providers; `settings.json` makes the gateway's model the default. Its variants speak Chat Completions, Responses, Anthropic Messages or Gemini. MCP servers go in `mcp.json` with `exposure: deferred`, so the model calls each tool by its own name (`mcp__<server>__<tool>`) once its tool search loads it — Pi's own default would reach them only from scripts. Its find and grep tools need fd and ripgrep, which Pi downloads from GitHub when they are missing. |
| Zed | Export `STREAMSCOPE_API_KEY` in your shell (or set it in the Agent Panel): Zed does not read the key from its `settings.json`. No MCP servers. |
| Cursor | Configured through its own settings: `provision` prints the steps instead of writing a file. |
| Cline | Its VS Code `settings.json` is edited in place, your comments kept. |

## 5. Run an agent in the sandbox

`ssai run <tool>` launches a provisioned tool inside a **sandbox**, so the agent can only reach the
gateway and only touch the project it is working in. Run it from the project:

```sh
ssai run claude
ssai run claude -- -p "summarise this repo"   # the tool's own arguments after --
```

The tool starts exactly as it would normally, in the current directory. In a project provisioned
from more than one gateway, `run` uses the one that provisioned the tool, and asks you to pick with
`--host` when several did.

There are two sandboxes:

- **The native sandbox** — the default (`--sandbox auto`, or `--sandbox native`), on Linux and WSL2,
  macOS, Windows and FreeBSD. The tool runs on your machine, confined by the operating system.
  **Start here.**
- **The container sandbox** — Linux only, used only when you ask for it (`--sandbox docker`): the
  tool runs in a container built from your project's image, for a project whose toolchain lives in
  an image or that needs a Docker engine of its own. It needs rootless Podman
  ([The container sandbox](#the-container-sandbox-linux)).

### What each platform needs

Check these before your first `ssai run`.

**Every platform**

- The tool is provisioned first, in the project or globally ([section 4](#global-or-project-provisioning)):
  `run` only launches a provisioned tool.
- A tool that runs on Node.js (the Continue CLI, Gemini CLI, Qwen Code) needs Node.js 22.21 or newer:
  an older one does not send all of its connections through the sandbox's route to the gateway.
- What the agent reaches on the network is your workspace's setting: a registry, a git server or an
  API it needs must be allowed by your administrator ([Network sandboxing](#network-sandboxing)).

**Linux and WSL2**

- A Linux kernel 6.7 or newer, for the network confinement.
- The run's temporary folder (under `~/.cache/streamscopeai/tmp`) must be on a disk that allows
  running programs; on a `noexec` mount, set `STREAMSCOPE_TMPDIR` to a folder of your own elsewhere
  (not under `/tmp`).
- The native sandbox cannot hold the project's git hooks and configuration read-only: look at them
  before you run git outside the sandbox ([What the agent cannot change in git](#what-the-agent-cannot-change-in-git)).
- With Volta, the npm configuration inside its folder is writable by a Node-based tool: keep a
  registry token in nvm's or fnm's setup instead.
- `--sandbox learn` is available here only.

**macOS**

- Apple Silicon; the sandbox is the system's built-in Seatbelt, nothing to install.

**Windows**

- **Set up once:** `ssai sandbox setup`, with administrator rights (one UAC prompt).
- **Sign in with your password** — at the desktop, over Remote Desktop, or over SSH with a password:
  from an SSH session signed in with a key, `run` cannot read the sandbox account's password.
- **Install programs for all users** (under `C:\Program Files`, for example), outside your profile
  and your project folders: the agent runs as another account, which cannot use a runtime installed
  for you alone ([details](#what-the-sandbox-account-may-read)).
- **Keep projects in a private folder** such as `C:\Projects` — not a drive's root, a network share
  or your profile folder ([The Windows sandbox](#the-windows-sandbox)).
- **What does not run:** OpenCode's desktop app, Mistral Vibe, a login a tool keeps in Windows
  Credential Manager, and `--sandbox learn`. Aider needs a git identity (or `--no-git`).

**FreeBSD**

- **Set up once per machine:** `sudo ssai sandbox setup`; run it again when `run` asks, after an update.
- A kernel with `VIMAGE` (the `GENERIC` kernel has it).
- A tool published for Linux only needs FreeBSD 15.0 or newer and the Linux binary compatibility
  ([AI clients on FreeBSD](#ai-clients-on-freebsd)).
- `--sandbox learn` and the container sandbox are not available.

### Network sandboxing

A sandboxed tool reaches the gateway and what the run's **network profile** allows — nothing else.
Your administrator sets the workspace's profile and may offer a few more (**presets**); `ssai network
list` shows the ones you can pick, and `ssai run --network <name> <tool>` picks one for a run:

```bash
ssai network list                         # the profiles you can pick, ★ the one a run uses
ssai network lists                        # the lists your administrator defines, to reuse in yours
ssai network check registry.npmjs.org     # would this destination pass? and why
ssai run --network corp-dev claude        # this run uses the corp-dev preset
```

A profile allows and blocks **lists** — **Internet** (every public address), **GitHub**, **npm**,
your company's own — and a block always wins. `ssai network lists` shows every list your administrator
defines, its entries and which profiles use it. If your administrator lets you, you can keep profiles of
your own in `network.json` (`~/.config/streamscopeai/` on Linux and macOS,
`%LOCALAPPDATA%\streamscopeai\config\` on Windows), each building on the workspace's, a preset or another
of yours, or standing alone:

```json
{ "https://gateway.example.com": {
    "default": "dev",
    "profiles": { "dev": { "extends": "corp-dev", "allow": ["my-test-box.example.org"] } } } }
```

A project can ship its own profiles for the team, which your runs apply once you approve them
(`ssai network trust`, or `ssai run --trust-network`): [Network profiles in depth](#network-profiles-in-depth).

When a run is refused a destination, its last line names it; `ssai network check <host>` says what
decided it. Pick a profile that allows it, add it to one of yours, or ask your administrator — then
`ssai sync`. The order a run picks in, the file's full format and the limits:
[Network profiles in depth](#network-profiles-in-depth).

### The native sandbox

While the tool runs:

- **Network** — only the gateway and what your administrator allows ([Network sandboxing](#network-sandboxing)).
- **Files** — the agent may change the project only. Your credentials stay out of reach: SSH keys,
  cloud tokens, GnuPG, npm, Yarn and pnpm registry tokens, the GitHub CLI's login.
- **Your toolchains still work** — what you installed in your home directory (`~/.local/bin`,
  Rust, Go, Bun, Deno, nvm/fnm, pyenv, pipx, uv, …) is readable and runnable, so the agent can run
  `uv`, `cargo` or `npm` as it would unconfined. The full list:
  [The native sandbox in depth](#the-native-sandbox-in-depth).
- **A private temporary folder** — each run gets one under `~/.cache/streamscopeai/tmp`, deleted when
  it ends.
- **Certificates and environment** — the gateway's certificate is made available inside the sandbox;
  add more with `--ca-file <path>`, or pass environment with `-e KEY=VALUE`.
- **ripgrep and fd for OpenCode and Pi** — OpenCode downloads ripgrep, and Pi ripgrep and fd, from
  GitHub the first time they search, which the run's network profile may not allow. `run` gives them
  ripgrep 15.1.0 and fd 10.5.2 (10.3.0 on an Intel Mac, the release Pi takes there) instead: each
  downloaded once on your machine, checked against its published checksum, kept under
  `~/.cache/streamscopeai`, readable and runnable by the run, and last on its `PATH`, so an `rg` or
  `fd` of your own is found first. One that cannot be downloaded is left out: the run starts without
  it, says so, and tries again a day later. FreeBSD has no published build of either: `pkg install
  ripgrep fd-find` there.

The sandbox is **fail-closed**: if the machine cannot enforce it, `run` refuses rather than launch
the tool unconfined. `--sandbox off` opts out deliberately. A client your administrator disabled is
refused, and so are `--sandbox off` and `--sandbox learn` when your administrator requires the
sandbox.

#### What the agent cannot change in git

The project's git hooks and configuration (`.git/hooks`, `.git/config`, …) and its `.streamscopeai/`
folder are read-only to the agent, so it cannot change hooks and settings that will run later,
outside the sandbox, when you use git yourself.

- Git commands that write the repository's configuration therefore fail inside the sandbox —
  `git push -u` (after the push itself succeeds), a new branch that tracks a remote,
  `git remote add`, `git submodule add`, `git config`: run those yourself.
- This holds on macOS, Windows, FreeBSD and in the container sandbox. **On Linux the native sandbox
  cannot hold them**, and `run` says so when it starts: look at them before you run git or `ssai`
  outside the sandbox, or use `--sandbox docker`.

What is and is not held: [Git holds in depth](#git-holds-in-depth). The sandbox guards against an
agent's mistakes and the instructions injected into it, not against an agent built to get out.

#### Settings that make a tool run commands

The agent may change the tool's own settings and the project's, so the sandbox cannot hold those
that make a tool run a command when it next starts, sandboxed or not: hooks and the scripts in a
hooks folder (`.claude/hooks`), the commands of MCP servers, plugins and extensions, and the tool's
permission to run commands without asking. When a run ends, `run` names each one the run changed —
in the tool's settings in your home (`~/.claude/settings.json`, `~/.claude.json`,
`~/.codex/config.toml`, …, and where your own `CLAUDE_CONFIG_DIR` or similar variable points) and
in the project's (`.claude/settings.json`, `.mcp.json`, `opencode.json`, …) at the project's top
and in the folder the run started in. Look at them before you run the tool outside the sandbox.

It names the setting, never its value, and says when a folder was too large to read whole. It reads
the settings each tool documents for this — a best effort, not a hold — and names a change another
program made meanwhile too (an unconfined tool in another terminal). It does not see a setting file
in another folder of the project, nor a script a hook names outside a hooks folder, nor a change
made after the run ends by a program the agent left running in the background — on macOS, which
leaves such a program running, and on Windows while another sandboxed run is still open. On Windows
it also misses a script rewritten to its old length with its old time put back. Look at those
yourself. Every sandbox does this, Windows included; the container sandbox names the project's
settings only, since its home is not yours.

#### Stopping a run

- Ctrl-C at the terminal reaches the tool directly, as without `ssai run`.
- From a script or another terminal, send `ssai run` SIGTERM: it passes the signal on to the tool
  and cleans up after it.
- On Linux, anything the agent leaves running in the background (a server it started, for instance)
  is stopped when the tool exits (not with `--sandbox off`).

#### When a tool needs a folder the sandbox does not grant

If a tool fails confined because it keeps configuration or state in an unusual place, run it once
with `--sandbox learn` (Linux and WSL2). The tool's network stays restricted to the gateway, but its
filesystem is left open while `ssai` watches which folders under your home it uses; every later
`ssai run` allows them. It never records your credentials, and prints exactly what it added.

### The Windows sandbox

On Windows the agent runs as a dedicated local account of yours, `ssai-sbx-<six hex digits>`: a
standard user, hidden from the sign-in screen, that reads nothing in your profile but what a run
grants it, and whose every connection except to this computer is blocked by a Windows Firewall rule.

**Set it up once:**

```powershell
ssai sandbox setup           # asks for administrator rights (one UAC prompt)
ssai sandbox setup --check   # checks the account, its firewall rule and the firewall; changes nothing
ssai sandbox uninstall       # removes the account, its profile and its firewall rule
```

Running `ssai sandbox setup` again repairs what is missing or changed; `run` refuses to start until
it is in order, and names the command.

**Sign in with your password.** The account's password is kept with Windows data protection, which
needs a sign-in with your password: from an SSH session signed in with a key, `run` cannot read it.

**Where projects live.** A project outside your profile must sit in a folder private to you, since a
folder made directly on a drive lets every account write it. On the first run, `run` offers to make
the folder under the drive's root private (`C:\Projects` for `C:\Projects\team\app`), once for every
project in it; `--private-root` does it without asking. Keep in that folder only your project data.
`run` refuses a drive's root, a network share, your profile folder and any folder above it.

**What a run grants.** The first run in a project grants the sandbox account that folder and the
tool's configuration folder. Grants stay between runs, so a run can also write projects granted
before:

```powershell
ssai sandbox status               # the projects granted (-v: every path each grant changed)
ssai sandbox revoke [<folder>]    # take one project's grant back
ssai sandbox revoke --all         # take every grant back
```

Good to know:

- Files the agent creates are given back to you when the run ends, so you remain their owner.
- The agent's commits carry your git identity (`user.name`, `user.email`), not the sandbox account's.
- Claude Code: provision it for the project — the MCP servers in its home-directory settings are not
  seen under the sandbox account.
- Node-based tools do not read the Windows certificate store: with a private certificate authority,
  `setx NODE_EXTRA_CA_CERTS <root file>`.
- What a tool keeps in its own folders (OpenCode's sessions database, a log) lives in the sandbox
  account's profile, which your account may not open. `ssai sandbox exec -- <command>` starts a
  command as `ssai run` starts a tool: as the sandbox account, in the current folder, git trusting the
  project, with your `PATH`, and with `--client <tool>` the folders a run of that tool is given by
  default (where it keeps its files: Codex's `CODEX_HOME`, Claude Code's `CLAUDE_CONFIG_DIR`, …; for
  Aider and Open Code Review that is `USERPROFILE` itself, then your profile) — so a tool finds what
  its runs kept, its sessions of this project included. It takes no input, exits with the command's code, and grants nothing: outside
  a project the account was granted (`ssai sandbox status` lists them) it starts in the account's
  profile and says so. A sandboxed run that starts or ends meanwhile ends it:

  ```powershell
  ssai sandbox exec -- opencode session list
  ssai sandbox exec --client codex -- cmd /c dir %CODEX_HOME%\sessions
  ssai sandbox exec -- cmd /c dir %USERPROFILE%\.local\share\opencode
  ```

  A built-in of `cmd` (`dir`, `del`, `type`) runs through `cmd /c`; another program is found on the
  `PATH` a run gives (yours) where you can see into its folders — otherwise give its full path. The output is
  shown as the command writes it, as a plain `cmd /c` shows it. Close the tool first before you
  change its files.

Everything the account is granted, how a folder is made private, and what the sandbox does not hold:
[The Windows sandbox in depth](#the-windows-sandbox-in-depth).

#### When the agent cannot open a file

A file copied in with an access list of its own (a backup restore, `robocopy /SEC`, an archive that
keeps them), or moved into the project after the grant, can be out of the sandbox account's reach.
`ssai sandbox doctor` finds such files, in the current project, a named one, or every granted one
with `--all`:

```
ssai sandbox doctor                 # report only; exits 1 when it finds a problem
ssai sandbox doctor --fix           # repair what it found, after listing it and asking
ssai sandbox doctor --fix --yes     # repair without asking (read the report first)
```

What it checks and changes: [`ssai sandbox doctor` in depth](#ssai-sandbox-doctor-in-depth).

### The FreeBSD sandbox

On FreeBSD each `ssai run` puts the tool in a **jail** of its own, built when the run starts and
removed when it ends — or when `ssai` is killed. A service running as root builds it:

```sh
sudo ssai sandbox setup           # installs the service, enables it at boot and starts it
ssai sandbox setup --check        # only checks it
sudo ssai sandbox uninstall       # removes it
```

After `ssai update`, a run may ask you to run `sudo ssai sandbox setup` again. The project must be
yours and not under a system folder (`/usr`, `/etc`, …; the folder holding the homes, such as
`/usr/home`, excepted). Inside the jail the tool runs as you, so the files it writes are yours. What
the jail shows: [The FreeBSD sandbox in depth](#the-freebsd-sandbox-in-depth).

## 6. Keep your setup current

- **`ssai status`** — every gateway you are logged in to or have provisioned tools from (one you
  are no longer logged in to is marked so, with its files), what is provisioned, and whether a
  managed file was edited since. For OpenCode it also reports a home
  config setting that would take it off the gateway.
- **`ssai sync`** — re-converges every provisioned config: nothing when the gateway-side setup has
  not changed; otherwise it rewrites the managed entries (templates, models, MCP servers), and mints
  a replacement for a revoked key.
  - `sync --watch` keeps doing it on an interval (5 minutes by default); a cron or systemd timer
    running `ssai sync --yes` works as well.
  - `sync --client opencode` (repeatable) or `sync --skip claude-code` limits one run to some tools,
    without changing what is managed. A tool the run leaves out gets its replacement key on its own
    next sync.
- **`ssai forget <tool>`** — stops managing a tool; its config is left exactly as it is for you to
  take over. The key it holds stays valid until you revoke it on the **API keys** page.
- **`ssai update`** — updates the CLI from the gateway, checksum-verified. `provision` says when a
  newer version is served, and `sync` once a day — as does `run`, after your tool exits, when nothing
  else checked that day.
  - When the gateway no longer supports your `ssai` (a release changed what the CLI relies on), every
    command it would answer is refused with a line naming `ssai update`. In a terminal, `ssai`
    offers to update from a gateway you are signed in to, then runs your command again; in a script or a CI job it stops with exit
    code 4 and prints `ssai update` (with `--host <gateway>` when a plain `ssai update` would not reach that gateway — signed in to
    several, for example; the
    installer's line, for a gateway not on https), never replacing itself unattended — unless your administrator has `ssai` update itself
    (below). Updating is never refused. `ssai run` is the exception: it still starts your tool, on
    the sandbox access it last recorded (the gateway alone when none is), and warns that the gateway
    refused it — run `ssai update`.
  - Where your administrator has `ssai` update itself ([Admin Guide](ADMIN_GUIDE.md#9c-portal--clients-and-destinations--governance--portal--clients--destinations)),
    you see `Updating ssai v… → v…`, then `✓ ssai updated to v…`, on a `provision`, the first
    `sync` of the day, or once an `ssai run` ends when nothing else checked that day (the next run
    starts the new version), and a refused command updates and runs again without a question. Otherwise
    the line `! note: a newer ssai is available` says so — nothing is installed until you run
    `ssai update`.
- **`ssai logout`** — revokes this machine's access at once. The keys already written into your
  tools keep working; revoke those on the **API keys** page if needed.
- **`ssai licenses`** — the CLI's licence and those of the software it bundles.

Every call `ssai` makes names its version, its operating system and the machine's host name (its
first label), which Home uses to tell you which of your machines run an older `ssai`.

### Undo a provisioning, and lost devices

Every provision and sync snapshots each file before it changes it (the five most recent runs are
kept):

```sh
ssai restore --list               # the runs you can go back to
ssai restore                      # roll the latest one back (files it created are removed)
ssai restore --run <timestamp>    # roll back a specific one
```

The current state is snapshotted first, so a restore can itself be undone. Inside a project,
`restore` works on the project's runs; `restore --global` reaches the home-directory ones. More:
[Restore in depth](#restore-in-depth).

**A lost device.** The CLI's session can only read the setup catalog and mint keys in your
workspaces. An administrator can revoke that one device from **Clients → CLI Sessions**; every other
machine keeps working. CLI sessions otherwise expire after 30 days of disuse.

### Command reference

Every command takes `--help`, and `-v` / `--verbose`: the details behind each step, which you need
only to look into a problem. Where you are logged in to several gateways, `--host <origin>` picks
one (on `provision`, `sync`, `status`, `forget`, `logout`, `update`, `run` and `sandbox prepare`).

`ssai` marks what it prints: `✓` something it was asked to do is done, `! warning:` something it
could not do as asked, `! note:` something you may want to act on, `✗ error:` a failure.

| Command | What it does | Options you will reach for |
|---|---|---|
| `ssai login [<portal URL>]` | signs this machine in through the portal ([section 3](#3-log-in-from-the-terminal)) | `--device` (a code to approve from another device), `--no-browser` (print the address instead of opening it), `--device-name` (the name the approval page and the device list show; the host name by default) |
| `ssai provision` | writes your tools' configurations ([section 4](#4-provision-your-tools)) | `--local` / `--dir <path>` / `--global` (where), `--client <tool>` (which, repeatable), `--workspace` (which workspace's key, asked when you have several), `--provider` (which provider, for every tool or `<tool>=<provider>`), `--mode <tool>=byok` or `--byok` for all (your own provider credential through a `vk-` key; `--mode <tool>=gateway` for one back), `--template <tool>=<variant>`, `--mcp` / `--all-mcp` / `--mcp-disabled` / `--no-mcp` / `--local-mcp` / `--local-mcp-disabled` / `--no-local-mcp`, `--key-name`, `--key-ttl`, `--dry-run` (show, write nothing), `--print` (the configs to the terminal), `--yes`, `--verbose` (each tool's full setup notes) |
| `ssai sync` | brings every provisioned configuration up to date ([section 6](#6-keep-your-setup-current)) | `--watch` with `--interval` (5 minutes by default), `--client` / `--skip`, `--key-ttl` for a replacement key, `--yes` |
| `ssai status` | what you are logged in to, what is provisioned, what was edited since | |
| `ssai run <tool>` | starts a provisioned tool in the sandbox ([section 5](#5-run-an-agent-in-the-sandbox)) | `--sandbox auto\|native\|docker\|learn\|off`, `--network <profile>`, `--trust-network`, `--ca-file`, `-e KEY=VALUE`, `--verbose` (each destination the network guard allows or blocks, as it happens), `--private-root` (Windows); the tool's own arguments after `--` |
| `ssai network list\|lists\|show\|check\|trust` | the sandbox's network profiles: which a run may pick, the administrator's destination lists to reuse in your own, what one allows, the verdict on a destination, approving the project's choice ([Network sandboxing](#network-sandboxing)) | `--host`; `show [<name>]`, `show --project`; `check <host[:port]> [--network <name>]`; `trust [<name>] [--digest <digest>]` |
| `ssai sandbox setup` · `revoke` · `uninstall` | the Windows sandbox account ([The Windows sandbox](#the-windows-sandbox)); on FreeBSD, the service that builds each run's jail, as root ([The FreeBSD sandbox](#the-freebsd-sandbox)) | `setup --check`, `revoke [<folder>]`, `revoke --all` |
| `ssai sandbox doctor` | checks what the sandbox needs on this computer and in a project, and repairs it ([When the agent cannot open a file](#when-the-agent-cannot-open-a-file)) | `[<folder>]`, `--all`, `--fix`, `--yes`, `--verbose` |
| `ssai sandbox prepare <tool>` · `status` · `prune` | the container sandbox's images; `prepare` also updates the tool to its latest release ([The container sandbox](#the-container-sandbox-linux)) | `prune --project [<folder>]`, `--home`, `--engine`, `--state`, `--client <tool>` |
| `ssai sandbox exec -- <command>` | runs one command as the sandbox runs your tools, in the current folder as a run starts there, to look at or tidy what they keep: as the Windows sandbox account ([The Windows sandbox](#the-windows-sandbox)), or in a tool's container sandbox ([What a tool keeps between runs](#what-a-tool-keeps-between-runs)) | `--client <tool>` (the container sandbox: required; Windows: that tool's folders, as its run is given them), `--host` |
| `ssai forget <tool>` | stops managing a tool, leaving its files as they are | |
| `ssai restore` | puts back the files a provisioning or a sync changed | `--list`, `--run <timestamp>`, `--global`, `--yes` |
| `ssai update` | updates `ssai` from the gateway | `--yes` |
| `ssai logout` | revokes this machine's sign-in; the keys written into your tools keep working | |
| `ssai licenses` | the licences of `ssai` and of what it bundles | |

## 7. Home — your dashboard

**Home** (`/portal/home`) is where you land after signing in. Three buttons start the common tasks
(**New key**, **Set up a tool**, **Try an MCP server**). It shows your own activity, over every
workspace you use: spend and requests today (UTC) and over the last 7 days (UTC days, today
included), a bar per day for those 7 days, and your 5 latest sessions. Beside them, only what applies:

- **To do** — one line per thing waiting on you, each with the way to fix it:
  - no key and no traffic yet (create one);
  - a key that expires within 7 days or expired in the last 7 (a key created to live 7 days or less,
    such as the CLI's per-run keys, is not listed);
  - the MCP servers waiting for your sign-in or values ([section 8](#8-connect-your-accounts-to-mcp-servers));
  - each machine whose `ssai` is older than the one the gateway serves, named by its host, with
    `ssai update` to copy. A machine not seen in 30 days is not listed, and the line goes away on
    the machine's first call after the update.
- **My limits** — every limit that applies to you in the workspace picked in the header: the
  organisation, the workspace pool, your member limit and your keys' budgets, each meter turning to
  the warning colour at 80 % of its cap. The pool's use (everyone's spend) shows only when the
  workspace shares usage or you manage it; the organisation's never. Nothing set, no panel.
- **Your team** — when you manage the header's workspace: its members, and its spend today and in the
  current 30-day period against the workspace pool.

### The menu and the header

| Menu | Page | Section |
|---|---|---|
| — | **Home** | [7](#7-home--your-dashboard) |
| Activity | **Sessions**, **Requests** | [10](#10-review-your-activity) |
| Set up | **Quickstart** | [2](#2-install-the-ssai-cli) to [4](#4-provision-your-tools) (CLI), [9](#the-web-wizard) (Web wizard) |
| Set up | **API keys** | [9](#api-keys) |
| MCP tools | **Sign-ins**, **Try a server** | [8](#8-connect-your-accounts-to-mcp-servers) |
| Team | **Members & limits** | [11](#11-run-your-team-workspace-managers) |

The menu shows only what applies to you: **Members & limits** appears to a workspace's managers
alone, and **Sessions** or **Requests** is gone when your administrator hides that page for your
team. Every page has an address of its own, so any of them can be bookmarked. The sidebar folds to
its icons with the button holding the product's mark at its top; at its foot, unfolded, are the
portal's version, a link to its **source code** and its licence (**AGPL-3.0**).

The header carries, left to right:

- **the workspace picker** — shown when you belong to several workspaces; it sets the one the portal
  works in: keys, Quickstart, the team page and the **Me / Team** switch on the activity pages;
- **Refresh** — the portal does not refresh on its own: reload the page's figures with this button,
  or the **R** key;
- **the language** — the portal's pages in English or French, remembered in this browser;
- **your name and organization**, then **Sign out**, which ends your session in this organization
  only.

## 8. Connect your accounts to MCP servers

**Sign-ins** (`/portal/mcp/connections`) is where you connect your **own** account to the MCP servers
that need one.

- **Each server shows its state** — *Connected*, *Needs your values*, *Needs sign-in* or *Sign-in
  expired* — and one button for the next step (**Enter values**, **Sign in** or **Reconnect**). A
  server that needs both lists the two steps in order.
- **An OAuth server** (e.g. GitHub) sends you to the provider to approve. The gateway then stores and
  refreshes a token that is yours alone, so your agent acts as you on that upstream.
- **A server that asks for your values** (a personal access token, say) opens a form with just your
  fields. Secret values are never shown back (the form only says they are set), and values your
  administrator set are neither shown nor yours to change.
- **Changes take effect within seconds.** You connect once; the page shows what you have connected
  and the granted scopes. **Disconnect** also deletes the values you entered.

While a server waits on you, Home's To do card and the Quickstart page's banner link here, and an
agent calling that server is answered with this page's address.

**Try a server** (`/portal/mcp/test`) probes a virtual server before you point an agent at it: it
runs `initialize` / `tools/list` / `resources/list` / `prompts/get` against each upstream the route
fans out to and shows the merged catalog, with the headers the gateway would send. A server that
needs a value your client sends is reported as needing it. For an OAuth or per-user-values server,
connect your account first; an expired stored token is reported with a pointer to reconnect (your
agent's calls are unaffected: the gateway refreshes the token on its own).

### When an MCP client asks for access

An MCP client that signs in to the gateway by itself — rather than with a key in its configuration —
opens the portal on **Authorize MCP client** when you first connect it to one of your workspace's MCP
servers. The page names the client, the server, what the access grants (from listing tools up to full
access to the server) and the address it sends you back to. **Approve** issues the client an access
token bound to that server alone; **Deny** grants nothing. To take an approved client's access back,
ask your administrator.

## 9. Keys, and tools set up without the CLI

### API keys

**API keys** (`/portal/keys`) lists your own keys in the workspace picked in the header, with each
key's status — **Active**, the days left once it expires within 7 days, **Expired** or **Revoked** —
and, for each live key, its requests, tokens, spend and last use today, over the last 7 days or over
the last 30 (UTC days, today included).

**+ Create Key** asks for:

- a **name** (required) and the **workspace** — the key is pinned to that workspace and reaches every
  provider and MCP server it allows;
- the **key type** — **Standard (`sk-`)**, or **BYOK (`vk-`)**, for which your client supplies its own
  upstream credential through the `/fwd/{key}/` route. A BYOK key can be bound to a **BYOK provider**,
  so models the gateway does not configure pass through to it with your own credential; leave it on
  **None** for a key used only with MCP servers;
- an **expiry** — never, 30 days, 90 days, a year, or a date of your own.

The key is then shown once, with a snippet to use it. **Revoke** ends a key; it cannot be undone. A
budget on a key is set by a manager or an administrator, never on a key you mint yourself.

### The Web wizard

**Quickstart** opens on **Set up via CLI** (sections 2 to 4; under its run step, **How the sandbox
works — modes and options** opens a short reference). The **Web wizard** tab is the copy-paste
alternative:

1. Pick your client: Claude Code, opencode, Cursor, Cline, Claude Desktop, Continue, Aider, Gemini
   CLI, Codex, Mistral Vibe, Qwen Code, Goose, Zed, Open Code Review, FreeHand, Pi, or generic curl/SDK.
2. The wizard mints a key bound to the chosen provider and renders a copy-paste config with the right
   base URL, model alias and flags.

Good to know:

- The wizard works in the workspace picked in the portal header, and starts over when that changes
  (a config already on screen stays, under a notice, until you start over).
- A tool that speaks both protocols defaults to its **OpenAI-compatible** variant; pick **Native
  Anthropic** for Claude models ([Picking a variant](#picking-a-variant)).
- A tool that reads its key from a second file (a secrets file, an environment file) gets that file
  rendered too, with the key filled in.
- Claude Code's MCP servers come as commands to run once (`claude mcp add-json --scope user …`, in a
  POSIX shell — on Windows, Git Bash). With a gateway key they hold no key: each server reads it from
  `STREAMSCOPE_MCP_KEY`, which the settings file sets; a BYOK server's address carries its key.
- Where a tool takes its key only from a shell variable, the wizard shows the key itself.
- Each MCP server you tick can be set **On** or **Off**: an Off server is written so the tool lists
  it and you turn it on there ([MCP servers](#mcp-servers) says where each tool keeps it). A tool
  with no such setting writes it on, and the wizard says so; Claude Code keeps a server off only in
  a project's settings, so its config here writes it on.

**That page is the one time the key can be read**: the gateway keeps only a hash of it.

### Configure a client by hand

The snippets below are the minimal settings for common clients, for a tool the CLI and the wizard do
not cover, or an SDK of your own.

**Generic (OpenAI-compatible)** — Continue, Cursor, Aider, any OpenAI client:
```bash
export OPENAI_BASE_URL=https://<proxy-host>/v1
export OPENAI_API_KEY=sk-<your-streamscope-key>
```

**Claude Code** — speaks Anthropic Messages; Streamscope translates to any upstream:
```bash
export ANTHROPIC_BASE_URL=https://<proxy-host>
export ANTHROPIC_API_KEY=sk-<your-streamscope-key>
```
Your administrator maps the model names Claude Code requests (`claude-opus-4-8`, `claude-sonnet-4-6`,
…) to the models your organization offers.

**opencode** — OpenAI Chat Completions:
```bash
export OPENAI_BASE_URL=https://<proxy-host>/v1
export STREAMSCOPE_API_KEY=sk-<your-streamscope-key>
```

**Gemini CLI** — native Gemini API:
```bash
export GEMINI_API_KEY=sk-<your-streamscope-key>
export GOOGLE_GEMINI_BASE_URL=https://<proxy-host>
```
On the Gemini endpoints a key is accepted in a header or in the URL (`?key=<your-key>`, as Google's
own REST examples write it), so a `curl` copied from Google's documentation works with only the host
changed. The OpenAI and Anthropic endpoints take a key in a header only. Prefer a header where you
can: anything that logs a request line logs the whole URL with it.

**MCP clients** — point an MCP-aware agent at the per-tenant virtual server:
```jsonc
{
  "mcpServers": {
    "gateway": {
      "type": "http",
      "url": "https://<proxy-host>/mcp/<slug>",
      "headers": { "Authorization": "Bearer sk-<your-streamscope-key>" }
    }
  }
}
```
Use `https://<proxy-host>/fwd/<vk-…>/mcp/<slug>` for BYOK, or the spec-OAuth 2.1 discovery
flow for native MCP clients.

When a request is refused, your tool receives the refusal in its own API's error format — what the
message says is described in the Admin Guide's
[What a client sees when a request is refused](ADMIN_GUIDE.md#what-a-client-sees-when-a-request-is-refused).

## 10. Review your activity

**Sessions** (`/portal/sessions`) and **Requests** (`/portal/audit`) show the console's Sessions and
Audit pages, with the same filters (the console's API-key filter aside) and details, over your own
traffic — or, with **Team** on a workspace that shares, that workspace's, where a teammate filter
also appears. The default period is the last 7 days.

An administrator can hide conversations — the Sessions page and every request's content — or the
Requests page for a team. With conversations hidden, Requests lists each request's model, tokens,
cost and status, and a request does not open.

- **Requests** lists every kind of request: model calls, MCP tool calls, agent (A2A) calls and
  web searches and fetches, each expandable to its full captured content. The MCP server,
  upstream and agent filters offer only what the member's workspaces are granted.
  - **Badges** lists the requests carrying any of the badges picked, each explained in the picker.
    It applies with conversations hidden too: a badge says that something happened, never what.
  - **Sort** orders one kind by latency, and model calls by cost or tokens, largest first, over a
    period of 31 days at most.
- **Sessions** shows each session's attention badges (click one to filter by it), and filters and
  sorts as the console does: by badge, and by the most turns, cost or tokens.
- **A session** opens in the same conversation viewer as the console, with its linked parent
  and child sessions, the web calls a turn made, and the before/after view of a transformed
  message.
- Every field the console shows is shown, the upstream server and endpoint that answered a
  model call included.
- **Expert alerts** show as in the console — a session's alert and its note, the alert filter
  and order — on the sessions whose workspace's profile shows them (**Show expert alerts**,
  on by default); on the others none is shown, filtered or ranked. The cross-session issues an
  expert finds are console-only, since they name other people's sessions.
- The list is the console's tree: a sub-agent opens under its parent, and only a parent the
  member may see folds one — another member's session never does.
- **Export** on a session's page downloads it as one JSON file, `session-<id>-<level>.json`: the
  session's details and its conversation as the page shows it, followed by the sub-agent and
  continuation sessions linked to it that you can open yourself. The button is there only when
  your administrator allows exports for every workspace you belong to, and never while
  conversations are hidden. Pick a level — **Redacted** is preselected:
  - **Full** — everything the page shows you. It never includes the raw wire form of each call,
    which only the console's administrators can export.
  - **Redacted** — the conversation with people, workspaces and keys named `<USER_1>`,
    `<WORKSPACE_1>`, `<KEY_1>`, and tokens and keys found in its text replaced by placeholders such
    as `<CREDENTIAL_1>`. Personal data in the text — names, addresses, numbers you or the model
    wrote — is kept: the file is not anonymised, so read it before you share it. The same value has
    the same placeholder throughout one file, and a new export numbers them afresh.
  - **Metadata** — no content at all: what happened, when, with which model, how many tokens, what
    it cost and how it ended.

  Images, audio and binary documents are never in the file, only their fingerprint and size (a text
  document is kept like a message), and a session too large to export at the level you chose (over
  16 MiB with its linked sessions) is refused — **Metadata** may still fit. Each export is recorded in
  your organisation's portal audit, with its level. Your administrator decides who may export
  ([Admin Guide § 9c](ADMIN_GUIDE.md#9c-portal--clients-and-destinations--governance--portal--clients--destinations), **Allow session export**).

## 11. Run your team (workspace managers)

A **manager** is an elevated member of a workspace — an end-user, not an admin. Managers never
touch the admin console; everything they do happens in the self-service **Portal** (the console
host's root, `/`). The role exists so a team lead can hand out and reclaim keys for their team
without an admin having to mint every one.

**How someone becomes a manager.** An administrator sets it on the **Governance → Workspaces** page
([Admin Guide § 3](ADMIN_GUIDE.md#3-workspaces--governance--workspaces-page)): add the person to the
workspace and flip their role from *member* to *manager*. The change takes effect on the manager's
next portal sign-in. Managers can't promote themselves or others.

**What a manager can do** (beyond an ordinary member):

- **Provision keys for any member of the workspace** — from **Portal → Members & limits**
  (`/portal/team`), mint an `sk-`/`vk-` key on behalf of another member, optionally with a **per-key
  budget** (daily/monthly cap + enforce-or-alert-only mode). The key is shown once, and the member
  can use it immediately. Members minting their own keys cannot set a budget on them.
- **Revoke any member's key** in the workspace — reclaim access when someone leaves the team or a
  key is suspected leaked.
- **See the roster and per-member usage** — who's in the workspace, how much each member has
  spent against the workspace budget, and every limit that applies to each member.
- **Give one member an exception** — raise or lower a member's limit (requests, tokens, daily or
  monthly budget), field by field, inside the pool and member default your administrator set.
  A manager can't change **a manager's** exception — their own or a fellow manager's — and a value
  above the workspace pool changes nothing: the pool still applies.

**What a manager cannot do:**

- **Change membership.** Adding or removing people, and granting or revoking the manager role, stays
  with the administrator.
- **Change what the workspace can reach.** Provider/MCP allowlists, the workspace pool, the default
  member limit and the tool policy profile are admin-set; a manager works *within* them.
- **See or manage other workspaces.** A manager's reach is exactly the workspace(s) where they
  hold the role — never tenant-wide, never the control plane.

**The ordinary member view**, for comparison: any member can mint and revoke **their own** keys in
any workspace they belong to (**Portal → API keys**), run the **Quickstart**, and connect MCP servers
that need their own account under **Portal → Sign-ins**.

> Budget and rate limits always win. Every key a manager creates spends against the same workspace
> (and per-member) budget and rate-limit ceilings the admin set — minting more keys never raises
> the ceiling.

### Automation accounts

A workspace manager does not need an admin to automate their own workspace. On **Members &
limits**, under **Automation**, a manager creates an *automation account* and mints `ak-…` keys
under it.

- Such a key calls the **portal API scoped to that one workspace**, with the manager's authority
  there (manage members' keys, view the workspace's usage) and nothing else; presented against
  another workspace, it is refused.
- The plaintext is shown once; keys take an optional expiry and can be revoked. Removing an
  automation account revokes its keys in that workspace.
- Each action is recorded in the portal audit log against the automation account and the key.
  Admins can manage these accounts too, on the Service Accounts page.

## 12. CI and pipelines

Non-interactive runners skip the browser login and authenticate with a **workspace automation key**
(`ak-…`, minted by a workspace manager on the **Members & limits** page). Two environment variables
make `provision` fully unattended:

```bash
export STREAMSCOPE_URL=https://<portal-host>/portal/t/<org>
export STREAMSCOPE_AK=ak-…                     # the workspace automation key
ssai provision --client opencode        # e.g. deploy an OpenCode config on a fresh runner
```

In this mode:

- nothing is stored on the runner beyond the written tool configs;
- the workspace is the automation key's, and no question is asked;
- each run mints a **short-lived** gateway key (2 hours by default; tune with `--key-ttl 30m` /
  `--key-ttl 8h`), which stops working at expiry and is removed with the audit data retention window;
- `STREAMSCOPE_GATEWAY_KEY=sk-…` skips minting: the supplied key is written into the configs as-is
  (for a pipeline that manages one long-lived key itself).

`--key-ttl` also works interactively, for a personal key that should expire.

## 13. Troubleshooting

| What you see | What to do |
|---|---|
| *You are not a member of any workspace yet* | an administrator adds you to a workspace (or your sign-on groups do) |
| a request to a model is refused | the key's workspace may not be granted that model's provider: ask your administrator |
| an MCP server answers with the **Sign-ins** page's address | connect your account there ([section 8](#8-connect-your-accounts-to-mcp-servers)) |
| Home's **To do** names a machine with an older `ssai` | run `ssai update` on it (a machine the gateway no longer supports is not newly listed: its refused calls record nothing) |
| *this ssai (v…) is older than the oldest this gateway supports* (exit code 4 in scripts) | run `ssai update` (with `--host <portal URL>` when signed in to several gateways); in a terminal `ssai` offers it |
| `ssai run` refuses to launch the tool | the machine cannot enforce the sandbox, and `run` never launches a tool unconfined; `--sandbox off` and `--sandbox learn` are refused when your administrator requires the sandbox ([section 5](#5-run-an-agent-in-the-sandbox)) |
| `ssai run` stops on a `noexec` mount | set `STREAMSCOPE_TMPDIR` to a folder of your own on a disk that allows running programs |
| the sandbox refused a destination | ask your administrator to allow it, then `ssai sync` |
| a tool fails confined with "permission denied" on a folder | `ssai run --sandbox learn <tool>` once (Linux and WSL2) |
| the Windows sandbox agent cannot open a file | `ssai sandbox doctor`, then `--fix` ([When the agent cannot open a file](#when-the-agent-cannot-open-a-file)) |
| the installer does not trust the gateway's certificate | [A gateway with a private certificate](#a-gateway-with-a-private-certificate) |
| a container sandbox run fails | [Container sandbox troubleshooting](#container-sandbox-troubleshooting) |
| a lost or stolen machine | an administrator revokes that one device; `ssai logout` on a machine you still have |

## Advanced topics

Details you need only in particular setups. Nothing here is required for the path above.

### A gateway with a private certificate

**Linux, macOS and FreeBSD.** `curl` cannot fetch the installer until it trusts the gateway's
certificate. Ask your gateway operator for its root certificate, then:

```sh
curl -fsSL --cacert <that file> https://<portal-host>/api/v1/cli/install.sh | sh
```

The installer then:

1. detects that the certificate is not trusted, captures the gateway's CA and prints its SHA-256
   fingerprint. **Compare it with the value your gateway operator published, and accept only if
   they match**: the certificate was captured over an as-yet-untrusted connection, so this
   out-of-band check is what makes trusting it safe;
2. offers to install it into the system trust store;
3. builds a **combined** trust bundle — your system's certificate authorities **plus** the
   gateway's — and prints the variables that point the Node- and Python-based AI CLIs (which ignore
   the OS trust store) at it: `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and
   `CURL_CA_BUNDLE`. Being additive, the bundle keeps your other authorities working — which matters
   behind a corporate CA;
4. verifies that a real connection succeeds with the captured trust before reporting success.

Afterwards:

- `provision` writes those variables into the env-file clients it configures (Gemini CLI, Mistral
  Vibe).
- `ssai` itself trusts the captured authority as well as the system ones, even if you declined the
  system install.
- Each private gateway keeps its authority in a file of its own under
  `~/.config/streamscopeai/gateway-ca.d/`; installing from a gateway again replaces only its file.
- When a gateway's certificate is not trusted, the error names that gateway and tells you to install
  from it again. A damaged file is warned about and left out: remove it, or re-run that gateway's
  installer.

**Windows.** The gateway's certificate is Windows' to trust, as it is for `irm` itself:

- Its root must be in Windows' trusted roots before you install. Your IT department may already push
  it; otherwise import it from `https://<portal-host>/api/v1/cli/ca` with **certmgr.msc → Trusted
  Root Certification Authorities**, after checking its fingerprint with the gateway's operator. The
  installer stops with that advice when the certificate is not trusted.
- `ssai` trusts what Windows trusts. The Node-based AI CLIs do not read the Windows store: point them
  at the root with `setx NODE_EXTRA_CA_CERTS <root file>`. A sandboxed run carries it when it sets no
  trust of its own, and gives the sandbox account the file to read when it is in your profile.
- `--ca-file` gives the client, for that run, the roots Windows trusts plus the file's; it changes
  nothing in Windows' own trust.
- When your administrator allows an internal HTTPS host, the hosts its certificate authority
  publishes revocation lists on must be allowed too: tools using Windows' own TLS (git, `curl.exe`,
  .NET) fail when the revocation check cannot reach them.
- The installer uses Windows' proxy settings, signing in to a proxy with your Windows account.

### The Windows CLI's signature

The Windows `ssai.exe` is signed by **Norvex Labs** (Authenticode, SHA-256, timestamped) with a
self-signed code-signing certificate whose SHA-1 thumbprint is
`8061BA54146A8D17F22E4B5210650147C1CAB75A`.

As no public certification authority issued it, the signature alone does not quiet SmartScreen or
Smart App Control, and Windows reports it as untrusted (`Get-AuthenticodeSignature` answers
`UnknownError`). An organisation that wants it to count takes the certificate from an installed
`ssai.exe`, checks its thumbprint against the one above, and deploys it to **Trusted Root
Certification Authorities** and **Trusted Publishers** (Group Policy or Intune):

```powershell
$cert = (Get-AuthenticodeSignature "$env:LOCALAPPDATA\Programs\ssai\ssai.exe").SignerCertificate
$cert.Thumbprint                                   # must read 8061BA54146A8D17F22E4B5210650147C1CAB75A
Export-Certificate -Cert $cert -FilePath norvexlabs-codesign.cer
```

`Get-AuthenticodeSignature` then answers `Valid`, signer `CN=Norvex Labs`, and an App Control for
Business (WDAC) or AppLocker publisher rule can allow the CLI across releases, where a hash rule
breaks on every update. The certificate can sign code only: it cannot issue certificates, so
trusting it trusts nothing else.

### The CLI on Windows

- The CLI keeps its own state in `%LOCALAPPDATA%\streamscopeai\config\` (never the roaming profile a
  domain copies to its server), readable by your account alone.
- It writes each tool's configuration where that tool reads it on Windows: in your profile folder for
  most (`%USERPROFILE%\.claude`, `.codex`, `.gemini`, `.config\opencode`, …), and under `%APPDATA%`
  for Goose, Zed, VS Code (Cline) and Claude Desktop.
- `ssai update` sets the running `ssai.exe` aside as `ssai.old.exe`, removed the next time `ssai`
  starts.

### AI clients on FreeBSD

`ssai` itself needs FreeBSD 14.4 or newer; most AI clients publish no FreeBSD build.

**Clients that run natively** — Gemini CLI, Qwen Code and the Continue CLI, installed from npm on
FreeBSD's own Node.js (`pkg install node24 npm-node24`, then `npm install -g` as on Linux; Gemini CLI
also wants `pkg install ripgrep`), and Crush, from the FreeBSD build on its releases page (its npm
package carries none).

**Clients published only as Linux binaries** — OpenCode (version 2), Claude Code, Codex, Goose and
Open Code Review. These run only under FreeBSD's **Linux binary compatibility**, and only on
**FreeBSD 15.0 or newer**: FreeBSD 14's compatibility layer lacks the file-change notifications
(`inotify`) these clients watch your project with, and OpenCode never gets past its start on it. An administrator enables it once, as root:

```sh
sysrc linux_enable=YES            # load the Linux compatibility at every boot
service linux start               # now: the kernel modules and the /compat/linux mounts
pkg install linux_base-rl9        # the Linux userland (Rocky Linux 9) the clients' libraries come from
```

If `service linux start` cannot load a module, the installed kernel is newer than the running one (a
base system upgrade waiting for its reboot): reboot, then run it again. Then put the client's
**Linux x86-64** binary on your `PATH` (`~/.local/bin`):

- OpenCode and Goose: the `linux-x64` / `x86_64-unknown-linux-gnu` archive from their releases page.
- Claude Code, Codex and Open Code Review: `npm install -g --os=linux --cpu=x64 <package>` fetches
  the Linux binary, but the package's launcher looks for a FreeBSD one and stops. Link the Linux
  binary itself instead: Claude Code's is the `@anthropic-ai/claude-code-linux-x64` package's
  `claude`, Codex's the `@openai/codex-linux-x64` package's `codex`, Open Code Review's the
  `@alibaba-group/ocr-linux-x64` package's `opencodereview`, linked as `ocr`.

A client's next release may ask the compatibility layer for something it lacks: after an upgrade,
check it once with `ssai run --sandbox off <client>`.

**Not available on FreeBSD** — Aider and Mistral Vibe: dependencies they compile at install time do
not build there.

Whichever kind it is, `ssai provision` writes the client's configuration as on Linux, and `ssai run`
launches it in a jail of its own ([The FreeBSD sandbox](#the-freebsd-sandbox)). `ssai update` refuses
a build made for a newer FreeBSD release than the machine runs, naming the release to upgrade to.

### The CLI's questions in a terminal and in scripts

**In a terminal:**

- a choice list moves with the arrow keys (`/` filters it);
- a multiple choice starts with everything ticked and toggles with space (`a` toggles all; the tools
  to provision need at least one);
- a yes/no question offers two buttons;
- Enter answers; Esc or Ctrl+C cancels the command before it writes anything (while a filter is
  open, the first Esc only closes it).

Each answered question folds into one line, so the run reads as a transcript. Colours follow the
portal's, stepping down to the basic terminal colours where the terminal advertises no more;
`NO_COLOR` turns them off.

**Without a terminal** — input piped, `TERM=dumb`, or `STREAMSCOPE_PLAIN=1` — the same questions are
asked as numbered lines, which suits a script feeding answers on standard input:

- answer a multiple choice with `1,3,5`, `all` or `none`;
- a script that runs out of answers gets each question's default — the capitalised answer of a
  `[Y/n]` / `[y/N]` question, `all` for a multiple choice — except a single choice, which has none
  and stops the command with an error;
- `ssai login` with no URL and no input to read stops with an error.

### Provisioning in depth

**Which tools are detected.** A tool counts as installed when its program is on your `PATH`, its
editor extension is installed (Continue in VS Code or any of its forks, Cline in VS Code), or its
desktop app is (Cursor, Zed, Claude Desktop). A config folder left behind by a tool you uninstalled
is listed as such and skipped unless you name the tool with `--client`.

**How merging treats your files.**

- Re-running updates only the entries the gateway manages; your manual edits to them are kept, with
  a note.
- Inside lists too: providers and models you added to Mistral Vibe's `[[providers]]` / `[[models]]`,
  Aider's `set-env`, or Continue's `models` / `mcpServers` stay beside the gateway's.
- Aider's, Continue's and Goose's YAML files keep all your settings but not your comments. The other
  formats keep comments too, including a JSON config with comments or trailing commas (VS Code's
  `settings.json` for Cline, Gemini CLI's and Qwen Code's), edited in place around your text.
- A config file that is not valid JSON even allowing comments and trailing commas, or one with
  comments that repeats a key, is not rewritten: `provision` stops before writing anything for that
  tool and names the file.
- A tool that can only be set up with an MCP server is skipped with a notice rather than failing the
  run.

**The keys the CLI keeps.** Each tool's key is kept, readable only by you, in the CLI's own state
folder, and reused in every project you provision on this machine while it stays valid.

**What each tool is given beyond the gateway.**

- **Gemini CLI** — the model in its `settings.json`, as its own and for each built-in subagent that
  would otherwise call a Google model by name (`codebase_investigator`, `cli_help`, `browser_agent`);
  `generalist` follows the session's model.
- **Qwen Code** — the gateway in `~/.qwen/.env` with an output cap (the model alias's, else the
  model's, else 8 192 or its window if smaller), plus two keys in `~/.qwen/settings.json`: the OpenAI
  sign-in type (so a Qwen account you signed in with earlier does not take over) and, when the
  gateway knows the model, its context window.
- **Aider** — `~/.aider.model.metadata.json` beside `~/.aider.conf.yml`: its model with the output cap
  and, when the gateway knows it, the context window, and its weak model by name, so Aider neither
  warns of an unknown window nor downloads a public model list each time it starts. A BYOK provider
  gets none, since the gateway does not know the model you name.
- **Zed** — reads the key from a `STREAMSCOPE_API_KEY` environment variable (or the Agent Panel)
  rather than its `settings.json`: export the minted key in your shell.

**Claude Code's MCP servers, globally.** Claude Code keeps its own state in the one file it reads
home-directory MCP servers from, so a global provisioning prints a `claude mcp add-json` command per
server instead of writing them: run them once, and again when your servers change. `forget` and
`restore` leave a server you added this way; `claude mcp remove --scope user <name>` removes it. In a
project, `./.mcp.json` enables them by name, so Claude Code loads them without asking once you trust
the folder.

**Global-only tools in a project.** A project provisioning writes **only** project files. A tool with
only a global configuration (Continue's editor extension and CLI, for one, both read a single file in
your home directory) is skipped with the command that provisions it globally
(`ssai provision --global --client …`) — unless you name it with `--client`, or tick it in the prompt
and confirm writing it to your home directory. With neither `--local` nor `--dir`, `provision` offers
the global-vs-project choice only if at least one selected tool supports a project-local config.

### Variants in depth

- When the CLI can write another variant, `provision` names the one it picked with the flag that
  switches it. The Quickstart page picks the same, until you choose a variant yourself.
- An installation keeps the variant it was provisioned with — through `sync`, and when you run
  `provision` for it again in the same mode (on a BYOK provider, the same provider) — until you pass
  `--template`.
- An MCP-only installation provisioned again without `--template` gets the full config.
- A variant name the tool doesn't ship is refused with the list of the ones it does.
- `--template` picks the config a tool writes. The copy-paste snippets that go with some of them
  (shell exports, SDK environment variables) are on the portal Quickstart page; no built-in config
  depends on one of them.

### Local MCP servers in depth

**Re-provisioning keeps what a tool has.** A tool you provision again keeps its MCP servers, gateway
and local alike, each on or off as it was, unless you say otherwise:

| Flag | Gateway servers | Local servers |
|---|---|---|
| none | kept, each on or off as it was (each prompt opens with them ticked) | kept, each on or off as it was |
| `--mcp` / `--all-mcp` / `--mcp-disabled` | replaced, each on unless `--mcp-disabled` names it | kept |
| `--local-mcp` / `--local-mcp-disabled` | kept | replaced, each on unless `--local-mcp-disabled` names it |
| `--no-local-mcp` | kept | removed |
| `--no-mcp` | removed | removed |

A flag that names a server again writes it on or off as the flag says, but a server you turned on or
off in the tool itself stays as you left it.

A tool also stays on its variant unless `--template` names another. A tool provisioned for the first
time with `--yes` and no MCP flag gets none.

**What `provision` prints first.** Each selected server's whole command line (your administrator's
environment values included), the environment variables you fill in yourself (the config holds a
`<paste-your-…-here>` placeholder for each; a later run keeps what you pasted), and what applies to
that kind of command: that its runner must be installed, what a sandboxed run changes, and on Windows
that a client may need the runner wrapped (`cmd /c npx …`).

**What `sync` does.**

- It prints a server's command line again when your administrator changed it — the command, an
  argument or an environment value.
- It removes, saying so, a server the workspace is no longer offered (turned off, revoked or
  deleted). Nothing else in the file is touched, and the tool stays managed.
- A tool set up for MCP servers only that is left with none is left alone: `provision` and `sync`
  say there is nothing to write, and that is not an error.

**What a removal takes out.** Removing a server — at a sync, or because you deselected it — takes its
whole entry out of the file, the values you pasted into it included. An entry your file already had
under that name before the server was added is not removed whole: only what was written into it and
you did not change goes, and the rest is named.

A tool that cannot be given a local server is provisioned without it, and a warning names it.

### OpenCode and your home-directory config

OpenCode reads your home-directory config (`~/.config/opencode/opencode.json`) as well as the
project's, and two of its settings outrank a project's:

- a provider rule (`policies`, `experimental.policies`, or an older `enabled_providers` list) that
  leaves the gateway's provider out;
- a model pinned to an agent (`agents.build.model`, …).

**Agent pins.** Every OpenCode config the CLI writes pins every built-in OpenCode agent (`build`,
`plan`, `general`, `explore`, `compaction`, `title`, `summary`) to one of the gateway's models
([Model slots and provider names](#model-slots-and-provider-names)), so a pin in your home config
cannot take OpenCode elsewhere.

- A home-directory provisioning replaces a model you pinned to one of those agents, and every later
  `provision` or `sync` does it again. To run an agent on another gateway model for yourself, pin it
  in a project config.
- Your own agents, providers and policy entries in that file are kept (except a rule of your own for
  `opencode`, below).

**Provider rules.** A home-directory provider rule still wins over any project.

- `provision` and `status` name the file and the exact line that would allow the gateway's provider
  when yours leaves it out (then restart OpenCode's background service with
  `opencode service restart`).
- They list every agent your home config, or another OpenCode config it loads, still pins to another
  provider it can use (one of your own, in a config or a Markdown agent file, or a pin under the older
  `agent` key). An agent pinned to a provider your rules deny runs on the default model, so it is not
  listed.
- They name a config loaded after the gateway's that sets the default `model` to another provider:
  every agent without a model of its own runs there.
- A **global** OpenCode provisioning adds the allow line itself, in both of the file's lists of
  provider rules — `experimental.policies` and the top-level `policies`, which OpenCode 2.3 reads
  after it (an earlier OpenCode 2 reads only the first): at the end of each list, or in place of a
  rule the list already has for the gateway's provider, which it then manages. Your other rules are
  kept, so a `deny` on `*` in either list is lifted, and a deny you add after the allow in the
  top-level list still wins; `provision` and `status` name it.
- A project provisioning never writes your home-directory config.

**OpenCode's own hosted provider.** Every OpenCode config for the gateway's models, from the CLI or
Web Quickstart, project or home directory, adds a rule denying `opencode`. OpenCode otherwise offers
that provider's free models even without an account, and a request to one goes to OpenCode's service,
unaudited and outside your organization's policy.

- A rule of yours for `opencode` in that same file is replaced, and a user with their own OpenCode
  account loses that provider too. `ssai forget` removes the rule, so it does not bring back one of
  your own that it replaced: restore that from the backup `provision` took.
- An MCP-only OpenCode config leaves your providers alone and adds no such rule.
- A rule that allows it, `*` included, can still win: plain `opencode` reads your home-directory
  config first, then a repository's own `opencode.json`, then `.opencode/opencode.json`, and the
  first with a rule for the provider decides. Under `ssai run` in a project, `.opencode/opencode.json`
  comes first. `provision` and `status` name the file that brings the provider back, and which launch
  it reaches.
- A provider OpenCode finds through its own API key in your environment is not covered by this rule.
- Your administrator can allow the provider again in the OpenCode client profile
  ([Admin Guide § 9c](ADMIN_GUIDE.md#9c-portal--clients-and-destinations--governance--portal--clients--destinations)).

**Sharing and web search.** Every OpenCode config the gateway writes also turns off OpenCode's
session sharing and its own web search, so the agent searches through the gateway's MCP web tools
when the workspace has access to them (without them OpenCode has no web search). Your administrator
can change that default in the OpenCode client profile.

### What the configs turn off

The configs the gateway writes turn off what each tool sends its own vendor besides your requests,
wherever its config file has a switch for it — usage statistics, telemetry and crash reports, and
update checks:

- Claude Code, Codex, Gemini CLI, Qwen Code, Crush, Goose, Mistral Vibe, Aider and Zed: switched off
  in their configs.
- Codex, when it also holds a ChatGPT sign-in, uses it beside your requests whatever provider it
  runs on. Every Codex config switches ChatGPT's apps (connectors whose tool calls would not pass
  the gateway) and plugins off. Provisioned on your organization's ChatGPT pass-through (BYOK with
  your ChatGPT sign-in), the calls Codex makes to your ChatGPT account — account checks, your usage
  — go through the gateway, and ChatGPT's file uploads and your organization's managed Codex
  settings are not available there. Provisioned any other way, those calls go to an address that
  never resolves, so a ChatGPT sign-in Codex also holds never leaves your machine — and Codex run
  directly on a ChatGPT plan, past the gateway, does not work on that machine (`ssai restore` puts
  your previous configuration back). On the ChatGPT pass-through, Codex renews your sign-in directly
  with OpenAI's sign-in service. Under `ssai run` this is enforced: Codex reaches the gateway, and
  OpenAI's sign-in service only when provisioned on the ChatGPT pass-through — nothing else. Without it, it is only configured: the settings hold for
  every Codex session on the machine, and an edit to Codex's configuration can turn them back on.
- Continue's command-line client sends no usage data of its own (its metrics go only to a collector
  you configure yourself).
- Open Code Review sends none unless `OCR_ENABLE_TELEMETRY=1` is set; its npm launcher's check for a
  newer release is switched off only by the environment (`OCR_NO_UPDATE=1`, which `ssai run` sets).
- FreeHand sends no telemetry and checks for no update; its download of a public model catalog is
  switched off in its config. Its web workbench (`freehand web`) shows the icon of each site a reply
  links to, which your browser loads from Google — no setting turns that off.
- Pi sends no telemetry (`enableAnalytics`, off by default, is written off). Started in its terminal
  interface, it checks pi.dev for a newer release, refreshes its model catalog from pi.dev and asks
  npm whether its packages have updates; a headless run (`pi -p`) does none of these. Only the
  environment turns them off (`PI_OFFLINE=1`, or `pi --offline`), which no file the gateway writes
  can set — and offline, Pi no longer downloads the fd and ripgrep its find and grep tools need.
- Cline and Cursor have no such switch in the files the gateway writes.

Your administrator turns one of these back on in that tool's client profile.

### Keeping your key out of git

- **Where the project's `.gitignore` does not reach** — a home directory that is itself a git
  repository, or a repository nested in the project (a submodule) — a file the CLI writes your key
  or sign-in tokens into (and the CLI's own files in its settings folder) is added to that
  repository's `.git/info/exclude`, which only your clone reads, and the CLI says so.
- **The CLI refuses to write your key** into a file git already tracks; a file a rule in that
  repository's `.gitignore` brings back (git reads it over `.git/info/exclude`); a file under a git
  repository git cannot answer for (git not installed, a broken repository) — checked before signing
  in or asking for a key when it is the CLI's own settings folder; and a tracked file your clone
  marks `skip-worktree` or `assume-unchanged`, since git does not promise that either mark keeps a
  change out of a commit. Keep an ignored copy of a committed template instead.
- **`ssai restore`** checks each file it puts back holding a gateway key the same way, before it puts
  anything back.

### Network profiles in depth

A sandboxed tool has no direct way out: every connection it makes goes to a guard that `ssai`
starts for the run. The guard always lets through the gateway, lets through what the run's **network
profile** allows, and refuses everything else. With nothing allowed, all of the agent's traffic stays
on the gateway, where it is audited and your organization's policy applies.

A network profile is a set of allowed and blocked lists — **Internet** (every public address, nothing
private), **GitHub**, **npm**, your company's own — and entries: a destination passes when something
allows it and nothing blocks it. A run uses, first that applies:

1. `ssai run --network <name> <tool>`;
2. the project's choice, `"network"` in its `.streamscopeai/sandbox.json` — `gateway` always, any
   other once you approved it ([The project's profiles](#the-projects-profiles), below);
3. your own default (below);
4. **the workspace's profile**, set by your administrator (the **Sandbox** section of the workspace's
   **Portal & clients** profile — [Admin Guide § 9c](ADMIN_GUIDE.md#9c-portal--clients-and-destinations--governance--portal--clients--destinations)).

A name is `workspace` (also `policy`), `gateway` (the gateway alone), one of your administrator's
**presets**, one of your own, or one of the project's (`project:<name>`). `ssai network list` shows them, the one a run picks marked ★;
`ssai network show <name>` what one allows and blocks, list by list; `ssai network lists` every list
your administrator defines — its handle, entries, and which of the workspace's profile and the presets
allow or block it by name — whether or not a profile uses it; `ssai network check
<host[:port]> [--network <name>]` the verdict on one destination and what decided it. Your CLI picks
an administrator's change up on its next `ssai sync`, or on its next `ssai run` once its copy is an
hour old. A name that does not resolve refuses the run. While what the workspace offers is unknown
(never recorded, or recorded by an `ssai` before 2026.11.95, and the gateway does not answer) a run reaches the gateway alone — but the workspace's
requirements (the clients it offers, a required sandbox) are not applied until it answers — and any `--network`
but `gateway` refuses it.

**Your own profiles** live in `network.json` in the CLI's configuration folder (`~/.config/streamscopeai/`
on Linux and macOS, `%LOCALAPPDATA%\streamscopeai\config\` on Windows) — never granted to a run, so an
agent cannot change them (except under `--sandbox learn`, which leaves the filesystem open). The file is
keyed by gateway, as `ssai status` names it, and read once this machine is provisioned: until a client
is (`ssai provision`; one that only prints a command, such as `curl-generic`, does not count), every
`ssai network` command answers `no provisioned gateway here`.

A profile with `extends` — `workspace`, a preset or another of yours — **inherits**: its base's allows
and blocks plus its own, and a block always wins, so it can add destinations but never undo one the
base blocks. One without is **standalone**: only what it says (`{}` reaches the gateway alone). Lists
are named by handle (`allow_lists`, `block_lists`; `ssai network lists` names them all, the seeded ones
— `github`, `npm`, `pypi`, `internet`, `paste-sites`, … — included), entries are written as on the
**Destinations** page (`host`, `*.suffix`, an address or prefix, `@internet`, each with `:ports`; an
allowed entry without ports is port 443 only, a blocked one every port).

**Step by step.** The steps below build on a preset your administrator offers, `corp-internal`,
reaching two internal servers, git and a wiki, and nothing else (how it is made:
[Admin Guide § 9c](ADMIN_GUIDE.md#9c-portal--clients-and-destinations--governance--portal--clients--destinations)).
Steps 2 to 4 each show the whole file; replace the gateway with yours.

1. **Use the preset as it is.** Nothing to write: `ssai network show corp-internal` prints what it
   allows, and `ssai network check git.corp.example:22 --network corp-internal` says it is allowed,
   `ssai network check github.com --network corp-internal` that nothing allows it.

2. **Build on it with a list.** `corp-github` is the preset plus GitHub:

   ```json
   { "https://gateway.example.com": {
       "profiles": {
         "corp-github": { "extends": "corp-internal", "allow_lists": ["github"] } } } }
   ```

   `ssai network check github.com:22 --network corp-github` is now allowed by GitHub, and the wiki
   still by the list the preset allows (`Corp internal`).

3. **Build on it with one destination.** Beside it, `corp-registry` adds a single host and ports:

   ```json
   { "https://gateway.example.com": {
       "profiles": {
         "corp-github":   { "extends": "corp-internal", "allow_lists": ["github"] },
         "corp-registry": { "extends": "corp-internal", "allow": ["registry.corp.example:443,5000"] } } } }
   ```

   Each profile is its own branch: `corp-registry` reaches the registry, not GitHub.

4. **Chain, block and make it your default.** `corp-dev` builds on `corp-github`, adds npm and the
   registry, and blocks the paste sites; `default` makes every run use it when nothing else names a
   profile:

   ```json
   { "https://gateway.example.com": {
       "default": "corp-dev",
       "profiles": {
         "corp-github":   { "extends": "corp-internal", "allow_lists": ["github"] },
         "corp-registry": { "extends": "corp-internal", "allow": ["registry.corp.example:443,5000"] },
         "corp-dev": {
           "description": "Internal + GitHub + npm + registry, no paste sites",
           "extends": "corp-github",
           "allow_lists": ["npm"],
           "allow": ["registry.corp.example:443,5000"],
           "block_lists": ["paste-sites"] } } } }
   ```

   `ssai network list` marks it ★; `ssai network show` prints its chain (`corp-dev → corp-github →
   corp-internal`) and every list it allows and blocks; `ssai network check pastebin.com` names the
   paste-sites block. A profile building on `corp-dev` keeps that block — no allow undoes it.

5. **Add to the preset itself, for you.** One of yours with a preset's name replaces it for you, and
   its `extends` of that same name is the preset, so everything that names `corp-internal` — your
   profiles above included — gets the addition. Add it to step 4's `profiles`:

   ```json
   "corp-internal": { "extends": "corp-internal", "allow": ["my-test-box.corp.example:443,8443"] }
   ```

   `ssai network list` marks the preset *shadowed by yours*; `corp-dev`'s chain is now `corp-dev →
   corp-github → corp-internal → corp-internal`. A chain is at most four `extends` deep, and a loop is
   refused. If your administrator withdraws the preset, this profile builds on nothing: a default that
   reaches it falls back to the gateway alone, and `run` says so; `--network` naming it is refused
   until you remove it or change its `extends`.

A check resolves the name it is given — so it needs a name this machine resolves — unless a name
entry blocks it, or nothing in the profile could allow it; an address is never resolved. One of yours named `workspace`, `policy` or
`gateway`, or with a name that is not lowercase letters, digits and `-` starting with a letter or a
digit (at most 63), is left out, said.
A `default` naming what was withdrawn (a preset or a list your administrator removed) falls back to the
gateway alone, said, and one that does not resolve otherwise — a block entry this `ssai` cannot read —
refuses the run. A `network.json` that does not read refuses every run that would read it; `--network
gateway` and `--network workspace` run without it, said. Your administrator can turn your own profiles
off for a workspace: the file is then not read, and naming one of its profiles refuses the run — and
neither is the project's (below).

#### The project's profiles

A project can choose its network for everyone who works on it, in files it commits beside its code:
`.streamscopeai/sandbox.json` names the profile — `{"sandboxes": {"default": {"network":
"project:build"}}}`, read by every sandbox, native or container — and `.streamscopeai/network.json` may
define the project's own profiles, in the same form as yours, without the gateway key:

```json
{ "profiles": {
    "build": { "description": "the workspace's, plus our artifact store",
               "extends": "workspace", "allow": ["artifacts.example.org"] } } }
```

A project profile is named `project:<name>`, so it never replaces a preset or one of yours. It may
build on `workspace`, a preset or another of the project's (`"extends": "project:<name>"`); the lists
it names are your administrator's on the gateway the run uses, and one that gateway does not define
refuses the run.

Those files are the repository's — a clone brings them, and an agent may edit them — so a choice
wider than the gateway alone, and a project profile however it is named (`--network project:build`
or your own default too), is applied only once **you** approve it on this machine:

```bash
ssai network show --project     # what the project names, what it allows, whether you approved it, its digest
ssai network trust              # approve it as it is now: shows it and asks (or: ssai network trust project:build)
ssai run --trust-network claude # approve it, showing what changed, then run
```

`ssai network trust` shows what you approve — everything it allows and blocks, or what changed since
your last approval — and asks before recording it. Away from a terminal (a script) it does not ask:
pass `--digest` with the digest `ssai network show` printed for what you read (a refused run prints it
too), and the approval is recorded only if the profile still resolves to exactly that — a file
changed after you read it is not approved unread. `ssai run --trust-network` approves the project's
choice (or the `project:` profile `--network` or your default names) as `trust` does, after
printing it, then runs.

The approval is of what the profile **allows and blocks once resolved**, for this project folder —
the same folder in every worktree of the repository shares it, while two folders of one repository
(a monorepo's projects) and another clone each ask on their own — and on this gateway. A run is
refused, showing what was added and removed, as soon as the profile **allows more** than you approved:
a destination allowed that was not, or a block gone — the project's file edited, a list or a preset
your administrator changed. Entries are compared exactly as `ssai network show` prints them, so one
written differently counts as new. A profile that only became **narrower** (a destination no longer
allowed, a block added) runs, with a line saying what narrowed, and your approval stays as it was; a
rewording that allows the same needs nothing. `gateway` needs no approval. Approvals are kept beside
your own profiles (`network-trust.json`), in the folder no sandboxed run can write (the container
sandbox does not even see it), so an agent cannot approve its own choice: `ssai network trust` or
`--trust-network` run inside a sandbox fails, or records into a folder of the sandbox's own that your
runs never read. A `network-trust.json` that does not read refuses the runs that need an approval;
the next approval says so and rewrites it with that approval alone. A project's `network.json` must be
a regular file (a link to one is followed). `ssai network list` marks each project profile approved,
narrower, wider or not approved; `ssai network show` and `check` name where the profile a run picks
comes from.

**Seeing what was refused.** `run` starts with a one-line summary naming the sandbox, what it
confines and the network profile, with where the choice came from. Once the tool exits, `run` names
the destinations it refused (`--verbose` shows every decision as it happens) — with one of your own
profiles, those nothing allowed as the entries to add to it, and apart those a block refused, which
no allow undoes (`ssai network check <host>` names the block), and a name you allowed that resolves only to
this machine (`127.0.0.1`), which a name never reaches: allow the address itself. To get a destination the project needs otherwise, pick a
profile that allows it, or ask your administrator to add it to an allowed list, then run `ssai sync`.

**Limits.** Name lookups (DNS) still resolve — a channel an agent could use to leak data in small
amounts — and a raw database connection (`psql`, `redis-cli`) is not carried. What else goes through
the guard (apt, Java, git over SSH): [The network guard in depth](#the-network-guard-in-depth).

### The network guard in depth

**Per project.** `"network": "gateway"` in the project's `.streamscopeai/sandbox.json` keeps every
sandboxed run of the project, native or container, to the gateway alone; any other name applies once
you approved it ([The project's profiles](#the-projects-profiles)). `ssai run --network` wins over
the file. `--sandbox learn` keeps the network to the gateway alone, whatever the profile.

**What goes through the guard.**

- Tools that speak plain HTTP through a proxy (apt), and Java tools (through their proxy settings,
  added to your own `JAVA_TOOL_OPTIONS`), follow the same rules.
- `git` over SSH does too: `ssh` takes its connection from `ssai`, for every repository inside the
  run, a submodule's own `core.sshCommand` included. An ssh command of your own (`GIT_SSH_COMMAND`,
  `GIT_SSH` or git's `core.sshCommand` as the project sees it) is left as it is: route it yourself by
  adding `-o ProxyCommand="ssai __connect %h %p"` to it. The connection is routed, but the server
  still wants a key the run can read: see [SSH from a sandboxed run](#ssh-from-a-sandboxed-run).
- An allowed name that resolves to this machine's own addresses (loopback) is not reached through
  the guard: only an entry naming the address is.
- A destination whose name does not resolve fails as unreachable, not as refused.
- A raw database connection (`psql`, `redis-cli`) is not carried.

**Per platform.**

- **Linux and WSL2** — the network confinement needs a Linux kernel 6.7 or newer.
- **macOS** — the system's built-in Seatbelt confines the tool.
- **Windows** — a Windows Firewall rule blocks every connection of the sandbox account except to
  this computer; the guard, on this computer, serves only programs running as the sandbox account.
  `ssai sandbox setup --check` checks that rule and that the firewall is on for every network
  profile. A connection to one of this computer's own network addresses counts as local and is not
  blocked.
- **FreeBSD** — the tool's jail has a network of its own; the run's guard is its only way out.
- **Container sandbox** — the container has no network: everything leaves through the same guard.
  With `"docker": true`, every TCP connection made in it — the tool's, the Docker engine's pulls and
  those of the engine's own containers and builds — is taken to the guard, so plain commands work
  without a proxy setting; without it, a tool reaches the guard only through the proxy settings it
  is given (or `ssai __connect`). Only TCP and DNS leave
  ([Container sandbox reference](#container-sandbox-reference)).

#### SSH from a sandboxed run

`ssh` (and `scp`, `sftp`, `rsync` over SSH) reads no proxy setting, so a server is reached in three
steps; what differs between the sandboxes is in each.

1. **Allow the server's SSH port.** An allowed entry without ports is port 443 only, so name the
   port, in one of your own profiles or in one your administrator offers:

   ```json
   { "https://gateway.example.com": {
       "profiles": {
         "ssh-servers": { "extends": "workspace", "allow": ["build.corp.example:22"] } } } }
   ```

   `ssai network check build.corp.example:22 --network ssh-servers` says whether it passes; run the
   tool with `--network ssh-servers` (or make it your `default`).
2. **Take the connection through the guard.** `git` over SSH is taken already. Any other `ssh` needs
   `ssai __connect` as its proxy command, which works only inside `ssai run`:

   ```bash
   ssh -o ProxyCommand="ssai __connect %h %p" user@build.corp.example
   ```

   Give `ssai`'s full path where it is not on the tool's `PATH` (on Windows with forward slashes:
   `C:/Users/you/AppData/Local/Programs/ssai/ssai.exe`), or write the line in a configuration file of
   the run's own and pass it with `ssh -F <file>`. In the container sandbox, `ssai` is
   `/run/ssai-bin/ssai`, and with `"docker": true` a plain `ssh` needs nothing. On Windows the sandbox
   account has an SSH configuration of its own, kept between runs: a `ProxyCommand` written there
   from inside a run (`%USERPROFILE%\.ssh\config` as the agent sees it) routes every later `ssh`.
3. **Use a key the run can read, and a known host key.**
   - **Linux, macOS, FreeBSD** — the run reads your `~/.ssh/config` and `~/.ssh/known_hosts`, never
     changes them, and reads no key in `~/.ssh` nor your SSH agent. Connect to the server once
     outside the sandbox, so its host key is in your `known_hosts`. For the key, keep one made for
     this server where the run can read it (in the project, left out of git) and give it with `-i`,
     the run's `-F` file or your own `GIT_SSH_COMMAND`: the agent can read that key, so authorize it
     on the server for what the agent may do there. Without one, git over SSH connects and the server
     refuses it.
   - **Windows** — the agent runs as the sandbox account, which cannot use your keys: it may not read
     them, and Windows' `ssh` refuses one it may read as too open. Make one inside a run (`ssh-keygen`): it stays in the
     account's own `.ssh`, with its own known hosts, between runs. Authorize its public key on the
     server.
   - **Container sandbox** — your `~/.ssh` is not in the container. The container's home is kept
     between runs, so a host key accepted inside a run (`-o StrictHostKeyChecking=accept-new`) is
     still known in the next; the key, as on Linux, is one in the project.

### The native sandbox in depth

**Your home-directory tools.** Read-and-run, for every tool:

- anything in `~/.local/bin` or `~/bin`;
- Rust (`~/.cargo/bin`, `~/.rustup`), Go (`~/go/bin`), Bun and Deno;
- the common version managers — nvm, fnm and n (each installed Node version's programs and
  libraries), pyenv, pipx, rbenv, RVM — and the Node.js Pi's installer puts in
  `~/.local/share/pi-node`;
- `/nix` and `/snap`;
- the Python versions uv installed (unless that folder is a link);
- the shared skills folder `~/.agents/skills`.

**Where a tool may also write.**

- **Every tool** — npm's and uv's package caches (`~/.npm`, `~/.cache/uv`) and uv's tools folder
  (`~/.local/share/uv/tools`): at those places only, not where a variable moves them, and never one
  that is a link (`run` names one it leaves out). They are created on a first run when npm or uv is
  installed. So an `npx` or `uvx` local MCP server, or the agent's own `npx` or `uv run`, works under
  any client — except an `npx` installed by Volta, whose folder only a Node-based tool may reach.
- **A Node-based tool** (OpenCode, Claude Code, Gemini CLI, Qwen Code, Continue, Open Code Review, Pi) —
  where a global `npm install` does (each installed nvm or fnm version's programs, libraries and
  manual pages) and the package managers' caches, but never npm's configuration files (`~/.npmrc`,
  or the global one each Node version keeps), where a registry token is stored.
  - **Volta** is the exception: a Node-based tool can write its whole directory, because Volta's
    launchers run from all of it. On macOS the npm configuration inside Volta is still out of reach;
    on Linux it is not, so use nvm or fnm there if a registry token is kept in it.
- **A Python-based tool** (Aider, Vibe, FreeHand) — uv's and pipx's folders and the pip cache, where a
  `uv tool install` or `pipx install` puts it. The rest of uv's folder, its logins included, is
  writable by a Python-based tool only.
- A tool's own state folders are created on its first run.
- **Never Claude Code's native install.** It keeps its versions in `~/.local/share/claude`, which
  stays read-only, even to a folder `--sandbox learn` recorded: the agent cannot replace the program
  you next run outside the sandbox, so an update Claude Code starts inside the sandbox fails —
  update it outside. A program kept in a folder its tool may write is not held: Claude Code's older
  local install (`~/.claude/local`), OpenCode's own installer (`~/.opencode/bin`), Pi's own
  installer (`~/.pi/agent/install`, in the folder Pi keeps its state in — `run` names a change a run
  made there), a tool installed with npm or uv in your home. Install those where the sandbox does not write, such as your package
  manager's system folders.

**The temporary folder.** Each run gets its own under `~/.cache/streamscopeai/tmp` — or
`$XDG_CACHE_HOME/streamscopeai/tmp`, or a folder of your own inside `STREAMSCOPE_TMPDIR` when you set
it. Every temporary-folder setting the tool reads points at it (your own `TMPDIR` is not used inside
the sandbox), and it is deleted when the run ends (a killed run leaves it to the next run to clean
up). `/tmp` stays writable. Tools load native libraries they unpack there, so it must be on a disk
that allows running programs: on a `noexec` mount `run` stops and names the mount — set
`STREAMSCOPE_TMPDIR` to a directory of your own elsewhere (not under `/tmp`, which every sandboxed run
can write).

**Node.js 22.21 or newer** is needed inside the sandbox by a tool that runs on Node.js: an older one
does not send all of its connections through the sandbox's gateway route, and the sandbox refuses
them (the Continue CLI then stops with "MCP server(s) failed to load").

### Git holds in depth

**Held:** `.git/hooks`, `.git/config`, a worktree's or a submodule's links and configuration, a hooks
folder `core.hooksPath` names, and the project's `.streamscopeai/` folder are read-only; `.git` (with
its worktrees' and submodules' git folders) cannot be renamed. What is held is what exists when the
run starts and what git reads there.

A linked worktree's own git folder, which lives in its main repository outside the project, is
granted, so the agent can commit from the worktree.

**Not held:**

- git files the agent creates where there were none (a repository in a project that had none; a link
  file git follows, except on macOS, which holds those too);
- a hooks folder that is a link or is reached through one;
- a hooks folder only your global git configuration names;
- a file the project's git configuration includes from the work tree;
- the tools' own settings that can run commands (a project's `.claude/settings.json` hooks, for one).

### OpenCode under `ssai run`

**A private server per run.** OpenCode 2 runs the agent's tools in a separate background server.
Under `ssai run`, each run gets its own private OpenCode server inside the same sandbox, used only by
that run and stopped when it ends. An OpenCode server you already run on your machine is never used,
so the agent's tools cannot escape the confinement through it. When a run fails, `run` keeps the
private server's log and names it.

**Which configs apply.** In a project whose OpenCode config is at `.opencode/opencode.json`, `run`
hands OpenCode that config **in place of** your home-directory one, so a provider rule or agent pin
there cannot send a run elsewhere.

- For the same reason nothing else in your home-directory OpenCode config applies under `run` there
  either: its agents, plugins and commands, and its `permissions` rules (a deny you set on a shell
  command, say). Put a rule you want under `run` in the project's `.opencode/opencode.json`.
- `~/.opencode` and a repository's own `opencode.json` apply under `run` too (`~/.opencode` for a
  project under your home directory). The project file decides a provider rule ahead of them; a model
  they pin on an agent replaces the one it pins, which `provision` and `status` report — as they
  report a default `model` one of them sets for another provider (loaded after the project file under
  `run`, it replaces the project's) and an agent a Markdown file defines.
- A config in a subdirectory applies only when you start OpenCode there: `provision` and `status` do
  not read it. `ssai run opencode` prints the same warnings as it starts, judged from the folder you
  start it in, so it names that one too — as it does, for a global provisioning, a config in a folder
  outside your home directory.
- Under `--sandbox docker` the container keeps a home of its own, so the run checks the OpenCode
  configs it loads inside the container (a global provisioning reaches OpenCode there as the config
  it loads last — [What a tool keeps between runs](#what-a-tool-keeps-between-runs)). Under the
  Windows sandbox the run does not check them.
- Outside such a project (a global provisioning), OpenCode reads your home-directory config as usual.

**OpenCode's own server and its password.** OpenCode also keeps the settings of its background
server, password included, in its config folder (`service.json`). So that this password never lands in
a project:

- The commands that manage that server (`service`, `serve --service`, `pair`, `machine`,
  `debug heap-dump`, `upgrade`, `uninstall`) keep your home directory's config folder.
- The commands a server answers (the TUI, `run`, the session, `auth`, `mcp list`, `plugin list` and
  `debug config` commands, …) get the project's config. Under the native sandbox they attach to the
  run's private server. Under `--sandbox off` and `--sandbox docker`, `run` starts them with
  OpenCode's `--standalone`, a private server for that one command, so they never start the
  background one.
- Any other command (`acp`, `plugin add`, `mcp add`, …) gets the project's config too, so what it
  changes is what the sessions read.
- `provision` adds `.opencode/service*.json` to the project's `.gitignore`.
- When the project's `.opencode` already holds such a file, `run` and `status` name it. `ssai` never
  touches it: delete it, and if a commit ever carried it, change the password
  (`opencode service set password`).

**Scripts.** Give `opencode run` a stdin that ends (`ssai run opencode -- run "…" < /dev/null`):
OpenCode reads a stdin that is not a terminal into its message, and waits for it to end.

**What works.** The OpenCode TUI, `opencode run` and its session commands; OpenCode's built-in
terminal panes are not available under the sandbox. `run` needs OpenCode 2 or later (it says so and
stops if it finds an older one).

**OpenCode's desktop app is not sandboxed.** `ssai run` starts the command-line agents only. A global
provisioning reaches the desktop app too (it reads your home-directory config), so the app's
requests go through the gateway — but the app and the agent working in it run unconfined, with your
own access to your files and network. Use the OpenCode TUI under `ssai run` where the sandbox
matters.

### The Windows sandbox in depth

#### The sandbox account

- A standard user (never an administrator), hidden from the sign-in screen, owning nothing of yours.
- `ssai sandbox setup` asks for administrator rights; a standard user enters an administrator's
  credentials at the UAC prompt.
- Its password is generated by setup and kept for your account with Windows data protection.
- `ssai sandbox uninstall` takes back every grant before removing the account.
- The tool runs with the account's own profile and temporary folder: its history and caches stay
  there, apart from yours, except for the configuration folder below.

#### What the sandbox account may read

On the first run in a project the account is granted:

- **the project** — read, write, run, delete; never its access settings;
- **the tool's configuration folder** — read and write, the tool's own sign-ins and history included:

  | Tool | Folder | Moved with |
  |---|---|---|
  | Claude Code | `%USERPROFILE%\.claude` | `CLAUDE_CONFIG_DIR` |
  | Codex | `.codex` | `CODEX_HOME` |
  | Gemini CLI | `.gemini` | `GEMINI_CLI_HOME` (the folder holding `.gemini`) |
  | Qwen Code | `.qwen` | `QWEN_HOME` |
  | OpenCode | `.config\opencode` (in a project provisioned for it, the project's own `.opencode`) | `OPENCODE_CONFIG_DIR` |
  | Crush | `.config\crush` | `CRUSH_GLOBAL_CONFIG` |
  | Continue CLI | `.continue` | `CONTINUE_GLOBAL_DIR` |
  | Mistral Vibe | `.vibe` | `VIBE_HOME` |
  | Goose | `%APPDATA%\Block\goose` | `GOOSE_PATH_ROOT` |
  | Open Code Review | `.opencodereview` | — |
  | Aider | `.aider` | — |

  A variable is given with `--env NAME=…`. Open Code Review and Aider read only the home folder, so
  they run with `USERPROFILE` set to your profile, of which only their own folder is granted.
- **read-and-run** on the folders of `ssai` and of the tool (for a Python tool installed with uv or
  pipx, also its environment and the Python it was made with), and **read** on the gateway's
  certificate files — each of those when inside your profile or the project's private folder
  (elsewhere every account may read them already);
- **read, never write**, on each file `provision` wrote for the tool (it holds the gateway key and is
  otherwise readable by you alone), and on a file an `--env` value names.

**Programs installed for you alone are out of reach.** A per-user Node.js or Python, Rust in
`%USERPROFILE%\.cargo`, or tools kept in a folder made private for another project cannot be used by
the agent. Installed for all users (under `C:\Program Files`, for example), every account can read
and run them.

**Claude Code** keeps its user-scope settings in its configuration folder, so an MCP server added with
`claude mcp add --scope user` outside the sandbox — the gateway's own included — is not seen inside
it: provision Claude Code for the project, which writes the gateway's servers there. It starts past
its first-run screen.

**Skills.** Your shared skills folder `%USERPROFILE%\.agents\skills` is readable when it leads to a
folder in your profile or in a folder made private to you: an agent whose own skills folder links
into it reads those skills, and OpenCode is pointed at it (unless you set `OPENCODE_CONFIG_CONTENT`
for the run yourself). Any other agent that looks for that folder under its home finds the sandbox
account's — Codex among them, so keep the skills Codex needs in `%USERPROFILE%\.codex\skills`.

#### Grants between runs

- Granting a large project takes a moment the first time, as every file in it is given the account's
  access (a line counts the files as it goes). The grants stay between runs, so this is not repeated.
- The folders above a grant are opened for the account alone (and listed, down to the project), so
  your profile's other files are never touched.
- Revoking a project that holds another granted project inside it takes that folder's entries back
  too; the inner project's next run grants them again.
- An item in the project the grant does not reach — one that inherits nothing, or one whose access
  was set before the grant — is named on the first run
  ([When the agent cannot open a file](#when-the-agent-cannot-open-a-file)).

#### How a folder is made private

The folder directly under the drive's root that holds the project is made private as a whole:

- It stops inheriting from the drive. You keep full control, SYSTEM and the administrators keep
  their access, and the groups every account belongs to (Everyone, Authenticated Users, Users and the
  like) are removed from it, reading included — as is a CREATOR OWNER entry, which would give whoever
  creates a file there (the agent too) full control of it. The owner of each file is not changed.
- A folder or file in it that gives every account access by an entry of its own loses that entry
  too. A folder or file in it that inherited nothing inherits again, keeping its own entries but
  those of every account — except each project's `.streamscopeai` folder and the configuration files
  `ssai` provisioned, which hold your key and stay yours alone.
- A folder whose access list already names none of these is private as it is, and nothing is asked.
- `run` explains this, lists what it will change and asks; it stops instead when nobody can be asked.
  A change stopped part-way is asked for again on the next run.
- A folder of the system or of every account (`C:\Users`, `C:\ProgramData`, `C:\Program Files`) is
  never made private: there the project folder alone is. So is a project folder every account may
  still write (by an entry of its own, or, inside your profile, one it inherits), and one under a
  folder whose access you may not change (one an administrator made) — after asking.
- For a linked worktree, the main repository's folder is checked the same way.
- A drive that keeps no access lists (FAT, exFAT) cannot hold a sandboxed project.
- Revoke leaves the folder private; the run that changes it names the command that makes it inherit
  again (`icacls "<folder>" /inheritance:e`).
- A project folder an earlier `ssai` made private on its own (every account still reading it) keeps
  running, with a warning that the agent can change who may open the files it creates there;
  `ssai sandbox doctor` reports it, and `--fix` makes its folder private as above.
- A folder above the project that every account may write by an entry of its own is named on each
  run and never changed.

#### Git, ownership and processes

- Git, which refuses a repository another account owns, trusts the project for the run without a
  change to your git configuration (and, with Git for Windows 2.46 or later, every repository in it —
  a submodule's checkout).
- The agent's global git configuration holds the `user.name` and `user.email` your global
  configuration gives you in the project (an `includeIf` for its folder included) — a repository's
  own wherever one sets it. Only those two values are carried, resolved once for the run (a nested
  repository an `includeIf` would give another identity gets the project's), and the agent's
  `git config --global` cannot change them.
- Aider writes an identity into the project when git has none, which the sandbox refuses: set one,
  globally or in the project (or run Aider with `--no-git`).
- Aider's and Open Code Review's `USERPROFILE` reaches every program the agent starts: one reading
  its home (`gh`, git's global settings) looks in your profile, which it may not read, rather than in
  the sandbox account's.
- Codex's own sandbox is turned off (it cannot run under another account); the sandbox account
  confines Codex instead.
- Mistral Vibe changes the access settings of the folders it creates, which the sandbox never allows,
  so it stops at its first session.
- Files the agent creates in the project are given back to you when a run ends with no other run of
  yours still going (otherwise by the next one that does).
- Every process of the run ends with it. Whatever the agent scheduled to run later as the account, or
  left running outside the run, is removed when the run ends and before the next one starts — while
  you have another sandboxed run open, this waits until the last one ends.
- The Windows sandbox runs the command-line agents — Claude Code, Codex, Gemini CLI, Qwen Code,
  OpenCode, Crush, the Continue CLI, Goose, Aider and Open Code Review, with their terminal
  interfaces — not OpenCode's desktop app.

#### What the Windows sandbox does not hold

- Name lookups (DNS) still resolve, a channel an agent could use to leak data in small amounts.
- The agent can write where every account on the computer may (`C:\Users\Public`, `C:\ProgramData`,
  `C:\Windows\Temp`, a new folder at a drive's root).
- It can list what is in your profile folder, in a private root and in each folder between them and a
  granted project — names, sizes and dates, never what a file holds — and, by watching one of those
  folders, learn the name of each file changed below it while it runs. A grant stays between runs:
  revoking a project keeps what another granted project shares with it, and
  `ssai sandbox revoke --all` takes every grant back.
- A connection to one of this computer's own network addresses counts as local and is not blocked.
- A window the agent opens shares your desktop (its keyboard, clipboard and screen).
- Windows Credential Manager is per account, so a tool that keeps its login there does not find it (a
  provisioned tool uses the gateway key in its configuration, which the sandbox account may read but
  not change).
- `--sandbox learn` is not available.

#### `ssai sandbox doctor` in depth

It checks the sandbox account on this computer (`ssai sandbox setup` repairs it), and in each project:

- that a project outside your profile sits in a folder private to you;
- that the project is granted;
- the folders and files that inherit nothing, and those missing the account's access though they
  inherit;
- those giving every account access (or whoever creates a file there full control) by an entry of
  their own.

`--fix` makes the folder private (as `run` does), turns inheritance back on for each item that has
none — keeping its own entries but those of every account — and applies the project's access again to
everything below, which reaches the files moved in. Before making a folder private it lists every item
in it that inherits nothing, which it changes too.

It never changes the own access lists of a `.streamscopeai` folder or of the configuration files `ssai`
provisioned, which hold your key, nor those of a project whose record cannot be read (named in the
report). A long check or repair shows the count of files as it goes; a file whose access list you may
not change is named after the repair.

### The FreeBSD sandbox in depth

- `ssai sandbox revoke` has nothing to do on FreeBSD: no project stays granted.
- The project may not be inside a folder the sandbox shows read-only (`~/bin`, `~/.local/bin`): `run`
  refuses one the jail cannot give the agent to write.
- The tool sees the system's programs and libraries read-only, a temporary folder `/tmp` of its own,
  and of your home only what a run grants — the project, the tool's own folders and the others the
  native sandbox grants. No other user's home is there.
- Its network is the jail's own: the only way out is the gateway route, through the run's guard.
- It gets a terminal of its own, which `ssai` connects to yours; your other terminals are not there,
  and Ctrl-Z does not suspend the tool.
- A folder or file that is a link (a `~/.claude` kept elsewhere, a `~/.gitconfig` from a dotfiles
  folder) is there at both places.
- A tool published for Linux only runs in the jail under the Linux binary compatibility, which the
  jail takes from the machine.

### Restore in depth

- Each tool whose file a restore puts back is managed as it was when that run started, with the key
  it had then; a tool that run first provisioned is no longer managed. `status` and `sync` see the
  restored state; tools whose files the restore does not touch stay as they are.
- Inside a project, `restore` says when home-directory runs exist too.
- **An unreadable record.** When `ssai` cannot read its record of what it wrote (one an earlier
  version of `ssai` kept), every command stops and leaves the record as it is, except `provision`:
  run `ssai provision` again for your tools (not a `--dry-run` or `--print` run). Once it saves, it
  moves the old record aside (the warning names where) and starts a fresh one. Entries the old record
  owned that this run does not write again stay in the tools' files, unmanaged — remove them by hand
  — as does every file of a tool you do not provision again; the keys the old record held keep
  working until you revoke them on the **API keys** page.
- Disabling a user's account cuts every device they signed in on at once; revoking one device in
  **Clients → CLI Sessions** cuts that one only. Either takes effect on the device's next request.

### The container sandbox (Linux)

`ssai run --sandbox docker <tool>` runs the agent in a container built from your project's own image
instead of on your machine — for a project whose toolchain lives in an image, or one that needs a
Docker engine of its own. The container runs under rootless Podman, with your project folder mounted
in it, and has no network of its own: every connection leaves through the same guard as the native
sandbox.

The container is made of two layers:

1. **Your project's image** — an image from a registry, one built from the project's dev container,
   or one you built on this machine. It holds your toolchain.
2. **The tool layer** — added on top by `ssai`, on your machine, for every tool. It holds your
   machine's certificate authorities, ripgrep (`rg`), fd (`fd`) and uv (`uv`, `uvx`); the tool (Claude
   Code, Codex, Gemini CLI, Qwen Code, OpenCode, Continue, Crush, Open Code Review or Pi, at its latest
   release) with a Node.js runtime of the sandbox's own, so your image needs none; and, with
   `"docker": true`, a Docker engine when the image has none. Goose, Aider, Vibe and FreeHand must
   already be in your image.

`ssai` builds both on a project's first run and reuses them afterwards
([When the image changes](#when-the-image-changes)).

**Limits:** only TCP and DNS leave the container; one run with a Docker engine inside per project at
a time.

#### Step 1 — your administrator allows it

**Allow the container sandbox** is on by default (**Governance → Portal & clients**, the **Sandbox**
section of your workspace's profile — see [Admin Guide § 9c](ADMIN_GUIDE.md#9c-portal--clients-and-destinations--governance--portal--clients--destinations)).
The agent reaches the gateway and what the run's network profile allows
([Network sandboxing](#network-sandboxing)). With a profile that does not allow **Internet**, a project
whose agent installs packages or pulls images needs those registries allowed (**Use the developer
defaults** covers the public ones).

#### Step 2 — set up rootless Podman, once per machine

You need:

- Podman 4.4 or newer, run as your own user (never as root);
- a subordinate id range for your user;
- cgroup v2 with the `memory` and `pids` controllers delegated to your user (`cpu` too, for a `cpus`
  limit);
- `/dev/fuse` (the `fuse` kernel module) for `"docker": true`.

On Ubuntu or Debian:

```sh
sudo apt install podman
podman --version                       # 4.4 or newer
grep "^$USER:" /etc/subuid /etc/subgid # a line in each file: your range is there
# none: add a range that no other line of /etc/subuid or /etc/subgid overlaps (200000-265535 here)
sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 $USER
podman system migrate
# the controllers delegated to your session must include memory and pids (and cpu)
cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers
# one missing: delegate them to your user's session
sudo mkdir -p /etc/systemd/system/user@.service.d
printf '[Service]\nDelegate=cpu cpuset io memory pids\n' | sudo tee /etc/systemd/system/user@.service.d/delegate.conf
sudo systemctl daemon-reload           # then log out and in again
ls -l /dev/fuse || sudo modprobe fuse  # for "docker": true
```

`run` checks each of these before it starts, and names the fix for anything still missing.

#### Step 3 — name the project's image

When your workspace's profile sets a **Default container image**, a project without a `sandbox.json`
runs in it, and `run` says so. Otherwise, or to use another image, create
`.streamscopeai/sandbox.json` in the project; it replaces the default whole.

The file holds named sandboxes under `sandboxes`; `run` starts the one named `default`. A file naming
another sandbox, naming one twice, or whose keys are not under `sandboxes` is refused. With neither
file nor default, the run stops and asks you for the file.

An image from a registry, with a Docker engine for the agent:

```json
{"sandboxes": {"default": {"image": "mcr.microsoft.com/devcontainers/javascript-node:22", "docker": true}}}
```

Or the project's dev container (the `.devcontainer/devcontainer.json` VS Code uses):

```json
{"sandboxes": {"default": {"devcontainer": ".devcontainer/devcontainer.json", "docker": true}}}
```

A Python project, for example, could carry a `.devcontainer/Dockerfile`:

```dockerfile
FROM mcr.microsoft.com/devcontainers/base:ubuntu-24.04
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv && rm -rf /var/lib/apt/lists/*
```

and a `.devcontainer/devcontainer.json` saying how to build it and what to run in it:

```json
{
  "build": { "dockerfile": "Dockerfile" },
  "containerEnv": { "APP_ENV": "dev" },
  "postCreateCommand": "python3 -m venv .venv && .venv/bin/pip install -q flask",
  "postStartCommand": "nohup .venv/bin/python -m flask --app app run --port 5000 > dev.log 2>&1 &"
}
```

- `postCreateCommand` runs on the tool's first run in the project and again when you change it (here
  it installs Flask).
- `postStartCommand` runs before every run (here it starts the app's development server in the
  background, so the agent can test it with `curl http://127.0.0.1:5000/`).
- A dev container with `features` is built with the Dev Container CLI
  (`npm install -g @devcontainers/cli`).

To cap what the container — and every container the agent starts inside it — may use, add `memory`
and `cpus` beside `image` or `devcontainer`:

```json
{"sandboxes": {"default": {"image": "mcr.microsoft.com/devcontainers/javascript-node:22", "docker": true, "memory": "8g", "cpus": 4}}}
```

Every key `sandbox.json` takes, and what the sandbox reads from a `devcontainer.json`:
[Container sandbox reference](#container-sandbox-reference).

#### Step 4 — provision and run

Provision the tool as for any other run (`ssai provision`, in the project or globally), then:

```sh
ssai run --sandbox docker claude      # or codex, opencode, …
```

The first run pulls or builds the image, adds the tool to it and starts the agent; later runs start at
once. `run` prints the image, where the project sits in the container, and the gateway the agent
reaches. In a script, pass the tool's own arguments after `--` and close its input:
`ssai run --sandbox docker opencode -- run "run the tests" < /dev/null`.

#### Iterate on an image built on this machine

To try an image before you push it to a registry — or to use one you only ever build locally — build
it straight into Podman's store under a `localhost/` name. The sandbox uses such an image as it is and
never pulls it:

```sh
podman build -t localhost/myimg:dev .
```

Point the project at it:

```json
{"sandboxes": {"default": {"image": "localhost/myimg:dev"}}}
```

To iterate, rebuild with the same tag and run again: the next run sees the new image and adds the
tool to it again, with no `ssai sandbox prepare`. When you are happy, push the image to your registry
and switch `image` to the registry reference; the run then asks for `ssai sandbox prepare <tool>`
once, as for any changed reference ([When the image changes](#when-the-image-changes)). Each rebuild
leaves its old tool layer behind: `ssai sandbox prune --project` clears them
([Free disk space](#free-disk-space)).

If you would rather keep building with Docker, copy the image across after each build:

```sh
docker build -t localhost/myimg:dev .
docker save localhost/myimg:dev | podman load
```

#### Docker inside the container

With `"docker": true`, plain Docker commands work — no proxy flag, no build argument, no
`--network host`: `docker run`, `docker build`, `docker compose up`, Testcontainers from the project's
tests, and a `kind` cluster (give its config `featureGates: { KubeletInUserNamespace: true }`).

- Every connection — the agent's, the engine's pulls, and those of the containers the engine starts —
  goes through the guard and follows the run's network profile.
- The certificate authorities your machine trusts are trusted by the engine (pulls, `docker login`,
  pushes) and by every container it runs — `docker run`, compose services, Testcontainers and kind
  nodes, whose image pulls then trust them too: a registry or a mirror with a private certificate
  needs no `certs.d` folder and no extra kind configuration. They are added to each container's own
  store when it is created (its distribution's certificate folder, where it has one, and its bundle
  files, the image's own certificates kept), so a container that adds a certificate of its own still
  can. Not covered: the steps of a `docker build` with BuildKit (what they wrote would be part of
  the image) — the older builder (`DOCKER_BUILDKIT=0`, a library that builds through the engine's
  API without BuildKit, such as docker-py or Testcontainers' image-from-Dockerfile) runs each step
  as a container and so does give it the certificates, which the image built then keeps; a
  container whose root file system is read-only, a store a container mounts from elsewhere, the pods
  kind runs (their images are yours), and a program with a store of its own, such as Java's
  `cacerts` keystore where the image's distribution does not update it.
- One such run per project at a time: a second stops with
  `another --sandbox docker run is live on this project`.

#### A dev container with docker compose

A `devcontainer.json` that names `dockerComposeFile` and `service` — the shape a project with a
database or a queue beside it uses — runs as it is:

```jsonc
// .devcontainer/devcontainer.json
{ "dockerComposeFile": "docker-compose.yml", "service": "app",
  "workspaceFolder": "/workspaces/${localWorkspaceFolderBasename}" }
```

**The `service` (here `app`) is the sandbox**: its `image` or `build` gives the container, built on
your machine as a `build` in `devcontainer.json` is, and the agent runs in it at the
`workspaceFolder`.

**The other services** run in a Docker engine inside the sandbox (`"docker": true` is implied when
there are any), started before the lifecycle commands:

- Each is waited for until it runs — until it is healthy when it has a healthcheck. One that exits 0
  is done, and one `service` waits on with `condition: service_completed_successfully` (a migration)
  is waited for until it has exited 0.
- A service the wait finds failed (exited with another status, unhealthy), or not ready within ten
  minutes of being started (pulling and building are not timed), stops the run before the tool
  starts, naming it with its last log lines. One a restart policy keeps restarting is named,
  restarting, when the ten minutes are up. The wait reads each service until it runs once: a crash a
  moment later is the agent's to see.
- Their images are pulled through the sandbox's allowed destinations, so the registry must be one
  (`registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` and
  `production.cloudflare.docker.com` for Docker Hub).
- Their data (a database's volume) is kept between runs, with the engine's cache;
  `ssai sandbox prune --project` removes it.
- If moving a project to compose turns its engine on, the first run asks for `ssai sandbox prepare`
  first.

**Reaching the services:**

- **By name.** The agent reaches a service by its name (`redis:6379`, `http://api:8080` — the service
  names are exempt from the proxy), and its own container by the name of `service`. A service
  reaches the agent's container by that name too (`app:3000`), which needs the agent's server to
  listen on all addresses (`0.0.0.0`), not only `localhost`.
- **At `localhost`.** With `network_mode: service:db` on `service` — the dev container templates' way
  to reach their database at `localhost` — `db` runs on the sandbox's own network: the agent reaches
  it at `localhost:5432`, and another service reaches it by its name too (one that `extends` another
  or shares another's network does not). `db` may not set `networks`, `network_mode` or `links` of
  its own. A service may not be named as the gateway's host.
- **Several files.** An array of files (a project's own `docker-compose.yml` and the dev container's
  additions) is read as compose reads it: a later file adds to `service`'s settings and overrides
  them.

**What the sandbox applies of `service`'s settings:** `image` (a short name such as `python:3.12` is
Docker Hub's, as compose reads it), `build` (`context`, `dockerfile`, `target`, `args`), `user`,
`environment`, `env_file` (inside the project), `depends_on` (what it names starts first), the
project's own folder in `volumes`, and `network_mode: service:…`.

- **Variables** in them are filled from the project's `.env` file and their defaults (`${TAG:-1}`)
  only, never from your environment (a `.env` value may name one above it; a value that comes out
  naming `${localEnv:…}` is refused). An `environment` value naming a variable neither sets is left
  unset, said; any other setting naming one is refused.
- **Volumes:** a folder around the project (`../..:/workspaces`) mounts only the project, at the
  `workspaceFolder`. A named volume (a `node_modules` cache) is not kept — nor one whose name a
  variable fills (`${NM:-nm}:/w/node_modules`). `/var/run/docker.sock` and a file or folder under
  `~/.ssh`, `~/.gitconfig` or `~/.aws` are not mounted, since the sandbox hands the agent none of your
  credentials (of your git configuration, only your identity); `run` names each. Any other folder — of your machine, or of the project at another
  path — is refused.
- **Refused:** `devices`, `extends`, `secrets`, `configs`, `volumes_from`, `extra_hosts`, `dns`,
  `sysctls`, `ulimits`, `pid`, `ipc`, `platform`, a `network_mode` other than `service:…`, a top-level
  `include`, and any key the sandbox does not know.
- **Not applied** (the sandbox starts the tool itself, and its container already has what its engine
  needs), and named by `run`: `command`, `entrypoint`, `ports`, `restart`, `profiles`, `cap_add`,
  `privileged` and the like.

The other services' settings are compose's to apply, inside the sandbox: none of them reaches your
machine. A service that names `service` in its `depends_on`, `links` or `volumes_from`, or as
`service:…` in its `network_mode`, `pid` or `ipc` — directly or through another — is refused, since it
would start `service` inside the engine. Compose itself, inside the sandbox, says what starting the
services would start, every variable and `extends` resolved, before anything starts.

The compose
steps talk to the sandbox's own engine, whatever `DOCKER_HOST` or a Docker context in the agent's
environment names, and read the files' variables from the project's `.env` and their defaults (and
compose's own `COMPOSE_*` settings there). What a service writes into the project is handed back as
for any container the agent starts ([below](#container-sandbox-reference)).

#### When the image changes

A run never rebuilds the image on its own — the agent works in your project, so a changed recipe may
be the agent's doing. `run` stops and asks you to run `ssai sandbox prepare <tool>` when:

- `sandbox.json` names another image;
- the image's recipe changed (its Dockerfile or the `devcontainer.json` keys it is built from);
- `"docker": true` was turned on.

When your machine's certificate authorities changed since the tool layer was built (a corporate CA
added, say), `run` says so and keeps using the layer as it is — it still trusts what it trusted —
until `ssai sandbox prepare <tool>` adds the new ones.

Read the change first (`git diff .streamscopeai .devcontainer`), then:

```sh
ssai sandbox prepare opencode   # with --host, as for run, when several gateways are provisioned
```

`prepare` rebuilds (or pulls again) the image — one named `localhost/…`, built on this machine, is
used as it is — and installs the tool's latest release ([Update the tool](#update-the-tool)). The lifecycle
commands, `containerEnv`, `memory`, `cpus` and `network` need no `prepare`: they apply on the next
run.

#### Update the tool

The container runs the tool `prepare` installed, until the next `prepare`:

```sh
ssai sandbox prepare <tool>
```

- It installs the tool's **latest** release and rebuilds both layers. There is no version to choose.
- It also takes your machine's current certificate authorities and the pinned ripgrep, fd and uv
  again. A run warns when your machine's authorities changed since the last `prepare`.
- A run never updates the tool on its own. An update the tool makes of itself inside the container
  does not last: the install is rebuilt.
- Goose, Aider and Vibe come from your image: update them there, then run `prepare`.
- Under the native sandbox the tool is the one installed on your machine: update it as you usually do.

#### What a tool keeps between runs

Each tool keeps what it saves — settings, permissions, trusted folders, the MCP servers you add,
sessions (`/resume`, `--continue`), memory, skills, plugins — in a volume of the project's for each
tool, mounted at `/ssai-state/<tool>` (Continue's is `/ssai-state/cn`). It is kept between the project's runs, under another image too.

- **Per project.** Each project starts with fresh tool state, and nothing of the tools' state on your
  machine reaches the container (your home is never mounted). A setting you make in one project is
  not in the next. A hook or MCP server a run adds there runs only in later sandboxed runs of the same
  project, never on your machine.
- **The gateway's settings** reach the tool from a place it cannot change, above its own settings
  except where said below: the gateway's part of its provisioned configuration (its address, key,
  model and the MCP servers that file holds — nothing else of it; Continue's and Open Code Review's
  whole file, below). FreeHand and Pi instead get their whole files as copies they can change for
  the run, which end with it (below). The key is never written into the volume. Claude Code keeps
  your MCP servers in its own state, so the `claude mcp add-json` commands the provisioning gives you
  are run once in a shell inside the sandbox, for each project — or provision Claude Code for
  the project, whose `.mcp.json` it reads there. So:
  - Claude Code, Codex and OpenCode: the gateway's model is back on every run — `/model` lasts for the
    session, as on your machine, where the provisioned file sets it too.
  - Gemini CLI and Qwen Code: a model you pick with `/model` is kept.
  - Goose, Mistral Vibe and Aider: the gateway's settings are the tool's environment variables (which
    the commands the agent runs see too, as with Gemini CLI's and Qwen Code's `.env`), read above
    every config file of yours — so the gateway's model is back on every run (the tool's
    own model option picks another for a run). Goose's MCP extensions are in its system
    configuration, below yours: an extension of yours with the same name wins, and one of the
    gateway's cannot be turned off from Goose (its toggle does not stay). Aider still reads a `.env`
    file in the home, the repository or the folder you run in above them, as on your machine; its
    `set-env` entries of yours are kept beside the gateway's.
  - Crush: the gateway's settings are its system configuration, the lowest of its files — every Crush
    configuration of yours, and the one Crush writes itself, outranks them, as on your machine; a
    model you pick is kept.
  - Continue: like Open Code Review, its provisioned configuration is mounted whole, read-only (it
    reads no other) — models and MCP servers of your own cannot be added to it there; a model you pick
    is kept.
  - Gemini CLI trusts no folder in a new project's state: it asks once per project, and a script run
    (`-p`) needs `--skip-trust`.
  - Open Code Review: its provisioned configuration is mounted whole, read-only (its config file
    outranks every other setting) — `ocr config set` and `ocr provider` cannot save it;
    `ocr review --model <name>` picks another model for a run.
  - FreeHand: it reads its address and key from nowhere but its own `config.json` and `auth.json`,
    and saves them by replacing the file. Its home folder is therefore a folder of the run, private
    to you and removed when the run ends, holding copies of both; its sessions, history, trash,
    worktrees, traces, skills and commands are kept in its state as usual. What it saves in those two
    files — a model you pick, a sign-in — lasts the run, and the key in them never reaches the
    project's state. Whether you trust the project is your own answer from your machine: the folder
    FreeHand asked about there (the repository the folder you start in belongs to, or that folder)
    carries the same answer in the container; with no answer yet it asks, and that answer lasts the
    run.
  - Pi: it reads the gateway from nowhere but its own `models.json` and `mcp.json`, and saves its
    settings in place. Each of its three provisioned files is a copy of the run, writable and
    removed when the run ends: a model you pick or a server you turn off lasts the run, and the key
    never reaches the project's state. Its sessions and trust decisions are kept in its state.
  - An image's own administrator settings for these tools give way: Codex's
    `/etc/codex/managed_config.toml`, Crush's `/etc/crush/crush.json` and Goose's
    `/etc/goose/config.yaml` are replaced for the run (and `run` says so), and Gemini CLI and Qwen Code
    read the gateway's system settings instead of the image's.
- **A configuration file the sandbox does not know.** A tool provisioned from a template that writes
  a file the sandbox has no place for keeps its state in the project's home in that run, its files
  mounted read-only there, and `run` says so; OpenCode and Aider, whose folders are linked, are
  refused instead (run them with `--sandbox native`). `ssai run -v` names each volume.
- **A folder already in the home.** OpenCode's folders, Aider's `~/.aider` and your own
  `~/.aider.conf.yml` are linked from the home into the tool's volume. One the image or an earlier
  run already put there is left as it is and named: what it holds stays in the project's home
  (`ssai sandbox prune --project` starts the home afresh). Used as a tool by another tool, OpenCode or
  Aider gets none of its provisioned settings in the container sandbox (`run` names it): run it on
  its own for them.
- **Removing it.** `ssai sandbox prune` keeps the tools' state; `--state` removes it too, and
  `--state --client <tool>` that tool's state alone, nothing else (with `--project`, this project's).
- **Looking at it.** `ssai sandbox exec --client <tool> -- <command>` runs one command as the tool's
  agent in the project's container sandbox, in the current folder as `ssai run` starts the tool there
  (the project's own folder when you are outside it): the tool's image and user, the agent's home
  and every tool's state of the project mounted where a run mounts them, the project read-only, the
  project's limits, and no network. Each tool's state is where a run of it finds it (the variable its
  run is given, such as `CODEX_HOME`, pointing into the tool's state), so a tool finds what its runs
  kept there. It is a look at the files,
  not a run: the gateway's settings and the provisioned files are not given, so to work with the tool
  start it with `ssai run`. It exits
  with the command's code, and is refused before the tool's first sandboxed run in the project; an
  image a prune removed is built again first, as before a run:

  ```sh
  ssai sandbox exec --client opencode -- ls -la /ssai-state/opencode/share
  ssai sandbox exec --client opencode -- opencode session list
  ssai sandbox exec --client opencode -- sh -c 'tail -n 50 ~/.local/share/opencode/log/dev.log'
  ```

  It runs as the agent's own user (as you, outside the container), so a run on the project at the
  same time is left alone; close the tool before you change its files.

#### Free disk space

A run never removes an image: an image replaced by a rebuild or another reference stays until you
remove it.

```sh
ssai sandbox status                       # the native sandbox's state, then each project's image, tool layers and volumes, with sizes
ssai sandbox prune --project [<folder>]   # one project's (the project at or above the folder, the current one by default)
ssai sandbox prune                        # every image and volume the container sandbox made
ssai sandbox prune [--project] --state    # … and the tools' state too
ssai sandbox prune [--project] --state --client <tool>   # one tool's state, nothing else
ssai sandbox prune [--project] --home     # only the agents' homes
ssai sandbox prune [--project] --engine   # only the engine's cache (its images, containers and volumes)
```

- `status` lists each project's image, tool layers and volumes with their sizes (a project whose
  folder was deleted is not listed), what no project uses any more, and the total a prune frees —
  the tools' state listed and counted apart, since a prune keeps it.
- `prune --project` removes that project's image when the sandbox built or pulled it and no other
  project uses it, its tool layers and its volumes — the tools' state only with `--state`. An image
  you had before, or named yourself, always stays.
- `--home` and `--engine` (together or alone, for one project or all) keep the images, so the next
  run neither builds nor pulls them again. `--home` gives the agent a fresh home: the next run
  recreates it as on a first run, with the provisioned files and your git identity given again.
  `--engine` empties Docker inside the container: the next run pulls its images again. Neither
  removes the tools' state.
- A prune is refused while a run of the project (or, without `--project`, any run) is still going.

#### Container sandbox troubleshooting

| What you see | What to do |
|---|---|
| `no space left on device` | `ssai sandbox status`, then `ssai sandbox prune` |
| `the sandbox blocked network access to <host>:<port>` | the run's network profile does not allow it: `ssai network check <host:port>` says what decided it; pick a profile that allows it (`ssai network list`), add it to one of yours, or ask your administrator, then `ssai sync` |
| the banner names an old network profile | `ssai sync` |
| the image changed, or needs a rebuild | read the change, then `ssai sandbox prepare <tool>` |
| `another --sandbox docker run is live on this project` | end the other run |
| the tool waits forever in a script, in CI or over SSH | close its input: `< /dev/null` |
| a destination allowed by name is refused to one tool | the tool ignores the container's DNS; the guard sees only the address it connects to |
| a UDP protocol other than DNS fails | only TCP and DNS leave the container |

#### Container sandbox reference

**The keys of a sandbox** in `.streamscopeai/sandbox.json` (`{"sandboxes": {"default": {…}}}`):

| Key | Meaning |
|---|---|
| `image` | an image reference from a registry, e.g. `"mcr.microsoft.com/devcontainers/base:ubuntu-24.04"`, or a `localhost/…` image built on this machine ([Iterate on an image built on this machine](#iterate-on-an-image-built-on-this-machine)); a local archive or folder — `oci-archive:`, `dir:` — is refused. A dev container image's own metadata applies: its user, its variables, and its features' lifecycle commands (below) |
| `devcontainer` | instead of `image`: the path of a `devcontainer.json` inside the project (its `image`, or `build` with `dockerfile`, `context`, `target` and `args`; its `remoteUser` or `containerUser`; its `workspaceFolder`; or `dockerComposeFile` and `service`, [above](#a-dev-container-with-docker-compose)). `${localWorkspaceFolder}` and `${localWorkspaceFolderBasename}` are expanded in `workspaceFolder`, the users and `build.args`, and `${containerWorkspaceFolder}` in the last two; `${localEnv:…}` is refused, since it would carry your environment into the build |
| `docker` | `true` starts a Docker engine inside the container, its image cache kept between runs (needs `/dev/fuse`). An image without Docker Engine gets one from its distribution (Debian, Ubuntu, Alpine, Fedora) |
| `network` | `"gateway"`: this project's container-sandbox runs reach the gateway alone — the only value, since a project file narrows a run and never widens it ([Network sandboxing](#network-sandboxing)). `ssai run --network` wins over it. A sandbox holding only `network` names no image: the workspace's default container image applies |
| `memory`, `cpus`, `pids` | the container's limits, e.g. `"6g"`, `3`; `pids` defaults to 16384, at least 64 |

**What a `devcontainer.json` may not do.** One that sets `runArgs`, `mounts`, `workspaceMount`,
`privileged`, `capAdd`, `securityOpt`, `build.options` or the legacy `dockerFile`/`context` is
refused, since each would widen what the container or its build reaches — and so is a `build` whose
Dockerfile or context leads outside the project, through a symlink included. The `devcontainer.json`,
the compose files, `.env` and an `env_file` are read only when they resolve inside the project,
through every symlink. `initializeCommand` (it would run on your machine), `forwardPorts` and
`appPort` are not applied, and `run` names each one it finds.

**Lifecycle commands.** They run inside the sandbox, as the agent's user, in the project folder, one
after another and each to its end, before the tool starts:

- `onCreateCommand`, `updateContentCommand` and `postCreateCommand` on the tool's first run in the
  project, and again when one of them, their variables, the user they run as, the project's folder in
  the container or the image changes;
- `postStartCommand` and `postAttachCommand` on every run.

How they run:

- Named commands run in the order of their names (a dev container tool would run them side by side);
  `waitFor` is not read. A command that keeps running, such as a development server, is started in
  the background (`npm run dev > dev.log 2>&1 &`).
- The commands of the features the image was built with (from its dev container metadata) run first,
  then the project's own. The commands of the `devcontainer.json` another image was built from do
  not, and `run` names those it leaves out; so is a metadata entry the sandbox cannot read.
- While one run's create commands run, another run on the project waits for them (Ctrl-C stops it;
  on a filesystem that cannot lock, such as some network mounts, they run unlocked, and `run` says
  so).
- A command that fails stops the run, naming it, before the tool starts; when it was a create
  command, they all run again next time.
- They reach the network only as the tool does, so an `npm install` needs its registry allowed.
- What a create command writes outside the project and the agent's home is lost when the run ends:
  the container is new on every run. It runs once per tool, since each tool has its own home.

**Variables.** `containerEnv` and `remoteEnv` apply to the commands and the tool, `${containerEnv:NAME}`
reading the container's own value (the image's, or `containerEnv`'s). A `PATH` that does not name it
replaces the image's, the folder the sandbox installs the tool in kept first; a `null` value leaves
the image's own. The sandbox's own variables (its proxy, the tool's gateway settings, `HOME`) win over
the project's. `${localEnv:…}` is refused there too.

**Features.** A dev container that uses `features` is built with the Dev Container CLI, from what that
build reads alone — the image or `build`, the features and `overrideFeatureInstallOrder`, the users,
`workspaceFolder` and the features' lockfile (`devcontainer-lock.json` beside it) — so editing a
lifecycle command or a variable rebuilds nothing. Its features may not hold `${env:…}` (that CLI
would read it from your environment, even the shell's `${env:-x}`), nor name a local feature folder
(only a published feature is taken).

**Workspace location.** A `workspaceFolder` on a system path of the container (`/etc`, `/run`, `/usr`
and the like) or over the agent's home is refused, and so is a workspace, or an agent home, at or
around `/opt/ssai-agent`, where the sandbox installs the tool — or at or around `/ssai-state` and
`/ssai-run-home`, where it keeps the tools' state and FreeHand's files for the run.

**The tool layer.** On the first run, `run` adds the tool to the image (Claude Code, Codex, Gemini
CLI, Qwen Code, OpenCode, Continue, Crush, Open Code Review and Pi, at their latest release), with the
Node.js runtime the tool runs on: a pinned release, downloaded once on your machine from nodejs.org
and checked against its checksum, kept apart from the image's own `node`, which the project keeps
using. Every tool's layer, Goose's, Aider's, Vibe's and FreeHand's included, also holds ripgrep 15.1.0, fd
10.5.2 and uv (`uv`, `uvx` — the runner a Python MCP server is started with), pinned releases downloaded
once on your machine from their GitHub releases and checked against their checksums, last on the
agent's `PATH`: an image's own `rg`, `fd` or `uv` is found first, and a `PATH` the project sets keeps
them last. OpenCode and Pi, which otherwise download ripgrep (and Pi fd) on their first search, use
those. On an ARM (aarch64) image built on musl (Alpine), whose ripgrep release needs glibc, the layer
carries fd and uv alone. A tool
that cannot be downloaded (GitHub out of reach) is left out of the layer, said, and tried again a
day later; the run goes on without it. An image with no shell keeps its own certificate store: the
run's own certificates are added when it starts, where the image lets them be.

**The Docker engine.** With `"docker": true`, an image that has no Docker Engine gets one from its
own distribution's packages (the engine, `iptables`, and compose and buildx where the distribution
has them); an image with no `apt-get`, `apk` or `dnf` must bring its own. A Dev Container image gets
it from the `ghcr.io/devcontainers/features/docker-in-docker:2` feature (on Debian trixie images,
such as `javascript-node:22`, with `{"moby": false}`, since trixie has no Moby packages).
`docker-outside-of-docker` cannot work in the sandbox, which has no host engine to reach. Images with
an engine are large: `ssai sandbox status` shows what each project keeps.

**Rebuilds.** Only a project's first image is built (or pulled) by `run` on its own. After that, when
the image reference changed to one not on this machine yet, or the image needs building again (its
Dockerfile changed, or the `build` of its `devcontainer.json` — with `features`, also what that build
reads — or the image was removed), `run` stops and asks you to read what it would build: the agent
can edit all of it, and a pull or a build reaches the network before the sandbox does.

- A change to other files of the build context is not noticed: the image already built keeps being
  used until you rebuild it with `ssai sandbox prepare <tool>`, which rebuilds both layers — also to
  pick up the tool's latest release.
- After `ssai sandbox prune`, a project built from a Dockerfile asks for `ssai sandbox prepare` once,
  as for a changed recipe.
- Turning `"docker": true` on in a project that ran without it also asks for `ssai sandbox prepare`
  first: an engine runs privileged, and the agent can edit `sandbox.json`.

**Inside the container.**

- **The user.** The agent runs as the image's user, as Dev Containers pick it: a `remoteUser` (the
  `devcontainer.json`'s, else the one a Dev Container image names in its metadata), else a
  `containerUser` (the same order), else the image's `USER` (root when it sets none) — which is you on
  the host: what it writes in the project is yours.
- **What it sees.** The project at its `workspaceFolder` (or, without one, at the same path as on your
  machine); a home of its own kept between runs of that tool in that project (filled from the image
  on its first run: what a rebuilt image changes under the home reaches it only after
  `ssai sandbox prune`); the tool's own state ([What a tool keeps between runs](#what-a-tool-keeps-between-runs));
  and, for a tool provisioned in your home directory, the gateway's settings — for a tool listed there,
  the gateway's part of its provisioned configuration (a missing or broken provisioned file of the
  tool you run stops the run, naming it — `ssai sync` writes it again; one of a tool it runs drops
  that tool to its read-only files in the home for the run, named); for any other, its provisioned configuration,
  read-only, so a tool that rewrites its own configuration cannot save it there (a provisioned file
  `run` cannot hand over is named, and the tool runs without it).
- **The project**, for what is kept between runs: a provisioned project's folder, else the folder you
  run in. Only that folder is mounted: run from a subfolder of a repository, git in the
  container sees no repository — Aider then makes one in that folder, inside yours. Run such a tool
  from the repository's top folder (or provision the project), or give Aider `--no-git`.
- **Your git identity.** The agent's commits carry the `user.name` and `user.email` your global git
  configuration gives you in the project (an `includeIf` for its folder included), added to the image's
  system git configuration for the run; an identity the repository, or a git configuration in the
  container's home, sets still wins. Nothing else of your git configuration is handed over. A git the
  image installed elsewhere than `/usr` or `/usr/local`, or told to read another system file or
  none (`GIT_CONFIG_SYSTEM`, `GIT_CONFIG_NOSYSTEM` — `run` names them), is not given it.
- **What else is mounted**, read-only: the CA bundles (`--ca-file` and the gateway's) and any file or
  directory an `-e KEY=/path` names. Nothing else of your machine is: not your home, your SSH keys,
  nor the host's Podman or Docker socket.
- **Certificates.** The container trusts the certificate authorities your machine trusts, everywhere:
  - **In the image's own store.** The tool layer adds those of your machine's system store that the
    image lacks with the image's own tool (`update-ca-certificates` on Debian, Ubuntu, Alpine and
    openSUSE, `update-ca-trust` on RHEL and Fedora), which also updates what the distribution
    derives from it; an image without that tool gets them appended to each certificate bundle file
    it has — lost if a certificate tool installed later rebuilds those files. `curl`, git over
    HTTPS, Python, Go and other programs that read the system store then trust them like the image's
    own, and a certificate added in the container later is honoured as well.
  - **A run's own certificates** — `--ca-file`, and a gateway certificate `ssai` captured — are
    added to the same store when the run starts. Only when that fails do `SSL_CERT_FILE`,
    `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` name a bundle holding them (`/etc/ssai/ca-run.pem`),
    each unless the run or the image sets it (a captured gateway certificate's bundle, and a
    `--ca-file` run's bundle, set them, as on the native sandbox).
  - **Node.** When `run` gives Node no certificate file of its own (no gateway certificate was
    captured, and neither `--ca-file` nor `-e NODE_EXTRA_CA_CERTS` names one), and the image or
    `devcontainer.json` names none either, Node also trusts your machine's system store. An image's
    own `NODE_EXTRA_CA_CERTS` is left as it is (Node reads one such file). The tool's installation
    into the image (its `npm install`) trusts the image's store with your machine's certificates
    added, beside it.
  - **With `"docker": true`**, the engine and the containers it runs trust them too
    ([Docker inside the container](#docker-inside-the-container)).
  - Not covered: Java without the distribution's hook that updates its keystore, Python's
    `certifi` (an older `pip`, `requests`) unless `REQUESTS_CA_BUNDLE` names the store, and programs
    with certificate authorities built in.
- **Network.** The container has no network: everything leaves through the same guard and the same
  destinations as the native sandbox, and `run` names what it refused. With `"docker": true`, nothing
  needs a proxy setting: every TCP connection made in the container — the tool's, the engine's pulls,
  and those of the engine's own containers and builds (`docker run`, `docker build`, compose,
  Testcontainers, kind) — is taken to the guard by name. The proxy variables the tool is given name an
  address the engine's containers reach too, so a tool that copies them into a container (kind does)
  still works.
- **Network limits.** Only TCP and DNS leave (no other UDP); a container reaching a private address
  directly (one not on the engine's own networks) is not taken out; and a tool that ignores the
  container's DNS (a hard-coded resolver over HTTPS, an address written in its configuration) is
  decided by that address alone, so a destination allowed by name is refused to it.
- **File ownership.** When the run ends, any file in the project that the container's root made (a
  setuid binary included) is given back to you, with setuid cleared — by the next run, before its tool
  starts, when a run was killed first. A file of one of the container's other users (a database's
  data directory an inner container keeps in the project) keeps its owner, so the service still owns
  it next time; only its setuid and setgid bits are cleared. A project of more than two million files
  is swept only that far, and `run` says so.
- **Exit and signals.** The tool's exit code is `run`'s; SIGTERM to `ssai run` reaches the tool, and
  so does Ctrl-C at its terminal.
