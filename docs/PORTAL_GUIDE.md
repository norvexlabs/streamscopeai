# Portal Guide

This guide is for the **people who use Streamscope** in a team: developers, analysts, and anyone
who uses AI tools at work. It explains how to sign in to your organization's portal, how to set up
your AI tools with the `ssai` command-line tool, how to run them safely in a sandbox, and how to see
what they did.

**How to read this guide.**

- **New to Streamscope?** Read [How Streamscope works](#how-streamscope-works), then follow
  [Quick start: your first session](#quick-start-your-first-session). It takes about ten minutes.
- **Sections 1 to 13** explain each step and each portal page in more detail. Read them when you
  need them.
- **[Advanced topics](#advanced-topics)** are for special setups. Each one starts with a short
  explanation of the idea and an example, then gives the details.

Other people set up what is around you. Your organization's **administrators** choose the AI
providers, the workspaces, the rules and what the portal offers you
([Admin Guide](ADMIN_GUIDE.md)). **Operators** run the servers ([Operator Guide](OPERATOR_GUIDE.md)).
This guide covers only what you do yourself.

The examples in this guide use the gateway `https://ai.example.com`, the organization `acme`, the
user `dana@example.com` and the model `team-model`. Your names are different. The command output
shown comes from real runs, with those names put in.

## Contents

- [How Streamscope works](#how-streamscope-works) — [words used in this guide](#words-used-in-this-guide)
- [Quick start: your first session](#quick-start-your-first-session)
- [1. Sign in to the portal](#1-sign-in-to-the-portal)
- [2. Install the `ssai` CLI](#2-install-the-ssai-cli)
- [3. Log in from the terminal](#3-log-in-from-the-terminal)
- [4. Provision your tools](#4-provision-your-tools) — [global or project](#global-or-project-provisioning),
  [variants](#picking-a-variant), [MCP servers](#mcp-servers)
- [5. Run an agent in the sandbox](#5-run-an-agent-in-the-sandbox) — [the sandboxes side by side](#the-sandboxes-side-by-side),
  [what each platform needs](#what-each-platform-needs), [network](#network-sandboxing),
  [native sandbox](#the-native-sandbox), [Windows](#the-windows-sandbox), [FreeBSD](#the-freebsd-sandbox)
- [6. Keep your setup current](#6-keep-your-setup-current) — [command reference](#command-reference)
- [7. Home — your dashboard](#7-home--your-dashboard)
- [8. Connect your accounts to MCP servers](#8-connect-your-accounts-to-mcp-servers)
- [9. Keys, and tools set up without the CLI](#9-keys-and-tools-set-up-without-the-cli)
- [10. Review your activity](#10-review-your-activity)
- [11. Run your team (workspace managers)](#11-run-your-team-workspace-managers)
- [12. CI and pipelines](#12-ci-and-pipelines)
- [13. Troubleshooting](#13-troubleshooting)
- [Advanced topics](#advanced-topics) — [how programs in the sandbox reach the network](#how-programs-in-the-sandbox-reach-the-network),
  [SSH](#ssh-from-a-sandboxed-run), [servers the agent starts](#servers-the-agent-starts),
  [a key for each run](#a-key-for-each-run), [which sandbox a run uses](#which-sandbox-a-run-uses), [network profiles](#network-profiles-in-depth),
  [private certificate](#a-gateway-with-a-private-certificate), [P-256 authority on Windows](#a-p-256-certificate-authority-on-windows), [OpenCode's web UI](#opencodes-web-ui-in-the-sandbox),
  [a tool that asks you first](#a-tool-that-asks-you-first),
  [skills and local servers](#skills-and-local-servers-your-workspace-trusts),
  [what you have](#what-you-have-and-what-you-ask-for), [ask for access](#ask-your-administrator-for-access), [per-client notes](#per-client-notes),
  [the container sandbox](#the-container-sandbox-linux)

## How Streamscope works

Streamscope is a **gateway**. It sits between your AI tools and the AI providers (OpenAI, Anthropic,
Google, a model your company runs, …):

```
  your AI tool                 Streamscope gateway                 AI provider
 (Claude Code,   ──request──►  checks your key,        ──request──►  (OpenAI, Anthropic,
  OpenCode, …)   ◄─answer───   applies your team's     ◄─answer───   Google, …)
                               rules, records the
                               request and its cost
```

Your tool sends its requests to the gateway instead of directly to the provider. The gateway:

- checks the **key** your tool sends, and finds your **workspace** (your team);
- sends the request to a model your workspace may use, and translates between protocols when needed
  (for example, Claude Code can use a model that speaks the OpenAI protocol);
- applies your team's limits and rules;
- records the request, the answer and the cost, so you can see them later in the portal.

Three things help you use it:

1. **The portal** — a web site. You sign in, connect accounts, ask for access, and see your activity.
2. **The `ssai` command-line tool** — it writes the gateway settings into each AI tool on your
   computer, so you do not copy settings by hand.
3. **The sandbox** — `ssai run` starts an AI tool in a closed space. In the sandbox the agent can
   change only your project, and it can reach only the gateway and the network destinations your
   team allows.

### Words used in this guide

| Word | Meaning |
|---|---|
| **Organization** | Your company or group on the gateway. Its name is in the portal address (`…/portal/t/acme`). |
| **Workspace** | Your team inside the organization. It decides which models and MCP servers you can use, your limits, and what the sandbox may reach. You can belong to several. |
| **Key** | A secret your AI tool sends instead of a provider's key. An `sk-` key uses the provider accounts of the gateway. A `vk-` key (BYOK, "bring your own key") sends your own provider key through the gateway. The gateway keeps only a hash of a key, so it shows a key only once. In many organizations you make no key: `ssai` gets one for you. |
| **Provision** | To write the gateway settings and a key into an AI tool's configuration file. `ssai provision` does this. |
| **Agent** | An AI tool that acts by itself: it reads files, runs commands and changes code (Claude Code, OpenCode, Codex, …). |
| **Sandbox** | A closed space for an agent: it can change only the project and reach only allowed destinations. |
| **Network profile** | The list of destinations a sandboxed agent may reach, besides the gateway. |
| **MCP server** | A service that gives an agent extra tools (for example, a GitHub or a web-search tool). The gateway can offer MCP servers to your workspace. |
| **Session** | One conversation of an AI tool, with all its requests. |
| **Manager** | A workspace member who can also set the limits of teammates, and make keys for them where the workspace has personal keys. |

## Quick start: your first session

This walk-through takes you from nothing to a sandboxed agent whose work you can see in the portal.
It uses Linux or macOS. Windows uses the same commands, with the differences named in each step.

**Before you start**, you need three things from your administrator:

- the **portal address** (for example `https://ai.example.com`);
- an **account**: a password, or your company's single sign-on (SSO);
- a **workspace**: an administrator must add you to one. Without a workspace your tools cannot use the gateway.

You need no key. `ssai` gets the keys that your tools need.

**Step 1 — Sign in to the portal.** Open the portal address in your browser and sign in. You see
**Home**. Open **Set up → Quickstart**: it shows the next commands, already filled in for your
portal.

**Step 2 — Install `ssai`.**

```console
$ curl -fsSL https://ai.example.com/api/v1/cli/install.sh | sh
Downloading ssai v2026.12.32 (linux-x86_64) from https://ai.example.com ...
Installed /home/dana/.local/bin/ssai (v2026.12.32)
Next: ssai login <your portal URL>
```

On Windows, in PowerShell: `irm https://ai.example.com/api/v1/cli/install.ps1 | iex`.

**Step 3 — Log in from the terminal.** `ssai login` opens your browser on an approval page. Check
the machine name and click **Approve**. On a machine with no browser (an SSH session, for example),
use `--device`: open the address on any device and type the code.

```console
$ ssai login --device https://ai.example.com/portal/t/acme
On any device, open:

  https://ai.example.com/portal/t/acme/cli/device

and enter the code:    LCHK-VZRX
✓ Logged in to https://ai.example.com (organization acme) as dana@example.com.
Next: ssai provision
```

On Windows and FreeBSD, prepare the sandbox once, as an administrator of the computer: `ssai sandbox setup`
([section 5](#5-run-an-agent-in-the-sandbox)).

**Step 4 — Set up your tools.** `ssai provision` finds the AI tools installed on your computer and
writes the gateway settings into each one. Here it sets up Claude Code and OpenCode:

```console
$ ssai provision --client claude-code --client opencode
Your workspace gives these MCP servers to everyone: web
  opencode: OpenCode (OpenAI-compatible) variant, the protocol of team-model — for another protocol, provision again with --template opencode=anthropic

✓ Claude Code provisioned → ~/.claude/settings.json
  Run: ssai run claude-code
  MCP servers: web (given at each `ssai run claude-code`)
  default model: team-model

✓ OpenCode provisioned → ~/.config/opencode/opencode.json
  Run: ssai run opencode
  default model: team-model

✓ Done. Your tools now talk to the gateway — try one, then check usage in the portal.
```

If your workspace does not require the sandbox, each tool has two lines: **Run** (the tool alone) and **Sandboxed**.

Without `--client`, `provision` asks which tools to set up, and which workspace to use when you have
several. Your own settings in those files are kept.

Your workspace can give an MCP server to everyone, for example **web**, which reads web pages. `provision` then
sets it up in your tools without a question, and names it.

**Step 5 — Run the agent in the sandbox.** Go to your project folder and start the tool with
`ssai run`. In many organizations this is the only way: a tool that you start directly is refused. The first line says
what the sandbox allows:

```console
$ cd ~/projects/my-app
$ ssai run claude-code
ssai: sandbox on — claude can change files only in /home/dana/projects/my-app and reach only https://ai.example.com and what the workspace network profile allows
```

Work with the agent as usual. When you close it, the sandbox closes too.

**Step 6 — See your work in the portal.** Open **Activity → Sessions**. Your session is there, with
each request, its model, its tokens and its cost. Click it to read the conversation.

**Step 7 — When something is refused, ask for it.** Your organization decides what an agent may do. The message
of a refusal often ends with the command to type.

| What you see | Why | What to do |
|---|---|---|
| *this workspace only accepts requests from a sandboxed run* | You started the tool directly | Start it with `ssai run` |
| The agent cannot reach an address | The sandbox does not allow it, for example a server of your company | `ssai request network <host>` |
| `model not found: …` | Your workspace does not have this model | `ssai request model <name>` |
| The agent cannot run `git push`, publish or deploy | A rule stops what leaves the sandbox | Look at the change, then push from your own terminal. If the agent must do it, talk to your administrator |
| The tool does not start and names a skill | Nobody approved the skill | `ssai request skill <name>` |
| You need a key for a pipeline | People have no keys of their own | `ssai request key <program>` |

Your administrator sees the request and answers. `ssai access` shows what you have and what you can ask for
([What you have, and what you ask for](#what-you-have-and-what-you-ask-for)).

**Check your setup** at any time with `ssai status`:

```console
$ ssai status
https://ai.example.com (organization acme)
  logged in as dana@example.com — access token valid 59m
  global:
    gateway sk- key: opencode (3049f4f2-084b-4fc3-aafc-84ee084df1df)
    gateway sk- key: claude-code (55d5457c-260f-442d-ac13-5d7f35e464fc)
    claude-code [gateway] in the workspace Default (provisioned 2026-12-16 06:59 UTC)
      ~/.claude/settings.json — ok
    opencode [gateway] in the workspace Default (provisioned 2026-12-16 06:59 UTC)
      ~/.config/opencode/opencode.json — ok
```

That is all most people need. The next sections explain each step in more detail.

## 1. Sign in to the portal

Open the portal address. If the gateway has one organization, you go straight to its sign-in page.
If it has several, the page asks which one, and your browser remembers the answer. Sign in with your
email and password, or with **Sign in with SSO**. You arrive on **Home**
([section 7](#7-home--your-dashboard)).

- A new account joins no workspace by itself. Until an administrator adds you to a workspace (or
  your SSO groups do), the portal says that you are not a member of any workspace yet, and your
  tools cannot use the gateway.
- Portal pages are under `…/portal/t/<organization>/…`. You can bookmark any page.
- Each organization has its own session. You can be signed in to several organizations in the same
  browser, one per window. **Sign out** ends only the organization you sign out of.
- The portal needs a current browser: Chrome or Edge 111+, Safari 16.4+ or Firefox 128+.

To set up your tools, open **Set up → Quickstart**. Its **Set up via CLI** tab shows the commands
of sections 2 to 4, filled in for your portal. The **Web wizard** tab is the copy-and-paste
alternative ([section 9](#the-web-wizard)).

## 2. Install the `ssai` CLI

**What it is.** `ssai` writes the gateway settings into each AI tool for you, and starts tools in
the sandbox. The gateway itself serves `ssai`. It is the same version as the gateway and part of its
signed release. The installers and `ssai update` check each download against the checksum the
gateway publishes. (Your operator's software bill of materials lists what each build contains.)

It runs on:

- Linux x86_64;
- Windows x86_64;
- FreeBSD amd64, 14.4 and newer;
- macOS on Apple silicon, when your gateway ships a macOS build.

**Install it.** The Quickstart page shows these commands with your portal address:

```bash
curl -fsSL https://<portal-host>/api/v1/cli/install.sh | sh   # installs to ~/.local/bin
```

On Windows, in PowerShell (Windows PowerShell 5.1 or PowerShell 7):

```powershell
irm https://<portal-host>/api/v1/cli/install.ps1 | iex   # installs to %LOCALAPPDATA%\Programs\ssai and adds it to your PATH
```

**Before you install, check these cases:**

- **FreeBSD** — a new system has no `curl` and no `sudo` (the installer uses `sudo` only to add a
  private gateway certificate to the system's trusted list). Run `pkg install curl sudo` first. Most
  AI tools have no FreeBSD build: see [AI clients on FreeBSD](#ai-clients-on-freebsd).
- **A gateway with a private or self-signed certificate** — the installer must trust it first: see
  [A gateway with a private certificate](#a-gateway-with-a-private-certificate).
- **Windows** — `ssai.exe` is signed by **Norvex Labs** with a self-signed certificate. Windows
  says it is not trusted until your organization installs that certificate
  ([The Windows CLI's signature](#the-windows-clis-signature)). Where the CLI keeps its files on
  Windows: [The CLI on Windows](#the-cli-on-windows).

## 3. Log in from the terminal

**What it is.** `ssai login` connects this computer to your account. It uses the same sign-in as the
portal (password or SSO), plus one click to approve the computer. The CLI never sees your password.

```bash
ssai login https://<portal-host>/portal/t/<org>   # any portal address works; it opens your browser
```

- **No browser on this computer** (an SSH session, a remote machine): use `ssai login --device`.
  The CLI also uses it by itself when it cannot open a browser. It shows a short code `XXXX-XXXX`
  and a portal address. Open the address on any device, sign in, check that the code is the same,
  and approve. The terminal finishes the login by itself within a few seconds.
- **No address given**: `ssai login` asks for one. It refuses an address with no organization in it.

**Answering the CLI's questions.** The arrow keys move, the space bar selects, Enter answers.
**Esc or Ctrl+C stops the command before it writes any tool configuration, makes a key or restores a
file.** In a script, the questions work differently:
[The CLI's questions in a terminal and in scripts](#the-clis-questions-in-a-terminal-and-in-scripts).

### The approval page

`ssai login` opens the portal on **Authorize Streamscope CLI**. The page names the computer that
asks. It says what the CLI can do: make gateway keys in your workspaces and read the list of tool
configurations. It also says what the CLI cannot do: manage teams or budgets, or use the admin
console. Click **Approve** or **Deny**.

With `ssai login --device`, the portal's **Approve a device** page first asks for the code your
terminal shows. Type it yourself, and only a code from your own terminal: a code that someone sends
you signs in **their** computer as you. The page also shows the computer's name, but the computer
chooses that name itself. An approved device signs in within a few
seconds. A denied device stops at its next check, with nothing given. To take back a computer's
access, run `ssai logout` on it ([section 6](#6-keep-your-setup-current)).

## 4. Provision your tools

**What it is.** To *provision* a tool is to write the gateway's address, a key and the model names
into that tool's own configuration file. After that, the tool sends its requests to the gateway.

`ssai provision`:

1. asks which workspace to use (when you have several), then offers only **that workspace's**
   providers;
2. shows the tools it found on this computer and asks which ones to set up;
3. writes each tool's configuration, then prints the file it wrote and the command that starts the
   tool (for example `Run: claude`). `--verbose` prints each tool's full setup notes.

Good to know:

- **Each tool gets its own key**, named after the tool (`opencode`, `claude-code`, …; with `-byok`
  added for a BYOK provider). Your usage and the records then show which tool made each request.
  The same tool uses the same key in every project on this computer. If someone revokes the key,
  the next `provision` or `sync` makes a new one.
- **Each tool keeps its own workspace.** To set one tool up in another workspace, name both:
  `ssai provision --client codex --workspace research`. Your other tools stay where they are, and `ssai status` shows the
  workspace of each one.
- **Your settings are kept.** The CLI merges its entries into the tool's existing file. Your themes,
  options and other providers stay. Running it again changes only the gateway's entries.
- **Supported tools**: Claude Code, Codex, Gemini CLI, OpenCode 2, Mistral Vibe, Qwen Code, Goose,
  Zed, Cursor, Cline, Continue, Aider, Crush, Claude Desktop, Open Code Review, FreeHand, Pi, and
  curl/SDK examples (printed in the terminal). Cursor is set up in its own settings: `provision`
  prints the steps instead of writing a file.
- **See before you write**: `ssai provision --dry-run` shows what it would do and writes nothing.

Notes for each tool: [Per-client notes](#per-client-notes). How the CLI finds tools and merges
files: [Provisioning in depth](#provisioning-in-depth).

### Global or project provisioning

**What it is.** `provision` can write the settings for your whole computer (**global**, the
default) or for one project only (**project**, with `--local` or `--dir <path>`).

| | Global (the default) | Project (`--local`, or `--dir <path>`) |
|---|---|---|
| Writes | each tool's configuration in your home folder | the tool's project configuration, inside the project, recorded in its `./.streamscopeai/` folder |
| Applies to | the tool, wherever you start it | this project only |
| Tools | every tool found | only tools that have a project configuration. A global-only tool (Codex, Continue, Crush, Goose, Qwen Code, Mistral Vibe, Open Code Review, FreeHand, Pi) is skipped, unless you name it: it is then written globally |
| Your key and git | if your home folder is a git repository, the files are added to its `.git/info/exclude` | the files are added to the project's `.gitignore` |
| `sync`, `status`, `forget`, `restore` | work on these tools from any folder | work on these tools when you are inside the project |
| `ssai run` | keeps the tool in the folder you start it in. Your home folder is refused | keeps the tool in the project, from any folder in it |
| Claude Code's MCP servers | given by `ssai run claude-code` at each start ([Claude Code's MCP servers](#claude-codes-mcp-servers)); no local MCP server | written into `./.mcp.json`, local MCP servers included |

- Choose a project provisioning for a project with its own setup.
- `ssai run` looks for the tool in the project's provisioning first, then in the global one. So a
  tool provisioned globally runs from any folder.
- Inside a project that has a `./.streamscopeai/` folder, `provision` uses the project by itself.
  `ssai provision --global` forces the home folder.
- Inside a project, `sync`, `status`, `forget` and `restore` work on the project's tools **and** on your
  global tools. You do not need to run them twice.
- Your home folder cannot be a project: `provision --local` is refused there. If an older `ssai` left a
  `.streamscopeai` folder in your home folder, the tools set up there still work, but `ssai` no
  longer updates them, and tells you so. Set them up again with `ssai provision --global`.

### Picking a variant

**What it is.** Some tools can speak more than one protocol to the gateway. A *variant* is one way of
writing the tool's configuration: for one protocol, or for MCP servers only.

Some tools speak both the OpenAI and the Anthropic protocol (OpenCode, Crush, Continue, Cline,
Aider, Open Code Review, FreeHand, Pi). The gateway chooses the variant for you. It looks at the
models the tool will use on the provider you picked: its default model and its plan model.

| Your provider | The variant you get |
|---|---|
| the default or the plan model is a Claude model | **Native Anthropic**: extended thinking and prompt caching work |
| other models | the variant that speaks the protocol of the default model |
| a BYOK provider | the variant that speaks that provider's own protocol. A key a vendor gives you for its own protocol works nowhere else |
| the tool has no variant for that protocol | **OpenAI-compatible** |

Every variant works with every model of a gateway provider: the gateway translates. `provision` says
which variant it wrote, which model decided, and how to choose another:

```console
  opencode: OpenCode (OpenAI-compatible) variant, the protocol of team-model — for another protocol, provision again with --template opencode=anthropic
```

Choose with `--template <tool>=<variant>`: `chat`, `responses`, `anthropic` or `gemini` for the
protocol; `mcp` for MCP servers only; `instructions` for setup notes; and `-oauth` at the end for
the variant whose MCP servers sign in with OAuth. Examples: `--template opencode=anthropic`,
`--template claude-code=anthropic-oauth`. A tool keeps its variant until you choose another
([Variants in depth](#variants-in-depth)).

### MCP servers

**What it is.** An MCP server gives an agent extra tools. The gateway can offer MCP servers to your
workspace. When a tool can use MCP (all tools except Aider, Zed and the curl/SDK examples),
`provision` offers the servers your workspace can use. The Quickstart page offers the same choice.

- **Choose** in the list, or with `--mcp <slug>` (you can repeat it), `--all-mcp` or `--no-mcp`.
  With `--yes` (or in CI) and none of these options, only the servers given to everyone are written.
- **A server given to everyone.** Your administrator can give a server to the whole workspace. `provision` writes it
  into each tool that can use MCP servers, asks nothing, and prints its name. To leave it out, choose your servers with one of the
  options above. The next `ssai sync` adds it again: to stop using it, turn it off in the tool.
- **On or off.** A server can be written *off*: the tool lists it, and you turn it on in the tool
  when you need it. After the list, `provision` asks which servers to write off. On the command line,
  `--mcp-disabled <slug>` selects a server and writes it off. If you later turn a server on or off
  in the tool, the next `sync` or `provision` keeps your choice. Where each tool keeps this, and
  what to know per tool: [MCP servers in depth](#mcp-servers-in-depth).
- **A server marked *connect first*** signs in with your own account (OAuth). It is written into your
  configuration, and it starts to work when you connect your account under **Portal → Sign-ins**
  ([section 8](#8-connect-your-accounts-to-mcp-servers)). You do not need to run anything again.
- **A server marked *search and call*** shares one connection with the other servers marked the same
  way. Your tool then shows one server with two tools, `search` and `call`
  ([Search and call](#search-and-call)). If it is also marked *can run code*, there is a third tool,
  `run_code` ([Run code](#run-code)).
- **A server the tool's setup cannot reach** is left out, with a warning that names the tool and the
  server. For example, an OAuth setup cannot reach a server that needs your tool's own
  `Authorization` header. A pass-through key reaches only a server that uses nothing but what your
  tool sends. The Quickstart page shows the same warnings.

**Local MCP servers** are servers your administrator gives your workspace to start on your own
computer. `provision` offers them with the command each one runs (`--local-mcp <slug>` selects one,
`--local-mcp-disabled <slug>` selects one written off). Before it writes one, it prints that command
and the environment variables you must fill in yourself. A server your administrator installs for
everyone is written without a question. Claude Code gets one only in a project.
Running again and removing: [Local MCP servers in depth](#local-mcp-servers-in-depth).

### Your key stays out of git

A tool configuration can hold your gateway key. So `provision` adds the `./.streamscopeai/` folder
and each tool file it writes to the project's `.gitignore`. A `git add .` never commits your key.

A file that git already tracks (for example, a team's committed `.claude/settings.json`) cannot be
ignored. The CLI then refuses to write your key, or the command that asks `ssai` for it, into the file,
and names it. Keep that file out of
git, or provision the tool in the other scope. Special cases:
[Keeping your key out of git](#keeping-your-key-out-of-git).

### Model slots and provider names

**What it is.** Some tools use more than one model: a main model, a fast model for small tasks, and
a planning model. The gateway gives each tool its **default**, **fast** and **plan** models. Each one
is the default model, unless your administrator sets another one for that tool
([Admin Guide § 2](ADMIN_GUIDE.md#2-providers--llm-gateway-page), *Client slots*).

| Tool | Default model | Fast model | Plan model |
|---|---|---|---|
| Claude Code | `ANTHROPIC_MODEL`, the `sonnet` model | the `haiku` model, background tasks | the `opus` model, the plan phase of `opusplan` |
| OpenCode | `model`; agents `build`, `general`, `summary`, `compaction` | agents `title`, `explore` | agent `plan` |
| Crush | `models.large` | `models.small` | — |
| Zed | your choice in the Agent Panel | commit messages, thread summaries | — |
| Aider | `model` | `weak-model` | — |
| Goose | `GOOSE_MODEL` | — | the `/plan` planner |

The other tools have one model setting. It gets the default model.

**Claude Code's window and output limit.** Claude Code uses one context window and one output limit
for its conversation. If it does not know a model, it supposes a window of 1 million tokens and asks
for 32,000 output tokens, and it says so when it starts:

```console
Claude Code doesn't recognize the model "team-model", so it assumes a context window of 1m tokens.
```

When the gateway knows the models, it writes their limits into Claude Code's settings: the smaller
window of the default and plan models, and, when that is below Claude Code's 32,000, an output limit
(the models' own, at most a quarter of that window). Every call then leaves room for the
conversation. Limits:

- The fast model is not counted. A fast model with a smaller window than the default model can
  still overflow its own window (Claude Code also runs sub-agents on it).
- A model your administrator shows to Claude Code with a larger window than its own gets neither
  setting.

**Provider names.** Tools that list providers by name (OpenCode, Crush, Codex) get the gateway under
a name made of your organization and the provider you chose: `streamscope_<org>_<provider>`, for
example `streamscope_acme_nvidia`. In OpenCode, a model is then `streamscope_acme_nvidia/<alias>`.
So settings for different organizations or providers never mix into one entry. (OpenCode merges your
home configuration into a project's. With one shared name, every request would use one key.)

## 5. Run an agent in the sandbox

**What it is.** An agent runs commands and changes files by itself. A mistake, or instructions
hidden in a file or a web page it reads, can make it do harm. `ssai run <tool>` starts a provisioned
tool inside a **sandbox**. In the sandbox the agent can change only the project, and it can reach
only the gateway and the destinations your team allows. Run it from the project folder:

```sh
ssai run claude-code
ssai run claude-code -- -p "summarise this repo"   # the tool's own options go after --
ssai run opencode --ui                                # OpenCode's web UI, in the browser
```

The tool starts as usual, in the current folder. If tools in this project were provisioned from more
than one gateway, `run` uses the gateway of this tool, and asks you to choose with `--host` when
there are several.

**A web UI instead of the terminal.** OpenCode also has a web UI. With `--ui`, `run` starts OpenCode
in the sandbox and opens its web UI in your browser. The agent stays in the sandbox, as in the
terminal. To stop it, press Ctrl+C in the terminal where you started it
([OpenCode's web UI in the sandbox](#opencodes-web-ui-in-the-sandbox)).

**Open what the agent serves.** The agent often starts a server: a development server, or a preview
of the app it builds. Open it in your browser at `http://127.0.0.1:<port>`. Name the port when you
start the run, so `run` can make it reachable where it must:

```sh
ssai run --forward 5173 claude-code        # several ports: --forward 5173,8000
```

`run` prints the address to open. A project can list its ports in its `sandbox.json` instead
([Servers the agent starts](#servers-the-agent-starts)).

There are two kinds of sandbox:

- **The native sandbox** — the default (`--sandbox auto`, or `--sandbox native`), on Linux and WSL2,
  macOS, Windows and FreeBSD. The tool runs on your computer, and the operating system keeps it
  inside the limits. **Start here.**
- **The container sandbox** — Linux only. The tool runs in a container made from your project's
  image. A run uses it when you ask for it (`--sandbox docker`), or by itself for a project that
  names its image and already ran in it on this computer
  ([Which sandbox a run uses](#which-sandbox-a-run-uses)). Use it for a project whose tools are in an
  image, or that needs its own Docker engine. It needs rootless Podman
  ([The container sandbox](#the-container-sandbox-linux)).

The sandbox is **fail-closed**: if the computer cannot apply it, `run` refuses to start the tool. It
never starts a tool without limits by accident. `--sandbox off` turns the sandbox off on purpose. A
tool your administrator disabled is refused. When your administrator requires the sandbox,
`--sandbox off` and `--sandbox learn` are refused too.

**Start your tools in a project folder.** The tool can read and change every file of the folder it
works in. So `ssai run` refuses your home folder, and any folder that contains it, such as `/home` or
`/`. It also refuses a folder that contains the files of `ssai` itself, such as `~/.config` on Linux: your
sign-in is there. This is the same on every system, and with `--sandbox off` too. No option changes it.

| What you ran | Why it is refused | What to do |
|---|---|---|
| `ssai run claude` in your home folder | the tool could read and change all your files | `cd` into your project's folder, then run it again |
| `ssai run claude` in `/` or `/home` | that folder contains your home folder | the same |
| `ssai run claude` in `~/.config` | the tool could read your sign-in, and change what you trust | start it in the folder you work on, such as `~/.config/nvim` |
| `ssai provision --local` in your home folder | every folder in it would then belong to that project | run it in your project's folder, or use `ssai provision --global` |

The `ssai network` commands about a run are refused there for the same reason, and so is `ssai sandbox
exec` for a container sandbox. On Windows, `ssai sandbox exec` still works there: it starts in the sandbox
account's own folder.

**Skills and local servers.** Before it starts your tool, `ssai run` looks at the skills and the local
MCP servers the tool would load. It names those that nobody in your organization approved, or
refuses to start with them if your administrator decided so
([Skills and local servers your workspace trusts](#skills-and-local-servers-your-workspace-trusts)).
If something you need is missing, [ask your administrator](#ask-your-administrator-for-access) from
the terminal. Your next `ssai run` tells you the answer.

**When your administrator asks for the sandbox**, always start your tools with `ssai run`. Each run
then gets its own short-lived key, and you have nothing to do for it. A tool you start directly may
be refused by the gateway ([A key for each run](#a-key-for-each-run)).

The sandbox protects against an agent's mistakes and against instructions injected into it. It is
not built to stop an agent that was made to break out.

### The sandboxes side by side

Every sandbox follows the same rules: the agent changes only the project, reaches the network only
through a **guard** that `ssai` starts for the run, and cannot read your credentials. How each
operating system does it differs:

| | Linux and WSL2 (native) | macOS (native) | Windows (native) | FreeBSD (native) | Container (Linux) |
|---|---|---|---|---|---|
| **How the agent is held** | kernel rules (Landlock, seccomp) | the system's Seatbelt | a separate local account, `ssai-sbx-…` | a jail for each run | a rootless Podman container |
| **Set up once** | nothing | nothing | `ssai sandbox setup` (administrator rights) | `sudo ssai sandbox setup` | install rootless Podman |
| **What the agent can change** | the project, the tool's own folders, package caches | the same | the project and the tool's configuration folder | the same as Linux | the project, and a home kept for each project |
| **The project's git hooks and `.git/config`** | **not** held: check them yourself | read-only | read-only | read-only | read-only |
| **Your SSH keys and other credentials** | not readable | not readable | not readable (other account) | not readable | not in the container |
| **Network: way out** | the guard only | the guard only | the guard only (firewall rule) | the guard only (the jail's own network) | the guard only |
| **Name lookups (DNS) inside the run** | no: only the guard looks up names | yes | yes | no: only the guard looks up names | yes |
| **Services that listen on this computer** | not reachable (only the guard) | not reachable (only the guard) | **reachable** ([details](#what-the-windows-sandbox-does-not-hold)) | not reachable (the jail has its own) | not reachable (the container has its own) |
| **Programs that use proxy settings** (curl, git over HTTPS, pip, npm, …) | work | work | work | work | work |
| **A server the agent starts** (a dev server), from your browser | at `127.0.0.1:<port>` | at `127.0.0.1:<port>` | at `127.0.0.1:<port>` | with `--forward <port>` | with `--forward <port>` |
| **`ssh` and other programs without proxy settings** | through `ssai __connect` | through `ssai __connect` | through `ssai __connect` | through `ssai __connect` | through `ssai __connect`; with `"docker": true`, nothing to do |
| **`--sandbox learn`** | yes | no | no | no | no |

How a program in the sandbox reaches the network, with examples for `curl`, `git` and `ssh`:
[How programs in the sandbox reach the network](#how-programs-in-the-sandbox-reach-the-network).

### What each platform needs

Check these before your first `ssai run`.

**Every platform**

- Provision the tool first, in the project or globally ([section 4](#global-or-project-provisioning)).
  `run` starts only a provisioned tool.
- A tool that runs on Node.js (the Continue CLI, Gemini CLI, Qwen Code) needs Node.js 22.21 or
  newer. An older Node.js does not send all its connections through the sandbox's way to the
  gateway.
- Your workspace decides what the agent can reach on the network. A registry, a git server or an API
  the agent needs must be allowed by your administrator ([Network sandboxing](#network-sandboxing)).

**Linux and WSL2**

- A Linux kernel 6.7 or newer, for the network limits.
- The run's temporary folder (under `~/.cache/streamscopeai/tmp`) must be on a disk that allows
  programs to run. On a `noexec` mount, set `STREAMSCOPE_TMPDIR` to a folder of your own elsewhere
  (not under `/tmp`).
- The native sandbox cannot keep the project's git hooks and configuration read-only. Check them
  before you run git outside the sandbox ([What the agent cannot change in git](#what-the-agent-cannot-change-in-git)).
- With Volta, a Node-based tool can write the npm configuration inside Volta's folder. Keep a
  registry token in nvm's or fnm's setup instead.
- `--sandbox learn` is available only here.

**macOS**

- Apple silicon. The sandbox is the system's built-in Seatbelt: nothing to install.

**Windows**

- **Set up once:** `ssai sandbox setup`, with administrator rights (one UAC prompt).
- **Sign in with your password** — at the desktop, with Remote Desktop, or with SSH and a password.
  In an SSH session signed in with a key, `run` cannot read the sandbox account's password.
- **Install programs for all users** (for example under `C:\Program Files`), not in your profile or
  your project folders. The agent runs as another account, which cannot use a program installed for
  you alone ([details](#what-the-sandbox-account-may-read)).
- **Keep projects in a private folder** such as `C:\Projects`, not at a drive's root, on a network
  share or in your profile folder ([The Windows sandbox](#the-windows-sandbox)).
- **What does not run:** OpenCode's desktop app, Mistral Vibe, a sign-in that a tool keeps in
  Windows Credential Manager, and `--sandbox learn`. Aider needs a git identity (or `--no-git`).

**FreeBSD**

- **Set up once per computer:** `sudo ssai sandbox setup`. Run it again when `run` asks, after an
  update.
- A kernel with `VIMAGE` (the `GENERIC` kernel has it).
- A tool published for Linux only needs FreeBSD 15.0 or newer and the Linux binary compatibility
  ([AI clients on FreeBSD](#ai-clients-on-freebsd)).
- `--sandbox learn` and the container sandbox are not available.

### Network sandboxing

**What it is.** In the sandbox, the agent has no direct way to the network. Every connection goes to
a **guard** that `ssai` starts for the run. The guard always lets the gateway through. It lets other
destinations through only when the run's **network profile** allows them. Your administrator sets
the workspace's profile, and can offer more profiles (**presets**).

```bash
ssai network list                         # the profiles you can choose; ★ marks the one a run uses
ssai network lists                        # the destination lists your administrator defines
ssai network check registry.npmjs.org     # would this destination pass? and why
ssai run --network corp-dev claude-code   # this run uses the corp-dev preset
```

`ssai network check` says what decides a destination:

```console
$ ssai network check example.com
example.com — the workspace network profile
  172.66.147.243: allowed by Internet
  104.20.23.154: allowed by Internet
```

When nothing allows the destination, the last line is the command that asks for it. That line is not
there when a request cannot help: a block refuses the destination, or the workspace's profile allows
it already and you checked another profile.

A profile allows and blocks **lists** — **Internet** (every public address), **GitHub**, **npm**,
your company's own — and single destinations. A block always wins over an allow.

**When a destination is refused,** the tool sees an error, and `run` names the destination when the
tool exits:

```console
$ ssai run --network gateway claude-code -- curl -sS https://example.com
curl: (56) CONNECT tunnel failed, response 403
! warning: the sandbox blocked network access to example.com:443 — use a network profile that allows it (`ssai network list`), or ask your administrator: ssai request network --last
```

Then choose a profile that allows it, or add it to a profile of your own. You can also ask your
administrator: `ssai request network --last` lets you choose among what your last run was refused
([Ask your administrator for access](#ask-your-administrator-for-access)).

**Your own profiles.** If your administrator allows it, you can keep profiles of your own in
`network.json` (`~/.config/streamscopeai/` on Linux and macOS, `%LOCALAPPDATA%\streamscopeai\config\`
on Windows). Each one can build on the workspace's profile, a preset or another of yours, or stand
alone:

```json
{ "https://ai.example.com": {
    "default": "dev",
    "profiles": { "dev": { "extends": "corp-dev", "allow": ["my-test-box.example.org"] } } } }
```

A project can also bring profiles for its team. Your runs use them after you approve them
(`ssai network trust`, or `ssai run --trust-network`). The full format, step by step, and the
project's profiles: [Network profiles in depth](#network-profiles-in-depth). How `curl`, `git`, `ssh`
and other programs reach an allowed destination:
[How programs in the sandbox reach the network](#how-programs-in-the-sandbox-reach-the-network).

### The native sandbox

While the tool runs:

- **Network** — only the gateway and what your administrator allows ([Network sandboxing](#network-sandboxing)).
- **Files** — the agent can change only the project. Your credentials are out of its reach: SSH keys,
  cloud tokens, GnuPG, npm, Yarn and pnpm registry tokens, the GitHub CLI's sign-in.
- **Your tools still work** — what you installed in your home folder (`~/.local/bin`, Rust, Go, Bun,
  Deno, nvm/fnm, pyenv, pipx, uv, …) can be read and run. So the agent can run `uv`, `cargo` or
  `npm` as usual. The full list: [The native sandbox in depth](#the-native-sandbox-in-depth).
- **A private temporary folder** — each run gets one under `~/.cache/streamscopeai/tmp`. It is
  deleted when the run ends.
- **Certificates and environment** — the gateway's certificate is available inside the sandbox. Add
  more with `--ca-file <path>`. Pass environment variables with `-e KEY=VALUE`.
- **ripgrep and fd for OpenCode and Pi** — OpenCode downloads ripgrep, and Pi downloads ripgrep and
  fd, from GitHub the first time they search. The network profile may not allow that. So `run` gives
  them ripgrep 15.1.0 and fd 10.5.2 (10.3.0 on an Intel Mac, the version Pi uses there). Each is
  downloaded once on your computer, checked against its published checksum, kept under
  `~/.cache/streamscopeai`, and placed last on the run's `PATH`: your own `rg` or `fd` is found
  first. If one cannot be downloaded, the run starts without it, says so, and tries again a day
  later. FreeBSD has no published build of either: run `pkg install ripgrep fd-find` there.

#### What the agent cannot change in git

The project's git hooks and configuration (`.git/hooks`, `.git/config`, …) and its `.streamscopeai/`
folder are read-only for the agent. So the agent cannot change hooks and settings that git runs
later, outside the sandbox, when you use git yourself.

- So git commands that write the repository's configuration fail in the sandbox: `git push -u` (after
  the push itself succeeds), a new branch that tracks a remote, `git remote add`, `git submodule add`,
  `git config`. Run those yourself.
- This holds on macOS, Windows, FreeBSD and in the container sandbox. **On Linux the native sandbox
  cannot hold them**, and `run` says so when it starts:

  ```console
  ! note: the tool can also change the project's git hooks and settings (.git/hooks, .git/config — in a linked worktree, its main repository's too) and .streamscopeai/; look at them before running git or ssai there outside the sandbox (`--sandbox docker` keeps them read-only)
  ```

  Check them before you run git or `ssai` outside the sandbox, or use `--sandbox docker`.
- `ssai` keeps its own record in the project (`.streamscopeai/manifest.json`): which gateway, workspace
  and addresses its tools use. It checks this record before it uses it:

  | What `ssai` finds | What it does | What to do |
  |---|---|---|
  | The record it wrote | uses it | nothing |
  | A record that something else changed | stops, and says so | Look at what ran in the project. Then run `ssai provision` again for your tools there |
  | A record that it did not write on this computer: an older `ssai` wrote it, or you moved or copied the project | stops, and says so | Run `ssai provision` again for your tools there. If the project has no tools of its own, delete the file |

What is held and what is not: [Git holds in depth](#git-holds-in-depth).

#### Settings that make a tool run commands

The agent can change the tool's own settings and the project's settings. So the sandbox cannot hold
the settings that make a tool run a command the next time it starts, in the sandbox or not: hooks
and the scripts in a hooks folder (`.claude/hooks`), the commands of MCP servers, plugins and
extensions, and the tool's permission to run commands without asking.

When a run ends, `run` names each such setting that the run changed:

- in the tool's settings in your home folder (`~/.claude/settings.json`, `~/.claude.json`,
  `~/.codex/config.toml`, …, and where your own `CLAUDE_CONFIG_DIR` or a similar variable points);
- in the project's settings (`.claude/settings.json`, `.mcp.json`, `opencode.json`, …) at the top of
  the project and in the folder the run started in.

Check them before you run the tool outside the sandbox.

- It names the setting, never its value. It says when a folder was too large to read completely.
- It reads the settings each tool documents for this. This is a best effort, not a hold. It also
  names a change another program made at the same time (a tool without the sandbox in another
  terminal).
- It does not see: a settings file in another folder of the project; a script that a hook names
  outside a hooks folder; a change made after the run ends by a program the agent left running in
  the background (on macOS, which leaves such a program running, and on Windows while another
  sandboxed run is still open). On Windows it also misses a script rewritten to its old length with
  its old time put back. Check those yourself.
- Every sandbox does this, Windows included. The container sandbox names only the project's
  settings, because its home is not yours.

#### Stopping a run

- Ctrl+C in the terminal goes directly to the tool, as without `ssai run`.
- With `--ui`, Ctrl+C in the terminal stops the tool's server. The page in your browser then stops
  answering: close it.
- From a script or another terminal, send SIGTERM to `ssai run`. It passes the signal to the tool
  and cleans up after it.
- On Linux, anything the agent left running in the background (a server it started, for example)
  is stopped when the tool exits (not with `--sandbox off`).

#### When a tool needs a folder the sandbox does not grant

Some tools keep their configuration or data in an unusual place, and fail in the sandbox. Run such a
tool once with `--sandbox learn` (Linux and WSL2). The tool's network stays limited to the gateway,
but its files are open while `ssai` watches which folders under your home it uses. Every later
`ssai run` allows those folders: the tool can change the ones it changed, and only read the ones it
only read. It prints exactly what it added. It never records your credentials,
the shared skills in `~/.agents`, or the folders of your other AI tools.

An `ssai` before 2026.12.82 made every folder that it learned writable. To correct such a list, delete
`~/.config/streamscopeai/sandbox-profile.json` and run the tool with `--sandbox learn` again.

### The Windows sandbox

**What it is.** On Windows the agent runs as a separate local account of yours,
`ssai-sbx-<six hex digits>`. It is a standard user, hidden from the sign-in screen. It reads nothing
in your profile except what a run gives it. A Windows Firewall rule blocks all its connections,
except to this computer, where the run's guard is.

**Set it up once:**

```powershell
ssai sandbox setup           # asks for administrator rights (one UAC prompt)
ssai sandbox setup --check   # checks the account, its firewall rule and the firewall; changes nothing
ssai sandbox uninstall       # removes the account, its profile and its firewall rule
```

Running `ssai sandbox setup` again repairs what is missing or changed. `run` refuses to start until
everything is in order, and names the command.

**Sign in with your password.** The account's password is protected with Windows data protection,
which needs a sign-in with your password. In an SSH session signed in with a key, `run` cannot read
it.

**Where projects live.** A project outside your profile must be in a folder that is private to you.
A folder made directly on a drive lets every account write in it. On the first run, `run` offers to
make the folder under the drive's root private (`C:\Projects` for `C:\Projects\team\app`), once for
every project in it. `--private-root` does it without asking. Keep only your project data in that
folder. `run` refuses a drive's root, a network share, your profile folder and every folder above
it.

**What a run grants.** The first run in a project gives the sandbox account access to that folder
and to the tool's configuration folder. The access stays between runs, so a run can also write
projects granted before:

```powershell
ssai sandbox status               # the projects granted (-v: every path each grant changed)
ssai sandbox revoke [<folder>]    # take back one project's access
ssai sandbox revoke --all         # take back every access
```

Good to know:

- Files the agent creates are given back to you when the run ends, so you stay their owner.
- The agent's commits carry your git identity (`user.name`, `user.email`), not the sandbox account's.
- Claude Code: provision it for the project. The sandbox account does not see the MCP servers in
  Claude Code's global settings.
- `cmd` looks for a program on the `PATH` only, not in the current folder first
  (`NoDefaultCurrentDirectoryInExePath` is set), so a file in the project cannot stand in for a
  program. Run a script of the project as `.\build.bat`.
- Node-based tools do not read the Windows certificate store. With a private certificate authority,
  run `setx NODE_EXTRA_CA_CERTS <root file>`.
- What a tool keeps in its own folders (OpenCode's sessions database, a log) is in the sandbox
  account's profile. `ssai run` gives your account access to that folder, so that it can check what
  the tool would load from there. `ssai sandbox exec -- <command>` runs one
  command the way `ssai run` starts a tool: as the sandbox account, in the current folder, with git
  trusting the project, and with your `PATH`. With `--client <tool>`, it also gets the folders a run
  of that tool gets by default (where the tool keeps its files: Codex's `CODEX_HOME`, Claude Code's
  `CLAUDE_CONFIG_DIR`, …; for Aider and Open Code Review that is `USERPROFILE` itself, then your
  profile). So a tool finds what its runs kept, its sessions of this project included.

  ```powershell
  ssai sandbox exec -- opencode session list
  ssai sandbox exec --client codex -- cmd /c dir %CODEX_HOME%\sessions
  ssai sandbox exec -- cmd /c dir %USERPROFILE%\.local\share\opencode
  ```

  - It reads no input, exits with the command's exit code, and grants nothing. Outside a project the
    account was granted (`ssai sandbox status` lists them), it starts in the account's profile and
    says so.
  - A sandboxed run that starts or ends at the same time stops it.
  - A built-in command of `cmd` (`dir`, `del`, `type`) runs through `cmd /c`. Another program is
    found on the run's `PATH` (yours) where you can see into its folders; otherwise give its full
    path. The output appears as the command writes it, as with a plain `cmd /c`.
  - Close the tool before you change its files.

Everything the account is given, how a folder is made private, and what the sandbox does not hold:
[The Windows sandbox in depth](#the-windows-sandbox-in-depth).

#### When the agent cannot open a file

A file copied in with its own access list (a backup restore, `robocopy /SEC`, an archive that keeps
access lists), or moved into the project after the grant, can be out of the sandbox account's reach.
`ssai sandbox doctor` finds such files in the current project, in a project you name, or in every
granted project with `--all`:

```
ssai sandbox doctor                 # report only; exits with 1 when it finds a problem
ssai sandbox doctor --fix           # repair what it found, after it lists it and asks
ssai sandbox doctor --fix --yes     # repair without asking (read the report first)
```

What it checks and changes: [`ssai sandbox doctor` in depth](#ssai-sandbox-doctor-in-depth).

### The FreeBSD sandbox

**What it is.** On FreeBSD, each `ssai run` puts the tool in its own **jail**. The jail is built when
the run starts and removed when it ends, or when `ssai` is killed. A service that runs as root builds
it:

```sh
sudo ssai sandbox setup           # installs the service, starts it now and at every boot
ssai sandbox setup --check        # only checks it
sudo ssai sandbox uninstall       # removes it
```

- After `ssai update`, a run may ask you to run `sudo ssai sandbox setup` again.
- The project must be yours, and not under a system folder (`/usr`, `/etc`, …). The folder that
  holds the home folders, such as `/usr/home`, is allowed.
- In the jail the tool runs as you, so the files it writes are yours.

What the jail shows: [The FreeBSD sandbox in depth](#the-freebsd-sandbox-in-depth).

## 6. Keep your setup current

**What it is.** Your administrator can change the models, MCP servers or rules of your workspace.
`ssai sync` brings your tools up to date with those changes.

- **`ssai status`** — every gateway you are logged in to or have provisioned tools from (one you are
  no longer logged in to is marked, with its files), what is provisioned in this project and globally, and whether someone edited
  a managed file since. For OpenCode it also reports a setting in your home configuration that would
  take it off the gateway.
- **`ssai sync`** — updates the tools of the project you are in, then your global tools. Outside a
  project, it updates your global tools only: run it once inside each project you provisioned. It does nothing when nothing changed on
  the gateway. Otherwise it rewrites the gateway's entries (templates, models, MCP servers), and
  makes a new key to replace a revoked one.
  - The project and your global tools can belong to different gateways: each is updated from its own. When one
    of the two holds tools of several gateways, run `ssai sync --host <gateway>` once for each gateway.
  - With `STREAMSCOPE_AK` or `STREAMSCOPE_GATEWAY_KEY` set, only the project's tools are updated in a
    project that has tools ([section 12](#12-ci-and-pipelines)).
  - Global tools set up with `STREAMSCOPE_GATEWAY_KEY` need that key: a sync in a project leaves them as they
    are and says so. Run `ssai sync` outside the project with the key set.
  - If another `ssai` command changes the same setup while a sync runs, the sync leaves that setup alone and
    asks you to run it again.
  - If the update fails in one place (the project or the global tools), the other one is still updated.
    The command names the one that failed, and ends with exit code 3.
  - `sync --watch` repeats it at an interval (every 5 minutes by default). A cron job or a systemd
    timer that runs `ssai sync --yes` works too.
  - `sync --client opencode` (you can repeat it) or `sync --skip claude-code` limits one run to some
    tools. It does not change what is managed. A tool the run leaves out gets its replacement key at
    its own next sync.
- **`ssai forget <tool>`** — stops managing a tool. Its configuration stays exactly as it is, for you
  to manage. Inside a project, the project's tool is forgotten first. If the same tool is also
  provisioned globally, `forget` tells you: run it again to forget that one. Its key keeps working until you revoke it on the **API keys** page.
- **`ssai update`** — updates the CLI from the gateway, with the checksum checked. `provision` says
  when a newer version is available, and `sync` says it once a day. So does `run`, after your tool
  exits, when nothing else checked that day.
  - When the gateway no longer supports your `ssai` (a release changed something the CLI needs),
    every command it would answer is refused with a line that names `ssai update`. In a terminal,
    `ssai` offers to update from a gateway you are signed in to, then runs your command again. In a
    script or a CI job it stops with exit code 4 and prints `ssai update` (with `--host <gateway>`
    when a plain `ssai update` would not reach that gateway, for example when you are signed in to
    several; for a gateway that is not on https, it prints the installer's command). It never
    replaces itself without you, unless your administrator makes `ssai` update itself (below).
    Updating is never refused. `ssai run` is the exception: it still starts your tool, with the
    sandbox access it last recorded (the gateway only, when it has none), and warns that the gateway
    refused it. Run `ssai update`.
  - When your administrator makes `ssai` update itself
    ([Admin Guide](ADMIN_GUIDE.md#9c-portal--clients-and-destinations--governance--portal--clients--destinations)),
    you see `Updating ssai v… → v…`, then `✓ ssai updated to v…`. This happens on a `provision`, on
    the first `sync` of the day, or after an `ssai run` ends when nothing else checked that day (the
    next run starts the new version). A refused command then updates and runs again without a
    question. Otherwise the line `! note: a newer ssai is available` tells you: nothing is installed
    until you run `ssai update`.
- **`ssai logout`** — takes back this computer's access at once. The keys already written into your
  tools keep working. Revoke them on the **API keys** page if needed.
- **`ssai licenses`** — the licence of the CLI and of the software it includes.

Every call `ssai` makes sends its version, its operating system and the computer's host name (its
first part). The gateway reads the version to refuse an `ssai` that it no longer supports.

### Undo a provisioning, and lost devices

Every `provision` and `sync` saves a copy of each file before it changes it. The five most recent
runs are kept:

```sh
ssai restore --list               # the runs you can go back to
ssai restore                      # undo the latest one (files it created are removed)
ssai restore --run <timestamp>    # undo a specific one
```

The current state is saved first, so you can undo a restore too. Inside a project, `restore`
lists the runs that changed the project's files and the runs that changed your global tools. One run
can change both: it is then undone in both. `restore --global` undoes only what a run changed in your
home folder. More:
[Restore in depth](#restore-in-depth).

**A lost device.** Two things on that computer still work: the CLI's session, which can make keys in
your workspaces, and the keys in its tools. End both, in this order:

1. **Ask an administrator to revoke the device** under **Clients → CLI sessions**. This ends the
   session and, unless they choose otherwise, the keys that the device made. Your other computers stay
   signed in.
2. **Revoke any other key that was on it.** On the **API keys** page, look for keys you copied there
   yourself, and for keys made before version 2026.12.43: these are not linked to a device. If you do
   not know which ones, revoke them all, then run `ssai provision` again on your other computers.

A session also ends after 30 days without use, but each use starts the 30 days again. Do not wait
for it to end.

### Command reference

Every command takes `--help`, and `-v` / `--verbose` (the details of each step, which you need only
to find a problem). When you are logged in to several gateways, `--host <origin>` chooses one (on
`provision`, `sync`, `status`, `forget`, `logout`, `update`, `run` and `sandbox prepare`).

`ssai` marks what it prints:

| Mark | Meaning |
|---|---|
| `✓` | something you asked for is done |
| `! warning:` | something it could not do as you asked |
| `! note:` | something you may want to act on |
| `✗ error:` | a failure |

| Command | What it does | Options you will use |
|---|---|---|
| `ssai login [<portal URL>]` | connects this computer to your account through the portal ([section 3](#3-log-in-from-the-terminal)) | `--device` (a code to approve from another device), `--no-browser` (print the address instead of opening it), `--device-name` (the name the approval page and the device list show; the host name by default) |
| `ssai provision` | writes your tools' configurations ([section 4](#4-provision-your-tools)) | `--local` / `--dir <path>` / `--global` (where), `--client <tool>` (which; you can repeat it), `--workspace` (which workspace's key; asked when you have several), `--provider` (which provider, for every tool or `<tool>=<provider>`), `--mode <tool>=byok` or `--byok` for all tools (your own provider key through a `vk-` key; `--mode <tool>=gateway` to go back for one tool), `--template <tool>=<variant>`, `--mcp` / `--all-mcp` / `--mcp-disabled` / `--no-mcp` / `--local-mcp` / `--local-mcp-disabled` / `--no-local-mcp`, `--key-name`, `--key-ttl`, `--dry-run` (show, write nothing), `--print` (the configurations to the terminal), `--yes`, `--verbose` (each tool's full setup notes) |
| `ssai sync` | updates the tools of this project and your global tools ([section 6](#6-keep-your-setup-current)) | `--watch` with `--interval` (5 minutes by default), `--client` / `--skip`, `--host` (one gateway only), `--key-ttl` for a replacement key, `--yes` |
| `ssai status` | what you are logged in to, what is provisioned here and globally, what was edited since | |
| `ssai run <tool>` | starts a provisioned tool in the sandbox, from a project folder ([section 5](#5-run-an-agent-in-the-sandbox)) | `--sandbox auto\|native\|docker\|learn\|off`, `--network <profile>`, `--trust-network`, `--ca-file`, `-e KEY=VALUE`, `--verbose` (each destination the network guard allows or blocks, as it happens), `--private-root` (Windows); the tool's own options after `--` |
| `ssai network list\|lists\|show\|check\|trust` | the sandbox's network profiles: which ones a run may use, the administrator's destination lists to reuse in your own, what one allows, the decision on one destination, approving the project's choice ([Network sandboxing](#network-sandboxing)) | `--host`; `show [<name>]`, `show --project`; `check <host[:port]> [--network <name>]`; `trust [<name>] [--digest <digest>]` |
| `ssai skills` · `add` · `remove` · `trust` | the skills your tools can load here and how each one stands; adding an approved one; trusting one yourself ([Skills and local servers](#skills-and-local-servers-your-workspace-trusts)) | `--host`; `trust --yes` |
| `ssai mcp` · `trust` | the same for local MCP servers | `--host`; `trust --yes` |
| `ssai access` | what you have in your workspace, what you do alone, what you ask for ([What you have, and what you ask for](#what-you-have-and-what-you-ask-for)) | `--host` |
| `ssai request` · `network` · `skill` · `mcp` · `model` · `server` · `client` · `network-profile` · `limit` · `key` · `withdraw` | your requests and their answers; asking for what your workspace does not give you ([Ask your administrator for access](#ask-your-administrator-for-access)) | `--reason`, `--yes`, `--host`; `network --last`, `network --profile <name>` |
| `ssai sandbox setup` · `revoke` · `uninstall` | the Windows sandbox account ([The Windows sandbox](#the-windows-sandbox)); on FreeBSD, the service that builds each run's jail, as root ([The FreeBSD sandbox](#the-freebsd-sandbox)) | `setup --check`, `revoke [<folder>]`, `revoke --all` |
| `ssai sandbox doctor` | checks what the sandbox needs on this computer and in a project, and repairs it ([When the agent cannot open a file](#when-the-agent-cannot-open-a-file)) | `[<folder>]`, `--all`, `--fix`, `--yes`, `--verbose` |
| `ssai sandbox prepare <tool>` · `status` · `prune` | the container sandbox's images; `prepare` also updates the tool to its latest release ([The container sandbox](#the-container-sandbox-linux)) | `prune --project [<folder>]`, `--home`, `--engine`, `--state`, `--client <tool>` |
| `ssai sandbox exec -- <command>` | runs one command the way the sandbox runs your tools, in the current folder, to look at or clean what they keep: as the Windows sandbox account ([The Windows sandbox](#the-windows-sandbox)), or in a tool's container sandbox ([What a tool keeps between runs](#what-a-tool-keeps-between-runs)) | `--client <tool>` (container sandbox: required; Windows: that tool's folders, as its run gets them), `--host` |
| `ssai forget <tool>` | stops managing a tool, and leaves its files as they are | |
| `ssai restore` | puts back the files a `provision` or a `sync` changed | `--list`, `--run <timestamp>`, `--global`, `--yes` |
| `ssai update` | updates `ssai` from the gateway | `--yes` |
| `ssai logout` | takes back this computer's sign-in; the keys written into your tools keep working | |
| `ssai licenses` | the licences of `ssai` and of what it includes | |

## 7. Home — your dashboard

**Home** (`/portal/home`) is the page you see after you sign in. Three buttons start the common tasks
(**New key**, **Set up a tool**, **Try an MCP server**). It shows your own activity in all your
workspaces: spend and requests today (UTC) and over the last 7 days (UTC days, today included), a bar
for each of those 7 days, and your 5 latest sessions. Next to them, only what applies to you:

- **To do** — one line for each thing that waits for you, with the way to fix it:
  - no key and no traffic yet (make a key);
  - a key that expires within 7 days, or expired in the last 7 days (a key made to live 7 days or
    less, such as the CLI's keys for one CI run, is not listed);
  - the MCP servers that wait for your sign-in or your values ([section 8](#8-connect-your-accounts-to-mcp-servers));
  - when you manage a workspace: the limits its members ask for;
  - the new answers to your access requests, in all your workspaces. The line goes away when you open
    **My access** ([Ask your administrator for access](#ask-your-administrator-for-access)).
- **My limits** — every limit that applies to you in the workspace chosen in the header: the
  organization, the workspace pool, your member limit and your keys' budgets. Each meter changes to
  the warning colour near its limit: at 80 %, or for a budget at the level your administrator chose. The pool's use (everyone's spend) shows only when the
  workspace shares usage or you manage it. The organization's use is never shown. With no limit set,
  there is no panel. What the limits are: [section 11](#your-workspace-and-its-limits).
- **Your team** — when you manage the header's workspace: its members, and its spend today and in
  the current 30-day period, against the workspace pool.

### The menu and the header

| Menu | Page | Section |
|---|---|---|
| — | **Home** | [7](#7-home--your-dashboard) |
| Activity | **Sessions**, **Requests** | [10](#10-review-your-activity) |
| Set up | **My access** | [What you have, and what you ask for](#what-you-have-and-what-you-ask-for), and [your requests](#ask-your-administrator-for-access) |
| Set up | **Quickstart** | [2](#2-install-the-ssai-cli) to [4](#4-provision-your-tools) (CLI), [9](#the-web-wizard) (Web wizard) |
| Set up | **Sign-ins**, **Try a server** | [8](#8-connect-your-accounts-to-mcp-servers) |
| Set up | **API keys** | [9](#api-keys) |
| Team | **Members & limits** | [11](#11-run-your-team-workspace-managers) |

- The menu shows only what applies to you. **Members & limits** is shown only to a workspace's
  managers. **Sessions** or **Requests** is not shown when your administrator hides that page for
  your team. **API keys** is not shown when your workspaces have no personal keys and you hold none.
- Every page has its own address, so you can bookmark any of them.
- The button with the product's logo at the top of the menu makes the menu smaller (icons only).
  At the bottom of the full menu are the portal's version, a link to its **source code** and its
  licence (**AGPL-3.0**).
- The small moon, sun or screen icon at the bottom of the menu changes the **theme**: dark, light, or
  the one of your device. Press it to go to the next one. This browser remembers your choice.

The header contains, from left to right:

- **the workspace picker** — shown when you belong to several workspaces. It sets the workspace the
  portal works in: keys, Quickstart, the team page and the **Me / Team** switch on the activity
  pages;
- **Refresh** — the portal does not refresh by itself. Reload the page's figures with this button or
  the **R** key;
- **the language** — English or French, remembered in this browser;
- **your name and organization**, then **Sign out**, which ends your session in this organization
  only.

## 8. Connect your accounts to MCP servers

**What it is.** Some MCP servers act with *your* account on another service (for example GitHub).
Before an agent can use such a server, you connect your account once. **Sign-ins**
(`/portal/mcp/connections`) is where you do this.

- **Each server shows its state** — *Connected*, *Needs your values*, *Needs sign-in* or *Sign-in
  expired* — and one button for the next step (**Enter values**, **Sign in** or **Reconnect**). A
  server that needs both lists the two steps in order. **Edit settings** and **Disconnect** are in the
  menu of the server.
- **An OAuth server** (for example GitHub) sends you to the provider to approve. The gateway then
  keeps and renews a token that is yours alone, so your agent acts as you on that service.
- **A server that asks for your values** (a personal access token, for example) opens a form with
  only your fields. Secret values are never shown again (the form only says that they are set).
  Values your administrator set are not shown, and you cannot change them.
- **Changes work within seconds.** You connect once. The page shows what you connected and the
  permissions given. **Disconnect** also deletes the values you entered.
- **Only your own keys use your accounts.** A key that a manager or an administrator made for you
  does not, because they saw it first. Make a key yourself ([section 9](#9-keys-and-tools-set-up-without-the-cli))
  and use that one with these servers.
- **Finish the sign-in in the browser where you started it**, signed in to the portal as yourself.
  The portal refuses a sign-in that another person started.

While a server waits for you, Home's **To do** card and the Quickstart page's banner link here. An
agent that calls that server gets this page's address in the answer.

**Try a server** (`/portal/mcp/test`) tests a server before you point an agent at it. It runs
`initialize`, `tools/list`, `resources/list` and `prompts/get` on each service behind it, and shows
the combined list of tools, with the headers the gateway would send.

- A server that needs a value your tool sends is reported as needing it.
- For an OAuth server or a server with your own values, connect your account first.
- An expired token is reported, with a link to reconnect. (Your agent's calls still work: the gateway
  renews the token by itself.)

### When an MCP client asks for access

Some MCP clients sign in to the gateway by themselves, instead of using a key in their configuration.
When you first connect such a client to one of your workspace's MCP servers, it opens the portal on
**Authorize MCP client**. The page names the client, the server, what the access allows (from
listing tools up to full access to the server) and the address it sends you back to. **Approve**
gives the client an access token for that server only. **Deny** gives nothing. To take back an
approved client's access, ask your administrator.

## 9. Keys, and tools set up without the CLI

### API keys

**API keys** (`/portal/keys`) lists your own keys in the workspace chosen in the header. For each key
it shows its status — **Active**, the days left when it expires within 7 days, **Expired** or
**Revoked** — and, for each key in use, its requests, tokens, spend and last use: today, over the
last 7 days or over the last 30 (UTC days, today included).

**+ New key** asks for:

- a **name** (required) and the **workspace**. The key belongs to that workspace and reaches every
  provider and MCP server it allows;
- the **key type** — **Standard (`sk-`)**, or **BYOK (`vk-`)**, for which your tool sends its own
  provider key through the `/fwd/{key}/` address. A BYOK key can be tied to a **BYOK provider**, so
  models the gateway does not configure go to that provider with your own key. Leave it on **None**
  for a key used only with MCP servers;
- an **expiry** — never, 30 days, 90 days, a year, or a date you choose.

**A workspace can have no personal keys.** In a new organization this is the normal case. You then make none: `ssai` obtains the keys that your tools
need, and the page says so. The keys you made before stay in the list until they are revoked. For a
pipeline or another program, [ask for a key](#ask-your-administrator-for-access).

The key is then shown once, with an example of how to use it. **Revoke**, in the menu of the key, ends
it, and you cannot undo it. Only a manager or an administrator can set a budget on a key, never on a key you make
yourself.

### The Web wizard

**Quickstart** opens on **Set up via CLI** (sections 2 to 4; under its run step, **How the sandbox
works — modes and options** opens a short reference). The **Web wizard** tab is the copy-and-paste
alternative. It makes a key, so it is not offered in a workspace with no personal keys:

1. Choose your tool: Claude Code, opencode, Cursor, Cline, Claude Desktop, Continue, Aider, Gemini
   CLI, Codex, Mistral Vibe, Qwen Code, Goose, Zed, Open Code Review, FreeHand, Pi, or generic
   curl/SDK.
2. The wizard makes a key for the chosen provider and shows a configuration to copy, with the right
   address, model name and options.

Good to know:

- The wizard works in the workspace chosen in the portal header. It starts again when that changes
  (a configuration already on screen stays, with a notice, until you start again).
- A tool that speaks several protocols gets the variant that fits the models of the provider you
  choose, for example **Native Anthropic** for Claude models ([Picking a variant](#picking-a-variant)).
- A tool that reads its key from a second file (a secrets file, an environment file) gets that file
  too, with the key filled in.
- Claude Code's MCP servers come as commands (`claude mcp add-json --scope user …`, in a
  POSIX shell; on Windows, Git Bash). Run them once if you start `claude` yourself: with
  `ssai run claude-code` you do not need them ([Claude Code's MCP servers](#claude-codes-mcp-servers)).
  With a gateway key they contain no key: each server reads it
  from `STREAMSCOPE_MCP_KEY`, which the settings file sets. A BYOK server's address contains its key.
- When a tool reads its key only from a shell variable, the wizard shows the key itself.
- Each MCP server you select can be set **On** or **Off**. An Off server is written so that the tool
  lists it, and you turn it on in the tool ([MCP servers in depth](#mcp-servers-in-depth) says where
  each tool keeps this). A tool with no such setting gets it On, and the wizard says so. Claude Code
  has no such setting outside a project: an Off server is left out of its configuration.

**This page is the only time you can read the key**: the gateway keeps only a hash of it.

### Configure a client by hand

These are the smallest settings for common tools. Use them for a tool the CLI and the wizard do not
cover, or for your own program. Replace `<proxy-host>` with your gateway's address and the key with
yours.

**Any OpenAI-compatible tool** (Continue, Cursor, Aider, any OpenAI client):

```bash
export OPENAI_BASE_URL=https://<proxy-host>/v1
export OPENAI_API_KEY=sk-<your-streamscope-key>
```

Try it with `curl`:

```console
$ curl -s https://<proxy-host>/v1/chat/completions \
    -H "Authorization: Bearer sk-<your-streamscope-key>" -H 'content-type: application/json' \
    -d '{"model":"team-model","messages":[{"role":"user","content":"Say hello"}]}'
{"choices":[{"finish_reason":"stop","index":0,"message":{"content":"Hello! …","role":"assistant"}}], …}
```

`GET /v1/models` lists the models your key can use.

**Claude Code** — speaks Anthropic Messages. Streamscope translates to any provider:

```bash
export ANTHROPIC_BASE_URL=https://<proxy-host>
export ANTHROPIC_API_KEY=sk-<your-streamscope-key>
```

Your administrator maps the model names Claude Code asks for (`claude-opus-4-8`,
`claude-sonnet-4-6`, …) to the models your organization offers.

**opencode** — OpenAI Chat Completions:

```bash
export OPENAI_BASE_URL=https://<proxy-host>/v1
export STREAMSCOPE_API_KEY=sk-<your-streamscope-key>
```

**Gemini CLI** — the Gemini API:

```bash
export GEMINI_API_KEY=sk-<your-streamscope-key>
export GOOGLE_GEMINI_BASE_URL=https://<proxy-host>
```

On the Gemini addresses, a key works in a header or in the address (`?key=<your-key>`, as Google's
own examples write it). So a `curl` command copied from Google's documentation works with only the
host changed. The OpenAI and Anthropic addresses take a key only in a header. Use a header when you
can: anything that logs a request line logs the whole address, with the key.

**MCP clients** — point an MCP client at your organization's server:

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

For BYOK, use `https://<proxy-host>/fwd/<vk-…>/mcp/<slug>`. MCP clients that support it can also
sign in with OAuth 2.1 ([When an MCP client asks for access](#when-an-mcp-client-asks-for-access)).

When a request is refused, your tool gets the refusal in its own API's error format. What the
message says: the Admin Guide's
[What a client sees when a request is refused](ADMIN_GUIDE.md#what-a-client-sees-when-a-request-is-refused).

## 10. Review your activity

**What it is.** The gateway records every request your tools make. **Sessions**
(`/portal/sessions`) shows them as conversations. **Requests** (`/portal/audit`) lists each request.
They show the same filters and details as the admin console's Sessions and Audit pages (except the
console's filter **Found by**), for your own traffic. With **Team** on a workspace that shares activity,
they show that workspace's traffic, with a teammate filter. The default period is the last 7 days.
Click a request to read it beside the list; **Open the page** shows it on its own page. **Filters** holds the filters that are not on the first line.

Your administrator can hide conversations (the Sessions page and the content of every request), or
the Requests page, for a team. With conversations hidden, Requests lists each request's model,
tokens, cost and status, and you cannot open a request.

- **Requests** lists every kind of request: model calls, questions to a decision model, MCP tool calls, agent (A2A) calls, and web
  searches and fetches. Click one to open its page, with its full content. The MCP server, service and agent
  filters offer only what your workspaces can use.
  - **Badges** lists the requests with or without a badge. Click a badge once for the requests **with** it, twice for
    those **without** it, and a third time to stop. With several badges, a request needs at least one of those you
    asked for, and none of those you excluded. The list explains each badge.
    It works with conversations hidden too: a badge says that something happened, never what.
  - **Sort** orders one kind by latency, and model calls by cost or tokens, largest first, over a
    period of 31 days at most.
- **One word says that something needs a look.** A request or a session has the badge **Major** or **Minor** when the
  gateway found something in it, such as an attack hidden in a web page, and only recorded it. **Blocked** means that it
  was stopped. Open the session or the request: **What was found** says what it was, and leads you to the place. The
  filter **Found** lists them. **Not blocked** there means: found, but let through.
- **Sessions** also shows each session's other badges (click one to filter by it). It filters and
  sorts as the console does: with or without a badge, and by the most turns, cost or tokens.
- **A request without an answer is in the session too.** When a budget or a limit refuses your request, or
  no provider answers, the session shows it at the place where it happened, with the reason and the
  message. The same refusal several times in a row is one line with a count. **Requests**, at the top of the
  session, lists every request of that session (this link is not there when your administrator hides
  the Requests page).
- **A run of `ssai run` with several conversations is one row** of Sessions, for example
  `Claude Code run · 3 conversations`, with their total cost. Click it to see them, then **View the
  run's requests** to see everything the run sent (this link is not there when your administrator hides
  the Requests page). A conversation from a run has the tag **Sandboxed**. The gateway knows your runs
  only when your workspace asks for the sandbox. To list what you sent without one, open
  **Requests**, then **Badges**, and click **Sandbox** twice: the list shows the requests without it.
- **Explore activity**, from the compass at the end of the row of a session or a request, shows that session and its sub-agents: the tools,
  models and servers, joined in a graph, with a timeline. Click **Wider** to see what else you did around it, and **Narrower** to
  come back. For example, open it from a failed request to see what came just before. Click an item to select it, drag on the timeline to
  pick a time range, and read the selected requests below. Red is a request that failed for good, not
  one that was served on a retry. The period at the top is the time that the page has read. Opened from a request, it is the 15 minutes before and after it.
  A session can go on outside this period. One page shows 24 hours and 500 requests
  at most, and says when there were more. In a workspace that shares activity, it also opens from a
  teammate's session or request. The button is not there when your administrator hides this page,
  conversations or the Requests page.
- **A session** opens in the same conversation viewer as the console, with its linked parent and
  child sessions, the web calls a turn made, and the before-and-after view of a changed message.
- Every field the console shows is shown, including the provider server and address that answered a
  model call.
- **What experts and administrators found** also raises the level of a session, where its workspace's profile shows it
  (**Show expert alerts**, on by default). Open the session: **What was found** says which
  expert found something and what it wrote. For a session of a teammate, you see only the level. You do not see the name or the note of an administrator. In other workspaces, you do not see
  this level, and the filters do not use it. What the guardrail and the tool rules found, and what was blocked, is always shown. A question that your organization asks about
  your texts, and that only records, follows the same choice as the experts. The issues across sessions that an
  expert finds are shown only in the console, because they name other people's sessions.
- The list is the console's tree: a sub-agent opens under its parent. Only a parent you may see
  groups its children; another member's session never does.
- **Export** on a session's page downloads it as one JSON file, `session-<id>-<level>.json`: the
  session's details and its conversation as the page shows it, then the sub-agent and continuation
  sessions linked to it that you can open yourself. The button is there only when your administrator
  allows exports for every workspace you belong to, and never while conversations are hidden. Choose
  a level (**Redacted** is selected first):
  - **Full** — everything the page shows you. It never includes the raw form of each call, which only
    the console's administrators can export.
  - **Redacted** — the conversation, with people, workspaces and keys named `<USER_1>`,
    `<WORKSPACE_1>`, `<KEY_1>`, and tokens and keys found in the text replaced by markers such as
    `<CREDENTIAL_1>`. Personal data in the text (names, addresses, numbers you or the model wrote) is
    kept: the file is not anonymous, so read it before you share it. The same value has the same
    marker everywhere in one file. A new export numbers them again.
  - **Metadata** — no content at all: what happened, when, with which model, how many tokens, what
    it cost and how it ended.

  Images, audio and binary documents are never in the file, only their fingerprint and size (a text
  document is kept like a message). A session too large for the level you chose (over 16 MiB with
  its linked sessions) is refused: **Metadata** may still fit. Each export is recorded in your
  organization's portal audit, with its level. Your administrator decides who may export
  ([Admin Guide § 9c](ADMIN_GUIDE.md#9c-portal--clients-and-destinations--governance--portal--clients--destinations),
  **Allow session export**).

## 11. Run your team (workspace managers)

### Your workspace and its limits

A **workspace** is your team's unit of access, budget and keys inside your organization. Every key
belongs to exactly one workspace, and reaches what that workspace allows. Your administrator decides,
for each workspace:

- **What its keys reach** — the model providers, the MCP servers and the A2A agents it is given, each
  separately: a workspace can reach models and no MCP server. A change reaches every existing key
  within seconds. When a provider is taken away, your key is not revoked; it just stops reaching that
  provider.
- **Its limits** — see below.
- **Whether members see each other's activity** — off by default: you see only your own sessions and
  requests. A workspace that shares shows a **Me / Team** switch on the activity pages. Every member
  then sees the full text of the others' requests and answers there. They see what was sent through
  that workspace only: if you continue a conversation with a key of another workspace, those requests are
  left out for them. But most tools send the whole conversation again with each request. So if you then go back to the
  shared workspace, it receives the earlier text too. For private work, start a new conversation. You always see all of
  your own.
- **What your tools may do** — its tool rules, the tools the portal and the CLI offer, and what the
  sandbox may reach ([Network sandboxing](#network-sandboxing)).

**Limits.** Four limits can apply to each request. The lowest one wins:

| Limit | Set by | Applies to |
|---|---|---|
| organization | an administrator | everyone in the organization |
| workspace **pool** | an administrator | all members of the workspace together |
| **member** limit | an administrator (the workspace's default), or a manager (an exception for you) | you, in that workspace |
| **key** budget | a manager or an administrator | one key |

Rates are counted separately for models, MCP and A2A. Budgets count over the UTC day or a 30-day
period. A refused request names the limit that refused it (`bucket`: `organisation`, `workspace`,
`member` or `key`). Home's **My limits** shows each limit with what you used
([section 7](#7-home--your-dashboard)).

When you reach a rate limit, your requests are refused until the next minute. Your administrator can let
the workspace use spare capacity instead: your meter then says *extra requests use spare capacity*. Your
extra requests are answered when the model is free, after everyone who is within their limit, and refused
when it is not. Budgets always refuse.

You can belong to several workspaces. Each one has its own limits and usage for you. The portal
header's workspace picker sets the one you work in. When an administrator removes you from a
workspace, your keys in it are revoked. They stay listed as revoked, so past requests still name
them.

**Who to ask:**

- **open My access first** — it shows what you have in the workspace. **Ask for access** is for the
  rest: a model, an MCP server, an AI client, a destination, another limit, a key for a program
  ([What you have, and what you ask for](#what-you-have-and-what-you-ask-for));
- **your manager** — a key with a budget. A manager can also answer a request for another limit;
- **your administrator** — to join a workspace, the pool or the member default, or to become a
  manager.

### What a manager is

A **manager** is a workspace member with team controls. A manager is still an end user, never an
administrator, and never uses the admin console: everything happens in the **Portal**. The role lets
a team lead give and take back keys for the team, without an administrator for each key.

**How someone becomes a manager.** An administrator sets it on the **Governance → Workspaces** page
([Admin Guide § 3](ADMIN_GUIDE.md#3-workspaces--governance--workspaces-page)): they add the person to
the workspace and change the role from *member* to *manager*. The change works at the manager's next
portal sign-in. Managers cannot make themselves or others managers.

**What a manager can do** (more than a member), in that workspace only:

- **Make keys for any member** — on **Portal → Members & limits** (`/portal/team`), make an
  `sk-`/`vk-` key for another member, with an optional **budget on the key** (a daily or monthly
  limit, which either blocks or only alerts). The key is shown once, and the member can use it at
  once. Members who make their own keys cannot set a budget on them. A key you make for someone does
  not use the accounts they connected under **Sign-ins**: for those servers, they make a key
  themselves.
- **Revoke any member's key** — for example when someone leaves the team or a key may have leaked.
- **See the members and their usage** — who is in the workspace, how much each member spent against
  the workspace budget, and every limit that applies to each member.
- **Give one member an exception** — raise or lower a member's limit (requests, tokens, daily or
  monthly budget), field by field, inside the pool and the member default your administrator set. A
  manager cannot change a **manager's** exception (their own or another manager's). A value above the
  workspace pool changes nothing: the pool still applies.
- **Answer the limits that members ask for** — on **Members & limits**, under **Limits asked for**, with
  what the member has now. You cannot give more than the workspace pool: decline, or let your
  administrator answer. You cannot answer your own request, or another manager's.
- **Run service accounts** for the workspace (below).

**What a manager cannot do:**

- **Change who is in the workspace.** Adding or removing people, and giving or taking back the
  manager role, stays with the administrator.
- **Change what the workspace can reach.** The allowed providers and MCP servers, the workspace pool,
  the default member limit and the tool rules are set by the administrator. A manager works *inside*
  them.
- **See or manage other workspaces.** A manager's reach is exactly the workspaces where they have the
  role: never the whole organization, never the admin console.

Any member can make and revoke **their own** keys in any workspace they belong to (**Portal → API
keys**), use the **Quickstart**, and connect MCP servers that need their own account under **Portal →
Sign-ins**.

> Limits always win. Every key a manager makes spends against the same workspace and member limits
> the administrator set. More keys never raise a limit.

### Service accounts

**What it is.** A program (a CI job, a script) cannot sign in with a browser. A *service
account* gives it a key of its own, so you do not use your personal sign-in.

On **Members & limits**, under **Service accounts**, a manager creates a service account and makes
`ak-…` keys for it.

- Such a key calls the **portal API for that one workspace only**, with the manager's rights there
  (manage members' keys, see the workspace's usage) and nothing else. It cannot make another `ak-…`
  key: only a person can. Used for another workspace, it
  is refused.
- A gateway key (`sk-…`) made with an `ak-…` key must end within **24 hours**. The account has the same
  limit as each member of the workspace.
- The key is shown once. Keys can have an expiry and can be revoked. Removing a service account
  revokes its keys in that workspace.
- The keys keep working when the manager who made them leaves. The list then says so: make a new key, give it to the
  job, and revoke the old one.
- The gateway chooses the account's address. You choose its name.
- Each action is recorded in the portal audit log, with the service account and the key.
  Administrators can manage these accounts too, on the Service accounts page.

## 12. CI and pipelines

**What it is.** In CI (continuous integration) a job runs without a person, so it cannot open a
browser to log in. Instead it uses a **workspace automation key** (`ak-…`, made by a workspace
manager on the **Members & limits** page). Two environment variables make `provision` work without
any question:

```bash
export STREAMSCOPE_URL=https://<portal-host>/portal/t/<org>
export STREAMSCOPE_AK=ak-…                     # the workspace automation key
ssai provision --client opencode               # for example, write an OpenCode configuration on a new runner
```

In this mode:

- nothing is stored on the runner except the tool configurations written;
- the workspace is the automation key's, and no question is asked;
- each run makes a **short-lived** gateway key (2 hours by default; change it with `--key-ttl 30m` or
  `--key-ttl 8h`, 24 hours at most). The key stops working when it expires, and is removed with the audit data at the
  end of the retention period;
- `STREAMSCOPE_GATEWAY_KEY=sk-…` makes no key: the key you give is written into the configurations
  as it is (for a pipeline that manages one long-lived key itself). Inside a project it is the key of
  the project's tools.

In a job, or with `STREAMSCOPE_GATEWAY_KEY` set, `ssai sync` inside a project that has tools updates that
project's tools only. Your global tools keep their keys and their settings, and the command says so. To
update them with the same key, run `ssai sync` outside the project. A local MCP server that your
administrator took back is still removed from every tool.

`--key-ttl` also works in a terminal, for a personal key that should expire.

**A runner that keeps its project folder between jobs.** A later command without `STREAMSCOPE_AK` can stop
because `ssai` did not write the project's record on this computer
([what `ssai` checks](#what-the-agent-cannot-change-in-git)). Delete `.streamscopeai/manifest.json` in the
project, then let the job run `ssai provision` again.

## 13. Troubleshooting

| What you see | What to do |
|---|---|
| *You are not a member of any workspace yet* | ask an administrator to add you to a workspace (or your SSO groups do it) |
| a request to a model is refused | your key's workspace may not have that model's provider: ask your administrator |
| an MCP server answers with the **Sign-ins** page's address | connect your account there ([section 8](#8-connect-your-accounts-to-mcp-servers)) |
| a tool answers *This tool call was not made: its arguments hold a payment card, bank account or national identity number* | your organization does not send these numbers to tools, and the server got nothing. Ask your agent to do the task without the number. If the tool needs it, ask your administrator |
| *this ssai (v…) is older than the oldest this gateway supports* (exit code 4 in scripts) | run `ssai update` (with `--host <portal URL>` when you are signed in to several gateways); in a terminal, `ssai` offers it |
| `ssai run` refuses to start the tool | the computer cannot apply the sandbox, and `run` never starts a tool without it; `--sandbox off` and `--sandbox learn` are refused when your administrator requires the sandbox ([section 5](#5-run-an-agent-in-the-sandbox)) |
| *… is your home folder, so it cannot be a project* | `cd` into your project's folder and run the command again ([section 5](#5-run-an-agent-in-the-sandbox)) |
| *not everything was synced* (exit code 3) | `ssai sync` updated one place and failed in the other: read the error line above it, then run `ssai sync` again |
| *this workspace only accepts requests from a sandboxed run* (403) | start the tool with `ssai run`; if you did, run `ssai sync` once and start it again ([A key for each run](#a-key-for-each-run)) |
| a tool in a long `ssai run` starts to answer 401 | the key of the run ended: stop the tool and run `ssai run` again ([A key for each run](#a-key-for-each-run)) |
| *this run has no key of its own* | `ssai` could not get the run's key and started the tool with your normal one; the message says why |
| `ssai run` stops on a `noexec` mount | set `STREAMSCOPE_TMPDIR` to a folder of your own on a disk that allows programs to run |
| `! warning: the sandbox blocked network access to …` | run `ssai network check <host:port>` to see why; choose a profile that allows it, add it to one of yours, or ask your administrator with `ssai request network --last` ([Network sandboxing](#network-sandboxing)) |
| in the sandbox, `ssh` says *Could not resolve hostname* or cannot connect | `ssh` does not use proxy settings: [SSH from a sandboxed run](#ssh-from-a-sandboxed-run) |
| `curl: (56) CONNECT tunnel failed, response 403` in the sandbox | the network profile refuses that destination (see the line above) |
| a tool fails in the sandbox with "permission denied" on a folder | `ssai run --sandbox learn <tool>` once (Linux and WSL2) |
| the Windows sandbox agent cannot open a file | `ssai sandbox doctor`, then `--fix` ([When the agent cannot open a file](#when-the-agent-cannot-open-a-file)) |
| the installer does not trust the gateway's certificate | [A gateway with a private certificate](#a-gateway-with-a-private-certificate) |
| on Windows, `ssai` stops trusting a gateway that worked before | the gateway's certificate may come from an authority with a P-256 key: [A P-256 certificate authority on Windows](#a-p-256-certificate-authority-on-windows) |
| a container sandbox run fails | [Container sandbox troubleshooting](#container-sandbox-troubleshooting) |
| a lost or stolen computer | an administrator revokes that one device with its keys, and you revoke any other key it used: [Undo a provisioning, and lost devices](#undo-a-provisioning-and-lost-devices) |

## Advanced topics

You need these topics only in special setups. Nothing here is needed for the steps above. Each topic
starts with **The idea** (what it is and why it exists) and an **Example**, then gives the details.

### How programs in the sandbox reach the network

**The idea.** In every sandbox, the agent — and every program it starts (`curl`, `git`, `npm`,
`ssh`, a test suite, …) — has no direct way to the network. The only way out is the run's **guard**,
a small proxy that `ssai` starts for the run. The guard lets the gateway through, lets through what
the run's network profile allows ([Network profiles in depth](#network-profiles-in-depth)), and
refuses everything else. A program reaches the guard in one of three ways:

| How | Which programs | What you do |
|---|---|---|
| **Proxy settings.** `ssai run` sets `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` (also in lower case) to the guard, `NO_PROXY` to this computer's own addresses, `NODE_USE_ENV_PROXY=1` for Node.js, and the proxy options of Java in `JAVA_TOOL_OPTIONS` (added to your own). | Most tools: `curl`, `wget`, git over HTTPS, pip, uv, npm, cargo, go, apt, Java and Node.js programs | nothing |
| **`ssai __connect <host> <port>`.** A command that opens one connection through the guard and passes it on its input and output. It works only inside `ssai run`. | Programs that read no proxy setting but can use a "proxy command": `ssh`, `scp`, `sftp`, `rsync` over SSH. git over SSH is set up for you (`GIT_SSH_COMMAND`). | add `-o ProxyCommand="ssai __connect %h %p"` ([SSH from a sandboxed run](#ssh-from-a-sandboxed-run)) |
| **Capture of every connection.** Only in the container sandbox with `"docker": true`: every TCP connection made in the container goes to the guard. | everything in the container, the Docker engine and its containers included | nothing |

A program that uses none of these cannot connect. A raw database connection (`psql`, `redis-cli`)
is not carried.

**Example.** In a run whose profile allows the internet, programs that use the proxy settings work
directly, and `ssh` works through `ssai __connect`:

```console
$ ssai run claude-code
  (in the agent's shell)
$ env | grep -i '^https_proxy='
HTTPS_PROXY=http://127.0.0.1:45301
https_proxy=http://127.0.0.1:45301
$ curl -sS -o /dev/null -w '%{http_code}\n' https://example.com
200
$ git ls-remote https://github.com/git/git.git HEAD
2b8f67cf026274450a444a363100d33b45040298	HEAD
$ ssh -T git@github.com
ssh: Could not resolve hostname github.com: Temporary failure in name resolution
$ ssh -o ProxyCommand="ssai __connect %h %p" -T git@github.com
git@github.com: Permission denied (publickey).
```

The plain `ssh` fails: it reads no proxy setting, and on Linux a program in the sandbox cannot look
up names itself. With `ssai __connect` the connection reaches GitHub, and GitHub asks for a key
(step 3 of [SSH from a sandboxed run](#ssh-from-a-sandboxed-run)). When the profile does not allow a
destination, `__connect` says so:

```console
$ ssai __connect example.com 443
✗ error: the sandbox refused example.com:443 — it is on no allowed destination list
```

Outside `ssai run` it refuses to start: 

```console
$ ssai __connect github.com 22
✗ error: no HTTPS_PROXY set — `ssai __connect` runs inside `ssai run`
```

**Per sandbox.** The three ways above are the same in every sandbox. What differs:

| | Linux and WSL2 | macOS | Windows | FreeBSD | Container |
|---|---|---|---|---|---|
| **What blocks other connections** | kernel rules: only the guard's port on this computer can be reached | Seatbelt: only the guard's port on this computer | a Windows Firewall rule for the sandbox account: only this computer | the jail's own network, with only a loopback interface | the container has no network |
| **Name lookups (DNS) inside the run** | no: only the guard looks up names | yes | yes | no: only the guard looks up names | yes |
| **The `ssai` path for `ProxyCommand`** | `ssai` (on the run's `PATH`) | `ssai` | the full path with forward slashes, e.g. `C:/Users/you/AppData/Local/Programs/ssai/ssai.exe` | `ssai` | `/run/ssai-bin/ssai`; with `"docker": true` nothing is needed |
| **A connection to this computer's own addresses** | only the guard (and an engine a tool runs) | only the guard | not blocked: every service listening here is reachable ([details](#what-the-windows-sandbox-does-not-hold)) | inside the jail only | inside the container only |

Name lookups that still work (macOS, Windows, container) are a channel an agent could use to leak
data in small amounts. A destination whose name does not resolve fails as unreachable, not as
refused.

**More about the guard.**

- **Per project.** `"network": "gateway"` in the project's `.streamscopeai/sandbox.json` keeps every
  sandboxed run of the project, native or container, to the gateway alone. Any other name applies
  once you approved it ([The project's profiles](#the-projects-profiles)). `ssai run --network` wins
  over the file. `--sandbox learn` keeps the network to the gateway alone, whatever the profile.
- **git over SSH** is routed for every repository in the run, a submodule's own `core.sshCommand`
  included. An ssh command of your own (`GIT_SSH_COMMAND`, `GIT_SSH`, or git's `core.sshCommand` as
  the project sees it) is left as it is: add `-o ProxyCommand="ssai __connect %h %p"` to it yourself.
- **A name that resolves to this computer** (loopback) is not reached through the guard. Only an
  entry that names the address itself is.
- **Windows.** The guard, on this computer, serves only programs that run as the sandbox account.
  `ssai sandbox setup --check` checks the firewall rule, and that the firewall is on for every
  network profile.
- **Container sandbox.** Only TCP and DNS leave the container. With `"docker": true`, every TCP
  connection made in it — the tool's, the Docker engine's pulls, and those of the engine's own
  containers and builds — goes to the guard, so plain commands work with no proxy setting. Without
  it, a tool reaches the guard only through the proxy settings (or `ssai __connect`)
  ([Container sandbox reference](#container-sandbox-reference)).
- **See every decision.** `ssai run --verbose` prints each destination the guard allows or refuses,
  as it happens. When the tool exits, `run` names the destinations it refused.

### SSH from a sandboxed run

**The idea.** `ssh` (and `scp`, `sftp`, `rsync` over SSH) reads no proxy setting, so it needs three
things in the sandbox: a profile that allows the server's SSH port, `ssai __connect` as its proxy
command, and a key the run is allowed to read.

**Example.** A profile of your own, `ssh-github`, that allows only the gateway and SSH to GitHub:

```json
{ "https://ai.example.com": {
    "profiles": {
      "ssh-github": { "description": "the gateway, plus SSH to GitHub", "allow": ["github.com:22"] } } } }
```

```console
$ ssai network check github.com:22 --network ssh-github
github.com:22 — network profile 'ssh-github' (local, standalone), from --network
  20.250.119.67: allowed by local profile 'ssh-github'
$ ssai run --network ssh-github claude-code
  (in the agent's shell)
$ ssh -o ProxyCommand="ssai __connect %h %p" -T git@github.com
git@github.com: Permission denied (publickey).
$ curl -sS https://example.com
curl: (56) CONNECT tunnel failed, response 403
  (after the tool exits)
! warning: the sandbox blocked network access to example.com:443 — to reach "example.com:443", add it to the `allow` of your profile 'ssh-github' in network.json
```

GitHub answered, so the connection works; it refused because the run has no key (step 3).

**Step by step.** The three steps are the same in every sandbox. What differs is in each step.

1. **Allow the server's SSH port.** An allowed entry without ports means port 443 only, so name the
   port, in a profile of your own or in one your administrator offers:

   ```json
   { "https://gateway.example.com": {
       "profiles": {
         "ssh-servers": { "extends": "workspace", "allow": ["build.corp.example:22"] } } } }
   ```

   `ssai network check build.corp.example:22 --network ssh-servers` says whether it passes. Run the
   tool with `--network ssh-servers` (or make it your `default`).
2. **Send the connection through the guard.** git over SSH already goes through it. Any other `ssh`
   needs `ssai __connect` as its proxy command, which works only inside `ssai run`:

   ```bash
   ssh -o ProxyCommand="ssai __connect %h %p" user@build.corp.example
   ```

   - Where `ssai` is not on the tool's `PATH`, give its full path (on Windows with forward slashes:
     `C:/Users/you/AppData/Local/Programs/ssai/ssai.exe`), or write the line in an SSH configuration
     file of the run's own and pass it with `ssh -F <file>`.
   - In the container sandbox, `ssai` is `/run/ssai-bin/ssai`. With `"docker": true`, a plain `ssh`
     needs nothing.
   - On Windows, the sandbox account has its own SSH configuration, kept between runs. A
     `ProxyCommand` written there from inside a run (`%USERPROFILE%\.ssh\config` as the agent sees
     it) routes every later `ssh`.
3. **Use a key the run can read, and a known host key.**
   - **Linux, macOS, FreeBSD** — the run reads your `~/.ssh/config` and `~/.ssh/known_hosts`, never
     changes them, and reads no key in `~/.ssh` and not your SSH agent. Connect to the server once
     outside the sandbox, so that its host key is in your `known_hosts`. For the key, keep one made
     for this server where the run can read it (in the project, left out of git), and give it with
     `-i`, the run's `-F` file or your own `GIT_SSH_COMMAND`. The agent can read that key, so allow it
     on the server only for what the agent may do there. Without a key, git over SSH connects and the
     server refuses it.
   - **Windows** — the agent runs as the sandbox account, which cannot use your keys: it may not read
     them, and Windows' `ssh` refuses a key it may read as too open. Make a key inside a run
     (`ssh-keygen`): it stays in the account's own `.ssh`, with its own known hosts, between runs.
     Allow its public key on the server.
   - **Container sandbox** — your `~/.ssh` is not in the container. The container's home is kept
     between runs, so a host key accepted inside a run (`-o StrictHostKeyChecking=accept-new`) is
     still known in the next one. The key, as on Linux, is one in the project.

### Servers the agent starts

**The idea.** The agent often starts a server in the sandbox — a development server, a preview of
the app it builds — and you want to open it in your browser. `--forward <port>` (or `forward` in
the project's `sandbox.json`) makes `http://127.0.0.1:<port>` on your computer reach that port in
the sandbox while the run lasts. The port is the same on both sides, so the page's own links work.
A forward lets your browser in. It never lets the agent out.

**Example.** A project whose development server listens on port 5173:

```console
$ ssai run --forward 5173 opencode
ssai: sandbox on — opencode can change files only in /home/dana/app and reach only https://ai.example.com and what the workspace network profile allows
! note: nothing to forward: the sandbox uses this computer's own loopback — open http://127.0.0.1:5173 (--forward)
```

Ask the agent to start the server, then open `http://127.0.0.1:5173`.

**Where the ports come from.** A run forwards every port it is given, each once:

| Where | How | Example |
|---|---|---|
| The command line | `--forward <port>`, repeated or with commas | `--forward 5173,8000` |
| The project | `forward` in `.streamscopeai/sandbox.json` | `{"sandboxes": {"default": {"forward": [5173]}}}` |

The project's `forward` applies to every sandbox, native or container. A `sandbox.json` that holds
only `forward` names no image. A dev container's `forwardPorts` and `appPort` are not taken: the agent
can change `devcontainer.json` from inside the container, and `sandbox.json` it cannot. Copy the
ports you want into `forward`.

**What each sandbox does.**

| Sandbox | What `run` does | What you see |
|---|---|---|
| Linux, macOS, Windows (native), and `--sandbox off` | nothing: the sandbox uses your computer's own `127.0.0.1` | `nothing to forward: … — open http://127.0.0.1:5173 (--forward)` |
| FreeBSD (a jail) and the container sandbox | listens on your computer's `127.0.0.1` and `[::1]`, and passes each connection to the port inside | `forwarding http://127.0.0.1:5173 (--forward) — open them while the run lasts` |

In a jail or a container, the server may listen on `127.0.0.1`, on `::1` (a server bound to
`localhost` often is) or on every address: each is reached.

**When a port cannot be forwarded.**

| What happened | Why | What to do |
|---|---|---|
| `cannot listen on 127.0.0.1:5173 … — free the port or forward another one`, and the run does not start | a program on your computer already uses the port you named with `--forward` | stop that program, or forward another port |
| the same message as a warning, and the run starts | the port comes from the project's file, and another run (or a program) uses it | the server on that port is not reachable from your browser in this run; the run itself works |
| `port 3128 (--forward) cannot be forwarded from the docker sandbox: the sandbox itself listens there` | the sandbox uses some ports for its own network: 53, 3128 and 15001 in the container, 3128 in a FreeBSD jail | serve on another port |
| `--forward: port 0 is not a port a server listens on` | 0 is not a port | name the port the server serves (1–65535) |
| `… ports to forward … — a run forwards at most 32` | the command line and the project's file name more than 32 ports together | forward only the ports you open |

**Good to know.**

- **Other users of the computer** can open `127.0.0.1:<port>` too, as with any server you run
  there.
- **Your browser's cookies.** A browser sends a cookie of `127.0.0.1` to every port of `127.0.0.1`.
  A page the agent serves can therefore use what you are signed in to with a cookie on another
  `127.0.0.1` port. Open the agent's pages in another browser, or a private window.
- **Your local network.** On Linux, macOS and Windows, a server the agent binds to every address
  (`0.0.0.0`, as many development servers do with `--host`) can also be reached from other
  computers on your network, as any server you start there. In a FreeBSD jail and in the container
  sandbox it cannot: only the forward reaches it.
- **From another computer**, forward the port over SSH yourself:
  `ssh -L 5173:127.0.0.1:5173 you@this-computer`.

### A key for each run

**The idea.** Your administrator can ask that tools run only in the sandbox. In a new organization this is so from the start. The gateway must then
know where a request comes from. So `ssai run` asks the gateway for a key that belongs to this run
only. The key says that it is you, and which sandbox the tool runs in. It ends by itself after a few
hours. Your normal key stays in place, and your sign-in never enters the sandbox.

**Example.** Your tools worked before, and your administrator just turned this on:

```sh
ssai update
ssai sync                 # once: your tools' files now use the key of each run
ssai run claude-code      # every day, as before
```

**Sign in again.** When your last sign-in is too old (24 hours, unless your administrator chose
another time), `ssai run` opens the sign-in page, then starts the tool. While your administrator only
observes, it asks first, and you can start the tool without. If that time passes during a
run, run `ssai login` in another terminal: the tool goes on.

**How long a run can last:**

| Tool | What happens when its key ends |
|---|---|
| Crush, Pi | nothing: the tool gets a new key by itself |
| Claude Code | nothing for its model, and for its MCP servers in a folder you trust; other MCP servers stop after the time below |
| Codex | its model keeps working; its MCP servers stop after the time below |
| the other tools | the tool starts to answer 401 after 12 hours, or the shorter time your administrator chose: stop it and run `ssai run` again |

**When something is different from usual:**

| What you did | Your administrator only observes | Your administrator enforces |
|---|---|---|
| you started the tool directly | it works, and your administrator sees that these requests came from outside the sandbox | refused: start it with `ssai run` |
| you set the tool up before your administrator asked for the sandbox | the tool sends your normal key: its requests count as sent from outside the sandbox, and `ssai run` tells you to run `ssai sync` | refused: run `ssai sync`, then `ssai run` again |
| `ssai run` cannot reach the gateway for the key | the tool starts with your normal key, and `ssai` says so | `ssai run` stops and says why |

**With your own provider account (BYOK)**, the same rules apply. Where your administrator enforces the sandbox, `ssai`
writes the address `http://gateway.ssai.invalid/…` in the tool's file. This address exists only inside a run, so the tool works with
`ssai run` and nowhere else. Did you set the tool up before your administrator enforced the sandbox? Run `ssai sync` once.

Goose and Qwen Code read their key from `OPENAI_API_KEY`. In a run, the commands they start see the
run's key there too. To keep your own, start the run with `-e OPENAI_API_KEY=<your key>` — the tool then
uses that key as well.

Some tools' files hold no key: they ask `ssai` for it. After `ssai forget`, such a tool stops working
until you put a key in its file. `ssai forget` tells you when this is the case. Such a tool finds `ssai`
through your `PATH`: if the folder of `ssai` is not there, `ssai sync` warns you and names the folder.

On Windows, the MCP servers of a project's `.mcp.json` use the run's key in Claude Code only in a folder you trust. Claude Code asks
this the first time you start it in the folder.

A tool's file can name the command `ssai run-key`. That is how the tool asks for its key. You never
need to run it yourself.

### Which sandbox a run uses

**The idea.** On Linux there are two sandboxes, the native one and the container sandbox. A project
that has its own image (a dev container) is usually best in its container. `run` picks it there by
itself once you have used it there, and you can choose your own default.

**Example.** A project whose `sandbox.json` names its image:

```console
$ ssai run claude-code
! note: the project declares a container — run `ssai sandbox prepare claude-code` once to use it
ssai: sandbox on — …
$ ssai sandbox prepare claude-code
$ ssai run claude-code
ssai: docker sandbox — the project declares a container (sandbox.json)
```

**How a run decides.** The first that applies:

1. `--sandbox <auto|native|docker|off|learn>` on the command line;
2. your default, set with `ssai sandbox default <auto|native|docker>` (on this computer, for every
   project);
3. `auto`: the container sandbox when all of these hold, else the native sandbox.

| Condition | Why |
|---|---|
| Linux | the container sandbox runs on Linux only |
| the project's `sandbox.json` names an `image` or a `devcontainer` | the project says it lives in a container |
| the project already ran in its container on this computer (`ssai run --sandbox docker` or `ssai sandbox prepare`) | the first build or pull of an image runs before any network guard: you start it once yourself, after you read the project's files |
| rootless Podman works | the container sandbox needs it |
| your workspace allows the container sandbox | your administrator decides |

When the project names a container and `auto` still picks the native sandbox, `run` says why in one
line.

**Your default.**

```console
$ ssai sandbox default
Your default sandbox: auto (none stored)
A run in /home/dana/app uses the native sandbox
  — the project declares no container (sandbox.json)
$ ssai sandbox default native      # always the native sandbox, unless --sandbox says otherwise
$ ssai sandbox default auto        # back to the choice above
```

- `off` cannot be a default: a run without a sandbox is asked for run by run.
- A default of `docker` where the container sandbox cannot run refuses the run, as `--sandbox
  docker` does, and says how to change the default.

### Network profiles in depth

**The idea.** A network profile says which destinations a sandboxed run may reach, besides the
gateway. Your administrator gives the workspace one profile and may offer more (presets). You can
make your own in `network.json`, and a project can bring its own for its team. A profile is built
from **lists** (Internet, GitHub, npm, …) and single destinations, each allowed or blocked. A block
always wins.

**Example.** A profile of your own that stands alone (no `extends`): the gateway plus SSH to GitHub,
nothing else.

```json
{ "https://ai.example.com": {
    "profiles": {
      "ssh-github": { "description": "the gateway, plus SSH to GitHub", "allow": ["github.com:22"] } } } }
```

```console
$ ssai network list
  gateway                  the gateway only
★ workspace                the workspace's, set by your administrator
  ssh-github               yours  the gateway, plus SSH to GitHub
$ ssai network show ssh-github
network profile 'ssh-github' (local, standalone)
  allows:
    local profile 'ssh-github': github.com:22
$ ssai network check example.com --network ssh-github
example.com — network profile 'ssh-github' (local, standalone), from --network
  example.com: refused: nothing allows it
```

The file's key (`https://ai.example.com`) is the gateway as `ssai status` names it.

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
an administrator's change up at your next `ssai run`, `ssai network` command or `ssai sync`. A name that does not resolve refuses the run. While what the workspace offers is unknown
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

**Your administrator can see the ones you use.** When a run uses a profile of your own, or of the project, that opens more than the workspace's, `ssai` sends its name and the destinations it opens, and tells you:

```
! note: your administrator is told that you use your network profile 'deploy', which opens more than the workspace's: deploy.example.com:443
```

A profile opens more when it allows a destination that the workspace's does not. A name counts even when the workspace's allows the whole Internet: a name can lead to a private address, and the Internet entry never does. It also opens more when it leaves out a destination that the workspace's blocks: a profile without `extends` does not take the workspace's blocks. At most 100 destinations are sent, with the number of the others.

It does so once, and again when the profile changes. The run does not wait for it. With the setting off, nothing is sent.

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
profile that allows it, or ask your administrator with `ssai request network --last`. `run`
names that command when a request can help, also when the run used one of your own profiles.

**Limits.** What goes through the guard, and what differs between the sandboxes: [How programs in the sandbox reach the network](#how-programs-in-the-sandbox-reach-the-network).

### The native sandbox in depth

**The idea.** The native sandbox (Linux and WSL2, macOS) runs the tool on your computer. The
operating system keeps it inside the project, with your own tools readable and runnable, and lets
it write only a few shared places (package caches) besides its own folders. This section lists
exactly what it can read, run and write.

| | |
|---|---|
| **Set it up** | nothing (Linux: kernel 6.7 or newer; macOS: Apple silicon) |
| **What the agent can change** | the project, the tool's own folders, npm's and uv's caches ([below](#the-native-sandbox-in-depth)) |
| **What the agent can reach** | the gateway and what the network profile allows ([Network sandboxing](#network-sandboxing)) |
| **How a program reaches the network** | proxy settings, or `ssai __connect` ([How programs in the sandbox reach the network](#how-programs-in-the-sandbox-reach-the-network)); on Linux no name lookups inside the run |
| **What it does not hold** | on Linux, the project's git hooks and configuration ([Git holds in depth](#git-holds-in-depth)); settings that make a tool run commands ([section 5](#settings-that-make-a-tool-run-commands)) |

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

**The idea.** git runs hooks and reads configuration from the project's `.git` folder. If the agent
could change them, a command could run later, outside the sandbox, when you use git yourself. So
the sandbox keeps them read-only where it can.

**Example.** On macOS, Windows, FreeBSD and in the container sandbox, an agent's `git remote add`
fails, because `.git/config` is read-only to it: run such a command yourself, outside the sandbox.
On Linux the native sandbox cannot hold these files, and `run` says so when it starts.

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

**The idea.** OpenCode 2 runs the agent's tools in a separate background server. Under `ssai run`,
each run gets a private server inside the sandbox, so the agent's tools stay inside it too.

**Example.** In a script, give OpenCode an input that ends:

```sh
ssai run opencode -- run "run the tests" < /dev/null
```

**A private server per run.** OpenCode 2 runs the agent's tools in a separate background server.
Under `ssai run`, each run gets its own private OpenCode server inside the same sandbox, used only by
that run and stopped when it ends. The run does not use an OpenCode server you already run on your
computer. When a run fails, `run` keeps the private server's log and names it.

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

**OpenCode's desktop app is not sandboxed.** A global provisioning reaches the desktop app too (it
reads your home-directory config), so the app's requests go through the gateway — but the app and
the agent working in it run unconfined, with your own access to your files and network. Where the
sandbox matters, use the TUI under `ssai run`, or the web UI with `ssai run opencode --ui`
([OpenCode's web UI in the sandbox](#opencodes-web-ui-in-the-sandbox)).

### OpenCode's web UI in the sandbox

**The idea.** OpenCode has a web UI as well as its terminal UI. `ssai run opencode --ui` starts
OpenCode's server inside the sandbox and opens the web UI in your browser. Your browser is outside
the sandbox, but everything the UI makes OpenCode do runs inside it: the agent, and the shell and
commands you start from the UI. They can change only the project, and reach only the gateway and
what your network profile allows — as in the terminal.

**Example.** Start it in the project folder. Your browser opens, already signed in:

```sh
$ cd ~/app
$ ssai run opencode --ui
ssai: sandbox on — opencode can change files only in /home/dana/app and reach only https://ai.example.com and what the workspace network profile allows
ssai: opencode's web UI runs in the sandbox at http://127.0.0.1:35965, opened in your browser — stop it with Ctrl-C
! note: to sign in another browser, open http://127.0.0.1:35965/auth/connect/k3Q9pZ2mVb8sLw1nTe4yHg (it works once, within a few minutes)
```

Work in the browser. When you are done, press Ctrl+C in the terminal. The server stops, and the page
in your browser stops answering.

**How you sign in.**

- The server has a password, new for each run. It is never on a command line.
- `ssai` asks the server for a sign-in link and opens it in your browser. The link works once, for a
  few minutes. Your browser then stays signed in until the run ends.
- No browser opened (for example, in an SSH session)? Open the printed link in a browser yourself.
  On another computer, forward the port first, then open the link there:
  `ssh -L 35965:127.0.0.1:35965 you@build-host`.
- Each run starts a new server, on a new port, with a new link.

**Your other projects.** The web UI lists every project OpenCode knows. Only the project you started
the run in can be changed. The others are read-only, as everything outside the project is. (In the
container sandbox only this project is there.)

**In the container sandbox.** A project that uses its container for `ssai run opencode` uses it for
`--ui` too ([Which sandbox a run uses](#which-sandbox-a-run-uses)). To use the container yourself the
first time, add `--sandbox docker`.

```console
$ ssai run opencode --ui
ssai: docker sandbox — the project declares a container (sandbox.json)
ssai: docker sandbox on — opencode runs in mcr.microsoft.com/devcontainers/typescript-node:22, sees the project at /home/dana/app and reaches only https://ai.example.com
ssai: running postStartCommand in the sandbox
server listening on http://127.0.0.1:44413
ssai: opencode's web UI runs in the sandbox at http://127.0.0.1:44413, opened in your browser — stop it with Ctrl-C
! note: to sign in another browser, open http://127.0.0.1:44413/auth/connect/HWIDJnnz8a5kyiHkrMVyAQ (it works once, within a few minutes)
```

- The link works as above: `ssai` passes the port from your computer to the container. You do not
  need `--forward`.
- The project's setup commands run first, so the first start can take minutes. After 30 seconds
  `ssai` says that it is still waiting. Setup commands cannot ask you questions in this mode.
- You see the sessions of the container, not the sessions you made in the native sandbox.
  `--sandbox native` shows those.
- Ctrl+C stops the server and the container. A terminal you left open in the page is closed after a
  few seconds.

**When `--ui` is refused.**

| You ran | Why | Do this |
|---|---|---|
| `ssai run claude-code --ui` | the tool has no web UI | use a tool the message names (today: OpenCode) |
| `ssai run opencode --ui -- run "…"` | the web UI starts no OpenCode command | drop the arguments after `--` |
| `--sandbox off` or `--sandbox learn` | the web UI runs in a sandbox, the native one or the container one | use the default, or name `--sandbox native` or `--sandbox docker` |

**Be careful with three things.**

- **Pages the agent serves** ([Servers the agent starts](#servers-the-agent-starts)). A page the
  agent serves on `127.0.0.1`, such as a preview of the app it builds, can show the web UI inside
  itself, already signed in, and make your clicks land on it. Open what the agent serves in another
  browser, or in a private window.
- **The agent in a container or a FreeBSD jail** runs beside the server. It can send it requests, as
  you do from the page. In a container it can also put its own page at the web UI's address. Such a
  page gets the cookies your browser keeps for `127.0.0.1`, as any page the agent serves. If you are
  signed in to other local services, open the web UI in a private window, or in another browser.
- **A computer shared with other users.** `ssai` gives the sign-in link to your browser on a command
  line. Other users of the computer can read it until the page has signed in.

**Windows.** The UI's shell is Windows PowerShell, run as the sandbox account. Like every program in
the Windows sandbox, it can reach services that listen on your computer, the run's OpenCode server
included ([What the Windows sandbox does not hold](#what-the-windows-sandbox-does-not-hold)).

### The Windows sandbox in depth

**The idea.** On Windows the agent runs as a separate standard account. Windows itself then keeps the
agent away from your files (the account may open only what a run grants it) and from the network
(a firewall rule for that account). This section lists what the account is given, how a folder is
made private, and what the sandbox does not hold.

| | |
|---|---|
| **Set it up** | `ssai sandbox setup` (administrator rights, once) |
| **What the agent can change** | the project and the tool's configuration folder ([What the sandbox account may read](#what-the-sandbox-account-may-read)) |
| **What the agent can reach** | the gateway and what the network profile allows |
| **How a program reaches the network** | proxy settings, or `ssai __connect` with its full path ([How programs in the sandbox reach the network](#how-programs-in-the-sandbox-reach-the-network)); name lookups work |
| **What it does not hold** | see [What the Windows sandbox does not hold](#what-the-windows-sandbox-does-not-hold) |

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
  | Claude Code | `%USERPROFILE%\.claude`, except its `ide` folder | `CLAUDE_CONFIG_DIR` |
  | Codex | `.codex` | `CODEX_HOME` |
  | Gemini CLI | `.gemini` | `GEMINI_CLI_HOME` (the folder holding `.gemini`) |
  | Qwen Code | `.qwen` | `QWEN_HOME` |
  | OpenCode | a copy of `.config\opencode`, without the password of your OpenCode background service (in a project provisioned for it, the project's own `.opencode`) | `OPENCODE_CONFIG_DIR` |
  | Crush | `.config\crush` | `CRUSH_GLOBAL_CONFIG` |
  | Continue CLI | `.continue` | `CONTINUE_GLOBAL_DIR` |
  | Mistral Vibe | `.vibe` | `VIBE_HOME` |
  | Goose | `%APPDATA%\Block\goose` | `GOOSE_PATH_ROOT` |
  | Open Code Review | `.opencodereview` | — |
  | Aider | `.aider` | — |

  A variable is given with `--env NAME=…`. Open Code Review and Aider read only the home folder, so
  they run with `USERPROFILE` set to your profile, of which only their own folder is granted.

  Claude Code's `ide` folder holds the keys your code editor's Claude Code extension uses. The
  account cannot read or change it, so Claude Code in the sandbox does not connect to your editor.

  On a computer where OpenCode ran sandboxed before version 2026.12.34, the account was granted your
  real folder: run `ssai sandbox revoke --all` once after updating, then change your OpenCode
  service's password (`opencode service set password`).

  OpenCode's copy is kept by `ssai`, in your profile (`run` refuses OpenCode when `XDG_CONFIG_HOME`
  moves `ssai`'s files outside it, and says what to do), and never copied back to your folder. It never contains the
  service's password files, nor their backups or editor copies (any name with `service` and `.json`
  in it). A run that starts while no other sandboxed run is open first updates the copy from your
  folder (an `ssai sandbox exec` command waits until it is done); a run that starts beside another uses the copy as it is.
  So the **first** sandboxed OpenCode run on a computer must start while no other one is open: `run`
  says so if one is. What OpenCode installs into the folder itself (`node_modules`, `package.json`,
  `bun.lock`) stays in the copy between runs. Changes made inside a run (for example `opencode mcp add`) are not kept: `run` says so when it
  ends. To keep a change, run `ssai provision` or edit the file in your own folder. Links in your
  folder are not copied; `run` names them.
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

**Claude Code** gets the gateway's MCP servers at each `ssai run`, as with the other sandboxes. It keeps
its user-scope settings in its configuration folder, so an MCP server of your own that you added with
`claude mcp add --scope user` outside the sandbox is not seen inside it: put it in the project's
`.mcp.json`. Claude Code starts past its first-run screen.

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
- A folder can serve several projects (a tool's folder, your profile). Revoking one project leaves
  there only what the others need. On the revoked project's own folder, only the right to open or
  list it can stay, for a project inside it.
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
- Mistral Vibe changes the access settings of the folders it creates, which the sandbox never allows,
  so it stops at its first session.
- Files the agent creates in the project are given back to you when a run ends with no other run of
  yours still going (otherwise by the next one that does).
- Every process of the run ends with it. Whatever the agent scheduled to run later as the account, or
  left running outside the run, is removed when the run ends and before the next one starts — while
  you have another sandboxed run open, this waits until the last one ends.
- The Windows sandbox runs the command-line agents — Claude Code, Codex, Gemini CLI, Qwen Code,
  OpenCode, Crush, the Continue CLI, Goose, Aider and Open Code Review, with their terminal
  interfaces, and OpenCode's web UI (`--ui`) — not OpenCode's desktop app.

#### What the Windows sandbox does not hold

- Name lookups (DNS) still resolve, a channel an agent could use to leak data in small amounts.
- The agent can write where every account on the computer may (`C:\Users\Public`, `C:\ProgramData`,
  `C:\Windows\Temp`, a new folder at a drive's root).
- It can list what is in your profile folder, in a private root and in each folder between them and a
  granted project — names, sizes and dates, never what a file holds — and, by watching one of those
  folders, learn the name of each file changed below it while it runs. A grant stays between runs:
  revoking a project keeps what another granted project shares with it, and
  `ssai sandbox revoke --all` takes every grant back.
- **Services that listen on this computer are reachable.** The firewall rule does not block
  connections to this computer (its own addresses and `127.0.0.1`). So the agent can reach any
  service listening here — a local database, an IDE's local server, a browser's debugging port, your
  own OpenCode service — with whatever access that service gives without a password, or with a
  password the agent can read. The sandbox keeps two such passwords out of the agent's reach: your
  OpenCode service's (a run gets a copy of OpenCode's folder without it) and those of Claude Code's
  editor extensions (its `ide` folder is not granted). For any other local service, keep its
  password outside the folders a run grants, or stop it while a sandboxed run is open.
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

**The idea.** On FreeBSD each run gets its own jail: a closed copy of the system view, with its own
network, built when the run starts and removed when it ends.

| | |
|---|---|
| **Set it up** | `sudo ssai sandbox setup` (once per computer, and again when `run` asks after an update) |
| **What the agent can change** | the project, the tool's own folders and the others the native sandbox grants |
| **What the agent can reach** | the gateway and what the network profile allows |
| **How a program reaches the network** | proxy settings, or `ssai __connect`; no name lookups inside the jail ([How programs in the sandbox reach the network](#how-programs-in-the-sandbox-reach-the-network)) |
| **What it does not hold** | settings that make a tool run commands ([section 5](#settings-that-make-a-tool-run-commands)) |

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

### The container sandbox (Linux)

**The idea.** `ssai run --sandbox docker <tool>` runs the agent in a container built from your project's own image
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

| | |
|---|---|
| **Set it up** | rootless Podman ([Step 2](#step-2--set-up-rootless-podman-once-per-machine)), and an image for the project ([Step 3](#step-3--name-the-projects-image)) |
| **What the agent can change** | the project, and a home and tool state kept for each project ([What a tool keeps between runs](#what-a-tool-keeps-between-runs)) |
| **What the agent can reach** | the gateway and what the network profile allows |
| **How a program reaches the network** | proxy settings or `/run/ssai-bin/ssai __connect`; with `"docker": true`, every connection without any setting; name lookups work |
| **What it does not hold** | the tool's own settings in the project ([section 5](#settings-that-make-a-tool-run-commands)); only TCP and DNS leave |

**Example.** A project whose image comes from a registry, with a Docker engine for the agent:

```sh
echo '{"sandboxes": {"default": {"image": "mcr.microsoft.com/devcontainers/javascript-node:22", "docker": true}}}' > .streamscopeai/sandbox.json
ssai run --sandbox docker claude-code
```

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
- To open it from your browser too, add `"forward": [5000]` beside `"devcontainer"` in the project's
  `sandbox.json`: it answers at `http://127.0.0.1:5000` while the run lasts
  ([Servers the agent starts](#servers-the-agent-starts)).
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
  the run, which end with it (below). The key is never written into the volume. Claude Code gets
  the gateway's MCP servers at each start, as outside the container. So:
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
| `the sandbox blocked network access to <host>:<port>` | the run's network profile does not allow it: `ssai network check <host:port>` says what decided it; pick a profile that allows it (`ssai network list`), add it to one of yours, or ask your administrator with `ssai request network --last` |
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
| `forward` | ports of the project's servers that you open from your browser, e.g. `[5173, 8000]`; read by every sandbox, native or container ([Servers the agent starts](#servers-the-agent-starts)). It lets your browser in, never the agent out. A sandbox holding only `forward` names no image |
| `network` | `"gateway"`: this project's container-sandbox runs reach the gateway alone — the only value, since a project file narrows what the agent reaches and never widens it ([Network sandboxing](#network-sandboxing)). `ssai run --network` wins over it. A sandbox holding only `network` names no image: the workspace's default container image applies |
| `memory`, `cpus`, `pids` | the container's limits, e.g. `"6g"`, `3`; `pids` defaults to 16384, at least 64 |

**What a `devcontainer.json` may not do.** One that sets `runArgs`, `mounts`, `workspaceMount`,
`privileged`, `capAdd`, `securityOpt`, `build.options` or the legacy `dockerFile`/`context` is
refused, since each would widen what the container or its build reaches — and so is a `build` whose
Dockerfile or context leads outside the project, through a symlink included. The `devcontainer.json`,
the compose files, `.env` and an `env_file` are read only when they resolve inside the project,
through every symlink. `initializeCommand` (it would run on your machine), `forwardPorts` and `appPort` are not applied,
and `run` names each one it finds. For ports, use `forward` in `sandbox.json`
([Servers the agent starts](#servers-the-agent-starts)).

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

### A gateway with a private certificate

**The idea.** A company gateway often uses a certificate from the company's own certificate
authority, which your computer does not trust yet. The installer can add it, after you check its
fingerprint.

**Example.** The error when the CLI does not trust the gateway, and what it tells you:

```console
✗ error: https://ai.example.com presented a certificate this machine does not trust. Install the CLI from that gateway again (https://ai.example.com/api/v1/cli/install.sh): …
  details: …: invalid peer certificate: UnknownIssuer
```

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
  `ssai` trusts that authority for that gateway only, never for another one. So install from the
  address you sign in at, the portal's: `ssai` does not know that another address is the same gateway
  before you signed in once.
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
- In the Windows sandbox, Windows cannot fetch the lists of revoked certificates: it does not use
  the run's proxy for them, so the firewall stops it, whatever your administrator allows. `ssai`
  therefore tells the sandbox account's `curl.exe` to continue when a list cannot be read, as Git for
  Windows does. A certificate that Windows already knows as revoked is still refused. A program that
  insists on the list fails with `CRYPT_E_REVOCATION_OFFLINE`.
- The installer uses Windows' proxy settings, signing in to a proxy with your Windows account.

### A P-256 certificate authority on Windows

**The idea.** A certificate authority signs with a key, and P-256 is one type of key. Windows stops
trusting root authorities with a P-256 key on 2027-02-23. `ssai` on Windows trusts what Windows
trusts, so from that day it can refuse a gateway that worked before. Nothing is wrong with your
computer or with `ssai`. Only the operator of the gateway can correct it, with a certificate from
another authority.

| What you see | Why | What to do |
|---|---|---|
| on Windows, `ssai` says *presented a certificate this machine does not trust*, and it worked before | the authority may have a P-256 key | do the check below, then send the result to your gateway operator |
| Chrome or Edge refuses the portal, from 2027-03-15 | these browsers refuse a P-256 authority too | the same |
| you install the authority again, and `ssai` still refuses the gateway | Windows can refuse the type of the key, whatever you install | stop, and ask your gateway operator for a P-384 authority |

**Example.** Ask the gateway for its certificates. Run this in Git Bash on Windows, or in a terminal on
Linux or macOS. It needs OpenSSL 3 (`openssl version` shows the version), and it changes nothing:

```console
$ openssl s_client -connect ai.example.com:443 -servername ai.example.com </dev/null 2>/dev/null | grep -E "^ *([0-9] s|i|a):"
 0 s:CN=ai.example.com
   i:CN=Example Corp Issuing CA
   a:PKEY: id-ecPublicKey, 256 (bit); sigalg: ecdsa-with-SHA256
 1 s:CN=Example Corp Issuing CA
   i:CN=Example Corp Root
   a:PKEY: id-ecPublicKey, 256 (bit); sigalg: ecdsa-with-SHA256
```

How to read it:

- **Certificate 0 is the gateway's own.** Its key can be P-256: that is not the problem.
- **Certificate 1 and the next ones are the authorities.** `id-ecPublicKey, 256 (bit)` there is a P-256
  authority. `384 (bit)`, or `rsaEncryption`, is another type of key.
- **The last `i:` line names the root authority.** A gateway usually does not send the root itself, so
  this check does not show its key. To see it, open `certmgr.msc`, find that name in **Trusted Root
  Certification Authorities**, and read **Public key** in its details: `ECC (256 Bits)` is P-256.

If you find a P-256 authority, send the output and the name of the root to your gateway operator, and
ask for a certificate from a P-384 authority. When the new root is a private one, install it as in
[A gateway with a private certificate](#a-gateway-with-a-private-certificate).

### The Windows CLI's signature

**The idea.** Windows checks who signed a program. `ssai.exe` is signed with a certificate that
your organization must trust first, if it wants Windows to accept the signature.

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

**The idea.** Where the CLI keeps its own files on Windows, and where it writes each tool's
configuration.

- The CLI keeps its own state in `%LOCALAPPDATA%\streamscopeai\config\` (never the roaming profile a
  domain copies to its server), readable by your account alone.
- It writes each tool's configuration where that tool reads it on Windows: in your profile folder for
  most (`%USERPROFILE%\.claude`, `.codex`, `.gemini`, `.config\opencode`, …), and under `%APPDATA%`
  for Goose, Zed, VS Code (Cline) and Claude Desktop.
- `ssai update` sets the running `ssai.exe` aside as `ssai.old.exe`, removed the next time `ssai`
  starts.

### AI clients on FreeBSD

**The idea.** Most AI tools publish no FreeBSD build. Some run on FreeBSD's own Node.js; others run
only through FreeBSD's Linux binary compatibility.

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

**The idea.** In a terminal, the CLI asks with menus. In a script, it asks the same questions as
numbered lines, so the script can answer on standard input.

**Example.** A script answers "1" (global) to the first question:

```console
$ printf '1\n' | ssai provision --client claude-code --no-mcp
Where should these configs be written?
  1) Globally  — your home-dir config
  2) Into this project  — /home/dana/projects/my-app
>
✓ Claude Code provisioned → ~/.claude/settings.json
```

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

**The idea.** `provision` finds your tools, merges the gateway's entries into their files without
removing yours, and keeps one key for each tool.

**Example.** `--dry-run` shows what would change, and writes nothing:

```console
$ ssai provision --local --client opencode --template opencode=anthropic --dry-run
  opencode: OpenCode (Native Anthropic) variant — for another protocol, provision again with --template opencode=chat
Setting up tools for this project.
would write /home/dana/projects/web/.opencode/opencode.json (28 managed entries)
```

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

#### Claude Code's MCP servers

**The idea.** Claude Code reads the MCP servers of your home folder from a file where it also keeps its
own state. `ssai` does not write in that file. Instead, `ssai run claude-code` gives Claude Code the
gateway's servers each time it starts it. You have no command to run.

**Example.** After `ssai provision`, the line of Claude Code names the servers:

```text
  MCP servers: web (given at each `ssai run claude-code`)
```

- **They follow your administrator.** A server that is no longer offered to your workspace is gone at the
  first run after `ssai sync`. A server that you set off with `--mcp-disabled` is not given.
- **Your own servers stay.** Claude Code also loads the servers that you added yourself and those of your
  own `--mcp-config`. If you have a server with the same name as one of the gateway's, yours is used, and
  `ssai run` says so. With `--strict-mcp-config`, Claude Code gets only the servers of your own
  `--mcp-config`.
- **No key is shown.** The servers read the key from a variable, or ask `ssai` for the key of the run.

Two cases still need a command. `provision` prints it, as `claude mcp add-json --scope user …`:

| When | What to do |
|---|---|
| You start `claude` yourself, without `ssai run` | Run the commands once, and again when your servers change. They are not printed when your workspace requires the sandbox, because such a start is refused |
| A server needs a value of yours, such as a token (`<paste-your-…-here>`) | Put the value in the command, then run it. In the docker sandbox, run it in a shell inside the sandbox, once for each project |

`forget` and `restore` leave a server that you added with a command; `claude mcp remove --scope user
<name>` removes it. If your computer has a list of MCP servers that its administrator manages
(`managed-mcp.json`), Claude Code accepts no other server: `ssai run` then gives none, and says so.

In a project provisioning, the servers are in `./.mcp.json`. The project's settings enable them by name,
so Claude Code loads them without asking once you trust the folder.

**Global-only tools in a project.** A project provisioning writes **only** project files. A tool with
only a global configuration (Continue's editor extension and CLI, for one, both read a single file in
your home directory) is skipped with the command that provisions it globally
(`ssai provision --global --client …`) — unless you name it with `--client`, or tick it in the prompt
and confirm writing it to your home directory. With neither `--local` nor `--dir`, `provision` offers
the global-vs-project choice only if at least one selected tool supports a project-local config.

### Variants in depth

**The idea.** A variant is one way of writing a tool's configuration (for one protocol, or for MCP
servers only). A tool keeps the variant it got until you choose another.

**Example.** Switch OpenCode to the Anthropic protocol, then back:

```console
$ ssai provision --client opencode --template opencode=anthropic
  opencode: OpenCode (Native Anthropic) variant — for another protocol, provision again with --template opencode=chat
$ ssai provision --client opencode --template opencode=chat
```

- When the CLI can write another variant, `provision` names the one it picked with the flag that
  switches it. The Quickstart page picks the same, until you choose a variant yourself.
- The variant is chosen when you set a tool up for the first time. When your administrator changes the
  provider's models later, your tool keeps its variant and still works. To change it, use `--template`.
- An installation keeps the variant it was provisioned with — through `sync`, and when you run
  `provision` for it again in the same mode (on a BYOK provider, the same provider) — until you pass
  `--template`.
- An MCP-only installation provisioned again without `--template` gets the full config.
- A variant name the tool doesn't ship is refused with the list of the ones it does.
- `--template` picks the config a tool writes. The copy-paste snippets that go with some of them
  (shell exports, SDK environment variables) are on the portal Quickstart page; no built-in config
  depends on one of them.

### MCP servers in depth

**The idea.** A server written *off* is listed in the tool's configuration but not used, until you
turn it on in the tool. Each tool keeps this in its own way. Once you change it in the tool, `ssai`
keeps your choice.

**Example.** Write two servers, the second one off:

```sh
ssai provision --client opencode --mcp github --mcp-disabled web-search
```

| Tool | A server written off | Where |
|---|---|---|
| Claude Code | listed in `disabledMcpjsonServers` in `.claude/settings.json` (still defined in the project's `.mcp.json`): off in every session, `claude -p` and Agent SDK runs included; take it out of the list to turn it on — Claude Code then asks you to approve it | in a project. Outside one, the server is not given to Claude Code: to turn it on, provision it again with `--mcp <slug>` |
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

### Search and call

**The idea.** Your administrator can put several MCP servers behind one connection. Your tool then
does not load the description of every tool. It has two tools: `search` finds a tool by what it does,
and `call` runs it. This leaves more room for your work in the model's context.

**Example.** You ask your agent to open an issue. The agent calls `search` with "create an issue",
finds `github__create_issue`, and runs it with `call`. You do not have to do anything.

- **In your tool's configuration** there is one server for all of them. Its name starts with your
  workspace's name. When you choose any of these servers, this one entry is written.
- **In the portal** each server keeps its own line. If one needs your account, connect it under
  **Portal → Sign-ins** as usual.
- **To see the tools of one server**, ask your agent to search for the server's name.
- **When the tool signs in by itself (OAuth)**, you approve once. The page lists the servers it
  reaches. A server your administrator adds later is included.

| What you see | Why | What to do |
|---|---|---|
| `this MCP server needs you to sign in first` | The server uses your own account | Connect it under **Portal → Sign-ins** |
| `this MCP server needs values only you can enter` | The server needs a value of yours, such as a token | Enter it under **Portal → Sign-ins** |
| `this key was created for you by someone else` | The server uses your own account, and this key cannot | Create a key yourself in the portal, and use that one |
| `MCP server '…' was left out: your workspace reaches it through its shared connection` | Your tool signs in by itself (OAuth), and this server has no OAuth sign-in | Use a setup with a gateway key, or ask your administrator |
| `MCP server '…' stays on` | You turned this server off, but another server on the shared connection is on. They share one entry | Turn them all off, or leave them on |
| `The tool asked the user a question, which this connection cannot carry` | The tool needs an answer from you during the call | Add the server's own address, `/mcp/<slug>`, to your tool |

### Run code

**The idea.** Some questions need many tool calls, for example "how much do our customers in Germany
owe us?". If your administrator allows it, your agent can write one small Python program that makes
all the calls. It then reads only the result. This is faster, and it leaves more room for your work.

**Example.** You ask your agent this question. The agent calls `search` to find the tools, then calls
`run_code` with a program that reads the customers and their invoices. It answers: "2904".

- **The program does not run on your computer.** It runs in the gateway. It has no access to your
  files or to the internet. It can only call the MCP tools that you can already use.
- **Read the program before you approve it.** Your tool may ask you before it runs `run_code`. When you
  approve a program, you approve **every call it makes**, also calls that change or delete something.
- **You can see what it did.** On the **Requests** and **Sessions** pages of the portal, a program shows
  its code and each call it made.
- **To avoid it for one task**, tell your agent to use `call` and not `run_code`.

| What you see | Why | What to do |
|---|---|---|
| `Busy: you have … programs running` | You have too many programs at the same time | Wait for one to end |
| `Busy: too many programs are running now` | Many people run programs now. No call was made | Try again later, or ask your agent to use `call` |
| `The program was stopped after 45 seconds` | The program took too long | Ask for a smaller part of the work |
| `Calls made: …. They are not undone.` | The program failed after some calls | Your agent sees which calls were made and can do the rest without a program. Ask it to check what was done before it repeats a change |
| `RuntimeError` with a tool's message | A tool refused the call, or a rule of your organisation blocked it | Read the message. It names the reason |

### A tool that asks you first

**The idea.** Your administrator can decide that some MCP tools need your approval, for example a tool that
sends a message. Your AI client then shows you the call before it runs. Read it: it says which tool, on which
server, and with what.

**Example.** You ask your agent to tell a customer that a ticket is closed. Your client shows:

```text
Confirm: send_message on support (to: "a@example.com", message: "Your ticket 482 is closed.")

Decision
  Do not run
  Allow once
```

- **Allow once** runs this call, one time. If the agent changes a word, you are asked again.
- **Do not run**, or closing the question, stops the call. The agent is told that you did not approve it.
- **Refuse what you do not understand**, for example `[+4000 invisible characters]`: the call holds text that you
  cannot see. A few such characters are normal in emoji.
- **You have 10 minutes** to answer. After that, you are asked again.
- **Your client may ask too.** Some clients first show their own approval, then this question.

| What you see | Why | What to do |
|---|---|---|
| `it needs the user's approval, and this client cannot ask for it` | Your AI client does not support this kind of question | Update it. For Codex, see below. Or use another client for this tool |
| `it needs the user's approval, which a program cannot ask for` | Your agent called the tool from a `run_code` program | Ask your agent to call the tool directly |
| `The user did not approve this call, so it did not run` | You chose **Do not run** | Nothing. Ask your agent again if you change your mind |

**Codex** can ask only with a setting that its makers still call "under development". Add it to
`~/.codex/config.toml`, then start Codex again:

```toml
[features]
mcp_2026_07_28 = true
```

### Skills and local servers your workspace trusts

**The idea.** A skill is a folder of instructions that your tool loads by itself. A local MCP server is a program that your tool starts. Both can do harm when they come from an unknown place. Your administrator approves the ones they know. `ssai run` compares what your tool would load with that list, before the tool starts.

**Example.** You downloaded the skill `pdf`, which nobody in your organization approved. Your tool starts, and `ssai` tells you about the skill first:

```
$ ssai run claude
ssai: claude can use what nobody in your organization has approved. Look at it first:
  skill pdf in ~/.agents/skills/pdf: not approved
    trust it yourself: ssai skills trust pdf
    or ask your administrator: ssai request skill pdf
```

**What happens depends on your workspace's mode:**

| Mode | What is not approved |
|---|---|
| **Open** | runs, and nothing is said |
| **Guided** | runs, and `ssai` names it until you trust it or it is approved |
| **Locked** (at the start in a new organization) | the tool does not start, even when you trust it |

What your administrator blocked never starts, in every mode.

| What `ssai` says | Why | What to do |
|---|---|---|
| `not approved` | nobody approved it | read it, then trust it, ask for it, or delete it |
| `not approved`, in a folder `of the container` | the skill is only inside the container of the project: it came with the image, or an agent wrote it there. `ssai skills` on your computer does not find it | copy it into your project, for example into `.agents/skills`, then trust it or ask for it from there. Or take it out: change the image, or run `ssai sandbox exec --client <tool> -- sh -c 'rm -r <its folder>'` |
| `not the approved version` | its files are not the ones that were approved | run `ssai sync` if `ssai` installed it, else ask for this version |
| `not the approved server: …` | a server with this name is approved, but it starts in another way | if `ssai` installed it, set your tool up again with `ssai provision` (`ssai provision --local` for the tools of a project), else ask for this server |
| `it changed since you trusted it` | a file changed | read it again, then trust it again |
| `blocked by your administrator` | it is known to be bad | delete it from the place that is named; for a skill that comes with the tool, ask your administrator to lift the block |
| `the project has its own copy of the approved package`, `a settings file of the project says where npm packages come from`, or `the project has a file named as a program it starts` (Windows looks for a program in the current folder first) | the project would make the approved command run other code | take that copy, setting or file out of the project |
| `one of its variables can make it run other code` | a variable such as `NODE_OPTIONS` or `PATH` is set, and your administrator gave no value for it | take the variable out, or ask your administrator to set its value |
| `a part of it is read from the environment or a command` | the command holds a part such as `${HOME}`, so what starts is not known in advance | write that part out |
| `it gives more than one way to start` | the server has a command and an address, and tools do not agree which one counts | keep only one |
| `a script that can add any MCP server or skill` | Crush runs a `crushrc` file when it starts | read it, then trust it; or put its settings in `crush.json` |
| `not behind the gateway` | the server is on another computer, and your tool connects to it directly | ask your administrator to add it to the gateway |

**See what you have.** `ssai skills` and `ssai mcp` list what your tools can load in the current folder, how each one stands, and what is approved and not here yet.

**Get an approved skill.**

- A skill **installed for everyone** is written by `ssai sync`. If you change it, the next sync puts the approved files back.
- An **available** skill is your choice: `ssai skills add <name>`, and `ssai skills remove <name>`.

`ssai` writes a skill in `~/.agents/skills`, and in `~/.claude/skills` for Claude Code. A folder of that name that you had before is never changed: `ssai` tells you that it kept it. In the container sandbox, the tools get a copy that they cannot change, of this workspace's skills only. When no tool is set up for the workspace any more, for example after `ssai forget`, `ssai` removes the skills it wrote for it.

**Trust one yourself.** `ssai skills trust <name>` shows its files and asks you. `ssai mcp trust <name>` shows the command, the folder it starts in and the names of its variables. Your trust is for this exact content, on this computer. It counts when your tool runs in a sandbox: with `--sandbox off` or `--sandbox learn`, `ssai` still names what nobody approved. For a server that a project defines, it is for that project only, and a changed value of a variable counts as a change.

**When it is checked.** `ssai run` checks at the start, in every sandbox and with `--sandbox off`. If something new appears while your tool runs, `ssai` names it when the tool stops. The skills that Codex brings with its own program need no approval: `ssai run` deletes them before each start (`~/.codex/skills/.system`), and Codex writes them again, so a change an agent made there is gone. If your administrator blocked one of them, Codex does not start. On a new computer, the first run writes them: `ssai` then names the blocked one after that run, and refuses the next.

### What you have, and what you ask for

**The idea.** One page answers three questions about your workspace: what you have, what you do there on your own, and what you ask your administrator for. It is **My access** in the portal, and `ssai access` in the terminal prints the same. In the portal, a name with a **+** is one that you do not have: click it to ask for it.

**Example.**

```
Your access in the workspace Payments

Models
  you have     Anthropic (claude-opus-5-6, claude-sonnet-5-6), Mistral (devstral)
  not yet      Google (gemini-3-pro)
  to ask       ssai request model <name>

MCP servers on the gateway
  you have     GitHub, Jira
  not yet      Confluence
  to ask       ssai request server <name>

AI clients
  you have     Claude Code, OpenCode
  not yet      Crush, OpenAI Codex CLI
  to ask       ssai request client <name>

Skills
  approved     nothing yet
  on your own  trust another one yourself: ssai skills trust <name>
  to ask       ssai request skill <name>

Local MCP servers
  approved     nothing yet
  on your own  trust another one yourself: ssai mcp trust <name>
  to ask       ssai request mcp <name>

Network of the sandbox
  you have     the workspace's profile
  on your own  network profiles of your own, in network.json (your administrator is told when a run uses one that opens more than the workspace's)
  to ask       ssai request network <host>

API keys
  on your own  make them in the portal, or let ssai obtain one for each tool
  to ask       ssai request key <program>, for a pipeline or another program

Your limits
  you have     no limit of your own
  to ask       ssai request limit <limit> <value>
```

| Line | What it says |
|---|---|
| **You have** (`you have`, `approved`) | what your workspace gives you |
| **You can ask for** (`not yet`) | what your workspace does not have |
| **On your own** (`on your own`) | what you may do without asking |
| **Ask** (`to ask`) | how to ask for more |

- After **You can ask for**, the page names what your workspace does **not** have. Choose **Ask for access**, and the form lets you choose one. Your administrator can hide the names: you then write the name yourself, and the page cannot tell you whether it exists.
- A skill or a local server is asked for from the terminal, because `ssai` sends its files or its command.
- Your limits are the ones for you alone. **Home** shows every limit that applies to you.

**When something is refused, the message ends with the command to type.** For example, a model that your workspace does not have:

```
model not found: gpt-5. To ask your administrator for it: `ssai request model gpt-5`, or My access in the portal
```

The message is the same for a model that nobody has. An MCP server that your workspace does not have, and your own limit, also end with a command. An MCP address that nobody has is answered `unauthorized`. A limit of the whole workspace names no command: a request cannot change it.

### Ask your administrator for access

**The idea.** When something is missing, ask for it from the terminal, or with **Ask for access** on the portal's **My access** page. One form asks for everything: choose what you need, then which one. For a skill or a local MCP server, it gives you the command to type. Your administrator sees exactly what you ask for, and the answer changes your workspace.

**Example.** Your last run was refused a site, and your work needs it:

```bash
ssai request network downloads.example.com --reason "the build downloads its tools there"
```

| You need | Command |
|---|---|
| a site that the sandbox refuses | `ssai request network <host[:port]> --reason "..."`, or `ssai request network --last` to choose among what your last run was refused |
| a skill you have here, or a command of your project (`.claude/commands/ship.md`) | `ssai request skill <name>` |
| a local server your tool is set up with | `ssai request mcp <name>` |
| a local server you do not have yet | `ssai request mcp <name> -- npx -y <package>@<version>` |
| a model | `ssai request model <name>` |
| an MCP server of the gateway | `ssai request server <name or address> --reason "..."` |
| an AI client that your workspace does not offer | `ssai request client <name>` |
| to offer a network profile of yours to your team | `ssai request network-profile <name> --reason "..."` |
| another value of one of your limits | `ssai request limit <limit> <value>`, for example `ssai request limit daily-budget 20` |
| a key for a pipeline or another program | `ssai request key <program> --days 90 --reason "..."` |

`ssai` shows what it sends and asks you first. For a skill, its files are sent: a file that can hold passwords, such as `.env`, stops the request. For a server, the names of its variables are sent, never their values. In a script, add `--yes`.

`ssai request` lists your requests in the current workspace, and the answers. `ssai request withdraw <number>` takes one back. The portal's **My access** page lists your requests in all your workspaces, under **My requests**. An automation key cannot ask.

**A limit** can also be answered by a manager of your workspace. The limits are `requests-per-minute`, `requests-per-minute-mcp`, `requests-per-minute-a2a`, `tokens-per-minute`, `daily-budget` and `monthly-budget`.

**A key for a program.** An approval makes an account for the program. You then take its key in the portal, on **My access**, with **Take the key**:

- the key is shown **once**. Copy it to your pipeline's secrets before you close the window;
- nobody else can take it, and your administrator does not see it;
- the days you asked for start when you take it. For another key, ask again.

**You are told the answer once.** When your administrator approves or declines, your next `ssai run` or `ssai sync` in that workspace says it, with their message if they wrote one:

```
ssai: your request for downloads.example.com was approved
ssai: your request for the skill pdf was declined: "use the one of the design team"
```

| Where | What you see |
|---|---|
| `ssai run`, `ssai sync` | one line for each new answer, only in a terminal. In a script nothing is said, and the answer stays new |
| `ssai request` | every request and its answer |
| the portal's **Home** | one line under **To do**, until you open **My access** |

An answer that one of them showed you is not new any more for the others. What is approved applies from your next `ssai run`. A network profile that your administrator made for your request is one you choose: `ssai network list` shows it.

### Local MCP servers in depth

**The idea.** A local MCP server runs on your own computer, started by your tool with a command your
administrator chose. `provision` shows that command before it writes it, and keeps what you have
unless you ask for a change.

**Example.** Add one local server, written off: `ssai provision --client claude-code --local
--local-mcp-disabled <slug>`.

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

The servers your administrator gives to everyone are added to what a tool has. Gateway servers are left out when you choose with
`--mcp`, `--all-mcp`, `--mcp-disabled` or `--no-mcp`. Local servers are added with every flag.

A tool also stays on its variant unless `--template` names another. A tool provisioned for the first
time with `--yes` and no MCP flag gets only the servers given to everyone.

**What `provision` prints first.** Each selected server's whole command line (your administrator's
environment values included), the environment variables you fill in yourself (the config holds a
`<paste-your-…-here>` placeholder for each; a later run keeps what you pasted), and what applies to
that kind of command: that its runner must be installed, what a sandboxed run changes, and on Windows
that a client may need the runner wrapped (`cmd /c npx …`).

**What `sync` does.**

- It prints a server's command line again when your administrator changed it — the command, an
  argument or an environment value.
- It adds a server your administrator installs for everyone, on the gateway or local, to each tool that can use it. The
  options of `provision` do not leave it out here; turn it off in the tool if you do not want it.
- It removes, saying so, a server the workspace is no longer offered (turned off, revoked or
  deleted). Nothing else in the file is touched, and the tool stays managed.
- A tool set up for MCP servers only that is left with none is left alone: `provision` and `sync`
  say there is nothing to write, and that is not an error.

**What a removal takes out.** Removing a server — at a sync, or because you deselected it — takes its
whole entry out of the file, the values you pasted into it included. An entry your file already had
under that name before the server was added is not removed whole: only what was written into it and
you did not change goes, and the rest is named.

A tool that cannot be given a local server is provisioned without it, and a warning names it.

### Per-client notes

**The idea.** Most tools need nothing beyond `ssai provision` and `ssai run`. This table lists what
is special about each of the others.

| Tool | Notes |
|---|---|
| Claude Code | Globally, `ssai run` gives it its MCP servers at each start; in a project they go in `./.mcp.json`, local MCP servers included ([Claude Code's MCP servers](#claude-codes-mcp-servers)). |
| OpenCode | Version 2 or later. A provider rule or an agent pin in your home-directory config can take it off the gateway; `provision` and `status` name the file and the line ([OpenCode and your home-directory config](#opencode-and-your-home-directory-config)). In a script, close its input (`< /dev/null`); its terminal panes and its desktop app are not available in the sandbox; its web UI is, with `ssai run opencode --ui` ([OpenCode under `ssai run`](#opencode-under-ssai-run)). |
| Gemini CLI | Trust the project folder in Gemini (or pass it `--skip-trust`) so it reads the project's `.gemini/.env`. Node.js 22.21 or newer. |
| Qwen Code | Home-directory configuration only. Node.js 22.21 or newer. |
| Continue | Home-directory configuration only (its editor extension and its CLI read one file). Node.js 22.21 or newer, or the CLI stops with "MCP server(s) failed to load". Its YAML configuration keeps your settings but not your comments. |
| Codex | Home-directory configuration only. On a BYOK provider for ChatGPT, Codex runs on your own ChatGPT sign-in through the gateway: sign in to Codex with ChatGPT as usual, there is nothing to paste ([What the configs turn off](#what-the-configs-turn-off) says what Codex then sends where). Under `ssai run`, on every system, its own sandbox is turned off: it cannot start inside ours, which confines Codex instead. An argument you give after `--` wins. |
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

### OpenCode and your home-directory config

**The idea.** OpenCode reads your home configuration as well as the project's, and two kinds of
setting in your home configuration can send it past the gateway. `provision` and `status` find and
name them.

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

**The idea.** Many tools also send data to their own vendor (usage statistics, crash reports,
update checks). The configurations the gateway writes turn this off where the tool allows it.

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

**The idea.** A tool configuration holds your key, so it must never be committed. `provision` adds
each file it writes to git's ignore lists, and refuses to write the key into a file git tracks.

**Example.** A project provisioning:

```console
$ ssai provision --local --client opencode
Setting up tools for this project.
Added to .gitignore (these hold your key): .opencode/opencode.json, .opencode/service*.json
$ git status --short
?? .gitignore
```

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

### Restore in depth

**The idea.** Every `provision` and `sync` keeps a copy of each file it changes, so you can go back.

**Example.**

```console
$ ssai restore --list
Available backups (newest first):
  20261216T071528.093Z-74 — 1 file(s)
      /home/dana/projects/web/.opencode/opencode.json
  20261216T071527.958Z-9 — 1 file(s)
      /home/dana/projects/web/.opencode/opencode.json (created by that run)

Restore the latest with:   ssai restore
Or a specific one with:    ssai restore --run <timestamp>
```

- Each tool whose file a restore puts back is managed as it was when that run started, with the key
  it had then; a tool that run first provisioned is no longer managed. `status` and `sync` see the
  restored state; tools whose files the restore does not touch stay as they are.
- Inside a project, the list has two parts: **this project** and **global**. A run with the same
  timestamp in both changed both, and `restore` undoes both. With `--global`, only the global part is
  undone.
- Without `--run`, `restore` undoes the latest run of the two parts. It shows the files first, and asks.
- **An unreadable record.** When `ssai` cannot read its record of what it wrote (one an earlier
  version of `ssai` kept), every command stops and leaves the record as it is, except `provision`.
  In a project, `sync` and `status` still do their work for your global tools, then end with the error.
  To repair it, run `ssai provision` again for your tools (not a `--dry-run` or `--print` run). Once it saves, it
  moves the old record aside (the warning names where) and starts a fresh one. Entries the old record
  owned that this run does not write again stay in the tools' files, unmanaged — remove them by hand
  — as does every file of a tool you do not provision again; the keys the old record held keep
  working until you revoke them on the **API keys** page.
  The same is true in a project when the record is not one `ssai` wrote on this computer
  ([what `ssai` checks](#what-the-agent-cannot-change-in-git)).
- **A backup that changed.** In a project, `restore` uses only a backup that is as this `ssai` made it. It
  refuses one that something changed, that an older `ssai` made, or whose run stopped before its end. The
  message names the folder: look at the files there, and copy back by hand what you want.
- Disabling a user's account cuts every device they signed in on at once; revoking one device in
  **Clients → CLI sessions** cuts that one only. Either takes effect on the device's next request.
